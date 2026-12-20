use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, RngCore};

use super::deriv::{DAtom, Deriv, DerivTerm, ItemPath, scalar_small_int};
use super::facts::{Facts, first_writer, node_refs, reachable, var_name};
use super::report::{attack_trace, trace_of};
use super::sim::{Opt, RunData, derived_terms_allowed, identity_encodable, send_slots};
use super::source::RunSource;
use super::summary::{Check, Entry, Node, NodeId, Origin, Part, Summary, const_scalar};
use super::syntax::{expr_references, expr_refs, find_binding_value, same_expr, verifier_trusts};
use super::{AttackClaim, Verdict};
use crate::ast::{
    BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem, UnaryOp,
};
use crate::group::Field;

/// Why a soundness goal's proof structure fails the rewind extractor's
/// preconditions. `Pass` means the extractor's `HOLDS` is meaningful.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SoundnessGate<F: Field> {
    Pass,
    /// The verifier's `verify` block accepts without constraining the proof.
    VacuousVerify,
    /// The Fiat-Shamir challenge does not bind the commitment (a constant,
    /// computed only from the statement, or computed from an unrelated wire).
    ChallengeNotBoundToCommitment,
    /// The owner's commitment could not be identified, so there is nothing to
    /// show the challenge binds. Default-deny: never `HOLDS`.
    CommitmentUnknown,
    /// The Fiat-Shamir challenge does not bind the statement, and the verifier
    /// does not hold a trusted copy of it.
    StatementNotBound,
    /// The challenge is a hash expression this gate cannot read as one linear
    /// Fiat-Shamir form. Classifying it as sound would be a guess, so it declines
    /// to `UNKNOWN` instead.
    ChallengeUnreadable,
    /// The challenge is a constant, so it is known before the commitment and a
    /// forger can satisfy the verification equation.
    ConstantChallenge(F),
    /// The symbolic VM has no faithful summary of the protocol, or one whose response or
    /// commitment it cannot single out: never `HOLDS`.
    NoSummary,
}

impl<F: Field> SoundnessShape<F> {
    /// The gate and the names it read, for the engines' differential.
    pub(super) fn describe(&self) -> String {
        format!(
            "{}; statement {:?}, response {:?}, nonce {:?}, commitment {:?}, challenge {:?}",
            self.gate.reason(),
            self.statement,
            self.response,
            self.nonce,
            self.commitment,
            self.challenge
        )
    }
}

impl<F: Field> SoundnessGate<F> {
    pub(super) fn reason(&self) -> &'static str {
        match self {
            SoundnessGate::Pass => "soundness preconditions pass",
            SoundnessGate::VacuousVerify => {
                "the verifier's verify block does not constrain the proof"
            }
            SoundnessGate::ChallengeNotBoundToCommitment => {
                "the Fiat-Shamir challenge does not bind the commitment"
            }
            SoundnessGate::CommitmentUnknown => "the owner's commitment could not be identified",
            SoundnessGate::StatementNotBound => {
                "the Fiat-Shamir challenge does not bind the statement and the verifier does not hold it"
            }
            SoundnessGate::ChallengeUnreadable => {
                "the challenge is not a single readable Fiat-Shamir hash form"
            }
            SoundnessGate::ConstantChallenge(_) => {
                "the challenge is a constant, so it is known before the commitment"
            }
            SoundnessGate::NoSummary => {
                "the symbolic VM has no summary, or one that does not single out the proof's response"
            }
        }
    }
}

/// The pieces of a Schnorr-style soundness goal needed to detect a weak
/// challenge and to forge a transcript when one exists.
pub(super) struct SoundnessShape<F: Field> {
    pub(super) gate: SoundnessGate<F>,
    /// Owner's public statement bound to the witness (`X` in `public X = x*G`).
    statement: Option<String>,
    /// The response the owner sends (`s` in `s = k + c*x`).
    response: Option<String>,
    /// The commitment the owner sends before responding (`R` in `R = k*G`).
    commitment: Option<String>,
    /// The nonce's integer coefficient `a` in the response `s = a*k + c*x`.
    nonce_coef: u64,
    /// The `let` name holding the challenge, when it is bound by name.
    challenge: Option<String>,
    /// The nonce the response adds (`k` in `s = k + c*x`).
    nonce: Option<String>,
    /// The challenge as a linear form over one Fiat-Shamir hash plus a constant.
    /// Used by the forger to rebuild the challenge exactly.
    challenge_form: Option<ChallengeForm<F>>,
}

/// `c = hash_coef * hash_scalar(tag, payload) + constant`. A bare hash call is
/// `hash_coef = 1, constant = 0`; a constant challenge has no hash term.
#[derive(Debug, Clone)]
struct ChallengeForm<F: Field> {
    hash: Option<(String, Payload<F>)>,
    hash_coef: F,
    constant: F,
}

/// A challenge hash's payload: each argument as the forger resolves it, and the names the
/// arguments read.
#[derive(Debug, Clone)]
struct Payload<F: Field> {
    args: Vec<Arg<F>>,
    refs: BTreeSet<String>,
}

#[derive(Debug, Clone)]
enum Arg<F: Field> {
    Const(F),
    Name(String),
    Other,
}

/// The payload of a `hash_scalar` call's arguments after the tag.
fn payload<F: Field>(args: &[Expr]) -> Payload<F> {
    let mut refs = BTreeSet::new();
    args.iter().for_each(|a| expr_refs(a, &mut refs));
    let args = (args.iter())
        .map(|a| match &a.kind {
            ExprKind::Int(n) => Arg::Const(F::from(*n)),
            ExprKind::Ident(n) => Arg::Name(n.clone()),
            _ => Arg::Other,
        })
        .collect();
    Payload { args, refs }
}

/// The non-witness operand of `witness * x` (or `x * witness`), i.e. the
/// challenge coefficient in a response `s = k + c*x`.
fn mul_cofactor<'a>(e: &'a Expr, witness: &str) -> Option<&'a Expr> {
    if let ExprKind::Binary {
        op: BinaryOp::Mul,
        left,
        right,
    } = &e.kind
    {
        if let ExprKind::Ident(n) = &left.kind
            && n == witness
        {
            return Some(right);
        }
        if let ExprKind::Ident(n) = &right.kind
            && n == witness
        {
            return Some(left);
        }
    }
    None
}

/// A response's nonce: its name and integer coefficient.
type Nonce = (String, u64);

/// A nonce term of a response: `k`, or `a * k` (either order) with `a` a
/// nonzero integer literal; the nonce's name and `a`.
fn nonce_term(e: &Expr) -> Option<Nonce> {
    match &e.kind {
        ExprKind::Ident(n) => Some((n.clone(), 1)),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => match (&left.kind, &right.kind) {
            (ExprKind::Int(a), ExprKind::Ident(n)) | (ExprKind::Ident(n), ExprKind::Int(a))
                if *a != 0 =>
            {
                Some((n.clone(), *a))
            }
            _ => None,
        },
        _ => None,
    }
}

/// Split a response expression `a*k + c*x` into its nonce term (name and `a`)
/// and challenge coefficient.
fn response_parts<'a>(e: &'a Expr, witness: &str) -> (Option<Nonce>, Option<&'a Expr>) {
    if let Some(c) = mul_cofactor(e, witness) {
        return (None, Some(c));
    }
    if let ExprKind::Binary {
        op: BinaryOp::Add,
        left,
        right,
    } = &e.kind
    {
        if let Some(c) = mul_cofactor(left, witness) {
            return (nonce_term(right), Some(c));
        }
        if let Some(c) = mul_cofactor(right, witness) {
            return (nonce_term(left), Some(c));
        }
    }
    (None, None)
}

/// A polynomial normal form with integer coefficients, used only to recognise an
/// assertion whose two sides are identically equal (`R + s*G == s*G + R`). `None`
/// means the expression is outside this small normal form, not that it is unequal.
fn poly_nf(e: &Expr) -> Option<BTreeMap<String, i64>> {
    fn atom_key(e: &Expr) -> String {
        format!("{:?}", e.kind)
    }
    fn add(
        a: &BTreeMap<String, i64>,
        b: &BTreeMap<String, i64>,
        sign: i64,
    ) -> BTreeMap<String, i64> {
        let mut out = a.clone();
        for (k, v) in b {
            let entry = out.entry(k.clone()).or_insert(0);
            *entry += sign * v;
            if *entry == 0 {
                out.remove(k);
            }
        }
        out
    }
    match &e.kind {
        ExprKind::Int(n) => {
            let mut m = BTreeMap::new();
            if *n != 0 {
                m.insert(String::new(), *n as i64);
            }
            Some(m)
        }
        ExprKind::Ident(_) | ExprKind::Qualified { .. } => {
            let mut m = BTreeMap::new();
            m.insert(atom_key(e), 1);
            Some(m)
        }
        ExprKind::Call { .. } => {
            let mut m = BTreeMap::new();
            m.insert(atom_key(e), 1);
            Some(m)
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let inner = poly_nf(expr)?;
            Some(inner.into_iter().map(|(k, v)| (k, -v)).collect())
        }
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::Add | BinaryOp::Sub => {
                let l = poly_nf(left)?;
                let r = poly_nf(right)?;
                Some(add(&l, &r, if *op == BinaryOp::Add { 1 } else { -1 }))
            }
            BinaryOp::Mul => {
                let l = poly_nf(left)?;
                let r = poly_nf(right)?;
                let mut out: BTreeMap<String, i64> = BTreeMap::new();
                for (kl, vl) in &l {
                    for (kr, vr) in &r {
                        let key = match (kl.is_empty(), kr.is_empty()) {
                            (true, true) => String::new(),
                            (true, false) => kr.clone(),
                            (false, true) => kl.clone(),
                            (false, false) => format!("{kl}*{kr}"),
                        };
                        let entry = out.entry(key).or_insert(0);
                        *entry += vl * vr;
                    }
                }
                out.retain(|_, v| *v != 0);
                Some(out)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `assert a == a` in any arrangement: the verifier imposes no constraint, so the
/// rewind extractor's `HOLDS` would be meaningless.
fn assert_is_tautology(e: &Expr) -> bool {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &e.kind
    else {
        return false;
    };
    if same_expr(left, right) {
        return true;
    }
    match (poly_nf(left), poly_nf(right)) {
        (Some(l), Some(r)) => l == r,
        _ => false,
    }
}

fn verifier_verify_is_vacuous(proto: &Protocol, verifier: &str) -> bool {
    for v in &proto.verifies {
        if v.role.as_ref().map(|r| r.name.as_str()) != Some(verifier) {
            continue;
        }
        if v.asserts.is_empty() {
            return true;
        }
        if v.asserts
            .iter()
            .all(|a| matches!(&a.expr.kind, ExprKind::Bool(true)))
        {
            return true;
        }
        if v.asserts.iter().any(|a| assert_is_tautology(&a.expr)) {
            return true;
        }
        return false;
    }
    false
}

fn owner_statement_vars(proto: &Protocol, owner: &str, witness: &str) -> Vec<String> {
    let mut out = Vec::new();
    for r in &proto.roles {
        if r.name.name != owner {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.kind == BindingKind::Public
                && expr_references(&b.value, witness)
            {
                out.push(b.name.name.clone());
            }
        }
    }
    out
}

/// True when the (alias-resolved) challenge is a value the owner receives on a
/// wire, which is what an interactive challenge looks like. Everything else — a
/// constant, an expression over public points, or a hash wrapped in arithmetic —
/// is not an interactive challenge and must not reach the extractor unclassified.
fn owner_receives(proto: &Protocol, owner: &str, expr: &Expr) -> bool {
    let ExprKind::Ident(n) = &expr.kind else {
        return false;
    };
    proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::Send(send) => {
                send.to.name == owner
                    && send.from.name != owner
                    && send.vars.iter().any(|v| v.name == *n)
            }
            _ => false,
        })
    })
}

/// The one `hash_scalar` call inside an expression, with its tag and payload,
/// after resolving the owner's bindings. Two different hash calls mean the
/// challenge mixes hashes, which this check cannot classify.
fn single_hash_call(
    proto: &Protocol,
    owner: &str,
    e: &Expr,
    depth: usize,
) -> Option<(String, Vec<Expr>)> {
    if depth > 16 {
        return None;
    }
    match &e.kind {
        ExprKind::Ident(n) => {
            let value = find_binding_value(proto, owner, n)?;
            single_hash_call(proto, owner, value, depth + 1)
        }
        ExprKind::Call { callee, args } if callee.name == "hash_scalar" && !args.is_empty() => {
            let ExprKind::String(tag) = &args[0].kind else {
                return None;
            };
            Some((tag.clone(), args[1..].to_vec()))
        }
        ExprKind::Unary { expr, .. } => single_hash_call(proto, owner, expr, depth + 1),
        ExprKind::Binary { left, right, .. } => {
            match (
                single_hash_call(proto, owner, left, depth + 1),
                single_hash_call(proto, owner, right, depth + 1),
            ) {
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Read a challenge as `k * hash_scalar(tag, ...) + n` for constants `k`, `n`.
/// Anything else — two different hashes, a point, an unbound variable — is not
/// readable, and the caller declines to `UNKNOWN` rather than assume it sound.
fn linear_challenge<F: Field>(
    proto: &Protocol,
    owner: &str,
    e: &Expr,
    depth: usize,
) -> Option<ChallengeForm<F>> {
    if depth > 16 {
        return None;
    }
    let const_form = |c: F| ChallengeForm {
        hash: None,
        hash_coef: F::ZERO,
        constant: c,
    };
    match &e.kind {
        ExprKind::Ident(n) => {
            let value = find_binding_value(proto, owner, n)?;
            linear_challenge::<F>(proto, owner, value, depth + 1)
        }
        ExprKind::Int(n) => Some(const_form(F::from(*n))),
        ExprKind::Call { callee, args } if callee.name == "hash_scalar" && !args.is_empty() => {
            let ExprKind::String(tag) = &args[0].kind else {
                return None;
            };
            Some(ChallengeForm {
                hash: Some((tag.clone(), payload(&args[1..]))),
                hash_coef: F::ONE,
                constant: F::ZERO,
            })
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let inner = linear_challenge::<F>(proto, owner, expr, depth + 1)?;
            Some(ChallengeForm {
                hash: inner.hash,
                hash_coef: -inner.hash_coef,
                constant: -inner.constant,
            })
        }
        ExprKind::Binary { op, left, right } => {
            // `e - e` is zero even when `e` is not constant: that is what a
            // call-by-value macro such as `fn zero(c) { c - c }` leaves behind.
            if *op == BinaryOp::Sub && same_expr(left, right) {
                return Some(const_form(F::ZERO));
            }
            let l = linear_challenge::<F>(proto, owner, left, depth + 1)?;
            let r = linear_challenge::<F>(proto, owner, right, depth + 1)?;
            let scale = |f: &ChallengeForm<F>, k: F| ChallengeForm {
                hash: f.hash.clone(),
                hash_coef: f.hash_coef * k,
                constant: f.constant * k,
            };
            match op {
                BinaryOp::Add if l.hash.is_none() || r.hash.is_none() => {
                    let (hash, hash_coef) = if r.hash.is_some() {
                        (r.hash, r.hash_coef)
                    } else {
                        (l.hash, l.hash_coef)
                    };
                    Some(ChallengeForm {
                        hash,
                        hash_coef,
                        constant: l.constant + r.constant,
                    })
                }
                BinaryOp::Sub if l.hash.is_none() || r.hash.is_none() => {
                    let (hash, hash_coef) = if r.hash.is_some() {
                        (r.hash, -r.hash_coef)
                    } else {
                        (l.hash, l.hash_coef)
                    };
                    Some(ChallengeForm {
                        hash,
                        hash_coef,
                        constant: l.constant - r.constant,
                    })
                }
                BinaryOp::Mul if l.hash.is_none() => Some(scale(&r, l.constant)),
                BinaryOp::Mul if r.hash.is_none() => Some(scale(&l, r.constant)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The names the verifier's `verify` block reads, expanded through the
/// verifier's own `let` bindings. A tautology such as `assert R + G == R + G`
/// never mentions the response, so it constrains nothing and must count as
/// vacuous.
fn verifier_assert_refs(proto: &Protocol, verifier: &str) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    for v in &proto.verifies {
        if v.role.as_ref().map(|r| r.name.as_str()) != Some(verifier) {
            continue;
        }
        for a in &v.asserts {
            expr_refs(&a.expr, &mut refs);
        }
    }
    for _ in 0..16 {
        let mut added = false;
        let known: Vec<String> = refs.iter().cloned().collect();
        for name in known {
            let Some(value) = find_binding_value(proto, verifier, &name) else {
                continue;
            };
            let mut more = BTreeSet::new();
            expr_refs(value, &mut more);
            for m in more {
                if refs.insert(m) {
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }
    refs
}

/// (slot index, wire variable, sender) in delivery order.
fn owner_wire_slots(proto: &Protocol) -> Vec<(usize, String, String)> {
    let mut v = Vec::new();
    let mut k = 0usize;
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::Send(sd) = it {
                for var in &sd.vars {
                    v.push((k, var.name.clone(), sd.from.name.clone()));
                    k += 1;
                }
            }
        }
    }
    v
}

pub(super) fn slot_index(
    slots: &[(usize, String, String)],
    owner: &str,
    var: &str,
) -> Option<usize> {
    slots
        .iter()
        .find(|(_, v, from)| from == owner && v == var)
        .map(|(k, _, _)| *k)
}

fn find_commitment(proto: &Protocol, owner: &str, nonce: &str) -> Option<String> {
    let gens: BTreeSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .collect();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                if rb.role.name != owner {
                    continue;
                }
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && expr_references(&b.value, nonce)
                        && gens.iter().any(|g| expr_references(&b.value, g))
                    {
                        return Some(b.name.name.clone());
                    }
                }
            }
        }
    }
    None
}

/// Map one payload argument of the challenge hash to an atom the forger can
/// resolve. Only the statement and integer literals are supported; anything
/// else (wire values, hashes) is outside the forger's fragment and yields
/// `None`, which degrades the soundness goal to `UNKNOWN`.
fn hash_arg_atom<F: Field>(
    e: &Arg<F>,
    owner: &str,
    statement: &str,
    slots: &[(usize, String, String)],
) -> Option<DAtom<F>> {
    match e {
        Arg::Const(c) => Some(DAtom::Const(*c)),
        Arg::Name(n) if n == statement => Some(DAtom::Item(ItemPath::Public {
            role: owner.to_string(),
            var: n.clone(),
        })),
        // A wire value the forger leaves untouched: the payload is then exactly
        // what the verifier will hash. Anything else (a value the forger also
        // rewrites) would make the challenge unknown, and the confirmed-transcript
        // check below rejects the result rather than guessing.
        Arg::Name(n) => {
            slot_index(slots, owner, n).map(|slot| DAtom::Item(ItemPath::Wire { slot }))
        }
        Arg::Other => None,
    }
}

/// Classify a response's challenge: a `hash_scalar` call must bind both the
/// commitment and (when the verifier does not hold it) the statement, or the
/// rewind extractor would report a false `HOLDS`. Also returns the challenge's
/// tag and payload when it is a `hash_scalar` call, so the forger can recompute
/// it concretely.
fn classify_challenge<F: Field>(
    proto: &Protocol,
    owner: &str,
    challenge: &Expr,
    statement_vars: &[String],
    trusted: bool,
    commitment: Option<&str>,
) -> (SoundnessGate<F>, Option<ChallengeForm<F>>) {
    // Resolve the challenge through its binding chain first: `let c = c0` must not
    // hide what `c0` hashes, or a weak challenge reaches the extractor through an
    // alias.
    let mut resolved: &Expr = challenge;
    for _ in 0..16 {
        let ExprKind::Ident(n) = &resolved.kind else {
            break;
        };
        let Some(value) = find_binding_value(proto, owner, n) else {
            break;
        };
        resolved = value;
    }
    let receives = owner_receives(proto, owner, resolved);
    let single =
        || single_hash_call(proto, owner, challenge, 0).map(|(tag, args)| (tag, payload(&args)));
    let linear = || linear_challenge::<F>(proto, owner, challenge, 0);
    challenge_gate(
        receives,
        linear,
        single,
        statement_vars,
        trusted,
        commitment,
    )
}

/// The gate of a challenge read as: one the owner receives (interactive), a linear form over
/// one hash, or else the one hash call it contains. Shared by both views of the protocol.
fn challenge_gate<F: Field>(
    receives: bool,
    linear: impl FnOnce() -> Option<ChallengeForm<F>>,
    single: impl FnOnce() -> Option<(String, Payload<F>)>,
    statement_vars: &[String],
    trusted: bool,
    commitment: Option<&str>,
) -> (SoundnessGate<F>, Option<ChallengeForm<F>>) {
    // An interactive challenge is the verifier's own random value, and the rewind
    // extractor already separates interactive from no-challenge proofs.
    if receives {
        return (SoundnessGate::Pass, None);
    }
    let Some(form) = linear() else {
        // Not a form this check can read linearly. If it still contains exactly one
        // hash call, classify that hash by name: a payload that binds the commitment
        // stays with the rewind extractor (an OR-proof branch simulation, say), and
        // one that does not is immediately reported as not binding. Guessing `Pass`
        // for the rest is how a forgeable challenge reaches the extractor.
        let Some((tag, payload)) = single() else {
            return (SoundnessGate::ChallengeUnreadable, None);
        };
        let refs = &payload.refs;
        let binds_commitment = commitment.is_some_and(|c| refs.contains(c));
        let binds_statement = refs.iter().any(|n| statement_vars.contains(n));
        let form = ChallengeForm {
            hash: Some((tag, payload)),
            hash_coef: F::ONE,
            constant: F::ZERO,
        };
        return if !binds_commitment {
            (SoundnessGate::ChallengeNotBoundToCommitment, Some(form))
        } else if !binds_statement && !trusted {
            // The same statement test as the linear branch: a challenge that binds
            // the commitment but not the statement lets a forger choose both wires.
            (SoundnessGate::StatementNotBound, Some(form))
        } else {
            (SoundnessGate::Pass, Some(form))
        };
    };
    let Some((_tag, payload)) = &form.hash else {
        return (SoundnessGate::ConstantChallenge(form.constant), Some(form));
    };
    let refs = payload.refs.clone();
    if refs.is_empty() {
        return (SoundnessGate::ChallengeNotBoundToCommitment, Some(form));
    }
    // The challenge must hash the commitment the owner actually built from its
    // nonce. Any other owner wire (a decoy scalar, say) binds nothing the
    // verifier's equation depends on, so it cannot discharge this precondition.
    let Some(commitment) = commitment else {
        return (SoundnessGate::CommitmentUnknown, Some(form));
    };
    let commitment_ref = refs.contains(commitment);
    let statement_ref = refs.iter().any(|n| statement_vars.contains(n));
    if !commitment_ref {
        return (SoundnessGate::ChallengeNotBoundToCommitment, Some(form));
    }
    if !statement_ref && !trusted {
        return (SoundnessGate::StatementNotBound, Some(form));
    }
    (SoundnessGate::Pass, Some(form))
}

pub(super) fn analyze_soundness<F: Field>(
    proto: &Protocol,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> SoundnessShape<F> {
    let mut shape = SoundnessShape {
        gate: SoundnessGate::Pass,
        statement: None,
        response: None,
        commitment: None,
        nonce_coef: 1,
        challenge: None,
        nonce: None,
        challenge_form: None,
    };

    if verifier_verify_is_vacuous(proto, verifier) {
        shape.gate = SoundnessGate::VacuousVerify;
    }

    let statement_vars = owner_statement_vars(proto, owner, witness);
    shape.statement = statement_vars.first().cloned();
    let trusted = statement_vars
        .iter()
        .any(|s| verifier_trusts(proto, verifier, owner, s));

    let mut response: Option<(String, Option<Nonce>, Option<&Expr>)> = None;
    'steps: for st in &proto.steps {
        for it in &st.items {
            let StepItem::RoleBlock(rb) = it else {
                continue;
            };
            if rb.role.name != owner {
                continue;
            }
            for s in &rb.stmts {
                let LocalStmt::Binding(b) = s else { continue };
                if expr_references(&b.value, witness) {
                    let (nonce, challenge) = response_parts(&b.value, witness);
                    response = Some((b.name.name.clone(), nonce, challenge));
                    break 'steps;
                }
            }
        }
    }

    let Some((response_var, nonce, challenge_expr)) = response else {
        return shape;
    };
    shape.response = Some(response_var.clone());
    shape.nonce = nonce.as_ref().map(|(n, _)| n.clone());
    if let Some((n, a)) = &nonce {
        shape.commitment = find_commitment(proto, owner, n);
        shape.nonce_coef = *a;
    }
    let Some(challenge_expr) = challenge_expr else {
        return shape;
    };
    if let ExprKind::Ident(n) = &challenge_expr.kind {
        shape.challenge = Some(n.clone());
    }

    // A verify block that does not read both the commitment and the response
    // accepts a transcript the sender's constraint cannot tie together, which is
    // exactly the vacuity this gate exists to catch.
    if shape.gate != SoundnessGate::VacuousVerify {
        let refs = verifier_assert_refs(proto, verifier);
        let reads_both = shape.response.as_ref().is_some_and(|r| refs.contains(r))
            && shape.commitment.as_ref().is_some_and(|c| refs.contains(c));
        if !reads_both {
            shape.gate = SoundnessGate::VacuousVerify;
        }
    }

    if shape.gate != SoundnessGate::VacuousVerify {
        let (gate, hash) = classify_challenge(
            proto,
            owner,
            challenge_expr,
            &statement_vars,
            trusted,
            shape.commitment.as_deref(),
        );
        shape.gate = gate;
        shape.challenge_form = hash;
    }
    shape
}

/// A summary node in its entry.
type At<'s> = (&'s Entry, NodeId);

/// [`analyze_soundness`] over the entry summaries (WS18 M10): the same gate, with the
/// response, nonce, commitment and challenge read from the owner's entries in execution
/// order, the statement from the manifest's `public` labels, and the `verify` constraints
/// and bindings from the verifier's entries. A summary with a gap, or a response or
/// commitment that one entry writes twice over, is [`SoundnessGate::NoSummary`].
pub(super) fn summary_analyze_soundness<F: Field>(
    summary: &Summary,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> SoundnessShape<F> {
    let mut shape = SoundnessShape {
        gate: SoundnessGate::Pass,
        statement: None,
        response: None,
        commitment: None,
        // The summary names a nonce only when the response adds it bare, so `a` is 1.
        nonce_coef: 1,
        challenge: None,
        nonce: None,
        challenge_form: None,
    };
    if summary.gap.is_some() || summary.has_branches() {
        shape.gate = SoundnessGate::NoSummary;
        return shape;
    }
    let facts = Facts(summary);
    let verify: Vec<&Entry> = (summary.entries.iter())
        .filter(|e| e.role == verifier && e.part == Part::Verify)
        .collect();
    let asserts: Vec<At> = (verify.iter())
        .flat_map(|e| e.paths[0].constraints.iter().map(move |c| (*e, c)))
        .filter(|(_, c)| matches!(c.2, Check::Protocol(_)))
        .map(|(e, c)| (e, c.0))
        .collect();
    if !verify.is_empty() && (asserts.is_empty() || asserts.iter().any(|&a| tautology(a))) {
        shape.gate = SoundnessGate::VacuousVerify;
    }
    let reads = |(e, n): At, var: &str| {
        let mut nodes = BTreeSet::new();
        reachable(e, n, &mut nodes);
        nodes.into_iter().any(|m| {
            matches!(&e.paths[0].nodes[m as usize], Node::Field(v) | Node::Inbox(v) | Node::Draw { var: v, .. } if v == var)
        })
    };
    let statement_vars: Vec<String> = (summary.entries.iter())
        .filter(|e| e.role == owner && e.part == Part::Setup)
        .flat_map(|e| e.paths[0].writes.iter().map(move |w| (e, w)))
        .filter(|(e, (v, n))| {
            facts.origin(owner, v) == Some(Origin::Public) && reads((e, *n), witness)
        })
        .map(|(_, (v, _))| v.clone())
        .collect();
    shape.statement = statement_vars.first().cloned();
    let trusted = (summary.messages.iter())
        .any(|m| m.known && m.from == owner && m.to == verifier && statement_vars.contains(&m.var));
    let steps =
        || (summary.entries.iter()).filter(|e| e.role == owner && matches!(e.part, Part::Step(_)));
    // The response: the first write of the owner's steps that reads the witness.
    let Some(entry) = steps().find(|e| e.paths[0].writes.iter().any(|w| reads((e, w.1), witness)))
    else {
        return shape;
    };
    let [(response, at)] = (entry.paths[0].writes.iter())
        .filter(|w| reads((entry, w.1), witness))
        .map(|w| (w.0.as_str(), w.1))
        .collect::<Vec<_>>()[..]
    else {
        shape.gate = SoundnessGate::NoSummary;
        return shape;
    };
    shape.response = Some(response.to_string());
    let is_witness =
        |n: NodeId| matches!(&entry.paths[0].nodes[n as usize], Node::Field(v) if v == witness);
    let cofactor = |n: NodeId| match entry.paths[0].nodes[n as usize] {
        Node::Mul(a, b) if is_witness(a) => Some(b),
        Node::Mul(a, b) if is_witness(b) => Some(a),
        _ => None,
    };
    let (nonce, challenge) = match (cofactor(at), &entry.paths[0].nodes[at as usize]) {
        (Some(c), _) => (None, Some(c)),
        (None, &Node::Add(a, b)) => match (cofactor(a), cofactor(b)) {
            (_, Some(c)) => (var_name(entry, a), Some(c)),
            (Some(c), _) => (var_name(entry, b), Some(c)),
            _ => (None, None),
        },
        _ => (None, None),
    };
    shape.nonce = nonce.map(String::from);
    if let Some(k) = nonce {
        // The first write of the owner's steps that reads the nonce and a generator.
        let commitments = steps().flat_map(|e| e.paths[0].writes.iter().map(move |w| (e, w)));
        let generator = |(e, n): At| {
            let mut nodes = BTreeSet::new();
            reachable(e, n, &mut nodes);
            (nodes.into_iter()).any(|m| matches!(e.paths[0].nodes[m as usize], Node::Generator(_)))
        };
        shape.commitment = commitments
            .filter(|(e, (_, n))| reads((e, *n), k) && generator((e, *n)))
            .map(|(_, (v, _))| v.clone())
            .next();
    }
    let Some(challenge) = challenge else {
        return shape;
    };
    shape.challenge = var_name(entry, challenge).map(String::from);
    if shape.gate != SoundnessGate::VacuousVerify {
        // Every name the `verify` constraints read, through the verifier's own bindings.
        let mut refs: BTreeSet<String> = (asserts.iter())
            .flat_map(|&(e, n)| node_refs(e, n))
            .map(String::from)
            .collect();
        for _ in 0..16 {
            let more: BTreeSet<String> = (refs.iter())
                .filter_map(|r| first_writer(&facts, verifier, r))
                .flat_map(|(e, n)| node_refs(e, n))
                .map(String::from)
                .collect();
            let before = refs.len();
            refs.extend(more);
            if refs.len() == before {
                break;
            }
        }
        let reads_both = shape.response.as_ref().is_some_and(|r| refs.contains(r))
            && shape.commitment.as_ref().is_some_and(|c| refs.contains(c));
        if !reads_both {
            shape.gate = SoundnessGate::VacuousVerify;
        }
    }
    if shape.gate != SoundnessGate::VacuousVerify {
        let start = (entry, challenge);
        let resolved = resolve(&facts, owner, start);
        let receives = match &resolved.0.paths[0].nodes[resolved.1 as usize] {
            Node::Field(v) | Node::Inbox(v) => facts.delivered(owner, v),
            _ => false,
        };
        let linear = || summary_linear::<F>(&facts, owner, start, 0);
        let single = || summary_single::<F>(&facts, owner, start, 0);
        let commitment = shape.commitment.as_deref();
        let (gate, form) = challenge_gate(
            receives,
            linear,
            single,
            &statement_vars,
            trusted,
            commitment,
        );
        shape.gate = gate;
        shape.challenge_form = form;
    }
    shape
}

/// A constraint `l == r` whose sides have the same integer polynomial normal form.
fn tautology((e, n): At) -> bool {
    let Node::Eq(l, r) = e.paths[0].nodes[n as usize] else {
        return false;
    };
    l == r || matches!((summary_nf(e, l), summary_nf(e, r)), (Some(a), Some(b)) if a == b)
}

/// The polynomial normal form of node `n` over its non-arithmetic nodes, with integer
/// coefficients; `None` outside it.
fn summary_nf(e: &Entry, n: NodeId) -> Option<BTreeMap<Vec<NodeId>, i128>> {
    fn add(
        mut a: BTreeMap<Vec<NodeId>, i128>,
        b: BTreeMap<Vec<NodeId>, i128>,
        sign: i128,
    ) -> BTreeMap<Vec<NodeId>, i128> {
        for (k, v) in b {
            *a.entry(k).or_insert(0) += sign * v;
        }
        a.retain(|_, v| *v != 0);
        a
    }
    fn mul(
        a: &BTreeMap<Vec<NodeId>, i128>,
        b: &BTreeMap<Vec<NodeId>, i128>,
    ) -> Option<BTreeMap<Vec<NodeId>, i128>> {
        let mut out = BTreeMap::new();
        for (ka, va) in a {
            for (kb, vb) in b {
                let mut k: Vec<NodeId> = ka.iter().chain(kb).copied().collect();
                k.sort_unstable();
                *out.entry(k).or_insert(0) += va.checked_mul(*vb)?;
            }
        }
        out.retain(|_, v| *v != 0);
        Some(out)
    }
    let atom = || Some(BTreeMap::from([(vec![n], 1)]));
    match &e.paths[0].nodes[n as usize] {
        Node::Const(le) if le[8..].iter().all(|b| *b == 0) => {
            let v = i128::from(u64::from_le_bytes(le[..8].try_into().expect("8 bytes")));
            Some(
                BTreeMap::from([(Vec::new(), v)])
                    .into_iter()
                    .filter(|(_, v)| *v != 0)
                    .collect(),
            )
        }
        &Node::Add(a, b) | &Node::PointAdd(a, b) => {
            Some(add(summary_nf(e, a)?, summary_nf(e, b)?, 1))
        }
        &Node::Sub(a, b) => Some(add(summary_nf(e, a)?, summary_nf(e, b)?, -1)),
        &Node::Neg(a) | &Node::PointNeg(a) => Some(add(BTreeMap::new(), summary_nf(e, a)?, -1)),
        &Node::Mul(a, b) => mul(&summary_nf(e, a)?, &summary_nf(e, b)?),
        Node::Msm(pairs) => pairs.iter().try_fold(BTreeMap::new(), |acc, &(k, p)| {
            Some(add(acc, mul(&summary_nf(e, k)?, &summary_nf(e, p)?)?, 1))
        }),
        _ => atom(),
    }
}

/// Follows a field or delivery through the owner's bindings, as `let c = c0` aliases `c0`.
fn resolve<'s>(facts: &Facts<'s>, owner: &str, mut at: At<'s>) -> At<'s> {
    for _ in 0..16 {
        let (Node::Field(v) | Node::Inbox(v)) = &at.0.paths[0].nodes[at.1 as usize] else {
            break;
        };
        match first_writer(facts, owner, v) {
            Some(next) => at = next,
            None => break,
        }
    }
    at
}

/// The payload of a summary hash node's items.
fn summary_payload<F: Field>(e: &Entry, items: &[(u8, NodeId)]) -> Payload<F> {
    // The names an item reads, as a protocol expression would name them: a variable for a
    // node that is one, else the names of its parts.
    fn names(e: &Entry, n: NodeId, out: &mut BTreeSet<String>) {
        if let Some(v) = var_name(e, n) {
            out.insert(v.to_string());
            return;
        }
        match &e.paths[0].nodes[n as usize] {
            Node::Generator(g) => {
                out.insert(g.clone());
            }
            Node::Field(_)
            | Node::Inbox(_)
            | Node::Draw { .. }
            | Node::Const(_)
            | Node::Identity
            | Node::True => {}
            Node::Add(a, b)
            | Node::Sub(a, b)
            | Node::Mul(a, b)
            | Node::PointAdd(a, b)
            | Node::Eq(a, b) => {
                names(e, *a, out);
                names(e, *b, out);
            }
            Node::Neg(a)
            | Node::Inv(a)
            | Node::Pow(a, _)
            | Node::PointDbl(a)
            | Node::PointNeg(a)
            | Node::Not(a)
            | Node::NonZero(a) => names(e, *a, out),
            Node::Msm(pairs) => pairs.iter().for_each(|&(k, p)| {
                names(e, k, out);
                names(e, p, out);
            }),
            Node::Hash { items, .. } => items.iter().for_each(|&(_, x)| names(e, x, out)),
            Node::Lit(_) => {}
            &Node::Slice(a, ..) => names(e, a, out),
            Node::Cat(xs) => xs.iter().for_each(|&x| names(e, x, out)),
        }
    }
    let mut refs = BTreeSet::new();
    items.iter().for_each(|&(_, m)| names(e, m, &mut refs));
    let args = (items.iter())
        .map(
            |&(_, m)| match (&e.paths[0].nodes[m as usize], var_name(e, m)) {
                (Node::Const(le), _) => {
                    const_scalar(F::GROUP, le).map_or(Arg::Other, |x| Arg::Const(F::from_fq(x)))
                }
                (_, Some(v)) => Arg::Name(v.to_string()),
                _ => Arg::Other,
            },
        )
        .collect();
    Payload { args, refs }
}

/// [`linear_challenge`] over a summary node.
fn summary_linear<F: Field>(
    facts: &Facts<'_>,
    owner: &str,
    (e, n): At<'_>,
    depth: usize,
) -> Option<ChallengeForm<F>> {
    if depth > 16 {
        return None;
    }
    let const_form = |c: F| ChallengeForm {
        hash: None,
        hash_coef: F::ZERO,
        constant: c,
    };
    let go = |m: NodeId| summary_linear::<F>(facts, owner, (e, m), depth + 1);
    match &e.paths[0].nodes[n as usize] {
        Node::Field(v) | Node::Inbox(v) => {
            summary_linear::<F>(facts, owner, first_writer(facts, owner, v)?, depth + 1)
        }
        Node::Const(le) => Some(const_form(F::from_fq(const_scalar(F::GROUP, le)?))),
        Node::Hash {
            scalar: true,
            tag,
            items,
        } => Some(ChallengeForm {
            hash: Some((tag.clone(), summary_payload(e, items))),
            hash_coef: F::ONE,
            constant: F::ZERO,
        }),
        &Node::Neg(a) => {
            let inner = go(a)?;
            Some(ChallengeForm {
                hash: inner.hash,
                hash_coef: -inner.hash_coef,
                constant: -inner.constant,
            })
        }
        &Node::Sub(a, b) if a == b => Some(const_form(F::ZERO)),
        &Node::Add(a, b) | &Node::Sub(a, b) | &Node::Mul(a, b) => {
            let (l, r) = (go(a)?, go(b)?);
            let scale = |f: &ChallengeForm<F>, k: F| ChallengeForm {
                hash: f.hash.clone(),
                hash_coef: f.hash_coef * k,
                constant: f.constant * k,
            };
            let sub = matches!(e.paths[0].nodes[n as usize], Node::Sub(..));
            match &e.paths[0].nodes[n as usize] {
                Node::Add(..) | Node::Sub(..) if l.hash.is_none() || r.hash.is_none() => {
                    let sign = if sub { -F::ONE } else { F::ONE };
                    let (hash, hash_coef) = match r.hash.is_some() {
                        true => (r.hash, r.hash_coef * sign),
                        false => (l.hash, l.hash_coef),
                    };
                    Some(ChallengeForm {
                        hash,
                        hash_coef,
                        constant: l.constant + r.constant * sign,
                    })
                }
                Node::Mul(..) if l.hash.is_none() => Some(scale(&r, l.constant)),
                Node::Mul(..) if r.hash.is_none() => Some(scale(&l, r.constant)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// [`single_hash_call`] over a summary node.
fn summary_single<F: Field>(
    facts: &Facts<'_>,
    owner: &str,
    (e, n): At<'_>,
    depth: usize,
) -> Option<(String, Payload<F>)> {
    if depth > 16 {
        return None;
    }
    let go = |m: NodeId| summary_single::<F>(facts, owner, (e, m), depth + 1);
    let one = |parts: &[NodeId]| {
        let found: Vec<_> = parts.iter().filter_map(|&m| go(m)).collect();
        match <[_; 1]>::try_from(found) {
            Ok([x]) => Some(x),
            Err(_) => None,
        }
    };
    match &e.paths[0].nodes[n as usize] {
        Node::Field(v) | Node::Inbox(v) => {
            summary_single::<F>(facts, owner, first_writer(facts, owner, v)?, depth + 1)
        }
        Node::Hash {
            scalar: true,
            tag,
            items,
        } => Some((tag.clone(), summary_payload(e, items))),
        &Node::Neg(a) | &Node::PointNeg(a) | &Node::Not(a) => go(a),
        &Node::Add(a, b)
        | &Node::Sub(a, b)
        | &Node::Mul(a, b)
        | &Node::PointAdd(a, b)
        | &Node::Eq(a, b) => one(&[a, b]),
        Node::Msm(pairs) => one(&pairs.iter().flat_map(|&(k, p)| [k, p]).collect::<Vec<_>>()),
        _ => None,
    }
}

/// The facts the rewind `Attack` summary claims, checked against the run that was
/// already produced: both sessions accept, the challenge differs, and the nonce the
/// response uses is the one session 1 replayed. `Err` names the missing fact; the
/// caller reports `UNKNOWN` rather than claiming an extractor that is not there.
pub(super) fn two_session_facts<F: Field>(
    shape: &SoundnessShape<F>,
    run: &RunData<'_, impl RngCore + CryptoRng, F>,
    verifier: &str,
    owner: &str,
) -> Result<(), String> {
    if !run.accepted[1].contains(verifier) {
        return Err(format!(
            "the attacker-programmed session is not accepted by {verifier}, so there is no second accepting transcript"
        ));
    }
    // The response names its nonce and its challenge (`analyze_soundness`), and only a
    // direct `random(...)` binding is replayed by the cache.
    if shape.response.is_none() {
        return Err("the response names no nonce or challenge to compare".into());
    }
    let (nonce, challenge) = (shape.nonce.clone(), shape.challenge.clone());
    let value = |session: usize, name: &str| {
        run.envs
            .get(session)
            .and_then(|e| e.get(owner))
            .and_then(|e| e.get(name))
            .map(|d| d.val.clone())
    };
    if let Some(nonce) = nonce {
        let Some(_) = value(0, &nonce) else {
            return Err(format!("{owner}.{nonce} is missing from session 0"));
        };
        match (value(0, &nonce), value(1, &nonce)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => {
                return Err(format!(
                    "the two sessions do not share the nonce {owner}.{nonce}, so they are not a rewind pair"
                ));
            }
            _ => {
                return Err(format!(
                    "{owner}.{nonce} is missing from one of the two sessions"
                ));
            }
        }
    }
    match challenge {
        Some(name) => match (value(0, &name), value(1, &name)) {
            (Some(a), Some(b)) if a != b => Ok(()),
            (Some(_), Some(_)) => Err(format!(
                "the attacker-programmed session repeats the challenge {owner}.{name}, so the pair does not differ"
            )),
            _ => Err(format!(
                "{owner}.{name} is missing from one of the two sessions"
            )),
        },
        // A challenge that is not a binding cannot be shown to differ between the
        // two runs, so the summary's claim is not established.
        None => {
            Err("the challenge is not bound by a name the two sessions can be compared on".into())
        }
    }
}

/// Construct and concretely confirm a transcript the verifier accepts without
/// the witness, for a weak soundness shape. Returns the confirmed `ATTACK`, or
/// `None` when no forger could be built (the caller then degrades to `UNKNOWN`).
pub(super) fn forge_soundness<R: RngCore + CryptoRng, F: Field, S: RunSource<F>>(
    proto: &Protocol,
    src: &S,
    rng: &mut R,
    verifier: &str,
    owner: &str,
    witness: &str,
    shape: &SoundnessShape<F>,
) -> Option<Verdict> {
    if !derived_terms_allowed(proto) {
        return None;
    }
    let slots = owner_wire_slots(proto);
    let nslots = send_slots(proto).len();
    let mut config: Vec<Opt<F>> = vec![Opt::Honest; nslots];
    let mut derivation: Vec<String> = Vec::new();
    let summary: String;
    match shape.gate {
        SoundnessGate::VacuousVerify | SoundnessGate::StatementNotBound => {
            // A vacuous verify block accepts anything, so where the identity
            // has no encoding the forger sends chosen values instead.
            let opt = if shape.gate == SoundnessGate::VacuousVerify && !identity_encodable::<F>() {
                Opt::Chosen
            } else {
                Opt::Identity
            };
            for (k, _var, from) in &slots {
                if from == owner {
                    config[*k] = opt.clone();
                }
            }
            summary = if shape.gate == SoundnessGate::VacuousVerify {
                format!(
                    "{verifier}'s verify block does not constrain the proof, so it accepts a transcript no {owner} session produced (confirmed against concrete values)"
                )
            } else {
                format!(
                    "the Fiat-Shamir challenge does not bind the statement and {verifier} does not hold it, so a forger substitutes its own statement and is accepted without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            };
        }
        SoundnessGate::ChallengeNotBoundToCommitment | SoundnessGate::ConstantChallenge(_) => {
            let statement = shape.statement.as_ref()?;
            let commitment = shape.commitment.as_ref()?;
            let response = shape.response.as_ref()?;
            let form = shape.challenge_form.as_ref()?;
            // `s = a*k + c*x` checks as `s*G == a*R + c*X`, so `R' = -(c/a)*X`
            // and `s' = 0`; the run below confirms the verifier accepts it.
            let a = shape.nonce_coef;
            let scale = F::from(a).invert();
            let statement_atom = DAtom::Item(ItemPath::Public {
                role: owner.to_string(),
                var: statement.clone(),
            });
            let mut terms = Vec::new();
            if let Some((tag, payload)) = &form.hash
                && form.hash_coef != F::ZERO
            {
                let mut arg_atoms = Vec::with_capacity(payload.args.len());
                for a in &payload.args {
                    arg_atoms.push(hash_arg_atom(a, owner, statement, &slots)?);
                }
                terms.push(DerivTerm {
                    atom: DAtom::Mul(
                        Box::new(DAtom::HashScalar {
                            tag: tag.clone(),
                            args: arg_atoms,
                        }),
                        Box::new(statement_atom.clone()),
                    ),
                    coef: -form.hash_coef * scale,
                });
            }
            if form.constant != F::ZERO || terms.is_empty() {
                terms.push(DerivTerm {
                    atom: statement_atom,
                    coef: -form.constant * scale,
                });
            }
            let mut shown = Vec::new();
            if form.hash.is_some() && form.hash_coef != F::ZERO {
                shown.push("c".to_string());
            }
            if form.constant != F::ZERO || shown.is_empty() {
                shown.push(
                    scalar_small_int(&form.constant)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "<constant>".into()),
                );
            }
            let coefficient = if shown.len() == 1 {
                format!("-{}", shown[0])
            } else {
                format!("-({})", shown.join(" + "))
            };
            let text = if a == 1 {
                format!("{commitment}' = {coefficient}*{statement}")
            } else {
                format!("{commitment}' = {coefficient}/{a}*{statement}")
            };
            let deriv = Deriv {
                point: true,
                terms,
                text: text.clone(),
            };
            config[slot_index(&slots, owner, commitment)?] = Opt::Derived(deriv);
            config[slot_index(&slots, owner, response)?] = Opt::Identity;
            derivation = vec![format!("{response}' = 0"), text];
            summary = if form.hash.is_some() && form.hash_coef != F::ZERO {
                format!(
                    "the Fiat-Shamir challenge does not bind the commitment, so a forger makes {verifier} accept without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            } else {
                format!(
                    "the challenge is known before the commitment, so a forger makes {verifier} accept without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            };
        }
        SoundnessGate::Pass
        | SoundnessGate::CommitmentUnknown
        | SoundnessGate::ChallengeUnreadable
        | SoundnessGate::NoSummary => return None,
    }
    let run = src.run(rng, 1, &config, None, None).ok()?;
    if !run.accepted[0].contains(verifier) {
        return None;
    }
    Some(Verdict::Attack {
        summary,
        trace: trace_of(&run),
        derivation,
        attack_trace: attack_trace(
            &run,
            AttackClaim::SoundnessForged {
                verifier: verifier.to_string(),
                session: 0,
            },
        ),
    })
}
