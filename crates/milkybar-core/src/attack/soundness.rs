//! Soundness: proof-shape gates and transcript forgery.

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};

use super::Verdict;
use super::deriv::{DAtom, Deriv, DerivTerm, ItemPath, scalar_small_int};
use super::report::trace_of;
use super::sim::{Opt, RunData, derived_terms_allowed, send_slots, simulate};
use super::syntax::{
    expr_references, expr_refs, find_binding_value, ident_name, same_expr, verifier_trusts,
    wire_delivered_to,
};
use crate::ast::{
    BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem, UnaryOp,
};

/// Why the rewind extractor's preconditions fail; only `Pass` makes its `HOLDS` meaningful.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SoundnessGate {
    Pass,
    VacuousVerify,
    ChallengeNotBoundToCommitment,
    /// No commitment found, so binding cannot be shown: never `HOLDS`.
    CommitmentUnknown,
    StatementNotBound,
    ChallengeUnreadable,
    ConstantChallenge(Scalar),
}

impl SoundnessGate {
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
        }
    }
}

/// A Schnorr-style proof: `X = x*G`, `R = k*G`, `s = k + c*x`.
pub(super) struct SoundnessShape {
    pub(super) gate: SoundnessGate,
    statement: Option<String>,
    response: Option<String>,
    commitment: Option<String>,
    challenge: Option<String>,
    challenge_form: Option<ChallengeForm>,
}

/// `c = hash_coef * hash_scalar(tag, payload) + constant`.
#[derive(Debug, Clone)]
struct ChallengeForm {
    hash: Option<(String, Vec<Expr>)>,
    hash_coef: Scalar,
    constant: Scalar,
}

/// `c` in `witness * c` or `c * witness`.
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

/// The owner's first step binding that uses the witness: (name, nonce, challenge).
fn find_response<'a>(
    proto: &'a Protocol,
    owner: &str,
    witness: &str,
) -> Option<(String, Option<String>, Option<&'a Expr>)> {
    proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .filter_map(|it| match it {
            StepItem::RoleBlock(rb) if rb.role.name == owner => Some(rb),
            _ => None,
        })
        .flat_map(|rb| &rb.stmts)
        .find_map(|s| match s {
            LocalStmt::Binding(b) if expr_references(&b.value, witness) => {
                let (nonce, challenge) = response_parts(&b.value, witness);
                Some((b.name.name.clone(), nonce, challenge))
            }
            _ => None,
        })
}

/// (nonce, challenge) of a response `k + c * witness`.
fn response_parts<'a>(e: &'a Expr, witness: &str) -> (Option<String>, Option<&'a Expr>) {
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
            return (ident_name(right), Some(c));
        }
        if let Some(c) = mul_cofactor(right, witness) {
            return (ident_name(left), Some(c));
        }
    }
    (None, None)
}

/// Integer polynomial normal form for spotting tautologies; `None` is "unknown", not unequal.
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

/// The challenge is a value the owner receives on a wire (interactive).
fn owner_receives(proto: &Protocol, owner: &str, expr: &Expr) -> bool {
    matches!(&expr.kind, ExprKind::Ident(n) if wire_delivered_to(proto, owner, n))
}

/// The single `hash_scalar` call reachable through the owner's bindings.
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

/// Read a challenge as `k * hash_scalar(..) + n`; anything else is unreadable.
fn linear_challenge(
    proto: &Protocol,
    owner: &str,
    e: &Expr,
    depth: usize,
) -> Option<ChallengeForm> {
    if depth > 16 {
        return None;
    }
    let const_form = |c: Scalar| ChallengeForm {
        hash: None,
        hash_coef: Scalar::ZERO,
        constant: c,
    };
    match &e.kind {
        ExprKind::Ident(n) => {
            let value = find_binding_value(proto, owner, n)?;
            linear_challenge(proto, owner, value, depth + 1)
        }
        ExprKind::Int(n) => Some(const_form(Scalar::from(*n))),
        ExprKind::Call { callee, args } if callee.name == "hash_scalar" && !args.is_empty() => {
            let ExprKind::String(tag) = &args[0].kind else {
                return None;
            };
            Some(ChallengeForm {
                hash: Some((tag.clone(), args[1..].to_vec())),
                hash_coef: Scalar::ONE,
                constant: Scalar::ZERO,
            })
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let inner = linear_challenge(proto, owner, expr, depth + 1)?;
            Some(ChallengeForm {
                hash: inner.hash,
                hash_coef: -inner.hash_coef,
                constant: -inner.constant,
            })
        }
        ExprKind::Binary { op, left, right } => {
            // `e - e` is zero, as left by a macro such as `fn zero(c) { c - c }`.
            if *op == BinaryOp::Sub && same_expr(left, right) {
                return Some(const_form(Scalar::ZERO));
            }
            let l = linear_challenge(proto, owner, left, depth + 1)?;
            let r = linear_challenge(proto, owner, right, depth + 1)?;
            let scale = |f: &ChallengeForm, k: Scalar| ChallengeForm {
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

/// Names the verifier's asserts read, expanded through its bindings.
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

/// (slot, var, sender) in delivery order.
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

/// A challenge payload argument as a forger atom: a literal, the statement, or an untouched wire.
fn hash_arg_atom(
    e: &Expr,
    owner: &str,
    statement: &str,
    slots: &[(usize, String, String)],
) -> Option<DAtom> {
    match &e.kind {
        ExprKind::Int(n) => Some(DAtom::Const(Scalar::from(*n))),
        ExprKind::Ident(n) if n == statement => Some(DAtom::Item(ItemPath::Public {
            role: owner.to_string(),
            var: n.clone(),
        })),
        ExprKind::Ident(n) => {
            slot_index(slots, owner, n).map(|slot| DAtom::Item(ItemPath::Wire { slot }))
        }
        _ => None,
    }
}

/// Gate a challenge: it must bind the commitment and, unless trusted, the statement.
fn classify_challenge(
    proto: &Protocol,
    owner: &str,
    challenge: &Expr,
    statement_vars: &[String],
    trusted: bool,
    commitment: Option<&str>,
) -> (SoundnessGate, Option<ChallengeForm>) {
    // Resolve aliases so `let c = c0` cannot hide a weak challenge.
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
    if owner_receives(proto, owner, resolved) {
        return (SoundnessGate::Pass, None);
    }
    let Some(form) = linear_challenge(proto, owner, challenge, 0) else {
        // Not linear: classify a single hash by what its payload binds; anything else is unreadable.
        let Some((tag, payload)) = single_hash_call(proto, owner, challenge, 0) else {
            return (SoundnessGate::ChallengeUnreadable, None);
        };
        let mut refs = BTreeSet::new();
        for a in &payload {
            expr_refs(a, &mut refs);
        }
        let binds_commitment = commitment.is_some_and(|c| refs.contains(c));
        let binds_statement = refs.iter().any(|n| statement_vars.contains(n));
        let form = ChallengeForm {
            hash: Some((tag, payload)),
            hash_coef: Scalar::ONE,
            constant: Scalar::ZERO,
        };
        return if !binds_commitment {
            (SoundnessGate::ChallengeNotBoundToCommitment, Some(form))
        } else if !binds_statement && !trusted {
            (SoundnessGate::StatementNotBound, Some(form))
        } else {
            (SoundnessGate::Pass, Some(form))
        };
    };
    let Some((_tag, payload)) = form.hash.clone() else {
        return (SoundnessGate::ConstantChallenge(form.constant), Some(form));
    };

    let mut refs = BTreeSet::new();
    for a in &payload {
        expr_refs(a, &mut refs);
    }
    if refs.is_empty() {
        return (SoundnessGate::ChallengeNotBoundToCommitment, Some(form));
    }
    // Only the commitment built from the response nonce counts; a decoy wire binds nothing.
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

pub(super) fn analyze_soundness(
    proto: &Protocol,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> SoundnessShape {
    let mut shape = SoundnessShape {
        gate: SoundnessGate::Pass,
        statement: None,
        response: None,
        commitment: None,
        challenge: None,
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

    let Some((response_var, nonce, challenge_expr)) = find_response(proto, owner, witness) else {
        return shape;
    };
    shape.response = Some(response_var.clone());
    if let Some(n) = &nonce {
        shape.commitment = find_commitment(proto, owner, n);
    }
    let Some(challenge_expr) = challenge_expr else {
        return shape;
    };
    if let ExprKind::Ident(n) = &challenge_expr.kind {
        shape.challenge = Some(n.clone());
    }

    // A verify block that does not read both commitment and response is vacuous.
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

/// Check the rewind pair the extractor relies on: session 1 accepts, the nonce is shared and
/// the challenge differs. `Err` names the missing fact.
pub(super) fn two_session_facts(
    proto: &Protocol,
    run: &RunData<'_, impl RngCore + CryptoRng>,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> Result<(), String> {
    if !run.accepted[1].contains(verifier) {
        return Err(format!(
            "the attacker-programmed session is not accepted by {verifier}, so there is no second accepting transcript"
        ));
    }
    let Some((_, nonce, challenge)) = find_response(proto, owner, witness) else {
        return Err("the response names no nonce or challenge to compare".into());
    };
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
    match challenge.and_then(ident_name) {
        Some(name) => match (value(0, &name), value(1, &name)) {
            (Some(a), Some(b)) if a != b => Ok(()),
            (Some(_), Some(_)) => Err(format!(
                "the attacker-programmed session repeats the challenge {owner}.{name}, so the pair does not differ"
            )),
            _ => Err(format!(
                "{owner}.{name} is missing from one of the two sessions"
            )),
        },
        None => {
            Err("the challenge is not bound by a name the two sessions can be compared on".into())
        }
    }
}

/// Build and concretely confirm an accepted transcript without the witness, for a weak shape.
pub(super) fn forge_soundness<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    verifier: &str,
    owner: &str,
    witness: &str,
    shape: &SoundnessShape,
) -> Option<Verdict> {
    if !derived_terms_allowed(proto) {
        return None;
    }
    let slots = owner_wire_slots(proto);
    let nslots = send_slots(proto).len();
    let mut config: Vec<Opt> = vec![Opt::Honest; nslots];
    let mut derivation: Vec<String> = Vec::new();
    let summary: String;
    match shape.gate {
        SoundnessGate::VacuousVerify | SoundnessGate::StatementNotBound => {
            for (k, _var, from) in &slots {
                if from == owner {
                    config[*k] = Opt::Identity;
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
            let statement_atom = DAtom::Item(ItemPath::Public {
                role: owner.to_string(),
                var: statement.clone(),
            });
            let mut terms = Vec::new();
            if let Some((tag, payload)) = &form.hash
                && form.hash_coef != Scalar::ZERO
            {
                let mut arg_atoms = Vec::with_capacity(payload.len());
                for a in payload {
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
                    coef: -form.hash_coef,
                });
            }
            if form.constant != Scalar::ZERO || terms.is_empty() {
                terms.push(DerivTerm {
                    atom: statement_atom,
                    coef: -form.constant,
                });
            }
            let mut shown = Vec::new();
            if form.hash.is_some() && form.hash_coef != Scalar::ZERO {
                shown.push("c".to_string());
            }
            if form.constant != Scalar::ZERO || shown.is_empty() {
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
            let text = format!("{commitment}' = {coefficient}*{statement}");
            let deriv = Deriv {
                point: true,
                terms,
                text: text.clone(),
            };
            config[slot_index(&slots, owner, commitment)?] = Opt::Derived(deriv);
            config[slot_index(&slots, owner, response)?] = Opt::Identity;
            derivation = vec![format!("{response}' = 0"), text];
            summary = if form.hash.is_some() && form.hash_coef != Scalar::ZERO {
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
        | SoundnessGate::ChallengeUnreadable => return None,
    }
    let run = simulate(proto, rng, 1, &config, None, None).ok()?;
    if !run.accepted[0].contains(verifier) {
        return None;
    }
    Some(Verdict::Attack {
        summary,
        trace: trace_of(&run),
        derivation,
    })
}
