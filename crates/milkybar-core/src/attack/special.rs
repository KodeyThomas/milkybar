//! Knowledge soundness by special soundness, for Schnorr-style proofs
//! (Schnorr, Chaum-Pedersen, Okamoto; interactive or Fiat-Shamir).
//!
//! The rule applies when every assert in the verifier's `verify` block reads
//! `s1*B1 + .. + sn*Bn == R + c*Y` in some arrangement (or `a*R` for a nonzero
//! integer literal `a`, as from a response `s = a*k + c*x`), where
//! - the `Bj` are distinct group generators, hashed to the curve, so no party
//!   knows a discrete-log relation between them;
//! - `R` and the `sj` reach the verifier only on wires from the prover;
//! - `Y` is the prover's long-term `public Y = a1*B1 + .. + an*Bn` over its
//!   secrets, imported by the verifier with `knows` and never overwritten;
//! - every assert multiplies its statement by the same challenge `c`.
//!
//! Two accepting transcripts with the same commitments and challenges `c != c'`
//! (the scale `a` cancels with the shared `R`) give `wj = (sj - sj') / (c - c')` with `w1*B1 + .. + wn*Bn = Y` for every
//! assert. With one generator `w1` is `a1`; with several, `(wj) != (aj)` would
//! be a discrete-log relation between the generators. So `wj = aj`, and the
//! witness is one of the `aj`.
//!
//! The pair is obtained by rewinding the attacker (with every honest role it
//! drives) to just after the commitments are fixed and answering with a fresh
//! challenge. That needs a challenge the attacker cannot predict once the
//! commitments are fixed and cannot choose:
//! - interactive: the verifier's own per-session `random(Scalar)`, drawn after
//!   every commitment was delivered to it (reset lemma);
//! - Fiat-Shamir: a `hash_scalar` the verifier computes over every commitment,
//!   in the random-oracle model (forking lemma). The statement is fixed by
//!   `knows`, so it need not be hashed; the responses must not be.
//!
//! Replaying an honest prover's transcript to another session is extracted the
//! same way, by rewinding that prover, so the rule does not depend on the
//! session count. Corrupt roles and leaks are outside it. Every condition is
//! syntactic; nothing here depends on a search budget.
//!
//! [`special_soundness`] reads the conditions from the protocol's syntax (the AST engine);
//! [`summary_special_soundness`] reads them from the entry summaries' dataflow and the
//! manifest's messages (the symbolic VM, WS18 M10; its README, sections 2 and 6.10).

use std::collections::BTreeSet;

use rand_core::{CryptoRng, RngCore};

use super::bind::definitions;
use super::coverage::hash_call_parts;
use super::facts::{Facts, var_name};
use super::sim::RunData;
use super::summary::{Check, Entry, Node, NodeId, Part, Summary};
use super::syntax::{same_expr, shadowed_generator_binding, verifier_trusts};
use crate::ast::{
    BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem, UnaryOp,
};
use crate::group::Field;
use crate::term::Value;

/// One signed term `factor * point` (or a bare `point`) of a point equation.
struct Term<'e> {
    neg: bool,
    factor: Option<&'e Expr>,
    point: &'e str,
}

/// Flatten a sum of point terms; `None` outside that shape.
fn terms<'e>(
    e: &'e Expr,
    neg: bool,
    is_point: &dyn Fn(&str) -> bool,
    out: &mut Vec<Term<'e>>,
) -> Option<()> {
    let point = |e: &'e Expr| match &e.kind {
        ExprKind::Ident(n) if is_point(n) => Some(n.as_str()),
        _ => None,
    };
    match &e.kind {
        ExprKind::Ident(n) if is_point(n) => out.push(Term {
            neg,
            factor: None,
            point: n,
        }),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => terms(expr, !neg, is_point, out)?,
        ExprKind::Binary {
            op: op @ (BinaryOp::Add | BinaryOp::Sub),
            left,
            right,
        } => {
            terms(left, neg, is_point, out)?;
            terms(right, neg ^ (*op == BinaryOp::Sub), is_point, out)?;
        }
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            let (factor, p) = match (point(left), point(right)) {
                (None, Some(p)) => (left, p),
                (Some(p), None) => (right, p),
                _ => return None,
            };
            out.push(Term {
                neg,
                factor: Some(factor),
                point: p,
            });
        }
        _ => return None,
    }
    Some(())
}

/// `s1*B1 + .. + sn*Bn == R + c*Y` (or `a*R` for a nonzero integer literal
/// `a`), read from one assert.
struct Sigma<'e> {
    commitment: &'e str,
    /// The literal `a` scaling the commitment, when there is one.
    scale: Option<u64>,
    challenge: &'e Expr,
    statement: &'e str,
    /// (response, generator) pairs.
    responses: Vec<(&'e str, &'e str)>,
}

fn sigma<'e>(
    e: &'e Expr,
    is_point: &dyn Fn(&str) -> bool,
    is_gen: &dyn Fn(&str) -> bool,
) -> Option<Sigma<'e>> {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &e.kind
    else {
        return None;
    };
    let mut all = Vec::new();
    terms(left, false, is_point, &mut all)?;
    terms(right, true, is_point, &mut all)?;
    // `R` and `c*Y` share a sign, opposite to every response term. The
    // commitment may carry a nonzero integer literal `a`: two transcripts with
    // the same `R` still subtract to `(c - c')*Y`. With two scaled terms, the
    // commitment is the one scaled by a literal; both or neither is no shape.
    let literal = |t: &Term| match t.factor.map(|f| &f.kind) {
        Some(ExprKind::Int(a)) if *a != 0 => Some(*a),
        _ => None,
    };
    let bare: Vec<&Term> = all.iter().filter(|t| t.factor.is_none()).collect();
    let scaled: Vec<&Term> = all
        .iter()
        .filter(|t| t.factor.is_some() && !is_gen(t.point))
        .collect();
    let (r, scale, y) = match (&bare[..], &scaled[..]) {
        ([r], [y]) => (*r, None, *y),
        ([], [p, q]) => match (literal(p), literal(q)) {
            (Some(a), None) => (*p, Some(a), *q),
            (None, Some(a)) => (*q, Some(a), *p),
            _ => return None,
        },
        _ => return None,
    };
    let mut responses = Vec::new();
    for t in all.iter().filter(|t| t.factor.is_some() && is_gen(t.point)) {
        let ExprKind::Ident(s) = &t.factor?.kind else {
            return None;
        };
        if t.neg == r.neg || is_point(s) {
            return None;
        }
        responses.push((s.as_str(), t.point));
    }
    let distinct = distinct(responses.iter().map(|p| p.0)).is_some()
        && distinct(responses.iter().map(|p| p.1)).is_some();
    (y.neg == r.neg && !is_gen(r.point) && !responses.is_empty() && distinct).then(|| Sigma {
        commitment: r.point,
        scale,
        challenge: y.factor.expect("filtered"),
        statement: y.point,
        responses,
    })
}

/// The names as a set, when none repeats.
fn distinct<'a>(mut names: impl Iterator<Item = &'a str>) -> Option<BTreeSet<&'a str>> {
    let mut set = BTreeSet::new();
    names.all(|n| set.insert(n)).then_some(set)
}

/// Global positions of the step items matching `f`, in execution order.
fn positions(proto: &Protocol, f: impl Fn(&StepItem) -> bool) -> Vec<usize> {
    let items = proto.steps.iter().flat_map(|st| &st.items);
    items
        .enumerate()
        .filter(|(_, it)| f(it))
        .map(|(i, _)| i)
        .collect()
}

/// The single step-level binding of `name` by `role`, with its position.
fn step_binding<'p>(proto: &'p Protocol, role: &str, name: &str) -> Option<(usize, &'p Expr)> {
    let mut items = proto.steps.iter().flat_map(|st| &st.items).enumerate();
    items.find_map(|(i, it)| match it {
        StepItem::RoleBlock(rb) if rb.role.name == role => rb.stmts.iter().find_map(|s| match s {
            LocalStmt::Binding(b) if b.name.name == name => Some((i, &b.value)),
            _ => None,
        }),
        _ => None,
    })
}

/// The owner's long-term binding of `name`, when it has kind `kind`.
fn long_term<'p>(
    proto: &'p Protocol,
    owner: &str,
    name: &str,
    kind: BindingKind,
) -> Option<&'p Expr> {
    let items = proto
        .roles
        .iter()
        .filter(|r| r.name.name == owner)
        .flat_map(|r| &r.items);
    items.into_iter().find_map(|it| match it {
        RoleItem::Binding(b) if b.name.name == name && b.kind == kind => Some(&b.value),
        _ => None,
    })
}

fn is_random_scalar(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, args } if callee.name == "random"
        && matches!(&args[..], [a] if matches!(&a.kind, ExprKind::Ident(t) if t == "Scalar")))
}

/// Why the verifier's acceptance implies knowledge of `owner.witness`, or
/// `None` when any condition of the module's rule fails. `run` is an honest
/// run; every one of its sessions must accept, as a check that the shape read
/// here is the one that runs.
pub(super) fn special_soundness<F: Field>(
    proto: &Protocol,
    run: &RunData<'_, impl RngCore + CryptoRng, F>,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> Option<String> {
    let clean = proto
        .threat
        .as_ref()
        .is_none_or(|t| !t.corrupts() && t.leaks.is_empty());
    if verifier == owner
        || !clean
        || shadowed_generator_binding(proto).is_some()
        || run.accepted.iter().any(|a| !a.contains(verifier))
    {
        return None;
    }
    let is_gen = |n: &str| proto.groups.iter().any(|g| g.generator.name == n);
    let env = run.envs.first()?.get(verifier)?;
    let is_point =
        |n: &str| is_gen(n) || env.get(n).is_some_and(|d| matches!(d.val, Value::Point(_)));
    let once = |role: &str, n: &str| definitions(proto, role, n) == 1;
    // Delivered to the verifier exactly once, and only by the owner.
    let from_owner = |n: &str| {
        let into = positions(
            proto,
            |it| matches!(it, StepItem::Send(sd) if sd.to.name == verifier && sd.vars.iter().any(|v| v.name == n)),
        );
        let by_owner = positions(
            proto,
            |it| matches!(it, StepItem::Send(sd) if sd.to.name == verifier && sd.from.name == owner && sd.vars.iter().any(|v| v.name == n)),
        );
        (once(verifier, n) && into.len() == 1 && into == by_owner).then(|| into[0])
    };
    let mut verifies = proto
        .verifies
        .iter()
        .filter(|v| v.role.as_ref().is_some_and(|r| r.name == verifier));
    let (Some(block), None) = (verifies.next(), verifies.next()) else {
        return None;
    };
    let sigmas = block
        .asserts
        .iter()
        .map(|a| sigma(&a.expr, &is_point, &is_gen))
        .collect::<Option<Vec<_>>>()?;
    let challenge = sigmas.first()?.challenge;
    let mut committed = 0;
    let mut bound = false;
    for s in &sigmas {
        committed = committed.max(from_owner(s.commitment)?);
        for (r, _) in &s.responses {
            from_owner(r)?;
        }
        // `Y = a1*B1 + .. + an*Bn` over the owner's secrets, on the same generators.
        let y = s.statement;
        if !same_expr(s.challenge, challenge)
            || !verifier_trusts(proto, verifier, owner, y)
            || !once(verifier, y)
            || !once(owner, y)
        {
            return None;
        }
        let mut parts = Vec::new();
        terms(
            long_term(proto, owner, y, BindingKind::Public)?,
            false,
            &is_gen,
            &mut parts,
        )?;
        let mut secrets = Vec::new();
        for t in &parts {
            let ExprKind::Ident(a) = &t.factor?.kind else {
                return None;
            };
            if !once(owner, a)
                || !long_term(proto, owner, a, BindingKind::Secret).is_some_and(is_random_scalar)
            {
                return None;
            }
            secrets.push(a.as_str());
        }
        if distinct(parts.iter().map(|t| t.point))? != distinct(s.responses.iter().map(|p| p.1))? {
            return None;
        }
        bound |= secrets.contains(&witness);
    }
    if !bound {
        return None;
    }
    // The challenge: the verifier's own, fixed only after every commitment.
    let hashed = |e: &Expr| {
        let (_, args) = hash_call_parts(e).filter(
            |_| matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == "hash_scalar"),
        )?;
        let names: BTreeSet<&str> = args
            .iter()
            .map(|a| match &a.kind {
                // Delivered, imported or freshly drawn by the verifier: any
                // other verifier binding could alias a response.
                ExprKind::Ident(n)
                    if once(verifier, n)
                        && step_binding(proto, verifier, n)
                            .is_none_or(|(_, v)| is_random_scalar(v)) =>
                {
                    Some(Some(n.as_str()))
                }
                ExprKind::Int(_) | ExprKind::String(_) => Some(None),
                _ => None,
            })
            .collect::<Option<BTreeSet<_>>>()?
            .into_iter()
            .flatten()
            .collect();
        let covers = sigmas.iter().all(|s| {
            names.contains(s.commitment) && s.responses.iter().all(|(r, _)| !names.contains(r))
        });
        covers.then_some("a `hash_scalar` over every commitment, computed by the verifier (forking lemma, random-oracle model)")
    };
    let how = match &challenge.kind {
        ExprKind::Ident(c) if once(verifier, c) => {
            let (at, value) = step_binding(proto, verifier, c)?;
            if at <= committed {
                return None;
            }
            if is_random_scalar(value) {
                "the verifier's fresh `random(Scalar)`, drawn after every commitment arrived (reset lemma)"
            } else {
                hashed(value)?
            }
        }
        ExprKind::Call { .. } => hashed(challenge)?,
        _ => return None,
    };
    let statements: Vec<String> = sigmas
        .iter()
        .map(|s| {
            let sum: Vec<String> = s
                .responses
                .iter()
                .map(|(r, b)| format!("{r}*{b}"))
                .collect();
            let scale = s.scale.map(|a| format!("{a}*")).unwrap_or_default();
            format!(
                "{} == {scale}{} + c*{}",
                sum.join(" + "),
                s.commitment,
                s.statement
            )
        })
        .collect();
    let generators = sigmas.iter().any(|s| s.responses.len() > 1);
    Some(format!(
        "special soundness: two accepting transcripts of {{{}}} with one commitment and distinct challenges determine {owner}.{witness}{}, and the challenge c is {how}",
        statements.join(", "),
        if generators {
            " unless the prover knows a discrete-log relation between the generators"
        } else {
            ""
        }
    ))
}

/// A point of a summary's point equation: a declared generator or a role's point variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Pt<'e> {
    Gen(&'e str),
    Var(&'e str),
}

impl<'e> Pt<'e> {
    fn name(self) -> &'e str {
        match self {
            Pt::Gen(n) | Pt::Var(n) => n,
        }
    }
}

/// One signed term `factor * point` (or a bare `point`) of a summary point equation.
struct PointTerm<'e> {
    neg: bool,
    factor: Option<NodeId>,
    point: Pt<'e>,
}

/// A bare point: a generator, or a field the entry does not rebind.
fn pt(e: &Entry, n: NodeId) -> Option<Pt<'_>> {
    let l = e.single()?;
    match &l.nodes[n as usize] {
        Node::Generator(g) => Some(Pt::Gen(g)),
        Node::Field(v) if l.writes.iter().all(|w| w.0 != *v) => Some(Pt::Var(v)),
        _ => None,
    }
}

/// Flatten a sum of point terms of `e`; `None` outside that shape.
fn point_terms<'e>(e: &'e Entry, n: NodeId, neg: bool, out: &mut Vec<PointTerm<'e>>) -> Option<()> {
    match &e.single()?.nodes[n as usize] {
        Node::PointAdd(a, b) => {
            point_terms(e, *a, neg, out)?;
            point_terms(e, *b, neg, out)?;
        }
        Node::PointNeg(a) => point_terms(e, *a, !neg, out)?,
        Node::Msm(pairs) => {
            for &(k, p) in pairs {
                let point = pt(e, p)?;
                out.push(PointTerm {
                    neg,
                    factor: Some(k),
                    point,
                });
            }
        }
        _ => out.push(PointTerm {
            neg,
            factor: None,
            point: pt(e, n)?,
        }),
    }
    Some(())
}

/// `s1*B1 + .. + sn*Bn == R + c*Y`, read from one constraint of a `verify` entry.
struct SummarySigma<'e> {
    commitment: &'e str,
    challenge: NodeId,
    statement: &'e str,
    /// (response, generator) pairs.
    responses: Vec<(&'e str, &'e str)>,
}

fn summary_sigma(e: &Entry, n: NodeId) -> Option<SummarySigma<'_>> {
    let Node::Eq(left, right) = e.single()?.nodes[n as usize] else {
        return None;
    };
    let mut all = Vec::new();
    point_terms(e, left, false, &mut all)?;
    point_terms(e, right, true, &mut all)?;
    let is_gen = |p: Pt| matches!(p, Pt::Gen(_));
    let [r] = &all
        .iter()
        .filter(|t| t.factor.is_none())
        .collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let [y] = &(all.iter())
        .filter(|t| t.factor.is_some() && !is_gen(t.point))
        .collect::<Vec<_>>()[..]
    else {
        return None;
    };
    let mut responses = Vec::new();
    for t in all.iter().filter(|t| t.factor.is_some() && is_gen(t.point)) {
        let s = match &e.single()?.nodes[t.factor? as usize] {
            Node::Field(s) => s.as_str(),
            _ => return None,
        };
        if t.neg == r.neg {
            return None;
        }
        responses.push((s, t.point.name()));
    }
    let distinct = distinct(responses.iter().map(|p| p.0)).is_some()
        && distinct(responses.iter().map(|p| p.1)).is_some();
    let (Pt::Var(commitment), Pt::Var(statement)) = (r.point, y.point) else {
        return None;
    };
    (y.neg == r.neg && !responses.is_empty() && distinct).then(|| SummarySigma {
        commitment,
        challenge: y.factor.expect("filtered"),
        statement,
        responses,
    })
}

/// [`special_soundness`] over the entry summaries: the verifier's `verify` constraints are
/// the point equations, the owner's setup writes give the statement and its secrets, the
/// messages give who delivers what, and the verifier's entry order gives when the challenge
/// is fixed. The threat block is still read from `proto`.
pub(super) fn summary_special_soundness<F: Field>(
    proto: &Protocol,
    summary: &Summary,
    run: &RunData<'_, impl RngCore + CryptoRng, F>,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> Option<String> {
    let clean = proto
        .threat
        .as_ref()
        .is_none_or(|t| t.corrupt.is_empty() && t.leaks.is_empty());
    if verifier == owner
        || !clean
        || summary.gap.is_some()
        || summary.has_branches()
        || run.accepted.iter().any(|a| !a.contains(verifier))
    {
        return None;
    }
    let facts = Facts(summary);
    let once = |role: &str, n: &str| facts.definitions(role, n) == 1;
    // Delivered to the verifier exactly once, and only by the owner: the entry that receives it.
    let from_owner = |n: &str| {
        let into: Vec<_> = (summary.messages.iter())
            .filter(|m| !m.known && m.to == verifier && m.var == n)
            .collect();
        let [m] = into[..] else { return None };
        let receiver = (summary.entries.iter()).position(|e| {
            e.role == verifier
                && e.single().is_some_and(|l| {
                    (l.writes.iter())
                        .any(|(v, w)| v == n && l.nodes[*w as usize] == Node::Inbox(n.to_string()))
                })
        });
        (m.from == owner && once(verifier, n)).then_some(receiver?)
    };
    let mut verifies =
        (summary.entries.iter()).filter(|e| e.role == verifier && e.part == Part::Verify);
    let (Some(block), None) = (verifies.next(), verifies.next()) else {
        return None;
    };
    let block_leaf = block.single()?;
    let sigmas = (block_leaf.constraints.iter())
        .filter(|c| matches!(c.2, Check::Protocol(_)))
        .map(|&(n, want, _)| want.then(|| summary_sigma(block, n)).flatten())
        .collect::<Option<Vec<_>>>()?;
    let challenge = sigmas.first()?.challenge;
    let mut committed = 0;
    let mut bound = false;
    for s in &sigmas {
        committed = committed.max(from_owner(s.commitment)?);
        for (r, _) in &s.responses {
            from_owner(r)?;
        }
        // `Y = a1*B1 + .. + an*Bn` over the owner's secrets, on the same generators.
        let y = s.statement;
        let imported = (summary.messages.iter())
            .any(|m| m.known && m.from == owner && m.to == verifier && m.var == y);
        if s.challenge != challenge || !imported || !once(verifier, y) || !once(owner, y) {
            return None;
        }
        let [(setup, at)] = facts.writers(owner, y)[..] else {
            return None;
        };
        if setup.part != Part::Setup {
            return None;
        }
        let mut parts = Vec::new();
        point_terms(setup, at, false, &mut parts)?;
        let mut secrets = Vec::new();
        for t in &parts {
            let a = var_name(setup, t.factor?)?;
            let drawn = match facts.writers(owner, a)[..] {
                [(e, n)] => {
                    e.part == Part::Setup
                        && matches!(&e.single()?.nodes[n as usize], Node::Draw { var, bytes: None } if var == a)
                }
                _ => false,
            };
            if t.neg || !matches!(t.point, Pt::Gen(_)) || !once(owner, a) || !drawn {
                return None;
            }
            secrets.push(a);
        }
        let points = distinct(parts.iter().map(|t| t.point.name()))?;
        if points != distinct(s.responses.iter().map(|p| p.1))? {
            return None;
        }
        bound |= secrets.contains(&witness);
    }
    if !bound {
        return None;
    }
    // The challenge: the verifier's own, fixed only after every commitment.
    let hashed = |e: &Entry, n: NodeId| {
        let Node::Hash {
            scalar: true,
            items,
            ..
        } = &e.single()?.nodes[n as usize]
        else {
            return None;
        };
        let mut names = BTreeSet::new();
        for &(_, m) in items {
            if matches!(e.single()?.nodes[m as usize], Node::Const(_)) {
                continue;
            }
            // Delivered, imported or freshly drawn by the verifier: any other verifier
            // binding could alias a response.
            let v = var_name(e, m)?;
            let fresh = facts.writers(verifier, v).iter().all(|(w, k)| {
                w.part == Part::Setup
                    || matches!(
                        w.paths[0].nodes[*k as usize],
                        Node::Draw { bytes: None, .. }
                    )
            });
            if !once(verifier, v) || !fresh {
                return None;
            }
            names.insert(v);
        }
        let covers = sigmas.iter().all(|s| {
            names.contains(s.commitment) && s.responses.iter().all(|(r, _)| !names.contains(r))
        });
        covers.then_some("a `hash_scalar` over every commitment, computed by the verifier (forking lemma, random-oracle model)")
    };
    let how = match &block_leaf.nodes[challenge as usize] {
        Node::Field(c) if once(verifier, c) => {
            let [(e, at)] = facts.writers(verifier, c)[..] else {
                return None;
            };
            if !matches!(e.part, Part::Step(_)) || facts.index(e) < committed {
                return None;
            }
            match &e.single()?.nodes[at as usize] {
                Node::Draw { bytes: None, .. } => {
                    "the verifier's fresh `random(Scalar)`, drawn after every commitment arrived (reset lemma)"
                }
                _ => hashed(e, at)?,
            }
        }
        Node::Hash { .. } => hashed(block, challenge)?,
        _ => return None,
    };
    let statements: Vec<String> = sigmas
        .iter()
        .map(|s| {
            let sum: Vec<String> = (s.responses.iter())
                .map(|(r, b)| format!("{r}*{b}"))
                .collect();
            format!(
                "{} == {} + c*{}",
                sum.join(" + "),
                s.commitment,
                s.statement
            )
        })
        .collect();
    let generators = sigmas.iter().any(|s| s.responses.len() > 1);
    Some(format!(
        "special soundness: two accepting transcripts of {{{}}} with one commitment and distinct challenges determine {owner}.{witness}{}, and the challenge c is {how}",
        statements.join(", "),
        if generators {
            " unless the prover knows a discrete-log relation between the generators"
        } else {
            ""
        }
    ))
}
