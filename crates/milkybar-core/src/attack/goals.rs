use std::collections::HashSet;

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Dual, Mono, Poly, Sym};
use super::budget::WorkBudget;
use super::know::{Know, KnowledgeSpec, build_knowledge_with_budget, is_inv_atom};
use super::report::{attack_trace, trace_of};
use super::sim::RunData;
use super::theory::{Answer, GroupTheory, Recipe, Theory};
use super::{AttackClaim, Verdict};
use crate::group::Field;
use crate::term::Value;

/// An agreement goal: `verifier` accepts with `peer` on `vars`.
pub(super) struct Agreement<'a> {
    pub(super) verifier: &'a str,
    pub(super) peer: &'a str,
    pub(super) vars: &'a [String],
    pub(super) injective: bool,
}

pub(super) fn max_matching(adj: &[Vec<usize>], sess: usize) -> usize {
    fn aug(
        a: usize,
        adj: &[Vec<usize>],
        seen: &mut Vec<bool>,
        owner_of: &mut Vec<Option<usize>>,
    ) -> bool {
        for &p in &adj[a] {
            if seen[p] {
                continue;
            }
            seen[p] = true;
            if owner_of[p].is_none() || aug(owner_of[p].unwrap(), adj, seen, owner_of) {
                owner_of[p] = Some(a);
                return true;
            }
        }
        false
    }
    let mut owner_of: Vec<Option<usize>> = vec![None; sess];
    let mut matched = 0usize;
    for a in 0..adj.len() {
        if aug(a, adj, &mut vec![false; sess], &mut owner_of) {
            matched += 1;
        }
    }
    matched
}

/// Does accepting session `target` itself violate agreement? For non-injective
/// agreement it must have no matching peer session. For injective agreement it
/// must either have no match or be part of an injectivity conflict: the
/// maximum matching over all matchable accepting sessions is smaller than the
/// number of matchable accepting sessions, and removing `target` leaves that
/// maximum matching size unchanged (so `target` participates in the conflict).
pub(super) fn agreement_violated_target<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
    target: usize,
) -> bool {
    let sess = run.envs.len();
    if target >= sess || !run.accepted[target].contains(verifier) {
        return false;
    }
    let accepting: Vec<usize> = (0..sess)
        .filter(|s| run.accepted[*s].contains(verifier))
        .collect();
    let matches = |v: usize, p: usize| -> bool {
        vars.iter().all(
            |n| match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            },
        )
    };
    let adj: Vec<Vec<usize>> = accepting
        .iter()
        .map(|v| (0..sess).filter(|p| matches(*v, *p)).collect())
        .collect();
    let Some(pos) = accepting.iter().position(|v| *v == target) else {
        return false;
    };
    if !injective {
        return adj[pos].is_empty();
    }
    if adj[pos].is_empty() {
        return true;
    }
    // Sessions with no matching peer are violated on their own; do not let
    // them taint a repaired target session. Check injectivity among the
    // matchable accepting sessions only.
    let matchable: Vec<usize> = (0..adj.len()).filter(|i| !adj[*i].is_empty()).collect();
    let Some(mpos) = matchable.iter().position(|i| *i == pos) else {
        return false;
    };
    let sub: Vec<Vec<usize>> = matchable.iter().map(|i| adj[*i].clone()).collect();
    let full_max = max_matching(&sub, sess);
    if full_max == sub.len() {
        return false;
    }
    let remaining: Vec<Vec<usize>> = sub
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != mpos)
        .map(|(_, a)| a.clone())
        .collect();
    // Target is part of the injectivity conflict exactly when removing it
    // does not reduce the maximum matching size.
    max_matching(&remaining, sess) == full_max
}

/// Each distinct value `owner.var` takes, named, with its session (`None` for
/// the role-level binding).
pub(super) fn targets<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    owner: &str,
    var: &str,
) -> Vec<(String, Option<usize>, Dual<F>)> {
    let mut out: Vec<(String, Option<usize>, Dual<F>)> = Vec::new();
    if let Some(d) = run.longterm.get(owner).and_then(|e| e.get(var)) {
        out.push((format!("{owner}.{var}"), None, d.clone()));
    }
    for (s, senv) in run.envs.iter().enumerate() {
        if let Some(d) = senv.get(owner).and_then(|e| e.get(var))
            && !out.iter().any(|(_, _, t)| t.sym == d.sym)
        {
            out.push((format!("{owner}.{var} (session {s})"), Some(s), d.clone()));
        }
    }
    out
}

/// Ask whether the affine closure can be trusted for this target. `HOLDS` is a
/// claim that the attacker's span is complete, and the span is only complete for
/// affine rows (`design/false-holds-root-causes.md` §3.1). Two shapes fall outside
/// it, and both are reported rather than guessed at:
///
/// * the target is a product of three or more unknown factors, which one round of
///   pairwise products cannot reach (`prod3_leak`);
/// * a row is a product of the target and another row, so the attacker would
///   recover the target by dividing two observed rows (`ratio_composite_divisor`).
///
/// A point target is held to the same rules, with its base point not counted as a factor:
/// the point closure multiplies an observed point by one observed scalar row at a time, so
/// `A*B*P` is outside it. Only the first generator gets every scalar row, products included,
/// so an unknown scalar on any other base point (a second generator, say) is outside it too.
fn fragment_gap<F: Field>(know: &Know<F>, target: &Poly<F>, gen0: Option<usize>) -> Option<String> {
    let t = reduced(know, target);
    let is_point = |a: usize| matches!(know.atoms[a].val, Value::Point(_));
    if t.0.keys().any(|m| {
        m.0.iter().any(|(a, _)| is_point(*a) && Some(*a) != gen0)
            && m.0.iter().any(|(a, _)| !is_point(*a))
    }) {
        return Some(
            "the target puts an attacker-unknown scalar on a base point other than the first generator, and the closure multiplies every scalar row only into the first generator".into(),
        );
    }
    let degree =
        t.0.keys()
            .map(|m| {
                m.0.iter()
                    .filter(|(a, _)| !is_point(*a))
                    .map(|(_, e)| *e)
                    .sum::<u32>()
            })
            .max()
            .unwrap_or(0);
    if degree >= 3 {
        return Some(format!(
            "the target is degree {degree} in attacker-unknown values, and the closure forms only one round of pairwise products"
        ));
    }
    // §3.1's row condition: every observed scalar row must reduce to degree <= 1.
    // A product row that is not the target-times-a-row shape still leaves the span
    // unable to reach products the attacker can actually form.
    for (name, row, _) in &know.scalars {
        let row = reduced(know, row);
        let row_degree = row
            .0
            .keys()
            .map(|m| m.0.iter().map(|(_, e)| *e).sum::<u32>())
            .max()
            .unwrap_or(0);
        if row_degree > 1 {
            return Some(format!(
                "the observed scalar row `{name}` is degree {row_degree} in attacker-unknown values, and the span is complete only for affine rows"
            ));
        }
    }
    let target_atoms: Vec<usize> =
        t.0.keys()
            .flat_map(|m| m.0.iter().map(|(a, _)| *a))
            .collect();
    if target_atoms.is_empty() {
        return None;
    }
    for (_, row, _) in &know.scalars {
        let p = reduced(know, row);
        for atom in &target_atoms {
            let Some(quotient) = divide_by_atom(&p, *atom) else {
                continue;
            };
            let quotient = reduced(know, &quotient);
            if quotient.0.is_empty() {
                continue;
            }
            if know.scalars.iter().any(|(_, other, _)| {
                let other = reduced(know, other);
                !other.0.is_empty() && other == quotient
            }) {
                return Some(
                    "a row is this target times another observed row, so recovering it needs a quotient of two observed rows, which the closure never forms"
                        .into(),
                );
            }
        }
    }
    None
}

/// The group theory's completeness test for one target: the affine-closure
/// conditions of [`fragment_gap`] and the `inv` conditions of [`inv_gap`], applied
/// to the target and to every input of an underived hash in it ([`inputs`]).
/// `None` means a failed derivation is evidence for this target.
/// [`super::theory::GroupTheory::complete_for_target`] is the caller.
pub(super) fn affine_gap<F: Field>(know: &Know<F>, target: &Sym<F>) -> Option<String> {
    inputs(know, target).iter().find_map(|sym| {
        let affine = match sym {
            Sym::Scalar(p) | Sym::Point(p) => fragment_gap(know, p, know.gen0),
            _ => None,
        };
        affine.or_else(|| inv_gap(know, sym))
    })
}

/// The group theory's normal form, as `fragment_gap` and `inv_gap` need it.
fn reduced<F: Field>(know: &Know<F>, p: &Poly<F>) -> Poly<F> {
    GroupTheory.normalise(know, p)
}

/// Ask whether an `inv` atom leaves the closure possibly incomplete for this
/// target. The closure treats `inv(p)` as an opaque value and, once that value is
/// derivable, inverts it to learn `p`. Every other algebraic relation between
/// `inv(p)` and `p` (`p * inv(p) = 1`, or `inv(p) + r` next to `p + r`, which
/// gives a quadratic in `p`) is invisible to the span. So when an `inv` atom
/// whose value the attacker has not derived still occurs in an observed scalar
/// or point row, or in the target itself, the span is not shown complete and a
/// failed derivation is not evidence of secrecy. An `inv` atom the attacker has
/// derived is folded into the coefficients by `reduce` and does not count, and a
/// protocol without `inv` never reaches this gate.
fn inv_gap<F: Field>(know: &Know<F>, target: &Sym<F>) -> Option<String> {
    let unknown_inv = |p: &Poly<F>| {
        reduced(know, p).0.keys().any(|m| {
            m.0.iter()
                .any(|(a, _)| is_inv_atom(&know.atoms[*a]) && !know.known.contains(a))
        })
    };
    if let Sym::Scalar(t) | Sym::Point(t) = target
        && unknown_inv(t)
    {
        return Some(
            "the target contains an inv(..) of values the attacker does not know, and the closure does not model identities such as p * inv(p) = 1".into(),
        );
    }
    let rows = know
        .scalars
        .iter()
        .map(|(n, p, _)| (n, p))
        .chain(know.points.iter().map(|(n, p, _)| (n, p)));
    for (name, row) in rows {
        if unknown_inv(row) {
            return Some(format!(
                "the observed row `{name}` contains an inv(..) of values the attacker does not know; the closure inverts a derivable inv value but does not model other algebraic relations between inv(p) and p"
            ));
        }
    }
    None
}

/// `p / atom` when the atom divides every term with exponent one, which is what a
/// product row such as `r2 = a*(b + c)` looks like after expansion.
fn divide_by_atom<F: Field>(p: &Poly<F>, atom: usize) -> Option<Poly<F>> {
    let mut out = Poly::default();
    for (m, c) in &p.0 {
        let mut rest = Mono(Vec::new());
        let mut seen = false;
        for (a, e) in &m.0 {
            if *a == atom {
                if *e != 1 {
                    return None;
                }
                seen = true;
            } else {
                rest = rest.mul(&Mono(vec![(*a, *e)]));
            }
        }
        if !seen {
            return None;
        }
        out.add_term(rest, *c);
    }
    (!out.0.is_empty()).then_some(out)
}

/// The target and, through every hash the attacker has not derived, the inputs that
/// hash is over: the attacker learns the hash exactly when it derives all of them, so
/// each one must be inside the closure's fragment for a failed derivation to count.
fn inputs<F: Field>(know: &Know<F>, target: &Sym<F>) -> Vec<Sym<F>> {
    let (mut out, mut seen, mut i) = (vec![target.clone()], HashSet::new(), 0);
    while let Some(sym) = out.get(i) {
        let atoms: Vec<usize> = match sym {
            Sym::Scalar(p) | Sym::Point(p) => {
                p.0.keys()
                    .flat_map(|m| m.0.iter().map(|(a, _)| *a))
                    .collect()
            }
            Sym::Bytes(a) => vec![*a],
            Sym::Cat(p) => super::bytes::atoms_of(p).collect(),
            Sym::Bool | Sym::Str(_) | Sym::Counter(_) => Vec::new(),
        };
        for a in atoms {
            if !know.known.contains(&a) && seen.insert(a) {
                out.extend(know.atoms[a].deps.iter().flatten().cloned());
            }
        }
        i += 1;
    }
    out
}

pub(super) fn check_secrecy<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    spec: &KnowledgeSpec<'_>,
    owner: &str,
    var: &str,
    budget: WorkBudget,
) -> (Option<Verdict>, bool, Option<String>) {
    if budget.exhausted() {
        return (None, true, None);
    }
    let mut know = build_knowledge_with_budget(run, spec, budget.clone());
    let theory = GroupTheory;
    let gap = targets(run, owner, var)
        .iter()
        .find_map(|(_, _, t)| theory.complete_for_target(&know, &t.sym));
    for (name, session, t) in targets(run, owner, var) {
        let verdict = match theory.deduce(&mut know, &t) {
            // Not in the attacker's span. Whether that is evidence is the
            // caller's decision, taken from `gap` and the truncation flag.
            Answer::No(_) => continue,
            Answer::Yes(Recipe {
                how,
                confirmed: true,
            }) => Verdict::Attack {
                summary: format!(
                    "adversary derives {name}: {how} (confirmed against concrete values)"
                ),
                trace: trace_of(run),
                derivation: Vec::new(),
                attack_trace: attack_trace(
                    run,
                    AttackClaim::SecrecyDerived {
                        owner: owner.to_string(),
                        var: var.to_string(),
                        session,
                        value: t.val.clone(),
                    },
                ),
            },
            Answer::Yes(Recipe {
                how,
                confirmed: false,
            }) => Verdict::Unknown(format!(
                "{name} looked derivable ({how}) but failed the concrete check"
            )),
            Answer::Unknown(_) => Verdict::Unknown(format!(
                "{name} looked derivable but has no derivation to confirm"
            )),
        };
        return (Some(verdict), know.is_truncated(), gap.clone());
    }
    let gap = gap.or_else(|| super::symmetric::run_gap(run, spec, budget));
    (None, know.is_truncated(), gap)
}

pub(super) fn check_agreement<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
) -> Option<Verdict> {
    let sess = run.envs.len();
    let accepting: Vec<usize> = (0..sess)
        .filter(|s| run.accepted[*s].contains(verifier))
        .collect();
    let matches = |v: usize, p: usize| -> bool {
        vars.iter().all(
            |n| match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            },
        )
    };
    let adj: Vec<Vec<usize>> = accepting
        .iter()
        .map(|v| (0..sess).filter(|p| matches(*v, *p)).collect())
        .collect();
    let ok = if injective {
        let mut owner_of: Vec<Option<usize>> = vec![None; sess];
        fn aug(
            a: usize,
            adj: &[Vec<usize>],
            seen: &mut Vec<bool>,
            owner_of: &mut Vec<Option<usize>>,
        ) -> bool {
            for &p in &adj[a] {
                if seen[p] {
                    continue;
                }
                seen[p] = true;
                if owner_of[p].is_none() || aug(owner_of[p].unwrap(), adj, seen, owner_of) {
                    owner_of[p] = Some(a);
                    return true;
                }
            }
            false
        }
        (0..accepting.len()).all(|a| aug(a, &adj, &mut vec![false; sess], &mut owner_of))
    } else {
        adj.iter().all(|a| !a.is_empty())
    };
    if ok {
        return None;
    }
    let bad = (0..accepting.len())
        .find(|a| adj[*a].is_empty())
        .unwrap_or(0);
    let vs = accepting[bad];
    let detail: Vec<String> = vars
        .iter()
        .map(|n| {
            let d = run.envs[vs][verifier]
                .get(n)
                .map(|d| d.val.display())
                .unwrap_or_default();
            format!("{n} = {d}")
        })
        .collect();
    let values = vars
        .iter()
        .filter_map(|n| Some((n.clone(), run.envs[vs][verifier].get(n)?.val.clone())))
        .collect();
    Some(Verdict::Attack {
        summary: format!(
            "{verifier} (session {vs}) accepted with {{{}}} but {}{peer} session ran with those values",
            detail.join(", "),
            if injective && !adj[bad].is_empty() {
                "no distinct "
            } else {
                "no "
            }
        ),
        trace: trace_of(run),
        derivation: Vec::new(),
        attack_trace: attack_trace(
            run,
            AttackClaim::AgreementViolated {
                verifier: verifier.to_string(),
                peer: peer.to_string(),
                session: vs,
                injective,
                values,
            },
        ),
    })
}
