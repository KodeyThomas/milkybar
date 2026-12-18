//! Secrecy and agreement checks on one run, and closure-completeness gaps.

use rand_core::{CryptoRng, RngCore};

use super::Verdict;
use super::algebra::{Dual, Mono, Poly, Sym};
use super::budget::WorkBudget;
use super::know::{Know, KnowledgeSpec, build_knowledge_with_budget, is_inv_atom};
use super::report::trace_of;
use super::sim::RunData;

fn max_matching(adj: &[Vec<usize>], sess: usize) -> usize {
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

/// Accepting verifier sessions and, for each, the peer sessions agreeing on `vars`.
fn agreement_graph<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    verifier: &str,
    peer: &str,
    vars: &[String],
) -> (Vec<usize>, Vec<Vec<usize>>) {
    let sess = run.envs.len();
    let accepting: Vec<usize> = (0..sess)
        .filter(|s| run.accepted[*s].contains(verifier))
        .collect();
    let matches = |v: usize, p: usize| {
        vars.iter().all(
            |n| match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            },
        )
    };
    let adj = accepting
        .iter()
        .map(|v| (0..sess).filter(|p| matches(*v, *p)).collect())
        .collect();
    (accepting, adj)
}

/// Whether accepting session `target` itself violates agreement: it has no matching peer, or
/// (injective) removing it leaves the maximum matching of matchable sessions unchanged.
pub(super) fn agreement_violated_target<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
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
    let (accepting, adj) = agreement_graph(run, verifier, peer, vars);
    let Some(pos) = accepting.iter().position(|v| *v == target) else {
        return false;
    };
    if !injective {
        return adj[pos].is_empty();
    }
    if adj[pos].is_empty() {
        return true;
    }
    // Unmatched sessions fail on their own; check injectivity among the matchable ones.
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
    max_matching(&remaining, sess) == full_max
}

pub(super) fn targets<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    owner: &str,
    var: &str,
) -> Vec<(String, Dual)> {
    let mut out: Vec<(String, Dual)> = Vec::new();
    if let Some(d) = run.longterm.get(owner).and_then(|e| e.get(var)) {
        out.push((format!("{owner}.{var}"), d.clone()));
    }
    for (s, senv) in run.envs.iter().enumerate() {
        if let Some(d) = senv.get(owner).and_then(|e| e.get(var))
            && !out.iter().any(|(_, t)| t.sym == d.sym)
        {
            out.push((format!("{owner}.{var} (session {s})"), d.clone()));
        }
    }
    out
}

/// Why the affine closure may be incomplete for `target`: degree >= 3 target, a non-affine
/// row, or a row equal to the target times another row (needs a quotient).
fn fragment_gap(know: &Know, target: &Poly) -> Option<String> {
    let t = know.reduce(target);
    let degree =
        t.0.keys()
            .map(|m| m.0.iter().map(|(_, e)| *e).sum::<u32>())
            .max()
            .unwrap_or(0);
    if degree >= 3 {
        return Some(format!(
            "the target is degree {degree} in attacker-unknown values, and the closure forms only one round of pairwise products"
        ));
    }
    for (name, row, _) in &know.scalars {
        let row = know.reduce(row);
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
        let p = know.reduce(row);
        for atom in &target_atoms {
            let Some(quotient) = divide_by_atom(&p, *atom) else {
                continue;
            };
            let quotient = know.reduce(&quotient);
            if quotient.0.is_empty() {
                continue;
            }
            if know.scalars.iter().any(|(_, other, _)| {
                let other = know.reduce(other);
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

/// Why an underived `inv` atom in the target or an observed row leaves the closure incomplete:
/// the span does not model relations such as `p * inv(p) = 1`.
fn inv_gap(know: &Know, target: &Sym) -> Option<String> {
    let unknown_inv = |p: &Poly| {
        know.reduce(p).0.keys().any(|m| {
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

/// `p / atom` when the atom divides every term with exponent one.
fn divide_by_atom(p: &Poly, atom: usize) -> Option<Poly> {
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

pub(super) fn check_secrecy<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    spec: &KnowledgeSpec<'_>,
    owner: &str,
    var: &str,
    budget: WorkBudget,
) -> (Option<Verdict>, bool, Option<String>) {
    if budget.exhausted() {
        return (None, true, None);
    }
    let mut know = build_knowledge_with_budget(run, spec, budget);
    let gap = targets(run, owner, var).iter().find_map(|(_, t)| {
        let affine = match &t.sym {
            Sym::Scalar(p) => fragment_gap(&know, p),
            _ => None,
        };
        affine.or_else(|| inv_gap(&know, &t.sym))
    });
    for (name, t) in targets(run, owner, var) {
        if know.derivable(&t.sym) {
            match know.explain(&t) {
                Some((how, true)) => {
                    return (
                        Some(Verdict::Attack {
                            summary: format!(
                                "adversary derives {name}: {how} (confirmed against concrete values)"
                            ),
                            trace: trace_of(run),
                            derivation: Vec::new(),
                        }),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
                Some((how, false)) => {
                    return (
                        Some(Verdict::Unknown(format!(
                            "{name} looked derivable ({how}) but failed the concrete check"
                        ))),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
                None => {
                    return (
                        Some(Verdict::Unknown(format!(
                            "{name} looked derivable but has no derivation to confirm"
                        ))),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
            }
        }
    }
    (None, know.is_truncated(), gap)
}

pub(super) fn check_agreement<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
) -> Option<Verdict> {
    let sess = run.envs.len();
    let (accepting, adj) = agreement_graph(run, verifier, peer, vars);
    let ok = if injective {
        max_matching(&adj, sess) == accepting.len()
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
    })
}
