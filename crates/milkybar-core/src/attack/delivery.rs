use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Mono, Poly, Sym, atom_closure};
use super::budget::WorkBudget;
use super::deriv::{DAtom, Deriv, DerivTerm, constant_deriv, render_deriv};
use super::goals::targets;
use super::know::is_inv_atom;
use super::linalg::Space;
use super::sim::{MarkerPlan, Opt, RunData, send_slots};
use super::source::RunSource;
use crate::ast::Protocol;
use crate::group::Field;
use crate::term::Value;

pub(super) type Candidate<F> = Vec<(usize, Deriv<F>)>;

pub(super) struct DeliveryFacts<F: Field> {
    pub(super) masked: bool,
    pub(super) candidates: Vec<Candidate<F>>,
}

impl<F: Field> Default for DeliveryFacts<F> {
    fn default() -> Self {
        Self {
            masked: false,
            candidates: Vec::new(),
        }
    }
}

pub(super) fn delivery_facts<R: RngCore + CryptoRng, F: Field, S: RunSource<F>>(
    proto: &Protocol,
    src: &S,
    rng: &mut R,
    sessions: usize,
    goals: &[(&str, &str, bool)],
    budget: &[WorkBudget],
) -> Vec<DeliveryFacts<F>> {
    let Some((owner, _, _)) = goals.first() else {
        return Vec::new();
    };
    let plan = MarkerPlan {
        session: 0,
        role: owner.to_string(),
        generic: true,
    };
    let config = vec![Opt::<F>::Honest; sessions * send_slots(proto).len()];
    let Ok(run) = src.run(rng, sessions, &config, None, Some(&plan)) else {
        return goals.iter().map(|_| DeliveryFacts::default()).collect();
    };
    let complete = completed(proto, &run, sessions);
    goals
        .iter()
        .zip(budget)
        .map(|((owner, var, prove), budget)| {
            let values: Vec<Sym<F>> = targets(&run, owner, var)
                .into_iter()
                .map(|(_, _, d)| d.sym)
                .collect();
            DeliveryFacts {
                masked: *prove && complete && masked(&run, &values),
                candidates: candidates(&run, &values, budget),
            }
        })
        .collect()
}

pub(super) fn completed<R: RngCore + CryptoRng, F: Field>(
    proto: &Protocol,
    run: &RunData<'_, R, F>,
    sessions: usize,
) -> bool {
    run.aborted.iter().all(BTreeSet::is_empty)
        && run.wires.len() == sessions * send_slots(proto).len()
        && run.wires.iter().all(|w| {
            !w.aborted_delivery
                && matches!(
                    w.sent.sym,
                    Sym::Scalar(_) | Sym::Point(_) | Sym::Bytes(_) | Sym::Cat(_)
                )
        })
}

fn atoms_of<F: Field>(p: &Poly<F>) -> BTreeSet<usize> {
    p.0.keys()
        .flat_map(|m| m.0.iter().map(|(a, _)| *a))
        .collect()
}

fn scalar_observations<R: RngCore + CryptoRng, F: Field>(run: &RunData<'_, R, F>) -> Vec<Poly<F>> {
    let longterm = run.longterm.iter().flat_map(|(role, env)| {
        env.iter()
            .filter(move |(n, _)| run.role_publics.get(role).is_some_and(|s| s.contains(*n)))
    });
    let session = run
        .envs
        .iter()
        .zip(&run.session_publics)
        .flat_map(|(senv, spub)| {
            senv.iter().flat_map(move |(role, env)| {
                env.iter()
                    .filter(move |(n, _)| spub.get(role).is_some_and(|s| s.contains(*n)))
            })
        });
    let mut out: Vec<Poly<F>> = Vec::new();
    for d in run
        .wires
        .iter()
        .map(|w| &w.sent)
        .chain(longterm.chain(session).map(|(_, d)| d))
    {
        if let Sym::Scalar(p) = &d.sym
            && !out.contains(p)
        {
            out.push(p.clone());
        }
    }
    out
}

fn masked<R: RngCore + CryptoRng, F: Field>(run: &RunData<'_, R, F>, values: &[Sym<F>]) -> bool {
    let atoms = &run.ctx.atoms;
    let honest = |a: usize| {
        let at = &atoms[a];
        at.deps.is_none()
            && !at.attacker
            && !run.ctx.markers.contains(&a)
            && matches!(at.val, Value::Scalar(_))
    };
    let allowed = |a: usize| {
        honest(a)
            || !is_inv_atom(&atoms[a])
            || atom_closure(atoms, vec![a])
                .into_iter()
                .all(|b| b == a || !honest(b))
    };
    let mut hidden = BTreeSet::new();
    for v in values {
        let Sym::Scalar(p) = v else { return false };
        let a = atoms_of(p);
        if a.is_empty() || !a.iter().all(|x| honest(*x)) {
            return false;
        }
        hidden.extend(a);
    }
    let obs = scalar_observations(run);
    let mut seen: BTreeMap<usize, usize> = BTreeMap::new();
    for a in obs.iter().flat_map(atoms_of) {
        *seen.entry(a).or_default() += 1;
    }
    let mask = |o: &Poly<F>, m: usize| {
        let alone = Mono(vec![(m, 1)]);
        !hidden.contains(&m)
            && seen[&m] == 1
            && o.0
                .keys()
                .filter(|mono| mono.0.iter().any(|(x, _)| *x == m))
                .eq([&alone])
    };
    obs.iter().all(|o| {
        let a = atoms_of(o);
        let draws: Vec<usize> = a.iter().copied().filter(|x| honest(*x)).collect();
        a.iter().all(|x| allowed(*x)) && (draws.is_empty() || draws.iter().any(|m| mask(o, *m)))
    })
}

fn candidates<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    values: &[Sym<F>],
    budget: &WorkBudget,
) -> Vec<Candidate<F>> {
    let ctx = &run.ctx;
    let generators: BTreeMap<usize, &String> =
        ctx.generators.iter().map(|(n, id)| (*id, n)).collect();
    let mut parts: BTreeMap<usize, (usize, &str, Option<&String>)> = BTreeMap::new();
    for w in &run.wires {
        if let Sym::Scalar(p) | Sym::Point(p) = &w.delivered.sym {
            for m in p.0.keys() {
                let gen_of = m.0.iter().find_map(|(a, _)| generators.get(a).copied());
                for (a, _) in &m.0 {
                    if ctx.markers.contains(a) {
                        parts.insert(*a, (w.slot_index, &w.var, gen_of));
                    }
                }
            }
        }
    }
    let mut out: Vec<Candidate<F>> = Vec::new();
    for v in values {
        let (Sym::Scalar(t) | Sym::Point(t)) = v else {
            continue;
        };
        let wanted = atoms_of(t);
        if wanted
            .iter()
            .any(|a| ctx.markers.contains(a) || ctx.marker_deps.contains(a))
        {
            continue;
        }
        let public =
            |a: &usize| wanted.contains(a) || generators.contains_key(a) || ctx.atoms[*a].attacker;
        for w in &run.wires {
            let (Sym::Scalar(o) | Sym::Point(o)) = &w.sent.sym else {
                continue;
            };
            let mut coefs: BTreeMap<Mono, Poly<F>> = BTreeMap::new();
            for (m, c) in &o.0 {
                let (mk, rest): (Vec<_>, Vec<_>) =
                    m.0.iter().partition(|(a, _)| ctx.markers.contains(a));
                coefs.entry(Mono(rest)).or_default().add_term(Mono(mk), *c);
            }
            let (nuisance, useful): (Vec<_>, Vec<_>) = coefs
                .into_iter()
                .partition(|(nu, _)| nu.0.iter().any(|(a, _)| !public(a)));
            let eqs: Vec<Poly<F>> = nuisance.into_iter().map(|(_, c)| c).collect();
            if eqs.is_empty()
                || !useful
                    .iter()
                    .any(|(nu, _)| nu.0.iter().any(|(a, _)| wanted.contains(a)))
                || eqs.iter().any(|e| {
                    e.0.keys()
                        .any(|m| m.0.len() > 1 || m.0.iter().any(|(_, e)| *e > 1))
                })
            {
                continue;
            }
            let slots: BTreeSet<usize> = eqs
                .iter()
                .flat_map(atoms_of)
                .filter_map(|a| parts.get(&a).map(|p| p.0))
                .collect();
            let unknowns: Vec<usize> = parts
                .iter()
                .filter(|(_, p)| slots.contains(&p.0))
                .map(|(a, _)| *a)
                .collect();
            for shift in [F::ZERO, F::ONE] {
                let Some(sol) = solve(&eqs, &unknowns, shift, budget) else {
                    continue;
                };
                let c = deliveries(&parts, &sol);
                if !out.iter().any(|x| same(x, &c)) {
                    out.push(c);
                }
            }
        }
    }
    out
}

fn solve<F: Field>(
    eqs: &[Poly<F>],
    unknowns: &[usize],
    shift: F,
    budget: &WorkBudget,
) -> Option<Vec<(usize, F)>> {
    let coef = |e: &Poly<F>, m: Mono| e.0.get(&m).copied().unwrap_or(F::ZERO);
    let rows: Vec<Poly<F>> = unknowns
        .iter()
        .map(|u| {
            let mut row = Poly::default();
            for (i, e) in eqs.iter().enumerate() {
                row.add_term(Mono(vec![(i, 1)]), coef(e, Mono(vec![(*u, 1)])));
            }
            row
        })
        .collect();
    let mut rhs = Poly::default();
    for (i, e) in eqs.iter().enumerate() {
        let sum: F = unknowns.iter().map(|u| coef(e, Mono(vec![(*u, 1)]))).sum();
        rhs.add_term(
            Mono(vec![(i, 1)]),
            -(coef(e, Mono(Vec::new())) + shift * sum),
        );
    }
    let (space, cut) = Space::build_bounded(&rows, true, budget.clone());
    if cut {
        return None;
    }
    let v = space.query(&rhs)?;
    Some(
        unknowns
            .iter()
            .zip(v)
            .map(|(u, v)| (*u, shift + v))
            .collect(),
    )
}

fn deliveries<F: Field>(
    parts: &BTreeMap<usize, (usize, &str, Option<&String>)>,
    sol: &[(usize, F)],
) -> Candidate<F> {
    let mut by_slot: BTreeMap<usize, (&str, Vec<DerivTerm<F>>)> = BTreeMap::new();
    for (u, value) in sol {
        let (slot, var, generator) = parts[u];
        let entry = by_slot.entry(slot).or_insert((var, Vec::new()));
        let atom = generator.map_or(DAtom::One, |g| DAtom::Generator(g.clone()));
        entry.1.push(DerivTerm { atom, coef: *value });
    }
    by_slot
        .into_iter()
        .map(|(slot, (var, terms))| {
            let point = terms.iter().any(|t| matches!(t.atom, DAtom::Generator(_)));
            if !point {
                return (slot, constant_deriv(var, false, terms[0].coef, ""));
            }
            let mut kept: Vec<DerivTerm<F>> = terms
                .iter()
                .filter(|t| t.coef != F::ZERO)
                .cloned()
                .collect();
            if kept.is_empty() {
                kept.push(terms[0].clone());
            }
            let text = render_deriv(var, &kept, &[], "");
            (
                slot,
                Deriv {
                    point,
                    terms: kept,
                    text,
                },
            )
        })
        .collect()
}

fn same<F: Field>(a: &Candidate<F>, b: &Candidate<F>) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|((s, x), (t, y))| s == t && x.text == y.text)
}
