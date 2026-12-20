//! Secrecy over every delivery the attacker can choose.
//!
//! The per-slot menu tries each wire honest, replayed, chosen, offset or as a
//! constant, one slot at a time, so a delivery chosen in relation to another
//! (`u = 2*v + 3` cancelling `k * (u - 2*v - 3)`) is never tried. Here every
//! delivered value is an unknown instead: a generic run (`MarkerPlan::generic`)
//! evaluates every session with each delivery a marker that stands concretely
//! for the honest value, so no role aborts, and symbolically for any value at
//! all. Everything a role sends is then a polynomial in the honest draws, the
//! hash and `inv` atoms and the markers.
//!
//! * [`DeliveryFacts::candidates`] are constant deliveries that zero, in one
//!   observed value, the coefficient of every term hiding the target, found by
//!   solving the linear system those coefficients form. The driver reports one
//!   only once a concrete run with it derives the target.
//! * [`DeliveryFacts::masked`] proves that no choice of deliveries reveals a
//!   scalar target, for the shape where every scalar the attacker observes
//!   carries a fresh draw of its own. The argument is at [`masked`].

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

/// Deliveries to try for one goal, as `(global slot, delivery)` lists.
pub(super) type Candidate<F> = Vec<(usize, Deriv<F>)>;

/// What the generic run says about one secrecy goal.
pub(super) struct DeliveryFacts<F: Field> {
    /// No choice of deliveries reveals the target (see [`masked`]).
    pub(super) masked: bool,
    pub(super) candidates: Vec<Candidate<F>>,
}

impl<F: Field> Default for DeliveryFacts<F> {
    fn default() -> Self {
        DeliveryFacts {
            masked: false,
            candidates: Vec::new(),
        }
    }
}

/// Analyse `goals` (owner, variable) over the generic run. `prove` asks for the
/// masking certificate, which the caller only requests when the attacker
/// learns nothing beyond the wire and public values (no corrupt role, leak or
/// forward compromise).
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

/// The generic run is every run's superset of observations only when no role
/// aborted in it and every wire carried a scalar, point or bytes value, each
/// delivered as a marker.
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

/// Every distinct scalar the attacker observes in the generic run: the values
/// sent on wires and the public bindings. Delivered values are markers, which
/// the attacker chose.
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

/// No choice of deliveries reveals a target whose every value is a
/// non-constant polynomial over honest draws alone, when every scalar the
/// attacker observes either holds no honest draw (outside hash arguments) or
/// is `a*m + r` for a draw `m` of its own: `a` a nonzero constant, `m` absent
/// from `r`, from every other observed scalar and from the target.
///
/// Why. Scalars are only learned from scalars: a point yields one only through
/// a hash, which is an independent value in the random-oracle model, and never
/// by a discrete logarithm. Let `L` be the field of every value except the
/// masks, with hash atoms as independent indeterminates. A delivery is the
/// attacker's function of what it saw before its slot, and an observed value
/// only depends on deliveries made before it is sent, so substituting the
/// deliveries leaves each masked observation `y_i = a_i*m_i + r_i` with `r_i`
/// in `L(y_1, .., y_{i-1})`. That substitution is triangular and invertible:
/// `m_i = (y_i - r_i) / a_i`, so `L(m) = L(y)` and the `y` are algebraically
/// independent over `L`. Every other observation lies in the field `F` of
/// constants, attacker and hash atoms and `inv` of such values, so all the
/// attacker's scalar knowledge lies in `F(y)`, whose intersection with `L` is
/// `F`. A target over honest draws without masks lies in `L` and not in `F`,
/// so it is never derivable, whatever the attacker delivers and in whatever
/// order. Aborts only remove observations, which keeps the shape, so the
/// generic run, where no role aborts, covers every run. Two sessions draw
/// distinct nonces; a nonce reused across them is one atom in two
/// observations and fails the shape.
fn masked<R: RngCore + CryptoRng, F: Field>(run: &RunData<'_, R, F>, values: &[Sym<F>]) -> bool {
    let atoms = &run.ctx.atoms;
    let honest = |a: usize| {
        let at = &atoms[a];
        at.deps.is_none()
            && !at.attacker
            && !run.ctx.markers.contains(&a)
            && matches!(at.val, Value::Scalar(_))
    };
    // An `inv` is a field function of its argument, not an independent atom,
    // so it may only stand over values free of honest draws.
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

/// Constant deliveries that leave one observed value a function of the target
/// and public values alone. For each value the attacker sees, collect the
/// coefficient (a polynomial in the markers) of every term holding an atom
/// that is neither in the target nor public; when each is affine in the
/// markers, the deliveries zeroing them all solve a linear system. Free
/// markers are tried at 0 and then at 1.
fn candidates<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    values: &[Sym<F>],
    budget: &WorkBudget,
) -> Vec<Candidate<F>> {
    let ctx = &run.ctx;
    let generators: BTreeMap<usize, &String> =
        ctx.generators.iter().map(|(n, id)| (*id, n)).collect();
    // Each marker's slot, wire variable and, for a point, generator.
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
            // `o = sum over non-marker monomials nu of coef_nu(markers) * nu`.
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

/// Solve `eqs = 0` for `unknowns = shift + v`, taking every free `v` as 0.
fn solve<F: Field>(
    eqs: &[Poly<F>],
    unknowns: &[usize],
    shift: F,
    budget: &WorkBudget,
) -> Option<Vec<(usize, F)>> {
    // One column per equation: unknown `j` is the row `sum_i a_ij * e_i`, and
    // the right-hand side is `-(b_i + shift * sum_j a_ij)`.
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

/// One delivery per slot: a scalar constant, or `c1*G1 + .. + cn*Gn`.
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
