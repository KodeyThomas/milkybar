use std::collections::{BTreeMap, BTreeSet, HashMap};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{
    Env, Mono, Poly, Sym, atom_closure, marker_linear_poly, poly_has, poly_mul_bounded,
    split_generators, strip_gen0, subst_poly,
};
use super::budget::{
    MAX_DERIV_BASIS, MAX_DERIV_ELIM_OPS, MAX_DERIV_REPLAYS, MAX_DERIV_ROWS, MAX_DERIV_VARS,
    MAX_DERIV_WIRES, MAX_PRODUCT_TERMS, WorkBudget,
};
use super::deriv::{DAtom, Deriv, DerivTerm, ItemPath, ratio_coef, render_deriv};
use super::freehash::{FreeHashCase, free_hash_cases};
use super::goals::agreement_violated_target;
use super::know::{KnowledgeSpec, build_knowledge_until, build_knowledge_with_budget, is_inv_atom};
use super::linalg::Echelon;
use super::sim::{MarkerPlan, Opt, SolveTrace, derived_terms_allowed, send_slots};
use super::source::RunSource;
use super::theory::{GroupTheory, Theory};
use crate::ast::{BindingKind, LocalStmt, Protocol, StepItem};
use crate::group::Field;

/// One value the attacker could quote by name in a derivation.
#[derive(Clone)]
struct SolverItem<F: Field> {
    path: ItemPath,
    name: String,
    is_point: bool,
    poly: Poly<F>,
    /// Slot index at which the attacker learns this value.
    avail: usize,
    /// Slots whose delivery cannot use this value: it is computed from them.
    blocked: Vec<usize>,
}

/// One element of a span the attacker can use as a basis vector.
struct Bench<F: Field> {
    atom: DAtom<F>,
    poly: Poly<F>,
}

/// How far the best-effort derivation attack finder got for one goal.
#[derive(Clone, Debug)]
pub(super) enum DerivState {
    NotRun,
    /// The syntactic whitelist refused the protocol, with the reason. The
    /// search did not run; this is an applicability note, never a HOLDS claim.
    NotApplicable(String),
    Found,
    /// The search ran over its candidate span and found no confirmed attack.
    /// Not evidence that none exists. `free_hashes` counts the hashes of
    /// delivered values it split by collision (`hash.free/1`).
    Tried {
        free_hashes: usize,
    },
    /// A search budget stopped the best-effort solver early; recorded as a
    /// note, leaving the menu verdict unchanged.
    BudgetCut(String),
    /// The solver stopped for a non-budget reason (for example a message that
    /// would need bilinear scaling); recorded as a note only.
    Stopped(String),
}

impl DerivState {
    /// Whether the derivation search covered the goal's whole delivery space:
    /// it either confirmed an attack or ran out its candidate span. Every other
    /// state means some deliveries were never examined, so the menu's miss is
    /// not evidence on its own and an independent argument has to carry the
    /// verdict.
    pub(super) fn covered(&self) -> bool {
        matches!(self, DerivState::Found | DerivState::Tried { .. })
    }
}

/// What the best-effort derivation search found for one goal.
#[derive(Clone, Debug)]
pub(super) enum DerivOutcome<F: Field> {
    /// A concretely replayed and confirmed attack on the target session.
    Found(Vec<(usize, Opt<F>)>, Vec<String>),
    /// The candidate space was tried and nothing was confirmed. This is never
    /// treated as proof that no attack exists. `free_hashes` counts the hashes
    /// of delivered values split by collision, every case solved.
    NoAttack { free_hashes: usize },
    /// A budget cut the attacker's span, the system, or the replay list.
    BudgetCut(String),
    /// The search could not model something; note only, never a HOLDS claim.
    Stopped(String),
}

fn set_non_budget(slot: &mut Option<(String, bool)>, why: &str) {
    if slot.is_none() {
        *slot = Some((why.to_string(), false));
    }
}

fn set_budget(slot: &mut Option<(String, bool)>, why: &str) {
    if !matches!(slot, Some((_, true))) {
        *slot = Some((why.to_string(), true));
    }
}

fn no_attack_outcome<F: Field>(restricted: Option<(String, bool)>) -> DerivOutcome<F> {
    match restricted {
        Some((why, true)) => DerivOutcome::BudgetCut(why),
        Some((why, false)) => DerivOutcome::Stopped(why),
        None => DerivOutcome::NoAttack { free_hashes: 0 },
    }
}

/// Field coefficients come out of elimination arbitrarily; rescale a solution so
/// that the derivation reads in small integers where it can.
pub(super) fn prettify<F: Field>(sol: &[F]) -> Vec<F> {
    let Some(first) = sol.iter().find(|x| **x != F::ZERO) else {
        return sol.to_vec();
    };
    let mut best = sol.to_vec();
    let mut best_score = solution_score(&best);
    for k in [1u64, 2, 3, 4, 6, 8] {
        let lambda = F::from(k) * first.invert();
        let scaled: Vec<F> = sol.iter().map(|x| *x * lambda).collect();
        let score = solution_score(&scaled);
        if score > best_score {
            best = scaled;
            best_score = score;
        }
    }
    best
}

pub(super) fn solution_score<F: Field>(sol: &[F]) -> usize {
    let mut score = 0usize;
    for x in sol {
        if *x == F::ZERO {
            continue;
        }
        if let Some((p, q)) = ratio_coef(x) {
            let mag = p.unsigned_abs().max(q as u128).max(1);
            let bits = 128usize.saturating_sub(mag.leading_zeros() as usize);
            score = score.saturating_add(1000usize.saturating_sub(bits.min(1000)));
        }
    }
    score
}

/// The span available to one delivered value, subject to the product and size
/// budgets. Returns the basis, whether some known item was skipped because it
/// depends on a delivered value, whether a budget cut the span, and whether it
/// exceeded the size the solver can carry.
fn build_basis<F: Field>(
    items: &[SolverItem<F>],
    limit: usize,
    point: bool,
    base_poly: Option<Poly<F>>,
    free_atoms: &BTreeSet<usize>,
    budget: &WorkBudget,
    _gen0: Option<usize>,
) -> (Vec<Bench<F>>, bool, bool, bool) {
    // The search runs in the stripped ring where the anchor generator is `1`.
    let gen0_poly = Poly::constant(F::ONE);
    let mut total_items = 0usize;
    let mut usable: Vec<usize> = Vec::new();
    for (i, it) in items.iter().enumerate() {
        if it.avail <= limit && !it.blocked.contains(&limit) {
            total_items = total_items.saturating_add(1);
            if !poly_has(&it.poly, free_atoms) {
                usable.push(i);
            }
        }
    }
    if !budget.charge(usable.len()) {
        return (Vec::new(), usable.len() != total_items, true, false);
    }
    let dependency_cut = usable.len() != total_items;
    let scalars: Vec<usize> = usable
        .iter()
        .copied()
        .filter(|i| !items[*i].is_point)
        .collect();
    let points: Vec<usize> = usable
        .iter()
        .copied()
        .filter(|i| items[*i].is_point)
        .collect();
    let pair_count = scalars
        .len()
        .saturating_mul(scalars.len().saturating_add(1))
        / 2;

    let mut b: Vec<Bench<F>> = Vec::new();
    let mut product_cost = 0usize;

    if scalars.len() > MAX_DERIV_BASIS
        || points.len() > MAX_DERIV_BASIS
        || pair_count > MAX_DERIV_BASIS
    {
        return (b, dependency_cut, true, true);
    }

    if point {
        if 1usize
            .saturating_add(points.len())
            .saturating_add(scalars.len().saturating_mul(points.len()))
            .saturating_add(scalars.len())
            .saturating_add(pair_count.saturating_mul(points.len().saturating_add(1)))
            > MAX_DERIV_BASIS
        {
            return (b, dependency_cut, true, true);
        }
        b.push(Bench {
            atom: DAtom::Gen,
            poly: gen0_poly,
        });
        for &p in &points {
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(items[p].poly.0.len().max(1)) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Item(items[p].path.clone()),
                poly: items[p].poly.clone(),
            });
        }
        for &s in &scalars {
            for &p in &points {
                let cost = items[s]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[p].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(poly) = poly_mul_bounded(&items[s].poly, &items[p].poly) else {
                    return (b, dependency_cut, true, true);
                };
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(poly.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Item(items[s].path.clone())),
                        Box::new(DAtom::Item(items[p].path.clone())),
                    ),
                    poly,
                });
            }
            let cost = items[s].poly.0.len().max(1);
            product_cost = product_cost.saturating_add(cost);
            if product_cost > MAX_PRODUCT_TERMS {
                return (b, dependency_cut, true, false);
            }
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(cost) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Mul(
                    Box::new(DAtom::Item(items[s].path.clone())),
                    Box::new(DAtom::Gen),
                ),
                poly: items[s].poly.clone(),
            });
        }
        for x in 0..scalars.len() {
            for y in x..scalars.len() {
                let (ix, iy) = (scalars[x], scalars[y]);
                let cost = items[ix]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[iy].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(prod) = poly_mul_bounded(&items[ix].poly, &items[iy].poly) else {
                    return (b, dependency_cut, true, true);
                };
                for &p in &points {
                    let triple_cost = prod
                        .0
                        .len()
                        .max(1)
                        .saturating_mul(items[p].poly.0.len().max(1));
                    if !budget.charge(triple_cost) {
                        return (b, dependency_cut, true, false);
                    }
                    let Some(poly) = poly_mul_bounded(&prod, &items[p].poly) else {
                        return (b, dependency_cut, true, true);
                    };
                    if b.len() >= MAX_DERIV_BASIS {
                        return (b, dependency_cut, true, true);
                    }
                    if !budget.charge(poly.0.len().max(1)) {
                        return (b, dependency_cut, true, false);
                    }
                    b.push(Bench {
                        atom: DAtom::Mul(
                            Box::new(DAtom::Mul(
                                Box::new(DAtom::Item(items[ix].path.clone())),
                                Box::new(DAtom::Item(items[iy].path.clone())),
                            )),
                            Box::new(DAtom::Item(items[p].path.clone())),
                        ),
                        poly,
                    });
                }
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(prod.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Mul(
                            Box::new(DAtom::Item(items[ix].path.clone())),
                            Box::new(DAtom::Item(items[iy].path.clone())),
                        )),
                        Box::new(DAtom::Gen),
                    ),
                    poly: prod,
                });
            }
        }
    } else {
        if 1usize
            .saturating_add(scalars.len())
            .saturating_add(pair_count)
            > MAX_DERIV_BASIS
        {
            return (b, dependency_cut, true, true);
        }
        b.push(Bench {
            atom: DAtom::One,
            poly: Poly::constant(F::ONE),
        });
        for &s in &scalars {
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(items[s].poly.0.len().max(1)) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Item(items[s].path.clone()),
                poly: items[s].poly.clone(),
            });
        }
        for x in 0..scalars.len() {
            for y in x..scalars.len() {
                let (ix, iy) = (scalars[x], scalars[y]);
                let cost = items[ix]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[iy].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(poly) = poly_mul_bounded(&items[ix].poly, &items[iy].poly) else {
                    return (b, dependency_cut, true, true);
                };
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(poly.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Item(items[ix].path.clone())),
                        Box::new(DAtom::Item(items[iy].path.clone())),
                    ),
                    poly,
                });
            }
        }
    }
    if let Some(h) = base_poly {
        if b.len() >= MAX_DERIV_BASIS {
            return (b, dependency_cut, true, true);
        }
        if !budget.charge(h.0.len().max(1)) {
            return (b, dependency_cut, true, false);
        }
        b.push(Bench {
            atom: DAtom::Base,
            poly: h,
        });
    }
    (b, dependency_cut, product_cost > MAX_PRODUCT_TERMS, false)
}

/// Solve the verifier's acceptance condition for one session.
///
/// Each delivered value is written as the honest message plus a perturbation
/// drawn from the span of what the attacker has seen. Later messages are
/// substituted in delivery order so that a message computed from an earlier
/// delivered value stays a value of the perturbations, not of the unknowns.
#[allow(clippy::too_many_arguments)]
pub(super) fn derive_for_session<R: RngCore + CryptoRng, F: Field, S: RunSource<F>>(
    proto: &Protocol,
    src: &S,
    rng: &mut R,
    sessions: usize,
    spec: &KnowledgeSpec<'_>,
    verifier: &str,
    peer: &str,
    on: &[String],
    injective: bool,
    target: usize,
    budget: WorkBudget,
) -> DerivOutcome<F> {
    if budget.exhausted() {
        return DerivOutcome::BudgetCut("the goal's work budget was exhausted".into());
    }
    let plan = MarkerPlan {
        session: target,
        role: verifier.to_string(),
        generic: false,
    };
    let honest_config: Vec<Opt<F>> = (0..sessions * send_slots(proto).len())
        .map(|_| Opt::Honest)
        .collect();
    let probe = match src.run(rng, sessions, &honest_config, None, Some(&plan)) {
        Ok(r) => r,
        Err(_) => return DerivOutcome::Stopped("the session could not be replayed".into()),
    };
    let probe_gen0 = probe.ctx.gen0;
    let Some(trace) = probe.solve.as_ref() else {
        return DerivOutcome::Stopped("the acceptance condition could not be read".into());
    };
    // The derivation search treats a point as the scalar naming it relative to
    // the anchor generator. Every point polynomial here carries that generator
    // exactly once, so strip it and solve the scalar problem unchanged; a value
    // that mixes generators or is the identity is outside the search.
    //
    // With several generators the search runs only where the anchor is never
    // needed: every delivery to the verifier is a scalar, so no point item
    // enters a span, and no hash or `inv` is computed, since the closure that
    // places computable hashes multiplies scalars into the first generator
    // only. Each point assert then splits into one scalar assert per
    // generator (`split_generators`).
    let mut stripped_asserts: Vec<Poly<F>> = Vec::with_capacity(trace.asserts.len());
    if derived_terms_allowed(proto) {
        for p in &trace.asserts {
            match strip_gen0(p, probe_gen0) {
                Some(q) => stripped_asserts.push(q),
                None => {
                    return DerivOutcome::Stopped(
                        "an assert compares values over different generators".into(),
                    );
                }
            }
        }
    } else {
        let gens: Vec<usize> = probe.ctx.generators.values().copied().collect();
        let why = if trace.slots.iter().any(|s| s.is_point) {
            Some("a point is delivered to the verifier")
        } else if probe.ctx.atoms.iter().any(|a| a.key.is_some()) {
            Some("a hash or `inv` is computed")
        } else if trace
            .slots
            .iter()
            .any(|s| poly_has(&s.sent, &gens.iter().copied().collect()))
        {
            Some("a delivered scalar holds a generator")
        } else {
            None
        };
        if let Some(why) = why {
            return DerivOutcome::Stopped(format!(
                "{why}, and with several generators the search covers only scalar deliveries without hashes"
            ));
        }
        for p in &trace.asserts {
            match split_generators(p, &gens) {
                Some(parts) => stripped_asserts.extend(parts),
                None => {
                    return DerivOutcome::Stopped(
                        "an assert term holds two generators or a generator outside a point equation".into(),
                    );
                }
            }
        }
    }
    let mut stripped_sent: Vec<Poly<F>> = Vec::with_capacity(trace.slots.len());
    for slot in &trace.slots {
        match strip_gen0(&slot.sent, probe_gen0) {
            Some(q) => stripped_sent.push(q),
            None => {
                return DerivOutcome::Stopped(
                    "a delivered point is not over a single generator".into(),
                );
            }
        }
        if probe.wires.len() > MAX_DERIV_WIRES || stripped_asserts.len() > MAX_DERIV_WIRES {
            return DerivOutcome::BudgetCut(
                "the session has more wires or asserts than the search budget".into(),
            );
        }
        if !trace.algebraic {
            return DerivOutcome::Stopped(
                "an assert in `verify { .. }` is not an equality of scalars or points".into(),
            );
        }
        if stripped_asserts.is_empty() {
            return DerivOutcome::Stopped("the verifier has no `verify` assert to solve".into());
        }
        if trace.slots.is_empty() {
            return DerivOutcome::Stopped("the verifier has no message to rewrite".into());
        }
        if trace.step_asserts {
            return DerivOutcome::Stopped(
                "a role asserts inside a step, so acceptance is not only `verify { .. }`".into(),
            );
        }
    }

    // Values the attacker has from the threat model and from the wire.
    // (reason, is_budget_cut)
    let mut restricted: Option<(String, bool)> = None;
    let mut items: Vec<SolverItem<F>> = Vec::new();
    for w in &probe.wires {
        let (poly, is_point) = match &w.sent.sym {
            Sym::Scalar(p) => (p.clone(), false),
            Sym::Point(p) => match strip_gen0(p, probe_gen0) {
                Some(q) => (q, true),
                None => continue,
            },
            _ => continue,
        };
        items.push(SolverItem {
            path: ItemPath::Wire { slot: w.slot_index },
            name: format!(
                "{}{}",
                w.var,
                if w.session == target {
                    String::new()
                } else {
                    format!("#{}", w.session)
                }
            ),
            is_point,
            poly,
            avail: w.slot_index,
            blocked: Vec::new(),
        });
    }
    for (role, env) in &probe.longterm {
        for (n, d) in env {
            let corrupt = spec.corrupt.contains(role);
            let leaked = spec.leaks.iter().any(|(r, v)| r == role && v == n);
            let public = probe.role_publics.get(role).is_some_and(|s| s.contains(n));
            let timed = spec
                .timed
                .iter()
                .filter(|g| g.longterm(role, n))
                .map(|g| g.at)
                .min();
            let avail = match timed {
                _ if public || corrupt || leaked || spec.forward => 0,
                Some(at) => at,
                None => continue,
            };
            let (poly, is_point) = match &d.sym {
                Sym::Scalar(p) => (p.clone(), false),
                Sym::Point(p) => match strip_gen0(p, probe_gen0) {
                    Some(q) => (q, true),
                    None => continue,
                },
                _ => continue,
            };
            items.push(SolverItem {
                path: ItemPath::Public {
                    role: role.clone(),
                    var: n.clone(),
                },
                name: format!("{role}.{n}"),
                is_point,
                poly,
                avail,
                blocked: Vec::new(),
            });
        }
    }
    for (role, var) in spec.leaks.iter() {
        let known = probe
            .longterm
            .get(role)
            .is_some_and(|e| e.contains_key(var));
        let in_session = probe
            .envs
            .iter()
            .any(|e| e.get(role).is_some_and(|env| env.contains_key(var)));
        if !known && in_session {
            let why = format!(
                "the leak of `{role}.{var}` is bound inside a session, which the search does not model"
            );
            set_non_budget(&mut restricted, &why);
        }
    }
    for (role, env) in &probe.longterm {
        let timed = |s: usize, n: &str| spec.timed.iter().any(|g| g.session(s, role, n));
        if spec.corrupt.contains(role) || spec.timed.iter().any(|g| g.role == *role) {
            let extra = probe.envs.iter().enumerate().any(|(s, se)| {
                se.get(role).is_some_and(|senv| {
                    senv.iter().any(|(n, d)| {
                        (spec.corrupt.contains(role) || timed(s, n))
                            && env.get(n).map(|e| &e.sym) != Some(&d.sym)
                    })
                })
            });
            if extra {
                let why = if spec.corrupt.contains(role) {
                    format!(
                        "the corrupted role `{role}` holds a session-local value, which the search does not model"
                    )
                } else {
                    format!(
                        "a timed compromise of `{role}` reveals a session-local value, which the search does not model"
                    )
                };
                set_non_budget(&mut restricted, &why);
            }
        }
    }
    if proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::RoleBlock(rb) => rb
                .stmts
                .iter()
                .any(|s| matches!(s, LocalStmt::Binding(b) if b.kind == BindingKind::Public)),
            _ => false,
        })
    }) {
        set_non_budget(
            &mut restricted,
            "a step-level `public` binding is not in the attacker's basis",
        );
    }

    // A `hash_scalar` whose inputs the attacker holds is a value it can compute
    // and use, though it is neither a wire nor a public binding. Leaving it out
    // of the span would under-approximate the attacker, and a search that then
    // finds nothing would read as HOLDS. Each one joins the span from the first
    // slot at which the timed closure derives it; one the closure derives only
    // untimed (a leak, forward compromise) is not placed in time, so the search
    // stays restricted. A hash that is also a wire or a public binding joins
    // here too when the attacker computes it before that item arrives. A hash
    // of a delivered value is excluded: it is a function of the unknowns, and
    // the acceptance checks below stop wherever one reaches a delivered
    // message or an assert, the only places the solver could use it.
    let hash_atoms: Vec<usize> = probe
        .ctx
        .atoms
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            matches!(&a.key, Some((true, _, _)))
                && !is_inv_atom(a)
                && !probe.ctx.marker_deps.contains(i)
        })
        .map(|(i, _)| i)
        .collect();
    let arrives = |a: usize, items: &[SolverItem<F>]| {
        items
            .iter()
            .filter(|it| it.poly == Poly::atom(a))
            .map(|it| it.avail)
            .min()
    };
    if !hash_atoms.is_empty() {
        let mut limits: Vec<usize> = trace.slots.iter().map(|s| s.slot).collect();
        limits.sort_unstable();
        limits.dedup();
        let mut placed: BTreeSet<usize> = BTreeSet::new();
        for &limit in &limits {
            let know = build_knowledge_until(&probe, spec, Some(limit + 1), budget.clone());
            if know.is_truncated() {
                set_budget(
                    &mut restricted,
                    "the attacker's computable hashes were cut by a budget",
                );
            }
            for &a in hash_atoms.iter().filter(|a| know.known.contains(a)) {
                if placed.insert(a) && arrives(a, &items).is_none_or(|at| limit < at) {
                    items.push(SolverItem {
                        path: ItemPath::Hash { atom: a },
                        name: probe.ctx.atoms[a].label.clone(),
                        is_point: false,
                        poly: Poly::atom(a),
                        avail: limit,
                        blocked: Vec::new(),
                    });
                }
            }
        }
        let untimed = build_knowledge_with_budget(&probe, spec, budget.clone());
        if untimed.is_truncated() {
            set_budget(
                &mut restricted,
                "the attacker's computable hashes were cut by a budget",
            );
        }
        // A hash the timed view derives only after the session's last
        // delivery cannot shape any of them; one it never derives, though the
        // untimed view does, comes from a leak or a session value and has no
        // place in time.
        let end = build_knowledge_until(&probe, spec, Some(usize::MAX), budget.clone());
        if end.is_truncated() {
            set_budget(
                &mut restricted,
                "the attacker's computable hashes were cut by a budget",
            );
        }
        if hash_atoms
            .iter()
            .any(|a| untimed.known.contains(a) && !end.known.contains(a))
        {
            set_non_budget(
                &mut restricted,
                "the attacker computes a hash it can only reach outside the timed view",
            );
        }
        // A hash the closure does not derive is left out of the span, which is
        // sound only if the closure is complete for its inputs: the same test
        // `check_secrecy` applies before a failed derivation counts.
        if let Some(why) = hash_atoms
            .iter()
            .filter(|a| !untimed.known.contains(a))
            .find_map(|&a| GroupTheory.complete_for_target(&untimed, &Sym::Scalar(Poly::atom(a))))
        {
            set_non_budget(
                &mut restricted,
                &format!(
                    "a hash the attacker may compute is outside the closure's fragment: {why}"
                ),
            );
        }
    }

    // `Bytes` messages cannot be rewritten algebraically. They only matter if the
    // acceptance condition can reach them.
    let assert_atoms: Vec<usize> = trace
        .asserts
        .iter()
        .flat_map(|p| p.0.keys().flat_map(|m| m.0.iter().map(|(a, _)| *a)))
        .collect();
    let closure = atom_closure(&probe.ctx.atoms, assert_atoms);
    if trace.bytes_atoms.iter().any(|a| closure.contains(a)) {
        return DerivOutcome::Stopped("a Bytes message reaches the acceptance condition".into());
    }
    let fresh_base = probe.ctx.atoms.len() + trace.slots.len();
    let cases = match free_hash_cases(
        &probe.ctx.atoms,
        &probe.ctx.markers,
        &probe.ctx.marker_deps,
        stripped_asserts
            .iter()
            .chain(&stripped_sent)
            .chain(items.iter().map(|it| &it.poly)),
        probe_gen0,
        fresh_base,
    ) {
        Ok(cases) => cases,
        Err((why, true)) => return DerivOutcome::BudgetCut(why),
        Err((why, false)) => return DerivOutcome::Stopped(why),
    };
    // Every case must come back empty for the search to count as covered; a
    // confirmed attack in any one of them is an attack.
    let solve = Solve {
        proto,
        src,
        sessions,
        verifier,
        peer,
        on,
        injective,
        target,
        budget: &budget,
        trace,
        atoms: probe.ctx.atoms.len(),
        markers: &probe.ctx.markers,
        marker_deps: &probe.ctx.marker_deps,
        envs: &probe.envs,
        gen0: probe_gen0,
        stripped_asserts: &stripped_asserts,
        stripped_sent: &stripped_sent,
        honest_config: &honest_config,
    };
    let free_hashes = cases.last().map_or(0, |c| c.fresh.len());
    let mut outcome = DerivOutcome::NoAttack { free_hashes };
    for case in cases {
        match solve.case(rng, case, items.clone(), restricted.clone()) {
            found @ DerivOutcome::Found(..) => return found,
            DerivOutcome::NoAttack { .. } => {}
            cut @ DerivOutcome::BudgetCut(_) => outcome = cut,
            DerivOutcome::Stopped(why) => {
                if matches!(outcome, DerivOutcome::NoAttack { .. }) {
                    outcome = DerivOutcome::Stopped(why);
                }
            }
        }
    }
    outcome
}

/// What every resolution of the hashes of delivered values shares. It holds the
/// probe run's parts rather than the run, which borrows the RNG the replays need.
struct Solve<'s, F: Field, S> {
    proto: &'s Protocol,
    src: &'s S,
    sessions: usize,
    verifier: &'s str,
    peer: &'s str,
    on: &'s [String],
    injective: bool,
    target: usize,
    budget: &'s WorkBudget,
    trace: &'s SolveTrace<F>,
    atoms: usize,
    markers: &'s BTreeSet<usize>,
    marker_deps: &'s BTreeSet<usize>,
    envs: &'s [BTreeMap<String, Env<F>>],
    gen0: Option<usize>,
    stripped_asserts: &'s [Poly<F>],
    stripped_sent: &'s [Poly<F>],
    honest_config: &'s [Opt<F>],
}

impl<F: Field, S: RunSource<F>> Solve<'_, F, S> {
    /// Solve one case of the acceptance condition and replay its candidates.
    fn case<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        case: FreeHashCase<F>,
        mut items: Vec<SolverItem<F>>,
        mut restricted: Option<(String, bool)>,
    ) -> DerivOutcome<F> {
        let Solve {
            proto,
            src,
            sessions,
            verifier,
            peer,
            on,
            injective,
            target,
            budget,
            trace,
            atoms,
            markers,
            marker_deps,
            envs,
            gen0: probe_gen0,
            stripped_asserts,
            stripped_sent,
            honest_config,
        } = *self;
        // Rewrite every hash of a delivered value to the atom this case says
        // it equals, and require the argument equalities that makes true.
        let cut = || DerivOutcome::BudgetCut("expanding delivered values exceeded a budget".into());
        let rewrite = |ps: &[Poly<F>]| -> Option<Vec<Poly<F>>> {
            ps.iter().map(|p| subst_poly(p, &case.map)).collect()
        };
        let Some(mut case_asserts) = rewrite(stripped_asserts) else {
            return cut();
        };
        case_asserts.extend(case.eqs.iter().cloned());
        let Some(stripped_sent) = rewrite(stripped_sent) else {
            return cut();
        };
        for item in items.iter_mut() {
            let Some(q) = subst_poly(&item.poly, &case.map) else {
                return cut();
            };
            item.poly = q;
        }
        if items.iter().any(|it| poly_has(&it.poly, marker_deps)) {
            return DerivOutcome::Stopped(
                "the acceptance condition hashes or inverts a delivered value".into(),
            );
        }
        if case_asserts.iter().any(|p| poly_has(p, marker_deps))
            || stripped_sent.iter().any(|p| poly_has(p, marker_deps))
        {
            return DerivOutcome::Stopped(
                "the acceptance condition hashes or inverts a delivered value".into(),
            );
        }
        if case_asserts.iter().any(|p| !marker_linear_poly(p, markers))
            || stripped_sent
                .iter()
                .any(|p| !marker_linear_poly(p, markers))
        {
            return DerivOutcome::Stopped("the protocol multiplies delivered values".into());
        }

        // Substitute each delivered value by the honest message plus a perturbation,
        // in delivery order, so that downstream messages follow along.
        let delta_base = atoms;
        let mut subst: HashMap<usize, Poly<F>> = HashMap::new();
        let mut honest: Vec<Poly<F>> = Vec::new();
        let mut deltas: Vec<usize> = Vec::new();
        for (u, slot) in trace.slots.iter().enumerate() {
            let h = match subst_poly(&stripped_sent[u], &subst) {
                Some(h) => h,
                None => {
                    return DerivOutcome::BudgetCut(
                        "expanding delivered values exceeded a budget".into(),
                    );
                }
            };
            let d = delta_base + u;
            subst.insert(slot.marker, h.add(&Poly::atom(d)));
            honest.push(h);
            deltas.push(d);
        }
        let free_atoms: BTreeSet<usize> = deltas.iter().copied().collect();
        let mut asserts: Vec<Poly<F>> = Vec::new();
        for p in &case_asserts {
            match subst_poly(p, &subst) {
                Some(q) => asserts.push(q),
                None => {
                    return DerivOutcome::BudgetCut(
                        "expanding delivered values exceeded a budget".into(),
                    );
                }
            }
        }
        for item in items.iter_mut() {
            match subst_poly(&item.poly, &subst) {
                Some(q) => item.poly = q,
                None => {
                    return DerivOutcome::BudgetCut(
                        "expanding delivered values exceeded a budget".into(),
                    );
                }
            }
        }

        // A fresh oracle answer is a value the attacker queries, so it joins the
        // span of every delivery except those it is a hash of: those are fixed
        // before the query, or the answer would be a hash of itself.
        for f in &case.fresh {
            let mut blocked = Vec::new();
            for arg in &f.args {
                let Some(q) = subst_poly(arg, &subst) else {
                    return DerivOutcome::BudgetCut(
                        "expanding delivered values exceeded a budget".into(),
                    );
                };
                blocked.extend(
                    trace
                        .slots
                        .iter()
                        .zip(&deltas)
                        .filter(|(_, d)| poly_has(&q, &BTreeSet::from([**d])))
                        .map(|(s, _)| s.slot),
                );
            }
            items.push(SolverItem {
                path: ItemPath::Hash { atom: f.atom },
                name: f.label.clone(),
                is_point: false,
                poly: Poly::atom(f.atom),
                avail: 0,
                blocked,
            });
        }
        if asserts.iter().any(|p| poly_has(p, marker_deps)) {
            return DerivOutcome::Stopped(
                "the acceptance condition hashes or inverts a delivered value".into(),
            );
        }
        for p in &asserts {
            for m in p.0.keys() {
                let ms: Vec<u32> =
                    m.0.iter()
                        .filter(|(a, _)| free_atoms.contains(a))
                        .map(|(_, e)| *e)
                        .collect();
                if ms.len() > 1 || ms.first().is_some_and(|e| *e > 1) {
                    return DerivOutcome::Stopped(
                        "the acceptance condition multiplies two delivered values".into(),
                    );
                }
                if m.0
                    .iter()
                    .any(|(a, _)| subst.contains_key(a) || markers.contains(a))
                {
                    return DerivOutcome::Stopped(
                        "the acceptance condition hashes or inverts a delivered value".into(),
                    );
                }
            }
        }

        // Split every assert into the part that does not involve a delivered value
        // and the coefficient of each one.
        let ucount = deltas.len();
        let mut coef: Vec<Vec<Poly<F>>> = vec![vec![Poly::default(); ucount]; asserts.len()];
        let mut constant: Vec<Poly<F>> = vec![Poly::default(); asserts.len()];
        for (ai, p) in asserts.iter().enumerate() {
            for (m, c) in &p.0 {
                let mut marker = None;
                let mut rest = Vec::new();
                for (a, e) in &m.0 {
                    if free_atoms.contains(a) {
                        marker = Some(*a);
                    } else {
                        rest.push((*a, *e));
                    }
                }
                match marker {
                    Some(a) => {
                        let u = deltas.iter().position(|x| *x == a).unwrap_or(0);
                        coef[ai][u].add_term(Mono(rest), *c);
                    }
                    None => constant[ai].add_term(Mono(m.0.clone()), *c),
                }
            }
        }

        // The span of each unknown. `Base` is the intercepted message itself, which
        // the attacker holds, so it may be scaled — but only when it does not already
        // depend on an earlier delivered value, or the system would go quadratic.
        let mut basis: Vec<Vec<Bench<F>>> = Vec::new();
        for (u, slot) in trace.slots.iter().enumerate() {
            let base_poly = if poly_has(&honest[u], &free_atoms) {
                set_non_budget(
                    &mut restricted,
                    "a message in this session is computed from an earlier delivered value, so it cannot be scaled freely",
                );
                None
            } else {
                Some(honest[u].clone())
            };
            let (b, dependency_cut, budget_cut, too_big) = build_basis(
                &items,
                slot.slot,
                slot.is_point,
                base_poly,
                &free_atoms,
                budget,
                probe_gen0,
            );
            if budget.exhausted() {
                return DerivOutcome::BudgetCut(
                    "the goal's work budget was exhausted while building the attacker's span"
                        .into(),
                );
            }
            if dependency_cut {
                set_non_budget(
                    &mut restricted,
                    "an attacker-known item depends on an earlier delivered value, so the span is restricted",
                );
            }
            if budget_cut {
                set_budget(
                    &mut restricted,
                    "the attacker's span for a message was cut by a budget",
                );
            }
            if too_big || b.len() > MAX_DERIV_BASIS {
                return DerivOutcome::BudgetCut(
                    "the attacker's span for a message is too large".into(),
                );
            }
            basis.push(b);
        }

        let mut var_ids: Vec<Vec<usize>> = Vec::new();
        let mut nvars = 0usize;
        for b in &basis {
            let mut ids = Vec::with_capacity(b.len());
            for _ in b {
                ids.push(nvars);
                nvars = nvars.saturating_add(1);
            }
            var_ids.push(ids);
        }
        if nvars > MAX_DERIV_VARS {
            return DerivOutcome::BudgetCut(
                "the attacker's span for this session is too large".into(),
            );
        }

        let mut mono_ids: HashMap<(usize, Mono), usize> = HashMap::new();
        let mut dim = 0usize;
        for ai in 0..asserts.len() {
            for m in constant[ai].0.keys() {
                if let std::collections::hash_map::Entry::Vacant(e) =
                    mono_ids.entry((ai, m.clone()))
                {
                    e.insert(dim);
                    dim = dim.saturating_add(1);
                }
            }
            for u in 0..ucount {
                if coef[ai][u].0.is_empty() {
                    continue;
                }
                for b in &basis[u] {
                    let Some(prod) = poly_mul_bounded(&b.poly, &coef[ai][u]) else {
                        return DerivOutcome::BudgetCut(
                            "the acceptance condition is too large to solve".into(),
                        );
                    };
                    for m in prod.0.keys() {
                        if let std::collections::hash_map::Entry::Vacant(e) =
                            mono_ids.entry((ai, m.clone()))
                        {
                            e.insert(dim);
                            dim = dim.saturating_add(1);
                        }
                    }
                    if dim > MAX_DERIV_ROWS {
                        return DerivOutcome::BudgetCut(
                            "the acceptance condition is too large to solve".into(),
                        );
                    }
                }
            }
        }

        let est_ops = nvars.saturating_mul(nvars).saturating_mul(dim);
        if est_ops > MAX_DERIV_ELIM_OPS || nvars.saturating_mul(dim) > 2_000_000 {
            return DerivOutcome::BudgetCut(
                "the linear system exceeds the elimination budget".into(),
            );
        }
        if !budget.charge(nvars.saturating_mul(dim)) {
            return DerivOutcome::BudgetCut(
                "the goal's work budget was exhausted solving the system".into(),
            );
        }
        let mut columns: Vec<Vec<F>> = vec![vec![F::ZERO; dim]; nvars];
        for (ai, coef_ai) in coef.iter().enumerate() {
            for (u, coef_aiu) in coef_ai.iter().enumerate() {
                if coef_aiu.0.is_empty() {
                    continue;
                }
                for (j, b) in basis[u].iter().enumerate() {
                    let Some(prod) = poly_mul_bounded(&b.poly, coef_aiu) else {
                        return DerivOutcome::BudgetCut(
                            "the acceptance condition is too large to solve".into(),
                        );
                    };
                    let col = &mut columns[var_ids[u][j]];
                    for (m, c) in &prod.0 {
                        if let Some(i) = mono_ids.get(&(ai, m.clone())) {
                            col[*i] += *c;
                        }
                    }
                }
            }
        }
        let mut target_vec = vec![F::ZERO; dim];
        for (ai, constant_ai) in constant.iter().enumerate() {
            for (m, c) in &constant_ai.0 {
                if let Some(i) = mono_ids.get(&(ai, m.clone())) {
                    target_vec[*i] -= *c;
                }
            }
        }

        // The full solution set is one particular point plus the null space, which
        // elimination hands back as a certificate whenever a column is dependent.
        let mut ech = Echelon::new_with_budget(nvars, true, budget.clone());
        let mut null: Vec<Vec<F>> = Vec::new();
        for (v, col) in columns.iter().enumerate() {
            if let Some(cert) = ech.insert(col.clone(), v) {
                null.push(cert);
            }
        }
        if ech.truncated {
            return DerivOutcome::BudgetCut(
                "the linear system exceeds the goal's work budget".into(),
            );
        }
        let inhomogeneous = target_vec.iter().any(|x| *x != F::ZERO);
        let particular = if inhomogeneous {
            ech.solve(target_vec)
        } else {
            Some(vec![F::ZERO; nvars])
        };
        if particular.is_none() && budget.exhausted() {
            return DerivOutcome::BudgetCut(
                "the goal's work budget was exhausted solving the system".into(),
            );
        }
        let Some(particular) = particular else {
            // No choice in the candidate space makes the asserts hold.
            return no_attack_outcome(restricted);
        };

        // Which delivered slots move a value in the goal's `on { .. }` set on
        // either side? Used only to rank candidates (never to discard a valid
        // inhomogeneous solution).
        let mut on_markers: BTreeSet<usize> = BTreeSet::new();
        for role in [verifier, peer] {
            let Some(env) = envs.get(target).and_then(|e| e.get(role)) else {
                continue;
            };
            for n in on {
                let Some(d) = env.get(n) else { continue };
                let (Sym::Scalar(p) | Sym::Point(p)) = &d.sym else {
                    continue;
                };
                for m in p.0.keys() {
                    for (a, _) in &m.0 {
                        if markers.contains(a) {
                            on_markers.insert(*a);
                        }
                    }
                }
            }
        }
        let on_unknowns: Vec<usize> = (0..ucount)
            .filter(|u| on_markers.contains(&trace.slots[*u].marker))
            .collect();
        let delta_poly = |sol: &[F], u: usize| -> Poly<F> {
            let mut p = Poly::default();
            for (j, b) in basis[u].iter().enumerate() {
                let a = sol[var_ids[u][j]];
                if a != F::ZERO {
                    p = p.add(&b.poly.scale(&a));
                }
            }
            p
        };

        let mut raw_candidates: Vec<Vec<F>> = Vec::new();
        let max_raw_candidates = MAX_DERIV_VARS.saturating_mul(8);
        fn add_candidate<F: Field>(raw: &mut Vec<Vec<F>>, max: usize, c: Vec<F>) -> bool {
            if raw.len() >= max {
                return false;
            }
            if raw.iter().any(|x| x == &c) {
                return true;
            }
            raw.push(c);
            true
        }
        fn add_scaled<F: Field>(
            raw: &mut Vec<Vec<F>>,
            max: usize,
            base: &[F],
            dir: &[F],
            k: F,
        ) -> bool {
            let mut c = base.to_vec();
            for (i, x) in dir.iter().enumerate() {
                if *x != F::ZERO {
                    c[i] += *x * k;
                }
            }
            add_candidate(raw, max, c)
        }
        let mut particular_idx: Option<usize> = None;
        if inhomogeneous {
            particular_idx = Some(raw_candidates.len());
            add_candidate(&mut raw_candidates, max_raw_candidates, particular.clone());
            'outer: for n in &null {
                for k in [F::ONE, F::from(2u64), -F::ONE, F::from(3u64)] {
                    if !add_scaled(&mut raw_candidates, max_raw_candidates, &particular, n, k) {
                        break 'outer;
                    }
                }
            }
            if null.len() <= 8 {
                'outer: for i in 0..null.len() {
                    for j in (i + 1)..null.len() {
                        let mut c = particular.clone();
                        for (t, x) in null[i].iter().enumerate() {
                            c[t] += *x;
                        }
                        for (t, x) in null[j].iter().enumerate() {
                            c[t] += *x;
                        }
                        if !add_candidate(&mut raw_candidates, max_raw_candidates, c) {
                            break 'outer;
                        }
                    }
                }
            }
        } else {
            let zero = vec![F::ZERO; nvars];
            'outer: for n in &null {
                for k in [F::ONE, F::from(2u64), -F::ONE, F::from(3u64)] {
                    if !add_scaled(&mut raw_candidates, max_raw_candidates, &zero, n, k) {
                        break 'outer;
                    }
                }
                if !add_candidate(&mut raw_candidates, max_raw_candidates, prettify(n)) {
                    break 'outer;
                }
            }
            if null.len() <= 8 {
                'outer: for i in 0..null.len() {
                    for j in (i + 1)..null.len() {
                        let mut c = vec![F::ZERO; nvars];
                        for (t, x) in null[i].iter().enumerate() {
                            c[t] += *x;
                        }
                        for (t, x) in null[j].iter().enumerate() {
                            c[t] += *x;
                        }
                        if !add_candidate(&mut raw_candidates, max_raw_candidates, c) {
                            break 'outer;
                        }
                    }
                }
            }
        }
        // A candidate whose every delivery equals the honest message, term
        // for term, is the honest run (a null vector of how the span names a
        // value, such as `Base` against the same wire): it cannot violate the
        // goal, so it takes no replay.
        let mut viable: Vec<(u8, usize, Vec<F>)> = raw_candidates
            .into_iter()
            .enumerate()
            .filter(|(_, c)| (0..ucount).any(|u| !delta_poly(c, u).0.is_empty()))
            .map(|(idx, c)| {
                let cost = c.iter().filter(|x| **x != F::ZERO).count();
                let priority = if Some(idx) == particular_idx {
                    0
                } else if on_unknowns.iter().any(|u| !delta_poly(&c, *u).0.is_empty()) {
                    1
                } else {
                    2
                };
                (priority, cost, c)
            })
            .collect();
        viable.sort_by_key(|(priority, cost, _)| (*priority, *cost));
        if viable.len() > MAX_DERIV_REPLAYS {
            set_budget(
                &mut restricted,
                "more candidate derivations than the replay budget",
            );
            viable.truncate(MAX_DERIV_REPLAYS);
        }
        if viable.is_empty() {
            return no_attack_outcome(restricted);
        }

        let names: Vec<(ItemPath, String)> = items
            .iter()
            .map(|i| (i.path.clone(), i.name.clone()))
            .collect();
        let mut concrete_failures = 0usize;
        for (_, _, sol) in viable {
            let mut config = honest_config.to_vec();
            let mut changed: Vec<(usize, Opt<F>)> = Vec::new();
            let mut text = Vec::new();
            for (u, slot) in trace.slots.iter().enumerate() {
                let mut base_coef = F::ONE;
                let mut rest: Vec<DerivTerm<F>> = Vec::new();
                for (j, b) in basis[u].iter().enumerate() {
                    let a = sol[var_ids[u][j]];
                    if a == F::ZERO {
                        continue;
                    }
                    match &b.atom {
                        // The message itself, reached through `Base` or the wire
                        // list, is the same value: fold them together.
                        DAtom::Base => base_coef += a,
                        DAtom::Item(ItemPath::Wire { slot: s }) if *s == slot.slot => {
                            base_coef += a
                        }
                        atom => rest.push(DerivTerm {
                            atom: atom.clone(),
                            coef: a,
                        }),
                    }
                }
                if base_coef == F::ONE && rest.is_empty() {
                    continue; // nothing changes on this message
                }
                let mut terms = Vec::new();
                if base_coef == F::ZERO && rest.is_empty() {
                    // The attacker sends zero here.
                    let atom = if slot.is_point {
                        DAtom::Gen
                    } else {
                        DAtom::One
                    };
                    terms.push(DerivTerm {
                        atom,
                        coef: F::ZERO,
                    });
                } else {
                    if base_coef != F::ZERO {
                        terms.push(DerivTerm {
                            atom: DAtom::Base,
                            coef: base_coef,
                        });
                    }
                    terms.extend(rest);
                }
                let gen_name = proto
                    .groups
                    .first()
                    .map(|g| g.generator.name.as_str())
                    .unwrap_or("G");
                let rendered = render_deriv(&slot.var, &terms, &names, gen_name);
                text.push(rendered.clone());
                let opt = Opt::Derived(Deriv {
                    point: slot.is_point,
                    terms,
                    text: rendered,
                });
                config[slot.slot] = opt.clone();
                changed.push((slot.slot, opt));
            }
            if changed.is_empty() {
                continue;
            }
            let run = match src.run(rng, sessions, &config, None, None) {
                Ok(r) => r,
                Err(_) => {
                    concrete_failures += 1;
                    continue;
                }
            };
            // Confirm on the TARGET session only: the derived run must accept and
            // the target session itself must violate agreement.
            if agreement_violated_target(&run, verifier, peer, on, injective, target) {
                return DerivOutcome::Found(changed, text);
            }
            concrete_failures += 1;
        }
        if restricted.is_some() {
            return no_attack_outcome(restricted);
        }
        if concrete_failures > 0 {
            DerivOutcome::Stopped("no derived candidate passed the concrete target check".into())
        } else {
            DerivOutcome::NoAttack { free_hashes: 0 }
        }
    }
}
