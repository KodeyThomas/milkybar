//! Secrecy over every delivery when deliveries reach the attacker only through hashes.
//!
//! The per-slot menu never tries a delivery chosen in relation to another wire, so
//! `coverage::secrecy_coverage_gap` refuses `HOLDS` wherever a delivered value meets a hidden
//! one in a product. This module certifies the shape in which that product, and anything else
//! a delivery touches, reaches the attacker only inside a hash argument, so no choice of
//! deliveries can cancel a mask. It works over the generic run of [`super::delivery`]: every
//! delivery of every session is a marker, an unknown standing for any value.
//!
//! "Marker-free" means no atom of the value is a marker or depends on one
//! (`Ctx::markers`, `Ctx::marker_deps`).
//!
//! * **S0. Scope.** An active network, no corrupt role, no leak, not a forward goal, no
//!   programmed oracle, and the generic run completed: no role aborted and every wire carried
//!   a scalar, point or bytes value delivered as a marker.
//! * **S1. Observation shape.** Every value the attacker observes (sent on a wire, or a public
//!   binding) is marker-free, exactly one `hash`/`hash_scalar` atom, or a value the attacker
//!   delivered itself. A delivery may reach a polynomial observation or an `inv` only through
//!   that last case.
//! * **S2. Label separation.** No observed marker-dependent hash shares its label with any
//!   marker-free hash of the run, in any session.
//! * **S3. Closure.** The attacker's knowledge `K` over the generic run (wires, deliveries and
//!   public values, as `know::build_knowledge_until` builds it) closes without truncation.
//! * **S4. Target.** Every session's target value `t` is either (a) marker-free, outside `K`,
//!   with no `goals::affine_gap`, or (b) one hash atom whose label no observed hash
//!   carries, with an argument that is marker-free, outside `K` and gap-free.
//!
//! **Why S0–S4 give secrecy over every delivery.** The model is the engine's: a generic group
//! and hashes as a free random oracle. Take any attacker strategy `σ`. Each delivery is a
//! function of what the attacker saw before its slot, possibly of earlier hash outputs, and
//! substituting `σ` into the generic run gives the real run. Aborts only remove observations
//! (S0 covers the run where none happen).
//!
//! 1. By S1, every polynomial observation is the same under every `σ`. The only observations
//!    that `σ` changes are hash outputs `h(σ)` and the attacker's own deliveries.
//! 2. An oracle output `h(σ)` either answers a query whose arguments the attacker can already
//!    derive, so it adds nothing, or is a fresh uniform value independent of every other value
//!    except a hash with the same label and the same arguments. By S2 that cannot be a
//!    marker-free hash. This is the step that matters: an honest role computing `H(L, b*M)`
//!    with `M := A` would equal `H(L, b*A)` while the attacker never learns `b*A`.
//! 3. So under every `σ`, adaptive or not, the attacker's knowledge lies in the closure of the
//!    marker-free observations, the observed marker-dependent hashes as independent atoms, and
//!    its own values. That is `K` (S3), and it does not depend on `σ`.
//! 4. A marker-free target outside `K` is therefore underivable whatever the attacker delivers
//!    (S4a). A target that holds a marker is one hash atom (S4b). The attacker obtains it only
//!    by querying it, which needs the argument that is outside `K`, or by observing a hash with
//!    the same label, which S4b excludes. It cannot sit inside a polynomial observation (S1).
//!
//! **Migration (WS15 M15.3).** This is the purification step of
//! `attack/README.md` §2.3 and §3.1: observed marker-dependent hashes are alien constants, and
//! `No` is sound for free hashes. When `hash.free/1` lands, this certificate becomes that
//! theory's `deduce` answering `No` under a "delivery-generic" fragment whose membership test is
//! S1 and S2, and this module is removed one release later, as `bind.rs` is.

use std::collections::BTreeSet;

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Mono, Sym};
use super::budget::WorkBudget;
use super::delivery::completed;
use super::goals::{affine_gap, targets};
use super::know::{KnowledgeSpec, build_knowledge_with_budget};
use super::sim::{MarkerPlan, Opt, RunData, send_slots};
use super::source::RunSource;
use crate::ast::Protocol;
use crate::group::Field;

/// The label of `id` when it is a `hash` or `hash_scalar` atom.
fn hash_label<F: Field>(atoms: &[Atom<F>], id: usize) -> Option<&str> {
    match &atoms[id].key {
        Some((_, tag, _)) if !tag.starts_with('\0') => Some(tag),
        _ => None,
    }
}

/// The atoms of `s`.
fn atoms_in<F: Field>(s: &Sym<F>) -> BTreeSet<usize> {
    match s {
        Sym::Scalar(p) | Sym::Point(p) => {
            p.0.keys()
                .flat_map(|m| m.0.iter().map(|(a, _)| *a))
                .collect()
        }
        Sym::Bytes(id) => BTreeSet::from([*id]),
        Sym::Cat(p) => super::bytes::atoms_of(p).collect(),
        Sym::Bool | Sym::Str(_) | Sym::Counter(_) => BTreeSet::new(),
    }
}

/// `s` when it is exactly one atom: `Bytes(id)` or the scalar polynomial `1 * id`.
fn single_atom<F: Field>(s: &Sym<F>) -> Option<usize> {
    match s {
        Sym::Bytes(id) => Some(*id),
        Sym::Scalar(p) => match p.0.iter().collect::<Vec<_>>()[..] {
            [(Mono(m), c)] if *c == F::ONE => match m[..] {
                [(id, 1)] => Some(id),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

/// Every value the attacker observes in the generic run, as `build_knowledge_until` adds them
/// with no corruption or leak: sent values and public bindings. Deliveries are returned apart.
fn observations<'r, R: RngCore + CryptoRng, F: Field>(
    run: &'r RunData<'_, R, F>,
) -> (Vec<&'r Dual<F>>, Vec<&'r Sym<F>>) {
    let mut seen: Vec<&Dual<F>> = run.wires.iter().map(|w| &w.sent).collect();
    for (role, env) in &run.longterm {
        let publics = run.role_publics.get(role);
        seen.extend(
            env.iter()
                .filter(|(n, _)| publics.is_some_and(|s| s.contains(*n)))
                .map(|(_, d)| d),
        );
    }
    for (s, senv) in run.envs.iter().enumerate() {
        for (role, env) in senv {
            let publics = run.session_publics.get(s).and_then(|m| m.get(role));
            seen.extend(
                env.iter()
                    .filter(|(n, _)| publics.is_some_and(|set| set.contains(*n)))
                    .map(|(_, d)| d),
            );
        }
    }
    let delivered = run.wires.iter().map(|w| &w.delivered.sym).collect();
    (seen, delivered)
}

/// Whether S0–S4 hold for `owner.var`: `Ok` with the certificate's statement, or `Err` naming
/// the first condition that fails. Nothing calls this outside tests yet (WS8 PR1 is
/// verdict-neutral); PR2 consults it before `coverage::secrecy_coverage_gap`.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn certify<R: RngCore + CryptoRng, F: Field, S: RunSource<F>>(
    proto: &Protocol,
    src: &S,
    rng: &mut R,
    owner: &str,
    var: &str,
    forward: bool,
    budget: WorkBudget,
) -> Result<&'static str, String> {
    let (mut sessions, mut active) = (1, true);
    if let Some(t) = &proto.threat {
        if t.corrupts() || !t.leaks.is_empty() {
            return Err("S0: a corrupt role or a leak".into());
        }
        sessions = t
            .sessions
            .iter()
            .map(|(_, n)| *n as usize)
            .fold(1, usize::max);
        active = !t.passive;
    }
    if !active || forward {
        return Err("S0: a passive network or a forward goal".into());
    }
    let plan = MarkerPlan {
        session: 0,
        role: owner.to_string(),
        generic: true,
    };
    let config = vec![Opt::<F>::Honest; sessions * send_slots(proto).len()];
    let run = src
        .run(rng, sessions, &config, None, Some(&plan))
        .map_err(|e| format!("S0: the generic run failed: {}", e.message))?;
    if run.ctx.program_oracle || !completed(proto, &run, sessions) {
        return Err(
            "S0: the generic run aborted or carried a value that is not delivered as a marker"
                .into(),
        );
    }
    let atoms = &run.ctx.atoms;
    let dependent = |a: &usize| run.ctx.markers.contains(a) || run.ctx.marker_deps.contains(a);
    let depends = |s: &Sym<F>| atoms_in(s).iter().any(dependent);
    let hash_of = |s: &Sym<F>| single_atom(s).filter(|id| hash_label(atoms, *id).is_some());

    // S1, collecting the labels of observed hashes on the way.
    let (seen, delivered) = observations(&run);
    let (mut observed_labels, mut dependent_labels) = (BTreeSet::new(), BTreeSet::new());
    for d in &seen {
        for a in atoms_in(&d.sym) {
            if let Some(l) = hash_label(atoms, a) {
                observed_labels.insert(l);
            }
        }
        if !depends(&d.sym) || delivered.contains(&&d.sym) {
            continue;
        }
        match hash_of(&d.sym) {
            Some(id) => {
                dependent_labels.insert(hash_label(atoms, id).unwrap_or_default());
            }
            None => {
                return Err(
                    "S1: an observed value depends on a delivery outside a hash argument".into(),
                );
            }
        }
    }

    // S2.
    if let Some(l) = (0..atoms.len())
        .filter(|a| !dependent(a))
        .filter_map(|a| hash_label(atoms, a))
        .find(|l| dependent_labels.contains(l))
    {
        return Err(format!(
            "S2: the label `{l}` is on an observed hash that depends on a delivery and on a hash that does not"
        ));
    }

    // S3.
    let none = BTreeSet::new();
    let spec = KnowledgeSpec {
        corrupt: &none,
        leaks: &[],
        forward: false,
        timed: &[],
    };
    let know = build_knowledge_with_budget(&run, &spec, budget);
    if know.is_truncated() {
        return Err("S3: the knowledge closure was truncated".into());
    }
    // Hidden: free of deliveries, underivable, and inside the closure's fragment by the same
    // test `check_secrecy` applies (`goals::affine_gap`), so a failed derivation is evidence.
    let hidden = |s: &Sym<F>| -> Result<(), String> {
        if depends(s) {
            Err("it depends on a delivery".into())
        } else if know.derivable(s) {
            Err("the attacker derives it".into())
        } else {
            affine_gap(&know, s).map_or(Ok(()), Err)
        }
    };

    // S4.
    let values = targets(&run, owner, var);
    if values.is_empty() {
        return Err("S4: the target has no value in the generic run".into());
    }
    for (name, _, t) in &values {
        if !depends(&t.sym) {
            if let Err(why) = hidden(&t.sym) {
                return Err(format!("S4a: {name} is not shown hidden: {why}"));
            }
            continue;
        }
        let Some(id) = hash_of(&t.sym) else {
            return Err(format!(
                "S4: {name} depends on a delivery and is not one hash atom"
            ));
        };
        let label = hash_label(atoms, id).unwrap_or_default();
        if observed_labels.contains(label) {
            return Err(format!(
                "S4b: {name} is a `{label}` hash and an observed hash carries the same label"
            ));
        }
        if !atoms[id].deps.iter().flatten().any(|d| hidden(d).is_ok()) {
            return Err(format!(
                "S4b: no argument of {name} is free of deliveries and underivable"
            ));
        }
    }
    Ok(
        "delivery-generic: every delivery reaches the attacker only inside label-separated hashes, so no choice of deliveries reveals the target",
    )
}
