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

fn hash_label<F: Field>(atoms: &[Atom<F>], id: usize) -> Option<&str> {
    match &atoms[id].key {
        Some((_, tag, _)) if !tag.starts_with('\0') => Some(tag),
        _ => None,
    }
}

fn atoms_in<F: Field>(s: &Sym<F>) -> BTreeSet<usize> {
    match s {
        Sym::Scalar(p) | Sym::Point(p) => {
            p.0.keys()
                .flat_map(|m| m.0.iter().map(|(a, _)| *a))
                .collect()
        }
        Sym::Bytes(id) => BTreeSet::from([*id]),
        Sym::Cat(p) => super::bytes::atoms_of(p).collect(),
        Sym::Bool | Sym::Str(_) => BTreeSet::new(),
    }
}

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

    if let Some(l) = (0..atoms.len())
        .filter(|a| !dependent(a))
        .filter_map(|a| hash_label(atoms, a))
        .find(|l| dependent_labels.contains(l))
    {
        return Err(format!(
            "S2: the label `{l}` is on an observed hash that depends on a delivery and on a hash that does not"
        ));
    }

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
    let hidden = |s: &Sym<F>| -> Result<(), String> {
        if depends(s) {
            Err("it depends on a delivery".into())
        } else if know.derivable(s) {
            Err("the attacker derives it".into())
        } else {
            affine_gap(&know, s).map_or(Ok(()), Err)
        }
    };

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
