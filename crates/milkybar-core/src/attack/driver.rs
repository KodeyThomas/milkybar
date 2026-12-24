use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, CryptoRngCore, RngCore};

use super::algebra::Env;
use super::bind::TagBinding;
use super::budget::{
    MAX_ATTACK_WORK, MAX_INTERLEAVED_SESSIONS, MAX_ORACLE_CONFIGS, MAX_SECRECY_EXTRA, WorkBudget,
    product_bounds,
};
use super::declared::Declared;
use super::delivery::delivery_facts;
use super::deriv::{constant_deriv, secrecy_constants};
use super::goals::{Agreement, agreement_violated_target, check_agreement, check_secrecy, targets};
use super::know::{KnowledgeSpec, build_knowledge_with_budget};
use super::oracle::Oracle;
use super::report::{attack_trace, describe, trace_of};
use super::schedule;
use super::search::{DerivOutcome, DerivState, derive_for_session};
use super::shield::certify;
use super::sim::{Opt, derived_terms_allowed, interleaved_options, options_for, send_slots};
use super::soundness::{SoundnessGate, forge_soundness, two_session_facts};
use super::source::{Ast, RunSource};
use super::symmetric;
use super::syntax::{role_exists, shadowed_generator_binding};
use super::timed::{self, Grant};
use super::{
    AttackClaim, AttackOptions, AttackReport, Basis, Compromised, Forgery, GoalResult, Verdict,
};
use crate::ast::{GoalKind, Ident, Protocol, RoleItem, StepItem};
use crate::codes;
use crate::drbg::Sha256CtrDrbg;
use crate::group::{Field, GroupId};
use crate::span::Diagnostic;
use crate::term::Value;

struct Settings {
    sessions: usize,
    passive: bool,
    corrupt: BTreeSet<String>,
    leaks: Vec<(String, String)>,
    grants: Vec<Grant>,
    timed_corrupt: Vec<(String, String, usize)>,
    inexact: Option<String>,
    interleave: bool,
}

#[derive(Default)]
struct GoalTiming {
    grants: Vec<Grant>,
    forward_at: Option<usize>,
    heal_at: Option<usize>,
    label: Option<String>,
    inexact: bool,
}

impl GoalTiming {
    /// What the goal itself reveals to the attacker, apart from the `threat` block. This follows
    /// what `build_knowledge_until` adds for `forward` and for the grant of a `healing` goal.
    fn compromised<F: Field>(
        &self,
        goal: &GoalKind,
        longterm: &BTreeMap<String, Env<F>>,
    ) -> Option<Compromised> {
        let GoalKind::Secrecy { forward, timed, .. } = goal else {
            return None;
        };
        let healing = self.heal_at.and(self.grants.first());
        if healing.is_none() && !forward {
            return None;
        }
        let mut values: BTreeSet<(String, String)> = BTreeSet::new();
        for (role, env) in longterm {
            for name in env.keys() {
                if healing.is_none_or(|grant| grant.longterm(role, name)) {
                    values.insert((role.clone(), name.clone()));
                }
            }
        }
        for grant in healing {
            let held = grant.held.iter().flatten();
            values.extend(held.map(|name| (grant.role.clone(), name.clone())));
        }
        Some(Compromised {
            after_step: timed.as_ref().map(|t| t.step.name.clone()),
            values: values.into_iter().collect(),
        })
    }

    fn honest_after<F: Field>(&self, config: &[Opt<F>]) -> bool {
        self.heal_at
            .is_none_or(|at| config.iter().skip(at).all(|o| matches!(o, Opt::Honest)))
    }
}

fn never_holds(role: &Ident, var: &Ident) -> Diagnostic {
    Diagnostic::error(
        codes::UNKNOWN_NAME,
        format!(
            "role `{}` never holds a value named `{}`",
            role.name, var.name
        ),
        var.span,
    )
}

fn after_step(proto: &Protocol, step: &Ident) -> Result<usize, Diagnostic> {
    timed::step_index(proto, &step.name).ok_or_else(|| {
        Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("unknown step `{}`", step.name),
            step.span,
        )
    })
}

pub fn attack<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    attack_erased(proto, options, rng)
}

fn attack_erased(
    proto: &Protocol,
    options: &AttackOptions,
    mut rng: &mut dyn CryptoRngCore,
) -> Result<AttackReport, Diagnostic> {
    let (group, rng) = (proto.group_profile()?.group, &mut rng);
    symmetric::with_schemes(options.schemes.clone(), || match group {
        GroupId::Ristretto255 => {
            attack_in::<_, curve25519_dalek::Scalar, _>(proto, &Ast(proto), options, rng)
        }
        GroupId::Secp256k1 => attack_in::<_, k256::Scalar, _>(proto, &Ast(proto), options, rng),
    })
}

pub(super) fn attack_in<R: RngCore + CryptoRng, F: Field, S: RunSource<F>>(
    proto: &Protocol,
    src: &S,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let mut settings = Settings {
        sessions: 1,
        passive: false,
        corrupt: BTreeSet::new(),
        leaks: Vec::new(),
        grants: Vec::new(),
        timed_corrupt: Vec::new(),
        inexact: None,
        interleave: false,
    };
    if let Some(t) = &proto.threat {
        for (r, n) in &t.sessions {
            role_exists(proto, r)?;
            settings.sessions = settings.sessions.max(*n as usize);
        }
        settings.passive = t.passive;
        for c in &t.corrupt {
            role_exists(proto, c)?;
            settings.corrupt.insert(c.name.clone());
        }
        for c in &t.corrupt_after {
            role_exists(proto, &c.role)?;
            let step = after_step(proto, &c.after_step)?;
            let (grant, exact) = timed::corruption(proto, &c.role.name, step);
            if !exact && settings.inexact.is_none() {
                settings.inexact = Some(format!(
                    "`{}` rebinds a value across step `{}`, so the state its corruption reveals is not exact",
                    c.role.name, c.after_step.name
                ));
            }
            settings
                .timed_corrupt
                .push((c.role.name.clone(), c.after_step.name.clone(), grant.at));
            settings.grants.push(grant);
        }
        for l in &t.leaks {
            role_exists(proto, &l.owner)?;
            match &l.after_step {
                Some(st) => {
                    let step = after_step(proto, st)?;
                    let grant = timed::leak(proto, &l.owner.name, &l.var.name, step);
                    settings.grants.push(grant);
                }
                None => settings
                    .leaks
                    .push((l.owner.name.clone(), l.var.name.clone())),
            }
        }
        settings.interleave = t.interleave && settings.sessions > 1 && !t.passive;
    }
    for g in &proto.goals {
        match &g.kind {
            GoalKind::Secrecy { owner, .. } | GoalKind::ZeroKnowledge { owner, .. } => {
                role_exists(proto, owner)?;
            }
            GoalKind::Agreement { verifier, peer, .. } => {
                role_exists(proto, verifier)?;
                role_exists(proto, peer)?;
            }
            GoalKind::Soundness {
                verifier, owner, ..
            } => {
                role_exists(proto, verifier)?;
                role_exists(proto, owner)?;
            }
            GoalKind::Never { .. } => {}
        }
        let needs_verify = match &g.kind {
            GoalKind::Agreement { verifier, .. } | GoalKind::Soundness { verifier, .. } => {
                Some(verifier)
            }
            _ => None,
        };
        if let Some(v) = needs_verify
            && !proto
                .verifies
                .iter()
                .any(|d| d.role.as_ref().is_some_and(|r| r.name == v.name))
        {
            return Err(Diagnostic::error(
                codes::GOAL_UNCHECKABLE,
                format!(
                    "`{}` has no `verify {}` block, so it has no acceptance condition",
                    v.name, v.name
                ),
                v.span,
            )
            .with_help("a role accepts when every assert in its `verify` block holds"));
        }
    }

    let mut timing: Vec<GoalTiming> = Vec::with_capacity(proto.goals.len());
    for g in &proto.goals {
        let GoalKind::Secrecy {
            owner,
            var,
            timed: Some(t),
            ..
        } = &g.kind
        else {
            timing.push(GoalTiming::default());
            continue;
        };
        let step = after_step(proto, &t.step)?;
        timing.push(if t.healing {
            if timed::bound_by(proto, &owner.name, &var.name, step) {
                return Err(Diagnostic::error(
                    codes::GOAL_UNCHECKABLE,
                    format!(
                        "`{}.{}` is already held when step `{}` ends, so the corruption there reveals it",
                        owner.name, var.name, t.step.name
                    ),
                    var.span,
                )
                .with_help("a `healing after step` goal is about a value bound only after that step"));
            }
            let (grant, exact) = timed::corruption(proto, &owner.name, step);
            GoalTiming {
                heal_at: Some(grant.at),
                inexact: !exact,
                grants: vec![grant],
                label: Some(format!(
                    "{} corrupted after step {}, every later delivery honest",
                    owner.name, t.step.name
                )),
                ..GoalTiming::default()
            }
        } else {
            GoalTiming {
                forward_at: Some(timed::cut(proto, step)),
                label: Some(format!(
                    "every role's long-term state revealed after step {}",
                    t.step.name
                )),
                ..GoalTiming::default()
            }
        });
    }
    for t in &mut timing {
        t.grants.extend(settings.grants.iter().cloned());
    }

    for r in &proto.roles {
        for it in &r.items {
            match it {
                RoleItem::Knows(k) => role_exists(proto, &k.owner)?,
                RoleItem::Binding(_) => {}
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) => role_exists(proto, &rb.role)?,
                StepItem::Send(sd) => {
                    role_exists(proto, &sd.from)?;
                    role_exists(proto, &sd.to)?;
                }
            }
        }
    }
    for v in &proto.verifies {
        if let Some(r) = &v.role {
            role_exists(proto, r)?;
        }
    }
    if let Some(why) = super::state::outside(proto).or_else(|| super::bytes::outside(proto)) {
        let verdict = Verdict::Unknown(format!("not analysed: {why}"));
        return Ok(AttackReport::unsearched(proto, &verdict));
    }
    let prims = symmetric::uses_primitives(proto);
    let slots = send_slots(proto);
    let gen_name = proto
        .groups
        .first()
        .map_or_else(|| "G".into(), |g| g.generator.name.clone());
    let nslots = slots.len();
    let total_slots = nslots * settings.sessions;
    let menu = |k: usize| -> Vec<Opt<F>> {
        let session = k / nslots.max(1);
        if settings.interleave {
            interleaved_options(session, settings.sessions)
        } else {
            options_for(session, settings.passive)
        }
    };
    let radices: Vec<usize> = (0..total_slots).map(|k| menu(k).len()).collect();
    let mut total: u128 = 1;
    for r in &radices {
        total = total.saturating_mul(*r as u128);
        if total > u64::MAX as u128 {
            break;
        }
    }
    let exhaustive = total <= options.budget as u128;
    let configs = if exhaustive {
        total as usize
    } else {
        options.budget
    };
    let relay = (settings.interleave && !exhaustive)
        .then(|| (settings.sessions as u128).checked_pow(total_slots as u32))
        .flatten()
        .filter(|n| *n <= options.budget as u128 / 2)
        .map_or(0, |n| n as usize);

    let mut results: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
    let mut notes: Vec<String> = Vec::new();
    let mut forgeries: Vec<Vec<Forgery>> = vec![Vec::new(); proto.goals.len()];
    let mut compromised: Vec<Option<Compromised>> = vec![None; proto.goals.len()];
    let no_corrupt = BTreeSet::new();

    {
        let base = match src.run(rng, settings.sessions, &[] as &[Opt<F>], None, None) {
            Ok(run) => run,
            Err(mut err) => {
                if let Some(b) = shadowed_generator_binding(proto) {
                    let name = &b.name.name;
                    err.message =
                        format!("binding `{name}` shadows the generator `{name}` ({err})");
                }
                return Err(err.diagnostic(proto.span));
            }
        };
        for leak in proto.threat.iter().flat_map(|t| &t.leaks) {
            if targets(&base, &leak.owner.name, &leak.var.name).is_empty() {
                return Err(never_holds(&leak.owner, &leak.var));
            }
        }
        for ((g, t), compromised) in proto.goals.iter().zip(&timing).zip(&mut compromised) {
            *compromised = t.compromised(&g.kind, &base.longterm);
            match &g.kind {
                GoalKind::Secrecy { owner, var, .. }
                | GoalKind::ZeroKnowledge { owner, var }
                | GoalKind::Soundness { owner, var, .. } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(never_holds(owner, var));
                    }
                }
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    ..
                } => {
                    for v in vars {
                        for r in [verifier, peer] {
                            if base.envs[0]
                                .get(&r.name)
                                .and_then(|e| e.get(&v.name))
                                .is_none()
                            {
                                return Err(never_holds(r, v));
                            }
                        }
                    }
                }
                GoalKind::Never { .. } => {}
            }
        }
    }

    let late_corrupt = |role: &str| {
        settings
            .timed_corrupt
            .iter()
            .find(|(r, ..)| r == role)
            .map(|(r, step, _)| {
                format!("{r} is corrupted after step {step}, before any role accepts")
            })
    };
    for (i, g) in proto.goals.iter().enumerate() {
        match &g.kind {
            GoalKind::ZeroKnowledge { .. } => results[i] = Some(Verdict::Unsupported(
                "simulator construction is not implemented yet; the goal parses but is not checked"
                    .into(),
            )),
            GoalKind::Never { .. } => {
                results[i] = Some(Verdict::Unsupported(
                    "trace predicates are not implemented yet; the goal parses but is not checked"
                        .into(),
                ));
            }
            GoalKind::Secrecy { owner, .. } if settings.corrupt.contains(&owner.name) => {
                results[i] = Some(Verdict::Vacuous(format!(
                    "{} is corrupted by the threat model",
                    owner.name
                )));
            }
            GoalKind::Agreement { peer, verifier, .. }
                if settings.corrupt.contains(&peer.name)
                    || settings.corrupt.contains(&verifier.name) =>
            {
                results[i] = Some(Verdict::Vacuous(
                    "a corrupted role takes part in the goal".into(),
                ));
            }
            GoalKind::Agreement { peer, verifier, .. } => {
                results[i] = late_corrupt(&peer.name)
                    .or_else(|| late_corrupt(&verifier.name))
                    .map(Verdict::Vacuous);
            }
            GoalKind::Secrecy { timed: Some(t), .. } if t.healing && settings.interleave => {
                results[i] = Some(Verdict::Unknown(
                    "a `healing` goal is decided over the sequential schedule only, where the deliveries after the corruption are known".into(),
                ));
            }
            _ => {}
        }
    }

    let active_goal_count = results.iter().filter(|r| r.is_none()).count().max(1);
    let per_goal_work = MAX_ATTACK_WORK / active_goal_count;
    let goal_work: Vec<WorkBudget> = (0..proto.goals.len())
        .map(|_| WorkBudget::new(per_goal_work))
        .collect();

    let mut menu_explored = 0usize;
    let mut product_cut = vec![false; proto.goals.len()];
    let static_gap = symmetric::static_gap(proto);
    let mut fragment_cut: Vec<Option<String>> = proto
        .goals
        .iter()
        .map(|g| match g.kind {
            GoalKind::Secrecy { .. } => static_gap.clone(),
            _ => None,
        })
        .collect();
    let coverage_gap: Vec<Option<String>> = proto
        .goals
        .iter()
        .map(|g| src.agreement_coverage_gap(&g.kind))
        .collect();
    let mut tag_bindings: Vec<Option<TagBinding>> = proto
        .goals
        .iter()
        .map(|g| match &g.kind {
            GoalKind::Agreement {
                verifier,
                peer,
                vars,
                injective,
            } if settings.sessions == 1
                && !settings.passive
                && settings.corrupt.is_empty()
                && settings.leaks.is_empty()
                && settings.grants.is_empty() =>
            {
                let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
                let goal = Agreement {
                    verifier: &verifier.name,
                    peer: &peer.name,
                    vars: &names,
                    injective: *injective,
                };
                src.tag_binding(&goal)
            }
            _ => None,
        })
        .collect();
    let declared = Declared::of(proto).filter(|_| settings.interleave);
    let mut rejected: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
    let tape = prims.then(|| {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        seed
    });
    for idx in 0..configs {
        if results
            .iter()
            .enumerate()
            .zip(&proto.goals)
            .all(|((i, r), g)| {
                r.is_some()
                    || matches!(g.kind, GoalKind::Soundness { .. })
                    || (matches!(g.kind, GoalKind::Secrecy { .. })
                        && product_cut[i]
                        && goal_work[i].exhausted())
            })
        {
            break;
        }
        let mut config = vec![Opt::<F>::Honest; total_slots];
        if idx > 0 {
            if exhaustive || idx < relay {
                let mut n = idx;
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = menu(k);
                    let radix = if idx < relay {
                        settings.sessions
                    } else {
                        opts.len()
                    };
                    *slot = opts[n % radix].clone();
                    n /= radix;
                }
            } else {
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = menu(k);
                    *slot = opts[(rng.next_u64() as usize) % opts.len()].clone();
                }
            }
        }
        let mut taped = tape.map(Sha256CtrDrbg::new);
        let mut draws: &mut dyn CryptoRngCore = match &mut taped {
            Some(taped) => taped,
            None => &mut *rng,
        };
        let run = if settings.interleave {
            let source = |k: usize| match config[k] {
                Opt::Replay(j) => Some(j * nslots + k % nslots),
                _ => None,
            };
            let events =
                schedule::interleaved(proto, settings.sessions, source).ok_or_else(|| {
                    Diagnostic::error(
                        codes::SIMULATION,
                        "an interleaved configuration has no schedule",
                        proto.span,
                    )
                })?;
            src.run_on(&mut draws, settings.sessions, &config, None, None, &events)
        } else {
            src.run(&mut draws, settings.sessions, &config, None, None)
        }
        .map_err(|err| err.diagnostic(proto.span))?;
        menu_explored += 1;
        for (i, g) in proto.goals.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            let found = match &g.kind {
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                    ..
                } => {
                    if goal_work[i].exhausted() {
                        product_cut[i] = true;
                        continue;
                    }
                    if !timing[i].honest_after(&config) {
                        continue;
                    }
                    let spec = KnowledgeSpec {
                        corrupt: &settings.corrupt,
                        leaks: &settings.leaks,
                        forward: *forward,
                        timed: &timing[i].grants,
                    };
                    let (found, cut, gap) =
                        check_secrecy(&run, &spec, &owner.name, &var.name, goal_work[i].clone());
                    if cut {
                        product_cut[i] = true;
                    }
                    if found.is_none() && gap.is_some() {
                        fragment_cut[i] = gap;
                    }
                    found
                }
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                } => {
                    if let Some(b) = &mut tag_bindings[i] {
                        let spec = KnowledgeSpec {
                            corrupt: &settings.corrupt,
                            leaks: &settings.leaks,
                            forward: false,
                            timed: &settings.grants,
                        };
                        b.keys.retain(|k| {
                            let (found, cut, gap) =
                                check_secrecy(&run, &spec, &verifier.name, k, goal_work[i].clone());
                            found.is_none() && !cut && gap.is_none()
                        });
                    }
                    let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
                    check_agreement(&run, &verifier.name, &peer.name, &names, *injective)
                }
                _ => None,
            };
            if let (Some(d), Some(Verdict::Violated { attack_trace, .. })) = (&declared, &found)
                && d.check(src, &g.kind, attack_trace).is_err()
            {
                rejected[i] = rejected[i].take().or(found);
                continue;
            }
            if found.is_some() {
                results[i] = found;
            }
        }
    }

    let mut secrecy_extra = 0usize;
    let mut secrecy_extra_cap_hit = false;
    let secrecy_cap = options.budget.min(MAX_SECRECY_EXTRA);
    let pending_secrecy = |results: &[Option<Verdict>]| {
        proto.goals.iter().enumerate().any(|(i, g)| {
            results[i].is_none()
                && matches!(g.kind, GoalKind::Secrecy { .. })
                && !goal_work[i].exhausted()
        })
    };
    if !settings.passive && derived_terms_allowed(proto) && pending_secrecy(&results) {
        let constants = secrecy_constants(proto);
        let honest_config = vec![Opt::<F>::Honest; total_slots];
        if let Ok(honest) = src.run(rng, settings.sessions, &honest_config, None, None) {
            let slot_info: Vec<(usize, String, bool)> = honest
                .wires
                .iter()
                .filter(|w| matches!(w.sent.val, Value::Scalar(_) | Value::Point(_)))
                .map(|w| {
                    (
                        w.slot_index,
                        w.var.clone(),
                        matches!(w.sent.val, Value::Point(_)),
                    )
                })
                .collect();
            let mut attempts = 0usize;
            'slots: for (k, var, is_point) in slot_info {
                if k >= total_slots {
                    continue;
                }
                for c in &constants {
                    if !pending_secrecy(&results) {
                        break 'slots;
                    }
                    if attempts >= secrecy_cap {
                        secrecy_extra_cap_hit = true;
                        break 'slots;
                    }
                    attempts += 1;
                    let d = constant_deriv(&var, is_point, *c, &gen_name);
                    let mut config = vec![Opt::<F>::Honest; total_slots];
                    config[k] = Opt::Derived(d.clone());
                    let Ok(run) = src.run(rng, settings.sessions, &config, None, None) else {
                        continue;
                    };
                    secrecy_extra += 1;
                    for (i, g) in proto.goals.iter().enumerate() {
                        if results[i].is_some() {
                            continue;
                        }
                        let GoalKind::Secrecy {
                            owner,
                            var,
                            forward,
                            ..
                        } = &g.kind
                        else {
                            continue;
                        };
                        if goal_work[i].exhausted() {
                            product_cut[i] = true;
                            continue;
                        }
                        if !timing[i].honest_after(&config) {
                            continue;
                        }
                        let spec = KnowledgeSpec {
                            corrupt: &settings.corrupt,
                            leaks: &settings.leaks,
                            forward: *forward,
                            timed: &timing[i].grants,
                        };
                        let (found, cut, gap) = check_secrecy(
                            &run,
                            &spec,
                            &owner.name,
                            &var.name,
                            goal_work[i].clone(),
                        );
                        if cut {
                            product_cut[i] = true;
                        }
                        if found.is_none() && gap.is_some() {
                            fragment_cut[i] = gap;
                        }
                        if let Some(found) = found {
                            match found {
                                Verdict::Violated {
                                    summary,
                                    trace,
                                    attack_trace,
                                    ..
                                } => {
                                    let how = d.describe();
                                    results[i] = Some(Verdict::Violated {
                                        summary: format!("{summary}; attacker delivered {how}"),
                                        trace,
                                        derivation: vec![how],
                                        attack_trace,
                                    });
                                }
                                other => results[i] = Some(other),
                            }
                        }
                    }
                }
            }
        }
    }

    let mut masked = vec![false; proto.goals.len()];
    let pending: Vec<(usize, &str, &str, bool)> = proto
        .goals
        .iter()
        .enumerate()
        .filter(|(i, _)| results[*i].is_none())
        .filter_map(|(i, g)| match &g.kind {
            GoalKind::Secrecy {
                owner,
                var,
                forward,
                ..
            } => Some((i, owner.name.as_str(), var.name.as_str(), *forward)),
            _ => None,
        })
        .collect();
    if !settings.passive && !pending.is_empty() {
        let own_view = settings.corrupt.is_empty() && settings.leaks.is_empty();
        let goals: Vec<(&str, &str, bool)> = pending
            .iter()
            .map(|(i, owner, var, forward)| {
                (
                    *owner,
                    *var,
                    own_view && !forward && timing[*i].grants.is_empty(),
                )
            })
            .collect();
        let budgets: Vec<WorkBudget> = pending.iter().map(|p| goal_work[p.0].clone()).collect();
        let facts = delivery_facts(proto, src, rng, settings.sessions, &goals, &budgets);
        for (&(i, owner, var, forward), f) in pending.iter().zip(facts) {
            masked[i] = f.masked && !settings.interleave;
            for c in f.candidates {
                if results[i].is_some() {
                    break;
                }
                let mut config = vec![Opt::<F>::Honest; total_slots];
                for (k, d) in &c {
                    if let Some(slot) = config.get_mut(*k) {
                        *slot = Opt::Derived(d.clone());
                    }
                }
                if !timing[i].honest_after(&config) {
                    continue;
                }
                let Ok(run) = src.run(rng, settings.sessions, &config, None, None) else {
                    continue;
                };
                let spec = KnowledgeSpec {
                    corrupt: &settings.corrupt,
                    leaks: &settings.leaks,
                    forward,
                    timed: &timing[i].grants,
                };
                let (found, cut, gap) =
                    check_secrecy(&run, &spec, owner, var, goal_work[i].clone());
                product_cut[i] |= cut;
                if found.is_none() && gap.is_some() {
                    fragment_cut[i] = gap;
                }
                results[i] = found.map(|v| match v {
                    Verdict::Violated {
                        summary,
                        trace,
                        attack_trace,
                        ..
                    } => {
                        let how: Vec<String> = c.iter().map(|(_, d)| d.describe()).collect();
                        Verdict::Violated {
                            summary: format!("{summary}; attacker delivered {}", how.join(", ")),
                            trace,
                            derivation: how,
                            attack_trace,
                        }
                    }
                    other => other,
                });
            }
        }
    }

    let shielded: Vec<bool> = proto
        .goals
        .iter()
        .enumerate()
        .map(|(i, g)| match &g.kind {
            GoalKind::Secrecy {
                owner,
                var,
                forward,
                ..
            } if results[i].is_none()
                && !masked[i]
                && !settings.passive
                && !settings.interleave
                && !prims
                && timing[i].grants.is_empty()
                && super::coverage::secrecy_coverage_gap(proto).is_some() =>
            {
                let work = goal_work[i].clone();
                certify(proto, src, rng, &owner.name, &var.name, *forward, work).is_ok()
            }
            _ => false,
        })
        .collect();

    let mut deriv_state: Vec<DerivState> = vec![DerivState::NotRun; proto.goals.len()];
    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Agreement {
            verifier,
            peer,
            vars,
            injective,
        } = &g.kind
        else {
            continue;
        };
        if matches!(
            results[i],
            Some(Verdict::Vacuous(_) | Verdict::Unsupported(_))
        ) {
            continue;
        }
        if let Err(reason) = src.in_fragment(&verifier.name) {
            deriv_state[i] = DerivState::NotApplicable(reason);
            continue;
        }
        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        let spec = KnowledgeSpec {
            corrupt: &settings.corrupt,
            leaks: &settings.leaks,
            forward: false,
            timed: &settings.grants,
        };
        let mut state = DerivState::Tried { free_hashes: 0 };
        for target in 0..settings.sessions {
            match derive_for_session(
                proto,
                src,
                rng,
                settings.sessions,
                &spec,
                &verifier.name,
                &peer.name,
                &names,
                *injective,
                target,
                goal_work[i].clone(),
            ) {
                DerivOutcome::Found(deliveries, text) => {
                    let mut config = vec![Opt::<F>::Honest; total_slots];
                    for (k, opt) in deliveries {
                        if k < config.len() {
                            config[k] = opt;
                        }
                    }
                    let Ok(run) = src.run(rng, settings.sessions, &config, None, None) else {
                        if matches!(state, DerivState::Tried { .. }) {
                            state = DerivState::Stopped(
                                "a derived delivery could not be replayed on the final run".into(),
                            );
                        }
                        continue;
                    };
                    if !agreement_violated_target(
                        &run,
                        &verifier.name,
                        &peer.name,
                        &names,
                        *injective,
                        target,
                    ) {
                        if matches!(state, DerivState::Tried { .. }) {
                            state = DerivState::Stopped(
                                "a derived delivery accepted but no longer violated agreement on the target session".into(),
                            );
                        }
                        continue;
                    }
                    let detail: Vec<String> = names
                        .iter()
                        .map(|n| {
                            let d = run.envs[target][&verifier.name]
                                .get(n)
                                .map(|d| d.val.display())
                                .unwrap_or_default();
                            format!("{n} = {d}")
                        })
                        .collect();
                    let peer_matches = (0..settings.sessions).any(|p| {
                        names.iter().all(|n| {
                            match (
                                run.envs[target][&verifier.name].get(n),
                                run.envs[p][&peer.name].get(n),
                            ) {
                                (Some(a), Some(b)) => a.val == b.val,
                                _ => false,
                            }
                        })
                    });
                    let summary = format!(
                        "{} (session {}) accepted with {{{}}} but {}{} session ran with those values",
                        verifier.name,
                        target,
                        detail.join(", "),
                        if *injective && peer_matches {
                            "no distinct "
                        } else {
                            "no "
                        },
                        peer.name
                    );
                    results[i] = Some(
                        if let Some(Verdict::Violated {
                            summary: old,
                            trace,
                            attack_trace,
                            derivation,
                        }) = results[i].take()
                        {
                            let shown = Forgery {
                                summary: old.clone(),
                                derivation,
                            };
                            let other = Forgery {
                                summary,
                                derivation: text.clone(),
                            };
                            forgeries[i] = vec![shown, other];
                            Verdict::Violated {
                                summary: format!(
                                    "{old}; a derivation search independently confirmed a forgery for the same goal: {}",
                                    text.join(", ")
                                ),
                                trace,
                                derivation: text,
                                attack_trace,
                            }
                        } else {
                            let env = &run.envs[target][&verifier.name];
                            let values = names
                                .iter()
                                .filter_map(|n| Some((n.clone(), env.get(n)?.val.clone())))
                                .collect();
                            let claim = AttackClaim::AgreementViolated {
                                verifier: verifier.name.clone(),
                                peer: peer.name.clone(),
                                session: target,
                                injective: *injective,
                                values,
                            };
                            Verdict::Violated {
                                summary,
                                trace: trace_of(&run),
                                derivation: text,
                                attack_trace: attack_trace(&run, claim),
                            }
                        },
                    );
                    state = DerivState::Found;
                    break;
                }
                DerivOutcome::NoAttack { free_hashes } => {
                    if let DerivState::Tried { free_hashes: n } = &mut state {
                        *n = (*n).max(free_hashes);
                    }
                }
                DerivOutcome::BudgetCut(why) => {
                    if !matches!(state, DerivState::Found | DerivState::BudgetCut(_)) {
                        state = DerivState::BudgetCut(why);
                    }
                }
                DerivOutcome::Stopped(why) => {
                    if matches!(state, DerivState::Tried { .. }) {
                        state = DerivState::Stopped(why);
                    }
                }
            }
        }
        deriv_state[i] = state;
    }

    let spec = KnowledgeSpec {
        corrupt: &settings.corrupt,
        leaks: &settings.leaks,
        forward: false,
        timed: &settings.grants,
    };
    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Agreement {
            verifier,
            peer,
            vars,
            injective,
        } = &g.kind
        else {
            continue;
        };
        if results[i].is_some() || settings.passive || deriv_state[i].covered() {
            continue;
        }
        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        let oracle = Oracle {
            src,
            sessions: settings.sessions,
            spec: &spec,
            goal: Agreement {
                verifier: &verifier.name,
                peer: &peer.name,
                vars: &names,
                injective: *injective,
            },
            budget: goal_work[i].clone(),
        };
        results[i] = oracle.attack::<_, F>(rng, options.budget.min(MAX_ORACLE_CONFIGS));
    }

    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Soundness {
            verifier,
            owner,
            var,
        } = &g.kind
        else {
            continue;
        };
        if settings.corrupt.contains(&verifier.name) {
            results[i] = Some(Verdict::Vacuous(format!(
                "{} is corrupted by the threat model",
                verifier.name
            )));
            continue;
        }
        if let Some(why) = late_corrupt(&verifier.name) {
            results[i] = Some(Verdict::Vacuous(why));
            continue;
        }
        let shape = src.analyze_soundness(&verifier.name, &owner.name, &var.name);
        if shape.gate != SoundnessGate::Pass {
            match forge_soundness(
                proto,
                src,
                rng,
                &verifier.name,
                &owner.name,
                &var.name,
                &shape,
            ) {
                Some(attack) => {
                    results[i] = Some(attack);
                }
                None => {
                    results[i] = Some(Verdict::Unknown(format!(
                        "soundness declined: {}; no forger could construct a confirming transcript",
                        shape.gate.reason()
                    )));
                }
            }
            continue;
        }
        let honest = src
            .run(rng, settings.sessions, &[] as &[Opt<F>], None, None)
            .map_err(|err| err.diagnostic(proto.span))?;
        if let Some(why) = src.special_soundness(&honest, &verifier.name, &owner.name, &var.name) {
            results[i] = Some(Verdict::Holds(why));
            continue;
        }
        let config: Vec<Opt<F>> = (0..2 * nslots)
            .map(|k| {
                if k >= nslots && slots[k - nslots].1 == owner.name {
                    Opt::Chosen
                } else {
                    Opt::Honest
                }
            })
            .collect();
        let run = src
            .run(rng, 2, &config, Some(&owner.name), None)
            .map_err(|err| err.diagnostic(proto.span))?;
        if !run.accepted[0].contains(&verifier.name) {
            results[i] = Some(Verdict::Unknown(format!(
                "the honest run is not accepted by {}; nothing to extract from",
                verifier.name
            )));
            continue;
        }
        let spec = KnowledgeSpec {
            corrupt: &no_corrupt,
            leaks: &[],
            forward: false,
            timed: &[],
        };
        let know = build_knowledge_with_budget(&run, &spec, goal_work[i].clone());
        if let Err(why) = two_session_facts(&shape, &run, &verifier.name, &owner.name) {
            results[i] = Some(Verdict::Unknown(format!("soundness declined: {why}")));
            continue;
        }
        let target = run
            .longterm
            .get(&owner.name)
            .and_then(|e| e.get(&var.name))
            .cloned()
            .or_else(|| {
                run.envs[0]
                    .get(&owner.name)
                    .and_then(|e| e.get(&var.name))
                    .cloned()
            });
        let Some(target) = target else {
            results[i] = Some(Verdict::Unknown(format!(
                "{} never holds a value named `{}` in the extractor run",
                owner.name, var.name
            )));
            continue;
        };
        results[i] = Some(if know.derivable(&target.sym) {
            Verdict::Unknown(format!(
                "the extractor recovers {}.{} from two honest transcripts, but the verify block is outside the special-soundness rule, which alone covers a cheating prover",
                owner.name, var.name
            ))
        } else if know.is_truncated() {
            product_cut[i] = true;
            Verdict::Unknown(format!(
                "undecided: the extractor's check needs the scalar product closure, which hit its budget ({})",
                product_bounds()
            ))
        } else {
            Verdict::Violated {
                summary: format!(
                    "no extractor: two accepting transcripts that share {}'s nonces but differ in its challenge do not determine {}.{}",
                    owner.name, owner.name, var.name
                ),
                trace: trace_of(&run),
                derivation: Vec::new(),
                attack_trace: attack_trace(
                    &run,
                    AttackClaim::NoExtractor {
                        verifier: verifier.name.clone(),
                        owner: owner.name.clone(),
                        var: var.name.clone(),
                    },
                ),
            }
        });
    }

    for (r, x) in results.iter_mut().zip(rejected) {
        if r.is_none() {
            *r = x;
        }
    }
    let attacker_delivers = !settings.passive && total_slots > 0;
    let mask_proof: Vec<bool> = masked.iter().map(|m| *m && !prims).collect();
    for (i, cut) in product_cut.iter().enumerate() {
        if *cut && mask_proof[i] {
            notes.push(format!(
                "the attacker's scalar product closure hit its budget ({}); the masking argument, which does not rely on the closure, still applies to `{}`",
                product_bounds(),
                describe(&proto.goals[i])
            ));
        } else if *cut {
            notes.push(format!(
                "the attacker's scalar product closure hit its budget ({}); `{}` is reported UNKNOWN rather than deciding the goal while its product closure is incomplete",
                product_bounds(),
                describe(&proto.goals[i])
            ));
        }
    }
    if secrecy_extra_cap_hit {
        notes.push(format!(
            "the secrecy constant-delivery search hit its budget ({secrecy_cap} deliveries); unresolved secrecy goals are reported UNKNOWN rather than HOLDS"
        ));
    }
    let work = format!(
        "{per_goal_work} work units ({MAX_ATTACK_WORK} split across {active_goal_count} active goal(s))"
    );
    let menu_bounds = if settings.interleave {
        format!(
            "{} interleaved session(s), active network, {} input strategies/slot, {} configuration(s) {}, one schedule each, {work}",
            settings.sessions,
            3 + settings.sessions,
            menu_explored,
            if exhaustive {
                "(exhaustive)"
            } else if relay > 0 {
                "(every relay-only configuration, then a random sample)"
            } else {
                "(random sample)"
            }
        )
    } else {
        format!(
            "{} session(s), {} network, {} input strategies/slot, {} configuration(s) {}, {work}",
            settings.sessions,
            if settings.passive {
                "passive"
            } else {
                "active"
            },
            if settings.passive {
                1
            } else {
                4 + settings.sessions.saturating_sub(1)
            },
            menu_explored,
            if exhaustive {
                "(exhaustive)"
            } else {
                "(random sample)"
            }
        )
    };
    for (g, st) in proto.goals.iter().zip(&deriv_state) {
        match st {
            DerivState::BudgetCut(why) => notes.push(format!(
                "the best-effort derivation search for `{}` hit a budget: {why}",
                describe(g)
            )),
            DerivState::Stopped(why) => notes.push(format!(
                "the best-effort derivation search for `{}` stopped early: {why}",
                describe(g)
            )),
            DerivState::NotApplicable(why) => notes.push(format!(
                "derivation search not applied for `{}`: {why}",
                describe(g)
            )),
            DerivState::Tried { free_hashes } if *free_hashes > 0 => notes.push(format!(
                "the derivation search for `{}` treated {free_hashes} hash(es) of a delivered value as free (hash.free/1): each equals a hash of the run with equal arguments or is a fresh oracle answer, and it solved every case",
                describe(g)
            )),
            _ => {}
        }
    }
    let sessions_work = format!("{} session(s), {work}", settings.sessions);
    let searched = Basis::Search {
        sessions: settings.sessions,
        configurations: menu_explored,
        exhaustive: exhaustive && menu_explored == configs,
    };
    let bases: Vec<Option<Basis>> = (results.iter().zip(&proto.goals))
        .map(|(result, goal)| match (result, &goal.kind) {
            (None, _) => Some(searched),
            (Some(Verdict::Holds(_)), GoalKind::Soundness { .. }) => {
                Some(Basis::Rule(super::SPECIAL_SOUNDNESS))
            }
            _ => None,
        })
        .collect();
    let mut results: Vec<GoalResult> = results
        .into_iter()
        .zip(&proto.goals)
        .map(|(r, g)| {
            r.map(|v| match (&g.kind, v) {
                (GoalKind::Soundness { .. }, v @ Verdict::Holds(_)) => {
                    v.within(super::PROOF_RULE)
                }
                (GoalKind::Soundness { .. }, v) => v.within(&work),
                (_, v) => v.within(&sessions_work),
            })
        })
        .enumerate()
        .map(|(i, r)| {
            let (g, st, cut) = (&proto.goals[i], &deriv_state[i], &product_cut[i]);
            let (fragment, coverage) = (&fragment_cut[i], &coverage_gap[i]);
            let verdict = r.unwrap_or_else(|| {
                let methods_secrecy = matches!(g.kind, GoalKind::Secrecy { .. }) && secrecy_extra > 0;
                if *cut && !mask_proof[i] {
                    return Verdict::Unknown(format!(
                        "no attack found, but the scalar product closure hit its budget ({}): {menu_bounds}",
                        product_bounds()
                    ));
                }
                if let Some(why) = fragment.as_ref().filter(|_| !mask_proof[i]) {
                    let closure = match prims {
                        true => "the attacker's closure",
                        false => "the affine closure",
                    };
                    return Verdict::Unknown(format!(
                        "no attack found, but {closure} cannot be shown complete for this goal: {why}: {menu_bounds}"
                    ));
                }
                if let Some(why) = &coverage {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search does not cover this goal: {why}: {menu_bounds}"
                    ));
                }
                if exhaustive
                    && !st.covered()
                    && let Some(b) = tag_bindings[i].as_ref().filter(|b| b.holds())
                {
                    return Verdict::Holds(format!(
                        "no attack found, and {}: {menu_bounds}",
                        b.describe()
                    ));
                }
                if matches!(g.kind, GoalKind::Agreement { .. })
                    && attacker_delivers
                    && let DerivState::NotApplicable(why) = st
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the derivation search does not cover this protocol ({why}) and the per-slot menu cannot synthesise an attacker-computed delivery: {menu_bounds}"
                    ));
                }
                if matches!(g.kind, GoalKind::Agreement { .. })
                    && attacker_delivers
                    && let DerivState::Stopped(why) | DerivState::BudgetCut(why) = st
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the derivation search stopped early ({why}): {menu_bounds}"
                    ));
                }
                if matches!(g.kind, GoalKind::Secrecy { .. })
                    && !settings.passive
                    && !masked[i]
                    && !shielded[i]
                    && let Some(why) = src.secrecy_coverage_gap()
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search does not cover this goal: {why}: {menu_bounds}"
                    ));
                }
                if matches!(g.kind, GoalKind::Secrecy { .. })
                    && !settings.passive
                    && let Some(why) = super::bytes::structured_delivery(proto)
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search does not cover this goal: {why}: {menu_bounds}"
                    ));
                }
                if secrecy_extra_cap_hit && matches!(g.kind, GoalKind::Secrecy { .. }) {
                    return Verdict::Unknown(format!(
                        "no attack found, but the secrecy constant-delivery search hit its budget ({secrecy_cap} deliveries): {menu_bounds}"
                    ));
                }
                if !exhaustive {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search was sampled: {menu_bounds}"
                    ));
                }
                let mut bounds = menu_bounds.clone();
                if methods_secrecy {
                    bounds.push_str(
                        ", plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)",
                    );
                }
                if !attacker_delivers && !settings.passive {
                    bounds.push_str(
                        ", and no step sends a message, so that configuration is every attacker strategy",
                    );
                }
                if shielded[i] {
                    bounds.push_str(
                        ", and every delivery reaches the attacker only through a hash, so no choice of deliveries reveals the target (shield certificate S0-S4)",
                    );
                }
                if masked[i] {
                    bounds.push_str(
                        ", and every scalar the attacker observes carries a fresh draw of its own, so no choice of deliveries reveals the target",
                    );
                }
                if matches!(
                    st,
                    DerivState::Tried { .. }
                        | DerivState::Stopped(_)
                        | DerivState::BudgetCut(_)
                        | DerivState::Found
                ) {
                    bounds.push_str(
                        ", plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions",
                    );
                }
                Verdict::Holds(format!("no attack found within bounds: {bounds}"))
            });
            GoalResult {
                basis: bases[i],
                compromised: compromised[i].take(),
                forgeries: std::mem::take(&mut forgeries[i]),
                ..GoalResult::new(describe(g), g.span, verdict)
            }
        })
        .collect();
    if super::bytes::builds(proto) {
        for (r, g) in results.iter_mut().zip(&proto.goals) {
            let Verdict::Holds(m) = &r.verdict else {
                continue;
            };
            let decided = match g.kind {
                GoalKind::Secrecy { .. } => true,
                GoalKind::Agreement { .. } => settings.passive,
                _ => false,
            };
            if !decided {
                r.verdict = Verdict::Unknown(format!(
                    "{m}; but the protocol builds byte strings, and only secrecy is decided over the `bytes/1` theory"
                ));
            }
        }
    }
    if settings.interleave {
        for (r, g) in results.iter_mut().zip(&proto.goals) {
            let Verdict::Holds(m) = &r.verdict else {
                continue;
            };
            let why = match &g.kind {
                GoalKind::Agreement { .. } => "the derivation search and the oracle run on the sequential schedule only, so their miss is no evidence once sessions interleave".to_string(),
                GoalKind::Secrecy { .. } if settings.sessions > MAX_INTERLEAVED_SESSIONS => {
                    format!("interleaving is decided for at most {MAX_INTERLEAVED_SESSIONS} sessions")
                }
                _ => continue,
            };
            r.verdict = Verdict::Unknown(format!("{m}; but {why}"));
        }
    }
    let corrupt_at = settings.timed_corrupt.iter().map(|(.., at)| *at).min();
    for ((r, t), g) in results.iter_mut().zip(&timing).zip(&proto.goals) {
        if !matches!(g.kind, GoalKind::Secrecy { .. }) {
            continue;
        }
        let labels: Vec<String> = settings
            .timed_corrupt
            .iter()
            .map(|(role, step, _)| format!("{role} corrupted after step {step}"))
            .chain(t.label.clone())
            .collect();
        if !labels.is_empty() {
            let l = labels.join("; ");
            match &mut r.verdict {
                Verdict::Violated { summary, .. } => summary.push_str(&format!(" ({l})")),
                Verdict::Holds(m) | Verdict::Unknown(m) => m.push_str(&format!("; timed: {l}")),
                _ => {}
            }
        }
        let Verdict::Holds(m) = &r.verdict else {
            continue;
        };
        let chosen_until = match settings.passive {
            true => 0,
            false => t.heal_at.unwrap_or(total_slots),
        };
        let compromised = corrupt_at.into_iter().chain(t.forward_at).min();
        let timed = !t.grants.is_empty() || t.forward_at.is_some() || t.heal_at.is_some();
        let why = if settings.interleave && timed {
            "timed compromise is placed on the sequential schedule only".to_string()
        } else if let Some(at) = compromised.filter(|at| *at < chosen_until) {
            format!(
                "the attacker holds compromised keys from slot {at} on and may forge a later delivery with them, which the search does not synthesise"
            )
        } else if let Some(why) = &settings.inexact {
            why.clone()
        } else if t.inexact {
            "the `healing` corruption rebinds a value across its step, so the state it reveals is not exact".to_string()
        } else {
            continue;
        };
        r.verdict = Verdict::Unknown(format!("{m}; but {why}"));
    }
    if let Some(d) = Declared::of(proto) {
        for (r, g) in results.iter_mut().zip(&proto.goals) {
            d.settle(src, &g.kind, r, &sessions_work);
        }
    }
    let rom = proto.threat.as_ref().is_some_and(|t| t.rom_programmable);
    let shapes = super::concurrency::shapes(proto);
    if let Some((_, shape)) = shapes.first() {
        let lifted = settings.interleave
            && exhaustive
            && settings.sessions <= MAX_INTERLEAVED_SESSIONS
            && !prims
            && settings.corrupt.is_empty()
            && settings.leaks.is_empty()
            && settings.grants.is_empty()
            && super::concurrency::ros_risk(proto).is_none();
        for (r, g) in results.iter_mut().zip(&proto.goals) {
            if !matches!(
                g.kind,
                GoalKind::Agreement { .. } | GoalKind::Soundness { .. }
            ) {
                continue;
            }
            if let Verdict::Holds(m) = &mut r.verdict {
                if lifted {
                    m.push_str(&format!("; {} ({shape})", super::concurrency::LIFTED));
                    continue;
                }
                r.verdict =
                    Verdict::Unknown(format!("{m}; but {} ({shape})", super::concurrency::REASON));
            }
            if rom && !lifted && matches!(r.verdict, Verdict::Unknown(_)) {
                notes.push(super::concurrency::ros_note(&r.goal, shape));
            }
        }
    }
    if rom {
        for r in &mut results {
            if let Verdict::Holds(m) = &r.verdict {
                r.verdict = Verdict::Unknown(format!(
                    "{m}; but `rom programmable` is an analysis abstraction that never gives HOLDS (attack README §4.6)"
                ));
            }
        }
    }
    if prims {
        for (r, g) in results.iter_mut().zip(&proto.goals) {
            symmetric::settle(proto, &g.kind, &mut r.verdict, options.schemes.is_some());
        }
    }
    let gap = src.gap();
    if let Some(gap) = &gap {
        for r in &mut results {
            if let Verdict::Holds(m) | Verdict::Vacuous(m) = &r.verdict {
                r.verdict = Verdict::Unknown(format!("{m}; but {gap}"));
            }
        }
    }
    let narrow = std::cell::OnceCell::new();
    for (result, goal) in results.iter_mut().zip(&proto.goals) {
        if let Verdict::Holds(why) = &mut result.verdict {
            if let Some(reason) = super::low_entropy::reason(proto, &goal.kind).or_else(|| {
                narrow
                    .get_or_init(|| super::low_entropy::narrow_value(proto))
                    .clone()
            }) {
                result.verdict = Verdict::Unknown(reason);
            } else {
                why.push_str(&format!("; {}", super::low_entropy::HOLDS_ASSUMPTION));
            }
        }
    }
    results.iter_mut().for_each(GoalResult::settle);
    if proto.goals.is_empty() {
        notes.push("no goals declared; add `goal ...;` lines to check something".into());
    }
    Ok(AttackReport {
        results,
        configs: menu_explored,
        exhaustive: exhaustive && gap.is_none(),
        sessions: settings.sessions,
        notes,
        replay_required: prims && options.schemes.is_some(),
    })
}
