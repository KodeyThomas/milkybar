use std::collections::BTreeSet;

use rand_core::{CryptoRng, RngCore};

use super::bind::TagBinding;
use super::budget::{
    MAX_ATTACK_WORK, MAX_INTERLEAVED_SESSIONS, MAX_ORACLE_CONFIGS, MAX_SECRECY_EXTRA, WorkBudget,
    product_bounds,
};
use super::coverage::agreement_coverage_gap;
use super::declared::Declared;
use super::delivery::delivery_facts;
use super::deriv::{constant_deriv, secrecy_constants};
use super::fragment::in_fragment;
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
use super::{AttackClaim, AttackOptions, AttackReport, GoalResult, Verdict};
use crate::ast::{GoalKind, Ident, Protocol, RoleItem, StepItem};
use crate::codes;
use crate::group::{Field, GroupId};
use crate::span::Diagnostic;
use crate::term::Value;

struct Settings {
    sessions: usize,
    passive: bool,
    corrupt: BTreeSet<String>,
    leaks: Vec<(String, String)>,
    /// `corrupt .. after step` and `leak .. after step`, placed in time.
    grants: Vec<Grant>,
    /// The roles corrupted after a step: role, step and the first slot after it.
    timed_corrupt: Vec<(String, String, usize)>,
    /// Why a timed corruption's revealed session state is inexact, if it is.
    inexact: Option<String>,
    /// `interleave` with more than one session on an active network.
    interleave: bool,
}

/// What a secrecy goal's attacker learns beyond the threat block.
#[derive(Default)]
struct GoalTiming {
    grants: Vec<Grant>,
    /// The first slot of a `forward after` compromise.
    forward_at: Option<usize>,
    /// The first slot of a `healing` corruption: every later delivery is honest.
    heal_at: Option<usize>,
    /// What the attacker did, for an ATTACK's summary.
    label: Option<String>,
    /// The `healing` corruption's revealed state leaves out a rebound value.
    inexact: bool,
}

impl GoalTiming {
    /// Whether `config` keeps every delivery after a `healing` corruption honest.
    fn honest_after<F: Field>(&self, config: &[Opt<F>]) -> bool {
        self.heal_at
            .is_none_or(|at| config.iter().skip(at).all(|o| matches!(o, Opt::Honest)))
    }
}

/// The index of the step an `after step` names.
fn after_step(proto: &Protocol, step: &Ident) -> Result<usize, Diagnostic> {
    timed::step_index(proto, &step.name).ok_or_else(|| {
        Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("unknown step `{}`", step.name),
            step.span,
        )
    })
}

/// Run the bounded attacker search, monomorphised over the protocol's group.
pub fn attack<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let group = proto.group_profile()?.group;
    symmetric::with_schemes(options.schemes.clone(), || match group {
        GroupId::Ristretto255 => {
            attack_in::<R, curve25519_dalek::Scalar, _>(proto, &Ast(proto), options, rng)
        }
        GroupId::Secp256k1 => attack_in::<R, k256::Scalar, _>(proto, &Ast(proto), options, rng),
    })
}

/// The search over the runs `src` builds; everything else it reads from `proto`.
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
                role_exists(proto, owner)?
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

    // Resolve every role reference and reject generator shadowing before any
    // symbolic simulation can index a missing role or expand a shadowed
    // generator into an unbounded polynomial.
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
        return Ok(AttackReport {
            results: proto
                .goals
                .iter()
                .map(|g| GoalResult {
                    goal: describe(g),
                    span: g.span,
                    verdict: Verdict::Unknown(format!("not analysed: {why}")),
                })
                .collect(),
            configs: 0,
            exhaustive: false,
            sessions: settings.sessions,
            notes: Vec::new(),
            replay_required: false,
        });
    }
    let prims = symmetric::uses_primitives(proto);
    let slots = send_slots(proto);
    let gen_name = proto
        .groups
        .first()
        .map(|g| g.generator.name.clone())
        .unwrap_or_else(|| "G".into());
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
    // A sampled interleaved menu first walks every relay-only configuration
    // (each delivery honest or a copy of another session), the cross-session
    // shapes interleaving adds, while they fit in half the budget.
    let relay = (settings.interleave && !exhaustive)
        .then(|| (settings.sessions as u128).checked_pow(total_slots as u32))
        .flatten()
        .filter(|n| *n <= options.budget as u128 / 2)
        .map_or(0, |n| n as usize);

    let mut results: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
    let mut notes: Vec<String> = Vec::new();
    let no_corrupt = BTreeSet::new();

    // validate goal variables against an honest baseline run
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
        for g in &proto.goals {
            match &g.kind {
                GoalKind::Secrecy { owner, var, .. } | GoalKind::ZeroKnowledge { owner, var } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!(
                                "role `{}` never holds a value named `{}`",
                                owner.name, var.name
                            ),
                            var.span,
                        ));
                    }
                }
                GoalKind::Soundness { owner, var, .. } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            codes::UNKNOWN_NAME,
                            format!(
                                "role `{}` never holds a value named `{}`",
                                owner.name, var.name
                            ),
                            var.span,
                        ));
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
                                return Err(Diagnostic::error(
                                    codes::UNKNOWN_NAME,
                                    format!(
                                        "role `{}` never holds a value named `{}`",
                                        r.name, v.name
                                    ),
                                    v.span,
                                ));
                            }
                        }
                    }
                }
                GoalKind::Never { .. } => {}
            }
        }
    }

    // Every `verify` block runs after the last step, so a role corrupted after
    // any step is corrupted before it accepts.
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
                ))
            }
            GoalKind::Secrecy { owner, .. } if settings.corrupt.contains(&owner.name) => {
                results[i] = Some(Verdict::Vacuous(format!(
                    "{} is corrupted by the threat model",
                    owner.name
                )))
            }
            GoalKind::Agreement { peer, verifier, .. }
                if settings.corrupt.contains(&peer.name)
                    || settings.corrupt.contains(&verifier.name) =>
            {
                results[i] = Some(Verdict::Vacuous(
                    "a corrupted role takes part in the goal".into(),
                ))
            }
            GoalKind::Agreement { peer, verifier, .. } => {
                results[i] = late_corrupt(&peer.name)
                    .or_else(|| late_corrupt(&verifier.name))
                    .map(Verdict::Vacuous)
            }
            GoalKind::Secrecy {
                timed: Some(t), ..
            } if t.healing && settings.interleave => {
                results[i] = Some(Verdict::Unknown(
                    "a `healing` goal is decided over the sequential schedule only, where the deliveries after the corruption are known".into(),
                ))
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
    // The symmetric theories' text-level completeness conditions hold for
    // every run or for none (`symmetric.rs`).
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
        .map(|g| agreement_coverage_gap(proto, &g.kind))
        .collect();
    // A hash tag can settle an agreement goal in a single session, provided its
    // key stays underivable in every explored run.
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
    // A menu attack that holds only beyond the declared counts would settle
    // UNKNOWN; under `interleave` the walk keeps looking for one that holds
    // under them, and falls back to the first rejected one.
    let declared = Declared::of(proto).filter(|_| settings.interleave);
    let mut rejected: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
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
        let run = if settings.interleave {
            let source = |k: usize| match config[k] {
                Opt::Replay(j) => Some(j * nslots + k % nslots),
                _ => None,
            };
            // Every same-position copy has a schedule (README §4.2), so a
            // miss is an engine defect, never a configuration to skip.
            let events =
                schedule::interleaved(proto, settings.sessions, source).ok_or_else(|| {
                    Diagnostic::error(
                        codes::SIMULATION,
                        "an interleaved configuration has no schedule",
                        proto.span,
                    )
                })?;
            src.run_on(rng, settings.sessions, &config, None, None, &events)
        } else {
            src.run(rng, settings.sessions, &config, None, None)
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
            if let (Some(d), Some(Verdict::Attack { attack_trace, .. })) = (&declared, &found)
                && d.check(proto, &g.kind, attack_trace).is_err()
            {
                rejected[i] = rejected[i].take().or(found);
                continue;
            }
            if found.is_some() {
                results[i] = found;
            }
        }
    }

    // Secrecy is a span question rather than an acceptance condition, so it is
    // not solved for attacker terms the way forgeries are. Instead the search
    // tries delivering constants drawn from the protocol's own literals and a
    // small fixed set, one slot at a time; the bounds print how many such
    // strategies were tried.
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
                                Verdict::Attack {
                                    summary,
                                    trace,
                                    attack_trace,
                                    ..
                                } => {
                                    let how = d.describe();
                                    results[i] = Some(Verdict::Attack {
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

    // Deliveries as unknowns: a generic run, where every delivered value is a
    // marker, yields related constant deliveries the menu never tries (each
    // reported only once a concrete run derives the target) and proves secrecy
    // for the masked shape (`delivery::masked`).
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
            // Masking is shown over sequential runs only.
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
                    Verdict::Attack {
                        summary,
                        trace,
                        attack_trace,
                        ..
                    } => {
                        let how: Vec<String> = c.iter().map(|(_, d)| d.describe()).collect();
                        Verdict::Attack {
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

    // WS8 P1: a secrecy goal the cross-wire gap would leave UNKNOWN holds when
    // every delivery reaches the attacker only through hashes (`shield.rs`,
    // conditions S0-S4). Sequential runs and group and hash terms only.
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

    // Best-effort derivation-based attack finder: for each agreement goal, try
    // to solve the verifier's acceptance condition for messages drawn from the
    // span of what the attacker knows, then replay each candidate concretely.
    // A derivation is only ever reported once the replayed TARGET session
    // accepts and violates agreement; a miss is never evidence of absence and
    // never turns the menu's search into a completeness claim.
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
            Some(Verdict::Vacuous(_)) | Some(Verdict::Unsupported(_))
        ) {
            continue;
        }
        if let Err(reason) = in_fragment(proto, &verifier.name) {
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
                    // Confirm on the TARGET session itself: it must accept and
                    // the target session must violate agreement.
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
                    results[i] = Some(match results[i].take() {
                        Some(Verdict::Attack {
                            summary: old,
                            trace,
                            attack_trace,
                            ..
                        }) => Verdict::Attack {
                            summary: format!(
                                "{old}; a derivation search independently confirmed a forgery for the same goal: {}",
                                text.join(", ")
                            ),
                            trace,
                            derivation: text,
                            attack_trace,
                        },
                        _ => {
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
                            Verdict::Attack {
                                summary,
                                trace: trace_of(&run),
                                derivation: text,
                                attack_trace: attack_trace(&run, claim),
                            }
                        }
                    });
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

    // Wherever the derivation search did not cover the goal, let wires to the
    // verifier carry a copy of an earlier wire, or the very value its assert
    // expects when the attacker can derive it in time (a recomputed hash, an
    // inverse of its own choice).
    //
    // "Did not cover" is every outcome but `Tried`: the search was refused
    // (`NotApplicable`), gave up (`Stopped`) or ran out of budget
    // (`BudgetCut`). The oracle returns only `Verdict::Attack`, confirmed
    // against the concrete run, so widening the gate can add attacks and never
    // a HOLDS. It used to run for `NotApplicable` alone, which tied it to the
    // fragment whitelist: admitting hashes to the fragment then moved these
    // protocols to `Stopped` and silently lost the attacks the oracle finds.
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
            proto,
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
        // The rewind extractor is only meaningful when the proof structure is
        // sound: the verify block must constrain the proof and the challenge
        // must bind commitment and statement. Otherwise try to forge a
        // transcript the verifier accepts without the witness, and never let
        // the extractor report HOLDS on a weak challenge.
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
        // Two of the honest prover's transcripts say nothing about a cheating
        // prover's (one that picks the challenge itself, say), so recovering
        // the witness from them is no evidence of soundness. Only the
        // special-soundness rule above reports HOLDS.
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
            Verdict::Attack {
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
    // Without a wire there is nothing to deliver, so, as on a passive network,
    // the menu's one configuration is the whole attacker.
    let attacker_delivers = !settings.passive && total_slots > 0;
    // The masking proof (`delivery::masked`) covers every product and quotient
    // the attacker can form, so a closure that is cut short or outside the
    // affine fragment does not weaken it. Its field argument knows only group
    // and hash terms, so it stands in for the closure only without primitives.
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
    // Verdicts decided before the menu verdicts below state their bounds here.
    let sessions_work = format!("{} session(s), {work}", settings.sessions);
    let mut results: Vec<GoalResult> = results
        .into_iter()
        .zip(&proto.goals)
        .map(|(r, g)| {
            r.map(|v| match (&g.kind, v) {
                (GoalKind::Soundness { .. }, v @ Verdict::Holds(_)) => {
                    v.within("none, as a proof rule rather than a search")
                }
                (GoalKind::Soundness { .. }, v) => v.within(&work),
                (_, v) => v.within(&sessions_work),
            })
        })
        .enumerate()
        .map(|(i, r)| {
            let (g, st, cut) = (&proto.goals[i], &deriv_state[i], &product_cut[i]);
            let (fragment, coverage) = (&fragment_cut[i], &coverage_gap[i]);
            GoalResult {
            goal: describe(g),
            span: g.span,
            verdict: r.unwrap_or_else(|| {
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
                // The tag binding is a proof in its own right: the verifier's
                // acceptance compares a hash whose tag commits to exactly the
                // agreed values, so accepting pins them whatever the attacker
                // delivers. It stands wherever the derivation search did not
                // settle the goal itself, not only where the whitelist refused
                // the protocol outright.
                if exhaustive
                    && !st.covered()
                    && let Some(b) = tag_bindings[i].as_ref().filter(|b| b.holds())
                {
                    return Verdict::Holds(format!(
                        "no attack found, and {}: {menu_bounds}",
                        b.describe()
                    ));
                }
                // The per-slot menu only replays, replaces or offsets one wire value
                // at a time; it never computes a delivery from other values. Inside
                // the derivation-search fragment that synthesis is attempted; outside
                // it (a hash, hash_scalar or inv the verifier's acceptance may depend
                // on, a step assert, several verify roles, a corrupt role or a leak,
                // several generators, ...) nothing synthesises an attacker-computed
                // delivery, so a menu miss is not evidence of agreement. A passive
                // network is the exception: every delivery is honest, so the menu's
                // single honest strategy per slot is the whole attacker. So is a
                // protocol that sends nothing: there is no delivery to choose.
                if matches!(g.kind, GoalKind::Agreement { .. })
                    && attacker_delivers
                    && let DerivState::NotApplicable(why) = st
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the derivation search does not cover this protocol ({why}) and the per-slot menu cannot synthesise an attacker-computed delivery: {menu_bounds}"
                    ));
                }
                // A derivation search that stopped or hit a budget covered only
                // part of the attacker's deliveries; the menu alone is no evidence.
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
                    && let Some(why) = super::coverage::secrecy_coverage_gap(proto)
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
            }),
        }
        })
        .collect();
    // The `bytes/1` theory is shown complete for the attacker's knowledge,
    // which secrecy rests on; nothing else here models byte strings: the
    // derivation search and the tag binding refuse or ignore them.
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
    // Timed compromise (`timed.rs`): every explored run is one of the timed
    // model, but no delivery is ever forged with compromised values, so a
    // HOLDS stands only while no attacker-chosen delivery follows the
    // compromise, on the sequential schedule the times are placed on, and
    // with the revealed state exact. Only secrecy is judged on that knowledge:
    // a corruption or leak takes agreement out of the derivation search's
    // fragment (`in_fragment`), and soundness ignores it, timed or not.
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
                Verdict::Attack { summary, .. } => summary.push_str(&format!(" ({l})")),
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
            d.settle(proto, &g.kind, r, &sessions_work);
        }
    }
    let rom = proto.threat.as_ref().is_some_and(|t| t.rom_programmable);
    let shapes = super::concurrency::shapes(proto);
    if let Some((_, shape)) = shapes.first() {
        // The guard lifts per shape (README §4.7), for aggregated nonces,
        // summed responses and unblinding alike: the interleaved menu was
        // exhaustive, the theories are the reviewed group and hash ones,
        // nothing is compromised, and no signer's challenge can be steered
        // after it reveals its nonce.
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
    // A run the source could not build is no evidence: no goal holds on the rest.
    let gap = src.gap();
    if let Some(gap) = &gap {
        for r in &mut results {
            if let Verdict::Holds(m) | Verdict::Vacuous(m) = &r.verdict {
                r.verdict = Verdict::Unknown(format!("{m}; but {gap}"));
            }
        }
    }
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
