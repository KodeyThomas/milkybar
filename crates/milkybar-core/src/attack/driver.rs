//! The `attack` entry point: validation, the per-slot menu, then the secrecy constant, agreement
//! derivation and soundness searches.

use std::collections::BTreeSet;

use rand_core::{CryptoRng, RngCore};

use super::budget::{MAX_ATTACK_WORK, MAX_SECRECY_EXTRA, WorkBudget, product_bounds};
use super::coverage::agreement_coverage_gap;
use super::deriv::{constant_deriv, secrecy_constants};
use super::fragment::in_fragment;
use super::goals::{agreement_violated_target, check_agreement, check_secrecy, targets};
use super::know::{KnowledgeSpec, build_knowledge_with_budget};
use super::report::{describe, trace_of};
use super::search::{DerivOutcome, DerivState, derive_for_session};
use super::sim::{Opt, RunData, derived_terms_allowed, options_for, send_slots, simulate};
use super::soundness::{SoundnessGate, analyze_soundness, forge_soundness, two_session_facts};
use super::syntax::{role_exists, shadowed_generator_binding};
use super::{AttackOptions, AttackReport, GoalResult, Verdict};
use crate::ast::{GoalDecl, GoalKind, Ident, Protocol, RoleItem, StepItem};
use crate::runtime::Value;
use crate::span::Diagnostic;

struct Settings {
    sessions: usize,
    passive: bool,
    corrupt: BTreeSet<String>,
    leaks: Vec<(String, String)>,
}

impl Settings {
    fn new(proto: &Protocol) -> Result<Self, Diagnostic> {
        let mut settings = Settings {
            sessions: 1,
            passive: false,
            corrupt: BTreeSet::new(),
            leaks: Vec::new(),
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
            for l in &t.leaks {
                role_exists(proto, &l.owner)?;
                settings
                    .leaks
                    .push((l.owner.name.clone(), l.var.name.clone()));
            }
        }
        Ok(settings)
    }

    fn spec(&self, forward: bool) -> KnowledgeSpec<'_> {
        KnowledgeSpec {
            corrupt: &self.corrupt,
            leaks: &self.leaks,
            forward,
        }
    }
}

/// Why a goal with no attack may still not be `HOLDS`.
#[derive(Clone, Default)]
struct Cut {
    product: bool,
    fragment: Option<String>,
}

/// Every role reference resolves and every acceptance-based goal has a `verify` block.
fn validate_roles(proto: &Protocol) -> Result<(), Diagnostic> {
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
                format!(
                    "`{}` has no `verify {}` block, so it has no acceptance condition",
                    v.name, v.name
                ),
                v.span,
            )
            .with_help("a role accepts when every assert in its `verify` block holds"));
        }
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
    Ok(())
}

/// Every goal names values its roles hold in an honest run.
fn validate_goal_values<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    sessions: usize,
) -> Result<(), Diagnostic> {
    let base = match simulate(proto, rng, sessions, &[], None, None) {
        Ok(run) => run,
        Err(m) => {
            let msg = if let Some(b) = shadowed_generator_binding(proto) {
                format!(
                    "binding `{}` shadows the generator `{}` ({m})",
                    b.name.name, b.name.name
                )
            } else {
                m
            };
            return Err(Diagnostic::error(msg, proto.span));
        }
    };
    for g in &proto.goals {
        match &g.kind {
            GoalKind::Secrecy { owner, var, .. }
            | GoalKind::ZeroKnowledge { owner, var }
            | GoalKind::Soundness { owner, var, .. } => {
                if targets(&base, &owner.name, &var.name).is_empty() {
                    return Err(Diagnostic::error(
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
                                format!("role `{}` never holds a value named `{}`", r.name, v.name),
                                v.span,
                            ));
                        }
                    }
                }
            }
            GoalKind::Never { .. } => {}
        }
    }
    Ok(())
}

/// The verdict a goal gets without any search.
fn static_verdict(g: &GoalDecl, settings: &Settings) -> Option<Verdict> {
    match &g.kind {
        GoalKind::ZeroKnowledge { .. } => Some(Verdict::Unsupported(
            "simulator construction is not implemented yet; the goal parses but is not checked"
                .into(),
        )),
        GoalKind::Never { .. } => Some(Verdict::Unsupported(
            "trace predicates are not implemented yet; the goal parses but is not checked".into(),
        )),
        GoalKind::Secrecy { owner, .. } if settings.corrupt.contains(&owner.name) => Some(
            Verdict::Vacuous(format!("{} is corrupted by the threat model", owner.name)),
        ),
        GoalKind::Agreement { peer, verifier, .. }
            if settings.corrupt.contains(&peer.name)
                || settings.corrupt.contains(&verifier.name) =>
        {
            Some(Verdict::Vacuous(
                "a corrupted role takes part in the goal".into(),
            ))
        }
        _ => None,
    }
}

/// Check one secrecy goal against `run`, recording budget cuts and closure gaps.
fn secrecy_on_run<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    settings: &Settings,
    owner: &str,
    var: &str,
    forward: bool,
    work: &WorkBudget,
    cut: &mut Cut,
) -> Option<Verdict> {
    if work.exhausted() {
        cut.product = true;
        return None;
    }
    let (found, product, gap) =
        check_secrecy(run, &settings.spec(forward), owner, var, work.clone());
    if product {
        cut.product = true;
    }
    if found.is_none() && gap.is_some() {
        cut.fragment = gap;
    }
    found
}

/// Run the derivation search for one agreement goal, upgrading `result` on a confirmed forgery.
fn derive_agreement<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    settings: &Settings,
    total_slots: usize,
    kind: &GoalKind,
    work: &WorkBudget,
    result: &mut Option<Verdict>,
) -> DerivState {
    let GoalKind::Agreement {
        verifier,
        peer,
        vars,
        injective,
    } = kind
    else {
        return DerivState::NotRun;
    };
    let injective = *injective;
    if matches!(
        result,
        Some(Verdict::Vacuous(_)) | Some(Verdict::Unsupported(_))
    ) {
        return DerivState::NotRun;
    }
    if let Err(reason) = in_fragment(proto, &verifier.name) {
        return DerivState::NotApplicable(reason);
    }
    let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
    let spec = settings.spec(false);
    let mut state = DerivState::Tried;
    for target in 0..settings.sessions {
        match derive_for_session(
            proto,
            rng,
            settings.sessions,
            &spec,
            &verifier.name,
            &peer.name,
            &names,
            injective,
            target,
            work.clone(),
        ) {
            DerivOutcome::Found(deliveries, text) => {
                let mut config = vec![Opt::Honest; total_slots];
                for (k, opt) in deliveries {
                    if k < config.len() {
                        config[k] = opt;
                    }
                }
                let Ok(run) = simulate(proto, rng, settings.sessions, &config, None, None) else {
                    if matches!(state, DerivState::Tried) {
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
                    injective,
                    target,
                ) {
                    if matches!(state, DerivState::Tried) {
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
                    if injective && peer_matches {
                        "no distinct "
                    } else {
                        "no "
                    },
                    peer.name
                );
                let trace = trace_of(&run);
                *result = Some(match result.take() {
                    Some(Verdict::Attack {
                        summary: old,
                        trace: old_trace,
                        ..
                    }) => Verdict::Attack {
                        summary: format!(
                            "{old}; a derivation search independently confirmed a forgery for the same goal: {}",
                            text.join(", ")
                        ),
                        trace: old_trace,
                        derivation: text,
                    },
                    _ => Verdict::Attack {
                        summary,
                        trace,
                        derivation: text,
                    },
                });
                state = DerivState::Found;
                break;
            }
            DerivOutcome::NoAttack => {}
            DerivOutcome::BudgetCut(why) => {
                if !matches!(state, DerivState::Found | DerivState::BudgetCut(_)) {
                    state = DerivState::BudgetCut(why);
                }
            }
            DerivOutcome::Stopped(why) => {
                if matches!(state, DerivState::Tried) {
                    state = DerivState::Stopped(why);
                }
            }
        }
    }
    state
}

/// The rewind-extractor verdict for a soundness goal; the flag reports a product-closure cut.
fn soundness_verdict<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    verifier: &Ident,
    owner: &Ident,
    var: &Ident,
    work: &WorkBudget,
) -> Result<(Verdict, bool), Diagnostic> {
    let shape = analyze_soundness(proto, &verifier.name, &owner.name, &var.name);
    if shape.gate != SoundnessGate::Pass {
        let verdict =
            match forge_soundness(proto, rng, &verifier.name, &owner.name, &var.name, &shape) {
                Some(attack) => attack,
                None => Verdict::Unknown(format!(
                    "soundness declined: {}; no forger could construct a confirming transcript",
                    shape.gate.reason()
                )),
            };
        return Ok((verdict, false));
    }
    let slots = send_slots(proto);
    let nslots = slots.len();
    let config: Vec<Opt> = (0..2 * nslots)
        .map(|k| {
            if k >= nslots && slots[k - nslots].1 == owner.name {
                Opt::Chosen
            } else {
                Opt::Honest
            }
        })
        .collect();
    let run = simulate(proto, rng, 2, &config, Some(&owner.name), None)
        .map_err(|m| Diagnostic::error(m, proto.span))?;
    if !run.accepted[0].contains(&verifier.name) {
        return Ok((
            Verdict::Unknown(format!(
                "the honest run is not accepted by {}; nothing to extract from",
                verifier.name
            )),
            false,
        ));
    }
    let no_corrupt = BTreeSet::new();
    let spec = KnowledgeSpec {
        corrupt: &no_corrupt,
        leaks: &[],
        forward: false,
    };
    let mut know = build_knowledge_with_budget(&run, &spec, work.clone());
    if let Err(why) = two_session_facts(proto, &run, &verifier.name, &owner.name, &var.name) {
        return Ok((
            Verdict::Unknown(format!("soundness declined: {why}")),
            false,
        ));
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
        return Ok((
            Verdict::Unknown(format!(
                "{} never holds a value named `{}` in the extractor run",
                owner.name, var.name
            )),
            false,
        ));
    };
    Ok(if know.derivable(&target.sym) {
        let verdict = match know.explain(&target) {
            Some((how, true)) => Verdict::Holds(format!(
                "rewinding extractor recovers {}.{}: {how} (confirmed against concrete values)",
                owner.name, var.name
            )),
            Some((how, false)) => Verdict::Unknown(format!(
                "the extractor derives {}.{} ({how}) but the concrete check failed",
                owner.name, var.name
            )),
            None => Verdict::Unknown(format!(
                "the extractor derives {}.{} but has no derivation to confirm",
                owner.name, var.name
            )),
        };
        (verdict, false)
    } else if know.is_truncated() {
        (
            Verdict::Unknown(format!(
                "undecided: the extractor's check needs the scalar product closure, which hit its budget ({})",
                product_bounds()
            )),
            true,
        )
    } else {
        (
            Verdict::Attack {
                summary: format!(
                    "no extractor: two accepting transcripts that share {}'s nonces but differ in its challenge do not determine {}.{}",
                    owner.name, owner.name, var.name
                ),
                trace: trace_of(&run),
                derivation: Vec::new(),
            },
            false,
        )
    })
}

pub fn attack<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let settings = Settings::new(proto)?;
    validate_roles(proto)?;
    let nslots = send_slots(proto).len();
    let gen_name = proto
        .groups
        .first()
        .map(|g| g.generator.name.clone())
        .unwrap_or_else(|| "G".into());
    let total_slots = nslots * settings.sessions;
    let mut total: u128 = 1;
    for k in 0..total_slots {
        total =
            total.saturating_mul(options_for(k / nslots.max(1), settings.passive).len() as u128);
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
    validate_goal_values(proto, rng, settings.sessions)?;

    let mut results: Vec<Option<Verdict>> = proto
        .goals
        .iter()
        .map(|g| static_verdict(g, &settings))
        .collect();
    let mut notes: Vec<String> = Vec::new();
    let active_goal_count = results.iter().filter(|r| r.is_none()).count().max(1);
    let per_goal_work = MAX_ATTACK_WORK / active_goal_count;
    let goal_work: Vec<WorkBudget> = (0..proto.goals.len())
        .map(|_| WorkBudget::new(per_goal_work))
        .collect();

    let mut menu_explored = 0usize;
    let mut cuts = vec![Cut::default(); proto.goals.len()];
    let coverage_gap: Vec<Option<String>> = proto
        .goals
        .iter()
        .map(|g| agreement_coverage_gap(proto, &g.kind))
        .collect();
    for idx in 0..configs {
        if results
            .iter()
            .enumerate()
            .zip(&proto.goals)
            .all(|((i, r), g)| {
                r.is_some()
                    || matches!(g.kind, GoalKind::Soundness { .. })
                    || (matches!(g.kind, GoalKind::Secrecy { .. })
                        && cuts[i].product
                        && goal_work[i].exhausted())
            })
        {
            break;
        }
        let mut config = vec![Opt::Honest; total_slots];
        if idx > 0 {
            if exhaustive {
                let mut n = idx;
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    *slot = opts[n % opts.len()].clone();
                    n /= opts.len();
                }
            } else {
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    *slot = opts[(rng.next_u64() as usize) % opts.len()].clone();
                }
            }
        }
        let run = simulate(proto, rng, settings.sessions, &config, None, None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        menu_explored += 1;
        for (i, g) in proto.goals.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            results[i] = match &g.kind {
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                } => secrecy_on_run(
                    &run,
                    &settings,
                    &owner.name,
                    &var.name,
                    *forward,
                    &goal_work[i],
                    &mut cuts[i],
                ),
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                } => {
                    let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
                    check_agreement(&run, &verifier.name, &peer.name, &names, *injective)
                }
                _ => None,
            };
        }
    }

    // Secrecy: deliver probe constants one slot at a time.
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
        let honest_config = vec![Opt::Honest; total_slots];
        if let Ok(honest) = simulate(proto, rng, settings.sessions, &honest_config, None, None) {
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
                    let mut config = vec![Opt::Honest; total_slots];
                    config[k] = Opt::Derived(d.clone());
                    let Ok(run) = simulate(proto, rng, settings.sessions, &config, None, None)
                    else {
                        continue;
                    };
                    secrecy_extra += 1;
                    for (i, g) in proto.goals.iter().enumerate() {
                        let GoalKind::Secrecy {
                            owner,
                            var,
                            forward,
                        } = &g.kind
                        else {
                            continue;
                        };
                        if results[i].is_some() {
                            continue;
                        }
                        results[i] = match secrecy_on_run(
                            &run,
                            &settings,
                            &owner.name,
                            &var.name,
                            *forward,
                            &goal_work[i],
                            &mut cuts[i],
                        ) {
                            Some(Verdict::Attack { summary, trace, .. }) => {
                                let how = d.describe();
                                Some(Verdict::Attack {
                                    summary: format!("{summary}; attacker delivered {how}"),
                                    trace,
                                    derivation: vec![how],
                                })
                            }
                            other => other,
                        };
                    }
                }
            }
        }
    }

    let mut deriv_state: Vec<DerivState> = Vec::with_capacity(proto.goals.len());
    for (i, g) in proto.goals.iter().enumerate() {
        deriv_state.push(derive_agreement(
            proto,
            rng,
            &settings,
            total_slots,
            &g.kind,
            &goal_work[i],
            &mut results[i],
        ));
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
        let (verdict, product) =
            soundness_verdict(proto, rng, verifier, owner, var, &goal_work[i])?;
        cuts[i].product |= product;
        results[i] = Some(verdict);
    }

    for (i, cut) in cuts.iter().enumerate() {
        if cut.product {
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
    let menu_bounds = format!(
        "{} session(s), {} network, {} input strategies/slot, {} configuration(s) {}",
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
    );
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
            _ => {}
        }
    }
    let results = proto
        .goals
        .iter()
        .zip(results)
        .zip(&deriv_state)
        .zip(&cuts)
        .zip(&coverage_gap)
        .map(|((((g, r), st), cut), coverage)| GoalResult {
            goal: describe(g),
            span: g.span,
            verdict: r.unwrap_or_else(|| {
                let methods_secrecy = matches!(g.kind, GoalKind::Secrecy { .. }) && secrecy_extra > 0;
                if cut.product {
                    return Verdict::Unknown(format!(
                        "no attack found, but the scalar product closure hit its budget ({}): {menu_bounds}",
                        product_bounds()
                    ));
                }
                if let Some(why) = &cut.fragment {
                    return Verdict::Unknown(format!(
                        "no attack found, but the affine closure cannot be shown complete for this goal: {why}: {menu_bounds}"
                    ));
                }
                if let Some(why) = &coverage {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search does not cover this goal: {why}: {menu_bounds}"
                    ));
                }
                // Outside the search fragment nothing synthesises a computed delivery, so a menu miss on
                // an active network is not evidence of agreement.
                if matches!(g.kind, GoalKind::Agreement { .. })
                    && !settings.passive
                    && let DerivState::NotApplicable(why) = st
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the derivation search does not cover this protocol ({why}) and the per-slot menu cannot synthesise an attacker-computed delivery: {menu_bounds}"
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
                if matches!(
                    st,
                    DerivState::Tried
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
        })
        .collect();
    if proto.goals.is_empty() {
        notes.push("no goals declared; add `goal ...;` lines to check something".into());
    }
    Ok(AttackReport {
        results,
        configs: menu_explored,
        exhaustive,
        sessions: settings.sessions,
        notes,
    })
}
