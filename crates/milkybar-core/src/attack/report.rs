use rand_core::{CryptoRng, RngCore};

use super::sim::{Opt, RunData};
use super::{AttackClaim, AttackTrace, Verdict, WireAction, WireEvent};
use crate::ast::{GoalDecl, GoalKind};
use crate::group::Field;
use crate::term::Value;

impl Verdict {
    /// Appends the bounds a HOLDS or UNKNOWN was reached under, so a verdict
    /// that changes when the goal set does shows why. A confirmed ATTACK and
    /// the other verdicts do not depend on any bound.
    pub(super) fn within(self, bounds: &str) -> Self {
        match self {
            Verdict::Holds(m) => Verdict::Holds(format!("{m}; bounds: {bounds}")),
            Verdict::Unknown(m) => Verdict::Unknown(format!("{m}; bounds: {bounds}")),
            v => v,
        }
    }
}

pub(super) fn describe(g: &GoalDecl) -> String {
    match &g.kind {
        GoalKind::Secrecy {
            owner,
            var,
            forward,
            timed,
        } => {
            let mode = match timed {
                Some(t) if t.healing => format!(" healing after step {}", t.step.name),
                Some(t) => format!(" forward after step {}", t.step.name),
                None if *forward => " forward".into(),
                None => String::new(),
            };
            format!("secrecy {}.{}{mode}", owner.name, var.name)
        }
        GoalKind::Agreement {
            verifier,
            peer,
            vars,
            injective,
        } => format!(
            "agreement {} accepts with {} on {{{}}}{}",
            verifier.name,
            peer.name,
            vars.iter()
                .map(|v| v.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            if *injective { "" } else { " non_injective" }
        ),
        GoalKind::Soundness {
            verifier,
            owner,
            var,
        } => {
            format!(
                "soundness {} accepts => knows {}.{}",
                verifier.name, owner.name, var.name
            )
        }
        GoalKind::ZeroKnowledge { owner, var } => {
            format!("zero_knowledge {}.{}", owner.name, var.name)
        }
        GoalKind::Never { .. } => "never { .. }".to_string(),
    }
}

pub(super) fn trace_of<R: RngCore + CryptoRng, F: Field>(run: &RunData<'_, R, F>) -> Vec<String> {
    run.wires
        .iter()
        .map(|w| {
            let label = if w.aborted_delivery && matches!(w.opt, Opt::Offset) {
                match &w.delivered.val {
                    Value::Scalar(_) => "ATTACKER-CHOSEN +1".to_string(),
                    Value::Point(_) => "ATTACKER-CHOSEN +G".to_string(),
                    Value::Bytes(_) => "ATTACKER-CHOSEN tampered Bytes".to_string(),
                    _ => "ATTACKER-CHOSEN value".to_string(),
                }
            } else {
                w.opt.label()
            };
            format!(
                "session {} [{}] {} -> {}: {}{}  <{}>",
                w.session,
                w.step,
                w.from,
                w.to,
                w.var,
                if w.reveal { " (reveal)" } else { "" },
                label
            )
        })
        .collect()
}

/// The structured, replayable form of a confirming run.
pub(super) fn attack_trace<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    claim: AttackClaim,
) -> Box<AttackTrace> {
    let wires = run
        .wires
        .iter()
        .map(|w| WireEvent {
            session: w.session,
            slot: w.slot_index,
            step: w.step.clone(),
            from: w.from.clone(),
            to: w.to.clone(),
            var: w.var.clone(),
            reveal: w.reveal,
            action: match &w.opt {
                Opt::Honest => WireAction::Honest,
                Opt::Replay(j) => WireAction::Replay { from_session: *j },
                Opt::Chosen | Opt::Count(_) => WireAction::Chosen,
                Opt::Offset => WireAction::Offset,
                Opt::Identity => WireAction::Identity,
                Opt::Derived(d) => WireAction::Derived {
                    description: d.describe(),
                },
            },
            sent: w.sent.val.clone(),
            delivered: Some(w.delivered.val.clone()),
            injected: w.aborted_delivery,
        })
        .collect();
    Box::new(AttackTrace {
        sessions: run.envs.len(),
        draws: run.ctx.draws.clone(),
        wires,
        claim,
    })
}
