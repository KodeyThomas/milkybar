//! Goal names and run traces.

use rand_core::{CryptoRng, RngCore};

use super::sim::{Opt, RunData};
use crate::ast::{GoalDecl, GoalKind};
use crate::runtime::Value;

pub(super) fn describe(g: &GoalDecl) -> String {
    match &g.kind {
        GoalKind::Secrecy {
            owner,
            var,
            forward,
        } => {
            format!(
                "secrecy {}.{}{}",
                owner.name,
                var.name,
                if *forward { " forward" } else { "" }
            )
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

pub(super) fn trace_of<R: RngCore + CryptoRng>(run: &RunData<'_, R>) -> Vec<String> {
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
