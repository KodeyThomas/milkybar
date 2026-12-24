use rand_core::{CryptoRng, RngCore};

use super::sim::{Opt, RunData};
use super::source::sessions;
use super::{
    AttackClaim, AttackReport, AttackTrace, Basis, GoalResult, Verdict, WireAction, WireEvent,
};
use crate::ast::{GoalDecl, GoalKind, Protocol};
use crate::group::Field;
use crate::span::Span;
use crate::term::Value;

impl Verdict {
    pub(super) fn within(self, bounds: &str) -> Self {
        match self {
            Self::Holds(m) => Self::Holds(format!("{m}; bounds: {bounds}")),
            Self::Unknown(m) => Self::Unknown(format!("{m}; bounds: {bounds}")),
            v => v,
        }
    }

    /// Changes the text of the verdict and every name in its trace.
    pub fn rename(&mut self, rename: impl Fn(&mut String)) {
        let (summary, trace, derivation, attack) = match self {
            Self::Holds(m) | Self::Unknown(m) | Self::Unsupported(m) | Self::Vacuous(m) => {
                return rename(m);
            }
            Self::Violated {
                summary,
                trace,
                derivation,
                attack_trace,
            } => (summary, trace, derivation, attack_trace),
        };
        rename(summary);
        for text in trace.iter_mut().chain(derivation) {
            rename(text);
        }
        for (name, _) in &mut attack.draws {
            rename(name);
        }
        for wire in &mut attack.wires {
            for name in [&mut wire.step, &mut wire.from, &mut wire.to, &mut wire.var] {
                rename(name);
            }
            if let WireAction::Derived { description } = &mut wire.action {
                rename(description);
            }
        }
        match &mut attack.claim {
            AttackClaim::SecrecyDerived { owner, var, .. } => {
                rename(owner);
                rename(var);
            }
            AttackClaim::AgreementViolated {
                verifier,
                peer,
                values,
                ..
            } => {
                rename(verifier);
                rename(peer);
                for (name, _) in values {
                    rename(name);
                }
            }
            AttackClaim::SoundnessForged { verifier, .. } => rename(verifier),
            AttackClaim::NoExtractor {
                verifier,
                owner,
                var,
            } => {
                rename(verifier);
                rename(owner);
                rename(var);
            }
        }
    }
}

impl GoalResult {
    /// A verdict that no search and no rule gave.
    pub fn new(goal: String, span: Span, verdict: Verdict) -> Self {
        Self {
            goal,
            span,
            verdict,
            basis: None,
            compromised: None,
            forgeries: Vec::new(),
        }
    }

    /// Changes every name in it.
    pub fn rename(&mut self, rename: impl Fn(&mut String)) {
        rename(&mut self.goal);
        self.verdict.rename(&rename);
        if let Some(compromised) = &mut self.compromised {
            compromised.after_step.iter_mut().for_each(&rename);
            for (role, name) in &mut compromised.values {
                rename(role);
                rename(name);
            }
        }
        for forgery in &mut self.forgeries {
            rename(&mut forgery.summary);
            forgery.derivation.iter_mut().for_each(&rename);
        }
    }

    /// Drops what the verdict no longer supports. Whoever changes a verdict calls it.
    pub fn settle(&mut self) {
        let is_attack = matches!(self.verdict, Verdict::Violated { .. });
        let is_proved = matches!(self.verdict, Verdict::Holds(_));
        if is_attack || (matches!(self.basis, Some(Basis::Rule(_))) && !is_proved) {
            self.basis = None;
        }
        if !is_attack {
            self.forgeries.clear();
        }
    }
}

impl AttackReport {
    /// One verdict on every goal of a protocol that no search has run on.
    pub fn unsearched(proto: &Protocol, verdict: &Verdict) -> Self {
        let result = |goal: &GoalDecl| GoalResult::new(describe(goal), goal.span, verdict.clone());
        Self {
            results: proto.goals.iter().map(result).collect(),
            configs: 0,
            exhaustive: false,
            sessions: sessions(proto),
            notes: Vec::new(),
            replay_required: false,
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
                Opt::Chosen => WireAction::Chosen,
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
