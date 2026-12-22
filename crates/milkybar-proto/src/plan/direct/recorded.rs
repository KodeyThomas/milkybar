use milkybar_lang::preview::{Checked, Claim, Goal as SourceGoal, Threat as SourceThreat};
use milkybar_lang::{Diagnostic, Span, codes};

use super::{Drawn, Plan};
use crate::generate;
use crate::{Goal, Threat};

#[derive(Debug)]
pub(crate) struct Recorded {
    pub threat: Option<Threat>,
    pub goals: Vec<Goal>,
    pub refused: Vec<Diagnostic>,
}

impl Recorded {
    pub(super) fn new(plan: &Plan, checked: &Checked) -> Self {
        let mut threat = generate::threat(&plan.engine_input);
        if let Some(Threat {
            sessions,
            corrupt,
            leaks,
            ..
        }) = &mut threat
        {
            sessions.iter_mut().for_each(|(role, _)| as_written(role));
            corrupt.iter_mut().for_each(as_written);
            for leak in leaks {
                as_written(&mut leak.owner);
                as_written(&mut leak.var);
                leak.after_step.iter_mut().for_each(as_written);
            }
        }
        let mut goals = generate::goals(&plan.engine_input);
        for goal in &mut goals {
            goal.roles.iter_mut().for_each(as_written);
            goal.vars.iter_mut().for_each(as_written);
        }
        let protocol = checked.protocol.as_ref();
        let threats = protocol.and_then(|p| p.threat.as_ref()).into_iter();
        let declared = protocol.into_iter().flat_map(|p| &p.goals);
        let refused = (threats.flat_map(unrecorded_settings))
            .chain(declared.filter_map(unrecorded_goal))
            .chain(plan.sequence.draws.iter().filter_map(unrecorded_draw))
            .map(|(what, at)| {
                let message = format!("the manifest of a build cannot record {what}");
                Diagnostic::error(codes::UNSUPPORTED, message, at)
            })
            .collect();
        Self {
            threat,
            goals,
            refused,
        }
    }
}

fn unrecorded_draw(drawn: &Drawn) -> Option<(&'static str, Span)> {
    match drawn {
        Drawn::Binding(_) => None,
        Drawn::Local { span, .. } => Some(("a draw inside a statement", *span)),
    }
}

fn as_written(name: &mut String) {
    name.truncate(name.trim_end_matches('$').len());
}

fn unrecorded_settings(threat: &SourceThreat) -> impl Iterator<Item = (&'static str, Span)> {
    let SourceThreat {
        sessions: _,
        network: _,
        corrupt,
        leaks: _,
        interleave,
        rom_programmable,
        extent: _,
    } = threat;
    let timed = corrupt.iter().filter(|c| c.after_step.is_some());
    let timed = timed.map(|c| ("a corruption after a step", c.extent));
    let interleave = interleave.map(|at| ("`interleave`", at));
    let rom = rom_programmable.map(|at| ("`rom programmable`", at));
    timed.chain(interleave).chain(rom)
}

fn unrecorded_goal(goal: &SourceGoal) -> Option<(&'static str, Span)> {
    match &goal.claim {
        Claim::Never(_) => Some(("the expression of a `never` goal", goal.extent)),
        Claim::Secrecy {
            compromise: Some(compromise),
            ..
        } if compromise.after_step().is_some() => Some(("the step of a goal", goal.extent)),
        Claim::Secrecy { .. }
        | Claim::Agreement { .. }
        | Claim::Soundness { .. }
        | Claim::ZeroKnowledge(_) => None,
    }
}
