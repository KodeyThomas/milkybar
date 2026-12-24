use milkybar_lang::preview::{
    Claim, Compromise, Goal as SourceGoal, Name, PrimitiveLine, Protocol, Threat as SourceThreat,
};
use milkybar_lang::{Diagnostic, Span, codes};

use super::Drawn;
use crate::plan::engine::at;
use crate::{Goal, Leak, Primitive, Threat};

#[derive(Debug, Default)]
pub(crate) struct Recorded {
    pub threat: Option<Threat>,
    pub goals: Vec<Goal>,
    pub refused: Vec<Diagnostic>,
}

impl Recorded {
    pub(super) fn new(protocol: &Protocol, draws: &[Drawn]) -> Self {
        let refused = (protocol.threat.iter())
            .flat_map(|threat| unrecorded_settings(threat, protocol.event_driven))
            .chain(protocol.goals.iter().filter_map(unrecorded_goal))
            .chain(draws.iter().filter_map(unrecorded_draw))
            .map(|(what, at)| {
                let message = format!("the manifest of a build cannot record {what}");
                Diagnostic::error(codes::UNSUPPORTED, message, at)
            })
            .collect();
        Self {
            threat: protocol.threat.as_ref().map(threat),
            goals: protocol.goals.iter().filter_map(goal).collect(),
            refused,
        }
    }
}

pub(super) fn primitives(lines: &[PrimitiveLine]) -> Vec<Primitive> {
    let implemented = lines.iter().filter_map(|line| {
        Some(Primitive {
            name: line.name.0.clone(),
            kind: line.kind.keyword(),
            scheme: line.scheme.0.clone(),
            module: line.module()?,
        })
    });
    implemented.collect()
}

fn text(name: &Name) -> String {
    name.text.clone()
}

fn threat(threat: &SourceThreat) -> Threat {
    let passive = threat.network.map(|network| network.passive);
    let mode = |passive| if passive { "passive" } else { "active" };
    let corrupt = threat.corrupt.iter().filter(|c| c.after_step.is_none());
    Threat {
        sessions: (threat.sessions.iter())
            .map(|(role, count)| (text(role), *count))
            .collect(),
        network: passive.map(|passive| mode(passive).to_string()),
        passive: passive.unwrap_or(false),
        corrupt: corrupt.flat_map(|c| c.roles.iter().map(text)).collect(),
        leaks: (threat.leaks.iter())
            .map(|leak| Leak {
                owner: text(&leak.value.role),
                var: text(&leak.value.value),
                after_step: leak.after_step.as_ref().map(text),
            })
            .collect(),
        interleave: threat.interleave.is_some(),
        rom_programmable: threat.rom_programmable.is_some(),
    }
}

fn goal(goal: &SourceGoal) -> Option<Goal> {
    let about = |kind, roles: &[&Name], vars: &[&Name]| Goal {
        kind,
        roles: roles.iter().copied().map(text).collect(),
        vars: vars.iter().copied().map(text).collect(),
        injective: false,
        forward: false,
        span: at(goal.extent),
    };
    Some(match &goal.claim {
        Claim::Secrecy { value, compromise } => Goal {
            forward: matches!(compromise, Some(Compromise::Forward { .. })),
            ..about("secrecy", &[&value.role], &[&value.value])
        },
        Claim::Agreement {
            verifier,
            peer,
            values,
            injective,
        } => Goal {
            injective: *injective,
            vars: values.iter().map(text).collect(),
            ..about("agreement", &[verifier, peer], &[])
        },
        Claim::Soundness { verifier, value } => {
            about("soundness", &[verifier, &value.role], &[&value.value])
        }
        Claim::ZeroKnowledge(value) => about("zero_knowledge", &[&value.role], &[&value.value]),
        Claim::Never(_) => return None,
    })
}

fn unrecorded_draw(drawn: &Drawn) -> Option<(&'static str, Span)> {
    match drawn {
        Drawn::Binding(_) => None,
        Drawn::Local { span, .. } => Some(("a draw inside a statement", *span)),
    }
}

fn unrecorded_settings(
    threat: &SourceThreat,
    has_handlers: bool,
) -> impl Iterator<Item = (&'static str, Span)> {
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
    let of_steps = interleave.into_iter().chain(rom);
    timed.chain(of_steps.filter(move |_| !has_handlers))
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
