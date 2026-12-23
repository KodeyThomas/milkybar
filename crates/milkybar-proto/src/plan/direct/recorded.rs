use milkybar_core::ast::{Expr, ExprKind, GoalKind, Ident, Protocol};
use milkybar_lang::preview::{Checked, Claim, Goal as SourceGoal, Threat as SourceThreat};
use milkybar_lang::{Diagnostic, Span, codes};

use super::{Drawn, Plan};
use crate::plan::as_written;
use crate::{Goal, Leak, Threat};

#[derive(Debug)]
pub(crate) struct Recorded {
    pub threat: Option<Threat>,
    pub goals: Vec<Goal>,
    pub refused: Vec<Diagnostic>,
}

impl Recorded {
    pub(super) fn new(plan: &Plan, checked: &Checked) -> Self {
        let mut threat = threat(&plan.engine_input);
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
        let mut goals = goals(&plan.engine_input);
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

pub(crate) fn threat(proto: &Protocol) -> Option<Threat> {
    let name = |i: &Ident| i.name.clone();
    proto.threat.as_ref().map(|t| Threat {
        sessions: t.sessions.iter().map(|(r, n)| (name(r), *n)).collect(),
        network: t.network.as_ref().map(name),
        passive: t.passive,
        corrupt: t.corrupt.iter().map(name).collect(),
        leaks: t
            .leaks
            .iter()
            .map(|l| Leak {
                owner: name(&l.owner),
                var: name(&l.var),
                after_step: l.after_step.as_ref().map(name),
            })
            .collect(),
    })
}

fn names(e: &Expr, roles: &mut Vec<String>, vars: &mut Vec<String>) {
    let add = |out: &mut Vec<String>, n: &str| {
        if !out.iter().any(|v| v == n) {
            out.push(n.to_string());
        }
    };
    match &e.kind {
        ExprKind::Ident(n) => add(vars, n),
        ExprKind::Qualified { role, var } => {
            add(roles, &role.name);
            add(vars, &var.name);
        }
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => names(expr, roles, vars),
        ExprKind::Binary { left, right, .. } => {
            names(left, roles, vars);
            names(right, roles, vars);
        }
        ExprKind::Call { args, .. } => args.iter().for_each(|a| names(a, roles, vars)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {}
    }
}

pub(crate) fn goals(proto: &Protocol) -> Vec<Goal> {
    let name = |i: &Ident| i.name.clone();
    proto
        .goals
        .iter()
        .map(|d| {
            let goal = |kind, roles: &[&Ident], vars: &[&Ident]| Goal {
                kind,
                roles: roles.iter().map(|i| name(i)).collect(),
                vars: vars.iter().map(|i| name(i)).collect(),
                injective: false,
                forward: false,
                span: d.span,
            };
            match &d.kind {
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                    ..
                } => Goal {
                    forward: *forward,
                    ..goal("secrecy", &[owner], &[var])
                },
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                } => Goal {
                    injective: *injective,
                    ..goal(
                        "agreement",
                        &[verifier, peer],
                        &vars.iter().collect::<Vec<_>>(),
                    )
                },
                GoalKind::Soundness {
                    verifier,
                    owner,
                    var,
                } => goal("soundness", &[verifier, owner], &[var]),
                GoalKind::ZeroKnowledge { owner, var } => goal("zero_knowledge", &[owner], &[var]),
                GoalKind::Never { expr } => {
                    let mut g = goal("never", &[], &[]);
                    names(expr, &mut g.roles, &mut g.vars);
                    g
                }
            }
        })
        .collect()
}

fn unrecorded_draw(drawn: &Drawn) -> Option<(&'static str, Span)> {
    match drawn {
        Drawn::Binding(_) => None,
        Drawn::Local { span, .. } => Some(("a draw inside a statement", *span)),
    }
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
