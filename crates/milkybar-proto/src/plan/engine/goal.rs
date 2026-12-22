use milkybar_core::ast::{
    self, GoalDecl, GoalKind, Ident, LeakDecl, ThreatDecl, TimedCorrupt, TimedGoal,
};
use milkybar_lang::Diagnostic;
use milkybar_lang::ir::Stmt;
use milkybar_lang::preview::{
    Claim, Compromise, Goal, HeldValue, Leak, Name, Network, RoleRef, Threat,
};

use super::{Held, Scope, Translator, at, engine_name, ident, step_name};
use crate::plan::invalid;

fn value(value: &Name) -> Ident {
    ident(engine_name(&value.text), value.span)
}

impl Translator<'_> {
    pub(super) fn bind_named_variables(
        &mut self,
        steps: &mut [ast::StepDecl],
    ) -> Result<(), Diagnostic> {
        let protocol = self.protocol;
        let mut named: Vec<(&Name, &Name)> = Vec::new();
        let leaks = protocol.threat.iter().flat_map(|threat| &threat.leaks);
        named.extend(leaks.map(|leak| (&leak.value.role, &leak.value.value)));
        for goal in &protocol.goals {
            match &goal.claim {
                Claim::Secrecy { value: held, .. }
                | Claim::ZeroKnowledge(held)
                | Claim::Soundness { value: held, .. } => named.push((&held.role, &held.value)),
                Claim::Agreement {
                    verifier,
                    peer,
                    values,
                    ..
                } => {
                    let both = |value| [(verifier, value), (peer, value)];
                    named.extend(values.iter().flat_map(both));
                }
                Claim::Never(_) => {}
            }
        }
        for (role, value) in named {
            let id = self.role_id(role)?;
            let Some(&Held::Assigned(variable)) = self.roles[id].get(&value.text) else {
                continue;
            };
            let owner = RoleRef {
                id,
                span: role.span,
            };
            let extent = role.span.merge(value.span);
            let Some(block) =
                self.bind_variable(variable, owner, &value.text, value.span, extent)?
            else {
                continue;
            };
            let Some(last) = steps.last_mut() else {
                return invalid(
                    format!("`{}` is assigned outside a step", value.text),
                    value.span,
                );
            };
            last.items.push(block);
        }
        Ok(())
    }

    fn role_id(&self, role: &Name) -> Result<usize, Diagnostic> {
        let id = self.protocol.roles.iter().position(|r| r.name == role.text);
        id.map_or_else(
            || invalid(format!("role `{}` does not exist", role.text), role.span),
            Ok,
        )
    }

    fn role_name(&self, role: &Name) -> Result<Ident, Diagnostic> {
        let id = self.role_id(role)?;
        Ok(ident(&self.role_names[id], role.span))
    }

    fn held_value(&self, held: &HeldValue) -> Result<(Ident, Ident), Diagnostic> {
        Ok((self.role_name(&held.role)?, value(&held.value)))
    }

    fn step_name(&self, step: &Name) -> Result<Ident, Diagnostic> {
        let declared = self.protocol.steps.iter().find(|s| s.name == step.text);
        declared.map_or_else(
            || invalid(format!("step `{}` does not exist", step.text), step.span),
            |declared| {
                Ok(ident(
                    step_name(&declared.name, &self.declared_roles()),
                    step.span,
                ))
            },
        )
    }

    pub(super) fn threat(&self, threat: &Threat) -> Result<ThreatDecl, Diagnostic> {
        let Threat {
            sessions,
            network,
            corrupt,
            leaks,
            interleave,
            rom_programmable,
            extent,
        } = threat;
        let mode = |Network { passive, span }: &Network| {
            ident(if *passive { "passive" } else { "active" }, *span)
        };
        let leak = |leak: &Leak| {
            let (owner, var) = self.held_value(&leak.value)?;
            let after_step = leak.after_step.as_ref();
            Ok(LeakDecl {
                owner,
                var,
                after_step: after_step.map(|step| self.step_name(step)).transpose()?,
                span: at(leak.extent),
            })
        };
        let (mut corrupted, mut corrupt_after) = (Vec::new(), Vec::new());
        for setting in corrupt {
            for role in &setting.roles {
                let role = self.role_name(role)?;
                match &setting.after_step {
                    None => corrupted.push(role),
                    Some(step) => corrupt_after.push(TimedCorrupt {
                        role,
                        after_step: self.step_name(step)?,
                        span: at(setting.extent),
                    }),
                }
            }
        }
        Ok(ThreatDecl {
            sessions: (sessions.iter())
                .map(|(role, count)| Ok((self.role_name(role)?, *count)))
                .collect::<Result<_, Diagnostic>>()?,
            network: network.as_ref().map(mode),
            passive: network.is_some_and(|network| network.passive),
            corrupt: corrupted,
            corrupt_after,
            leaks: leaks.iter().map(leak).collect::<Result<_, Diagnostic>>()?,
            interleave: interleave.is_some(),
            rom_programmable: rom_programmable.is_some(),
            span: at(*extent),
        })
    }

    pub(super) fn goal(&mut self, goal: &Goal) -> Result<GoalDecl, Diagnostic> {
        let kind = match &goal.claim {
            Claim::Secrecy {
                value: held,
                compromise,
            } => {
                let (owner, var) = self.held_value(held)?;
                let healing = matches!(compromise, Some(Compromise::Healing { .. }));
                let after_step = compromise.as_ref().and_then(Compromise::after_step);
                let timed = after_step
                    .map(|step| self.step_name(step).map(|step| TimedGoal { healing, step }))
                    .transpose()?;
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward: matches!(compromise, Some(Compromise::Forward { .. })),
                    timed,
                }
            }
            Claim::ZeroKnowledge(held) => {
                let (owner, var) = self.held_value(held)?;
                GoalKind::ZeroKnowledge { owner, var }
            }
            Claim::Soundness {
                verifier,
                value: held,
            } => {
                let (owner, var) = self.held_value(held)?;
                GoalKind::Soundness {
                    verifier: self.role_name(verifier)?,
                    owner,
                    var,
                }
            }
            Claim::Agreement {
                verifier,
                peer,
                values,
                injective,
            } => GoalKind::Agreement {
                verifier: self.role_name(verifier)?,
                peer: self.role_name(peer)?,
                vars: values.iter().map(value).collect(),
                injective: *injective,
            },
            Claim::Never(Stmt::Assert { cond, .. }) => {
                let scope = Scope {
                    reader: None,
                    locals: &[],
                    depth: 0,
                };
                GoalKind::Never {
                    expr: self.value(cond, scope)?.known(),
                }
            }
            Claim::Never(stmt) => return invalid("a `never` goal is one condition", stmt.span()),
        };
        Ok(GoalDecl {
            kind,
            span: at(goal.extent),
        })
    }
}
