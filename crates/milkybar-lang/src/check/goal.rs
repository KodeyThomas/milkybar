use super::{Checker, Scope};
use crate::constant::Size;
use crate::preview::{Claim, Compromise, Goal, HeldValue, Name, Protocol, Step, Threat};
use crate::span::Diagnostic;
use crate::types::Type;
use crate::{ast, codes, ir};

type Source = Protocol<ast::Stmt, ast::Type, ast::Expr>;

fn unknown(message: String, name: &Name) -> Diagnostic {
    Diagnostic::error(codes::UNKNOWN_HOLDER, message, name.span)
}

fn uncheckable(message: String, name: &Name) -> Diagnostic {
    Diagnostic::error(codes::GOAL_UNCHECKABLE, message, name.span)
}

impl<N: Size> Checker<'_, N> {
    pub(super) fn check_threat(&mut self, protocol: &Source, threat: &Threat, scopes: &[Scope<N>]) {
        for role in threat.sessions.iter().map(|(role, _)| role) {
            self.role_id(protocol, role);
        }
        for corrupt in &threat.corrupt {
            for role in &corrupt.roles {
                self.role_id(protocol, role);
            }
            self.check_step_name(protocol, corrupt.after_step.as_ref());
        }
        for leak in &threat.leaks {
            self.check_held(protocol, &leak.value, scopes);
            self.check_step_name(protocol, leak.after_step.as_ref());
        }
    }

    pub(super) fn check_healing_after(
        &mut self,
        protocol: &Source,
        step: &Step<ast::Stmt, ast::Type>,
        scopes: &[Scope<N>],
    ) {
        for goal in &protocol.goals {
            let Claim::Secrecy {
                value: HeldValue { role, value },
                compromise: Some(Compromise::Healing { after_step }),
            } = &goal.claim
            else {
                continue;
            };
            let mut holders = protocol.roles.iter().zip(scopes);
            if after_step.text == step.name
                && holders
                    .any(|(r, scope)| r.name == role.text && scope.lookup(&value.text).is_some())
            {
                let message = format!(
                    "`{}` already holds `{}` when step `{}` ends, so the corruption reveals it",
                    role.text, value.text, step.name
                );
                let help = "a `healing` goal is about a value bound only after its step";
                self.errors
                    .push(uncheckable(message, value).with_help(help));
            }
        }
    }

    pub(super) fn check_goal(
        &mut self,
        protocol: &Source,
        goal: &Goal<ast::Stmt>,
        scopes: &[Scope<N>],
        all_roles: &mut Scope<N>,
    ) -> Option<Goal<ir::Stmt<N>>> {
        let claim = match &goal.claim {
            Claim::Secrecy { value, compromise } => {
                self.check_held(protocol, value, scopes);
                let after_step = compromise.as_ref().and_then(Compromise::after_step);
                self.check_step_name(protocol, after_step);
                Claim::Secrecy {
                    value: value.clone(),
                    compromise: compromise.clone(),
                }
            }
            Claim::ZeroKnowledge(value) => {
                self.check_held(protocol, value, scopes);
                Claim::ZeroKnowledge(value.clone())
            }
            Claim::Soundness { verifier, value } => {
                self.check_accepting(protocol, verifier);
                self.check_held(protocol, value, scopes);
                if value.role.text == verifier.text {
                    self.errors.push(uncheckable(
                        format!("`{}` proves this value to itself", verifier.text),
                        &value.role,
                    ));
                }
                Claim::Soundness {
                    verifier: verifier.clone(),
                    value: value.clone(),
                }
            }
            Claim::Agreement {
                verifier,
                peer,
                values,
                injective,
            } => {
                let holders = [
                    self.check_accepting(protocol, verifier),
                    self.role_id(protocol, peer),
                ];
                if peer.text == verifier.text {
                    self.errors.push(uncheckable(
                        format!("an agreement of `{}` with itself cannot fail", peer.text),
                        peer,
                    ));
                }
                for value in values {
                    self.check_shared(protocol, holders, value, scopes);
                }
                Claim::Agreement {
                    verifier: verifier.clone(),
                    peer: peer.clone(),
                    values: values.clone(),
                    injective: *injective,
                }
            }
            Claim::Never(stmt) => {
                let mut edges = Vec::new();
                Claim::Never(self.check_stmt(stmt, &Type::Unit, all_roles, &mut edges)?)
            }
        };
        Some(Goal {
            claim,
            extent: goal.extent,
        })
    }

    fn role_id(&mut self, protocol: &Source, role: &Name) -> Option<usize> {
        let id = protocol.roles.iter().position(|r| r.name == role.text);
        if id.is_none() {
            let message = format!("unknown role `{}`", role.text);
            self.errors.push(unknown(message, role));
        }
        id
    }

    fn check_step_name(&mut self, protocol: &Source, step: Option<&Name>) {
        if let Some(step) = step
            && protocol.steps.iter().all(|s| s.name != step.text)
        {
            let message = format!("unknown step `{}`", step.text);
            self.errors.push(unknown(message, step));
        }
    }

    fn check_accepting(&mut self, protocol: &Source, role: &Name) -> Option<usize> {
        let id = self.role_id(protocol, role)?;
        let own = |verifier: Option<usize>| verifier == Some(id);
        if !(protocol.verifies.iter()).any(|v| own(v.role.map(|role| role.id))) {
            let message = format!("role `{}` has no acceptance condition", role.text);
            let help = format!("add a `verify {} {{ ... }}` block", role.text);
            self.errors.push(uncheckable(message, role).with_help(help));
        }
        Some(id)
    }

    fn check_held(&mut self, protocol: &Source, value: &HeldValue, scopes: &[Scope<N>]) {
        if let Some(role) = self.role_id(protocol, &value.role) {
            self.held_type(protocol, role, &value.value, scopes);
        }
    }

    fn held_type(
        &mut self,
        protocol: &Source,
        role: usize,
        value: &Name,
        scopes: &[Scope<N>],
    ) -> Option<Type<N>> {
        let held = scopes[role].lookup(&value.text);
        if held.is_none() && !scopes[role].failed.contains(&value.text) {
            let role = &protocol.roles[role].name;
            let message = format!("role `{role}` never holds a value `{}`", value.text);
            self.errors.push(unknown(message, value));
        }
        held.map(|info| info.ty.clone())
    }

    fn check_shared(
        &mut self,
        protocol: &Source,
        holders: [Option<usize>; 2],
        value: &Name,
        scopes: &[Scope<N>],
    ) {
        let mut first: Option<Type<N>> = None;
        for role in holders.into_iter().flatten() {
            let Some(ty) = self.held_type(protocol, role, value, scopes) else {
                return;
            };
            if let Some(first) = first.replace(ty.clone())
                && first != ty
            {
                let error = Diagnostic::error(
                    codes::GOAL_TYPES,
                    format!(
                        "`{}` is a `{}` in one role and a `{}` in the other",
                        value.text,
                        self.type_str(&first),
                        self.type_str(&ty)
                    ),
                    value.span,
                );
                self.errors
                    .push(self.with_declarations(error, &[&first, &ty]));
            }
        }
    }
}
