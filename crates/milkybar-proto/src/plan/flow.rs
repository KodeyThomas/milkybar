use milkybar_lang::ast::BinOp;
use milkybar_lang::ir::{Builtin, Expr, FieldFn, Stmt};
use milkybar_lang::{Diagnostic, Span, codes};

use super::{Action, Sequence, invalid, walk};
use crate::{Label, Origin};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Taint {
    Clean,
    Drawn,
    Secret,
}

impl Taint {
    fn source(self) -> &'static str {
        match self {
            Self::Clean => "public data",
            Self::Drawn => "a draw",
            Self::Secret => "a secret",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flow {
    pub labels: Vec<Label>,
    /// The computations that are assertions over a secret.
    pub secret_checks: Vec<usize>,
}

struct Tracker<'a> {
    sequence: &'a Sequence<Stmt>,
    origins: &'a [Origin],
    taint: Vec<Taint>,
    decided: Vec<Taint>,
    secret_checks: Vec<usize>,
}

pub(super) fn track(
    sequence: &Sequence<Stmt>,
    origins: &[Origin],
) -> Result<Flow, Vec<Diagnostic>> {
    let mut tracker = Tracker {
        sequence,
        origins,
        taint: vec![Taint::Clean; sequence.bindings.len()],
        decided: vec![Taint::Clean; sequence.roles.len()],
        secret_checks: Vec::new(),
    };
    let mut refused = Vec::new();
    for t in &sequence.transitions {
        for &id in &t.receives {
            let message = &sequence.messages[id];
            tracker.taint[message.target] = tracker.taint[message.source];
        }
        for &id in &t.draws {
            let binding = sequence.draws[id];
            tracker.taint[binding] = tracker.declared(binding, Taint::Drawn);
        }
        for action in &t.body {
            let followed = match *action {
                Action::Compute(id) => tracker.compute(t.role, id),
                Action::Send(id) => tracker.send(t.role, id),
            };
            refused.extend(followed.err());
        }
    }
    if refused.is_empty() {
        let labels = (origins.iter().zip(&tracker.taint))
            .map(|(&origin, &taint)| Label {
                origin,
                secret: taint == Taint::Secret,
            })
            .collect();
        Ok(Flow {
            labels,
            secret_checks: tracker.secret_checks,
        })
    } else {
        Err(refused)
    }
}

impl Tracker<'_> {
    fn declared(&self, binding: usize, value: Taint) -> Taint {
        match self.origins[binding] {
            Origin::Secret | Origin::Nonce => Taint::Secret,
            _ => value,
        }
    }

    fn read(&self, role: usize, value: &Expr) -> Result<Taint, Diagnostic> {
        let mut taint = Taint::Clean;
        walk(value, &mut |e| {
            if let Expr::Local { name, span, .. } = e {
                let Some(binding) = self.sequence.binding(role, name) else {
                    return invalid(format!("`{name}` is not bound by this role"), *span);
                };
                taint = taint.max(self.taint[binding]);
            }
            Ok(())
        })?;
        Ok(taint)
    }

    fn traps_on_draw(&self, role: usize, value: &Expr) -> Result<bool, Diagnostic> {
        let mut found = false;
        walk(value, &mut |e| {
            if can_trap(e) {
                walk(e, &mut |part| {
                    found |= matches!(part, Expr::Local { .. })
                        && self.read(role, part)? == Taint::Drawn;
                    Ok(())
                })?;
            }
            Ok(())
        })?;
        Ok(found)
    }

    fn compute(&mut self, role: usize, id: usize) -> Result<(), Diagnostic> {
        match &self.sequence.computations[id] {
            Stmt::Let {
                name, value, span, ..
            } => {
                let Some(binding) = self.sequence.binding(role, name) else {
                    return invalid(format!("`{name}` has no binding"), *span);
                };
                let taint = self.read(role, value)?;
                if self.origins[binding] == Origin::Public && taint == Taint::Secret {
                    return Err(Diagnostic::error(
                        codes::SECRET_TO_PUBLIC,
                        format!("`{name}` is `public` but its value depends on a secret"),
                        value.span(),
                    ));
                }
                if self.traps_on_draw(role, value)? {
                    self.decided[role] = self.decided[role].max(Taint::Drawn);
                }
                self.taint[binding] = self.declared(binding, taint);
            }
            Stmt::Assert { cond, .. } => {
                let taint = self.read(role, cond)?;
                self.decided[role] = self.decided[role].max(taint);
                if taint == Taint::Secret {
                    self.secret_checks.push(id);
                }
            }
            other => {
                let held = (self.sequence.bindings.iter().zip(&self.taint))
                    .any(|(b, &taint)| b.role == role && taint != Taint::Clean);
                if held {
                    return invalid(
                        "this statement is not supported in a role that holds a draw or a secret",
                        other.span(),
                    );
                }
            }
        }
        Ok(())
    }

    fn send(&self, role: usize, id: usize) -> Result<(), Diagnostic> {
        let message = &self.sequence.messages[id];
        let source = &self.sequence.bindings[message.source];
        let taint = self.taint[message.source];
        if message.step.is_none() {
            return if self.origins[message.source] == Origin::Public {
                Ok(())
            } else {
                invalid(
                    format!("`{}` is imported but not `public`", source.name),
                    message.span,
                )
            };
        }
        let name = &source.name;
        let reason = match (taint, self.decided[role]) {
            (Taint::Clean, Taint::Clean) => return Ok(()),
            (Taint::Clean, decided) => format!(
                "sending `{name}` after an assertion or a possible trap that depends on {}",
                decided.source()
            ),
            (taint, _) => format!("sending `{name}`, which depends on {},", taint.source()),
        };
        Err(unchecked(&reason, message.span)
            .with_note(format!("`{name}` is bound here"), Some(source.span)))
    }
}

fn can_trap(e: &Expr) -> bool {
    match e {
        Expr::Binary { op, ty, .. } if ty.is_field() => *op == BinOp::Div,
        Expr::Binary { op, .. } => !matches!(
            op,
            BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                | BinOp::WrapAdd
                | BinOp::WrapSub
                | BinOp::WrapMul
        ),
        Expr::Index { index, .. } => !matches!(**index, Expr::Int { .. }),
        Expr::Builtin {
            builtin: Builtin::Field(_, function),
            ..
        } => *function == FieldFn::Inv,
        Expr::Builtin { .. } | Expr::Call { .. } | Expr::Cast { .. } => true,
        _ => false,
    }
}

fn unchecked(what: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::UNSUPPORTED,
        format!("{what} is not supported: the secrecy of messages is not checked yet"),
        at,
    )
}
