use std::sync::Arc;

use super::{Checker, LocalInfo, Scope};
use crate::ast;
use crate::codes;
use crate::constant::Size;
use crate::draws::most_of;
use crate::events::{NOW, SEND, sends, sent};
use crate::ir::{self, Expr, Stmt};
use crate::preview::{Handler, Protocol, Role, Trigger};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};

type Source = Protocol<ast::Stmt, ast::Type>;
type Checked<N> = Handler<Stmt<N>, Type<N>>;

impl<N: Size> Checker<'_, N> {
    pub(super) fn check_handlers(
        &mut self,
        protocol: &Source,
        scopes: &[Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Vec<Checked<N>> {
        let before = self.errors.len();
        let handlers: Vec<_> = (protocol.handlers.iter())
            .map(|handler| self.check_handler(handler, scopes[handler.role].clone(), edges))
            .collect();
        if self.errors.len() > before {
            return Vec::new();
        }
        let handlers: Vec<_> = handlers.into_iter().flatten().collect();
        self.check_routes(&protocol.roles, &handlers);
        handlers
    }

    fn check_handler(
        &mut self,
        handler: &Handler<ast::Stmt, ast::Type>,
        mut scope: Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Checked<N>> {
        let now = LocalInfo {
            ty: Type::U(Bits::B64),
            mutable: false,
            span: handler.span,
        };
        scope.declare(NOW, now);
        let trigger = match &handler.trigger {
            Trigger::Timeout => Trigger::Timeout,
            Trigger::Receive {
                name,
                name_span,
                ty,
                ty_span,
                from,
            } => {
                let (ty, _) = self.resolve_declared(ty, *ty_span)?;
                if ty.has_bytes(&self.structs) {
                    self.unbounded(&ty, "received", *ty_span);
                }
                self.refuse_opaque_message(&ty, *ty_span);
                self.declare_once(&mut scope, name, ty.clone(), *name_span);
                Trigger::Receive {
                    name: name.clone(),
                    name_span: *name_span,
                    ty,
                    ty_span: *ty_span,
                    from: *from,
                }
            }
        };
        let mut body = Vec::with_capacity(handler.body.len());
        for stmt in &handler.body {
            if let Some(stmt) = self.check_stmt(stmt, &Type::Unit, &mut scope, edges) {
                self.check_draw_bounds(&stmt);
                self.check_send_bounds(&stmt);
                body.push(stmt);
            }
        }
        Some(Handler {
            role: handler.role,
            trigger,
            body,
            span: handler.span,
            extent: handler.extent,
        })
    }

    fn check_send_bounds(&mut self, stmt: &Stmt<N>) {
        let bounded = most_of(&self.consts, stmt, &|stmt| sent(stmt).map(|_| 1));
        if let Err(at) = bounded {
            let message = "a loop that sends needs constant bounds";
            let error = Diagnostic::error(codes::NOT_CONSTANT, message, at);
            self.errors.push(error.with_help(
                "use literals, constants and lengths of arrays, so that the number of messages is bounded before the run",
            ));
        }
    }

    /// A `send`, which the parser accepts only in a handler, or none for another call.
    pub(super) fn check_event_statement(
        &mut self,
        call: &ast::Expr,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Option<Stmt<N>>> {
        match call {
            ast::Expr::Call {
                name, args, span, ..
            } if name == SEND => {
                let [value, to] = &args[..] else { return None };
                Some(self.check_send(value, to, *span, scope, edges))
            }
            _ => None,
        }
    }

    fn check_send(
        &mut self,
        value: &ast::Expr,
        to: &ast::Expr,
        span: Span,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Stmt<N>> {
        let value = self.check_expr(value, None, scope, edges)?;
        let to = self.check_expr(to, None, scope, edges)?;
        let ty = ir::expr_type(&value);
        if ty.has_bytes(&self.structs) {
            self.unbounded(&ty, "sent", value.span());
        }
        self.refuse_opaque_message(&ty, value.span());
        Some(Stmt::Call(Expr::Call {
            name: SEND.into(),
            args: vec![value, to],
            ret: Type::Unit,
            span,
        }))
    }

    fn check_routes(&mut self, roles: &[Role], handlers: &[Checked<N>]) {
        for (at, handler) in handlers.iter().enumerate() {
            if let Trigger::Receive { from, .. } = &handler.trigger
                && from.id == handler.role
            {
                self.errors
                    .push(own_message("receive a message from", from.span));
            }
            let same = (handlers[..at].iter()).find(|earlier| {
                earlier.role == handler.role
                    && match (&earlier.trigger, &handler.trigger) {
                        (Trigger::Timeout, Trigger::Timeout) => true,
                        (
                            Trigger::Receive { ty, from, .. },
                            Trigger::Receive {
                                ty: other_ty,
                                from: other,
                                ..
                            },
                        ) => from.id == other.id && ty == other_ty,
                        _ => false,
                    }
            });
            let Some(same) = same else { continue };
            let role = &roles[handler.role].name;
            let message = match &handler.trigger {
                Trigger::Timeout => format!("`{role}` already handles a timeout"),
                Trigger::Receive { ty, from, .. } => format!(
                    "`{role}` already handles a `{}` from `{}`",
                    self.type_str(ty),
                    roles[from.id].name
                ),
            };
            let error = Diagnostic::error(codes::DUPLICATE, message, handler.span);
            (self.errors).push(error.with_note("the first handler is here", Some(same.span)));
        }
        for handler in handlers {
            for (value, to) in sends(&handler.body) {
                let error = self.unrouted(roles, handlers, handler.role, value, to);
                self.errors.extend(error);
            }
        }
    }

    /// Why no handler receives `value` from the role `from`, if none does.
    fn unrouted(
        &self,
        roles: &[Role],
        handlers: &[Checked<N>],
        from: usize,
        value: &Expr<N>,
        to: usize,
    ) -> Option<Diagnostic> {
        if to == from {
            return Some(own_message("send a message to", value.span()));
        }
        let sent = ir::expr_type(value);
        let mut receives = (handlers.iter()).filter_map(|handler| match &handler.trigger {
            Trigger::Receive {
                ty, from: sender, ..
            } if handler.role == to && sender.id == from => Some((ty, handler.span)),
            _ => None,
        });
        let first = receives.next();
        if first.into_iter().chain(receives).any(|(ty, _)| *ty == sent) {
            return None;
        }
        let (receiver, sender) = (&roles[to].name, &roles[from].name);
        let shown = self.type_str(&sent);
        let message = format!("`{receiver}` has no handler for a `{shown}` from `{sender}`");
        Some(match first {
            Some((ty, at)) => {
                let note = format!("it receives a `{}` here", self.type_str(ty));
                let error = Diagnostic::error(codes::TYPE_MISMATCH, message, value.span());
                self.with_declarations(error.with_note(note, Some(at)), &[ty, &sent])
            }
            None => {
                let help =
                    format!("declare `on receive(name: {shown}) from {sender}` in `{receiver}`");
                Diagnostic::error(codes::UNKNOWN_NAME, message, value.span()).with_help(help)
            }
        })
    }
}

fn own_message(what: &str, at: Span) -> Diagnostic {
    let message = format!("a role cannot {what} itself");
    Diagnostic::error(codes::EFFECT, message, at)
        .with_help("keep the value in a persistent field, which later handlers read")
}
