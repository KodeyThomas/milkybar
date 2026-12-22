use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use super::{Checker, LocalInfo, Scope};
use crate::ast;
use crate::codes;
use crate::constant::Size;
use crate::draws::{iterations, most_of};
use crate::events::{NOW, SEND, SET, sends, sent};
use crate::ir::{self, ConstDef, Expr, Place, Stmt};
use crate::preview::{Declaration, Handler, Protocol, Role, SetupItem, Trigger};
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
            .map(|handler| {
                let mut scope = scopes[handler.role].clone();
                scope.fields = (protocol.role_items(handler.role))
                    .filter_map(persistent_name)
                    .collect();
                self.check_handler(handler, scope, edges)
            })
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
        let mut updates = Updates {
            consts: &self.consts,
            fields: &scope.fields,
            locals: Vec::new(),
            repeated: Vec::new(),
        };
        updates.block(&body, &mut BTreeMap::new());
        let repeated = updates.repeated;
        self.errors.extend(repeated);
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

    /// A `set` or a `send`, which the parser accepts only in a handler, or none for another call.
    pub(super) fn check_event_statement(
        &mut self,
        call: &ast::Expr,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Option<Stmt<N>>> {
        let ast::Expr::Call {
            name, args, span, ..
        } = call
        else {
            return None;
        };
        match (name.as_str(), &args[..]) {
            (SET, [ast::Expr::Local { name, span: at }, value]) => {
                Some(self.check_set((name, *at), value, *span, scope, edges))
            }
            (SEND, [value, to]) => Some(self.check_send(value, to, *span, scope, edges)),
            _ => None,
        }
    }

    fn check_set(
        &mut self,
        (name, at): (&str, Span),
        value: &ast::Expr,
        span: Span,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Stmt<N>> {
        if !scope.fields.contains(name) {
            let found = scope.lookup(name).is_some();
            if !scope.failed.contains(name) {
                let (code, message) = if found {
                    (
                        codes::IMMUTABLE,
                        format!("`{name}` is not a persistent field"),
                    )
                } else {
                    (
                        codes::UNKNOWN_NAME,
                        format!("unknown persistent field `{name}`"),
                    )
                };
                let help = format!("declare `state public {name}: T = value;` in the role");
                (self.errors).push(Diagnostic::error(code, message, at).with_help(help));
            }
            return None;
        }
        let ty = scope.frames[0].get(name)?.ty.clone();
        let value = self.check_expr(value, Some(ty), scope, edges)?;
        Some(Stmt::Assign {
            place: Place::Local {
                name: name.to_string(),
            },
            value,
            span,
        })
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

    /// Refuses a local name that hides a persistent field from the rest of its block.
    pub(super) fn refuse_hidden_field(&mut self, name: &str, scope: &Scope<N>, span: Span) {
        if scope.fields.contains(name) {
            let message = format!("`{name}` is already the name of a persistent field");
            (self.errors).push(Diagnostic::error(codes::DUPLICATE, message, span));
        }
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
        let sent = self.type_str(&sent);
        let message = format!("`{receiver}` has no handler for a `{sent}` from `{sender}`");
        Some(match first {
            Some((ty, at)) => Diagnostic::error(codes::TYPE_MISMATCH, message, value.span())
                .with_note(
                    format!("it receives a `{}` here", self.type_str(ty)),
                    Some(at),
                ),
            None => {
                let help =
                    format!("declare `on receive(name: {sent}) from {sender}` in `{receiver}`");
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

fn persistent_name(item: &SetupItem<ast::Stmt, ast::Type>) -> Option<String> {
    match item {
        SetupItem::Declare(Declaration::Value {
            persistent: true,
            stmt: ast::Stmt::Let { name, .. },
            ..
        })
        | SetupItem::Declare(Declaration::Draw {
            persistent: true,
            name,
            ..
        }) => Some(name.clone()),
        _ => None,
    }
}

/// Finds the fields that one path through a handler can update twice.
struct Updates<'a, N> {
    consts: &'a [ConstDef<N>],
    fields: &'a HashSet<String>,
    locals: Vec<String>,
    repeated: Vec<Diagnostic>,
}

type Updated = BTreeMap<String, Span>;

impl<N: Size> Updates<'_, N> {
    fn field<'s>(&self, stmt: &'s Stmt<N>) -> Option<(&'s str, Span)> {
        match stmt {
            Stmt::Assign {
                place: Place::Local { name },
                span,
                ..
            } if self.fields.contains(name) && !self.locals.contains(name) => Some((name, *span)),
            _ => None,
        }
    }

    fn block(&mut self, stmts: &[Stmt<N>], updated: &mut Updated) {
        let outer = self.locals.len();
        for stmt in stmts {
            self.statement(stmt, updated);
        }
        self.locals.truncate(outer);
    }

    fn statement(&mut self, stmt: &Stmt<N>, updated: &mut Updated) {
        if let Some((name, at)) = self.field(stmt) {
            if let Some(first) = updated.insert(name.to_string(), at) {
                let message = format!("a handler can update `{name}` only once");
                let error = Diagnostic::error(codes::EFFECT, message, at)
                    .with_note("the first update is here", Some(first))
                    .with_help(
                        "compute the value in a `let mut` first, then `set` the field to it",
                    );
                self.repeated.push(error);
            }
            return;
        }
        match stmt {
            Stmt::Let { name, .. } => self.locals.push(name.clone()),
            Stmt::Block(body) => self.block(&body.stmts, updated),
            Stmt::If { then, els, .. } => {
                let mut other = updated.clone();
                self.block(&then.stmts, updated);
                if let Some(els) = els {
                    self.statement(els, &mut other);
                }
                updated.append(&mut other);
            }
            Stmt::For {
                start, end, body, ..
            } => {
                let before = updated.clone();
                self.block(&body.stmts, updated);
                if iterations(self.consts, start, end).is_ok_and(|count| count <= 1) {
                    return;
                }
                for (name, &at) in updated.iter() {
                    if before.get(name) == Some(&at) {
                        continue;
                    }
                    let message = format!("a loop can update `{name}` more than once");
                    let error = Diagnostic::error(codes::EFFECT, message, at);
                    self.repeated.push(error.with_help(
                        "compute the value in a `let mut` first, then `set` the field after the loop",
                    ));
                }
            }
            _ => {}
        }
    }
}
