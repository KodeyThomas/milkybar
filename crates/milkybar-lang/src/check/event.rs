use std::sync::Arc;

use super::family::Origin;
use super::{Checker, LocalInfo, Scope};
use crate::ast;
use crate::codes;
use crate::constant::Size;
use crate::draws::most_of;
use crate::events::{NOW, SEND, SEND_TO_EVERY, Sent, is_send, sends, sent};
use crate::ir::{self, Expr, Stmt};
use crate::preview::{Handler, Members, Protocol, Role, RoleRef, Site, Trigger};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::u256::U256;

type Source = Protocol<ast::Stmt, ast::Type, ast::Expr>;
type Written = Handler<ast::Stmt, ast::Type, ast::Expr>;
type Checked<N> = Handler<Stmt<N>, Type<N>>;

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn check_handlers(
        &mut self,
        protocol: &Source,
        origins: &[Origin<'a, N>],
        scopes: &[Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Vec<Checked<N>> {
        let before = self.errors.len();
        let mut handlers = Vec::new();
        for (role, origin) in origins.iter().enumerate() {
            let written: Vec<&Written> = match origin.template() {
                Some(template) => template.handlers.iter().collect(),
                None => (protocol.handlers.iter())
                    .filter(|h| h.role == role)
                    .collect(),
            };
            let checked = self.in_role(origin, |this| {
                (written.into_iter())
                    .filter_map(|h| this.check_handler(h, role, scopes[role].clone(), edges))
                    .collect::<Vec<_>>()
            });
            handlers.extend(checked.into_iter().flatten());
        }
        if self.errors.len() > before {
            return Vec::new();
        }
        self.check_routes(&protocol.roles, origins, &handlers);
        handlers
    }

    pub(super) fn check_handler(
        &mut self,
        handler: &Written,
        role: usize,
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
                members,
                sender,
            } => {
                let source = self.receives_from(*from, members);
                let (ty, _) = self.resolve_declared(ty, *ty_span)?;
                if ty.has_bytes(&self.structs) {
                    self.unbounded(&ty, "received", *ty_span);
                }
                self.check_encodings(&ty, *ty_span);
                self.declare_once(&mut scope, name, ty.clone(), *name_span);
                if let Some((sender, at)) = sender {
                    self.record_type(Site::name(*at), sender, &Type::U(Bits::B64));
                    self.declare_once(&mut scope, sender, Type::U(Bits::B64), *at);
                }
                let (from, members) = source?;
                Trigger::Receive {
                    name: name.clone(),
                    name_span: *name_span,
                    ty,
                    ty_span: *ty_span,
                    from,
                    members,
                    sender: sender.clone(),
                }
            }
        };
        let mut body = Vec::with_capacity(handler.body.len());
        for stmt in &handler.body {
            if let Some(stmt) = self.check_stmt(stmt, &Type::Unit, &mut scope, edges) {
                if !self.leaves_sizes_open() {
                    self.check_draw_bounds(&stmt);
                    self.check_send_bounds(&stmt);
                }
                body.push(stmt);
            }
        }
        Some(Handler {
            role,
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
            } if is_send(name) => Some(self.check_send(name, args, *span, scope, edges)),
            _ => None,
        }
    }

    fn check_send(
        &mut self,
        name: &str,
        args: &[ast::Expr],
        span: Span,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Stmt<N>> {
        let [
            value,
            ast::Expr::Int {
                value: to,
                span: at,
                ..
            },
            index @ ..,
        ] = args
        else {
            return None;
        };
        let value = self.check_expr(value, None, scope, edges)?;
        let ty = ir::expr_type(&value);
        if ty.has_bytes(&self.structs) {
            self.unbounded(&ty, "sent", value.span());
        }
        self.check_encodings(&ty, value.span());
        let members = match index.first() {
            Some(index) => Members::One(index),
            None if name == SEND_TO_EVERY => Members::Every,
            None => Members::Only,
        };
        let to = RoleRef {
            id: to.to_u64()? as usize,
            span: *at,
        };
        let (role, members) = self.sends_to(to, members, scope, edges)?;
        let role = Expr::Int {
            value: U256::from_u64(role as u64),
            ty: Type::U(Bits::B64),
            span: *at,
        };
        let name = match members {
            Members::Every => SEND_TO_EVERY,
            Members::Only | Members::One(_) => SEND,
        };
        let mut args = vec![value, role];
        if let Members::One(index) = members {
            args.push(index);
        }
        Some(Stmt::Call(Expr::Call {
            name: name.into(),
            args,
            ret: Type::Unit,
            span,
        }))
    }

    fn check_routes(&mut self, roles: &[Role], origins: &[Origin<'a, N>], handlers: &[Checked<N>]) {
        for (at, handler) in handlers.iter().enumerate() {
            let origin = &origins[handler.role];
            if let Trigger::Receive { from, .. } = &handler.trigger
                && from.id == handler.role
                && matches!(origin.size(), None | Some(1))
                && !handler.trigger.is_from_every()
            {
                let error = own_message("receive a message from", from.span);
                self.errors.push(origin.relate(error));
            }
            let same = (handlers[..at].iter()).find(|earlier| {
                earlier.role == handler.role && earlier.trigger.overlaps(&handler.trigger)
            });
            let Some(same) = same else { continue };
            let role = &roles[handler.role].name;
            let message = match &handler.trigger {
                Trigger::Timeout => format!("`{role}` already handles a timeout"),
                Trigger::Receive {
                    ty, from, members, ..
                } => format!(
                    "`{role}` already handles a `{}` from `{}`",
                    self.type_str(ty),
                    members.of(&roles[from.id].name)
                ),
            };
            let error = Diagnostic::error(codes::DUPLICATE, message, handler.span)
                .with_note("the first handler is here", Some(same.span));
            self.errors.push(origin.relate(error));
        }
        let sizes: Vec<_> = origins.iter().map(Origin::size).collect();
        for handler in handlers {
            for sent in sends(&handler.body) {
                let error = self.unrouted(roles, &sizes, handlers, handler.role, &sent);
                self.errors
                    .extend(error.map(|error| origins[handler.role].relate(error)));
            }
        }
    }

    /// Why a member of the role `from` that sends `sent` reaches one without a handler for it, if
    /// there is such a pair.
    fn unrouted(
        &self,
        roles: &[Role],
        sizes: &[Option<u64>],
        handlers: &[Checked<N>],
        from: usize,
        sent: &Sent<N>,
    ) -> Option<Diagnostic> {
        let at = sent.value.span();
        let ty = ir::expr_type(sent.value);
        let mut excused = None;
        if sent.role == from {
            if matches!(sizes[from], None | Some(1)) {
                return (!matches!(sent.members, Members::Every))
                    .then(|| own_message("send a message to", at));
            }
            if let Members::One(member) = sent.members {
                excused = self
                    .known_integer(member)
                    .and_then(|member| member.to_u64());
            }
        }
        let receives = || {
            (handlers.iter()).filter_map(|handler| match &handler.trigger {
                Trigger::Receive {
                    ty,
                    from: sender,
                    members,
                    ..
                } if handler.role == sent.role && sender.id == from => {
                    Some((ty, *members, handler.span))
                }
                _ => None,
            })
        };
        let covers = |sender: Option<u64>| {
            receives().any(|(received, members, _)| {
                *received == ty
                    && match members {
                        Members::Only | Members::Every => true,
                        Members::One(member) => sender == Some(member),
                    }
            })
        };
        if covers(None) {
            return None;
        }
        let handled = |sender: u64| Some(sender) == excused || covers(Some(sender));
        let sender = match sizes[from] {
            None => Members::Only,
            Some(size) => Members::One((0..size).find(|&sender| !handled(sender))?),
        };
        let receiver = &roles[sent.role].name;
        let sender = sender.of(&roles[from].name);
        let shown = self.type_str(&ty);
        let message = format!("`{receiver}` has no handler for a `{shown}` from `{sender}`");
        Some(match receives().find(|(received, ..)| **received != ty) {
            Some((received, _, span)) => {
                let note = format!("it receives a `{}` here", self.type_str(received));
                let error = Diagnostic::error(codes::TYPE_MISMATCH, message, at);
                self.with_declarations(error.with_note(note, Some(span)), &[received, &ty])
            }
            None => {
                let help =
                    format!("declare `on receive(name: {shown}) from {sender}` in `{receiver}`");
                Diagnostic::error(codes::UNKNOWN_NAME, message, at).with_help(help)
            }
        })
    }
}

impl<N: PartialEq> Trigger<Type<N>> {
    fn is_from_every(&self) -> bool {
        matches!(
            self,
            Self::Receive {
                members: Members::Every,
                ..
            }
        )
    }

    /// Whether one event can fit both triggers.
    fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Timeout, Self::Timeout) => true,
            (
                Self::Receive {
                    ty, from, members, ..
                },
                Self::Receive {
                    ty: other_ty,
                    from: other,
                    members: other_members,
                    ..
                },
            ) => {
                from.id == other.id
                    && ty == other_ty
                    && match (members, other_members) {
                        (Members::One(a), Members::One(b)) => a == b,
                        _ => true,
                    }
            }
            _ => false,
        }
    }
}

fn own_message(what: &str, at: Span) -> Diagnostic {
    let message = format!("a role cannot {what} itself");
    Diagnostic::error(codes::EFFECT, message, at)
        .with_help("keep the value in a persistent field, which later handlers read")
}
