use milkybar_source::scan::TokenKind;

use super::Parser;
use super::label::labelled;
use crate::ast::{Block, Expr, Stmt, Type};
use crate::codes;
use crate::constant;
use crate::events;
use crate::preview::{Handler, Members, Role, TokenRole, Trigger};
use crate::span::{Diagnostic, Span};

struct Received {
    name: String,
    name_span: Span,
    ty: Type,
    ty_span: Span,
    from: Endpoint,
    sender: Option<(String, Span)>,
}

/// A role by its name, or members of a family.
pub(super) struct Endpoint {
    pub role: (String, Span),
    pub members: Members<Expr>,
}

/// A handler whose sender may be declared after it.
pub(super) struct HandlerItem {
    role: usize,
    received: Option<Received>,
    body: Block,
    span: Span,
    extent: Span,
}

impl HandlerItem {
    pub(super) fn resolve(self, roles: &[Role]) -> Result<Handler<Stmt, Type, Expr>, Diagnostic> {
        let trigger = match self.received {
            None => Trigger::Timeout,
            Some(received) => Trigger::Receive {
                name: received.name,
                name_span: received.name_span,
                ty: received.ty,
                ty_span: received.ty_span,
                from: received.from.resolve(roles)?,
                members: received.from.members,
                sender: received.sender,
            },
        };
        Ok(Handler {
            role: self.role,
            trigger,
            body: self.body.stmts,
            span: self.span,
            extent: self.extent,
        })
    }
}

impl Parser<'_> {
    pub(super) fn begins_handler(&self, at: usize) -> bool {
        let is = |at: usize, words: &[&str]| {
            (self.tokens.get(at)).is_some_and(
                |t| matches!(&t.kind, TokenKind::Ident(word) if words.contains(&word.as_str())),
            )
        };
        is(at, &["on"]) && is(at + 1, &["receive", "timeout"])
    }

    /// Whether a role of the protocol whose body starts here has a handler or a template.
    pub(super) fn declares_handlers(&self) -> bool {
        let mut depth = 1usize;
        for (at, token) in self.tokens.iter().enumerate().skip(self.pos) {
            match token.kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return false;
            }
            let is_role =
                matches!(&token.kind, TokenKind::Ident(word) if depth == 1 && word == "role");
            if depth == 2 && self.begins_handler(at) || is_role && self.begins_instance(at + 1) {
                return true;
            }
        }
        false
    }

    pub(super) fn refuse_sequential_item(&self) -> Result<(), Diagnostic> {
        if !self.follows(|next| matches!(next, TokenKind::Ident(_))) {
            return Ok(());
        }
        if self.at_word("nonce") {
            let message = "a role with handlers cannot declare a `nonce`";
            return Err(Diagnostic::error(codes::EFFECT, message, self.span()).with_help(
                "a handler can run any number of times; use `secret`, and release each sent value with `declassify`",
            ));
        }
        Ok(())
    }

    pub(super) fn handler(&mut self, role: usize) -> Result<HandlerItem, Diagnostic> {
        let start = self.span();
        self.word("on");
        let received = if self.word("timeout") {
            None
        } else {
            self.word("receive");
            self.mark_previous(TokenRole::Plain);
            Some(self.received()?)
        };
        let span = start.merge(self.previous());
        self.in_handler = true;
        let body = self.block();
        self.in_handler = false;
        Ok(HandlerItem {
            role,
            received,
            body: body?,
            span,
            extent: start.merge(self.previous()),
        })
    }

    fn received(&mut self) -> Result<Received, Diagnostic> {
        self.expect(&TokenKind::LParen, "`(`")?;
        let (name, name_span) = self.name("a name for the payload")?;
        self.expect(&TokenKind::Colon, "`:`")?;
        let start = self.span();
        self.in_handler = true;
        let ty = self.ty();
        self.in_handler = false;
        let ty = ty?;
        let ty_span = start.merge(self.previous());
        if labelled(&ty) {
            let error = Diagnostic::error(codes::QUALIFIER, "a received value is public", ty_span);
            return Err(error.with_help(
                "write the type without a label, and bind the value again as `let name: secret T = ..`",
            ));
        }
        self.expect(&TokenKind::RParen, "`)`")?;
        if !self.word("from") {
            return Err(self.syntax("`from` and the sending role"));
        }
        let from = self.fixed_endpoint()?;
        let sender = if from.members == Members::Every && self.word("as") {
            Some(self.name("a name for the index of the sender")?)
        } else {
            None
        };
        Ok(Received {
            name,
            name_span,
            ty,
            ty_span,
            from,
            sender,
        })
    }

    /// An endpoint whose index, if it has one, is a constant.
    pub(super) fn fixed_endpoint(&mut self) -> Result<Endpoint, Diagnostic> {
        let endpoint = self.endpoint()?;
        if let Members::One(index) = &endpoint.members {
            constant::check_grammar(index)?;
        }
        Ok(endpoint)
    }

    fn endpoint(&mut self) -> Result<Endpoint, Diagnostic> {
        let role = self.name("a role name")?;
        let members = if !self.eat(&TokenKind::LBracket) {
            Members::Only
        } else {
            let members = if self.eat(&TokenKind::Star) {
                Members::Every
            } else {
                Members::One(self.expr()?)
            };
            self.expect(&TokenKind::RBracket, "`]`")?;
            members
        };
        Ok(Endpoint { role, members })
    }

    pub(super) fn send(&mut self, at: Span) -> Result<Stmt, Diagnostic> {
        self.word("send");
        let value = self.expr()?;
        if !self.word("to") {
            return Err(self.syntax("`to` and the receiving role"));
        }
        let to = self.endpoint()?;
        let span = at.merge(self.previous());
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(events::send(value, to.role, to.members, span))
    }
}
