use milkybar_source::scan::TokenKind;

use super::label::labelled;
use super::{Parser, unsupported};
use crate::ast::{Block, Stmt, Type};
use crate::codes;
use crate::events;
use crate::preview::{Handler, Role, RoleRef, TokenRole, Trigger};
use crate::span::{Diagnostic, Span};

struct Received {
    name: String,
    name_span: Span,
    ty: Type,
    ty_span: Span,
    from: (String, Span),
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
    pub(super) fn resolve(self, roles: &[Role]) -> Result<Handler<Stmt, Type>, Diagnostic> {
        let trigger = match self.received {
            None => Trigger::Timeout,
            Some(received) => {
                let (from, span) = received.from;
                let Some(id) = roles.iter().position(|r| r.name == from) else {
                    let message = format!("unknown role `{from}`");
                    return Err(Diagnostic::error(codes::UNKNOWN_NAME, message, span));
                };
                Trigger::Receive {
                    name: received.name,
                    name_span: received.name_span,
                    ty: received.ty,
                    ty_span: received.ty_span,
                    from: RoleRef { id, span },
                }
            }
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

    /// Whether a role of the protocol whose body starts here has a handler.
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
            if depth == 2 && self.begins_handler(at) {
                return true;
            }
        }
        false
    }

    /// Takes the word `state` before a persistent field.
    pub(super) fn persistent(&mut self) -> Result<bool, Diagnostic> {
        if !(self.at_word("state") && self.follows(|next| matches!(next, TokenKind::Ident(_)))) {
            return Ok(false);
        }
        self.word("state");
        if self.at_word("public") || self.at_word("secret") {
            Ok(true)
        } else {
            Err(self.syntax("`public` or `secret` after `state`"))
        }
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
        if self.at_word("knows") {
            return Err(unsupported(
                "an import between roles with handlers",
                self.span(),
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
        let from = self.endpoint()?;
        Ok(Received {
            name,
            name_span,
            ty,
            ty_span,
            from,
        })
    }

    fn endpoint(&mut self) -> Result<(String, Span), Diagnostic> {
        let role = self.name("a role name")?;
        if *self.kind() == TokenKind::LBracket {
            return Err(unsupported("a member of a role family", self.span()));
        }
        Ok(role)
    }

    /// A `set` or a `send`, if the statement at `at` is one.
    pub(super) fn event_statement(&mut self, at: Span) -> Result<Option<Stmt>, Diagnostic> {
        if self.at_word("set") && self.follows(|next| matches!(next, TokenKind::Ident(_))) {
            self.word("set");
            let field = self.name("a persistent field")?;
            if *self.kind() == TokenKind::LBracket {
                let error = unsupported("`set` of one element", self.span());
                return Err(
                    error.with_help("change a copy of the array, then `set` the field to it")
                );
            }
            self.expect(&TokenKind::Assign, "`=`")?;
            let value = self.expr()?;
            let span = at.merge(value.span());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            return Ok(Some(events::set(field, value, span)));
        }
        if self.begins("send") {
            self.word("send");
            let value = self.expr()?;
            if !self.word("to") {
                return Err(self.syntax("`to` and the receiving role"));
            }
            let to = self.endpoint()?;
            let span = at.merge(self.previous());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            return Ok(Some(events::send(value, to, span)));
        }
        Ok(None)
    }
}
