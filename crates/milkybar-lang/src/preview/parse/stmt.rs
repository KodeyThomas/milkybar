use milkybar_source::scan::TokenKind;

use super::{Parser, RESERVED, unsupported};
use crate::ast::{Block, Expr, Place, Stmt};
use crate::codes;
use crate::draws;
use crate::parser::{MAX_DEPTH, place};
use crate::span::{Diagnostic, Span};

pub(super) fn asserts(block: &Block) -> bool {
    block.stmts.iter().any(statement_asserts)
}

fn statement_asserts(stmt: &Stmt) -> bool {
    match stmt {
        Stmt::Assert { .. } => true,
        Stmt::Block(body) | Stmt::For { body, .. } => asserts(body),
        Stmt::If { then, els, .. } => {
            asserts(then) || els.as_deref().is_some_and(statement_asserts)
        }
        Stmt::Let { .. } | Stmt::Assign { .. } | Stmt::Expr(_) | Stmt::Return { .. } => false,
    }
}

fn misplaced_send(at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::EFFECT,
        "a send must stand directly in its step",
        at,
    )
    .with_help("bind the value in the role block, then write `A -> B: value;` after the block; a sequential step sends the same messages in every run")
}

impl Parser<'_> {
    pub(super) fn previous(&self) -> Span {
        super::span(self.tokens[self.pos - 1].span)
    }

    pub(super) fn follows(&self, wanted: impl Fn(&TokenKind) -> bool) -> bool {
        wanted(&self.tokens[(self.pos + 1).min(self.tokens.len() - 1)].kind)
    }

    pub(super) fn begins(&self, word: &str) -> bool {
        self.at_word(word)
            && !self.follows(|next| matches!(next, TokenKind::Assign | TokenKind::Dot))
    }

    pub(super) fn mutable_name(&self, at: usize) -> Option<Span> {
        match &self.tokens[at..] {
            [word, name, ..]
                if matches!(&word.kind, TokenKind::Ident(word) if word == "mut")
                    && matches!(name.kind, TokenKind::Ident(_)) =>
            {
                Some(super::span(word.span))
            }
            _ => None,
        }
    }

    fn nested<T>(
        &mut self,
        parse: impl FnOnce(&mut Self) -> Result<T, Diagnostic>,
    ) -> Result<T, Diagnostic> {
        if self.depth >= MAX_DEPTH {
            return Err(Diagnostic::error(
                codes::TOO_DEEP,
                format!("nesting exceeds the limit of {MAX_DEPTH} levels"),
                self.span(),
            ));
        }
        self.depth += 1;
        let parsed = parse(self);
        self.depth -= 1;
        parsed
    }

    pub(super) fn block(&mut self) -> Result<Block, Diagnostic> {
        self.nested(|parser| {
            let open = parser.span();
            parser.expect(&TokenKind::LBrace, "`{`")?;
            let mut stmts = Vec::new();
            while !parser.eat(&TokenKind::RBrace) {
                stmts.push(parser.statement()?);
            }
            Ok(Block {
                stmts,
                span: open.merge(parser.previous()),
            })
        })
    }

    pub(super) fn statement(&mut self) -> Result<Stmt, Diagnostic> {
        let at = self.span();
        if *self.kind() == TokenKind::LBrace {
            return self.block().map(Stmt::Block);
        }
        if self.word("let") {
            return self.binding(at);
        }
        if self.word("assert") {
            let cond = self.expr()?;
            let span = at.merge(cond.span());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            return Ok(Stmt::Assert { cond, span });
        }
        if self.word("return") {
            return self.result(at);
        }
        if self.begins("if") {
            return self.nested(Self::conditional);
        }
        if self.begins("for") {
            return self.nested(Self::bounded_loop);
        }
        if self.in_handler && self.begins("send") {
            return self.send(at);
        }
        if self.in_handler && (self.reveals() || self.follows(|next| *next == TokenKind::Arrow)) {
            let message = "this send belongs to a protocol with steps";
            return Err(Diagnostic::error(codes::EFFECT, message, at)
                .with_help("a handler sends with `send value to Role;`"));
        }
        if self.in_protocol && (self.reveals() || self.follows(|next| *next == TokenKind::Arrow)) {
            return Err(misplaced_send(at));
        }
        if let TokenKind::Ident(word) = self.kind() {
            if word == "set" && self.follows(|next| matches!(next, TokenKind::Ident(_))) {
                return self.update(at);
            }
            if matches!(word.as_str(), "match" | "while") && self.begins(word) {
                return Err(unsupported(&format!("a `{word}` statement"), at));
            }
            if self.in_protocol
                && matches!(word.as_str(), "nonce" | "secret" | "public")
                && self.follows(|next| matches!(next, TokenKind::Ident(_)))
            {
                let error = unsupported(&format!("a `{word}` inside a statement"), at);
                return Err(error.with_help(if self.in_handler {
                    "write `let name: secret T = value;`"
                } else {
                    "declare it directly in the role block"
                }));
            }
            if !RESERVED.contains(&word.as_str()) {
                return self.assignment_or_call();
            }
        }
        Err(self.syntax("a statement"))
    }

    fn update(&mut self, at: Span) -> Result<Stmt, Diagnostic> {
        if !(self.in_protocol || self.in_helper) {
            return Err(Diagnostic::error(
                codes::EFFECT,
                "`set` changes the state of a role, which only a role can",
                at,
            )
            .with_help("return the new value, and `set` it in the role that calls this"));
        }
        self.word("set");
        let (name, span) = self.name("a persistent field")?;
        let mut place = Place::Local { name, span };
        if self.eat(&TokenKind::LBracket) {
            let index = self.expr()?;
            self.expect(&TokenKind::RBracket, "`]`")?;
            place = Place::Index {
                base: Box::new(place),
                index,
                span: span.merge(self.previous()),
            };
        }
        self.expect(&TokenKind::Assign, "`=`")?;
        let value = self.expr()?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(Stmt::Assign {
            set: true,
            place,
            value,
            span: at.merge(self.previous()),
        })
    }

    fn binding(&mut self, at: Span) -> Result<Stmt, Diagnostic> {
        let draws = self.in_protocol && self.binds_draw();
        let mutable = self.mutable_name(self.pos);
        if let Some(at) = mutable.filter(|_| draws) {
            return Err(unsupported("a mutable binding of this kind", at));
        }
        let mutable = mutable.is_some();
        self.pos += usize::from(mutable);
        let (name, _) = self.name("a binding name")?;
        let ty = if self.eat(&TokenKind::Colon) {
            Some(self.ty()?)
        } else {
            None
        };
        self.expect(&TokenKind::Assign, "`=`")?;
        let value = if draws {
            let call = self.span();
            self.pos += 2;
            let (ty, ty_span) = self.drawn_type()?;
            draws::draw(ty, ty_span, call.merge(self.previous()))
        } else {
            self.expr()?
        };
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(Stmt::Let {
            name,
            mutable,
            ty,
            value,
            span: at.merge(self.previous()),
        })
    }

    fn result(&mut self, at: Span) -> Result<Stmt, Diagnostic> {
        if !self.returns {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                "only a function can `return`",
                at,
            ));
        }
        let value = if *self.kind() == TokenKind::Semicolon {
            None
        } else {
            Some(self.expr()?)
        };
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(Stmt::Return {
            span: value.as_ref().map_or(at, |v| at.merge(v.span())),
            value,
        })
    }

    fn conditional(&mut self) -> Result<Stmt, Diagnostic> {
        let at = self.span();
        self.word("if");
        let cond = self.expr_before(false)?;
        let then = self.block()?;
        let els = if !self.word("else") {
            None
        } else if self.at_word("if") {
            Some(Box::new(self.nested(Self::conditional)?))
        } else {
            Some(Box::new(Stmt::Block(self.block()?)))
        };
        Ok(Stmt::If {
            cond,
            then,
            els,
            span: at.merge(self.previous()),
        })
    }

    fn bounded_loop(&mut self) -> Result<Stmt, Diagnostic> {
        let at = self.span();
        self.pos += 1;
        let (var, _) = self.name("a loop variable")?;
        if !self.word("in") {
            return Err(self.syntax("`in`"));
        }
        let start = self.expr_before(false)?;
        self.expect(&TokenKind::Range, "`..`")?;
        let end = self.expr_before(false)?;
        let body = self.block()?;
        Ok(Stmt::For {
            var,
            start,
            end,
            body,
            span: at.merge(self.previous()),
        })
    }

    fn assignment_or_call(&mut self) -> Result<Stmt, Diagnostic> {
        let target = self.expr()?;
        let stmt = if self.eat(&TokenKind::Assign) {
            let at = target.span();
            let place = place(target)?;
            let value = self.expr()?;
            let span = at.merge(value.span());
            Stmt::Assign {
                set: false,
                place,
                value,
                span,
            }
        } else if matches!(target, Expr::Call { .. } | Expr::Declassify { .. }) {
            Stmt::Expr(target)
        } else {
            return Err(self.syntax("`=` after the assigned place"));
        };
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(stmt)
    }
}
