use milkybar_source::scan::TokenKind;

use super::{PERSISTENT, Parser, builtin, unsupported};
use crate::ast::{Stmt, Type};
use crate::codes;
use crate::preview::{BindingKind, Declaration, Local, Role, RoleRef, SetupItem};
use crate::span::{Diagnostic, Span};

pub(super) enum RoleItem {
    Declare(Box<Declaration<Stmt, Type>>),
    Knows {
        owner: String,
        owner_span: Span,
        name: String,
        span: Span,
        extent: Span,
    },
}

impl RoleItem {
    pub(super) fn resolve(self, roles: &[Role]) -> Result<SetupItem<Stmt, Type>, Diagnostic> {
        match self {
            Self::Declare(declaration) => Ok(SetupItem::Declare(*declaration)),
            Self::Knows {
                owner,
                owner_span,
                name,
                span,
                extent,
            } => match roles.iter().position(|r| r.name == owner) {
                Some(id) => Ok(SetupItem::Import {
                    owner: RoleRef {
                        id,
                        span: owner_span,
                    },
                    name,
                    span,
                    extent,
                }),
                None => Err(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("unknown role `{owner}`"),
                    owner_span,
                )),
            },
        }
    }
}

impl Parser<'_> {
    pub(super) fn role_body(
        &mut self,
        role: usize,
        items: &mut Vec<(usize, RoleItem)>,
    ) -> Result<(), Diagnostic> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        while !self.eat(&TokenKind::RBrace) {
            let item = self.role_item()?;
            items.push((role, item));
        }
        Ok(())
    }

    fn role_item(&mut self) -> Result<RoleItem, Diagnostic> {
        let at = self.span();
        if self.at_word("let")
            && !self.binds_draw()
            && let Some(at) = self.mutable_name(self.pos + 1)
        {
            return Err(unsupported("a mutable role binding", at));
        }
        if let Some(declaration) = self.declaration()? {
            return Ok(RoleItem::Declare(Box::new(declaration)));
        }
        if self.word("knows") {
            let (owner, owner_span) = self.name("a role name")?;
            self.expect(&TokenKind::Dot, "`.`")?;
            let (name, span) = self.name("a binding to import")?;
            self.expect(&TokenKind::Semicolon, "`;`")?;
            return Ok(RoleItem::Knows {
                owner,
                owner_span,
                name,
                span,
                extent: at.merge(self.previous()),
            });
        }
        if self.at_word("fn")
            && let TokenKind::Ident(name) = &self.tokens[self.pos + 1].kind
            && let Some(error) =
                builtin::redefinition(name, super::span(self.tokens[self.pos + 1].span))
        {
            return Err(error);
        }
        if let TokenKind::Ident(word) = self.kind()
            && matches!(word.as_str(), "state" | "fn")
        {
            let error = unsupported(&format!("a `{word}` declaration in a role"), at);
            return Err(if word == "state" {
                (error.with_note(PERSISTENT, None))
                    .with_help("bind the value with `let mut` in a step to keep it for one session")
            } else {
                error
            });
        }
        Err(self.syntax("`let`, `secret`, `public`, `nonce` or `knows`"))
    }

    pub(super) fn reveals(&self) -> bool {
        self.at_word("reveal") && matches!(self.tokens[self.pos + 1].kind, TokenKind::Ident(_))
    }

    pub(super) fn local(&mut self) -> Result<Local<Stmt, Type>, Diagnostic> {
        Ok(match self.declaration()? {
            Some(declaration) => Local::Declare(declaration),
            None => Local::Compute(self.statement()?),
        })
    }

    fn declaration(&mut self) -> Result<Option<Declaration<Stmt, Type>>, Diagnostic> {
        let at = self.span();
        let TokenKind::Ident(word) = self.kind() else {
            return Ok(None);
        };
        let kind = match word.as_str() {
            "secret" => BindingKind::Secret,
            "nonce" => BindingKind::Nonce,
            "public" => BindingKind::Public,
            "let" => BindingKind::Let,
            _ => return Ok(None),
        };
        if !matches!(self.tokens[self.pos + 1].kind, TokenKind::Ident(_)) {
            return Ok(None);
        }
        let draws = self.binds_draw();
        self.pos += 1;
        let mutable = self.mutable_name(self.pos);
        if let Some(at) = mutable.filter(|_| draws || kind != BindingKind::Let) {
            return Err(unsupported("a mutable binding of this kind", at));
        }
        self.pos += usize::from(mutable.is_some());
        let (name, name_span) = self.name("a binding name")?;
        let annotation = if self.eat(&TokenKind::Colon) {
            let start = self.span();
            let ty = self.ty()?;
            Some((ty, start.merge(self.previous())))
        } else {
            None
        };
        self.expect(&TokenKind::Assign, "`=`")?;
        if draws {
            let (ty, ty_span, span) = self.draw(at)?;
            return Ok(Some(Declaration::Draw {
                kind,
                name,
                name_span,
                annotation,
                ty,
                ty_span,
                span,
            }));
        }
        let value = self.expr()?;
        let span = at.merge(self.span());
        self.expect(&TokenKind::Semicolon, "`;`")?;
        if kind == BindingKind::Nonce {
            self.module.unsupported.push(Diagnostic::error(
                codes::EFFECT,
                "a `nonce` is initialized by `random(T)` alone",
                value.span(),
            ));
        }
        let (ty, annotation) = annotation.unzip();
        Ok(Some(Declaration::Value {
            kind,
            name_span,
            annotation,
            stmt: Stmt::Let {
                name,
                mutable: mutable.is_some(),
                ty,
                value,
                span,
            },
        }))
    }

    fn binds_draw(&self) -> bool {
        let rest = &self.tokens[self.pos..];
        let ends = [TokenKind::LBrace, TokenKind::RBrace, TokenKind::Eof];
        let assign = (rest.iter())
            .take_while(|t| !ends.contains(&t.kind))
            .position(|t| t.kind == TokenKind::Assign);
        assign.is_some_and(|at| {
            matches!(&rest[at + 1].kind, TokenKind::Ident(name) if name == "random")
                && rest[at + 2].kind == TokenKind::LParen
                && !self.declares("fn", "random")
        })
    }

    fn draw(&mut self, at: Span) -> Result<(Type, Span, Span), Diagnostic> {
        let site = self.span();
        self.pos += 2;
        let ty_span = self.span();
        let ty = self.ty()?;
        let ty_span = ty_span.merge(self.previous());
        self.expect(&TokenKind::RParen, "`)` after the type to draw")?;
        if *self.kind() != TokenKind::Semicolon {
            let error = Diagnostic::error(
                codes::EFFECT,
                "`random(T)` must be the complete initializer of a binding",
                site.merge(self.previous()),
            );
            (self.module.unsupported)
                .push(error.with_help("bind the draw first, then compute with it"));
            let ends = [TokenKind::Semicolon, TokenKind::RBrace, TokenKind::Eof];
            while !ends.contains(self.kind()) {
                self.pos += 1;
            }
        }
        let span = at.merge(self.span());
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok((ty, ty_span, span))
    }
}
