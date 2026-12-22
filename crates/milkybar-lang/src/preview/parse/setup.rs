use milkybar_source::scan::TokenKind;

use super::{Parser, unsupported};
use crate::ast::{Stmt, Type};
use crate::codes;
use crate::preview::{Action, BindingKind, Declaration, Role, SetupItem};
use crate::span::{Diagnostic, Span};

pub(super) enum RoleItem {
    Declare(Declaration<Stmt, Type>),
    Knows {
        owner: String,
        owner_span: Span,
        name: String,
        span: Span,
    },
}

impl RoleItem {
    pub(super) fn resolve(self, roles: &[Role]) -> Result<SetupItem<Stmt, Type>, Diagnostic> {
        match self {
            Self::Declare(declaration) => Ok(SetupItem::Declare(declaration)),
            Self::Knows {
                owner,
                owner_span,
                name,
                span,
            } => match roles.iter().position(|r| r.name == owner) {
                Some(owner) => Ok(SetupItem::Import { owner, name, span }),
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
        if let Some(declaration) = self.declaration()? {
            return Ok(RoleItem::Declare(declaration));
        }
        if self.at_word("let") {
            if let Some(at) = self.mutable_name(self.pos + 1) {
                return Err(unsupported("a mutable role binding", at));
            }
            let stmt = self.statement()?;
            let kind = BindingKind::Let;
            return Ok(RoleItem::Declare(Declaration::Value { kind, stmt }));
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
            });
        }
        if let TokenKind::Ident(word) = self.kind()
            && matches!(word.as_str(), "state" | "fn")
        {
            return Err(unsupported(
                &format!("a `{word}` declaration in a role"),
                at,
            ));
        }
        Err(self.syntax("`let`, `secret`, `public`, `nonce` or `knows`"))
    }

    pub(super) fn local(&mut self, role: usize) -> Result<Action<Stmt, Type>, Diagnostic> {
        Ok(match self.declaration()? {
            Some(declaration) => Action::Declare { role, declaration },
            None => Action::Local {
                role,
                stmt: self.statement()?,
            },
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
            "let" if self.binds_draw() => BindingKind::Let,
            _ => return Ok(None),
        };
        if !matches!(self.tokens[self.pos + 1].kind, TokenKind::Ident(_)) {
            return Ok(None);
        }
        let draws = self.binds_draw();
        self.pos += 1;
        if let Some(at) = self.mutable_name(self.pos) {
            return Err(unsupported("a mutable binding of this kind", at));
        }
        let (name, _) = self.name("a binding name")?;
        let declared = if self.eat(&TokenKind::Colon) {
            Some(self.ty()?)
        } else {
            None
        };
        self.expect(&TokenKind::Assign, "`=`")?;
        if draws {
            return self.draw(kind, name, declared, at).map(Some);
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
        let stmt = Stmt::Let {
            name,
            mutable: false,
            ty: declared,
            value,
            span,
        };
        Ok(Some(Declaration::Value { kind, stmt }))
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

    fn draw(
        &mut self,
        kind: BindingKind,
        name: String,
        declared: Option<Type>,
        at: Span,
    ) -> Result<Declaration<Stmt, Type>, Diagnostic> {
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
        Ok(Declaration::Draw {
            kind,
            name,
            declared,
            ty,
            ty_span,
            span,
        })
    }
}
