use milkybar_source::scan::TokenKind;

use super::event::{Endpoint, HandlerItem};
use super::{Parser, builtin, unsupported};
use crate::ast::{Expr, Stmt, Type};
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
    Copy(Box<Copied>),
}

pub(super) struct Copied {
    from: Endpoint,
    value: (String, Span),
    name: String,
    name_span: Span,
    ty: Type,
    ty_span: Span,
    extent: Span,
}

impl RoleItem {
    pub(super) fn resolve(self, roles: &[Role]) -> Result<SetupItem<Stmt, Type, Expr>, Diagnostic> {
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
            Self::Copy(copied) => Ok(SetupItem::Copy {
                owner: copied.from.resolve(roles)?,
                members: copied.from.members,
                value: copied.value,
                name: copied.name,
                name_span: copied.name_span,
                ty: copied.ty,
                ty_span: copied.ty_span,
                extent: copied.extent,
            }),
        }
    }
}

impl Parser<'_> {
    pub(super) fn role_body(
        &mut self,
        role: usize,
        items: &mut Vec<(usize, RoleItem)>,
        handlers: &mut Vec<HandlerItem>,
    ) -> Result<(), Diagnostic> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        while !self.eat(&TokenKind::RBrace) {
            if self.begins_handler(self.pos) {
                handlers.push(self.handler(role)?);
                continue;
            }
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
        if self.event_driven {
            self.refuse_sequential_item()?;
        }
        let persistent = self.at_word("state")
            && self.follows(|next| matches!(next, TokenKind::Ident(_)))
            && self.word("state");
        if persistent && !["secret", "public"].iter().any(|word| self.at_word(word)) {
            let error = self.syntax("`secret` or `public` after `state`");
            return Err(error.with_help("write `state public name: type = value;`"));
        }
        if let Some(declaration) = self.declaration(persistent, at)? {
            return Ok(RoleItem::Declare(Box::new(declaration)));
        }
        if self.event_driven && self.word("knows") {
            return self.copied(at);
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
            && word == "fn"
        {
            return Err(unsupported("a `fn` declaration in a role", at));
        }
        Err(self.syntax(if self.event_driven {
            "`state`, `let`, `secret`, `public`, `knows` or `on`"
        } else {
            "`let`, `secret`, `public`, `nonce`, `state` or `knows`"
        }))
    }

    /// `knows Role[*].value as name: type;` after its first word.
    fn copied(&mut self, at: Span) -> Result<RoleItem, Diagnostic> {
        let from = self.fixed_endpoint()?;
        self.expect(&TokenKind::Dot, "`.`")?;
        let value = self.name("a binding to import")?;
        if !self.word("as") {
            let error = self.syntax("`as` and a name for the import");
            return Err(error.with_help("write `knows Role.value as name: type;`"));
        }
        let (name, name_span) = self.name("a name for the import")?;
        self.expect(&TokenKind::Colon, "`:`")?;
        let start = self.span();
        let ty = self.ty()?;
        let ty_span = start.merge(self.previous());
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(RoleItem::Copy(Box::new(Copied {
            from,
            value,
            name,
            name_span,
            ty,
            ty_span,
            extent: at.merge(self.previous()),
        })))
    }

    pub(super) fn reveals(&self) -> bool {
        self.at_word("reveal") && matches!(self.tokens[self.pos + 1].kind, TokenKind::Ident(_))
    }

    pub(super) fn local(&mut self) -> Result<Local<Stmt, Type>, Diagnostic> {
        let at = self.span();
        if self.at_word("state")
            && self.follows(|next| matches!(next, TokenKind::Ident(word) if word == "secret" || word == "public"))
        {
            let message = "a persistent field is declared in the body of its role";
            let error = Diagnostic::error(codes::BAD_STATE, message, at);
            return Err(error.with_help("a step changes it with `set name = value;`"));
        }
        Ok(match self.declaration(false, at)? {
            Some(declaration) => Local::Declare(declaration),
            None => Local::Compute(self.statement()?),
        })
    }

    fn declaration(
        &mut self,
        persistent: bool,
        at: Span,
    ) -> Result<Option<Declaration<Stmt, Type>>, Diagnostic> {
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
            self.pos += 2;
            let (ty, ty_span) = self.drawn_type()?;
            let span = at.merge(self.span());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            return Ok(Some(Declaration::Draw {
                kind,
                persistent,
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
        let (ty, annotation) = annotation.unzip();
        Ok(Some(Declaration::Value {
            kind,
            persistent,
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

    pub(super) fn binds_draw(&self) -> bool {
        let rest = &self.tokens[self.pos..];
        let ends = [TokenKind::LBrace, TokenKind::RBrace, TokenKind::Eof];
        let assign = (rest.iter())
            .take_while(|t| !ends.contains(&t.kind))
            .position(|t| t.kind == TokenKind::Assign);
        let Some(at) = assign else {
            return false;
        };
        let call = &rest[at + 2..];
        let mut depth = 0usize;
        let close = call.iter().position(|t| {
            match t.kind {
                TokenKind::LParen => depth += 1,
                TokenKind::RParen => depth = depth.saturating_sub(1),
                _ => {}
            }
            depth == 0
        });
        matches!(&rest[at + 1].kind, TokenKind::Ident(name) if name == "random")
            && close.is_some_and(|at| at > 0 && call[at + 1].kind == TokenKind::Semicolon)
            && !self.declares("fn", "random")
    }

    pub(super) fn drawn_type(&mut self) -> Result<(Type, Span), Diagnostic> {
        let start = self.span();
        let ty = self.ty()?;
        let span = start.merge(self.previous());
        self.expect(&TokenKind::RParen, "`)` after the type to draw")?;
        Ok((ty, span))
    }

    pub(super) fn misplaced_draw(&mut self, ty: usize, at: Span) -> Result<Expr, Diagnostic> {
        let first = self.tokens.partition_point(|t| t.span.start < ty);
        let end = std::mem::replace(&mut self.pos, first);
        let (ty, span) = self.drawn_type()?;
        self.pos = end;
        Ok(Expr::Call {
            name: "random".to_string(),
            type_args: Vec::new(),
            args: vec![Expr::Cast {
                value: Box::new(Expr::Unit { span }),
                ty,
                span,
            }],
            span: at,
        })
    }
}
