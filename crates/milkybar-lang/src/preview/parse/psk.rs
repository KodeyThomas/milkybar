use milkybar_source::scan::TokenKind;

use super::{Parser, unsupported};
use crate::ast::Type;
use crate::codes;
use crate::preview::group::Name;
use crate::preview::{Psk, Role, RoleRef};
use crate::span::{Diagnostic, Span};

pub(super) struct PskLine {
    name: Name,
    ty: Type,
    ty_span: Span,
    holders: Vec<Name>,
    extent: Span,
}

impl PskLine {
    pub(super) fn resolve(self, roles: &[Role]) -> Result<Psk<Type>, Diagnostic> {
        let refused = |message, at| Err(Diagnostic::error(codes::PSK_DECL, message, at));
        let mut holders: Vec<RoleRef> = Vec::with_capacity(self.holders.len());
        for (role, span) in &self.holders {
            let Some(id) = roles.iter().position(|r| r.name == *role) else {
                return refused(format!("unknown role `{role}`"), *span);
            };
            if holders.iter().any(|holder| holder.id == id) {
                return refused(format!("role `{role}` is named twice"), *span);
            }
            holders.push(RoleRef { id, span: *span });
        }
        if holders.len() < 2 {
            return refused(
                "a `psk` is shared by at least two roles".into(),
                self.extent,
            );
        }
        Ok(Psk {
            name: self.name,
            ty: self.ty,
            ty_span: self.ty_span,
            holders,
            extent: self.extent,
        })
    }
}

impl Parser<'_> {
    pub(super) fn psk_line(&mut self) -> Result<PskLine, Diagnostic> {
        let start = self.previous();
        if self.event_driven {
            return Err(unsupported("a `psk` between roles with handlers", start));
        }
        let name = self.name("a name for the shared value")?;
        self.expect(&TokenKind::Colon, "`:`")?;
        let first = self.span();
        let ty = self.ty()?;
        let ty_span = first.merge(self.previous());
        if !self.word("shared") {
            return Err(self.syntax("`shared`"));
        }
        let mut holders = vec![self.name("a role name")?];
        while self.eat(&TokenKind::Comma) {
            holders.push(self.name("a role name")?);
        }
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(PskLine {
            name,
            ty,
            ty_span,
            holders,
            extent: start.merge(self.previous()),
        })
    }
}
