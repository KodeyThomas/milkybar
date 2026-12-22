use milkybar_source::scan::{self, TokenKind};

use super::{Parser, span, unescaped};
use crate::ast::Expr;
use crate::preview::{PrimitiveKind, PrimitiveLine, text_operand};
use crate::span::Diagnostic;
use crate::token;

impl Parser<'_> {
    pub(super) fn primitive_line(
        &mut self,
        kind: PrimitiveKind,
    ) -> Result<PrimitiveLine, Diagnostic> {
        let start = self.previous();
        let name = self.name(&format!("a name for the `{}`", kind.keyword()))?;
        self.expect(&TokenKind::Assign, "`=`")?;
        let scheme = self.name("a scheme")?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(PrimitiveLine {
            kind,
            name,
            scheme,
            span: start.merge(self.previous()),
        })
    }

    /// The three tokens of a type such as `S.Sk` as one name.
    pub(super) fn declared_type(&self, at: usize) -> Option<token::Token> {
        let [first, dot, last] = self.tokens.get(at..at + 3)? else {
            return None;
        };
        let (TokenKind::Ident(declared), TokenKind::Dot, TokenKind::Ident(ty)) =
            (&first.kind, &dot.kind, &last.kind)
        else {
            return None;
        };
        self.in_protocol.then(|| {
            let name = format!("{declared}.{ty}");
            let at = span(first.span).merge(span(last.span));
            token::Token::new(token::TokenKind::Ident(name), at)
        })
    }

    pub(super) fn text_operand(
        &mut self,
        text: String,
        at: scan::Span,
    ) -> Result<Expr, Diagnostic> {
        let at = span(at);
        unescaped(self.literal(at))?;
        Ok(text_operand(text.into_bytes(), at))
    }
}
