use milkybar_source::scan::{self, TokenKind};

use super::{Parser, integer};
use crate::ast::{CertFactor, Expr, FieldDecl};
use crate::codes;
use crate::parser::MAX_DEPTH;
use crate::preview::TokenRole;
use crate::span::Diagnostic;
use crate::types::ByteOrder;

impl Parser<'_> {
    pub(super) fn field(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a field name")?;
        self.expect(&TokenKind::Assign, "`=`")?;
        let modulus = self.expr()?;
        let cert = self.certificate(0)?;
        let encoding = if self.word("encoding") {
            self.byte_order()?
        } else {
            ByteOrder::default()
        };
        self.expect(&TokenKind::Semicolon, "`;` after the field declaration")?;
        self.module.fields.push(FieldDecl {
            name,
            public,
            modulus,
            cert,
            encoding,
            span,
        });
        Ok(())
    }

    fn byte_order(&mut self) -> Result<ByteOrder, Diagnostic> {
        if self.word("big_endian") {
            Ok(ByteOrder::Big)
        } else if self.word("little_endian") {
            Ok(ByteOrder::Little)
        } else {
            Err(self.syntax("`big_endian` or `little_endian`"))
        }
    }

    fn certificate(&mut self, depth: usize) -> Result<Option<Vec<CertFactor>>, Diagnostic> {
        let at = self.span();
        if !self.word("by") {
            return Ok(None);
        }
        if depth >= MAX_DEPTH {
            return Err(Diagnostic::error(
                codes::TOO_DEEP,
                format!("nesting exceeds the limit of {MAX_DEPTH} levels"),
                at,
            ));
        }
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.mark_previous(TokenRole::List);
        let mut factors = Vec::new();
        while *self.kind() != TokenKind::RBrace {
            let start = self.span();
            let prime = self.operand()?;
            let exp = if self.eat(&TokenKind::Xor) {
                self.mark_previous(TokenRole::Exponent);
                self.exponent()?
            } else {
                1
            };
            self.expect(&TokenKind::Colon, "`:`")?;
            let witness = self.operand()?;
            let span = start.merge(witness.span());
            factors.push(CertFactor {
                prime,
                exp,
                witness,
                cert: self.certificate(depth + 1)?,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "`}` after the certificate")?;
        Ok(Some(factors))
    }

    fn operand(&mut self) -> Result<Expr, Diagnostic> {
        let parsed = scan::parse_operand_at(&self.tokens, self.pos);
        self.converted(parsed)
    }

    fn exponent(&mut self) -> Result<u32, Diagnostic> {
        if let TokenKind::Int { .. } = self.kind()
            && let (value, None) = integer(&self.tokens[self.pos])?
            && let Some(Ok(exponent @ 1..)) = value.to_u64().map(u32::try_from)
        {
            self.pos += 1;
            return Ok(exponent);
        }
        Err(self.syntax("a positive exponent after `^`"))
    }
}
