use milkybar_source::scan::{self, TokenKind};

use super::{Parser, span, unescaped, unsupported};
use crate::ast::{Expr, Type};
use crate::codes;
use crate::span::{Diagnostic, Span};

pub(super) fn labelled(ty: &Type) -> bool {
    match ty {
        Type::Qualified(..) => true,
        Type::Array(inner, _) | Type::Checked(inner) => labelled(inner),
        Type::Bool
        | Type::U(_)
        | Type::I(_)
        | Type::Sized { .. }
        | Type::Named(_)
        | Type::Instance(..)
        | Type::Bytes
        | Type::Unit => false,
    }
}

fn missing_reason(at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::DECLASSIFY_REASON,
        "`declassify` needs a non-empty string-literal reason",
        at,
    )
    .with_help("write `declassify(value, \"why this may be public\")`")
}

impl Parser<'_> {
    pub(super) fn refuse_role_label(&mut self, ty: &Type, at: Span) {
        if self.in_protocol && !self.in_handler && labelled(ty) {
            let error = unsupported("a label in the type of a role value", at);
            (self.module.unsupported)
                .push(error.with_help("write `secret name = value;` or `public name = value;`"));
        }
    }

    pub(super) fn release(&mut self, args: Vec<scan::Expr>, at: Span) -> Result<Expr, Diagnostic> {
        let close = Span::new(at.end - 1, at.end);
        let mut args = args.into_iter();
        let Some(value) = args.next() else {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                "expected a value to release",
                close,
            ));
        };
        let value = Box::new(self.expression(value)?);
        let reason = args.next().map_or(close, |reason| span(reason.span));
        if let Some(extra) = args.next() {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                "expected `)` after the reason",
                span(extra.span),
            ));
        }
        let token = &self.tokens[self.tokens.partition_point(|t| t.span.start < reason.start)];
        let reason = match &token.kind {
            TokenKind::Str(text) if !text.is_empty() => {
                unescaped(token)?;
                text.clone()
            }
            _ => {
                self.errors.push(missing_reason(reason));
                String::new()
            }
        };
        if self.in_protocol && !self.event_driven {
            let error = unsupported("`declassify` in a role", at);
            (self.module.unsupported)
                .push(error.with_help("release the value in a function that the role calls"));
        }
        Ok(Expr::Declassify {
            value,
            reason,
            span: at,
        })
    }
}
