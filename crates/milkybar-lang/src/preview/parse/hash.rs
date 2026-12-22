use milkybar_source::scan::{Expr as Written, ExprKind, TokenKind};

use super::{Parser, builtin, span, unescaped};
use crate::ast::Expr;
use crate::codes;
use crate::preview::HashLine;
use crate::preview::hash::{NAMES, RESERVED};
use crate::span::{Diagnostic, Span};

fn bad_argument(message: impl Into<String>, at: Span) -> Diagnostic {
    Diagnostic::error(codes::HASH_ARGS, message, at)
}

fn hash_name(name: &str) -> Option<(&str, &str)> {
    let start = name.rfind('.').map_or(0, |dot| dot + 1);
    let (declared, function) = name.split_at(start);
    NAMES.contains(&function).then_some((declared, function))
}

impl Parser<'_> {
    pub(super) fn hash_line(&mut self) -> Result<HashLine, Diagnostic> {
        let start = self.previous();
        let name = self.name("a name for the hash")?;
        self.expect(&TokenKind::Assign, "`=`")?;
        let scheme = self.name("a hash function")?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(HashLine {
            name,
            scheme,
            span: start.merge(self.previous()),
        })
    }

    pub(super) fn reserved_in_protocol(&self, name: &str, at: Span) -> Option<Diagnostic> {
        (self.in_protocol && RESERVED.contains(&name)).then(|| builtin::redefined(name, at))
    }

    pub(super) fn is_tagged(e: &Written) -> bool {
        let ExprKind::Call {
            name,
            type_args,
            args,
        } = &e.kind
        else {
            return false;
        };
        type_args.is_empty()
            && matches!(args.first().map(|arg| &arg.kind), Some(ExprKind::Str(_)))
            && hash_name(name).is_some()
    }

    pub(super) fn tagged_hash(
        &mut self,
        name: &str,
        args: Vec<Written>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        let (declared, function) = hash_name(name).expect("a tagged call names a hash function");
        let mut operands = Vec::with_capacity(args.len());
        for (i, arg) in args.into_iter().enumerate() {
            let written = span(arg.span);
            let ExprKind::Str(text) = arg.kind else {
                operands.push(self.expression(arg)?);
                continue;
            };
            unescaped(self.literal(written))?;
            if i > 0 {
                let error = bad_argument(
                    format!("`{function}` cannot take a string after its tag"),
                    written,
                );
                (self.module.rejected)
                    .push(error.with_help("write bytes as `b\"..\"`, or put the text in the tag"));
            } else if text.is_empty() {
                let error = bad_argument(format!("the tag of `{function}` is empty"), written);
                self.module.rejected.push(error);
            }
            operands.push(Expr::Bytes {
                value: text.into_bytes(),
                span: written,
            });
        }
        self.module.hashes = true;
        Ok(Expr::Call {
            name: format!("{declared}${function}"),
            type_args: Vec::new(),
            args: operands,
            span: at,
        })
    }
}
