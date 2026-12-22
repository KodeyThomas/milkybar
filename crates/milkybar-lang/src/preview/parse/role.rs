use milkybar_source::scan::{Expr, ExprKind, TokenKind, TypeArg, UnOp};

use super::{Parser, span};
use crate::preview::TokenRole;

fn separators(path: &str) -> usize {
    path.matches("::").count()
}

impl Parser<'_> {
    pub(super) fn mark(&mut self, at: usize, role: TokenRole) {
        self.module.roles[at] = role;
    }

    pub(super) fn mark_previous(&mut self, role: TokenRole) {
        self.mark(self.pos - 1, role);
    }

    pub(super) fn mark_type(&mut self, start: usize, end: usize) {
        for at in start..end {
            let role = match &self.tokens[at].kind {
                TokenKind::Lt | TokenKind::Gt | TokenKind::Shr | TokenKind::Ge => TokenRole::Angle,
                TokenKind::Ident(word) if matches!(word.as_str(), "secret" | "public") => {
                    TokenRole::Word
                }
                _ => continue,
            };
            self.mark(at, role);
        }
    }

    pub(super) fn mark_expression(&mut self, e: &Expr) {
        let start = span(e.span);
        match &e.kind {
            ExprKind::Unary { op: UnOp::Neg, .. } => {
                self.mark(self.first(start), TokenRole::Prefix);
            }
            ExprKind::Cast { value, .. } => {
                let word = (self.tokens).partition_point(|t| t.span.start < value.span.end);
                self.mark(word, TokenRole::Word);
            }
            ExprKind::Match { subject, .. } => {
                self.mark(self.first(start), TokenRole::Word);
                let brace = (self.tokens).partition_point(|t| t.span.start < subject.span.end);
                self.mark(brace, TokenRole::Arms);
            }
            ExprKind::StructLit { name, .. } => {
                let brace = self.first(start) + 2 * separators(name) + 1;
                self.mark(brace, TokenRole::List);
            }
            ExprKind::Call {
                name, type_args, ..
            } => {
                let Some(last) = type_args.last() else {
                    return;
                };
                let end = match last {
                    TypeArg::Type(at) => at.end,
                    TypeArg::Const(e) => e.span.end,
                };
                let open = self.first(start) + 2 * separators(name) + 2;
                let close = self.tokens.partition_point(|t| t.span.end <= end);
                self.mark(open, TokenRole::Angle);
                self.mark(close, TokenRole::Angle);
            }
            _ => {}
        }
    }
}
