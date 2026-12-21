use std::borrow::Cow;

use milkybar_lang::ast::{BinOp, Expr, Place, Stmt};
use milkybar_lang::{Bits, ast, ir};

use super::At;
use crate::Ty;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repr {
    Bool,
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Message,
    State { reason: &'a str },
}

impl Source<'_> {
    fn byte(self, at: At, index: Expr) -> Expr {
        match self {
            Self::Message => at.index("msgs", index),
            Self::State { .. } => at.index("state", index),
        }
    }

    fn release(self, at: At, value: Expr) -> Expr {
        match self {
            Self::Message => value,
            Self::State { reason } => Expr::Declassify {
                value: Box::new(value),
                reason: reason.to_string(),
                span: at.0,
            },
        }
    }
}

impl Repr {
    pub fn of(ty: &ir::Type) -> Option<Self> {
        match ty {
            ir::Type::Bool => Some(Self::Bool),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        (name == "Bool").then_some(Self::Bool)
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
        }
    }

    pub fn name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => self.storage().name(),
        }
    }

    pub fn encoding(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => "bool-u8".into(),
        }
    }

    pub(super) fn ty(&self) -> ast::Type {
        match self {
            Self::Bool => ast::Type::Bool,
        }
    }

    pub(super) fn zero(&self, at: At) -> Expr {
        match self {
            Self::Bool => Expr::Bool {
                value: false,
                span: at.0,
            },
        }
    }

    pub(super) fn decode(
        &self,
        at: At,
        from: Source,
        offset: usize,
        to: Place,
        stmts: &mut Vec<Stmt>,
    ) {
        let byte = from.byte(at, at.int(offset, Bits::B64));
        match self {
            Self::Bool => {
                if matches!(from, Source::Message) {
                    stmts.push(Stmt::Assert {
                        cond: at.binary(BinOp::Le, byte.clone(), at.int(1, Bits::B8)),
                        span: at.0,
                    });
                }
                let value = at.binary(BinOp::Eq, byte, at.int(1, Bits::B8));
                stmts.push(at.set(to, from.release(at, value)));
            }
        }
    }

    pub(super) fn encode(
        &self,
        at: At,
        value: Expr,
        to: &[&str],
        offset: usize,
        stmts: &mut Vec<Stmt>,
    ) {
        match self {
            Self::Bool => {
                let byte = at.cast(value, Bits::B8);
                stmts.push(at.set(at.byte_place(to, offset), byte));
            }
        }
    }
}
