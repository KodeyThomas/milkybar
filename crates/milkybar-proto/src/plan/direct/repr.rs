use std::borrow::Cow;

use milkybar_lang::ast::{BinOp, Expr, Place, Stmt};
use milkybar_lang::{Bits, ast, ir};

use super::At;
use crate::Ty;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repr {
    Bool,
    Uint(Bits),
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
            ir::Type::U(bits) => Some(Self::Uint(*bits)),
            _ => None,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Bool" => Some(Self::Bool),
            _ => Bits::from_name(name).map(Self::Uint),
        }
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
            Self::Uint(bits) => Ty::Bytes(byte_len(*bits)),
        }
    }

    pub fn name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => self.storage().name(),
            Self::Uint(bits) => bits.name().into(),
        }
    }

    pub fn encoding(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => "bool-u8".into(),
            Self::Uint(Bits::B8) => "u8".into(),
            Self::Uint(bits) => format!("{bits}-be").into(),
        }
    }

    pub(super) fn ty(&self) -> ast::Type {
        match self {
            Self::Bool => ast::Type::Bool,
            Self::Uint(bits) => ast::Type::U(*bits),
        }
    }

    pub(super) fn zero(&self, at: At) -> Expr {
        match self {
            Self::Bool => Expr::Bool {
                value: false,
                span: at.0,
            },
            Self::Uint(bits) => at.int(0, *bits),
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
        let start = at.int(offset, Bits::B64);
        match self {
            Self::Bool => {
                let byte = from.byte(at, start);
                if matches!(from, Source::Message) {
                    stmts.push(Stmt::Assert {
                        cond: at.binary(BinOp::Le, byte.clone(), at.int(1, Bits::B8)),
                        span: at.0,
                    });
                }
                let value = at.binary(BinOp::Eq, byte, at.int(1, Bits::B8));
                stmts.push(at.set(to, from.release(at, value)));
            }
            Self::Uint(Bits::B8) => {
                stmts.push(at.set(to, from.release(at, from.byte(at, start))));
            }
            Self::Uint(bits) => stmts.push(at.bytes_loop(byte_len(*bits), |i| {
                let byte = from.byte(at, at.binary(BinOp::Add, start, i));
                let low = at.cast(from.release(at, byte), *bits);
                let high = at.binary(BinOp::Shl, value_of(&to), at.int(8, Bits::B64));
                at.set(to, at.binary(BinOp::BitOr, high, low))
            })),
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
            Self::Uint(Bits::B8) => stmts.push(at.set(at.byte_place(to, offset), value)),
            Self::Uint(bits) => {
                let len = byte_len(*bits);
                stmts.push(at.bytes_loop(len, |i| {
                    let after = at.binary(BinOp::Sub, at.int(len - 1, Bits::B64), i.clone());
                    let shift = at.binary(BinOp::Mul, at.int(8, Bits::B64), after);
                    let high = at.binary(BinOp::Shr, value, shift);
                    let byte = at.binary(BinOp::BitAnd, high, at.int(0xff, *bits));
                    let index = at.binary(BinOp::Add, at.int(offset, Bits::B64), i);
                    at.set(at.element(to, index), at.cast(byte, Bits::B8))
                }));
            }
        }
    }
}

fn byte_len(bits: Bits) -> usize {
    bits.width() as usize / 8
}

fn value_of(place: &Place) -> Expr {
    match place {
        Place::Local { name, span } => Expr::Local {
            name: name.clone(),
            span: *span,
        },
        Place::Index { base, index, span } => Expr::Index {
            base: Box::new(value_of(base)),
            index: Box::new(index.clone()),
            span: *span,
        },
        Place::Field { base, field, span } => Expr::Field {
            base: Box::new(value_of(base)),
            field: field.clone(),
            span: *span,
        },
    }
}
