//! WS16 §2.3 bit-length bounds (`README.md`, "Arithmetic (WS16 design)").
//!
//! [`annotate`] sets the [`Bound`] of every `Binary` and `Cast` in a body. The analysis is
//! flow-insensitive: a local's bound joins every value given to it, iterated to a fixpoint. Every
//! rule is an upper bound, so the result is sound. The interpreter checks every operation; the
//! lowering skips the overflow checks the bounds prove (`fits`), which therefore never fire.

use std::collections::HashMap;

use crate::ir::{BinOp, Block, Bound, ConstDef, Expr, Place, Stmt, Type, const_int, expr_type};
use crate::span::Span;
use crate::u256::U256;

/// Annotates a function or test body; `params` start at their type width. Returns the spans of
/// the `+%` and `*%` that the bounds prove can never wrap (L0428).
pub fn annotate(consts: &[ConstDef], params: &[(String, Type)], body: &mut Block) -> Vec<Span> {
    let mut analysis = Analysis {
        consts,
        locals: params
            .iter()
            .map(|(name, ty)| (name.clone(), width(ty)))
            .collect(),
        changed: true,
        needless_wraps: Vec::new(),
    };
    // Bounds only grow and are capped at 256, so this terminates; the last pass, which changed
    // nothing, wrote the annotations from the fixpoint.
    while analysis.changed {
        analysis.changed = false;
        analysis.needless_wraps.clear();
        analysis.block(body);
    }
    analysis.needless_wraps
}

/// The bound of `lhs op rhs` from the operand bounds `a` and `b`; `k` is a constant shift amount.
pub fn binary(op: BinOp, a: u32, b: u32, k: Option<u32>, ty: &Type) -> Bound {
    let Some(n) = ty.int_bits() else {
        return Bound::UNKNOWN;
    };
    let exact = match op {
        BinOp::Add | BinOp::WrapAdd => Some(a.max(b) + 1),
        BinOp::Mul | BinOp::WrapMul => Some(a + b),
        BinOp::Div => Some(a),
        BinOp::Rem | BinOp::BitAnd => Some(a.min(b)),
        BinOp::BitOr | BinOp::BitXor => Some(a.max(b)),
        BinOp::Shl => k.map(|k| a + k),
        BinOp::Shr => Some(k.map_or(n, |k| a.saturating_sub(k))),
        _ => None,
    };
    exact.map_or(
        Bound {
            bits: n,
            fits: false,
        },
        |x| Bound {
            bits: x.min(n),
            fits: x <= n,
        },
    )
}

/// The bound of `x as uM` from the bound `x` of the operand.
pub fn cast(x: u32, m: u32) -> Bound {
    Bound {
        bits: x.min(m),
        fits: x <= m,
    }
}

/// The bit length of a value of type `ty`: a `bool` is 0 or 1.
fn width(ty: &Type) -> u32 {
    match ty {
        Type::Bool => 1,
        _ => ty.int_bits().unwrap_or(256),
    }
}

struct Analysis<'a> {
    consts: &'a [ConstDef],
    locals: HashMap<String, u32>,
    changed: bool,
    needless_wraps: Vec<Span>,
}

impl Analysis<'_> {
    fn join(&mut self, name: &str, bits: u32) {
        let b = self.locals.entry(name.to_owned()).or_insert(0);
        if bits > *b {
            *b = bits;
            self.changed = true;
        }
    }

    fn block(&mut self, block: &mut Block) {
        for s in &mut block.stmts {
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &mut Stmt) {
        match s {
            Stmt::Let { name, value, .. } => {
                let bits = self.expr(value);
                self.join(name, bits);
            }
            Stmt::Assign { place, value, .. } => {
                let bits = self.expr(value);
                match place {
                    Place::Local { name } => self.join(name, bits),
                    _ => self.place(place),
                }
            }
            Stmt::Call(e) | Stmt::Assert { cond: e, .. } | Stmt::Return { value: Some(e), .. } => {
                self.expr(e);
            }
            Stmt::Return { value: None, .. } => {}
            Stmt::Block(b) => self.block(b),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.expr(cond);
                self.block(then);
                if let Some(els) = els {
                    self.stmt(els);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                self.expr(start);
                // The counter stays below `end`.
                let bits = self.expr(end);
                self.join(var, bits);
                self.block(body);
            }
        }
    }

    fn place(&mut self, place: &mut Place) {
        match place {
            Place::Local { .. } => {}
            Place::Index { base, index } => {
                self.place(base);
                self.expr(index);
            }
            Place::Field { base, .. } => self.place(base),
        }
    }

    /// Annotates `e` and returns `bits(e)`.
    fn expr(&mut self, e: &mut Expr) -> u32 {
        let w = width(&expr_type(e));
        let constant = const_int(self.consts, e);
        let bits = match e {
            Expr::Int { .. } | Expr::Const { .. } => constant.map_or(w, U256::bit_len),
            Expr::Local { name, .. } => self.locals.get(name).copied().unwrap_or(w),
            Expr::Len { target, .. } => {
                self.expr(target);
                64
            }
            Expr::Binary {
                op,
                lhs,
                rhs,
                ty,
                bound,
                span,
            } => {
                let (a, b) = (self.expr(lhs), self.expr(rhs));
                let k = const_int(self.consts, rhs).map(U256::shift_amount);
                *bound = binary(*op, a, b, k, ty);
                if bound.fits && matches!(op, BinOp::WrapAdd | BinOp::WrapMul) {
                    self.needless_wraps.push(*span);
                }
                bound.bits
            }
            Expr::Cast {
                value, ty, bound, ..
            } => {
                let x = self.expr(value);
                *bound = cast(x, width(ty));
                bound.bits
            }
            // The identity at run time, so qualifiers never change the bytecode.
            Expr::Declassify { value, .. } => self.expr(value),
            Expr::Unary { operand: v, .. }
            | Expr::Field { base: v, .. }
            | Expr::ArrayRepeat { element: v, .. } => {
                self.expr(v);
                w
            }
            Expr::Index { base, index, .. } => {
                self.expr(base);
                self.expr(index);
                w
            }
            Expr::Slice { target, lo, hi, .. } => {
                for v in [target, lo, hi] {
                    self.expr(v);
                }
                w
            }
            Expr::Call { args: vs, .. }
            | Expr::Builtin { args: vs, .. }
            | Expr::ArrayLit { elements: vs, .. } => {
                for v in vs {
                    self.expr(v);
                }
                w
            }
            Expr::StructLit { fields, .. } => {
                for (_, _, v) in fields {
                    self.expr(v);
                }
                w
            }
            Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => w,
        };
        bits.min(w)
    }
}
