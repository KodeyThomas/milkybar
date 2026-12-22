use std::collections::HashMap;

use crate::ir::{
    BinOp, Block, Bound, ConstDef, Contract, Expr, Place, Stmt, Type, const_int, expr_type,
};
use crate::span::Span;
use crate::u256::U256;

pub fn annotate<N: Clone>(
    consts: &[ConstDef<N>],
    params: &[(String, Type<N>)],
    body: &mut Block<N>,
) -> Vec<Span> {
    let mut analysis = Analysis::new(consts, params);
    while analysis.changed {
        analysis.changed = false;
        analysis.needless_wraps.clear();
        analysis.block(body);
    }
    analysis.needless_wraps
}

pub fn annotate_contract<N: Clone>(
    consts: &[ConstDef<N>],
    params: &[(String, Type<N>)],
    contract: &mut Contract<N>,
) -> Vec<Span> {
    let mut analysis = Analysis::new(consts, params);
    for clause in contract.requires.iter_mut().chain(&mut contract.ensures) {
        analysis.expr(&mut clause.cond);
    }
    analysis.needless_wraps
}

pub fn binary<N>(op: BinOp, a: u32, b: u32, k: Option<u32>, ty: &Type<N>) -> Bound {
    let Type::U(bits) = ty else {
        return Bound::UNKNOWN;
    };
    let n = bits.width();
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

pub fn cast<N>(x: u32, from: &Type<N>, to: &Type<N>) -> Bound {
    let m = match to {
        Type::I(bits) => bits.width() - 1,
        _ => width(to),
    };
    let widens = matches!((from, to), (Type::I(a), Type::I(b)) if a.width() <= b.width());
    let keeps_sign = from.is_signed() && to.is_signed();
    let may_be_negative = from.is_signed() && x == 256;
    Bound {
        bits: if keeps_sign { x } else { x.min(m) },
        fits: widens || !may_be_negative && x <= m,
    }
}

fn width<N>(ty: &Type<N>) -> u32 {
    match ty {
        Type::Bool => 1,
        Type::U(bits) => bits.width(),
        _ => 256,
    }
}

struct Analysis<'a, N> {
    consts: &'a [ConstDef<N>],
    locals: HashMap<String, u32>,
    changed: bool,
    needless_wraps: Vec<Span>,
}

impl<'a, N: Clone> Analysis<'a, N> {
    fn new(consts: &'a [ConstDef<N>], params: &[(String, Type<N>)]) -> Self {
        Self {
            consts,
            locals: params
                .iter()
                .map(|(name, ty)| (name.clone(), width(ty)))
                .collect(),
            changed: true,
            needless_wraps: Vec::new(),
        }
    }

    fn join(&mut self, name: &str, bits: u32) {
        let b = self.locals.entry(name.to_owned()).or_insert(0);
        if bits > *b {
            *b = bits;
            self.changed = true;
        }
    }

    fn block(&mut self, block: &mut Block<N>) {
        for s in &mut block.stmts {
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &mut Stmt<N>) {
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
                ty,
                start,
                end,
                body,
                ..
            } => {
                let first = self.expr(start);
                let bits = self.expr(end);
                self.join(
                    var,
                    if ty.is_signed() {
                        bits.max(first)
                    } else {
                        bits
                    },
                );
                self.block(body);
            }
        }
    }

    fn place(&mut self, place: &mut Place<N>) {
        match place {
            Place::Local { .. } => {}
            Place::Index { base, index } => {
                self.place(base);
                self.expr(index);
            }
            Place::Field { base, .. } => self.place(base),
        }
    }

    fn expr(&mut self, e: &mut Expr<N>) -> u32 {
        let w = width(&expr_type(e));
        let constant = const_int(self.consts, e);
        let bits = match e {
            Expr::Int { .. } | Expr::Const { .. } => constant.map_or(w, U256::bit_len),
            Expr::Local { name, .. } => self.locals.get(name).copied().unwrap_or(w),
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
                *bound = cast(x, &expr_type(value), ty);
                bound.bits
            }
            Expr::Declassify { value, .. } => self.expr(value),
            Expr::Unary { operand: v, .. }
            | Expr::Field { base: v, .. }
            | Expr::Len { target: v, .. }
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
            Expr::Match { subject, arms, .. } => {
                self.expr(subject);
                (arms.iter_mut()).fold(0, |bits, arm| {
                    for (name, ty) in &arm.bindings {
                        self.join(name, width(ty));
                    }
                    bits.max(self.expr(&mut arm.value))
                })
            }
            Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => w,
        };
        bits.min(w)
    }
}
