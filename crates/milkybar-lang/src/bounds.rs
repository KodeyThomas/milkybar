use std::collections::HashMap;

use crate::constant::Size;
use crate::ir::{
    BinOp, Block, Bound, ConstDef, ConstValue, Contract, Expr, Place, Stmt, Type, const_int,
    expr_type,
};
use crate::span::Span;
use crate::u256::U256;
use crate::wide::{MAX_INTEGER_BITS, Wide};

const UNKNOWN_WIDTH: u32 = u32::MAX;
const EXACT_PASSES: u32 = 256;

pub fn annotate<N: Size>(
    consts: &[ConstDef<N>],
    params: &[(String, Type<N>)],
    body: &mut Block<N>,
) -> Vec<Span> {
    let mut analysis = Analysis::new(consts, params);
    while analysis.changed {
        analysis.changed = false;
        analysis.passes += 1;
        analysis.needless_wraps.clear();
        analysis.block(body);
    }
    analysis.needless_wraps
}

pub fn annotate_contract<N: Size>(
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

pub fn binary<N: Size>(op: BinOp, a: u32, b: u32, k: Option<u32>, ty: &Type<N>) -> Bound {
    let n = width(ty);
    if !ty.is_unsigned() || n == UNKNOWN_WIDTH {
        return Bound {
            bits: n.max(Bound::UNKNOWN.bits),
            fits: false,
        };
    }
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

pub fn cast<N: Size>(x: u32, from: &Type<N>, to: &Type<N>) -> Bound {
    let Some(n) = declared_width(to) else {
        return Bound {
            bits: UNKNOWN_WIDTH,
            fits: false,
        };
    };
    let m = n - u32::from(to.is_signed());
    let keeps_sign = from.is_signed() && to.is_signed();
    let widens = keeps_sign && declared_width(from).is_some_and(|from| from <= n);
    let may_be_negative = from.is_signed() && x == width(from);
    let bits = match (keeps_sign, may_be_negative) {
        (true, true) => width(to),
        (true, false) => x,
        (false, _) => x.min(m),
    };
    Bound {
        bits,
        fits: widens || !may_be_negative && x <= m,
    }
}

fn declared_width<N: Size>(ty: &Type<N>) -> Option<u32> {
    match ty {
        Type::Bool => Some(1),
        Type::U(bits) | Type::I(bits) => Some(bits.width()),
        Type::Wide(int) => int.bits.known().map(|bits| bits as u32),
        _ => None,
    }
}

fn width<N: Size>(ty: &Type<N>) -> u32 {
    match ty {
        Type::Bool | Type::U(_) | Type::Wide(_) => declared_width(ty).unwrap_or(UNKNOWN_WIDTH),
        _ => 256,
    }
}

fn shift_amount(amount: U256) -> u32 {
    let widest = 2 * MAX_INTEGER_BITS;
    amount.to_u64().map_or(widest, |n| n.min(widest)) as u32
}

struct Analysis<'a, N> {
    consts: &'a [ConstDef<N>],
    locals: HashMap<String, u32>,
    changed: bool,
    passes: u32,
    needless_wraps: Vec<Span>,
}

impl<'a, N: Size> Analysis<'a, N> {
    fn new(consts: &'a [ConstDef<N>], params: &[(String, Type<N>)]) -> Self {
        Self {
            consts,
            locals: params
                .iter()
                .map(|(name, ty)| (name.clone(), width(ty)))
                .collect(),
            changed: true,
            passes: 0,
            needless_wraps: Vec::new(),
        }
    }

    fn join(&mut self, name: &str, ty: &Type<N>, bits: u32) {
        let grows_slowly = matches!(ty, Type::Wide(_)) && self.passes > EXACT_PASSES;
        let bits = if grows_slowly { UNKNOWN_WIDTH } else { bits };
        let b = self.locals.entry(name.to_owned()).or_insert(0);
        if bits > *b {
            *b = bits;
            self.changed = true;
        }
    }

    fn constant(&self, e: &Expr<N>) -> Option<u32> {
        let value = match e {
            Expr::Wide { value, .. } => value,
            Expr::Const { name, .. } => {
                match &self.consts.iter().find(|c| &c.name == name)?.value {
                    ConstValue::Int(value, _) => return Some(value.bit_len()),
                    ConstValue::Wide(Wide { value, .. }, _) => value,
                    _ => return None,
                }
            }
            _ => return None,
        };
        (!value.is_negative()).then(|| value.bit_len() as u32)
    }

    fn block(&mut self, block: &mut Block<N>) {
        for s in &mut block.stmts {
            self.stmt(s);
        }
    }

    fn stmt(&mut self, s: &mut Stmt<N>) {
        match s {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let bits = self.expr(value);
                self.join(name, ty, bits);
            }
            Stmt::Assign { place, value, .. } => {
                let bits = self.expr(value);
                match place {
                    Place::Local { name } => self.join(name, &expr_type(value), bits),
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
                    ty,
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
        let bits = match e {
            Expr::Int { value, .. } => value.bit_len(),
            Expr::Wide { .. } | Expr::Const { .. } => self.constant(e).unwrap_or(w),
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
                let k = const_int(self.consts, rhs).map(shift_amount);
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
                        self.join(name, ty, width(ty));
                    }
                    bits.max(self.expr(&mut arm.value))
                })
            }
            Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => w,
        };
        bits.min(w)
    }
}
