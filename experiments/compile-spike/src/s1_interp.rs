//! S1 — tree-walking AST interpreter with a fuel counter.
//!
//! Fuel unit: one per evaluated expression node, one per executed statement,
//! plus one per loop iteration back-edge and one per function entry.

use crate::lang::ast::*;
use crate::lang::u256::U256;
use crate::lang::{Trap, Val};

pub struct Interp<'a, const FUEL: bool> {
    pub prog: &'a TProgram,
    fuel: u64,
    steps: u64,
}

pub fn run<const FUEL: bool>(
    prog: &TProgram,
    entry: usize,
    args: &[Val],
    fuel_limit: u64,
) -> Result<(Val, u64), Trap> {
    let mut it = Interp::<FUEL> { prog, fuel: fuel_limit, steps: 0 };
    let v = it.call(entry, args)?;
    Ok((v, it.steps))
}

impl<'a, const FUEL: bool> Interp<'a, FUEL> {
    fn tick(&mut self, n: u64) -> Result<(), Trap> {
        if self.fuel < n {
            self.fuel = 0;
            return Err(Trap::OutOfFuel);
        }
        self.fuel -= n;
        self.steps += n;
        Ok(())
    }

    pub fn call(&mut self, fid: usize, args: &[Val]) -> Result<Val, Trap> {
        let f = &self.prog.funcs[fid];
        let mut frame = vec![Val::Bool(false); f.slots.len()];
        for i in 0..f.slots.len() {
            frame[i] = Val::zero(&f.slots[i]);
        }
        for (i, a) in args.iter().enumerate() {
            frame[f.params[i]] = a.clone();
        }
        match exec_block(self, &f.body, &mut frame)? {
            Some(v) => Ok(v),
            None => Err(Trap::NoReturn),
        }
    }

    fn eval(&mut self, e: &TExpr, frame: &mut Vec<Val>) -> Result<Val, Trap> {
        if FUEL {
            self.tick(1)?;
        }
        match &e.kind {
            TExprKind::Int(v) => match e.ty {
                Ty::U8 => Ok(Val::U8(v.low_u64() as u8)),
                Ty::U32 => Ok(Val::U32(v.low_u64() as u32)),
                Ty::U64 => Ok(Val::U64(v.low_u64())),
                Ty::U256 => Ok(Val::U256(*v)),
                _ => unreachable!(),
            },
            TExprKind::Bool(b) => Ok(Val::Bool(*b)),
            TExprKind::Var(slot) => Ok(frame[*slot].clone()),
            TExprKind::Unary(op, inner) => {
                let v = self.eval(inner, frame)?;
                match op {
                    TUnOp::NotLog => match v {
                        Val::Bool(b) => Ok(Val::Bool(!b)),
                        _ => unreachable!(),
                    },
                    TUnOp::BitNot => Ok(match v {
                        Val::U8(x) => Val::U8(!x),
                        Val::U32(x) => Val::U32(!x),
                        Val::U64(x) => Val::U64(!x),
                        Val::U256(x) => Val::U256(x.bitnot()),
                        _ => unreachable!(),
                    }),
                }
            }
            TExprKind::Binary(op, l, r) => {
                if *op == TBinOp::And {
                    let lv = self.eval(l, frame)?;
                    if let Val::Bool(false) = lv {
                        return Ok(Val::Bool(false));
                    }
                    return self.eval(r, frame);
                }
                if *op == TBinOp::Or {
                    let lv = self.eval(l, frame)?;
                    if let Val::Bool(true) = lv {
                        return Ok(Val::Bool(true));
                    }
                    return self.eval(r, frame);
                }
                let lv = self.eval(l, frame)?;
                let rv = self.eval(r, frame)?;
                let op_ty = if matches!(*op, TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge) { &l.ty } else { &e.ty };
                eval_binop(op_ty, *op, lv, rv)
            }
            TExprKind::Cast(inner) => {
                let v = self.eval(inner, frame)?;
                Ok(cast_val(v, &e.ty))
            }
            TExprKind::Call(fid, args) => {
                let mut vals = Vec::with_capacity(args.len());
                for a in args {
                    vals.push(self.eval(a, frame)?);
                }
                if FUEL {
                    self.tick(1)?;
                }
                self.call(*fid, &vals)
            }
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let is_left = matches!(e.kind, TExprKind::Rotl(_, _));
                let lv = self.eval(l, frame)?;
                let rv = self.eval(r, frame)?;
                Ok(rotate_val(lv, rv, is_left))
            }
            TExprKind::Index { slot, idx } => {
                let iv = self.eval(idx, frame)?;
                let arr = &frame[*slot];
                let i = index_value(&iv, arr_len(arr));
                match (arr, i) {
                    (Val::A8(a), Ok(i)) => Ok(Val::U8(a[i])),
                    (Val::A32(a), Ok(i)) => Ok(Val::U32(a[i])),
                    (Val::A64(a), Ok(i)) => Ok(Val::U64(a[i])),
                    (Val::A256(a), Ok(i)) => Ok(Val::U256(a[i])),
                    _ => Err(Trap::OutOfBounds),
                }
            }
            TExprKind::ArrayRepeat(el, n) => {
                let v = self.eval(el, frame)?;
                Ok(match v {
                    Val::U8(x) => Val::A8(vec![x; *n]),
                    Val::U32(x) => Val::A32(vec![x; *n]),
                    Val::U64(x) => Val::A64(vec![x; *n]),
                    Val::U256(x) => Val::A256(vec![x; *n]),
                    _ => unreachable!(),
                })
            }
            TExprKind::ArrayList(elems) => {
                let mut vals = Vec::with_capacity(elems.len());
                for el in elems {
                    vals.push(self.eval(el, frame)?);
                }
                Ok(if let Some(Val::U8(_)) = vals.first() {
                    Val::A8(vals.into_iter().map(|v| if let Val::U8(x) = v { x } else { unreachable!() }).collect())
                } else if let Some(Val::U32(_)) = vals.first() {
                    Val::A32(vals.into_iter().map(|v| if let Val::U32(x) = v { x } else { unreachable!() }).collect())
                } else if let Some(Val::U64(_)) = vals.first() {
                    Val::A64(vals.into_iter().map(|v| if let Val::U64(x) = v { x } else { unreachable!() }).collect())
                } else {
                    Val::A256(vals.into_iter().map(|v| if let Val::U256(x) = v { x } else { unreachable!() }).collect())
                })
            }
        }
    }
}

pub fn arr_len(v: &Val) -> usize {
    match v {
        Val::A8(a) => a.len(),
        Val::A32(a) => a.len(),
        Val::A64(a) => a.len(),
        Val::A256(a) => a.len(),
        _ => 0,
    }
}

pub fn index_value(v: &Val, len: usize) -> Result<usize, Trap> {
    v.as_index(len)
}

fn cast_val(v: Val, target: &Ty) -> Val {
    let raw = match &v {
        Val::U8(x) => U256::from_u64(*x as u64),
        Val::U32(x) => U256::from_u64(*x as u64),
        Val::U64(x) => U256::from_u64(*x),
        Val::U256(x) => *x,
        _ => unreachable!(),
    };
    match target {
        Ty::U8 => Val::U8(raw.low_u64() as u8),
        Ty::U32 => Val::U32(raw.low_u64() as u32),
        Ty::U64 => Val::U64(raw.low_u64()),
        Ty::U256 => Val::U256(raw),
        _ => unreachable!(),
    }
}

fn rotate_val(lv: Val, rv: Val, left: bool) -> Val {
    match (lv, rv) {
        (Val::U8(x), Val::U8(k)) => {
            let k = (k & 7) as u32;
            Val::U8(if left { x.rotate_left(k) } else { x.rotate_right(k) })
        }
        (Val::U32(x), Val::U32(k)) => {
            let k = (k & 31) as u32;
            Val::U32(if left { x.rotate_left(k) } else { x.rotate_right(k) })
        }
        (Val::U64(x), Val::U64(k)) => {
            let k = (k & 63) as u32;
            Val::U64(if left { x.rotate_left(k) } else { x.rotate_right(k) })
        }
        (Val::U256(x), Val::U256(k)) => Val::U256(if left { x.rotl(k) } else { x.rotr(k) }),
        _ => unreachable!(),
    }
}

fn eval_binop(ty: &Ty, op: TBinOp, lv: Val, rv: Val) -> Result<Val, Trap> {
    if matches!(op, TBinOp::Eq | TBinOp::Ne) {
        let eq = lv == rv;
        return Ok(Val::Bool(if op == TBinOp::Eq { eq } else { !eq }));
    }
    match ty {
        Ty::U8 => {
            let (Val::U8(a), Val::U8(b)) = (lv, rv) else { unreachable!() };
            Ok(match op {
                TBinOp::Add => Val::U8(a.wrapping_add(b)),
                TBinOp::Sub => Val::U8(a.wrapping_sub(b)),
                TBinOp::Mul => Val::U8(a.wrapping_mul(b)),
                TBinOp::Div => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U8(a / b)
                }
                TBinOp::Rem => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U8(a % b)
                }
                TBinOp::BitAnd => Val::U8(a & b),
                TBinOp::BitOr => Val::U8(a | b),
                TBinOp::BitXor => Val::U8(a ^ b),
                TBinOp::Shl => Val::U8(a.wrapping_shl(b as u32)),
                TBinOp::Shr => Val::U8(a.wrapping_shr(b as u32)),
                TBinOp::Lt => Val::Bool(a < b),
                TBinOp::Le => Val::Bool(a <= b),
                TBinOp::Gt => Val::Bool(a > b),
                TBinOp::Ge => Val::Bool(a >= b),
                _ => unreachable!(),
            })
        }
        Ty::U32 => {
            let (Val::U32(a), Val::U32(b)) = (lv, rv) else { unreachable!() };
            Ok(match op {
                TBinOp::Add => Val::U32(a.wrapping_add(b)),
                TBinOp::Sub => Val::U32(a.wrapping_sub(b)),
                TBinOp::Mul => Val::U32(a.wrapping_mul(b)),
                TBinOp::Div => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U32(a / b)
                }
                TBinOp::Rem => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U32(a % b)
                }
                TBinOp::BitAnd => Val::U32(a & b),
                TBinOp::BitOr => Val::U32(a | b),
                TBinOp::BitXor => Val::U32(a ^ b),
                TBinOp::Shl => Val::U32(a.wrapping_shl(b)),
                TBinOp::Shr => Val::U32(a.wrapping_shr(b)),
                TBinOp::Lt => Val::Bool(a < b),
                TBinOp::Le => Val::Bool(a <= b),
                TBinOp::Gt => Val::Bool(a > b),
                TBinOp::Ge => Val::Bool(a >= b),
                _ => unreachable!(),
            })
        }
        Ty::U64 => {
            let (Val::U64(a), Val::U64(b)) = (lv, rv) else { unreachable!() };
            Ok(match op {
                TBinOp::Add => Val::U64(a.wrapping_add(b)),
                TBinOp::Sub => Val::U64(a.wrapping_sub(b)),
                TBinOp::Mul => Val::U64(a.wrapping_mul(b)),
                TBinOp::Div => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U64(a / b)
                }
                TBinOp::Rem => {
                    if b == 0 {
                        return Err(Trap::DivideByZero);
                    }
                    Val::U64(a % b)
                }
                TBinOp::BitAnd => Val::U64(a & b),
                TBinOp::BitOr => Val::U64(a | b),
                TBinOp::BitXor => Val::U64(a ^ b),
                TBinOp::Shl => Val::U64(a.wrapping_shl(b as u32)),
                TBinOp::Shr => Val::U64(a.wrapping_shr(b as u32)),
                TBinOp::Lt => Val::Bool(a < b),
                TBinOp::Le => Val::Bool(a <= b),
                TBinOp::Gt => Val::Bool(a > b),
                TBinOp::Ge => Val::Bool(a >= b),
                _ => unreachable!(),
            })
        }
        Ty::U256 => {
            let (Val::U256(a), Val::U256(b)) = (lv, rv) else { unreachable!() };
            Ok(match op {
                TBinOp::Add => Val::U256(a.wrapping_add(b)),
                TBinOp::Sub => Val::U256(a.wrapping_sub(b)),
                TBinOp::Mul => Val::U256(a.wrapping_mul(b)),
                TBinOp::BitAnd => Val::U256(a.bitand(b)),
                TBinOp::BitOr => Val::U256(a.bitor(b)),
                TBinOp::BitXor => Val::U256(a.bitxor(b)),
                TBinOp::Shl => Val::U256(a.wrapping_shl(b)),
                TBinOp::Shr => Val::U256(a.wrapping_shr(b)),
                TBinOp::Lt => Val::Bool(a < b),
                TBinOp::Le => Val::Bool(a <= b),
                TBinOp::Gt => Val::Bool(a > b),
                TBinOp::Ge => Val::Bool(a >= b),
                _ => unreachable!(),
            })
        }
        _ => unreachable!(),
    }
}

fn exec_block<const FUEL: bool>(
    it: &mut Interp<'_, FUEL>,
    block: &TBlock,
    frame: &mut Vec<Val>,
) -> Result<Option<Val>, Trap> {
    for s in &block.stmts {
        if let Some(r) = exec_stmt(it, s, frame)? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

fn exec_stmt<const FUEL: bool>(
    it: &mut Interp<'_, FUEL>,
    s: &TStmt,
    frame: &mut Vec<Val>,
) -> Result<Option<Val>, Trap> {
    if FUEL {
        it.tick(1)?;
    }
    match s {
        TStmt::Let { slot, init } => {
            let v = it.eval(init, frame)?;
            frame[*slot] = v;
            Ok(None)
        }
        TStmt::Assign { slot, value } => {
            let v = it.eval(value, frame)?;
            frame[*slot] = v;
            Ok(None)
        }
        TStmt::AssignIndex { slot, idx, value } => {
            let iv = it.eval(idx, frame)?;
            let len = arr_len(&frame[*slot]);
            let i = index_value(&iv, len)?;
            let v = it.eval(value, frame)?;
            match (&mut frame[*slot], v) {
                (Val::A8(a), Val::U8(x)) => a[i] = x,
                (Val::A32(a), Val::U32(x)) => a[i] = x,
                (Val::A64(a), Val::U64(x)) => a[i] = x,
                (Val::A256(a), Val::U256(x)) => a[i] = x,
                _ => unreachable!(),
            }
            Ok(None)
        }
        TStmt::Return(e) => {
            let v = it.eval(e, frame)?;
            Ok(Some(v))
        }
        TStmt::ExprStmt(e) => {
            it.eval(e, frame)?;
            Ok(None)
        }
        TStmt::If { cond, then, els } => {
            let c = it.eval(cond, frame)?;
            let Val::Bool(b) = c else { unreachable!() };
            if b {
                exec_block(it, then, frame)
            } else if let Some(eb) = els {
                exec_block(it, eb, frame)
            } else {
                Ok(None)
            }
        }
        TStmt::While { cond, body } => {
            loop {
                if FUEL {
                    it.tick(1)?;
                }
                let c = it.eval(cond, frame)?;
                let Val::Bool(b) = c else { unreachable!() };
                if !b {
                    break;
                }
                if let Some(r) = exec_block(it, body, frame)? {
                    return Ok(Some(r));
                }
            }
            Ok(None)
        }
        TStmt::For { slot, start, end, body } => {
            let s = it.eval(start, frame)?;
            let e = it.eval(end, frame)?;
            let (Val::U64(mut i), Val::U64(end)) = (s, e) else { unreachable!() };
            frame[*slot] = Val::U64(i);
            while i < end {
                if FUEL {
                    it.tick(1)?;
                }
                if let Some(r) = exec_block(it, body, frame)? {
                    return Ok(Some(r));
                }
                i = i.wrapping_add(1);
                frame[*slot] = Val::U64(i);
            }
            Ok(None)
        }
    }
}
