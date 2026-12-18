//! Call signatures: how each function's parameters and result cross the VM
//! stack, and the static `bytes` capacity internal functions share.

use milkybar_lang::ir::{self, Expr, Place, Stmt};
use milkybar_lang::types::Type;

use crate::abi::{ArgLayout, EntryPlan, ResultLayout, ceil_words};
use crate::error::{LowerError, LowerErrorKind};
use crate::{is_scalar, scalar_array_words};

const MAX_WORDS: u64 = u16::MAX as u64;

/// How a value crosses a call boundary as stack words.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Conv {
    Unit,
    Scalar,
    /// `[T; N]` as `N` words.
    FlatArray(u64),
    /// Entry-only `[u8; N]` as `ceil(N / 32)` packed words.
    PackedBytes(u64),
    /// `bytes` as `capacity` message words then the length word.
    Bytes(u64),
}

impl Conv {
    pub fn words(self) -> u64 {
        match self {
            Conv::Unit => 0,
            Conv::Scalar => 1,
            Conv::FlatArray(len) => len,
            Conv::PackedBytes(len) => ceil_words(len),
            Conv::Bytes(capacity) => capacity.saturating_add(1),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Param {
    pub name: String,
    pub ty: Type,
    pub conv: Conv,
}

#[derive(Clone, Debug)]
pub(crate) struct FunctionSig {
    pub params: Vec<Param>,
    pub nargs: u16,
    pub ret: Conv,
    pub nrets: u16,
}

impl FunctionSig {
    pub fn internal(func: &ir::FuncDef, bytes_capacity: u64) -> Result<FunctionSig, LowerError> {
        let conv = |ty: &Type| {
            if is_scalar(ty) {
                Some(Conv::Scalar)
            } else if let Some(len) = scalar_array_words(ty) {
                Some(Conv::FlatArray(len))
            } else {
                (*ty == Type::Bytes).then_some(Conv::Bytes(bytes_capacity))
            }
        };
        let too_large = |what, words| {
            LowerError::new(
                func.span,
                LowerErrorKind::FunctionWordsTooLarge { what, words },
            )
        };
        let mut params = Vec::with_capacity(func.params.len());
        let mut nargs: u64 = 0;
        for (name, ty) in &func.params {
            let conv = conv(ty).ok_or_else(|| {
                LowerError::internal(func.span, "unsupported parameter reached planning")
            })?;
            nargs = nargs.saturating_add(conv.words());
            if nargs > MAX_WORDS {
                return Err(too_large("parameter list", nargs));
            }
            params.push(Param {
                name: name.clone(),
                ty: ty.clone(),
                conv,
            });
        }
        let ret = if func.ret.is_unit() {
            Conv::Unit
        } else {
            conv(&func.ret).ok_or_else(|| {
                LowerError::internal(func.span, "unsupported return type reached planning")
            })?
        };
        if ret.words() > MAX_WORDS {
            return Err(too_large("result", ret.words()));
        }
        Ok(FunctionSig {
            params,
            nargs: nargs as u16,
            ret,
            nrets: ret.words() as u16,
        })
    }

    pub fn entry(plan: &EntryPlan) -> FunctionSig {
        let params = plan
            .params
            .iter()
            .map(|arg| Param {
                name: arg.name.clone(),
                ty: arg.ty.clone(),
                conv: match arg.layout {
                    ArgLayout::Scalar { .. } => Conv::Scalar,
                    ArgLayout::FixedBytes { len, .. } => Conv::PackedBytes(len),
                    ArgLayout::Bytes { message_words } => Conv::Bytes(message_words),
                },
            })
            .collect();
        let ret = match plan.result.layout {
            ResultLayout::Unit => Conv::Unit,
            ResultLayout::Scalar { .. } => Conv::Scalar,
            ResultLayout::FixedBytes { len, .. } => Conv::PackedBytes(len),
            ResultLayout::Bytes { capacity_words } => Conv::Bytes(capacity_words),
        };
        FunctionSig {
            params,
            nargs: plan.nargs,
            ret,
            nrets: ret.words() as u16,
        }
    }
}

/// The static `bytes` capacity shared by every internal function: the largest
/// entry capacity or `bytes` literal in the reachable program.
pub(crate) fn bytes_capacity(program: &ir::Program, reachable: &[usize], plan: &EntryPlan) -> u64 {
    let mut max = 0u64;
    for param in &plan.params {
        if let ArgLayout::Bytes { message_words } = param.layout {
            max = max.max(message_words);
        }
    }
    if let ResultLayout::Bytes { capacity_words } = plan.result.layout {
        max = max.max(capacity_words);
    }
    for &index in reachable {
        walk_block(&program.funcs[index].body, &mut max);
    }
    max
}

fn walk_block(block: &ir::Block, max: &mut u64) {
    for stmt in &block.stmts {
        walk_stmt(stmt, max);
    }
}

fn walk_stmt(stmt: &Stmt, max: &mut u64) {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Call(value) | Stmt::Assert { cond: value, .. } => {
            walk_expr(value, max)
        }
        Stmt::Assign { place, value, .. } => {
            walk_place(place, max);
            walk_expr(value, max);
        }
        Stmt::Block(block) => walk_block(block, max),
        Stmt::If {
            cond, then, els, ..
        } => {
            walk_expr(cond, max);
            walk_block(then, max);
            if let Some(els) = els {
                walk_stmt(els, max);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            walk_expr(start, max);
            walk_expr(end, max);
            walk_block(body, max);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                walk_expr(value, max);
            }
        }
    }
}

fn walk_place(place: &Place, max: &mut u64) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index } => {
            walk_place(base, max);
            walk_expr(index, max);
        }
        Place::Field { base, .. } => walk_place(base, max),
    }
}

fn walk_expr(expr: &Expr, max: &mut u64) {
    match expr {
        Expr::Bytes { value, .. } => *max = (*max).max(ceil_words(value.len() as u64)),
        Expr::Int { .. }
        | Expr::Bool { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Const { .. } => {}
        Expr::Unary { operand: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::ArrayRepeat { element: e, .. } => walk_expr(e, max),
        Expr::Binary { lhs: a, rhs: b, .. }
        | Expr::Index {
            base: a, index: b, ..
        } => {
            walk_expr(a, max);
            walk_expr(b, max);
        }
        Expr::Slice { target, lo, hi, .. } => {
            for e in [target, lo, hi] {
                walk_expr(e, max);
            }
        }
        Expr::Call { args: exprs, .. }
        | Expr::ArrayLit {
            elements: exprs, ..
        } => exprs.iter().for_each(|e| walk_expr(e, max)),
        Expr::StructLit { fields, .. } => fields.iter().for_each(|(_, _, e)| walk_expr(e, max)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_lang::compile;

    #[test]
    fn internal_signature_word_limit_boundary() {
        let program = compile(
            "fn max_ok(a: [u8; 65535]) -> [u8; 65535] { return a; }
             fn over_param(a: [u8; 65536]) -> u8 { return 0u8; }
             fn over_ret(a: u8) -> [u8; 65536] { return [0u8; 65536]; }",
        )
        .expect("boundary functions compile");
        let sig = |name| FunctionSig::internal(program.function(name).unwrap(), 0);
        let ok = sig("max_ok").expect("u16::MAX words fit");
        assert_eq!((ok.nargs, ok.nrets), (u16::MAX, u16::MAX));
        for (name, what) in [("over_param", "parameter list"), ("over_ret", "result")] {
            assert_eq!(
                sig(name).unwrap_err().kind,
                LowerErrorKind::FunctionWordsTooLarge { what, words: 65536 }
            );
        }
    }
}
