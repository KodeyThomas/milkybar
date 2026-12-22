use crate::ast::{self, BinOp};
use crate::check::const_integer;
use crate::constant::Size;
use crate::integer::Integer;
use crate::ir::{Block, ConstDef, Expr, Stmt, expr_type};
use crate::span::Span;
use crate::types::Type;
use crate::wide::WideInt;

pub(crate) const RANDOM: &str = "$random";

pub(crate) fn draw(ty: ast::Type, ty_span: Span, span: Span) -> ast::Expr {
    ast::Expr::Call {
        name: RANDOM.to_string(),
        type_args: Vec::new(),
        args: vec![ast::Expr::Cast {
            value: Box::new(ast::Expr::Unit { span: ty_span }),
            ty,
            span: ty_span,
        }],
        span,
    }
}

pub(crate) fn written_type(e: &mut ast::Expr) -> Option<(&mut ast::Type, Span)> {
    match e {
        ast::Expr::Call { name, args, .. } if name == RANDOM => match &mut args[..] {
            [ast::Expr::Cast { ty, span, .. }] => Some((ty, *span)),
            _ => None,
        },
        _ => None,
    }
}

pub fn drawn<N>(e: &Expr<N>) -> Option<&Type<N>> {
    match e {
        Expr::Call { name, ret, .. } if **name == *RANDOM => Some(ret),
        _ => None,
    }
}

/// The most that the draws of `stmt` can cost on one path, or the bound of a loop that draws if
/// that bound is not constant.
pub fn most<N: Size>(
    consts: &[ConstDef<N>],
    stmt: &Stmt<N>,
    cost: &impl Fn(&Type<N>) -> u64,
) -> Result<u64, Span> {
    most_of(consts, stmt, &|stmt| match stmt {
        Stmt::Let { value, .. } => drawn(value).map(cost),
        _ => None,
    })
}

/// As `most`, for the statements to which `cost` gives a cost.
pub fn most_of<N: Size>(
    consts: &[ConstDef<N>],
    stmt: &Stmt<N>,
    cost: &impl Fn(&Stmt<N>) -> Option<u64>,
) -> Result<u64, Span> {
    let block = |block: &Block<N>| {
        (block.stmts.iter()).try_fold(0u64, |sum, stmt| {
            Ok(sum.saturating_add(most_of(consts, stmt, cost)?))
        })
    };
    match stmt {
        Stmt::Block(body) => block(body),
        Stmt::If { then, els, .. } => {
            let els = (els.as_deref()).map_or(Ok(0), |els| most_of(consts, els, cost))?;
            Ok(block(then)?.max(els))
        }
        Stmt::For {
            start, end, body, ..
        } if any(&body.stmts, &|stmt| cost(stmt).is_some()) => {
            let count = iterations(consts, start, end);
            let count = count.ok_or_else(|| {
                let start_is_known = constant(consts, start).is_some();
                if start_is_known { end } else { start }.span()
            })?;
            Ok(count.saturating_mul(block(body)?))
        }
        Stmt::For { .. } => Ok(0),
        Stmt::Let { .. }
        | Stmt::Assign { .. }
        | Stmt::Call(_)
        | Stmt::Assert { .. }
        | Stmt::Return { .. } => Ok(cost(stmt).unwrap_or(0)),
    }
}

/// Whether `wanted` accepts one of `stmts` or a statement inside them.
fn any<N>(stmts: &[Stmt<N>], wanted: &impl Fn(&Stmt<N>) -> bool) -> bool {
    stmts.iter().any(|stmt| {
        wanted(stmt)
            || match stmt {
                Stmt::Block(block) | Stmt::For { body: block, .. } => any(&block.stmts, wanted),
                Stmt::If { then, els, .. } => {
                    any(&then.stmts, wanted)
                        || (els.as_deref())
                            .is_some_and(|els| any(std::slice::from_ref(els), wanted))
                }
                _ => false,
            }
    })
}

/// How often a loop over `start..end` runs, or none if its bounds are not constant.
pub fn iterations<N: Size>(consts: &[ConstDef<N>], start: &Expr<N>, end: &Expr<N>) -> Option<u64> {
    let count = &constant(consts, end)? - &constant(consts, start)?;
    Some(if count.is_negative() {
        0
    } else {
        count.to_u64().unwrap_or(u64::MAX)
    })
}

fn constant<N: Size>(consts: &[ConstDef<N>], e: &Expr<N>) -> Option<Integer> {
    match e {
        Expr::Int { value, ty, .. } => Some(ty.int()?.value(*value)),
        Expr::Wide { value, .. } => Some(value.clone()),
        Expr::Const { name, .. } => {
            let constant = consts.iter().find(|c| c.name == *name)?;
            const_integer::<N>(&constant.value).map(|(value, _)| value)
        }
        Expr::Len { target, .. } => match expr_type(target) {
            Type::Array(_, len) => len.known().map(Integer::from),
            _ => None,
        },
        Expr::Cast { value, ty, .. } => constant(consts, value).filter(|value| fits(ty, value)),
        Expr::Binary {
            op, lhs, rhs, ty, ..
        } => {
            let (a, b) = (constant(consts, lhs)?, constant(consts, rhs)?);
            let value = match op {
                BinOp::Add => &a + &b,
                BinOp::Sub => &a - &b,
                BinOp::Mul => &a * &b,
                BinOp::Div => a.truncated_div_rem(&b)?.0,
                BinOp::Rem => a.truncated_div_rem(&b)?.1,
                _ => return None,
            };
            fits(ty, &value).then_some(value)
        }
        _ => None,
    }
}

fn fits<N: Size>(ty: &Type<N>, value: &Integer) -> bool {
    let int = match ty {
        Type::Wide(int) => int.bits.known().map(|bits| (int.signed, bits)),
        _ => (ty.int()).map(|int| (int.signed, int.bits.width().into())),
    };
    int.is_some_and(|(signed, bits)| WideInt { signed, bits }.contains(value))
}
