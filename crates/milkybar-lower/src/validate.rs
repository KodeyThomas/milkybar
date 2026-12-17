//! Pre-lowering validation over the reachable function graph.
//!
//! The emitter can assume every reachable node is in the supported slice, and
//! every unsupported construct is reported once, with its source span, even
//! when the construct sits in statically unreachable statements.

use std::collections::{HashMap, HashSet};

use milkybar_lang::ir::{self, Expr, Place, Stmt};
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;

use crate::error::{LowerError, LowerErrorKind};

/// Where an expression sits. A unit-valued call produces no operand word, so
/// it is only legal as a discarded statement or as the value of a unit
/// function's `return`; every other position is rejected before emission.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExprPosition {
    Operand,
    Statement,
    UnitReturn,
}

pub(crate) fn reachable_functions(
    program: &ir::Program,
    entry: &str,
) -> Result<Vec<usize>, Vec<LowerError>> {
    let mut by_name: HashMap<&str, usize> = HashMap::with_capacity(program.funcs.len());
    for (index, func) in program.funcs.iter().enumerate() {
        by_name.insert(func.name.as_str(), index);
    }
    let Some(&entry_index) = by_name.get(entry) else {
        return Err(vec![LowerError {
            span: Span::new(0, 0),
            kind: LowerErrorKind::UnknownEntry(entry.to_string()),
        }]);
    };

    let mut errors = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = vec![entry_index];
    while let Some(index) = queue.pop() {
        if !seen.insert(index) {
            continue;
        }
        let func = &program.funcs[index];
        check_signature(func, &mut errors);

        let mut calls = Vec::new();
        check_block(program, &func.ret, &func.body, &mut calls, &mut errors);
        for (name, span) in calls {
            match by_name.get(name.as_str()) {
                Some(&target) => queue.push(target),
                None => errors.push(LowerError {
                    span,
                    kind: LowerErrorKind::UnknownFunction(name),
                }),
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut reachable: Vec<usize> = seen.into_iter().collect();
    reachable.sort_unstable();
    Ok(reachable)
}

fn is_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::Bool)
}

fn check_signature(func: &ir::FuncDef, errors: &mut Vec<LowerError>) {
    if func.params.len() > u16::MAX as usize {
        errors.push(LowerError {
            span: func.span,
            kind: LowerErrorKind::TooManyParameters(func.params.len()),
        });
    }
    for (_, ty) in &func.params {
        if !is_scalar(ty) {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::UnsupportedType {
                    what: "parameter type",
                    ty: ty.clone(),
                },
            });
        }
    }
    if !is_scalar(&func.ret) && !func.ret.is_unit() {
        errors.push(LowerError {
            span: func.span,
            kind: LowerErrorKind::UnsupportedType {
                what: "return type",
                ty: func.ret.clone(),
            },
        });
    }
}

fn check_block(
    program: &ir::Program,
    ret_ty: &Type,
    block: &ir::Block,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    for stmt in &block.stmts {
        check_stmt(program, ret_ty, stmt, calls, errors);
    }
}

fn check_stmt(
    program: &ir::Program,
    ret_ty: &Type,
    stmt: &Stmt,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    match stmt {
        Stmt::Let {
            ty, value, span, ..
        } => {
            if !is_scalar(ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "local type",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(program, value, ExprPosition::Operand, calls, errors);
        }
        Stmt::Assign { place, value, span } => {
            check_place(program, place, *span, calls, errors);
            check_expr(program, value, ExprPosition::Operand, calls, errors);
        }
        Stmt::Call(expr) => {
            check_expr(program, expr, ExprPosition::Statement, calls, errors);
        }
        Stmt::Block(block) => check_block(program, ret_ty, block, calls, errors),
        Stmt::If {
            cond, then, els, ..
        } => {
            check_expr(program, cond, ExprPosition::Operand, calls, errors);
            check_block(program, ret_ty, then, calls, errors);
            if let Some(els) = els {
                check_stmt(program, ret_ty, els, calls, errors);
            }
        }
        Stmt::For {
            ty,
            start,
            end,
            body,
            span,
            ..
        } => {
            if !matches!(ty, Type::U(_)) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "loop variable type",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(program, start, ExprPosition::Operand, calls, errors);
            check_expr(program, end, ExprPosition::Operand, calls, errors);
            check_block(program, ret_ty, body, calls, errors);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                let position = if ret_ty.is_unit() {
                    ExprPosition::UnitReturn
                } else {
                    ExprPosition::Operand
                };
                check_expr(program, value, position, calls, errors);
            }
        }
        Stmt::Assert { cond, .. } => {
            check_expr(program, cond, ExprPosition::Operand, calls, errors);
        }
    }
}

fn check_place(
    program: &ir::Program,
    place: &Place,
    fallback: Span,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index, .. } => {
            errors.push(LowerError {
                span: index.span(),
                kind: LowerErrorKind::UnsupportedPlace("indexed place"),
            });
            check_place(program, base, fallback, calls, errors);
            check_expr(program, index, ExprPosition::Operand, calls, errors);
        }
        Place::Field { base, .. } => {
            errors.push(LowerError {
                span: fallback,
                kind: LowerErrorKind::UnsupportedPlace("field place"),
            });
            check_place(program, base, fallback, calls, errors);
        }
    }
}

fn check_expr(
    program: &ir::Program,
    expr: &Expr,
    position: ExprPosition,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    match expr {
        Expr::Int { ty, span, .. } => {
            if !matches!(ty, Type::U(_)) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "integer literal type",
                        ty: ty.clone(),
                    },
                });
            }
        }
        Expr::Bool { .. } => {}
        Expr::Bytes { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("bytes literal"),
        }),
        Expr::Unit { span } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("unit literal"),
        }),
        Expr::Local { ty, span, .. } => {
            if !is_scalar(ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "local type",
                        ty: ty.clone(),
                    },
                });
            }
        }
        Expr::Const { name, ty, span } => {
            if !is_scalar(ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "constant type",
                        ty: ty.clone(),
                    },
                });
            }
            match program.const_by_name(name) {
                Some(def) => check_const_value(def, *span, errors),
                None => errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnknownConstant(name.clone()),
                }),
            }
        }
        Expr::Unary {
            operand, ty, span, ..
        } => {
            if !is_scalar(ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "operator result type",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(program, operand, ExprPosition::Operand, calls, errors);
        }
        Expr::Binary {
            lhs, rhs, ty, span, ..
        } => {
            if !is_scalar(ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "operator result type",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(program, lhs, ExprPosition::Operand, calls, errors);
            check_expr(program, rhs, ExprPosition::Operand, calls, errors);
        }
        Expr::Call {
            name,
            args,
            ret,
            span,
        } => {
            if !is_scalar(ret) && !ret.is_unit() {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "return type",
                        ty: ret.clone(),
                    },
                });
            }
            if ret.is_unit() && position == ExprPosition::Operand {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "unit-valued call in operand position",
                    ),
                });
            }
            for arg in args {
                check_expr(program, arg, ExprPosition::Operand, calls, errors);
            }
            calls.push((name.clone(), *span));
        }
        Expr::Cast {
            value, ty, span, ..
        } => {
            if !matches!(ty, Type::U(_)) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "cast target",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(program, value, ExprPosition::Operand, calls, errors);
        }
        Expr::Field { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("field access"),
        }),
        Expr::Index { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("array or bytes index"),
        }),
        Expr::Len { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("len"),
        }),
        Expr::Slice { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("bytes slice"),
        }),
        Expr::StructLit { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("struct literal"),
        }),
        Expr::ArrayLit { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("array literal"),
        }),
        Expr::ArrayRepeat { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("array repeat"),
        }),
    }
}

fn check_const_value(def: &ir::ConstDef, span: Span, errors: &mut Vec<LowerError>) {
    match (&def.value, &def.ty) {
        (ir::ConstValue::Int(..), Type::U(_)) | (ir::ConstValue::Bool(_), Type::Bool) => {}
        _ => errors.push(LowerError {
            span,
            kind: LowerErrorKind::UnsupportedType {
                what: "constant value",
                ty: def.ty.clone(),
            },
        }),
    }
}
