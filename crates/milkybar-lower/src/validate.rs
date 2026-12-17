//! Pre-lowering validation over the reachable function graph.
//!
//! The emitter can assume every reachable node is in the supported slice, and
//! every unsupported construct is reported once, with its source span, even
//! when the construct sits in statically unreachable statements.
//!
//! Types are checked by position. Scalar positions (operands, conditions,
//! indices, loop bounds, call arguments and array elements) accept only
//! `u8..u256` and `bool`. Aggregate positions (a local's initializer, a
//! whole-array assignment, an index base and a `len` target) accept only a
//! fixed-size array whose elements are scalars. This keeps aggregate values
//! out of operations that are only defined on scalars; the front end accepts
//! array equality, for example, but this slice does not lower it.

use std::collections::{HashMap, HashSet};

use milkybar_lang::ir::{self, Expr, Place, Stmt};
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;

use crate::abi::{EntryShape, entry_plan};
use crate::error::{LowerError, LowerErrorKind};
use crate::{is_scalar, scalar_array_words};

/// Where an expression sits. A unit-valued call produces no operand word, so
/// it is only legal as a discarded statement or as the value of a unit
/// function's `return`; every other position is rejected before emission.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExprPosition {
    Operand,
    Statement,
    UnitReturn,
}

/// The kind of value a position expects: one scalar word, or an array value
/// with its own layout and copy semantics.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueMode {
    Scalar,
    Aggregate,
    Bytes,
}

struct Scopes {
    frames: Vec<HashMap<String, Type>>,
}

impl Scopes {
    fn new() -> Scopes {
        Scopes { frames: Vec::new() }
    }

    fn push(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.frames.pop();
    }

    fn declare(&mut self, name: &str, ty: Type) {
        if let Some(frame) = self.frames.last_mut() {
            frame.insert(name.to_string(), ty);
        }
    }

    fn lookup(&self, name: &str) -> Option<&Type> {
        self.frames.iter().rev().find_map(|frame| frame.get(name))
    }
}

pub(crate) fn reachable_functions(
    program: &ir::Program,
    entry: &str,
    shape: &EntryShape,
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
        if index == entry_index {
            if func.params.len() > u16::MAX as usize {
                errors.push(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::TooManyParameters(func.params.len()),
                });
            }
            if let Err(mut plan_errors) = entry_plan(func, shape) {
                errors.append(&mut plan_errors);
            }
        } else {
            check_signature(func, &mut errors);
        }

        let mut scopes = Scopes::new();
        scopes.push();
        for (name, ty) in &func.params {
            scopes.declare(name, ty.clone());
        }
        let mut calls = Vec::new();
        check_block(
            program,
            &mut scopes,
            &func.ret,
            &func.body,
            &mut calls,
            &mut errors,
        );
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

fn check_signature(func: &ir::FuncDef, errors: &mut Vec<LowerError>) {
    if func.params.len() > u16::MAX as usize {
        errors.push(LowerError {
            span: func.span,
            kind: LowerErrorKind::TooManyParameters(func.params.len()),
        });
    }
    for (_, ty) in &func.params {
        if !is_scalar(ty) && scalar_array_words(ty).is_none() && *ty != Type::Bytes {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::UnsupportedType {
                    what: "parameter type",
                    ty: ty.clone(),
                },
            });
        }
    }
    if !is_scalar(&func.ret)
        && !func.ret.is_unit()
        && scalar_array_words(&func.ret).is_none()
        && func.ret != Type::Bytes
    {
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
    scopes: &mut Scopes,
    ret_ty: &Type,
    block: &ir::Block,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    scopes.push();
    for stmt in &block.stmts {
        check_stmt(program, scopes, ret_ty, stmt, calls, errors);
    }
    scopes.pop();
}

fn check_stmt(
    program: &ir::Program,
    scopes: &mut Scopes,
    ret_ty: &Type,
    stmt: &Stmt,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    match stmt {
        Stmt::Let {
            name,
            ty,
            value,
            span,
            ..
        } => {
            let mode = if scalar_array_words(ty).is_some() {
                ValueMode::Aggregate
            } else if *ty == Type::Bytes {
                ValueMode::Bytes
            } else {
                if !is_scalar(ty) {
                    errors.push(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnsupportedType {
                            what: "local type",
                            ty: ty.clone(),
                        },
                    });
                }
                ValueMode::Scalar
            };
            check_expr(program, value, mode, ExprPosition::Operand, calls, errors);
            scopes.declare(name, ty.clone());
        }
        Stmt::Assign { place, value, span } => {
            let dest = check_place(program, scopes, place, *span, calls, errors);
            let mode = match &dest {
                Some(ty) if scalar_array_words(ty).is_some() => ValueMode::Aggregate,
                Some(ty) if *ty == Type::Bytes => ValueMode::Bytes,
                _ => ValueMode::Scalar,
            };
            check_expr(program, value, mode, ExprPosition::Operand, calls, errors);
        }
        Stmt::Call(expr) => {
            check_expr(
                program,
                expr,
                ValueMode::Scalar,
                ExprPosition::Statement,
                calls,
                errors,
            );
        }
        Stmt::Block(block) => check_block(program, scopes, ret_ty, block, calls, errors),
        Stmt::If {
            cond, then, els, ..
        } => {
            check_expr(
                program,
                cond,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            check_block(program, scopes, ret_ty, then, calls, errors);
            if let Some(els) = els {
                check_stmt(program, scopes, ret_ty, els, calls, errors);
            }
        }
        Stmt::For {
            var,
            ty,
            start,
            end,
            body,
            span,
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
            check_expr(
                program,
                start,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            check_expr(
                program,
                end,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            scopes.push();
            scopes.declare(var, ty.clone());
            check_block(program, scopes, ret_ty, body, calls, errors);
            scopes.pop();
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                let position = if ret_ty.is_unit() {
                    ExprPosition::UnitReturn
                } else {
                    ExprPosition::Operand
                };
                let mode = if is_scalar(ret_ty) {
                    ValueMode::Scalar
                } else if scalar_array_words(ret_ty).is_some() {
                    ValueMode::Aggregate
                } else if *ret_ty == Type::Bytes {
                    ValueMode::Bytes
                } else {
                    ValueMode::Scalar
                };
                check_expr(program, value, mode, position, calls, errors);
            }
        }
        Stmt::Assert { cond, .. } => {
            check_expr(
                program,
                cond,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
    }
}

/// Check one assignment target and return the type being assigned into.
fn check_place(
    program: &ir::Program,
    scopes: &mut Scopes,
    place: &Place,
    fallback: Span,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) -> Option<Type> {
    match place {
        Place::Local { name } => match scopes.lookup(name) {
            Some(ty) => Some(ty.clone()),
            None => {
                errors.push(LowerError {
                    span: fallback,
                    kind: LowerErrorKind::Internal("assignment to an undeclared local"),
                });
                None
            }
        },
        Place::Index { base, index, .. } => {
            let dest = match &**base {
                Place::Local { name } => {
                    let ty = scopes.lookup(name).cloned();
                    match ty {
                        Some(Type::Array(elem, _)) if is_scalar(&elem) => Some((*elem).clone()),
                        Some(Type::Bytes) => {
                            errors.push(LowerError {
                                span: index.span(),
                                kind: LowerErrorKind::UnsupportedPlace("bytes index write"),
                            });
                            None
                        }
                        Some(_) => {
                            errors.push(LowerError {
                                span: index.span(),
                                kind: LowerErrorKind::UnsupportedPlace("indexed base"),
                            });
                            None
                        }
                        None => {
                            errors.push(LowerError {
                                span: index.span(),
                                kind: LowerErrorKind::Internal("assignment to an undeclared local"),
                            });
                            None
                        }
                    }
                }
                _ => {
                    errors.push(LowerError {
                        span: index.span(),
                        kind: LowerErrorKind::UnsupportedPlace("indexed base"),
                    });
                    check_place(program, scopes, base, fallback, calls, errors);
                    None
                }
            };
            check_expr(
                program,
                index,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            dest
        }
        Place::Field { base, .. } => {
            errors.push(LowerError {
                span: fallback,
                kind: LowerErrorKind::UnsupportedPlace("field place"),
            });
            check_place(program, scopes, base, fallback, calls, errors);
            None
        }
    }
}

fn check_expr(
    program: &ir::Program,
    expr: &Expr,
    mode: ValueMode,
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
        Expr::Bytes { span, .. } => {
            if mode != ValueMode::Bytes {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression("bytes literal"),
                });
            }
        }
        Expr::Unit { span } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("unit literal"),
        }),
        Expr::Local { ty, span, .. } => {
            let supported = match mode {
                ValueMode::Scalar => is_scalar(ty),
                ValueMode::Aggregate => scalar_array_words(ty).is_some(),
                ValueMode::Bytes => *ty == Type::Bytes,
            };
            if !supported {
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
            if !is_scalar(ty) && scalar_array_words(ty).is_none() {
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
            check_expr(
                program,
                operand,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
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
            check_expr(
                program,
                lhs,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            check_expr(
                program,
                rhs,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
        Expr::Call {
            name,
            args,
            ret,
            span,
        } => {
            if !is_scalar(ret)
                && !ret.is_unit()
                && scalar_array_words(ret).is_none()
                && *ret != Type::Bytes
            {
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
                let arg_ty = ir::expr_type(arg);
                let mode = if is_scalar(&arg_ty) {
                    ValueMode::Scalar
                } else if scalar_array_words(&arg_ty).is_some() {
                    ValueMode::Aggregate
                } else if arg_ty == Type::Bytes {
                    ValueMode::Bytes
                } else {
                    ValueMode::Scalar
                };
                check_expr(program, arg, mode, ExprPosition::Operand, calls, errors);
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
            check_expr(
                program,
                value,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
        Expr::Field { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("field access"),
        }),
        Expr::Index {
            base,
            index,
            ty,
            span,
        } => {
            let base_ty = ir::expr_type(base);
            if scalar_array_words(&base_ty).is_some() {
                if !is_scalar(ty) {
                    errors.push(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnsupportedType {
                            what: "index result type",
                            ty: ty.clone(),
                        },
                    });
                }
                check_expr(
                    program,
                    base,
                    ValueMode::Aggregate,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
                check_expr(
                    program,
                    index,
                    ValueMode::Scalar,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            } else if base_ty == Type::Bytes {
                if !is_scalar(ty) {
                    errors.push(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnsupportedType {
                            what: "index result type",
                            ty: ty.clone(),
                        },
                    });
                }
                check_expr(
                    program,
                    base,
                    ValueMode::Bytes,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
                check_expr(
                    program,
                    index,
                    ValueMode::Scalar,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            } else {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression("array or bytes index"),
                });
            }
        }
        Expr::Len { target, span } => {
            let target_ty = ir::expr_type(target);
            if scalar_array_words(&target_ty).is_some() {
                check_expr(
                    program,
                    target,
                    ValueMode::Aggregate,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            } else if target_ty == Type::Bytes {
                check_expr(
                    program,
                    target,
                    ValueMode::Bytes,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            } else {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression("len"),
                });
            }
        }
        Expr::StructLit { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("struct literal"),
        }),
        Expr::ArrayLit {
            elements,
            elem_ty,
            span,
            ..
        } => {
            if mode == ValueMode::Scalar {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "aggregate value in scalar position",
                    ),
                });
                return;
            }
            if !is_scalar(elem_ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "array element type",
                        ty: elem_ty.clone(),
                    },
                });
                return;
            }
            for element in elements {
                check_expr(
                    program,
                    element,
                    ValueMode::Scalar,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            }
        }
        Expr::ArrayRepeat {
            element,
            elem_ty,
            span,
            ..
        } => {
            if mode == ValueMode::Scalar {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "aggregate value in scalar position",
                    ),
                });
                return;
            }
            if !is_scalar(elem_ty) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "array element type",
                        ty: elem_ty.clone(),
                    },
                });
                return;
            }
            check_expr(
                program,
                element,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
        Expr::Slice { span, .. } => errors.push(LowerError {
            span: *span,
            kind: LowerErrorKind::UnsupportedExpression("bytes slice"),
        }),
    }
}

fn check_const_value(def: &ir::ConstDef, span: Span, errors: &mut Vec<LowerError>) {
    let supported = match (&def.value, &def.ty) {
        (ir::ConstValue::Int(..), Type::U(_)) | (ir::ConstValue::Bool(_), Type::Bool) => true,
        (ir::ConstValue::Array(items), Type::Array(elem, len)) if is_scalar(elem) => {
            items.len() as u64 == *len && items.iter().all(|item| const_scalar_matches(item, elem))
        }
        _ => false,
    };
    if !supported {
        errors.push(LowerError {
            span,
            kind: LowerErrorKind::UnsupportedType {
                what: "constant value",
                ty: def.ty.clone(),
            },
        });
    }
}

fn const_scalar_matches(value: &ir::ConstValue, ty: &Type) -> bool {
    matches!(
        (value, ty),
        (ir::ConstValue::Int(..), Type::U(_)) | (ir::ConstValue::Bool(_), Type::Bool)
    )
}
