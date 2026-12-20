//! Pre-lowering validation over the reachable function graph.
//!
//! The emitter can assume every reachable node is in the supported slice, and
//! every unsupported construct is reported once, with its source span, even
//! when the construct sits in statically unreachable statements.
//!
//! Types are checked by position. Scalar positions (operands, conditions,
//! indices, loop bounds, call arguments and array elements) accept only
//! `u8..u256` and `bool`. Aggregate positions (a local's initializer, a
//! whole-value assignment, an index or field base, a `len` target and the
//! operands of `==`/`!=` on aggregates) accept a fixed-size array whose
//! elements are scalars, or a struct whose fields are scalars or such
//! aggregates. This keeps aggregate values out of operations that are only
//! defined on scalars.

use std::collections::{HashMap, HashSet};

use milkybar_lang::TARGET_ISA;
use milkybar_lang::ir::{self, BinOp, Builtin, Expr, Place, Stmt};
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, Type};
use milkybar_vm::Isa;

use crate::abi::{EntryShape, entry_plan};
use crate::contract::Precompiles;
use crate::error::{LowerError, LowerErrorKind};
use crate::{aggregate_words, is_scalar};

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

/// The program being validated and the ISA it lowers for.
struct Cx<'a> {
    program: &'a ir::Program,
    isa: Isa,
}

impl Cx<'_> {
    /// Field types lower on `vm-isa-2` only (WS16 M7); `vm-isa-1` waits for M8.
    fn admits(&self, ty: &Type) -> bool {
        self.isa == Isa::V2 || !has_field(self.program, ty)
    }
}

/// Whether `ty` is or contains a field type.
fn has_field(program: &ir::Program, ty: &Type) -> bool {
    match ty {
        Type::Field(_) => true,
        Type::Array(elem, _) => has_field(program, elem),
        Type::Struct(id) => program
            .structs
            .get(*id)
            .is_some_and(|s| s.fields.iter().any(|(_, ty)| has_field(program, ty))),
        _ => false,
    }
}

/// The value mode of `ty`, or `None` for a type no position supports.
fn mode_of(cx: &Cx, ty: &Type) -> Option<ValueMode> {
    if !cx.admits(ty) {
        None
    } else if is_scalar(ty) {
        Some(ValueMode::Scalar)
    } else if *ty == Type::Bytes {
        Some(ValueMode::Bytes)
    } else {
        aggregate_words(ty, &cx.program.structs).map(|_| ValueMode::Aggregate)
    }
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
    prims: Precompiles,
    isa: Isa,
) -> Result<Vec<usize>, Vec<LowerError>> {
    let cx = &Cx { program, isa };
    if milkybar_lang::module::check_entry(entry).is_err() {
        return Err(vec![LowerError {
            span: Span::new(0, 0),
            kind: LowerErrorKind::ImportedEntry(entry.to_string()),
        }]);
    }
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
            if let Err(mut plan_errors) = entry_plan(func, &program.structs, shape) {
                errors.append(&mut plan_errors);
            }
        } else {
            check_signature(cx, func, &mut errors);
        }

        let mut scopes = Scopes::new();
        scopes.push();
        for (name, ty) in &func.params {
            scopes.declare(name, ty.clone());
        }
        let mut calls = Vec::new();
        check_block(
            cx,
            &mut scopes,
            &func.ret,
            &func.body,
            &mut calls,
            &mut errors,
        );
        // `target_isa()` is a constant and a contract prim an `XOP`.
        let inline = |name: &str| name == TARGET_ISA || prims.op(name).is_some();
        for (name, span) in calls.into_iter().filter(|(name, _)| !inline(name)) {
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

fn check_signature(cx: &Cx, func: &ir::FuncDef, errors: &mut Vec<LowerError>) {
    if func.params.len() > u16::MAX as usize {
        errors.push(LowerError {
            span: func.span,
            kind: LowerErrorKind::TooManyParameters(func.params.len()),
        });
    }
    for (_, ty) in &func.params {
        if mode_of(cx, ty).is_none() {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::UnsupportedType {
                    what: "parameter type",
                    ty: ty.clone(),
                },
            });
        }
    }
    if !func.ret.is_unit() && mode_of(cx, &func.ret).is_none() {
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
    cx: &Cx,
    scopes: &mut Scopes,
    ret_ty: &Type,
    block: &ir::Block,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    scopes.push();
    for stmt in &block.stmts {
        check_stmt(cx, scopes, ret_ty, stmt, calls, errors);
    }
    scopes.pop();
}

fn check_stmt(
    cx: &Cx,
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
            let mode = mode_of(cx, ty).unwrap_or_else(|| {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "local type",
                        ty: ty.clone(),
                    },
                });
                ValueMode::Scalar
            });
            check_expr(cx, value, mode, ExprPosition::Operand, calls, errors);
            scopes.declare(name, ty.clone());
        }
        Stmt::Assign { place, value, span } => {
            let dest = check_place(cx, scopes, place, *span, calls, errors);
            let mode = dest.and_then(|ty| mode_of(cx, &ty));
            let mode = mode.unwrap_or(ValueMode::Scalar);
            check_expr(cx, value, mode, ExprPosition::Operand, calls, errors);
        }
        Stmt::Call(expr) => {
            check_expr(
                cx,
                expr,
                ValueMode::Scalar,
                ExprPosition::Statement,
                calls,
                errors,
            );
        }
        Stmt::Block(block) => check_block(cx, scopes, ret_ty, block, calls, errors),
        Stmt::If {
            cond, then, els, ..
        } => {
            check_expr(
                cx,
                cond,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            check_block(cx, scopes, ret_ty, then, calls, errors);
            if let Some(els) = els {
                check_stmt(cx, scopes, ret_ty, els, calls, errors);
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
                cx,
                start,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            check_expr(
                cx,
                end,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            scopes.push();
            scopes.declare(var, ty.clone());
            check_block(cx, scopes, ret_ty, body, calls, errors);
            scopes.pop();
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                let position = if ret_ty.is_unit() {
                    ExprPosition::UnitReturn
                } else {
                    ExprPosition::Operand
                };
                let mode = mode_of(cx, ret_ty).unwrap_or(ValueMode::Scalar);
                check_expr(cx, value, mode, position, calls, errors);
            }
        }
        Stmt::Assert { cond, .. } => {
            check_expr(
                cx,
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
    cx: &Cx,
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
        Place::Index { base, index } => {
            let dest = match check_place(cx, scopes, base, fallback, calls, errors) {
                Some(Type::Array(elem, _)) => Some(*elem),
                Some(Type::Bytes) => Some(Type::U(Bits::B8)),
                Some(_) => {
                    errors.push(LowerError {
                        span: index.span(),
                        kind: LowerErrorKind::UnsupportedPlace("indexed base"),
                    });
                    None
                }
                None => None,
            };
            check_expr(
                cx,
                index,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
            dest
        }
        Place::Field { base, field, .. } => {
            match check_place(cx, scopes, base, fallback, calls, errors)? {
                Type::Struct(id) => Some(cx.program.structs[id].fields[*field].1.clone()),
                _ => None,
            }
        }
    }
}

fn check_expr(
    cx: &Cx,
    expr: &Expr,
    mode: ValueMode,
    position: ExprPosition,
    calls: &mut Vec<(String, Span)>,
    errors: &mut Vec<LowerError>,
) {
    match expr {
        Expr::Declassify { value, .. } => check_expr(cx, value, mode, position, calls, errors),
        // A built-in takes and returns scalars, except the byte arrays of the conversions and
        // the `Checked` structs.
        Expr::Builtin {
            builtin,
            args,
            ty,
            span,
        } => {
            if matches!(builtin, Builtin::Field(..)) && cx.isa != Isa::V2 {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "field built-in below vm-isa-2 (WS16 M8)",
                    ),
                });
                return;
            }
            if mode_of(cx, ty).filter(|m| *m != ValueMode::Bytes) != Some(mode) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "built-in result type",
                        ty: ty.clone(),
                    },
                });
            }
            for arg in args {
                let mode = mode_of(cx, &ir::expr_type(arg)).unwrap_or(ValueMode::Scalar);
                check_expr(cx, arg, mode, ExprPosition::Operand, calls, errors);
            }
        }
        Expr::Int { ty, span, .. } => {
            if !matches!(ty, Type::U(_)) && !(ty.is_field() && cx.admits(ty)) {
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
            if mode_of(cx, ty) != Some(mode) {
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
            if mode_of(cx, ty).is_none() {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "constant type",
                        ty: ty.clone(),
                    },
                });
            }
            match cx.program.const_by_name(name) {
                Some(def) => check_const_value(cx, def, *span, errors),
                None => errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnknownConstant(name.clone()),
                }),
            }
        }
        Expr::Unary {
            operand, ty, span, ..
        } => {
            if mode_of(cx, ty) != Some(ValueMode::Scalar) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "operator result type",
                        ty: ty.clone(),
                    },
                });
            }
            check_expr(
                cx,
                operand,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
        Expr::Binary {
            op,
            lhs,
            rhs,
            ty,
            span,
            ..
        } => {
            // `==`/`!=` also compare aggregates and `bytes`, and `+` concatenates
            // `bytes`; every other operator takes scalars.
            let operands = match (op, mode_of(cx, &ir::expr_type(lhs))) {
                (BinOp::Eq | BinOp::Ne, Some(mode)) => mode,
                (BinOp::Add, Some(ValueMode::Bytes)) => ValueMode::Bytes,
                _ => ValueMode::Scalar,
            };
            let concat = *op == BinOp::Add && *ty == Type::Bytes;
            if !(mode_of(cx, ty) == Some(ValueMode::Scalar) || concat && mode == ValueMode::Bytes) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "operator result type",
                        ty: ty.clone(),
                    },
                });
            }
            for operand in [lhs, rhs] {
                check_expr(cx, operand, operands, ExprPosition::Operand, calls, errors);
            }
        }
        Expr::Call {
            name,
            args,
            ret,
            span,
        } => {
            if !ret.is_unit() && mode_of(cx, ret).is_none() {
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
                let mode = mode_of(cx, &ir::expr_type(arg)).unwrap_or(ValueMode::Scalar);
                check_expr(cx, arg, mode, ExprPosition::Operand, calls, errors);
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
                cx,
                value,
                ValueMode::Scalar,
                ExprPosition::Operand,
                calls,
                errors,
            );
        }
        Expr::Field { base, ty, span, .. } => {
            check_expr(
                cx,
                base,
                ValueMode::Aggregate,
                ExprPosition::Operand,
                calls,
                errors,
            );
            if mode_of(cx, ty) != Some(mode) {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "field type",
                        ty: ty.clone(),
                    },
                });
            }
        }
        Expr::Index {
            base,
            index,
            ty,
            span,
        } => {
            let base_ty = ir::expr_type(base);
            if matches!(base_ty, Type::Array(..)) {
                if mode_of(cx, ty) != Some(mode) {
                    errors.push(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnsupportedType {
                            what: "index result type",
                            ty: ty.clone(),
                        },
                    });
                }
                for (operand, mode) in [(base, ValueMode::Aggregate), (index, ValueMode::Scalar)] {
                    check_expr(cx, operand, mode, ExprPosition::Operand, calls, errors);
                }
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
                    cx,
                    base,
                    ValueMode::Bytes,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
                check_expr(
                    cx,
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
            if matches!(target_ty, Type::Array(..)) {
                check_expr(
                    cx,
                    target,
                    ValueMode::Aggregate,
                    ExprPosition::Operand,
                    calls,
                    errors,
                );
            } else if target_ty == Type::Bytes {
                check_expr(
                    cx,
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
        Expr::StructLit {
            id, fields, span, ..
        } => {
            if aggregate_words(&Type::Struct(*id), &cx.program.structs).is_none() {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "struct type",
                        ty: Type::Struct(*id),
                    },
                });
            } else if mode != ValueMode::Aggregate {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "aggregate value in scalar position",
                    ),
                });
            }
            for (_, _, value) in fields {
                let mode = mode_of(cx, &ir::expr_type(value)).unwrap_or(ValueMode::Scalar);
                check_expr(cx, value, mode, ExprPosition::Operand, calls, errors);
            }
        }
        Expr::ArrayLit { elem_ty, span, .. } | Expr::ArrayRepeat { elem_ty, span, .. } => {
            if mode == ValueMode::Scalar {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "aggregate value in scalar position",
                    ),
                });
                return;
            }
            let Some(elem_mode) = mode_of(cx, elem_ty).filter(|m| *m != ValueMode::Bytes) else {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "array element type",
                        ty: elem_ty.clone(),
                    },
                });
                return;
            };
            let elements = match expr {
                Expr::ArrayLit { elements, .. } => elements.iter().collect(),
                Expr::ArrayRepeat { element, .. } => vec![&**element],
                _ => unreachable!("matched an array expression"),
            };
            for element in elements {
                check_expr(cx, element, elem_mode, ExprPosition::Operand, calls, errors);
            }
        }
        Expr::Slice {
            target,
            lo,
            hi,
            span,
        } => {
            if mode != ValueMode::Bytes {
                errors.push(LowerError {
                    span: *span,
                    kind: LowerErrorKind::UnsupportedExpression(
                        "bytes value in a non-bytes position",
                    ),
                });
            }
            for (operand, mode) in [
                (target, ValueMode::Bytes),
                (lo, ValueMode::Scalar),
                (hi, ValueMode::Scalar),
            ] {
                check_expr(cx, operand, mode, ExprPosition::Operand, calls, errors);
            }
        }
    }
}

fn check_const_value(cx: &Cx, def: &ir::ConstDef, span: Span, errors: &mut Vec<LowerError>) {
    if !const_matches(cx, &def.value, &def.ty) {
        errors.push(LowerError {
            span,
            kind: LowerErrorKind::UnsupportedType {
                what: "constant value",
                ty: def.ty.clone(),
            },
        });
    }
}

/// Whether a folded constant has exactly the shape of its flat-layout type.
fn const_matches(cx: &Cx, value: &ir::ConstValue, ty: &Type) -> bool {
    use ir::ConstValue as C;
    match (value, ty) {
        (C::Int(..), Type::U(_)) | (C::Bool(_), Type::Bool) | (C::Bytes(_), Type::Bytes) => true,
        (C::Field(_, a), Type::Field(b)) => a == b && cx.admits(ty),
        (C::Array(items), Type::Array(elem, len)) => {
            items.len() as u64 == *len && items.iter().all(|item| const_matches(cx, item, elem))
        }
        (C::Struct(items), Type::Struct(id)) => cx.program.structs.get(*id).is_some_and(|def| {
            items.len() == def.fields.len()
                && items
                    .iter()
                    .zip(&def.fields)
                    .all(|(item, (_, ty))| const_matches(cx, item, ty))
        }),
        _ => false,
    }
}
