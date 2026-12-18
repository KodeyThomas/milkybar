//! Rejects, with spans, every construct outside the lowerable slice in the
//! reachable call graph, including statically unreachable statements. Scalar
//! positions take `u8..u256`/`bool`; aggregate positions take flat scalar
//! arrays or `bytes`.

use std::collections::{HashMap, HashSet};

use milkybar_lang::ir::{self, ConstValue, Expr, Place, Stmt};
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;

use crate::abi::{EntryShape, entry_plan};
use crate::error::{LowerError, LowerErrorKind};
use crate::{is_scalar, scalar_array_words};

/// A unit-valued call pushes no word, so it may only be a statement or the
/// value of a unit function's `return`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Position {
    Operand,
    Statement,
    UnitReturn,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueMode {
    Scalar,
    Aggregate,
    Bytes,
}

fn mode_of(ty: &Type) -> ValueMode {
    container_mode(ty).unwrap_or(ValueMode::Scalar)
}

/// The mode of an indexable value: a flat scalar array or `bytes`.
fn container_mode(ty: &Type) -> Option<ValueMode> {
    if scalar_array_words(ty).is_some() {
        Some(ValueMode::Aggregate)
    } else {
        (*ty == Type::Bytes).then_some(ValueMode::Bytes)
    }
}

/// A type that can cross an internal call boundary.
fn passable(ty: &Type) -> bool {
    is_scalar(ty) || container_mode(ty).is_some()
}

fn const_scalar_matches(value: &ConstValue, ty: &Type) -> bool {
    matches!(
        (value, ty),
        (ConstValue::Int(..), Type::U(_)) | (ConstValue::Bool(_), Type::Bool)
    )
}

pub(crate) fn reachable_functions(
    program: &ir::Program,
    entry: &str,
    shape: &EntryShape,
) -> Result<Vec<usize>, Vec<LowerError>> {
    let by_name: HashMap<&str, usize> = program
        .funcs
        .iter()
        .enumerate()
        .map(|(index, func)| (func.name.as_str(), index))
        .collect();
    let Some(&entry_index) = by_name.get(entry) else {
        return Err(vec![LowerError::new(
            Span::new(0, 0),
            LowerErrorKind::UnknownEntry(entry.to_string()),
        )]);
    };

    let mut c = Checker {
        program,
        scopes: Vec::new(),
        ret: Type::Unit,
        calls: Vec::new(),
        errors: Vec::new(),
    };
    let mut seen = HashSet::new();
    let mut queue = vec![entry_index];
    while let Some(index) = queue.pop() {
        if !seen.insert(index) {
            continue;
        }
        let func = &program.funcs[index];
        if func.params.len() > u16::MAX as usize {
            c.err(
                func.span,
                LowerErrorKind::TooManyParameters(func.params.len()),
            );
        }
        if index == entry_index {
            if let Err(mut errors) = entry_plan(func, shape) {
                c.errors.append(&mut errors);
            }
        } else {
            for (_, ty) in &func.params {
                if !passable(ty) {
                    c.unsupported_type(func.span, "parameter type", ty);
                }
            }
            if !passable(&func.ret) && !func.ret.is_unit() {
                c.unsupported_type(func.span, "return type", &func.ret);
            }
        }
        c.scopes = vec![func.params.iter().cloned().collect()];
        c.ret = func.ret.clone();
        c.block(&func.body);
        for (name, span) in std::mem::take(&mut c.calls) {
            match by_name.get(name.as_str()) {
                Some(&target) => queue.push(target),
                None => c.err(span, LowerErrorKind::UnknownFunction(name)),
            }
        }
    }
    if !c.errors.is_empty() {
        return Err(c.errors);
    }
    let mut reachable: Vec<usize> = seen.into_iter().collect();
    reachable.sort_unstable();
    Ok(reachable)
}

struct Checker<'a> {
    program: &'a ir::Program,
    scopes: Vec<HashMap<String, Type>>,
    /// Return type of the function being checked.
    ret: Type,
    calls: Vec<(String, Span)>,
    errors: Vec<LowerError>,
}

impl Checker<'_> {
    fn err(&mut self, span: Span, kind: LowerErrorKind) {
        self.errors.push(LowerError::new(span, kind));
    }

    fn unsupported_type(&mut self, span: Span, what: &'static str, ty: &Type) {
        self.err(
            span,
            LowerErrorKind::UnsupportedType {
                what,
                ty: ty.clone(),
            },
        );
    }

    fn unsupported(&mut self, span: Span, what: &'static str) {
        self.err(span, LowerErrorKind::UnsupportedExpression(what));
    }

    fn lookup(&self, name: &str) -> Option<Type> {
        self.scopes.iter().rev().find_map(|s| s.get(name)).cloned()
    }

    fn declare(&mut self, name: &str, ty: &Type) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), ty.clone());
        }
    }

    fn block(&mut self, block: &ir::Block) {
        self.scopes.push(HashMap::new());
        for stmt in &block.stmts {
            self.stmt(stmt);
        }
        self.scopes.pop();
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                if !passable(ty) {
                    self.unsupported_type(*span, "local type", ty);
                }
                self.expr(value, mode_of(ty), Position::Operand);
                self.declare(name, ty);
            }
            Stmt::Assign { place, value, span } => {
                let dest = self.place(place, *span);
                let mode = dest.as_ref().map_or(ValueMode::Scalar, mode_of);
                self.expr(value, mode, Position::Operand);
            }
            Stmt::Call(expr) => self.expr(expr, ValueMode::Scalar, Position::Statement),
            Stmt::Block(block) => self.block(block),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.scalar(cond);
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
                span,
            } => {
                if !matches!(ty, Type::U(_)) {
                    self.unsupported_type(*span, "loop variable type", ty);
                }
                self.scalar(start);
                self.scalar(end);
                self.scopes.push(HashMap::new());
                self.declare(var, ty);
                self.block(body);
                self.scopes.pop();
            }
            Stmt::Return { value, .. } => {
                if let Some(value) = value {
                    let position = if self.ret.is_unit() {
                        Position::UnitReturn
                    } else {
                        Position::Operand
                    };
                    self.expr(value, mode_of(&self.ret.clone()), position);
                }
            }
            Stmt::Assert { cond, .. } => self.scalar(cond),
        }
    }

    /// Checks an assignment target and returns the type assigned into.
    fn place(&mut self, place: &Place, fallback: Span) -> Option<Type> {
        let undeclared = LowerErrorKind::Internal("assignment to an undeclared local");
        match place {
            Place::Local { name } => {
                let ty = self.lookup(name);
                if ty.is_none() {
                    self.err(fallback, undeclared);
                }
                ty
            }
            Place::Index { base, index, .. } => {
                let span = index.span();
                let dest = match &**base {
                    Place::Local { name } => match self.lookup(name) {
                        Some(Type::Array(elem, _)) if is_scalar(&elem) => Some(*elem),
                        Some(Type::Bytes) => {
                            self.err(span, LowerErrorKind::UnsupportedPlace("bytes index write"));
                            None
                        }
                        Some(_) => {
                            self.err(span, LowerErrorKind::UnsupportedPlace("indexed base"));
                            None
                        }
                        None => {
                            self.err(span, undeclared);
                            None
                        }
                    },
                    _ => {
                        self.err(span, LowerErrorKind::UnsupportedPlace("indexed base"));
                        self.place(base, fallback);
                        None
                    }
                };
                self.scalar(index);
                dest
            }
            Place::Field { base, .. } => {
                self.err(fallback, LowerErrorKind::UnsupportedPlace("field place"));
                self.place(base, fallback);
                None
            }
        }
    }

    fn scalar(&mut self, expr: &Expr) {
        self.expr(expr, ValueMode::Scalar, Position::Operand);
    }

    /// Whether an array value is allowed here; reports why when it is not.
    fn array_value(&mut self, mode: ValueMode, elem_ty: &Type, span: Span) -> bool {
        if mode == ValueMode::Scalar {
            self.unsupported(span, "aggregate value in scalar position");
            false
        } else if !is_scalar(elem_ty) {
            self.unsupported_type(span, "array element type", elem_ty);
            false
        } else {
            true
        }
    }

    fn expr(&mut self, expr: &Expr, mode: ValueMode, position: Position) {
        match expr {
            Expr::Int { ty, span, .. } => {
                if !matches!(ty, Type::U(_)) {
                    self.unsupported_type(*span, "integer literal type", ty);
                }
            }
            Expr::Bool { .. } => {}
            Expr::Bytes { span, .. } => {
                if mode != ValueMode::Bytes {
                    self.unsupported(*span, "bytes literal");
                }
            }
            Expr::Unit { span } => self.unsupported(*span, "unit literal"),
            Expr::Local { ty, span, .. } => {
                let supported = match mode {
                    ValueMode::Scalar => is_scalar(ty),
                    ValueMode::Aggregate => scalar_array_words(ty).is_some(),
                    ValueMode::Bytes => *ty == Type::Bytes,
                };
                if !supported {
                    self.unsupported_type(*span, "local type", ty);
                }
            }
            Expr::Const { name, ty, span } => {
                if !is_scalar(ty) && scalar_array_words(ty).is_none() {
                    self.unsupported_type(*span, "constant type", ty);
                }
                let Some(def) = self.program.const_by_name(name) else {
                    self.err(*span, LowerErrorKind::UnknownConstant(name.clone()));
                    return;
                };
                let supported = match (&def.value, &def.ty) {
                    (ConstValue::Array(items), Type::Array(elem, len)) if is_scalar(elem) => {
                        items.len() as u64 == *len
                            && items.iter().all(|item| const_scalar_matches(item, elem))
                    }
                    (value, ty) => const_scalar_matches(value, ty),
                };
                if !supported {
                    self.unsupported_type(*span, "constant value", &def.ty);
                }
            }
            Expr::Unary {
                operand, ty, span, ..
            } => {
                if !is_scalar(ty) {
                    self.unsupported_type(*span, "operator result type", ty);
                }
                self.scalar(operand);
            }
            Expr::Binary {
                lhs, rhs, ty, span, ..
            } => {
                if !is_scalar(ty) {
                    self.unsupported_type(*span, "operator result type", ty);
                }
                self.scalar(lhs);
                self.scalar(rhs);
            }
            Expr::Call {
                name,
                args,
                ret,
                span,
            } => {
                if !passable(ret) && !ret.is_unit() {
                    self.unsupported_type(*span, "return type", ret);
                }
                if ret.is_unit() && position == Position::Operand {
                    self.unsupported(*span, "unit-valued call in operand position");
                }
                for arg in args {
                    self.expr(arg, mode_of(&ir::expr_type(arg)), Position::Operand);
                }
                self.calls.push((name.clone(), *span));
            }
            Expr::Cast {
                value, ty, span, ..
            } => {
                if !matches!(ty, Type::U(_)) {
                    self.unsupported_type(*span, "cast target", ty);
                }
                self.scalar(value);
            }
            Expr::Field { span, .. } => self.unsupported(*span, "field access"),
            Expr::Index {
                base,
                index,
                ty,
                span,
            } => {
                let Some(base_mode) = container_mode(&ir::expr_type(base)) else {
                    return self.unsupported(*span, "array or bytes index");
                };
                if !is_scalar(ty) {
                    self.unsupported_type(*span, "index result type", ty);
                }
                self.expr(base, base_mode, Position::Operand);
                self.scalar(index);
            }
            Expr::Len { target, span } => match container_mode(&ir::expr_type(target)) {
                Some(target_mode) => self.expr(target, target_mode, Position::Operand),
                None => self.unsupported(*span, "len"),
            },
            Expr::StructLit { span, .. } => self.unsupported(*span, "struct literal"),
            Expr::ArrayLit {
                elements,
                elem_ty,
                span,
                ..
            } => {
                if self.array_value(mode, elem_ty, *span) {
                    elements.iter().for_each(|e| self.scalar(e));
                }
            }
            Expr::ArrayRepeat {
                element,
                elem_ty,
                span,
                ..
            } => {
                if self.array_value(mode, elem_ty, *span) {
                    self.scalar(element);
                }
            }
            Expr::Slice { span, .. } => self.unsupported(*span, "bytes slice"),
        }
    }
}
