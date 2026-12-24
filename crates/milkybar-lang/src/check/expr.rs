use std::collections::HashSet;
use std::sync::Arc;

use super::{
    Checker, ExprFlow, Resolved, SHIFT_AMOUNT, Scope, follows_other_operand, is_field_op,
    joins_literal, length, negated_literal, no_arguments,
};
use crate::ast::{self, BinOp, UnOp};
use crate::codes;
use crate::constant::Size;
use crate::draws;
use crate::ir::{self, Builtin, FieldFn, IntFn};
use crate::pretty::binop_str;
use crate::preview::linked_primitive;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};

/// A built-in with its checked arguments and its type.
type Applied<N> = (Builtin, Vec<ir::Expr<N>>, Type<N>);

fn binary<N>(
    op: BinOp,
    (l, r): (ir::Expr<N>, ir::Expr<N>),
    ty: Type<N>,
    span: Span,
) -> ir::Expr<N> {
    ir::Expr::Binary {
        op,
        lhs: Box::new(l),
        rhs: Box::new(r),
        ty,
        bound: ir::Bound::UNKNOWN,
        span,
    }
}

impl<N: Size> Checker<'_, N> {
    /// Each level of an expression needs the stack of this function and of one that it calls. A
    /// debug build reserves room for every value that a function names, so this one names few.
    pub(super) fn check_expr(
        &mut self,
        e: &ast::Expr,
        expected: Option<Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let wanted = expected.as_ref();
        let flow = ExprFlow { scope, edges };
        let node = match e {
            ast::Expr::Int { value, ty, span } => {
                if ty.is_none() && wanted.is_some_and(|ty| self.is_counter(ty)) {
                    self.counter_literal(value, *span)
                } else {
                    self.check_int(value, *ty, wanted, *span)
                }
            }
            ast::Expr::Bool { value, span } => Some(ir::Expr::Bool {
                value: *value,
                span: *span,
            }),
            ast::Expr::Unit { span } => Some(ir::Expr::Unit { span: *span }),
            ast::Expr::Bytes { value, span } => self.check_bytes(value, wanted, *span),
            ast::Expr::Local { name, span } => self.check_local(name, wanted, scope, *span),
            ast::Expr::Unary { op, operand, span } => {
                return self.check_unary(e, (*op, operand), expected, *span, flow);
            }
            ast::Expr::Declassify {
                value,
                reason,
                span,
            } => return self.check_declassify(value, reason, expected, *span, flow),
            ast::Expr::Binary { op, lhs, rhs, span } => {
                self.check_binary(*op, (lhs, rhs), *span, wanted, flow)
            }
            ast::Expr::Call {
                name,
                type_args,
                args,
                span,
            } => self.check_call((name, type_args, args), wanted, *span, flow),
            ast::Expr::Field { base, field, span } => self.check_field(base, field, *span, flow),
            ast::Expr::Index { base, index, span } => self.check_index(base, index, *span, flow),
            ast::Expr::Len { target, span } => self.check_len(target, *span, flow),
            ast::Expr::Cast { value, ty, span } => self.check_cast(value, ty, *span, flow),
            ast::Expr::StructLit { name, fields, span } => {
                self.check_struct(name, fields, wanted, *span, flow)
            }
            ast::Expr::ArrayLit { elements, span } => {
                self.check_array(elements, wanted, *span, flow)
            }
            ast::Expr::ArrayRepeat {
                element,
                count,
                span,
            } => self.check_repeat(element, count, wanted, *span, flow),
            ast::Expr::Variant { .. } => self.check_variant(e, wanted, scope, flow.edges),
            ast::Expr::Match {
                subject,
                arms,
                span,
            } => self.check_match(subject, arms, wanted, scope, flow.edges, *span),
            ast::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => self.check_slice(target, [lo, hi], *span, flow),
        };
        self.matching(node?, expected, e.span())
    }

    /// `node`, with an error if it has another type than `expected`.
    fn matching(
        &mut self,
        node: ir::Expr<N>,
        expected: Option<Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        if let Some(exp) = expected {
            let actual = ir::expr_type(&node);
            if actual != exp {
                self.type_mismatch(&exp, &actual, span);
            }
        }
        Some(node)
    }

    fn check_local(
        &mut self,
        name: &str,
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        if let Some(info) = scope.lookup(name) {
            Some(ir::Expr::Local {
                name: name.to_string(),
                ty: info.ty.clone(),
                span,
            })
        } else if self.binding(name).is_some() {
            self.parameter(name, expected, span)
        } else if self.is_member(name) {
            let value = self.member_constant(name, span);
            let value = self.or_unresolved(name, span, value)?;
            self.exact_operand(name, value, expected, span)
        } else if self.const_ids.contains_key(name) {
            let ty = self
                .consts
                .iter()
                .find(|c| c.name == name)
                .map_or(Type::Unit, |c| c.ty.clone());
            Some(ir::Expr::Const {
                name: name.to_string(),
                ty,
                span,
            })
        } else {
            if !scope.failed.contains(name) {
                self.errors.push(scope.unbound(name, span));
            }
            None
        }
    }

    fn check_unary(
        &mut self,
        e: &ast::Expr,
        (op, operand): (UnOp, &ast::Expr),
        expected: Option<Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        if let Some((value, ty)) = negated_literal(e, expected.as_ref()) {
            let literal = self.int_literal(&ty, &value, span)?;
            return self.matching(literal, expected, span);
        }
        if op == UnOp::Neg && self.point_group(operand, flow.scope).is_some() {
            let negated = self.negated_point(operand, span, flow)?;
            return self.matching(negated, expected, span);
        }
        let operand = self.check_expr(operand, expected.clone(), flow.scope, flow.edges)?;
        if op == UnOp::Neg && self.negates_declared(&operand, span) {
            return self.declared_negation(operand, span, flow.edges);
        }
        let ty = self.unary_type(op, &ir::expr_type(&operand), span)?;
        let node = ir::Expr::Unary {
            op,
            operand: Box::new(operand),
            ty,
            span,
        };
        self.matching(node, expected, span)
    }

    fn unary_type(&mut self, op: UnOp, oty: &Type<N>, span: Span) -> Option<Type<N>> {
        Some(match (op, oty) {
            (UnOp::Not, Type::Bool) => Type::Bool,
            (UnOp::Not, _) => {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    "`!` requires a `bool` operand",
                    span,
                ));
                Type::Bool
            }
            (UnOp::BitNot, ty) if ty.is_unsigned() => oty.clone(),
            (UnOp::Neg, ty) if ty.is_signed() || ty.is_field() => oty.clone(),
            (UnOp::BitNot, ty) if ty.is_signed() => {
                self.signed_operator("~", oty, span);
                return None;
            }
            (UnOp::BitNot, Type::Field(_)) => {
                self.field_operator("`~`", span);
                return None;
            }
            (UnOp::Neg, _) => {
                self.errors.push(
                    Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        "unary `-` requires a signed integer or a field operand",
                        span,
                    )
                    .with_help("for a negative literal write a suffix such as `-1i64`; for wrapping integer negation write `0 -% x`"),
                );
                return None;
            }
            (UnOp::BitNot, _) => {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    "`~` requires an integer operand",
                    span,
                ));
                Type::U(Bits::B64)
            }
        })
    }

    fn check_declassify(
        &mut self,
        value: &ast::Expr,
        reason: &str,
        expected: Option<Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let value = self.check_expr(value, expected, flow.scope, flow.edges)?;
        Some(ir::Expr::Declassify {
            value: Box::new(value),
            reason: reason.to_string(),
            span,
        })
    }

    fn check_call(
        &mut self,
        (name, type_args, args): (&str, &[ast::TypeArg], &[ast::Expr]),
        expected: Option<&Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        if self.is_member(name) {
            let call = self.member_call((name, type_args, args), span, expected, flow);
            return self.or_unresolved(name, span, call);
        }
        if self.is_type_param(name) {
            self.refuse_type_param(name, "a function", span);
            return None;
        }
        if !type_args.is_empty() && !self.generic_fns.contains_key(name) {
            let error = no_arguments(&format!("`{name}`"), type_args, span);
            self.errors.push(error);
            return None;
        }
        if name == draws::RANDOM {
            return self.check_random(name, args, span);
        }
        if name == crate::TARGET_ISA {
            return self.check_target(name, args, span);
        }
        if let Some(b) = self.builtin(name) {
            return self.check_builtin(b, args, span, expected.cloned(), flow);
        }
        self.check_named((name, type_args, args), expected, span, flow)
    }

    fn check_random(&mut self, name: &str, args: &[ast::Expr], span: Span) -> Option<ir::Expr<N>> {
        let [ast::Expr::Cast { ty, span: at, .. }] = args else {
            return None;
        };
        let (ret, _) = self.resolve_declared(ty, *at)?;
        self.check_drawn(&ret, *at);
        Some(ir::Expr::Call {
            name: name.into(),
            args: Vec::new(),
            ret,
            span,
        })
    }

    fn check_target(&mut self, name: &str, args: &[ast::Expr], span: Span) -> Option<ir::Expr<N>> {
        if !args.is_empty() {
            self.errors.push(Diagnostic::error(
                codes::ARITY,
                format!("`{name}` takes no arguments"),
                span,
            ));
            return None;
        }
        Some(ir::Expr::Call {
            name: name.into(),
            args: Vec::new(),
            ret: Type::U(Bits::B16),
            span,
        })
    }

    fn check_named(
        &mut self,
        (name, type_args, args): (&str, &[ast::TypeArg], &[ast::Expr]),
        expected: Option<&Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let generic = self.generic_fns.get(name).copied();
        let (name, signature) = if let Some(f) = generic {
            self.call_generic(f, type_args, args, expected, flow.scope, span)?
        } else {
            let Some(signature) = self.named_function(name, span) else {
                self.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("unknown function `{name}`"),
                    span,
                ));
                return None;
            };
            self.check_arity(name, signature.params.len(), args.len(), span)?;
            (name.into(), signature)
        };
        self.finish_call((name, generic), signature, args, span, flow)
    }

    fn check_field(
        &mut self,
        base: &ast::Expr,
        field: &str,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let base = self.check_expr(base, None, flow.scope, flow.edges)?;
        let bty = ir::expr_type(&base);
        self.refuse_coordinates(&bty, span)?;
        let Type::Struct(id) = &bty else {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("cannot access field on `{}`", self.type_str(&bty)),
                span,
            ));
            return None;
        };
        self.refuse_opaque(&bty, "use its fields", span)?;
        self.uses_field(*id, field, span);
        let sdef = &self.structs[*id];
        let Some(idx) = sdef.field(field) else {
            self.errors.push(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("no field `{field}` on struct `{}`", sdef.name),
                span,
            ));
            return None;
        };
        Some(ir::Expr::Field {
            base: Box::new(base),
            field: idx,
            field_name: field.to_string(),
            ty: sdef.fields[idx].1.clone(),
            span,
        })
    }

    fn check_index(
        &mut self,
        base: &ast::Expr,
        index: &ast::Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let base = self.check_expr(base, None, flow.scope, flow.edges)?;
        let bty = ir::expr_type(&base);
        let index = self.check_expr(index, None, flow.scope, flow.edges)?;
        if !ir::expr_type(&index).is_unsigned() {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "index must be an unsigned integer",
                index.span(),
            ));
            return None;
        }
        self.check_const_index(&index, &bty);
        let Some(ty) = self.element(&bty) else {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("cannot index into `{}`", self.type_str(&bty)),
                span,
            ));
            return None;
        };
        Some(ir::Expr::Index {
            base: Box::new(base),
            index: Box::new(index),
            ty,
            span,
        })
    }

    fn check_len(
        &mut self,
        target: &ast::Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let target = self.check_expr(target, None, flow.scope, flow.edges)?;
        let tty = ir::expr_type(&target);
        if !matches!(tty, Type::Bytes | Type::Array(_, _)) {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!(
                    "`len` requires bytes or an array, found `{}`",
                    self.type_str(&tty)
                ),
                span,
            ));
        }
        Some(ir::Expr::Len {
            target: Box::new(target),
            span,
        })
    }

    fn check_cast(
        &mut self,
        value: &ast::Expr,
        ty: &ast::Type,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let value = self.check_expr(value, None, flow.scope, flow.edges)?;
        let ty = self.cast_type(&ir::expr_type(&value), ty, flow.scope, span)?;
        Some(ir::Expr::Cast {
            value: Box::new(value),
            ty,
            bound: ir::Bound::UNKNOWN,
            span,
        })
    }

    fn cast_type(
        &mut self,
        vty: &Type<N>,
        ty: &ast::Type,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Type<N>> {
        if vty.is_field()
            || matches!(ty, ast::Type::Named(n)
                if self.field_ids.contains_key(n.as_str()) && !self.is_type_param(n))
        {
            self.field_operator("`as`", span);
            return None;
        }
        if !vty.is_int() && *vty != Type::Bool {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "`as` can only cast an integer or a `bool`",
                span,
            ));
            return None;
        }
        self.constant_lengths(length::names_in_type(ty), scope)?;
        let t = self.resolve_type(ty, span)?;
        if !t.is_int() {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "cast target must be an integer type",
                span,
            ));
            return None;
        }
        Some(t)
    }

    fn check_struct(
        &mut self,
        name: &str,
        fields: &[(String, ast::Expr)],
        expected: Option<&Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let id = self.named_literal(name, fields, expected, flow.scope, span)?;
        let sdef = self.structs[id].clone();
        self.check_field_names(&sdef, name, fields, span)?;
        self.uses_labels(id, fields, span);
        let mut lowered = Vec::with_capacity(fields.len());
        for (fname, fexpr) in fields {
            let idx = sdef.field(fname)?;
            let fty = sdef.fields[idx].1.clone();
            let v = self.check_expr(fexpr, Some(fty), flow.scope, flow.edges)?;
            lowered.push((idx, fname.clone(), v));
        }
        Some(ir::Expr::StructLit {
            name: sdef.name,
            id,
            fields: lowered,
            span,
        })
    }

    /// The structure that a literal of `name` may construct.
    fn named_literal(
        &mut self,
        name: &str,
        fields: &[(String, ast::Expr)],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        if self.is_type_param(name) {
            self.refuse_type_param(name, "a structure", span);
            return None;
        }
        let id = if let Some(&decl) = self.generic_structs.get(name) {
            let operands = fields.iter().map(|(_, e)| e);
            self.or_operand_error(operands, scope, |this| {
                this.struct_literal(decl, fields, expected, scope, span)
            })?
        } else if name == crate::STD_BYTES {
            self.bytes_of_content(fields, scope, span)?
        } else if let Some(id) = self.named_struct(name, span) {
            id
        } else {
            self.errors.push(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("unknown struct `{name}`"),
                span,
            ));
            return None;
        };
        self.refuse_coordinates(&Type::Struct(id), span)?;
        self.refuse_opaque(&Type::Struct(id), "construct it from its fields", span)?;
        Some(id)
    }

    fn check_field_names(
        &mut self,
        sdef: &ir::StructDef<N>,
        name: &str,
        fields: &[(String, ast::Expr)],
        span: Span,
    ) -> Option<()> {
        let mut seen = HashSet::new();
        for (fname, _) in fields {
            let Some(idx) = sdef.field(fname) else {
                self.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("no field `{fname}` on struct `{name}`"),
                    span,
                ));
                return None;
            };
            if !seen.insert(idx) {
                self.errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("field `{fname}` specified more than once"),
                    span,
                ));
                return None;
            }
        }
        let missing: Vec<&str> = sdef
            .fields
            .iter()
            .enumerate()
            .filter(|(i, _)| !seen.contains(i))
            .map(|(_, (n, _))| n.as_str())
            .collect();
        if !missing.is_empty() {
            self.errors.push(Diagnostic::error(
                codes::MISSING_FIELDS,
                format!(
                    "struct literal `{name}` is missing field(s): {}",
                    missing.join(", ")
                ),
                span,
            ));
            return None;
        }
        Some(())
    }

    fn check_array(
        &mut self,
        elements: &[ast::Expr],
        expected: Option<&Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        if let Some(Type::Array(elem, n)) = expected {
            if n.known() != Some(elements.len() as u64) {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "array literal has {} element(s), expected {}",
                        elements.len(),
                        n
                    ),
                    span,
                ));
            }
            return self.check_elements(elements, elem, n, span, flow);
        }
        let Some((first, rest)) = elements.split_first() else {
            self.errors.push(Diagnostic::error(
                codes::CANNOT_INFER,
                "cannot infer the element type of an empty array literal (add a type annotation)",
                span,
            ));
            return None;
        };
        let first = self.check_expr(first, None, flow.scope, flow.edges)?;
        let et = ir::expr_type(&first);
        let mut checked = vec![first];
        for el in rest {
            checked.push(self.check_expr(el, Some(et.clone()), flow.scope, flow.edges)?);
        }
        let len = (elements.len() as u64).into();
        Some(ir::Expr::ArrayLit {
            elements: checked,
            elem_ty: et,
            len,
            span,
        })
    }

    fn check_elements(
        &mut self,
        elements: &[ast::Expr],
        elem: &Type<N>,
        len: &N,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let mut checked = Vec::with_capacity(elements.len());
        for el in elements {
            checked.push(self.check_expr(el, Some(elem.clone()), flow.scope, flow.edges)?);
        }
        Some(ir::Expr::ArrayLit {
            elements: checked,
            elem_ty: elem.clone(),
            len: len.clone(),
            span,
        })
    }

    fn check_repeat(
        &mut self,
        element: &ast::Expr,
        count: &ast::Length,
        expected: Option<&Type<N>>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        self.constant_lengths(length::names_in(count), flow.scope)?;
        let count = self.length(count)?;
        let expected = if let Some(Type::Array(elem, n)) = expected {
            if *n != count {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    format!("array repeat has count {count}, expected {n}"),
                    span,
                ));
            }
            Some((**elem).clone())
        } else {
            None
        };
        let element = self.check_expr(element, expected.clone(), flow.scope, flow.edges)?;
        let elem_ty = expected.unwrap_or_else(|| ir::expr_type(&element));
        Some(ir::Expr::ArrayRepeat {
            element: Box::new(element),
            count,
            elem_ty,
            span,
        })
    }

    fn check_slice(
        &mut self,
        target: &ast::Expr,
        [lo, hi]: [&ast::Expr; 2],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let target = self.check_expr(target, None, flow.scope, flow.edges)?;
        let tty = ir::expr_type(&target);
        if self.is_fixed_bytes(&tty) {
            return self.check_fixed_slice(target, [lo, hi], flow.scope, span);
        }
        if tty != Type::Bytes {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("slicing requires `bytes`, found `{}`", self.type_str(&tty)),
                span,
            ));
        }
        let lo = self.check_expr(lo, None, flow.scope, flow.edges)?;
        let hi = self.check_expr(hi, None, flow.scope, flow.edges)?;
        for b in [&lo, &hi] {
            if !ir::expr_type(b).is_unsigned() {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    "slice bounds must be unsigned integers",
                    b.span(),
                ));
            }
        }
        Some(ir::Expr::Slice {
            target: Box::new(target),
            lo: Box::new(lo),
            hi: Box::new(hi),
            span,
        })
    }

    fn check_binary(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let group =
            (self.point_group(lhs, flow.scope)).or_else(|| self.point_group(rhs, flow.scope));
        if let Some(group) = group {
            return self.point_operator(group, op, lhs, rhs, span, flow);
        }
        if self.denotes_counter(lhs, flow.scope) || self.denotes_counter(rhs, flow.scope) {
            return self.counter_operator(op, (lhs, rhs), span, flow);
        }
        let ExprFlow { scope, edges } = flow;
        let declared = ExprFlow {
            scope,
            edges: &mut *edges,
        };
        if let Some(call) = self.declared_operator(op, (lhs, rhs), span, expected, declared) {
            return call;
        }
        let flow = ExprFlow { scope, edges };
        match op {
            BinOp::Add
            | BinOp::Sub
            | BinOp::Mul
            | BinOp::WrapAdd
            | BinOp::WrapSub
            | BinOp::WrapMul
            | BinOp::Div
            | BinOp::Rem
            | BinOp::BitAnd
            | BinOp::BitOr
            | BinOp::BitXor => self.check_arithmetic(op, (lhs, rhs), span, expected, flow),
            BinOp::Shl | BinOp::Shr => self.check_shift(op, (lhs, rhs), span, expected, flow),
            BinOp::And | BinOp::Or => {
                self.check_typed_operands(op, (lhs, rhs), Type::Bool, span, flow)
            }
            BinOp::Eq | BinOp::Ne => self.check_equality(op, (lhs, rhs), span, flow),
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                self.check_comparison(op, (lhs, rhs), span, flow)
            }
        }
    }

    /// An operator whose operands and result all have the type `ty`.
    fn check_typed_operands(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        ty: Type<N>,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let l = self.check_expr(lhs, Some(ty.clone()), flow.scope, flow.edges)?;
        let r = self.check_expr(rhs, Some(ty.clone()), flow.scope, flow.edges)?;
        Some(binary(op, (l, r), ty, span))
    }

    fn check_arithmetic(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        if op == BinOp::Add && (expected == Some(&Type::Bytes) || joins_literal(lhs, rhs)) {
            return self.check_typed_operands(op, (lhs, rhs), Type::Bytes, span, flow);
        }
        let ExprFlow { scope, edges } = flow;
        if self.is_unsuffixed(lhs, scope) && !self.is_unsuffixed(rhs, scope) {
            return self.check_from_right(op, (lhs, rhs), span, ExprFlow { scope, edges });
        }
        let wanted = self.unsuffixed_type(lhs, expected, scope);
        let l = self.check_expr(lhs, wanted, scope, edges)?;
        let lt = ir::expr_type(&l);
        let is_joined = op == BinOp::Add && lt == Type::Bytes;
        let wanted = if is_joined {
            Some(Type::Bytes)
        } else {
            self.check_operand(op, &lt, span)?;
            self.unsuffixed_type(rhs, Some(&lt), scope)
        };
        let r = self.check_expr(rhs, wanted, scope, edges)?;
        if !is_joined {
            self.check_operands(op, &lt, &ir::expr_type(&r), span)?;
        }
        Some(binary(op, (l, r), lt, span))
    }

    /// Arithmetic on a literal without a suffix, whose type is that of the right operand.
    fn check_from_right(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let r = self.check_expr(rhs, None, flow.scope, flow.edges)?;
        let rt = ir::expr_type(&r);
        if op != BinOp::Add || rt != Type::Bytes {
            self.check_operand(op, &rt, span)?;
        }
        let l = self.check_expr(lhs, Some(rt.clone()), flow.scope, flow.edges)?;
        Some(binary(op, (l, r), rt, span))
    }

    /// Refuses operands of two types, and an operator that fields do not have.
    fn check_operands(&mut self, op: BinOp, lt: &Type<N>, rt: &Type<N>, span: Span) -> Option<()> {
        if rt.is_field() && !is_field_op(op) {
            self.field_operator(&format!("`{}`", binop_str(op)), span);
            return None;
        }
        if rt != lt && (lt.is_field() || rt.is_field()) {
            self.field_mismatch(lt, rt, span);
            return None;
        }
        if rt != lt {
            let error = Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!(
                    "type mismatch: `{}` operands are `{}` and `{}`",
                    binop_str(op),
                    self.type_str(lt),
                    self.type_str(rt)
                ),
                span,
            )
            .with_help("convert one operand with `as`");
            self.errors.push(self.with_declarations(error, &[lt, rt]));
            return None;
        }
        Some(())
    }

    fn check_shift(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let wanted = self.unsuffixed_type(lhs, expected, flow.scope);
        let l = self.check_expr(lhs, wanted, flow.scope, flow.edges)?;
        let lt = ir::expr_type(&l);
        self.check_shifted(op, &lt, span)?;
        let r = self.check_expr(rhs, None, flow.scope, flow.edges)?;
        if !ir::expr_type(&r).is_unsigned() {
            self.errors
                .push(Diagnostic::error(codes::TYPE_MISMATCH, SHIFT_AMOUNT, span));
            return None;
        }
        self.check_const_shift(&r, &lt);
        Some(binary(op, (l, r), lt, span))
    }

    fn check_shifted(&mut self, op: BinOp, lt: &Type<N>, span: Span) -> Option<()> {
        if lt.is_field() {
            self.field_operator(&format!("`{}`", binop_str(op)), span);
            return None;
        }
        if lt.is_signed() {
            self.signed_operator(binop_str(op), lt, span);
            return None;
        }
        if !lt.is_int() {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "shift left operand must be an integer",
                span,
            ));
            return None;
        }
        Some(())
    }

    fn check_equality(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let ExprFlow { scope, edges } = flow;
        let is_right_first = self.is_nat(lhs, scope)
            || follows_other_operand(lhs, rhs)
            || !self.has_own_type(lhs, scope) && self.has_own_type(rhs, scope);
        let (first, second) = if is_right_first {
            (rhs, lhs)
        } else {
            (lhs, rhs)
        };
        let first = self.check_expr(first, None, scope, edges)?;
        let ty = ir::expr_type(&first);
        self.require_equality(&ty, span)?;
        let second = self.check_expr(second, Some(ty.clone()), scope, edges)?;
        let operands = if is_right_first {
            (second, first)
        } else {
            (first, second)
        };
        self.equality_operator(op, &ty, operands, span, edges)
    }

    fn check_comparison(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&ast::Expr, &ast::Expr),
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let ExprFlow { scope, edges } = flow;
        let is_right_first = self.is_unsuffixed(lhs, scope);
        let (first, second) = if is_right_first {
            (rhs, lhs)
        } else {
            (lhs, rhs)
        };
        let first = self.check_expr(first, None, scope, edges)?;
        let ty = ir::expr_type(&first);
        if ty.is_field() {
            self.field_operator(&format!("`{}`", binop_str(op)), span);
            return None;
        }
        if !ty.is_int() {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                "comparison requires integer operands",
                span,
            ));
            return None;
        }
        let second = self.check_expr(second, Some(ty), scope, edges)?;
        let operands = if is_right_first {
            (second, first)
        } else {
            (first, second)
        };
        Some(binary(op, operands, Type::Bool, span))
    }

    fn check_pair(
        &mut self,
        a: &ast::Expr,
        b: &ast::Expr,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<(ir::Expr<N>, ir::Expr<N>)> {
        let ExprFlow { scope, edges } = flow;
        if self.is_unsuffixed(a, scope) && !self.is_unsuffixed(b, scope) {
            let y = self.check_expr(b, None, scope, edges)?;
            let x = self.check_expr(a, Some(ir::expr_type(&y)), scope, edges)?;
            return Some((x, y));
        }
        let wanted = self.unsuffixed_type(a, expected, scope);
        let x = self.check_expr(a, wanted, scope, edges)?;
        let y = self.check_expr(b, Some(ir::expr_type(&x)), scope, edges)?;
        Some((x, y))
    }

    fn unsigned_argument(
        &mut self,
        a: &ast::Expr,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let u256 = Type::U(Bits::B256);
        let expected = self.unsuffixed_type(a, Some(&u256), scope);
        let argument = self.check_expr(a, expected, scope, edges)?;
        let ty = ir::expr_type(&argument);
        if !ty.is_unsigned() {
            self.type_mismatch(&u256, &ty, a.span());
            return None;
        }
        Some(argument)
    }

    pub(super) fn check_builtin(
        &mut self,
        b: Resolved,
        args: &[ast::Expr],
        span: Span,
        expected: Option<Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let applied = match b {
            Resolved::Select => self.check_select(args, span, expected.as_ref(), flow),
            Resolved::Reinterpret => self.check_reinterpret(args, span, expected, flow),
            Resolved::Join => {
                (self.check_join(args, span, flow)).map(|(joined, ty)| (Builtin::Join, joined, ty))
            }
            Resolved::BeBytes => return self.check_be_bytes(args, span, flow),
            Resolved::Hash(curve) => {
                let hashed = self.check_hash(args, flow)?;
                Some((Builtin::Hash, hashed, self.digest_type(curve, span)?))
            }
            Resolved::Primitive(name) => {
                let call = linked_primitive(&name)?;
                self.check_primitive(&call, args, (span, expected), flow)
            }
            Resolved::Int(f) => self.check_int_fn(f, args, span, expected, flow),
            Resolved::Free(f) => self.check_field_fn(f, args, span, flow),
            Resolved::Associated(id, Err(member)) => {
                self.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("no built-in `{member}` on field `{}`", self.fields[id].name),
                    span,
                ));
                return None;
            }
            Resolved::Associated(id, Ok(f)) => self.check_associated((id, f), args, span, flow),
        };
        let (builtin, args, ty) = applied?;
        Some(ir::Expr::Builtin {
            builtin,
            args,
            ty,
            span,
        })
    }

    fn check_select(
        &mut self,
        args: &[ast::Expr],
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<Applied<N>> {
        self.check_arity("select", 3, args.len(), span)?;
        let c = self.check_expr(&args[0], Some(Type::Bool), flow.scope, flow.edges)?;
        let (x, y) = self.check_pair(&args[1], &args[2], expected, flow)?;
        let ty = ir::expr_type(&x);
        if !ty.is_unsigned() && !matches!(ty, Type::Bool | Type::Field(_)) {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!(
                    "`select` chooses between unsigned integers, `bool` values or field values, found `{}`",
                    self.type_str(&ty)
                ),
                span,
            ));
            return None;
        }
        Some((Builtin::Select, vec![c, x, y], ty))
    }

    fn check_reinterpret(
        &mut self,
        args: &[ast::Expr],
        span: Span,
        expected: Option<Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<Applied<N>> {
        self.check_arity(crate::REINTERPRET, 1, args.len(), span)?;
        let x = self.check_expr(&args[0], None, flow.scope, flow.edges)?;
        let from = ir::expr_type(&x);
        let Some(ty) = self.reinterpreted(&from, expected) else {
            let found = self.type_str(&from);
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("`{}` takes an integer, found `{found}`", crate::REINTERPRET),
                x.span(),
            ));
            return None;
        };
        Some((Builtin::Reinterpret, vec![x], ty))
    }

    fn check_int_fn(
        &mut self,
        f: IntFn,
        args: &[ast::Expr],
        span: Span,
        expected: Option<Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<Applied<N>> {
        self.check_arity(f.name(), 2, args.len(), span)?;
        let expected = expected.filter(|_| f.saturating);
        let (x, y) = self.check_pair(&args[0], &args[1], expected.as_ref(), flow)?;
        let ty = ir::expr_type(&x);
        if !ty.is_unsigned() {
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!(
                    "`{}` takes unsigned integers, found `{}`",
                    f.name(),
                    self.type_str(&ty)
                ),
                span,
            ));
            return None;
        }
        if ir::expr_type(&y) != ty {
            return None;
        }
        let ty = if f.saturating {
            ty
        } else {
            self.checked_type(ty)
        };
        Some((Builtin::Int(f), vec![x, y], ty))
    }

    fn check_field_fn(
        &mut self,
        f: FieldFn,
        args: &[ast::Expr],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<Applied<N>> {
        let ExprFlow { scope, edges } = flow;
        let wanted = if f == FieldFn::Pow { 2 } else { 1 };
        self.check_arity(f.name(), wanted, args.len(), span)?;
        let scalar = self.module_scalar(span);
        let wanted = self.unsuffixed_type(&args[0], scalar.as_ref(), scope);
        let x = self.check_expr(&args[0], wanted, scope, edges)?;
        if f == FieldFn::Inv {
            self.refuse_zero_inverse(&x)?;
        }
        let Type::Field(id) = ir::expr_type(&x) else {
            let found = self.type_str(&ir::expr_type(&x));
            self.errors.push(Diagnostic::error(
                codes::TYPE_MISMATCH,
                format!("`{}` takes a field value, found `{found}`", f.name()),
                x.span(),
            ));
            return None;
        };
        self.word_field(id, f, span)?;
        let mut checked = vec![x];
        if f == FieldFn::Pow {
            checked.push(self.unsigned_argument(&args[1], scope, edges)?);
        }
        let ty = self.field_result(id, f, span)?;
        Some((Builtin::Field(id, f), checked, ty))
    }

    fn check_associated(
        &mut self,
        (id, f): (usize, FieldFn),
        args: &[ast::Expr],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<Applied<N>> {
        let params = f.params(id, &self.fields[id]);
        let name = format!("{}::{}", self.fields[id].name, f.name());
        self.check_arity(&name, params.len(), args.len(), span)?;
        self.word_field(id, f, span)?;
        let mut checked = Vec::with_capacity(args.len());
        for (a, p) in args.iter().zip(params) {
            checked.push(if f.takes_any_width() {
                self.unsigned_argument(a, flow.scope, flow.edges)?
            } else {
                self.check_expr(a, Some(p), flow.scope, flow.edges)?
            });
        }
        let ty = self.field_result(id, f, span)?;
        Some((Builtin::Field(id, f), checked, ty))
    }
}
