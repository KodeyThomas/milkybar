use super::generic::Argument;
use super::length::names_in_expr;
use super::{Checker, ExprFlow, Scope, const_words};
use crate::ast::{ConstKind, Expr, GenericParam, ParamKind, TypeArg};
use crate::codes;
use crate::constant::{Failure, Fault, NormalForm, Size};
use crate::int::IntType;
use crate::ir::{self, Builtin, ConstValue};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::u256::U256;

const MAX_WIDTH: u64 = 1 << 16;
const SLICE_BOUND: &str = "slice bound";
const BYTE: IntType = IntType::unsigned(Bits::B8);

struct Range<N> {
    lo: N,
    hi: N,
    ty: Type<N>,
}

fn width_parameter() -> GenericParam {
    GenericParam {
        name: "N".to_string(),
        kind: ParamKind::Const(ConstKind::Usize),
        bounds: Vec::new(),
        span: Span::new(0, 0),
    }
}

fn content(value: &ConstValue) -> Option<&[ConstValue]> {
    match value {
        ConstValue::Struct(_, fields) => match &fields[..] {
            [ConstValue::Array(items)] => Some(items),
            _ => None,
        },
        _ => None,
    }
}

fn byte_array<N: Size>(value: &[u8], span: Span) -> ir::Expr<N> {
    let byte = |b: &u8| ir::Expr::Int {
        value: U256::from_u64((*b).into()),
        ty: BYTE.into(),
        span,
    };
    ir::Expr::ArrayLit {
        elements: value.iter().map(byte).collect(),
        elem_ty: BYTE.into(),
        len: (value.len() as u64).into(),
        span,
    }
}

fn const_bytes(value: &[u8]) -> ConstValue {
    let byte = |b: &u8| ConstValue::Int(U256::from_u64((*b).into()), BYTE);
    ConstValue::Array(value.iter().map(byte).collect())
}

impl<N: Size> Checker<'_, N> {
    /// The width of a `Bytes<N>`. A type of a declared primitive is not one.
    pub(super) fn width_of(&self, ty: &Type<N>) -> Option<&N> {
        let Type::Struct(id) = ty else {
            return None;
        };
        let def = &self.structs[*id];
        def.fixed_bytes().filter(|_| def.declared().is_none())
    }

    pub(super) fn is_fixed_bytes(&self, ty: &Type<N>) -> bool {
        self.width_of(ty).is_some()
    }

    pub(super) fn fixed_bytes(&mut self, width: N, span: Span) -> Option<usize> {
        if let Some(n) = width.known().filter(|n| !(1..=MAX_WIDTH).contains(n)) {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("`{}<N>` has 1 to {MAX_WIDTH} bytes, not {n}", crate::BYTES),
                span,
            ));
            return None;
        }
        if let Some((_, id)) = self.fixed_bytes.iter().find(|(known, _)| *known == width) {
            return Some(*id);
        }
        let item = if self.generic_structs.contains_key(crate::BYTES) {
            crate::STD_BYTES
        } else {
            crate::BYTES
        };
        let id = self.structs.len();
        let bytes = Type::Array(Box::new(BYTE.into()), width.clone());
        self.structs.push(ir::StructDef {
            name: format!("{item}<{width}>"),
            distinct: false,
            opaque: false,
            variants: Vec::new(),
            fields: vec![(crate::CONTENT.to_string(), bytes)],
            labels: vec![None],
        });
        self.fixed_bytes.push((width, id));
        Some(id)
    }

    pub(super) fn written_bytes(&mut self, args: &[TypeArg], span: Span) -> Option<Type<N>> {
        let id = self.written_width(args, span);
        self.unsettled |= id.is_none();
        id.map(Type::Struct)
    }

    fn written_width(&mut self, args: &[TypeArg], span: Span) -> Option<usize> {
        let values = self.explicit(crate::BYTES, &[width_parameter()], args, span)?;
        let (Argument::Const(form), at) = values.into_iter().next()? else {
            return None;
        };
        if let Some(n) = form.number() {
            self.check_constant(ConstKind::Usize, &n, at)?;
        }
        self.fixed_bytes(N::from_form(form)?, at)
    }

    /// The `Bytes<N>` that the typed program calls `name`, which no source can write.
    pub(super) fn named_bytes(&mut self, name: &str, span: Span) -> Option<usize> {
        let (item, width) = name.strip_suffix('>')?.split_once('<')?;
        let width = width.parse::<u64>().ok()?;
        if ![crate::BYTES, crate::STD_BYTES].contains(&item) {
            return self.named_ciphertext(item, width);
        }
        self.fixed_bytes(width.into(), span)
    }

    /// The `Bytes<N>` that a literal without a width makes from its bytes.
    pub(super) fn bytes_of_content(
        &mut self,
        fields: &[(String, Expr)],
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        let [(_, content)] = fields else {
            return None;
        };
        match self.known_type(content, scope)? {
            Type::Array(_, width) => self.fixed_bytes(width, span),
            _ => None,
        }
    }

    fn wrapped(&self, id: usize, value: ir::Expr<N>, span: Span) -> ir::Expr<N> {
        ir::Expr::StructLit {
            name: self.structs[id].name.clone(),
            id,
            fields: vec![(0, crate::CONTENT.to_string(), value)],
            span,
        }
    }

    fn literal_bytes(&mut self, value: &[u8], span: Span) -> Option<usize> {
        if value.is_empty() {
            let error = Diagnostic::error(
                codes::CANNOT_INFER,
                "cannot infer the type of an empty byte literal",
                span,
            );
            (self.errors).push(error.with_help("annotate it as `bytes`"));
            return None;
        }
        self.fixed_bytes((value.len() as u64).into(), span)
    }

    pub(super) fn check_bytes(
        &mut self,
        value: &[u8],
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let len = value.len() as u64;
        match expected {
            Some(ty) if self.is_mixed() && *ty != Type::Bytes => {
                if *ty == Type::bytes(len) {
                    return Some(byte_array(value, span));
                }
                if let Type::Struct(id) = ty
                    && self.width_of(ty) == Some(&len.into())
                {
                    return Some(self.wrapped(*id, byte_array(value, span), span));
                }
                let error = Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "type mismatch: expected `{}`, found a byte literal of length {len}",
                        self.type_str(ty)
                    ),
                    span,
                );
                self.errors.push(self.with_declarations(error, &[ty]));
                None
            }
            None if self.is_mixed() => {
                let id = self.literal_bytes(value, span)?;
                Some(self.wrapped(id, byte_array(value, span), span))
            }
            _ => Some(ir::Expr::Bytes {
                value: value.to_vec(),
                span,
            }),
        }
    }

    pub(super) fn eval_const_bytes(
        &mut self,
        value: &[u8],
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ConstValue> {
        let len = value.len() as u64;
        let literal = match expected {
            None if self.is_mixed() => {
                let id = self.literal_bytes(value, span)?;
                ConstValue::Struct(id, vec![const_bytes(value)])
            }
            Some(ty) if self.is_mixed() && *ty == Type::bytes(len) => const_bytes(value),
            Some(ty @ Type::Struct(id))
                if self.is_mixed() && self.width_of(ty) == Some(&len.into()) =>
            {
                ConstValue::Struct(*id, vec![const_bytes(value)])
            }
            _ => ConstValue::Bytes(value.to_vec()),
        };
        self.charge_const_size(const_words(&literal), span)?;
        Some(literal)
    }

    pub(super) fn within_limits<T>(&mut self, result: Result<T, Failure>, span: Span) -> Option<T> {
        result
            .map_err(|failure| (self.errors).push(Fault { failure, span }.diagnostic()))
            .ok()
    }

    fn joined(&mut self, left: NormalForm, right: NormalForm, span: Span) -> Option<usize> {
        let width = self.within_limits(left.add(right), span)?;
        self.fixed_bytes(N::from_form(width)?, span)
    }

    fn operand_width(&mut self, ty: &Type<N>, span: Span) -> Option<NormalForm> {
        if let Some(width) = self.width_of(ty) {
            return Some(width.form());
        }
        let error = Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "`{}` joins two values of types `Bytes<N>`, found `{}`",
                crate::JOIN,
                self.type_str(ty)
            ),
            span,
        );
        self.errors.push(if *ty == Type::Bytes {
            error.with_help("join two buffers with `+`")
        } else {
            error
        });
        None
    }

    pub(super) fn check_join(
        &mut self,
        operands: &[Expr],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<(Vec<ir::Expr<N>>, Type<N>)> {
        let [left, right] = operands else {
            return None;
        };
        let left = self.check_expr(left, None, flow.scope, flow.edges)?;
        let first = self.operand_width(&ir::expr_type(&left), left.span())?;
        let right = self.check_expr(right, None, flow.scope, flow.edges)?;
        let second = self.operand_width(&ir::expr_type(&right), right.span())?;
        let id = self.joined(first, second, span)?;
        Some((vec![left, right], Type::Struct(id)))
    }

    pub(super) fn eval_const_join(&mut self, operands: &[Expr], span: Span) -> Option<ConstValue> {
        let mut items = Vec::new();
        for operand in operands {
            let value = self.eval_const(operand, None)?;
            let Some(more) = content(&value) else {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    format!("`{}` joins two constants of types `Bytes<N>`", crate::JOIN),
                    operand.span(),
                ));
                return None;
            };
            items.extend_from_slice(more);
        }
        self.const_fixed_bytes(items, span)
    }

    fn const_fixed_bytes(&mut self, items: Vec<ConstValue>, span: Span) -> Option<ConstValue> {
        let id = self.fixed_bytes((items.len() as u64).into(), span)?;
        let value = ConstValue::Struct(id, vec![ConstValue::Array(items)]);
        self.charge_const_size(const_words(&value), span)?;
        Some(value)
    }

    fn slice_bound(&mut self, e: &Expr) -> Option<N> {
        let form = self.constant_form(e, SLICE_BOUND)?;
        match form.number() {
            Some(n) => self.size(&n, SLICE_BOUND, e.span()).map(N::from),
            None => N::from_form(form),
        }
    }

    fn slice_range(&mut self, width: &N, lo: &Expr, hi: &Expr, span: Span) -> Option<Range<N>> {
        let (lo, hi) = (self.slice_bound(lo)?, self.slice_bound(hi)?);
        let taken = self.within_limits(hi.form().add(lo.form().negate()), span)?;
        let left = self.within_limits(width.form().add(hi.form().negate()), span)?;
        let is_empty = (taken.number()).is_some_and(|n| n.is_negative() || n.is_zero());
        if is_empty || left.number().is_some_and(|n| n.is_negative()) {
            let error = Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("the slice `[{lo}..{hi}]` is not within `Bytes<{width}>`"),
                span,
            );
            self.errors.push(error.with_help(format!(
                "a slice `[lo..hi]` of it needs lo < hi and hi <= {width}"
            )));
            return None;
        }
        let id = self.fixed_bytes(N::from_form(taken)?, span)?;
        Some(Range {
            lo,
            hi,
            ty: Type::Struct(id),
        })
    }

    pub(super) fn check_fixed_slice(
        &mut self,
        target: ir::Expr<N>,
        bounds: [&Expr; 2],
        scope: &Scope<N>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        for bound in bounds {
            self.constant_lengths(names_in_expr(bound), scope)?;
        }
        let width = self.width_of(&ir::expr_type(&target))?.clone();
        let [lo, hi] = bounds;
        let range = self.slice_range(&width, lo, hi, span)?;
        let bound = |n: &N, at: &Expr| ir::Expr::Int {
            value: U256::from_u64(n.known().unwrap_or_default()),
            ty: Type::U(Bits::B64),
            span: at.span(),
        };
        let args = vec![target, bound(&range.lo, lo), bound(&range.hi, hi)];
        Some(ir::Expr::Builtin {
            builtin: Builtin::Slice,
            args,
            ty: range.ty,
            span,
        })
    }

    pub(super) fn eval_const_slice(
        &mut self,
        target: &ConstValue,
        lo: &Expr,
        hi: &Expr,
        span: Span,
    ) -> Option<Option<ConstValue>> {
        let items = content(target)?;
        let range = self.slice_range(&(items.len() as u64).into(), lo, hi, span);
        Some(range.and_then(|range| {
            let (lo, hi) = (range.lo.known()? as usize, range.hi.known()? as usize);
            self.const_fixed_bytes(items[lo..hi].to_vec(), span)
        }))
    }

    fn known_width(&mut self, e: &Expr, scope: &Scope<N>) -> Option<N> {
        match e {
            Expr::Bytes { value, .. } if self.is_mixed() => Some((value.len() as u64).into()),
            _ => {
                let ty = self.known_type(e, scope)?;
                self.width_of(&ty).cloned()
            }
        }
    }

    pub(super) fn join_type(&mut self, operands: &[Expr], scope: &Scope<N>) -> Option<Type<N>> {
        let [left, right] = operands else {
            return None;
        };
        let left = self.known_width(left, scope)?.form();
        let right = self.known_width(right, scope)?.form();
        let at = operands[0].span().merge(operands[1].span());
        self.joined(left, right, at).map(Type::Struct)
    }

    /// The type of a slice, or none if its target is no `Bytes<N>`.
    pub(super) fn slice_type(
        &mut self,
        target: &Expr,
        bounds: [&Expr; 2],
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Option<Type<N>>> {
        let width = self.known_width(target, scope)?;
        let [lo, hi] = bounds;
        Some(self.quietly(|this| (this.slice_range(&width, lo, hi, span)).map(|range| range.ty)))
    }
}
