use super::{Checker, SHIFT_AMOUNT, const_integer, const_operand_type, is_field_op, known_width};
use crate::ast::BinOp;
use crate::constant::Size;
use crate::int::IntType;
use crate::integer::Integer;
use crate::ir::{ConstValue, Modulus};
use crate::pretty::binop_str;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::u256::U256;
use crate::wide::{Wide, WideInt, compared};
use crate::{codes, field};

fn wide_value(value: Integer, int: WideInt) -> ConstValue {
    let words = int.words();
    ConstValue::Wide(Wide { value, words }, int)
}

/// The least and the greatest value of an integer type, as text.
pub(super) fn range<N: Size>(ty: &Type<N>) -> String {
    match (ty, ty.int()) {
        (_, Some(int)) => format!("{} to {}", int.value(int.min()), int.value(int.max())),
        (Type::Wide(int), _) if int.signed => {
            let bits = int.bits.known().map_or(0, |bits| bits - 1);
            format!("-2^{bits} to 2^{bits} - 1")
        }
        (Type::Wide(int), _) => format!("0 to 2^{} - 1", int.bits),
        _ => String::new(),
    }
}

impl<N: Size> Checker<'_, N> {
    fn not_constant(&mut self, message: impl Into<String>, span: Span) {
        self.errors
            .push(Diagnostic::error(codes::NOT_CONSTANT, message, span));
    }

    pub(super) fn const_overflow(
        &mut self,
        op: BinOp,
        (a, b): (&Integer, &Integer),
        ty: &Type<N>,
        span: Span,
    ) {
        let symbol = binop_str(op);
        let message = format!("`{a} {symbol} {b}` overflows `{ty}` in a constant expression");
        let error = Diagnostic::error(codes::CONST_OVERFLOW, message, span);
        self.errors.push(if op == BinOp::Div {
            error
        } else {
            error.with_help(format!("if wrapping is intended, write `{symbol}%`"))
        });
    }

    pub(super) fn wide_arithmetic(
        &mut self,
        op: BinOp,
        a: &Integer,
        b: &Integer,
        int: WideInt,
        span: Span,
    ) -> Option<ConstValue> {
        let (value, overflows) = int.overflowing(op, a, b)?;
        if overflows {
            let (signed, bits) = (int.signed, int.bits.into());
            self.const_overflow(op, (a, b), &Type::Wide(WideInt { signed, bits }), span);
            return None;
        }
        Some(wide_value(value, int))
    }

    /// Evaluates an operator with an operand that takes more than one word.
    pub(super) fn wide_const_binary(
        &mut self,
        op: BinOp,
        l: ConstValue,
        r: ConstValue,
        span: Span,
    ) -> Option<ConstValue> {
        let types = const_operand_type::<N>(&l).zip(const_operand_type::<N>(&r));
        let Some((lt, rt)) = types.filter(|_| !matches!(op, BinOp::And | BinOp::Or)) else {
            self.not_constant(
                "unsupported or mismatched operator in constant expression",
                span,
            );
            return None;
        };
        let shifts = matches!(op, BinOp::Shl | BinOp::Shr);
        if lt != rt && !(shifts && lt.is_int()) {
            self.type_mismatch(&lt, &rt, span);
            return None;
        }
        if let Type::Field(id) = lt {
            return self.wide_field_const(op, id, &l, &r, span);
        }
        if lt.is_signed() && op.needs_unsigned() {
            self.signed_operator(binop_str(op), &lt, span);
            return None;
        }
        let ((a, _), (b, _)) = const_integer::<N>(&l).zip(const_integer::<N>(&r))?;
        if shifts {
            return self.wide_const_shift(op, (l, a), (b, &rt), span);
        }
        if let Some(holds) = compared(op, &a, &b) {
            return Some(ConstValue::Bool(holds));
        }
        if matches!(op, BinOp::Div | BinOp::Rem) && b.is_zero() {
            self.not_constant("division by zero in a constant expression", span);
            return None;
        }
        let Type::Wide(int) = &lt else { return None };
        self.wide_arithmetic(op, &a, &b, known_width(int)?, span)
    }

    fn wide_const_shift(
        &mut self,
        op: BinOp,
        (value, a): (ConstValue, Integer),
        (amount, amount_ty): (Integer, &Type<N>),
        span: Span,
    ) -> Option<ConstValue> {
        if !amount_ty.is_unsigned() {
            self.not_constant(SHIFT_AMOUNT, span);
            return None;
        }
        let ConstValue::Wide(_, int) = value else {
            let word = amount.to_u256().unwrap_or(U256::MAX);
            let amount = ConstValue::Int(word, IntType::unsigned(Bits::B256));
            return self.eval_const_binary(op, value, amount, span);
        };
        if amount.to_u64().is_none_or(|n| n >= int.bits) {
            self.not_constant(
                format!("shift amount {amount} is not below the width of `{int}`"),
                span,
            );
            return None;
        }
        Some(wide_value(int.shifted(op, &a, &amount)?, int))
    }

    fn wide_field_const(
        &mut self,
        op: BinOp,
        id: usize,
        l: &ConstValue,
        r: &ConstValue,
        span: Span,
    ) -> Option<ConstValue> {
        let (ConstValue::WideField(a, _), ConstValue::WideField(b, _)) = (l, r) else {
            return None;
        };
        let Modulus::Wide { m, .. } = &self.fields[id].modulus else {
            return None;
        };
        if let BinOp::Eq | BinOp::Ne = op {
            return op.compare(&a.value, &b.value).map(ConstValue::Bool);
        }
        if !is_field_op(op) {
            self.field_operator(&format!("`{}`", binop_str(op)), span);
            return None;
        }
        let Some(value) = field::arithmetic(op, &a.value, &b.value, m) else {
            self.not_constant("division by zero in a constant expression", span);
            return None;
        };
        let words = a.words;
        Some(ConstValue::WideField(Wide { value, words }, id))
    }

    pub(super) fn wide_const_not(&mut self, x: &Integer, int: WideInt) -> ConstValue {
        wide_value(&int.max() - x, int)
    }

    pub(super) fn wide_field_negated(&mut self, x: Wide, id: usize) -> Option<ConstValue> {
        let Modulus::Wide { m, .. } = &self.fields[id].modulus else {
            return None;
        };
        let (value, words) = (field::reduce(&-x.value, m), x.words);
        Some(ConstValue::WideField(Wide { value, words }, id))
    }
}
