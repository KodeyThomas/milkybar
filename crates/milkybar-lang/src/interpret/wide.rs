use super::{Control, Flow, Machine, TrapKind, checked};
use crate::field;
use crate::integer::Integer;
use crate::ir::{self, BinOp, FieldDef, FieldFn, IntFn, Modulus, UnOp};
use crate::span::Span;
use crate::types::Type;
use crate::u256::U256;
use crate::value::Value;
use crate::wide::{Wide, WideInt, compared};

/// The mathematical value of an unsigned integer or of a field value.
fn unsigned(value: &Value) -> Option<Integer> {
    match value {
        Value::Int(x) => Some((*x).into()),
        Value::Wide(x) => Some(x.value.clone()),
        _ => None,
    }
}

/// An unsigned index or amount as one word, which is `U256::MAX` for every larger value.
pub(super) fn clamped(value: &Value) -> Option<U256> {
    match value {
        Value::Int(x) => Some(*x),
        Value::Wide(x) => Some(x.value.to_u256().unwrap_or(U256::MAX)),
        _ => None,
    }
}

fn wide(value: Integer, words: u64) -> Value {
    Value::Wide(Wide { value, words })
}

fn bytes(value: &Value, little: bool) -> Option<Integer> {
    let Value::Array(items) = value else {
        return None;
    };
    let mut bytes = (items.iter())
        .map(|item| match item {
            Value::Int(x) => Some(x.as_u64() as u8),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()?;
    if little {
        bytes.reverse();
    }
    Some(Integer::from_be_bytes(&bytes))
}

impl<'p> Machine<'p> {
    /// Charges a wide result, and `work` for each pair of words that a product or quotient has.
    fn made(&mut self, value: Integer, words: u64, work: u64, at: Span) -> Result<Value, Control> {
        self.charge(work.saturating_mul(words).saturating_mul(words))?;
        self.alloc(words, at)?;
        Ok(wide(value, words))
    }

    pub(super) fn wide_literal(
        &mut self,
        value: &Integer,
        ty: &Type,
        at: Span,
    ) -> Result<Value, Control> {
        let words = match ty {
            Type::Wide(int) => int.words(),
            Type::Field(id) => self.program.fields[*id].words(),
            _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, at)),
        };
        self.made(value.clone(), words, 0, at)
    }

    pub(super) fn wide_unary(
        &mut self,
        op: UnOp,
        x: Wide,
        ty: &Type,
        at: Span,
    ) -> Result<Value, Control> {
        let (x, words) = (x.value, x.words);
        let value = match (op, ty) {
            (UnOp::Neg, Type::Wide(int)) => {
                let value = -x;
                if !int.contains(&value) {
                    return Err(Control::Trap(TrapKind::ArithmeticOverflow, at));
                }
                value
            }
            (UnOp::Neg, Type::Field(id)) => field::reduce(&-x, &self.program.fields[*id].modulus()),
            (UnOp::BitNot, Type::Wide(int)) => &int.max() - &x,
            _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, at)),
        };
        self.made(value, words, 0, at)
    }

    pub(super) fn wide_binary(
        &mut self,
        op: BinOp,
        l: Value,
        r: &Value,
        ty: &Type,
        e: &ir::Expr,
    ) -> Result<Value, Control> {
        let at = e.span();
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, at);
        let l = match (l, ty.int()) {
            (Value::Int(a), Some(int)) => {
                return checked(int, op, a, clamped(r).ok_or_else(bad)?, e);
            }
            (Value::Wide(l), _) => l,
            _ => return Err(bad()),
        };
        let (a, b) = (&l.value, &unsigned(r).ok_or_else(bad)?);
        if let Some(holds) = compared(op, a, b) {
            return Ok(Value::Bool(holds));
        }
        if matches!(op, BinOp::Div | BinOp::Rem) && b.is_zero() {
            return Err(Control::Trap(TrapKind::DivisionByZero, at));
        }
        let work = u64::from(matches!(
            op,
            BinOp::Mul | BinOp::WrapMul | BinOp::Div | BinOp::Rem
        ));
        let (value, work) = match ty {
            Type::Field(id) => {
                let field = &self.program.fields[*id];
                let bits = if op == BinOp::Div {
                    256 * l.words
                } else {
                    work
                };
                let value = field::arithmetic(op, a, b, &field.modulus());
                (value.ok_or_else(bad)?, bits)
            }
            Type::Wide(int) if matches!(op, BinOp::Shl | BinOp::Shr) => {
                (int.shifted(op, a, b).ok_or_else(bad)?, work)
            }
            Type::Wide(int) => {
                let (value, overflows) = int.overflowing(op, a, b).ok_or_else(bad)?;
                if overflows {
                    return Err(Control::Trap(TrapKind::ArithmeticOverflow, at));
                }
                (value, work)
            }
            _ => return Err(bad()),
        };
        self.made(value, l.words, work, at)
    }

    pub(super) fn wide_int_builtin(
        &mut self,
        f: IntFn,
        a: &Wide,
        b: &Wide,
        at: Span,
    ) -> Result<Value, Control> {
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, at);
        let int = WideInt::unsigned(a.words);
        let (value, overflows) = (int.overflowing(f.op, &a.value, &b.value)).ok_or_else(bad)?;
        let work = u64::from(f.op == BinOp::Mul);
        let value = match (f.saturating && overflows, f.op) {
            (false, _) => value,
            (true, BinOp::Sub) => int.min(),
            (true, _) => int.max(),
        };
        let value = self.made(value, int.words(), work, at)?;
        if f.saturating {
            return Ok(value);
        }
        self.checked_wide(value, !overflows, at)
    }

    fn checked_wide(&mut self, value: Value, ok: bool, at: Span) -> Result<Value, Control> {
        let checked = Value::Struct(vec![Value::Bool(ok), value]);
        self.alloc(checked.words(), at)?;
        Ok(checked)
    }

    /// Converts between integer types of which at least one is wide.
    pub(super) fn wide_cast(
        &mut self,
        value: Value,
        from: &Type,
        to: &Type,
        at: Span,
    ) -> Result<Value, Control> {
        let value = match (&value, from.int()) {
            (Value::Bool(b), _) => u64::from(*b).into(),
            (Value::Int(x), Some(int)) => int.value(*x),
            (Value::Wide(x), _) => x.value.clone(),
            _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, at)),
        };
        let overflow = Control::Trap(TrapKind::ArithmeticOverflow, at);
        match (to, to.int()) {
            (Type::Wide(int), _) if int.contains(&value) => self.made(value, int.words(), 0, at),
            (_, Some(int)) => int.word(&value).map(Value::Int).ok_or(overflow),
            _ => Err(overflow),
        }
    }

    pub(super) fn wide_reinterpret(
        &mut self,
        value: &Value,
        ty: &Type,
        at: Span,
    ) -> Result<Value, Control> {
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, at);
        match (value, ty) {
            (Value::Wide(x), Type::Array(..)) => {
                let limbs = x.value.to_limbs(4 * x.words as usize);
                let words = (limbs.as_chunks().0.iter())
                    .map(|&limbs| Value::Int(U256 { limbs }))
                    .collect();
                let array = Value::Array(words);
                self.alloc(array.words(), at)?;
                Ok(array)
            }
            (Value::Array(items), Type::Wide(int)) => {
                let mut limbs = Vec::with_capacity(4 * items.len());
                for item in items {
                    let Value::Int(word) = item else {
                        return Err(bad());
                    };
                    limbs.extend(word.limbs);
                }
                self.made(Integer::from_limbs(&limbs, int.signed), int.words(), 0, at)
            }
            _ => Err(bad()),
        }
    }

    pub(super) fn wide_for(
        &mut self,
        var: &'p str,
        (start, end): (Wide, Wide),
        body: &'p ir::Block,
        at: Span,
    ) -> Result<Flow, Control> {
        let words = start.words;
        let one = Integer::from(1);
        let mut i = start.value;
        while i < end.value {
            self.charge(super::FUEL_NODE)?;
            let value = self.made(i.clone(), words, 0, at)?;
            self.env.push();
            self.env.declare(var, value, false);
            let flow = self.exec_block(body)?;
            self.env.pop();
            if let Flow::Returned(v) = flow {
                return Ok(Flow::Returned(v));
            }
            i = &i + &one;
        }
        Ok(Flow::Next)
    }

    /// A function of a field whose values take more than one word.
    pub(super) fn wide_field_builtin(
        &mut self,
        f: FieldFn,
        args: &[Value],
        field: &FieldDef,
        at: Span,
    ) -> Result<Value, Control> {
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, at);
        let Modulus::Wide { m, z } = &field.modulus else {
            return Err(bad());
        };
        let words = field.words();
        let x = args.first().ok_or_else(bad)?;
        let little = matches!(f, FieldFn::FromLeBytes | FieldFn::ReduceLeBytes);
        let x = unsigned(x).or_else(|| bytes(x, little)).ok_or_else(bad)?;
        let exponent = args.get(1).and_then(unsigned);
        let work = match f {
            FieldFn::Inv | FieldFn::TryInv => 256 * words,
            FieldFn::Sqrt => {
                let (_, twos) = field::odd_part(&(m - &1.into()));
                256 * words + twos * twos / 2
            }
            FieldFn::Pow => exponent.as_ref().map_or(0, Integer::bit_len),
            FieldFn::Reduce | FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => 1,
            _ => 0,
        };
        self.charge(work.saturating_mul(words * words))?;
        let value = match f {
            FieldFn::Inv => {
                let zero = Control::Trap(TrapKind::DivisionByZero, at);
                Some(field::inv(&x, m).ok_or(zero)?)
            }
            FieldFn::TryInv => field::inv(&x, m),
            FieldFn::Sqrt => field::sqrt(&x, m, z),
            FieldFn::Pow => Some(field::pow(&x, &exponent.ok_or_else(bad)?, m)),
            FieldFn::ToLeBytes | FieldFn::ToBeBytes => {
                let mut bytes = x.to_be_bytes(field.byte_len() as usize);
                if f == FieldFn::ToLeBytes {
                    bytes.reverse();
                }
                let bytes = (bytes.into_iter())
                    .map(|b| Value::Int(U256::from_u64(b.into())))
                    .collect();
                let array = Value::Array(bytes);
                self.alloc(array.words(), at)?;
                return Ok(array);
            }
            FieldFn::Value => Some(x),
            FieldFn::FromLeBytes | FieldFn::FromBeBytes => (x < *m).then_some(x),
            FieldFn::Reduce | FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => {
                Some(field::reduce(&x, m))
            }
            FieldFn::ToU256 | FieldFn::FromU256 | FieldFn::ReduceWide => return Err(bad()),
        };
        let ok = value.is_some();
        let value = self.made(value.unwrap_or(Integer::ZERO), words, 0, at)?;
        if f.is_fallible() {
            return self.checked_wide(value, ok, at);
        }
        Ok(value)
    }
}
