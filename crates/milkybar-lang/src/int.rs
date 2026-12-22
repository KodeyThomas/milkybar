use std::cmp::Ordering;
use std::fmt;

use crate::ast::BinOp;
use crate::integer::Integer;
use crate::types::Bits;
use crate::u256::U256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IntType {
    pub signed: bool,
    pub bits: Bits,
}

impl IntType {
    pub const fn unsigned(bits: Bits) -> Self {
        Self {
            signed: false,
            bits,
        }
    }

    pub const fn signed(bits: Bits) -> Self {
        Self { signed: true, bits }
    }

    pub const fn reinterpreted(self) -> Self {
        Self {
            signed: !self.signed,
            bits: self.bits,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let types = Bits::ALL.map(|bits| [Self::unsigned(bits), Self::signed(bits)]);
        types.into_iter().flatten().find(|int| int.name() == name)
    }

    pub fn name(self) -> &'static str {
        if !self.signed {
            return self.bits.name();
        }
        match self.bits {
            Bits::B8 => "i8",
            Bits::B16 => "i16",
            Bits::B32 => "i32",
            Bits::B64 => "i64",
            Bits::B128 => "i128",
            Bits::B256 => "i256",
        }
    }

    pub fn width(self) -> u32 {
        self.bits.width()
    }

    pub fn min(self) -> U256 {
        if self.signed {
            U256::MAX.wrapping_shl(self.width() - 1)
        } else {
            U256::ZERO
        }
    }

    pub fn max(self) -> U256 {
        U256::mask(self.width() - u32::from(self.signed))
    }

    pub fn is_negative(self, word: U256) -> bool {
        self.signed && word.top_bit()
    }

    #[inline]
    pub fn wrap(self, word: U256) -> U256 {
        let low = word.truncate(self.width());
        if self.signed {
            let sign = U256::ONE.wrapping_shl(self.width() - 1);
            low.xor_bits(sign).wrapping_sub(sign)
        } else {
            low
        }
    }

    pub fn contains(self, word: U256) -> bool {
        self.wrap(word) == word
    }

    pub fn literal(self, negative: bool, magnitude: U256) -> Option<U256> {
        if negative {
            (magnitude <= self.min().wrapping_neg()).then(|| magnitude.wrapping_neg())
        } else {
            (magnitude <= self.max()).then_some(magnitude)
        }
    }

    pub fn cast(self, word: U256, to: Self) -> Option<U256> {
        (to.contains(word) && self.is_negative(word) == to.is_negative(word)).then_some(word)
    }

    pub fn compare(self, a: U256, b: U256) -> Ordering {
        (self.is_negative(b).cmp(&self.is_negative(a))).then_with(|| a.cmp(&b))
    }

    pub fn value(self, word: U256) -> Integer {
        if self.is_negative(word) {
            -Integer::from(word.wrapping_neg())
        } else {
            word.into()
        }
    }

    pub(crate) fn has_operator(self, op: BinOp) -> bool {
        !self.signed
            || !matches!(
                op,
                BinOp::Shl | BinOp::Shr | BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor
            )
    }

    #[inline]
    pub(crate) fn overflowing(self, op: BinOp, a: U256, b: U256) -> Option<(U256, bool)> {
        if !self.signed {
            let word = op.wrapping(a, b)?;
            return Some((self.wrap(word), op.overflows(a, b, self.width())));
        }
        let (word, overflows) = signed_word(op, a, b)?;
        let wraps = matches!(op, BinOp::WrapAdd | BinOp::WrapSub | BinOp::WrapMul);
        Some((
            self.wrap(word),
            !wraps && (overflows || !self.contains(word)),
        ))
    }
}

fn signed_word(op: BinOp, a: U256, b: U256) -> Option<(U256, bool)> {
    let magnitude = |x: U256| if x.top_bit() { x.wrapping_neg() } else { x };
    let with_sign = |negative: bool, x: U256| if negative { x.wrapping_neg() } else { x };
    let (x, y) = (a.top_bit(), b.top_bit());
    Some(match op {
        BinOp::Add | BinOp::WrapAdd => {
            let sum = a.wrapping_add(b);
            (sum, x == y && sum.top_bit() != x)
        }
        BinOp::Sub | BinOp::WrapSub => {
            let difference = a.wrapping_sub(b);
            (difference, x != y && difference.top_bit() != x)
        }
        BinOp::Mul | BinOp::WrapMul => {
            let (low, high) = magnitude(a).mul_wide(magnitude(b));
            let product = with_sign(x != y, low);
            let flipped = !low.is_zero() && product.top_bit() != (x != y);
            (product, !high.is_zero() || flipped)
        }
        BinOp::Div => {
            let quotient = with_sign(x != y, magnitude(a).div_rem(magnitude(b)).0);
            (quotient, x == y && quotient.top_bit())
        }
        BinOp::Rem => (with_sign(x, magnitude(a).div_rem(magnitude(b)).1), false),
        _ => return None,
    })
}

impl fmt::Display for IntType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPERATORS: [BinOp; 5] = [BinOp::Add, BinOp::Sub, BinOp::Mul, BinOp::Div, BinOp::Rem];

    fn word(value: i128) -> U256 {
        let magnitude = U256::from_u128(value.unsigned_abs());
        if value < 0 {
            magnitude.wrapping_neg()
        } else {
            magnitude
        }
    }

    fn exact(op: BinOp, a: i128, b: i128) -> i128 {
        match op {
            BinOp::Add | BinOp::WrapAdd => a + b,
            BinOp::Sub | BinOp::WrapSub => a - b,
            BinOp::Mul | BinOp::WrapMul => a * b,
            BinOp::Div => a / b,
            _ => a % b,
        }
    }

    #[test]
    fn every_i8_operation_matches_exact_arithmetic() {
        let int = IntType::signed(Bits::B8);
        let wrapping = [BinOp::WrapAdd, BinOp::WrapSub, BinOp::WrapMul];
        for a in -128i128..128 {
            for b in -128i128..128 {
                assert_eq!(int.compare(word(a), word(b)), a.cmp(&b), "{a} {b}");
                for op in OPERATORS.into_iter().chain(wrapping) {
                    if b == 0 && matches!(op, BinOp::Div | BinOp::Rem) {
                        continue;
                    }
                    let exact = exact(op, a, b);
                    let expected = (
                        word((exact as i8).into()),
                        !wrapping.contains(&op) && i8::try_from(exact).is_err(),
                    );
                    let found = int.overflowing(op, word(a), word(b));
                    assert_eq!(found, Some(expected), "{a} {op:?} {b}");
                }
            }
        }
    }

    #[test]
    fn i256_overflows_only_outside_its_own_range() {
        let int = IntType::signed(Bits::B256);
        let (min, max) = (int.min(), int.max());
        let half = U256::ONE.wrapping_shl(128);
        for (op, a, b, result, overflows) in [
            (BinOp::Add, max, word(1), min, true),
            (BinOp::Add, min, max, word(-1), false),
            (BinOp::Add, min, word(-1), max, true),
            (BinOp::Sub, min, word(1), max, true),
            (BinOp::Sub, word(-1), min, max, false),
            (BinOp::Sub, word(0), min, min, true),
            (BinOp::Mul, min, word(-1), min, true),
            (BinOp::Mul, word(-1), min, min, true),
            (BinOp::Mul, min, word(1), min, false),
            (BinOp::Mul, max, word(-1), word(1).wrapping_add(min), false),
            (BinOp::Mul, half, half, word(0), true),
            (BinOp::Mul, half, half.wrapping_neg(), word(0), true),
            (BinOp::Mul, word(0), min, word(0), false),
            (BinOp::Div, min, word(-1), min, true),
            (BinOp::Div, min, word(1), min, false),
            (BinOp::Rem, min, word(-1), word(0), false),
        ] {
            let found = int.overflowing(op, a, b);
            assert_eq!(found, Some((result, overflows)), "{a:?} {op:?} {b:?}");
        }
    }

    #[test]
    fn a_name_a_range_and_a_cast_agree_at_every_width() {
        for bits in Bits::ALL {
            let (signed, unsigned) = (IntType::signed(bits), IntType::unsigned(bits));
            for int in [signed, unsigned] {
                assert_eq!(IntType::from_name(int.name()), Some(int));
                for word in [int.min(), U256::ZERO, U256::ONE, int.max()] {
                    assert!(int.contains(word), "{int} {word:?}");
                    assert_eq!(int.cast(word, int), Some(word));
                }
                assert_eq!(
                    int.overflowing(BinOp::Add, int.max(), U256::ONE),
                    Some((int.min(), true))
                );
            }
            assert_eq!(signed.cast(signed.max(), unsigned), Some(signed.max()));
            assert_eq!(signed.cast(word(-1), unsigned), None);
            assert_eq!(unsigned.cast(signed.max(), signed), Some(signed.max()));
            let above = signed.max().wrapping_add(U256::ONE);
            assert_eq!(unsigned.cast(above, signed), None);
            assert_eq!(signed.literal(true, above), Some(signed.min()));
            assert_eq!(signed.literal(false, above), None);
            assert_eq!(signed.value(signed.min()), -Integer::from(above));
        }
        assert_eq!(IntType::from_name("i512"), None);
    }
}
