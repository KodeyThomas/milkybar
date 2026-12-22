use std::cmp::Ordering;
use std::fmt;

use crate::ast::BinOp;
use crate::integer::Integer;

/// The most bits an integer type or a field modulus has under any profile.
pub const MAX_INTEGER_BITS: u64 = 65_536;

/// The most bits an integer type or a field modulus has under the default profile.
pub const DEFAULT_INTEGER_BITS: u64 = 4_096;

const WORD_BITS: u64 = 256;

/// An integer type of more than 256 bits, or one whose width still has a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WideInt<N = u64> {
    pub signed: bool,
    pub bits: N,
}

/// An exact value and the number of 256-bit words that its type takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wide {
    pub value: Integer,
    pub words: u64,
}

pub(crate) fn type_name(signed: bool) -> &'static str {
    if signed { crate::INT } else { crate::UINT }
}

pub(crate) fn word_bits(modulus: &Integer) -> u64 {
    WORD_BITS * modulus.bit_len().div_ceil(WORD_BITS)
}

impl<N: fmt::Display> fmt::Display for WideInt<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}<{}>", type_name(self.signed), self.bits)
    }
}

impl WideInt {
    pub fn is_width(bits: u64) -> bool {
        bits > WORD_BITS && bits.is_multiple_of(WORD_BITS)
    }

    /// Reads a type as it is displayed, such as `UInt<512>`.
    pub fn from_name(name: &str) -> Option<Self> {
        let (signed, rest) = [false, true]
            .into_iter()
            .find_map(|signed| Some((signed, name.strip_prefix(type_name(signed))?)))?;
        let bits = rest.strip_prefix('<')?.strip_suffix('>')?.parse().ok()?;
        let int = Self { signed, bits };
        let valid = Self::is_width(bits) && bits <= MAX_INTEGER_BITS;
        (valid && int.to_string() == name).then_some(int)
    }

    pub fn unsigned(words: u64) -> Self {
        Self {
            signed: false,
            bits: WORD_BITS * words,
        }
    }

    pub fn words(self) -> u64 {
        self.bits / WORD_BITS
    }

    pub fn min(self) -> Integer {
        if self.signed {
            -Integer::power_of_two(self.bits - 1)
        } else {
            Integer::ZERO
        }
    }

    pub fn max(self) -> Integer {
        &Integer::power_of_two(self.bits - u64::from(self.signed)) - &Integer::from(1)
    }

    pub fn contains(self, value: &Integer) -> bool {
        if value.is_negative() {
            self.signed && (value + &Integer::from(1)).bit_len() < self.bits
        } else {
            value.bit_len() <= self.bits - u64::from(self.signed)
        }
    }

    pub fn wrap(self, value: Integer) -> Integer {
        if self.contains(&value) {
            return value;
        }
        Integer::from_limbs(&value.to_limbs(self.bits as usize / 64), self.signed)
    }

    /// The value modulo 2^bits and whether a checked operation fails on it.
    pub(crate) fn overflowing(
        self,
        op: BinOp,
        a: &Integer,
        b: &Integer,
    ) -> Option<(Integer, bool)> {
        let exact = match op {
            BinOp::Add | BinOp::WrapAdd => a + b,
            BinOp::Sub | BinOp::WrapSub => a - b,
            BinOp::Mul | BinOp::WrapMul => a * b,
            BinOp::Div => a.truncated_div_rem(b)?.0,
            BinOp::Rem => a.truncated_div_rem(b)?.1,
            BinOp::BitAnd => a.bitwise(b, |x, y| x & y),
            BinOp::BitOr => a.bitwise(b, |x, y| x | y),
            BinOp::BitXor => a.bitwise(b, |x, y| x ^ y),
            _ => return None,
        };
        let wraps = matches!(op, BinOp::WrapAdd | BinOp::WrapSub | BinOp::WrapMul);
        let overflows = !wraps && !self.contains(&exact);
        Some((self.wrap(exact), overflows))
    }

    pub(crate) fn shifted(self, op: BinOp, a: &Integer, amount: &Integer) -> Option<Integer> {
        let amount = amount.to_u64().filter(|&n| n < self.bits);
        Some(match (op, amount) {
            (BinOp::Shl, Some(n)) => self.wrap(a.shl(n)),
            (BinOp::Shr, Some(n)) => a.shr(n),
            (BinOp::Shl | BinOp::Shr, None) => Integer::ZERO,
            _ => return None,
        })
    }
}

pub(crate) fn compared(op: BinOp, a: &Integer, b: &Integer) -> Option<bool> {
    op.compare(&a.cmp(b), &Ordering::Equal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_and_its_wrapping_have_the_edges_of_the_width() {
        let one = Integer::from(1);
        for bits in [512, 768, 65_536] {
            for signed in [false, true] {
                let int = WideInt { signed, bits };
                let (min, max) = (int.min(), int.max());
                for (inside, outside, wrapped) in
                    [(&min, &min - &one, &max), (&max, &max + &one, &min)]
                {
                    assert!(int.contains(inside) && !int.contains(&outside), "{int}");
                    assert_eq!(int.wrap(inside.clone()), *inside);
                    assert_eq!(int.wrap(outside), *wrapped, "{int}");
                }
                assert_eq!(WideInt::from_name(&int.to_string()), Some(int));
            }
        }
    }

    #[test]
    fn only_a_displayed_name_is_a_name() {
        for name in [
            "UInt<256>",
            "UInt<513>",
            "UInt<65792>",
            "UInt<0512>",
            "UInt<+512>",
            "UInt<512",
            "UInt512",
            "u512",
            "Integer<512>",
        ] {
            assert_eq!(WideInt::from_name(name), None, "{name}");
        }
    }
}
