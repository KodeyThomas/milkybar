use std::cmp::Ordering;
use std::fmt::{self, Write};
use std::ops::{Add, Mul, Neg, Sub};

use crate::limbs;
use crate::u256::U256;
use crate::wide::MAX_INTEGER_BITS;

/// An exact signed integer of any size.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Integer {
    negative: bool,
    limbs: Vec<u64>,
}

impl Integer {
    pub const ZERO: Self = Self {
        negative: false,
        limbs: Vec::new(),
    };

    fn new(negative: bool, mut limbs: Vec<u64>) -> Self {
        let len = limbs.iter().rposition(|&l| l != 0).map_or(0, |top| top + 1);
        limbs.truncate(len);
        Self {
            negative: negative && len > 0,
            limbs,
        }
    }

    /// Reads digits without a sign, or none if they need more bits than any integer type has.
    pub fn parse(digits: &str, radix: u32) -> Option<Self> {
        let per_limb = match radix {
            2 => 63,
            10 => 19,
            16 => 15,
            _ => return None,
        };
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return None;
        }
        let mut rest = digits;
        let mut value = Self::ZERO;
        while !rest.is_empty() {
            let (part, after) = rest.split_at(rest.len().min(per_limb));
            let scale = u64::from(radix).pow(part.len() as u32);
            let part = u64::from_str_radix(part, radix).ok()?;
            value = &(&value * &scale.into()) + &part.into();
            if value.bit_len() > MAX_INTEGER_BITS {
                return None;
            }
            rest = after;
        }
        Some(value)
    }

    pub fn power_of_two(exponent: u64) -> Self {
        Self::from(1).shl(exponent)
    }

    /// The low `len` limbs of the two's complement, least significant first.
    pub fn to_limbs(&self, len: usize) -> Vec<u64> {
        let mut limbs = self.limbs.clone();
        limbs.resize(len, 0);
        if self.negative {
            complement(&mut limbs);
        }
        limbs
    }

    /// The value of an unsigned integer or of a two's complement, least significant limb first.
    pub fn from_limbs(limbs: &[u64], signed: bool) -> Self {
        let mut limbs = limbs.to_vec();
        let negative = signed && limbs.last().is_some_and(|top| top >> 63 == 1);
        if negative {
            complement(&mut limbs);
        }
        Self::new(negative, limbs)
    }

    /// The low `len` bytes of the two's complement, most significant first.
    pub fn to_be_bytes(&self, len: usize) -> Vec<u8> {
        let limbs = self.to_limbs(len.div_ceil(8));
        let bytes = limbs.iter().rev().flat_map(|limb| limb.to_be_bytes());
        bytes.skip(8 * limbs.len() - len).collect()
    }

    /// The value of an unsigned integer, most significant byte first.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let limb = |part: &[u8]| part.iter().fold(0, |high, b| high << 8 | u64::from(*b));
        Self::new(false, bytes.rchunks(8).map(limb).collect())
    }

    pub fn to_hex(&self) -> String {
        let mut limbs = self.limbs.iter().rev();
        let sign = if self.negative { "-" } else { "" };
        let mut out = format!("{sign}0x{:x}", limbs.next().copied().unwrap_or_default());
        for limb in limbs {
            let _ = write!(out, "{limb:016x}");
        }
        out
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    pub fn bit(&self, index: u64) -> bool {
        (self.limbs.get((index / 64) as usize)).is_some_and(|limb| limb >> (index % 64) & 1 == 1)
    }

    pub(crate) fn shl(&self, bits: u64) -> Self {
        let skipped = (bits / 64) as usize;
        let mut limbs = vec![0; skipped + self.limbs.len() + 1];
        limbs::shl(&self.limbs, (bits % 64) as u32, &mut limbs[skipped..]);
        Self::new(self.negative, limbs)
    }

    /// The magnitude without its low `bits` bits, with the same sign.
    pub(crate) fn shr(&self, bits: u64) -> Self {
        let dropped = usize::try_from(bits / 64).unwrap_or(usize::MAX);
        let mut limbs = self.limbs.get(dropped..).unwrap_or_default().to_vec();
        limbs::shr(&mut limbs, (bits % 64) as u32);
        Self::new(self.negative, limbs)
    }

    /// Combines the limbs of two values that are not negative.
    pub(crate) fn bitwise(&self, other: &Self, op: impl Fn(u64, u64) -> u64) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let (a, b) = (self.to_limbs(len), other.to_limbs(len));
        Self::new(false, a.into_iter().zip(b).map(|(a, b)| op(a, b)).collect())
    }

    /// The quotient rounded toward zero and the remainder with the sign of the dividend.
    pub(crate) fn truncated_div_rem(&self, divisor: &Self) -> Option<(Self, Self)> {
        let (quotient, remainder) = self.div_rem(divisor)?;
        Some((
            Self::new(self.negative != divisor.negative, quotient.limbs),
            Self::new(self.negative, remainder.limbs),
        ))
    }

    pub fn is_negative(&self) -> bool {
        self.negative
    }

    /// The number of bits needed to write the magnitude, zero for zero.
    pub fn bit_len(&self) -> u64 {
        self.limbs.last().map_or(0, |top| {
            64 * self.limbs.len() as u64 - u64::from(top.leading_zeros())
        })
    }

    pub fn to_u64(&self) -> Option<u64> {
        match *self.limbs {
            [] => Some(0),
            [limb] if !self.negative => Some(limb),
            _ => None,
        }
    }

    pub fn to_u256(&self) -> Option<U256> {
        let mut limbs = [0; 4];
        limbs
            .get_mut(..self.limbs.len())
            .filter(|_| !self.negative)?
            .copy_from_slice(&self.limbs);
        Some(U256 { limbs })
    }

    /// Quotient and remainder of the magnitudes, or `None` for a zero divisor.
    pub fn div_rem(&self, divisor: &Self) -> Option<(Self, Self)> {
        let shift = divisor.limbs.last()?.leading_zeros();
        let n = divisor.limbs.len();
        let mut v = vec![0; n];
        limbs::shl(&divisor.limbs, shift, &mut v);
        let mut u = vec![0; self.limbs.len().max(n) + 1];
        limbs::shl(&self.limbs, shift, &mut u);
        let mut q = vec![0; u.len() - n];
        limbs::div_rem(&mut u, &v, &mut q);
        u.truncate(n);
        limbs::shr(&mut u, shift);
        Some((Self::new(false, q), Self::new(false, u)))
    }

    fn compare_magnitude(&self, other: &Self) -> Ordering {
        (self.limbs.len().cmp(&other.limbs.len()))
            .then_with(|| self.limbs.iter().rev().cmp(other.limbs.iter().rev()))
    }
}

fn complement(limbs: &mut [u64]) {
    for limb in &mut *limbs {
        *limb = !*limb;
    }
    if !limbs.is_empty() {
        limbs::add(limbs, &[1]);
    }
}

impl From<u64> for Integer {
    fn from(n: u64) -> Self {
        Self::new(false, vec![n])
    }
}

impl From<U256> for Integer {
    fn from(n: U256) -> Self {
        Self::new(false, n.limbs.to_vec())
    }
}

impl Neg for Integer {
    type Output = Self;

    fn neg(self) -> Self {
        Self::new(!self.negative, self.limbs)
    }
}

impl Add for &Integer {
    type Output = Integer;

    fn add(self, other: Self) -> Integer {
        let (large, small) = if self.compare_magnitude(other).is_lt() {
            (other, self)
        } else {
            (self, other)
        };
        let mut limbs = large.limbs.clone();
        if large.negative != small.negative {
            limbs::sub(&mut limbs, &small.limbs);
        } else if limbs::add(&mut limbs, &small.limbs) {
            limbs.push(1);
        }
        Integer::new(large.negative, limbs)
    }
}

impl Sub for &Integer {
    type Output = Integer;

    fn sub(self, other: Self) -> Integer {
        self + &-other.clone()
    }
}

impl Mul for &Integer {
    type Output = Integer;

    fn mul(self, other: Self) -> Integer {
        let mut limbs = vec![0; self.limbs.len() + other.limbs.len()];
        limbs::mul(&self.limbs, &other.limbs, &mut limbs);
        Integer::new(self.negative != other.negative, limbs)
    }
}

impl Ord for Integer {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.negative, other.negative) {
            (false, false) => self.compare_magnitude(other),
            (true, true) => other.compare_magnitude(self),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        }
    }
}

impl PartialOrd for Integer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const CHUNK: u64 = 10_000_000_000_000_000_000;
        if self.negative {
            f.write_str("-")?;
        }
        let mut chunks = Vec::new();
        let mut rest = Self::new(false, self.limbs.clone());
        while let Some((quotient, chunk)) = rest
            .div_rem(&CHUNK.into())
            .filter(|(quotient, _)| !quotient.is_zero())
        {
            chunks.push(chunk);
            rest = quotient;
        }
        write!(f, "{}", rest.to_u64().unwrap_or_default())?;
        for chunk in chunks.iter().rev() {
            write!(f, "{:019}", chunk.to_u64().unwrap_or_default())?;
        }
        Ok(())
    }
}

impl fmt::Debug for Integer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn power(bits: usize) -> Integer {
        let mut limbs = vec![0; bits / 64 + 1];
        limbs[bits / 64] = 1 << (bits % 64);
        Integer::new(false, limbs)
    }

    fn int(n: i64) -> Integer {
        let magnitude = Integer::from(n.unsigned_abs());
        if n < 0 { -magnitude } else { magnitude }
    }

    #[test]
    fn small_arithmetic_is_signed() {
        for a in -9..=9 {
            for b in -9..=9 {
                let (x, y) = (int(a), int(b));
                assert_eq!(&x + &y, int(a + b), "{a} + {b}");
                assert_eq!(&x - &y, int(a - b), "{a} - {b}");
                assert_eq!(&x * &y, int(a * b), "{a} * {b}");
                assert_eq!(x.cmp(&y), a.cmp(&b), "{a} <=> {b}");
                assert_eq!(x.to_string(), a.to_string());
                if a >= 0 && b > 0 {
                    assert_eq!(x.div_rem(&y), Some((int(a / b), int(a % b))), "{a} / {b}");
                }
            }
        }
        assert_eq!(int(5).div_rem(&Integer::ZERO), None);
    }

    #[test]
    fn values_grow_and_shrink_past_a_limb() {
        let one = int(1);
        for bits in [63, 64, 65, 256, 4096] {
            let p = power(bits);
            assert_eq!(p.bit_len(), bits as u64 + 1);
            assert_eq!((&p - &one).bit_len(), bits as u64);
            assert_eq!(&(&p - &one) + &one, p);
            assert_eq!(&(&one - &p) + &p, one);
            assert_eq!((&p * &p).bit_len(), 2 * bits as u64 + 1);
        }
        assert_eq!(power(64).to_u64(), None);
        assert_eq!((&power(64) - &one).to_u64(), Some(u64::MAX));
        assert_eq!(int(-1).to_u64(), None);
    }

    #[test]
    fn division_inverts_multiplication() {
        let one = int(1);
        for (a, b, r) in [
            (4000, 300, 299),
            (300, 4000, 64),
            (192, 64, 0),
            (128, 127, 126),
        ] {
            let (q, d, r) = (&power(a) - &one, &power(b) + &one, power(r));
            assert_eq!((&(&q * &d) + &r).div_rem(&d), Some((q, r)));
        }
    }

    #[test]
    fn limbs_and_bytes_are_twos_complement() {
        for (n, limbs) in [
            (0, [0, 0]),
            (5, [5, 0]),
            (-1, [u64::MAX; 2]),
            (-5, [u64::MAX - 4, u64::MAX]),
        ] {
            let value = int(n);
            assert_eq!(value.to_limbs(2), limbs, "{n}");
            assert_eq!(Integer::from_limbs(&limbs, true), value);
            assert_eq!(value.to_be_bytes(2), (n as i16).to_be_bytes());
        }
        let min = -power(127);
        assert_eq!(Integer::from_limbs(&min.to_limbs(2), true), min);
        assert_eq!(Integer::from_limbs(&min.to_limbs(2), false), power(127));
        assert_eq!((-power(128)).to_limbs(2), [0, 0]);
        let value = power(300);
        assert_eq!(Integer::from_be_bytes(&value.to_be_bytes(48)), value);
    }

    #[test]
    fn shifts_move_across_limbs() {
        for bits in [0, 1, 63, 64, 65, 300] {
            let shifted = int(5).shl(bits);
            assert_eq!(shifted, &int(5) * &power(bits as usize), "{bits}");
            assert_eq!(shifted.shr(bits), int(5));
            assert_eq!(shifted.shr(bits + 2), int(1));
            assert!(shifted.shr(bits + 3).is_zero());
        }
        assert!(int(5).shr(u64::MAX).is_zero());
    }

    #[test]
    fn parsing_inverts_display_up_to_the_widest_type() {
        for value in [int(0), int(7), power(64), &power(4096) - &int(1)] {
            assert_eq!(Integer::parse(&value.to_string(), 10), Some(value.clone()));
            assert_eq!(Integer::parse(&value.to_hex()[2..], 16), Some(value));
        }
        assert_eq!(
            Integer::parse(&"1".repeat(65), 2),
            Some(&power(65) - &int(1))
        );
        assert!(Integer::parse(&"f".repeat(16_384), 16).is_some());
        assert_eq!(Integer::parse(&"f".repeat(16_385), 16), None);
        for text in ["", "+5", "-5", "12a", " 1"] {
            assert_eq!(Integer::parse(text, 10), None, "{text}");
        }
        assert_eq!((-power(64)).to_hex(), "-0x10000000000000000");
    }

    #[test]
    fn display_is_decimal() {
        assert_eq!(power(64).to_string(), "18446744073709551616");
        assert_eq!(Integer::from(U256::MAX).to_string(), U256::MAX.to_string());
        assert_eq!((-power(192)).to_string(), format!("-{}", power(192)));
        let chunk = Integer::from(10_000_000_000_000_000_000);
        assert_eq!(
            (&chunk * &chunk).to_string(),
            format!("1{}", "0".repeat(38))
        );
    }
}
