use std::cmp::Ordering;
use std::fmt;
use std::ops::{Add, Mul, Neg, Sub};

use crate::limbs;
use crate::u256::U256;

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

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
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
