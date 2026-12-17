//! A minimal 256-bit unsigned integer used for source literals, constant
//! folding, and the reference interpreter's fixed-width integer arithmetic.
//!
//! The language's `u8..u256` values are always kept masked to their width;
//! this type is the uniform carrier so that `u256` (and any narrower width)
//! has no host-width overflow in the reference semantics.

use std::cmp::Ordering;
use std::fmt;

/// Little-endian 4×u64 limbs: `limbs[0]` is the least significant word.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256 {
    pub limbs: [u64; 4],
}

impl U256 {
    pub const ZERO: U256 = U256 { limbs: [0; 4] };
    pub const ONE: U256 = U256 {
        limbs: [1, 0, 0, 0],
    };
    pub const MAX: U256 = U256 {
        limbs: [u64::MAX; 4],
    };

    pub const fn from_u64(v: u64) -> U256 {
        U256 {
            limbs: [v, 0, 0, 0],
        }
    }

    pub fn from_u128(v: u128) -> U256 {
        U256 {
            limbs: [v as u64, (v >> 64) as u64, 0, 0],
        }
    }

    pub fn is_zero(self) -> bool {
        self.limbs == [0; 4]
    }

    /// The value is representable in a `u64`.
    pub fn fits_u64(self) -> bool {
        self.limbs[1] == 0 && self.limbs[2] == 0 && self.limbs[3] == 0
    }

    /// Low 64 bits. Callers must have checked [`U256::fits_u64`] when the
    /// full value matters (bounds checks rely on that).
    pub fn as_u64(self) -> u64 {
        self.limbs[0]
    }

    pub fn to_u64(self) -> Option<u64> {
        self.fits_u64().then(|| self.limbs[0])
    }

    /// Bit length: 0 for zero, else the 1-based index of the highest set bit.
    pub fn bit_len(self) -> u32 {
        for i in (0..4).rev() {
            if self.limbs[i] != 0 {
                return 64 * i as u32 + 64 - self.limbs[i].leading_zeros();
            }
        }
        0
    }

    /// A mask with the low `bits` bits set (`bits` in 0..=256).
    pub fn mask(bits: u32) -> U256 {
        debug_assert!(bits <= 256);
        if bits == 256 {
            return U256::MAX;
        }
        if bits == 0 {
            return U256::ZERO;
        }
        let limb = (bits / 64) as usize;
        let rem = bits % 64;
        let mut limbs = [0u64; 4];
        for (i, l) in limbs.iter_mut().enumerate() {
            if i < limb {
                *l = u64::MAX;
            } else if i == limb && rem > 0 {
                *l = if rem == 64 {
                    u64::MAX
                } else {
                    (1u64 << rem) - 1
                };
            }
        }
        U256 { limbs }
    }

    /// The shift amount this value denotes, clamped to the 256-bit domain.
    /// Shifts are mathematical: an amount that does not fit `u64`, or is at
    /// least 256, clears the value. No host truncation may turn a huge amount
    /// into a small one.
    pub fn shift_amount(self) -> u32 {
        match self.to_u64() {
            Some(v) if v < 256 => v as u32,
            _ => 256,
        }
    }

    /// Truncate to the low `bits` bits.
    pub fn truncate(self, bits: u32) -> U256 {
        self.and_bits(U256::mask(bits))
    }

    pub fn wrapping_add(self, o: U256) -> U256 {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            let (s, c1) = self.limbs[i].overflowing_add(o.limbs[i]);
            let (s, c2) = s.overflowing_add(carry);
            out[i] = s;
            carry = c1 as u64 + c2 as u64;
        }
        U256 { limbs: out }
    }

    /// `self - o` mod 2^256 (two's complement).
    pub fn wrapping_sub(self, o: U256) -> U256 {
        self.wrapping_add(o.complement()).wrapping_add(U256::ONE)
    }

    /// Low 256 bits of the exact product.
    pub fn wrapping_mul(self, o: U256) -> U256 {
        let mut result = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let t = self.limbs[i] as u128 * o.limbs[j] as u128 + result[i + j] as u128 + carry;
                result[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + 4;
            while carry > 0 && k < 8 {
                let t = result[k] as u128 + carry;
                result[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        U256 {
            limbs: [result[0], result[1], result[2], result[3]],
        }
    }

    /// Logical shift left by `n` bits; `n >= 256` yields zero.
    pub fn wrapping_shl(self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let limb = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        if bit == 0 {
            for i in (limb..4).rev() {
                out[i] = self.limbs[i - limb];
            }
        } else {
            for i in (limb..4).rev() {
                let hi = self.limbs[i - limb] << bit;
                let lo = if i - limb == 0 {
                    0
                } else {
                    self.limbs[i - limb - 1] >> (64 - bit)
                };
                out[i] = hi | lo;
            }
        }
        U256 { limbs: out }
    }

    /// Logical shift right by `n` bits; `n >= 256` yields zero.
    pub fn wrapping_shr(self, n: u32) -> U256 {
        if n >= 256 {
            return U256::ZERO;
        }
        let limb = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        if bit == 0 {
            out[..(4 - limb)].copy_from_slice(&self.limbs[limb..]);
        } else {
            for i in 0..(4 - limb) {
                let lo = self.limbs[i + limb] >> bit;
                let hi = if i + limb + 1 < 4 {
                    self.limbs[i + limb + 1] << (64 - bit)
                } else {
                    0
                };
                out[i] = lo | hi;
            }
        }
        U256 { limbs: out }
    }

    pub fn and_bits(self, o: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] & o.limbs[0],
                self.limbs[1] & o.limbs[1],
                self.limbs[2] & o.limbs[2],
                self.limbs[3] & o.limbs[3],
            ],
        }
    }

    pub fn or_bits(self, o: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] | o.limbs[0],
                self.limbs[1] | o.limbs[1],
                self.limbs[2] | o.limbs[2],
                self.limbs[3] | o.limbs[3],
            ],
        }
    }

    pub fn xor_bits(self, o: U256) -> U256 {
        U256 {
            limbs: [
                self.limbs[0] ^ o.limbs[0],
                self.limbs[1] ^ o.limbs[1],
                self.limbs[2] ^ o.limbs[2],
                self.limbs[3] ^ o.limbs[3],
            ],
        }
    }

    pub fn complement(self) -> U256 {
        U256 {
            limbs: [
                !self.limbs[0],
                !self.limbs[1],
                !self.limbs[2],
                !self.limbs[3],
            ],
        }
    }

    /// Truncated unsigned division and remainder. Division by zero is defined
    /// as `(0, 0)` (aligned with `design/vm-isa-spec.md` §4.1, "all arithmetic
    /// operations are total").
    pub fn div_rem(self, d: U256) -> (U256, U256) {
        if d.is_zero() {
            return (U256::ZERO, U256::ZERO);
        }
        let mut q = U256::ZERO;
        let mut r = U256::ZERO;
        for i in (0..256).rev() {
            r = r.wrapping_shl(1);
            if (self.wrapping_shr(i).limbs[0] & 1) == 1 {
                r = r.or_bits(U256::ONE);
            }
            if r >= d {
                r = r.wrapping_sub(d);
                q = q.or_bits(U256::ONE.wrapping_shl(i));
            }
        }
        (q, r)
    }

    /// Parse a base-`radix` (2..=16) unsigned literal; `None` on bad digit or
    /// overflow past 2^256-1.
    pub fn parse(s: &str, radix: u32) -> Option<U256> {
        if s.is_empty() || !(2..=16).contains(&radix) {
            return None;
        }
        let mut acc = U256::ZERO;
        for ch in s.chars() {
            let d = ch.to_digit(radix)? as u64;
            // acc = acc * radix + d, rejecting any overflow past U256::MAX.
            if acc
                > U256::MAX
                    .wrapping_sub(U256::from_u64(d))
                    .div_small(radix as u64)
            {
                return None;
            }
            acc = acc.wrapping_mul(U256::from_u64(radix as u64));
            acc = acc.wrapping_add(U256::from_u64(d));
        }
        Some(acc)
    }

    /// Exact division by a small `u64` divisor (used only in overflow checks).
    fn div_small(self, d: u64) -> U256 {
        if d == 0 {
            return U256::ZERO;
        }
        let mut out = [0u64; 4];
        let mut rem: u128 = 0;
        for i in (0..4).rev() {
            let cur = (rem << 64) | self.limbs[i] as u128;
            out[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        U256 { limbs: out }
    }

    /// Lowercase `0x`-prefixed hex, e.g. `0x1f2a`.
    pub fn to_hex(self) -> String {
        let s = format!("{:x}", self);
        format!("0x{s}")
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in (0..4).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for U256 {
    /// Decimal rendering.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return write!(f, "0");
        }
        let mut digits: Vec<u8> = Vec::new();
        let mut n = *self;
        while !n.is_zero() {
            let (q, r) = n.div_rem(U256::from_u64(10));
            digits.push(r.limbs[0] as u8);
            n = q;
        }
        for d in digits.iter().rev() {
            write!(f, "{d}")?;
        }
        Ok(())
    }
}

impl fmt::LowerHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut started = false;
        for i in (0..4).rev() {
            if started {
                write!(f, "{:016x}", self.limbs[i])?;
            } else if self.limbs[i] != 0 {
                write!(f, "{:x}", self.limbs[i])?;
                started = true;
            }
        }
        if !started {
            write!(f, "0")?;
        }
        Ok(())
    }
}

impl fmt::UpperHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut started = false;
        for i in (0..4).rev() {
            if started {
                write!(f, "{:016X}", self.limbs[i])?;
            } else if self.limbs[i] != 0 {
                write!(f, "{:X}", self.limbs[i])?;
                started = true;
            }
        }
        if !started {
            write!(f, "0")?;
        }
        Ok(())
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_sub_wrap() {
        let a = U256::MAX;
        assert_eq!(a.wrapping_add(U256::ONE), U256::ZERO);
        assert_eq!(U256::ZERO.wrapping_sub(U256::ONE), U256::MAX);
        assert_eq!(
            U256::from_u64(10).wrapping_sub(U256::from_u64(3)),
            U256::from_u64(7)
        );
    }

    #[test]
    fn mul_low_bits() {
        let a = U256::from_u128(1u128 << 100);
        let b = U256::from_u128(1u128 << 100);
        assert_eq!(a.wrapping_mul(b), U256::ONE.wrapping_shl(200));
        assert_eq!(U256::MAX.wrapping_mul(U256::MAX), U256::ONE);
    }

    #[test]
    fn shifts() {
        assert_eq!(U256::ONE.wrapping_shl(64), U256::from_u128(1u128 << 64));
        assert_eq!(U256::ONE.wrapping_shl(256), U256::ZERO);
        assert_eq!(U256::from_u128(1u128 << 64).wrapping_shr(64), U256::ONE);
        assert_eq!(U256::from_u64(0xFF).wrapping_shl(4), U256::from_u64(0xFF0));
    }

    #[test]
    fn div_rem_basic() {
        let (q, r) = U256::from_u64(100).div_rem(U256::from_u64(7));
        assert_eq!(q, U256::from_u64(14));
        assert_eq!(r, U256::from_u64(2));
        let (q, r) = U256::from_u64(5).div_rem(U256::ZERO);
        assert_eq!(q, U256::ZERO);
        assert_eq!(r, U256::ZERO);
    }

    #[test]
    fn div_rem_large() {
        let a = U256::MAX;
        let b = U256::from_u128(1u128 << 100);
        let (q, r) = a.div_rem(b);
        assert_eq!(q.wrapping_mul(b).wrapping_add(r), a);
        assert!(r < b);
    }

    #[test]
    fn parse_and_mask() {
        assert_eq!(U256::parse("ff", 16), Some(U256::from_u64(255)));
        assert_eq!(U256::parse("11111111", 2), Some(U256::from_u64(255)));
        assert_eq!(U256::parse("255", 10), Some(U256::from_u64(255)));
        assert_eq!(
            U256::parse(
                "10000000000000000000000000000000000000000000000000000000000000000",
                16
            ),
            None
        );
        assert_eq!(U256::mask(8), U256::from_u64(0xFF));
        assert_eq!(U256::mask(256), U256::MAX);
    }

    #[test]
    fn cmp() {
        assert!(U256::from_u64(1) < U256::from_u64(2));
        assert!(U256::MAX > U256::from_u128(u128::MAX));
    }

    #[test]
    fn display() {
        assert_eq!(format!("{}", U256::from_u64(255)), "255");
        assert_eq!(format!("{:x}", U256::from_u64(255)), "ff");
        assert_eq!(format!("{:X}", U256::from_u64(255)), "FF");
        assert_eq!(U256::from_u64(255).to_hex(), "0xff");
    }
}
