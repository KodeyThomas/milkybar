use std::cmp::Ordering;
use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256 {
    pub limbs: [u64; 4],
}

impl U256 {
    pub const ZERO: Self = Self { limbs: [0; 4] };
    pub const ONE: Self = Self {
        limbs: [1, 0, 0, 0],
    };
    pub const MAX: Self = Self {
        limbs: [u64::MAX; 4],
    };

    pub const fn from_u64(v: u64) -> Self {
        Self {
            limbs: [v, 0, 0, 0],
        }
    }

    pub fn from_u128(v: u128) -> Self {
        Self {
            limbs: [v as u64, (v >> 64) as u64, 0, 0],
        }
    }

    pub fn is_zero(self) -> bool {
        self.limbs == [0; 4]
    }

    pub fn fits_u64(self) -> bool {
        self.limbs[1] == 0 && self.limbs[2] == 0 && self.limbs[3] == 0
    }

    pub fn as_u64(self) -> u64 {
        self.limbs[0]
    }

    pub fn to_u64(self) -> Option<u64> {
        self.fits_u64().then(|| self.limbs[0])
    }

    pub fn bit_len(self) -> u32 {
        for i in (0..4).rev() {
            if self.limbs[i] != 0 {
                return 64 * i as u32 + 64 - self.limbs[i].leading_zeros();
            }
        }
        0
    }

    pub fn mask(bits: u32) -> Self {
        debug_assert!(bits <= 256);
        if bits == 256 {
            return Self::MAX;
        }
        if bits == 0 {
            return Self::ZERO;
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
        Self { limbs }
    }

    pub fn shift_amount(self) -> u32 {
        match self.to_u64() {
            Some(v) if v < 256 => v as u32,
            _ => 256,
        }
    }

    pub fn truncate(self, bits: u32) -> Self {
        if self.bit_len() <= bits {
            return self;
        }
        self.and_bits(Self::mask(bits))
    }

    pub fn wrapping_add(self, o: Self) -> Self {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for ((out, a), b) in out.iter_mut().zip(self.limbs).zip(o.limbs) {
            let (s, c1) = a.overflowing_add(b);
            let (s, c2) = s.overflowing_add(carry);
            *out = s;
            carry = u64::from(c1 | c2);
        }
        Self { limbs: out }
    }

    pub fn wrapping_sub(self, o: Self) -> Self {
        self.wrapping_add(o.complement()).wrapping_add(Self::ONE)
    }

    pub(crate) fn mul_wide(self, o: Self) -> (Self, Self) {
        let mut t = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let cur = u128::from(t[i + j])
                    + u128::from(self.limbs[i]) * u128::from(o.limbs[j])
                    + carry;
                t[i + j] = cur as u64;
                carry = cur >> 64;
            }
            t[i + 4] = carry as u64;
        }
        let word = |k: usize| Self {
            limbs: [t[k], t[k + 1], t[k + 2], t[k + 3]],
        };
        (word(0), word(4))
    }

    pub fn wrapping_mul(self, o: Self) -> Self {
        match (self.to_u64(), o.to_u64()) {
            (Some(a), Some(b)) => Self::from_u128(u128::from(a) * u128::from(b)),
            _ => self.mul_wide(o).0,
        }
    }

    pub fn wrapping_shl(self, n: u32) -> Self {
        if n >= 256 {
            return Self::ZERO;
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
        Self { limbs: out }
    }

    pub fn wrapping_shr(self, n: u32) -> Self {
        if n >= 256 {
            return Self::ZERO;
        }
        let limb = (n / 64) as usize;
        let bit = n % 64;
        let mut out = [0u64; 4];
        if bit == 0 {
            out[..(4 - limb)].copy_from_slice(&self.limbs[limb..]);
        } else {
            for (i, out) in out.iter_mut().enumerate().take(4 - limb) {
                let lo = self.limbs[i + limb] >> bit;
                let hi = if i + limb + 1 < 4 {
                    self.limbs[i + limb + 1] << (64 - bit)
                } else {
                    0
                };
                *out = lo | hi;
            }
        }
        Self { limbs: out }
    }

    pub fn and_bits(self, o: Self) -> Self {
        Self {
            limbs: [
                self.limbs[0] & o.limbs[0],
                self.limbs[1] & o.limbs[1],
                self.limbs[2] & o.limbs[2],
                self.limbs[3] & o.limbs[3],
            ],
        }
    }

    pub fn or_bits(self, o: Self) -> Self {
        Self {
            limbs: [
                self.limbs[0] | o.limbs[0],
                self.limbs[1] | o.limbs[1],
                self.limbs[2] | o.limbs[2],
                self.limbs[3] | o.limbs[3],
            ],
        }
    }

    pub fn xor_bits(self, o: Self) -> Self {
        Self {
            limbs: [
                self.limbs[0] ^ o.limbs[0],
                self.limbs[1] ^ o.limbs[1],
                self.limbs[2] ^ o.limbs[2],
                self.limbs[3] ^ o.limbs[3],
            ],
        }
    }

    pub fn complement(self) -> Self {
        Self {
            limbs: [
                !self.limbs[0],
                !self.limbs[1],
                !self.limbs[2],
                !self.limbs[3],
            ],
        }
    }

    pub fn div_rem(self, d: Self) -> (Self, Self) {
        match (self.to_u64(), d.to_u64()) {
            (_, Some(0)) => (Self::ZERO, Self::ZERO),
            (Some(a), Some(b)) => (Self::from_u64(a / b), Self::from_u64(a % b)),
            _ => Self::div_rem_wide(self, Self::ZERO, d),
        }
    }

    pub(crate) fn div_rem_wide(lo: Self, hi: Self, d: Self) -> (Self, Self) {
        let n = d.bit_len().div_ceil(64) as usize;
        let shift = d.limbs[n - 1].leading_zeros();
        let v = d.wrapping_shl(shift).limbs;
        let mut u = [0u64; 9];
        for (i, limb) in lo.limbs.into_iter().chain(hi.limbs).enumerate() {
            let wide = u128::from(limb) << shift;
            u[i] |= wide as u64;
            u[i + 1] = (wide >> 64) as u64;
        }
        let len = u
            .iter()
            .rposition(|&l| l != 0)
            .map_or(n, |top| (top + 1).clamp(n, 8));
        let mut q = [0u64; 9];
        for j in (0..=len - n).rev() {
            let (top, lead) = (
                u128::from(u[j + n]) << 64 | u128::from(u[j + n - 1]),
                u128::from(v[n - 1]),
            );
            let mut digit = top / lead;
            let mut rest = top - digit * lead;
            while digit >> 64 != 0
                || n > 1 && digit * u128::from(v[n - 2]) > (rest << 64 | u128::from(u[j + n - 2]))
            {
                digit -= 1;
                rest += lead;
                if rest >> 64 != 0 {
                    break;
                }
            }
            let mut borrow = 0u128;
            for i in 0..n {
                let p = digit * u128::from(v[i]) + borrow;
                let (diff, under) = u[i + j].overflowing_sub(p as u64);
                u[i + j] = diff;
                borrow = (p >> 64) + u128::from(under);
            }
            let (diff, negative) = u[j + n].overflowing_sub(borrow as u64);
            u[j + n] = diff;
            if negative {
                digit -= 1;
                let mut carry = 0u128;
                for i in 0..n {
                    let s = u128::from(u[i + j]) + u128::from(v[i]) + carry;
                    u[i + j] = s as u64;
                    carry = s >> 64;
                }
                u[j + n] = u[j + n].wrapping_add(carry as u64);
            }
            q[j] = digit as u64;
        }
        let low = |x: &[u64; 9]| Self {
            limbs: [x[0], x[1], x[2], x[3]],
        };
        (low(&q), low(&u).wrapping_shr(shift))
    }

    pub fn parse(s: &str, radix: u32) -> Option<Self> {
        if s.is_empty() || !(2..=16).contains(&radix) {
            return None;
        }
        let mut acc = Self::ZERO;
        for ch in s.chars() {
            let d = ch.to_digit(radix)? as u64;
            if acc
                > Self::MAX
                    .wrapping_sub(Self::from_u64(d))
                    .div_rem(Self::from_u64(radix as u64))
                    .0
            {
                return None;
            }
            acc = acc.wrapping_mul(Self::from_u64(radix as u64));
            acc = acc.wrapping_add(Self::from_u64(d));
        }
        Some(acc)
    }

    pub fn to_hex(self) -> String {
        let s = format!("{self:x}");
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
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_zero() {
            return write!(f, "0");
        }
        let mut digits: Vec<u8> = Vec::new();
        let mut n = *self;
        while !n.is_zero() {
            let (q, r) = n.div_rem(Self::from_u64(10));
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

    fn div_rem_bitwise(lo: U256, hi: U256, d: U256) -> (U256, U256) {
        let (mut q, mut r) = (U256::ZERO, U256::ZERO);
        for i in (0..512).rev() {
            let word = if i < 256 { lo } else { hi };
            let over = r.limbs[3] >> 63 == 1;
            r = r
                .wrapping_shl(1)
                .or_bits(word.wrapping_shr(i % 256).and_bits(U256::ONE));
            q = q.wrapping_shl(1);
            if over || r >= d {
                r = r.wrapping_sub(d);
                q = q.or_bits(U256::ONE);
            }
        }
        (q, r)
    }

    #[test]
    fn div_rem_wide_matches_bitwise_division() {
        const LIMBS: [u64; 6] = [0, 1, 2, 1 << 63, u64::MAX - 1, u64::MAX];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut limb = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            match state % 4 {
                0 => state.rotate_left(23),
                _ => LIMBS[(state >> 32) as usize % LIMBS.len()],
            }
        };
        let mut checked = 0;
        for _ in 0..20_000 {
            let [lo, hi, d] = std::array::from_fn(|_| U256 {
                limbs: std::array::from_fn(|_| limb()),
            });
            for size in [64, 128, 192, 256] {
                let d = d.truncate(size);
                if d.is_zero() {
                    continue;
                }
                assert_eq!(
                    U256::div_rem_wide(lo, hi, d),
                    div_rem_bitwise(lo, hi, d),
                    "{hi:?}:{lo:?} / {d:?}"
                );
                assert_eq!(lo.div_rem(d), div_rem_bitwise(lo, U256::ZERO, d));
                checked += 1;
            }
        }
        assert!(checked > 50_000, "{checked}");
        let (lo, hi) = (
            U256 {
                limbs: [0, 0, 0, 1 << 63],
            },
            U256 {
                limbs: [u64::MAX >> 1, 0, 0, 0],
            },
        );
        let d = U256 {
            limbs: [1, 0, 0, 1 << 63],
        };
        assert_eq!(
            U256::div_rem_wide(lo, hi, d),
            div_rem_bitwise(lo, hi, d),
            "add-back"
        );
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
