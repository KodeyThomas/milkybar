//! 256-bit unsigned word with the exact arithmetic `vm-isa-1` needs.
//! Limbs are little-endian `u64`s. No dependencies.

use std::cmp::Ordering;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    pub fn from_u128(v: u128) -> U256 {
        U256([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    /// Some(v) when the word fits in a u64.
    pub fn as_u64(&self) -> Option<u64> {
        if self.0[1] | self.0[2] | self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    pub fn from_be_slice(b: &[u8]) -> U256 {
        debug_assert!(b.len() <= 32);
        let mut buf = [0u8; 32];
        buf[32 - b.len()..].copy_from_slice(b);
        U256::from_be_bytes(&buf)
    }

    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let o = 24 - 8 * i;
            *limb = u64::from_be_bytes(b[o..o + 8].try_into().unwrap());
        }
        U256(l)
    }

    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            let o = 24 - 8 * i;
            b[o..o + 8].copy_from_slice(&limb.to_be_bytes());
        }
        b
    }

    pub fn bit_len(&self) -> u32 {
        for i in (0..4).rev() {
            if self.0[i] != 0 {
                return 64 * i as u32 + (64 - self.0[i].leading_zeros());
            }
        }
        0
    }

    pub fn is_neg(&self) -> bool {
        self.0[3] >> 63 == 1
    }

    pub fn wrapping_add(self, o: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut c = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(o.0[i]);
            let (s2, c2) = s1.overflowing_add(c);
            r[i] = s2;
            c = (c1 | c2) as u64;
        }
        U256(r)
    }

    pub fn wrapping_sub(self, o: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut b = 0u64;
        for i in 0..4 {
            let (s1, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (s2, b2) = s1.overflowing_sub(b);
            r[i] = s2;
            b = (b1 | b2) as u64;
        }
        U256(r)
    }

    pub fn wrapping_neg(self) -> U256 {
        U256::ZERO.wrapping_sub(self)
    }

    /// Exact 512-bit product as (low, high).
    pub fn mul_wide(self, o: U256) -> (U256, U256) {
        let w = mul_limbs(&self.0, &o.0);
        (
            U256([w[0], w[1], w[2], w[3]]),
            U256([w[4], w[5], w[6], w[7]]),
        )
    }

    pub fn wrapping_mul(self, o: U256) -> U256 {
        self.mul_wide(o).0
    }

    pub fn mul_hi(self, o: U256) -> U256 {
        self.mul_wide(o).1
    }

    /// Unsigned (quotient, remainder); divisor must be non-zero.
    pub fn div_rem(self, d: U256) -> (U256, U256) {
        debug_assert!(!d.is_zero());
        let mut u = [0u64; 8];
        u[..4].copy_from_slice(&self.0);
        let (q, r) = divrem(&u, &d.0);
        (
            U256([q[0], q[1], q[2], q[3]]),
            U256([r[0], r[1], r[2], r[3]]),
        )
    }

    pub fn addmod(self, o: U256, n: U256) -> U256 {
        if n.is_zero() {
            return U256::ZERO;
        }
        let mut s = [0u64; 8];
        let mut c = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(o.0[i]);
            let (s2, c2) = s1.overflowing_add(c);
            s[i] = s2;
            c = (c1 | c2) as u64;
        }
        s[4] = c;
        let (_, r) = divrem(&s, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    pub fn mulmod(self, o: U256, n: U256) -> U256 {
        if n.is_zero() {
            return U256::ZERO;
        }
        let w = mul_limbs(&self.0, &o.0);
        let (_, r) = divrem(&w, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    /// `self^exp mod 2^256`, `0^0 = 1`.
    /// `2^512 mod m` for a public `m > 1`; variable time in `m`.
    pub(crate) fn pow2_512_mod(m: U256) -> U256 {
        let (_, r) = divrem(&[u64::MAX; 8], &m.0);
        let r = U256([r[0], r[1], r[2], r[3]]).wrapping_add(U256::ONE);
        if r == m { U256::ZERO } else { r }
    }

    pub fn wrapping_pow(self, exp: U256) -> U256 {
        let mut result = U256::ONE;
        let mut base = self;
        let bits = exp.bit_len();
        for i in 0..bits {
            if (exp.0[(i / 64) as usize] >> (i % 64)) & 1 == 1 {
                result = result.wrapping_mul(base);
            }
            base = base.wrapping_mul(base);
        }
        result
    }

    pub fn shift_left(self, s: u32) -> U256 {
        debug_assert!(s < 256);
        let (limb, bit) = ((s / 64) as usize, s % 64);
        let mut r = [0u64; 4];
        for i in limb..4 {
            r[i] = self.0[i - limb] << bit;
            if bit != 0 && i > limb {
                r[i] |= self.0[i - limb - 1] >> (64 - bit);
            }
        }
        U256(r)
    }

    pub fn shift_right(self, s: u32) -> U256 {
        debug_assert!(s < 256);
        let (limb, bit) = ((s / 64) as usize, s % 64);
        let mut r = [0u64; 4];
        for i in 0..4 - limb {
            r[i] = self.0[i + limb] >> bit;
            if bit != 0 && i + limb + 1 < 4 {
                r[i] |= self.0[i + limb + 1] << (64 - bit);
            }
        }
        U256(r)
    }

    pub fn sar(self, s: u32) -> U256 {
        debug_assert!(s < 256);
        if !self.is_neg() {
            return self.shift_right(s);
        }
        if s == 0 {
            return self;
        }
        self.shift_right(s) | U256::MAX.shift_left(256 - s)
    }

    pub fn rotl(self, s: u32) -> U256 {
        let r = s % 256;
        if r == 0 {
            self
        } else {
            self.shift_left(r) | self.shift_right(256 - r)
        }
    }

    pub fn rotr(self, s: u32) -> U256 {
        let r = s % 256;
        if r == 0 {
            self
        } else {
            self.shift_right(r) | self.shift_left(256 - r)
        }
    }

    pub fn slt(self, o: U256) -> bool {
        match (self.is_neg(), o.is_neg()) {
            (true, false) => true,
            (false, true) => false,
            _ => self < o,
        }
    }

    /// Signed division truncating toward zero; `-2^255 / -1 = -2^255`.
    pub fn sdiv(self, o: U256) -> U256 {
        if o.is_zero() {
            return U256::ZERO;
        }
        let (na, nb) = (self.is_neg(), o.is_neg());
        let a = if na { self.wrapping_neg() } else { self };
        let b = if nb { o.wrapping_neg() } else { o };
        let (q, _) = a.div_rem(b);
        if na != nb { q.wrapping_neg() } else { q }
    }

    /// Signed remainder with the sign of the dividend.
    pub fn smod(self, o: U256) -> U256 {
        if o.is_zero() {
            return U256::ZERO;
        }
        let na = self.is_neg();
        let a = if na { self.wrapping_neg() } else { self };
        let b = if o.is_neg() { o.wrapping_neg() } else { o };
        let (_, r) = a.div_rem(b);
        if na { r.wrapping_neg() } else { r }
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &U256) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Ord for U256 {
    fn cmp(&self, o: &U256) -> Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&o.0[i]) {
                Ordering::Equal => {}
                x => return x,
            }
        }
        Ordering::Equal
    }
}

macro_rules! bitop {
    ($tr:ident, $f:ident, $op:tt) => {
        impl std::ops::$tr for U256 {
            type Output = U256;
            fn $f(self, o: U256) -> U256 {
                U256([self.0[0] $op o.0[0], self.0[1] $op o.0[1], self.0[2] $op o.0[2], self.0[3] $op o.0[3]])
            }
        }
    };
}
bitop!(BitAnd, bitand, &);
bitop!(BitOr, bitor, |);
bitop!(BitXor, bitxor, ^);

impl std::ops::Not for U256 {
    type Output = U256;
    fn not(self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }
}

fn mul_limbs(a: &[u64; 4], b: &[u64; 4]) -> [u64; 8] {
    let mut r = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let t = a[i] as u128 * b[j] as u128 + r[i + j] as u128 + carry;
            r[i + j] = t as u64;
            carry = t >> 64;
        }
        r[i + 4] = carry as u64;
    }
    r
}

/// Knuth algorithm D. `u` is up to 8 limbs, `v` is 1..=4 limbs with a
/// non-zero top significant limb somewhere. Returns (quotient, remainder),
/// both padded to 8 limbs.
fn divrem(u: &[u64; 8], v: &[u64; 4]) -> ([u64; 8], [u64; 8]) {
    let mut n = 4;
    while n > 0 && v[n - 1] == 0 {
        n -= 1;
    }
    assert!(n > 0, "division by zero");
    let mut m = 8;
    while m > 0 && u[m - 1] == 0 {
        m -= 1;
    }
    let mut q = [0u64; 8];
    let mut r = [0u64; 8];
    if m < n {
        r[..m].copy_from_slice(&u[..m]);
        return (q, r);
    }
    if n == 1 {
        let d = v[0] as u128;
        let mut rem = 0u128;
        for i in (0..m).rev() {
            let cur = (rem << 64) | u[i] as u128;
            q[i] = (cur / d) as u64;
            rem = cur % d;
        }
        r[0] = rem as u64;
        return (q, r);
    }
    let s = v[n - 1].leading_zeros();
    let mut vn = [0u64; 4];
    let mut un = [0u64; 9];
    if s == 0 {
        vn[..n].copy_from_slice(&v[..n]);
        un[..m].copy_from_slice(&u[..m]);
    } else {
        for i in (1..n).rev() {
            vn[i] = (v[i] << s) | (v[i - 1] >> (64 - s));
        }
        vn[0] = v[0] << s;
        un[m] = u[m - 1] >> (64 - s);
        for i in (1..m).rev() {
            un[i] = (u[i] << s) | (u[i - 1] >> (64 - s));
        }
        un[0] = u[0] << s;
    }
    let base: u128 = 1 << 64;
    for j in (0..=(m - n)).rev() {
        let num = ((un[j + n] as u128) << 64) | un[j + n - 1] as u128;
        let mut qhat = num / vn[n - 1] as u128;
        let mut rhat = num % vn[n - 1] as u128;
        while qhat >= base || qhat * vn[n - 2] as u128 > ((rhat << 64) | un[j + n - 2] as u128) {
            qhat -= 1;
            rhat += vn[n - 1] as u128;
            if rhat >= base {
                break;
            }
        }
        let mut borrow = 0i128;
        let mut carry = 0u128;
        for i in 0..n {
            let p = qhat * vn[i] as u128 + carry;
            carry = p >> 64;
            let t = un[i + j] as i128 - borrow - (p as u64) as i128;
            un[i + j] = t as u64;
            borrow = if t < 0 { 1 } else { 0 };
        }
        let t = un[j + n] as i128 - borrow - carry as i128;
        un[j + n] = t as u64;
        if t < 0 {
            qhat -= 1;
            let mut c = 0u128;
            for i in 0..n {
                let s2 = un[i + j] as u128 + vn[i] as u128 + c;
                un[i + j] = s2 as u64;
                c = s2 >> 64;
            }
            un[j + n] = un[j + n].wrapping_add(c as u64);
        }
        q[j] = qhat as u64;
    }
    if s == 0 {
        r[..n].copy_from_slice(&un[..n]);
    } else {
        for i in 0..n {
            r[i] = (un[i] >> s) | (un[i + 1] << (64 - s));
        }
    }
    (q, r)
}
