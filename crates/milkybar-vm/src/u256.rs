#![allow(clippy::needless_range_loop)]

use std::cmp::Ordering;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0; 4]);
    pub const ONE: Self = Self([1, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    pub fn from_u128(v: u128) -> Self {
        Self([v as u64, (v >> 64) as u64, 0, 0])
    }

    pub fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub fn as_u64(&self) -> Option<u64> {
        if self.0[1] | self.0[2] | self.0[3] == 0 {
            Some(self.0[0])
        } else {
            None
        }
    }

    pub fn from_be_slice(b: &[u8]) -> Self {
        debug_assert!(b.len() <= 32);
        let mut buf = [0u8; 32];
        buf[32 - b.len()..].copy_from_slice(b);
        Self::from_be_bytes(&buf)
    }

    pub fn from_be_bytes(b: &[u8; 32]) -> Self {
        let mut l = [0u64; 4];
        for (i, limb) in l.iter_mut().enumerate() {
            let o = 24 - 8 * i;
            *limb = u64::from_be_bytes(b[o..o + 8].try_into().unwrap());
        }
        Self(l)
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

    pub fn wrapping_add(self, o: Self) -> Self {
        let mut r = [0u64; 4];
        let mut c = 0u64;
        for i in 0..4 {
            let (s1, c1) = self.0[i].overflowing_add(o.0[i]);
            let (s2, c2) = s1.overflowing_add(c);
            r[i] = s2;
            c = (c1 | c2) as u64;
        }
        Self(r)
    }

    pub fn wrapping_sub(self, o: Self) -> Self {
        let mut r = [0u64; 4];
        let mut b = 0u64;
        for i in 0..4 {
            let (s1, b1) = self.0[i].overflowing_sub(o.0[i]);
            let (s2, b2) = s1.overflowing_sub(b);
            r[i] = s2;
            b = (b1 | b2) as u64;
        }
        Self(r)
    }

    pub fn wrapping_neg(self) -> Self {
        Self::ZERO.wrapping_sub(self)
    }

    pub fn mul_wide(self, o: Self) -> (Self, Self) {
        let w = mul_limbs(&self.0, &o.0);
        (
            Self([w[0], w[1], w[2], w[3]]),
            Self([w[4], w[5], w[6], w[7]]),
        )
    }

    pub fn wrapping_mul(self, o: Self) -> Self {
        self.mul_wide(o).0
    }

    pub fn mul_hi(self, o: Self) -> Self {
        self.mul_wide(o).1
    }

    pub fn div_rem(self, d: Self) -> (Self, Self) {
        debug_assert!(!d.is_zero());
        let mut u = [0u64; 8];
        u[..4].copy_from_slice(&self.0);
        let (q, r) = divrem_public(&u, &d.0);
        (
            Self([q[0], q[1], q[2], q[3]]),
            Self([r[0], r[1], r[2], r[3]]),
        )
    }

    pub fn addmod(self, o: Self, n: Self) -> Self {
        if n.is_zero() {
            return Self::ZERO;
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
        let (_, r) = divrem::<5>(&s, &n.0);
        Self([r[0], r[1], r[2], r[3]])
    }

    pub fn mulmod(self, o: Self, n: Self) -> Self {
        if n.is_zero() {
            return Self::ZERO;
        }
        let w = mul_limbs(&self.0, &o.0);
        let (_, r) = divrem::<8>(&w, &n.0);
        Self([r[0], r[1], r[2], r[3]])
    }

    pub(crate) fn pow2_512_mod(m: Self) -> Self {
        let (_, r) = divrem_public(&[u64::MAX; 8], &m.0);
        let r = Self([r[0], r[1], r[2], r[3]]).wrapping_add(Self::ONE);
        if r == m { Self::ZERO } else { r }
    }

    pub fn wrapping_pow(self, exp: Self) -> Self {
        let mut result = Self::ONE;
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

    pub fn shift_left(self, s: u32) -> Self {
        debug_assert!(s < 256);
        let (keep, bit) = (offset_masks(s / 64), s % 64);
        let mut r = [0u64; 4];
        for (k, &keep) in keep.iter().enumerate() {
            for i in k..4 {
                let carry = if i > k {
                    carry_in(self.0[i - k - 1], bit)
                } else {
                    0
                };
                r[i] |= keep & ((self.0[i - k] << bit) | carry);
            }
        }
        Self(r)
    }

    pub fn shift_right(self, s: u32) -> Self {
        debug_assert!(s < 256);
        let (keep, bit) = (offset_masks(s / 64), s % 64);
        let mut r = [0u64; 4];
        for (k, &keep) in keep.iter().enumerate() {
            for i in 0..4 - k {
                let carry = if i + k + 1 < 4 {
                    carry_out(self.0[i + k + 1], bit)
                } else {
                    0
                };
                r[i] |= keep & ((self.0[i + k] >> bit) | carry);
            }
        }
        Self(r)
    }

    pub fn sar(self, s: u32) -> Self {
        debug_assert!(s < 256);
        let sign = Self([0u64.wrapping_sub(self.0[3] >> 63); 4]);
        (self ^ sign).shift_right(s) ^ sign
    }

    pub fn rotl(self, s: u32) -> Self {
        let r = s % 256;
        self.shift_left(r) | self.shift_right((256 - r) % 256)
    }

    pub fn rotr(self, s: u32) -> Self {
        let r = s % 256;
        self.shift_right(r) | self.shift_left((256 - r) % 256)
    }

    pub fn slt(self, o: Self) -> bool {
        let flip = Self([0, 0, 0, 1 << 63]);
        (self ^ flip) < (o ^ flip)
    }

    pub fn sdiv(self, o: Self) -> Self {
        if o.is_zero() {
            return Self::ZERO;
        }
        let (na, nb) = (self.is_neg(), o.is_neg());
        let a = if na { self.wrapping_neg() } else { self };
        let b = if nb { o.wrapping_neg() } else { o };
        let (q, _) = a.div_rem(b);
        if na == nb { q } else { q.wrapping_neg() }
    }

    pub fn smod(self, o: Self) -> Self {
        if o.is_zero() {
            return Self::ZERO;
        }
        let na = self.is_neg();
        let a = if na { self.wrapping_neg() } else { self };
        let b = if o.is_neg() { o.wrapping_neg() } else { o };
        let (_, r) = a.div_rem(b);
        if na { r.wrapping_neg() } else { r }
    }

    #[inline(never)]
    pub fn cselect(c: Self, a: Self, b: Self) -> Self {
        let nz = c.0[0] | c.0[1] | c.0[2] | c.0[3];
        let bit = (nz | nz.wrapping_neg()) >> 63;
        let m = black_box(0u64.wrapping_sub(bit));
        Self(std::array::from_fn(|i| b.0[i] ^ (m & (a.0[i] ^ b.0[i]))))
    }
}

fn eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

fn offset_masks(limb: u32) -> [u64; 4] {
    black_box([0, 1, 2, 3].map(|k| eq_mask(k, u64::from(limb))))
}

fn carry_in(lower: u64, bit: u32) -> u64 {
    (lower >> 1) >> (63 - bit)
}

fn carry_out(upper: u64, bit: u32) -> u64 {
    (upper << 1) << (63 - bit)
}

fn borrow(a: &U256, b: &U256) -> u64 {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d, b1) = a.0[i].overflowing_sub(b.0[i]);
        let (_, b2) = d.overflowing_sub(borrow);
        borrow = u64::from(b1 | b2);
    }
    borrow
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }

    fn lt(&self, o: &Self) -> bool {
        borrow(self, o) == 1
    }

    fn le(&self, o: &Self) -> bool {
        borrow(o, self) == 0
    }

    fn gt(&self, o: &Self) -> bool {
        borrow(o, self) == 1
    }

    fn ge(&self, o: &Self) -> bool {
        borrow(self, o) == 0
    }
}

impl Ord for U256 {
    fn cmp(&self, o: &Self) -> Ordering {
        (borrow(o, self) as i64 - borrow(self, o) as i64).cmp(&0)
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
    type Output = Self;
    fn not(self) -> Self {
        Self([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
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

fn add_carry(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let (t, c1) = a.overflowing_add(b);
    let (t, c2) = t.overflowing_add(carry);
    (t, u64::from(c1 | c2))
}

fn lt_mask(a: u64, b: u64) -> u64 {
    0u64.wrapping_sub((u128::from(a).wrapping_sub(u128::from(b)) >> 127) as u64)
}

fn reciprocal(d: u64) -> u64 {
    let (d0, d9, d40, d63) = (d & 1, d >> 55, (d >> 24) + 1, (d >> 1) + (d & 1));
    let n = (1u64 << 19) - 3 * (1 << 8);
    let (mut rem, mut v0) = (n >> 11, 0u64);
    for i in (0..11).rev() {
        rem = (rem << 1) | ((n >> i) & 1);
        let ge = !lt_mask(rem, d9);
        rem -= d9 & ge;
        v0 |= (ge & 1) << i;
    }
    let v1 = (v0 << 11) - ((v0 * v0 * d40) >> 40) - 1;
    let v2 = (v1 << 13) + ((v1 * ((1 << 60) - v1 * d40)) >> 47);
    let e = ((v2 >> 1) & 0u64.wrapping_sub(d0)).wrapping_sub(v2.wrapping_mul(d63));
    let v3 = (v2 << 31).wrapping_add(((u128::from(v2) * u128::from(e)) >> 65) as u64);
    let p = u128::from(v3) * u128::from(d) + u128::from(d);
    v3.wrapping_sub(((p >> 64) as u64).wrapping_add(d))
}

fn div_2by1(u1: u64, u0: u64, d: u64, v: u64) -> u64 {
    let q =
        (u128::from(v) * u128::from(u1)).wrapping_add((u128::from(u1 + 1) << 64) | u128::from(u0));
    let (mut q1, q0) = ((q >> 64) as u64, q as u64);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    let m = black_box(lt_mask(q0, r));
    q1 = q1.wrapping_add(m);
    r = r.wrapping_add(d & m);
    q1.wrapping_sub(!lt_mask(r, d))
}

fn divrem<const LIMBS: usize>(u: &[u64; 8], v: &[u64; 4]) -> ([u64; 8], [u64; 8]) {
    assert!(v[0] | v[1] | v[2] | v[3] != 0, "division by zero");
    let (mut shift, mut zero_above) = (0u64, u64::MAX);
    for &l in v.iter().rev() {
        shift += zero_above & u64::from(l.leading_zeros());
        zero_above &= eq_mask(l, 0);
    }
    let shift = shift as u32;
    let vn = U256(*v).shift_left(shift).0;
    let (keep, bit) = (offset_masks(shift / 64), shift % 64);
    let mut un = [0u64; 12];
    for (k, &keep) in keep.iter().enumerate() {
        for i in k..LIMBS + 4 {
            let lo = if i - k < LIMBS { u[i - k] << bit } else { 0 };
            let carry = if i > k && i - k - 1 < LIMBS {
                carry_in(u[i - k - 1], bit)
            } else {
                0
            };
            un[i] |= keep & (lo | carry);
        }
    }
    let v1 = [vn[0], vn[1], vn[2], vn[3], 0];
    let v2 = [
        vn[0] << 1,
        (vn[1] << 1) | (vn[0] >> 63),
        (vn[2] << 1) | (vn[1] >> 63),
        (vn[3] << 1) | (vn[2] >> 63),
        vn[3] >> 63,
    ];
    let (d, rec) = (vn[3], reciprocal(vn[3]));
    let mut q = [0u64; 8];
    for j in (0..LIMBS).rev() {
        let top = eq_mask(un[j + 4], d);
        let mut qhat = div_2by1(un[j + 4] & !top, un[j + 3], d, rec) | top;
        let (mut borrow, mut carry) = (0u64, 0u64);
        for i in 0..5 {
            let p =
                u128::from(qhat) * u128::from(if i < 4 { vn[i] } else { 0 }) + u128::from(carry);
            carry = (p >> 64) as u64;
            let (t, b1) = un[j + i].overflowing_sub(p as u64);
            let (t, b2) = t.overflowing_sub(borrow);
            (un[j + i], borrow) = (t, u64::from(b1 | b2));
        }
        let (mut r1, mut r2, mut c1, mut c2) = ([0u64; 5], [0u64; 5], 0u64, 0u64);
        for i in 0..5 {
            (r1[i], c1) = add_carry(un[j + i], v1[i], c1);
            (r2[i], c2) = add_carry(un[j + i], v2[i], c2);
        }
        let (once, twice) = (borrow & c1, borrow & (c1 ^ 1));
        let (m1, m2) = (0u64.wrapping_sub(once), 0u64.wrapping_sub(twice));
        for i in 0..5 {
            un[j + i] = (un[j + i] & !(m1 | m2)) | (r1[i] & m1) | (r2[i] & m2);
        }
        qhat = qhat.wrapping_sub(once + 2 * twice);
        q[j] = qhat;
    }
    let r = U256([un[0], un[1], un[2], un[3]]).shift_right(shift);
    let mut rem = [0u64; 8];
    rem[..4].copy_from_slice(&r.0);
    (q, rem)
}

fn divrem_public(u: &[u64; 8], v: &[u64; 4]) -> ([u64; 8], [u64; 8]) {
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

#[cfg(test)]
mod tests {
    use super::{div_2by1, divrem, divrem_public, reciprocal};

    fn divisors() -> Vec<u64> {
        let mut d = vec![1 << 63, u64::MAX, (1 << 63) + 1, u64::MAX - 1];
        d.extend((256..512u64).flat_map(|t| [t << 55, (t << 55) | ((1 << 55) - 1)]));
        let mut x = 0x2545_F491_4F6C_DD1Du64;
        d.extend((0..20_000).map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x | 1 << 63
        }));
        d
    }

    #[test]
    fn reciprocal_is_exact() {
        for d in divisors() {
            let want = (u128::MAX / u128::from(d) - (1 << 64)) as u64;
            assert_eq!(reciprocal(d), want, "d = {d:#x}");
        }
    }

    #[test]
    fn two_by_one_division_is_exact() {
        for (i, d) in divisors().into_iter().enumerate() {
            let v = reciprocal(d);
            let k = i as u64;
            for u1 in [
                0,
                1,
                d - 1,
                d >> 1,
                k.wrapping_mul(0x9E37_79B9_7F4A_7C15) % d,
            ] {
                for u0 in [0, u64::MAX, k.wrapping_mul(0xBF58_476D_1CE4_E5B9)] {
                    let n = (u128::from(u1) << 64) | u128::from(u0);
                    assert_eq!(u128::from(div_2by1(u1, u0, d, v)), n / u128::from(d));
                }
            }
        }
    }

    #[test]
    fn constant_time_division_matches_public() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            match x % 8 {
                0 => 0,
                1 => u64::MAX,
                2 => 1 << (x >> 58),
                _ => x,
            }
        };
        for i in 0..20_000 {
            let mut v = [next(), next(), next(), next()];
            for l in v.iter_mut().skip(4 - i % 4) {
                *l = 0;
            }
            if v == [0; 4] {
                v[0] = 1;
            }
            let mut u = [0u64; 8];
            u.iter_mut().for_each(|l| *l = next());
            assert_eq!(
                divrem::<8>(&u, &v),
                divrem_public(&u, &v),
                "u {u:x?} v {v:x?}"
            );
            u[5..].fill(0);
            u[4] &= 1;
            assert_eq!(
                divrem::<5>(&u, &v),
                divrem_public(&u, &v),
                "u {u:x?} v {v:x?}"
            );
        }
    }
}
