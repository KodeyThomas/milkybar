//! 256-bit unsigned word with the exact arithmetic `vm-isa-2` needs.
//! Limbs are little-endian `u64`s. No dependencies.
//!
//! `ADDMOD`, `MULMOD`, `CSELECT`, comparisons and shifts run in time independent of their operand values:
//! no data-dependent branch, early exit or table index, only fixed loops and masks. Their
//! division is Knuth's algorithm D in a fixed shape: the divisor is normalised by a branch-free
//! count of leading zeros, every quotient digit is estimated by a reciprocal (Möller and
//! Granlund) and corrected by mask, for a dividend of 5 or 8 limbs fixed by the caller. A shift
//! amount selects its limb offset by mask. The remaining branches test whether a divisor or
//! modulus is zero (the VM's defined result for it), so a modulus must be public.
//! Variable-time, for public operands only: `DIV`, `SDIV`, `MOD` and `SMOD` (see
//! `divrem_public`), `bit_len` and `pow2_512_mod` (public moduli) and `wrapping_pow` (the `EXP`
//! exponent, whose byte length is already priced in gas).

use std::cmp::Ordering;
use std::hint::black_box;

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
        // Variable-time: DIV/MOD operands are public (see `divrem_public`).
        let (q, r) = divrem_public(&u, &d.0);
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
        let (_, r) = divrem::<5>(&s, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    pub fn mulmod(self, o: U256, n: U256) -> U256 {
        if n.is_zero() {
            return U256::ZERO;
        }
        let w = mul_limbs(&self.0, &o.0);
        let (_, r) = divrem::<8>(&w, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    /// `self^exp mod 2^256`, `0^0 = 1`.
    /// `2^512 mod m` for a public `m > 1`; variable time in `m`.
    pub(crate) fn pow2_512_mod(m: U256) -> U256 {
        // Variable-time is fine: every caller passes a precompile's public modulus.
        let (_, r) = divrem_public(&[u64::MAX; 8], &m.0);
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

    /// `self << s` for `s < 256`: every limb offset is computed and the one for `s / 64` kept
    /// by mask.
    pub fn shift_left(self, s: u32) -> U256 {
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
        U256(r)
    }

    /// `self >> s` for `s < 256`, as [`U256::shift_left`].
    pub fn shift_right(self, s: u32) -> U256 {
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
        U256(r)
    }

    /// Arithmetic shift: a negative word is complemented, shifted and complemented back.
    pub fn sar(self, s: u32) -> U256 {
        debug_assert!(s < 256);
        let sign = U256([0u64.wrapping_sub(self.0[3] >> 63); 4]);
        (self ^ sign).shift_right(s) ^ sign
    }

    pub fn rotl(self, s: u32) -> U256 {
        let r = s % 256;
        self.shift_left(r) | self.shift_right((256 - r) % 256)
    }

    pub fn rotr(self, s: u32) -> U256 {
        let r = s % 256;
        self.shift_right(r) | self.shift_left((256 - r) % 256)
    }

    /// Signed `<`: flipping both sign bits maps two's complement order onto unsigned order.
    pub fn slt(self, o: U256) -> bool {
        let flip = U256([0, 0, 0, 1 << 63]);
        (self ^ flip) < (o ^ flip)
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

    /// `CSELECT`: `a` if `c != 0`, else `b`, by masks only (`README.md`, R6a). The mask passes
    /// through `black_box`, so LLVM cannot turn the select back into a branch or a `cmov`, and
    /// the function stays out of line so `scripts/check-ct-asm.sh` sees the copy that runs.
    #[inline(never)]
    pub fn cselect(c: U256, a: U256, b: U256) -> U256 {
        let nz = c.0[0] | c.0[1] | c.0[2] | c.0[3];
        let bit = (nz | nz.wrapping_neg()) >> 63;
        let m = black_box(0u64.wrapping_sub(bit));
        U256(std::array::from_fn(|i| b.0[i] ^ (m & (a.0[i] ^ b.0[i]))))
    }
}

/// All ones when `a == b`, without a branch.
fn eq_mask(a: u64, b: u64) -> u64 {
    let x = a ^ b;
    ((x | x.wrapping_neg()) >> 63).wrapping_sub(1)
}

/// One mask per limb offset `0..4`, all ones at `limb`. `black_box` keeps the optimiser from
/// seeing that exactly one is set and turning the masked selection back into a load indexed by
/// `limb` (measured: without it a shift by 0 and a random shift differ by about 0.15 ns).
fn offset_masks(limb: u32) -> [u64; 4] {
    black_box([0, 1, 2, 3].map(|k| eq_mask(k, u64::from(limb))))
}

/// The bits of `lower` that `<< bit` moves into the next limb: `lower >> (64 - bit)`, and 0 for
/// `bit = 0`, in two shifts so neither reaches 64.
fn carry_in(lower: u64, bit: u32) -> u64 {
    (lower >> 1) >> (63 - bit)
}

/// The bits of `upper` that `>> bit` moves into the limb below.
fn carry_out(upper: u64, bit: u32) -> u64 {
    (upper << 1) << (63 - bit)
}

/// 1 when `a < b`: the borrow out of `a - b`.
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
    fn partial_cmp(&self, o: &U256) -> Option<Ordering> {
        Some(self.cmp(o))
    }

    fn lt(&self, o: &U256) -> bool {
        borrow(self, o) == 1
    }

    fn le(&self, o: &U256) -> bool {
        borrow(o, self) == 0
    }

    fn gt(&self, o: &U256) -> bool {
        borrow(o, self) == 1
    }

    fn ge(&self, o: &U256) -> bool {
        borrow(self, o) == 0
    }
}

impl Ord for U256 {
    /// Both borrows are always computed; only the resulting `Ordering` is matched on.
    fn cmp(&self, o: &U256) -> Ordering {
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

/// `a + b + carry` and the carry out, for a `carry` of 0 or 1.
fn add_carry(a: u64, b: u64, carry: u64) -> (u64, u64) {
    let (t, c1) = a.overflowing_add(b);
    let (t, c2) = t.overflowing_add(carry);
    (t, u64::from(c1 | c2))
}

/// All ones when `a < b`.
fn lt_mask(a: u64, b: u64) -> u64 {
    0u64.wrapping_sub((u128::from(a).wrapping_sub(u128::from(b)) >> 127) as u64)
}

/// The reciprocal `floor((2^128 - 1) / d) - 2^64` of a normalised `d` (top bit set), by
/// Möller and Granlund's algorithm 3. Its 11-bit starting value comes from an 11-step restoring
/// division instead of a table, so no lookup is indexed by `d`.
fn reciprocal(d: u64) -> u64 {
    let (d0, d9, d40, d63) = (d & 1, d >> 55, (d >> 24) + 1, (d >> 1) + (d & 1));
    // v0 = floor((2^19 - 3 * 2^8) / d9); with 256 <= d9 < 512 the quotient has 11 bits.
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

/// `floor((u1 * 2^64 + u0) / d)` for a normalised `d` with reciprocal `v` and `u1 < d`
/// (Möller and Granlund's algorithm 4), both corrections applied by mask.
fn div_2by1(u1: u64, u0: u64, d: u64, v: u64) -> u64 {
    let q =
        (u128::from(v) * u128::from(u1)).wrapping_add((u128::from(u1 + 1) << 64) | u128::from(u0));
    let (mut q1, q0) = ((q >> 64) as u64, q as u64);
    let mut r = u0.wrapping_sub(q1.wrapping_mul(d));
    // `black_box` hides that `m` is all ones or zero: otherwise LLVM turns `d & m` back into
    // `cmp; jb` on x86-64 (scripts/check-ct-asm.sh).
    let m = black_box(lt_mask(q0, r));
    q1 = q1.wrapping_add(m);
    r = r.wrapping_add(d & m);
    q1.wrapping_sub(!lt_mask(r, d))
}

/// Knuth's algorithm D for a `limbs`-limb dividend `u` (4, 5 or 8, the rest zero) and a non-zero
/// `v`, in a fixed shape: `v` is shifted left by its leading zeros (counted without a branch),
/// every one of the `limbs` quotient digits is estimated from the top two limbs of the partial
/// remainder (at most 2 too large, since the divisor is normalised), and the two possible
/// add-backs always run under a mask. Returns (quotient, remainder), padded to 8 limbs.
fn divrem<const LIMBS: usize>(u: &[u64; 8], v: &[u64; 4]) -> ([u64; 8], [u64; 8]) {
    assert!(v[0] | v[1] | v[2] | v[3] != 0, "division by zero");
    let (mut shift, mut zero_above) = (0u64, u64::MAX);
    for &l in v.iter().rev() {
        shift += zero_above & u64::from(l.leading_zeros());
        zero_above &= eq_mask(l, 0);
    }
    let shift = shift as u32;
    let vn = U256(*v).shift_left(shift).0;
    // un = u << shift, over LIMBS + 4 LIMBS.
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
        // The window un[j..j + 5] is below vn * 2^64, so un[j + 4] <= d; when equal the digit
        // estimate is 2^64 - 1.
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
        // qhat is at most 2 too large: add vn and 2 vn to the window side by side and keep the
        // one that is non-negative and smallest.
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

/// Knuth's algorithm D with early exits, for public operands only: its time depends on the
/// operands' lengths and on every quotient digit. `DIV`, `SDIV`, `MOD` and `SMOD` use it, and the
/// README marks them variable-time on the host: WS14 decision 3 makes both operands of `/` and
/// `%` secret sinks in milkybar-lang (enforced once secret qualifiers land, not yet).
/// `pow2_512_mod` uses it because precompile moduli are public. Secret operands reach `ADDMOD` and `MULMOD`,
/// which use the constant-time [`divrem`].
///
/// Knuth algorithm D. `u` is up to 8 limbs, `v` is 1..=4 limbs with a
/// non-zero top significant limb somewhere. Returns (quotient, remainder),
/// both padded to 8 limbs.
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

    /// Normalised divisors: the extremes, every top-9-bit bucket, and pseudo-random words.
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

    /// The constant-time and the public division agree on quotient and remainder, for 5- and
    /// 8-limb dividends and divisors of every length, including all-ones and single-bit limbs.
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
