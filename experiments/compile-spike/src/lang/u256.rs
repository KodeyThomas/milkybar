//! Fixed-width 256-bit unsigned integer used by every tier.
//! Limbs are little-endian: `limbs[0]` is bits 0..64.
//!
//! All arithmetic is wrapping modulo 2^256. Shifts and rotates mask the shift
//! amount to the low 8 bits (0..=255), matching the semantics of the toy
//! language. This exact source file is copied into transpiled (S3) crates so
//! that u256 semantics cannot diverge between the host and generated code.

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

impl std::fmt::Debug for U256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "U256(0x{:016x}{:016x}{:016x}{:016x})", self.0[3], self.0[2], self.0[1], self.0[0])
    }
}

impl PartialOrd for U256 {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    #[inline]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let a = self.0;
        let b = other.0;
        if a[3] != b[3] {
            return a[3].cmp(&b[3]);
        }
        if a[2] != b[2] {
            return a[2].cmp(&b[2]);
        }
        if a[1] != b[1] {
            return a[1].cmp(&b[1]);
        }
        a[0].cmp(&b[0])
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const MAX: U256 = U256([u64::MAX; 4]);

    pub const fn from_u64(v: u64) -> U256 {
        U256([v, 0, 0, 0])
    }

    pub const fn from_limbs(limbs: [u64; 4]) -> U256 {
        U256(limbs)
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }

    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 != 0
    }

    #[inline]
    pub fn low_u64(&self) -> u64 {
        self.0[0]
    }

    #[inline]
    pub fn low_u32(&self) -> u32 {
        self.0[0] as u32
    }

    #[inline]
    pub fn wrapping_add(self, o: U256) -> U256 {
        let a = self.0;
        let b = o.0;
        let (r0, c0) = a[0].overflowing_add(b[0]);
        let (s1, c1a) = a[1].overflowing_add(b[1]);
        let (r1, c1b) = s1.overflowing_add(c0 as u64);
        let c1 = (c1a | c1b) as u64;
        let (s2, c2a) = a[2].overflowing_add(b[2]);
        let (r2, c2b) = s2.overflowing_add(c1);
        let c2 = (c2a | c2b) as u64;
        let (s3, c3a) = a[3].overflowing_add(b[3]);
        let (r3, _) = s3.overflowing_add(c2);
        let _ = c3a;
        U256([r0, r1, r2, r3])
    }

    #[inline]
    pub fn wrapping_sub(self, o: U256) -> U256 {
        let a = self.0;
        let b = o.0;
        let (r0, b0) = a[0].overflowing_sub(b[0]);
        let (s1, b1a) = a[1].overflowing_sub(b[1]);
        let (r1, b1b) = s1.overflowing_sub(b0 as u64);
        let b1 = (b1a | b1b) as u64;
        let (s2, b2a) = a[2].overflowing_sub(b[2]);
        let (r2, b2b) = s2.overflowing_sub(b1);
        let b2 = (b2a | b2b) as u64;
        let (s3, _) = a[3].overflowing_sub(b[3]);
        let (r3, _) = s3.overflowing_sub(b2);
        U256([r0, r1, r2, r3])
    }

    #[inline]
    pub fn wrapping_mul(self, o: U256) -> U256 {
        let a = self.0;
        let b = o.0;
        if (a[1] | a[2] | a[3]) == 0 {
            let x = a[0] as u128;
            let p0 = x * b[0] as u128;
            let p1 = x * b[1] as u128 + (p0 >> 64);
            let p2 = x * b[2] as u128 + (p1 >> 64);
            let p3 = x * b[3] as u128 + (p2 >> 64);
            return U256([p0 as u64, p1 as u64, p2 as u64, p3 as u64]);
        }
        if (b[1] | b[2] | b[3]) == 0 {
            let x = b[0] as u128;
            let p0 = x * a[0] as u128;
            let p1 = x * a[1] as u128 + (p0 >> 64);
            let p2 = x * a[2] as u128 + (p1 >> 64);
            let p3 = x * a[3] as u128 + (p2 >> 64);
            return U256([p0 as u64, p1 as u64, p2 as u64, p3 as u64]);
        }
        let mut r = [0u64; 4];
        for i in 0..4 {
            let ai = a[i] as u128;
            let mut carry: u128 = 0;
            for j in 0..(4 - i) {
                let t = r[i + j] as u128 + ai * b[j] as u128 + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
        }
        U256(r)
    }

    #[inline]
    pub fn bitand(self, o: U256) -> U256 {
        U256([self.0[0] & o.0[0], self.0[1] & o.0[1], self.0[2] & o.0[2], self.0[3] & o.0[3]])
    }

    #[inline]
    pub fn bitor(self, o: U256) -> U256 {
        U256([self.0[0] | o.0[0], self.0[1] | o.0[1], self.0[2] | o.0[2], self.0[3] | o.0[3]])
    }

    #[inline]
    pub fn bitxor(self, o: U256) -> U256 {
        U256([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1], self.0[2] ^ o.0[2], self.0[3] ^ o.0[3]])
    }

    #[inline]
    pub fn bitnot(self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    #[inline]
    fn shl_raw(self, k: u32) -> U256 {
        if k == 0 {
            return self;
        }
        if k >= 256 {
            return U256::ZERO;
        }
        let limb = (k >> 6) as usize;
        let bit = k & 63;
        let a = self.0;
        let mut r = [0u64; 4];
        if bit == 0 {
            match limb {
                1 => {
                    r[1] = a[0];
                    r[2] = a[1];
                    r[3] = a[2];
                }
                2 => {
                    r[2] = a[0];
                    r[3] = a[1];
                }
                3 => {
                    r[3] = a[0];
                }
                _ => {}
            }
            return U256(r);
        }
        let inv = 64 - bit;
        match limb {
            0 => {
                r[0] = a[0] << bit;
                r[1] = (a[1] << bit) | (a[0] >> inv);
                r[2] = (a[2] << bit) | (a[1] >> inv);
                r[3] = (a[3] << bit) | (a[2] >> inv);
            }
            1 => {
                r[1] = a[0] << bit;
                r[2] = (a[1] << bit) | (a[0] >> inv);
                r[3] = (a[2] << bit) | (a[1] >> inv);
            }
            2 => {
                r[2] = a[0] << bit;
                r[3] = (a[1] << bit) | (a[0] >> inv);
            }
            _ => {
                r[3] = a[0] << bit;
            }
        }
        U256(r)
    }

    #[inline]
    fn shr_raw(self, k: u32) -> U256 {
        if k == 0 {
            return self;
        }
        if k >= 256 {
            return U256::ZERO;
        }
        let limb = (k >> 6) as usize;
        let bit = k & 63;
        let a = self.0;
        let mut r = [0u64; 4];
        if bit == 0 {
            match limb {
                1 => {
                    r[0] = a[1];
                    r[1] = a[2];
                    r[2] = a[3];
                }
                2 => {
                    r[0] = a[2];
                    r[1] = a[3];
                }
                3 => {
                    r[0] = a[3];
                }
                _ => {}
            }
            return U256(r);
        }
        let inv = 64 - bit;
        match limb {
            0 => {
                r[0] = (a[0] >> bit) | (a[1] << inv);
                r[1] = (a[1] >> bit) | (a[2] << inv);
                r[2] = (a[2] >> bit) | (a[3] << inv);
                r[3] = a[3] >> bit;
            }
            1 => {
                r[0] = (a[1] >> bit) | (a[2] << inv);
                r[1] = (a[2] >> bit) | (a[3] << inv);
                r[2] = a[3] >> bit;
            }
            2 => {
                r[0] = (a[2] >> bit) | (a[3] << inv);
                r[1] = a[3] >> bit;
            }
            _ => {
                r[0] = a[3] >> bit;
            }
        }
        U256(r)
    }

    /// Shift left; low 8 bits of `k` are the shift amount (0..=255).
    #[inline]
    pub fn wrapping_shl(self, k: U256) -> U256 {
        self.shl_raw((k.low_u64() & 255) as u32)
    }

    /// Shift right; low 8 bits of `k` are the shift amount (0..=255).
    #[inline]
    pub fn wrapping_shr(self, k: U256) -> U256 {
        self.shr_raw((k.low_u64() & 255) as u32)
    }

    #[inline]
    pub fn rotl(self, k: U256) -> U256 {
        let s = (k.low_u64() & 255) as u32;
        if s == 0 {
            self
        } else {
            self.shl_raw(s).bitor(self.shr_raw(256 - s))
        }
    }

    #[inline]
    pub fn rotr(self, k: U256) -> U256 {
        let s = (k.low_u64() & 255) as u32;
        if s == 0 {
            self
        } else {
            self.shr_raw(s).bitor(self.shl_raw(256 - s))
        }
    }

    /// Full 512-bit schoolbook product, little-endian limbs 0..8.
    pub fn mul_wide(self, o: U256) -> [u64; 8] {
        let mut r = [0u64; 8];
        for i in 0..4 {
            let mut carry: u128 = 0;
            for j in 0..4 {
                let t = r[i + j] as u128 + (self.0[i] as u128) * (o.0[j] as u128) + carry;
                r[i + j] = t as u64;
                carry = t >> 64;
            }
            r[i + 4] = carry as u64;
        }
        r
    }

    #[inline]
    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let l = |i: usize| u64::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3], b[i + 4], b[i + 5], b[i + 6], b[i + 7]]);
        U256([l(0), l(8), l(16), l(24)])
    }

    #[inline]
    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        let a = self.0;
        let write = |out: &mut [u8; 32], off: usize, v: u64| {
            let b = v.to_le_bytes();
            out[off..off + 8].copy_from_slice(&b);
        };
        write(&mut out, 0, a[0]);
        write(&mut out, 8, a[1]);
        write(&mut out, 16, a[2]);
        write(&mut out, 24, a[3]);
        out
    }

    #[inline]
    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = b[31 - i];
        }
        U256::from_le_bytes(&le)
    }

    #[inline]
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let le = self.to_le_bytes();
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = le[31 - i];
        }
        out
    }

    pub fn parse_decimal(s: &str) -> Option<U256> {
        let mut v = U256::ZERO;
        if s.is_empty() {
            return None;
        }
        for ch in s.chars() {
            let d = ch.to_digit(10)? as u64;
            v = v.wrapping_mul(U256::from_u64(10)).wrapping_add(U256::from_u64(d));
        }
        Some(v)
    }

    pub fn parse_hex(s: &str) -> Option<U256> {
        let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
        if s.is_empty() || s.len() > 64 {
            return None;
        }
        let mut v = U256::ZERO;
        for ch in s.chars() {
            let d = ch.to_digit(16)? as u64;
            v = v.shl_raw(4).bitor(U256::from_u64(d));
        }
        Some(v)
    }

    pub fn fits_u8(&self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 && self.0[0] <= u8::MAX as u64
    }

    pub fn fits_u32(&self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0 && self.0[0] <= u32::MAX as u64
    }

    pub fn fits_u64(&self) -> bool {
        self.0[1] == 0 && self.0[2] == 0 && self.0[3] == 0
    }
}

/// Reduce a 512-bit little-endian value modulo a 256-bit modulus.
/// Modulus zero returns zero (EVM ADDMOD/MULMOD convention).
pub fn mod_512(r: [u64; 8], m: U256) -> U256 {
    if m.is_zero() {
        return U256::ZERO;
    }
    let mut rem = U256::ZERO;
    for i in (0..512).rev() {
        let carry = rem.0[3] >> 63 != 0;
        rem = U256([rem.0[0] << 1, (rem.0[1] << 1) | (rem.0[0] >> 63), (rem.0[2] << 1) | (rem.0[1] >> 63), (rem.0[3] << 1) | (rem.0[2] >> 63)]);
        let bit = (r[i / 64] >> (i % 64)) & 1;
        rem.0[0] |= bit;
        if carry || rem >= m {
            rem = rem.wrapping_sub(m);
        }
    }
    rem
}

pub fn mulmod(a: U256, b: U256, n: U256) -> U256 {
    if n.is_zero() {
        return U256::ZERO;
    }
    mod_512(a.mul_wide(b), n)
}

pub fn addmod(a: U256, b: U256, n: U256) -> U256 {
    if n.is_zero() {
        return U256::ZERO;
    }
    let mut r = [0u64; 8];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = a.0[i] as u128 + b.0[i] as u128 + carry;
        r[i] = s as u64;
        carry = s >> 64;
    }
    r[4] = (carry & 1) as u64;
    mod_512(r, n)
}

impl std::ops::Add for U256 {
    type Output = U256;
    fn add(self, o: U256) -> U256 {
        self.wrapping_add(o)
    }
}

impl std::ops::Sub for U256 {
    type Output = U256;
    fn sub(self, o: U256) -> U256 {
        self.wrapping_sub(o)
    }
}

impl std::ops::Mul for U256 {
    type Output = U256;
    fn mul(self, o: U256) -> U256 {
        self.wrapping_mul(o)
    }
}

pub const SECP256K1_P: U256 = U256([0xFFFFFFFEFFFFFC2F, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF]);

pub fn add_with_carry(a: U256, b: U256) -> (U256, bool) {
    let mut r = [0u64; 4];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = a.0[i] as u128 + b.0[i] as u128 + carry;
        r[i] = s as u64;
        carry = s >> 64;
    }
    (U256(r), carry != 0)
}

/// Fast (a * b) mod p for secp256k1 p = 2^256 - 2^32 - 977.
pub fn secp256k1_mulmod(a: U256, b: U256) -> U256 {
    let w = a.mul_wide(b);
    let lo = U256([w[0], w[1], w[2], w[3]]);
    let hi = U256([w[4], w[5], w[6], w[7]]);
    let m977 = hi.mul_wide(U256::from_u64(977));
    let sh = [
        hi.0[0] << 32,
        (hi.0[1] << 32) | (hi.0[0] >> 32),
        (hi.0[2] << 32) | (hi.0[1] >> 32),
        (hi.0[3] << 32) | (hi.0[2] >> 32),
        hi.0[3] >> 32,
    ];
    let mut acc = [0u64; 5];
    let mut carry: u128 = 0;
    for i in 0..5 {
        let lo_i = if i < 4 { lo.0[i] as u128 } else { 0 };
        let m_i = m977[i] as u128;
        let s = lo_i + m_i + sh[i] as u128 + carry;
        acc[i] = s as u64;
        carry = s >> 64;
    }
    debug_assert!(carry == 0);
    let wlo = U256([acc[0], acc[1], acc[2], acc[3]]);
    let whi = acc[4] as u128;
    let hc = whi * ((1u128 << 32) + 977);
    let hc_lo = hc as u64;
    let hc_hi = (hc >> 64) as u64;
    let (mut r, mut carry_out) = add_with_carry(wlo, U256([hc_lo, hc_hi, 0, 0]));
    while carry_out {
        let (r2, c2) = add_with_carry(r, U256([0x1_0000_03D1, 0, 0, 0]));
        r = r2;
        carry_out = c2;
    }
    if r >= SECP256K1_P {
        r = r.wrapping_sub(SECP256K1_P);
    }
    r
}
