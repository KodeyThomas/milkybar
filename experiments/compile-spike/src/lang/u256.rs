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
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => {}
                ord => return ord,
            }
        }
        std::cmp::Ordering::Equal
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

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    pub fn bit(&self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 != 0
    }

    pub fn low_u64(&self) -> u64 {
        self.0[0]
    }

    pub fn low_u32(&self) -> u32 {
        self.0[0] as u32
    }

    pub fn wrapping_add(self, o: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let s = self.0[i] as u128 + o.0[i] as u128 + carry;
            r[i] = s as u64;
            carry = s >> 64;
        }
        U256(r)
    }

    pub fn wrapping_sub(self, o: U256) -> U256 {
        let mut r = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            let a = self.0[i] as u128;
            let b = o.0[i] as u128 + borrow;
            if a >= b {
                r[i] = (a - b) as u64;
                borrow = 0;
            } else {
                r[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        U256(r)
    }

    pub fn wrapping_mul(self, o: U256) -> U256 {
        let w = self.mul_wide(o);
        U256([w[0], w[1], w[2], w[3]])
    }

    pub fn bitand(self, o: U256) -> U256 {
        U256([self.0[0] & o.0[0], self.0[1] & o.0[1], self.0[2] & o.0[2], self.0[3] & o.0[3]])
    }

    pub fn bitor(self, o: U256) -> U256 {
        U256([self.0[0] | o.0[0], self.0[1] | o.0[1], self.0[2] | o.0[2], self.0[3] | o.0[3]])
    }

    pub fn bitxor(self, o: U256) -> U256 {
        U256([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1], self.0[2] ^ o.0[2], self.0[3] ^ o.0[3]])
    }

    pub fn bitnot(self) -> U256 {
        U256([!self.0[0], !self.0[1], !self.0[2], !self.0[3]])
    }

    fn shl_raw(self, k: u32) -> U256 {
        if k == 0 {
            return self;
        }
        if k >= 256 {
            return U256::ZERO;
        }
        let limb = (k / 64) as usize;
        let bit = k % 64;
        let mut r = [0u64; 4];
        for i in limb..4 {
            let src = i - limb;
            r[i] = self.0[src] << bit;
            if bit != 0 && src > 0 {
                r[i] |= self.0[src - 1] >> (64 - bit);
            }
        }
        U256(r)
    }

    fn shr_raw(self, k: u32) -> U256 {
        if k == 0 {
            return self;
        }
        if k >= 256 {
            return U256::ZERO;
        }
        let limb = (k / 64) as usize;
        let bit = k % 64;
        let mut r = [0u64; 4];
        for i in 0..4 {
            if i + limb < 4 {
                r[i] = self.0[i + limb] >> bit;
                if bit != 0 && i + limb + 1 < 4 {
                    r[i] |= self.0[i + limb + 1] << (64 - bit);
                }
            }
        }
        U256(r)
    }

    /// Shift left; low 8 bits of `k` are the shift amount (0..=255).
    pub fn wrapping_shl(self, k: U256) -> U256 {
        self.shl_raw((k.low_u64() & 255) as u32)
    }

    /// Shift right; low 8 bits of `k` are the shift amount (0..=255).
    pub fn wrapping_shr(self, k: U256) -> U256 {
        self.shr_raw((k.low_u64() & 255) as u32)
    }

    pub fn rotl(self, k: U256) -> U256 {
        let s = (k.low_u64() & 255) as u32;
        if s == 0 {
            self
        } else {
            self.shl_raw(s).bitor(self.shr_raw(256 - s))
        }
    }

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

    pub fn from_le_bytes(b: &[u8; 32]) -> U256 {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            limbs[i] = u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap());
        }
        U256(limbs)
    }

    pub fn to_le_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    pub fn from_be_bytes(b: &[u8; 32]) -> U256 {
        let mut le = [0u8; 32];
        for i in 0..32 {
            le[i] = b[31 - i];
        }
        U256::from_le_bytes(&le)
    }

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
