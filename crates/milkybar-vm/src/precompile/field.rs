//! Arithmetic modulo a public odd `m` at 256 bits, constant time in the
//! elements: no branch, index or early exit depends on an element, and
//! selection is by mask. Only the modulus may steer control flow.

use crate::u256::U256;

type Limbs = [u64; 4];

/// All ones when `bit` is 1, zero when it is 0.
fn mask(bit: u64) -> u64 {
    bit.wrapping_neg()
}

fn select(mask: u64, a: Limbs, b: Limbs) -> Limbs {
    std::array::from_fn(|i| (a[i] & mask) | (b[i] & !mask))
}

/// `a + b` and the carry out.
fn add(a: Limbs, b: Limbs) -> (Limbs, u64) {
    let mut carry = 0;
    let sum = std::array::from_fn(|i| {
        let s = a[i] as u128 + b[i] as u128 + carry;
        carry = s >> 64;
        s as u64
    });
    (sum, carry as u64)
}

/// `a - b` and the borrow out.
fn sub(a: Limbs, b: Limbs) -> (Limbs, u64) {
    let mut borrow = 0;
    let diff = std::array::from_fn(|i| {
        let (d, b1) = a[i].overflowing_sub(b[i]);
        let (d, b2) = d.overflowing_sub(borrow);
        borrow = (b1 | b2) as u64;
        d
    });
    (diff, borrow)
}

/// `a >> 1`, shifting `top` in as the new top bit.
fn half(a: Limbs, top: u64) -> Limbs {
    std::array::from_fn(|i| a[i] >> 1 | a.get(i + 1).map_or(top, |&h| h) << 63)
}

/// All ones when `a == b`.
fn eq(a: Limbs, b: Limbs) -> u64 {
    let x = a.iter().zip(&b).fold(0, |x, (a, b)| x | (a ^ b));
    mask(((x | x.wrapping_neg()) >> 63) ^ 1)
}

/// A valid field descriptor: `m` odd and at least 3.
pub struct Field {
    m: Limbs,
}

impl Field {
    pub fn new(m: U256) -> Option<Field> {
        (m.0[0] & 1 == 1 && m > U256::from_u64(1)).then_some(Field { m: m.0 })
    }

    /// All ones when `a < m`.
    pub fn canonical(&self, a: Limbs) -> u64 {
        mask(sub(a, self.m).1)
    }

    pub fn add(&self, a: Limbs, b: Limbs) -> Limbs {
        let (s, carry) = add(a, b);
        let (d, borrow) = sub(s, self.m);
        select(mask(carry | (borrow ^ 1)), d, s)
    }

    pub fn sub(&self, a: Limbs, b: Limbs) -> Limbs {
        let (d, borrow) = sub(a, b);
        add(d, self.m.map(|l| l & mask(borrow))).0
    }

    pub fn neg(&self, a: Limbs) -> Limbs {
        self.sub([0; 4], a)
    }

    /// `u / 2 mod m`.
    fn halve(&self, u: Limbs) -> Limbs {
        let (s, carry) = add(u, self.m.map(|l| l & mask(u[0] & 1)));
        half(s, carry)
    }

    /// `a^-1 mod m` and an all-ones mask when `gcd(a, m) = 1`. A binary
    /// extended Euclid that keeps `u a0 = a` and `v a0 = b (mod m)` while
    /// `(a, b)` runs from `(a0, m)` to `(0, gcd)`; each step shrinks
    /// `bits(a) + bits(b)`, so `256 + bits(m)` steps, a public count, suffice.
    pub fn inv(&self, a: Limbs) -> (Limbs, u64) {
        let (mut a, mut b, mut u, mut v) = (a, self.m, [1, 0, 0, 0], [0; 4]);
        for _ in 0..256 + U256(self.m).bit_len() {
            // When `a` is odd: swap so that `a >= b`, then `a -= b`.
            let odd = mask(a[0] & 1);
            let (d, borrow) = sub(a, b);
            let swap = odd & mask(borrow);
            let (a0, u0, v0) = (a, u, v);
            b = select(swap, a0, b);
            v = select(swap, u0, v0);
            let diff = select(swap, sub([0; 4], d).0, d);
            let du = select(swap, self.sub(v0, u0), self.sub(u0, v0));
            a = half(select(odd, diff, a0), 0);
            u = self.halve(select(odd, du, u0));
        }
        (v, eq(b, [1, 0, 0, 0]))
    }

    /// `a^e mod m`, `0^0 = 1`: a 4-bit fixed window over all 256 bits of `e`,
    /// each table entry chosen by a masked scan of all 16.
    pub fn pow(&self, a: Limbs, e: Limbs) -> Limbs {
        let mont = Mont::new(self);
        let one = mont.mul(mont.r2, [1, 0, 0, 0]);
        let mut table = [one; 16];
        table[1] = mont.mul(a, mont.r2);
        for i in 2..16 {
            table[i] = mont.mul(table[i - 1], table[1]);
        }
        let mut x = one;
        for w in (0..64).rev() {
            for _ in 0..4 {
                x = mont.mul(x, x);
            }
            let digit = (e[w / 16] >> (4 * (w % 16))) & 15;
            // `i ^ digit` is below 16, so `- 1` borrows into bit 63 iff it is 0.
            let t = (0..16).fold([0; 4], |t, i| {
                select(
                    mask((i ^ digit).wrapping_sub(1) >> 63),
                    table[i as usize],
                    t,
                )
            });
            x = mont.mul(x, t);
        }
        mont.mul(x, [1, 0, 0, 0])
    }

    /// `a * b mod m` as two Montgomery products: `a b R^-1`, then times
    /// `R^2 R^-1`. `R^2 mod m` and `-m^-1 mod 2^64` depend on `m` only.
    pub fn mul(&self, a: Limbs, b: Limbs) -> Limbs {
        let mont = Mont::new(self);
        mont.mul(mont.mul(a, b), mont.r2)
    }
}

/// Montgomery constants of a field, `R = 2^256`.
struct Mont<'a> {
    f: &'a Field,
    inv: u64,
    r2: Limbs,
}

impl<'a> Mont<'a> {
    fn new(f: &'a Field) -> Mont<'a> {
        // Newton's iteration doubles the correct low bits of `m^-1`; an odd
        // `m` is its own inverse modulo 8.
        let m0 = f.m[0];
        let inv = (0..5).fold(m0, |x, _| {
            x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)))
        });
        let r2 = U256::pow2_512_mod(U256(f.m)).0;
        Mont {
            f,
            inv: inv.wrapping_neg(),
            r2,
        }
    }

    /// CIOS Montgomery product `a b R^-1 mod m` for `a, b < m`.
    fn mul(&self, a: Limbs, b: Limbs) -> Limbs {
        let m = self.f.m;
        let mut t = [0u64; 6];
        for &bi in &b {
            let mut c = 0u128;
            for j in 0..4 {
                let s = t[j] as u128 + a[j] as u128 * bi as u128 + c;
                t[j] = s as u64;
                c = s >> 64;
            }
            let s = t[4] as u128 + c;
            (t[4], t[5]) = (s as u64, (s >> 64) as u64);
            let u = t[0].wrapping_mul(self.inv);
            let mut c = (t[0] as u128 + u as u128 * m[0] as u128) >> 64;
            for j in 1..4 {
                let s = t[j] as u128 + u as u128 * m[j] as u128 + c;
                t[j - 1] = s as u64;
                c = s >> 64;
            }
            let s = t[4] as u128 + c;
            (t[3], t[4]) = (s as u64, t[5] + (s >> 64) as u64);
        }
        let r = [t[0], t[1], t[2], t[3]];
        let (d, borrow) = sub(r, m);
        select(mask(t[4] | (borrow ^ 1)), d, r)
    }
}
