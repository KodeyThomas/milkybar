//! Prime-field arithmetic on canonical words, and the checks of a `field` declaration (README,
//! "Checked arithmetic and field types (WS16 design)", §4.1).
//!
//! The arithmetic is the interpreter's native oracle: it is written here on `U256`, independently of
//! any library code and of the VM's `F_*` precompiles. Every operand is canonical (`< m`) and `m`
//! is an odd prime, `3 <= m < 2^256`.
//!
//! A modulus is proven prime, never only tested: below 2^64 by deterministic Miller-Rabin, above it
//! by membership in [`STANDARD_PRIMES`] or by a Pocklington certificate, whose factors above 2^64
//! carry their own certificates (a Pratt tree).

use crate::u256::U256;

fn add_carry(a: U256, b: U256) -> (U256, bool) {
    let mut limbs = [0u64; 4];
    let mut carry = false;
    for (i, out) in limbs.iter_mut().enumerate() {
        let (s, c1) = a.limbs[i].overflowing_add(b.limbs[i]);
        let (s, c2) = s.overflowing_add(u64::from(carry));
        *out = s;
        carry = c1 | c2;
    }
    (U256 { limbs }, carry)
}

/// The 512-bit product `a * b` as `(lo, hi)`.
fn mul_wide(a: U256, b: U256) -> (U256, U256) {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let cur =
                u128::from(t[i + j]) + u128::from(a.limbs[i]) * u128::from(b.limbs[j]) + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        t[i + 4] = carry as u64;
    }
    let word = |k: usize| U256 {
        limbs: [t[k], t[k + 1], t[k + 2], t[k + 3]],
    };
    (word(0), word(4))
}

fn bit(x: U256, i: u32) -> bool {
    x.limbs[(i / 64) as usize] >> (i % 64) & 1 == 1
}

fn trailing_zeros(x: U256) -> u32 {
    (0..256).find(|&i| bit(x, i)).unwrap_or(256)
}

/// `(hi * 2^256 + lo) mod m`.
pub fn reduce_wide(lo: U256, hi: U256, m: U256) -> U256 {
    if hi.is_zero() {
        return lo.div_rem(m).1;
    }
    let mut r = U256::ZERO;
    for word in [hi, lo] {
        for i in (0..256).rev() {
            // `r < m`, so `2r + bit < 2m`: one conditional subtraction, counting the carry.
            let (mut d, carry) = add_carry(r, r);
            d.limbs[0] |= u64::from(bit(word, i));
            r = if carry || d >= m {
                d.wrapping_sub(m)
            } else {
                d
            };
        }
    }
    r
}

pub fn add(a: U256, b: U256, m: U256) -> U256 {
    let (s, carry) = add_carry(a, b);
    if carry || s >= m {
        s.wrapping_sub(m)
    } else {
        s
    }
}

pub fn sub(a: U256, b: U256, m: U256) -> U256 {
    let d = a.wrapping_sub(b);
    if a >= b { d } else { d.wrapping_add(m) }
}

pub fn neg(a: U256, m: U256) -> U256 {
    sub(U256::ZERO, a, m)
}

pub fn mul(a: U256, b: U256, m: U256) -> U256 {
    let (lo, hi) = mul_wide(a, b);
    reduce_wide(lo, hi, m)
}

/// `a^e mod m`, with `0^0 = 1`.
pub fn pow(a: U256, e: U256, m: U256) -> U256 {
    (0..e.bit_len()).rev().fold(U256::ONE, |r, i| {
        let r = mul(r, r, m);
        if bit(e, i) { mul(r, a, m) } else { r }
    })
}

/// `a^-1 mod m` for prime `m`, or `None` for `a = 0`.
pub fn inv(a: U256, m: U256) -> Option<U256> {
    (!a.is_zero()).then(|| pow(a, m.wrapping_sub(U256::from_u64(2)), m))
}

/// The even square root of `a` (`F_SQRT`'s choice), or `None` for a non-square. `z` is a
/// quadratic non-residue mod `m`. Tonelli-Shanks.
pub fn sqrt(a: U256, m: U256, z: U256) -> Option<U256> {
    if a.is_zero() {
        return Some(U256::ZERO);
    }
    let m1 = m.wrapping_sub(U256::ONE);
    if pow(a, m1.wrapping_shr(1), m) != U256::ONE {
        return None;
    }
    let s = trailing_zeros(m1);
    let q = m1.wrapping_shr(s);
    let mut c = pow(z, q, m);
    let mut t = pow(a, q, m);
    let mut r = pow(a, q.wrapping_add(U256::ONE).wrapping_shr(1), m);
    let mut k = s;
    while t != U256::ONE {
        let mut i = 0;
        let mut t2 = t;
        while t2 != U256::ONE {
            t2 = mul(t2, t2, m);
            i += 1;
        }
        let b = (1..k - i).fold(c, |b, _| mul(b, b, m));
        k = i;
        c = mul(b, b, m);
        t = mul(t, c, m);
        r = mul(r, b, m);
    }
    Some(if bit(r, 0) { neg(r, m) } else { r })
}

fn gcd(mut a: U256, mut b: U256) -> U256 {
    while !b.is_zero() {
        (a, b) = (b, a.div_rem(b).1);
    }
    a
}

fn pow_u64(a: u64, mut e: u64, n: u64) -> u64 {
    let mul = |x: u64, y: u64| (u128::from(x) * u128::from(y) % u128::from(n)) as u64;
    let (mut r, mut b) = (1, a % n);
    while e > 0 {
        if e & 1 == 1 {
            r = mul(r, b);
        }
        b = mul(b, b);
        e >>= 1;
    }
    r
}

/// A Miller-Rabin witness among `bases` that the odd `n >= 3` is composite.
fn mr_witness_u64(n: u64, bases: &[u64]) -> Option<u64> {
    let s = (n - 1).trailing_zeros();
    let d = (n - 1) >> s;
    bases.iter().copied().find(|&a| {
        if a % n == 0 {
            return false;
        }
        let mut x = pow_u64(a, d, n);
        if x == 1 || x == n - 1 {
            return false;
        }
        for _ in 1..s {
            x = (u128::from(x) * u128::from(x) % u128::from(n)) as u64;
            if x == n - 1 {
                return false;
            }
        }
        true
    })
}

/// Sinclair's seven bases: Miller-Rabin with them is deterministic for every `n < 2^64`.
const SINCLAIR: [u64; 7] = [2, 325, 9375, 28178, 450775, 9780504, 1795265022];

/// Whether `n < 2^64` is prime, proven by deterministic Miller-Rabin.
pub fn is_prime_u64(n: u64) -> bool {
    n == 2 || (n >= 3 && n % 2 == 1 && mr_witness_u64(n, &SINCLAIR).is_none())
}

/// A Miller-Rabin witness that the odd `n >= 3` is composite, from the first twelve primes.
/// Used for diagnostics only: finding none proves nothing above 2^64.
pub fn composite_witness(n: U256) -> Option<U256> {
    const BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    if n.fits_u64() {
        return mr_witness_u64(n.as_u64(), &BASES).map(U256::from_u64);
    }
    let m1 = n.wrapping_sub(U256::ONE);
    let s = trailing_zeros(m1);
    let d = m1.wrapping_shr(s);
    BASES.into_iter().map(U256::from_u64).find(|&a| {
        let mut x = pow(a, d, n);
        if x == U256::ONE || x == m1 {
            return false;
        }
        for _ in 1..s {
            x = mul(x, x, n);
            if x == m1 {
                return false;
            }
        }
        true
    })
}

/// Standard primes above 2^64 accepted without a certificate, each with the published proof of
/// its primality. The tests re-check every entry with Miller-Rabin.
pub const STANDARD_PRIMES: &[(&str, &str)] = &[
    (
        "Curve25519 field prime 2^255 - 19 (SafeCurves, primality proof of p)",
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
    ),
    (
        "Curve25519/Ristretto255 group order L (SafeCurves, primality proof of l)",
        "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
    ),
    (
        "secp256k1 field prime (SafeCurves, primality proof of p)",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
    ),
    (
        "secp256k1 group order (SafeCurves, primality proof of l)",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    ),
    (
        "P-256 field prime (SafeCurves, primality proof of p)",
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
    ),
    (
        "P-256 group order (SafeCurves, primality proof of l)",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    ),
];

/// The [`STANDARD_PRIMES`] entry for `n`, if any.
pub fn standard_prime(n: U256) -> Option<&'static str> {
    STANDARD_PRIMES
        .iter()
        .find(|(_, hex)| U256::parse(hex, 16) == Some(n))
        .map(|(name, _)| *name)
}

/// One factor of a Pocklington certificate: a prime `q` dividing `m - 1` exactly `e` times in
/// `F`, its witness `a`, and, for `q` above 2^64 and not standard, the certificate of `q`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factor {
    pub q: U256,
    pub e: u32,
    pub a: U256,
    pub cert: Option<Vec<Factor>>,
}

/// Check a Pocklington certificate for `n`: `F = prod q^e` divides `n - 1`, `F^2 > n`, every `q`
/// is proven prime, and each witness has `a^(n-1) = 1` and `gcd(a^((n-1)/q) - 1, n) = 1`. Then
/// every prime factor `p` of `n` has `F | p - 1`, so `p > sqrt(n)`, and `n` is prime. The error
/// names the failing check.
pub fn check_certificate(n: U256, factors: &[Factor]) -> Result<(), String> {
    let nx = n.to_hex();
    if n < U256::from_u64(3) || !bit(n, 0) {
        return Err(format!("{nx} is not an odd number above 2"));
    }
    if factors.is_empty() {
        return Err(format!("the certificate of {nx} lists no factors"));
    }
    let n1 = n.wrapping_sub(U256::ONE);
    let mut f = U256::ONE;
    for (i, factor) in factors.iter().enumerate() {
        let qx = factor.q.to_hex();
        if factors[..i].iter().any(|g| g.q == factor.q) {
            return Err(format!("factor {qx} is listed twice"));
        }
        if factor.e == 0 {
            return Err(format!("factor {qx} has exponent 0"));
        }
        prove_factor(factor)?;
        for _ in 0..factor.e {
            let (lo, hi) = mul_wide(f, factor.q);
            if !hi.is_zero() || lo > n1 {
                return Err(format!("the factors' product does not divide {nx} - 1"));
            }
            f = lo;
        }
    }
    if !n1.div_rem(f).1.is_zero() {
        return Err(format!(
            "the factors' product {} does not divide {nx} - 1",
            f.to_hex()
        ));
    }
    let (lo, hi) = mul_wide(f, f);
    if hi.is_zero() && lo <= n {
        return Err(format!(
            "the factors' product {} is not above the square root of {nx}",
            f.to_hex()
        ));
    }
    for factor in factors {
        let (qx, a) = (factor.q.to_hex(), factor.a.div_rem(n).1);
        if pow(a, n1, n) != U256::ONE {
            return Err(format!(
                "witness {} for factor {qx}: a^(m - 1) is not 1 mod {nx}",
                factor.a.to_hex()
            ));
        }
        let t = sub(pow(a, n1.div_rem(factor.q).0, n), U256::ONE, n);
        if gcd(t, n) != U256::ONE {
            return Err(format!(
                "witness {} for factor {qx}: gcd(a^((m - 1) / q) - 1, {nx}) is not 1",
                factor.a.to_hex()
            ));
        }
    }
    Ok(())
}

fn prove_factor(factor: &Factor) -> Result<(), String> {
    let q = factor.q;
    match &factor.cert {
        Some(cert) => check_certificate(q, cert),
        None if q.fits_u64() && is_prime_u64(q.as_u64()) => Ok(()),
        None if q.fits_u64() => Err(format!("factor {} is not prime", q.to_hex())),
        None if standard_prime(q).is_some() => Ok(()),
        None => Err(format!(
            "factor {} is above 2^64 and has neither a built-in entry nor its own certificate",
            q.to_hex()
        )),
    }
}

/// The least quadratic non-residue below 2^16, by Euler's criterion.
pub fn least_non_residue(m: U256) -> Option<U256> {
    let m1 = m.wrapping_sub(U256::ONE);
    let half = m1.wrapping_shr(1);
    (2..1u64 << 16)
        .map(U256::from_u64)
        .take_while(|&z| z < m)
        .find(|&z| pow(z, half, m) == m1)
}

/// `-m^-1 mod 2^64`, the Montgomery reduction constant, for odd `m`.
pub fn mont_n0(m: U256) -> u64 {
    let m0 = m.limbs[0];
    // Newton's iteration doubles the correct low bits: 1, 2, 4, ..., 64.
    let inv = (0..6).fold(1u64, |x, _| {
        x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)))
    });
    inv.wrapping_neg()
}

/// `2^256 mod m` and `2^512 mod m`, the Montgomery `R` and `R^2`.
pub fn mont_r(m: U256) -> (U256, U256) {
    let r = reduce_wide(U256::ZERO, U256::ONE, m);
    (r, mul(r, r, m))
}

/// Bytes in the canonical encoding of a value mod `m`: `ceil(bits(m) / 8)`.
pub fn byte_len(m: U256) -> u64 {
    u64::from(m.bit_len().div_ceil(8))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> U256 {
        U256::parse(s, 16).unwrap()
    }

    #[test]
    fn miller_rabin_matches_trial_division() {
        let mut sieve = vec![true; 200_000];
        sieve[0] = false;
        sieve[1] = false;
        for i in 2..sieve.len() {
            if sieve[i] {
                (i * i..sieve.len())
                    .step_by(i)
                    .for_each(|j| sieve[j] = false);
            }
        }
        for (n, &prime) in sieve.iter().enumerate() {
            assert_eq!(is_prime_u64(n as u64), prime, "{n}");
        }
        // Strong pseudoprimes to several small bases, and the largest prime below 2^64.
        for n in [
            3_215_031_751,
            2_152_302_898_747,
            3_474_749_660_383,
            341_550_071_728_321,
        ] {
            assert!(!is_prime_u64(n), "{n}");
        }
        assert!(is_prime_u64(u64::MAX - 58));
        assert!(!is_prime_u64(u64::MAX));
    }

    #[test]
    fn arithmetic_matches_u128_on_small_moduli() {
        for m in [3u64, 7, 3329, 8_380_417, 4_294_967_291] {
            let mu = U256::from_u64(m);
            let z = least_non_residue(mu).unwrap();
            let samples = [0, 1, 2, m / 2, m / 3 + 1, m - 2, m - 1];
            for &a in &samples {
                for &b in &samples {
                    let (au, bu) = (U256::from_u64(a), U256::from_u64(b));
                    let (a128, b128, m128) = (a as u128, b as u128, m as u128);
                    assert_eq!(add(au, bu, mu).as_u64() as u128, (a128 + b128) % m128);
                    assert_eq!(
                        sub(au, bu, mu).as_u64() as u128,
                        (a128 + m128 - b128) % m128
                    );
                    assert_eq!(mul(au, bu, mu).as_u64() as u128, a128 * b128 % m128);
                    assert_eq!(pow(au, bu, mu).as_u64(), pow_u64(a, b, m) % m);
                }
                let au = U256::from_u64(a);
                match inv(au, mu) {
                    Some(i) => assert_eq!(mul(au, i, mu), U256::ONE),
                    None => assert_eq!(a, 0),
                }
                let square = mul(au, au, mu);
                let root = sqrt(square, mu, z).unwrap();
                assert_eq!(mul(root, root, mu), square);
                assert!(!bit(root, 0));
            }
            // Exactly the non-zero squares have roots.
            if m < 10_000 {
                let squares: std::collections::HashSet<u64> = (1..m).map(|x| x * x % m).collect();
                for a in 1..m {
                    let has = sqrt(U256::from_u64(a), mu, z).is_some();
                    assert_eq!(has, squares.contains(&a), "{a} mod {m}");
                }
            }
        }
    }

    #[test]
    fn wide_arithmetic_on_curve_primes() {
        let p = h("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
        // sqrt(-1) mod 2^255 - 19 is 2^((p - 1) / 4), and its even representative is returned.
        let i = pow(
            U256::from_u64(2),
            p.wrapping_sub(U256::ONE).wrapping_shr(2),
            p,
        );
        let minus_one = neg(U256::ONE, p);
        assert_eq!(mul(i, i, p), minus_one);
        let root = sqrt(minus_one, p, least_non_residue(p).unwrap()).unwrap();
        assert_eq!(root, if bit(i, 0) { neg(i, p) } else { i });
        // (p - 1)^2 = 1, 2^256 mod p = 38, and the inverse of 2 is (p + 1) / 2.
        assert_eq!(mul(minus_one, minus_one, p), U256::ONE);
        assert_eq!(mont_r(p).0, U256::from_u64(38));
        assert_eq!(mont_r(p).1, U256::from_u64(38 * 38));
        assert_eq!(
            inv(U256::from_u64(2), p).unwrap(),
            p.wrapping_add(U256::ONE).wrapping_shr(1)
        );
        assert_eq!(reduce_wide(U256::MAX, U256::MAX, p), {
            // 2^512 - 1 = R^2 - 1.
            sub(mont_r(p).1, U256::ONE, p)
        });
        let k = h("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
        assert_eq!(mont_n0(k), 0xd838091dd2253531);
        assert_eq!(mont_n0(p), 0x86bca1af286bca1b);
        for m in [p, k] {
            assert_eq!(
                mont_n0(m).wrapping_mul(m.limbs[0]),
                u64::MAX,
                "n0 * m = -1 mod 2^64"
            );
        }
    }

    #[test]
    fn standard_primes_pass_miller_rabin() {
        for (name, hex) in STANDARD_PRIMES {
            let n = h(hex);
            assert!(!n.fits_u64(), "{name}");
            assert_eq!(composite_witness(n), None, "{name}");
            assert_eq!(standard_prime(n), Some(*name));
        }
        assert_eq!(
            composite_witness(U256::from_u64(561)),
            Some(U256::from_u64(2))
        );
    }

    #[test]
    fn certificates() {
        let f = |q: u64, e: u32, a: u64| Factor {
            q: U256::from_u64(q),
            e,
            a: U256::from_u64(a),
            cert: None,
        };
        // 3329 - 1 = 2^8 * 13, F = 256 > sqrt(3329).
        let n = U256::from_u64(3329);
        assert_eq!(check_certificate(n, &[f(2, 8, 3)]), Ok(()));
        let err = |c: &[Factor]| check_certificate(n, c).unwrap_err();
        assert!(err(&[f(2, 4, 3)]).contains("not above the square root"));
        assert!(err(&[f(2, 9, 3)]).contains("does not divide"));
        assert!(err(&[f(4, 4, 3)]).contains("not prime"));
        assert!(err(&[f(2, 8, 1)]).contains("gcd"));
        assert!(err(&[f(2, 8, 3), f(2, 1, 3)]).contains("twice"));
        assert!(err(&[]).contains("no factors"));
        // A composite with a plausible certificate shape: 3329 * 3 - 1 = 2^?..
        let c = U256::from_u64(561);
        assert!(check_certificate(c, &[f(2, 4, 2), f(5, 1, 2)]).is_err());
    }
}
