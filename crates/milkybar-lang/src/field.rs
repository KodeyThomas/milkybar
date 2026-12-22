use std::cell::Cell;

use crate::ast::BinOp;
use crate::integer::Integer;
use crate::u256::U256;

thread_local! {
    static CERTIFICATES: Cell<usize> = const { Cell::new(0) };
}

/// The number of certificates this thread has checked, to show that a path checks none.
pub fn certificates_checked() -> usize {
    CERTIFICATES.get()
}

/// An unsigned integer that modular powers and roots are computed with.
pub trait Natural: Clone + PartialEq {
    const ZERO: Self;
    fn one() -> Self;
    fn bits(&self) -> u64;
    fn bit(&self, index: u64) -> bool;
    fn shifted_right(&self, bits: u64) -> Self;
    fn minus(&self, smaller: &Self) -> Self;
    fn times(&self, other: &Self, modulus: &Self) -> Self;
    /// The inverse of a canonical value that is not zero, modulo a prime.
    fn inverse(&self, modulus: &Self) -> Self;
}

impl Natural for U256 {
    const ZERO: Self = Self::ZERO;

    fn one() -> Self {
        Self::ONE
    }

    fn bits(&self) -> u64 {
        self.bit_len().into()
    }

    fn bit(&self, index: u64) -> bool {
        self.limbs[(index / 64) as usize] >> (index % 64) & 1 == 1
    }

    fn shifted_right(&self, bits: u64) -> Self {
        self.wrapping_shr(bits as u32)
    }

    fn minus(&self, smaller: &Self) -> Self {
        self.wrapping_sub(*smaller)
    }

    fn times(&self, other: &Self, modulus: &Self) -> Self {
        mul(*self, *other, *modulus)
    }

    fn inverse(&self, modulus: &Self) -> Self {
        pow(self, &modulus.wrapping_sub(Self::from_u64(2)), modulus)
    }
}

impl Natural for Integer {
    const ZERO: Self = Self::ZERO;

    fn one() -> Self {
        1.into()
    }

    fn bits(&self) -> u64 {
        self.bit_len()
    }

    fn bit(&self, index: u64) -> bool {
        self.bit(index)
    }

    fn shifted_right(&self, bits: u64) -> Self {
        self.shr(bits)
    }

    fn minus(&self, smaller: &Self) -> Self {
        self - smaller
    }

    fn times(&self, other: &Self, modulus: &Self) -> Self {
        reduce(&(self * other), modulus)
    }

    fn inverse(&self, modulus: &Self) -> Self {
        reduce(&euclid(self.clone(), modulus.clone()).1, modulus)
    }
}

/// The canonical representative of `x`, which may be negative.
pub fn reduce(x: &Integer, m: &Integer) -> Integer {
    let (_, rest) = x.div_rem(m).expect("a modulus is not zero");
    if x.is_negative() && !rest.is_zero() {
        m - &rest
    } else {
        rest
    }
}

/// `a op b` for one of the field operators, or none for a zero divisor.
pub fn arithmetic(op: BinOp, a: &Integer, b: &Integer, m: &Integer) -> Option<Integer> {
    Some(match op {
        BinOp::Add => reduce(&(a + b), m),
        BinOp::Sub => reduce(&(a - b), m),
        BinOp::Mul => a.times(b, m),
        BinOp::Div => a.times(&inv(b, m)?, m),
        _ => return None,
    })
}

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

/// Writes `x`, which is not zero, as an odd number and a power of two.
pub fn odd_part<T: Natural>(x: &T) -> (T, u64) {
    let twos = (0..x.bits()).find(|&i| x.bit(i)).unwrap_or(0);
    (x.shifted_right(twos), twos)
}

pub fn reduce_wide(lo: U256, hi: U256, m: U256) -> U256 {
    if hi.is_zero() {
        return lo.div_rem(m).1;
    }
    U256::div_rem_wide(lo, hi, m).1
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
    let (lo, hi) = a.mul_wide(b);
    reduce_wide(lo, hi, m)
}

pub fn pow<T: Natural>(a: &T, e: &impl Natural, m: &T) -> T {
    (0..e.bits()).rev().fold(T::one(), |r, i| {
        let r = r.times(&r, m);
        if e.bit(i) { r.times(a, m) } else { r }
    })
}

pub fn inv<T: Natural>(a: &T, m: &T) -> Option<T> {
    (*a != T::ZERO).then(|| a.inverse(m))
}

pub fn sqrt<T: Natural>(a: &T, m: &T, z: &T) -> Option<T> {
    if *a == T::ZERO {
        return Some(T::ZERO);
    }
    let m1 = m.minus(&T::one());
    let one = T::one();
    if pow(a, &m1.shifted_right(1), m) != one {
        return None;
    }
    let (q, s) = odd_part(&m1);
    let mut c = pow(z, &q, m);
    let mut t = pow(a, &q, m);
    let mut r = pow(a, &q.shifted_right(1), m).times(a, m);
    let mut k = s;
    while t != one {
        let mut i = 0;
        let mut t2 = t.clone();
        while t2 != one {
            t2 = t2.times(&t2, m);
            i += 1;
        }
        let b = (1..k - i).fold(c, |b, _| b.times(&b, m));
        k = i;
        c = b.times(&b, m);
        t = t.times(&c, m);
        r = r.times(&b, m);
    }
    Some(if r.bit(0) { m.minus(&r) } else { r })
}

fn euclid(a: Integer, m: Integer) -> (Integer, Integer) {
    let (mut g, mut next) = (m, a);
    let (mut x, mut y) = (Integer::ZERO, Integer::from(1));
    while let Some((quotient, rest)) = g.div_rem(&next) {
        let after = &x - &(&quotient * &y);
        (g, next) = (next, rest);
        (x, y) = (y, after);
    }
    (g, x)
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

const SINCLAIR: [u64; 7] = [2, 325, 9375, 28178, 450775, 9780504, 1795265022];

pub fn is_prime_u64(n: u64) -> bool {
    n == 2 || (n >= 3 && n % 2 == 1 && mr_witness_u64(n, &SINCLAIR).is_none())
}

pub fn composite_witness(n: &Integer) -> Option<Integer> {
    const BASES: [u64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    if let Some(n) = n.to_u64() {
        return mr_witness_u64(n, &BASES).map(Integer::from);
    }
    let one = Integer::from(1);
    let m1 = n - &one;
    let (d, s) = odd_part(&m1);
    BASES.into_iter().map(Integer::from).find(|a| {
        let mut x = pow(a, &d, n);
        if x == one || x == m1 {
            return false;
        }
        for _ in 1..s {
            x = x.times(&x, n);
            if x == m1 {
                return false;
            }
        }
        true
    })
}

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

pub fn standard_prime(n: &Integer) -> Option<&'static str> {
    STANDARD_PRIMES
        .iter()
        .find(|(_, hex)| Integer::parse(hex, 16).as_ref() == Some(n))
        .map(|(name, _)| *name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factor {
    pub q: Integer,
    pub e: u32,
    pub a: Integer,
    pub cert: Option<Vec<Self>>,
}

pub fn check_certificate(n: &Integer, factors: &[Factor]) -> Result<(), String> {
    CERTIFICATES.set(CERTIFICATES.get() + 1);
    let nx = n.to_hex();
    if *n < Integer::from(3) || !n.bit(0) {
        return Err(format!("{nx} is not an odd number above 2"));
    }
    if factors.is_empty() {
        return Err(format!("the certificate of {nx} lists no factors"));
    }
    let one = Integer::from(1);
    let n1 = n - &one;
    let mut f = one.clone();
    for (i, factor) in factors.iter().enumerate() {
        let qx = factor.q.to_hex();
        if factors[..i].iter().any(|g| g.q == factor.q) {
            return Err(format!("factor {qx} is listed twice"));
        }
        if factor.e == 0 {
            return Err(format!("factor {qx} has exponent 0"));
        }
        let too_large = || format!("the factors' product does not divide {nx} - 1");
        if factor.q > n1 {
            return Err(too_large());
        }
        prove_factor(factor)?;
        for _ in 0..factor.e {
            f = &f * &factor.q;
            if f > n1 {
                return Err(too_large());
            }
        }
    }
    if n1.div_rem(&f).is_none_or(|(_, rest)| !rest.is_zero()) {
        return Err(format!(
            "the factors' product {} does not divide {nx} - 1",
            f.to_hex()
        ));
    }
    if &f * &f <= *n {
        return Err(format!(
            "the factors' product {} is not above the square root of {nx}",
            f.to_hex()
        ));
    }
    for factor in factors {
        let (qx, a) = (factor.q.to_hex(), reduce(&factor.a, n));
        let cofactor = n1.div_rem(&factor.q).map_or(Integer::ZERO, |(q, _)| q);
        let root = pow(&a, &cofactor, n);
        if pow(&root, &factor.q, n) != one {
            return Err(format!(
                "witness {} for factor {qx}: a^(m - 1) is not 1 mod {nx}",
                factor.a.to_hex()
            ));
        }
        if euclid(&root - &one, n.clone()).0 != one {
            return Err(format!(
                "witness {} for factor {qx}: gcd(a^((m - 1) / q) - 1, {nx}) is not 1",
                factor.a.to_hex()
            ));
        }
    }
    Ok(())
}

fn prove_factor(factor: &Factor) -> Result<(), String> {
    let q = &factor.q;
    match (&factor.cert, q.to_u64()) {
        (Some(cert), _) => check_certificate(q, cert),
        (None, Some(q)) if is_prime_u64(q) => Ok(()),
        (None, Some(_)) => Err(format!("factor {} is not prime", q.to_hex())),
        (None, None) if standard_prime(q).is_some() => Ok(()),
        (None, None) => Err(format!(
            "factor {} is above 2^64 and has neither a built-in entry nor its own certificate",
            q.to_hex()
        )),
    }
}

fn is_jacobi_negative(mut a: u64, mut n: u64) -> bool {
    let mut negative = false;
    a %= n;
    while a != 0 {
        let twos = a.trailing_zeros();
        a >>= twos;
        negative ^= twos % 2 == 1 && matches!(n % 8, 3 | 5);
        negative ^= a % 4 == 3 && n % 4 == 3;
        (a, n) = (n % a, a);
    }
    n == 1 && negative
}

/// The least quadratic non-residue of the odd prime `m`, if it is below 2^16.
pub fn least_non_residue(m: &Integer) -> Option<Integer> {
    let is_non_residue = |z: &u64| {
        let period = Integer::from(4 * z);
        let rest = m.div_rem(&period).and_then(|(_, rest)| rest.to_u64());
        rest.is_some_and(|rest| is_jacobi_negative(*z, rest))
    };
    (2..1 << 16)
        .take_while(|z| Integer::from(*z) < *m)
        .find(is_non_residue)
        .map(Integer::from)
}

pub fn mont_n0(m: U256) -> u64 {
    let m0 = m.limbs[0];
    let inv = (0..6).fold(1u64, |x, _| {
        x.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(x)))
    });
    inv.wrapping_neg()
}

pub fn mont_r(m: U256) -> (U256, U256) {
    let r = reduce_wide(U256::ZERO, U256::ONE, m);
    (r, mul(r, r, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> U256 {
        U256::parse(s, 16).unwrap()
    }

    fn residue(m: u64) -> U256 {
        least_non_residue(&m.into()).unwrap().to_u256().unwrap()
    }

    #[test]
    fn both_representations_give_the_same_powers_and_roots() {
        let m = h("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
        let z = U256::from_u64(2);
        let wide = |x: U256| Integer::from(x);
        for a in [0, 1, 2, 3, 4, 5, 9, 1 << 40] {
            let a = U256::from_u64(a);
            for e in [U256::ZERO, U256::ONE, h("ffffffffffffffffff"), U256::MAX] {
                let power = pow(&wide(a), &e, &wide(m));
                assert_eq!(power, wide(pow(&a, &wide(e), &m)), "{a}^{e}");
            }
            assert_eq!(inv(&wide(a), &wide(m)), inv(&a, &m).map(wide));
            let root = sqrt(&wide(a), &wide(m), &wide(z));
            assert_eq!(root, sqrt(&a, &m, &z).map(wide), "{a}");
        }
        let minus = -Integer::from(5);
        assert_eq!(reduce(&minus, &Integer::from(7)), Integer::from(2));
        assert_eq!(reduce(&minus, &Integer::from(5)), Integer::ZERO);
    }

    #[test]
    fn the_least_non_residue_is_no_square() {
        for m in (3u64..3000).step_by(2).filter(|&m| is_prime_u64(m)) {
            let least = (2..m).find(|&z| pow_u64(z, m / 2, m) == m - 1);
            assert_eq!(
                least_non_residue(&m.into()),
                least.map(Integer::from),
                "{m}"
            );
        }
        let small_squares = "12440369659558269817960302024910926227758679811699867341557236149916658754140366872540043229628611613879473162123779545355137577616670721";
        let m = Integer::parse(small_squares, 10).unwrap();
        assert_eq!(least_non_residue(&m), Some(151.into()));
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
            let z = residue(m);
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
                    assert_eq!(pow(&au, &bu, &mu).as_u64(), pow_u64(a, b, m) % m);
                }
                let au = U256::from_u64(a);
                match inv(&au, &mu) {
                    Some(i) => assert_eq!(mul(au, i, mu), U256::ONE),
                    None => assert_eq!(a, 0),
                }
                let square = mul(au, au, mu);
                let root = sqrt(&square, &mu, &z).unwrap();
                assert_eq!(mul(root, root, mu), square);
                assert!(!root.bit(0));
            }
            if m < 10_000 {
                let squares: std::collections::HashSet<u64> = (1..m).map(|x| x * x % m).collect();
                for a in 1..m {
                    let has = sqrt(&U256::from_u64(a), &mu, &z).is_some();
                    assert_eq!(has, squares.contains(&a), "{a} mod {m}");
                }
            }
        }
    }

    #[test]
    fn wide_arithmetic_on_curve_primes() {
        let p = h("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
        let quarter = p.wrapping_sub(U256::ONE).wrapping_shr(2);
        let i = pow(&U256::from_u64(2), &quarter, &p);
        let minus_one = neg(U256::ONE, p);
        assert_eq!(mul(i, i, p), minus_one);
        let z = least_non_residue(&p.into()).unwrap().to_u256().unwrap();
        let root = sqrt(&minus_one, &p, &z).unwrap();
        assert_eq!(root, if i.bit(0) { neg(i, p) } else { i });
        assert_eq!(mul(minus_one, minus_one, p), U256::ONE);
        assert_eq!(mont_r(p).0, U256::from_u64(38));
        assert_eq!(mont_r(p).1, U256::from_u64(38 * 38));
        assert_eq!(
            inv(&U256::from_u64(2), &p).unwrap(),
            p.wrapping_add(U256::ONE).wrapping_shr(1)
        );
        assert_eq!(reduce_wide(U256::MAX, U256::MAX, p), {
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
            let n = Integer::from(h(hex));
            assert_eq!(n.to_u64(), None, "{name}");
            assert_eq!(composite_witness(&n), None, "{name}");
            assert_eq!(standard_prime(&n), Some(*name));
        }
        assert_eq!(
            composite_witness(&Integer::from(561)),
            Some(Integer::from(2))
        );
    }

    #[test]
    fn certificates() {
        let f = |q: u64, e: u32, a: u64| Factor {
            q: q.into(),
            e,
            a: a.into(),
            cert: None,
        };
        let n = Integer::from(3329);
        assert_eq!(check_certificate(&n, &[f(2, 8, 3)]), Ok(()));
        let err = |c: &[Factor]| check_certificate(&n, c).unwrap_err();
        assert!(err(&[f(2, 4, 3)]).contains("not above the square root"));
        assert!(err(&[f(2, 9, 3)]).contains("does not divide"));
        assert!(err(&[f(4, 4, 3)]).contains("not prime"));
        assert!(err(&[f(2, 8, 1)]).contains("gcd"));
        assert!(err(&[f(2, 8, 3), f(2, 1, 3)]).contains("twice"));
        assert!(err(&[]).contains("no factors"));
        let huge = Factor {
            q: &Integer::power_of_two(1 << 16) + &1.into(),
            cert: Some(vec![f(2, 1 << 16, 3)]),
            ..f(2, 1, 3)
        };
        assert!(err(&[huge]).contains("does not divide"));
        let c = Integer::from(561);
        assert!(check_certificate(&c, &[f(2, 4, 2), f(5, 1, 2)]).is_err());
    }
}
