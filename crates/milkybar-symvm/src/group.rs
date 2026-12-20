//! The reference meanings of the concrete half (README, section 4.2 and decision 5): scalars mod
//! the group order on `U256` arithmetic, points as `curve25519-dalek` Edwards points or `k256`
//! projective points. None of it shares code with the precompiles it checks.
//!
//! Edwards points stay exact representatives, not Ristretto cosets: the precompiles act on
//! representatives, so the check compares those. Their symbolic meaning is up to torsion, as
//! Ristretto255's is.

use curve25519_dalek::Scalar as EdScalar;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint};
use milkybar_vm::U256;
use milkybar_vm::precompile::{SW_256, TE_256};

use crate::pin;
use crate::term::Endian;

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect();
    U256::from_be_slice(&b)
}

fn sub(a: U256, b: U256, m: U256) -> U256 {
    a.addmod(m.wrapping_sub(b), m)
}

/// `x^e mod m`, square and multiply.
fn pow(x: U256, e: U256, m: U256) -> U256 {
    (0..e.bit_len()).rev().fold(U256::ONE, |acc, i| {
        let acc = acc.mulmod(acc, m);
        match e.shift_right(i).0[0] & 1 {
            1 => acc.mulmod(x, m),
            _ => acc,
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Curve {
    /// Ristretto255's Edwards curve, extended `[X, Y, Z, T]`.
    Edwards25519,
    /// Projective `[X, Y, Z]`.
    Secp256k1,
}

/// A point's concrete value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    Ed(EdwardsPoint),
    Secp(ProjectivePoint),
}

impl std::ops::Add for Point {
    type Output = Point;

    fn add(self, other: Point) -> Point {
        match (self, other) {
            (Point::Ed(a), Point::Ed(b)) => Point::Ed(a + b),
            (Point::Secp(a), Point::Secp(b)) => Point::Secp(a + b),
            _ => unreachable!("one group per lift"),
        }
    }
}

impl std::ops::Neg for Point {
    type Output = Point;

    fn neg(self) -> Point {
        match self {
            Point::Ed(a) => Point::Ed(-a),
            Point::Secp(a) => Point::Secp(-a),
        }
    }
}

impl std::ops::Mul<U256> for Point {
    type Output = Point;

    /// `k · self` for the integer `k`, as the precompile multiplies: on Edwards that is not
    /// `(k mod ℓ) · self` when `self` has a torsion part, so `k = qℓ + r` gives
    /// `r · self + q · (ℓ · self)`.
    fn mul(self, k: U256) -> Point {
        match self {
            Point::Ed(p) => {
                let (q, r) = k.div_rem(hex(ED_L));
                let mut le = r.to_be_bytes();
                le.reverse();
                let lp = p * -EdScalar::ONE + p;
                let tail = (0..q.0[0]).fold(EdwardsPoint::default(), |acc, _| acc + lp);
                Point::Ed(p * EdScalar::from_bytes_mod_order(le) + tail)
            }
            Point::Secp(p) => {
                let k = <k256::Scalar as Reduce<k256::U256>>::reduce_bytes(&k.to_be_bytes().into());
                Point::Secp(p * k)
            }
        }
    }
}

const ED_P: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed";
const ED_D: &str = "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3";
const ED_L: &str = "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed";
const SECP_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const SECP_N: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

/// The manifest's group, when it is one this crate has reference meanings for.
#[derive(Clone, Debug)]
pub struct Group {
    curve: Curve,
    order: U256,
    descriptor: [U256; 3],
    generators: Vec<Point>,
}

impl Group {
    /// The group of order `order` over `descriptor` (`[p, a, b|d]`), with each declared
    /// generator's affine coordinates: `None` unless it is Ristretto255's Edwards curve or
    /// secp256k1 and every generator is on it.
    pub fn new(order: U256, descriptor: [U256; 3], generators: &[[U256; 2]]) -> Option<Group> {
        let ed_p = hex(ED_P);
        let curve = match (order, descriptor) {
            (q, [p, a, d]) if q == hex(ED_L) && p == ed_p && a == sub(p, U256::ONE, p) => {
                (d == hex(ED_D)).then_some(Curve::Edwards25519)?
            }
            (q, [p, a, b]) if q == hex(SECP_N) && p == hex(SECP_P) && a.is_zero() => {
                (b == U256::from_u64(7)).then_some(Curve::Secp256k1)?
            }
            _ => return None,
        };
        let mut g = Group {
            curve,
            order,
            descriptor,
            generators: Vec::new(),
        };
        g.generators = generators
            .iter()
            .map(|&[x, y]| match curve {
                Curve::Edwards25519 => g.point(&[x, y, U256::ONE, x.mulmod(y, ed_p)]),
                Curve::Secp256k1 => g.point(&[x, y, U256::ONE]),
            })
            .collect::<Option<_>>()?;
        Some(g)
    }

    pub(crate) fn order(&self) -> U256 {
        self.order
    }

    pub(crate) fn generators(&self) -> &[Point] {
        &self.generators
    }

    /// The `XOP` mode and descriptor of this group's curve ops.
    pub(crate) fn is_curve(&self, mode: u8, descriptor: &[U256]) -> bool {
        let shape = match self.curve {
            Curve::Edwards25519 => TE_256,
            Curve::Secp256k1 => SW_256,
        };
        mode == shape && descriptor == self.descriptor
    }

    /// Coordinates per point.
    pub(crate) fn coords(&self) -> usize {
        match self.curve {
            Curve::Edwards25519 => 4,
            Curve::Secp256k1 => 3,
        }
    }

    pub(crate) fn prime_order(&self) -> bool {
        self.curve == Curve::Secp256k1
    }

    /// `p` as `Σ cᵢ·Gᵢ` over the declared generators with each `cᵢ` in `-2..=2`, as `G - H`
    /// is: the nonzero `(i, cᵢ)` of the first combination equal to `p` as a group element.
    pub(crate) fn combination(&self, p: Point) -> Option<Vec<(u32, U256)>> {
        let gens = self.generators();
        // shortcut: up to 4 generators (5^4 combinations); more stay unresolved.
        if gens.len() > 4 {
            return None;
        }
        let small = |c: i64| match c < 0 {
            true => self.sub(U256::ZERO, U256::from_u64(c.unsigned_abs())),
            false => U256::from_u64(c as u64),
        };
        // On Ristretto255, representatives of one element encode alike.
        let same = |q: Point| q == p || self.encode(q).is_some_and(|e| Some(e) == self.encode(p));
        (0..5u32.pow(gens.len() as u32)).find_map(|k| {
            let cs: Vec<i64> = (0..gens.len() as u32)
                .map(|i| (k / 5u32.pow(i) % 5) as i64 - 2)
                .collect();
            let sum =
                (gens.iter().zip(&cs)).fold(self.identity(), |acc, (&g, &c)| acc + g * small(c));
            (cs.iter().any(|&c| c != 0) && same(sum)).then(|| {
                (0..)
                    .zip(cs)
                    .filter(|c| c.1 != 0)
                    .map(|(i, c)| (i, small(c)))
                    .collect()
            })
        })
    }

    pub(crate) fn identity(&self) -> Point {
        match self.curve {
            Curve::Edwards25519 => Point::Ed(EdwardsPoint::default()),
            Curve::Secp256k1 => Point::Secp(ProjectivePoint::IDENTITY),
        }
    }

    /// The point a precompile's canonical coordinates represent: `None` off the curve, or for
    /// an Edwards point whose `T` is not `XY/Z`.
    pub(crate) fn point(&self, c: &[U256]) -> Option<Point> {
        let p = self.descriptor[0];
        if c.len() != self.coords() || c.iter().any(|&w| w >= p) {
            return None;
        }
        let m = |a: U256, b: U256| a.mulmod(b, p);
        let affine = |z: U256| {
            let zi = pow(z, p.wrapping_sub(U256::from_u64(2)), p);
            (m(c[0], zi), m(c[1], zi))
        };
        match self.curve {
            Curve::Edwards25519 => {
                if c[2].is_zero() || m(c[0], c[1]) != m(c[2], c[3]) {
                    return None;
                }
                let (x, y) = affine(c[2]);
                let (xx, yy) = (m(x, x), m(y, y));
                let d = self.descriptor[2];
                // -x^2 + y^2 = 1 + d x^2 y^2
                if sub(yy, xx, p) != U256::ONE.addmod(m(d, m(xx, yy)), p) {
                    return None;
                }
                let mut b = y.to_be_bytes();
                b.reverse();
                b[31] |= ((x.0[0] & 1) as u8) << 7;
                let q = CompressedEdwardsY(b).decompress()?;
                (q.compress().0 == b).then_some(Point::Ed(q))
            }
            Curve::Secp256k1 if c[2].is_zero() => (c[0].is_zero() && !c[1].is_zero())
                .then_some(Point::Secp(ProjectivePoint::IDENTITY)),
            Curve::Secp256k1 => {
                let (x, y) = affine(c[2]);
                let e = EncodedPoint::from_affine_coordinates(
                    &x.to_be_bytes().into(),
                    &y.to_be_bytes().into(),
                    false,
                );
                let a: Option<AffinePoint> = AffinePoint::from_encoded_point(&e).into();
                let a = a?;
                (a.to_encoded_point(false) == e).then_some(Point::Secp(a.into()))
            }
        }
    }

    pub(crate) fn add(&self, a: U256, b: U256) -> U256 {
        a.addmod(b, self.order)
    }

    pub(crate) fn sub(&self, a: U256, b: U256) -> U256 {
        sub(a, b, self.order)
    }

    pub(crate) fn mul(&self, a: U256, b: U256) -> U256 {
        a.mulmod(b, self.order)
    }

    /// The pin table's name for this group.
    pub fn pin_group(&self) -> pin::Group {
        match self.curve {
            Curve::Edwards25519 => pin::Group::Ristretto255,
            Curve::Secp256k1 => pin::Group::Secp256k1,
        }
    }

    /// The byte order of the scalar encoding.
    pub(crate) fn endian(&self) -> Endian {
        match self.curve {
            Curve::Edwards25519 => Endian::Le,
            Curve::Secp256k1 => Endian::Be,
        }
    }

    /// The domain that prefixes every hash input (`mbg_domain`).
    pub(crate) fn domain(&self) -> Vec<u8> {
        match self.curve {
            Curve::Edwards25519 => b"milkybar-v1".to_vec(),
            Curve::Secp256k1 => {
                let id = |s: &[u8]| [&(s.len() as u32).to_le_bytes()[..], s].concat();
                [
                    &b"milkybar-v2"[..],
                    &id(b"Secp256k1"),
                    &id(b"sec1_compressed"),
                    &id(b"sha256"),
                ]
                .concat()
            }
        }
    }

    /// The wide reduction of 64 bytes to a scalar (`mbg_scalar_from_wide`): on Ristretto255
    /// all 64 little-endian, on secp256k1 the first 48 big-endian.
    pub(crate) fn wide(&self, b: &[u8; 64]) -> U256 {
        let q = self.order;
        let r256 = U256::MAX.div_rem(q).1.addmod(U256::ONE, q);
        let (lo, hi) = match self.curve {
            Curve::Edwards25519 => {
                let le =
                    |s: &[u8]| U256::from_be_slice(&s.iter().rev().copied().collect::<Vec<_>>());
                (le(&b[..32]), le(&b[32..]))
            }
            Curve::Secp256k1 => (
                U256::from_be_slice(&b[16..48]),
                U256::from_be_slice(&b[..16]),
            ),
        };
        lo.div_rem(q).1.addmod(hi.div_rem(q).1.mulmod(r256, q), q)
    }

    /// The wire encoding of a point, where this crate has a reference for it: Ristretto255's.
    pub(crate) fn encode(&self, p: Point) -> Option<[u8; 32]> {
        match p {
            Point::Ed(p) => Some(crate::meaning::ristretto_encode(&p)),
            Point::Secp(_) => None,
        }
    }

    /// Whether `b` is a canonical wire encoding: on Ristretto255, `curve25519-dalek` decodes it.
    pub(crate) fn decodes(&self, b: &[u8]) -> Option<bool> {
        match self.curve {
            Curve::Edwards25519 => Some(<[u8; 32]>::try_from(b).is_ok_and(|b| {
                curve25519_dalek::ristretto::CompressedRistretto(b)
                    .decompress()
                    .is_some()
            })),
            Curve::Secp256k1 => None,
        }
    }

    /// `a^e`; `a^(q-2)` is the inverse, and 0 for 0 as the precompile gives.
    pub(crate) fn pow(&self, a: U256, e: U256) -> U256 {
        pow(a, e, self.order)
    }
}

/// Ristretto255's group with the Ed25519 base point as its generator.
#[cfg(test)]
pub(crate) fn ristretto() -> Group {
    let p = hex(ED_P);
    let base = [
        hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
        hex("6666666666666666666666666666666666666666666666666666666666666658"),
    ];
    Group::new(hex(ED_L), [p, sub(p, U256::ONE, p), hex(ED_D)], &[base]).expect("ed25519")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generators_and_arithmetic() {
        let (p, q) = (hex(ED_P), hex(ED_L));
        let g = ristretto();
        let base = curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
        assert_eq!(g.generators(), &[Point::Ed(base)]);
        let a = sub(p, U256::ONE, p);
        let x = hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a");
        assert!(Group::new(q, [p, a, U256::ONE], &[[x, x]]).is_none());
        assert!(Group::new(q, [p, a, hex(ED_D)], &[[x, x]]).is_none());
        // ℓ·B is the identity. A point of order 8 and ℓ ≡ 5 (mod 8): (ℓ + 3)·(B + t) = 3B,
        // where (3 mod ℓ)·(B + t) keeps 3t.
        assert_eq!(Point::Ed(base) * q, g.identity());
        let t = curve25519_dalek::constants::EIGHT_TORSION[1];
        let k = q.wrapping_add(U256::from_u64(3));
        assert_eq!(
            Point::Ed(base + t) * k,
            Point::Ed(base * EdScalar::from(3u8))
        );
        let five = U256::from_u64(5);
        let inv = g.pow(five, sub(q, U256::from_u64(2), q));
        assert_eq!(g.mul(inv, five), U256::ONE);
    }
}
