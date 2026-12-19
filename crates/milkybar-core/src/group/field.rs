//! Scalars and points of a catalog group, as enums over the `curve25519-dalek`
//! and `k256` types (plan WS9 design item 5).
//!
//! Every operation dispatches on the variant. Both operands of a binary
//! operation always come from the same group, because a protocol declares
//! exactly one; mixing them is a bug and panics rather than computing nonsense.

use super::{GroupId, GroupSpec};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::traits::Identity;
use curve25519_dalek::{RistrettoPoint, Scalar as RScalar};
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::bigint::U512;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar as KScalar};
use rand_core::{CryptoRng, RngCore};
use std::fmt::Debug;
use std::iter::Sum;
use std::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

/// An element of the scalar field Z_q of a catalog group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fq {
    Ristretto255(RScalar),
    Secp256k1(KScalar),
}

/// An element of a catalog group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elem {
    Ristretto255(RistrettoPoint),
    Secp256k1(ProjectivePoint),
}

#[cold]
#[inline(never)]
fn mixed() -> ! {
    panic!("operands from different groups")
}

impl Fq {
    #[inline]
    pub fn zero(g: GroupId) -> Self {
        Self::from_u64(g, 0)
    }

    #[inline]
    pub fn one(g: GroupId) -> Self {
        Self::from_u64(g, 1)
    }

    #[inline]
    pub fn from_u64(g: GroupId, n: u64) -> Self {
        match g {
            GroupId::Ristretto255 => Self::Ristretto255(RScalar::from(n)),
            GroupId::Secp256k1 => Self::Secp256k1(KScalar::from(n)),
        }
    }

    /// A uniform scalar: [`GroupSpec::wide_len`] bytes from `rng`, reduced as
    /// [`Fq::from_wide`] does. For Ristretto255 that is exactly dalek's
    /// `Scalar::random`, so draws stay byte-identical.
    pub fn random<R: RngCore + CryptoRng>(g: GroupId, rng: &mut R) -> Self {
        let mut wide = [0u8; 64];
        let wide = &mut wide[..g.spec().wide_len];
        rng.fill_bytes(wide);
        Self::from_wide(g, wide)
    }

    /// Reduces exactly [`GroupSpec::wide_len`] bytes mod q, read in the byte
    /// order of the group's scalar encoding.
    pub fn from_wide(g: GroupId, bytes: &[u8]) -> Self {
        assert_eq!(bytes.len(), g.spec().wide_len, "wide input length");
        match g {
            GroupId::Ristretto255 => Self::Ristretto255(RScalar::from_bytes_mod_order_wide(
                bytes.try_into().unwrap(),
            )),
            GroupId::Secp256k1 => {
                let mut be = [0u8; 64];
                be[64 - bytes.len()..].copy_from_slice(bytes);
                Self::Secp256k1(KScalar::reduce(U512::from_be_slice(&be)))
            }
        }
    }

    /// Decodes a canonical scalar: exactly 32 bytes, below q, in the byte order
    /// of the group's scalar encoding.
    pub fn from_canonical(g: GroupId, bytes: &[u8]) -> Option<Self> {
        let bytes: [u8; 32] = bytes.try_into().ok()?;
        match g {
            GroupId::Ristretto255 => {
                Option::from(RScalar::from_canonical_bytes(bytes)).map(Self::Ristretto255)
            }
            GroupId::Secp256k1 => {
                Option::from(KScalar::from_repr(bytes.into())).map(Self::Secp256k1)
            }
        }
    }

    /// The canonical 32-byte encoding; inverse of [`Fq::from_canonical`].
    pub fn to_bytes(&self) -> [u8; 32] {
        match self {
            Self::Ristretto255(a) => a.to_bytes(),
            Self::Secp256k1(a) => a.to_bytes().into(),
        }
    }

    #[inline]
    pub fn group(&self) -> GroupId {
        match self {
            Self::Ristretto255(_) => GroupId::Ristretto255,
            Self::Secp256k1(_) => GroupId::Secp256k1,
        }
    }

    pub fn spec(&self) -> &'static GroupSpec {
        self.group().spec()
    }

    #[inline]
    pub fn is_zero(&self) -> bool {
        match self {
            Self::Ristretto255(a) => *a == RScalar::ZERO,
            Self::Secp256k1(a) => bool::from(a.is_zero()),
        }
    }

    /// The multiplicative inverse, with `invert(0) == 0` as in dalek, so results
    /// over Ristretto255 stay identical to the dalek-based engine.
    #[inline]
    pub fn invert(&self) -> Self {
        match self {
            Self::Ristretto255(a) => Self::Ristretto255(a.invert()),
            Self::Secp256k1(a) => Self::Secp256k1(a.invert().unwrap_or(KScalar::ZERO)),
        }
    }

    /// The multiplicative inverse, or `None` for zero.
    #[inline]
    pub fn checked_invert(&self) -> Option<Self> {
        (!self.is_zero()).then(|| self.invert())
    }
}

impl Elem {
    #[inline]
    pub fn identity(g: GroupId) -> Self {
        match g {
            GroupId::Ristretto255 => Self::Ristretto255(RistrettoPoint::identity()),
            GroupId::Secp256k1 => Self::Secp256k1(ProjectivePoint::IDENTITY),
        }
    }

    /// The group's standard generator, as pinned in the catalog.
    #[inline]
    pub fn generator(g: GroupId) -> Self {
        match g {
            GroupId::Ristretto255 => Self::Ristretto255(RISTRETTO_BASEPOINT_POINT),
            GroupId::Secp256k1 => Self::Secp256k1(ProjectivePoint::GENERATOR),
        }
    }

    #[inline]
    pub fn group(&self) -> GroupId {
        match self {
            Self::Ristretto255(_) => GroupId::Ristretto255,
            Self::Secp256k1(_) => GroupId::Secp256k1,
        }
    }

    #[inline]
    pub fn is_identity(&self) -> bool {
        *self == Self::identity(self.group())
    }

    /// The point in the group's canonical wire encoding, or `None` if the
    /// encoding cannot represent it (the secp256k1 identity, decision D10).
    pub fn encode(&self) -> Option<Vec<u8>> {
        match self {
            Self::Ristretto255(p) => Some(p.compress().as_bytes().to_vec()),
            Self::Secp256k1(p) => (!self.is_identity())
                .then(|| p.to_affine().to_encoded_point(true).as_bytes().to_vec()),
        }
    }

    /// Decodes the group's canonical wire encoding strictly; inverse of
    /// [`Elem::encode`]. Ristretto255: 32 bytes, RFC 9496. `sec1_compressed`:
    /// exactly 33 bytes, prefix `02` or `03`, then a big-endian x below p with
    /// x³ + 7 a square; no other prefix, length or reduction is accepted.
    pub fn decode(g: GroupId, bytes: &[u8]) -> Option<Self> {
        match g {
            GroupId::Ristretto255 => CompressedRistretto::from_slice(bytes)
                .ok()?
                .decompress()
                .map(Self::Ristretto255),
            GroupId::Secp256k1 => {
                if bytes.len() != 33 || !matches!(bytes[0], 2 | 3) {
                    return None;
                }
                let point = EncodedPoint::from_bytes(bytes).ok()?;
                Option::from(AffinePoint::from_encoded_point(&point))
                    .map(|p: AffinePoint| Self::Secp256k1(p.into()))
            }
        }
    }
}

macro_rules! binop {
    ($trait:ident, $method:ident, $lhs:ident, $rhs:ident => $out:ident) => {
        impl $trait<$rhs> for $lhs {
            type Output = $out;

            #[inline]
            fn $method(self, rhs: $rhs) -> $out {
                match (self, rhs) {
                    ($lhs::Ristretto255(a), $rhs::Ristretto255(b)) => {
                        $out::Ristretto255(a.$method(b))
                    }
                    ($lhs::Secp256k1(a), $rhs::Secp256k1(b)) => $out::Secp256k1(a.$method(b)),
                    _ => mixed(),
                }
            }
        }
    };
}

binop!(Add, add, Fq, Fq => Fq);
binop!(Sub, sub, Fq, Fq => Fq);
binop!(Mul, mul, Fq, Fq => Fq);
binop!(Add, add, Elem, Elem => Elem);
binop!(Sub, sub, Elem, Elem => Elem);
binop!(Mul, mul, Elem, Fq => Elem);

impl Mul<Elem> for Fq {
    type Output = Elem;

    #[inline]
    fn mul(self, rhs: Elem) -> Elem {
        rhs * self
    }
}

impl Neg for Fq {
    type Output = Fq;

    #[inline]
    fn neg(self) -> Fq {
        match self {
            Self::Ristretto255(a) => Self::Ristretto255(-a),
            Self::Secp256k1(a) => Self::Secp256k1(-a),
        }
    }
}

impl Neg for Elem {
    type Output = Elem;

    #[inline]
    fn neg(self) -> Elem {
        match self {
            Self::Ristretto255(a) => Self::Ristretto255(-a),
            Self::Secp256k1(a) => Self::Secp256k1(-a),
        }
    }
}

/// The field arithmetic Gaussian elimination and polynomial algebra need, with
/// no group attached: every operation of a commutative field, and nothing that
/// names a curve, a point or [`Fq`].
///
/// [`Field`] is the catalog case, one scalar field per group. Splitting the
/// arithmetic out lets `attack::algebra` and `attack::linalg` be generic over
/// the coefficients, so a theory whose coefficients are not a group's scalars —
/// GF(2) for the XOR theory, for example — reuses the same echelon form
/// (`crates/milkybar-core/src/attack/README.md`, WS15 §2.4).
pub trait Coeff:
    Copy
    + Eq
    + Debug
    + Add<Output = Self>
    + Sub<Output = Self>
    + Mul<Output = Self>
    + Neg<Output = Self>
    + AddAssign
    + SubAssign
    + MulAssign
    + From<u64>
    + Sum
    + 'static
{
    const ZERO: Self;
    const ONE: Self;

    /// The multiplicative inverse, with `invert(0) == 0` as [`Fq::invert`].
    fn invert(&self) -> Self;
}

/// A catalog group's scalar field as its raw library type, for hot loops that
/// are generic over the group and monomorphised once per group: `Fq` pays its
/// dispatch on every operation (about +7% on mul and +22% on add, #119).
/// [`Fq`] and [`Elem`] stay the boundary types; `from_fq`, `from_elem` and
/// `Into` convert.
pub trait Field: Coeff + Into<Fq> {
    type Point: Copy + Eq + Debug + Into<Elem> + AddAssign + Mul<Self, Output = Self::Point>;

    const GROUP: GroupId;

    fn generator() -> Self::Point;
    fn identity() -> Self::Point;
    /// The raw scalar; panics on a scalar of another group.
    fn from_fq(x: Fq) -> Self;
    /// The raw point; panics on a point of another group.
    fn from_elem(p: Elem) -> Self::Point;

    /// A uniform scalar, drawn as [`Fq::random`] draws it.
    fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self::from_fq(Fq::random(Self::GROUP, rng))
    }

    /// The canonical residue in `0..q`, little-endian whatever the group's
    /// scalar encoding.
    fn to_le_bytes(&self) -> [u8; 32] {
        let mut b = Into::<Fq>::into(*self).to_bytes();
        if Self::GROUP == GroupId::Secp256k1 {
            b.reverse();
        }
        b
    }
}

macro_rules! field {
    ($variant:ident, $scalar:ty, $point:ty, $invert:expr, $generator:expr, $identity:expr) => {
        impl From<$scalar> for Fq {
            #[inline]
            fn from(x: $scalar) -> Fq {
                Fq::$variant(x)
            }
        }

        impl From<$point> for Elem {
            #[inline]
            fn from(p: $point) -> Elem {
                Elem::$variant(p)
            }
        }

        impl Coeff for $scalar {
            const ZERO: Self = <$scalar>::ZERO;
            const ONE: Self = <$scalar>::ONE;

            #[inline]
            fn invert(&self) -> Self {
                $invert(self)
            }
        }

        impl Field for $scalar {
            type Point = $point;

            const GROUP: GroupId = GroupId::$variant;

            #[inline]
            fn generator() -> $point {
                $generator
            }

            #[inline]
            fn identity() -> $point {
                $identity
            }

            #[inline]
            fn from_fq(x: Fq) -> Self {
                match x {
                    Fq::$variant(a) => a,
                    _ => mixed(),
                }
            }

            #[inline]
            fn from_elem(p: Elem) -> $point {
                match p {
                    Elem::$variant(a) => a,
                    _ => mixed(),
                }
            }
        }
    };
}

field!(
    Ristretto255,
    RScalar,
    RistrettoPoint,
    RScalar::invert,
    RISTRETTO_BASEPOINT_POINT,
    RistrettoPoint::identity()
);
field!(
    Secp256k1,
    KScalar,
    ProjectivePoint,
    |a: &KScalar| a.invert().unwrap_or(KScalar::ZERO),
    ProjectivePoint::GENERATOR,
    ProjectivePoint::IDENTITY
);

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
    use k256::elliptic_curve::bigint::{Encoding, NonZero, U256};

    const GROUPS: [GroupId; 2] = [GroupId::Ristretto255, GroupId::Secp256k1];

    /// SplitMix64: a fixed, dependency-free source of test inputs.
    struct Seeded(u64);

    impl Seeded {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn bytes<const N: usize>(&mut self) -> [u8; N] {
            std::array::from_fn(|_| self.next() as u8)
        }

        /// Uniform-ish scalars plus the edge cases 0, 1, -1 and 2 up front.
        fn scalars(&mut self, g: GroupId, n: usize) -> Vec<Fq> {
            let one = Fq::one(g);
            let edges = [Fq::zero(g), one, -one, one + one];
            let wide = g.spec().wide_len;
            let rest = (edges.len()..n).map(|_| Fq::from_wide(g, &self.bytes::<64>()[..wide]));
            edges.into_iter().chain(rest).collect()
        }
    }

    #[test]
    fn ristretto255_matches_dalek() {
        assert_eq!(RScalar::ZERO.invert(), RScalar::ZERO, "dalek's convention");
        let mut rng = Seeded(1);
        let raw = |x: Fq| match x {
            Fq::Ristretto255(a) => a,
            Fq::Secp256k1(_) => unreachable!(),
        };
        let xs = rng.scalars(GroupId::Ristretto255, 10_000);
        for (&a, &b) in xs.iter().zip(xs.iter().rev()) {
            let (ra, rb) = (raw(a), raw(b));
            assert_eq!(raw(a + b), ra + rb);
            assert_eq!(raw(a - b), ra - rb);
            assert_eq!(raw(a * b), ra * rb);
            assert_eq!(raw(-a), -ra);
            assert_eq!(raw(a.invert()), ra.invert());
            assert_eq!(a.is_zero(), ra == RScalar::ZERO);
            assert_eq!(a.to_bytes(), ra.to_bytes());
            assert_eq!(
                Fq::from_canonical(GroupId::Ristretto255, &a.to_bytes()),
                Some(a)
            );
        }
        let wide: [u8; 64] = rng.bytes();
        assert_eq!(
            raw(Fq::from_wide(GroupId::Ristretto255, &wide)),
            RScalar::from_bytes_mod_order_wide(&wide)
        );
    }

    #[test]
    fn secp256k1_matches_k256() {
        let mut rng = Seeded(2);
        let raw = |x: Fq| match x {
            Fq::Secp256k1(a) => a,
            Fq::Ristretto255(_) => unreachable!(),
        };
        let xs = rng.scalars(GroupId::Secp256k1, 10_000);
        for (&a, &b) in xs.iter().zip(xs.iter().rev()) {
            let (ka, kb) = (raw(a), raw(b));
            assert_eq!(raw(a + b), ka + kb);
            assert_eq!(raw(a - b), ka - kb);
            assert_eq!(raw(a * b), ka * kb);
            assert_eq!(raw(-a), -ka);
            assert_eq!(raw(a.invert()), ka.invert().unwrap_or(KScalar::ZERO));
            assert_eq!(a.to_bytes(), <[u8; 32]>::from(ka.to_bytes()));
            assert_eq!(
                Fq::from_canonical(GroupId::Secp256k1, &a.to_bytes()),
                Some(a)
            );
        }
    }

    /// Both variants against plain modular arithmetic mod the catalog's pinned
    /// order: ties the arithmetic to the constants and to each other.
    #[test]
    fn field_ops_match_bigint_oracle() {
        for (seed, g) in GROUPS.into_iter().enumerate() {
            let mut rng = Seeded(10 + seed as u64);
            let spec = g.spec();
            let q = U256::from_be_bytes(spec.order);
            let params = DynResidueParams::new(&q);
            let to_be = |x: Fq| {
                let mut b = x.to_bytes();
                if g == GroupId::Ristretto255 {
                    b.reverse();
                }
                U256::from_be_bytes(b)
            };
            let res = |x: Fq| DynResidue::new(&to_be(x), params);
            let xs = rng.scalars(g, 2_000);
            for (&a, &b) in xs.iter().zip(xs.iter().rev()) {
                assert_eq!(res(a + b), res(a).add(&res(b)));
                assert_eq!(res(a - b), res(a).sub(&res(b)));
                assert_eq!(res(a * b), res(a).mul(&res(b)));
                assert_eq!(res(-a), res(a).neg());
                match a.checked_invert() {
                    Some(inv) => assert_eq!(res(a * inv), DynResidue::one(params)),
                    None => assert!(a.is_zero() && a.invert().is_zero()),
                }
            }
            // q - 1 decodes, q does not.
            let q_minus_1 = q.wrapping_sub(&U256::ONE);
            assert_eq!(to_be(-Fq::one(g)), q_minus_1);
            let mut q_bytes = spec.order;
            if g == GroupId::Ristretto255 {
                q_bytes.reverse();
            }
            assert_eq!(Fq::from_canonical(g, &q_bytes), None);
            assert_eq!(Fq::from_canonical(g, &q_bytes[1..]), None);
            // from_wide is reduction of the wide integer mod q.
            let wide: [u8; 64] = rng.bytes();
            let wide = &wide[..spec.wide_len];
            let mut be = [0u8; 64];
            be[64 - wide.len()..].copy_from_slice(wide);
            if g == GroupId::Ristretto255 {
                be.reverse();
            }
            let modulus = NonZero::new(U512::from((q, U256::ZERO))).unwrap();
            let (_, low) = U512::from_be_slice(&be).rem(&modulus).split();
            assert_eq!(to_be(Fq::from_wide(g, wide)), low);
        }
    }

    #[test]
    fn group_laws_and_encodings() {
        for (seed, g) in GROUPS.into_iter().enumerate() {
            let mut rng = Seeded(20 + seed as u64);
            let base = Elem::generator(g);
            assert_eq!(base.encode().as_deref(), Some(g.spec().generator));
            assert_eq!(-Fq::one(g) * base, -base);
            assert!(Elem::identity(g).is_identity());
            assert_eq!(Fq::zero(g) * base, Elem::identity(g));
            assert_eq!(
                Elem::identity(g).encode().is_some(),
                g.spec().encodings[0].spec().encodes_identity
            );
            let xs = rng.scalars(g, 64);
            for (&a, &b) in xs.iter().zip(xs.iter().rev()) {
                assert_eq!(a * base + b * base, (a + b) * base);
                assert_eq!(a * base - b * base, (a - b) * base);
                assert_eq!(a * (b * base), (a * b) * base);
                assert_eq!(base * a, a * base);
            }
        }
        let k = KScalar::from(7u64);
        let p = Fq::from_u64(GroupId::Secp256k1, 7) * Elem::generator(GroupId::Secp256k1);
        let expected = (ProjectivePoint::GENERATOR * k)
            .to_affine()
            .to_encoded_point(true);
        assert_eq!(p.encode().as_deref(), Some(expected.as_bytes()));
        let r = Fq::from_u64(GroupId::Ristretto255, 7) * Elem::generator(GroupId::Ristretto255);
        let expected = (RISTRETTO_BASEPOINT_POINT * RScalar::from(7u64)).compress();
        assert_eq!(r.encode().as_deref(), Some(&expected.as_bytes()[..]));
    }

    #[test]
    fn codec_round_trips() {
        for (seed, g) in GROUPS.into_iter().enumerate() {
            let base = Elem::generator(g);
            for x in Seeded(50 + seed as u64).scalars(g, 200) {
                assert_eq!(Fq::from_canonical(g, &x.to_bytes()), Some(x));
                let p = x * base;
                match p.encode() {
                    Some(b) => assert_eq!(Elem::decode(g, &b), Some(p)),
                    None => assert!(p.is_identity() && g == GroupId::Secp256k1),
                }
            }
        }
    }

    /// `sec1_compressed` decodes only `02`/`03` || a big-endian x below p with
    /// x³ + 7 a square, and scalars only below n.
    #[test]
    fn sec1_compressed_rejects_malformed_inputs() {
        let g = GroupId::Secp256k1;
        let p = U256::from_be_bytes(g.spec().field);
        let params = DynResidueParams::new(&p);
        let half = p.wrapping_sub(&U256::ONE).shr_vartime(1);
        // Euler's criterion, computed apart from k256.
        let square = |x: U256| {
            let x = DynResidue::new(&x, params);
            let rhs = x
                .square()
                .mul(&x)
                .add(&DynResidue::new(&U256::from_u8(7), params));
            rhs.pow(&half) == DynResidue::one(params)
        };
        let point = |prefix: u8, x: U256| [&[prefix][..], &x.to_be_bytes()].concat();
        let on = (1u64..).map(U256::from_u64).find(|x| square(*x)).unwrap();
        let off = (1u64..).map(U256::from_u64).find(|x| !square(*x)).unwrap();
        assert!(Elem::decode(g, &point(2, on)).is_some());
        assert!(Elem::decode(g, &point(3, on)).is_some());
        for prefix in [2, 3] {
            assert_eq!(
                Elem::decode(g, &point(prefix, off)),
                None,
                "x³ + 7 not a square"
            );
            assert_eq!(Elem::decode(g, &point(prefix, p)), None, "x = p");
            assert_eq!(
                Elem::decode(g, &point(prefix, p.wrapping_add(&on))),
                None,
                "x ≥ p"
            );
        }
        let good = Elem::generator(g).encode().unwrap();
        for prefix in [0, 1, 4] {
            assert_eq!(
                Elem::decode(g, &point(prefix, on)),
                None,
                "prefix {prefix:02x}"
            );
        }
        let uncompressed = ProjectivePoint::GENERATOR
            .to_affine()
            .to_encoded_point(false);
        assert_eq!(Elem::decode(g, uncompressed.as_bytes()), None);
        assert_eq!(Elem::decode(g, &good[..32]), None, "length 32");
        assert_eq!(
            Elem::decode(g, &[&good[..], &[0]].concat()),
            None,
            "length 34"
        );
        assert_eq!(Elem::decode(g, &[0]), None, "the identity");
        assert_eq!(Fq::from_canonical(g, &g.spec().order), None, "n");
        assert_eq!(Fq::from_canonical(g, &[0xff; 32]), None, "2^256 - 1");
        let n_minus_1 = (-Fq::one(g)).to_bytes();
        assert_eq!(Fq::from_canonical(g, &n_minus_1), Some(-Fq::one(g)));
        assert_eq!(Fq::from_canonical(g, &n_minus_1[1..]), None, "31 bytes");
    }

    #[test]
    #[should_panic(expected = "different groups")]
    fn mixing_groups_panics() {
        let _ = Fq::one(GroupId::Ristretto255) + Fq::one(GroupId::Secp256k1);
    }

    #[test]
    #[should_panic(expected = "different groups")]
    fn mixing_groups_in_scalar_mul_panics() {
        let _ = Fq::one(GroupId::Secp256k1) * Elem::generator(GroupId::Ristretto255);
    }

    /// The raw [`Field`] types compute exactly what `Fq` and `Elem` do.
    #[test]
    fn field_matches_fq() {
        fn check<F: Field>(g: GroupId) {
            let xs = Seeded(40).scalars(g, 1_000);
            assert_eq!(F::ZERO.into(), Fq::zero(g));
            assert_eq!(F::ONE.into(), Fq::one(g));
            assert_eq!(F::generator().into(), Elem::generator(g));
            assert_eq!(F::identity().into(), Elem::identity(g));
            for (&a, &b) in xs.iter().zip(xs.iter().rev()) {
                let (ra, rb) = (F::from_fq(a), F::from_fq(b));
                assert_eq!((ra + rb).into(), a + b);
                assert_eq!((ra - rb).into(), a - b);
                assert_eq!((ra * rb).into(), a * b);
                assert_eq!((-ra).into(), -a);
                assert_eq!(ra.invert().into(), a.invert());
            }
            let p = xs[7] * Elem::generator(g);
            assert_eq!((F::from_elem(p) * F::from_fq(xs[9])).into(), p * xs[9]);
        }
        check::<RScalar>(GroupId::Ristretto255);
        check::<KScalar>(GroupId::Secp256k1);
    }

    #[test]
    #[should_panic(expected = "different groups")]
    fn field_refuses_another_group() {
        let _ = RScalar::from_fq(Fq::one(GroupId::Secp256k1));
    }

    /// Enum dispatch against raw dalek scalars. Run with
    /// `cargo test --release -p milkybar-core dispatch_overhead -- --ignored --nocapture`.
    #[test]
    #[ignore = "benchmark; run in release with --nocapture"]
    fn dispatch_overhead() {
        use std::hint::black_box;
        use std::time::Instant;
        fn time(f: impl Fn()) -> f64 {
            (0..5)
                .map(|_| {
                    let t = Instant::now();
                    f();
                    t.elapsed().as_secs_f64()
                })
                .fold(f64::INFINITY, f64::min)
        }
        let g = GroupId::Ristretto255;
        let xs = Seeded(30).scalars(g, 1_000);
        let raws: Vec<RScalar> = xs
            .iter()
            .map(|x| match x {
                Fq::Ristretto255(a) => *a,
                Fq::Secp256k1(_) => unreachable!(),
            })
            .collect();
        let reps = 200;
        let report = |op: &str, fq: f64, raw: f64| {
            println!(
                "{op:>6}: Fq {fq:.4}s, dalek {raw:.4}s, overhead {:+.1}%",
                (fq / raw - 1.0) * 100.0
            );
        };
        let fq = time(|| {
            for _ in 0..reps {
                black_box(xs.iter().fold(Fq::one(g), |acc, &x| black_box(acc * x)));
            }
        });
        let raw = time(|| {
            for _ in 0..reps {
                black_box(raws.iter().fold(RScalar::ONE, |acc, &x| black_box(acc * x)));
            }
        });
        report("mul", fq, raw);
        let fq = time(|| {
            for _ in 0..reps {
                black_box(xs.iter().fold(Fq::zero(g), |acc, &x| black_box(acc + x)));
            }
        });
        let raw = time(|| {
            for _ in 0..reps {
                black_box(
                    raws.iter()
                        .fold(RScalar::ZERO, |acc, &x| black_box(acc + x)),
                );
            }
        });
        report("add", fq, raw);
        let fq = time(|| {
            for x in &xs[..200] {
                black_box(black_box(*x).invert());
            }
        });
        let raw = time(|| {
            for x in &raws[..200] {
                black_box(black_box(*x).invert());
            }
        });
        report("invert", fq, raw);
    }
}
