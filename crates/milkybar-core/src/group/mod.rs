//! The closed, built-in catalog of prime-order groups, wire encodings and hash
//! functions a protocol may declare (plan WS9, decision D11).
//!
//! Every entry is pinned: changing a constant changes what every layer computes,
//! so the tests below check each one independently (primality, size, and
//! agreement with `curve25519-dalek` and `k256`). Names not in the catalog are
//! refused; a few common ones are refused with a reason, see [`refusal`].

mod field;
mod profile;

pub use field::{Coeff, Elem, Field, Fq};
pub use profile::{Domain, Profile, require_legacy, twin};

/// A group in the catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GroupId {
    Ristretto255,
    Secp256k1,
}

/// A wire encoding: a complete profile for points and scalars of one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncodingId {
    /// 32-byte RFC 9496 points; 32-byte little-endian scalars below the order.
    Ristretto255,
    /// 33-byte `02`/`03` || big-endian x points; 32-byte big-endian scalars below
    /// the order. The identity has no encoding (decision D10).
    Sec1Compressed,
}

/// A hash function protocols may use for `hash` and `hash_scalar`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashId {
    Sha256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Debug)]
pub struct GroupSpec {
    pub id: GroupId,
    pub name: &'static str,
    /// The prime group order q, big-endian.
    pub order: [u8; 32],
    /// The prime modulus of the curve's base field, big-endian.
    pub field: [u8; 32],
    /// The standard generator in the group's canonical encoding.
    pub generator: &'static [u8],
    /// Bytes reduced mod q to hash to a scalar: at least bits(q) + 128 bits, so
    /// the bias of the reduction is below 2^-128.
    pub wide_len: usize,
    /// The encodings accepted for this group; the first is its canonical one.
    pub encodings: &'static [EncodingId],
}

#[derive(Debug)]
pub struct EncodingSpec {
    pub id: EncodingId,
    pub name: &'static str,
    pub group: GroupId,
    pub point_len: usize,
    pub scalar_len: usize,
    pub scalar_endian: Endian,
    pub encodes_identity: bool,
}

#[derive(Debug)]
pub struct HashSpec {
    pub id: HashId,
    pub name: &'static str,
    pub output_len: usize,
}

pub const GROUPS: [GroupSpec; 2] = [
    GroupSpec {
        id: GroupId::Ristretto255,
        name: "Ristretto255",
        order: hex32("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
        field: hex32("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"),
        generator: &hex32("e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76"),
        wide_len: 64,
        encodings: &[EncodingId::Ristretto255],
    },
    GroupSpec {
        id: GroupId::Secp256k1,
        name: "Secp256k1",
        order: hex32("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
        field: hex32("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
        generator: &hex33("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        wide_len: 48,
        encodings: &[EncodingId::Sec1Compressed],
    },
];

pub const ENCODINGS: [EncodingSpec; 2] = [
    EncodingSpec {
        id: EncodingId::Ristretto255,
        name: "ristretto255",
        group: GroupId::Ristretto255,
        point_len: 32,
        scalar_len: 32,
        scalar_endian: Endian::Little,
        encodes_identity: true,
    },
    EncodingSpec {
        id: EncodingId::Sec1Compressed,
        name: "sec1_compressed",
        group: GroupId::Secp256k1,
        point_len: 33,
        scalar_len: 32,
        scalar_endian: Endian::Big,
        encodes_identity: false,
    },
];

pub const HASHES: [HashSpec; 1] = [HashSpec {
    id: HashId::Sha256,
    name: "sha256",
    output_len: 32,
}];

/// Names refused on purpose, with the reason the catalog leaves them out.
const REFUSED: [(&str, &str); 3] = [
    (
        "Ed25519",
        "Ed25519 has cofactor 8; use Ristretto255, its prime-order quotient",
    ),
    (
        "Curve25519",
        "Curve25519 has cofactor 8; use Ristretto255, its prime-order quotient",
    ),
    (
        "bip340_xonly",
        "x-only encoding maps P and -P to the same bytes, so it cannot encode a `Point`",
    ),
];

impl GroupId {
    pub fn spec(self) -> &'static GroupSpec {
        GROUPS.iter().find(|g| g.id == self).unwrap()
    }
}

impl EncodingId {
    pub fn spec(self) -> &'static EncodingSpec {
        ENCODINGS.iter().find(|e| e.id == self).unwrap()
    }
}

impl HashId {
    pub fn spec(self) -> &'static HashSpec {
        HASHES.iter().find(|h| h.id == self).unwrap()
    }
}

pub fn group(name: &str) -> Option<GroupId> {
    GROUPS.iter().find(|g| g.name == name).map(|g| g.id)
}

pub fn encoding(name: &str) -> Option<EncodingId> {
    ENCODINGS.iter().find(|e| e.name == name).map(|e| e.id)
}

pub fn hash(name: &str) -> Option<HashId> {
    HASHES.iter().find(|h| h.name == name).map(|h| h.id)
}

/// Why `name` is deliberately not in the catalog, if it is a known refusal.
pub fn refusal(name: &str) -> Option<&'static str> {
    REFUSED
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, why)| *why)
}

const fn hex_nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("bad hex digit"),
    }
}

const fn hex<const N: usize>(s: &str) -> [u8; N] {
    let s = s.as_bytes();
    assert!(s.len() == 2 * N);
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = hex_nibble(s[2 * i]) << 4 | hex_nibble(s[2 * i + 1]);
        i += 1;
    }
    out
}

const fn hex32(s: &str) -> [u8; 32] {
    hex(s)
}

const fn hex33(s: &str) -> [u8; 33] {
    hex(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use k256::elliptic_curve::bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
    use k256::elliptic_curve::bigint::{Encoding, Integer, U256};

    fn bits(be: &[u8; 32]) -> usize {
        U256::from_be_bytes(*be).bits()
    }

    /// A fixed-base strong probable-prime test (Miller–Rabin with the first 32
    /// primes as bases). Fixed bases give no error bound against an adversarial
    /// composite; this guards pinned, publicly known primes against a typo. The
    /// exact values are pinned deterministically by `ristretto255_matches_dalek`
    /// and `secp256k1_matches_k256`, which compare them with the libraries.
    fn is_probable_prime(be: &[u8; 32]) -> bool {
        const BASES: [u64; 32] = [
            2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83,
            89, 97, 101, 103, 107, 109, 113, 127, 131,
        ];
        let n = U256::from_be_bytes(*be);
        if !bool::from(n.is_odd()) {
            return false;
        }
        let n1 = n.wrapping_sub(&U256::ONE);
        let s = n1.trailing_zeros();
        let d = n1.shr_vartime(s);
        let params = DynResidueParams::new(&n);
        let one = DynResidue::one(params);
        let minus_one = DynResidue::new(&n1, params);
        BASES.iter().all(|&a| {
            let mut x = DynResidue::new(&U256::from_u64(a), params).pow(&d);
            if x == one || x == minus_one {
                return true;
            }
            (1..s).any(|_| {
                x = x.square();
                x == minus_one
            })
        })
    }

    #[test]
    fn miller_rabin_separates_primes_from_composites() {
        let prime = U256::from_u64(0xffff_ffff_ffff_ffc5).to_be_bytes(); // 2^64 - 59
        let carmichael = U256::from_u64(561).to_be_bytes();
        let semiprime = U256::from_u64(4_294_967_291 * 4_294_967_279).to_be_bytes();
        assert!(is_probable_prime(&prime));
        assert!(!is_probable_prime(&carmichael));
        assert!(!is_probable_prime(&semiprime));
    }

    /// The orders and fields are well-known primes; the exact values are checked
    /// against dalek, k256 and their closed forms below.
    #[test]
    fn orders_and_fields_are_large_primes() {
        for g in &GROUPS {
            assert!(is_probable_prime(&g.order), "{} order", g.name);
            assert!(is_probable_prime(&g.field), "{} field", g.name);
            assert!(bits(&g.order) > 250, "{} order below 2^250", g.name);
        }
    }

    #[test]
    fn wide_len_bounds_hash_to_scalar_bias() {
        for g in &GROUPS {
            assert!(g.wide_len * 8 >= bits(&g.order) + 128, "{}", g.name);
        }
    }

    #[test]
    fn tables_are_consistent() {
        for g in &GROUPS {
            assert_eq!(group(g.name), Some(g.id));
            assert_eq!(g.id.spec().name, g.name);
            assert!(!g.encodings.is_empty());
            for e in g.encodings {
                assert_eq!(e.spec().group, g.id);
                assert_eq!(e.spec().point_len, g.generator.len());
            }
        }
        for e in &ENCODINGS {
            assert_eq!(encoding(e.name), Some(e.id));
            assert!(e.group.spec().encodings.contains(&e.id));
            assert_eq!(
                e.scalar_len * 8,
                bits(&e.group.spec().order).next_multiple_of(8)
            );
        }
        for h in &HASHES {
            assert_eq!(hash(h.name), Some(h.id));
        }
        for (name, _) in REFUSED {
            assert!(group(name).is_none() && encoding(name).is_none());
            assert!(refusal(name).is_some());
        }
        assert_eq!(
            group("ristretto255"),
            None,
            "group names are case-sensitive"
        );
    }

    #[test]
    fn ristretto255_matches_dalek() {
        use curve25519_dalek::Scalar;
        use curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED;
        let g = GroupId::Ristretto255.spec();
        let mut le = g.order;
        le.reverse();
        // q itself is not canonical, q - 1 is: that pins q exactly.
        assert!(bool::from(Scalar::from_canonical_bytes(le).is_none()));
        le[0] -= 1;
        assert!(bool::from(Scalar::from_canonical_bytes(le).is_some()));
        assert_eq!(g.generator, RISTRETTO_BASEPOINT_COMPRESSED.as_bytes());
        let p = U256::from_be_bytes(g.field);
        assert_eq!(
            p,
            U256::ONE.shl_vartime(255).wrapping_sub(&U256::from_u8(19))
        );
    }

    #[test]
    fn secp256k1_matches_k256() {
        use k256::elliptic_curve::Curve;
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        use k256::{ProjectivePoint, Secp256k1};
        let g = GroupId::Secp256k1.spec();
        assert_eq!(U256::from_be_bytes(g.order), Secp256k1::ORDER);
        let generator = ProjectivePoint::GENERATOR
            .to_affine()
            .to_encoded_point(true);
        assert_eq!(g.generator, generator.as_bytes());
        let p = U256::from_be_bytes(g.field);
        let low = U256::ONE.shl_vartime(32).wrapping_add(&U256::from_u16(977));
        assert_eq!(p, U256::ZERO.wrapping_sub(&low), "p = 2^256 - 2^32 - 977");
    }
}
