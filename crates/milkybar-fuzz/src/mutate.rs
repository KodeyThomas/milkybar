//! Structure-aware mutators: candidate wire encodings for one field, by its protocol type and
//! group, and the seed corpus adapted from the pinned RFC 9496 and Wycheproof vectors.

use std::sync::OnceLock;

use curve25519_dalek::ristretto::CompressedRistretto;
use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_host::SplitMix64;
use milkybar_proto::Ty;

/// A named candidate encoding.
pub type Candidate = (String, Vec<u8>);

/// 32 bytes little-endian from big-endian hex.
fn le(hex: &str) -> Vec<u8> {
    let mut b = bytes(hex);
    b.reverse();
    b
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `a + b` over 32-byte little-endian integers, `None` past 2^256.
fn add(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let mut carry = 0u16;
    let sum = a
        .iter()
        .zip(b)
        .map(|(&x, &y)| {
            let s = x as u16 + y as u16 + carry;
            carry = s >> 8;
            s as u8
        })
        .collect();
    (carry == 0).then_some(sum)
}

/// `a - b` mod 2^256 over 32-byte little-endian integers.
fn sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut borrow = 0i16;
    a.iter()
        .zip(b)
        .map(|(&x, &y)| {
            let d = x as i16 - y as i16 - borrow;
            borrow = (d < 0) as i16;
            d.rem_euclid(256) as u8
        })
        .collect()
}

fn small(n: u8) -> Vec<u8> {
    let mut b = vec![0u8; 32];
    b[0] = n;
    b
}

fn order() -> Vec<u8> {
    le("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")
}

fn field() -> Vec<u8> {
    le("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
}

/// The deterministic candidates for a field of `group` whose honest encoding is `h`.
pub fn fixed(group: GroupId, ty: Ty, h: &[u8]) -> Vec<Candidate> {
    if group == GroupId::Secp256k1
        && let Some(out) = secp256k1(ty, h)
    {
        return out;
    }
    let named = |name: &str, b: Vec<u8>| (name.to_string(), b);
    let mut high = h.to_vec();
    match ty {
        Ty::Scalar => {
            let (l, one) = (order(), small(1));
            high[31] |= 0x80;
            let mut out = vec![
                named("0", small(0)),
                named("1", one.clone()),
                named("order-1", sub(&l, &one)),
                named("order", l.clone()),
                named("order+1", add(&l, &one).expect("small")),
                named("2^255", le(&format!("8{}", "0".repeat(63)))),
                named("2^256-1", vec![0xff; 32]),
                named("high bit set", high),
            ];
            out.extend(add(h, &l).map(|b| named("honest+order", b)));
            out
        }
        Ty::Point => {
            let p = field();
            let mut out = vec![
                named("identity", vec![0; 32]),
                named("honest+p (non-canonical)", add(h, &p).expect("s < p")),
                named("p-honest (negative)", sub(&p, h)),
                named("all-ones", vec![0xff; 32]),
            ];
            out.extend(
                (1..)
                    .zip(off_curve())
                    .map(|(i, b)| (format!("off-curve #{i}"), b)),
            );
            let rfc = corpus();
            out.extend(
                (1..)
                    .zip(&rfc.multiples[1..])
                    .map(|(k, b)| (format!("{k}*B"), b.clone())),
            );
            out.extend(
                (0..)
                    .zip(&rfc.invalid)
                    .map(|(i, b)| (format!("RFC 9496 invalid #{i}"), b.clone())),
            );
            out
        }
        Ty::Bytes(n) => {
            let flip = |bit: usize| {
                let mut b = h.to_vec();
                b[bit / 8] ^= 1 << (bit % 8);
                (format!("flip bit {bit}"), b)
            };
            vec![
                named("all-zero", vec![0; n]),
                named("all-ones", vec![0xff; n]),
                flip(0),
                flip(8 * n - 1),
            ]
        }
        Ty::Bool => [0u8, 1, 2, 0xff]
            .map(|b| (format!("byte {b:#04x}"), vec![b]))
            .to_vec(),
        Ty::Counter => {
            let c = u64::from_be_bytes(h.try_into().expect("a Counter is 8 bytes"));
            let mut out = vec![named("0", vec![0; 8]), named("2^64-1", vec![0xff; 8])];
            out.extend(
                [c.checked_sub(1), c.checked_add(1)]
                    .into_iter()
                    .flatten()
                    .map(|v| (format!("{v}"), v.to_be_bytes().to_vec())),
            );
            out
        }
    }
}

/// The secp256k1 candidates for a big-endian scalar or a compressed point `h`; `None` for the
/// other types, whose candidates do not depend on the group.
fn secp256k1(ty: Ty, h: &[u8]) -> Option<Vec<Candidate>> {
    let named = |name: &str, b: Vec<u8>| (name.to_string(), b);
    // Big-endian arithmetic through the little-endian helpers.
    let be = |f: &dyn Fn(Vec<u8>) -> Option<Vec<u8>>, b: &[u8]| {
        let mut r = f(b.iter().rev().copied().collect())?;
        r.reverse();
        Some(r)
    };
    let n = bytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let p = bytes("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let rev = |b: &[u8]| b.iter().rev().copied().collect::<Vec<u8>>();
    let one = rev(&small(1));
    Some(match ty {
        Ty::Scalar => {
            let mut high = h.to_vec();
            high[0] |= 0x80;
            let mut out = vec![
                named("0", vec![0; 32]),
                named("1", one.clone()),
                named("order-1", rev(&sub(&rev(&n), &small(1)))),
                named("order", n.clone()),
                named("order+1", rev(&add(&rev(&n), &small(1)).expect("small"))),
                named("2^255", bytes(&format!("8{}", "0".repeat(63)))),
                named("2^256-1", vec![0xff; 32]),
                named("high bit set", high),
            ];
            out.extend(be(&|x| add(&x, &rev(&n)), h).map(|b| named("honest+order", b)));
            out
        }
        Ty::Point => {
            let with = |prefix: u8, x: &[u8]| [&[prefix][..], x].concat();
            let x = &h[1..];
            let mut out = vec![
                named("all-zero (the identity has no encoding)", vec![0; 33]),
                named("negated (prefix 02/03 swapped)", with(h[0] ^ 1, x)),
                named("uncompressed prefix 04", with(4, x)),
                named("prefix 00", with(0, x)),
                named("prefix 05", with(5, x)),
                named("all-ones", vec![0xff; 33]),
            ];
            out.extend(
                be(&|x| add(&x, &rev(&p)), x).map(|b| named("x+p (non-canonical)", with(h[0], &b))),
            );
            let off_curve = (1..=255u8)
                .map(|k| with(2, &rev(&small(k))))
                .filter(|b| Elem::decode(GroupId::Secp256k1, b).is_none())
                .take(3);
            out.extend(
                (1..)
                    .zip(off_curve)
                    .map(|(i, b)| (format!("off-curve #{i}"), b)),
            );
            let g = Elem::generator(GroupId::Secp256k1);
            out.extend((1..16).filter_map(|k| {
                let kg = Fq::from_u64(GroupId::Secp256k1, k) * g;
                Some((format!("{k}*G"), kg.encode()?))
            }));
            out
        }
        _ => return None,
    })
}

/// A random candidate: a fixed one, a bit flip, or a seed-corpus value of the field's type.
pub fn random(group: GroupId, ty: Ty, h: &[u8], rng: &mut SplitMix64) -> Candidate {
    let mut pick = |n: usize| crate::pick(rng, n);
    match pick(4) {
        0 if ty == Ty::Scalar && group == GroupId::Ristretto255 => {
            let s = &corpus().wycheproof;
            let i = pick(s.len());
            (format!("Wycheproof Ed25519 S #{i}"), s[i].clone())
        }
        0 => {
            let mut b = vec![0u8; h.len()];
            b.iter_mut().for_each(|x| *x = pick(256) as u8);
            ("random bytes".into(), b)
        }
        1 => {
            let bit = pick(h.len() * 8);
            let mut b = h.to_vec();
            b[bit / 8] ^= 1 << (bit % 8);
            (format!("flip bit {bit}"), b)
        }
        _ => {
            let all = fixed(group, ty, h);
            all[pick(all.len())].clone()
        }
    }
}

/// Canonical, non-negative field elements that are not valid encodings.
fn off_curve() -> Vec<Vec<u8>> {
    (1..=255u8)
        .map(|n| small(2 * n))
        .filter(|b| {
            CompressedRistretto::from_slice(b)
                .ok()
                .and_then(|c| c.decompress())
                .is_none()
        })
        .take(3)
        .collect()
}

/// The pinned vectors the mutators draw on.
pub struct Corpus {
    /// RFC 9496 A.1: encodings of `k * B` for `k` in `0..16`.
    pub multiples: Vec<Vec<u8>>,
    /// RFC 9496 A.2: invalid encodings.
    pub invalid: Vec<Vec<u8>>,
    /// The distinct `S` halves of Wycheproof's invalid Ed25519 signatures: 32-byte little-endian
    /// scalars, the wire encoding of a protocol `Scalar` (many are `>= order`).
    pub wycheproof: Vec<Vec<u8>>,
}

pub fn corpus() -> &'static Corpus {
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| {
        let rfc = include_str!("../../../conformance/vectors/upstream/rfc9496/ristretto255.json");
        let wp = include_str!("../../../conformance/vectors/upstream/wycheproof/ed25519_test.json");
        let array = |key: &str| -> Vec<Vec<u8>> {
            let at = rfc.find(&format!("\"{key}\"")).expect("key");
            let list = &rfc[at..at + rfc[at..].find(']').expect("array")];
            list.split('"').skip(3).step_by(2).map(bytes).collect()
        };
        let strings = |key: &str| {
            wp.split(&format!("\"{key}\": \""))
                .skip(1)
                .map(|s| &s[..s.find('"').expect("string")])
                .collect::<Vec<_>>()
        };
        let mut wycheproof: Vec<Vec<u8>> = Vec::new();
        for (sig, result) in strings("sig").into_iter().zip(strings("result")) {
            let s = (sig.len() == 128).then(|| bytes(&sig[64..]));
            if let Some(s) = s.filter(|s| result == "invalid" && !wycheproof.contains(s)) {
                wycheproof.push(s);
            }
        }
        Corpus {
            multiples: array("multiples"),
            invalid: array("invalid"),
            wycheproof,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corpus_parses() {
        let c = corpus();
        assert_eq!((c.multiples.len(), c.invalid.len()), (16, 29));
        assert!(c.wycheproof.len() > 10 && c.wycheproof.iter().all(|s| s.len() == 32));
        assert!(c.invalid.iter().chain(&c.multiples).all(|b| b.len() == 32));
    }

    #[test]
    fn arithmetic_edges() {
        assert_eq!(sub(&order(), &small(1))[0], 0xec);
        assert_eq!(add(&[0xff; 32], &small(1)), None);
        assert_eq!(off_curve().len(), 3);
    }

    #[test]
    fn secp256k1_candidates_have_the_wire_lengths() {
        let g = Elem::generator(GroupId::Secp256k1).encode().unwrap();
        let s = Fq::from_u64(GroupId::Secp256k1, 9).to_bytes().to_vec();
        let (points, scalars) = (
            fixed(GroupId::Secp256k1, Ty::Point, &g),
            fixed(GroupId::Secp256k1, Ty::Scalar, &s),
        );
        assert!(points.iter().all(|(_, b)| b.len() == 33) && points.len() > 15);
        assert!(scalars.iter().all(|(_, b)| b.len() == 32));
        let decodes = |b: &[u8]| Fq::from_canonical(GroupId::Secp256k1, b).is_some();
        let named = |n: &str| &scalars.iter().find(|(m, _)| m == n).unwrap().1;
        assert!(decodes(named("order-1")) && !decodes(named("order")));
    }
}
