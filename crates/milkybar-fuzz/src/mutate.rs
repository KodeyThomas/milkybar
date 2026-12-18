//! Structure-aware mutators: candidate wire encodings for one field, by its protocol type, and
//! the seed corpus adapted from the pinned RFC 9496 and Wycheproof vectors.

use std::sync::OnceLock;

use curve25519_dalek::ristretto::CompressedRistretto;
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

/// The deterministic candidates for a field whose honest encoding is `h`.
pub fn fixed(ty: Ty, h: &[u8]) -> Vec<Candidate> {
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
        Ty::Bytes => {
            let flip = |bit: usize| {
                let mut b = h.to_vec();
                b[bit / 8] ^= 1 << (bit % 8);
                (format!("flip bit {bit}"), b)
            };
            vec![
                named("all-zero", vec![0; 32]),
                named("all-ones", vec![0xff; 32]),
                flip(0),
                flip(255),
            ]
        }
        Ty::Bool => [0u8, 1, 2, 0xff]
            .map(|b| (format!("byte {b:#04x}"), vec![b]))
            .to_vec(),
    }
}

/// A random candidate: a fixed one, a bit flip, or a seed-corpus value of the field's type.
pub fn random(ty: Ty, h: &[u8], rng: &mut SplitMix64) -> Candidate {
    let mut pick = |n: usize| crate::pick(rng, n);
    match pick(4) {
        0 if ty == Ty::Scalar => {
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
            let all = fixed(ty, h);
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
}
