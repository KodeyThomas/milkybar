//! The protocol runtime over `Secp256k1 encoding sec1_compressed hash sha256`
//! (`milkybar-core/src/runtime.rs`, the `milkybar-v2` domain): `generated/mb_protocol_secp256k1.vec`
//! is emitted by running small protocols and the runtime's codec, and checked against an
//! independent restatement over `crypto-bigint` arithmetic and `sha2`.

use crypto_bigint::modular::runtime_mod::{DynResidue, DynResidueParams};
use crypto_bigint::{Encoding, NonZero, U256, U512};
use milkybar_core::group::{Elem, Fq, GroupId};
use sha2::{Digest, Sha256};

use super::generated::{SplitMix64, header};
use super::hex;
use super::protocol::{Spec, bytes, runtime_lines};

pub const SEED: u64 = 0x4d42_5f53_4543_5031;

const SECP256K1: Spec = Spec {
    group: "Secp256k1",
    decl: "= Secp256k1 encoding sec1_compressed hash sha256;",
    wide: 48,
};

const P: U256 =
    U256::from_be_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
const N: U256 =
    U256::from_be_hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");

/// `LE32(len(s)) || s`.
fn with_len(h: &mut Sha256, s: &[u8]) {
    h.update((s.len() as u32).to_le_bytes());
    h.update(s);
}

fn digest(counter: u8, tag: &str, payload: &str) -> Option<[u8; 32]> {
    let tag = if tag == "-" {
        vec![]
    } else {
        hex::decode(tag).ok()?
    };
    let mut h = Sha256::new();
    h.update(b"milkybar-v2");
    for id in ["Secp256k1", "sec1_compressed", "sha256"] {
        with_len(&mut h, id.as_bytes());
    }
    h.update([counter]);
    with_len(&mut h, &tag);
    for it in payload.split(',').filter(|t| *t != "-") {
        let (kind, value) = it.split_once(':')?;
        h.update([match kind {
            "s" => 1u8,
            "p" => 2,
            "b" => 3,
            _ => return None,
        }]);
        with_len(&mut h, &hex::decode(value).ok()?);
    }
    Some(h.finalize().into())
}

/// A big-endian integer of at most 64 bytes, mod n, as 32 big-endian bytes.
fn reduce(be: &[u8]) -> String {
    let mut wide = [0u8; 64];
    wide[64 - be.len()..].copy_from_slice(be);
    let n = NonZero::new(U512::from((N, U256::ZERO))).unwrap();
    let (_, low) = U512::from_be_slice(&wide).rem(&n).split();
    hex::encode(low.to_be_bytes())
}

/// `sec1_compressed` decoding, restated: 33 bytes, prefix `02`/`03`, x < p, and
/// y = (x³ + 7)^((p+1)/4) with y² = x³ + 7, its parity chosen by the prefix.
/// Returns the uncompressed `04 || x || y`.
fn decode_point(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() != 33 || !matches!(b[0], 2 | 3) {
        return None;
    }
    let x = U256::from_be_slice(&b[1..]);
    if x >= P {
        return None;
    }
    let params = DynResidueParams::new(&P);
    let xr = DynResidue::new(&x, params);
    let rhs = xr
        .square()
        .mul(&xr)
        .add(&DynResidue::new(&U256::from_u8(7), params));
    let mut y = rhs.pow(&P.wrapping_add(&U256::ONE).shr_vartime(2));
    if y.square() != rhs {
        return None;
    }
    if (y.retrieve().to_be_bytes()[31] & 1) != (b[0] & 1) {
        y = y.neg();
    }
    Some([&[4u8][..], &x.to_be_bytes(), &y.retrieve().to_be_bytes()].concat())
}

/// The expected last column of an `mb_protocol_secp256k1.vec` line, or `None`
/// if the line is malformed.
pub fn expected(op: &str, args: &[&str]) -> Option<String> {
    let err = || "ERR".to_string();
    Some(match (op, args) {
        ("hash", [tag, payload]) => hex::encode(digest(0, tag, payload)?),
        ("hash_scalar", [tag, payload]) => {
            let wide = [digest(1, tag, payload)?, digest(2, tag, payload)?].concat();
            reduce(&wide[..48])
        }
        ("generator", [index, curve, name]) => {
            let (curve, name) = (hex::decode(curve).ok()?, hex::decode(name).ok()?);
            let index: u64 = index.parse().ok()?;
            let candidate = |c: u32| {
                let mut h = Sha256::new();
                h.update(b"milkybar/generator/v2");
                with_len(&mut h, &curve);
                h.update(index.to_le_bytes());
                with_len(&mut h, &name);
                h.update(c.to_le_bytes());
                [&[2u8][..], &h.finalize()].concat()
            };
            let point = (0u32..1024)
                .map(candidate)
                .find(|b| decode_point(b).is_some())?;
            hex::encode(point)
        }
        ("scalar_wide", [w]) => {
            let w = hex::decode(w).ok()?;
            (w.len() == 48).then(|| reduce(&w))?
        }
        ("scalar_decode", [b]) => {
            let b = hex::decode_32(b).ok()?;
            if U256::from_be_slice(&b) < N {
                hex::encode(b)
            } else {
                err()
            }
        }
        ("point_decode", [b]) => {
            let b = if *b == "-" {
                vec![]
            } else {
                hex::decode(b).ok()?
            };
            decode_point(&b).map_or_else(err, hex::encode)
        }
        _ => return None,
    })
}

/// The runtime's `sec1_compressed` decoding, as `04 || x || y`.
fn runtime_point(b: &[u8]) -> String {
    match Elem::decode(GroupId::Secp256k1, b) {
        Some(Elem::Secp256k1(p)) => {
            use k256::elliptic_curve::sec1::ToEncodedPoint;
            hex::encode(p.to_affine().to_encoded_point(false).as_bytes())
        }
        Some(Elem::Ristretto255(_)) => unreachable!(),
        None => "ERR".into(),
    }
}

/// `runtime_lines` for secp256k1, then 200 scalar and 200 point decodes by the
/// runtime's codec, edge cases first.
pub fn generate() -> String {
    let g = GroupId::Secp256k1;
    let mut rng = SplitMix64::new(SEED);
    let mut lines = runtime_lines(&mut rng, &SECP256K1);
    let edges = [
        N.wrapping_sub(&U256::ONE).to_be_bytes(),
        N.to_be_bytes(),
        N.wrapping_add(&U256::ONE).to_be_bytes(),
        [0xff; 32],
        [0; 32],
    ];
    for i in 0..200 {
        let mut b: [u8; 32] = bytes(&mut rng, 32).try_into().unwrap();
        if i % 2 == 0 {
            b[..16].fill(0xff);
        }
        let b = edges.get(i).copied().unwrap_or(b);
        let got = Fq::from_canonical(g, &b).map_or("ERR".into(), |s| hex::encode(s.to_bytes()));
        lines.push(format!("scalar_decode {} {got}", hex::encode(b)));
    }
    let base = Elem::generator(g).encode().unwrap();
    let x_of = |x: U256| [&[2u8][..], &x.to_be_bytes()].concat();
    let mut points: Vec<Vec<u8>> = vec![
        x_of(P),
        x_of(P.wrapping_add(&U256::ONE)),
        x_of(U256::MAX),
        base[..32].to_vec(),
        [&base[..], &[0]].concat(),
        vec![0],
        vec![],
    ];
    points.extend([0u8, 1, 4, 5, 0xff].map(|prefix| [&[prefix][..], &base[1..]].concat()));
    // Then valid encodings and random x, about half of which decode.
    while points.len() < 200 {
        let mut b = bytes(&mut rng, 33);
        if points.len().is_multiple_of(2) {
            let s = Fq::from_wide(g, &bytes(&mut rng, 48));
            b = (s * Elem::generator(g)).encode().unwrap_or(b);
        } else {
            b[0] = 2 + (b[0] & 1);
        }
        points.push(b);
    }
    for b in &points {
        let token = if b.is_empty() {
            "-".into()
        } else {
            hex::encode(b)
        };
        lines.push(format!("point_decode {token} {}", runtime_point(b)));
    }
    let mut out = header(
        "mb-protocol-secp256k1",
        SEED,
        "hash|hash_scalar <tag_hex_or_-> <items_or_-> <digest|scalar_be> (items: comma-separated s:|p:|b:<hex>) | generator <index> <curve_hex> <name_hex> <enc> | scalar_wide <48 bytes> <scalar_be> | scalar_decode <32 bytes> <scalar_be_or_ERR> | point_decode <bytes_or_-> <04xy_or_ERR>",
    );
    out.extend(lines);
    out.join("\n") + "\n"
}
