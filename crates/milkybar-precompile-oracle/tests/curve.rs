//! The 256-bit curve precompiles against curve25519-dalek (Ed25519, as a
//! twisted Edwards curve with `a = -1`) and k256 (secp256k1, short Weierstrass
//! with `a = 0`): sums, doublings, negations, equality and normalisation of
//! seeded random multiples of the generators, the identity, and Ed25519's
//! small-order and mixed-order points, compared at the affine and encoding level.

use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar as EdScalar;
use k256::elliptic_curve::PrimeField;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar as KScalar};
use milkybar_vm::U256;
use milkybar_vm::precompile::{
    EC_ADD, EC_DBL, EC_EQ, EC_NEG, EC_ON_CURVE, EC_TO_AFFINE, F_INV, F_MUL, F_SQRT, SW_256, TE_256,
    run, run_op,
};

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn bytes(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        for chunk in out.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            chunk.copy_from_slice(&(z ^ (z >> 31)).to_le_bytes());
        }
        out
    }
}

/// Runs `op` on the points' coordinates and the descriptor; checks the status.
fn op(mode: u8, op: u8, points: &[&[U256]], desc: [U256; 3]) -> (Vec<U256>, bool) {
    let words: Vec<U256> = points
        .iter()
        .flat_map(|p| p.iter().copied())
        .chain(desc)
        .collect();
    let (out, ok) = run_op(op, mode, &words);
    let n = if mode == SW_256 { 3 } else { 4 };
    (out[..n].to_vec(), ok)
}

// ---- Ed25519 -------------------------------------------------------------------

fn p25519() -> U256 {
    hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
}

fn ed_desc() -> [U256; 3] {
    let p = p25519();
    let d = hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3");
    [p, p.wrapping_sub(U256::ONE), d]
}

/// Extended coordinates of a dalek point, from its encoding: `y`, then
/// `x^2 = (y^2 - 1) / (d y^2 + 1)` through the field precompiles.
fn ed_coords(pt: &EdwardsPoint) -> Vec<U256> {
    let mut b = pt.compress().to_bytes();
    let sign = b[31] >> 7;
    b[31] &= 0x7f;
    b.reverse();
    let y = U256::from_be_slice(&b);
    let [p, _, d] = ed_desc();
    let f = |op, args: &[U256]| {
        let w: Vec<U256> = args.iter().copied().chain([p]).collect();
        run(op, &w)
    };
    let mul = |a, b| f(F_MUL, &[a, b]).0;
    let yy = mul(y, y);
    let num = yy.addmod(p.wrapping_sub(U256::ONE), p);
    let den = mul(d, yy).addmod(U256::ONE, p);
    let (den_inv, ok) = f(F_INV, &[den]);
    assert!(ok);
    let (mut x, ok) = f(F_SQRT, &[mul(num, den_inv), U256::from_u64(2)]);
    assert!(ok, "a dalek point decodes");
    if (x.0[0] & 1) as u8 != sign {
        x = p.wrapping_sub(x).div_rem(p).1;
    }
    vec![x, y, U256::ONE, mul(x, y)]
}

/// The RFC 8032 encoding of normalised coordinates.
fn ed_encode(c: &[U256]) -> [u8; 32] {
    assert_eq!(c[2], U256::ONE);
    let mut b = c[1].to_be_bytes();
    b.reverse();
    b[31] |= ((c[0].0[0] & 1) as u8) << 7;
    b
}

fn ed_scalar(rng: &mut Rng) -> EdScalar {
    EdScalar::from_bytes_mod_order(rng.bytes())
}

#[test]
fn edwards_ops_agree_with_dalek() {
    let mut rng = Rng(11);
    let desc = ed_desc();
    let run = |o, pts: &[&[U256]]| op(TE_256, o, pts, desc);
    let affine = |c: &[U256]| {
        let (r, ok) = run(EC_TO_AFFINE, &[c]);
        assert!(ok);
        ed_encode(&r)
    };
    let mut points: Vec<EdwardsPoint> = (0..32)
        .map(|_| ED25519_BASEPOINT_POINT * ed_scalar(&mut rng))
        .collect();
    // The identity, the small-order points and mixed-order points.
    points.extend(EIGHT_TORSION);
    points.extend(
        EIGHT_TORSION
            .iter()
            .map(|t| t + ED25519_BASEPOINT_POINT * ed_scalar(&mut rng)),
    );
    for (i, p) in points.iter().enumerate() {
        let q = &points[(i * 7 + 3) % points.len()];
        let (pc, qc) = (ed_coords(p), ed_coords(q));
        assert!(run(EC_ON_CURVE, &[&pc]).1, "point {i}");
        assert_eq!(
            affine(&run(EC_ADD, &[&pc, &qc]).0),
            (p + q).compress().to_bytes(),
            "P + Q, {i}"
        );
        assert_eq!(
            affine(&run(EC_ADD, &[&pc, &pc]).0),
            (p + p).compress().to_bytes(),
            "P + P, {i}"
        );
        assert_eq!(
            affine(&run(EC_DBL, &[&pc]).0),
            (p + p).compress().to_bytes(),
            "2P, {i}"
        );
        assert_eq!(
            affine(&run(EC_NEG, &[&pc]).0),
            (-p).compress().to_bytes(),
            "-P, {i}"
        );
        let sum = run(EC_ADD, &[&pc, &qc]).0;
        assert!(
            run(EC_EQ, &[&sum, &ed_coords(&(p + q))]).1,
            "P + Q == dalek's, {i}"
        );
        assert_eq!(run(EC_EQ, &[&pc, &qc]).1, p == q, "EC_EQ, {i}");
    }
    // An encoding dalek rejects (y = 2 has no x) and a point off the curve.
    assert!(CompressedEdwardsY([2; 32]).decompress().is_none());
    let two = U256::from_u64(2);
    assert!(!run(EC_ON_CURVE, &[&[U256::ONE, two, U256::ONE, two]]).1);
}

// ---- secp256k1 -----------------------------------------------------------------

fn secp_desc() -> [U256; 3] {
    let p = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    [p, U256::ZERO, U256::from_u64(7)]
}

/// Projective coordinates of a k256 point: `(x, y, 1)`, or `(0, 1, 0)`.
fn secp_coords(pt: &ProjectivePoint) -> Vec<U256> {
    let e = pt.to_affine().to_encoded_point(false);
    match (e.x(), e.y()) {
        (Some(x), Some(y)) => vec![U256::from_be_slice(x), U256::from_be_slice(y), U256::ONE],
        _ => vec![U256::ZERO, U256::ONE, U256::ZERO],
    }
}

fn secp_scalar(rng: &mut Rng) -> KScalar {
    loop {
        if let Some(s) = Option::from(KScalar::from_repr(rng.bytes().into())) {
            return s;
        }
    }
}

#[test]
fn weierstrass_ops_agree_with_k256() {
    let mut rng = Rng(12);
    let desc = secp_desc();
    let run = |o, pts: &[&[U256]]| op(SW_256, o, pts, desc);
    let affine = |c: &[U256]| {
        let (r, ok) = run(EC_TO_AFFINE, &[c]);
        assert!(ok);
        r
    };
    let g = ProjectivePoint::GENERATOR;
    let mut points: Vec<ProjectivePoint> = (0..32).map(|_| g * secp_scalar(&mut rng)).collect();
    points.push(ProjectivePoint::IDENTITY);
    for (i, p) in points.iter().enumerate() {
        let q = &points[(i * 7 + 3) % points.len()];
        let (pc, qc) = (secp_coords(p), secp_coords(q));
        assert!(run(EC_ON_CURVE, &[&pc]).1, "point {i}");
        for (got, want, what) in [
            (run(EC_ADD, &[&pc, &qc]).0, p + q, "P + Q"),
            (run(EC_ADD, &[&pc, &pc]).0, p + p, "P + P"),
            (
                run(EC_ADD, &[&pc, &secp_coords(&-p)]).0,
                ProjectivePoint::IDENTITY,
                "P - P",
            ),
            (run(EC_DBL, &[&pc]).0, p.double(), "2P"),
            (run(EC_NEG, &[&pc]).0, -p, "-P"),
        ] {
            assert_eq!(affine(&got), secp_coords(&want), "{what}, {i}");
        }
        assert_eq!(run(EC_EQ, &[&pc, &qc]).1, p == q, "EC_EQ, {i}");
    }
    // A k256-rejected encoding is off the curve for EC_ON_CURVE too.
    let mut b = [0u8; 65];
    b[0] = 4;
    b[64] = 1;
    let e = EncodedPoint::from_bytes(b).unwrap();
    assert!(bool::from(AffinePoint::from_encoded_point(&e).is_none()));
    let off = [U256::ZERO, U256::ONE, U256::ONE];
    assert!(!run(EC_ON_CURVE, &[&off]).1);
}

// ---- edge cases at random projective scales -----------------------------------

/// `coords` times a random non-zero `l`: the same projective point with raw
/// coordinates far from normalised, which is what the precompiles compute on.
fn scaled(coords: &[U256], p: U256, rng: &mut Rng) -> Vec<U256> {
    let l = loop {
        let l = U256::from_be_slice(&rng.bytes()).div_rem(p).1;
        if !l.is_zero() {
            break l;
        }
    };
    coords.iter().map(|&c| run(F_MUL, &[l, c, p]).0).collect()
}

/// The identity on either side and on both, doubling through `EC_ADD` and
/// `EC_DBL`, `P + (-P)`, and on Edwards the points of order 2, 4 and 8 and a
/// mixed-order point, every input at its own random scale.
#[test]
fn edge_cases_agree_at_random_projective_scales() {
    let mut rng = Rng(13);
    let desc = ed_desc();
    let run_te = |o, pts: &[&[U256]]| op(TE_256, o, pts, desc);
    let enc = |c: &[U256]| {
        let (r, ok) = run_te(EC_TO_AFFINE, &[c]);
        assert!(ok);
        ed_encode(&r)
    };
    let b = ED25519_BASEPOINT_POINT * ed_scalar(&mut rng);
    let pts = [
        EdwardsPoint::default(),
        b,
        -b,
        EIGHT_TORSION[4],
        EIGHT_TORSION[2],
        EIGHT_TORSION[1],
        b + EIGHT_TORSION[3],
    ];
    for (i, p) in pts.iter().enumerate() {
        for (j, q) in pts.iter().enumerate() {
            let pc = scaled(&ed_coords(p), desc[0], &mut rng);
            let qc = scaled(&ed_coords(q), desc[0], &mut rng);
            let (sum, ok) = run_te(EC_ADD, &[&pc, &qc]);
            assert!(ok);
            assert_eq!(
                enc(&sum),
                (p + q).compress().to_bytes(),
                "Edwards {i} + {j}"
            );
            assert_eq!(run_te(EC_EQ, &[&pc, &qc]).1, p == q, "Edwards {i} == {j}");
        }
        let pc = scaled(&ed_coords(p), desc[0], &mut rng);
        assert_eq!(
            enc(&run_te(EC_DBL, &[&pc]).0),
            (p + p).compress().to_bytes(),
            "2 * {i}"
        );
        assert_eq!(
            enc(&run_te(EC_NEG, &[&pc]).0),
            (-p).compress().to_bytes(),
            "-{i}"
        );
        assert!(run_te(EC_ON_CURVE, &[&pc]).1);
    }

    let desc = secp_desc();
    let run_sw = |o, pts: &[&[U256]]| op(SW_256, o, pts, desc);
    let affine = |c: &[U256]| {
        let (r, ok) = run_sw(EC_TO_AFFINE, &[c]);
        assert!(ok);
        r
    };
    let g = ProjectivePoint::GENERATOR * secp_scalar(&mut rng);
    let pts = [ProjectivePoint::IDENTITY, g, -g, g.double()];
    for (i, p) in pts.iter().enumerate() {
        for (j, q) in pts.iter().enumerate() {
            let pc = scaled(&secp_coords(p), desc[0], &mut rng);
            let qc = scaled(&secp_coords(q), desc[0], &mut rng);
            let (sum, ok) = run_sw(EC_ADD, &[&pc, &qc]);
            assert!(ok);
            assert_eq!(affine(&sum), secp_coords(&(p + q)), "Weierstrass {i} + {j}");
            assert_eq!(
                run_sw(EC_EQ, &[&pc, &qc]).1,
                p == q,
                "Weierstrass {i} == {j}"
            );
        }
        let pc = scaled(&secp_coords(p), desc[0], &mut rng);
        assert_eq!(
            affine(&run_sw(EC_DBL, &[&pc]).0),
            secp_coords(&p.double()),
            "2 * {i}"
        );
        assert_eq!(affine(&run_sw(EC_NEG, &[&pc]).0), secp_coords(&-p), "-{i}");
        assert!(run_sw(EC_ON_CURVE, &[&pc]).1);
    }
}

// ---- scalar multiplication -------------------------------------------------------

/// Scalars for both curves: small ones, cofactor multiples, `n - 1`, `n`,
/// `n + 1` and `8 n` for the curve's prime order `n`, all ones and random
/// 256-bit values, mostly not reduced.
fn smul_scalars(n: U256, rng: &mut Rng) -> Vec<U256> {
    let one = U256::ONE;
    let mut ks: Vec<U256> = [0, 1, 2, 3, 4, 8, 16, 24, 255].map(U256::from_u64).to_vec();
    let eight_n = (0..3).fold(n, |a, _| a.wrapping_add(a));
    ks.extend([
        n.wrapping_sub(one),
        n,
        n.wrapping_add(one),
        eight_n,
        eight_n.wrapping_add(one),
    ]);
    ks.push(U256([u64::MAX; 4]));
    ks.extend((0..6).map(|_| U256::from_be_slice(&rng.bytes())));
    ks
}

/// `k P` by double-and-add over all 256 bits, in the oracle's own arithmetic.
fn double_and_add<P: Copy + std::ops::Add<Output = P>>(k: U256, p: P, zero: P) -> P {
    (0..256).rev().fold(zero, |acc, i| {
        let acc = acc + acc;
        if (k.0[i / 64] >> (i % 64)) & 1 == 1 {
            acc + p
        } else {
            acc
        }
    })
}

#[test]
fn scalar_multiplication_agrees_with_dalek_and_k256() {
    use milkybar_vm::precompile::{EC_SMUL, EC_SMUL_VT};
    let mut rng = Rng(14);
    let smul = |mode, o, k: U256, pc: &[U256], desc: [U256; 3]| {
        let words: Vec<U256> = [k]
            .into_iter()
            .chain(pc.iter().copied())
            .chain(desc)
            .collect();
        let (out, ok) = run_op(o, mode, &words);
        assert!(ok, "status");
        out[..pc.len()].to_vec()
    };
    let desc = ed_desc();
    let l = hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed");
    let b = ED25519_BASEPOINT_POINT * ed_scalar(&mut rng);
    let ed_points = [
        EdwardsPoint::default(),
        ED25519_BASEPOINT_POINT,
        b,
        -b,
        EIGHT_TORSION[4],
        EIGHT_TORSION[2],
        EIGHT_TORSION[1],
        b + EIGHT_TORSION[3],
    ];
    let ks = smul_scalars(l, &mut rng);
    for (i, p) in ed_points.iter().enumerate() {
        for &k in &ks {
            let want = double_and_add(k, *p, EdwardsPoint::default())
                .compress()
                .to_bytes();
            let pc = scaled(&ed_coords(p), desc[0], &mut rng);
            for o in [EC_SMUL, EC_SMUL_VT] {
                assert_eq!(
                    ed_encode(&smul(TE_256, o, k, &pc, desc)),
                    want,
                    "Ed25519 point {i}, k = {k:?}"
                );
            }
        }
    }
    let desc = secp_desc();
    let n = hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    let g = ProjectivePoint::GENERATOR;
    let s = g * secp_scalar(&mut rng);
    let ks = smul_scalars(n, &mut rng);
    for (i, p) in [ProjectivePoint::IDENTITY, g, s, -s].iter().enumerate() {
        for &k in &ks {
            let want = double_and_add(k, *p, ProjectivePoint::IDENTITY);
            if k < n {
                let ks = KScalar::from_repr(k.to_be_bytes().into()).unwrap();
                assert_eq!(*p * ks, want);
            }
            let pc = scaled(&secp_coords(p), desc[0], &mut rng);
            for o in [EC_SMUL, EC_SMUL_VT] {
                assert_eq!(
                    smul(SW_256, o, k, &pc, desc),
                    secp_coords(&want),
                    "secp256k1 point {i}, k = {k:?}"
                );
            }
        }
    }
}
