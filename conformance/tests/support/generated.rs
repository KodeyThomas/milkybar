//! Fixed-seed SplitMix64 generators with oracle-computed expectations, and the checker for the
//! committed `vectors/generated/*.vec` files (which must regenerate byte-identically).

use std::fs;
use std::path::Path;

use milkybar_conformance::{ArithOp, ConformanceOracle, Curve, OracleError, SigScheme};

use super::SuiteReport;
use super::hex;
use super::oracle::ReferenceOracle;

const SECP256K1_P: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f";
const SECP256K1_N: &str = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
const SECP256K1_G_UNCOMPRESSED: &str = concat!(
    "04",
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
);
const SECP256K1_G_COMPRESSED: &str =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const ED25519_L_LE_HEX: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
const ED25519_P_LE_HEX: &str = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";

/// Deterministic SplitMix64 stream; fixed seeds make generated vectors
/// reproducible across runs and platforms.
pub(super) struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub(super) fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(super) fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let value = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&value[..chunk.len()]);
        }
    }
}

pub(super) fn bytes_token(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        hex::encode(bytes)
    }
}

fn parse_opt_bytes(token: &str) -> Vec<u8> {
    if token == "-" {
        Vec::new()
    } else {
        hex::decode(token).unwrap_or_else(|err| panic!("bad hex token {token:?}: {err}"))
    }
}

fn parse_32(token: &str) -> [u8; 32] {
    hex::decode_32(token).unwrap_or_else(|err| panic!("bad 32-byte token {token:?}: {err}"))
}

fn be32(hex_text: &str) -> [u8; 32] {
    parse_32(hex_text)
}

fn result_token(result: Result<Vec<u8>, OracleError>) -> String {
    match result {
        Ok(bytes) => bytes_token(&bytes),
        Err(_) => "ERR".to_string(),
    }
}

fn op_name(op: ArithOp) -> &'static str {
    match op {
        ArithOp::Add => "add",
        ArithOp::Sub => "sub",
        ArithOp::Mul => "mul",
        ArithOp::Neg => "neg",
        ArithOp::Inv => "inv",
    }
}

fn parse_op(name: &str) -> ArithOp {
    match name {
        "add" => ArithOp::Add,
        "sub" => ArithOp::Sub,
        "mul" => ArithOp::Mul,
        "neg" => ArithOp::Neg,
        "inv" => ArithOp::Inv,
        other => panic!("unknown arith op {other}"),
    }
}

fn random_below_be(rng: &mut SplitMix64, modulus: &[u8; 32]) -> [u8; 32] {
    loop {
        let mut value = [0u8; 32];
        rng.fill(&mut value);
        if value < *modulus {
            return value;
        }
    }
}

fn le_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn random_below_le(rng: &mut SplitMix64, modulus: &[u8; 32]) -> [u8; 32] {
    loop {
        let mut value = [0u8; 32];
        rng.fill(&mut value);
        value[31] &= 0x7f;
        if le_lt(&value, modulus) {
            return value;
        }
    }
}

fn random_scalar_le(rng: &mut SplitMix64) -> [u8; 32] {
    let mut value = [0u8; 32];
    rng.fill(&mut value);
    value[31] &= 0x0f;
    value
}

pub struct GeneratedFile {
    pub name: &'static str,
    pub content: String,
}

pub(super) fn header(suite: &str, seed: u64, format: &str) -> Vec<String> {
    vec![
        "# milkybar conformance generated vectors v1".to_string(),
        format!("# suite: {suite}"),
        "# generator: conformance/examples/emit_generated_vectors.rs (fixed seed)".to_string(),
        format!("# seed: 0x{seed:016x}"),
        "# oracle: ReferenceOracle (dev-dependencies pinned in conformance/Cargo.lock)".to_string(),
        format!("# format: {format}"),
    ]
}

fn generate_keccak_f() -> String {
    let seed = 0x6b65_6363_616b_5f66u64;
    let mut rng = SplitMix64::new(seed);
    let mut states: Vec<[u8; 200]> = Vec::new();
    states.push([0u8; 200]);
    states.push([0xffu8; 200]);
    let mut pattern = [0u8; 200];
    for (i, byte) in pattern.iter_mut().enumerate() {
        *byte = i as u8;
    }
    states.push(pattern);
    while states.len() < 64 {
        let mut state = [0u8; 200];
        rng.fill(&mut state);
        states.push(state);
    }
    let oracle = ReferenceOracle;
    let mut lines = header(
        "keccak-f[1600]",
        seed,
        "<state_hex> <expected_state_hex> (200 bytes each)",
    );
    for mut state in states {
        let input_hex = hex::encode(state);
        oracle.keccak_f(&mut state);
        lines.push(format!("{} {}", input_hex, hex::encode(state)));
    }
    lines.join("\n") + "\n"
}

fn generate_hashes() -> String {
    let seed = 0x4841_5348_5f56_3031u64;
    let mut rng = SplitMix64::new(seed);
    let oracle = ReferenceOracle;
    let mut lines = header(
        "hashes",
        seed,
        "sha3_256 <msg_or_-> <digest_hex> | keccak_256 <msg_or_-> <digest_hex> | shake256 <msg_or_-> <out_len> <out_hex_or_->",
    );
    let lengths = [
        0usize, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 71, 72, 100, 127, 128, 135, 136, 137,
        138, 143, 144, 145, 200, 255, 256, 271, 272, 273, 511, 512, 1000, 1024,
    ];
    let mut messages = Vec::new();
    for &length in &lengths {
        let mut msg = vec![0u8; length];
        rng.fill(&mut msg);
        messages.push((length, msg));
    }
    for (_, msg) in &messages {
        let msg_token = bytes_token(msg);
        lines.push(format!(
            "sha3_256 {} {}",
            msg_token,
            hex::encode(oracle.sha3_256(msg))
        ));
        lines.push(format!(
            "keccak_256 {} {}",
            msg_token,
            hex::encode(oracle.keccak_256(msg))
        ));
        lines.push(format!(
            "shake256 {} 32 {}",
            msg_token,
            hex::encode(oracle.shake256(msg, 32))
        ));
    }
    let boundary_lengths = [0usize, 1, 135, 136, 137, 271, 272, 273, 511, 512];
    for (length, msg) in &messages {
        if !boundary_lengths.contains(length) {
            continue;
        }
        for out_len in [0usize, 1, 16, 63, 64, 135, 136, 137, 256, 512] {
            let out = oracle.shake256(msg, out_len);
            lines.push(format!(
                "shake256 {} {} {}",
                bytes_token(msg),
                out_len,
                bytes_token(&out)
            ));
        }
    }
    lines.join("\n") + "\n"
}

fn find_invalid_secp_uncompressed(oracle: &ReferenceOracle) -> Vec<u8> {
    let mut point = hex::decode(SECP256K1_G_UNCOMPRESSED).expect("G hex");
    for bump in 1u8..=255 {
        let last = 64usize;
        point[last] = point[last].wrapping_add(1);
        if oracle.point_decode(Curve::Secp256k1, &point).is_err() {
            return point;
        }
        let _ = bump;
    }
    panic!("could not find invalid secp256k1 point encoding");
}

fn generate_secp256k1_arith() -> String {
    let seed = 0x5345_4350_5f41_5231u64;
    let mut rng = SplitMix64::new(seed);
    let oracle = ReferenceOracle;
    let mut lines = header(
        "secp256k1-arith",
        seed,
        "field|scalar <op> <a> <b_or_-> <expected_or_ERR> | point_add|point_mul|point_encode|point_decode <args...> <expected_or_ERR>",
    );
    let p = be32(SECP256K1_P);
    let n = be32(SECP256K1_N);
    let zero = [0u8; 32];
    let one = {
        let mut v = [0u8; 32];
        v[31] = 1;
        v
    };
    let two = {
        let mut v = [0u8; 32];
        v[31] = 2;
        v
    };
    let mut p_minus_one = p;
    p_minus_one[31] -= 1;
    let mut n_minus_one = n;
    n_minus_one[31] -= 1;
    let mut random_fields = Vec::new();
    let mut random_scalars = Vec::new();
    for _ in 0..6 {
        random_fields.push(random_below_be(&mut rng, &p));
        random_scalars.push(random_below_be(&mut rng, &n));
    }

    let push_arith = |kind: &str,
                      curve: Curve,
                      op: ArithOp,
                      a: &[u8; 32],
                      b: Option<&[u8; 32]>,
                      lines: &mut Vec<String>| {
        let result = if kind == "field" {
            oracle.field_op(curve, op, a, b)
        } else {
            oracle.scalar_op(curve, op, a, b)
        }
        .map(|v| v.to_vec());
        lines.push(format!(
            "{} {} {} {} {}",
            kind,
            op_name(op),
            hex::encode(a),
            b.map(hex::encode).unwrap_or_else(|| "-".to_string()),
            result_token(result)
        ));
    };

    let field_pairs = [
        (zero, zero),
        (zero, one),
        (one, one),
        (p_minus_one, one),
        (p_minus_one, p_minus_one),
        (two, p_minus_one),
        (p, one),
        (random_fields[0], random_fields[1]),
        (random_fields[2], p),
    ];
    for op in [ArithOp::Add, ArithOp::Sub, ArithOp::Mul] {
        for (a, b) in &field_pairs {
            push_arith("field", Curve::Secp256k1, op, a, Some(b), &mut lines);
        }
    }
    for a in [zero, one, p_minus_one, random_fields[0], p] {
        push_arith(
            "field",
            Curve::Secp256k1,
            ArithOp::Neg,
            &a,
            None,
            &mut lines,
        );
    }
    for a in [one, p_minus_one, random_fields[0], zero, p] {
        push_arith(
            "field",
            Curve::Secp256k1,
            ArithOp::Inv,
            &a,
            None,
            &mut lines,
        );
    }

    let scalar_pairs = [
        (zero, zero),
        (zero, one),
        (one, one),
        (n_minus_one, one),
        (n_minus_one, n_minus_one),
        (two, n_minus_one),
        (n, one),
        (random_scalars[0], random_scalars[1]),
        (random_scalars[2], n),
    ];
    for op in [ArithOp::Add, ArithOp::Sub, ArithOp::Mul] {
        for (a, b) in &scalar_pairs {
            push_arith("scalar", Curve::Secp256k1, op, a, Some(b), &mut lines);
        }
    }
    for a in [zero, one, n_minus_one, random_scalars[0], n] {
        push_arith(
            "scalar",
            Curve::Secp256k1,
            ArithOp::Neg,
            &a,
            None,
            &mut lines,
        );
    }
    for a in [one, n_minus_one, random_scalars[0], zero, n] {
        push_arith(
            "scalar",
            Curve::Secp256k1,
            ArithOp::Inv,
            &a,
            None,
            &mut lines,
        );
    }

    let g = hex::decode(SECP256K1_G_UNCOMPRESSED).expect("G");
    let g_compressed = hex::decode(SECP256K1_G_COMPRESSED).expect("G compressed");
    let identity = vec![0u8];
    let g2 = oracle.point_mul(Curve::Secp256k1, &two, &g).expect("2G");
    let neg_g = oracle
        .point_mul(Curve::Secp256k1, &n_minus_one, &g)
        .expect("-G");
    let p1 = oracle
        .point_mul(Curve::Secp256k1, &random_scalars[0], &g)
        .expect("random P");
    let q1 = oracle
        .point_mul(Curve::Secp256k1, &random_scalars[1], &g)
        .expect("random Q");
    let neg_p1 = oracle
        .point_mul(Curve::Secp256k1, &n_minus_one, &p1)
        .expect("-P");
    let invalid = find_invalid_secp_uncompressed(&oracle);

    let push_point_add = |a: &[u8], b: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_add(Curve::Secp256k1, a, b);
        lines.push(format!(
            "point_add {} {} {}",
            bytes_token(a),
            bytes_token(b),
            result_token(res)
        ));
    };
    push_point_add(&identity, &identity, &mut lines);
    push_point_add(&identity, &g, &mut lines);
    push_point_add(&g, &identity, &mut lines);
    push_point_add(&g, &g, &mut lines);
    push_point_add(&g, &g2, &mut lines);
    push_point_add(&g2, &g, &mut lines);
    push_point_add(&g, &neg_g, &mut lines);
    push_point_add(&p1, &q1, &mut lines);
    push_point_add(&p1, &neg_p1, &mut lines);
    push_point_add(&invalid, &g, &mut lines);

    let push_point_mul = |k: &[u8; 32], point: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_mul(Curve::Secp256k1, k, point);
        lines.push(format!(
            "point_mul {} {} {}",
            hex::encode(k),
            bytes_token(point),
            result_token(res)
        ));
    };
    push_point_mul(&zero, &g, &mut lines);
    push_point_mul(&one, &g, &mut lines);
    push_point_mul(&two, &g, &mut lines);
    push_point_mul(&n_minus_one, &g, &mut lines);
    push_point_mul(&random_scalars[3], &g, &mut lines);
    push_point_mul(&random_scalars[4], &p1, &mut lines);
    push_point_mul(&n, &g, &mut lines);
    push_point_mul(&p, &g, &mut lines);
    push_point_mul(&random_scalars[5], &identity, &mut lines);
    push_point_mul(&random_scalars[5], &invalid, &mut lines);

    let push_point_encode = |point: &[u8], compressed: bool, lines: &mut Vec<String>| {
        let res = oracle.point_encode(Curve::Secp256k1, point, compressed);
        lines.push(format!(
            "point_encode {} {} {}",
            bytes_token(point),
            if compressed { 1 } else { 0 },
            result_token(res)
        ));
    };
    push_point_encode(&identity, false, &mut lines);
    push_point_encode(&identity, true, &mut lines);
    push_point_encode(&g, false, &mut lines);
    push_point_encode(&g, true, &mut lines);
    push_point_encode(&p1, false, &mut lines);
    push_point_encode(&p1, true, &mut lines);
    push_point_encode(&invalid, false, &mut lines);

    let p_bytes = p.to_vec();
    let g_bytes = g.clone();
    let gx = &g_bytes[1..33];
    let gy = &g_bytes[33..65];
    let mut comp_x_p = vec![0x02u8];
    comp_x_p.extend_from_slice(&p_bytes);
    let mut uncomp_x_p = vec![0x04u8];
    uncomp_x_p.extend_from_slice(&p_bytes);
    uncomp_x_p.extend_from_slice(gy);
    let mut uncomp_y_p = vec![0x04u8];
    uncomp_y_p.extend_from_slice(gx);
    uncomp_y_p.extend_from_slice(&p_bytes);
    let mut hybrid_g = vec![0x06u8];
    hybrid_g.extend_from_slice(gx);
    hybrid_g.extend_from_slice(gy);
    let mut random_compressed = vec![if (random_scalars[0][31] & 1) == 0 {
        0x02u8
    } else {
        0x03u8
    }];
    random_compressed.extend_from_slice(&random_scalars[0][..32]);
    let random_32 = random_scalars[1].to_vec();

    let push_point_decode = |bytes: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_decode(Curve::Secp256k1, bytes);
        lines.push(format!(
            "point_decode {} {}",
            bytes_token(bytes),
            result_token(res)
        ));
    };
    push_point_decode(&g, &mut lines);
    push_point_decode(&g_compressed, &mut lines);
    push_point_decode(&identity, &mut lines);
    push_point_decode(&p1, &mut lines);
    push_point_decode(
        &oracle
            .point_encode(Curve::Secp256k1, &p1, true)
            .expect("compressed P"),
        &mut lines,
    );
    push_point_decode(&[], &mut lines);
    push_point_decode(&random_compressed, &mut lines);
    push_point_decode(&random_32, &mut lines);
    push_point_decode(&invalid, &mut lines);
    push_point_decode(&comp_x_p, &mut lines);
    push_point_decode(&uncomp_x_p, &mut lines);
    push_point_decode(&uncomp_y_p, &mut lines);
    push_point_decode(&hybrid_g, &mut lines);
    push_point_decode(&[0x04u8; 33], &mut lines);

    lines.join("\n") + "\n"
}

fn ed25519_identity() -> [u8; 32] {
    let mut id = [0u8; 32];
    id[0] = 1;
    id
}

fn ed25519_basepoint() -> [u8; 32] {
    let mut g = [0x66u8; 32];
    g[0] = 0x58;
    g
}

fn find_invalid_ed25519_point(oracle: &ReferenceOracle) -> Vec<u8> {
    let mut rng = SplitMix64::new(0xed25_5f1a_5e75_1a11u64);
    for _ in 0..1000 {
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        bytes[31] &= 0x7f;
        if oracle.point_decode(Curve::Ed25519, &bytes).is_err() {
            return bytes.to_vec();
        }
    }
    panic!("could not find invalid Ed25519 point encoding");
}

fn generate_ed25519_arith() -> String {
    let seed = 0x4544_3235_5f41_5231u64;
    let mut rng = SplitMix64::new(seed);
    let oracle = ReferenceOracle;
    let mut lines = header(
        "ed25519-arith",
        seed,
        "field|scalar <op> <a> <b_or_-> <expected_or_ERR> | point_add|point_mul|point_encode|point_decode <args...> <expected_or_ERR> (32-byte little-endian field/scalar; canonical 32-byte point encodings)",
    );
    let p = parse_32(ED25519_P_LE_HEX);
    let order = parse_32(ED25519_L_LE_HEX);
    let zero = [0u8; 32];
    let one = {
        let mut v = [0u8; 32];
        v[0] = 1;
        v
    };
    let two = {
        let mut v = [0u8; 32];
        v[0] = 2;
        v
    };
    let mut p_minus_one = p;
    p_minus_one[0] -= 1;
    let mut l_minus_one = order;
    l_minus_one[0] -= 1;
    let random_fields: Vec<[u8; 32]> = (0..6).map(|_| random_below_le(&mut rng, &p)).collect();
    let random_scalars: Vec<[u8; 32]> = (0..6).map(|_| random_scalar_le(&mut rng)).collect();

    let push_arith =
        |kind: &str, op: ArithOp, a: &[u8; 32], b: Option<&[u8; 32]>, lines: &mut Vec<String>| {
            let result = if kind == "field" {
                oracle.field_op(Curve::Ed25519, op, a, b)
            } else {
                oracle.scalar_op(Curve::Ed25519, op, a, b)
            }
            .map(|v| v.to_vec());
            lines.push(format!(
                "{} {} {} {} {}",
                kind,
                op_name(op),
                hex::encode(a),
                b.map(hex::encode).unwrap_or_else(|| "-".to_string()),
                result_token(result)
            ));
        };

    let field_pairs = [
        (zero, zero),
        (zero, one),
        (one, one),
        (p_minus_one, one),
        (p_minus_one, p_minus_one),
        (two, p_minus_one),
        (p, one),
        (random_fields[0], random_fields[1]),
        (random_fields[2], p),
    ];
    for op in [ArithOp::Add, ArithOp::Sub, ArithOp::Mul] {
        for (a, b) in &field_pairs {
            push_arith("field", op, a, Some(b), &mut lines);
        }
    }
    for a in [zero, one, p_minus_one, random_fields[0], p] {
        push_arith("field", ArithOp::Neg, &a, None, &mut lines);
    }
    for a in [one, p_minus_one, random_fields[0], zero, p] {
        push_arith("field", ArithOp::Inv, &a, None, &mut lines);
    }

    let scalar_pairs = [
        (zero, zero),
        (zero, one),
        (one, one),
        (l_minus_one, one),
        (l_minus_one, l_minus_one),
        (two, l_minus_one),
        (order, one),
        (random_scalars[0], random_scalars[1]),
        (random_scalars[2], order),
    ];
    for op in [ArithOp::Add, ArithOp::Sub, ArithOp::Mul] {
        for (a, b) in &scalar_pairs {
            push_arith("scalar", op, a, Some(b), &mut lines);
        }
    }
    for a in [zero, one, l_minus_one, random_scalars[0], order] {
        push_arith("scalar", ArithOp::Neg, &a, None, &mut lines);
    }
    for a in [one, l_minus_one, random_scalars[0], zero, order] {
        push_arith("scalar", ArithOp::Inv, &a, None, &mut lines);
    }

    let g = ed25519_basepoint();
    let identity = ed25519_identity();
    let g_vec = g.to_vec();
    let id_vec = identity.to_vec();
    let g2 = oracle.point_mul(Curve::Ed25519, &two, &g).expect("2G");
    let neg_g = oracle
        .point_mul(Curve::Ed25519, &l_minus_one, &g)
        .expect("-G");
    let p1 = oracle
        .point_mul(Curve::Ed25519, &random_scalars[0], &g)
        .expect("random P");
    let q1 = oracle
        .point_mul(Curve::Ed25519, &random_scalars[1], &g)
        .expect("random Q");
    let neg_p1 = oracle
        .point_mul(Curve::Ed25519, &l_minus_one, &p1)
        .expect("-P");
    let invalid = find_invalid_ed25519_point(&oracle);

    let push_point_add = |a: &[u8], b: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_add(Curve::Ed25519, a, b);
        lines.push(format!(
            "point_add {} {} {}",
            bytes_token(a),
            bytes_token(b),
            result_token(res)
        ));
    };
    push_point_add(&id_vec, &id_vec, &mut lines);
    push_point_add(&id_vec, &g_vec, &mut lines);
    push_point_add(&g_vec, &id_vec, &mut lines);
    push_point_add(&g_vec, &g_vec, &mut lines);
    push_point_add(&g_vec, &g2, &mut lines);
    push_point_add(&g_vec, &neg_g, &mut lines);
    push_point_add(&p1, &q1, &mut lines);
    push_point_add(&p1, &neg_p1, &mut lines);
    push_point_add(&invalid, &g_vec, &mut lines);

    let push_point_mul = |k: &[u8; 32], point: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_mul(Curve::Ed25519, k, point);
        lines.push(format!(
            "point_mul {} {} {}",
            hex::encode(k),
            bytes_token(point),
            result_token(res)
        ));
    };
    push_point_mul(&zero, &g_vec, &mut lines);
    push_point_mul(&one, &g_vec, &mut lines);
    push_point_mul(&two, &g_vec, &mut lines);
    push_point_mul(&l_minus_one, &g_vec, &mut lines);
    push_point_mul(&random_scalars[3], &g_vec, &mut lines);
    push_point_mul(&random_scalars[4], &p1, &mut lines);
    push_point_mul(&order, &g_vec, &mut lines);
    push_point_mul(&random_scalars[5], &id_vec, &mut lines);
    push_point_mul(&random_scalars[5], &invalid, &mut lines);

    let push_point_encode = |point: &[u8], compressed: bool, lines: &mut Vec<String>| {
        let res = oracle.point_encode(Curve::Ed25519, point, compressed);
        lines.push(format!(
            "point_encode {} {} {}",
            bytes_token(point),
            if compressed { 1 } else { 0 },
            result_token(res)
        ));
    };
    push_point_encode(&id_vec, false, &mut lines);
    push_point_encode(&id_vec, true, &mut lines);
    push_point_encode(&g_vec, false, &mut lines);
    push_point_encode(&g_vec, true, &mut lines);
    push_point_encode(&p1, false, &mut lines);
    push_point_encode(&invalid, false, &mut lines);

    let mut negative_zero = identity;
    negative_zero[31] |= 0x80;
    let all_ff = [0xffu8; 32];
    let mut small_order_4 = [0u8; 32];
    small_order_4[31] = 0x80;
    let mut random_bytes = [0u8; 32];
    rng.fill(&mut random_bytes);
    random_bytes[31] &= 0x7f;
    let push_point_decode = |bytes: &[u8], lines: &mut Vec<String>| {
        let res = oracle.point_decode(Curve::Ed25519, bytes);
        lines.push(format!(
            "point_decode {} {}",
            bytes_token(bytes),
            result_token(res)
        ));
    };
    push_point_decode(&g_vec, &mut lines);
    push_point_decode(&id_vec, &mut lines);
    push_point_decode(&p1, &mut lines);
    push_point_decode(&small_order_4, &mut lines);
    push_point_decode(&[], &mut lines);
    push_point_decode(&g_vec[..31], &mut lines);
    push_point_decode(&[0x00u8; 33], &mut lines);
    push_point_decode(&p, &mut lines);
    push_point_decode(&negative_zero, &mut lines);
    push_point_decode(&all_ff, &mut lines);
    push_point_decode(&random_bytes, &mut lines);

    lines.join("\n") + "\n"
}

fn random_nonzero_scalar_be(rng: &mut SplitMix64, order: &[u8; 32]) -> [u8; 32] {
    loop {
        let value = random_below_be(rng, order);
        if value != [0u8; 32] {
            return value;
        }
    }
}

fn generate_secp256k1_sign() -> String {
    let seed = 0x5345_4350_5f53_4931u64;
    let mut rng = SplitMix64::new(seed);
    let oracle = ReferenceOracle;
    let mut lines = header(
        "secp256k1-sign",
        seed,
        "ecdsa_key <sk> <pk> | ecdsa_sign <sk> <msg_or_-> <der_sig> | ecdsa_verify <pk_or_hex> <msg_or_-> <sig> <0|1> | bip340_key <sk> <pk_x> | bip340_sign <sk> <msg32> <aux32> <sig> | bip340_verify <pk_x_or_hex> <msg32> <sig> <0|1>",
    );
    let order = be32(SECP256K1_N);
    let one = {
        let mut v = [0u8; 32];
        v[31] = 1;
        v
    };
    let mut n_minus_one = order;
    n_minus_one[31] -= 1;
    let mut keys = vec![one, n_minus_one];
    for _ in 0..4 {
        keys.push(random_nonzero_scalar_be(&mut rng, &order));
    }
    let mut pks = Vec::new();
    let mut bip_pks = Vec::new();
    for sk in &keys {
        let pk = oracle
            .public_key(SigScheme::Secp256k1EcdsaSha256, sk)
            .expect("ECDSA public key");
        let bip_pk = oracle
            .public_key(SigScheme::Secp256k1Bip340, sk)
            .expect("BIP-340 public key");
        lines.push(format!(
            "ecdsa_key {} {}",
            hex::encode(sk),
            hex::encode(&pk)
        ));
        lines.push(format!(
            "bip340_key {} {}",
            hex::encode(sk),
            hex::encode(&bip_pk)
        ));
        pks.push(pk);
        bip_pks.push(bip_pk);
    }

    let mut messages: Vec<Vec<u8>> = vec![Vec::new(), b"abc".to_vec()];
    let mut random_msg = vec![0u8; 32];
    rng.fill(&mut random_msg);
    messages.push(random_msg.clone());
    let mut long_msg = vec![0u8; 128];
    rng.fill(&mut long_msg);
    messages.push(long_msg);

    for (key_index, sk) in keys.iter().enumerate() {
        for msg in &messages {
            let sig = oracle
                .sign(SigScheme::Secp256k1EcdsaSha256, sk, msg, None)
                .expect("ECDSA sign");
            let sig_again = oracle
                .sign(SigScheme::Secp256k1EcdsaSha256, sk, msg, None)
                .expect("ECDSA sign repeat");
            assert_eq!(sig, sig_again, "ECDSA signing is deterministic");
            lines.push(format!(
                "ecdsa_sign {} {} {}",
                hex::encode(sk),
                bytes_token(msg),
                hex::encode(&sig)
            ));
            let verified =
                oracle.verify(SigScheme::Secp256k1EcdsaSha256, &pks[key_index], msg, &sig);
            assert!(verified, "ECDSA generated signature must verify");
            lines.push(format!(
                "ecdsa_verify {} {} {} 1",
                hex::encode(&pks[key_index]),
                bytes_token(msg),
                hex::encode(&sig)
            ));
        }
    }
    // Tamper and wrong-message rejection examples.
    let sig0 = oracle
        .sign(
            SigScheme::Secp256k1EcdsaSha256,
            &keys[0],
            &messages[2],
            None,
        )
        .expect("ECDSA sign");
    let mut bad_sig = sig0.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert!(!oracle.verify(
        SigScheme::Secp256k1EcdsaSha256,
        &pks[0],
        &messages[2],
        &bad_sig
    ));
    lines.push(format!(
        "ecdsa_verify {} {} {} 0",
        hex::encode(&pks[0]),
        bytes_token(&messages[2]),
        hex::encode(&bad_sig)
    ));
    let mut wrong_msg = messages[2].clone();
    wrong_msg.push(0);
    assert!(!oracle.verify(SigScheme::Secp256k1EcdsaSha256, &pks[0], &wrong_msg, &sig0));
    lines.push(format!(
        "ecdsa_verify {} {} {} 0",
        hex::encode(&pks[0]),
        bytes_token(&wrong_msg),
        hex::encode(&sig0)
    ));

    let bip_messages: Vec<[u8; 32]> = (0..2)
        .map(|_| {
            let mut msg = [0u8; 32];
            rng.fill(&mut msg);
            msg
        })
        .collect();
    for (key_index, sk) in keys.iter().enumerate() {
        for (msg_index, msg) in bip_messages.iter().enumerate() {
            let aux: [u8; 32] = if msg_index == 0 {
                [0u8; 32]
            } else {
                let mut aux = [0u8; 32];
                rng.fill(&mut aux);
                aux
            };
            let sig = oracle
                .sign(SigScheme::Secp256k1Bip340, sk, msg, Some(&aux))
                .expect("BIP-340 sign");
            assert!(oracle.verify(SigScheme::Secp256k1Bip340, &bip_pks[key_index], msg, &sig));
            lines.push(format!(
                "bip340_sign {} {} {} {}",
                hex::encode(sk),
                hex::encode(msg),
                hex::encode(aux),
                hex::encode(&sig)
            ));
            lines.push(format!(
                "bip340_verify {} {} {} 1",
                hex::encode(&bip_pks[key_index]),
                hex::encode(msg),
                hex::encode(&sig)
            ));
        }
    }
    let msg0 = bip_messages[0];
    let aux0 = [0u8; 32];
    let bp_sig = oracle
        .sign(SigScheme::Secp256k1Bip340, &keys[0], &msg0, Some(&aux0))
        .expect("BIP-340 sign");
    let mut bp_bad = bp_sig.clone();
    bp_bad[0] ^= 0x80;
    assert!(!oracle.verify(SigScheme::Secp256k1Bip340, &bip_pks[0], &msg0, &bp_bad));
    lines.push(format!(
        "bip340_verify {} {} {} 0",
        hex::encode(&bip_pks[0]),
        hex::encode(msg0),
        hex::encode(&bp_bad)
    ));
    let mut bp_wrong_msg = msg0;
    bp_wrong_msg[0] ^= 0x01;
    assert!(!oracle.verify(
        SigScheme::Secp256k1Bip340,
        &bip_pks[0],
        &bp_wrong_msg,
        &bp_sig
    ));
    lines.push(format!(
        "bip340_verify {} {} {} 0",
        hex::encode(&bip_pks[0]),
        hex::encode(bp_wrong_msg),
        hex::encode(&bp_sig)
    ));
    let p_bytes = be32(SECP256K1_P);
    lines.push(format!(
        "bip340_verify {} {} {} 0",
        hex::encode(p_bytes),
        hex::encode(msg0),
        hex::encode(&bp_sig)
    ));

    lines.join("\n") + "\n"
}

fn generate_ed25519_sign() -> String {
    let seed = 0x4544_3235_5f53_4931u64;
    let mut rng = SplitMix64::new(seed);
    let oracle = ReferenceOracle;
    let mut lines = header(
        "ed25519-sign",
        seed,
        "ed25519_key <seed> <pk> | ed25519_sign <seed> <msg_or_-> <sig> | ed25519_verify <pk_or_hex> <msg_or_-> <sig> <0|1>",
    );
    let mut seeds: Vec<[u8; 32]> = vec![[0u8; 32], [0xffu8; 32]];
    for _ in 0..4 {
        let mut seed = [0u8; 32];
        rng.fill(&mut seed);
        seeds.push(seed);
    }
    let mut pks = Vec::new();
    for seed in &seeds {
        let pk = oracle
            .public_key(SigScheme::Ed25519, seed)
            .expect("Ed25519 public key");
        lines.push(format!(
            "ed25519_key {} {}",
            hex::encode(seed),
            hex::encode(&pk)
        ));
        pks.push(pk);
    }
    let mut messages: Vec<Vec<u8>> = vec![Vec::new()];
    let mut one_byte = vec![0u8; 1];
    rng.fill(&mut one_byte);
    messages.push(one_byte);
    let mut msg32 = vec![0u8; 32];
    rng.fill(&mut msg32);
    messages.push(msg32);
    let mut msg128 = vec![0u8; 128];
    rng.fill(&mut msg128);
    messages.push(msg128);

    for (key_index, seed) in seeds.iter().enumerate() {
        for msg in &messages {
            let sig = oracle
                .sign(SigScheme::Ed25519, seed, msg, None)
                .expect("Ed25519 sign");
            let sig_again = oracle
                .sign(SigScheme::Ed25519, seed, msg, None)
                .expect("Ed25519 sign repeat");
            assert_eq!(sig, sig_again, "Ed25519 signing is deterministic");
            assert!(oracle.verify(SigScheme::Ed25519, &pks[key_index], msg, &sig));
            lines.push(format!(
                "ed25519_sign {} {} {}",
                hex::encode(seed),
                bytes_token(msg),
                hex::encode(&sig)
            ));
            lines.push(format!(
                "ed25519_verify {} {} {} 1",
                hex::encode(&pks[key_index]),
                bytes_token(msg),
                hex::encode(&sig)
            ));
        }
    }
    let sig0 = oracle
        .sign(SigScheme::Ed25519, &seeds[0], &messages[2], None)
        .expect("Ed25519 sign");
    let mut bad_sig = sig0.clone();
    bad_sig[0] ^= 0x01;
    assert!(!oracle.verify(SigScheme::Ed25519, &pks[0], &messages[2], &bad_sig));
    lines.push(format!(
        "ed25519_verify {} {} {} 0",
        hex::encode(&pks[0]),
        bytes_token(&messages[2]),
        hex::encode(&bad_sig)
    ));
    let mut wrong_msg = messages[2].clone();
    wrong_msg.push(0);
    assert!(!oracle.verify(SigScheme::Ed25519, &pks[0], &wrong_msg, &sig0));
    lines.push(format!(
        "ed25519_verify {} {} {} 0",
        hex::encode(&pks[0]),
        bytes_token(&wrong_msg),
        hex::encode(&sig0)
    ));
    let invalid_pk = [0xffu8; 32];
    lines.push(format!(
        "ed25519_verify {} {} {} 0",
        hex::encode(invalid_pk),
        bytes_token(&messages[2]),
        hex::encode(&sig0)
    ));
    lines.push(format!(
        "ed25519_verify {} {} {} 0",
        hex::encode(&pks[0]),
        bytes_token(&messages[2]),
        hex::encode(&sig0[..63])
    ));
    lines.join("\n") + "\n"
}

pub fn generate_all() -> Vec<GeneratedFile> {
    vec![
        GeneratedFile {
            name: "keccak_f.vec",
            content: generate_keccak_f(),
        },
        GeneratedFile {
            name: "hashes.vec",
            content: generate_hashes(),
        },
        GeneratedFile {
            name: "secp256k1_arith.vec",
            content: generate_secp256k1_arith(),
        },
        GeneratedFile {
            name: "secp256k1_sign.vec",
            content: generate_secp256k1_sign(),
        },
        GeneratedFile {
            name: "ed25519_arith.vec",
            content: generate_ed25519_arith(),
        },
        GeneratedFile {
            name: "ed25519_sign.vec",
            content: generate_ed25519_sign(),
        },
        GeneratedFile {
            name: "ristretto255.vec",
            content: super::ristretto::generate(),
        },
        GeneratedFile {
            name: "mb_protocol.vec",
            content: super::protocol::generate(),
        },
        GeneratedFile {
            name: "mb_protocol_secp256k1.vec",
            content: super::protocol_secp::generate(),
        },
    ]
}

fn data_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .map(|(index, line)| (index + 1, line.trim()))
}

fn expected_matches(result: Result<Vec<u8>, OracleError>, expected: &str) -> bool {
    match result {
        Ok(bytes) => expected != "ERR" && bytes_token(&bytes) == expected,
        Err(_) => expected == "ERR",
    }
}

fn check_keccak_f_file(oracle: &ReferenceOracle, text: &str, report: &mut SuiteReport) {
    for (line_no, line) in data_lines(text) {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() != 2 {
            report.check(false, || {
                format!("keccak_f.vec:{line_no}: bad column count")
            });
            continue;
        }
        let state = match hex::decode_200(cols[0]) {
            Ok(v) => v,
            Err(err) => {
                report.check(false, || format!("keccak_f.vec:{line_no}: {err}"));
                continue;
            }
        };
        let expected = match hex::decode_200(cols[1]) {
            Ok(v) => v,
            Err(err) => {
                report.check(false, || format!("keccak_f.vec:{line_no}: {err}"));
                continue;
            }
        };
        let mut got = state;
        oracle.keccak_f(&mut got);
        report.check(got == expected, || {
            format!("keccak_f.vec:{line_no}: state mismatch")
        });
    }
}

fn check_hashes_file(oracle: &ReferenceOracle, text: &str, report: &mut SuiteReport) {
    for (line_no, line) in data_lines(text) {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        match cols.first().copied() {
            Some("sha3_256") if cols.len() == 3 => {
                let msg = parse_opt_bytes(cols[1]);
                let expected = bytes_token(&oracle.sha3_256(&msg));
                report.check(expected == cols[2], || {
                    format!("hashes.vec:{line_no}: sha3_256 mismatch")
                });
            }
            Some("keccak_256") if cols.len() == 3 => {
                let msg = parse_opt_bytes(cols[1]);
                let expected = bytes_token(&oracle.keccak_256(&msg));
                report.check(expected == cols[2], || {
                    format!("hashes.vec:{line_no}: keccak_256 mismatch")
                });
            }
            Some("shake256") if cols.len() == 4 => {
                let msg = parse_opt_bytes(cols[1]);
                let out_len: usize = match cols[2].parse() {
                    Ok(v) => v,
                    Err(_) => {
                        report.check(false, || format!("hashes.vec:{line_no}: bad out_len"));
                        continue;
                    }
                };
                let expected = bytes_token(&oracle.shake256(&msg, out_len));
                report.check(expected == cols[3], || {
                    format!("hashes.vec:{line_no}: shake256 mismatch")
                });
            }
            _ => report.check(false, || format!("hashes.vec:{line_no}: bad line format")),
        }
    }
}

fn check_arith_file(oracle: &ReferenceOracle, curve: Curve, text: &str, report: &mut SuiteReport) {
    for (line_no, line) in data_lines(text) {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("arith.vec:{line_no}: bad line format");
        let ok = match cols.first().copied() {
            Some(kind @ ("field" | "scalar")) if cols.len() == 5 => {
                let op = parse_op(cols[1]);
                let a = parse_32(cols[2]);
                let b = if cols[3] == "-" {
                    None
                } else {
                    Some(parse_32(cols[3]))
                };
                let result = if kind == "field" {
                    oracle.field_op(curve, op, &a, b.as_ref())
                } else {
                    oracle.scalar_op(curve, op, &a, b.as_ref())
                }
                .map(|v| v.to_vec());
                expected_matches(result, cols[4])
            }
            Some("point_add") if cols.len() == 4 => {
                let a = parse_opt_bytes(cols[1]);
                let b = parse_opt_bytes(cols[2]);
                let result = oracle.point_add(curve, &a, &b);
                expected_matches(result, cols[3])
            }
            Some("point_mul") if cols.len() == 4 => {
                let scalar = parse_32(cols[1]);
                let point = parse_opt_bytes(cols[2]);
                let result = oracle.point_mul(curve, &scalar, &point);
                expected_matches(result, cols[3])
            }
            Some("point_encode") if cols.len() == 4 => {
                let point = parse_opt_bytes(cols[1]);
                let compressed = cols[2] == "1";
                let result = oracle.point_encode(curve, &point, compressed);
                expected_matches(result, cols[3])
            }
            Some("point_decode") if cols.len() == 3 => {
                let bytes = parse_opt_bytes(cols[1]);
                let result = oracle.point_decode(curve, &bytes);
                expected_matches(result, cols[2])
            }
            _ => false,
        };
        report.check(ok, bad);
    }
}

fn check_sign_file(oracle: &ReferenceOracle, text: &str, report: &mut SuiteReport) {
    for (line_no, line) in data_lines(text) {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let bad = || format!("sign.vec:{line_no}: bad line or mismatch");
        let ok = match cols.first().copied() {
            Some("ecdsa_key") if cols.len() == 3 => {
                let sk = parse_32(cols[1]);
                oracle
                    .public_key(SigScheme::Secp256k1EcdsaSha256, &sk)
                    .map(|v| bytes_token(&v) == cols[2])
                    .unwrap_or(false)
            }
            Some("bip340_key") if cols.len() == 3 => {
                let sk = parse_32(cols[1]);
                oracle
                    .public_key(SigScheme::Secp256k1Bip340, &sk)
                    .map(|v| bytes_token(&v) == cols[2])
                    .unwrap_or(false)
            }
            Some("ed25519_key") if cols.len() == 3 => {
                let seed = parse_32(cols[1]);
                oracle
                    .public_key(SigScheme::Ed25519, &seed)
                    .map(|v| bytes_token(&v) == cols[2])
                    .unwrap_or(false)
            }
            Some("ecdsa_sign") if cols.len() == 4 => {
                let sk = parse_32(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                oracle
                    .sign(SigScheme::Secp256k1EcdsaSha256, &sk, &msg, None)
                    .map(|v| bytes_token(&v) == cols[3])
                    .unwrap_or(false)
            }
            Some("bip340_sign") if cols.len() == 5 => {
                let sk = parse_32(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                let aux = parse_32(cols[3]);
                oracle
                    .sign(SigScheme::Secp256k1Bip340, &sk, &msg, Some(&aux))
                    .map(|v| bytes_token(&v) == cols[4])
                    .unwrap_or(false)
            }
            Some("ed25519_sign") if cols.len() == 4 => {
                let seed = parse_32(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                oracle
                    .sign(SigScheme::Ed25519, &seed, &msg, None)
                    .map(|v| bytes_token(&v) == cols[3])
                    .unwrap_or(false)
            }
            Some("ecdsa_verify") if cols.len() == 5 => {
                let pk = parse_opt_bytes(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                let sig = parse_opt_bytes(cols[3]);
                let got = oracle.verify(SigScheme::Secp256k1EcdsaSha256, &pk, &msg, &sig);
                (got && cols[4] == "1") || (!got && cols[4] == "0")
            }
            Some("bip340_verify") if cols.len() == 5 => {
                let pk = parse_opt_bytes(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                let sig = parse_opt_bytes(cols[3]);
                let got = oracle.verify(SigScheme::Secp256k1Bip340, &pk, &msg, &sig);
                (got && cols[4] == "1") || (!got && cols[4] == "0")
            }
            Some("ed25519_verify") if cols.len() == 5 => {
                let pk = parse_opt_bytes(cols[1]);
                let msg = parse_opt_bytes(cols[2]);
                let sig = parse_opt_bytes(cols[3]);
                let got = oracle.verify(SigScheme::Ed25519, &pk, &msg, &sig);
                (got && cols[4] == "1") || (!got && cols[4] == "0")
            }
            _ => false,
        };
        report.check(ok, bad);
    }
}

pub fn check_generated_vectors(vectors_dir: &Path) -> Vec<SuiteReport> {
    let oracle = ReferenceOracle;
    let generated_dir = vectors_dir.join("generated");
    let generated = generate_all();
    let mut reports = Vec::new();

    for file in &generated {
        let mut report = SuiteReport::new(match file.name {
            "keccak_f.vec" => "generated-keccak-f-1600",
            "hashes.vec" => "generated-hashes",
            "secp256k1_arith.vec" => "generated-secp256k1-arith",
            "secp256k1_sign.vec" => "generated-secp256k1-sign",
            "ed25519_arith.vec" => "generated-ed25519-arith",
            "ed25519_sign.vec" => "generated-ed25519-sign",
            "ristretto255.vec" => "generated-ristretto255",
            "mb_protocol.vec" => "generated-mb-protocol",
            "mb_protocol_secp256k1.vec" => "generated-mb-protocol-secp256k1",
            other => panic!("unexpected generated file {other}"),
        });
        let path = generated_dir.join(file.name);
        let committed = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        let seed_line = committed
            .lines()
            .find_map(|line| line.strip_prefix("# seed: 0x"))
            .unwrap_or_else(|| panic!("{}: missing fixed seed header", file.name));
        let seed = u64::from_str_radix(seed_line.trim(), 16).expect("hex seed");
        report.files = vec![format!("generated/{}", file.name)];
        report.seed = Some(seed);
        report.policy = Some(
            "fixed-seed differential vectors, re-emitted byte-identically; expected values from the reference oracle",
        );
        report.check(committed == file.content, || {
            format!(
                "{}: committed file differs from fixed-seed generator output (re-run conformance/examples/emit_generated_vectors.rs)",
                file.name
            )
        });
        match file.name {
            "keccak_f.vec" => check_keccak_f_file(&oracle, &committed, &mut report),
            "hashes.vec" => check_hashes_file(&oracle, &committed, &mut report),
            "secp256k1_arith.vec" => {
                check_arith_file(&oracle, Curve::Secp256k1, &committed, &mut report)
            }
            "secp256k1_sign.vec" => check_sign_file(&oracle, &committed, &mut report),
            "ed25519_arith.vec" => {
                check_arith_file(&oracle, Curve::Ed25519, &committed, &mut report)
            }
            "ed25519_sign.vec" => check_sign_file(&oracle, &committed, &mut report),
            "ristretto255.vec" => super::check_lines(
                file.name,
                &committed,
                &mut report,
                super::ristretto::expected,
            ),
            "mb_protocol.vec" => super::check_lines(
                file.name,
                &committed,
                &mut report,
                super::protocol::expected,
            ),
            "mb_protocol_secp256k1.vec" => super::check_lines(
                file.name,
                &committed,
                &mut report,
                super::protocol_secp::expected,
            ),
            _ => unreachable!(),
        }
        reports.push(report);
    }
    reports
}
