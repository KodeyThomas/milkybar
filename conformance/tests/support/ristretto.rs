//! Ristretto255 (RFC 9496) through `curve25519-dalek`, the group the protocol runtime uses:
//! the pinned appendix A vectors and the fixed-seed `generated/ristretto255.vec`.

use std::path::Path;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use serde_json::Value;

use super::SuiteReport;
use super::generated::{SplitMix64, header};
use super::hex;

pub const SEED: u64 = 0x5249_5354_5f41_5231;

fn decode(text: &str) -> Option<RistrettoPoint> {
    CompressedRistretto::from_slice(&hex::decode(text).ok()?)
        .ok()?
        .decompress()
}

fn encode(p: RistrettoPoint) -> String {
    hex::encode(p.compress().as_bytes())
}

/// The expected last column of a `ristretto255.vec` line, or `None` if the line is malformed.
pub fn expected(op: &str, args: &[&str]) -> Option<String> {
    Some(match (op, args) {
        ("decode", [a]) => decode(a).map_or_else(|| "ERR".to_string(), encode),
        ("add", [a, b]) => encode(decode(a)? + decode(b)?),
        ("mul", [k, a]) => {
            let k = Scalar::from_canonical_bytes(hex::decode_32(k).ok()?).into_option()?;
            encode(k * decode(a)?)
        }
        ("from_uniform", [u]) => encode(RistrettoPoint::from_uniform_bytes(
            &hex::decode(u).ok()?.try_into().ok()?,
        )),
        _ => return None,
    })
}

fn random_point(rng: &mut SplitMix64) -> RistrettoPoint {
    let mut wide = [0u8; 64];
    rng.fill(&mut wide);
    RistrettoPoint::from_uniform_bytes(&wide)
}

/// 200 lines per operation: decode (valid, negative, non-canonical and unconstrained encodings),
/// add (including doubling and cancellation), mul (including edge scalars) and from_uniform.
pub fn generate() -> String {
    let mut rng = SplitMix64::new(SEED);
    let mut ops: Vec<(&str, Vec<String>)> = Vec::new();
    for i in 0..200 {
        let mut e = random_point(&mut rng).compress().to_bytes();
        match i % 4 {
            1 => e[0] ^= 1,
            2 => e[31] |= 0x80,
            3 => {
                rng.fill(&mut e);
                e[0] &= 0xfe;
                e[31] &= 0x7f;
            }
            _ => {}
        }
        ops.push(("decode", vec![hex::encode(e)]));
    }
    for i in 0..200 {
        let a = random_point(&mut rng);
        let b = match i % 10 {
            0 => -a,
            1 => a,
            _ => random_point(&mut rng),
        };
        ops.push(("add", vec![encode(a), encode(b)]));
    }
    let edges = [Scalar::ZERO, Scalar::ONE, Scalar::from(2u8), -Scalar::ONE];
    for i in 0..200 {
        let mut wide = [0u8; 64];
        rng.fill(&mut wide);
        let k = edges
            .get(i)
            .copied()
            .unwrap_or(Scalar::from_bytes_mod_order_wide(&wide));
        let p = if i % 50 == 4 {
            RistrettoPoint::default()
        } else {
            random_point(&mut rng)
        };
        ops.push(("mul", vec![hex::encode(k.as_bytes()), encode(p)]));
    }
    for i in 0..200 {
        let mut wide = [if i == 1 { 0xff } else { 0 }; 64];
        if i >= 2 {
            rng.fill(&mut wide);
        }
        ops.push(("from_uniform", vec![hex::encode(wide)]));
    }
    let mut lines = header(
        "ristretto255",
        SEED,
        "decode <enc> <enc_or_ERR> | add <enc> <enc> <enc> | mul <scalar_le> <enc> <enc> | from_uniform <64 bytes> <enc> (RFC 9496 32-byte encodings)",
    );
    for (op, args) in ops {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let want = expected(op, &args).expect("generated line is well formed");
        lines.push(format!("{op} {} {want}", args.join(" ")));
    }
    lines.join("\n") + "\n"
}

/// Recompute every data line's last column with [`expected`].
pub fn check_file(text: &str, report: &mut SuiteReport) {
    for (n, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
    {
        report.vectors += 1;
        let cols: Vec<&str> = line.split_whitespace().collect();
        let ok = cols.len() >= 2
            && expected(cols[0], &cols[1..cols.len() - 1]).as_deref() == Some(cols[cols.len() - 1]);
        report.check(ok, || {
            format!("ristretto255.vec:{}: mismatch or bad line", n + 1)
        });
    }
}

/// A JSON array of strings.
fn strs(v: &Value) -> Vec<String> {
    let items = v.as_array().expect("JSON array");
    items
        .iter()
        .map(|s| s.as_str().expect("JSON string").to_string())
        .collect()
}

/// RFC 9496 appendix A.1 to A.3. A.4 (SQRT_RATIO_M1) has no public dalek counterpart and is
/// exercised only by the library suite.
pub fn check_rfc9496(vectors_dir: &Path) -> SuiteReport {
    let relative = "upstream/rfc9496/ristretto255.json";
    let mut report = SuiteReport::new("rfc9496-ristretto255").declare(
        &[relative],
        Some("RFC 9496 appendix A.1-A.3: generator multiples, rejected encodings, element derivation"),
        None,
    );
    let text = std::fs::read_to_string(vectors_dir.join(relative)).expect("read RFC 9496 vectors");
    let root: Value = serde_json::from_str(&text).expect("RFC 9496 JSON");
    let mut sum = RistrettoPoint::default();
    for (i, want) in strs(&root["multiples"]).iter().enumerate() {
        report.vectors += 1;
        report.check(encode(sum) == *want, || format!("RFC 9496 B[{i}] mismatch"));
        sum += RISTRETTO_BASEPOINT_POINT;
    }
    for bad in strs(&root["invalid"]) {
        report.vectors += 1;
        report.check(decode(&bad).is_none(), || {
            format!("RFC 9496 invalid encoding {bad} accepted")
        });
    }
    for v in root["uniform"].as_array().expect("uniform") {
        report.vectors += 1;
        let input: String = strs(&v["input"]).concat();
        let got = expected("from_uniform", &[&input]);
        report.check(got.as_deref() == v["output"].as_str(), || {
            "RFC 9496 A.3 mismatch".to_string()
        });
    }
    report
}
