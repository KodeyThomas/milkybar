//! The protocol runtime's hash, generators and scalar mapping (`milkybar-core/src/runtime.rs`):
//! `generated/mb_protocol.vec` is emitted by running small protocols through `milkybar_core`
//! under a scripted RNG, and checked against an independent restatement of the construction.

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{RunOptions, run};
use milkybar_core::term::Value;
use rand_core::{CryptoRng, RngCore, impls};
use sha2::{Digest, Sha256, Sha512};

use super::generated::{SplitMix64, bytes_token, header};
use super::hex;

pub const SEED: u64 = 0x4d42_5f50_524f_5431;

/// An RNG that replays a fixed byte tape, so every runtime draw is chosen by the generator.
struct Tape(std::vec::IntoIter<u8>);

impl RngCore for Tape {
    fn next_u32(&mut self) -> u32 {
        impls::next_u32_via_fill(self)
    }
    fn next_u64(&mut self) -> u64 {
        impls::next_u64_via_fill(self)
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.fill_with(|| self.0.next().expect("RNG tape exhausted"));
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl CryptoRng for Tape {}

/// Run `src` with RNG output `tape` and return role `A`'s bindings `names`.
pub(super) fn run_role(src: &str, tape: Vec<u8>, names: &[String]) -> Vec<Value> {
    let proto = parse_str(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    let report = run(&proto, &RunOptions::default(), &mut Tape(tape.into_iter()))
        .unwrap_or_else(|e| panic!("{src}: {e:?}"));
    names.iter().map(|n| report.roles["A"][n].clone()).collect()
}

/// `s:`/`p:`/`b:` payload item token of a runtime value.
pub(super) fn item(v: &Value) -> String {
    match v {
        Value::Scalar(s) => format!("s:{}", hex::encode(s.to_bytes())),
        Value::Point(p) => format!("p:{}", hex::encode(p.encode().expect("encodable"))),
        Value::Bytes(b) => format!("b:{}", hex::encode(b)),
        other => panic!("unexpected payload value {other:?}"),
    }
}

pub(super) fn result(v: &Value) -> String {
    item(v)[2..].to_string()
}

fn digest(counter: u8, tag: &str, payload: &str) -> Option<[u8; 32]> {
    let tag = if tag == "-" {
        vec![]
    } else {
        hex::decode(tag).ok()?
    };
    let mut h = Sha256::new();
    h.update(b"milkybar-v1");
    h.update([counter]);
    h.update((tag.len() as u32).to_le_bytes());
    h.update(&tag);
    for it in payload.split(',').filter(|t| *t != "-") {
        let (kind, value) = it.split_once(':')?;
        let value = hex::decode(value).ok()?;
        h.update([match kind {
            "s" => 1u8,
            "p" => 2,
            "b" => 3,
            _ => return None,
        }]);
        h.update((value.len() as u32).to_le_bytes());
        h.update(&value);
    }
    Some(h.finalize().into())
}

fn wide(lo: &[u8], hi: &[u8]) -> String {
    let w: [u8; 64] = [lo, hi].concat().try_into().expect("64 bytes");
    hex::encode(Scalar::from_bytes_mod_order_wide(&w).as_bytes())
}

/// The expected last column of an `mb_protocol.vec` line, restated from the runtime's
/// documented construction, or `None` if the line is malformed.
pub fn expected(op: &str, args: &[&str]) -> Option<String> {
    Some(match (op, args) {
        ("hash", [tag, payload]) => hex::encode(digest(0, tag, payload)?),
        ("hash_scalar", [tag, payload]) => {
            wide(&digest(1, tag, payload)?, &digest(2, tag, payload)?)
        }
        ("generator", [index, curve, name]) => {
            let mut h = Sha512::new();
            h.update(b"milkybar/generator/v1");
            h.update(index.parse::<u64>().ok()?.to_le_bytes());
            h.update(hex::decode(curve).ok()?);
            h.update([0]);
            h.update(hex::decode(name).ok()?);
            let p = RistrettoPoint::from_uniform_bytes(&h.finalize().into());
            hex::encode(p.compress().as_bytes())
        }
        ("scalar_wide", [w]) => {
            let w = hex::decode(w).ok()?;
            (w.len() == 64).then(|| wide(&w[..32], &w[32..]))?
        }
        ("scalar_decode", [b]) => Scalar::from_canonical_bytes(hex::decode_32(b).ok()?)
            .into_option()
            .map_or_else(|| "ERR".to_string(), |s| hex::encode(s.as_bytes())),
        _ => return None,
    })
}

pub(super) fn bytes(rng: &mut SplitMix64, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rng.fill(&mut b);
    b
}

/// A random tag of printable ASCII without `"` or `\`, 0 to 40 bytes.
fn tag(rng: &mut SplitMix64) -> String {
    let n = (rng.next_u64() % 41) as usize;
    let alphabet: Vec<u8> = (b' '..=b'~').filter(|c| !b"\"\\".contains(c)).collect();
    bytes(rng, n)
        .iter()
        .map(|b| alphabet[*b as usize % alphabet.len()] as char)
        .collect()
}

/// The group profile a vector file runs the runtime under.
pub(super) struct Spec {
    /// The catalog group name.
    pub group: &'static str,
    /// What follows `group G` in a declaration.
    pub decl: &'static str,
    /// Bytes `random(Scalar)` reads and reduces.
    pub wide: usize,
}

pub(super) const RISTRETTO255: Spec = Spec {
    group: "Ristretto255",
    decl: "= Ristretto255;",
    wide: 64,
};

/// Lines from the runtime: `hash`/`hash_scalar` over 0 to 4 scalar, point and bytes items
/// (200 each), generators 1 to 4 of 50 four-group protocols and 200 `random(Scalar)` draws.
pub(super) fn runtime_lines(rng: &mut SplitMix64, spec: &Spec) -> Vec<String> {
    let decl = spec.decl;
    let mut lines = Vec::new();
    for op in ["hash", "hash_scalar"] {
        for i in 0..200 {
            let draws = ["random(Scalar)", "random(Scalar) * G", "random(Bytes)"];
            let kinds: Vec<&str> = (0..i % 5)
                .map(|_| draws[(rng.next_u64() % 3) as usize])
                .collect();
            let names: Vec<String> = (0..kinds.len()).map(|k| format!("v{k}")).collect();
            let t = tag(rng);
            let src = format!(
                "protocol V {{ group G {decl} role A {{ {} let h = {op}(\"{t}\"{}); }} }}",
                names
                    .iter()
                    .zip(&kinds)
                    .map(|(n, k)| format!("secret {n} = {k};"))
                    .collect::<String>(),
                names.iter().map(|n| format!(", {n}")).collect::<String>(),
            );
            let mut all = names.clone();
            all.push("h".into());
            let vals = run_role(&src, bytes(rng, 64 * kinds.len()), &all);
            let payload: Vec<String> = vals[..kinds.len()].iter().map(item).collect();
            let payload = if payload.is_empty() {
                "-".into()
            } else {
                payload.join(",")
            };
            let h = result(&vals[kinds.len()]);
            lines.push(format!("{op} {} {payload} {h}", bytes_token(t.as_bytes())));
        }
    }
    for _ in 0..50 {
        let names: Vec<String> = (0..4)
            .map(|_| format!("H{:x}", rng.next_u64() >> (rng.next_u64() % 64)))
            .collect();
        let src = format!(
            "protocol V {{ group G {decl} {} role A {{ {} }} }}",
            names
                .iter()
                .map(|n| format!("group {n} {decl}"))
                .collect::<String>(),
            names
                .iter()
                .map(|n| format!("let g{n} = {n};"))
                .collect::<String>(),
        );
        let gs: Vec<String> = names.iter().map(|n| format!("g{n}")).collect();
        for (i, (n, v)) in names.iter().zip(run_role(&src, vec![], &gs)).enumerate() {
            lines.push(format!(
                "generator {} {} {} {}",
                i + 1,
                hex::encode(spec.group),
                hex::encode(n),
                result(&v)
            ));
        }
    }
    let x = ["x".to_string()];
    let draw = format!("protocol V {{ group G {decl} role A {{ secret x = random(Scalar); }} }}");
    for i in 0..200u8 {
        let w = match i {
            0 | 1 => vec![i * 0xff; spec.wide],
            _ => bytes(rng, spec.wide),
        };
        let v = run_role(&draw, w.clone(), &x);
        lines.push(format!("scalar_wide {} {}", hex::encode(w), result(&v[0])));
    }
    lines
}

/// `runtime_lines` for Ristretto255, then 200 scalar decodes.
pub fn generate() -> String {
    let mut rng = SplitMix64::new(SEED);
    let mut lines = runtime_lines(&mut rng, &RISTRETTO255);
    // L - 1, L, L + 1 (little-endian), all-ones and zero, then random values half below 2^252.
    let l = "d3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";
    let mut edges = vec!["ec", "ed", "ee"]
        .into_iter()
        .map(|b| format!("{b}{l}"))
        .collect::<Vec<_>>();
    edges.extend(["ff".repeat(32), "00".repeat(32)]);
    for i in 0..200 {
        let mut b = bytes(&mut rng, 32);
        if i % 2 == 0 {
            b[31] &= 0x0f;
        }
        let token = edges.get(i).cloned().unwrap_or_else(|| hex::encode(&b));
        let want = expected("scalar_decode", &[&token]).expect("well formed");
        lines.push(format!("scalar_decode {token} {want}"));
    }
    let mut out = header(
        "mb-protocol",
        SEED,
        "hash|hash_scalar <tag_hex_or_-> <items_or_-> <digest|scalar_le> (items: comma-separated s:|p:|b:<hex>) | generator <index> <curve_hex> <name_hex> <enc> | scalar_wide <64 bytes> <scalar_le> | scalar_decode <32 bytes> <scalar_le_or_ERR>",
    );
    out.extend(lines);
    out.join("\n") + "\n"
}
