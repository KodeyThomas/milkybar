#[path = "support/mod.rs"]
mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::LazyLock;

use milkybar_conformance::{ArithOp, ConformanceOracle, Curve, OracleError, SigScheme};
use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::{
    InterpOptions, TARGET_ISA, U256, call_function, module, preview, run_tests, stdlib,
};
use support::{SuiteReport, check_lines, generated, hex, ristretto, upstream};

const ISA_1: InterpOptions = InterpOptions {
    fuel: 2_000_000_000,
    mem_bytes: 2 << 30,
    call_depth: 256,
    isa: 1,
};

const ROOT: &str = r#"
import "std/bip340.mb" as bip340;
import "std/ecdh_secp256k1.mb" as ecdh;
import "std/ecdsa_secp256k1.mb" as ecdsa;
import "std/ed25519_sig.mb" as ed25519;
import "std/keccak.mb" as keccak;
import "std/mb_ristretto255.mb" as ristretto;
import "std/mb_secp256k1.mb" as secp;
fn isa() -> u16 { return target_isa(); }
"#;

/// Every library with code of its own for isa 1, and those that build on one.
const CURVE_LIBRARIES: [&str; 13] = [
    "bip340",
    "dhkem_x25519_hkdf_sha256",
    "ecdh_secp256k1",
    "ecdsa_secp256k1",
    "ed25519",
    "ed25519_sig",
    "mb_ristretto255",
    "mb_secp256k1",
    "mbs_bip340",
    "mbs_ed25519",
    "ristretto255",
    "secp256k1",
    "x25519",
];

static LIBRARY: LazyLock<Library> = LazyLock::new(|| Library(program("main.mb")));

struct Library(Program);

fn program(root: &str) -> Program {
    let loaded = preview::check(root, |path| match path {
        "main.mb" => Some(ROOT.to_string()),
        _ => module::std_file(path),
    });
    let checked = loaded.checked;
    checked
        .unwrap_or_else(|errors| panic!("{root}: {errors:?}"))
        .program
}

fn from_be(bytes: &[u8; 32]) -> Value {
    let mut limbs = [0; 4];
    for (limb, word) in limbs.iter_mut().rev().zip(bytes.as_chunks::<8>().0) {
        *limb = u64::from_be_bytes(*word);
    }
    Value::Int(U256 { limbs })
}

fn from_le(bytes: &[u8; 32]) -> Value {
    let mut bytes = *bytes;
    bytes.reverse();
    from_be(&bytes)
}

fn to_be(value: &Value) -> [u8; 32] {
    let Value::Int(word) = value else {
        panic!("{value:?} is no integer");
    };
    let mut bytes = [0; 32];
    for (out, limb) in bytes
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(word.limbs.iter().rev())
    {
        *out = limb.to_be_bytes();
    }
    bytes
}

fn to_le(value: &Value) -> [u8; 32] {
    let mut bytes = to_be(value);
    bytes.reverse();
    bytes
}

fn number(n: u64) -> Value {
    Value::Int(U256::from_u64(n))
}

fn buffer(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|&byte| number(byte.into())).collect())
}

fn small(value: &Value) -> u64 {
    match value {
        Value::Int(word) => word.to_u64().expect("a small integer"),
        other => panic!("{other:?} is no integer"),
    }
}

fn content(value: &Value) -> Vec<u8> {
    match value {
        Value::Bytes(bytes) => bytes.clone(),
        Value::Array(items) => (items.iter())
            .map(|item| u8::try_from(small(item)).expect("a byte"))
            .collect(),
        other => panic!("{other:?} holds no bytes"),
    }
}

fn fields(value: Value) -> Vec<Value> {
    match value {
        Value::Struct(fields) => fields.into_vec(),
        other => panic!("{other:?} is no structure"),
    }
}

/// The fields that follow `ok`, or an error if it is false.
fn accepted(value: Value) -> Result<Vec<Value>, OracleError> {
    let mut fields = fields(value);
    match fields.remove(0) {
        Value::Bool(true) => Ok(fields),
        Value::Bool(false) => Err(OracleError::InvalidEncoding),
        other => panic!("{other:?} is no `ok`"),
    }
}

/// The only field that follows `ok`.
fn accepted_value(value: Value) -> Result<Value, OracleError> {
    let mut fields = accepted(value)?;
    assert_eq!(fields.len(), 1);
    Ok(fields.remove(0))
}

/// The bytes of a structure that ends in a length and a buffer of a fixed size.
fn sized(fields: &[Value]) -> Vec<u8> {
    let [.., len, bytes] = fields else {
        panic!("{fields:?} has no length and buffer");
    };
    let mut bytes = content(bytes);
    bytes.truncate(usize::try_from(small(len)).expect("a length"));
    bytes
}

impl Library {
    fn call(&self, library: &str, function: &str, args: Vec<Value>) -> Value {
        let name = format!("std/{library}.mb::{function}");
        call_function(&self.0, &name, args, &ISA_1)
            .unwrap_or_else(|failure| panic!("{name}: {failure:?}"))
    }

    fn arith(
        &self,
        (curve, prefix): (Curve, &str),
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError> {
        let name = match op {
            ArithOp::Add => "add",
            ArithOp::Sub => "sub",
            ArithOp::Mul => "mul",
            ArithOp::Neg => "neg",
            ArithOp::Inv => "inv",
        };
        let (library, read, write): (_, fn(&[u8; 32]) -> Value, fn(&Value) -> [u8; 32]) =
            match curve {
                Curve::Secp256k1 => ("secp256k1", from_be, to_be),
                Curve::Ed25519 => ("ed25519", from_le, to_le),
            };
        let args = [a].into_iter().chain(b).map(read).collect();
        let result = self.call(library, &format!("{prefix}{name}"), args);
        accepted_value(result).map(|value| write(&value))
    }

    fn decode(&self, curve: Curve, bytes: &[u8]) -> Result<Value, OracleError> {
        accepted_value(self.call(library(curve), "decode", vec![buffer(bytes)]))
    }

    fn encode(&self, curve: Curve, point: Value, compressed: bool) -> Vec<u8> {
        match curve {
            Curve::Secp256k1 => {
                let args = vec![point, Value::Bool(compressed)];
                sized(&fields(self.call("secp256k1", "encode", args)))
            }
            Curve::Ed25519 => content(&self.call("ed25519", "encode", vec![point])),
        }
    }
}

fn library(curve: Curve) -> &'static str {
    match curve {
        Curve::Secp256k1 => "secp256k1",
        Curve::Ed25519 => "ed25519",
    }
}

impl ConformanceOracle for Library {
    fn keccak_f(&self, state: &mut [u8; 200]) {
        let lanes = self.call("keccak", "load_state", vec![buffer(state)]);
        let lanes = self.call("keccak", "keccak_f", vec![lanes]);
        let stored = content(&self.call("keccak", "store_state", vec![lanes]));
        state.copy_from_slice(&stored);
    }

    fn sha3_256(&self, msg: &[u8]) -> [u8; 32] {
        let digest = content(&self.call("keccak", "sha3_256", vec![buffer(msg)]));
        digest.try_into().expect("32 bytes")
    }

    fn keccak_256(&self, msg: &[u8]) -> [u8; 32] {
        let digest = content(&self.call("keccak", "keccak_256", vec![buffer(msg)]));
        digest.try_into().expect("32 bytes")
    }

    fn shake256(&self, msg: &[u8], out_len: usize) -> Vec<u8> {
        let args = vec![buffer(msg), number(out_len as u64)];
        let mut out = content(&self.call("keccak", "shake256", args));
        out.truncate(out_len);
        out
    }

    fn field_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError> {
        self.arith((curve, "f"), op, a, b)
    }

    fn scalar_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError> {
        self.arith((curve, "s"), op, a, b)
    }

    fn point_add(&self, curve: Curve, a: &[u8], b: &[u8]) -> Result<Vec<u8>, OracleError> {
        let add = match curve {
            Curve::Secp256k1 => "padd",
            Curve::Ed25519 => "eadd",
        };
        let points = vec![self.decode(curve, a)?, self.decode(curve, b)?];
        Ok(self.encode(curve, self.call(library(curve), add, points), false))
    }

    fn point_mul(
        &self,
        curve: Curve,
        scalar: &[u8; 32],
        point: &[u8],
    ) -> Result<Vec<u8>, OracleError> {
        let (mul, scalar) = match curve {
            Curve::Secp256k1 => ("pmul_checked", from_be(scalar)),
            Curve::Ed25519 => ("emul_checked", from_le(scalar)),
        };
        let product = self.call(library(curve), mul, vec![scalar, buffer(point)]);
        Ok(self.encode(curve, accepted_value(product)?, false))
    }

    fn point_encode(
        &self,
        curve: Curve,
        point: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, OracleError> {
        Ok(self.encode(curve, self.decode(curve, point)?, compressed))
    }

    fn point_decode(&self, curve: Curve, bytes: &[u8]) -> Result<Vec<u8>, OracleError> {
        self.point_encode(curve, bytes, false)
    }

    fn public_key(&self, scheme: SigScheme, secret: &[u8]) -> Result<Vec<u8>, OracleError> {
        let (library, function) = match scheme {
            SigScheme::Secp256k1EcdsaSha256 => ("ecdsa_secp256k1", "ecdsa_public_key"),
            SigScheme::Secp256k1Bip340 => ("bip340", "bip340_key"),
            SigScheme::Ed25519 => ("ed25519_sig", "ed25519_public_key"),
        };
        let key = accepted_value(self.call(library, function, vec![buffer(secret)]))?;
        Ok(match scheme {
            SigScheme::Secp256k1EcdsaSha256 => sized(&fields(key)),
            SigScheme::Secp256k1Bip340 | SigScheme::Ed25519 => content(&key),
        })
    }

    fn sign(
        &self,
        scheme: SigScheme,
        secret: &[u8],
        msg: &[u8],
        aux: Option<&[u8]>,
    ) -> Result<Vec<u8>, OracleError> {
        let (library, function) = match scheme {
            SigScheme::Secp256k1EcdsaSha256 => ("ecdsa_secp256k1", "ecdsa_sign"),
            SigScheme::Secp256k1Bip340 => ("bip340", "bip340_sign"),
            SigScheme::Ed25519 => ("ed25519_sig", "ed25519_sign"),
        };
        let args = [secret, msg].into_iter().chain(aux).map(buffer).collect();
        let signature = accepted(self.call(library, function, args))?;
        Ok(match scheme {
            SigScheme::Secp256k1EcdsaSha256 => sized(&signature),
            SigScheme::Secp256k1Bip340 | SigScheme::Ed25519 => content(&signature[0]),
        })
    }

    fn verify(&self, scheme: SigScheme, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (library, function) = match scheme {
            SigScheme::Secp256k1EcdsaSha256 => ("ecdsa_secp256k1", "ecdsa_verify"),
            SigScheme::Secp256k1Bip340 => ("bip340", "bip340_verify"),
            SigScheme::Ed25519 => ("ed25519_sig", "ed25519_verify"),
        };
        let args = [public, msg, sig].map(buffer).to_vec();
        self.call(library, function, args) == Value::Bool(true)
    }
}

fn ecdh(public: &str, private: &str) -> Option<Vec<u8>> {
    let scalar = upstream::parse_secp256k1_scalar_hex(private)
        .map_or_else(|| hex::decode(private).ok(), |scalar| Some(scalar.to_vec()))?;
    let args = vec![buffer(&hex::decode(public).ok()?), buffer(&scalar)];
    let shared = LIBRARY.call("ecdh_secp256k1", "ecdh_shared", args);
    accepted_value(shared).ok().map(|bytes| content(&bytes))
}

fn bytes(token: &str) -> Option<Vec<u8>> {
    if token == "-" {
        return Some(Vec::new());
    }
    hex::decode(token).ok()
}

fn or_error(result: Result<Vec<u8>, OracleError>) -> String {
    result.map_or_else(|_| "ERR".to_string(), hex::encode)
}

fn ristretto_expected(op: &str, args: &[&str]) -> Option<String> {
    let decode = |text: &str| {
        let point = vec![buffer(&hex::decode(text).ok()?)];
        accepted_value(LIBRARY.call("ristretto255", "rist_decode", point)).ok()
    };
    let scalar = |text: &str| hex::decode_32(text).ok().map(|bytes| from_le(&bytes));
    let point = match (op, args) {
        ("decode", [a]) => match decode(a) {
            Some(point) => point,
            None => return Some("ERR".to_string()),
        },
        ("add", [a, b]) => LIBRARY.call("ed25519", "eadd", vec![decode(a)?, decode(b)?]),
        ("mul", [k, a]) => LIBRARY.call("ed25519", "emul", vec![scalar(k)?, decode(a)?]),
        ("from_uniform", [u]) => {
            let uniform = vec![array(&hex::decode(u).ok()?)];
            LIBRARY.call("ristretto255", "rist_from_uniform", uniform)
        }
        ("sqrt_ratio", [u, v, was_square]) => {
            let args = vec![scalar(u)?, scalar(v)?];
            let mut root = fields(LIBRARY.call("ristretto255", "rist_sqrt_ratio", args));
            let value = root.pop()?;
            return (root == [Value::Bool(*was_square == "1")]).then(|| hex::encode(to_le(&value)));
        }
        _ => return None,
    };
    let encoded = LIBRARY.call("ristretto255", "rist_encode", vec![point]);
    Some(hex::encode(content(&encoded)))
}

/// The scheme of a protocol group, whose scalars are read by `read` and written by `write`.
struct Group {
    library: &'static str,
    read: fn(&[u8; 32]) -> Value,
    write: fn(&Value) -> [u8; 32],
}

impl Group {
    fn payload(&self, items: &str) -> Option<Vec<u8>> {
        let mut payload = Vec::new();
        for item in items.split(',').filter(|item| *item != "-") {
            let (kind, value) = item.split_once(':')?;
            let value = hex::decode(value).ok()?;
            let framed = match kind {
                "s" => {
                    let scalar = (self.read)(&value.try_into().ok()?);
                    LIBRARY.call(self.library, "mb_item_scalar", vec![scalar])
                }
                "p" => {
                    let point = LIBRARY.call(self.library, "mbg_decode", vec![buffer(&value)]);
                    let point = accepted_value(point).ok()?;
                    LIBRARY.call(self.library, "mbg_item_point", vec![point])
                }
                "b" => LIBRARY.call("mb_wire", "mb_item_bytes", vec![buffer(&value)]),
                _ => return None,
            };
            payload.extend(content(&framed));
        }
        Some(payload)
    }

    fn expected(&self, op: &str, args: &[&str]) -> Option<String> {
        let call = |function, args| LIBRARY.call(self.library, function, args);
        let scalar = |value: &Value| (self.write)(value).to_vec();
        Some(match (op, args) {
            ("hash", [tag, items]) => {
                let args = vec![buffer(&bytes(tag)?), buffer(&self.payload(items)?)];
                hex::encode(content(&call("mb_hash_bytes", args)))
            }
            ("hash_scalar", [tag, items]) => {
                let args = vec![buffer(&bytes(tag)?), buffer(&self.payload(items)?)];
                hex::encode(scalar(&call("mb_hash_scalar", args)))
            }
            ("generator", [index, curve, name]) => {
                let names = [curve, name].map(|name| hex::decode(name).map(|name| buffer(&name)));
                let [curve, name] = names;
                let index = number(index.parse().ok()?);
                let point = call("mbg_generator", vec![index, curve.ok()?, name.ok()?]);
                hex::encode(content(&call("mbg_point_bytes", vec![point])))
            }
            ("scalar_wide", [wide]) => {
                let mut wide = hex::decode(wide).ok()?;
                wide.resize(64, 0);
                hex::encode(scalar(&call("mb_scalar_from_wide", vec![array(&wide)])))
            }
            ("scalar_decode", [b]) => {
                let decoded = call("mb_scalar_decode", vec![buffer(&hex::decode(b).ok()?)]);
                or_error(accepted_value(decoded).map(|value| scalar(&value)))
            }
            ("point_decode", [b]) => {
                let decoded = accepted_value(call("mbg_decode", vec![buffer(&bytes(b)?)]));
                let encode = |point| LIBRARY.encode(Curve::Secp256k1, point, false);
                or_error(decoded.map(encode))
            }
            _ => return None,
        })
    }
}

const RISTRETTO255: Group = Group {
    library: "mb_ristretto255",
    read: from_le,
    write: to_le,
};

const SECP256K1: Group = Group {
    library: "mb_secp256k1",
    read: from_be,
    write: to_be,
};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

fn read(relative: &str) -> String {
    let path = vectors_dir().join(relative);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()))
}

fn agrees(report: &SuiteReport, vectors: usize) {
    assert_eq!(report.failures, Vec::<String>::new(), "{}", report.name);
    assert_eq!(
        (report.vectors, report.mismatches),
        (vectors, 0),
        "{}",
        report.name
    );
}

fn arith(curve: Curve, text: &str) -> SuiteReport {
    let mut report = SuiteReport::new(library(curve));
    generated::check_arith_file(&*LIBRARY, curve, text, &mut report);
    report
}

#[test]
fn the_interpreter_selects_the_isa_1_code() {
    let isa = call_function(&LIBRARY.0, "isa", Vec::new(), &ISA_1).expect("a value");
    assert_eq!(isa, number(1));
    let selects = |text: &str| text.contains(&format!("{TARGET_ISA}()"));
    for (name, _) in stdlib::FILES.iter().filter(|(_, text)| selects(text)) {
        let name = name.trim_end_matches(".mb");
        assert!(
            CURVE_LIBRARIES.contains(&name),
            "{name} is not in this test"
        );
    }
}

#[test]
fn library_self_tests_pass() {
    for name in CURVE_LIBRARIES {
        let tests = run_tests(&program(&format!("std/{name}.mb")), &ISA_1);
        assert!(!tests.is_empty(), "{name}");
        for test in tests {
            assert!(test.outcome.is_ok(), "{name}: {test:?}");
        }
    }
}

#[test]
fn arithmetic_agrees() {
    let suites = [
        (Curve::Secp256k1, "generated/secp256k1_arith.vec", 115),
        (Curve::Ed25519, "generated/ed25519_arith.vec", 109),
    ];
    for (curve, file, vectors) in suites {
        agrees(&arith(curve, &read(file)), vectors);
    }
}

#[test]
fn one_changed_vector_is_one_mismatch() {
    let suites = [
        (Curve::Secp256k1, "generated/secp256k1_arith.vec"),
        (Curve::Ed25519, "generated/ed25519_arith.vec"),
    ];
    for (curve, file) in suites {
        let text = read(file);
        for op in ["field mul", "scalar mul", "point_add", "point_mul"] {
            let line = (text.lines())
                .find(|line| line.starts_with(op) && !line.ends_with("ERR"))
                .unwrap_or_else(|| panic!("{file} has no {op}"));
            let last = if line.ends_with('0') { "1" } else { "0" };
            let changed = format!("{}{last}", &line[..line.len() - 1]);
            let report = arith(curve, &format!("{line}\n{changed}"));
            assert_eq!((report.vectors, report.mismatches), (2, 1), "{line}");
        }
    }
}

#[test]
fn hashes_agree() {
    let mut keccak = SuiteReport::new("keccak_f");
    generated::check_keccak_f_file(&*LIBRARY, &read("generated/keccak_f.vec"), &mut keccak);
    agrees(&keccak, 64);
    let mut hashes = SuiteReport::new("hashes");
    generated::check_hashes_file(&*LIBRARY, &read("generated/hashes.vec"), &mut hashes);
    agrees(&hashes, 208);
}

#[test]
fn ristretto255_agrees() {
    let mut report = SuiteReport::new("ristretto255");
    let text = read("generated/ristretto255.vec");
    check_lines("ristretto255.vec", &text, &mut report, ristretto_expected);
    agrees(&report, 800);
}

#[test]
fn rfc9496_agrees() {
    let root: serde_json::Value =
        serde_json::from_str(&read("upstream/rfc9496/ristretto255.json")).expect("JSON");
    let multiples = ristretto::strs(&root["multiples"]);
    let mut lines: Vec<String> = (multiples.iter().enumerate())
        .map(|(k, want)| format!("mul {k:02x}{} {} {want}", "00".repeat(31), multiples[1]))
        .collect();
    let sums = multiples.windows(2);
    lines.extend(sums.map(|pair| format!("add {} {} {}", pair[0], multiples[1], pair[1])));
    let invalid = ristretto::strs(&root["invalid"]);
    lines.extend(invalid.iter().map(|bad| format!("decode {bad} ERR")));
    let text = |value: &serde_json::Value| value.as_str().expect("a string").to_string();
    for vector in root["uniform"].as_array().expect("uniform") {
        let input = ristretto::strs(&vector["input"]).concat();
        lines.push(format!("from_uniform {input} {}", text(&vector["output"])));
    }
    for vector in root["sqrt_ratio_m1"].as_array().expect("sqrt_ratio_m1") {
        let [u, v, r] = ["u", "v", "r"].map(|key| text(&vector[key]));
        let was_square = vector["was_square"].as_bool().expect("a boolean");
        lines.push(format!("sqrt_ratio {u} {v} {} {r}", u8::from(was_square)));
    }
    let mut report = SuiteReport::new("rfc9496");
    check_lines(
        "rfc9496",
        &lines.join("\n"),
        &mut report,
        ristretto_expected,
    );
    agrees(&report, 77);
}

#[test]
fn ristretto255_protocol_values_agree() {
    let mut report = SuiteReport::new("mb_protocol");
    let text = read("generated/mb_protocol.vec");
    check_lines("mb_protocol.vec", &text, &mut report, |op, args| {
        RISTRETTO255.expected(op, args)
    });
    agrees(&report, 1000);
}

#[test]
fn secp256k1_protocol_values_agree() {
    let mut report = SuiteReport::new("mb_protocol_secp256k1");
    let text = read("generated/mb_protocol_secp256k1.vec");
    check_lines(
        "mb_protocol_secp256k1.vec",
        &text,
        &mut report,
        |op, args| SECP256K1.expected(op, args),
    );
    agrees(&report, 1200);
}

#[test]
fn generated_signatures_agree() {
    for (file, vectors) in [("secp256k1_sign.vec", 89), ("ed25519_sign.vec", 58)] {
        let mut report = SuiteReport::new("generated signatures");
        let text = read(&format!("generated/{file}"));
        generated::check_sign_file(&*LIBRARY, &text, &mut report);
        agrees(&report, vectors);
    }
}

#[test]
fn ecdsa_wycheproof_agrees() {
    let report = upstream::check_ecdsa_wycheproof(&*LIBRARY, &vectors_dir());
    agrees(&report, 476);
}

#[test]
fn ecdh_wycheproof_agrees() {
    agrees(&upstream::check_ecdh_wycheproof(ecdh, &vectors_dir()), 752);
}

#[test]
fn ed25519_wycheproof_agrees() {
    let report = upstream::check_ed25519_wycheproof(&*LIBRARY, &vectors_dir());
    agrees(&report, 210);
}

#[test]
fn bip340_agrees() {
    agrees(&upstream::check_bip340(&*LIBRARY, &vectors_dir()), 19);
}

#[test]
fn rfc8032_agrees() {
    agrees(&upstream::check_rfc8032(&*LIBRARY, &vectors_dir()), 5);
}
