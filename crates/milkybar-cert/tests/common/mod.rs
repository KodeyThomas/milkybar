#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use milkybar_cert::error::{Error, ErrorCode};
use milkybar_cert::json::{Value, parse_strict_canonical, to_canonical_bytes};
use milkybar_cert::{check_certificate, check_certificate_value};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

/// Repository-relative directory holding the pinned inputs of the committed
/// golden certificate: the `Cargo.lock` snapshot from the certificate's
/// `engine.source_commit` plus copies of every other file the certificate
/// references. Golden tests check against this root, not the live repository,
/// so dependency changes in this workspace do not invalidate the golden record.
pub const GOLDEN_INPUTS: &str = "certs/paired_echo.inputs";

/// Files under [`GOLDEN_INPUTS`] that the certificate references, other than
/// the pinned `Cargo.lock`. These must stay byte-identical to the live
/// repository copies.
pub const GOLDEN_LIVE_INPUTS: [&str; 4] = [
    "examples/checks/paired_echo.mb",
    "models/legacy-v1.json",
    "models/legacy-v1/evidence.json",
    "models/legacy-v1/review.json",
];

pub fn input_root() -> PathBuf {
    repo_root().join(GOLDEN_INPUTS)
}

pub fn golden_cert_path() -> PathBuf {
    repo_root().join("certs/paired_echo.cert.json")
}

pub fn cert_value() -> Value {
    let bytes = fs::read(golden_cert_path()).expect("committed cert");
    parse_strict_canonical(&bytes).expect("canonical cert")
}

pub fn expect_code(cert: &Value, code: ErrorCode) {
    let err = check_certificate_value(cert, &input_root()).expect_err("expected rejection");
    assert_eq!(err.code, code, "unexpected error: {err}");
}

pub fn expect_file_code(bytes: &[u8], code: ErrorCode) -> Error {
    let path = unique_path("cert.json");
    fs::write(&path, bytes).expect("write cert");
    let result = check_certificate(&path, &input_root(), None);
    let _ = fs::remove_file(&path);
    let err = result.expect_err("expected rejection");
    assert_eq!(err.code, code, "unexpected error: {err}");
    err
}

pub fn unique_path(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "milkybar-cert-test-{}-{}-{}",
        std::process::id(),
        n,
        name
    ))
}

pub fn get<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    let mut cur = value;
    for key in path {
        cur = match cur {
            Value::Object(map) => map.get(*key).unwrap_or_else(|| panic!("missing key {key}")),
            Value::Array(items) => {
                let idx: usize = key.parse().unwrap_or_else(|_| panic!("bad index {key}"));
                &items[idx]
            }
            other => panic!("cannot descend into {other:?}"),
        };
    }
    cur
}

pub fn set(value: &mut Value, path: &[&str], new: Value) {
    let (last, prefix) = path.split_last().expect("non-empty path");
    let mut cur = value;
    for key in prefix {
        cur = match cur {
            Value::Object(map) => map.get_mut(*key).expect("key"),
            Value::Array(items) => {
                let idx: usize = key.parse().expect("index");
                &mut items[idx]
            }
            _ => panic!("cannot descend"),
        };
    }
    match cur {
        Value::Object(map) => {
            map.insert((*last).to_string(), new);
        }
        Value::Array(items) => {
            let idx: usize = last.parse().expect("index");
            items[idx] = new;
        }
        _ => panic!("cannot set"),
    }
}

pub fn set_str(value: &mut Value, path: &[&str], text: &str) {
    set(value, path, Value::string(text));
}

pub fn set_bool(value: &mut Value, path: &[&str], flag: bool) {
    set(value, path, Value::bool(flag));
}

pub struct TempRoot {
    pub path: PathBuf,
}

impl TempRoot {
    pub fn new(tag: &str) -> Self {
        let path = unique_path(&format!("root-{tag}"));
        fs::create_dir_all(path.join("examples/checks")).unwrap();
        fs::create_dir_all(path.join("models/legacy-v1")).unwrap();
        let inputs = input_root();
        for rel in std::iter::once("Cargo.lock").chain(GOLDEN_LIVE_INPUTS) {
            fs::copy(inputs.join(rel), path.join(rel)).unwrap();
        }
        Self { path }
    }

    pub fn write(&self, rel: &str, bytes: &[u8]) {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, bytes).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn write_cert(root: &Path, cert: &Value) -> PathBuf {
    let path = root.join("cert.json");
    fs::write(&path, to_canonical_bytes(cert)).unwrap();
    path
}
