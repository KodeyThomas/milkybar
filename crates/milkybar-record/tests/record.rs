use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use milkybar_cert::check_certificate;
use milkybar_cert::json::{parse_strict_canonical, to_canonical_bytes};
use milkybar_record::{RecordOptions, Sha256CtrDrbg, default_master_seed, parse_seed_arg, record};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn temp_file(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "milkybar-record-test-{}-{}-{}",
        std::process::id(),
        n,
        tag
    ))
}

fn options(out: PathBuf, master: [u8; 32]) -> RecordOptions {
    RecordOptions {
        root: repo_root(),
        source_rel: "examples/checks/paired_echo.mb".to_string(),
        goal_index: 0,
        budget: 20000,
        master,
        engine_binary: std::env::current_exe().unwrap(),
        source_commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
        out,
    }
}

#[test]
fn drbg_stream_matches_sha256_counter_definition() {
    let master = default_master_seed();
    let mut drbg = Sha256CtrDrbg::new(master);
    let mut first = [0u8; 32];
    drbg.fill_bytes(&mut first);
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(0u64.to_be_bytes());
    let expected: [u8; 32] = hasher.finalize().into();
    assert_eq!(first, expected);

    let mut next = [0u8; 8];
    drbg.fill_bytes(&mut next);
    let mut hasher = Sha256::new();
    hasher.update(master);
    hasher.update(1u64.to_be_bytes());
    let expected_next: [u8; 32] = hasher.finalize().into();
    assert_eq!(next, expected_next[..8]);

    let mut a = Sha256CtrDrbg::new(master);
    let mut b = Sha256CtrDrbg::new(master);
    for _ in 0..8 {
        assert_eq!(a.next_u64(), b.next_u64());
        assert_eq!(a.next_u32(), b.next_u32());
    }
    let mut other = master;
    other[31] ^= 0xff;
    assert_ne!(other, master);
    let mut c = Sha256CtrDrbg::new(other);
    assert_ne!(Sha256CtrDrbg::new(master).next_u64(), c.next_u64());
    assert_eq!(
        parse_seed_arg("0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            .unwrap(),
        master
    );
}

#[test]
fn recorder_is_deterministic_and_checker_accepts_output() {
    let master = default_master_seed();
    let out_a = temp_file("a.cert.json");
    let out_b = temp_file("b.cert.json");
    let first = record(&options(out_a.clone(), master)).expect("first record");
    let second = record(&options(out_b.clone(), master)).expect("second record");
    assert_eq!(first.certificate_bytes, second.certificate_bytes);
    assert_eq!(first.certificate_digest, second.certificate_digest);
    assert_eq!(first.slots, 2);
    assert_eq!(first.configs, 1);
    assert!(first.exhaustive);
    assert_eq!(first.certificate_bytes, fs::read(&out_a).unwrap());
    assert_eq!(first.certificate_bytes, fs::read(&out_b).unwrap());
    let expected_sha_path = PathBuf::from(format!("{}.sha256", out_a.display()));
    assert_eq!(first.digest_path, expected_sha_path);
    assert_eq!(
        fs::read_to_string(&first.digest_path).unwrap(),
        format!("{}\n", first.certificate_digest)
    );
    let out_b_sha = PathBuf::from(format!("{}.sha256", out_b.display()));
    assert!(out_b_sha.exists());

    let root = repo_root();
    let accepted = check_certificate(&out_a, &root, Some(&first.certificate_digest))
        .expect("recorded certificate accepted by offline checker");
    assert_eq!(accepted.digest, first.certificate_digest);
    assert_eq!(accepted.slots, 2);
    let _ = fs::remove_file(&out_a);
    let _ = fs::remove_file(&out_b);
    let _ = fs::remove_file(&first.digest_path);
    let _ = fs::remove_file(&out_b_sha);
}

#[test]
fn alternate_seed_changes_only_the_seed_binding() {
    let master = default_master_seed();
    let mut alt = master;
    alt[31] ^= 0xff;
    let out_a = temp_file("seed-a.cert.json");
    let out_alt = temp_file("seed-alt.cert.json");
    let a = record(&options(out_a.clone(), master)).expect("seed a");
    let b = record(&options(out_alt.clone(), alt)).expect("seed alt");
    assert_ne!(a.certificate_bytes, b.certificate_bytes);
    let va = parse_strict_canonical(&a.certificate_bytes).unwrap();
    let vb = parse_strict_canonical(&b.certificate_bytes).unwrap();
    let va_obj = match va {
        milkybar_cert::json::Value::Object(map) => map,
        _ => panic!("certificate is not an object"),
    };
    let mut vb_obj = match vb {
        milkybar_cert::json::Value::Object(map) => map,
        _ => panic!("certificate is not an object"),
    };
    let master_a = va_obj
        .get("seed")
        .unwrap()
        .as_object()
        .unwrap()
        .get("master")
        .unwrap()
        .clone();
    match vb_obj.get_mut("seed").unwrap() {
        milkybar_cert::json::Value::Object(map) => {
            map.insert("master".to_string(), master_a);
        }
        _ => panic!("seed is not an object"),
    }
    assert_eq!(
        to_canonical_bytes(&milkybar_cert::json::Value::Object(va_obj)),
        to_canonical_bytes(&milkybar_cert::json::Value::Object(vb_obj))
    );
    let accepted = check_certificate(&out_alt, &repo_root(), Some(&b.certificate_digest)).unwrap();
    assert_eq!(accepted.configs, a.configs as u128);
    let _ = fs::remove_file(&out_a);
    let _ = fs::remove_file(&out_alt);
    let _ = fs::remove_file(&a.digest_path);
    let _ = fs::remove_file(&b.digest_path);
}

#[test]
fn recorder_refuses_missing_goal_without_writing() {
    let master = default_master_seed();
    let out = temp_file("refused.cert.json");
    let mut opts = options(out.clone(), master);
    opts.goal_index = 1;
    let err = record(&opts).expect_err("goal 1 does not exist");
    assert!(!err.0.is_empty());
    assert!(!out.exists());
    assert!(!PathBuf::from(format!("{}.sha256", out.display())).exists());
}

#[test]
fn recorder_refuses_a_non_legacy_group_profile() {
    let root = temp_file("secp-root");
    fs::create_dir_all(&root).unwrap();
    let src = fs::read_to_string(repo_root().join("examples/checks/paired_echo.mb")).unwrap();
    let line = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    fs::write(
        root.join("p.mb"),
        src.replace("group G = Ristretto255;", line),
    )
    .unwrap();
    let out = temp_file("secp.cert.json");
    let mut opts = options(out.clone(), default_master_seed());
    opts.root = root.clone();
    opts.source_rel = "p.mb".to_string();
    let err = record(&opts).expect_err("secp256k1 is refused");
    fs::remove_dir_all(&root).unwrap();
    assert!(
        err.0.contains("is not yet supported in record"),
        "{}",
        err.0
    );
    assert!(
        err.0.contains(line),
        "the rendered span shows the declaration"
    );
    assert!(!out.exists());
}
