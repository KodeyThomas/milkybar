use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use milkybar_cert::check_certificate;
use milkybar_cert::json::{Value, parse_strict_canonical, to_canonical_bytes};
use milkybar_record::{RecordOptions, Sha256CtrDrbg, default_master_seed, parse_seed_arg, record};
use rand_core::RngCore;
use sha2::{Digest, Sha256};

static COUNTER: AtomicU64 = AtomicU64::new(0);

const PAIRED_ECHO: &str = "examples/checks/paired_echo.mb";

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
        source_rel: PAIRED_ECHO.to_string(),
        unified: false,
        goal_index: 0,
        budget: 20000,
        master,
        engine_binary: std::env::current_exe().unwrap(),
        source_commit: "0123456789abcdef0123456789abcdef01234567".to_string(),
        out,
    }
}

fn paired_echo() -> String {
    fs::read_to_string(repo_root().join(PAIRED_ECHO)).unwrap()
}

/// The message with which `opts` is refused, after a check that nothing was written.
fn refusal(opts: &RecordOptions) -> String {
    let refused = record(opts).expect_err("a refused record");
    assert!(!opts.out.exists());
    assert!(!PathBuf::from(format!("{}.sha256", opts.out.display())).exists());
    refused.0
}

fn refusal_of(source: &str, unified: bool) -> String {
    let root = temp_file("refused-root");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("p.mb"), source).unwrap();
    let refused = refusal(&RecordOptions {
        root: root.clone(),
        source_rel: "p.mb".to_string(),
        unified,
        ..options(temp_file("refused.cert.json"), default_master_seed())
    });
    fs::remove_dir_all(&root).unwrap();
    refused
}

/// An input root with `source` as `p.mb` and every other file that a certificate binds.
fn input_root(source: &str) -> PathBuf {
    let inputs = repo_root().join("certs/paired_echo.inputs");
    let root = temp_file("input-root");
    fs::create_dir_all(root.join("models/legacy-v1")).unwrap();
    for file in [
        "Cargo.lock",
        "models/legacy-v1.json",
        "models/legacy-v1/evidence.json",
        "models/legacy-v1/review.json",
    ] {
        fs::copy(inputs.join(file), root.join(file)).unwrap();
    }
    fs::write(root.join("p.mb"), source).unwrap();
    root
}

fn with_threat(sessions: &str, settings: &str) -> String {
    paired_echo()
        .replace(
            "nonce n = random(Scalar);",
            "nonce n = random(Scalar); secret m = random(Scalar);",
        )
        .replace(
            "sessions Initiator = 1, Responder = 1; network passive;",
            &format!("sessions {sessions}; network passive; {settings}"),
        )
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
fn both_frontends_reproduce_the_committed_certificate() {
    let committed = fs::read(repo_root().join("certs/paired_echo.cert.json")).unwrap();
    let blank_engine_binary = |certificate: &mut Value| {
        let Value::Object(fields) = certificate else {
            panic!("certificate is not an object")
        };
        let Some(Value::Object(engine)) = fields.get_mut("engine") else {
            panic!("engine is not an object")
        };
        *engine.get_mut("binary_sha256").unwrap() = Value::string("");
    };
    let mut expected = parse_strict_canonical(&committed).unwrap();
    blank_engine_binary(&mut expected);

    let mut recorded = Vec::new();
    for unified in [false, true] {
        let out = temp_file("committed.cert.json");
        let root = repo_root().join("certs/paired_echo.inputs");
        let output = record(&RecordOptions {
            root: root.clone(),
            source_commit: "af04ac8723f4a7e9b9563085072180e72c3b3c74".to_string(),
            unified,
            ..options(out.clone(), default_master_seed())
        })
        .unwrap_or_else(|e| panic!("unified: {unified}: {e}"));
        check_certificate(&out, &root, Some(&output.certificate_digest))
            .expect("recorded certificate accepted by offline checker");
        let mut found = parse_strict_canonical(&output.certificate_bytes).unwrap();
        blank_engine_binary(&mut found);
        assert_eq!(
            to_canonical_bytes(&found),
            to_canonical_bytes(&expected),
            "unified: {unified}"
        );
        fs::remove_file(&out).unwrap();
        fs::remove_file(&output.digest_path).unwrap();
        recorded.push(output.certificate_bytes);
    }
    assert_eq!(recorded[0], recorded[1]);
}

#[test]
fn a_module_function_is_recorded_through_the_unified_frontend_only() {
    let source = paired_echo()
        .replace(
            "protocol PairedEcho",
            "fn same(p: Point) -> Point { return p; }\n\nprotocol PairedEcho",
        )
        .replace("let echoed = N;", "let echoed = same(N);");
    let root = input_root(&source);
    let mut opts = RecordOptions {
        root: root.clone(),
        source_rel: "p.mb".to_string(),
        ..options(temp_file("helper.cert.json"), default_master_seed())
    };
    assert!(refusal(&opts).starts_with("source parse failed"));
    opts.unified = true;
    let output = record(&opts).expect("the helper is inlined");
    assert_eq!(output.goal_text, "goal secrecy Initiator.n;");
    assert_eq!((output.slots, output.configs, output.sessions), (2, 1, 1));
    check_certificate(&opts.out, &root, Some(&output.certificate_digest))
        .expect("recorded certificate accepted by offline checker");
    fs::remove_dir_all(&root).unwrap();
    fs::remove_file(&opts.out).unwrap();
    fs::remove_file(&output.digest_path).unwrap();
}

#[test]
fn recorder_refuses_missing_goal_without_writing() {
    for unified in [false, true] {
        let mut opts = options(temp_file("refused.cert.json"), default_master_seed());
        opts.goal_index = 1;
        opts.unified = unified;
        assert_eq!(refusal(&opts), "goal index 1 is out of range");
    }
}

#[test]
fn recorder_refuses_a_non_legacy_group_profile() {
    let line = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    let source = paired_echo().replace("group G = Ristretto255;", line);
    for unified in [false, true] {
        let refused = refusal_of(&source, unified);
        assert!(
            refused.contains("is not yet supported in record"),
            "{refused}"
        );
        assert!(
            refused.contains(line),
            "the rendered span shows the declaration"
        );
    }
}

#[test]
fn recorder_refuses_a_protocol_without_a_group() {
    let source = r#"protocol Q {
        hash H = sha256;
        role A { secret x = random(Bytes<32>); let h = hash("t", x); }
        role B {}
        goal secrecy A.x;
    }"#;
    for unified in [false, true] {
        assert_eq!(
            refusal_of(source, unified),
            "a protocol without a group cannot be recorded"
        );
    }
}

#[test]
fn recorder_refuses_a_source_with_a_secrecy_error() {
    let send = "Initiator -> Responder: N;";
    let source = paired_echo().replace(send, &format!("{send} Initiator -> Responder: n;"));
    assert!(refusal_of(&source, false).starts_with("static analysis is not clean"));
    assert!(refusal_of(&source, true).starts_with("source check failed"));
}

#[test]
fn recorder_refuses_a_source_with_a_warning() {
    let source = paired_echo().replace(
        "Initiator -> Responder: N;",
        "reveal Initiator -> Responder: N;",
    );
    for unified in [false, true] {
        let refused = refusal_of(&source, unified);
        assert!(
            refused.starts_with("static analysis is not clean"),
            "{refused}"
        );
    }
}

#[test]
fn a_unified_source_with_an_unbound_or_unanalysed_part_is_refused() {
    let import = format!("import \"std/mb_wire.mb\" as wire;\n{}", paired_echo());
    assert_eq!(
        refusal_of(&import, true),
        "the source imports a module, which a certificate does not bind"
    );
    let negated = paired_echo().replace(
        "let echoed = N;",
        "let echoed = N; let other = !(echoed == N);",
    );
    assert_eq!(
        refusal_of(&negated, true),
        "no analysis exists for `!` in this protocol"
    );
    for source in [
        fs::read_to_string(repo_root().join("examples/unified/jobs.mb")).unwrap(),
        "fn one() -> u8 { return 1u8; }".to_string(),
    ] {
        assert_eq!(
            refusal_of(&source, true),
            "the source has no protocol, or one with handlers"
        );
    }
}

#[test]
fn a_representable_threat_is_recorded_as_declared() {
    for (count, settings, corrupt, leaks) in [
        ("1", "", vec![], vec![]),
        ("2", "", vec![], vec![]),
        ("1", "corrupt Responder;", vec!["Responder"], vec![]),
        ("1", "leak Initiator.m;", vec![], vec!["Initiator.m"]),
        (
            "2",
            "corrupt Responder; leak Initiator.m;",
            vec!["Responder"],
            vec!["Initiator.m"],
        ),
    ] {
        let sessions = format!("Initiator = {count}, Responder = {count}");
        let root = input_root(&with_threat(&sessions, settings));
        let names = |names: &[&str]| Value::array(names.iter().map(|name| Value::string(*name)));
        let expected = Value::object([
            ("corrupt", names(&corrupt)),
            ("leaks", names(&leaks)),
            ("network", Value::string("passive")),
            ("sessions", Value::string(count)),
        ]);
        let [legacy, unified] = [false, true].map(|unified| {
            let opts = RecordOptions {
                root: root.clone(),
                source_rel: "p.mb".to_string(),
                unified,
                ..options(temp_file("threat.cert.json"), default_master_seed())
            };
            let output = record(&opts).unwrap_or_else(|e| panic!("{settings} {unified}: {e}"));
            check_certificate(&opts.out, &root, Some(&output.certificate_digest))
                .expect("recorded certificate accepted by offline checker");
            fs::remove_file(&opts.out).unwrap();
            fs::remove_file(&output.digest_path).unwrap();
            output.certificate_bytes
        });
        assert_eq!(legacy, unified, "{settings}");
        let mut found = &parse_strict_canonical(&legacy).unwrap();
        for field in ["check", "scope", "threat"] {
            found = &found.as_object().unwrap()[field];
        }
        assert_eq!(
            to_canonical_bytes(found),
            to_canonical_bytes(&expected),
            "{settings}"
        );
        fs::remove_dir_all(&root).unwrap();
    }
}

#[test]
fn an_unrepresentable_threat_is_refused_and_replaces_no_certificate() {
    let one = "Initiator = 1, Responder = 1";
    let two = "Initiator = 2, Responder = 2";
    let unrecorded =
        |setting: &str| format!("a v1 certificate cannot record the threat setting `{setting}`");
    for (sessions, settings, reason) in [
        (
            one,
            "corrupt Responder after step echo;",
            unrecorded("corrupt .. after step"),
        ),
        (
            one,
            "corrupt Responder; corrupt Initiator after step echo;",
            unrecorded("corrupt .. after step"),
        ),
        (
            one,
            "leak Initiator.m after step echo;",
            unrecorded("leak .. after step"),
        ),
        (one, "interleave;", unrecorded("interleave")),
        (two, "interleave;", unrecorded("interleave")),
        (one, "rom programmable;", unrecorded("rom programmable")),
        (
            "Initiator = 1, Responder = 2",
            "",
            "static analysis is not clean (1 diagnostic(s)); refusing to record".to_string(),
        ),
    ] {
        let root = input_root(&with_threat(sessions, settings));
        for unified in [false, true] {
            let opts = RecordOptions {
                root: root.clone(),
                source_rel: "p.mb".to_string(),
                unified,
                ..options(temp_file("threat.cert.json"), default_master_seed())
            };
            assert_eq!(refusal(&opts), reason, "{settings} {unified}");

            let digest = PathBuf::from(format!("{}.sha256", opts.out.display()));
            for file in [&opts.out, &digest] {
                fs::write(file, "an earlier record").unwrap();
            }
            let mut command = Command::new(env!("CARGO_BIN_EXE_milkybar-record"));
            command.args(["--source", "p.mb", "--commit", &opts.source_commit]);
            command.arg("--root").arg(&root);
            command.arg("--out").arg(&opts.out);
            command.arg("--engine-binary").arg(&opts.engine_binary);
            if unified {
                command.arg("--unified");
            }
            let run = command.output().unwrap();
            assert_eq!(run.status.code(), Some(1), "{settings} {unified}");
            assert_eq!(String::from_utf8(run.stdout).unwrap(), "");
            assert_eq!(
                String::from_utf8(run.stderr).unwrap(),
                format!("refused: {reason}\n")
            );
            for file in [&opts.out, &digest] {
                assert_eq!(fs::read_to_string(file).unwrap(), "an earlier record");
                fs::remove_file(file).unwrap();
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }
}
