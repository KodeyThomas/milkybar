mod common;

use std::fs;

use common::{
    TempRoot, cert_value, expect_code, expect_file_code, get, repo_root, set, set_bool, set_str,
};
use milkybar_cert::digest::{hex_of_digest, sha256_bytes, sha256_hex, source_bundle_digest};
use milkybar_cert::error::ErrorCode;
use milkybar_cert::json::{Value, parse_strict_canonical, to_canonical_bytes};
use milkybar_cert::{check_certificate, check_certificate_value};

const OTHER_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
const OTHER_COMMIT: &str = "1111111111111111111111111111111111111111";

fn mutated(f: impl FnOnce(&mut Value)) -> Value {
    let mut cert = cert_value();
    f(&mut cert);
    cert
}

#[test]
fn attack_certificate_version_is_rejected() {
    let cert = mutated(|c| set_str(c, &["certificate_version"], "mb-attack-cert-v1"));
    expect_code(&cert, ErrorCode::CertVersion);
}

#[test]
fn unknown_fields_and_attack_fields_are_rejected() {
    let cert = mutated(|c| {
        if let Value::Object(map) = c {
            map.insert("claim".to_string(), Value::string("ATTACK"));
        }
    });
    expect_code(&cert, ErrorCode::FieldUnknown);
    let cert = mutated(|c| set(c, &["check", "trace"], Value::array([])));
    expect_code(&cert, ErrorCode::FieldUnknown);
    let cert = mutated(|c| {
        if let Value::Object(map) = c {
            map.remove("seed");
        }
    });
    expect_code(&cert, ErrorCode::FieldType);
}

#[test]
fn field_type_and_value_constraints() {
    let cert = mutated(|c| set(c, &["check", "kind"], Value::bool(true)));
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| set(c, &["check", "goal", "kind"], Value::string("agreement")));
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| {
        set(
            c,
            &["check", "scope", "threat", "sessions"],
            Value::string("9"),
        )
    });
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| {
        set(
            c,
            &["check", "scope", "threat", "network"],
            Value::string("mixed"),
        )
    });
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| {
        set(
            c,
            &["check", "scope", "threat", "corrupt"],
            Value::array([Value::string("B"), Value::string("A")]),
        )
    });
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| {
        set(
            c,
            &["check", "scope", "threat", "leaks"],
            Value::array([Value::string("NoDot")]),
        )
    });
    expect_code(&cert, ErrorCode::FieldType);
    let cert = mutated(|c| set(c, &["inputs", "model_declarations"], Value::array([])));
    expect_code(&cert, ErrorCode::FieldType);
}

#[test]
fn integer_and_hex_formats() {
    let cert = mutated(|c| set_str(c, &["check", "goal", "declaration", "span_start"], "0621"));
    expect_code(&cert, ErrorCode::IntFormat);
    let cert = mutated(|c| set_str(c, &["check", "scope", "search", "configs"], "-1"));
    expect_code(&cert, ErrorCode::IntFormat);
    let cert = mutated(|c| set_str(c, &["check", "goal", "declaration", "sha256"], "0xABC"));
    expect_code(&cert, ErrorCode::HexFormat);
    let cert = mutated(|c| {
        set_str(
            c,
            &["engine", "binary_sha256"],
            OTHER_HASH.trim_start_matches("0x"),
        )
    });
    expect_code(&cert, ErrorCode::HexFormat);
}

#[test]
fn unknown_versions_are_rejected() {
    let cert = mutated(|c| {
        set_str(
            c,
            &["check", "goal", "declaration", "syntax"],
            "milkybar-goal-v2",
        )
    });
    expect_code(&cert, ErrorCode::Version);
    let cert = mutated(|c| set_str(c, &["check", "scope", "fragment"], "other-fragment-v1"));
    expect_code(&cert, ErrorCode::Version);
    let cert = mutated(|c| {
        set_str(
            c,
            &["check", "scope", "search", "policy"],
            "mb-search-menu-v2",
        )
    });
    expect_code(&cert, ErrorCode::Version);
    let cert = mutated(|c| set_str(c, &["model", "declaration", "format"], "mb-model-decl-v2"));
    expect_code(&cert, ErrorCode::Version);
    let cert = mutated(|c| {
        set_str(
            c,
            &["inputs", "evidence_manifest", "format"],
            "mb-evidence-manifest-v2",
        )
    });
    expect_code(&cert, ErrorCode::Version);
}

#[test]
fn goal_span_text_and_shape_checks() {
    let cert = mutated(|c| set_str(c, &["check", "goal", "declaration", "span_start"], "622"));
    expect_code(&cert, ErrorCode::GoalText);
    let cert = mutated(|c| set_str(c, &["check", "goal", "declaration", "span_start"], "646"));
    expect_code(&cert, ErrorCode::Span);
    let cert = mutated(|c| set_str(c, &["check", "goal", "declaration", "span_end"], "999"));
    expect_code(&cert, ErrorCode::Span);
    let cert = mutated(|c| {
        set_str(
            c,
            &["check", "goal", "declaration", "text_sha256"],
            OTHER_HASH,
        )
    });
    expect_code(&cert, ErrorCode::GoalText);
    let cert = mutated(|c| set_str(c, &["check", "goal", "goal_index"], "1"));
    expect_code(&cert, ErrorCode::SelfRef);
}

fn rebuild_source_binding(
    root: &TempRoot,
    cert: &mut Value,
    new_source: &[u8],
    new_start: usize,
    new_end: usize,
    new_text: &str,
) {
    let rel = "examples/checks/paired_echo.mb";
    root.write(rel, new_source);
    let digest = sha256_bytes(new_source);
    let sha = hex_of_digest(&digest);
    let bundle = hex_of_digest(&source_bundle_digest(&[(rel.to_string(), digest)]));
    let text_sha = sha256_hex(new_text.as_bytes());
    set_str(cert, &["check", "goal", "declaration", "sha256"], &sha);
    set_str(
        cert,
        &["check", "goal", "declaration", "span_start"],
        &new_start.to_string(),
    );
    set_str(
        cert,
        &["check", "goal", "declaration", "span_end"],
        &new_end.to_string(),
    );
    set_str(cert, &["check", "goal", "declaration", "text"], new_text);
    set_str(
        cert,
        &["check", "goal", "declaration", "text_sha256"],
        &text_sha,
    );
    set_str(cert, &["inputs", "protocol_sources", "0", "sha256"], &sha);
    set_str(cert, &["inputs", "source_bundle_sha256"], &bundle);
}

#[test]
fn goal_shape_rejects_comments_inside_slice() {
    let root = TempRoot::new("shape");
    let original = fs::read(repo_root().join("examples/checks/paired_echo.mb")).unwrap();
    let text = "goal secrecy Initiator.n; //;";
    let source = String::from_utf8(original).unwrap();
    let source = source.replace("goal secrecy Initiator.n;", text);
    let start = source.find(text).unwrap();
    let end = start + text.len();
    let bytes = source.into_bytes();
    let mut cert = cert_value();
    rebuild_source_binding(&root, &mut cert, &bytes, start, end, text);
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::GoalShape, "{err}");
}

#[test]
fn span_splitting_utf8_is_rejected() {
    let root = TempRoot::new("utf8span");
    let original = fs::read(repo_root().join("examples/checks/paired_echo.mb")).unwrap();
    let mut bytes = "é".as_bytes().to_vec();
    bytes.extend_from_slice(&original);
    let text = "goal secrecy Initiator.n;";
    let start = 1usize;
    let end = start + 2 + text.len();
    let mut cert = cert_value();
    rebuild_source_binding(&root, &mut cert, &bytes, start, end, text);
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::Span, "{err}");
}

#[test]
fn goal_grammar_rejects_verdict_words_and_control_escapes() {
    let original = fs::read(repo_root().join("examples/checks/paired_echo.mb")).unwrap();
    for (tag, text) in [
        ("no-dot-attack", "goal secrecy ATTACK;"),
        ("no-dot-holds", "goal secrecy HOLDS;"),
        ("reserved-attack", "goal secrecy ATTACK.x;"),
        ("reserved-holds", "goal secrecy x.HOLDS;"),
        ("ansi-control", "goal secrecy \u{1b}[2JFAKE HOLDS;"),
        ("forward-keyword", "goal secrecy Initiator.n forward;"),
        ("unicode-ident", "goal secrecy Initiator.\u{00e9};"),
    ] {
        let root = TempRoot::new(tag);
        let source = String::from_utf8(original.clone()).unwrap();
        let source = source.replace("goal secrecy Initiator.n;", text);
        let start = source.find(text).unwrap();
        let end = start + text.len();
        let bytes = source.into_bytes();
        let mut cert = cert_value();
        rebuild_source_binding(&root, &mut cert, &bytes, start, end, text);
        let err = check_certificate_value(&cert, &root.path).unwrap_err();
        assert_eq!(err.code, ErrorCode::GoalShape, "{tag}: {err}");
        assert!(!err.message.contains("HOLDS"));
        assert!(!err.message.contains("ATTACK"));
    }
}

#[test]
fn printed_paths_reject_control_and_verdict_tokens() {
    let cert = mutated(|c| {
        set_str(c, &["check", "goal", "declaration", "path"], "HOLDS.mb");
        set_str(c, &["inputs", "protocol_sources", "0", "path"], "HOLDS.mb");
    });
    expect_code(&cert, ErrorCode::Path);
    for bad in [
        "bad\u{1b}.mb",
        "examples/checks/bad\u{009b}.mb",
        "examples/checks/bad\u{0080}.mb",
        "bad\u{007f}.mb",
    ] {
        let cert = mutated(|c| {
            set_str(c, &["check", "goal", "declaration", "path"], bad);
            set_str(c, &["inputs", "protocol_sources", "0", "path"], bad);
        });
        expect_code(&cert, ErrorCode::Path);
    }
}

#[test]
fn model_identity_and_parameter_tampering() {
    let cert = mutated(|c| set_str(c, &["model", "id"], "user-model"));
    expect_code(&cert, ErrorCode::ModelId);
    let cert = mutated(|c| set_str(c, &["model", "assurance"], "user-declared"));
    expect_code(&cert, ErrorCode::ModelAssurance);
    let cert = mutated(|c| {
        set_str(
            c,
            &["model", "parameters", "group", "order"],
            "7237005577332262213973186563042994240857116359379907606001950938285454250990",
        );
    });
    expect_code(&cert, ErrorCode::ModelHash);
    let cert = mutated(|c| {
        set_str(c, &["model", "declaration", "sha256"], OTHER_HASH);
        set_str(
            c,
            &["inputs", "model_declarations", "0", "sha256"],
            OTHER_HASH,
        );
    });
    expect_code(&cert, ErrorCode::ModelHash);
    let cert = mutated(|c| set_str(c, &["model", "declaration", "path"], "models/other.json"));
    expect_code(&cert, ErrorCode::SelfRef);
}

#[test]
fn search_scope_arithmetic() {
    let cert = mutated(|c| set_str(c, &["check", "scope", "search", "slots"], "3"));
    expect_code(&cert, ErrorCode::SearchArity);
    let cert = mutated(|c| {
        set(
            c,
            &["check", "scope", "search", "option_radices"],
            Value::array([Value::string("2"), Value::string("1")]),
        )
    });
    expect_code(&cert, ErrorCode::SearchRadix);
    let cert = mutated(|c| set_str(c, &["check", "scope", "threat", "network"], "active"));
    expect_code(&cert, ErrorCode::SearchRadix);
    let cert = mutated(|c| set_str(c, &["check", "scope", "search", "configs"], "2"));
    expect_code(&cert, ErrorCode::SearchProduct);
    let cert = mutated(|c| set_str(c, &["check", "scope", "search", "budget"], "0"));
    expect_code(&cert, ErrorCode::SearchProduct);
    let cert = mutated(|c| set_str(c, &["check", "scope", "limits", "attack_work_total"], "999"));
    expect_code(&cert, ErrorCode::SearchProduct);
    let cert = mutated(|c| set_str(c, &["check", "scope", "limits", "secrecy_extra_cap"], "513"));
    expect_code(&cert, ErrorCode::SearchProduct);
}

#[test]
fn result_scope_rejections() {
    let cert = mutated(|c| set_bool(c, &["check", "scope", "search", "exhaustive"], false));
    expect_code(&cert, ErrorCode::ResultScope);
    let cert = mutated(|c| set_bool(c, &["result", "work_exhausted"], true));
    expect_code(&cert, ErrorCode::ResultScope);
    let cert = mutated(|c| set_str(c, &["result", "reason"], "sampled_menu"));
    expect_code(&cert, ErrorCode::ResultScope);
    for key in [
        "attack_absent",
        "notes_empty",
        "static_analysis_clean",
        "target_holds",
    ] {
        let cert = mutated(|c| set_bool(c, &["result", "producer_preconditions", key], false));
        expect_code(&cert, ErrorCode::ResultScope);
    }
    let cert = mutated(|c| set_str(c, &["result", "outcome"], "unknown"));
    expect_code(&cert, ErrorCode::FieldType);
}

#[test]
fn engine_and_toolchain_rejections() {
    let cert = mutated(|c| set_str(c, &["engine", "version"], "0.2.0"));
    expect_code(&cert, ErrorCode::Engine);
    let cert = mutated(|c| set_str(c, &["engine", "evaluator"], "compiled-vm"));
    expect_code(&cert, ErrorCode::Engine);
    let cert = mutated(|c| set_str(c, &["engine", "name"], "other-engine"));
    expect_code(&cert, ErrorCode::Engine);
    let cert = mutated(|c| set_str(c, &["engine", "source_commit"], "not-a-sha"));
    expect_code(&cert, ErrorCode::Engine);
    let cert = mutated(|c| set_str(c, &["engine", "source_commit"], OTHER_COMMIT));
    expect_code(&cert, ErrorCode::Engine);
    let cert = mutated(|c| {
        set_str(
            c,
            &["inputs", "toolchain", "cargo_lock", "sha256"],
            OTHER_HASH,
        );
    });
    expect_code(&cert, ErrorCode::SourceHash);
    let cert = mutated(|c| {
        set_str(
            c,
            &["inputs", "toolchain", "cargo_lock", "path"],
            "Cargo.lock",
        )
    });
    expect_code(&cert, ErrorCode::Path);
}

#[test]
fn seed_rejections() {
    let cert = mutated(|c| set_str(c, &["seed", "algorithm"], "sha256-ctr-drbg-v2"));
    expect_code(&cert, ErrorCode::Seed);
    let cert = mutated(|c| set_str(c, &["seed", "master"], "0x00"));
    expect_code(&cert, ErrorCode::Seed);
    let cert = mutated(|c| set_str(c, &["seed", "origin"], "unknown"));
    expect_code(&cert, ErrorCode::Seed);
}

#[test]
fn limitations_flags_are_exact() {
    for (key, value) in [
        ("compiled_code", true),
        ("model_relative", false),
        ("proof", true),
        ("real_world", true),
    ] {
        let cert = mutated(|c| set_bool(c, &["limitations", key], value));
        expect_code(&cert, ErrorCode::Limitations);
    }
}

#[test]
fn source_and_goal_binding_tampering() {
    let cert = mutated(|c| set_str(c, &["inputs", "source_bundle_sha256"], OTHER_HASH));
    expect_code(&cert, ErrorCode::SourceHash);
    let cert = mutated(|c| set_str(c, &["inputs", "protocol_sources", "0", "path"], "../x.mb"));
    expect_code(&cert, ErrorCode::Path);
    let cert = mutated(|c| set_str(c, &["inputs", "evidence_manifest", "path"], "../x.json"));
    expect_code(&cert, ErrorCode::Path);
    let cert = mutated(|c| {
        let sources = get(c, &["inputs", "protocol_sources"])
            .as_array()
            .unwrap()
            .to_vec();
        set(
            c,
            &["inputs", "protocol_sources"],
            Value::array([sources[0].clone(), sources[0].clone()]),
        );
    });
    expect_code(&cert, ErrorCode::Path);
    let cert = mutated(|c| {
        set_str(c, &["model", "declaration", "path"], "../m.json");
        set_str(
            c,
            &["inputs", "model_declarations", "0", "path"],
            "../m.json",
        );
    });
    expect_code(&cert, ErrorCode::Path);
}

#[test]
fn evidence_self_and_hash_rejections() {
    let cert = mutated(|c| set_str(c, &["evidence", "manifest_sha256"], OTHER_HASH));
    expect_code(&cert, ErrorCode::EvidenceHash);
    let cert = mutated(|c| set_str(c, &["evidence", "totals", "total"], "1"));
    expect_code(&cert, ErrorCode::EvidenceHash);
    let cert = mutated(|c| set_str(c, &["evidence", "assurance"], "self-attested"));
    expect_code(&cert, ErrorCode::FieldType);
}

fn root_with_modified_record(tag: &str, mutate: impl FnOnce(&mut Value)) -> (TempRoot, Value) {
    let root = TempRoot::new(tag);
    let repo = repo_root();
    let mut record =
        parse_strict_canonical(&fs::read(repo.join("models/legacy-v1/review.json")).unwrap())
            .unwrap();
    mutate(&mut record);
    let record_bytes = to_canonical_bytes(&record);
    root.write("models/legacy-v1/review.json", &record_bytes);
    let record_hash = sha256_hex(&record_bytes);
    let mut manifest =
        parse_strict_canonical(&fs::read(repo.join("models/legacy-v1/evidence.json")).unwrap())
            .unwrap();
    set_str(&mut manifest, &["entries", "0", "sha256"], &record_hash);
    let manifest_bytes = to_canonical_bytes(&manifest);
    root.write("models/legacy-v1/evidence.json", &manifest_bytes);
    let manifest_hash = sha256_hex(&manifest_bytes);
    let mut cert = cert_value();
    set_str(
        &mut cert,
        &["inputs", "evidence_manifest", "sha256"],
        &manifest_hash,
    );
    set_str(&mut cert, &["evidence", "manifest_sha256"], &manifest_hash);
    (root, cert)
}

#[test]
fn evidence_result_rejections() {
    let (root, cert) = root_with_modified_record("evfail", |r| {
        set_str(r, &["result"], "fail");
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceResult, "{err}");

    let (root, cert) = root_with_modified_record("evcount", |r| {
        set_str(r, &["counts", "failed"], "1");
        set_str(r, &["counts", "total"], "1");
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceResult, "{err}");

    let (root, cert) = root_with_modified_record("evsum", |r| {
        set_str(r, &["counts", "total"], "1");
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceResult, "{err}");

    let (root, cert) = root_with_modified_record("evsubj", |r| {
        set_str(r, &["subject"], "other-model");
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::SelfRef, "{err}");

    let (root, cert) = root_with_modified_record("evrefs", |r| {
        set(r, &["references"], Value::array([]));
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceResult, "{err}");

    let (root, cert) = root_with_modified_record("evreforder", |r| {
        set(
            r,
            &["references"],
            Value::array([Value::string("SPEC.md:14"), Value::string("SPEC.md:12")]),
        );
    });
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::FieldType, "{err}");
}

#[test]
fn manifest_without_model_review_is_rejected() {
    let root = TempRoot::new("noreview");
    let repo = repo_root();
    let mut manifest =
        parse_strict_canonical(&fs::read(repo.join("models/legacy-v1/evidence.json")).unwrap())
            .unwrap();
    set_str(&mut manifest, &["entries", "0", "kind"], "sample-check");
    let manifest_bytes = to_canonical_bytes(&manifest);
    root.write("models/legacy-v1/evidence.json", &manifest_bytes);
    let manifest_hash = sha256_hex(&manifest_bytes);
    let mut cert = cert_value();
    set_str(
        &mut cert,
        &["inputs", "evidence_manifest", "sha256"],
        &manifest_hash,
    );
    set_str(&mut cert, &["evidence", "manifest_sha256"], &manifest_hash);
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceResult, "{err}");
}

#[test]
fn evidence_directory_must_be_exactly_covered() {
    let repo_cert = repo_root().join("certs/paired_echo.cert.json");
    let root = TempRoot::new("extraevidence");
    root.write("models/legacy-v1/extra.json", b"{}");
    let err = check_certificate(&repo_cert, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceHash, "{err}");

    let root = TempRoot::new("extramanifestentry");
    let repo = repo_root();
    let mut manifest =
        parse_strict_canonical(&fs::read(repo.join("models/legacy-v1/evidence.json")).unwrap())
            .unwrap();
    let entries = match &mut manifest {
        Value::Object(map) => match map.get_mut("entries").unwrap() {
            Value::Array(items) => items,
            _ => panic!("entries"),
        },
        _ => panic!("manifest"),
    };
    entries.push(Value::object([
        ("kind", Value::string("model-review")),
        ("path", Value::string("models/legacy-v1/zzz.json")),
        ("sha256", Value::string(OTHER_HASH)),
    ]));
    let manifest_bytes = to_canonical_bytes(&manifest);
    root.write("models/legacy-v1/evidence.json", &manifest_bytes);
    let manifest_hash = sha256_hex(&manifest_bytes);
    let mut cert = cert_value();
    set_str(
        &mut cert,
        &["inputs", "evidence_manifest", "sha256"],
        &manifest_hash,
    );
    set_str(&mut cert, &["evidence", "manifest_sha256"], &manifest_hash);
    let err = check_certificate_value(&cert, &root.path).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceHash, "{err}");
}

#[test]
fn tampered_referenced_files_are_rejected() {
    let repo = repo_root();
    let cert_path = repo.join("certs/paired_echo.cert.json");

    let root = TempRoot::new("badsource");
    let mut source = fs::read(repo.join("examples/checks/paired_echo.mb")).unwrap();
    source.push(b'\n');
    root.write("examples/checks/paired_echo.mb", &source);
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceHash, "{err}");

    let root = TempRoot::new("badmodel");
    let mut model = fs::read(repo.join("models/legacy-v1.json")).unwrap();
    let pos = model.iter().position(|b| *b == b'e').unwrap();
    model[pos] = b'f';
    root.write("models/legacy-v1.json", &model);
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::ModelHash, "{err}");

    let root = TempRoot::new("badevidence");
    let mut review = fs::read(repo.join("models/legacy-v1/review.json")).unwrap();
    review.push(b' ');
    root.write("models/legacy-v1/review.json", &review);
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceHash, "{err}");

    let root = TempRoot::new("badmanifest");
    let mut manifest = fs::read(repo.join("models/legacy-v1/evidence.json")).unwrap();
    manifest.push(b' ');
    root.write("models/legacy-v1/evidence.json", &manifest);
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::EvidenceHash, "{err}");

    let root = TempRoot::new("badlocksnapshot");
    let mut lock = fs::read(repo.join("certs/evidence/Cargo.lock.af04ac87")).unwrap();
    lock.push(b'\n');
    root.write("certs/evidence/Cargo.lock.af04ac87", &lock);
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::SourceHash, "{err}");

    let root = TempRoot::new("missingmodel");
    fs::remove_file(root.path.join("models/legacy-v1.json")).unwrap();
    let err = check_certificate(&cert_path, &root.path, None).unwrap_err();
    assert_eq!(err.code, ErrorCode::Io, "{err}");
}

#[test]
fn live_cargo_lock_changes_do_not_invalidate_certificate() {
    let repo_cert = repo_root().join("certs/paired_echo.cert.json");
    let root = TempRoot::new("livelock");
    let mut live_lock = fs::read(root.path.join("Cargo.lock")).unwrap();
    live_lock.extend_from_slice(b"\n# unrelated dependency change\n");
    root.write("Cargo.lock", &live_lock);
    let accepted =
        check_certificate(&repo_cert, &root.path, None).expect("live Cargo.lock is not bound");
    assert_eq!(accepted.model_id, "legacy-v1");
}

#[test]
fn certificate_file_json_and_size_rejections() {
    let valid = fs::read(repo_root().join("certs/paired_echo.cert.json")).unwrap();

    let mut bom = vec![0xEF, 0xBB, 0xBF];
    bom.extend_from_slice(&valid);
    expect_file_code(&bom, ErrorCode::Utf8);

    let mut invalid_utf8 = valid.clone();
    invalid_utf8.push(0xff);
    expect_file_code(&invalid_utf8, ErrorCode::Utf8);

    let mut spaced = vec![b' '];
    spaced.extend_from_slice(&valid);
    expect_file_code(&spaced, ErrorCode::JsonWs);

    let mut newline = valid.clone();
    newline.push(b'\n');
    expect_file_code(&newline, ErrorCode::JsonWs);

    let mut trailing = valid.clone();
    trailing.push(b'x');
    expect_file_code(&trailing, ErrorCode::Json);

    expect_file_code(br#"{"a":true,"a":false}"#, ErrorCode::JsonDup);
    expect_file_code(br#"{"b":true,"a":false}"#, ErrorCode::JsonOrder);
    expect_file_code(br#"{"a":"\n"}"#, ErrorCode::Json);
    expect_file_code(br#"{"a":}"#, ErrorCode::Json);

    let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
    expect_file_code(deep.as_bytes(), ErrorCode::Size);

    let mut big_array = String::from("[");
    for i in 0..4097 {
        if i > 0 {
            big_array.push(',');
        }
        big_array.push('0');
    }
    big_array.push(']');
    expect_file_code(big_array.as_bytes(), ErrorCode::Size);

    let huge = vec![b' '; 1024 * 1024 + 1];
    expect_file_code(&huge, ErrorCode::Size);
}

#[test]
fn missing_certificate_is_io_error() {
    let err = check_certificate(
        &repo_root().join("certs/does-not-exist.json"),
        &repo_root(),
        None,
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::Io);
}
