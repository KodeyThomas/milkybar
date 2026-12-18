mod common;

use std::fs;

use common::{
    GOLDEN_INPUTS, GOLDEN_LIVE_INPUTS, cert_value, golden_cert_path, input_root, repo_root,
};
use milkybar_cert::check_certificate;
use milkybar_cert::json::to_canonical_bytes;

#[test]
fn committed_paired_echo_certificate_is_accepted() {
    let root = input_root();
    let cert_path = golden_cert_path();
    let accepted = check_certificate(&cert_path, &root, None).expect("golden certificate accepted");
    assert_eq!(accepted.certificate_version, "mb-model-check-cert-v1");
    assert_eq!(accepted.check_kind, "model_relative_holds");
    assert_eq!(accepted.goal_kind, "secrecy");
    assert_eq!(accepted.goal_summary, "secrecy Initiator.n");
    assert_eq!(accepted.source_path, "examples/checks/paired_echo.mb");
    assert_eq!(accepted.model_id, "legacy-v1");
    assert_eq!(accepted.model_assurance, "vetted-builtin");
    assert_eq!(accepted.sessions, 1);
    assert_eq!(accepted.network, "passive");
    assert_eq!(accepted.slots, 2);
    assert_eq!(accepted.configs, 1);
    assert!(accepted.exhaustive);
    assert!(accepted.digest.starts_with("0x"));
}

#[test]
fn expected_digest_binding_is_checked() {
    let root = input_root();
    let cert_path = golden_cert_path();
    let bytes = fs::read(&cert_path).unwrap();
    let digest = milkybar_cert::digest::sha256_hex(&bytes);
    check_certificate(&cert_path, &root, Some(&digest)).expect("matching digest accepted");
    let mut wrong = digest[..digest.len() - 1].to_string();
    wrong.push(if digest.ends_with('0') { '1' } else { '0' });
    let err = check_certificate(&cert_path, &root, Some(&wrong)).unwrap_err();
    assert_eq!(err.code, milkybar_cert::ErrorCode::SelfRef);
}

#[test]
fn committed_digest_file_matches_golden_certificate() {
    let bytes = fs::read(golden_cert_path()).unwrap();
    let recorded =
        fs::read_to_string(repo_root().join("certs/paired_echo.cert.json.sha256")).unwrap();
    assert_eq!(
        recorded,
        format!("{}\n", milkybar_cert::digest::sha256_hex(&bytes))
    );
}

#[test]
fn golden_inputs_track_live_sources_and_models() {
    // Only `Cargo.lock` is pinned to the recording commit. Every other input the
    // golden certificate references must match the live repository, so editing
    // the protocol source or the model bundle still requires re-recording.
    let repo = repo_root();
    let inputs = input_root();
    for rel in GOLDEN_LIVE_INPUTS {
        let live = fs::read(repo.join(rel)).unwrap();
        let pinned = fs::read(inputs.join(rel)).unwrap();
        assert!(
            live == pinned,
            "{GOLDEN_INPUTS}/{rel} differs from {rel}; re-record certs/paired_echo.cert.json \
             and refresh {GOLDEN_INPUTS} (see certs/README.md)"
        );
    }
}

#[test]
fn same_record_serializes_to_identical_bytes_and_digest() {
    let cert = cert_value();
    let a = to_canonical_bytes(&cert);
    let b = to_canonical_bytes(&cert);
    assert_eq!(a, b);
    assert_eq!(
        milkybar_cert::digest::sha256_hex(&a),
        milkybar_cert::digest::sha256_hex(&b)
    );
}

#[test]
fn checker_manifest_has_no_engine_crate_dependency() {
    let manifest =
        fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .unwrap();
    for forbidden in [
        "milkybar-core",
        "milkybar-lang",
        "milkybar-vm",
        "milkybar-lower",
        "milkybar-record",
    ] {
        assert!(
            !manifest.contains(forbidden),
            "checker manifest must not depend on {forbidden}"
        );
    }
}
