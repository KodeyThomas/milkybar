mod common;
#[path = "common/frontend.rs"]
mod frontend;
#[path = "common/meaning.rs"]
mod meaning;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use common::{protocol_files, repo_root};
use frontend::{settle, waits_for_scan};
use meaning::{Difference, Legacy, compare};

const NEVER_LEGACY_PROTOCOLS: [&str; 2] = ["lang/", "unified/"];

fn old_texts() -> PathBuf {
    repo_root().join("crates/milkybar-cli/tests/conversion")
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn pair(name: &str) -> (Legacy, String) {
    let new = repo_root().join("examples").join(name);
    (Legacy::new(read(old_texts().join(name))), read(new))
}

fn check(name: &str, old: &Legacy, new: &str) -> Vec<Difference> {
    let path = format!("examples/{name}");
    let settled = settle(&path, new).unwrap_or_else(|d| panic!("{path}: {}", d.message));
    compare(&path, old, new, &settled)
}

#[test]
fn every_example_that_the_unified_frontend_reads_has_its_old_text() {
    let read_by_unified: BTreeSet<String> = (protocol_files(&repo_root().join("examples")))
        .into_iter()
        .filter(|name| {
            !NEVER_LEGACY_PROTOCOLS
                .iter()
                .any(|dir| name.starts_with(dir))
        })
        .filter(|name| {
            let text = read(repo_root().join("examples").join(name));
            !waits_for_scan(&text) && settle(&format!("examples/{name}"), &text).is_ok()
        })
        .collect();
    let kept: BTreeSet<String> = protocol_files(&old_texts()).into_iter().collect();
    assert!(!kept.is_empty());
    let without_old_text: Vec<_> = read_by_unified.difference(&kept).collect();
    let without_example: Vec<_> = kept.difference(&read_by_unified).collect();
    assert!(
        without_old_text.is_empty() && without_example.is_empty(),
        "examples without their old text: {without_old_text:?}; \
         old texts without a converted example: {without_example:?}"
    );
}

#[test]
fn a_converted_example_keeps_its_meaning() {
    let failures: Vec<String> = (protocol_files(&old_texts()).iter())
        .flat_map(|name| {
            let (old, new) = pair(name);
            check(name, &old, &new)
        })
        .map(|difference| difference.to_string())
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_changed_example_fails_at_the_stage_that_changed() {
    let mut pairs = BTreeMap::new();
    for (name, stage, from, to) in [
        (
            "bad_secret_leak.mb",
            "check",
            "Alice -> Bob: x",
            "reveal Alice -> Bob: x",
        ),
        (
            "bad_ecdh_leak.mb",
            "check",
            "Alice -> Bob: shared",
            "Alice -> Bob: A",
        ),
        ("bad_unknown_var.mb", "check", "nope * G", "x * G"),
        (
            "bad_mask_cancel.mb",
            "secrecy",
            "Alice -> Bob: leaked",
            "Alice -> Bob: x",
        ),
        (
            "schnorr.mb",
            "check",
            "Prover -> Verifier: s",
            "Prover -> Verifier: k",
        ),
        (
            "schnorr.mb",
            "secrecy",
            "Prover -> Verifier: s",
            "reveal Prover -> Verifier: s",
        ),
        ("schnorr.mb", "run", "let R = k * G", "let R = k * G + G"),
        (
            "bad_unblinded_hash.mb",
            "check",
            "Alice -> Bob: commitment",
            "reveal Alice -> Bob: commitment",
        ),
        (
            "commit_reveal.mb",
            "secrecy",
            "Alice -> Bob: commitment",
            "reveal Alice -> Bob: commitment",
        ),
        (
            "commit_reveal.mb",
            "run",
            "let commitment = hash(\"commit-v1\"",
            "let commitment = hash(\"commit-v2\"",
        ),
        (
            "diffie_hellman.mb",
            "scan",
            "let shared_a = hash(\"dh-session-v1\", a * B)",
            "let shared_a = hash(\"dh-session-v1\", B * a)",
        ),
        (
            "groups/diffie_hellman_secp256k1.mb",
            "run",
            "hash(\"dh-session-v1\", b * A)",
            "hash(\"dh-session-v1\", b * A, G)",
        ),
        (
            "schnorr.mb",
            "run",
            "assert s * G == R",
            "assert R == s * G",
        ),
        ("schnorr.mb", "scan", "k + c * x", "c * x + k"),
        (
            "bad_fn_inv_zero_param.mb",
            "check",
            "my_inv(0)",
            "my_inv(1)",
        ),
        (
            "bad_fn_nonce_reuse.mb",
            "secrecy",
            "return n + cs",
            "return cs",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "secrecy",
            "assert pubkey(x) == P",
            "let same = pubkey(x) == P",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "run",
            "let P = 42 * G",
            "let P = 43 * G",
        ),
        (
            "fn_macro_assert_dlog.mb",
            "scan",
            "return a == b",
            "return b == a",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "check",
            "Prover -> Verifier: s",
            "Prover -> Verifier: k",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "secrecy",
            "Prover -> Verifier: s",
            "reveal Prover -> Verifier: s",
        ),
        (
            "groups/schnorr_secp256k1.mb",
            "run",
            "let R = k * G",
            "let R = k * G + G",
        ),
    ] {
        let (old, new) = pairs.entry(name).or_insert_with(|| pair(name));
        assert_eq!(new.matches(from).count(), 1, "{name}: {from}");
        let differences = check(name, old, &new.replace(from, to));
        let stages: Vec<_> = differences.iter().map(|d| d.stage).collect();
        let first = match stage {
            "run" => vec!["run", "vm"],
            _ => vec![stage],
        };
        assert!(stages.starts_with(&first), "{to}: {differences:?}");
    }
}
