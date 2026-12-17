//! Offline conformance floor check: validate the committed vector manifest,
//! public upstream vector suites, and fixed-seed generated differential
//! vectors against the reference oracle.
//!
//! The test prints one line per suite with its content hash, policy and (for
//! generated suites) fixed seed, then the auditable result record required by
//! `design/conformance-tiers.md` §4.1: `manifest_sha256`, `suites_sha256` and
//! the total counts. The record prints `tier=B` because this run checks tier B
//! vector suites against the independent reference oracle and does not execute
//! the tier A law/determinism/tamper obligations, which belong to a library
//! adapter's harness; `library_hash` and `model_hash` print as `unavailable`
//! for the same reason.

#[path = "support/mod.rs"]
mod support;

use std::fs;
use std::path::PathBuf;

#[test]
fn conformance_floor_agrees() {
    let vectors_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let mut reports = support::upstream::check_upstream_vectors(&vectors_dir);
    reports.extend(support::generated::check_generated_vectors(&vectors_dir));
    support::finalize_reports(&mut reports, &vectors_dir);

    let total_vectors: usize = reports.iter().map(|r| r.vectors).sum();
    let total_checks: usize = reports.iter().map(|r| r.checks).sum();
    let total_mismatches: usize = reports.iter().map(|r| r.mismatches).sum();

    for report in &reports {
        report.print();
    }

    let manifest = vectors_dir.join("MANIFEST.sha256");
    let manifest_bytes = fs::read(&manifest)
        .unwrap_or_else(|err| panic!("cannot read {}: {err}", manifest.display()));
    let manifest_sha256 = support::sha256_hex(&manifest_bytes);
    let suites_sha256 = support::suites_sha256(&manifest_sha256, &reports);

    println!(
        "conformance: result tier=B manifest_sha256={manifest_sha256} suites_sha256={suites_sha256} suites={} vectors={total_vectors} checks={total_checks} mismatches={total_mismatches}",
        reports.len()
    );
    println!(
        "conformance: record tier=B tier_a=adapter-obligation library_hash=unavailable model_hash=unavailable note=reference-oracle-only"
    );
    println!(
        "conformance: total vectors={total_vectors} checks={total_checks} mismatches={total_mismatches}"
    );

    for report in &reports {
        assert!(
            report.sha256.is_some(),
            "suite {} printed no content hash",
            report.name
        );
        assert!(
            report.policy.is_some(),
            "suite {} printed no declared policy",
            report.name
        );
        assert!(
            report.vectors > 0,
            "suite {} checked no vectors",
            report.name
        );
    }
    assert_eq!(
        manifest_sha256.len(),
        64,
        "manifest hash is not a SHA-256 digest"
    );
    assert_eq!(
        suites_sha256.len(),
        64,
        "suite hash is not a SHA-256 digest"
    );
    assert_eq!(
        total_mismatches, 0,
        "conformance vector/oracle mismatches: {total_mismatches}"
    );
    assert!(total_vectors > 0, "no vectors were checked");
}
