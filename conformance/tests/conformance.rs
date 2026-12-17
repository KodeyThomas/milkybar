//! Offline conformance floor check: validate the committed vector manifest,
//! public upstream vector suites, and fixed-seed generated differential
//! vectors against the reference oracle.

#[path = "support/mod.rs"]
mod support;

use std::path::PathBuf;

#[test]
fn conformance_floor_agrees() {
    let vectors_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors");
    let mut reports = support::upstream::check_upstream_vectors(&vectors_dir);
    reports.extend(support::generated::check_generated_vectors(&vectors_dir));

    let total_vectors: usize = reports.iter().map(|r| r.vectors).sum();
    let total_checks: usize = reports.iter().map(|r| r.checks).sum();
    let total_mismatches: usize = reports.iter().map(|r| r.mismatches).sum();

    for report in &reports {
        report.print();
    }
    println!(
        "conformance: total vectors={total_vectors} checks={total_checks} mismatches={total_mismatches}"
    );
    assert_eq!(
        total_mismatches, 0,
        "conformance vector/oracle mismatches: {total_mismatches}"
    );
    assert!(total_vectors > 0, "no vectors were checked");
}
