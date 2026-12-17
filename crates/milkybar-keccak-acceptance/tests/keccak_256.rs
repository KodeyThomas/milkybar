//! The reference-interpreter arm of the Keccak-256 acceptance gate, run over
//! the pinned upstream KAT in `conformance/vectors/upstream/keccak/`.
//!
//! This is not a protocol check and does not produce a verdict: a pass says
//! `lib/lang/keccak.mb` computes Keccak-256 on these inputs at the declared
//! profile. The compiled arm and the ABI it needs are specified in README.md;
//! nothing here executes compiled bytecode.

use milkybar_keccak_acceptance::{
    AcceptanceRun, DECLARED_CALL_DEPTH, DECLARED_FUEL, DECLARED_MEM_BYTES, HashCase, KAT_PATH,
    compile_library, declared_options, first_mismatch, load_kat, load_multi_block_keccak,
    run_interpreter, run_vectors_through_tests,
};
use milkybar_lang::InterpOptions;

#[test]
fn kat_has_every_message_length_once_and_well_formed_digests() {
    let cases = load_kat().expect("pinned KAT parses");
    assert_eq!(cases.len(), 256, "{KAT_PATH} has a different vector count");
    let mut lengths: Vec<usize> = cases.iter().map(|c| c.message.len()).collect();
    lengths.sort_unstable();
    assert_eq!(
        lengths,
        (0..=255).collect::<Vec<_>>(),
        "{KAT_PATH} should cover each message length from 0 to 255 bytes exactly once"
    );
}

#[test]
fn declared_profile_is_the_interpreter_default() {
    let declared = declared_options();
    let default = InterpOptions::default();
    assert_eq!(declared.fuel, default.fuel, "declared fuel drifted");
    assert_eq!(
        declared.mem_bytes, default.mem_bytes,
        "declared memory cap drifted"
    );
    assert_eq!(
        declared.call_depth, default.call_depth,
        "declared call depth drifted"
    );
    assert_eq!(declared.fuel, DECLARED_FUEL);
    assert_eq!(declared.mem_bytes, DECLARED_MEM_BYTES);
    assert_eq!(declared.call_depth, DECLARED_CALL_DEPTH);
}

#[test]
fn reference_interpreter_matches_every_short_msg_kat_vector() {
    let cases = load_kat().expect("pinned KAT parses");
    let opts = declared_options();
    let run = run_vectors_through_tests(&cases, &opts).expect("generated suite compiles");

    assert!(
        run.selftest_failures.is_empty(),
        "library self-tests failed: {}",
        run.selftest_failures.join("; ")
    );
    assert!(
        run.selftests_passed > 0,
        "the library's own tests should run alongside the generated cases"
    );
    assert!(
        run.failures.is_empty(),
        "{} KAT case(s) failed:\n{}",
        run.failures.len(),
        failure_detail(&cases, &run)
    );
    assert_eq!(run.cases.len(), cases.len(), "not every vector reported");

    for case in &run.cases {
        assert!(
            case.fuel_used <= DECLARED_FUEL,
            "len {} used {} fuel, above the declared {}",
            case.message_len,
            case.fuel_used,
            DECLARED_FUEL
        );
        assert!(
            case.mem_used <= DECLARED_MEM_BYTES,
            "len {} charged {} bytes, above the declared {}",
            case.message_len,
            case.mem_used,
            DECLARED_MEM_BYTES
        );
    }

    let worst = run.fuel_max_case().expect("at least one case");
    eprintln!(
        "keccak-256 acceptance (interpreter): {}/{} vectors, self-tests {}, \
         fuel total {} max {} at len {}, memory max {} B; declared fuel {} / memory {} B / depth {}",
        run.cases.len(),
        cases.len(),
        run.selftests_passed,
        run.fuel_total,
        run.fuel_max,
        worst.message_len,
        run.mem_max,
        DECLARED_FUEL,
        DECLARED_MEM_BYTES,
        DECLARED_CALL_DEPTH
    );
}

#[test]
fn multi_block_rows_from_generated_vectors_pass() {
    let cases = load_multi_block_keccak().expect("generated hash vectors parse");
    let lengths: Vec<usize> = cases.iter().map(|c| c.message.len()).collect();
    assert_eq!(
        lengths,
        vec![256, 271, 272, 273, 511, 512, 1000, 1024],
        "the multi-block rows of hashes.vec moved"
    );
    let opts = declared_options();
    let run = run_vectors_through_tests(&cases, &opts).expect("generated suite compiles");
    assert!(run.selftest_failures.is_empty());
    assert!(
        run.failures.is_empty(),
        "{} multi-block case(s) failed:\n{}",
        run.failures.len(),
        failure_detail(&cases, &run)
    );
    assert_eq!(run.cases.len(), cases.len());
    for case in &run.cases {
        assert!(case.fuel_used <= DECLARED_FUEL);
        assert!(case.mem_used <= DECLARED_MEM_BYTES);
    }
    let worst = run.fuel_max_case().expect("at least one case");
    eprintln!(
        "keccak-256 acceptance (interpreter, multi-block): {}/{} vectors, \
         fuel total {} max {} at len {}, memory max {} B; declared fuel {} / memory {} B",
        run.cases.len(),
        cases.len(),
        run.fuel_total,
        run.fuel_max,
        worst.message_len,
        run.mem_max,
        DECLARED_FUEL,
        DECLARED_MEM_BYTES
    );
}

#[test]
fn repeated_calls_agree_and_match_the_kat() {
    let cases = load_kat().expect("pinned KAT parses");
    let program = compile_library().expect("library compiles");
    let opts = declared_options();
    for len in [0usize, 135, 136, 255] {
        let case = cases
            .iter()
            .find(|c| c.message.len() == len)
            .expect("KAT covers every length");
        let first = run_interpreter(&program, &case.message, &opts).expect("first call");
        let second = run_interpreter(&program, &case.message, &opts).expect("second call");
        assert_eq!(first, case.digest, "len {len} disagrees with the KAT");
        assert_eq!(first, second, "len {len}: a repeated call disagreed");
    }
}

#[test]
fn tampered_digest_is_reported_as_a_failure_not_a_pass() {
    let cases = load_kat().expect("pinned KAT parses");
    let subset: Vec<HashCase> = [0usize, 1, 135, 136, 255]
        .iter()
        .map(|len| {
            cases
                .iter()
                .find(|c| c.message.len() == *len)
                .cloned()
                .expect("KAT covers every length")
        })
        .collect();
    let flipped = 3;
    let mut tampered = subset.clone();
    tampered[flipped].digest[0] ^= 0x80;

    let run = run_vectors_through_tests(&tampered, &declared_options()).expect("suite compiles");
    assert_eq!(run.cases.len(), subset.len() - 1, "good cases still pass");
    assert_eq!(
        run.failures.len(),
        1,
        "the flipped digest must be the only failure"
    );
    assert_eq!(run.failures[0].index, flipped);
    assert_eq!(run.failures[0].message_len, subset[flipped].message.len());
    let detail = failure_detail(&tampered, &run);
    assert!(detail.contains("byte 0"), "{detail}");
}

#[test]
fn mismatch_reports_the_first_differing_byte() {
    let cases = load_kat().expect("pinned KAT parses");
    let case = cases
        .iter()
        .find(|c| c.message.len() == 3)
        .expect("KAT covers length 3");
    let mut wrong = case.digest;
    wrong[7] ^= 0x01;
    let report = first_mismatch(&case.digest, &wrong).expect("difference detected");
    assert!(report.contains("byte 7"), "{report}");
    assert!(
        report.contains("expected") && report.contains("got"),
        "{report}"
    );
    assert!(
        first_mismatch(&case.digest, &case.digest).is_none(),
        "identical digests must not report a mismatch"
    );
    assert!(first_mismatch(&case.digest, &wrong[..31]).is_some());
}

fn failure_detail(cases: &[HashCase], run: &AcceptanceRun) -> String {
    let program = compile_library().expect("library compiles");
    let opts = declared_options();
    let mut lines = Vec::new();
    for failure in run.failures.iter().take(3) {
        let case = &cases[failure.index];
        let detail = match run_interpreter(&program, &case.message, &opts) {
            Ok(got) => first_mismatch(&case.digest, &got).unwrap_or_else(|| "digests agree".into()),
            Err(e) => format!("direct call failed: {e}"),
        };
        lines.push(format!(
            "keccak#{} (len {}): generated test reported {}; {detail}",
            failure.index, failure.message_len, failure.outcome
        ));
    }
    lines.join("\n")
}
