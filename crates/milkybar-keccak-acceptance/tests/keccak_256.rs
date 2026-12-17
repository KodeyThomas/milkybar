//! The reference-interpreter and compiled arms of the Keccak-256 acceptance
//! gate, run over the pinned upstream KAT and multi-block rows.
//!
//! This is not a protocol check and does not produce a verdict: a pass says
//! `lib/lang/keccak.mb` computes Keccak-256 on these inputs under the recorded
//! profile. Interpreter fuel and compiled `vm-isa-1` gas are reported
//! separately and are never compared.

use milkybar_keccak_acceptance::{
    AcceptanceRun, CompiledResult, CompiledRun, DECLARED_CALL_DEPTH, DECLARED_FUEL,
    DECLARED_MEM_BYTES, HashCase, KAT_PATH, compile_library, compiled_profile, declared_options,
    first_mismatch, head_sha, hex, load_kat, load_multi_block_keccak, run_compiled_vectors,
    run_interpreter, run_vectors_through_tests,
};
use milkybar_lang::{InterpOptions, compile};
use milkybar_vm::Profile;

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

fn compiled_failure_detail(run: &CompiledRun) -> String {
    let mut lines = Vec::new();
    for case in run
        .cases
        .iter()
        .filter(|case| !matches!(case.result, CompiledResult::Match))
        .take(3)
    {
        lines.push(format!(
            "keccak#{} (len {}): {:?} (gas {})",
            case.index, case.message_len, case.result, case.gas_used
        ));
    }
    lines.join("\n")
}

fn compiled_record_line(label: &str, run: &CompiledRun, case_count: usize) -> String {
    let worst = run.gas_max_case().expect("at least one compiled case");
    let hashes: Vec<String> = run
        .artifacts
        .iter()
        .map(|artifact| {
            format!(
                "words={} nargs={} len={} hash={}",
                artifact.message_words,
                artifact.nargs,
                artifact.artifact_len,
                hex(&artifact.artifact_hash)
            )
        })
        .collect();
    format!(
        "keccak-256 acceptance ({label}): {}/{} vectors, gas total {} max {} at len {}; head {}; profile {}; artifacts [{}]",
        run.matched_count(),
        case_count,
        run.gas_total,
        run.gas_max,
        worst.message_len,
        run.head_sha,
        run.profile_record,
        hashes.join("; ")
    )
}

#[test]
fn compiled_arm_matches_every_short_msg_kat_vector() {
    let cases = load_kat().expect("pinned KAT parses");
    let program = compile_library().expect("library compiles");
    let profile = compiled_profile();
    let run = run_compiled_vectors(&program, &cases, &profile).expect("compiled KAT runs");
    assert_eq!(run.profile_record, profile.record());
    assert_eq!(run.head_sha, head_sha());
    assert_eq!(run.cases.len(), cases.len());
    assert_eq!(
        run.failure_count(),
        0,
        "compiled KAT failures:\n{}",
        compiled_failure_detail(&run)
    );
    assert_eq!(
        run.unknown_count(),
        0,
        "compiled KAT unknown outcomes:\n{}",
        compiled_failure_detail(&run)
    );
    assert!(run.all_matched(), "not every KAT vector matched");
    eprintln!("{}", compiled_record_line("compiled", &run, cases.len()));
}

#[test]
fn compiled_arm_matches_multi_block_rows() {
    let cases = load_multi_block_keccak().expect("generated hash vectors parse");
    assert_eq!(
        cases.iter().map(|c| c.message.len()).collect::<Vec<_>>(),
        vec![256, 271, 272, 273, 511, 512, 1000, 1024]
    );
    let program = compile_library().expect("library compiles");
    let profile = compiled_profile();
    let run = run_compiled_vectors(&program, &cases, &profile).expect("compiled multi-block runs");
    assert_eq!(run.profile_record, profile.record());
    assert_eq!(run.cases.len(), cases.len());
    assert_eq!(
        run.failure_count(),
        0,
        "compiled multi-block failures:\n{}",
        compiled_failure_detail(&run)
    );
    assert_eq!(
        run.unknown_count(),
        0,
        "compiled multi-block unknown outcomes:\n{}",
        compiled_failure_detail(&run)
    );
    assert!(run.all_matched(), "not every multi-block row matched");
    eprintln!(
        "{}",
        compiled_record_line("compiled, multi-block", &run, cases.len())
    );
}

#[test]
fn compiled_tampered_digest_is_reported_as_a_failure_not_a_pass() {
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
    let program = compile_library().expect("library compiles");
    let run = run_compiled_vectors(&program, &tampered, &compiled_profile())
        .expect("compiled tamper control runs");
    assert_eq!(run.cases.len(), subset.len());
    assert_eq!(run.matched_count(), subset.len() - 1);
    assert_eq!(run.failure_count(), 1);
    assert_eq!(run.unknown_count(), 0);
    for case in &run.cases {
        if case.index == flipped {
            match &case.result {
                CompiledResult::Mismatch { got } => {
                    assert_eq!(got, &subset[flipped].digest);
                    let detail = first_mismatch(&tampered[flipped].digest, got)
                        .expect("tampered digest differs");
                    assert!(detail.contains("byte 0"), "{detail}");
                }
                other => panic!("expected a mismatch at index {flipped}, got {other:?}"),
            }
        } else {
            assert!(
                matches!(case.result, CompiledResult::Match),
                "unexpected result for case {}: {:?}",
                case.index,
                case.result
            );
        }
    }
}

#[test]
fn compiled_arm_classifies_a_small_gas_profile_as_unknown() {
    let cases: Vec<HashCase> = load_kat()
        .expect("pinned KAT parses")
        .into_iter()
        .filter(|case| case.message.is_empty())
        .collect();
    let base = compiled_profile();
    let tiny = Profile::custom(&base, None, None, None, Some(1_000), false)
        .expect("tiny gas profile is valid");
    let program = compile_library().expect("library compiles");
    let run = run_compiled_vectors(&program, &cases, &tiny).expect("compiled run at tiny gas");
    assert_eq!(run.profile_record, tiny.record());
    assert_eq!(run.cases.len(), 1);
    match &run.cases[0].result {
        CompiledResult::Unknown { reason } => {
            assert!(
                reason.contains("OutOfGas") || reason.contains("Trap"),
                "unexpected unknown reason: {reason}"
            );
        }
        other => panic!("a depleted profile must be UNKNOWN, got {other:?}"),
    }
    assert_eq!(run.matched_count(), 0, "unknown is not a pass");
    assert_eq!(run.failure_count(), 0, "unknown is not a KAT mismatch");
    assert_eq!(run.unknown_count(), 1);
    assert!(!run.all_matched());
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

fn compile_entry_source(source: &str) -> milkybar_lang::ir::Program {
    compile(source).unwrap_or_else(|diagnostics| {
        let rendered: Vec<String> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.render("<test>", source))
            .collect();
        panic!("test source does not compile:\n{}", rendered.join("\n"));
    })
}

#[test]
fn compiled_reject_is_reported_as_a_failure_not_a_pass() {
    let source = r#"
fn keccak_256(msg: bytes) -> [u8; 32] {
    assert(1u8 == 0u8);
    return [0u8; 32];
}
"#;
    let program = compile_entry_source(source);
    let cases = vec![HashCase {
        message: Vec::new(),
        digest: [0u8; 32],
    }];
    let run = run_compiled_vectors(&program, &cases, &compiled_profile())
        .expect("compiled reject case runs");
    assert_eq!(run.cases.len(), 1);
    match &run.cases[0].result {
        CompiledResult::Reject { output } => {
            assert_eq!(output.len(), 32, "rejection tag should be one word");
        }
        other => panic!("expected Reject, got {other:?}"),
    }
    assert_eq!(run.matched_count(), 0);
    assert_eq!(run.failure_count(), 1);
    assert_eq!(run.unknown_count(), 0);
    assert!(!run.all_matched());
}

#[test]
fn compiled_trap_is_reported_as_unknown_not_a_pass_or_mismatch() {
    let source = r#"
fn keccak_256(msg: bytes) -> [u8; 32] {
    let a = [7u8; 1];
    let i = len(msg) + 1u64;
    let x = a[i];
    return [x; 32];
}
"#;
    let program = compile_entry_source(source);
    let cases = vec![HashCase {
        message: Vec::new(),
        digest: [0u8; 32],
    }];
    let run = run_compiled_vectors(&program, &cases, &compiled_profile())
        .expect("compiled trap case runs");
    assert_eq!(run.cases.len(), 1);
    match &run.cases[0].result {
        CompiledResult::Unknown { reason } => {
            assert!(
                reason.starts_with("Trap User(2)"),
                "unexpected reason: {reason}"
            );
        }
        other => panic!("expected Unknown from a sticky trap, got {other:?}"),
    }
    assert_eq!(run.matched_count(), 0);
    assert_eq!(run.failure_count(), 0);
    assert_eq!(run.unknown_count(), 1);
    assert!(!run.all_matched());
}
