use std::path::PathBuf;
use std::process::Output;

use milkybar_vm::Profile;

mod common;

use common::{run_at_repo_root as run, text};

fn temp_path(name: &str) -> PathBuf {
    common::temp_path("lower-cli", name)
}

fn assert_no_verdict_words(output: &Output) {
    let all = text(output);
    assert!(
        !all.contains("HOLDS"),
        "lower CLI must not print HOLDS: {all}"
    );
    assert!(
        !all.contains("VIOLATED"),
        "lower CLI must not print VIOLATED: {all}"
    );
}

#[test]
fn run_keccak_256_empty_message_returns_expected_digest() {
    let output = run(&[
        "lower",
        "run",
        "lib/lang/keccak.mb",
        "--entry",
        "keccak_256",
        "--profile",
        "default",
        "--bytes-arg",
        "msg=0",
        "--arg",
        "0x",
    ]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("profile_version=1 name=default"), "{out}");
    assert!(out.contains("outcome: RETURN"), "{out}");
    assert!(out.contains("class: RETURN"), "{out}");
    assert!(
        out.contains("result: 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        "{out}"
    );
    assert!(out.contains("gas_used: "), "{out}");
    assert!(out.contains("gas_limit: 10000000000"), "{out}");
    assert_no_verdict_words(&output);
}

#[test]
fn flat_keccak_example_runs_end_to_end() {
    let output = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "default",
        "--arg",
        "0",
    ]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("result: 17376452488221285863"), "{out}");
    assert!(out.contains("class: RETURN"), "{out}");
    assert_no_verdict_words(&output);

    let output = run(&[
        "lower",
        "run-tests",
        "examples/lang/keccak_flat.mb",
        "--profile",
        "default",
    ]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("2 agree"), "{out}");
    assert!(out.contains("2 passed"), "{out}");
    assert!(out.contains("class RETURN"), "{out}");
    assert!(out.contains("profile_version=1 name=default"), "{out}");
    assert_no_verdict_words(&output);
}

#[test]
fn revert_is_a_rejection_and_returns_nonzero() {
    let path = temp_path("reject");
    std::fs::write(
        &path,
        "fn f(x: u8) -> u8 {\n    assert(x != 0u8);\n    return x;\n}\n",
    )
    .expect("write source");
    let source = path.to_str().expect("utf8 path");
    let rejected = run(&[
        "lower",
        "run",
        source,
        "--entry",
        "f",
        "--profile",
        "default",
        "--arg",
        "0",
    ]);
    let out = text(&rejected);
    assert_eq!(rejected.status.code(), Some(1), "{out}");
    assert!(out.contains("outcome: REVERT"), "{out}");
    assert!(out.contains("class: REJECTION"), "{out}");
    assert!(out.contains("assert in f at line 2"), "{out}");
    assert_no_verdict_words(&rejected);

    let accepted = run(&[
        "lower",
        "run",
        source,
        "--entry",
        "f",
        "--profile",
        "default",
        "--arg",
        "7",
    ]);
    let out = text(&accepted);
    assert!(accepted.status.success(), "{out}");
    assert!(out.contains("result: 7"), "{out}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn trap_and_gas_exhaustion_are_unknown() {
    let trap = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "default",
        "--arg",
        "25",
    ]);
    let out = text(&trap);
    assert_eq!(trap.status.code(), Some(1), "{out}");
    assert!(out.contains("outcome: TRAP User(2)"), "{out}");
    assert!(out.contains("class: UNKNOWN"), "{out}");
    assert_no_verdict_words(&trap);

    let out_of_gas = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "custom",
        "--gas",
        "10",
        "--arg",
        "0",
    ]);
    let out = text(&out_of_gas);
    assert_eq!(out_of_gas.status.code(), Some(1), "{out}");
    assert!(out.contains("name=custom"), "{out}");
    assert!(out.contains("gas_limit=10"), "{out}");
    assert!(out.contains("outcome: OutOfGas"), "{out}");
    assert!(out.contains("class: UNKNOWN"), "{out}");
    assert_no_verdict_words(&out_of_gas);
}

#[test]
fn compile_writes_a_verified_deterministic_artifact() {
    let path = temp_path("compile");
    let artifact = temp_path("artifact.mbvm");
    let source = "fn add(a: u64, b: u64) -> u64 {\n    return a + b;\n}\n";
    std::fs::write(&path, source).expect("write source");
    let source_path = path.to_str().expect("utf8 path");
    let artifact_path = artifact.to_str().expect("utf8 path");
    let output = run(&[
        "lower",
        "compile",
        source_path,
        "--entry",
        "add",
        "--profile",
        "default",
        "--out",
        artifact_path,
    ]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("wrote: "), "{out}");
    assert_no_verdict_words(&output);
    let bytes = std::fs::read(&artifact).expect("artifact file");
    assert_eq!(&bytes[..4], b"MBVM");
    let verified =
        milkybar_vm::verify(&bytes, &Profile::default_profile(), None).expect("artifact verifies");
    let hash: String = verified
        .artifact_hash()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(out.contains(&format!("sha256={hash}")), "{out}");

    let program = milkybar_lang::compile(source).expect("compiles");
    let lowered = milkybar_lower::lower_program(&program, "add", &Profile::default_profile())
        .expect("lowers");
    assert_eq!(bytes, lowered.bytes);
    let _ = std::fs::remove_file(&artifact);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn run_tests_reports_differential_and_fails_on_failing_test() {
    let path = temp_path("tests");
    let source = r#"
        fn inc(x: u64) -> u64 { return x + 1u64; }
        test "passes" { assert(inc(1u64) == 2u64); }
        test "fails" { assert(inc(1u64) == 3u64); }
    "#;
    std::fs::write(&path, source).expect("write source");
    let source_path = path.to_str().expect("utf8 path");
    let output = run(&["lower", "run-tests", source_path, "--profile", "default"]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("ok: passes (class RETURN;"), "{out}");
    assert!(out.contains("FAIL fails (class REJECTION;"), "{out}");
    assert!(
        out.contains("2 agree, 0 disagree, 0 lowering error(s); 1 passed"),
        "{out}"
    );
    assert_no_verdict_words(&output);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn unsupported_test_is_reported_and_fails_differential() {
    let path = temp_path("unsupported");
    let source = r#"
        struct Msg { body: bytes }
        test "bytes field" {
            let m = Msg { body: b"a" };
            assert(len(m.body) == 1u64);
        }
    "#;
    std::fs::write(&path, source).expect("write source");
    let source_path = path.to_str().expect("utf8 path");
    let output = run(&["lower", "run-tests", source_path, "--profile", "default"]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("UNSUPPORTED bytes field"), "{out}");
    assert!(out.contains("lowering error line"), "{out}");
    assert!(out.contains("1 lowering error(s); 0 passed"), "{out}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn profile_choice_is_explicit_and_printed() {
    let missing = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--arg",
        "0",
    ]);
    let out = text(&missing);
    assert_eq!(missing.status.code(), Some(1), "{out}");
    assert!(out.contains("--profile is required"), "{out}");

    let override_default = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "default",
        "--gas",
        "1000000",
        "--arg",
        "0",
    ]);
    assert_eq!(override_default.status.code(), Some(1));

    let researcher = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "researcher",
        "--gas",
        "10000000",
        "--arg",
        "0",
    ]);
    let out = text(&researcher);
    assert!(researcher.status.success(), "{out}");
    assert!(out.contains("name=researcher"), "{out}");
    assert!(out.contains("gas_limit=10000000"), "{out}");
    assert!(out.contains("memory_bytes=4294967296"), "{out}");
}

#[test]
fn lang_run_interpreter_path_is_unchanged() {
    let output = run(&["lang", "run", "examples/lang/keccak_flat.mb"]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("ok: keccak-f[1600] zero state"), "{out}");
    assert!(out.contains("ok: keccak-f[1600] pattern state"), "{out}");
}

#[test]
fn secrecy_errors_fail_check_and_lower() {
    let path = temp_path("secrecy.mb");
    let source = "fn f(k: secret u256) -> u256 {\n    if k == 0u256 {\n        return 1u256;\n    }\n    return k;\n}\n";
    std::fs::write(&path, source).expect("write source");
    let file = path.to_str().expect("utf8 path");
    for cmd in [
        "lang check FILE",
        "lang check FILE --secrecy",
        "lower run FILE --entry f --profile default --arg 1",
    ] {
        let args: Vec<&str> = cmd
            .split(' ')
            .map(|a| if a == "FILE" { file } else { a })
            .collect();
        let output = run(&args);
        let out = text(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {out}");
        assert!(
            out.contains("error[L0401]: the `if` condition depends on a secret"),
            "{out}"
        );
        assert!(out.contains("secrecy: 1 error(s), 0 warning(s)"), "{out}");
    }
    let prims = run(&["lang", "check", "lib/lang/prims.mb", "--secrecy"]);
    let out = text(&prims);
    assert!(prims.status.success(), "{out}");
    assert!(out.contains("secrecy: 0 error(s), 0 warning(s)"), "{out}");
    let run_flag = run(&["lang", "run", file, "--secrecy"]);
    assert!(!run_flag.status.success());
    let _ = std::fs::remove_file(path);
}

#[test]
fn secrecy_warnings_fail_only_with_the_flag() {
    let path = temp_path("declassify.mb");
    let source = "fn f() -> u256 {\n    return declassify(7u256, \"a constant\");\n}\n";
    std::fs::write(&path, source).expect("write source");
    let file = path.to_str().expect("utf8 path");
    let output = run(&["lang", "check", file]);
    let out = text(&output);
    assert!(output.status.success(), "{out}");
    assert!(out.contains("warning[L0412]"), "{out}");
    let output = run(&["lang", "check", file, "--secrecy"]);
    let out = text(&output);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(out.contains("secrecy: 0 error(s), 1 warning(s)"), "{out}");
    let _ = std::fs::remove_file(path);
}
#[test]
fn malformed_non_ascii_hex_is_a_clean_usage_error() {
    let bytes = run(&[
        "lower",
        "run",
        "lib/lang/keccak.mb",
        "--entry",
        "keccak_256",
        "--profile",
        "default",
        "--bytes-arg",
        "msg=0",
        "--arg",
        "😀",
    ]);
    let out = text(&bytes);
    assert_eq!(bytes.status.code(), Some(1), "{out}");
    assert!(!out.contains("panicked"), "{out}");
    assert!(out.contains("is not a hex value"), "{out}");

    let path = temp_path("echo4");
    std::fs::write(
        &path,
        "fn echo4(x: [u8; 4]) -> [u8; 4] {
    return x;
}
",
    )
    .expect("write source");
    let source_path = path.to_str().expect("utf8 path");
    let fixed = run(&[
        "lower",
        "run",
        source_path,
        "--entry",
        "echo4",
        "--profile",
        "default",
        "--arg",
        "a😀b",
    ]);
    let out = text(&fixed);
    assert_eq!(fixed.status.code(), Some(1), "{out}");
    assert!(!out.contains("panicked"), "{out}");
    assert!(out.contains("is not a hex value"), "{out}");
    let _ = std::fs::remove_file(&path);
}

#[test]
fn profile_too_small_for_verification_is_a_usage_error_without_a_source_line() {
    let run_output = run(&[
        "lower",
        "run",
        "examples/lang/keccak_flat.mb",
        "--entry",
        "zero_state_lane",
        "--profile",
        "custom",
        "--stack",
        "1",
        "--arg",
        "0",
    ]);
    let out = text(&run_output);
    assert_eq!(run_output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("the declared profile cannot verify the lowered artifact"),
        "{out}"
    );
    assert!(!out.contains("line 1, column 1"), "{out}");

    let path = temp_path("small_stack");
    let artifact = temp_path("small_stack.mbvm");
    std::fs::write(
        &path,
        "fn ok() -> u64 {
    return 1u64;
}
",
    )
    .expect("write source");
    let source_path = path.to_str().expect("utf8 path");
    let artifact_path = artifact.to_str().expect("utf8 path");
    let compile_output = run(&[
        "lower",
        "compile",
        source_path,
        "--entry",
        "ok",
        "--profile",
        "custom",
        "--stack",
        "1",
        "--out",
        artifact_path,
    ]);
    let out = text(&compile_output);
    assert_eq!(compile_output.status.code(), Some(1), "{out}");
    assert!(
        out.contains("the declared profile cannot verify the lowered artifact"),
        "{out}"
    );
    assert!(!out.contains("line 1, column 1"), "{out}");
    let _ = std::fs::remove_file(&artifact);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_profile_decides_the_widest_integer_of_a_legacy_root() {
    let path = temp_path("widest");
    std::fs::write(
        &path,
        "fn f(x: UInt<4352>) -> UInt<4352> { return x + 1; }\ntest \"t\" { assert(f(1) == 2); }\n",
    )
    .expect("write source");
    let source = path.to_str().expect("utf8 path");
    let entry = ["--entry", "f", "--arg", "-0"];
    let researcher = ["--profile", "researcher", "--gas", "1000000000"];
    let custom = ["--profile", "custom", "--stack", "65536"];
    for (command, extra) in [
        (&["lower", "run", source][..], &entry[..]),
        (&["lower", "run-tests", source], &[]),
        (&["lang", "test", source], &[]),
    ] {
        let narrow = [&["--profile", "default"][..], &custom];
        for profile in &narrow[..if command[0] == "lang" { 1 } else { 2 }] {
            let output = run(&[command, profile, extra].concat());
            let out = text(&output);
            assert_eq!(output.status.code(), Some(1), "{command:?}: {out}");
            let error = "error[L0214]: `UInt<4352>` needs 4352 bits, over the limit of 4096 bits";
            assert!(out.contains(error), "{command:?}: {out}");
        }
        let output = run(&[command, &researcher, extra].concat());
        assert!(output.status.success(), "{command:?}: {}", text(&output));
    }
    let _ = std::fs::remove_file(&path);
}
