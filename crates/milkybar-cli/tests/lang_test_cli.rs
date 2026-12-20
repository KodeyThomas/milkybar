//! Integration tests for `milkybar lang test` and backward compatibility of `milkybar lang run`.

mod common;

use std::fs;
use std::path::PathBuf;

use common::{milkybar, run_at_repo_root, temp_path, text};

fn write_temp_dir(prefix: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = temp_path("lang-test", prefix);
    for (rel, content) in files {
        let full = dir.join(rel);
        fs::create_dir_all(full.parent().expect("parent dir")).expect("mkdir");
        fs::write(full, content).expect("write fixture");
    }
    dir
}

const VALID_A: &str = "\
fn add(a: u64, b: u64) -> u64 { return a + b; }
test \"alpha one\" { assert(add(2u64, 3u64) == 5u64); }
";

const VALID_B: &str = "\
fn mul(a: u64, b: u64) -> u64 { return a * b; }
test \"beta one\" { assert(mul(3u64, 4u64) == 12u64); }
";

const EMPTY: &str = "\
fn id(x: u64) -> u64 { return x; }
";

const SECRECY_BAD: &str = "\
fn leak(k: secret u256) -> u256 {
    if k == 0u256 {
        return 1u256;
    }
    return k;
}
test \"must never run\" {
    assert(leak(0u256) == 999u256);
}
";

const COMPILE_BAD: &str = "\
fn broken( -> u64 {
    return 1u64;
}
test \"cannot run\" { assert(true); }
";

const ASSERT_FAIL: &str = "\
test \"bad assert\" { assert(1u64 == 2u64); }
test \"after bad\" { assert(1u64 == 1u64); }
";

const TRAP_FAIL: &str = "\
fn div0(x: u64) -> u64 { return x / 0u64; }
test \"div trap\" { let _y: u64 = div0(1u64); }
";

#[test]
fn runs_all_language_examples_in_one_invocation() {
    let out = run_at_repo_root(&[
        "lang",
        "test",
        "examples/lang/keccak_f.mb",
        "examples/lang/keccak_flat.mb",
        "examples/lang/modmul256.mb",
        "examples/lang/modmul256_ct.mb",
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("summary: 4/4 file(s) passed, 14 test(s) passed, 0 failed"),
        "stdout:\n{stdout}"
    );
    assert!(!stdout.contains("FAIL "), "stdout:\n{stdout}");
}

#[test]
fn empty_file_fails_in_lang_test_but_batch_continues() {
    let dir = write_temp_dir("empty", &[("empty.mb", EMPTY), ("ok.mb", VALID_A)]);
    let empty = dir.join("empty.mb");
    let ok = dir.join("ok.mb");
    let out = milkybar(&[
        "lang",
        "test",
        empty.to_str().unwrap(),
        ok.to_str().unwrap(),
    ]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stdout.contains(&format!(
            "FAIL {}: no `test` blocks to run",
            empty.display()
        )),
        "{stdout}"
    );
    assert!(stdout.contains("ok: alpha one"), "{stdout}");
    assert!(
        stdout.contains("summary: 1/2 file(s) passed, 1 test(s) passed, 0 failed"),
        "{stdout}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn import_only_tests_do_not_count_as_root_tests() {
    let dir = write_temp_dir(
        "import-only",
        &[
            (
                "lib/dep.mb",
                "pub fn one() -> u64 { return 1u64; }\ntest \"dep test\" { assert(true); }\n",
            ),
            (
                "root.mb",
                "import \"lib/dep.mb\" as d;\nfn call() -> u64 { return d::one(); }\n",
            ),
        ],
    );
    let out = common::run_in(&dir, &["lang", "test", "root.mb"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stdout.contains("FAIL root.mb: no `test` blocks to run"),
        "{stdout}"
    );
    assert!(!stdout.contains("dep test"), "{stdout}");
    assert!(
        stdout.contains("summary: 0/1 file(s) passed, 0 test(s) passed, 0 failed"),
        "{stdout}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn compile_error_root_is_skipped_and_remaining_roots_run() {
    let dir = write_temp_dir(
        "compile-err",
        &[("bad.mb", COMPILE_BAD), ("ok.mb", VALID_A)],
    );
    let out = common::run_in(&dir, &["lang", "test", "bad.mb", "ok.mb"]);
    let combined = text(&out);
    assert_eq!(out.status.code(), Some(1), "{combined}");
    assert!(
        combined.contains("FAIL bad.mb: compile failed"),
        "{combined}"
    );
    assert!(!combined.contains("cannot run"), "{combined}");
    assert!(combined.contains("ok: alpha one"), "{combined}");
    assert!(
        combined.contains("summary: 1/2 file(s) passed, 1 test(s) passed, 0 failed"),
        "{combined}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn secrecy_error_root_never_executes_and_remaining_roots_run() {
    let dir = write_temp_dir(
        "secrecy-err",
        &[("secret.mb", SECRECY_BAD), ("ok.mb", VALID_A)],
    );
    let out = common::run_in(&dir, &["lang", "test", "secret.mb", "ok.mb"]);
    let combined = text(&out);
    assert_eq!(out.status.code(), Some(1), "{combined}");
    assert!(
        combined.contains("error[L0401]: the `if` condition depends on a secret"),
        "{combined}"
    );
    assert!(
        combined.contains("secrecy: 1 error(s), 0 warning(s)"),
        "{combined}"
    );
    assert!(
        combined.contains("FAIL secret.mb: secrecy check failed"),
        "{combined}"
    );
    assert!(!combined.contains("must never run"), "{combined}");
    assert!(combined.contains("ok: alpha one"), "{combined}");
    assert!(
        combined.contains("summary: 1/2 file(s) passed, 1 test(s) passed, 0 failed"),
        "{combined}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn failing_assertion_and_trap_continue_across_roots() {
    let dir = write_temp_dir(
        "runtime-fail",
        &[
            ("assert.mb", ASSERT_FAIL),
            ("trap.mb", TRAP_FAIL),
            ("ok.mb", VALID_A),
        ],
    );
    let out = common::run_in(&dir, &["lang", "test", "assert.mb", "trap.mb", "ok.mb"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(
        stdout.contains("FAIL bad assert (assert failed"),
        "{stdout}"
    );
    assert!(stdout.contains("ok: after bad"), "{stdout}");
    assert!(stdout.contains("FAIL div trap (sticky trap"), "{stdout}");
    assert!(stdout.contains("ok: alpha one"), "{stdout}");
    assert!(
        stdout.contains("summary: 1/3 file(s) passed, 2 test(s) passed, 2 failed"),
        "{stdout}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn respects_argument_order_deterministically() {
    let dir = write_temp_dir("order", &[("a.mb", VALID_A), ("b.mb", VALID_B)]);
    let out_ab = common::run_in(&dir, &["lang", "test", "a.mb", "b.mb"]);
    let stdout_ab = String::from_utf8_lossy(&out_ab.stdout);
    assert_eq!(out_ab.status.code(), Some(0), "{}", text(&out_ab));
    let pos_a = stdout_ab.find("== a.mb ==").expect("a header");
    let pos_b = stdout_ab.find("== b.mb ==").expect("b header");
    assert!(pos_a < pos_b, "{stdout_ab}");

    let out_ba = common::run_in(&dir, &["lang", "test", "b.mb", "a.mb"]);
    let stdout_ba = String::from_utf8_lossy(&out_ba.stdout);
    assert_eq!(out_ba.status.code(), Some(0), "{}", text(&out_ba));
    let pos_b = stdout_ba.find("== b.mb ==").expect("b header");
    let pos_a = stdout_ba.find("== a.mb ==").expect("a header");
    assert!(pos_b < pos_a, "{stdout_ba}");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn missing_file_reports_failure_and_continues() {
    let dir = write_temp_dir("missing", &[("ok.mb", VALID_A)]);
    let out = common::run_in(&dir, &["lang", "test", "does-not-exist.mb", "ok.mb"]);
    let combined = text(&out);
    assert_eq!(out.status.code(), Some(1), "{combined}");
    assert!(
        combined.contains("failed to read does-not-exist.mb"),
        "{combined}"
    );
    assert!(combined.contains("ok: alpha one"), "{combined}");
    assert!(
        combined.contains("summary: 1/2 file(s) passed, 1 test(s) passed, 0 failed"),
        "{combined}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn invalid_runtime_flags_exit_1_before_reading_files() {
    for (flag, bad) in [("--fuel", "0"), ("--mem", "abc"), ("--depth", "0")] {
        let no_interp = milkybar(&["lang", "test", flag, bad, "missing.mb"]);
        let stderr = String::from_utf8_lossy(&no_interp.stderr);
        assert_eq!(no_interp.status.code(), Some(1), "{flag} {bad}: {stderr}");
        assert!(
            stderr.contains(&format!("error: `{flag}` requires --interpreter")),
            "{flag} {bad}: {stderr}"
        );
        assert!(!stderr.contains("failed to read"), "{flag} {bad}: {stderr}");

        let out = milkybar(&["lang", "test", "--interpreter", flag, bad, "missing.mb"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{flag} {bad}: {stderr}");
        assert!(
            stderr.contains(&format!("error: `{flag}` needs a positive integer value")),
            "{flag} {bad}: {stderr}"
        );
        assert!(!stderr.contains("failed to read"), "{flag} {bad}: {stderr}");
    }

    let bad_profile = milkybar(&[
        "lang",
        "test",
        "--profile",
        "researcher",
        "--gas",
        "0",
        "missing.mb",
    ]);
    let stderr = String::from_utf8_lossy(&bad_profile.stderr);
    assert_eq!(bad_profile.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("invalid profile"), "{stderr}");
    assert!(!stderr.contains("failed to read"), "{stderr}");

    let conflict = milkybar(&[
        "lang",
        "test",
        "--interpreter",
        "--profile",
        "default",
        "missing.mb",
    ]);
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert_eq!(conflict.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("cannot be used with --interpreter"),
        "{stderr}"
    );
    assert!(!stderr.contains("failed to read"), "{stderr}");
}

#[test]
fn lang_test_supports_interpreter_mode() {
    let out = common::run_at_repo_root(&[
        "lang",
        "test",
        "--interpreter",
        "examples/lang/modmul256.mb",
    ]);
    let combined = text(&out);
    assert_eq!(out.status.code(), Some(0), "{combined}");
    assert!(combined.contains("(fuel "), "{combined}");
    assert!(
        combined.contains("summary: 1/1 file(s) passed, 5 test(s) passed, 0 failed"),
        "{combined}"
    );
}

#[test]
fn lang_run_empty_file_remains_backward_compatible() {
    let dir = write_temp_dir("run-empty", &[("empty.mb", EMPTY)]);
    let out = common::run_in(&dir, &["lang", "run", "empty.mb"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    assert_eq!(stdout, "ok: no `test` blocks to run\n");
    let _ = fs::remove_dir_all(dir);
}
