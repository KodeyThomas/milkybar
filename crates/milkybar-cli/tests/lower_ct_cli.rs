use std::path::{Path, PathBuf};
use std::process::Command;

use milkybar_lang::integer::Integer;

const P256: &str = "0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF";

fn ct(args: &[&str]) -> (i32, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(root)
        .args(["lower", "ct"])
        .args(args)
        .output()
        .expect("run milkybar");
    let code = out.status.code().expect("exit code");
    let shown = [&out.stdout[..], &out.stderr].concat();
    (code, String::from_utf8_lossy(&shown).into_owned())
}

fn source(name: &str, source: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("milkybar-ct-{}-{name}.mb", std::process::id()));
    std::fs::write(&path, source).expect("write source");
    path
}

fn ct_source(path: &Path, extra: &[&str]) -> (i32, String) {
    let path = path.to_str().expect("utf-8 path");
    let mut args = vec![
        path,
        "--entry",
        "f",
        "--profile",
        "default",
        "--secret-arg",
        "s",
    ];
    args.extend(extra);
    let result = ct(&args);
    std::fs::remove_file(path).ok();
    result
}

#[test]
fn branchy_mulmod_leaks_at_its_secret_branch() {
    let (code, out) = ct(&[
        "examples/lang/modmul256.mb",
        "--entry",
        "mulmod",
        "--profile",
        "default",
        "--secret-arg",
        "b",
        "--arg",
        "a=0x05",
        "--arg",
        &format!("m={P256}"),
    ]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("LEAK (control flow)"), "{out}");
    assert!(
        out.contains("in mulmod at line 32: if bit == 1u256 {"),
        "{out}"
    );
    assert!(
        out.contains("secret b = 0x0 (sample 0) vs 0x1 (sample 1)"),
        "{out}"
    );
}

#[test]
fn a_profile_too_small_for_the_code_is_refused_without_a_source_line() {
    let (code, out) = ct(&[
        "examples/lang/modmul256_ct.mb",
        "--entry",
        "mulmod",
        "--profile",
        "custom",
        "--stack",
        "1",
        "--secret-arg",
        "a",
        "--arg",
        "b=0x05",
        "--arg",
        "m=0x07",
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("the declared profile cannot verify the lowered artifact"),
        "{out}"
    );
    assert!(!out.contains("line 1, column 1"), "{out}");
}

#[test]
fn constant_time_mulmod_shows_no_leak() {
    let (code, out) = ct(&[
        "examples/lang/modmul256_ct.mb",
        "--entry",
        "mulmod",
        "--profile",
        "default",
        "--secret-arg",
        "a",
        "--secret-arg",
        "b",
        "--arg",
        &format!("m={P256}"),
        "--samples",
        "12",
        "--seed",
        "42",
    ]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("NO LEAK OBSERVED over 12 samples"), "{out}");
    assert!(out.contains("samples: 12; seed: 0x2a"), "{out}");
}

#[test]
fn secret_array_index_leaks_through_memory_addresses() {
    let path = source(
        "table",
        "fn f(s: u64) -> u64 {\n    let t: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];\n    return t[s & 7u64];\n}\n",
    );
    let (code, out) = ct_source(&path, &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("LEAK (memory address)"), "{out}");
    assert!(out.contains("in f at line 3: return t[s & 7u64];"), "{out}");
}

#[test]
fn a_trapping_sample_is_unknown_not_clean() {
    let path = source(
        "trap",
        "fn f(s: u64) -> u64 {\n    let t: [u64; 2] = [1, 2];\n    return t[s - 1u64];\n}\n",
    );
    let (code, out) = ct_source(&path, &[]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("UNKNOWN: sample 0 did not complete"), "{out}");
}

fn ct_text(name: &str, text: &str, extra: &[&str]) -> (i32, String) {
    let path = source(name, text);
    let mut args = vec![
        path.to_str().expect("utf-8 path"),
        "--entry",
        "f",
        "--profile",
        "default",
    ];
    args.extend(extra);
    let result = ct(&args);
    std::fs::remove_file(&path).ok();
    result
}

#[test]
fn secret_arguments_come_from_the_qualifiers() {
    let text = "fn f(s: secret u64, p: u64) -> u64 {\n    return s ^ p;\n}\n";
    let (code, out) = ct_text("qualified", text, &["--arg", "p=0x07"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("secret: s (qualifiers)"), "{out}");
    assert!(out.contains("public p = 0x7"), "{out}");
    assert!(out.contains("NO LEAK OBSERVED"), "{out}");

    let (code, out) = ct_text("qualified-override", text, &["--secret-arg", "p"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("secret: p;"), "{out}");

    let (code, out) = ct_text(
        "unqualified",
        "fn f(s: u64) -> u64 {\n    return s;\n}\n",
        &[],
    );
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("`f` has no `secret` parameter"), "{out}");
}

#[test]
fn wide_samples_are_written_in_decimal() {
    let text = "fn f(s: secret UInt<512>, p: Int<1024>) -> UInt<512> {\n    return s ^ ((p % 2 + 1) as UInt<512>);\n}\n";
    for (given, shown) in [("-0x11", "-17"), ("0x11", "17"), ("-1", "-1")] {
        let arg = format!("p={given}");
        let (code, out) = ct_text("wide", text, &["--arg", &arg, "--samples", "8"]);
        assert_eq!(code, 0, "{out}");
        assert!(out.contains(&format!("public p = {shown}\n")), "{out}");
        assert!(out.contains("NO LEAK OBSERVED over 8 samples"), "{out}");
    }
    let (code, out) = ct_text("wide-digit", text, &["--arg", "p=-"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("argument `p`: `-` is not a valid"), "{out}");

    let leak =
        "fn f(s: UInt<512>) -> bool {\n    if s == 0 { return true; }\n    return false;\n}\n";
    let (code, out) = ct_text("wide-leak", leak, &["--secret-arg", "s"]);
    assert_eq!(code, 2, "{out}");
    let most = &Integer::power_of_two(512) - &1.into();
    let samples = format!("secret s = 0 (sample 0) vs {most} (sample 1)");
    assert!(out.contains(&samples), "{out}");
    assert!(out.contains("in f at line 2: if s == 0"), "{out}");

    let order = "fn f(s: UInt<512>, p: UInt<512>) -> bool {\n    return s < p;\n}\n";
    let args = ["--secret-arg", "s", "--arg", "p=7"];
    let (code, out) = ct_text("wide-order", order, &args);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("in std/runtime/uint2.mb::less\n"), "{out}");
}

#[test]
fn a_declassified_branch_splits_the_samples_into_classes() {
    let text = "fn f(s: secret u64) -> u64 {\n    if declassify(s == 0u64, \"zero is rejected\") {\n        return 0u64;\n    }\n    return s ^ 1u64;\n}\n";
    let (code, out) = ct_text("declassified", text, &["--samples", "8"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("split the samples into 2 classes"), "{out}");
    assert!(out.contains("NO LEAK OBSERVED over 8 samples"), "{out}");
}

#[test]
fn leaks_within_a_declassification_class_are_reported() {
    let after = "fn f(s: u64) -> u64 {\n    if declassify(s == 0u64, \"zero is rejected\") {\n        return 0u64;\n    }\n    if s == 2u64 {\n        return 1u64;\n    }\n    return 2u64;\n}\n";
    let (code, out) = ct_text("after", after, &["--secret-arg", "s"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("in f at line 5: if s == 2u64 {"), "{out}");

    let before = "fn f(s: u64) -> u64 {\n    let t: [u64; 8] = [1, 2, 3, 4, 5, 6, 7, 8];\n    let x = t[s & 7u64];\n    if declassify(s == 0u64, \"zero is rejected\") {\n        return x;\n    }\n    return 0u64;\n}\n";
    let (code, out) = ct_text("before", before, &["--secret-arg", "s"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("LEAK (memory address)"), "{out}");
    assert!(
        out.contains("in f at line 3: let x = t[s & 7u64];"),
        "{out}"
    );
}

#[test]
fn a_compile_error_exits_1_not_the_leak_code() {
    let path = source(
        "ill_typed",
        "fn f(s: u64) -> u64 {\n    return s + true;\n}\n",
    );
    let (code, out) = ct_source(&path, &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("error") && !out.contains("LEAK"), "{out}");
}

#[test]
fn a_leak_that_the_labels_show_stops_the_command() {
    let path = source(
        "labelled_leak",
        "fn f(s: secret u64) -> u64 {\n    if s == 0u64 { return 1u64; }\n    return 2u64;\n}\n",
    );
    let file = path.to_str().unwrap();
    let args = [file, "--entry", "f", "--profile", "default"];
    let (code, out) = ct(&args);
    std::fs::remove_file(&path).ok();
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("L0401") && !out.contains("LEAK"), "{out}");
}

#[test]
fn a_function_beside_a_protocol_is_sampled() {
    let path = source(
        "protocol",
        "fn mask(s: secret u64, p: u64) -> u64 { return s ^ p; }\nprotocol P { role A { let x = true; } }\n",
    );
    let file = path.to_str().unwrap();
    let args = [file, "--entry", "mask", "--profile", "default"];
    let (code, out) = ct(&args);
    std::fs::remove_file(&path).ok();
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("NO LEAK OBSERVED"), "{out}");
}

#[test]
fn usage_errors_exit_1() {
    let cases: [&[&str]; 4] = [
        &[
            "examples/lang/modmul256.mb",
            "--entry",
            "mulmod",
            "--profile",
            "default",
        ],
        &[
            "examples/lang/modmul256.mb",
            "--entry",
            "mulmod",
            "--profile",
            "default",
            "--secret-arg",
            "z",
        ],
        &[
            "examples/lang/modmul256.mb",
            "--entry",
            "mulmod",
            "--profile",
            "default",
            "--secret-arg",
            "b",
            "--arg",
            "0x05",
        ],
        &[
            "examples/lang/modmul256.mb",
            "--entry",
            "mulmod",
            "--profile",
            "default",
            "--secret-arg",
            "b",
            "--arg",
            "b=0x01",
        ],
    ];
    for args in cases {
        let (code, out) = ct(args);
        assert_eq!(code, 1, "{args:?}: {out}");
        assert!(
            out.contains("error: ") && !out.contains("LEAK"),
            "{args:?}: {out}"
        );
    }
    let (code, out) = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .args([
            "lower",
            "exec",
            "x.mbvm",
            "--entry",
            "f",
            "--profile",
            "default",
            "--seed",
            "1",
        ])
        .output()
        .map(|o| {
            (
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        })
        .expect("run milkybar");
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("only apply to `lower ct`"), "{out}");
}
