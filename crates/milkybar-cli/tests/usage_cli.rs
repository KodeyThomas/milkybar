//! One flag parser for every command (WS19 M3): an unknown command or flag, a flag without its
//! value and a missing or extra operand exit 1 before any file is read.

use std::process::{Command, Output};

fn milkybar(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .args(args)
        .output()
        .expect("run milkybar")
}

/// Exit 1 with stderr starting `error: {message}`, and nothing on stdout.
fn assert_usage_error(args: &[&str], message: &str) {
    let out = milkybar(args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
    assert!(
        err.starts_with(&format!("error: {message}")),
        "{args:?}: {err}"
    );
    assert!(!err.contains("failed to read"), "{args:?}: {err}");
    assert!(out.stdout.is_empty(), "{args:?}");
}

/// Each command with a file that does not exist, so reading it would fail.
const COMMANDS: [&[&str]; 13] = [
    &["lex", "missing.mb"],
    &["parse", "missing.mb"],
    &["check", "missing.mb"],
    &["run", "missing.mb"],
    &["vm-run", "missing.mb"],
    &["attack", "missing.mb"],
    &["explain", "M0004"],
    &["lang", "check", "missing.mb"],
    &["lang", "audit", "missing.mb"],
    &["compile", "missing.mb"],
    &["fuzz", "missing.mb"],
    &["lower", "run", "missing.mb"],
    &["lower", "exec", "missing.mbvm"],
];

#[test]
fn an_unknown_flag_is_refused_before_any_file_is_read() {
    for args in COMMANDS {
        assert_usage_error(&[args, &["--bogus"]].concat(), "unknown flag '--bogus'");
        // `lang audit` takes any number of files.
        if args[1] != "audit" {
            let extra = [args, &["extra"]].concat();
            assert_usage_error(&extra, "unexpected argument 'extra'");
        }
    }
}

#[test]
fn an_unknown_command_is_refused_before_its_file_is_read() {
    assert_usage_error(
        &["frobnicate", "missing.mb"],
        "unknown command 'frobnicate'",
    );
}

#[test]
fn a_flag_without_its_value_and_a_missing_operand_are_usage_errors() {
    assert_usage_error(&["run", "missing.mb", "--seed"], "--seed needs a value");
    assert_usage_error(&["check"], "missing operand");
    assert_usage_error(&["lang", "audit"], "missing operand");
}

#[test]
fn flag_values_are_checked_before_any_file_is_read() {
    let seed = "--seed needs 0x plus 64 lowercase hex digits";
    assert_usage_error(&["run", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["attack", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["attack", "missing.mb", "--budget", "0"], "--budget needs");
    assert_usage_error(
        &["lang", "ir", "missing.mb", "--fuel", "5"],
        "`--fuel` only",
    );
    assert_usage_error(&["lang", "frob", "missing.mb"], "unknown `lang` action");
}

#[test]
fn version_and_usage() {
    let out = milkybar(&["--version"]);
    assert!(out.status.success());
    let version = String::from_utf8(out.stdout).unwrap();
    assert_eq!(version, format!("milkybar {}\n", env!("CARGO_PKG_VERSION")));
    let usage = String::from_utf8(milkybar(&["--help"]).stdout).unwrap();
    for line in [
        "milkybar fuzz <file.mb>",
        "milkybar explain <CODE>",
        "milkybar --version",
    ] {
        assert!(
            usage.contains(&format!("\n       {line}")),
            "{line}: {usage}"
        );
    }
}
