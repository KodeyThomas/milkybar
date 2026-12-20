//! One flag parser for every command (WS19 M3): an unknown command or flag, a flag without its
//! value and a missing or extra operand exit 1 before any file is read.

mod common;

use common::milkybar;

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
const COMMANDS: [&[&str]; 14] = [
    &["lex", "missing.mb"],
    &["parse", "missing.mb"],
    &["check", "missing.mb"],
    &["run", "missing.mb"],
    &["vm-run", "missing.mb"],
    &["attack", "missing.mb"],
    &["explain", "M0004"],
    &["lang", "check", "missing.mb"],
    &["lang", "test", "missing.mb"],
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
        // `lang audit` and `lang test` take any number of files.
        if !matches!(args[1], "audit" | "test") {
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
    assert_usage_error(&["lang", "test"], "missing operand");
}

#[test]
fn flag_values_are_checked_before_any_file_is_read() {
    let seed = "--seed needs 0x plus 64 lowercase hex digits";
    assert_usage_error(&["run", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["attack", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["attack", "missing.mb", "--budget", "0"], "--budget needs");
    assert_usage_error(
        &["lang", "ir", "missing.mb", "--fuel", "5"],
        "`--fuel` can only apply to `lang run`, `lang test`",
    );
    assert_usage_error(
        &["lower", "compile", "missing.mb", "--arg", "1"],
        "`--arg` can only apply to `lower run`, `lower exec`, `lower ct`",
    );
    assert_usage_error(
        &["lower", "run", "missing.mb", "--seed", "1"],
        "`--seed` can only apply to `lower ct`",
    );
    assert_usage_error(
        &["lower", "exec", "missing.mbvm", "--bundle", "foo"],
        "`--bundle` can only apply to",
    );
    assert_usage_error(&["lang", "frob", "missing.mb"], "unknown `lang` action");
}

#[test]
fn version_and_grouped_help() {
    let out = milkybar(&["--version"]);
    assert!(out.status.success());
    let version = String::from_utf8(out.stdout).unwrap();
    assert_eq!(version, format!("milkybar {}\n", env!("CARGO_PKG_VERSION")));
    let help = milkybar(&["--help"]);
    assert!(help.status.success());
    let usage = String::from_utf8(help.stdout).unwrap();
    assert_eq!(
        usage,
        String::from_utf8(milkybar(&["help"]).stdout).unwrap()
    );
    for section in [
        "Protocols:",
        "Implementations:",
        "VM tools:",
        "Diagnostics:",
        "Global options:",
        "Examples:",
    ] {
        assert!(usage.contains(section), "missing {section}:\n{usage}");
    }
    for needle in [
        "check <file.mb>",
        "lang check <file.mb>",
        "lang test <file.mb>...",
        "lower exec <artifact.mbvm>",
        "explain <CODE>",
        "--color <auto|always|never>",
        "--version",
        "milkybar check examples/goals/schnorr.mb",
        "milkybar lang check examples/lang/modmul256.mb",
    ] {
        assert!(usage.contains(needle), "missing {needle}:\n{usage}");
    }
    // Hidden flag is not advertised in main help.
    assert!(!usage.contains("--engine"), "{usage}");
    assert_eq!(milkybar(&[]).status.code(), Some(1));
}

#[test]
fn nested_and_group_help_are_contextual() {
    for (group, actions, excluded) in [
        (
            "lower",
            &["compile", "run", "exec", "ct", "run-tests"][..],
            "Protocols:",
        ),
        (
            "lang",
            &["check", "run", "test", "ir", "audit"][..],
            "VM tools:",
        ),
    ] {
        let by_flag = milkybar(&[group, "--help"]);
        let by_short = milkybar(&[group, "-h"]);
        let by_help = milkybar(&["help", group]);
        let by_sub = milkybar(&[group, "help"]);
        assert!(by_flag.status.success(), "{group}");
        assert_eq!(by_flag.stdout, by_short.stdout, "{group}");
        assert_eq!(by_flag.stdout, by_help.stdout, "{group}");
        assert_eq!(by_flag.stdout, by_sub.stdout, "{group}");
        let text = String::from_utf8(by_flag.stdout).unwrap();
        assert!(
            text.starts_with(&format!("Usage: milkybar {group} <action>")),
            "{text}"
        );
        assert!(!text.contains(excluded), "{text}");
        for action in actions {
            assert!(text.contains(action), "{group} missing {action}:\n{text}");
        }
    }

    let lower_exec = milkybar(&["lower", "exec", "--help"]);
    assert!(lower_exec.status.success());
    assert_eq!(
        lower_exec.stdout,
        milkybar(&["help", "lower", "exec"]).stdout
    );
    assert_eq!(lower_exec.stdout, milkybar(&["lower", "exec", "-h"]).stdout);
    assert_eq!(
        lower_exec.stdout,
        milkybar(&["lower", "help", "exec"]).stdout
    );
    let text = String::from_utf8(lower_exec.stdout).unwrap();
    assert!(
        text.starts_with("Usage: milkybar lower exec <artifact.mbvm>"),
        "{text}"
    );
    assert!(text.contains("--entry NAME"), "{text}");
    assert!(!text.contains("--bytes-arg"), "{text}");
    assert!(!text.contains("--out ARTIFACT"), "{text}");

    let lang_check = milkybar(&["lang", "check", "--help"]);
    assert!(lang_check.status.success());
    assert_eq!(
        lang_check.stdout,
        milkybar(&["help", "lang", "check"]).stdout
    );
    assert_eq!(lang_check.stdout, milkybar(&["lang", "check", "-h"]).stdout);
    let text = String::from_utf8(lang_check.stdout).unwrap();
    assert!(
        text.starts_with("Usage: milkybar lang check <file.mb>"),
        "{text}"
    );
    assert!(text.contains("--secrecy"), "{text}");
    assert!(!text.contains("--fuel"), "{text}");

    let lang_test = milkybar(&["lang", "test", "--help"]);
    assert!(lang_test.status.success());
    let text = String::from_utf8(lang_test.stdout).unwrap();
    assert!(
        text.starts_with("Usage: milkybar lang test <file.mb>..."),
        "{text}"
    );
    assert!(text.contains("--bundle NAME"), "{text}");
    assert!(text.contains("--fuel N"), "{text}");
    assert!(text.contains("--mem N"), "{text}");
    assert!(text.contains("--depth N"), "{text}");
    assert!(!text.contains("--secrecy"), "{text}");
}

#[test]
fn unknown_help_topics_and_typo_suggestions() {
    for (args, expected_err, suggestion) in [
        (
            &["help", "chek"][..],
            "unknown help topic 'chek'",
            Some("check"),
        ),
        (
            &["chek", "missing.mb"][..],
            "unknown command 'chek'",
            Some("check"),
        ),
        (
            &["help", "lower", "exc"][..],
            "unknown help topic 'lower exc'",
            Some("lower exec"),
        ),
        (
            &["lower", "exc", "missing.mb"][..],
            "unknown `lower` action 'exc'",
            Some("lower exec"),
        ),
        (
            &["help", "frobnicate"][..],
            "unknown help topic 'frobnicate'",
            None,
        ),
    ] {
        let out = milkybar(args);
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {err}");
        assert!(out.stdout.is_empty(), "{args:?}: stdout not empty");
        assert!(
            err.starts_with(&format!("error: {expected_err}")),
            "{args:?}: {err}"
        );
        match suggestion {
            Some(s) => assert!(
                err.contains(&format!("did you mean '{s}'?")),
                "{args:?}: {err}"
            ),
            None => assert!(!err.contains("did you mean"), "{args:?}: {err}"),
        }
    }
}

#[test]
fn option_values_are_not_misread_as_help_or_color() {
    let out = milkybar(&[
        "lower",
        "run",
        "missing.mb",
        "--entry",
        "f",
        "--profile",
        "default",
        "--arg",
        "--help",
    ]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(
        out.stdout.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(err.contains("failed to read"), "{err}");

    let out = milkybar(&["run", "missing.mb", "--tamper", "--color=never"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("failed to read"), "{err}");
    assert!(!err.contains("--color needs"), "{err}");

    for bad in [
        &["--color", "bogus", "check", "missing.mb"][..],
        &["check", "missing.mb", "--color"][..],
        &["check", "missing.mb", "--color=invalid"][..],
    ] {
        assert_usage_error(bad, "--color needs auto, always or never");
    }
}
