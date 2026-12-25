mod common;

use common::milkybar;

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

const COMMANDS: [&[&str]; 13] = [
    &["check", "missing.mb"],
    &["test", "missing.mb"],
    &["run", "missing.mb"],
    &["debug", "missing.mb"],
    &["build", "missing.mb"],
    &["scan", "missing.mb"],
    &["fuzz", "missing.mb"],
    &["audit", "missing.mb"],
    &["inspect", "missing.mb"],
    &["fmt", "missing.mb"],
    &["lower", "exec", "missing.mbvm"],
    &["lower", "ct", "missing.mb"],
    &["explain", "M0004"],
];

/// Nothing falls back to the language that these belonged to.
#[test]
fn the_retired_commands_and_flags_are_refused_before_any_file_is_read() {
    for command in ["lex", "parse", "compile", "vm-run", "lang"] {
        let unknown = format!("unknown command '{command}'");
        assert_usage_error(&[command, "missing.mb"], &unknown);
        assert_usage_error(
            &["help", command],
            &format!("unknown help topic '{command}'"),
        );
    }
    for action in ["compile", "run", "run-tests"] {
        let unknown = format!("unknown `lower` action '{action}'");
        assert_usage_error(&["lower", action, "missing.mb"], &unknown);
    }
    for command in COMMANDS {
        let args = [command, &["--unified"]].concat();
        assert_usage_error(&args, "unknown flag '--unified'");
    }
    for (command, flag) in [
        ("run", "--unchecked"),
        ("run", "--engine"),
        ("audit", "--secret"),
        ("check", "--secrecy"),
        ("build", "--mem"),
    ] {
        let unknown = format!("unknown flag '{flag}'");
        assert_usage_error(&[command, "missing.mb", flag], &unknown);
    }
}

#[test]
fn an_unknown_flag_is_refused_before_any_file_is_read() {
    for args in COMMANDS {
        assert_usage_error(&[args, &["--bogus"]].concat(), "unknown flag '--bogus'");
        if args[0] != "fmt" {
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
    assert_usage_error(&["audit"], "missing operand");
    assert_usage_error(&["test"], "missing operand");
    assert_usage_error(&["debug", "--out", "trace.json"], "missing operand");
    assert_usage_error(&["debug", "missing.mb", "--out"], "--out needs a value");
}

#[test]
fn flag_values_are_checked_before_any_file_is_read() {
    let seed = "--seed needs 0x plus 64 lowercase hex digits";
    assert_usage_error(&["run", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["scan", "missing.mb", "--seed", "5"], seed);
    assert_usage_error(&["scan", "missing.mb", "--budget", "0"], "--budget needs");
    for (sessions, why) in [
        ("0", "--sessions needs a positive integer, got `0`"),
        ("few", "--sessions needs a positive integer, got `few`"),
        ("1001", "--sessions takes at most 1000, got `1001`"),
    ] {
        assert_usage_error(&["run", "missing.mb", "--sessions", sessions], why);
    }
    assert_usage_error(
        &["run", "missing.mb", "--sessions", "1", "--events", "e.json"],
        "`--sessions` cannot be used with --events",
    );
    assert_usage_error(
        &["debug", "-", "--out", "trace.json"],
        "`debug` needs a file, not standard input",
    );
    assert_usage_error(
        &["debug", "missing.mb", "--out", "-"],
        "--out needs a file, not standard output",
    );
    assert_usage_error(
        &["lower", "exec", "missing.mbvm", "--seed", "1"],
        "`--seed` can only apply to `lower ct`",
    );
    assert_usage_error(
        &["lower", "frob", "missing.mb"],
        "unknown `lower` action 'frob'",
    );
}

#[test]
fn version_and_grouped_help() {
    let out = milkybar(&["--version"]);
    assert!(out.status.success());
    let version = String::from_utf8(out.stdout).unwrap();
    let compiler = concat!("milkybar ", env!("CARGO_PKG_VERSION"));
    let expected = format!("{compiler}\nlanguage: milkybar-0.1, unified-0.3\n");
    assert_eq!(version, expected);
    let help = milkybar(&["--help"]);
    assert!(help.status.success());
    let usage = String::from_utf8(help.stdout).unwrap();
    assert_eq!(
        usage,
        String::from_utf8(milkybar(&["help"]).stdout).unwrap()
    );
    for section in [
        "Programs:",
        "VM tools:",
        "Diagnostics:",
        "Global options:",
        "Examples:",
    ] {
        assert!(usage.contains(section), "missing {section}:\n{usage}");
    }
    for needle in [
        "check <file.mb>",
        "test <file.mb>",
        "debug <file.mb>",
        "build <file.mb>",
        "fmt <file.mb>...",
        "lower exec <artifact.mbvm>",
        "explain <CODE>",
        "--color <auto|always|never>",
        "--version",
        "milkybar check examples/goals/schnorr.mb",
        "milkybar test examples/lang/modmul256.mb",
    ] {
        assert!(usage.contains(needle), "missing {needle}:\n{usage}");
    }
    assert!(!usage.contains("--engine"), "{usage}");
    assert_eq!(milkybar(&[]).status.code(), Some(1));
}

#[test]
fn nested_and_group_help_are_contextual() {
    for (group, actions, excluded) in [("lower", ["exec", "ct"], "Programs:")] {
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

    let check = milkybar(&["check", "--help"]);
    assert!(check.status.success());
    assert_eq!(check.stdout, milkybar(&["help", "check"]).stdout);
    assert_eq!(check.stdout, milkybar(&["check", "-h"]).stdout);
    let text = String::from_utf8(check.stdout).unwrap();
    assert!(
        text.starts_with("Usage: milkybar check <file.mb>"),
        "{text}"
    );
    assert!(text.contains("--all"), "{text}");
    assert!(!text.contains("--fuel"), "{text}");

    let test = milkybar(&["test", "--help"]);
    assert!(test.status.success());
    let text = String::from_utf8(test.stdout).unwrap();
    assert!(text.starts_with("Usage: milkybar test <file.mb>"), "{text}");
    for flag in ["--fuel N", "--mem N", "--depth N"] {
        assert!(text.contains(flag), "{flag}: {text}");
    }
    assert!(!text.contains("--all"), "{text}");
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
        "exec",
        "missing.mbvm",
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
