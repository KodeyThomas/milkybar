mod common;

use std::collections::BTreeMap;
use std::process::Output;

use common::{protocol_files, repo_root, run_at_repo_root, text};

const SEED: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const OLD_TEXTS: &str = "crates/milkybar-cli/tests/conversion";

fn run(args: &[&str]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = run_at_repo_root(args);
    let read = |bytes| String::from_utf8(bytes).unwrap();
    (status.code().unwrap(), read(stdout), read(stderr))
}

/// A value without the name of its type, which only a legacy transcript gives.
fn bare(value: &str) -> String {
    match value {
        "true" => return "01".into(),
        "false" => return "00".into(),
        _ => {}
    }
    (["Scalar(", "Point(", "Bytes("].iter()).fold(value.to_string(), |value, ty| {
        let mut parts = value.split(ty);
        let first = parts.next().unwrap_or_default().to_string();
        parts.fold(first, |text, part| {
            let (hex, rest) = part.split_once(')').expect("a value ends in a parenthesis");
            text + hex + rest
        })
    })
}

/// The deliveries, the bindings and the result of each `verify` block. A legacy transcript has a
/// line for each assertion, and its `reveal` is a `send` in a unified one.
fn comparable(stdout: &str) -> (Vec<String>, BTreeMap<String, String>) {
    let mut lines = Vec::new();
    let mut verified: BTreeMap<String, String> = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((head, value)) = line.split_once(" = ") {
            lines.push(format!("{head} = {}", bare(value)));
        } else if line.starts_with("  [") {
            let (head, value) = line.split_once(": ").unwrap();
            let head = head.replace(" reveal ", " send ");
            lines.push(format!("{head}: {}", bare(value)));
        } else if let Some((check, status)) = line.trim_start().rsplit_once(": ") {
            let block = check.split_once(" line ").map_or(check, |(block, _)| block);
            if block.contains("::") {
                continue;
            }
            let kept = verified.entry(block.to_string()).or_default();
            if kept.is_empty() || kept == "PASS" || status == "FAIL" {
                *kept = status.to_string();
            }
        } else {
            lines.push(line.to_string());
        }
    }
    (lines, verified)
}

fn sent_names(transcript: &str) -> Vec<String> {
    let mut names: Vec<String> = (transcript.lines())
        .filter(|line| line.starts_with("  ["))
        .map(|line| {
            let head = line.split_once(": ").unwrap().0;
            head.rsplit_once(' ').unwrap().1.to_string()
        })
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

#[test]
fn a_converted_root_traces_and_takes_faults_as_its_old_text() {
    let mut faults = 0;
    for name in protocol_files(&repo_root().join(OLD_TEXTS)) {
        let (old, new) = (&format!("{OLD_TEXTS}/{name}"), &format!("examples/{name}"));
        let (code, transcript, _) = run(&["run", old, "--seed", SEED, "--trace"]);
        let (new_code, new_transcript, gas) =
            run(&["run", new, "--unified", "--seed", SEED, "--trace"]);
        assert_eq!(code, new_code, "{name}: {gas}");
        if transcript.is_empty() {
            assert_eq!(new_transcript, "", "{name}");
            continue;
        }
        assert_eq!(
            comparable(&transcript),
            comparable(&new_transcript),
            "{name}"
        );
        assert!(gas.lines().any(|l| l.ends_with(" total")), "{name}: {gas}");

        for var in sent_names(&transcript) {
            let what = format!("{name} --tamper {var}");
            let tamper = ["--seed", SEED, "--trace", "--tamper", &var];
            let (code, transcript, _) = run(&[&["run", old], &tamper[..]].concat());
            let (new_code, new_transcript, _) =
                run(&[&["run", new, "--unified"], &tamper[..]].concat());
            assert_eq!(code, new_code, "{what}");
            assert!(new_transcript.contains("(TAMPERED, sent "), "{what}");
            assert_eq!(
                comparable(&transcript),
                comparable(&new_transcript),
                "{what}"
            );

            let what = format!("{name} --drop {var}");
            let drop = ["--seed", SEED, "--drop", &var];
            let (code, _, stopped) = run(&[&["run", old], &drop[..]].concat());
            let (new_code, transcript, blocked) =
                run(&[&["run", new, "--unified"], &drop[..]].concat());
            assert_eq!(code, new_code, "{what}: {stopped}{blocked}");
            let dropped = format!(" send {var}: DROPPED");
            assert!(transcript.lines().any(|l| l.ends_with(&dropped)), "{what}");
            let waits = format!("error: `{var}` was dropped: ");
            if let Some(role) = stopped.lines().find_map(|l| l.strip_prefix(&waits)) {
                let role = role.strip_suffix(" cannot continue").unwrap();
                let blocks = format!("role `{role}` is blocked: `{var}` was never delivered");
                assert!(blocked.contains(&blocks), "{what}: {blocked}");
            }
            faults += 2;
        }
    }
    assert!(faults >= 12, "only {faults} faults");
}

#[test]
fn unified_tests_use_the_gas_of_the_legacy_report() {
    let gas = |stdout: &str, before: &str, after: &str| -> Vec<(String, u64)> {
        (stdout.lines())
            .filter_map(|line| {
                let (name, note) = line.strip_prefix("ok: ")?.rsplit_once(" (")?;
                let gas = note.rsplit_once(before)?.1.strip_suffix(after)?;
                Some((name.to_string(), gas.parse().unwrap()))
            })
            .collect()
    };
    for (file, tests) in [("examples/lang/modmul256.mb", 5), ("lib/lang/sha256.mb", 4)] {
        let (code, old, _) = run(&["lower", "run-tests", file, "--profile", "default"]);
        assert_eq!(code, 0, "{old}");
        let (code, new, _) = run(&["test", file, "--unified"]);
        assert_eq!(code, 0, "{new}");
        let old = gas(&old, "compiled gas ", ")");
        assert_eq!(old.len(), tests, "{file}");
        assert_eq!(old, gas(&new, "gas ", ")"), "{file}");
    }
}

#[test]
fn an_interpreter_limit_makes_a_test_limited() {
    let file = "examples/lang/modmul256.mb";
    let test = |limits: &[&str]| {
        run_at_repo_root(&[&["test", file, "--unified", "--interpreter"], limits].concat())
    };
    let limits = [("--fuel", "100"), ("--mem", "1"), ("--depth", "1")];
    for (flag, limit) in limits {
        let out = test(&[flag, limit]);
        assert_eq!(out.status.code(), Some(1), "{flag}: {}", text(&out));
        assert!(
            text(&out).contains("test limited"),
            "{flag}: {}",
            text(&out)
        );
    }
    let enough = [
        "--fuel",
        "20000000000",
        "--mem",
        "2147483648",
        "--depth",
        "256",
    ];
    assert_eq!(test(&enough).status.code(), Some(0));
}
