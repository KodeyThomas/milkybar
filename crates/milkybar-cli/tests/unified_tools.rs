mod common;
#[path = "common/frozen.rs"]
mod frozen;

use std::collections::BTreeMap;
use std::num::NonZero;
use std::process::Output;
use std::thread;

use common::{protocol_files, repo_root, run_at_repo_root, text};
use frozen::{Frozen, Record};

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

/// A value without the name of its type, which only a legacy transcript gives. That transcript
/// writes the identity of secp256k1, which has no encoding, as zeros.
fn bare(value: &str) -> String {
    match value {
        "true" => return "01".into(),
        "false" => return "00".into(),
        _ => {}
    }
    (["Scalar(", "Point(", "Bytes(", "Counter("].iter()).fold(value.to_string(), |value, ty| {
        let mut parts = value.split(ty);
        let first = parts.next().unwrap_or_default().to_string();
        parts.fold(first, |text, part| {
            let (held, rest) = part.split_once(')').expect("a value ends in a parenthesis");
            if *ty == "Counter(" {
                let count: u64 = held.parse().expect("a counter is a number");
                format!("{text}{count:016x}{rest}")
            } else if *ty == "Point(" && held == "00".repeat(33) {
                format!("{text}the identity point{rest}")
            } else {
                text + held + rest
            }
        })
    })
}

/// The deliveries and bindings, and the result of each `verify` block. A legacy transcript has a
/// line for each assertion, and its `reveal` is a `send` in a unified one.
fn parts(stdout: &str) -> (Vec<String>, BTreeMap<String, String>) {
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

/// A legacy session in the form of a unified one, except for the types of its values, and without
/// the generated names that the arguments and the result of an inlined function have in it.
fn session(exit: i32, stdout: &str) -> Record {
    let (mut lines, verified) = parts(stdout);
    lines.retain(|line| !line.trim_start().starts_with("$fn_"));
    lines.extend((verified.iter()).map(|(block, result)| format!("  {block}: {result}")));
    Record { exit, lines }
}

/// A block without an assertion has a result in a unified transcript only.
fn same_session(what: &str, old: &Record, new: &str) {
    let (lines, verified) = parts(&old.lines.join("\n"));
    let (new_lines, mut new_verified) = parts(new);
    assert_eq!(lines, new_lines, "{what}");
    new_verified.retain(|block, result| verified.contains_key(block) || result == "FAIL");
    assert_eq!(verified, new_verified, "{what}");
}

/// Checks each root that has an old text, and gives the sum of what the checks count.
fn over_roots(check: impl Fn(&str) -> usize + Sync) -> usize {
    let roots = protocol_files(&repo_root().join(OLD_TEXTS));
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let share = |worker| {
        let roots = roots.iter().skip(worker).step_by(workers);
        roots.map(|root| check(root)).sum::<usize>()
    };
    thread::scope(|scope| {
        let running: Vec<_> = (0..workers)
            .map(|worker| scope.spawn(move || share(worker)))
            .collect();
        (running.into_iter())
            .map(|worker| worker.join().expect("every root passes"))
            .sum()
    })
}

fn sent_names(session: &Record) -> Vec<String> {
    let mut names: Vec<String> = (session.lines.iter())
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

/// The number of sessions that were compared.
fn same_runs(frozen: &Frozen, name: &str) -> usize {
    let (old, new) = (&format!("{OLD_TEXTS}/{name}"), &format!("examples/{name}"));
    let both = |options: &[&str]| {
        (
            run(&[&["run", old, "--seed", SEED], options].concat()),
            run(&[&["run", new, "--unified", "--seed", SEED], options].concat()),
        )
    };
    let kept = |what: &str, legacy: Record| {
        let kept = frozen.check(what, &legacy);
        kept.unwrap_or_else(|e| panic!("{e}"))
    };
    let ((code, old, _), (new_code, new, gas)) = both(&["--trace"]);
    let honest = kept(&format!("{name} --trace"), session(code, &old));
    assert_eq!(honest.exit, new_code, "{name}: {gas}");
    if honest.lines.is_empty() {
        assert_eq!(new, "", "{name}");
        return 1;
    }
    same_session(name, honest, &new);
    assert!(gas.lines().any(|l| l.ends_with(" total")), "{name}: {gas}");

    let names = sent_names(honest);
    for var in &names {
        let what = format!("{name} --trace --tamper {var}");
        let ((code, old, _), (new_code, new, errors)) = both(&["--trace", "--tamper", var]);
        let tampered = kept(&what, session(code, &old));
        assert_eq!(tampered.exit, new_code, "{what}: {errors}");
        assert!(new.contains("(TAMPERED, sent "), "{what}: {errors}");
        same_session(&what, tampered, &new);

        let what = format!("{name} --drop {var}");
        let ((exit, _, stopped), (new_code, new, blocked)) = both(&["--drop", var]);
        let waits = format!("error: `{var}` was dropped: ");
        let waiting = stopped.lines().find(|l| l.starts_with(&waits));
        let lines = waiting.map(str::to_string).into_iter().collect();
        let stopped = kept(&what, Record { exit, lines });
        assert_eq!(stopped.exit, new_code, "{what}: {stopped}\n{blocked}");
        let dropped = format!(" send {var}: DROPPED");
        assert!(new.lines().any(|l| l.ends_with(&dropped)), "{what}: {new}");
        if let Some(role) = stopped.lines.first() {
            let role = role.strip_prefix(&waits).unwrap();
            let role = role.strip_suffix(" cannot continue").unwrap();
            let blocks = format!("role `{role}` is blocked: `{var}` was never delivered");
            assert!(blocked.contains(&blocks), "{what}: {blocked}");
        }
    }
    1 + 2 * names.len()
}

#[test]
fn a_converted_root_traces_and_takes_faults_as_its_old_text() {
    let frozen = Frozen::read("run");
    let sessions = over_roots(|name| same_runs(&frozen, name));
    assert_eq!(sessions, frozen.records.len());
}

/// A report without its lines and gas, which differ between the generated text and direct
/// lowering. What was found, at how many checks and by which deliveries has to be the same.
fn without_places(report: &str) -> String {
    (report.lines())
        .map(|line| {
            if let Some((entry, trap)) = line.split_once(" at ")
                && line.contains(": crash on attacker input: ")
            {
                let fields = trap.rsplit_once(" (fields ").unwrap().1;
                return format!("{entry} (fields {fields}\n");
            }
            if line.contains(": timing signal: ") {
                return without_measures(line) + "\n";
            }
            format!("{line}\n")
        })
        .collect()
}

/// A timing finding without the numbers of its lines and gas. The number of rejections and their
/// session stay.
fn without_measures(finding: &str) -> String {
    let words: Vec<&str> = (finding.split(' '))
        .filter(|word| !word.ends_with("generated"))
        .collect();
    let shown = words.iter().enumerate().map(|(i, word)| {
        let counts = words.get(i + 1) == Some(&"rejections") || i > 0 && words[i - 1] == "session";
        let number = word.trim_matches(|c: char| "(),:".contains(c));
        if counts || number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
            word.trim_start_matches('(').to_string()
        } else {
            word.replace(number, "N")
        }
    });
    shown.collect::<Vec<_>>().join(" ")
}

/// The report of a campaign, or why a role cannot be fuzzed.
fn campaign((exit, report, why): (i32, String, String)) -> Record {
    let report = without_places(&report) + if exit == 3 { why.as_str() } else { "" };
    let lines = report.lines().map(str::to_string).collect();
    Record { exit, lines }
}

/// The number of campaigns that were compared.
fn same_fuzzing(frozen: &Frozen, name: &str) -> usize {
    let (old, new) = (&format!("{OLD_TEXTS}/{name}"), &format!("examples/{name}"));
    let text = std::fs::read_to_string(repo_root().join(old)).unwrap();
    let mut roles: Vec<&str> = (text.split("role ").skip(1))
        .filter_map(|rest| rest.split_once(" {").map(|(role, _)| role.trim()))
        .filter(|role| role.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .collect();
    roles.sort_unstable();
    roles.dedup();
    for &role in &roles {
        for unchecked in [&[][..], &["--unchecked"]] {
            let options = [&["--role", role][..], unchecked].concat();
            let what = format!("{name} {}", options.join(" "));
            let options = [&options[..], &["--iterations", "60"]].concat();
            let old = campaign(run(&[&["fuzz", old], &options[..]].concat()));
            let kept = (frozen.check(&what, &old)).unwrap_or_else(|e| panic!("{e}"));
            let (code, report, why) = run(&[&["fuzz", new, "--unified"], &options[..]].concat());
            let shown = format!("{what}: {why}");
            assert_eq!(*kept, campaign((code, report, why)), "{shown}");
        }
    }
    2 * roles.len()
}

#[test]
fn a_converted_root_fuzzes_as_its_old_text() {
    let frozen = Frozen::read("fuzz");
    let campaigns = over_roots(|name| same_fuzzing(&frozen, name));
    assert_eq!(campaigns, frozen.records.len());
    let has_report = |record: &&Record| record.exit != 3 && !record.lines.is_empty();
    let fuzzed = frozen.records.values().filter(has_report).count();
    assert!(fuzzed >= 100, "only {fuzzed} roles were fuzzed");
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
    let table = std::fs::read_to_string(repo_root().join("lib/lang/test-gas-isa2.txt")).unwrap();
    for (file, tests) in [("examples/lang/modmul256.mb", 5), ("lib/lang/sha256.mb", 4)] {
        let recorded: Vec<(String, u64)> = (table.lines())
            .filter_map(|line| {
                line.strip_prefix(file)?
                    .strip_prefix(": ")?
                    .rsplit_once(": ")
            })
            .map(|(name, gas)| (name.to_string(), gas.parse().unwrap()))
            .collect();
        assert_eq!(recorded.len(), tests, "{file}");
        let (code, old, _) = run(&["lower", "run-tests", file, "--profile", "default"]);
        assert_eq!(code, 0, "{old}");
        let (code, new, _) = run(&["test", file, "--unified"]);
        assert_eq!(code, 0, "{new}");
        assert_eq!(gas(&old, "compiled gas ", ")"), recorded, "{file}");
        assert_eq!(gas(&new, "gas ", ")"), recorded, "{file}");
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
