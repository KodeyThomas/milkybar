//! The protocols of `tests/inline`, which hold what no example combines. `legacy/` has the text of
//! each for the legacy parser, and `trees.txt` its tree.

mod common;
#[path = "common/expression.rs"]
mod expression;
#[path = "common/frontend.rs"]
mod frontend;
#[path = "common/frozen.rs"]
mod frozen;
#[path = "common/generated.rs"]
mod generated;
#[path = "common/input.rs"]
mod input;
#[path = "common/judge.rs"]
mod judge;
#[path = "common/meaning.rs"]
mod meaning;
#[path = "common/saved.rs"]
mod saved;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::collections::BTreeSet;
use std::path::Path;

use common::{protocol_files, repo_root};
use frontend::{Settled, settle};
use frozen::Frozen;
use judge::judge_all;
use meaning::{Difference, Legacy, compare, schedule};
use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackOptions, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{ast, span};
use milkybar_proto::plan::Program;

const DIR: &str = "crates/milkybar-cli/tests/inline";
const STATELESS: &str = "stateless.mb";

fn read(path: impl AsRef<Path>) -> String {
    let path = repo_root().join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text(name: &str) -> String {
    read(format!("{DIR}/{name}"))
}

/// The names of the protocols that both frontends run.
fn accepted(sessions: &Frozen) -> Vec<&str> {
    let names = sessions.records.keys();
    names.filter_map(|n| n.strip_prefix("inline/")).collect()
}

fn refused() -> Vec<String> {
    let names = protocol_files(&repo_root().join(DIR).join("refused"));
    names.iter().map(|name| format!("refused/{name}")).collect()
}

fn legacy(sessions: &Frozen, name: &str) -> Legacy {
    let key = format!("inline/{name}");
    let old = saved::legacy(&key, text(&format!("legacy/{name}")));
    match sessions.records.get(&key) {
        Some(kept) => old.with_sessions(kept.lines.clone()),
        None => old,
    }
}

fn settled(name: &str, text: &str) -> Settled {
    settle(name, text).unwrap_or_else(|d| panic!("{name}: {}", d.message))
}

fn program(name: &str, text: &str) -> Program {
    settled(name, text).unwrap_or_else(|errors| panic!("{name}: {errors:?}"))
}

fn differences(sessions: &Frozen, name: &str, text: &str, is_accepted: bool) -> Vec<String> {
    let settled = settled(name, text);
    let found = compare(name, &legacy(sessions, name), text, &settled);
    let wrong = (settled.is_ok() != is_accepted)
        .then(|| format!("{name}: accepted: {}, not {is_accepted}", settled.is_ok()));
    (found.iter().map(Difference::to_string))
        .chain(wrong)
        .collect()
}

#[test]
fn every_inline_protocol_has_both_texts_and_is_compared() {
    let sessions = Frozen::read("sessions");
    let found = protocol_files(&repo_root().join(DIR)).into_iter();
    let (old, new): (BTreeSet<_>, BTreeSet<_>) = found.partition(|n| n.starts_with("legacy/"));
    let old: BTreeSet<_> = old
        .iter()
        .filter_map(|n| n.strip_prefix("legacy/"))
        .collect();
    let refused = refused();
    let compared: BTreeSet<_> = (accepted(&sessions).into_iter())
        .chain(refused.iter().map(String::as_str))
        .chain([STATELESS])
        .collect();
    assert_eq!(old, new.iter().map(String::as_str).collect());
    assert_eq!(old, compared);
    assert_eq!((refused.len(), compared.len()), (9, 22));
}

#[test]
fn a_converted_inline_protocol_keeps_its_meaning() {
    let sessions = Frozen::read("sessions");
    let found = judge_all(&accepted(&sessions), |name| {
        differences(&sessions, name, &text(name), true)
    });
    let found: Vec<_> = found.into_iter().flatten().collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_refused_inline_protocol_is_refused_with_the_paired_error() {
    let sessions = Frozen::read("sessions");
    let found = judge_all(&refused(), |name| {
        differences(&sessions, name, &text(name), false)
    });
    let found: Vec<_> = found.into_iter().flatten().collect();
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn a_changed_inline_protocol_has_another_schedule_and_other_sessions() {
    let sessions = Frozen::read("sessions");
    let (name, relay) = ("relay.mb", text("relay.mb"));
    let original = program(name, &relay);
    let sequence = &original.plan().unwrap().sequence;
    let names: Vec<_> = (sequence.messages.iter())
        .map(|m| &sequence.bindings[m.source].name)
        .collect();
    assert_eq!(names, ["start", "seed", "on", "off", "again"]);

    for (from, to) in [
        (
            "A -> B: on;\n        A -> B: off;",
            "A -> B: off;\n        A -> B: on;",
        ),
        ("B -> A: again;", "B -> A: again; reveal B -> A: k;"),
        ("secret k = false", "secret k = random(Bytes<32>)"),
        ("verify B {", "verify A {"),
    ] {
        assert_eq!(relay.matches(from).count(), 1, "{from}");
        let changed = relay.replace(from, to);
        let program = program(name, &changed);
        let after = schedule(&program.plan().unwrap().sequence);
        assert_ne!(schedule(sequence), after, "{to}");
        let found = compare(name, &legacy(&sessions, name), &changed, &Ok(program));
        let stages: Vec<_> = found.iter().map(|difference| difference.stage).collect();
        assert!(
            stages.contains(&"run") && stages.contains(&"vm"),
            "{to}: {found:?}"
        );
    }
}

/// Its roles have no values, which only the legacy frontend refuses, so it has no session there.
#[test]
fn c113_c114_a_converted_protocol_keeps_its_verification() {
    let sessions = Frozen::read("sessions");
    let old = legacy(&sessions, STATELESS);
    assert_eq!(old.refusal(), Some("M1001"));
    let lines = |text: &str| schedule(&program(STATELESS, text).plan().unwrap().sequence).lines();
    let stateless = text(STATELESS);
    let expected = [
        "entry of B: Verify, receives 0, draws 0",
        "entry of A: Verify, receives 0, draws 0",
    ];
    assert_eq!(lines(&stateless), expected);
    let changed = stateless.replace("    verify A {}\n", "");
    assert_ne!(changed, stateless);
    assert_eq!(lines(&changed), expected[..1]);
    let changed = stateless.replace("    verify A {}\n", "    verify A {}\n\n    verify B {}\n");
    assert_ne!(changed, stateless);
    assert_eq!(lines(&changed), expected);

    for name in ["whole_checks.mb", "whole_check_of_a_secret.mb"] {
        assert!(accepted(&sessions).contains(&name), "{name}");
        let found = differences(&sessions, name, &text(name), true);
        assert!(found.is_empty(), "{}", found.join("\n"));
    }
}

#[test]
fn a_protocol_over_state_keeps_its_verdicts() {
    let verdicts = |protocol: &Protocol| -> Vec<_> {
        let mut rng = Sha256CtrDrbg::new([7; 32]);
        let report = attack(protocol, &AttackOptions::default(), &mut rng).unwrap();
        (report.results.iter())
            .map(|result| format!("{} {:?}", result.goal, result.verdict))
            .collect()
    };
    for name in ["ratchet", "sequence", "sequence_unchecked"] {
        let path = format!("examples/state/{name}.mb");
        let source = read(&path);
        let old = saved::legacy(&path, source.clone());
        let before = verdicts(old.tree().expect("a tree"));
        assert!(!before.is_empty(), "{path}");
        let program = program(&path, &source);
        let input = &program.plan().unwrap().engine_input;
        assert_eq!(before, verdicts(input), "{path}");
    }
}

#[test]
fn the_legacy_generator_still_gives_the_kept_sessions_of_each_inline_protocol() {
    let sessions = Frozen::read("sessions");
    let failures = judge_all(&accepted(&sessions), |name| {
        let key = format!("inline/{name}");
        let kept = sessions.get(&key).expect("a record");
        assert_eq!(kept.exit, 0, "{name}");
        let old = saved::legacy(&key, text(&format!("legacy/{name}")));
        let compared = generated::same_as_kept(&old, Some(&kept.lines));
        (compared.err()).map(|difference| format!("{name}: {difference}"))
    });
    let failures: Vec<_> = failures.into_iter().flatten().collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
