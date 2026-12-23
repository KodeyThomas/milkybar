#[allow(dead_code)]
#[path = "../../milkybar-cli/tests/common/frontend.rs"]
mod frontend;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::collections::HashMap;

use frontend::settle;
use milkybar_core::ast::{BindingKind, Protocol, RoleItem};
use milkybar_core::span::{self, Severity};
use milkybar_core::{analyzer, ast};
use milkybar_lang::{Diagnostic, codes};
use milkybar_source::{Column, line_col};
use sha2::{Digest, Sha256};
use trees::entries;

const TREES: &str = include_str!("../../milkybar-core/tests/trees/legacy.txt");
const INPUTS: &str = include_str!("../../milkybar-core/tests/inputs.txt");
const END: &str = "\n%%%%\n";
const REFUSED: &str = include_str!("refused_inputs.txt");
const TEXTS: &str = include_str!("core_inputs/texts.txt");
const ROOT: &str = "main.mb";

mod common {
    use std::path::{Path, PathBuf};

    pub fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
}

/// A recorded protocol whose tree the analyzer refuses, and its unified text, with the first error
/// of each.
struct Refused<'a> {
    sha256: &'a str,
    legacy: &'a str,
    unified: &'a str,
    text: &'a str,
}

fn refused() -> Vec<Refused<'static>> {
    let sections = REFUSED.strip_prefix("== ").expect("a first section");
    let sections = sections.strip_suffix('\n').expect("a last line");
    (sections.split("\n== "))
        .map(|section| {
            let mut parts = section.splitn(4, '\n');
            let mut next = || parts.next().expect("a digest, two results and a text");
            Refused {
                sha256: next(),
                legacy: next(),
                unified: next(),
                text: next(),
            }
        })
        .collect()
}

/// The first error of the analyzer that is not about secrecy, with its bytes in the source.
fn legacy_refusal(tree: &Protocol) -> Option<String> {
    let errors = analyzer::analyze(tree);
    (errors.iter())
        .find(|d| d.severity == Severity::Error && !codes::is_secrecy(d.code))
        .map(|d| format!("{} {}:{}", d.code, d.span.start, d.span.end))
}

/// The first error that is not about secrecy, with its place and the code there.
fn unified_refusal(text: &str) -> String {
    let shown = |d: &Diagnostic| {
        let (line, column) = line_col(text, d.span.start, Column::Char);
        let at = text.get(d.span.start..d.span.end).unwrap_or_default();
        let at = at.lines().next().unwrap_or_default();
        format!("{} {line}:{column} {at}", d.code)
    };
    match settle(ROOT, text) {
        Err(missing) => shown(&missing),
        Ok(Err(errors)) => (errors.iter())
            .find(|d| !codes::is_secrecy(d.code) && d.severity == milkybar_lang::Severity::Error)
            .map_or_else(|| "accepted".into(), shown),
        Ok(Ok(program)) => {
            let plan = program.plan().expect("a protocol has a plan");
            let missing = plan.unrepresented.first();
            missing.map_or_else(
                || "accepted".into(),
                |m| format!("unrepresented {}", m.construct),
            )
        }
    }
}

fn trees() -> HashMap<&'static str, Protocol> {
    (entries(TREES).iter())
        .filter(|entry| entry.name == "input")
        .filter_map(|entry| Some((entry.sha256, entry.tree()?)))
        .collect()
}

/// Only the analyzer refuses these: a role without a value can check something, and an integer can
/// be compared with another one. No engine judges that comparison.
const NOT_REFUSED: [(&str, &str); 3] = [
    ("M0227", "unrepresented `<`"),
    ("M1001", "accepted"),
    ("M1001", "accepted"),
];

#[test]
fn every_refused_tree_has_a_unified_text_with_its_listed_refusal() {
    let trees = trees();
    let mut left: HashMap<_, _> = (trees.iter())
        .filter_map(|(sha256, tree)| Some((*sha256, legacy_refusal(tree)?)))
        .collect();
    let (mut wrong, mut not_refused) = (Vec::new(), Vec::new());
    for case in &refused() {
        let legacy = left.remove(case.sha256);
        assert_eq!(legacy.as_deref(), Some(case.legacy), "{}", case.sha256);
        let found = unified_refusal(case.text);
        if found != case.unified {
            wrong.push(format!("{found}, not {}\n{}", case.unified, case.text));
        }
        if case.unified == "accepted" || case.unified.starts_with("unrepresented") {
            let (code, _) = case.legacy.split_once(' ').expect("a code");
            not_refused.push((code, case.unified));
        }
    }
    not_refused.sort_unstable();
    assert_eq!(not_refused, NOT_REFUSED);
    assert!(left.is_empty(), "without a unified text: {left:?}");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// How many texts are written by hand, because the converter refuses an empty role block and a
/// comparison between literals. Such a check is `assert true` or `assert false` in them.
const WRITTEN: usize = 8;

#[test]
fn the_unified_text_of_a_refused_tree_is_its_converted_source() {
    let sources: HashMap<String, &str> = (INPUTS.split_terminator(END))
        .map(|source| {
            let digest = Sha256::digest(source);
            let sha256 = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            (sha256, source)
        })
        .collect();
    let mut written = 0;
    for case in &refused() {
        match milkybar_convert::convert(sources[case.sha256]) {
            Ok(text) => assert_eq!(text.trim_end(), case.text, "{}", case.sha256),
            Err(milkybar_convert::Error::Unconvertible(_)) => written += 1,
            Err(error) => panic!("{error:?}: {}", case.sha256),
        }
    }
    assert_eq!(written, WRITTEN);
}

/// `core_inputs.rs` respells five of these protocols before it compares them, so their sources have
/// no kept text.
#[test]
fn the_unified_text_of_a_refused_tree_is_its_kept_text() {
    let kept: HashMap<_, _> = (entries(TEXTS).into_iter())
        .map(|entry| (entry.sha256, entry.text))
        .collect();
    let (mut same, mut unconvertible, mut respelled) = (0, 0, 0);
    for case in &refused() {
        match kept.get(case.sha256) {
            Some(text) if text.starts_with("unconvertible ") => unconvertible += 1,
            Some(text) => {
                assert_eq!(*text, case.text, "{}", case.sha256);
                same += 1;
            }
            None => respelled += 1,
        }
    }
    assert_eq!((same, unconvertible, respelled), (126, 3, 5));
}

/// The engine reads these trees as they are: what a role knows here stays a secret.
#[test]
fn a_known_value_that_is_not_public_keeps_its_kind_and_is_refused() {
    let trees = trees();
    let mut found = 0;
    for case in &refused() {
        if !case.legacy.starts_with("M0306 ") {
            continue;
        }
        found += 1;
        let tree = &trees[case.sha256];
        let is_known = |owner: &str, var: &str| {
            let mut items = tree.roles.iter().flat_map(|role| &role.items);
            items.any(|item| {
                matches!(item, RoleItem::Knows(k) if k.owner.name == owner && k.var.name == var)
            })
        };
        let mut kinds = (tree.roles.iter()).flat_map(|role| {
            let bindings = role.items.iter().filter_map(|item| match item {
                RoleItem::Binding(b) if is_known(&role.name.name, &b.name.name) => Some(b.kind),
                _ => None,
            });
            bindings.collect::<Vec<_>>()
        });
        let is_hidden = |kind| matches!(kind, BindingKind::Secret | BindingKind::Let);
        assert!(kinds.any(is_hidden), "{}", case.text);
        assert!(case.unified.starts_with(codes::EFFECT), "{}", case.unified);
    }
    assert_eq!(found, 11);
}
