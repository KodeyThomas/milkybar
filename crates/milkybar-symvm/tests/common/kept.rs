//! What the VM engine gave for the code of the legacy generator. `tests/expected/provenance.txt`
//! says where the file comes from. No test writes it.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub struct Kept {
    /// The generator had no code for the VM, as for an ECDSA signature.
    pub is_refused: bool,
    pub has_summary: bool,
    pub has_runs: bool,
    pub verdicts: Vec<(String, &'static str)>,
}

/// By the path below `examples`, with `@secp256k1` for a twin, or by the name in `direct.rs`.
pub static GENERATED: LazyLock<BTreeMap<&'static str, Kept>> = LazyLock::new(|| {
    let text = include_str!("../expected/generated.txt");
    let sections = text.strip_prefix("== ").expect("a first section");
    sections.split("\n== ").map(section).collect()
});

fn section(text: &'static str) -> (&'static str, Kept) {
    let mut lines = text.lines();
    let name = lines.next().expect("a name");
    let mut kept = Kept {
        is_refused: false,
        has_summary: true,
        has_runs: true,
        verdicts: Vec::new(),
    };
    for line in lines {
        match line {
            "refused" => kept.is_refused = true,
            "no summary" => kept.has_summary = false,
            "no runs" => kept.has_runs = false,
            _ => {
                let (verdict, goal) = line.split_once(' ').expect("a verdict and its goal");
                kept.verdicts.push((goal.to_string(), verdict));
            }
        }
    }
    (name, kept)
}

const TWIN: &str = "@secp256k1";

fn expect(ran: &BTreeSet<&str>, is_expected: impl Fn(&str) -> bool) {
    let missing: Vec<_> = (GENERATED.iter())
        .filter(|(name, kept)| !kept.is_refused && is_expected(name))
        .map(|(name, _)| format!("examples/{name}"))
        .filter(|path| !ran.contains(path.as_str()))
        .collect();
    assert!(missing.is_empty(), "the generator ran {missing:?}");
}

/// Requires each example that the generator had code for.
pub fn expect_examples(ran: &BTreeSet<&str>) {
    expect(ran, |name| name.ends_with(".mb"));
}

/// Requires each example that the generator had code for, and each secp256k1 twin.
pub fn expect_examples_and_twins(ran: &BTreeSet<&str>) {
    expect(ran, |name| {
        name.strip_suffix(TWIN).unwrap_or(name).ends_with(".mb")
    });
}
