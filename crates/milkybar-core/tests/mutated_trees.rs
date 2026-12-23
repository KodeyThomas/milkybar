#[path = "common/trees.rs"]
mod trees;

use std::collections::BTreeSet;
use std::ops::Range;
use std::panic::catch_unwind;

use milkybar_core::analyzer::analyze;
use milkybar_core::ast::Protocol;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{ast, span};
use rand_core::RngCore;
use trees::{entries, read};

const SAVED: &str = include_str!("trees/legacy.txt");
const MUTATED: &str = include_str!("kept/mutated.txt");
const SOURCES: &str = include_str!("kept/mutated_sources.txt");
const END: &str = "\n%%%%\n";

/// The codes that the mutated trees had 20 times or more when this list was written.
const REACHED: [&str; 29] = [
    "M0107", "M0205", "M0208", "M0209", "M0210", "M0222", "M0226", "M0227", "M0301", "M0302",
    "M0303", "M0304", "M0306", "M0401", "M0402", "M0403", "M0404", "M0405", "M0501", "M0502",
    "M0503", "M0504", "M0506", "M0507", "M0508", "M0509", "M0601", "M0704", "M0801",
];

/// Each error and warning of the analyzer with the first line of the text there.
fn findings(source: &str, tree: &Protocol) -> String {
    let shown = (analyze(tree).iter())
        .map(|d| {
            let at = source.get(d.span.start..d.span.end).unwrap_or_default();
            format!("{} `{}`", d.code, at.lines().next().unwrap_or_default())
        })
        .collect::<Vec<_>>();
    if shown.is_empty() {
        return "accepted".into();
    }
    shown.join("; ")
}

/// The name of an entry is what the analyzer found in the tree that the legacy parser gave.
#[test]
fn a_mutated_protocol_has_its_kept_findings_at_their_places() {
    for (entry, source) in entries(MUTATED).iter().zip(SOURCES.split_terminator(END)) {
        let tree = entry.tree().expect("a tree");
        assert_eq!(findings(source, &tree), entry.name, "{source}");
    }
}

/// The words of a saved tree: a string, a bracket, the mark of an optional value or a plain word.
fn words(text: &str) -> Vec<&str> {
    let mut words = Vec::new();
    let mut rest = text.trim_start();
    while let Some(first) = rest.chars().next() {
        let end = match first {
            '"' => {
                let mut is_escaped = false;
                let end = rest[1..].find(|c| {
                    let is_end = c == '"' && !is_escaped;
                    is_escaped = c == '\\' && !is_escaped;
                    is_end
                });
                end.expect("the end of a string") + 2
            }
            '[' | ']' | '+' | '-' => 1,
            _ => rest.find([' ', '\n', ']']).unwrap_or(rest.len()),
        };
        let (word, after) = rest.split_at(end);
        words.push(word);
        rest = after.trim_start();
    }
    words
}

fn below(rng: &mut Sha256CtrDrbg, n: usize) -> usize {
    rng.next_u32() as usize % n
}

/// The places between two nodes, since each node ends with its span.
fn cuts(words: &[&str]) -> Vec<usize> {
    let is_span = |word: &str| word.starts_with(|c: char| c.is_ascii_digit()) && word.contains(':');
    (1..words.len())
        .filter(|&at| words[at - 1] == "[" || is_span(words[at - 1]))
        .collect()
}

/// Gives a word another word of the tree, or replaces up to three nodes with up to three others.
/// Most results are no tree.
fn mutated(words: &[&str], rng: &mut Sha256CtrDrbg) -> Option<Protocol> {
    let mut words = words.to_vec();
    if rng.next_u32().is_multiple_of(2) {
        let at = 1 + below(rng, words.len() - 1);
        let from = 1 + below(rng, words.len() - 1);
        if words[at - 1] == "String" || words[from - 1] == "String" {
            return None;
        }
        words[at] = words[from];
    } else {
        let cuts = cuts(&words);
        let mut nodes = || -> Range<usize> {
            let first = below(rng, cuts.len());
            let last = (first + below(rng, 4)).min(cuts.len() - 1);
            cuts[first]..cuts[last]
        };
        let (old, new) = (nodes(), nodes());
        let new = words[new].to_vec();
        words.splice(old, new);
    }
    read(&words.join(" ")).ok()
}

/// The unified frontend gives the analyzer only well-typed trees, so no program reaches most of its
/// errors.
#[test]
fn a_mutated_tree_never_stops_the_analyzer() {
    let saved = entries(SAVED);
    let saved: Vec<_> = (saved.iter())
        .filter(|entry| entry.tree().is_some())
        .map(|entry| (entry.name, words(entry.text)))
        .collect();
    let mut rng = Sha256CtrDrbg::new([0x6d; 32]);
    let (mut trees, mut codes) = (0, BTreeSet::new());
    while trees < 5000 {
        let (name, words) = &saved[below(&mut rng, saved.len())];
        let Some(tree) = mutated(words, &mut rng) else {
            continue;
        };
        trees += 1;
        let found = catch_unwind(|| analyze(&tree));
        let found = found.unwrap_or_else(|_| panic!("{name}:\n{}", trees::write(&tree)));
        codes.extend(found.iter().map(|d| d.code));
    }
    let missing: Vec<_> = REACHED.iter().filter(|c| !codes.contains(**c)).collect();
    assert!(missing.is_empty(), "{missing:?} not in {codes:?}");
}
