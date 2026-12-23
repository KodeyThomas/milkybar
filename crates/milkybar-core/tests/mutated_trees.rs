#[path = "common/trees.rs"]
mod trees;

use std::collections::BTreeMap;
use std::ops::Range;
use std::panic::catch_unwind;

use milkybar_core::analyzer::analyze;
use milkybar_core::ast::Protocol;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{ast, span};
use rand_core::RngCore;
use trees::{entries, read};

const SAVED: &str = include_str!("trees/legacy.txt");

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
    let (mut trees, mut codes) = (0, BTreeMap::new());
    while trees < 5000 {
        let (name, words) = &saved[below(&mut rng, saved.len())];
        let Some(tree) = mutated(words, &mut rng) else {
            continue;
        };
        trees += 1;
        let found = catch_unwind(|| analyze(&tree));
        let found = found.unwrap_or_else(|_| panic!("{name}:\n{}", trees::write(&tree)));
        for d in &found {
            *codes.entry(d.code).or_insert(0) += 1;
        }
    }
    println!("tree mutations reach {} codes: {codes:?}", codes.len());
}
