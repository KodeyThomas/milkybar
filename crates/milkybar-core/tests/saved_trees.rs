#[path = "common/errors.rs"]
mod errors;
#[path = "common/trees.rs"]
mod trees;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_core::group::{Profile, twin};
use milkybar_core::{ast, span};
use sha2::{Digest, Sha256};
use trees::{Entry, TAGS, entries, read, write};

const SAVED: &str = include_str!("trees/legacy.txt");
const INPUTS: &str = include_str!("inputs.txt");
const END: &str = "\n%%%%\n";
const ERRORS: &str = include_str!("kept/errors.txt");
const SOURCES: &str = include_str!("kept/sources.txt");
const TREES: &str = include_str!("kept/trees.txt");
const MUTATED: &str = include_str!("kept/mutated.txt");
const MUTATED_SOURCES: &str = include_str!("kept/mutated_sources.txt");

fn digest(source: impl AsRef<[u8]>) -> String {
    let digest = Sha256::digest(source);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The text of every `.mb` file below `dir`, by its path there.
fn files(dir: &str) -> Vec<(String, String)> {
    let dir = (Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).join(dir);
    let mut found = Vec::new();
    let mut waiting: Vec<PathBuf> = vec![dir.clone()];
    while let Some(next) = waiting.pop() {
        for entry in fs::read_dir(next).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                waiting.push(path);
            } else if path.extension().is_some_and(|e| e == "mb") {
                let name = path.strip_prefix(&dir).unwrap().to_str().unwrap();
                found.push((name.replace('\\', "/"), fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found.sort();
    found
}

/// Each old text, each example with a saved tree, their secp256k1 twins and each recorded input,
/// without repeated texts.
fn sources() -> Vec<(String, String)> {
    let old = files("crates/milkybar-cli/tests/conversion");
    let entries = entries(SAVED);
    let saved: HashSet<&str> = entries.iter().map(|entry| entry.name).collect();
    let examples = (files("examples").into_iter())
        .map(|(name, text)| (format!("examples/{name}"), text))
        .filter(|(name, _)| saved.contains(name.as_str()))
        .collect();
    let with_twins = |texts: Vec<(String, String)>| {
        let twins: Vec<_> = (texts.iter())
            .filter_map(|(name, text)| {
                let twin = twin(text, Profile::SECP256K1)?;
                Some((format!("{name}@secp256k1"), twin))
            })
            .collect();
        texts.into_iter().chain(twins)
    };
    let inputs = INPUTS.split_terminator(END);
    let inputs = inputs.map(|text| ("input".to_string(), text.to_string()));
    let mut seen = HashSet::new();
    (with_twins(old).chain(with_twins(examples)).chain(inputs))
        .filter(|(_, text)| seen.insert(digest(text)))
        .collect()
}

fn expect_sources<'a>(entries: &[Entry<'_>], sources: impl Iterator<Item = (&'a str, &'a str)>) {
    let mut entries = entries.iter();
    for (name, source) in sources {
        let entry = entries.next().expect("an entry for each text");
        let expected = (name, &*digest(source));
        assert_eq!((entry.name, entry.sha256), expected, "the text has changed");
        if let Some(tree) = entry.tree() {
            assert_eq!(write(&tree), entry.text, "{name}");
        }
    }
    assert!(entries.next().is_none(), "an entry without a text");
}

#[test]
fn every_saved_tree_is_of_its_text() {
    let sources = sources();
    let sources = sources.iter().map(|(name, text)| (&**name, &**text));
    expect_sources(&entries(SAVED), sources);
}

#[test]
fn every_kept_tree_is_of_its_text() {
    for (trees, sources) in [(TREES, SOURCES), (MUTATED, MUTATED_SOURCES)] {
        let entries = entries(trees);
        let names = entries.iter().map(|entry| entry.name);
        expect_sources(&entries, names.zip(sources.split_terminator(END)));
        assert_eq!(entries.len(), sources.split_terminator(END).count());
    }
}

#[test]
fn every_refused_text_has_its_errors() {
    let (saved, kept) = (entries(SAVED), entries(ERRORS));
    let refused: Vec<_> = (saved.iter())
        .filter_map(|entry| {
            Some((
                entry.name,
                entry.sha256,
                entry.text.strip_prefix("refused ")?,
            ))
        })
        .collect();
    let first = |entry: &Entry<'static>| errors::read(entry.text)[0].code;
    let kept: Vec<_> = (kept.iter())
        .map(|entry| (entry.name, entry.sha256, first(entry)))
        .collect();
    assert_eq!(kept, refused);
}

#[test]
fn the_kept_files_have_their_recorded_digests() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/kept");
    let provenance = fs::read_to_string(directory.join("provenance.txt")).unwrap();
    let listed: Vec<_> = (provenance.lines())
        .filter_map(|line| line.trim_start().split_once("  "))
        .filter(|(sha256, _)| sha256.len() == 64)
        .map(|(sha256, file)| (sha256.to_string(), file))
        .collect();
    let found = [
        "errors.txt",
        "expressions.txt",
        "generated.txt",
        "mutated.txt",
        "mutated_sources.txt",
        "sources.txt",
        "trees.txt",
    ]
    .map(|file| (digest(fs::read(directory.join(file)).unwrap()), file));
    assert_eq!(listed, found);
}

#[test]
fn the_saved_trees_use_every_kind_of_node() {
    let words: HashSet<&str> = (SAVED.lines())
        .filter(|line| !line.starts_with("== "))
        .flat_map(|line| line.split([' ', '[', ']', '+']))
        .collect();
    let unused: Vec<_> = TAGS.iter().filter(|tag| !words.contains(**tag)).collect();
    assert!(unused.is_empty(), "{unused:?}");
}

#[test]
fn a_damaged_tree_is_not_read() {
    let entries = entries(SAVED);
    let is_schnorr = |entry: &&Entry| entry.name == "goals/schnorr.mb";
    let text = entries.iter().find(is_schnorr).unwrap().text;
    let tree = read(text).unwrap();
    assert_eq!(write(&tree), text);
    for (from, to) in [
        ("Binding Secret", "Binding Hidden"),
        ("Binding Secret", "Secret"),
        ("Binding Secret false", "Binding Secret"),
        ("\"Prover\"", "\"Prover"),
        (":", " "),
    ] {
        assert!(text.contains(from), "{from}");
        assert!(read(&text.replacen(from, to, 1)).is_err(), "{to}");
    }
    let (cut, _) = text.rsplit_once('\n').unwrap();
    assert!(read(cut).is_err());
    assert!(read(&format!("{text} 1")).is_err());
    let public = read(&text.replacen("Binding Secret", "Binding Public", 1)).unwrap();
    assert_ne!(public, tree);
}
