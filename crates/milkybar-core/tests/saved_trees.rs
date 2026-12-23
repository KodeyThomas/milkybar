#[path = "common/errors.rs"]
mod errors;
#[path = "common/trees.rs"]
mod trees;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_core::group::{Profile, twin};
use milkybar_core::parser::parse_str;
use milkybar_core::{ast, span};
use sha2::{Digest, Sha256};
use trees::{Entry, TAGS, entries, read, write};

const SAVED: &str = include_str!("trees/legacy.txt");
const INPUTS: &str = include_str!("inputs.txt");
const END: &str = "\n%%%%\n";

fn digest(source: &str) -> String {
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

/// Each old text, each example that the legacy parser reads, their secp256k1 twins and each
/// recorded input, without repeated texts.
fn sources() -> Vec<(String, String)> {
    let old = files("crates/milkybar-cli/tests/conversion");
    let examples = (files("examples").into_iter())
        .filter(|(_, text)| parse_str(text).is_ok())
        .map(|(name, text)| (format!("examples/{name}"), text))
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

/// What `tests/trees` has to hold for a source for as long as the legacy parser exists.
fn saved(source: &str) -> String {
    match parse_str(source) {
        Ok(tree) => write(&tree),
        Err(errors) => format!("refused {}", errors[0].code),
    }
}

#[test]
fn every_saved_tree_is_the_one_of_the_legacy_parser() {
    let (sources, entries) = (sources(), entries(SAVED));
    let mut differences = Vec::new();
    for ((name, source), entry) in sources.iter().zip(&entries) {
        let (sha256, text) = (digest(source), saved(source));
        if (entry.name, entry.sha256, entry.text) != (name.as_str(), &*sha256, &*text) {
            differences.push(format!("== {name} {sha256}\n{text}"));
            continue;
        }
        let same = entry.tree() == parse_str(source).ok();
        assert!(same, "{name} {sha256} reads as another tree");
    }
    assert!(
        differences.is_empty(),
        "{} of {} entries differ from the legacy parser. Explain them, and never replace an entry \
         to remove a difference. The first ones must be:\n{}",
        differences.len(),
        sources.len(),
        differences[..differences.len().min(5)].join("\n")
    );
    assert_eq!(sources.len(), entries.len());
}

#[test]
fn write_the_errors_of_each_refused_text() {
    let mut text = String::new();
    for (name, source) in sources() {
        if let Err(errors) = parse_str(&source) {
            text += &format!(
                "== {name} {}\n{}\n",
                digest(&source),
                errors::write(&errors)
            );
        }
    }
    let records = PathBuf::from(std::env::var_os("RECORDS").expect("RECORDS"));
    fs::write(records.join("errors.txt"), text).unwrap();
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
