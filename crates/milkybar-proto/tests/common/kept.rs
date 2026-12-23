//! What the legacy parser and the converter made of the protocols that `core_inputs.rs` compares.

use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use milkybar_proto::manifest::sha256_hex;

use crate::meaning::{Finding, Legacy};
use crate::trees::{Entry, entries};

const EXAMPLES: &str = include_str!("../../../milkybar-core/tests/trees/legacy.txt");
const RESPELLED: &str = include_str!("../core_inputs/trees.txt");
const TEXTS: &str = include_str!("../core_inputs/texts.txt");
const ERRORS: &str = include_str!("../core_inputs/errors.txt");

type Kept = LazyLock<HashMap<&'static str, Entry<'static>>>;

fn by_digest(files: &[&'static str]) -> HashMap<&'static str, Entry<'static>> {
    (files.iter().copied().flat_map(entries))
        .map(|entry| (entry.sha256, entry))
        .collect()
}

static TREES: Kept = LazyLock::new(|| by_digest(&[EXAMPLES, RESPELLED]));
static CONVERTED: Kept = LazyLock::new(|| by_digest(&[TEXTS]));
static REFUSALS: Kept = LazyLock::new(|| by_digest(&[ERRORS]));

/// A protocol that the legacy parser reads.
pub struct Pair {
    pub old: Legacy,
    /// The converted text, or what has no unified form.
    pub text: Result<String, String>,
}

/// The kept pair of `source`, or nothing if the legacy parser cannot read it.
pub fn pair(source: &str) -> Option<Pair> {
    let sha256 = sha256_hex(source.as_bytes());
    let find = |kept: &'static Kept| {
        let entry = kept.get(sha256.as_str());
        entry.unwrap_or_else(|| panic!("no kept entry {sha256} of\n{source}"))
    };
    let converted = find(&CONVERTED).text;
    if converted == "syntax" {
        return None;
    }
    let old = match find(&TREES).tree() {
        Some(tree) => Legacy::new(source.into(), tree),
        None => {
            let errors = find(&REFUSALS).text.lines().map(Finding::saved);
            Legacy::refused(source.into(), errors.collect())
        }
    };
    let text = match converted.strip_prefix("unconvertible ") {
        Some(construct) => Err(construct.into()),
        None => Ok(format!("{converted}\n")),
    };
    Some(Pair { old, text })
}

/// Requires one text for each of `sources`, and no entry that belongs to none of them.
pub fn expect_only<'a>(sources: impl Iterator<Item = &'a str>) {
    let sources: BTreeSet<_> = sources.map(|s| sha256_hex(s.as_bytes())).collect();
    let texts: BTreeSet<_> = CONVERTED.keys().map(|k| (*k).to_string()).collect();
    assert_eq!(texts, sources);
    for file in [RESPELLED, ERRORS] {
        for entry in entries(file) {
            let (name, sha256) = (entry.name, entry.sha256);
            assert!(sources.contains(sha256), "{name} {sha256} is not compared");
        }
    }
}
