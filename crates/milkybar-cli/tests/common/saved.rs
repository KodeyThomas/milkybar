use std::collections::HashMap;
use std::sync::LazyLock;

use milkybar_proto::manifest::sha256_hex;

use crate::meaning::{Finding, Legacy};
use crate::trees::{Entry, entries};

const EXAMPLES: &str = include_str!("../../../milkybar-core/tests/trees/legacy.txt");
const INLINE: &str = include_str!("../inline/trees.txt");
const REFUSALS: &str = include_str!("../frozen/refusals.txt");

static TREES: LazyLock<HashMap<&str, Entry<'static>>> = LazyLock::new(|| {
    (entries(EXAMPLES).into_iter().chain(entries(INLINE)))
        .map(|entry| (entry.sha256, entry))
        .collect()
});

/// The errors of each source that the legacy parser refuses.
static ERRORS: LazyLock<HashMap<&str, Vec<&'static str>>> = LazyLock::new(|| {
    let sections = REFUSALS.strip_prefix("== ").expect("a first section");
    (sections.split("\n== "))
        .map(|section| {
            let (head, errors) = section.split_once('\n').expect("an error");
            let (name, _) = head.split_once(": ").expect("an exit");
            (name, errors.lines().collect())
        })
        .collect()
});

#[allow(dead_code)]
pub fn refused() -> impl Iterator<Item = &'static str> {
    ERRORS.keys().copied()
}

/// What the legacy frontend made of `source`, from its saved tree or its saved errors.
pub fn legacy(name: &str, source: String) -> Legacy {
    let sha256 = sha256_hex(source.as_bytes());
    let entry = (TREES.get(sha256.as_str())).unwrap_or_else(|| panic!("{name} has no saved tree"));
    if let Some(tree) = entry.tree() {
        return Legacy::new(source, tree);
    }
    let errors = ERRORS
        .get(name)
        .unwrap_or_else(|| panic!("{name} has no saved errors"));
    let errors: Vec<_> = errors.iter().map(|line| Finding::saved(line)).collect();
    let old = Legacy::refused(source, errors);
    let code = entry.text.strip_prefix("refused ");
    assert_eq!(old.refusal(), code, "{name}");
    old
}
