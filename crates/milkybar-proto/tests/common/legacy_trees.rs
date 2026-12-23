//! The trees of the legacy parser for the protocols inside these tests. `tests/kept/provenance.txt`
//! of milkybar-core says where they come from. No test writes them, and a new protocol has none.

use std::collections::HashMap;
use std::sync::LazyLock;

use milkybar_core::{ast, span};
use milkybar_proto::manifest::sha256_hex;
use trees::{Entry, entries};

#[path = "../../../milkybar-core/tests/common/trees.rs"]
mod trees;

const KEPT: &str = include_str!("../../../milkybar-core/tests/kept/trees.txt");

static TREES: LazyLock<HashMap<&str, Entry<'static>>> = LazyLock::new(|| {
    (entries(KEPT).into_iter())
        .map(|entry| (entry.sha256, entry))
        .collect()
});

pub fn legacy_tree(source: &str) -> ast::Protocol {
    let sha256 = sha256_hex(source.as_bytes());
    let entry = TREES.get(sha256.as_str());
    let entry = entry.unwrap_or_else(|| panic!("no kept tree {sha256} of\n{source}"));
    entry.tree().expect("a tree")
}
