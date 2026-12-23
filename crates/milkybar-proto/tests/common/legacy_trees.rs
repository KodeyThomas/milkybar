//! Writes what the legacy parser gives for each protocol to the directory `RECORDS`.

use std::path::PathBuf;

use milkybar_core::{ast, parser, span};
use milkybar_proto::manifest::sha256_hex;

#[path = "../../../milkybar-core/tests/common/trees.rs"]
mod trees;

pub fn legacy_tree(source: &str) -> ast::Protocol {
    let tree = parser::parse_str(source).unwrap_or_else(|errors| panic!("{errors:?}\n{source}"));
    let records = PathBuf::from(std::env::var_os("RECORDS").expect("RECORDS"));
    let test = module_path!().split("::").next().unwrap();
    let sha256 = sha256_hex(source.as_bytes());
    let text = format!("== {test} {sha256}\n{}\n", trees::write(&tree));
    std::fs::write(records.join(format!("tree-{test}-{sha256}")), text).unwrap();
    let text = format!("{source}\n%%%%\n");
    std::fs::write(records.join(format!("source-{test}-{sha256}")), text).unwrap();
    tree
}
