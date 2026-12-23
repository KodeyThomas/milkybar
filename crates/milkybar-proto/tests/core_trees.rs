#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use milkybar_core::ast::{self, Protocol};
use milkybar_core::span;
use milkybar_lang::{module, preview};
use milkybar_proto::manifest::sha256_hex;
use milkybar_proto::plan::Program;

const SOURCES: &str = include_str!("../../milkybar-core/tests/unified/sources.txt");
const TREES: &str = include_str!("../../milkybar-core/tests/unified/trees.txt");
const END: &str = "\n%%%%\n";

fn engine_input(source: &str) -> Protocol {
    let loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    });
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{errors:?}\n{source}"));
    let program = Program::with_leaks("main.mb", loaded.sources, checked)
        .unwrap_or_else(|rejected| panic!("{:?}\n{source}", rejected.diagnostics));
    let plan = program.plan().expect("a protocol has a plan");
    assert_eq!(plan.unrepresented, [], "{source}");
    plan.engine_input.clone()
}

/// The unified frontend writes these trees, so unlike `tests/trees` of milkybar-core they are no
/// evidence about it.
#[test]
fn the_new_protocols_of_the_core_tests_have_their_engine_input_as_tree() {
    let expected: String = (SOURCES.split_terminator(END))
        .map(|source| {
            let sha256 = sha256_hex(source.as_bytes());
            format!(
                "== unified {sha256}\n{}\n",
                trees::write(&engine_input(source))
            )
        })
        .collect();
    assert_eq!(TREES, "");
    let records = std::path::PathBuf::from(std::env::var_os("RECORDS").expect("RECORDS"));
    std::fs::write(records.join("unified_trees.txt"), expected).unwrap();
}
