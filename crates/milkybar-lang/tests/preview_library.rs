use std::path::Path;

use milkybar_lang::{InterpOptions, Outcome, module, preview, run_tests, stdlib};

const EXAMPLES: [&str; 4] = ["keccak_f", "keccak_flat", "modmul256", "modmul256_ct"];

fn has_traits(name: &str) -> bool {
    let library = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/unified");
    Path::new(library).join(name).exists()
}

fn source(path: &str) -> Option<String> {
    let file = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    module::std_file(path).or_else(|| std::fs::read_to_string(file).ok())
}

fn examples() -> [String; EXAMPLES.len()] {
    EXAMPLES.map(|name| format!("examples/lang/{name}.mb"))
}

#[test]
fn every_module_is_accepted_with_its_tests() {
    let library = stdlib::FILES.iter().map(|(name, _)| format!("std/{name}"));
    for root in library.chain(examples()) {
        let checked = preview::check(&root, source).checked;
        let checked = checked.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        assert!(!checked.program.funcs.is_empty(), "{root}");
        assert!(!checked.program.tests.is_empty(), "{root}");
    }
}

fn modules_with_traits() -> Vec<&'static str> {
    let modules: Vec<_> = (stdlib::FILES.iter().map(|(name, _)| *name))
        .filter(|name| has_traits(name))
        .collect();
    assert!(modules.contains(&"algebra.mb"), "{modules:?}");
    modules
}

#[test]
fn a_module_with_traits_passes_its_tests() {
    for name in modules_with_traits() {
        let root = format!("std/{name}");
        let checked = preview::check(&root, module::std_file).checked;
        let checked = checked.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        let options = InterpOptions {
            fuel: u64::MAX / 2,
            ..InterpOptions::default()
        };
        let tests = run_tests(&checked.program, &options);
        assert!(!tests.is_empty(), "{root}");
        for test in tests {
            assert!(
                matches!(test.outcome, Outcome::Ok { .. }),
                "{root}: {test:?}"
            );
        }
    }
}
