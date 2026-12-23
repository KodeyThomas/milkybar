use std::path::Path;

use milkybar_lang::{
    InterpOptions, Outcome, codes, compile_root, module, pretty_program, preview, run_tests, stdlib,
};

const EXAMPLES: [&str; 4] = ["keccak_f", "keccak_flat", "modmul256", "modmul256_ct"];

/// Whether `name` is a module with traits, which only the unified frontend reads.
fn is_unified(name: &str) -> bool {
    let library = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/unified");
    Path::new(library).join(name).exists()
}

fn without_spans(program: &str) -> String {
    let mut parts = program.split(" /* @");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |text, part| {
        text + part.split_once(" */").expect("a span ends").1
    })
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

#[test]
fn every_module_is_the_same_program_in_both_frontends() {
    let library = (stdlib::FILES.iter().map(|(name, _)| *name))
        .filter(|name| !is_unified(name))
        .map(|name| format!("std/{name}"));
    for root in library.chain(examples()) {
        let legacy = compile_root(&root, source).program;
        let legacy = legacy.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        let unified = preview::check(&root, source).checked;
        let unified = unified.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        assert!(
            !legacy.funcs.is_empty() && !legacy.tests.is_empty(),
            "{root}"
        );
        let [legacy, unified] =
            [&legacy, &unified.program].map(|program| without_spans(&pretty_program(program)));
        for (old, new) in legacy.lines().zip(unified.lines()) {
            assert_eq!(old, new, "{root}");
        }
        assert_eq!(legacy.lines().count(), unified.lines().count(), "{root}");
    }
}

fn modules_with_traits() -> Vec<&'static str> {
    let modules: Vec<_> = (stdlib::FILES.iter().map(|(name, _)| *name))
        .filter(|name| is_unified(name))
        .collect();
    assert!(modules.contains(&"algebra.mb"), "{modules:?}");
    modules
}

#[test]
fn the_legacy_frontend_refuses_a_module_with_traits() {
    for name in modules_with_traits() {
        let root = format!("std/{name}");
        let errors = compile_root(&root, module::std_file).program.unwrap_err();
        assert_eq!(errors[0].code, codes::SYNTAX, "{root}");
        assert!(
            errors[0]
                .help
                .as_ref()
                .is_some_and(|help| help.contains("`check` accepts"))
        );
    }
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
