use std::path::Path;

use milkybar_lang::{InterpOptions, Outcome, codes, module, preview, run_tests, secrecy, stdlib};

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

#[test]
fn e10_an_option_or_a_result_is_public_and_what_replaces_it_may_be_secret() {
    let sinks = |result: &str, call: &str| {
        let source = format!(
            "import \"std/option.mb\" as option;
import \"std/result.mb\" as result;
fn f(k: secret u8) -> {result} {{
    let hidden = Option::Some(k);
    let none: Option<u8> = Option::None;
    let kept: Result<u8, u8> = Result::Ok(k);
    let failed: Result<u8, u8> = Result::Err(k);
    let refused: Result<u8, u8> = Result::Err(4);
    return {call};
}}"
        );
        let checked = preview::check("main.mb", |path| match path {
            "main.mb" => Some(source.clone()),
            _ => module::std_file(path),
        })
        .checked;
        let program = checked.unwrap_or_else(|e| panic!("{call}: {e:?}")).program;
        (secrecy::check(&program).iter())
            .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
            .collect::<Vec<_>>()
    };
    for (result, call) in [
        ("bool", "option::is_some(hidden)"),
        ("bool", "option::is_none(hidden)"),
        ("u8", "option::unwrap_or(hidden, 1)"),
        ("Option<u8>", "option::or(hidden, none)"),
        ("Result<u8, u8>", "option::ok_or(hidden, 1)"),
        ("bool", "result::is_ok(kept)"),
        ("bool", "result::is_err(failed)"),
        ("u8", "result::unwrap_or(kept, 1)"),
        ("Option<u8>", "result::ok(failed)"),
        ("Option<u8>", "result::err(kept)"),
    ] {
        let refused = [(codes::SECRET_IN_CALLEE, call.to_string())];
        assert_eq!(sinks(result, call), refused);
    }
    for (result, call) in [
        ("u8", "option::unwrap_or(none, k)"),
        ("Option<u8>", "option::or(none, hidden)"),
        ("Result<u8, u8>", "option::ok_or(none, k)"),
        ("u8", "result::unwrap_or(refused, k)"),
    ] {
        assert_eq!(sinks(result, call), []);
        let kept_secret = [(codes::SECRET_TO_PUBLIC, call.to_string())];
        assert_eq!(sinks(&format!("public {result}"), call), kept_secret);
    }
}
