//! Every command that checks a program finishes for types that nest more levels than the stack holds
//! calls.

mod common;

use std::fmt::Write;
use std::fs;

use common::{milkybar, temp_path, text};

const TEST: &str = "test \"t\" { assert(true); }\n";

fn structures(levels: usize, beside: &str) -> String {
    let mut source = String::from("struct S0 { x: u8 }\n");
    for level in 1..=levels {
        writeln!(source, "struct S{level} {{ x: S{}{beside} }}", level - 1).unwrap();
    }
    source
}

fn aliases(levels: usize) -> String {
    let mut source = String::from("type A0 = u8;\n");
    for level in 1..=levels {
        writeln!(source, "type A{level} = [A{}; 1];", level - 1).unwrap();
    }
    source
}

fn passes(name: &str, source: &str, commands: &[&[&str]]) {
    let file = temp_path("deep-types", name);
    fs::write(&file, source).unwrap();
    for command in commands {
        let output = milkybar(&[*command, &[file.to_str().unwrap()]].concat());
        let shown: String = text(&output).chars().take(400).collect();
        assert!(
            output.status.success(),
            "{command:?}: {}: {shown}",
            output.status
        );
    }
    fs::remove_file(&file).unwrap();
}

const COMMANDS: &[&[&str]] = &[
    &["check"],
    &["check", "--all"],
    &["test"],
    &["test", "--interpreter"],
];

#[test]
fn a_long_chain_of_structures_passes_every_command() {
    let source = structures(20_000, ", y: u8")
        + "fn f(a: S20000) -> S20000 { let b = a; return b; }
fn g(a: S20000, b: S20000) -> bool { return f(a) == b; }
" + TEST;
    passes("deep_structures.mb", &source, COMMANDS);
}

#[test]
fn a_long_chain_of_array_aliases_passes_every_command() {
    let source = aliases(100_000)
        + "fn f(a: A100000) -> A100000 { let b = a; return b; }
fn g(a: A100000) -> A99999 { return a[0]; }
" + TEST;
    passes("deep_arrays.mb", &source, COMMANDS);
}

#[test]
fn a_property_draws_a_deep_value_for_both_engines() {
    let source = structures(2_000, "") + "property p(a: S2000) { let b = a; assert a == b; }\n";
    let samples: &[&[&str]] = &[
        &["test", "--samples", "2"],
        &["test", "--interpreter", "--samples", "2"],
    ];
    passes("deep_property.mb", &source, samples);
}

#[test]
fn a_property_covers_a_deep_type_on_both_engines() {
    let source = structures(2_000, "") + "property p(a: S2000) { let b = a; assert a == b; }\n";
    passes("deep_domain.mb", &source, COMMANDS);
}
