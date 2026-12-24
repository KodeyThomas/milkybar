//! Every command finishes for a type with more parts than can be visited, and shows which part of an
//! argument may bring a secret to a sink.

mod common;

use std::fmt::Write;
use std::fs;

use common::{milkybar, temp_path, text};

fn run(name: &str, source: &str, command: &[&str]) -> (bool, String) {
    let file = temp_path("wide-types", name);
    fs::write(&file, source).unwrap();
    let output = milkybar(&[command, &[file.to_str().unwrap()]].concat());
    fs::remove_file(&file).unwrap();
    (output.status.success(), text(&output))
}

/// `S0`, and 64 structures that each hold `held`, with the number of the one before for `#`, twice.
fn doubling(held: &str) -> String {
    let mut source = String::from("struct S0 { x: u8 }\n");
    for level in 1..=64 {
        let held = held.replace('#', &(level - 1).to_string());
        writeln!(source, "struct S{level} {{ a: {held}, b: {held} }}").unwrap();
    }
    source
}

#[test]
fn a_type_with_more_parts_than_can_be_visited_passes_every_command() {
    let source = doubling("S#")
        + "fn f(s: S64) -> S64 { let t = s; return t; }
fn g(s: S64) -> S62 { return f(s).a.b; }\n";
    let (passed, shown) = run("wide.mb", &source, &["check"]);
    assert!(passed, "{shown}");

    let source = doubling("[S#; 0]") + "fn f(s: S64) -> S64 { let t = s; return t; }\n";
    let (passed, shown) = run("empty.mb", &source, &["check", "--all"]);
    assert!(passed, "{shown}");

    let source = source + "property p(s: S64) { let t = f(s); assert true; }\n";
    let commands: &[&[&str]] = &[
        &["check"],
        &["test", "--samples", "2"],
        &["test", "--interpreter", "--samples", "2"],
    ];
    for command in commands {
        let (passed, shown) = run("drawn.mb", &source, command);
        assert!(passed, "{command:?}: {shown}");
    }
}

#[test]
fn every_output_says_that_a_shared_label_shows_a_possible_flow() {
    let list = |entry: &dyn Fn(usize) -> String| {
        let fields: Vec<_> = (1..=130).map(entry).collect();
        fields.join(", ")
    };
    let source = format!(
        "struct W {{ {} }}
fn reads(w: W) -> u8 {{ if w.f130 == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(k: secret u8) -> u8 {{ return reads(W {{ {} }}); }}\n",
        list(&|at| format!("f{at}: u8")),
        list(&|at| format!("f{at}: {}", if at == 128 { "k" } else { "0u8" })),
    );
    let way = "possible flow, as the parts of the arguments from the 127th on share a label: \
               reads(w.f128) -> the `if` condition in `reads`";
    for command in [&["check"][..], &["check", "--json"], &["audit"]] {
        let (passed, shown) = run("way.mb", &source, command);
        assert!(!passed, "{command:?}");
        assert!(shown.contains(way), "{command:?}: {shown}");
        assert!(shown.contains("L0402"), "{command:?}: {shown}");
    }
}
