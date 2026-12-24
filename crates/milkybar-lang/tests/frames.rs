//! Scratch: runs one program on a thread with the stack that `STACK` gives in KiB.

#[path = "common/frontends.rs"]
mod frontends;

use std::fmt::Write;

use frontends::compile;
use milkybar_lang::secrecy;

fn number(name: &str) -> usize {
    std::env::var(name).unwrap().parse().unwrap()
}

/// The program of `a_secret_deep_in_a_structure_does_not_taint_the_field_beside_it` with `levels`
/// structures, where a statement nests at most `step` literals or fields.
fn source(levels: usize, step: usize) -> String {
    let mut source = String::from("struct S0 { key: u8, id: u8 }\n");
    for level in 1..=levels {
        writeln!(source, "struct S{level} {{ x: S{} }}", level - 1).unwrap();
    }
    let mut built = String::from("let v0 = S0 { key: k, id: 1u8 };\n");
    let mut read = String::from("let r0 = s;\n");
    let (mut at, mut from) = (0, 0);
    while from < levels {
        let to = levels.min(from + step);
        write!(built, "let v{} = ", at + 1).unwrap();
        for level in (from + 1..=to).rev() {
            write!(built, "S{level} {{ x: ").unwrap();
        }
        writeln!(built, "v{at}{};", " }".repeat(to - from)).unwrap();
        writeln!(read, "let r{} = r{at}{};", at + 1, ".x".repeat(to - from)).unwrap();
        (at, from) = (at + 1, to);
    }
    source
        + &format!(
            "fn on_id(s: S{levels}) -> u8 {{ {read} if r{at}.id == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(k: secret u8) -> u8 {{ {built} return on_id(v{at}); }}"
        )
}

#[test]
fn frames() {
    let (levels, step) = (number("LEVELS"), number("STEP"));
    let stage = std::env::var("STAGE").unwrap();
    let source = source(levels, step);
    let run = move || {
        let program = compile(&source).unwrap();
        if stage == "all" {
            assert!(secrecy::check(&program).is_empty());
        }
    };
    let thread = std::thread::Builder::new().stack_size(number("STACK") << 10);
    thread.spawn(run).unwrap().join().unwrap();
}
