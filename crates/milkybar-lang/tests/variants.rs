#[path = "common/variants.rs"]
mod variants;

use milkybar_lang::ir::{Clause, Expr, Program, Stmt};
use milkybar_lang::secrecy::{self, Reached, Unreleased};
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome, U256, call_function, codes, contract, pretty_expr,
    pretty_program,
};
use variants::Variants;

const ENUMS: &[(&str, Variants)] = &[
    ("E", &[("Empty", 1..1), ("One", 1..2), ("Two", 2..4)]),
    ("Held", &[("Nothing", 1..1), ("Key", 1..2)]),
];

const PRELUDE: &str = "
struct P { a: u64, b: bool }
struct E { tag: u32, v: u64, p: P, k: [u8; 3] }
struct Pair { e: E, n: u64 }
struct K { s: secret u64, id: u64 }
struct Held { tag: u32, key: K }
const FIVE: E = E { tag: 1u32, v: 5u64, p: P { a: 0u64, b: false }, k: [0u8; 3] };

fn match_012_u64(e: E, a: u64, b: u64, c: u64) -> u64 { return a; }
fn match_012_bool(e: E, a: bool, b: bool, c: bool) -> bool { return a; }
fn match_01_u64(h: Held, a: u64, b: u64) -> u64 { return a; }
fn one(v: u64) -> E { return E { tag: 1u32, v: v, p: P { a: 0u64, b: false }, k: [0u8; 3] }; }
fn two(p: P) -> E { return E { tag: 2u32, v: 0u64, p: p, k: [0u8; 3] }; }
fn size(e: E) -> u64 { return match_012_u64(e, 0u64, 1u64, 2u64); }
";

fn program(source: &str) -> (String, Program) {
    let source = format!("{PRELUDE}{source}");
    let program = variants::program(&source, ENUMS);
    (source, program)
}

fn sinks(body: &str) -> Vec<(&'static str, String)> {
    let (source, program) = program(body);
    (secrecy::check(&program).iter())
        .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
        .collect()
}

fn is(found: &[(&'static str, String)], expected: &[(&str, &str)]) {
    let found: Vec<_> = found.iter().map(|(code, at)| (*code, &**at)).collect();
    assert_eq!(found, expected);
}

#[test]
fn a_secret_subject_is_a_sink() {
    is(
        &sinks(
            "fn f(s: secret u64) -> u64 { let e = one(s); return match_012_u64(e, 0u64, 1u64, 2u64); }",
        ),
        &[(codes::SECRET_BRANCH, "e")],
    );
    is(
        &sinks("fn f(e: secret E) -> u64 { return size(e) +% size(FIVE); }"),
        &[(codes::SECRET_IN_CALLEE, "size(e)")],
    );
    is(
        &sinks("fn f(e: secret E) -> u64 { return size(declassify(e, \"public now\")); }"),
        &[],
    );
}

#[test]
fn a_variant_value_has_one_label() {
    is(
        &sinks(
            "fn f(s: secret u64) -> u64 { let e = two(P { a: s, b: false }); assert(e.tag == 2u32); assert(e.v == 0u64); return 0u64; }",
        ),
        &[
            (codes::SECRET_ASSERT, "(e.tag == 2u32)"),
            (codes::SECRET_ASSERT, "(e.v == 0u64)"),
        ],
    );
    is(
        &sinks(
            "fn f(s: secret u64) -> u64 { let r = Pair { e: one(s), n: 1u64 }; assert(r.n == 1u64); let n = size(r.e); return 0u64; }",
        ),
        &[(codes::SECRET_IN_CALLEE, "size(r.e)")],
    );
    is(
        &sinks(
            "fn f(s: secret u64) -> u64 { let mut r = Pair { e: FIVE, n: 1u64 }; let n = size(r.e); r.e = one(s); return 0u64; }",
        ),
        &[(codes::SECRET_IN_CALLEE, "size(r.e)")],
    );
}

#[test]
fn a_payload_with_a_secret_field_makes_the_whole_value_secret() {
    is(
        &sinks(
            "fn f(h: Held) -> u64 { let key = K { s: 0u64, id: 0u64 }; return match_01_u64(h, 0u64, 1u64); }",
        ),
        &[(codes::SECRET_BRANCH, "h")],
    );
}

#[test]
fn a_result_joins_the_labels_of_its_arms() {
    let arms = |b: &str| {
        sinks(&format!(
            "fn f(s: secret u64, e: E, v: u64, p: P, k: [u8; 3]) -> public u64 {{ return match_012_u64(e, 0u64, {b}, 2u64); }}"
        ))
    };
    is(&arms("v"), &[]);
    is(
        &arms("s"),
        &[(codes::SECRET_TO_PUBLIC, "match_012_u64(e, 0u64, s, 2u64)")],
    );
}

#[test]
fn a_binding_hides_the_label_of_an_outer_local_only_in_its_arm() {
    is(
        &sinks(
            "fn f(v: secret u64, e: E, k: [u8; 4]) -> u64 {
                let a = match_012_u64(e, 0u64, k[v] as u64, 0u64);
                let b = match_012_u64(e, k[v] as u64, 0u64, 0u64);
                let c = k[v];
                return 0u64;
            }",
        ),
        &[(codes::SECRET_INDEX, "v"), (codes::SECRET_INDEX, "v")],
    );
}

#[test]
fn an_unreleased_subject_reaches_control_and_the_result() {
    let reach = |subject: &str, arm: &str| {
        let (_, program) = program(&format!(
            "fn hidden(x: u64) -> secret u64 {{ return x; }}
            fn sealed(e: E) -> secret E {{ return e; }}
            fn f(e: E, s: u64) -> u64 {{ return match_012_u64({subject}, 0u64, {arm}, 2u64); }}"
        ));
        let Some(Stmt::Return { value: Some(e), .. }) =
            program.function("f").unwrap().body.stmts.last()
        else {
            panic!("a return");
        };
        Unreleased::new(&program).reach(e)
    };
    let reached = |value, control| Reached { value, control };
    assert_eq!(reach("e", "s"), reached(false, false));
    assert_eq!(reach("e", "hidden(s)"), reached(true, false));
    for subject in [
        "sealed(e)",
        "declassify(sealed(e), \"no release of a message\")",
    ] {
        assert_eq!(reach(subject, "s"), reached(true, true), "{subject}");
    }
}

#[test]
fn the_printer_shows_variants_and_matches() {
    let (_, program) = program(
        "fn f(e: E, v: u64, p: P, k: [u8; 3]) -> u64 { return match_012_u64(e, 0u64, v, p.a); }",
    );
    let text = pretty_program(&program);
    for line in [
        "enum E { Empty, One(u64), Two(P, [u8; 3]) }",
        "const FIVE: E = E::One(0x5);",
        "return E::One(v);",
        "return E::Two(p, [0x0; 3]);",
        "return match e { E::Empty => 0x0, E::One(v) => v, E::Two(p, k) => p.a };",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
}

#[test]
fn a_clause_keeps_its_bindings_apart_from_renamed_parameters() {
    let (_, mut program) = program(
        "fn clause(v: u64, e: E, result: u64, p: P) -> bool {
            return match_012_bool(e, true, v == 5u64, p.a == 7u64) && v == 1u64;
        }
        fn f(v: u64, e: E, p: P) -> u64 { let v = 2u64; let p = 3u64; return v; }",
    );
    let clause = program.funcs.iter().find(|f| f.name == "clause").unwrap();
    let Stmt::Return {
        value: Some(cond),
        span,
    } = clause.body.stmts[0].clone()
    else {
        panic!("a return");
    };
    assert!(
        matches!(&cond, Expr::Binary { .. }),
        "{}",
        pretty_expr(&program, &cond)
    );
    let f = program.funcs.iter_mut().find(|f| f.name == "f").unwrap();
    f.contract.ensures.push(Clause { cond, span });
    let program = contract::enforce(program);
    let int = |x| Value::Int(U256::from_u64(x));
    let point = |a| Value::Struct(vec![int(a), Value::Bool(false)].into());
    let bytes = || Value::Array(vec![int(0); 3].into());
    let call = |v, tag, payload, a| {
        let e = Value::Struct(vec![int(tag), int(payload), point(a), bytes()].into());
        let args = vec![int(v), e, point(0)];
        match call_function(&program, "f", args, &InterpOptions::default()) {
            Ok(value) => value == int(2),
            Err(CallFailure::Exit(Outcome::Reject { .. })) => false,
            Err(other) => panic!("{other:?}"),
        }
    };
    assert!(call(1, 1, 5, 0) && call(1, 2, 0, 7) && call(1, 0, 0, 0));
    assert!(!call(1, 1, 1, 0) && !call(1, 2, 0, 0) && !call(2, 1, 5, 0));
}
