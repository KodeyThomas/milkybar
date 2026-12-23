#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::codes;

fn errors(src: &str) -> Vec<String> {
    let diags = compile(&unmarked(src)).expect_err("rejected");
    assert_places(src, &diags);
    diags.into_iter().map(|d| d.message).collect()
}

#[test]
fn tokens_are_named_as_written() {
    assert_eq!(errors("fn h() -> u8 { return 1u8 «}»"), ["expected `;`"]);
    assert_eq!(
        errors("fn h() -> u8 { return 1u8 + «;» }"),
        ["expected an expression, found `;`"]
    );
}

#[test]
fn mixed_widths_are_one_error() {
    assert_eq!(
        errors("fn f(a: u8, b: u64) -> u64 { return «a + b»; }"),
        ["type mismatch: `+` operands are `u8` and `u64`"]
    );
    assert_eq!(
        errors("fn f(a: u8, b: u8) -> u64 { return «a + b»; }"),
        ["type mismatch: expected `u64`, found `u8`"]
    );
}

#[test]
fn an_earlier_error_is_not_repeated() {
    assert_eq!(
        errors("fn g() -> u8 { let x: u8 = «nope»; return x; }"),
        ["unknown variable or constant `nope`"]
    );
    assert_eq!(
        errors("fn «g»(a: u8) -> u8 { if a == 1u8 { return a; } }"),
        ["function `g` must return a value of type `u8` on all paths"]
    );
}

#[test]
fn an_unknown_name_is_one_error() {
    assert_eq!(
        errors("fn f(a: u64) -> u64 { let b = «nope» + a; let c = nope * b; return nope + c; }"),
        ["unknown variable or constant `nope`"]
    );
}

#[test]
fn a_failed_let_does_not_cascade() {
    assert_eq!(
        errors(
            "struct P { x: u64 } fn f(p: P) -> u64 { «let q: Nope = p;» let r = q.x; return r; }"
        ),
        ["unknown type `Nope`"]
    );
}

const SINGLE: [(&str, &str, &str); 8] = [
    (
        codes::RECURSION,
        "const «A»: u64 = B; const B: u64 = A;",
        "`A` has a cyclic definition",
    ),
    (
        codes::UNKNOWN_NAME,
        "fn f() -> u8 { return «b::K»; }",
        "unresolved constant `b::K`",
    ),
    (
        codes::DUPLICATE,
        "import \"std/prims.mb\" as f; fn «f»() -> u8 { return 1; }",
        "duplicate item `f`",
    ),
    (
        codes::SYNTAX,
        "fn f() -> u8 { return 1; } «import» \"std/prims.mb\" as p;",
        "`import` after an item",
    ),
    (
        codes::SYNTAX,
        "fn f() -> u8 { «pub» let x = 1u8; return x; }",
        "expected a statement",
    ),
    (
        codes::SYNTAX,
        "fn f() -> u8 { «1u8» + 2u8; return 3u8; }",
        "expected a statement",
    ),
    (
        codes::UNSUPPORTED,
        "fn f() -> secret () { return «()»; }",
        "the value `()` is not supported in the Preview subset",
    ),
    (
        codes::UNKNOWN_NAME,
        "fn f(x: UInt<«true»>) -> bool { return true; }",
        "unknown constant `true` in an integer width",
    ),
];

#[test]
fn a_single_mistake_is_one_error_with_its_code() {
    for (code, source, message) in SINGLE {
        let found = compile(&unmarked(source)).expect_err(source);
        assert_places(source, &found);
        let found: Vec<_> = found.iter().map(|d| (d.code, d.message.as_str())).collect();
        assert_eq!(found, [(code, message)], "{source}");
    }
}

#[test]
fn a_name_without_a_constant_value_is_one_error_that_says_what_it_is() {
    let unknown = |name: &str| format!("unknown constant `{name}`");
    let function = |name: &str| format!("`{name}` is a function, not a constant");
    let ty = |name: &str| format!("`{name}` is a type, not a constant");
    for (source, message) in [
        ("const A: u64 = «N»;", unknown("N")),
        ("const A: u64 = 1 + «N»;", unknown("N")),
        ("const A: usize = «N»;", unknown("N")),
        ("const A: u8 = «N»[0];", unknown("N")),
        ("table A: [u64; 2] = [1, «N»];", unknown("N")),
        ("const A: u64 = B; const B: u64 = «N»;", unknown("N")),
        ("const A: u64 = «P»; protocol P { role R {} }", unknown("P")),
        (
            "import \"std/prims.mb\" as p; const A: u64 = «p»;",
            unknown("p"),
        ),
        (
            "const A: u64 = «f»; fn f() -> u64 { return 1; }",
            function("f"),
        ),
        ("const A: u64 = «S»; struct S { a: u8 }", ty("S")),
        (
            "const A: u64 = «S»; struct S<const N: usize> { a: [u8; N] }",
            ty("S"),
        ),
        ("const A: u64 = «E»; enum E { X }", ty("E")),
        ("const A: u64 = «T»; type T = u8;", ty("T")),
        ("const A: u64 = «F»; field F = 97;", ty("F")),
        ("const A: u64 = «u8»;", ty("u8")),
    ] {
        let found = compile(&unmarked(source)).expect_err(source);
        assert_places(source, &found);
        let found: Vec<_> = found.into_iter().map(|d| (d.code, d.message)).collect();
        assert_eq!(found, [(codes::NOT_CONSTANT, message)], "{source}");
    }
}

#[test]
fn every_diagnostic_has_a_code() {
    for src in [
        "fn f() -> u64 { return «nope»; }",
        "fn f() { «@» }",
        "fn f( «{»",
    ] {
        let found = compile(&unmarked(src)).expect_err("rejected");
        assert_places(src, &found);
        for d in found {
            assert!(milkybar_lang::codes::ALL.contains(&d.code), "{d:?}");
        }
    }
}
