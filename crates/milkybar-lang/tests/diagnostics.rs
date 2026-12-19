//! Diagnostics name tokens as written and report a root cause once.

fn errors(src: &str) -> Vec<String> {
    let diags = milkybar_lang::compile(src).expect_err("rejected");
    diags.into_iter().map(|d| d.message).collect()
}

#[test]
fn tokens_are_named_as_written() {
    assert_eq!(
        errors("fn h() -> u8 { return 1u8 }"),
        ["expected `;`, found `}`"]
    );
    assert_eq!(
        errors("fn h() -> u8 { return 1u8 + ; }"),
        ["expected an expression, found `;`"]
    );
}

#[test]
fn mixed_widths_are_one_error() {
    assert_eq!(
        errors("fn f(a: u8, b: u64) -> u64 { return a + b; }"),
        ["type mismatch: `+` operands are `u8` and `u64`"]
    );
    assert_eq!(
        errors("fn f(a: u8, b: u8) -> u64 { return a + b; }"),
        ["type mismatch: expected `u64`, found `u8`"]
    );
}

#[test]
fn an_earlier_error_is_not_repeated() {
    assert_eq!(
        errors("fn g() -> u8 { let x: u8 = nope; return x; }"),
        ["unknown variable or constant `nope`"]
    );
    // Without earlier errors a missing return is still reported.
    assert_eq!(
        errors("fn g(a: u8) -> u8 { if a == 1u8 { return a; } }"),
        ["function `g` must return a value of type `u8` on all paths"]
    );
}
