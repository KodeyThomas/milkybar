use milkybar_lang::ir::{self, Blame};
use milkybar_lang::preview::check;
use milkybar_lang::{InterpOptions, Span, contract};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_vm::Profile;

fn enforced(source: &str) -> ir::Program {
    let loaded = check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    });
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    contract::enforce(checked.program)
}

/// The end of the test `assert {condition};` on both engines: nothing if it passes, else the
/// source of what was false or trapped and the source of what a contract blames.
fn end<'s>(source: &'s str, program: &ir::Program) -> Option<(&'s str, &'s str)> {
    let options = InterpOptions::default();
    let report = run_tests_differential(program, &Profile::default_profile(), &options);
    let [test] = &report.tests[..] else {
        panic!("one test per source")
    };
    assert_eq!(
        test.verdict,
        DifferentialVerdict::Agree,
        "{source}: {test:?}"
    );
    let text = |span: Span| &source[span.start..span.end];
    match test.interpreter.as_ref().unwrap() {
        InterpTestOutcome::Ok { .. } => None,
        InterpTestOutcome::Reject { span, blame, .. } => {
            let site = blame.map_or("", |blame| match blame {
                Blame::Call(site) => text(site.expect("a test makes the call")),
                Blame::Return(site) => text(site),
            });
            Some((text(*span), site))
        }
        InterpTestOutcome::Trap { span, .. } => Some((text(*span), "trap")),
        other => panic!("{source}: {other:?}"),
    }
}

fn table(functions: &str, cases: &[(&str, Option<(&str, &str)>)]) {
    for (condition, expected) in cases {
        let source = format!("{functions}\ntest \"t\" {{ assert {condition}; }}\n");
        assert_eq!(end(&source, &enforced(&source)), *expected, "{condition}");
    }
}

#[test]
fn a_precondition_blames_the_call_and_a_postcondition_the_return() {
    let square = "fn square(x: u64) -> u64
    requires x <= 100u64
    requires x != 7
    ensures result <= 8100u64
    ensures result != 81
{
    return x * x;
}";
    table(
        square,
        &[
            ("square(90) == 8100", None),
            (
                "square(9) > 0",
                Some(("ensures result != 81", "return x * x")),
            ),
            (
                "square(100) > 0",
                Some(("ensures result <= 8100u64", "return x * x")),
            ),
            (
                "square(101) > 0",
                Some(("requires x <= 100u64", "square(101)")),
            ),
            ("square(7) > 0", Some(("requires x != 7", "square(7)"))),
            (
                "square(4) + square(square(4) - 9) > 0",
                Some(("requires x != 7", "square(square(4) - 9)")),
            ),
            ("square(2) == 5", Some(("assert square(2) == 5", ""))),
            ("true || square(101) > 0", None),
        ],
    );
}

#[test]
fn every_return_is_checked_and_names_itself() {
    let find = "fn find(xs: [u8; 4], x: u8) -> u8
    ensures result < 3
{
    for i in 0u8..4u8 {
        if xs[i] == x { return i; } else if x == 9 { return x; }
        { if x == 8 { return x - 8; } }
    }
    return 4 - 1;
}";
    let call = |x: u8| format!("find([1u8, 2, 3, 4], {x}) < 9");
    for (x, expected) in [
        (3, None),
        (8, None),
        (4, Some(("ensures result < 3", "return i"))),
        (9, Some(("ensures result < 3", "return x"))),
        (5, Some(("ensures result < 3", "return 4 - 1"))),
    ] {
        table(find, &[(&call(x), expected)]);
    }
}

#[test]
fn a_postcondition_reads_the_arguments_even_if_a_local_hides_them() {
    let hidden = "fn half(x: u8, xs: [u8; 2]) -> u8
    ensures result * 2 <= x
    ensures result != xs[1]
{
    let result = 9u8;
    let x = x / 2 + result - 9;
    for xs in 0..1 { if xs == 1 { return 200; } }
    return x;
}";
    table(
        hidden,
        &[
            ("half(200, [1u8, 2]) == 100", None),
            ("half(7, [3u8, 4]) == 3", None),
            (
                "half(7, [4u8, 3]) == 3",
                Some(("ensures result != xs[1]", "return x")),
            ),
        ],
    );
}

#[test]
fn a_function_without_a_result_is_checked_wherever_it_ends() {
    let check = "fn bump(x: u8) -> u8 { return x + 1; }
fn log(x: u8) { assert x < 50; }
fn step(x: u8)
    requires x > 0
    ensures bump(x) != 11
    ensures bump(x) != 21
{
    if x == 20 { return; }
    log(x);
}
fn run(x: u8) -> bool { step(x); return true; }";
    table(
        check,
        &[
            ("run(1)", None),
            ("run(0)", Some(("requires x > 0", "step(x)"))),
            ("run(10)", Some(("ensures bump(x) != 11", "}"))),
            ("run(20)", Some(("ensures bump(x) != 21", "return"))),
            ("run(60)", Some(("assert x < 50", ""))),
        ],
    );
}

#[test]
fn a_clause_obeys_the_contracts_of_the_functions_it_calls() {
    let nested =
        "fn low(x: u8) -> bool requires x < 100 ensures result == (x < 10) { return x < 10; }
fn f(x: u8) -> u8
    requires low(x)
    ensures !low(result)
{ return x + 91; }";
    table(
        nested,
        &[
            ("f(8) == 99", None),
            ("f(11) > 0", Some(("requires low(x)", "f(11)"))),
            ("f(100) > 0", Some(("requires x < 100", "low(x)"))),
            ("f(9) > 0", Some(("requires x < 100", "low(result)"))),
        ],
    );
}

#[test]
fn a_clause_that_traps_stops_the_call_at_the_operation() {
    let traps =
        "fn f(x: u8, y: u8) -> u8 requires x / y > 0 ensures result * 100 > 0 { return x; }";
    table(
        traps,
        &[
            ("f(2, 1) == 2", None),
            ("f(1, 0) == 1", Some(("x / y", "trap"))),
            ("f(3, 1) == 3", Some(("result * 100", "trap"))),
            ("f(1, 2) == 1", Some(("requires x / y > 0", "f(1, 2)"))),
        ],
    );
}

#[test]
fn contracts_hold_for_every_kind_of_value() {
    let source = "field F = 17;
struct P { a: u8, b: [bool; 2] }
fn generic<const N: usize>(xs: [i8; N]) -> i8 where N > 0
    requires xs[0] < N as i8
    ensures result >= -3 && N < 3
{ return xs[N - 1]; }
fn element(x: F) -> F requires x != 0 ensures result * x == 1 { return if_one(x); }
fn if_one(x: F) -> F { if x == 1 { return x; } return inv(x); }
fn swap(p: P) -> P requires p.b[0] ensures result.b[1] == p.b[0] { return P { a: p.a, b: [p.b[1], p.b[0]] }; }
fn join(b: bytes) -> bytes requires len(b) < 4 ensures len(result) == 2 * len(b) { return b + b; }
fn long(b: bytes) -> u64 { let c: bytes = join(b); return len(c); }
type Seat = distinct u8;
type Row = [Seat; 2];
fn first(row: Row) -> Seat requires row[0] != Seat(0) ensures result.value < 9 { return row[0]; }";
    table(
        source,
        &[
            ("generic([-1i8, -3]) == -3", None),
            (
                "generic([2i8, 0]) == 0",
                Some(("requires xs[0] < N as i8", "generic([2i8, 0])")),
            ),
            (
                "generic([0i8, 0, 0]) == 0",
                Some(("ensures result >= -3 && N < 3", "return xs[N - 1]")),
            ),
            ("element(3) == 6", None),
            ("element(0) == 0", Some(("requires x != 0", "element(0)"))),
            ("swap(P { a: 1, b: [true, false] }).b[1]", None),
            (
                "swap(P { a: 1, b: [false, true] }).b[0]",
                Some(("requires p.b[0]", "swap(P { a: 1, b: [false, true] })")),
            ),
            ("first([Seat(1), Seat(0)]) == Seat(1)", None),
            (
                "first([Seat(0), Seat(1)]) == Seat(0)",
                Some(("requires row[0] != Seat(0)", "first([Seat(0), Seat(1)])")),
            ),
            (
                "first([Seat(9), Seat(1)]) == Seat(9)",
                Some(("ensures result.value < 9", "return row[0]")),
            ),
            ("long(b\"abc\") == 6", None),
            (
                "long(b\"abcd\") == 8",
                Some(("requires len(b) < 4", "join(b)")),
            ),
        ],
    );
}

#[test]
fn contracts_hold_for_wide_integers_and_wide_fields() {
    let source =
        "field F = 116861031711507117942968879996637373555345612423250313509121155759695164604417
    by { 2^240: 5, 3^2: 5, 7349: 2 };
fn half(x: UInt<512>) -> UInt<512>
    requires x >= 1 << 300
    ensures result * 2 == x
{ return x / 2; }
fn sum(x: Int<512>, y: Int<512>) -> Int<512> requires x < y ensures result < 0 { return x + y; }
fn inverse(x: F) -> F
    requires x != 0
    ensures result * x == 1 && F::value(result) > 1 << 200
{ if x == 2 { return x; } return inv(x); }
fn shown(x: u64) -> bool requires (x as UInt<1024>) << 900 > 1 << 903 { return x > 8; }";
    table(
        source,
        &[
            ("half(1 << 301) == 1 << 300", None),
            (
                "half(1 << 299) > 0",
                Some(("requires x >= 1 << 300", "half(1 << 299)")),
            ),
            (
                "half((1 << 301) + 1) > 0",
                Some(("ensures result * 2 == x", "return x / 2")),
            ),
            ("half((1 << 511) + ((1 << 511) - 2)) > 0", None),
            ("sum(-9, 8) == -1", None),
            ("sum(8, -9) == -1", Some(("requires x < y", "sum(8, -9)"))),
            (
                "sum(-9, 9) == 0",
                Some(("ensures result < 0", "return x + y")),
            ),
            ("inverse(3) * 3 == 1 && inverse(-1) == -1", None),
            ("inverse(0) == 0", Some(("requires x != 0", "inverse(0)"))),
            (
                "inverse(2) == 2",
                Some((
                    "ensures result * x == 1 && F::value(result) > 1 << 200",
                    "return x",
                )),
            ),
            ("shown(9)", None),
            (
                "shown(8)",
                Some(("requires (x as UInt<1024>) << 900 > 1 << 903", "shown(8)")),
            ),
        ],
    );
}
