#[path = "../../milkybar-lang/tests/common/variants.rs"]
mod variants;

use milkybar_lang::ir::Program;
use milkybar_lang::{InterpOptions, TrapKind, run_tests};
use milkybar_lower::{
    CompiledTestOutcome, InterpTestOutcome, LowerErrorKind, lower_test_drivers,
    run_tests_differential,
};
use milkybar_vm::Profile;
use variants::Variants;

const SHAPE: Variants = &[("Empty", 1..1), ("One", 1..2), ("Two", 2..4)];

const PRELUDE: &str = r#"
struct P { a: u64, b: bool }
struct E { tag: u32, v: u64, p: P, k: [u8; 3] }
struct Only { tag: u32, v: u64 }
const SEVEN: E = E { tag: 1u32, v: 7u64, p: P { a: 0u64, b: false }, k: [0u8; 3] };

fn match_012_u64(e: E, a: u64, b: u64, c: u64) -> u64 { return a; }
fn match_201_u64(e: E, a: u64, b: u64, c: u64) -> u64 { return a; }
fn match_120_bool(e: E, a: bool, b: bool, c: bool) -> bool { return a; }
fn match_012_p(e: E, a: P, b: P, c: P) -> P { return a; }
fn match_012_k(e: E, a: [u8; 3], b: [u8; 3], c: [u8; 3]) -> [u8; 3] { return a; }
fn match_102_e(e: E, a: E, b: E, c: E) -> E { return a; }
fn match_210_bytes(e: E, a: bytes, b: bytes, c: bytes) -> bytes { return a; }
fn match_0_u64(e: Only, a: u64) -> u64 { return a; }

fn same(x: u64) -> u64 { return x; }
fn point(a: u64, b: bool) -> P { return P { a: a, b: b }; }
fn empty() -> E { return E { tag: 0u32, v: 0u64, p: P { a: 0u64, b: false }, k: [0u8; 3] }; }
fn one(v: u64) -> E { return E { tag: 1u32, v: v, p: P { a: 0u64, b: false }, k: [0u8; 3] }; }
fn two(p: P, k: [u8; 3]) -> E { return E { tag: 2u32, v: 0u64, p: p, k: k }; }
fn sample(i: u64) -> E {
    if i == 0u64 { return empty(); }
    if i == 1u64 { return one(40u64); }
    return two(point(7u64, true), [1u8, 2u8, 3u8]);
}
fn size(e: E, v: u64, p: P, k: [u8; 3]) -> u64 {
    return match_201_u64(e, p.a + (k[2] as u64), 5u64, v + 1u64);
}
fn text(e: E, s: bytes) -> bytes {
    return match_210_bytes(e, s + s, b"one", s);
}
"#;

const AGREE: &str = r#"
test "scalar results and payloads" {
    let p = point(900u64, false);
    let k = [90u8; 3];
    assert(size(sample(0u64), 900u64, p, k) == 5u64);
    assert(size(sample(1u64), 900u64, p, k) == 41u64);
    assert(size(sample(2u64), 900u64, p, k) == 10u64);
    assert(size(SEVEN, 900u64, p, k) == 8u64);
}

test "bindings shadow only in their arm" {
    let v = same(900u64);
    assert(match_012_u64(sample(0u64), v, v, v) == 900u64);
    assert(match_012_u64(sample(1u64), v, v, v) == 40u64);
    assert(match_012_u64(sample(2u64), v, v, v) == 900u64);
    assert(match_012_u64(one(1u64), v, v, v) + v == 901u64);
}

test "aggregate results" {
    let p = point(900u64, false);
    let k = [90u8; 3];
    let v = same(9u64);
    assert(match_012_p(sample(0u64), p, point(v, true), p) == p);
    assert(match_012_p(sample(1u64), p, point(v, true), p) == point(40u64, true));
    assert(match_012_p(sample(2u64), p, point(v, true), p).a == 7u64);
    assert(match_012_k(sample(2u64), k, k, k) == [1u8, 2u8, 3u8]);
    assert(match_012_k(sample(1u64), [0u8; 3], [v as u8; 3], k)[1] == 40u8);
    assert(match_012_p(sample(2u64), p, p, p) != match_012_p(sample(0u64), p, p, p));
    assert([match_012_p(sample(2u64), p, p, p), match_012_p(sample(1u64), p, point(v, p.b), p)]
        == [point(7u64, true), point(40u64, false)]);
}

test "the subject and the result are copies" {
    let p = point(900u64, false);
    let k = [90u8; 3];
    let v = same(9u64);
    let mut e = sample(2u64);
    let mut q = match_012_p(e, p, p, p);
    e = one(3u64);
    assert(q == point(7u64, true));
    q.a = 8u64;
    assert(e == one(3u64) && p.a == 900u64);
    e = match_102_e(e, two(point(v, true), k), e, one(p.a));
    assert(e == two(point(3u64, true), [90u8; 3]));
    e = match_102_e(e, e, e, two(point(p.a + 1u64, !p.b), [k[1], k[0], 1u8]));
    assert(e == two(point(4u64, false), [90u8, 90u8, 1u8]));
    e = match_102_e(e, e, e, one(p.a));
    assert(e == one(4u64) && e != sample(1u64));
}

test "nested matches" {
    let p = point(900u64, false);
    let k = [90u8; 3];
    let v = same(9u64);
    for i in 0..3u64 {
        for j in 0..3u64 {
            let got = match_012_u64(sample(i), 1000u64 + v,
                match_201_u64(sample(j), p.a + v, v, v + 2u64) + v,
                match_012_u64(match_102_e(sample(j), two(p, k), one(v), empty()), p.a, v, p.a + 1u64));
            let mut want = 1009u64;
            if i == 1u64 { want = [80u64, 82u64, 87u64][j]; }
            if i == 2u64 { want = [9u64, 8u64, 7u64][j]; }
            assert(got == want);
        }
    }
}

test "a match in a loop" {
    let p = point(900u64, false);
    let k = [90u8; 3];
    let v = same(9u64);
    let mut sum = 0u64;
    let mut kept = [point(0u64, false); 6];
    let mut out: bytes = b"";
    for i in 0..6u64 {
        sum = sum + match_201_u64(sample(i % 3u64), p.a, i, v);
        kept[match_012_u64(sample(i % 3u64), i, i, i)] =
            match_012_p(sample(i % 3u64), point(i, false), point(v + i, true), p);
        out = out + match_210_bytes(sample(i % 3u64), out[0..2], b"x" + b"y", b"-");
        let part = text(sample(i % 3u64), b"s");
        assert(len(part) == [1u64, 3u64, 2u64][i % 3u64]);
    }
    assert(sum == 97u64);
    assert(kept == [point(0u64, false), point(41u64, true), point(7u64, true),
        point(3u64, false), point(44u64, true), point(7u64, true)]);
    assert(out == b"-xy-x-xy-x");
}

test "bytes results" {
    let s: bytes = b"ab";
    let mut t = match_210_bytes(sample(2u64), s + b"c", s, b"");
    assert(t == b"abc" && text(sample(0u64), s) == b"ab" && text(sample(2u64), t) == b"abcabc");
    t = match_210_bytes(sample(1u64), s, t[1..3], t);
    assert(t == b"bc" && s == b"ab");
    t = t + match_210_bytes(sample(0u64), s, s, t);
    assert(t == b"bcbc" && len(match_210_bytes(sample(1u64), s, b"", t)) == 0u64);
}

test "a match beside other operands" {
    let p = point(900u64, false);
    let v = same(9u64);
    let zero = same(0u64);
    for i in 0..3u64 {
        assert((i < 2u64 && match_120_bool(sample(i), v == 40u64, p.b, false)) == (i == 1u64));
        assert(i != 0u64 || !match_120_bool(sample(i), v / zero == 0u64, p.a / zero == 0u64, false));
    }
    assert(!(zero == 1u64 && match_120_bool(empty(), true, true, 1u64 / zero == 0u64)));
    assert(100u64 - match_012_u64(sample(1u64), 1u64, v, 2u64) * 2u64 == 20u64);
    let e = Only { tag: 0u32, v: 6u64 };
    assert(match_0_u64(e, v) + v == 15u64);
}

test "an arm that is not selected does not trap" {
    let zero = same(0u64);
    let v = same(9u64);
    let p = point(900u64, false);
    let k = [90u8; 3];
    assert(match_012_u64(sample(0u64), 3u64, v / zero, k[zero + 3u64] as u64) == 3u64);
    assert(match_012_u64(sample(1u64), 3u64 / zero, v, k[zero + 3u64] as u64) == 40u64);
    assert(match_012_u64(sample(2u64), 3u64 / zero, v - 41u64, p.a) == 7u64);
}
"#;

const TRAPS: &str = r#"
test "DivisionByZero v / zero" {
    let zero = same(0u64);
    let v = same(9u64);
    assert(match_012_u64(sample(1u64), 3u64 / zero, v / zero, 5u64 / zero) == 0u64);
}

test "ArithmeticOverflow v - 41u64" {
    let v = 100u64;
    assert(match_012_u64(sample(1u64), v - 101u64, v - 41u64, v - 102u64) == 0u64);
}

test "ArithmeticOverflow v + 1u64" {
    let v = 3u64;
    assert(match_201_u64(one(0u64 -% 1u64), 0u64, 0u64, v + 1u64) == 0u64);
}

test "IndexOutOfBounds k[i]" {
    let i = same(3u64);
    let k = [9u8; 3];
    assert(match_012_k(sample(2u64), k, k, [k[0], k[i], 0u8]) == k);
}

test "DivisionByZero 7u64 / zero" {
    let zero = same(0u64);
    assert(match_012_u64(one(7u64 / zero), 1u64, 1u64, 1u64) == 0u64);
}
"#;

fn program(tests: &str) -> (String, Program) {
    let source = format!("{PRELUDE}{tests}");
    let enums = [("E", SHAPE), ("Only", &[("It", 1..2)][..])];
    let program = variants::program(&source, &enums);
    (source, program)
}

#[test]
fn matches_agree_with_the_interpreter() {
    let (_, program) = program(AGREE);
    let report = run_tests_differential(
        &program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert_eq!(report.tests.len(), 9);
    for run in &report.tests {
        assert!(
            run.agreed() && run.compiled.is_return(),
            "{}: {:?}\n{:?}\n{:?}",
            run.name,
            run.verdict,
            run.interpreter,
            run.compiled
        );
    }
}

#[test]
fn a_selected_arm_traps_at_its_own_site() {
    let (source, program) = program(TRAPS);
    let report = run_tests_differential(
        &program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert_eq!(report.tests.len(), 5);
    for run in &report.tests {
        assert!(run.agreed(), "{}: {:?}", run.name, run.verdict);
        let Some(InterpTestOutcome::Trap { kind, span, .. }) = &run.interpreter else {
            panic!("{}: {:?}", run.name, run.interpreter);
        };
        let found = format!(
            "{} {}",
            TrapKind::name(*kind),
            &source[span.start..span.end]
        );
        assert_eq!(found, run.name);
        assert!(matches!(run.compiled, CompiledTestOutcome::Trap { .. }));
    }
}

#[test]
fn a_bytes_payload_runs_in_the_interpreter_and_is_rejected_by_type() {
    let source = r#"
struct M { tag: u32, text: bytes }
fn match_01_bytes(m: M, a: bytes, b: bytes) -> bytes { return a; }
test "payload" {
    let text: bytes = b"outer";
    assert(match_01_bytes(M { tag: 1u32, text: b"in" }, text, text + b"ner") == b"inner");
    assert(match_01_bytes(M { tag: 0u32, text: b"" }, text, b"") == b"outer");
}
"#;
    let program = variants::program(source, &[("M", &[("None", 1..1), ("Some", 1..2)])]);
    let run = run_tests(&program, &InterpOptions::default());
    assert!(run[0].outcome.is_ok(), "{:?}", run[0].outcome);
    let lowered = lower_test_drivers(&program, &Profile::default_profile()).remove(0);
    let errors = lowered.driver.expect_err("a payload without a flat layout");
    assert!(
        (errors.iter()).all(|e| matches!(e.kind, LowerErrorKind::UnsupportedType { .. })),
        "{errors:?}"
    );
}
