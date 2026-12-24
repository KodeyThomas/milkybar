mod common;

use std::fmt::{Display, Write};

use common::session::{blocked_or_rejected, load, on_both, program};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, TrapKind, codes, preview, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_vm::Profile;

const PARCEL: &str = include_str!("../../../examples/unified/parcel.mb");

const HEAD: &str = "import \"std/bytes.mb\" as wire;
field Q = 3329u256;
struct Item { id: u16, share: Q, open: bool }
";

fn outcomes(program: &milkybar_lang::ir::Program) -> Vec<InterpTestOutcome> {
    let mut found = Vec::new();
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let report = run_tests_differential(program, &profile, &InterpOptions::default());
        assert!(!report.tests.is_empty());
        found = (report.tests.into_iter())
            .map(|test| {
                assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
                test.interpreter.expect("an outcome")
            })
            .collect();
    }
    found
}

fn all_pass(program: &milkybar_lang::ir::Program) {
    for outcome in outcomes(program) {
        assert!(
            matches!(outcome, InterpTestOutcome::Ok { .. }),
            "{outcome:?}"
        );
    }
}

fn passes(tests: &str) {
    all_pass(&program(&format!("{HEAD}{tests}")).checked().program);
}

fn hex(bytes: &[u8]) -> String {
    let digits = |mut text: String, byte: &u8| {
        write!(text, "\\x{byte:02x}").unwrap();
        text
    };
    format!("b\"{}\"", bytes.iter().fold(String::new(), digits))
}

#[test]
fn the_tests_of_the_module_and_of_the_label_printer_agree_on_both_engines() {
    let module = preview::check("std/bytes.mb", std_file).checked.unwrap();
    assert_eq!(secrecy::check(&module.program), []);
    all_pass(&module.program);
    all_pass(&program(PARCEL).checked().program);
}

fn integer<const K: usize>(value: impl Display, big: [u8; K], little: [u8; K]) -> String {
    let bits = 8 * K;
    let (big, little) = (hex(&big), hex(&little));
    format!(
        "    assert(wire::encode_be({value}u{bits}) == {big} && wire::encode_le({value}u{bits}) == {little});
    assert(wire::decode_be::<{bits}>({big}) == Option::Some({value}));
    assert(wire::decode_le::<{bits}>({little}) == Option::Some({value}));
    assert(wire::read::<u{bits}>({big}, 0) == Result::Ok(wire::Read {{ value: {value}, next: {K} }}));
    assert(wire::read_le::<{bits}>({little}, 0) == Result::Ok(wire::Read {{ value: {value}, next: {K} }}));\n"
    )
}

#[test]
fn integers_have_the_bytes_that_rust_gives_them() {
    let mut state = 0x6d69_6c6b_7962_6172_6279_7465_7331_3233u128;
    let mut tests = String::new();
    for round in 0..8 {
        state = (state ^ (state >> 61)).wrapping_mul(0x2360_ed05_1fc6_5da4_4385_df64_9fcc_f645);
        let x = [0, 1, u128::MAX, state][round.min(3)];
        writeln!(tests, "test \"round {round}\" {{").unwrap();
        let (a, b, c) = (x as u16, x as u32, x as u64);
        tests += &integer(a, a.to_be_bytes(), a.to_le_bytes());
        tests += &integer(b, b.to_be_bytes(), b.to_le_bytes());
        tests += &integer(c, c.to_be_bytes(), c.to_le_bytes());
        tests += &integer(x, x.to_be_bytes(), x.to_le_bytes());
        tests += "}\n";
    }
    passes(&tests);
}

#[test]
fn a_structure_is_read_at_an_offset_or_refused_with_a_reason() {
    passes(
        r#"
fn refuses(b: bytes, at: u64, why: wire::ReadError) -> bool {
    return wire::read::<Item>(b, at) == Result::Err(why);
}
test "whole" {
    let item = Item { id: 258, share: 3328, open: true };
    let b: bytes = b"!\x01\x02\x0d\x00\x01?";
    assert(wire::read::<Item>(b, 1) == Result::Ok(wire::Read { value: item, next: 6 }));
    assert(wire::finish(b, 7, item) == Result::Ok(item));
}
test "short" {
    let b: bytes = b"\x01\x02\x0d\x00\x01";
    for end in 0..5 {
        assert(refuses(b[0..end], 0, wire::ReadError::TooShort));
    }
    for at in 1..7 {
        assert(refuses(b, at, wire::ReadError::TooShort));
    }
}
test "not canonical" {
    assert(refuses(b"\x01\x02\x0d\x01\x01", 0, wire::ReadError::NotCanonical));
    assert(refuses(b"\x01\x02\xff\xff\x01", 0, wire::ReadError::NotCanonical));
    assert(refuses(b"\x01\x02\x0d\x00\x02", 0, wire::ReadError::NotCanonical));
}
"#,
    );
}

#[test]
fn an_array_that_fits_the_default_profile_converts_both_ways() {
    passes(
        r#"
fn there_and_back<const N: usize>() -> bool {
    let b = wire::from_array([7u8; N]);
    let same = wire::to_array::<N>(b) == Option::Some([7; N]);
    return len(b) == N && same && wire::to_array::<N>(b[1..N]) == Option::None
        && wire::to_array::<N>(b + b"\x07") == Option::None;
}
test "sizes" {
    assert(there_and_back::<1>() && there_and_back::<479>() && there_and_back::<480>());
}
test "a long field" {
    let part = wire::from_array([7u8; 480]);
    let body = part + part + part + part;
    let b = wire::encode_prefixed_be::<16>(body) + wire::encode_prefixed_le::<32>(body);
    assert(b[0..2] == b"\x07\x80" && b[1922..1926] == b"\x80\x07\x00\x00");
    assert(wire::read_prefixed_be::<16>(b, 0) == Result::Ok(wire::Span { start: 2, next: 1922 }));
    assert(wire::read_prefixed_le::<32>(b, 1922) == Result::Ok(wire::Span { start: 1926, next: 3846 }));
    assert(b[2..1922] == body && b[1926..3846] == body && len(b) == 3846);
}
"#,
    );
}

#[test]
fn a_broken_precondition_stops_and_never_shortens() {
    let source = format!(
        "{HEAD}
test \"short\" {{ assert(len(wire::fixed::<4>(b\"abc\")) == 4); }}
test \"long\" {{ assert(len(wire::fixed::<4>(b\"abcde\")) == 4); }}
test \"big\" {{ assert(len(wire::encode_prefixed_be::<8>(wire::from_array([0; 256]))) > 0); }}
test \"little\" {{ assert(len(wire::encode_prefixed_le::<8>(wire::from_array([0; 256]))) > 0); }}
"
    );
    let found = outcomes(&program(&source).checked().program);
    for outcome in &found[..2] {
        assert!(
            matches!(outcome, InterpTestOutcome::Reject { .. }),
            "{outcome:?}"
        );
    }
    for outcome in &found[2..] {
        let InterpTestOutcome::Trap { kind, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(*kind, TrapKind::ArithmeticOverflow);
    }
}

#[test]
fn a_length_prefix_has_at_most_64_bits() {
    for call in [
        "wire::encode_prefixed_be::<128>(b\"\") == b\"\"",
        "wire::encode_prefixed_le::<128>(b\"\") == b\"\"",
        "wire::read_prefixed_be::<128>(b\"\", 0) == Result::Err(wire::ReadError::TooShort)",
        "wire::read_prefixed_le::<128>(b\"\", 0) == Result::Err(wire::ReadError::TooShort)",
    ] {
        let source = format!("{HEAD}test \"wide\" {{ assert({call}); }}");
        let rejected = load(&source).expect_err(call);
        let found: Vec<_> = rejected.diagnostics.iter().map(|d| d.code).collect();
        assert_eq!(found, [codes::UNSATISFIED], "{call}");
    }
}

fn findings(function: &str) -> Vec<&'static str> {
    let program = program(&format!("{HEAD}{function}"));
    let mut found: Vec<_> = (secrecy::check(&program.checked().program).iter())
        .map(|d| d.code)
        .collect();
    found.dedup();
    found
}

#[test]
fn a_secret_reaches_no_sink_in_a_conversion() {
    for function in [
        "fn f(x: secret [u8; 40]) -> bytes { return wire::from_array(x); }",
        "fn f(x: secret bytes) -> [u8; 32] { return wire::fixed(x); }",
        "fn f(x: secret u64) -> [u8; 8] { return wire::to_be(x); }",
        "fn f(x: secret u256) -> [u8; 32] { return wire::to_le(x); }",
        "fn f(x: secret [u8; 32]) -> u256 { return wire::from_be(x); }",
        "fn f(x: secret [u8; 8]) -> u64 { return wire::from_le(x); }",
        "fn f(x: secret u128) -> bytes { return wire::encode_be(x); }",
        "fn f(x: secret u128) -> bytes { return wire::encode_le(x); }",
        "fn f(x: secret bytes) -> bytes { return wire::encode_prefixed_be::<16>(x); }",
        "fn f(x: secret bytes) -> bytes { return wire::encode_prefixed_le::<16>(x); }",
        "fn f(x: secret bytes) -> public u64 { return len(wire::encode_prefixed_be::<8>(x)); }",
        "fn f(b: secret bytes, x: secret u8) -> Result<u8, wire::ReadError> { return wire::finish(b, 1, x); }",
        "fn f(x: secret bytes) -> u32 { return wire::from_be(wire::fixed(x[4..8])); }",
        "fn f(b: secret bytes) -> u8 { return match wire::finish(b, 1, 7u8) { Result::Ok(n) => n, Result::Err(e) => 0 }; }",
    ] {
        assert_eq!(findings(function), [""; 0], "{function}");
    }
}

#[test]
fn a_secret_result_keeps_its_label() {
    for function in [
        "fn f(x: secret [u8; 40]) -> public bytes { return wire::from_array(x); }",
        "fn f(x: secret bytes) -> public [u8; 32] { return wire::fixed(x); }",
        "fn f(x: secret bytes) -> public Option<[u8; 32]> { return wire::to_array(x); }",
        "fn f(x: secret u64) -> public [u8; 8] { return wire::to_be(x); }",
        "fn f(x: secret u64) -> public [u8; 8] { return wire::to_le(x); }",
        "fn f(x: secret [u8; 8]) -> public u64 { return wire::from_be(x); }",
        "fn f(x: secret [u8; 8]) -> public u64 { return wire::from_le(x); }",
        "fn f(x: secret u64) -> public bytes { return wire::encode_be(x); }",
        "fn f(x: secret u64) -> public bytes { return wire::encode_le(x); }",
        "fn f(x: secret bytes) -> public Option<u64> { return wire::decode_be(x); }",
        "fn f(x: secret bytes) -> public Option<u64> { return wire::decode_le(x); }",
        "fn f(x: secret bytes) -> public bytes { return wire::encode_prefixed_be::<8>(x); }",
        "fn f(x: secret bytes) -> public bytes { return wire::encode_prefixed_le::<8>(x); }",
    ] {
        assert_eq!(findings(function), [codes::SECRET_TO_PUBLIC], "{function}");
    }
}

#[test]
fn a_reader_refuses_a_secret() {
    for (function, code) in [
        (
            "fn f(x: secret bytes) -> bool { return wire::read::<u8>(x, 0) == Result::Err(wire::ReadError::TooShort); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(x: secret bytes) -> bool { return wire::read_le::<16>(x, 0) == Result::Err(wire::ReadError::TooShort); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(x: secret bytes) -> bool { return wire::read_prefixed_be::<8>(x, 0) == Result::Err(wire::ReadError::TooShort); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(x: secret bytes) -> bool { return wire::read_prefixed_le::<8>(x, 0) == Result::Err(wire::ReadError::TooShort); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(b: bytes, x: secret u64) -> bool { return wire::read_array::<4>(b, x) == Result::Err(wire::ReadError::TooShort); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(b: bytes, x: secret u64) -> bool { return wire::finish(b, x, true) == Result::Ok(true); }",
            codes::SECRET_IN_CALLEE,
        ),
        (
            "fn f(x: secret bytes) -> u64 { return match wire::read_array::<4>(x, 0) { Result::Ok(r) => r.next, Result::Err(e) => 0 }; }",
            codes::SECRET_BRANCH,
        ),
        (
            "fn f(x: secret bytes) -> u8 { return match wire::to_array::<4>(x) { Option::Some(a) => a[0], Option::None => 0 }; }",
            codes::SECRET_BRANCH,
        ),
        (
            "fn f(x: secret bytes) -> u16 { return match wire::decode_be::<16>(x) { Option::Some(n) => n, Option::None => 0 }; }",
            codes::SECRET_BRANCH,
        ),
        (
            "fn f(b: bytes, x: secret u8) -> u8 { return match wire::finish(b, 1, x) { Result::Ok(n) => n, Result::Err(e) => 0 }; }",
            codes::SECRET_BRANCH,
        ),
    ] {
        assert_eq!(findings(function), [code], "{function}");
    }
}

#[test]
fn a_damaged_record_is_not_printed_and_one_of_another_length_is_not_delivered() {
    let program = program(PARCEL);
    let run = on_both(&program, &[]);
    let record = run.sent(0).to_vec();
    assert_eq!(
        hex(&record),
        hex(b"\0\0\0\0\0\0\x07\x3210115\x01\x2e\x09\0\0\x0cAda Lovelace")
    );
    assert_eq!(run.sent(1), [1]);
    assert_eq!(run.session().accepted, [true, true]);

    for (at, byte) in [(13, 2), (18, 11), (18, 13), (18, 255)] {
        let mut damaged = record.clone();
        damaged[at] = byte;
        let run = on_both(&program, &[(0, &damaged)]);
        assert_eq!(run.sent(1), [0], "byte {at} is {byte}");
        assert_eq!(
            run.session().accepted,
            [false, false],
            "byte {at} is {byte}"
        );
    }

    let long = [&record[..], &[0]].concat();
    for payload in [&record[..30], &long, &[]] {
        let run = on_both(&program, &[(0, payload)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(0), "{payload:?}");
    }
}
