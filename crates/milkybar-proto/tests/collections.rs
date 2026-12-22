mod common;

use common::session::{blocked_or_rejected, on_both, program, text};
use milkybar_lang::{InterpOptions, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/encoding.mb\" as encoding;
import \"std/linear.mb\" as linear;
field F = 17u256;
field Q = 3329u256;
field L = 3329u256 encoding little_endian;
field P = 57896044618658097711785492504343953926634992332820282019728792003956564819949u256;
struct Reply { s: Q, ok: bool }
";

fn passes(tests: &str) {
    let whole = program(&format!("{HEAD}{tests}"));
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert!(!report.tests.is_empty());
    for test in &report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        assert!(
            matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. })),
            "{test:?}"
        );
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("\\x{byte:02x}")).collect()
}

fn codec(name: &str, ty: &str, value: &str, bytes: &[u8], rejected: &[&[u8]]) -> String {
    let mut test = format!(
        "test \"{name}\" {{
    let value: {ty} = {value};
    let decoded: Option<{ty}> = encoding::decode_bytes(b\"{wire}\");
    assert(algebra::Codec::encode(value) == Option::Some({bytes:?}));
    assert(algebra::Codec::decode({bytes:?}) == Option::Some(value));
    assert(decoded == Option::Some(value));
",
        wire = hex(bytes),
    );
    for (i, payload) in rejected.iter().enumerate() {
        test += &format!(
            "    let bad{i}: Option<{ty}> = encoding::decode_bytes(b\"{}\");
    assert(bad{i} == Option::None);\n",
            hex(payload)
        );
    }
    test + "}\n"
}

#[test]
fn a_role_and_a_test_count_flags_of_any_length() {
    let source = "import \"std/collections/count.mb\" as count;
fn majority<const N: usize>(votes: [bool; N]) -> bool {
    return 2 * count::count_true(votes) > N;
}
protocol Vote {
    role Board {}
    role Clerk {}
    step vote {
        Board { let small = [true, false, true]; let large = [true, false, true, false, true, false]; }
        Board -> Clerk: small;
        Board -> Clerk: large;
        Clerk { let passed = [majority(small), majority(large)]; let total = count::count_true(passed); }
        Clerk -> Board: total;
    }
    verify Clerk { assert majority(small); }
    verify Board { assert total == 1; }
}
test \"lengths\" {
    assert(majority([true, false, true]) && !majority([true, false]) && !majority([]));
    assert(count::count_true([true; 65]) == 65);
}";
    let program = program(source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(2), [0, 0, 0, 0, 0, 0, 0, 1]);
    let run = on_both(&program, &[(1, &[1, 1, 1, 1, 0, 0])]);
    assert_eq!(run.sent(2), [0, 0, 0, 0, 0, 0, 0, 2]);
    let report = run_tests_differential(
        &program.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert_eq!(report.agree_count(), 1, "{report:?}");
    assert!(matches!(
        report.tests[0].interpreter,
        Some(InterpTestOutcome::Ok { .. })
    ));
}

#[test]
fn counting_secret_flags_does_not_branch_on_them() {
    let source = "import \"std/collections/count.mb\" as count;
fn f(flags: secret [bool; 5]) -> u64 { return count::count_true(flags); }";
    let program = program(source);
    assert!(secrecy::check(&program.checked().program).is_empty());
}

#[test]
fn m25_bytes_decode_only_if_they_are_the_encoding_of_a_value() {
    let tests = [
        codec("integer", "u16", "258", &[1, 2], &[&[1], &[1, 2, 0]]),
        codec("signed", "i16", "-2", &[255, 254], &[&[254]]),
        codec("F", "F", "16", &[0x10], &[&[0x11], &[0, 0x10]]),
        codec("L", "L", "3328", &[0, 0x0d], &[&[1, 0x0d], &[0]]),
        codec(
            "structure",
            "Reply",
            "Reply { s: 258, ok: true }",
            &[1, 2, 1],
            &[&[0x0d, 1, 1], &[1, 2, 2], &[1, 2], &[1, 2, 1, 0]],
        ),
        codec(
            "matrix",
            "linear::Matrix<F, 2, 2>",
            "linear::Matrix::from_rows([[1, 2], [3, 16]])",
            &[1, 2, 3, 16],
            &[&[1, 2, 17, 16], &[1, 2, 3], &[1, 2, 3, 16, 0]],
        ),
        codec("empty", "[u16; 0]", "[]", &[], &[&[0]]),
    ];
    passes(&tests.concat());
}

#[test]
fn m25_a_wrapper_fixes_the_byte_order_of_a_field() {
    let mut wide = [0xffu8; 32];
    (wide[0], wide[31]) = (0x7f, 0xec);
    let mut little = wide;
    little.reverse();
    let mut modulus = little;
    modulus[0] = 0xed;
    let big: &[&[u8]] = &[&[0x0d, 1], &[0, 0x0d, 0], &[0]];
    let mut tests = String::new();
    for field in ["Q", "L"] {
        let value = |order: &str| format!("encoding::{order}::new({field}::reduce(3328u16))");
        tests += &codec(
            &format!("{field} big-endian"),
            &format!("encoding::BigEndian<{field}>"),
            &value("BigEndian"),
            &[0x0d, 0],
            big,
        );
        tests += &codec(
            &format!("{field} little-endian"),
            &format!("encoding::LittleEndian<{field}>"),
            &value("LittleEndian"),
            &[0, 0x0d],
            &[&[1, 0x0d], &[0]],
        );
    }
    tests += &codec(
        "one byte",
        "encoding::LittleEndian<F>",
        "encoding::LittleEndian::new(F::reduce(16u8))",
        &[0x10],
        &[&[0x11]],
    );
    tests += &codec(
        "wide",
        "encoding::LittleEndian<P>",
        "encoding::LittleEndian::new(-P::reduce(1u8))",
        &little,
        &[&modulus, &[255; 32]],
    );
    passes(&tests);
}

#[test]
fn a_wrapped_secret_is_encoded_without_a_branch() {
    let program = program(&format!(
        "{HEAD}fn f(x: secret L) -> Option<[u8; 2]> {{
    return algebra::Codec::encode(encoding::BigEndian::new(x));
}}
fn g(x: secret Q) -> Option<[u8; 2]> {{
    return algebra::Codec::encode(encoding::LittleEndian::new(x));
}}"
    ));
    assert!(secrecy::check(&program.checked().program).is_empty());
}

const ELEMENT: &str = "opaque struct Element { value: F }
impl algebra::Equal for Element {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Codec for Element {
    const SIZE: usize = 1;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]> {
        if value.value == 0 { return Option::None; }
        return Option::Some(to_be_bytes(value.value));
    }
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self> {
        return Option::Some(Element { value: F::reduce(wire[0]) });
    }
}
";

#[test]
fn m25_a_permissive_decoder_accepts_only_what_it_encodes() {
    passes(&format!(
        "{ELEMENT}test \"reduced\" {{
    let exact: Option<Element> = encoding::decode_bytes(b\"\\x10\");
    let reduced: Option<Element> = encoding::decode_bytes(b\"\\x12\");
    let zero: Option<Element> = encoding::decode_bytes(b\"\\x00\");
    assert(exact == Option::Some(Element {{ value: 16 }}));
    assert(reduced == Option::None && zero == Option::None);
}}"
    ));
}

#[test]
fn m25_a_role_gets_the_bytes_of_the_message_and_refuses_the_same_payloads() {
    let source = format!(
        "{HEAD}fn bytes_of(m: linear::Matrix<F, 2, 2>) -> [u8; 4] {{
    return match algebra::Codec::encode(m) {{
        Option::Some(wire) => wire,
        Option::None => [255; 4]
    }};
}}
fn valid(wire: [u8; 4]) -> bool {{
    let found: Option<linear::Matrix<F, 2, 2>> = algebra::Codec::decode(wire);
    return match found {{ Option::Some(m) => true, Option::None => false }};
}}
protocol Send {{
    role A {{ let m: linear::Matrix<F, 2, 2> = linear::Matrix::from_rows([[1, 2], [3, 16]]); }}
    role B {{}}
    step s {{
        A {{ let wire = bytes_of(m); }}
        A -> B: m;
        A -> B: wire;
    }}
    verify B {{ assert valid(wire); assert bytes_of(m) == wire; }}
}}"
    );
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(run.sent(0), [1, 2, 3, 16]);
    assert_eq!(run.sent(1), run.sent(0));

    let malformed: &[u8] = &[1, 2, 17, 16];
    let run = on_both(&program, &[(0, malformed)]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
    let run = on_both(&program, &[(1, malformed)]);
    let site = blocked_or_rejected(&run, 1);
    assert_ne!(site.kind, AssertKind::Decode(1));
    assert_eq!(text(&source, site.span), "assert valid(wire)");
}
