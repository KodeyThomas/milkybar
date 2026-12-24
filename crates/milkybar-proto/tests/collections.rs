mod common;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::{InterpOptions, codes, module, preview, secrecy};
use milkybar_lower::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, run_tests_differential,
};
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
    agrees(&format!("{HEAD}{tests}"));
}

fn agrees(source: &str) {
    let whole = program(source);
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

const HELPERS: &str = "import \"std/collections/array.mb\" as array;
import \"std/collections/slots.mb\" as slots;
import \"std/collections/vec.mb\" as vec;
";

#[test]
fn each_collection_module_agrees_on_the_interpreter_and_the_vm() {
    for (module, tests) in [("array", 8), ("count", 2), ("slots", 3), ("vec", 7)] {
        let root = format!("std/collections/{module}.mb");
        let checked = preview::check(&root, module::std_file);
        let program = checked.checked.expect(module).program;
        assert_eq!(secrecy::check(&program), [], "{module}");
        let options = InterpOptions::default();
        let report = run_tests_differential(&program, &Profile::default_profile(), &options);
        assert_eq!(report.tests.len(), tests, "{module}");
        assert_eq!(report.passed_count(), tests, "{report:?}");
    }
}

#[test]
fn the_collection_helpers_compare_opaque_elements_with_their_own_equality() {
    agrees(&format!(
        "import \"std/algebra.mb\" as algebra;
{HELPERS}opaque struct Angle {{ turns: u8, quarters: u8 }}
impl algebra::Equal for Angle {{
    fn equal(a: Self, b: Self) -> bool {{ return a.quarters == b.quarters; }}
}}
fn angle(turns: u8, quarters: u8) -> Angle {{
    return Angle {{ turns: turns, quarters: quarters }};
}}
test \"equal angles\" {{
    let xs = [angle(0, 1), angle(5, 2), angle(7, 1)];
    assert(array::count(xs, angle(9, 1)) == 2 && array::contains(xs, angle(0, 2)));
    assert(array::find(xs, angle(0, 2)) == Option::Some(1));
    assert(array::find(xs, angle(0, 3)) == Option::None);
    let ys: Vec<Angle, 4> = vec::from_array(xs);
    assert(vec::contains(ys, angle(0, 2)) && !vec::contains(ys, angle(0, 0)));
    assert(vec::last(ys) == Option::Some(angle(0, 1)));
}}"
    ));
}

#[test]
fn x10_elements_with_bytes_run_on_the_interpreter_only() {
    let whole = program(&format!(
        "{HELPERS}struct Note {{ text: bytes, page: u8 }}
fn note(text: bytes) -> Note {{ return Note {{ text: text, page: 1 }}; }}
test \"array\" {{
    let xs: [bytes; 3] = [b\"ab\", b\"c\", b\"ab\"];
    assert(array::count(xs, b\"ab\") == 2 && array::contains(xs, b\"ab\"));
    assert(array::reverse(xs) == [b\"ab\", b\"c\", b\"ab\"]);
}}
test \"vec\" {{
    let xs: Vec<Note, 3> = vec::from_array([note(b\"ab\"), note(b\"\")]);
    assert(vec::length(xs) == 2 && vec::contains(xs, note(b\"\")));
}}
test \"slots\" {{
    let xs: [Option<bytes>; 2] = [Option::Some(b\"\"), Option::None];
    assert(slots::count_filled(xs) == 1 && slots::first_free(xs) == Option::Some(1));
}}"
    ));
    let options = InterpOptions::default();
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &options,
    );
    assert_eq!(report.tests.len(), 3);
    for test in &report.tests {
        let interpreter = test.interpreter.as_ref();
        assert!(
            matches!(interpreter, Some(InterpTestOutcome::Ok { .. })),
            "{test:?}"
        );
        assert!(
            matches!(test.compiled, CompiledTestOutcome::LowerRejected { .. }),
            "{test:?}"
        );
    }
}

#[test]
fn a_size_that_never_fits_is_a_compile_error() {
    for (body, site) in [
        (
            "let xs: Vec<u8, 2> = vec::from_array([1, 2, 3]);",
            "vec::from_array([1, 2, 3])",
        ),
        (
            "let part: Option<[u8; 0]> = array::copy_part([1, 2, 3], 0);",
            "array::copy_part([1, 2, 3], 0)",
        ),
    ] {
        let source = format!("{HELPERS}test \"t\" {{ {body} assert true; }}");
        let errors = load(&source).expect_err(body).diagnostics;
        assert_eq!(errors[0].code, codes::UNSATISFIED, "{errors:?}");
        assert_eq!(text(&source, errors[0].span), site, "{errors:?}");
    }
}

#[test]
fn e10_a_collection_helper_takes_a_secret_only_where_it_does_not_branch() {
    let sinks = |body: &str| {
        let source = format!(
            "{HELPERS}fn f(xs: [u8; 3], sx: secret [u8; 3], x: u8, s: secret u8, i: u64, k: secret u64,
    ys: Vec<u8, 4>, sy: secret Vec<u8, 4>, zs: secret [Option<u8>; 3],
    bs: [bytes; 3], sb: secret [bytes; 3], b: bytes, t: secret bytes, by: Vec<bytes, 4>,
    os: secret [Option<bytes>; 3], o: Option<bytes>) {{ {body} }}"
        );
        let program = load(&source).unwrap_or_else(|errors| panic!("{body}: {errors:?}"));
        (secrecy::check(&program.checked().program).iter())
            .map(|found| (found.code, text(&source, found.span).to_string()))
            .collect::<Vec<_>>()
    };
    for (ty, call) in [
        ("u64", "array::count(sx, s)"),
        ("bool", "array::contains(sx, s)"),
        ("Option<[u8; 3]>", "array::fill(sx, i, i, s)"),
        ("[u8; 3]", "array::reverse(sx)"),
        ("Option<[u8; 2]>", "array::copy_part(sx, i)"),
        ("bool", "vec::contains(ys, s)"),
        ("Option<[bytes; 3]>", "array::fill(sb, i, i, t)"),
        ("[bytes; 3]", "array::reverse(sb)"),
        ("Option<[bytes; 2]>", "array::copy_part(sb, i)"),
    ] {
        assert_eq!(sinks(&format!("let r: {ty} = {call};")), [], "{call}");
        let released = [(codes::SECRET_TO_PUBLIC, call.to_string())];
        assert_eq!(sinks(&format!("let r: public {ty} = {call};")), released);
    }
    for (ty, call) in [
        ("Option<u64>", "array::find(sx, x)"),
        ("Option<u64>", "array::find(xs, s)"),
        ("Option<[u8; 3]>", "array::fill(xs, k, 3, x)"),
        ("Option<[u8; 3]>", "array::fill(xs, 0, k, x)"),
        ("Option<[u8; 2]>", "array::copy_part(xs, k)"),
        ("Vec<u8, 4>", "vec::from_array(sx)"),
        ("u64", "vec::length(sy)"),
        ("bool", "vec::is_empty(sy)"),
        ("Option<u8>", "vec::last(sy)"),
        ("Result<Vec<u8, 4>, CapacityError>", "vec::append(ys, sy)"),
        ("Result<Vec<u8, 4>, CapacityError>", "vec::append(sy, ys)"),
        ("bool", "vec::contains(sy, x)"),
        ("u64", "array::count(sb, b)"),
        ("u64", "array::count(bs, t)"),
        ("u64", "array::count(os, o)"),
        ("bool", "array::contains(sb, b)"),
        ("bool", "array::contains(bs, t)"),
        ("bool", "vec::contains(by, t)"),
        ("u64", "slots::count_filled(zs)"),
        ("Option<u64>", "slots::first_free(zs)"),
        ("bool", "slots::all_filled(zs)"),
    ] {
        let found = sinks(&format!("let r: {ty} = {call};"));
        let refused = (codes::SECRET_IN_CALLEE, call.to_string());
        assert!(!found.is_empty(), "{call}");
        assert!(found.iter().all(|sink| *sink == refused), "{found:?}");
    }
}

fn gas(setup: &str, call: &str) -> u64 {
    let whole = program(&format!(
        "{HELPERS}test \"without\" {{ {setup} assert true; }}
test \"with\" {{ {setup} let result = {call}; assert true; }}"
    ));
    let options = InterpOptions {
        mem_bytes: 1 << 30,
        ..InterpOptions::default()
    };
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &options,
    );
    assert_eq!(report.passed_count(), 2, "{call}: {report:?}");
    report.tests[1].gas_used - report.tests[0].gas_used
}

#[test]
fn the_library_page_has_the_gas_of_each_collection_helper() {
    let page = include_str!("../../../lib/lang/README.md").replace(',', "");
    let array = "let xs = [7u64; N];";
    let vec = "let xs = vec::from_array::<u64, N, N>([7; N]);";
    let slots = "let xs = [Option::Some(7u64); N];";
    let two = &format!("{vec} let none: Vec<u64, N> = Vec::empty();");
    for (setup, function, arguments) in [
        (array, "array::count", "(xs, 7)"),
        (array, "array::contains", "(xs, 7)"),
        (array, "array::find", "(xs, 8)"),
        (array, "array::fill", "(xs, 0, N, 8)"),
        (array, "array::reverse", "(xs)"),
        (array, "array::copy_part", "::<u64, N, N>(xs, 0)"),
        ("", "vec::from_array", "::<u64, N, N>([7; N])"),
        (vec, "vec::length", "(xs)"),
        (vec, "vec::is_empty", "(xs)"),
        (vec, "vec::last", "(xs)"),
        (vec, "vec::contains", "(xs, 8)"),
        (two, "vec::append", "(none, xs)"),
        (slots, "slots::count_filled", "(xs)"),
        (slots, "slots::first_free", "(xs)"),
        (slots, "slots::all_filled", "(xs)"),
    ] {
        let call = format!("{function}{arguments}");
        let of = |n: &str| gas(&setup.replace('N', n), &call.replace('N', n));
        let row = format!("| `{function}` | {} | {} |", of("12"), of("300"));
        assert!(page.contains(&row), "{row}");
    }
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
