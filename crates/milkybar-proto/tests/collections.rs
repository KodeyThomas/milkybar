mod common;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::{InterpOptions, codes, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/binary.mb\" as binary;
import \"std/encoding.mb\" as encoding;
import \"std/linear.mb\" as linear;
import \"std/polynomial.mb\" as polynomial;
import \"std/quotient.mb\" as quotient;
import \"std/residue.mb\" as residue;
field F = 17u256;
field Q = 3329u256;
field L = 3329u256 encoding little_endian;
field P = 57896044618658097711785492504343953926634992332820282019728792003956564819949u256;
struct Cube {}
impl quotient::Modulus for Cube {
    type Base = residue::Residue<257>;
    const DEGREE: usize = 3;
    fn tail() -> [Self::Base; Self::DEGREE] { return [residue::Residue::reduce(1u8); 3]; }
}
type Small = encoding::BigEndian<F>;
type Big = encoding::BigEndian<Q>;
type Little = encoding::LittleEndian<L>;
type Wide = encoding::BigEndian<P>;
fn small(x: F) -> Small { return encoding::BigEndian::new(x); }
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
fn m25_a_value_has_one_encoding_and_other_payloads_are_refused() {
    let mut wide = [0xffu8; 32];
    (wide[0], wide[31]) = (0x7f, 0xec);
    let mut modulus = wide;
    modulus[31] = 0xed;
    let vector = |ty: &str, n: usize| format!("linear::Vector<{ty}, {n}>");
    let mut tests = [
        codec("bool", "bool", "true", &[1], &[&[2], &[], &[1, 0]]),
        codec("u8", "u8", "255", &[255], &[&[], &[0, 255]]),
        codec("u16", "u16", "258", &[1, 2], &[&[1], &[1, 2, 0]]),
        codec("i8", "i8", "-128", &[128], &[&[]]),
        codec("i16", "i16", "-2", &[255, 254], &[&[254]]),
        codec("i32", "i32", "2147483647", &[127, 255, 255, 255], &[]),
        codec("F", "Small", "small(16)", &[0x10], &[&[0x11], &[0, 0x10]]),
        codec(
            "Q",
            "Big",
            "Big::new(3328)",
            &[0x0d, 0],
            &[&[0x0d, 1], &[0]],
        ),
        codec(
            "L",
            "Little",
            "Little::new(3328)",
            &[0, 0x0d],
            &[&[1, 0x0d], &[0]],
        ),
        codec("P", "Wide", "Wide::new(-1)", &wide, &[&modulus, &[255; 32]]),
        codec(
            "residue below 256",
            "residue::Residue<256>",
            "residue::Residue::reduce(255u8)",
            &[255],
            &[&[], &[0, 255]],
        ),
        codec(
            "residue below 257",
            "residue::Residue<257>",
            "residue::Residue::reduce(256u16)",
            &[1, 0],
            &[&[1, 1], &[0]],
        ),
        codec(
            "residues",
            &vector("residue::Residue<12>", 2),
            "linear::Vector::from_array([residue::Residue::reduce(11u8), residue::Residue::reduce(12u8)])",
            &[11, 0],
            &[&[12, 0], &[11, 12]],
        ),
        codec(
            "binary",
            "binary::Binary<283>",
            "binary::Binary::reduce(0x57u8)",
            &[0x57],
            &[&[], &[0, 0x57]],
        ),
        codec(
            "binary of degree 9",
            "binary::Binary<529>",
            "binary::Binary::reduce(0x101u16)",
            &[1, 1],
            &[&[2, 0], &[1]],
        ),
        codec(
            "quotient",
            "quotient::Quotient<Cube>",
            "quotient::Quotient::from_coeffs([residue::Residue::reduce(256u16), \
             residue::Residue::reduce(2u8), residue::Residue::reduce(0u8)])",
            &[1, 0, 0, 2, 0, 0],
            &[&[1, 1, 0, 2, 0, 0], &[1, 0, 0, 2]],
        ),
        codec(
            "vector",
            &vector("Small", 2),
            "linear::Vector::from_array([small(16), small(2)])",
            &[0x10, 2],
            &[&[0x10, 0x11], &[0x11, 2], &[0x10], &[0x10, 2, 0]],
        ),
        codec(
            "nested",
            &vector(&vector("bool", 2), 2),
            "linear::Vector::from_array([linear::Vector::from_array([true, false]); 2])",
            &[1, 0, 1, 0],
            &[&[1, 0, 1, 2], &[1, 0]],
        ),
        codec(
            "matrix",
            "linear::Matrix<u16, 2, 3>",
            "linear::Matrix::from_rows([[1, 2, 3], [4, 5, 258]])",
            &[0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 1, 2],
            &[&[0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 1]],
        ),
        codec(
            "polynomial",
            "polynomial::Polynomial<Big, 3>",
            "polynomial::Polynomial::from_coeffs([Big::new(1), Big::new(258), Big::new(0)])",
            &[0, 1, 1, 2, 0, 0],
            &[&[0, 1, 1, 2], &[0, 1, 0x0d, 1, 0, 0]],
        ),
    ]
    .concat();
    for (name, ty, value) in [
        ("no coordinates", vector("u16", 0), "vector([])"),
        ("no rows", "linear::Matrix<u16, 0, 3>".into(), "matrix([])"),
        (
            "no columns",
            "linear::Matrix<Small, 2, 0>".into(),
            "matrix([[], []])",
        ),
    ] {
        let value = value
            .replace("vector(", "linear::Vector::from_array(")
            .replace("matrix(", "linear::Matrix::from_rows(");
        tests += &codec(name, &ty, &value, &[], &[&[0]]);
    }
    passes(&tests);
}

#[test]
fn m25_wide_integers_keep_their_byte_order_and_sign() {
    passes(
        "test \"unsigned\" {
    let x: UInt<512> = (1 << 511) + 258;
    let mut wire = [0u8; 64];
    wire[0] = 128;
    wire[62] = 1;
    wire[63] = 2;
    assert(algebra::Codec::encode(x) == Option::Some(wire));
    assert(algebra::Codec::decode(wire) == Option::Some(x));
}
test \"signed\" {
    let least: i256 = -57896044618658097711785492504343953926634992332820282019728792003956564819968;
    let mut wire = [0u8; 32];
    wire[0] = 128;
    assert(i256::encode(least) == Option::Some(wire) && i256::decode(wire) == Option::Some(least));
    assert(i256::encode(-1) == Option::Some([255; 32]) && i256::decode([255; 32]) == Option::Some(-1));
}",
    );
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
fn e(value: F) -> Element { return Element { value: value }; }
";

#[test]
fn m25_a_permissive_decoder_accepts_only_what_it_encodes() {
    passes(&format!(
        "{ELEMENT}test \"alone\" {{
    let exact: Option<Element> = encoding::decode_bytes(b\"\\x10\");
    let reduced: Option<Element> = encoding::decode_bytes(b\"\\x12\");
    let zero: Option<Element> = encoding::decode_bytes(b\"\\x00\");
    assert(exact == Option::Some(e(16)) && reduced == Option::None && zero == Option::None);
}}
test \"in a vector\" {{
    let exact: Option<linear::Vector<Element, 2>> = algebra::Codec::decode([1, 16]);
    let reduced: Option<linear::Vector<Element, 2>> = algebra::Codec::decode([1, 18]);
    assert(exact == Option::Some(linear::Vector::from_array([e(1), e(16)])));
    assert(reduced == Option::None);
    let rows: Option<linear::Matrix<Element, 2, 1>> = algebra::Codec::decode([18, 1]);
    assert(rows == Option::None);
}}
test \"a component without an encoding\" {{
    let v = linear::Vector::from_array([e(1), e(0)]);
    let m = linear::Matrix::from_rows([[e(0)], [e(1)]]);
    let p = polynomial::Polynomial::from_coeffs([e(1), e(0)]);
    assert(algebra::Codec::encode(v) == Option::None);
    assert(algebra::Codec::encode(m) == Option::None);
    assert(algebra::Codec::encode(p) == Option::None);
}}"
    ));
}

#[test]
fn m25_a_role_gets_the_bytes_of_the_message_and_refuses_the_same_payloads() {
    let source = format!(
        "{HEAD}fn row(a: F, b: F) -> [Small; 2] {{ return [small(a), small(b)]; }}
fn bytes_of(m: linear::Matrix<F, 2, 2>) -> [u8; 4] {{
    let r = m.rows;
    let packed = linear::Matrix::from_rows([row(r[0][0], r[0][1]), row(r[1][0], r[1][1])]);
    return match algebra::Codec::encode(packed) {{
        Option::Some(wire) => wire,
        Option::None => [255; 4]
    }};
}}
fn valid(wire: [u8; 4]) -> bool {{
    let found: Option<linear::Matrix<Small, 2, 2>> = algebra::Codec::decode(wire);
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

#[test]
fn a_type_without_a_codec_is_refused_where_it_is_encoded() {
    for (value, missing) in [
        ("linear::Vector<F, 2>", "`F` does not implement"),
        ("linear::Vector<Key, 2>", "`Key` does not implement"),
        ("Option<u8>", "does not implement"),
    ] {
        let source = format!(
            "{HEAD}opaque struct Key {{ v: u8 }}
fn f(x: {value}) {{ let wire = algebra::Codec::encode(x); }}"
        );
        let errors = load(&source).expect_err(value).diagnostics;
        let [error] = &errors[..] else {
            panic!("{value}: {errors:?}");
        };
        assert_eq!(error.code, codes::MISSING_IMPL, "{value}");
        assert!(error.message.contains(missing), "{value}: {error:?}");
    }
}
