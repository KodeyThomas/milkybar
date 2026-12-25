mod common;

use std::fmt::Write;

use common::session::{load, program, text};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, TrapKind, codes, secrecy};
use milkybar_lower::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, run_tests_differential,
};
use milkybar_vm::Profile;

const PAGE: &str = include_str!("../../../docs/single-language/14b-library-reference.md");

const HEADER: &str = "| Function | Domain | Errors | Accepts a secret as |";

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/rational.mb\" as rational;
import \"std/residue.mb\" as residue;
import \"std/linear.mb\" as linear;
import \"std/polynomial.mb\" as poly;
import \"std/quotient.mb\" as quotient;
import \"std/binary.mb\" as binary;
import \"std/curve.mb\" as curve;
import \"std/result.mb\" as result;
field F = 43u256;
field Zr = 11u256;
field Q = 7237005577332262213973186563042994240857116359379907606001950938285454250989u256;
struct Root {}
impl quotient::Modulus for Root {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}
struct Toy {}
impl curve::Curve for Toy {
    type Base = F;
    type Scalar = Zr;
    const COFACTOR: nat = 4;
    fn a() -> Self::Base { return 1; }
    fn b() -> Self::Base { return 0; }
    fn generator() -> curve::Coordinates<Self::Base> { return curve::Coordinates { x: 4, y: 5 }; }
}
struct Even {}
impl curve::Curve for Even {
    type Base = Byte;
    type Scalar = Zr;
    const COFACTOR: nat = 1;
    fn a() -> Self::Base { return Byte::zero(); }
    fn b() -> Self::Base { return Byte::zero(); }
    fn generator() -> curve::Coordinates<Self::Base> { return curve::Coordinates { x: Byte::one(), y: Byte::one() }; }
}
struct Pair { a: u8, b: F }
type Id = distinct u8;
type Error = algebra::ArithmeticError;
type Fraction = rational::Rational<i8>;
type Hour = residue::Residue<12>;
type Mod = residue::Modular<8>;
type V = linear::Vector<F, 2>;
type M = linear::Matrix<F, 2, 2>;
type Poly = poly::Polynomial<F, 3>;
type Ext = quotient::Quotient<Root>;
type Byte = binary::Binary<283>;
type Pt = curve::Point<Toy>;
type EvenPt = curve::Point<Even>;
";

struct Case {
    row: &'static str,
    parameters: &'static str,
    result: &'static str,
    call: &'static str,
}

const fn case(
    row: &'static str,
    parameters: &'static str,
    result: &'static str,
    call: &'static str,
) -> Case {
    Case {
        row,
        parameters,
        result,
        call,
    }
}

const ALGEBRA: &[Case] = &[
    case("`sum(xs)` of fields", "xs: [F; 3]", "F", "algebra::sum(xs)"),
    case(
        "`sum(xs)` of integers",
        "xs: [u8; 3]",
        "u8",
        "algebra::sum(xs)",
    ),
    case(
        "`multiply(k, x)` of a field",
        "k: u8, x: F",
        "F",
        "algebra::multiply(k, x)",
    ),
    case(
        "`multiply(k, x)` of an integer",
        "k: u8, x: i8",
        "i8",
        "algebra::multiply(k, x)",
    ),
    case(
        "`power(x, k)` of a field",
        "x: F, k: u8",
        "F",
        "algebra::power(x, k)",
    ),
    case(
        "`power(x, k)` of an integer",
        "x: u8, k: u8",
        "u8",
        "algebra::power(x, k)",
    ),
    case("`bytes_of(x)`", "x: u16", "[u8; 2]", "algebra::bytes_of(x)"),
    case(
        "`integer_of(bytes)`",
        "bytes: [u8; 2]",
        "u16",
        "algebra::integer_of(bytes)",
    ),
    case("`add(a, b)` of fields", "a: F, b: F", "F", "F::add(a, b)"),
    case(
        "`add(a, b)` of integers",
        "a: u8, b: u8",
        "u8",
        "u8::add(a, b)",
    ),
    case(
        "`add(a, b)` of integers",
        "a: i8, b: i8",
        "i8",
        "i8::add(a, b)",
    ),
    case("`mul(a, b)` of fields", "a: F, b: F", "F", "F::mul(a, b)"),
    case(
        "`mul(a, b)` of integers",
        "a: u8, b: u8",
        "u8",
        "u8::mul(a, b)",
    ),
    case(
        "`mul(a, b)` of integers",
        "a: i8, b: i8",
        "i8",
        "i8::mul(a, b)",
    ),
    case("`neg(a)` of a field", "a: F", "F", "F::neg(a)"),
    case("`neg(a)` of an integer", "a: i8", "i8", "i8::neg(a)"),
    case(
        "`equal(a, b)`",
        "a: F, b: F",
        "bool",
        "algebra::Equal::equal(a, b)",
    ),
    case(
        "`equal(a, b)`",
        "a: i8, b: i8",
        "bool",
        "algebra::Equal::equal(a, b)",
    ),
    case(
        "`equal(a, b)`",
        "a: [u8; 2], b: [u8; 2]",
        "bool",
        "algebra::Equal::equal(a, b)",
    ),
    case(
        "`equal(a, b)`",
        "a: Pair, b: Pair",
        "bool",
        "algebra::Equal::equal(a, b)",
    ),
    case(
        "`equal(a, b)`",
        "a: Option<F>, b: Option<F>",
        "bool",
        "algebra::Equal::equal(a, b)",
    ),
    case("`inverse(a)`", "a: F", "Option<F>", "F::inverse(a)"),
    case(
        "`value(a)`",
        "a: F",
        "u256",
        "algebra::PrimeField::value(a)",
    ),
    case(
        "`encode(value)` of `bool`, an unsigned integer, a field or `Bytes<N>`",
        "value: F",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of `bool`, an unsigned integer, a field or `Bytes<N>`",
        "value: u8",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of `bool`, an unsigned integer, a field or `Bytes<N>`",
        "value: bool",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of `bool`, an unsigned integer, a field or `Bytes<N>`",
        "value: Bytes<2>",
        "Option<[u8; 2]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of a signed integer",
        "value: i8",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of an array, distinct type or transparent structure",
        "value: [u8; 2]",
        "Option<[u8; 2]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of an array, distinct type or transparent structure",
        "value: [F; 2]",
        "Option<[u8; 2]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of an array, distinct type or transparent structure",
        "value: Id",
        "Option<[u8; 1]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`encode(value)` of an array, distinct type or transparent structure",
        "value: Pair",
        "Option<[u8; 2]>",
        "algebra::Codec::encode(value)",
    ),
    case(
        "`decode(wire)` of an integer or `Bytes<N>`",
        "wire: [u8; 1]",
        "Option<u8>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an integer or `Bytes<N>`",
        "wire: [u8; 1]",
        "Option<i8>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an integer or `Bytes<N>`",
        "wire: [u8; 2]",
        "Option<Bytes<2>>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of a field or `bool`",
        "wire: [u8; 1]",
        "Option<F>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of a field or `bool`",
        "wire: [u8; 1]",
        "Option<bool>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an array, distinct type or transparent structure",
        "wire: [u8; 2]",
        "Option<[u8; 2]>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an array, distinct type or transparent structure",
        "wire: [u8; 2]",
        "Option<[F; 2]>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an array, distinct type or transparent structure",
        "wire: [u8; 1]",
        "Option<Id>",
        "algebra::Codec::decode(wire)",
    ),
    case(
        "`decode(wire)` of an array, distinct type or transparent structure",
        "wire: [u8; 2]",
        "Option<Pair>",
        "algebra::Codec::decode(wire)",
    ),
];

const RATIONAL: &[Case] = &[
    case(
        "`new(n, d)`",
        "n: i8, d: i8",
        "Result<Fraction, Error>",
        "Fraction::new(n, d)",
    ),
    case(
        "`numerator(a)`",
        "a: Fraction",
        "i8",
        "Fraction::numerator(a)",
    ),
    case(
        "`denominator(a)`",
        "a: Fraction",
        "i8",
        "Fraction::denominator(a)",
    ),
    case(
        "`add(a, b)`",
        "a: Fraction, b: Fraction",
        "Result<Fraction, Error>",
        "Fraction::add(a, b)",
    ),
    case(
        "`sub(a, b)`",
        "a: Fraction, b: Fraction",
        "Result<Fraction, Error>",
        "Fraction::sub(a, b)",
    ),
    case(
        "`mul(a, b)`",
        "a: Fraction, b: Fraction",
        "Result<Fraction, Error>",
        "Fraction::mul(a, b)",
    ),
    case(
        "`div(a, b)`",
        "a: Fraction, b: Fraction",
        "Result<Fraction, Error>",
        "Fraction::div(a, b)",
    ),
    case(
        "`neg(a)`",
        "a: Fraction",
        "Result<Fraction, Error>",
        "Fraction::neg(a)",
    ),
    case(
        "`scale(k, a)`",
        "k: i8, a: Fraction",
        "Result<Fraction, Error>",
        "rational::scale(k, a)",
    ),
    case(
        "`is_less(a, b)`",
        "a: Fraction, b: Fraction",
        "bool",
        "rational::is_less(a, b)",
    ),
    case("`a == b`", "a: Fraction, b: Fraction", "bool", "a == b"),
    case(
        "`encode(value)`",
        "value: Fraction",
        "Option<[u8; 2]>",
        "Fraction::encode(value)",
    ),
    case(
        "`decode(wire)`",
        "wire: [u8; 2]",
        "Option<Fraction>",
        "Fraction::decode(wire)",
    ),
];

const RESIDUE: &[Case] = &[
    case(
        "`Residue::new(x)`",
        "x: u8",
        "Result<Hour, Error>",
        "Hour::new(x)",
    ),
    case("`Residue::reduce(x)`", "x: u8", "Hour", "Hour::reduce(x)"),
    case("`Residue::value(a)`", "a: Hour", "u256", "Hour::value(a)"),
    case("`a + b`", "a: Hour, b: Hour", "Hour", "a + b"),
    case("`a - b`", "a: Hour, b: Hour", "Hour", "a - b"),
    case("`-a`", "a: Hour", "Hour", "-a"),
    case("`a * b`", "a: Hour, b: Hour", "Hour", "a * b"),
    case("`a == b`", "a: Hour, b: Hour", "bool", "a == b"),
    case(
        "`Residue::encode(value)`",
        "value: Hour",
        "Option<[u8; 1]>",
        "Hour::encode(value)",
    ),
    case(
        "`Residue::decode(wire)`",
        "wire: [u8; 1]",
        "Option<Hour>",
        "Hour::decode(wire)",
    ),
    case(
        "`Modular::new(x, m)`",
        "x: u8, m: u8",
        "Result<Mod, Error>",
        "Mod::new(x, m)",
    ),
    case(
        "`Modular::reduce(x, m)`",
        "x: u8, m: u8",
        "Result<Mod, Error>",
        "Mod::reduce(x, m)",
    ),
    case("`Modular::value(a)`", "a: Mod", "u8", "Mod::value(a)"),
    case("`Modular::modulus(a)`", "a: Mod", "u8", "Mod::modulus(a)"),
    case(
        "`Modular::add(a, b)`",
        "a: Mod, b: Mod",
        "Result<Mod, Error>",
        "Mod::add(a, b)",
    ),
    case(
        "`Modular::sub(a, b)`",
        "a: Mod, b: Mod",
        "Result<Mod, Error>",
        "Mod::sub(a, b)",
    ),
    case(
        "`Modular::mul(a, b)`",
        "a: Mod, b: Mod",
        "Result<Mod, Error>",
        "Mod::mul(a, b)",
    ),
    case(
        "`Modular::equal(a, b)`",
        "a: Mod, b: Mod",
        "Result<bool, Error>",
        "Mod::equal(a, b)",
    ),
    case("`Modular::neg(a)`", "a: Mod", "Mod", "Mod::neg(a)"),
    case(
        "`Modular::pow(a, e)`",
        "a: Mod, e: u8",
        "Mod",
        "Mod::pow(a, e)",
    ),
    case(
        "`Modular::inverse(a)`",
        "a: Mod",
        "Result<Mod, Error>",
        "Mod::inverse(a)",
    ),
];

const LINEAR: &[Case] = &[
    case(
        "`Vector::from_array(coords)`",
        "coords: [F; 2]",
        "V",
        "V::from_array(coords)",
    ),
    case("`Vector::dot(a, b)`", "a: V, b: V", "F", "V::dot(a, b)"),
    case(
        "`Matrix::from_rows(rows)`",
        "rows: [[F; 2]; 2]",
        "M",
        "M::from_rows(rows)",
    ),
    case("`Matrix::transpose(a)`", "a: M", "M", "M::transpose(a)"),
    case("`Matrix::apply(a, x)`", "a: M, x: V", "V", "M::apply(a, x)"),
    case(
        "`Matrix::mul(a, b)`",
        "a: M, b: M",
        "M",
        "linear::Matrix::mul(a, b)",
    ),
    case("`a + b`", "a: V, b: V", "V", "a + b"),
    case("`a + b`", "a: M, b: M", "M", "a + b"),
    case("`a - b`", "a: V, b: V", "V", "a - b"),
    case("`a - b`", "a: M, b: M", "M", "a - b"),
    case("`-a`", "a: V", "V", "-a"),
    case("`-a`", "a: M", "M", "-a"),
    case("`k * a`", "k: F, a: V", "V", "k * a"),
    case("`k * a`", "k: F, a: M", "M", "k * a"),
    case("`a == b`", "a: V, b: V", "bool", "a == b"),
];

const POLYNOMIAL: &[Case] = &[
    case(
        "`from_coeffs(coeffs)`",
        "coeffs: [F; 3]",
        "Poly",
        "Poly::from_coeffs(coeffs)",
    ),
    case("`degree(a)`", "a: Poly", "Option<u64>", "Poly::degree(a)"),
    case(
        "`evaluate(a, x)`",
        "a: Poly, x: F",
        "F",
        "Poly::evaluate(a, x)",
    ),
    case(
        "`mul(a, b)`",
        "a: Poly, b: Poly",
        "poly::Polynomial<F, 5>",
        "poly::Polynomial::mul(a, b)",
    ),
    case(
        "`interpolate(xs, ys)`",
        "xs: [F; 3], ys: [F; 3]",
        "Option<Poly>",
        "poly::interpolate(xs, ys)",
    ),
    case(
        "`interpolate_at(xs, ys, x)`",
        "xs: [F; 3], ys: [F; 3], x: F",
        "Option<F>",
        "poly::interpolate_at(xs, ys, x)",
    ),
    case(
        "`weights_at(xs, x)`",
        "xs: [F; 3], x: F",
        "Option<[F; 3]>",
        "poly::weights_at(xs, x)",
    ),
    case("`a + b`", "a: Poly, b: Poly", "Poly", "a + b"),
    case("`a - b`", "a: Poly, b: Poly", "Poly", "a - b"),
    case("`-a`", "a: Poly", "Poly", "-a"),
    case("`k * a`", "k: F, a: Poly", "Poly", "k * a"),
    case("`a == b`", "a: Poly, b: Poly", "bool", "a == b"),
];

const QUOTIENT: &[Case] = &[
    case(
        "`from_coeffs(coeffs)`",
        "coeffs: [F; 2]",
        "Ext",
        "Ext::from_coeffs(coeffs)",
    ),
    case("`a + b`", "a: Ext, b: Ext", "Ext", "a + b"),
    case("`a - b`", "a: Ext, b: Ext", "Ext", "a - b"),
    case("`-a`", "a: Ext", "Ext", "-a"),
    case("`a * b`", "a: Ext, b: Ext", "Ext", "a * b"),
    case("`k * a`", "k: F, a: Ext", "Ext", "k * a"),
    case("`a / b`", "a: Ext, b: Ext", "Ext", "a / b"),
    case("`inverse(a)`", "a: Ext", "Option<Ext>", "Ext::inverse(a)"),
    case("`a == b`", "a: Ext, b: Ext", "bool", "a == b"),
];

const BINARY: &[Case] = &[
    case("`new(x)`", "x: u16", "Result<Byte, Error>", "Byte::new(x)"),
    case("`reduce(x)`", "x: u16", "Byte", "Byte::reduce(x)"),
    case("`value(a)`", "a: Byte", "u256", "Byte::value(a)"),
    case("`a + b`", "a: Byte, b: Byte", "Byte", "a + b"),
    case("`a - b`", "a: Byte, b: Byte", "Byte", "a - b"),
    case("`-a`", "a: Byte", "Byte", "-a"),
    case("`a * b`", "a: Byte, b: Byte", "Byte", "a * b"),
    case("`a / b`", "a: Byte, b: Byte", "Byte", "a / b"),
    case(
        "`inverse(a)`",
        "a: Byte",
        "Option<Byte>",
        "Byte::inverse(a)",
    ),
    case("`a == b`", "a: Byte, b: Byte", "bool", "a == b"),
    case(
        "`encode(value)`",
        "value: Byte",
        "Option<[u8; 1]>",
        "Byte::encode(value)",
    ),
    case(
        "`decode(wire)`",
        "wire: [u8; 1]",
        "Option<Byte>",
        "Byte::decode(wire)",
    ),
];

const CURVE: &[Case] = &[
    case("`new(x, y)`", "x: F, y: F", "Option<Pt>", "Pt::new(x, y)"),
    case(
        "`coordinates(p)`",
        "p: Pt",
        "Option<curve::Coordinates<F>>",
        "Pt::coordinates(p)",
    ),
    case("`a + b`", "a: Pt, b: Pt", "Pt", "a + b"),
    case("`a - b`", "a: Pt, b: Pt", "Pt", "a - b"),
    case("`-a`", "a: Pt", "Pt", "-a"),
    case("`k * a`", "k: Zr, a: Pt", "Pt", "k * a"),
    case("`a == b`", "a: Pt, b: Pt", "bool", "a == b"),
    case(
        "`encode(value)`",
        "value: Pt",
        "Option<[u8; 3]>",
        "Pt::encode(value)",
    ),
    case(
        "`decode(wire)`",
        "wire: [u8; 3]",
        "Option<Pt>",
        "Pt::decode(wire)",
    ),
];

const MODULES: [(&str, &[Case]); 8] = [
    ("algebra", ALGEBRA),
    ("rational", RATIONAL),
    ("residue", RESIDUE),
    ("linear", LINEAR),
    ("polynomial", POLYNOMIAL),
    ("quotient", QUOTIENT),
    ("binary", BINARY),
    ("curve", CURVE),
];

fn sinks(case: &Case, secret: &[&str], label: &str) -> Vec<(&'static str, String)> {
    let mut parameters = case.parameters.to_string();
    for name in secret {
        parameters = parameters.replace(&format!("{name}: "), &format!("{name}: secret "));
    }
    let source = format!(
        "{HEAD}fn f({parameters}) {{ let r: {label} {} = {}; }}",
        case.result, case.call
    );
    let program = load(&source).unwrap_or_else(|errors| panic!("{}: {errors:?}", case.call));
    (secrecy::check(&program.checked().program).iter())
        .map(|found| (found.code, text(&source, found.span).to_string()))
        .collect()
}

fn names(case: &Case) -> Vec<&'static str> {
    (case.parameters.split(", "))
        .filter_map(|parameter| parameter.split_once(": "))
        .map(|(name, _)| name)
        .collect()
}

fn accepted(case: &Case) -> Vec<&'static str> {
    let refused = (codes::SECRET_IN_CALLEE, case.call.to_string());
    let mut accepted = names(case);
    accepted.retain(|name| {
        let found = sinks(case, &[name], "secret");
        assert!(
            found.iter().all(|sink| *sink == refused),
            "{}: {found:?}",
            case.call
        );
        found.is_empty()
    });
    if !accepted.is_empty() {
        assert_eq!(sinks(case, &accepted, "secret"), [], "{}", case.call);
        let kept = [(codes::SECRET_TO_PUBLIC, case.call.to_string())];
        assert_eq!(sinks(case, &accepted, "public"), kept);
    }
    accepted
}

fn operator(name: &str) -> &str {
    match name {
        "add" => "a + b",
        "neg" => "-a",
        "mul" => "a * b",
        "scale" => "k * a",
        "equal" => "a == b",
        _ => name,
    }
}

fn page_rows(module: &str) -> Vec<(String, String)> {
    let (_, section) = PAGE
        .split_once(&format!("# `std/{module}.mb`\n"))
        .unwrap_or_else(|| panic!("no section for {module}"));
    let section = section.split_once("\n#").map_or(section, |(text, _)| text);
    let (_, table) = section.split_once(HEADER).expect("a table of functions");
    (table.lines().skip(2))
        .map_while(|line| line.strip_prefix("| ")?.strip_suffix(" |"))
        .map(|row| {
            let cells: Vec<_> = row.split(" | ").collect();
            let [function, domain, errors, secrets] = cells[..] else {
                panic!("{row}");
            };
            assert!(!domain.is_empty() && !errors.is_empty(), "{row}");
            (function.to_string(), secrets.to_string())
        })
        .collect()
}

#[test]
fn the_library_page_says_which_parameters_accept_a_secret() {
    for (module, cases) in MODULES {
        let mut expected = Vec::new();
        for case in cases {
            let accepted = accepted(case);
            let secrets = if accepted.is_empty() {
                "—".to_string()
            } else {
                format!("`{}`", accepted.join("`, `"))
            };
            let row = (case.row.to_string(), secrets);
            if !expected.contains(&row) {
                expected.push(row);
            }
        }
        assert_eq!(page_rows(module), expected, "{module}");
    }
}

#[test]
fn checked_integers_in_a_container_refuse_a_secret() {
    const CASES: &[Case] = &[
        case(
            "",
            "a: linear::Vector<u8, 2>, b: linear::Vector<u8, 2>",
            "u8",
            "linear::Vector::dot(a, b)",
        ),
        case(
            "",
            "a: linear::Vector<u8, 2>, b: linear::Vector<u8, 2>",
            "linear::Vector<u8, 2>",
            "a + b",
        ),
        case(
            "",
            "k: i8, a: linear::Vector<i8, 2>",
            "linear::Vector<i8, 2>",
            "k * a",
        ),
        case(
            "",
            "a: linear::Matrix<u8, 2, 2>, x: linear::Vector<u8, 2>",
            "linear::Vector<u8, 2>",
            "linear::Matrix::apply(a, x)",
        ),
        case(
            "",
            "a: linear::Matrix<u8, 2, 2>, b: linear::Matrix<u8, 2, 2>",
            "linear::Matrix<u8, 2, 2>",
            "linear::Matrix::mul(a, b)",
        ),
        case(
            "",
            "a: poly::Polynomial<u8, 2>, x: u8",
            "u8",
            "poly::Polynomial::evaluate(a, x)",
        ),
        case(
            "",
            "a: poly::Polynomial<u8, 2>, b: poly::Polynomial<u8, 2>",
            "poly::Polynomial<u8, 3>",
            "poly::Polynomial::mul(a, b)",
        ),
        case(
            "",
            "a: poly::Polynomial<i8, 2>",
            "poly::Polynomial<i8, 2>",
            "-a",
        ),
    ];
    for case in CASES {
        assert!(accepted(case).is_empty(), "{}", case.call);
    }
}

#[test]
fn equality_refuses_a_secret_if_a_part_does() {
    for part in ["bytes", "Fraction"] {
        for ty in [part.to_string(), format!("Option<{part}>")] {
            let parameters = format!("a: {ty}, b: {ty}").leak();
            let equal = case("", parameters, "bool", "algebra::Equal::equal(a, b)");
            for name in ["a", "b"] {
                assert!(!sinks(&equal, &[name], "secret").is_empty(), "{ty}: {name}");
            }
        }
    }
}

fn implemented_type(line: &str) -> Option<&str> {
    let (_, name) = (line.strip_suffix(" {")?.split_once(" for "))
        .or_else(|| line.strip_suffix(" {")?.rsplit_once("> "))?;
    name.split('<').next()
}

#[test]
fn the_library_page_lists_every_function() {
    for (module, _) in MODULES {
        let path = format!("std/{module}.mb");
        let text = std_file(&path).expect("a module");
        let (source, _) = text.split_once("\ntest ").expect("a test");
        let rows = page_rows(module);
        let mut types: Vec<_> = (source.lines())
            .filter(|line| line.starts_with("impl") && !line.contains(" for "))
            .filter_map(implemented_type)
            .collect();
        types.dedup();
        let mut in_trait = false;
        let mut owner = "";
        for line in source.lines() {
            if line.starts_with("impl") {
                in_trait = line.contains(" for ");
                owner = implemented_type(line).unwrap_or_default();
            }
            let Some((head, rest)) = line.split_once("fn ") else {
                continue;
            };
            let public = head.trim() == "pub" || (in_trait && head == "    ");
            let name = rest.split(['<', '(']).next().expect("a name");
            if !public || rest.contains("()") {
                continue;
            }
            let call = if types.len() > 1 && head.starts_with(' ') {
                format!("`{owner}::{name}(")
            } else {
                format!("`{name}(")
            };
            let listed = rows.iter().any(|(row, _)| {
                row.starts_with(&call) || (in_trait && *row == format!("`{}`", operator(name)))
            });
            assert!(listed, "{path}: {owner} {name}");
        }
    }
}

fn trap(test: &str) -> Option<TrapKind> {
    let whole = program(&format!(
        "{HEAD}{FRACTIONS}test \"error\" {{ {test} assert(true); }}"
    ));
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    let [found] = &report.tests[..] else {
        panic!("{test}: {report:?}");
    };
    assert_eq!(found.verdict, DifferentialVerdict::Agree, "{test}");
    match &found.interpreter {
        Some(InterpTestOutcome::Ok { .. }) => None,
        Some(InterpTestOutcome::Trap { kind, .. }) => Some(*kind),
        other => panic!("{test}: {other:?}"),
    }
}

const FRACTIONS: &str = "const LEAST: [u8; 2] = [128, 1];
const THIRD: [u8; 2] = [1, 3];
const ZERO: [u8; 2] = [0, 1];
fn q(wire: [u8; 2]) -> Fraction {
    let none: Vec<Fraction, 1> = Vec::empty();
    let read: Option<Fraction> = algebra::Codec::decode(wire);
    return match read { Option::Some(a) => a, Option::None => none[0] };
}
fn m(x: u8, modulus: u8) -> Mod {
    let none: Vec<Mod, 1> = Vec::empty();
    return match Mod::new(x, modulus) { Result::Ok(a) => a, Result::Err(e) => none[0] };
}
";

#[test]
fn each_error_of_the_library_page_occurs() {
    for (call, error) in [
        ("Fraction::new(1, 0)", "ZeroDenominator"),
        ("Fraction::new(1, -128)", "OutOfRange"),
        ("Fraction::add(q(LEAST), q(LEAST))", "OutOfRange"),
        ("Fraction::sub(q(THIRD), q(LEAST))", "OutOfRange"),
        ("Fraction::mul(q(LEAST), q(LEAST))", "OutOfRange"),
        ("Fraction::div(q(THIRD), q(ZERO))", "DivisionByZero"),
        ("Fraction::div(q(LEAST), q(THIRD))", "OutOfRange"),
        ("Fraction::neg(q(LEAST))", "OutOfRange"),
        ("rational::scale(-1, q(LEAST))", "OutOfRange"),
        ("Hour::new(12u8)", "NotCanonical"),
        ("Mod::new(1, 1)", "InvalidModulus"),
        ("Mod::new(3, 3)", "NotCanonical"),
        ("Mod::reduce(3, 0)", "InvalidModulus"),
        ("Mod::add(m(1, 3), m(1, 4))", "ModulusMismatch"),
        ("Mod::sub(m(1, 3), m(1, 4))", "ModulusMismatch"),
        ("Mod::mul(m(1, 3), m(1, 4))", "ModulusMismatch"),
        ("Mod::equal(m(1, 3), m(1, 4))", "ModulusMismatch"),
        ("Mod::inverse(m(2, 4))", "NotInvertible"),
        ("Byte::new(256u16)", "NotCanonical"),
    ] {
        let test = format!("assert(result::err({call}) == Option::Some(Error::{error}));");
        assert_eq!(trap(&test), None, "{call}");
    }
    for call in [
        "F::inverse(0)",
        "F::decode([43])",
        "bool::decode([2])",
        "Fraction::decode([2, 4])",
        "Fraction::decode([1, 0])",
        "Hour::decode([12])",
        "Poly::degree(Poly::zero())",
        "Ext::inverse(Ext::zero())",
        "Byte::inverse(Byte::zero())",
        "Pt::new(4, 6)",
        "Pt::new(0, 0)",
        "Pt::coordinates(Pt::zero())",
        "Pt::encode(Pt::zero())",
        "Pt::decode([2, 4, 5])",
        "algebra::Codec::encode([Pt::zero()])",
        "Pair::decode([1, 43])",
    ] {
        let test = format!("assert({call} == Option::None);");
        assert_eq!(trap(&test), None, "{call}");
    }
    let overflow = Some(TrapKind::ArithmeticOverflow);
    for (test, expected) in [
        ("assert(algebra::sum([200u8, 55]) == 255);", None),
        ("let x = algebra::sum([-100i8, -100, 100]);", overflow),
        ("assert(algebra::multiply(3u8, 85u8) == 255);", None),
        ("assert(algebra::multiply(2u8, 85u8) == 170);", None),
        ("let x = algebra::multiply(2u8, 86u8);", overflow),
        ("assert(algebra::multiply(0u8, 255u8) == 0);", None),
        ("assert(algebra::power(-2i8, 7u8) == -128);", None),
        ("assert(algebra::power(-2i8, 6u8) == 64);", None),
        ("let x = algebra::power(4u8, 3u8 + 1);", overflow),
        ("let x = algebra::power(16u8, 2u8);", overflow),
        ("assert(algebra::power(255u8, 0u8) == 1);", None),
        ("let x = i8::neg(-128);", overflow),
        (
            "let x = linear::Vector::from_array([-1i8]) - linear::Vector::from_array([-128i8]);",
            overflow,
        ),
        (
            "let x = poly::Polynomial::from_coeffs([-1i8]) - poly::Polynomial::from_coeffs([-128i8]);",
            overflow,
        ),
        (
            "let b: [u8; 1] = algebra::bytes_of(258u16); assert(b == [2]);",
            None,
        ),
        (
            "let b: [u8; 3] = algebra::bytes_of(258u16); assert(b == [0, 1, 2]);",
            None,
        ),
        (
            "let x: u16 = algebra::integer_of([9u8, 1, 2]); assert(x == 258);",
            None,
        ),
    ] {
        assert_eq!(trap(test), expected, "{test}");
    }
    for test in [
        "let x = Ext::one() / Ext::zero();",
        "let x = Byte::one() / Byte::zero();",
        "let x = EvenPt::generator() + EvenPt::generator();",
    ] {
        assert!(trap(test).is_some(), "{test}");
    }
}

fn measured(setup: &str, call: &str) -> (Option<u64>, bool) {
    let source = format!(
        "{HEAD}{FRACTIONS}test \"without\" {{ {setup} assert true; }}
test \"with\" {{ {setup} let found = {call}; assert true; }}"
    );
    let report = run_tests_differential(
        &program(&source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    let ran = matches!(report.tests[1].compiled, CompiledTestOutcome::Return);
    let gas = ran.then(|| report.tests[1].gas_used - report.tests[0].gas_used);
    (gas, report.passed_count() == 2)
}

#[test]
fn the_library_page_has_the_gas_of_interpolation_and_of_fractions() {
    let page = include_str!("../../../lib/lang/README.md").replace(',', "");
    let points =
        "let mut xs = [Q::reduce(1); N]; for i in 1..N { xs[i] = xs[i - 1] * 3 + 1; } let ys = xs;";
    for (function, arguments) in [
        ("poly::interpolate", "(xs, ys)"),
        ("poly::interpolate_at", "(xs, ys, 0)"),
        ("poly::weights_at", "(xs, 0)"),
    ] {
        let call = format!("{function}{arguments}");
        let of = |n: &str| match measured(&points.replace('N', n), &call) {
            (Some(gas), true) => gas,
            other => panic!("{call} with {n} points: {other:?}"),
        };
        let row = format!("| `{function}` | {} | {} |", of("3"), of("40"));
        assert!(page.contains(&row), "{row}");
        let large = measured(&points.replace('N', "250"), &call);
        assert!(matches!(large, (Some(_), false)), "{call}: {large:?}");
    }
    let fraction = |n: i32, d: i32| {
        let wire = [n.to_be_bytes(), d.to_be_bytes()].concat();
        format!(
            "let read: Option<rational::Rational<i32>> = algebra::Codec::decode({wire:?});
let none: Vec<rational::Rational<i32>, 1> = Vec::empty();
let q = match read {{ Option::Some(a) => a, Option::None => none[0] }};"
        )
    };
    let small = fraction(3, 4);
    let large = fraction(1, 1_836_311_903);
    for (function, few, many) in [
        ("rational::scale", "(6, q)", "(1134903170, q)"),
        ("rational::is_less", "(q, q)", "(q, q)"),
    ] {
        let of = |setup, arguments| match measured(setup, &format!("{function}{arguments}")) {
            (Some(gas), true) => gas,
            other => panic!("{function}{arguments}: {other:?}"),
        };
        let row = format!(
            "| `{function}` | {} | {} |",
            of(&small, few),
            of(&large, many)
        );
        assert!(page.contains(&row), "{row}");
    }
}

const VECTORS: &str = include_str!("mathematics/vectors.txt");

const VECTOR_HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/collections/count.mb\" as count;
import \"std/encoding.mb\" as encoding;
import \"std/linear.mb\" as linear;
field F = 17u256;
field Q = 3329u256;
field L = 3329u256 encoding little_endian;
field P = 57896044618658097711785492504343953926634992332820282019728792003956564819949u256;
fn vector<T, const N: usize>(xs: [T; N]) -> linear::Vector<T, N> {
    return linear::Vector::from_array(xs);
}
fn matrix<T, const R: usize, const C: usize>(rows: [[T; C]; R]) -> linear::Matrix<T, R, C> {
    return linear::Matrix::from_rows(rows);
}
fn value_of<T: algebra::PrimeField>(a: T) -> UInt<word_bits(T::MODULUS)> { return T::value(a); }
fn encode<T: algebra::Codec>(value: T) -> Option<[u8; T::SIZE]> { return T::encode(value); }
fn big<T: algebra::PrimeField + algebra::Codec>(value: T) -> encoding::BigEndian<T> {
    return encoding::BigEndian::new(value);
}
fn little<T: algebra::PrimeField + algebra::Codec>(value: T) -> encoding::LittleEndian<T> {
    return encoding::LittleEndian::new(value);
}
";

fn has_the_pinned_values(module: &str, minimum: usize) {
    let mut source = VECTOR_HEAD.to_string();
    let mut expected = Vec::new();
    for line in VECTORS.lines().filter(|line| !line.starts_with('#')) {
        let [name, ty, expression, value] = line.split(" | ").collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        if name == module {
            let traps = value == "trap";
            let check = if traps {
                "assert true;".to_string()
            } else {
                format!("assert(found == {value});")
            };
            let at = expected.len();
            writeln!(
                source,
                "test \"{at}\" {{ let found: {ty} = {expression}; {check} }}"
            )
            .unwrap();
            expected.push((line, traps));
        }
    }
    assert!(expected.len() >= minimum, "{module}: {}", expected.len());
    let report = run_tests_differential(
        &program(&source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert_eq!(report.tests.len(), expected.len());
    for (test, (line, traps)) in report.tests.iter().zip(expected) {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{line}: {test:?}");
        let overflowed = match &test.interpreter {
            Some(InterpTestOutcome::Ok { .. }) => false,
            Some(InterpTestOutcome::Trap { kind, .. }) => {
                assert_eq!(*kind, TrapKind::ArithmeticOverflow, "{line}");
                true
            }
            other => panic!("{line}: {other:?}"),
        };
        assert_eq!(overflowed, traps, "{line}");
    }
}

#[test]
fn algebra_has_the_values_of_exact_integers() {
    has_the_pinned_values("algebra", 473);
}

#[test]
fn linear_has_the_values_of_exact_integers() {
    has_the_pinned_values("linear", 212);
}

#[test]
fn encoding_has_the_bytes_of_exact_integers() {
    has_the_pinned_values("encoding", 124);
}

#[test]
fn count_true_has_the_values_of_python() {
    has_the_pinned_values("collections/count", 14);
}
