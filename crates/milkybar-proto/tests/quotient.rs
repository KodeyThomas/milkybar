mod common;

use std::fmt::Write;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::integer::Integer;
use milkybar_lang::preview::Element;
use milkybar_lang::{InterpOptions, TrapKind, codes, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/binary.mb\" as binary;
import \"std/quotient.mb\" as quotient;
import \"std/residue.mb\" as residue;
";

const EXTENSION: &str = "field F = 17u256;
struct RootOfThree {}
struct Split {}
impl quotient::Modulus for RootOfThree {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [-3, 0]; }
}
impl quotient::Modulus for Split {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}
type F289 = quotient::Quotient<RootOfThree>;
type NotAField = quotient::Quotient<Split>;
";

type Trap = (TrapKind, String);

fn ends(tests: &str) -> Vec<Option<Trap>> {
    let source = format!("{HEAD}{tests}");
    let report = run_tests_differential(
        &program(&source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert!(!report.tests.is_empty());
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => None,
                Some(InterpTestOutcome::Trap { kind, open, .. }) => {
                    let operator = open.operator.expect("an operator of the root");
                    Some((*kind, text(&source, operator).to_string()))
                }
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

fn passes(tests: &str) {
    for end in ends(tests) {
        assert_eq!(end, None);
    }
}

fn refused(rest: &str) -> (&'static str, String) {
    let source = format!("{HEAD}{rest}");
    let errors = load(&source).expect_err(rest).diagnostics;
    let [error] = &errors[..] else {
        panic!("{rest}: {errors:?}");
    };
    (error.code, text(&source, error.span).to_string())
}

fn marker(name: &str, base: &str, tail: &str, degree: usize) -> String {
    format!(
        "struct {name} {{}}
impl quotient::Modulus for {name} {{
    type Base = {base};
    const DEGREE: usize = {degree};
    fn tail() -> [Self::Base; Self::DEGREE] {{ return {tail}; }}
}}\n"
    )
}

#[test]
fn c70_an_extension_field_divides_and_a_split_modulus_does_not() {
    let ended = ends(&format!(
        "{EXTENSION}test \"extension arithmetic\" {{
    let x = F289::from_coeffs([0, 1]);
    assert(F289::from_coeffs([2, 1]) * F289::from_coeffs([5, 1]) == F289::from_coeffs([13, 7]));
    assert(F289::one() / x == F289::from_coeffs([0, 6]));
    assert(NotAField::inverse(NotAField::from_coeffs([-4, 1])) == Option::None);
}}
test \"no inverse\" {{
    let x = NotAField::one() / NotAField::from_coeffs([-4, 1]);
    assert(1 == 1);
}}"
    ));
    let operator = "NotAField::one() / NotAField::from_coeffs([-4, 1])";
    let trap = (TrapKind::DivisionByZero, operator.to_string());
    assert_eq!(ended, [None, Some(trap)]);
}

fn product(a: &[u64], b: &[u64], tail: &[u64], p: u64) -> Vec<u64> {
    let degree = tail.len();
    let mut out = vec![0; 2 * degree - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] = (out[i + j] + x * y) % p;
        }
    }
    for above in (degree..out.len()).rev() {
        for (i, t) in tail.iter().enumerate() {
            out[above - degree + i] = (out[above - degree + i] + (p - out[above]) * t) % p;
        }
    }
    out.truncate(degree);
    out
}

fn elements(p: u64, degree: usize) -> Vec<Vec<u64>> {
    (0..p.pow(degree as u32))
        .map(|n| {
            (0..degree)
                .map(|i| n / p.pow(i as u32) % p)
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn m18_an_element_has_an_inverse_exactly_when_it_shares_no_factor_with_the_modulus() {
    let moduli: [(u64, &[u64], bool); 12] = [
        (3, &[0], true),
        (3, &[2], true),
        (3, &[1, 0], true),
        (3, &[2, 0], false),
        (3, &[1, 2], false),
        (3, &[0, 0], false),
        (3, &[0, 1], false),
        (3, &[1, 2, 0], true),
        (3, &[2, 0, 0], false),
        (3, &[0, 0, 0], false),
        (3, &[0, 1, 0], false),
        (5, &[2, 0], true),
    ];
    let mut tests = "field F3 = 3u256;\nfield F5 = 5u256;\n".to_string();
    for (n, &(p, tail, is_field)) in moduli.iter().enumerate() {
        let degree = tail.len();
        let all = elements(p, degree);
        let one = &all[1];
        let inverses: Vec<_> = (all.iter())
            .map(|a| (all.iter()).position(|b| product(a, b, tail, p) == *one))
            .collect();
        let units = inverses.iter().flatten().count();
        assert_eq!(units == all.len() - 1, is_field, "{tail:?}");
        let zeros = &all[0];
        let rows: Vec<_> = (all.iter().zip(&inverses))
            .map(|(a, inverse)| [a, inverse.map_or(zeros, |i| &all[i])])
            .collect();
        tests += &marker(
            &format!("M{n}"),
            &format!("F{p}"),
            &format!("{tail:?}"),
            degree,
        );
        write!(
            tests,
            "type Q{n} = quotient::Quotient<M{n}>;
const R{n}: [[[F{p}; {degree}]; 2]; {}] = {rows:?};
test \"{p} {tail:?}\" {{
    for i in 0..{} {{
        let a = Q{n}::from_coeffs(R{n}[i][0]);
        let b = Q{n}::from_coeffs(R{n}[i][1]);
        if b == Q{n}::zero() {{
            assert(Q{n}::inverse(a) == Option::None);
        }} else {{
            assert(Q{n}::inverse(a) == Option::Some(b) && a * b == Q{n}::one());
        }}
    }}
}}\n",
            rows.len(),
            rows.len(),
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn m18_every_degree_agrees_with_arithmetic_modulo_the_polynomial() {
    let p = 97;
    let sample = |len: usize, seed: u64| -> Vec<u64> {
        (1..=len as u64)
            .map(|i| (seed * i * i + 7 * i) % p)
            .collect()
    };
    let mut tests = "field Q = 97u256;\n".to_string();
    for degree in [1, 2, 3, 5, 8] {
        let [tail, a, b] = [5, 11, 29].map(|seed| sample(degree, seed));
        let c = product(&a, &b, &tail, p);
        let each = |f: &dyn Fn(usize) -> u64| (0..degree).map(|i| f(i) % p).collect::<Vec<_>>();
        let sum = each(&|i| a[i] + b[i]);
        let difference = each(&|i| a[i] + p - b[i]);
        let scaled = each(&|i| 3 * a[i]);
        tests += &marker(&format!("M{degree}"), "Q", &format!("{tail:?}"), degree);
        write!(
            tests,
            "type R{degree} = quotient::Quotient<M{degree}>;
test \"{degree}\" {{
    let a = R{degree}::from_coeffs({a:?});
    let b = R{degree}::from_coeffs({b:?});
    assert((a * b).coeffs == {c:?} && b * a == a * b);
    assert((a + b).coeffs == {sum:?} && (a - b).coeffs == {difference:?});
    assert((3 * a).coeffs == {scaled:?} && a * 3 == a + a + a && -a == R{degree}::zero() - a);
    assert(b / a * a == b);
}}\n"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn m18_checked_coefficients_fix_the_order_of_the_arithmetic() {
    let source = |tail: &str| {
        format!(
            "{}type R = quotient::Quotient<M>;
fn of(coeffs: [i8; 3]) -> R {{ return R::from_coeffs(coeffs); }}\n",
            marker("M", "i8", tail, 3)
        )
    };
    let overflow = |operator: &str| Some((TrapKind::ArithmeticOverflow, operator.to_string()));
    let ended = ends(&format!(
        "{}test \"ascending left index\" {{
    assert(of([5, 7, 7]) * of([10, 10, -6]) == of([50, 120, 110]));
}}
test \"the other order overflows\" {{ let x = of([10, 10, -6]) * of([5, 7, 7]); assert(1 == 1); }}
test \"minus the coefficient\" {{ let x = of([0, 0, 16]) * of([0, 0, -8]); assert(1 == 1); }}",
        source("[0, 0, 0]")
    ));
    assert_eq!(
        ended,
        [
            None,
            overflow("of([10, 10, -6]) * of([5, 7, 7])"),
            overflow("of([0, 0, 16]) * of([0, 0, -8])"),
        ]
    );
    let ended = ends(&format!(
        "{}test \"powers in descending order\" {{
    assert(of([0, 0, 2]) * of([1, 30, 10]) == of([-40, -20, -38]));
}}",
        source("[1, 0, 1]")
    ));
    assert_eq!(ended, [None]);
}

#[test]
fn m18_a_quotient_is_the_base_of_another() {
    let tower = marker(
        "RootOfX",
        "F289",
        "[-F289::from_coeffs([0, 1]), F289::zero()]",
        2,
    );
    passes(&format!(
        "{EXTENSION}{tower}type F83521 = quotient::Quotient<RootOfX>;
fn frobenius<T: algebra::Field, const N: usize>(x: T) -> T {{
    let mut acc = T::one();
    for i in 0..N {{ acc = acc * x; }}
    return acc;
}}
test \"tower\" {{
    let y = F83521::from_coeffs([F289::zero(), F289::one()]);
    let x = F289::from_coeffs([0, 1]);
    assert(y * y == F83521::from_coeffs([x, F289::zero()]) && y * y == x * F83521::one());
    let a = F83521::from_coeffs([F289::from_coeffs([3, 5]), F289::from_coeffs([7, 11])]);
    assert(a / a == F83521::one() && y / a * a == y);
    assert(F83521::inverse(F83521::zero()) == Option::None);
    let c = frobenius::<F83521, 17>(a);
    assert(frobenius::<F83521, 17>(frobenius::<F83521, 17>(frobenius::<F83521, 17>(c))) == a && c != a);
}}"
    ));
}

#[test]
fn m18_the_base_decides_whether_there_is_an_inverse() {
    let ring = marker(
        "Cyclic",
        "residue::Residue<12>",
        "[-residue::Residue::one(), residue::Residue::zero()]",
        2,
    );
    let head = format!("{ring}type R = quotient::Quotient<Cyclic>;\n");
    passes(&format!(
        "{head}test \"ring\" {{
    let five: residue::Residue<12> = residue::Residue::reduce(5u8);
    let a = R::from_coeffs([five, five + five]);
    assert(a * a == R::from_coeffs([five * five + (five + five) * (five + five), five * a.coeffs[1] + a.coeffs[1] * five]));
    assert(five * R::one() == R::from_coeffs([five, residue::Residue::zero()]));
}}"
    ));
    let inverse = refused(&format!("{head}fn f(x: R) {{ let y = R::inverse(x); }}"));
    assert_eq!(inverse, (codes::MISSING_IMPL, "R::inverse(x)".into()));
    let (code, _) = refused(&format!("{head}fn f(x: R) {{ let y = x / x; }}"));
    assert_eq!(code, codes::MISSING_IMPL);
}

#[test]
fn m18_a_modulus_and_its_quotient_are_checked() {
    let other = marker("Same", "F", "[-3, 0]", 2);
    let cases = [
        (
            marker("M", "F", "[]", 0) + "fn f(x: quotient::Quotient<M>) {}",
            codes::UNSATISFIED,
            "x",
        ),
        (
            other + "fn f(x: F289, y: quotient::Quotient<Same>) { let z = x + y; }",
            codes::TYPE_MISMATCH,
            "y",
        ),
        (
            marker("M", "F", "[1, 0, 0]", 2),
            codes::TYPE_MISMATCH,
            "[1, 0, 0]",
        ),
        (marker("M", "u8", "[1, 0]", 2), codes::MISSING_IMPL, "Base"),
        (
            "fn f(x: quotient::Quotient<F>) {}".into(),
            codes::MISSING_IMPL,
            "x",
        ),
    ];
    for (rest, code, site) in cases {
        let found = refused(&format!("{EXTENSION}{rest}"));
        assert_eq!(found, (code, site.into()), "{rest}");
    }
}

#[test]
fn c76_bytes_of_gf_256_have_an_inverse_and_not_every_modulus_gives_a_field() {
    passes(
        "const AES: u256 = 0x11Bu256;
type Byte = binary::Binary<AES>;
type Double = binary::Binary<5>;
test \"bytes of GF(256)\" {
    let a: Byte = binary::Binary::reduce(0x57u256);
    let b: Byte = binary::Binary::reduce(0x83u256);
    assert(binary::Binary::value(a * b) == 0xC1u256);
    assert(binary::Binary::value(a + b) == 0xD4u256);
    let c: binary::Binary<283> = binary::Binary::reduce(0x53u8);
    assert(Byte::inverse(c) == Option::Some(binary::Binary::reduce(0xCAu8)));
    assert(Double::inverse(binary::Binary::reduce(3u8)) == Option::None);
}",
    );
}

fn xor_product(a: u32, b: u32, f: u32) -> u32 {
    let degree = f.ilog2();
    (0..degree).rev().fold(0, |acc, bit| {
        let acc = acc << 1;
        let acc = if acc >> degree == 1 { acc ^ f } else { acc };
        if b >> bit & 1 == 1 { acc ^ a } else { acc }
    })
}

#[test]
fn m24_small_binary_rings_agree_with_polynomial_arithmetic() {
    let mut tests = String::new();
    for f in [2, 3, 4, 5, 6, 7, 11, 13, 15, 16, 19, 21, 283] {
        let degree = u32::ilog2(f);
        let size = 1 << degree;
        let inverses: Vec<u32> = (0..size)
            .map(|a| (0..size).find(|&b| xor_product(a, b, f) == 1).unwrap_or(0))
            .collect();
        let step = size.div_ceil(16);
        let side = size / step;
        let products: Vec<Vec<u32>> = (0..side)
            .map(|a| {
                (0..side)
                    .map(|b| xor_product(a * step, b * step + step - 1, f))
                    .collect()
            })
            .collect();
        write!(
            tests,
            "const I{f}: [u16; {size}] = {inverses:?};
const P{f}: [[u16; {side}]; {side}] = {products:?};
test \"{f}\" {{
    for i in 0..{size} {{
        let a: binary::Binary<{f}> = binary::Binary::reduce(i as u16);
        let b: binary::Binary<{f}> = binary::Binary::reduce(I{f}[i]);
        assert(binary::Binary::value(a) == i as u256 && a - a == binary::Binary::zero() && -a == a);
        if I{f}[i] == 0 {{
            assert(algebra::Field::inverse(a) == Option::None);
        }} else {{
            assert(algebra::Field::inverse(a) == Option::Some(b));
        }}
    }}
    for i in 0..{side} {{ for j in 0..{side} {{
        let a: binary::Binary<{f}> = binary::Binary::reduce((i * {step}) as u16);
        let b: binary::Binary<{f}> = binary::Binary::reduce((j * {step} + {step} - 1) as u16);
        assert(binary::Binary::value(a * b) == P{f}[i][j] as u256);
        assert(binary::Binary::value(a + b) == binary::Binary::value(a) ^ binary::Binary::value(b));
    }} }}
}}\n"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn m24_the_degree_may_fill_the_storage_or_exceed_it() {
    let mut tests = String::new();
    for (degree, tail) in [
        (127, 3),
        (128, 135),
        (255, (1 << 52) + 1),
        (256, 1061),
        (257, 4097),
    ] {
        let power = Integer::power_of_two;
        let f = &power(degree) + &tail.into();
        let largest = &power(degree) - &1.into();
        let bits = degree.div_ceil(256) * 256;
        write!(
            tests,
            "type B{degree} = binary::Binary<{f}>;
fn new{degree}<const W: usize>(x: UInt<W>) -> u8 {{
    return match B{degree}::new(x) {{
        Result::Ok(a) => (binary::Binary::value(a) == x as UInt<{bits}>) as u8,
        Result::Err(e) => refusal(e),
    }};
}}
test \"{degree}\" {{
    let x: B{degree} = binary::Binary::reduce(2u8);
    let top: UInt<512> = {};
    let h: B{degree} = binary::Binary::reduce(top);
    assert(binary::Binary::value(h * x) == {tail});
    let f: UInt<512> = {f};
    assert(binary::Binary::reduce(f) == B{degree}::zero());
    let largest: UInt<512> = {largest};
    let a: B{degree} = binary::Binary::reduce(largest);
    assert(binary::Binary::value(a) == {largest} && a / a == B{degree}::one());
    assert(x / h * h == x);
    assert(new{degree}(largest) == 1 && new{degree}(largest + 1) == 2 && new{degree}(255u8) == 1);
}}\n",
            power(degree - 1),
        )
        .unwrap();
    }
    tests += "fn refusal(e: algebra::ArithmeticError) -> u8 {
    if e == algebra::ArithmeticError::NotCanonical { return 2; }
    return 3;
}";
    passes(&tests);
}

#[test]
fn m24_a_binary_field_has_no_literals_order_or_bit_operators() {
    for (body, code) in [
        ("x < x", codes::TYPE_MISMATCH),
        ("x ^ x", codes::TYPE_MISMATCH),
        ("x << 1", codes::TYPE_MISMATCH),
        ("x + 1", codes::TYPE_MISMATCH),
        ("x as u256", codes::TYPE_MISMATCH),
        ("x.value", codes::PRIVATE_ITEM),
    ] {
        let source = format!("fn f(x: binary::Binary<283>) {{ let y = {body}; }}");
        assert_eq!(refused(&source).0, code, "{body}");
    }
    for f in [0, 1] {
        let (code, _) = refused(&format!("fn f(x: binary::Binary<{f}>) {{}}"));
        assert_eq!(code, codes::UNSATISFIED, "{f}");
    }
}

#[test]
fn only_an_inverse_or_a_check_of_a_secret_needs_a_release() {
    let source = format!(
        "{HEAD}{EXTENSION}type Byte = binary::Binary<283>;
fn rings(a: secret F289, x: secret u8) -> secret F289 {{
    let b: Byte = binary::Binary::reduce(x);
    let c = b * b + b;
    return a * a - 3 * a;
}}
fn over(a: secret F289) {{ let x = F289::inverse(a); }}
fn under(a: secret Byte) {{ let x = Byte::inverse(a); }}
fn made(x: secret u8) {{ let y = Byte::new(x); }}"
    );
    let found = secrecy::check(&program(&source).checked().audited());
    let mut sites: Vec<_> = (found.iter())
        .map(|error| (error.code, text(&source, error.span)))
        .collect();
    sites.dedup();
    let leak = codes::SECRET_IN_CALLEE;
    assert_eq!(
        sites,
        [
            (leak, "F289::inverse(a)"),
            (leak, "Byte::inverse(a)"),
            (leak, "Byte::new(x)")
        ]
    );
}

#[test]
fn c77_a_binary_element_is_its_stored_integer() {
    let f = &Integer::power_of_two(257) + &4097.into();
    let source = format!(
        "{HEAD}type Byte = binary::Binary<283>;
type Nine = binary::Binary<529>;
type Wide = binary::Binary<{f}>;
struct Pair {{ all: [Nine; 2], ok: bool }}
protocol P {{
    role A {{ let a: Byte = binary::Binary::reduce(0x57u8); }}
    role B {{}}
    step s {{
        A {{
            let nine: Nine = binary::Binary::reduce(256u16);
            let two: Wide = binary::Binary::reduce(2u8);
            let w = Wide::one() / two;
            let p = Pair {{ all: [nine, nine * nine], ok: true }};
        }}
        A -> B: a;
        A -> B: w;
        A -> B: p;
        B {{ let y = a * a; }}
        B -> A: y;
    }}
    verify A {{ assert y == a * a; }}
    verify B {{ assert w * (w + w) == Wide::zero() && p.all[1] == p.all[0] * p.all[0]; }}
}}"
    );
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(0), [0x57]);
    let mut half = vec![0; 33];
    half[0] = 1;
    half[31] = 8;
    assert_eq!(run.sent(1), half);
    let square = xor_product(256, 256, 529) as u16;
    let [high, low] = square.to_be_bytes();
    assert_eq!(run.sent(2), [1, 0, high, low, 1]);
    let above = [&[2][..], &[0; 32]].concat();
    let rejected: [(usize, &[&[u8]]); 3] = [
        (0, &[&[], &[0, 0x57]]),
        (1, &[&above, &[255; 33], &[0; 32]]),
        (2, &[&[2, 0, 0, 0, 1], &[0, 0, 0xff, 0, 1], &[0, 1, 0, 1]]),
    ];
    for (message, payloads) in rejected {
        for payload in payloads {
            let run = on_both(&program, &[(message, payload)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
        }
    }
    let direct = program.direct().unwrap().unwrap();
    let malformed = direct.malformed(2, &[0, 0, 2, 0, 1]).unwrap();
    assert_eq!(malformed.component, "p.all[1]");
    let element = Element::parse("binary-0x211").unwrap();
    assert_eq!(malformed.defect, Defect::Element(element));
    assert_eq!(
        malformed.defect.to_string(),
        "a value of binary-0x211 is at most 0x1ff"
    );
}

const RING_LWE: &str = "field Zq = 97u256;
struct Negacyclic {}
impl quotient::Modulus for Negacyclic {
    type Base = Zq;
    const DEGREE: usize = 4;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0, 0, 0]; }
}
type Rq = quotient::Quotient<Negacyclic>;
struct PublicKey { a: Rq, b: Rq }
struct Noise { r: Rq, e1: Rq, e2: Rq }
struct Ciphertext { u: Rq, v: Rq }
fn embed(bits: [bool; 4]) -> Rq {
    let mut coeffs: [Zq; 4] = [0, 0, 0, 0];
    for i in 0..4 {
        if bits[i] { coeffs[i] = 48; }
    }
    return Rq::from_coeffs(coeffs);
}
fn encrypt(key: PublicKey, bits: [bool; 4], noise: Noise) -> Ciphertext {
    return Ciphertext {
        u: key.a * noise.r + noise.e1,
        v: key.b * noise.r + noise.e2 + embed(bits),
    };
}
fn decrypt(s: Rq, sent: Ciphertext) -> [bool; 4] {
    let noisy = sent.v - sent.u * s;
    let mut bits = [false, false, false, false];
    for i in 0..4 {
        let c = Zq::value(noisy.coeffs[i]);
        bits[i] = c > 24 && c < 73;
    }
    return bits;
}
fn sample() -> Ciphertext {
    let a = Rq::from_coeffs([12, 85, 3, 40]);
    let e = Rq::from_coeffs([0, 1, 0, -1]);
    let key = PublicKey { a: a, b: a * Rq::from_coeffs([1, 0, -1, 1]) + e };
    let noise = Noise {
        r: Rq::from_coeffs([1, -1, 0, 1]),
        e1: Rq::from_coeffs([0, 0, 1, 0]),
        e2: Rq::from_coeffs([1, 0, 0, -1]),
    };
    assert(key.b == Rq::from_coeffs([27, 26, 48, 63]));
    return encrypt(key, [true, false, true, true], noise);
}
";

#[test]
fn c79_ring_lwe_recovers_the_bits_and_sends_eight_bytes() {
    let rest = format!(
        "{RING_LWE}protocol Send {{
    role A {{}}
    role B {{}}
    step s {{
        A {{ let sent = sample(); }}
        A -> B: sent;
        B {{ let bits = decrypt(Rq::from_coeffs([1, 0, -1, 1]), sent); }}
    }}
    verify B {{ assert bits == [true, false, true, true]; }}
}}
test \"encrypt and decrypt\" {{
    let s = Rq::from_coeffs([1, 0, -1, 1]);
    let sent = sample();
    assert(sent.u == Rq::from_coeffs([64, 70, 73, 49]));
    assert(sent.v == Rq::from_coeffs([16, 48, 7, 89]));
    assert((sent.v - sent.u * s).coeffs == [46, 2, 47, 46]);
    assert(Ciphertext::encode(sent) == Option::Some([64u8, 70, 73, 49, 16, 48, 7, 89]));
    assert(decrypt(s, sent) == [true, false, true, true]);
}}"
    );
    passes(&rest);
    let program = program(&format!("{HEAD}{rest}"));
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(
        run.sent(0),
        [0x40, 0x46, 0x49, 0x31, 0x10, 0x30, 0x07, 0x59]
    );
    for payload in [
        &[0x40, 0x46, 0x49, 0x31, 0x10, 0x30, 0x07, 0x61][..],
        &[0x40, 0x46, 0x49, 0x31, 0x10, 0x30, 0x07],
    ] {
        let run = on_both(&program, &[(0, payload)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(0));
    }
}
