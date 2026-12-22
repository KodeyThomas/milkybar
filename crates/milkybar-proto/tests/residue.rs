mod common;

use std::fmt::Write;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::integer::Integer;
use milkybar_lang::preview::Element;
use milkybar_lang::{Diagnostic, InterpOptions, codes, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/residue.mb\" as residue;
";

const MODULAR: &str = "fn parts<const B: usize>(
    a: Result<residue::Modular<B>, algebra::ArithmeticError>
) -> [UInt<B>; 2] {
    return match a {
        Result::Ok(a) => [0, residue::Modular::value(a)],
        Result::Err(e) => match e {
            algebra::ArithmeticError::InvalidModulus => [1, 0],
            algebra::ArithmeticError::NotCanonical => [2, 0],
            algebra::ArithmeticError::ModulusMismatch => [3, 0],
            algebra::ArithmeticError::NotInvertible => [4, 0],
            algebra::ArithmeticError::ZeroDenominator => [5, 0],
            algebra::ArithmeticError::DivisionByZero => [6, 0],
            algebra::ArithmeticError::OutOfRange => [7, 0],
        },
    };
}
fn apply<const B: usize>(
    op: u8, a: residue::Modular<B>, b: residue::Modular<B>
) -> Result<residue::Modular<B>, algebra::ArithmeticError> {
    if op == 0 { return residue::Modular::add(a, b); }
    if op == 1 { return residue::Modular::sub(a, b); }
    if op == 2 { return residue::Modular::mul(a, b); }
    if op == 3 { return residue::Modular::inverse(a); }
    if op == 4 { return Result::Ok(residue::Modular::neg(a)); }
    return Result::Ok(residue::Modular::pow(a, residue::Modular::value(b)));
}
fn both<const B: usize>(op: u8, x: UInt<B>, m: UInt<B>, y: UInt<B>, n: UInt<B>) -> [UInt<B>; 2] {
    return match residue::Modular::new(x, m) {
        Result::Ok(a) => match residue::Modular::new(y, n) {
            Result::Ok(b) => parts(apply(op, a, b)),
            Result::Err(e) => parts(Result::Err(e)),
        },
        Result::Err(e) => parts(Result::Err(e)),
    };
}
fn equal<const B: usize>(x: UInt<B>, m: UInt<B>, y: UInt<B>, n: UInt<B>) -> u8 {
    return match residue::Modular::new(x, m) {
        Result::Ok(a) => match residue::Modular::new(y, n) {
            Result::Ok(b) => match residue::Modular::equal(a, b) {
                Result::Ok(same) => same as u8,
                Result::Err(e) => 2,
            },
            Result::Err(e) => 3,
        },
        Result::Err(e) => 3,
    };
}
";

fn passes(tests: &str) {
    let source = format!("{HEAD}{tests}");
    let report = run_tests_differential(
        &program(&source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert!(!report.tests.is_empty());
    for test in &report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        let passed = matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. }));
        assert!(passed, "{test:?}");
    }
}

fn refused(rest: &str) -> (Diagnostic, String) {
    let source = format!("{HEAD}{rest}");
    let errors = load(&source).expect_err(rest).diagnostics;
    let [error] = &errors[..] else {
        panic!("{rest}: {errors:?}");
    };
    (error.clone(), text(&source, error.span).to_string())
}

fn power(exponent: u64) -> Integer {
    Integer::power_of_two(exponent)
}

fn rem(value: &Integer, modulus: &Integer) -> Integer {
    value.div_rem(modulus).unwrap().1
}

#[test]
fn c28_a_sum_of_hours_wraps_and_two_moduli_do_not_mix() {
    let clock = |other: &str| {
        format!(
            "fn clock() -> residue::Residue<12> {{
    let hour: residue::Residue<12> = residue::Residue::reduce(11u256);
    let later: residue::Residue<{other}> = residue::Residue::reduce(3u256);
    return residue::Residue::add(hour, later);
}}
test \"clock\" {{ assert(residue::Residue::value(clock()) == 2u256); }}"
        )
    };
    passes(&clock("12"));
    let (error, site) = refused(&clock("24"));
    assert_eq!((error.code, site.as_str()), (codes::TYPE_MISMATCH, "later"));
    assert!(error.message.contains("Residue<12>") && error.message.contains("Residue<24>"));
}

#[test]
fn c29_a_residue_has_no_division() {
    for modulus in [12, 13] {
        let quotient = |body: &str| {
            refused(&format!(
                "type R = residue::Residue<{modulus}>;
fn over(a: R, b: R) -> R {{ return {body}; }}"
            ))
        };
        let (error, site) = quotient("a / b");
        assert_eq!((error.code, site.as_str()), (codes::TYPE_MISMATCH, "a / b"));
        assert!(error.message.contains("`Field`"), "{error:?}");
        for (body, code) in [
            ("R::div(a, b)", codes::UNKNOWN_NAME),
            ("R::inverse(b)", codes::MISSING_IMPL),
        ] {
            assert_eq!(quotient(body).0.code, code, "{body}");
        }
    }
}

#[test]
fn c63_a_wide_integer_is_reduced_modulo_two_to_the_sixty_four() {
    passes(
        "test \"reduce\" {
    let x: residue::Residue<18446744073709551616> =
        residue::Residue::reduce(18446744073709551621u256);
    assert(residue::Residue::value(x) == 5);
}",
    );
}

#[test]
fn a_ring_of_residues_agrees_with_integer_arithmetic() {
    let mut tests = String::new();
    for modulus in [2, 3, 12, 16] {
        write!(
            tests,
            "test \"{modulus}\" {{
    for i in 0..{modulus} {{ for j in 0..{modulus} {{
        let a: residue::Residue<{modulus}> = residue::Residue::reduce(i as u8);
        let b: residue::Residue<{modulus}> = residue::Residue::reduce((j + {modulus}) as u8);
        assert(a + b == residue::Residue::reduce((i + j) as u8));
        assert(a - b == residue::Residue::reduce((i + {modulus} - j) as u8));
        assert(a * b == residue::Residue::reduce((i * j) as u8));
        assert(residue::Residue::value(-b) == (({modulus} - j) % {modulus}) as u256);
        assert((a == b) == (i == j));
    }} }}
}}\n"
        )
        .unwrap();
    }
    tests += "fn sum<T: algebra::Ring, const N: usize>(xs: [T; N]) -> T {
    let mut acc = T::zero();
    for i in 0..N { acc = acc + xs[i] * T::one(); }
    return acc;
}
test \"generic\" {
    let x: residue::Residue<12> = residue::Residue::reduce(7u8);
    assert(sum([x, x, x]) == residue::Residue::reduce(9u8));
}";
    passes(&tests);
}

#[test]
fn c74_a_result_is_exact_whatever_width_it_needs() {
    let one = Integer::from(1);
    let mut tests = String::new();
    let mut moduli = Vec::new();
    for bits in [255, 256, 512] {
        moduli.extend([&power(bits) - &one, power(bits), &power(bits) + &one]);
    }
    for (i, m) in moduli.iter().enumerate() {
        let largest = m - &one;
        let (a, _) = (&largest * &5.into()).div_rem(&7.into()).unwrap();
        let (b, _) = (&largest * &3.into()).div_rem(&4.into()).unwrap();
        let storage = largest.bit_len().div_ceil(256) * 256;
        let [sum, difference, product, negated] =
            [&a + &b, &b - &a, &a * &b, m - &b].map(|x| rem(&x, m));
        write!(
            tests,
            "type R{i} = residue::Residue<{m}>;
const A{i}: UInt<{storage}> = {a};
const B{i}: UInt<{storage}> = {b};
const LARGEST{i}: UInt<{storage}> = {largest};
test \"{i}\" {{
    let a: R{i} = residue::Residue::reduce(A{i});
    let b: R{i} = residue::Residue::reduce(B{i});
    let x: R{i} = residue::Residue::reduce(LARGEST{i});
    assert(residue::Residue::value(a) == A{i} && x == -R{i}::one() && x * x == R{i}::one());
    assert(residue::Residue::value(a + b) == {sum} && residue::Residue::value(b - a) == {difference});
    assert(residue::Residue::value(a * b) == {product} && residue::Residue::value(-b) == {negated});
}}\n"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn c74_the_profile_limits_the_modulus_and_no_product_needs_more() {
    let one = Integer::from(1);
    let sums = &power(4096) - &one;
    let products = &power(2304) - &one;
    passes(&format!(
        "type Widest = residue::Residue<{sums}>;
type OverHalf = residue::Residue<{products}>;
test \"sum\" {{
    let x = -Widest::one();
    assert(x + x == -(Widest::one() + Widest::one()));
}}
test \"product\" {{ let x = -OverHalf::one(); assert(x * x == OverHalf::one()); }}"
    ));
    let taking = |m: &Integer| format!("fn f(x: residue::Residue<{m}>) {{}}");
    let (error, _) = refused(&taking(&(&power(4096) + &one)));
    assert_eq!(error.code, codes::LIMIT);
    assert!(error.message.contains("4097") && error.message.contains("4096"));
    for m in [0, 1] {
        assert_eq!(
            refused(&taking(&m.into())).0.code,
            codes::UNSATISFIED,
            "{m}"
        );
    }
}

#[test]
fn an_integer_of_any_width_is_reduced_and_only_a_canonical_one_is_accepted() {
    let one = Integer::from(1);
    let wide = &power(256) + &one;
    let mut tests = String::from(
        "fn is<const M: nat>(
    x: Result<residue::Residue<M>, algebra::ArithmeticError>,
    value: UInt<word_bits(M)>
) -> bool {
    return match x { Result::Ok(x) => residue::Residue::value(x) == value, Result::Err(e) => false };
}
fn refuses<const M: nat>(x: Result<residue::Residue<M>, algebra::ArithmeticError>) -> bool {
    return match x {
        Result::Ok(x) => false,
        Result::Err(e) => e == algebra::ArithmeticError::NotCanonical
    };
}\n",
    );
    for (i, m) in [12.into(), power(8), power(256), wide].iter().enumerate() {
        writeln!(tests, "type R{i} = residue::Residue<{m}>;").unwrap();
        for bits in [8, 64, 256, 512, 1024] {
            let largest = &power(bits) - &one;
            let rest = rem(&largest, m);
            write!(
                tests,
                "test \"{i} {bits}\" {{
    let x: UInt<{bits}> = {largest};
    let r: R{i} = residue::Residue::reduce(x);
    assert(residue::Residue::value(r) == {rest});\n"
            )
            .unwrap();
            for (x, canonical) in [
                (Integer::ZERO, true),
                (m - &one, true),
                (m.clone(), false),
                (largest.clone(), largest < *m),
            ] {
                if x > largest {
                    continue;
                }
                let check = if canonical {
                    format!("is(made, {x})")
                } else {
                    "refuses(made)".into()
                };
                write!(
                    tests,
                    "    {{ let x: UInt<{bits}> = {x};
      let made: Result<R{i}, algebra::ArithmeticError> = residue::Residue::new(x);
      assert({check}); }}\n"
                )
                .unwrap();
            }
            tests += "}\n";
        }
    }
    passes(&tests);
}

const MESSAGES: &str = "const M: UInt<512> = 115792089237316195423570985008687907853269984665640564039457584007913129639937;
type Wide = residue::Residue<M>;
struct Reply { all: [residue::Residue<257>; 2], ok: bool }
protocol P {
    role A { let a: residue::Residue<256> = residue::Residue::reduce(255u8); }
    role B {}
    step s {
        A {
            let b: residue::Residue<257> = residue::Residue::reduce(256u256);
            let x = -Wide::one();
            let r = Reply { all: [b, b + b], ok: true };
        }
        A -> B: a;
        A -> B: b;
        A -> B: x;
        A -> B: r;
        B { let y = x * x; }
        B -> A: y;
    }
    verify A { assert y == Wide::one() && y - x == y + y; }
    verify B { assert x + y == Wide::zero() && r.all[0] == b; }
}";

#[test]
fn c74_c77_a_residue_has_one_encoding() {
    let source = format!("{HEAD}{MESSAGES}");
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let wide = |last: u8| {
        let mut bytes = vec![0; 33];
        bytes[0] = 1 - last.min(1);
        bytes[32] = last;
        bytes
    };
    let sent = [
        vec![255],
        vec![1, 0],
        wide(0),
        vec![1, 0, 0, 255, 1],
        wide(1),
    ];
    for (message, bytes) in sent.iter().enumerate() {
        assert_eq!(run.sent(message), bytes, "{message}");
    }
    assert_eq!(run.session().states[1], Some(sent.concat()));

    let above = [&[1], &[0; 31][..], &[1]].concat();
    let rejected: [(usize, &[&[u8]]); 4] = [
        (0, &[&[], &[0, 255]]),
        (1, &[&[1, 1], &[255, 255], &[1], &[0, 1, 0], &[]]),
        (2, &[&above, &[255; 33], &[0; 32], &[0; 34]]),
        (3, &[&[1, 1, 0, 0, 1], &[0, 0, 1, 1, 1], &[1, 0, 0, 255]]),
    ];
    for (message, payloads) in rejected {
        for payload in payloads {
            let run = on_both(&program, &[(message, payload)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
            assert_eq!(run.session().sent[4], None);
        }
    }
    let direct = program.direct().unwrap().unwrap();
    let malformed = direct.malformed(3, &[0, 0, 1, 1, 1]).unwrap();
    assert_eq!(malformed.component, "r.all[1]");
    let residue = Element::parse("residue-0x101").unwrap();
    assert_eq!(malformed.defect, Defect::Element(residue));
}

#[test]
fn a_secret_residue_is_computed_without_a_branch_and_sent_only_by_a_release() {
    let source = |send: &str| {
        format!(
            "{HEAD}protocol P {{
    role A {{ secret k = random(u256); }}
    role B {{}}
    step s {{
        A {{
            let x: residue::Residue<1000> = residue::Residue::reduce(k);
            let y = x * x - x + residue::Residue::reduce(1u8);
        }}
        {send} y;
    }}
}}"
        )
    };
    program(&source("reveal A -> B:"));
    let hidden = source("A -> B:");
    let errors = load(&hidden).expect_err(&hidden).diagnostics;
    let found: Vec<_> = (errors.iter())
        .map(|d| (d.code, text(&hidden, d.span)))
        .collect();
    assert_eq!(found, [("M0501", "y")]);

    for (call, code) in [
        ("residue::Residue::reduce(k)", None),
        ("residue::Residue::new(k)", Some(codes::SECRET_IN_CALLEE)),
    ] {
        let source = format!(
            "{HEAD}fn f(k: secret u8) -> residue::Residue<12> {{
    let made: {} = {call};
    return residue::Residue::reduce(k);
}}",
            if code.is_none() {
                "residue::Residue<12>"
            } else {
                "Result<residue::Residue<12>, algebra::ArithmeticError>"
            }
        );
        let found = secrecy::check(&program(&source).checked().program);
        assert_eq!(found.first().map(|leak| leak.code), code, "{found:?}");
    }
}

#[test]
fn c75_values_of_two_runtime_moduli_do_not_mix() {
    passes(&format!(
        "{MODULAR}
fn of(x: u256, m: u256) -> [u256; 2] {{ return parts(residue::Modular::new(x, m)); }}
test \"c75\" {{
    assert(both(0, 30, 35, 9, 35u256) == [0, 4]);
    for op in 0..3 {{ assert(both(op as u8, 30, 35, 9, 33u256) == [3, 0]); }}
    assert(equal(30, 35, 9, 33u256) == 2 && equal(9, 35, 9, 33u256) == 2);
    assert(equal(30, 35, 9, 35u256) == 0 && equal(9, 35, 9, 35u256) == 1);
}}
test \"construction\" {{
    assert(of(0, 0) == [1, 0] && of(5, 1) == [1, 0] && of(2, 2) == [2, 0] && of(1, 2) == [0, 1]);
    assert(parts(residue::Modular::reduce(5u8, 1)) == [1, 0]);
    assert(parts(residue::Modular::reduce(255u8, 254)) == [0, 1]);
    assert(match residue::Modular::reduce(7u8, 5) {{
        Result::Ok(a) => residue::Modular::modulus(a) == 5,
        Result::Err(e) => false
    }});
}}"
    ));
}

#[test]
fn a_runtime_modulus_agrees_with_integer_arithmetic() {
    let power = |x: u32, e: u32, m: u32| (0..e).fold(1, |acc, _| acc * x % m);
    let mut tests = MODULAR.to_string();
    for m in [2, 3, 12, 15, 16, 17, 35, 128, 251, 255] {
        let mut sides = vec![0, 1, 2, m / 3, m / 2, m - 2, m - 1];
        sides.retain(|x| *x < m);
        sides.sort_unstable();
        sides.dedup();
        let mut rows = Vec::new();
        for &x in &sides {
            let inverse = (0..m).find(|y| x * y % m == 1);
            for &y in &sides {
                let expected = [
                    (x + y) % m,
                    (x + m - y) % m,
                    x * y % m,
                    inverse.unwrap_or(0),
                    (m - x) % m,
                    power(x, y, m),
                ];
                for (op, value) in expected.into_iter().enumerate() {
                    let error = if op == 3 && inverse.is_none() { 4 } else { 0 };
                    rows.push([op as u32, x, y, error, value]);
                }
            }
        }
        let len = rows.len();
        write!(
            tests,
            "const M{m}: [[u8; 5]; {len}] = {rows:?};
test \"{m}\" {{
    for i in 0..{len} {{
        let r = M{m}[i];
        assert(both(r[0], r[1], {m}, r[2], {m}) == [r[3], r[4]]);
    }}
}}\n"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn a_runtime_modulus_may_fill_its_width() {
    let one = Integer::from(1);
    let mut tests = MODULAR.to_string();
    for bits in [256, 512] {
        let m = &power(bits) - &189.into();
        let x = &m - &one;
        let (half, _) = (&m + &one).div_rem(&2.into()).unwrap();
        write!(
            tests,
            "test \"{bits}\" {{
    let m: UInt<{bits}> = {m};
    let x: UInt<{bits}> = {x};
    let small: UInt<{bits}> = 1000003;
    assert(both(0, x, m, x, m) == [0, m - 2] && both(1, 0, m, x, m) == [0, 1]);
    assert(both(2, x, m, x, m) == [0, 1] && both(3, 2, m, 2, m) == [0, {half}]);
    assert(both(3, x, m, x, m) == [0, x] && both(3, 0, m, 0, m) == [4, 0]);
    assert(both(2, 1000002, small, 1000001, small) == [0, 2]);
}}\n"
        )
        .unwrap();
    }
    tests += "test \"pow\" {
    let m: u64 = 18446744073709551557;
    assert(both(5, 3, m, m - 1, m) == [0, 1] && both(5, 0, m, 0, m) == [0, 1]);
    assert(both(5, 2, 1000003, 1000002, 1000003u256) == [0, 1]);
}";
    passes(&tests);
}

#[test]
fn m23_a_runtime_modulus_has_no_operators_and_no_encoding() {
    for (body, code) in [
        ("let c = a == a;", codes::TYPE_MISMATCH),
        ("let c = a + a;", codes::TYPE_MISMATCH),
        ("let c = a.value;", codes::PRIVATE_ITEM),
    ] {
        let (error, _) = refused(&format!("fn f(a: residue::Modular<256>) {{ {body} }}"));
        assert_eq!(error.code, code, "{body}");
    }
    let (error, site) = refused(
        "protocol P { role A {} role B {} step s {
    A { let a = residue::Modular::reduce(5u8, 3); }
    A -> B: a;
} }",
    );
    assert_eq!(error.code, codes::MISSING_IMPL, "{site}");
}
