mod common;

use std::fmt::Write;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::{InterpOptions, TrapKind, codes, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/polynomial.mb\" as poly;
import \"std/quotient.mb\" as quotient;
field F = 17u256;
";

const MODULUS: u64 = 17;

fn ends(tests: &str) -> Vec<Option<TrapKind>> {
    let report = run_tests_differential(
        &program(&format!("{HEAD}{tests}")).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert!(!report.tests.is_empty());
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => None,
                Some(InterpTestOutcome::Trap { kind, .. }) => Some(*kind),
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

fn refused(rest: &str) -> (&'static str, String, String) {
    let source = format!("{HEAD}{rest}");
    let errors = load(&source).expect_err(rest).diagnostics;
    let [error] = &errors[..] else {
        panic!("{errors:?}");
    };
    let site = text(&source, error.span).to_string();
    (error.code, site, error.message.clone())
}

fn sample(len: usize, seed: u64) -> Vec<u64> {
    (1..=len as u64)
        .map(|i| (seed * i * i + 5 * i) % MODULUS)
        .collect()
}

fn product(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0; a.len() + b.len() - 1];
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            out[i + j] = (out[i + j] + x * y) % MODULUS;
        }
    }
    out
}

fn value(coeffs: &[u64], x: u64) -> u64 {
    (coeffs.iter().rev()).fold(0, |acc, c| (acc * x + c) % MODULUS)
}

#[test]
fn c35_a_polynomial_has_a_value_and_at_most_one_degree() {
    let ended = ends(
        "test \"value\" {
    let p: poly::Polynomial<u64, 3> = poly::Polynomial::from_coeffs([2, 3, 1]);
    assert(poly::Polynomial::evaluate(p, 4u64) == 30u64);
    assert(poly::Polynomial::evaluate(p, 0) == 2);
}
test \"degree\" {
    let zero: poly::Polynomial<u64, 3> = poly::Polynomial::from_coeffs([0, 0, 0]);
    assert(poly::Polynomial::degree(zero) == Option::None);
    let p: poly::Polynomial<u64, 3> = poly::Polynomial::from_coeffs([0, 9, 0]);
    let q: poly::Polynomial<u64, 3> = poly::Polynomial::from_coeffs([0, 0, 1]);
    let c: poly::Polynomial<F, 1> = poly::Polynomial::from_coeffs([3]);
    assert(poly::Polynomial::degree(p) == Option::Some(1));
    assert(poly::Polynomial::degree(q) == Option::Some(2));
    assert(poly::Polynomial::degree(c) == Option::Some(0));
    assert(poly::Polynomial::degree(c - c) == Option::None && p != zero);
}",
    );
    assert_eq!(ended, [None, None]);
}

#[test]
fn c36_a_product_has_room_for_every_coefficient() {
    let mul = |capacity: &str| {
        format!(
            "fn f(a: poly::Polynomial<u64, 3>, b: poly::Polynomial<u64, 4>) -> u64 {{
    let p: poly::Polynomial<u64, {capacity}> = poly::Polynomial::mul(a, b);
    return p.coeffs[0];
}}"
        )
    };
    program(&format!("{HEAD}{}", mul("6")));
    let (code, site, message) = refused(&mul("5"));
    assert_eq!(code, codes::TYPE_MISMATCH);
    assert_eq!(site, "poly::Polynomial::mul(a, b)");
    assert_eq!(
        message,
        "type mismatch: expected `std/polynomial.mb::Polynomial<u64, 5>`, \
         found `std/polynomial.mb::Polynomial<u64, 6>`"
    );
}

#[test]
fn c64_a_generic_product_is_compared_at_its_definition() {
    let again = |capacity: &str| {
        format!(
            "fn again<T: algebra::Semiring, const N: usize, const M: usize>(
    a: poly::Polynomial<T, N>, b: poly::Polynomial<T, M>
) -> poly::Polynomial<T, {capacity}> {{ return poly::Polynomial::mul(a, b); }}"
        )
    };
    program(&format!("{HEAD}{}", again("M - 1 + N")));
    let (code, site, _) = refused(&again("2 * (N + M - 1) / 2"));
    assert_eq!(code, codes::TYPE_MISMATCH);
    assert_eq!(site, "poly::Polynomial::mul(a, b)");
}

#[test]
fn every_capacity_agrees_with_arithmetic_modulo_the_field() {
    let mut tests = String::new();
    for (n, m) in [(1, 1), (1, 4), (3, 4), (4, 1), (5, 5)] {
        let (a, b, x) = (sample(n, 3), sample(m, 11), (n * m) as u64 % MODULUS);
        let c = product(&a, &b);
        let twice: Vec<_> = a.iter().map(|c| 2 * c % MODULUS).collect();
        let minus: Vec<_> = a.iter().map(|c| (MODULUS - c) % MODULUS).collect();
        write!(
            tests,
            "test \"{n} by {m}\" {{
    let a: poly::Polynomial<F, {n}> = poly::Polynomial::from_coeffs({a:?});
    let b: poly::Polynomial<F, {m}> = poly::Polynomial::from_coeffs({b:?});
    let x: F = {x};
    let c = poly::Polynomial::mul(a, b);
    assert(c.coeffs == {c:?} && c == poly::Polynomial::mul(b, a));
    assert(poly::Polynomial::evaluate(a, x) == {});
    assert(poly::Polynomial::evaluate(c, x) == {});
    assert((a + a).coeffs == {twice:?} && 2 * a == a + a && a * 2 == a + a);
    assert((-a).coeffs == {minus:?} && a - a == poly::Polynomial::zero());
}}\n",
            value(&a, x),
            value(&c, x),
        )
        .unwrap();
    }
    assert_eq!(ends(&tests), [None; 5]);
}

#[test]
fn every_polynomial_over_a_small_field_is_found_from_its_points() {
    let mut tests = "field Five = 5u256;
fn five(x: u64) -> Five { return Five::reduce(x); }
fn holds<const N: usize>(xs: [Five; N], ys: [Five; N]) -> bool {
    let mut distinct = true;
    for i in 0..N {
        for j in 0..i { distinct = distinct && xs[i] != xs[j]; }
    }
    let found = poly::interpolate(xs, ys);
    let mut right = match found { Option::Some(p) => distinct, Option::None => !distinct };
    for at in 0..5 {
        let x = five(at);
        let value = match found {
            Option::Some(p) => Option::Some(poly::Polynomial::evaluate(p, x)),
            Option::None => Option::None,
        };
        right = right && poly::interpolate_at(xs, ys, x) == value;
        for i in 0..N {
            right = right && (xs[i] != x || !distinct || value == Option::Some(ys[i]));
        }
    }
    return right;
}
test \"one point\" {
    for x in 0..5 { for y in 0..5 { assert(holds([five(x)], [five(y)])); } }
}
"
    .to_string();
    for x in 0..5 {
        write!(
            tests,
            "test \"two points from {x}\" {{
    for i in 0..125 {{ assert(holds([{x}, five(i / 25)], [five(i / 5), five(i)])); }}
}}\n"
        )
        .unwrap();
        for y in 0..5 {
            write!(
                tests,
                "test \"three points from {x} and {y}\" {{
    for i in 0..625 {{ assert(holds([{x}, {y}, five(i / 125)], [five(i / 25), five(i / 5), five(i)])); }}
}}\n"
            )
            .unwrap();
        }
    }
    assert_eq!(ends(&tests), [None; 31]);
}

fn power(base: u128, exponent: u128, modulus: u128) -> u128 {
    (0..128).rev().fold(1, |acc, bit| {
        let square = acc * acc % modulus;
        if exponent >> bit & 1 == 1 {
            square * base % modulus
        } else {
            square
        }
    })
}

#[test]
fn interpolation_agrees_with_the_formula_of_lagrange() {
    const PRIME: u128 = (1 << 61) - 1;
    let mut state = 7;
    let mut next = || {
        state = power(state + 3, 5, PRIME);
        state
    };
    let mut tests = format!("field Wide = {PRIME}u256;\n");
    for n in [1, 2, 7, 12] {
        let coeffs: Vec<_> = (0..n).map(|_| next()).collect();
        let xs: Vec<_> = (0..n).map(|_| next()).collect();
        let value = |x| (coeffs.iter().rev()).fold(0, |acc, c| (acc * x + c) % PRIME);
        let ys: Vec<_> = xs.iter().copied().map(value).collect();
        write!(
            tests,
            "test \"{n}\" {{
    let xs: [Wide; {n}] = {xs:?};
    let ys: [Wide; {n}] = {ys:?};
    let p: poly::Polynomial<Wide, {n}> = poly::Polynomial::from_coeffs({coeffs:?});
    assert(poly::interpolate(xs, ys) == Option::Some(p));\n"
        )
        .unwrap();
        for x in [0, xs[0], next()] {
            let weights: Vec<_> = (0..n)
                .map(|i| {
                    let others = || (0..n).filter(move |j| *j != i);
                    let above = others().fold(1, |acc, j| acc * (x + PRIME - xs[j]) % PRIME);
                    let below = others().fold(1, |acc, j| acc * (xs[i] + PRIME - xs[j]) % PRIME);
                    above * power(below, PRIME - 2, PRIME) % PRIME
                })
                .collect();
            let sum = (weights.iter().zip(&ys)).fold(0, |acc, (w, y)| (acc + w * y) % PRIME);
            assert_eq!(sum, value(x));
            writeln!(
                tests,
                "    assert(poly::weights_at(xs, {x}) == Option::Some({weights:?}));
    assert(poly::interpolate_at(xs, ys, {x}) == Option::Some({sum}));"
            )
            .unwrap();
        }
        tests += "}\n";
    }
    assert_eq!(ends(&tests), [None; 4]);
}

#[test]
fn points_without_a_unique_polynomial_are_refused() {
    let ended = ends(
        "struct Split {}
impl quotient::Modulus for Split {
    type Base = F;
    const DEGREE: usize = 2;
    fn tail() -> [Self::Base; Self::DEGREE] { return [1, 0]; }
}
type Pair = quotient::Quotient<Split>;
test \"a difference without an inverse\" {
    let xs = [Pair::from_coeffs([0, 1]), Pair::from_coeffs([4, 0])];
    let ys = [Pair::one(), Pair::one()];
    assert(xs[0] != xs[1] && poly::interpolate(xs, ys) == Option::None);
    assert(poly::weights_at(xs, Pair::zero()) == Option::None);
    assert(poly::interpolate_at(xs, ys, Pair::zero()) == Option::None);
}
test \"the last point is the first\" {
    let xs: [F; 5] = [3, 1, 4, 16, 3];
    assert(poly::interpolate(xs, [0; 5]) == Option::None);
    assert(poly::interpolate_at(xs, [0; 5], 3) == Option::None);
}",
    );
    assert_eq!(ended, [None, None]);
    for call in [
        "poly::interpolate::<F, 0>([], [])",
        "poly::interpolate_at::<F, 0>([], [], 1)",
        "poly::weights_at::<F, 0>([], 1)",
    ] {
        let (code, site, message) = refused(&format!("fn f() {{ let none = {call}; }}"));
        assert_eq!((code, site.as_str()), (codes::UNSATISFIED, call));
        assert_eq!(message, "a `where` predicate is false: 0 >= 1");
    }
}

#[test]
fn m9_checked_coefficients_fix_the_order_of_the_arithmetic() {
    let ended = ends(
        "fn p(c: [i8; 3]) -> poly::Polynomial<i8, 3> { return poly::Polynomial::from_coeffs(c); }
test \"a power would overflow\" {
    assert(poly::Polynomial::evaluate(p([0, -50, 1]), 50) == 0);
}
test \"ascending left index\" {
    let c = poly::Polynomial::mul(p([5, 7, 7]), p([10, 10, -6]));
    assert(c.coeffs == [50, 120, 110, 28, -42]);
}
test \"the other order overflows\" {
    let c = poly::Polynomial::mul(p([10, 10, -6]), p([5, 7, 7]));
    assert(c.coeffs == [50, 120, 110, 28, -42]);
}
test \"a value overflows\" {
    assert(poly::Polynomial::evaluate(p([100, 1, 0]), 100) == 0);
}
test \"a sum overflows\" { assert(p([1, 2, 100]) + p([1, 2, 100]) == p([0, 0, 0])); }",
    );
    let overflow = Some(TrapKind::ArithmeticOverflow);
    assert_eq!(ended, [None, None, overflow, overflow, overflow]);
}

#[test]
fn a_polynomial_is_a_coefficient_of_another() {
    let ended = ends(
        "struct Pair { a: F, b: F }
impl algebra::Additive for Pair {
    fn zero() -> Self { return Pair { a: 0, b: 0 }; }
    fn add(x: Self, y: Self) -> Self { return Pair { a: x.a + y.a, b: x.b + y.b }; }
}
impl algebra::Semiring for Pair {
    fn one() -> Self { return Pair { a: 1, b: 1 }; }
    fn mul(x: Self, y: Self) -> Self { return Pair { a: x.a * y.a, b: x.b * y.b }; }
}
test \"nested\" {
    let inner: poly::Polynomial<F, 2> = poly::Polynomial::from_coeffs([16, 1]);
    let outer: poly::Polynomial<poly::Polynomial<F, 2>, 2> =
        poly::Polynomial::from_coeffs([poly::Polynomial::zero(), inner]);
    assert((outer + outer).coeffs[1].coeffs == [15, 2]);
    assert(poly::Polynomial::degree(outer) == Option::Some(1));
}
test \"a declared semiring\" {
    let p: poly::Polynomial<Pair, 2> =
        poly::Polynomial::from_coeffs([Pair { a: 1, b: 2 }, Pair { a: 3, b: 4 }]);
    assert(poly::Polynomial::evaluate(p, Pair { a: 5, b: 6 }) == Pair { a: 16, b: 9 });
    assert(poly::Polynomial::mul(p, p).coeffs[2] == Pair { a: 9, b: 16 });
}",
    );
    assert_eq!(ended, [None, None]);
}

#[test]
fn m9_a_capacity_and_its_coefficients_are_checked() {
    let cases = [
        (
            "fn f(x: poly::Polynomial<u8, 0>) {}",
            codes::UNSATISFIED,
            "x",
            "a `where` predicate is false: 0 >= 1",
        ),
        (
            "fn f(x: poly::Polynomial<u8, 9223372036854775809>) -> u8 {
    return poly::Polynomial::mul(x, x).coeffs[0];
}",
            codes::OUT_OF_RANGE,
            "poly::Polynomial::mul(x, x)",
            "constant argument 18446744073709551617 does not fit `u64`",
        ),
        (
            "fn f(x: poly::Polynomial<u8, 2>, y: poly::Polynomial<u8, 3>) -> u8 {
    return (x + y).coeffs[0];
}",
            codes::TYPE_MISMATCH,
            "y",
            "type mismatch: expected `std/polynomial.mb::Polynomial<u8, 2>`, \
             found `std/polynomial.mb::Polynomial<u8, 3>`",
        ),
        (
            "fn f(x: poly::Polynomial<bool, 2>) -> bool {
    return poly::Polynomial::evaluate(x, true);
}",
            codes::MISSING_IMPL,
            "poly::Polynomial::evaluate(x, true)",
            "`bool` does not implement `std/algebra.mb::Semiring`",
        ),
        (
            "fn f(x: poly::Polynomial<u8, 2>) -> u8 { return (-x).coeffs[0]; }",
            codes::MISSING_IMPL,
            "(-x)",
            "`u8` does not implement `std/algebra.mb::AdditiveGroup`",
        ),
        (
            "fn f(x: poly::Polynomial<F, 2>) -> F { return (x * x).coeffs[0]; }",
            codes::TYPE_MISMATCH,
            "(x * x)",
            "`*` is not defined on `std/polynomial.mb::Polynomial<F, 2>`, \
             which does not implement `Semiring`",
        ),
        (
            "fn f(x: [u8; 2]) -> poly::Polynomial<u8, 2> { return x; }",
            codes::TYPE_MISMATCH,
            "x",
            "type mismatch: expected `std/polynomial.mb::Polynomial<u8, 2>`, found `[u8; 2]`",
        ),
    ];
    for (rest, code, site, message) in cases {
        let expected = (code, site.to_string(), message.to_string());
        assert_eq!(refused(rest), expected, "{rest}");
    }
}

#[test]
fn only_the_degree_of_a_secret_needs_a_release() {
    let source = format!(
        "{HEAD}fn value(p: secret poly::Polynomial<F, 3>, x: secret F) -> secret F {{
    return poly::Polynomial::evaluate(poly::Polynomial::mul(p + p, 2 * p), x);
}}
fn vanishes(p: secret poly::Polynomial<F, 3>) -> secret bool {{
    return poly::Polynomial::degree(p) == Option::None;
}}"
    );
    let found = secrecy::check(&program(&source).checked().audited());
    let sites: Vec<_> = (found.iter())
        .map(|error| (error.code, text(&source, error.span)))
        .collect();
    assert_eq!(
        sites,
        [(codes::SECRET_IN_CALLEE, "poly::Polynomial::degree(p)")]
    );
}

#[test]
fn c77_a_polynomial_is_its_coefficients_in_ascending_power() {
    let source = format!(
        "{HEAD}field Q = 3329u256;
protocol Send {{
    role A {{}}
    role B {{}}
    step s {{
        A {{
            let p: poly::Polynomial<F, 3> = poly::Polynomial::from_coeffs([2, 16, 0]);
            let q: poly::Polynomial<Q, 2> = poly::Polynomial::from_coeffs([1, 3328]);
        }}
        A -> B: p;
        A -> B: q;
        B {{ let y = poly::Polynomial::evaluate(p, 1); }}
    }}
    verify B {{ assert y == 1 && poly::Polynomial::degree(q) == Option::Some(1); }}
}}"
    );
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(
        [run.sent(0), run.sent(1)],
        [&[2, 16, 0][..], &[0, 1, 13, 0]]
    );
    let rejected: [(usize, &[&[u8]]); 2] = [
        (
            0,
            &[&[17, 0, 0], &[2, 16, 17], &[2, 16], &[2, 16, 0, 0], &[]],
        ),
        (1, &[&[0, 1, 13, 1], &[13, 1, 0, 0], &[0, 1, 13]]),
    ];
    for (message, payloads) in rejected {
        for payload in payloads {
            let run = on_both(&program, &[(message, payload)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
            assert_eq!(run.session().accepted, [false, false]);
        }
    }
}
