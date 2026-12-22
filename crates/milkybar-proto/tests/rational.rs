mod common;

use std::fmt::Write;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::{InterpOptions, codes};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/rational.mb\" as rational;
fn both<const B: usize>(
    op: u8,
    a: Result<rational::Rational<Int<B>>, algebra::ArithmeticError>,
    b: Result<rational::Rational<Int<B>>, algebra::ArithmeticError>
) -> Result<rational::Rational<Int<B>>, algebra::ArithmeticError> {
    return match a {
        Result::Ok(a) => match b {
            Result::Ok(b) => apply(op, a, b),
            Result::Err(e) => Result::Err(e),
        },
        Result::Err(e) => Result::Err(e),
    };
}
fn apply<const B: usize>(
    op: u8,
    a: rational::Rational<Int<B>>,
    b: rational::Rational<Int<B>>
) -> Result<rational::Rational<Int<B>>, algebra::ArithmeticError> {
    if op == 0 { return rational::Rational::add(a, b); }
    if op == 1 { return rational::Rational::sub(a, b); }
    if op == 2 { return rational::Rational::mul(a, b); }
    if op == 3 { return rational::Rational::div(a, b); }
    return rational::Rational::neg(a);
}
fn parts<const B: usize>(
    q: Result<rational::Rational<Int<B>>, algebra::ArithmeticError>
) -> [Int<B>; 3] {
    return match q {
        Result::Ok(q) => [0, rational::Rational::numerator(q), rational::Rational::denominator(q)],
        Result::Err(e) => [kind(e), 0, 0],
    };
}
fn kind<const B: usize>(e: algebra::ArithmeticError) -> Int<B> {
    if e == algebra::ArithmeticError::ZeroDenominator { return 1; }
    if e == algebra::ArithmeticError::DivisionByZero { return 2; }
    if e == algebra::ArithmeticError::OutOfRange { return 3; }
    return 4;
}
";

const ZERO_DENOMINATOR: [i32; 3] = [1, 0, 0];
const DIVISION_BY_ZERO: [i32; 3] = [2, 0, 0];
const OUT_OF_RANGE: [i32; 3] = [3, 0, 0];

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

fn exact(n: i32, d: i32) -> [i32; 3] {
    let divisor = (1..=n.abs().max(d.abs()))
        .rev()
        .find(|k| n % k == 0 && d % k == 0)
        .expect("one divides both");
    let (n, d) = (n / divisor * d.signum(), d.abs() / divisor);
    if i8::try_from(n).is_err() || i8::try_from(d).is_err() {
        return OUT_OF_RANGE;
    }
    [0, n, d]
}

fn table(name: &str, columns: usize, rows: &[Vec<i32>], check: &str) -> String {
    let mut out = format!("const {name}: [[i8; {columns}]; {}] = [", rows.len());
    for (i, row) in rows.iter().enumerate() {
        let comma = if i == 0 { "" } else { ", " };
        write!(out, "{comma}{row:?}").unwrap();
    }
    write!(
        out,
        "];\ntest \"{name}\" {{ for i in 0..{} {{ let c = {name}[i]; assert({check}); }} }}\n",
        rows.len()
    )
    .unwrap();
    out
}

#[test]
fn c30_a_fraction_has_one_form() {
    let sides = [-128, -127, -8, -5, -1, 0, 1, 6, 64, 127];
    let mut rows = Vec::new();
    for n in sides {
        for d in sides {
            let expected = if d == 0 {
                ZERO_DENOMINATOR
            } else {
                exact(n, d)
            };
            rows.push([&[n, d], &expected[..]].concat());
        }
    }
    for row in [[6, -8, 0, -3, 4], [0, -5, 0, 0, 1], [1, 0, 1, 0, 0]] {
        assert!(rows.contains(&row.to_vec()), "{row:?}");
    }
    passes(&table(
        "NEW",
        5,
        &rows,
        "parts(rational::Rational::new(c[0], c[1])) == [c[2], c[3], c[4]]",
    ));
}

#[test]
fn c31_a_result_is_exact_whatever_width_it_needs() {
    let fractions = [
        [-128, 1],
        [-128, 127],
        [-1, 127],
        [0, 1],
        [3, 100],
        [1, 6],
        [127, 6],
        [100, 3],
        [127, 1],
    ];
    let check = |op| {
        format!(
            "parts(both({op}, rational::Rational::new(c[0], c[1]), rational::Rational::new(c[2], c[3])))
            == [c[4], c[5], c[6]]"
        )
    };
    let mut tests = String::new();
    for (op, name) in ["ADD", "SUB", "MUL", "DIV", "NEG"].iter().enumerate() {
        let mut rows = Vec::new();
        for [a, b] in fractions {
            for [c, d] in fractions {
                let expected = match op {
                    0 => exact(a * d + c * b, b * d),
                    1 => exact(a * d - c * b, b * d),
                    2 => exact(a * c, b * d),
                    3 if c == 0 => DIVISION_BY_ZERO,
                    3 => exact(a * d, b * c),
                    _ => exact(-a, b),
                };
                rows.push([&[a, b, c, d], &expected[..]].concat());
            }
        }
        for (at, row) in [
            (0, vec![100, 3, 100, 3, 3, 0, 0]),
            (0, vec![127, 6, 127, 6, 0, 127, 3]),
            (2, vec![100, 3, 3, 100, 0, 1, 1]),
        ] {
            assert!(at != op || rows.contains(&row), "{row:?}");
        }
        tests += &table(name, 7, &rows, &check(op));
    }
    passes(&tests);
}

#[test]
fn every_width_has_exact_fractions() {
    let mut tests = String::new();
    for bits in [8, 16, 32, 64, 128, 256, 512] {
        write!(
            tests,
            "test \"{bits}\" {{
    let one: Int<{bits}> = 1;
    let min: Int<{bits}> = -(((((1 as UInt<{bits}>) << {bits} - 1) - 1) as Int<{bits}>)) - 1;
    let max = -(min + 1);
    let top = rational::Rational::new(max, 2);
    let low = rational::Rational::new(2, max);
    assert(parts(both(0, top, top)) == [0, max, 1]);
    assert(parts(both(1, top, top)) == [0, 0, 1]);
    assert(parts(both(2, top, low)) == [0, 1, 1]);
    assert(parts(both(3, low, low)) == [0, 1, 1]);
    assert(parts(both(0, low, top)) == [3, 0, 0]);
    assert(parts(rational::Rational::new(min, 1)) == [0, min, 1]);
    assert(parts(rational::Rational::new(min, min)) == [0, 1, 1]);
    assert(parts(rational::Rational::new(one, min)) == [3, 0, 0]);
}}\n"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn equal_fractions_are_equal_values() {
    passes(
        "fn same<T: algebra::Equal>(a: Result<T, algebra::ArithmeticError>, b: Result<T, algebra::ArithmeticError>) -> bool {
    return match a {
        Result::Ok(a) => match b { Result::Ok(b) => T::equal(a, b), Result::Err(e) => false },
        Result::Err(e) => false,
    };
}
test \"equal\" {
    assert(same(rational::Rational::new(1i8, -2), rational::Rational::new(-50, 100)));
    assert(!same(rational::Rational::new(1i8, 2), rational::Rational::new(1, 3)));
    assert(!same(rational::Rational::new(1i8, 2), rational::Rational::new(3, 2)));
    assert(rational::Rational::new(1i8, -2) == rational::Rational::new(-50, 100));
    assert(rational::Rational::new(1i8, 2) != rational::Rational::new(1, 3));
    assert(rational::Rational::new(1i8, 0) != rational::Rational::new(1, 3));
}",
    );
}

#[test]
fn a_component_is_a_signed_integer_that_leaves_room_for_a_sum() {
    let refused = |rest: &str| {
        let source = format!("{HEAD}{rest}");
        let errors = load(&source).expect_err(rest).diagnostics;
        let [error] = &errors[..] else {
            panic!("{errors:?}");
        };
        let site = text(&source, error.span).to_string();
        (error.code, site, error.message.clone())
    };
    let (code, _, message) = refused("fn f(x: rational::Rational<u8>) {}");
    assert_eq!(code, codes::MISSING_IMPL);
    assert_eq!(
        message,
        "`u8` does not implement `std/rational.mb::SignedInteger`"
    );
    let sum = "fn f(x: rational::Rational<i8>) -> rational::Rational<i8> { return x + x; }";
    let (code, site, message) = refused(sum);
    assert_eq!((code, site.as_str()), (codes::TYPE_MISMATCH, "x + x"));
    assert!(message.contains("Additive"), "{message}");
    let widest = "type Q = rational::Rational<Int<4096>>;
fn f(x: Q) -> [Int<4096>; 3] { return parts(";
    program(&format!("{HEAD}{widest}Q::mul(x, x)); }}"));
    let (code, site, message) = refused(&format!("{widest}Q::add(x, x)); }}"));
    assert_eq!((code, site.as_str()), (codes::LIMIT, "Q::add(x, x)"));
    assert_eq!(
        message,
        "`Int<8192>` needs 8192 bits, over the limit of 4096 bits"
    );
}

const MESSAGES: &str = "type Q = rational::Rational<i8>;
struct Offer { all: [Q; 2], best: Option<Q>, more: Vec<Q, 2>, ok: bool }
fn some<const B: usize>(n: Int<B>, d: Int<B>) -> rational::Rational<Int<B>> {
    let none: Vec<rational::Rational<Int<B>>, 1> = Vec::empty();
    return match rational::Rational::new(n, d) { Result::Ok(q) => q, Result::Err(e) => none[0] };
}
fn offer(best: Option<Q>, count: u8) -> Offer {
    let mut more: Vec<Q, 2> = Vec::empty();
    for i in 0..count {
        more = match push(more, some(1, (i as i8) + 2)) { Result::Ok(v) => v, Result::Err(e) => more };
    }
    return Offer { all: [some(0, -5), some(-128, 127)], best: best, more: more, ok: true };
}
protocol P {
    role A { let a = some(6i8, -8); }
    role B {}
    step s {
        A {
            let x = offer(Option::Some(a), 1);
            let y = offer(Option::None, 0);
        }
        A -> B: a;
        A -> B: x;
        A -> B: y;
        B { let z = a; }
        B -> A: z;
    }
    verify A { assert z == a; }
    verify B {
        assert x.best == Option::Some(a) && y.best == Option::None;
        assert x == offer(Option::Some(some(-3, 4)), 1) && y == offer(Option::None, 0);
    }
}";

#[test]
fn c77_a_fraction_is_its_numerator_and_denominator() {
    let program = program(&format!("{HEAD}{MESSAGES}"));
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let all = [0, 1, 0x80, 0x7f];
    let full = [&all[..], &[0, 0, 0, 1, 0xfd, 4, 0, 0, 0, 1, 1, 2, 1]].concat();
    let empty = [&all[..], &[0, 0, 0, 0, 0, 0, 0, 0, 1]].concat();
    assert_eq!(run.sent(0), [0xfd, 4]);
    assert_eq!(run.sent(1), full);
    assert_eq!(run.sent(2), empty);
    assert_eq!(run.sent(3), [0xfd, 4]);

    let with = |bytes: &[u8], at: usize, part: [u8; 2]| {
        let mut bytes = bytes.to_vec();
        bytes[at..at + 2].copy_from_slice(&part);
        bytes
    };
    let rejected: [(usize, Vec<Vec<u8>>); 3] = [
        (
            0,
            [
                &[0xfa, 8][..],
                &[3, 0xfc],
                &[0, 0],
                &[1, 0],
                &[0, 2],
                &[0, 0xff],
                &[0x80, 0x80],
                &[0x80, 2],
                &[0xfd],
                &[0xfd, 4, 0],
                &[],
            ]
            .map(<[u8]>::to_vec)
            .into(),
        ),
        (
            1,
            vec![
                with(&full, 0, [0, 0]),
                with(&full, 2, [2, 2]),
                with(&full, 8, [0, 0]),
                with(&full, 14, [2, 4]),
            ],
        ),
        (2, vec![with(&empty, 2, [0, 3])]),
    ];
    for (message, payloads) in rejected {
        for payload in payloads {
            let run = on_both(&program, &[(message, &payload)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
            assert_eq!(run.session().sent[3], None);
        }
    }
    for payload in [[0, 1], [1, 1], [0x80, 1], [0x80, 127], [127, 126]] {
        let run = on_both(&program, &[(0, &payload)]);
        assert_eq!(run.sent(3), payload);
    }

    let direct = program.direct().unwrap().unwrap();
    for (at, part, component) in [
        (2, [2, 2], "x.all[1]"),
        (8, [0, 0], "x.best.Some.0"),
        (14, [2, 4], "x.more[0]"),
    ] {
        let malformed = direct.malformed(1, &with(&full, at, part)).unwrap();
        assert_eq!(malformed.component, component);
        let ty = "std/rational.mb::Rational<i8>".to_string();
        assert_eq!(malformed.defect, Defect::Codec(ty));
    }
}

#[test]
fn a_wide_fraction_has_the_bytes_of_its_wide_parts() {
    let source = format!(
        "{HEAD}type Wide = rational::Rational<Int<512>>;
fn some(n: Int<512>, d: Int<512>) -> Wide {{
    let none: Vec<Wide, 1> = Vec::empty();
    return match Wide::new(n, d) {{ Result::Ok(q) => q, Result::Err(e) => none[0] }};
}}
protocol P {{
    role A {{ let w = some(-6, 4); }}
    role B {{}}
    step s {{ A -> B: w; }}
    verify B {{ assert w == some(-3, 2); }}
}}"
    );
    let program = program(&source);
    let wire = |n: [u8; 2], d: [u8; 2]| {
        let mut bytes = vec![n[0]; 64];
        bytes.extend([d[0]; 64]);
        (bytes[63], bytes[127]) = (n[1], d[1]);
        bytes
    };
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(run.sent(0), wire([0xff, 0xfd], [0, 2]));
    for payload in [
        wire([0xff, 0xfa], [0, 4]),
        wire([0, 3], [0xff, 0xfe]),
        vec![0; 128],
    ] {
        let run = on_both(&program, &[(0, &payload)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(0), "{payload:?}");
    }
}

#[test]
fn a_delivery_is_a_fraction_exactly_if_its_parts_are_in_lowest_terms() {
    let source = format!(
        "{HEAD}type Q = rational::Rational<i8>;
fn some(n: i8, d: i8) -> Q {{
    let none: Vec<Q, 1> = Vec::empty();
    return match Q::new(n, d) {{ Result::Ok(q) => q, Result::Err(e) => none[0] }};
}}
protocol P {{
    role A {{ let a = some(1, 1); }}
    role B {{}}
    step s {{ A -> B: a; B {{ let z = a; }} B -> A: z; }}
}}"
    );
    let program = program(&source);
    let sides = [-128, -127, -9, -1, 0, 1, 2, 3, 9, 64, 126, 127];
    for n in sides {
        for d in sides {
            let sent = [n as i8 as u8, d as i8 as u8];
            let run = on_both(&program, &[(0, &sent)]);
            if d > 0 && exact(n, d) == [0, n, d] {
                assert_eq!(run.sent(1), sent, "{n}/{d}");
            } else {
                let site = blocked_or_rejected(&run, 1);
                assert_eq!(site.kind, AssertKind::Decode(0), "{n}/{d}");
            }
        }
    }
}

#[test]
fn a_secret_fraction_is_sent_only_by_a_release() {
    let source = |send: &str| {
        format!(
            "{HEAD}type Q = rational::Rational<i8>;
fn some(n: i8, d: i8) -> Q {{
    let none: Vec<Q, 1> = Vec::empty();
    return match Q::new(n, d) {{ Result::Ok(q) => q, Result::Err(e) => none[0] }};
}}
protocol P {{
    role A {{ secret a = some(1, 2); }}
    role B {{}}
    step s {{ {send} a; }}
}}"
        )
    };
    let run = on_both(&program(&source("reveal A -> B:")), &[]);
    assert_eq!(run.sent(0), [1, 2]);
    let hidden = source("A -> B:");
    let errors = load(&hidden).expect_err(&hidden).diagnostics;
    let found: Vec<_> = (errors.iter())
        .map(|d| (d.code, text(&hidden, d.span)))
        .collect();
    assert_eq!(found, [("M0501", "a")]);
}
