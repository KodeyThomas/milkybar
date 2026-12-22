mod common;

use common::session::{blocked_or_rejected, load, on_both, program, text};
use milkybar_lang::{InterpOptions, TrapKind, codes};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/linear.mb\" as linear;
field F = 17u256;
fn vector<T, const N: usize>(xs: [T; N]) -> linear::Vector<T, N> {
    return linear::Vector::from_array(xs);
}
fn matrix<T, const R: usize, const C: usize>(rows: [[T; C]; R]) -> linear::Matrix<T, R, C> {
    return linear::Matrix::from_rows(rows);
}
";

fn ends(tests: &str) -> Vec<Option<(TrapKind, String)>> {
    let whole = program(&format!("{HEAD}{tests}"));
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => None,
                Some(InterpTestOutcome::Trap { kind, span, .. }) => {
                    let (_, _, file) = whole.sources().file(span.start);
                    let at = whole.sources().to_file_span(*span).expect("a file");
                    Some((*kind, file[at.start..at.end].to_string()))
                }
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

fn refused(body: &str) -> (&'static str, String, String) {
    let source = format!("{HEAD}{body}");
    let errors = load(&source).expect_err(body).diagnostics;
    let [error] = &errors[..] else {
        panic!("{body}: {errors:?}");
    };
    (
        error.code,
        text(&source, error.span).to_string(),
        error.message.clone(),
    )
}

#[test]
fn c33_a_matrix_applies_to_a_vector_with_one_coordinate_for_each_column() {
    let two_totals = |x: &str| {
        format!(
            "test \"two totals\" {{
    let a: linear::Matrix<u64, 2, 3> = linear::Matrix::from_rows([[1, 2, 3], [4, 5, 6]]);
    let x: linear::Vector<{x};
    let actual = linear::Matrix::apply(a, x);
    let expected: linear::Vector<u64, 2> = linear::Vector::from_array([7, 16]);
    assert(actual == expected);
}}"
        )
    };
    let passing = two_totals("u64, 3> = linear::Vector::from_array([1, 0, 2])");
    assert_eq!(ends(&passing), [None]);
    for (x, found) in [
        ("u64, 2> = linear::Vector::from_array([1, 0])", "u64, 2"),
        ("u32, 3> = linear::Vector::from_array([1, 0, 2])", "u32, 3"),
    ] {
        let (code, site, message) = refused(&two_totals(x));
        assert_eq!((code, site.as_str()), (codes::TYPE_MISMATCH, "x"));
        assert_eq!(
            message,
            format!(
                "type mismatch: expected `std/linear.mb::Vector<u64, 3>`, \
                 found `std/linear.mb::Vector<{found}>`"
            )
        );
    }
}

#[test]
fn c34_an_empty_sum_is_zero_and_an_empty_shape_has_no_cells() {
    let source = "test \"inner\" {
    let a: linear::Matrix<u64, 2, 0> = matrix([[], []]);
    let b: linear::Matrix<u64, 0, 3> = matrix([]);
    let none: linear::Vector<u64, 0> = vector([]);
    assert(linear::Matrix::mul(a, b).rows == [[0, 0, 0], [0, 0, 0]]);
    assert(linear::Matrix::apply(a, none).coords == [0, 0]);
    assert(linear::Vector::dot(none, none) == 0 && none + none == none);
}
test \"outer\" {
    let a: linear::Matrix<F, 0, 2> = matrix([]);
    let b: linear::Matrix<F, 2, 0> = matrix([[], []]);
    let c: linear::Matrix<F, 2, 2> = matrix([[1, 2], [3, 4]]);
    assert(linear::Matrix::mul(a, c).rows == [] && linear::Matrix::mul(c, b) == b);
    assert(3 * a == a && b - b == b);
}
opaque struct Key { v: u8 }
fn turned<T, const R: usize, const C: usize>(
    a: linear::Matrix<T, R, C>
) -> linear::Matrix<T, C, R> {
    return linear::Matrix::transpose(a);
}
test \"transposed\" {
    let a: linear::Matrix<F, 0, 2> = matrix([]);
    let b: linear::Matrix<F, 2, 0> = matrix([[], []]);
    let c: linear::Matrix<bool, 0, 0> = matrix([]);
    assert(turned(a) == b && turned(b) == a && turned(c) == c);
    let keys = turned(matrix([[Key { v: 1 }, Key { v: 2 }]]));
    assert(keys.rows[0][0].v == 1 && keys.rows[1][0].v == 2);
}";
    assert_eq!(ends(source), [None, None, None]);
}

#[test]
fn products_and_transposition_keep_rows_and_columns_apart() {
    let mut tests = String::new();
    for ty in ["u64", "i16", "F", "UInt<512>"] {
        tests += &format!(
            "test \"{ty}\" {{
    let a: linear::Matrix<{ty}, 2, 3> = matrix([[1, 2, 3], [4, 5, 6]]);
    let b: linear::Matrix<{ty}, 3, 1> = matrix([[1], [0], [2]]);
    let c: linear::Matrix<{ty}, 1, 2> = matrix([[2, 1]]);
    assert(linear::Matrix::mul(a, b).rows == [[7], [16]]);
    assert(linear::Matrix::mul(c, a).rows == [[6, 9, 12]]);
    assert(linear::Matrix::transpose(a).rows == [[1, 4], [2, 5], [3, 6]]);
    assert(linear::Matrix::transpose(linear::Matrix::transpose(a)) == a);
    assert(linear::Matrix::transpose(linear::Matrix::mul(a, b))
        == linear::Matrix::mul(linear::Matrix::transpose(b), linear::Matrix::transpose(a)));
}}\n"
        );
    }
    tests += "test \"any element\" {
    assert(linear::Matrix::transpose(matrix([[true, false]])).rows == [[true], [false]]);
}";
    assert_eq!(ends(&tests), [None, None, None, None, None]);
}

#[test]
fn m8_a_sum_starts_at_zero_and_runs_in_index_order() {
    let digits = "opaque struct Digits { v: u64 }
impl algebra::Additive for Digits {
    fn zero() -> Self { return Digits { v: 9 }; }
    fn add(a: Self, b: Self) -> Self { return Digits { v: 100 * a.v + b.v }; }
}
impl algebra::Semiring for Digits {
    fn one() -> Self { return Digits { v: 1 }; }
    fn mul(a: Self, b: Self) -> Self { return Digits { v: 10 * a.v + b.v }; }
}
fn d(v: u64) -> Digits { return Digits { v: v }; }
test \"order\" {
    let a = matrix([[d(1), d(2)], [d(3), d(4)]]);
    let x = vector([d(5), d(6)]);
    assert(linear::Vector::dot(x, vector([d(7), d(8)])).v == 95768);
    let y = linear::Matrix::apply(a, x);
    assert(y.coords[0].v == 91526 && y.coords[1].v == 93546);
    let p = linear::Matrix::mul(a, matrix([[d(5), d(6)], [d(7), d(8)]]));
    assert(p.rows[0][0].v == 91527 && p.rows[0][1].v == 91628);
    assert(p.rows[1][0].v == 93547 && p.rows[1][1].v == 93648);
}";
    assert_eq!(ends(digits), [None]);
}

#[test]
fn m8_the_first_cell_in_row_major_order_that_overflows_ends_the_product() {
    let overflow = |operation: &str| Some((TrapKind::ArithmeticOverflow, operation.to_string()));
    let source = "fn square(a: [[u8; 2]; 2], b: [[u8; 2]; 2]) -> [[u8; 2]; 2] {
    return linear::Matrix::mul(matrix(a), matrix(b)).rows;
}
test \"fits\" { assert(square([[15, 0], [1, 1]], [[15, 17], [240, 0]]) == [[225, 255], [255, 17]]); }
test \"above the diagonal\" { assert(square([[16, 0], [1, 1]], [[15, 16], [255, 0]])[0][0] == 0); }
test \"below the diagonal\" { assert(square([[16, 0], [1, 1]], [[15, 0], [255, 0]])[0][0] == 0); }
test \"dot\" { assert(linear::Vector::dot(vector([200u8, 1]), vector([1, 56])) == 0); }";
    assert_eq!(
        ends(source),
        [
            None,
            overflow("a * b"),
            overflow("a + b"),
            overflow("a + b")
        ]
    );
}

#[test]
fn m16_operators_work_on_each_element() {
    let source = "fn axpy<T: algebra::Ring, const N: usize>(
    k: T, x: linear::Vector<T, N>, y: linear::Vector<T, N>
) -> linear::Vector<T, N> {
    return k * x + y;
}
test \"vectors\" {
    let x: linear::Vector<F, 3> = vector([1, 2, 16]);
    let y: linear::Vector<F, 3> = vector([16, 0, 3]);
    assert((x + y).coords == [0, 2, 2] && (x - y).coords == [2, 2, 13]);
    assert((-x).coords == [16, 15, 1] && (3 * x).coords == [3, 6, 14] && 3 * x == x * 3);
    assert(axpy(3, x, y) == 3 * x + y && x != y);
    assert(x + linear::Vector::zero() == x && linear::Vector::add(x, y) == y + x);
}
test \"matrices\" {
    let a: linear::Matrix<i16, 2, 2> = matrix([[1, -2], [3, 4]]);
    let b: linear::Matrix<i16, 2, 2> = matrix([[5, 6], [-7, 8]]);
    assert((a + b).rows == [[6, 4], [-4, 12]] && (a - b).rows == [[-4, -8], [10, -4]]);
    assert((-a).rows == [[-1, 2], [-3, -4]] && (2 * a).rows == [[2, -4], [6, 8]] && 2 * a == a * 2);
    assert(a + linear::Matrix::zero() == a && a != b);
}
test \"checked integers add\" {
    assert((vector([1u8, 2]) + vector([3, 4])).coords == [4, 6]);
    assert((matrix([[1u8, 2]]) + matrix([[3, 4]])).rows == [[4, 6]]);
}
test \"elements may be vectors\" {
    let x: linear::Vector<F, 2> = vector([1, 16]);
    let nested = vector([x, x]);
    assert((nested + nested).coords[1].coords == [2, 15]);
}";
    assert_eq!(ends(source), [None, None, None, None]);
}

#[test]
fn shapes_and_elements_are_never_converted() {
    let body = |value: &str| {
        format!(
            "fn f(v: linear::Vector<F, 2>, w: linear::Vector<F, 3>, a: linear::Matrix<F, 2, 3>, \
             n: linear::Vector<u8, 2>) {{ let z = {value}; }}"
        )
    };
    for (value, code, site) in [
        ("v + w", codes::TYPE_MISMATCH, "w"),
        ("v + 1", codes::TYPE_MISMATCH, "1"),
        ("v * v", codes::TYPE_MISMATCH, "v * v"),
        ("a * w", codes::TYPE_MISMATCH, "a * w"),
        ("2 * n", codes::TYPE_MISMATCH, "2 * n"),
        ("-n", codes::MISSING_IMPL, "-n"),
        ("linear::Vector::dot(v, w)", codes::TYPE_MISMATCH, "w"),
        (
            "linear::Matrix::apply(a, [1, 0, 2])",
            codes::TYPE_MISMATCH,
            "[1, 0, 2]",
        ),
        ("linear::Matrix::mul(a, a)", codes::TYPE_MISMATCH, "a"),
    ] {
        let (found, at, message) = refused(&body(value));
        assert_eq!((found, at.as_str()), (code, site), "{value}: {message}");
    }
    let storage = "fn f(xs: Vec<u8, 2>) -> [u8; 2] { return xs.unused; }";
    let (code, site, _) = refused(storage);
    assert_eq!((code, site.as_str()), (codes::UNKNOWN_NAME, "xs.unused"));
}

#[test]
fn c77_a_message_holds_the_elements_in_row_major_order() {
    let source = format!(
        "{HEAD}protocol P {{
    role A {{
        let v: linear::Vector<u16, 2> = vector([258, 3]);
        let m: linear::Matrix<F, 2, 3> = matrix([[1, 2, 3], [4, 5, 16]]);
        let e: linear::Vector<F, 0> = vector([]);
    }}
    role B {{}}
    step s {{ A -> B: v; A -> B: m; A -> B: e; }}
    verify B {{ assert v.coords == [258, 3] && m.rows == [[1, 2, 3], [4, 5, 16]] && e.coords == []; }}
}}"
    );
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(run.sent(0), [1, 2, 0, 3]);
    assert_eq!(run.sent(1), [1, 2, 3, 4, 5, 16]);
    assert_eq!(run.sent(2), [0u8; 0]);

    let direct = program.direct().unwrap().unwrap();
    let length = |expected, found| Defect::Length { expected, found };
    let modulus = 17u64.into();
    let cases: [(usize, &[u8], &str, Defect); 5] = [
        (0, &[1, 2, 0], "v", length(4, 3)),
        (0, &[1, 2, 0, 3, 0], "v", length(4, 5)),
        (1, &[1, 2, 3, 4, 5], "m", length(6, 5)),
        (
            1,
            &[1, 2, 3, 17, 5, 16],
            "m.rows[1][0]",
            Defect::Field { modulus },
        ),
        (2, &[0], "e", length(0, 1)),
    ];
    for (message, bytes, component, defect) in cases {
        let run = on_both(&program, &[(message, bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
        let malformed = direct.malformed(message, bytes).expect(component);
        assert_eq!(
            (malformed.component.as_str(), malformed.defect),
            (component, defect)
        );
    }
}
