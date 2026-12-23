#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use std::slice;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::preview::{self, Checked, check};
use milkybar_lang::{
    Diagnostic, InterpOptions, Outcome, Span, codes, ir, pretty_program, run_tests, secrecy,
};

type Files<'a> = &'a [(&'a str, &'a str)];

fn find(files: Files, path: &str) -> Option<String> {
    (files.iter())
        .find(|(name, _)| *name == path)
        .map(|(_, text)| text.to_string())
}

fn unified(files: Files) -> Result<Checked, Vec<Diagnostic>> {
    check(files[0].0, |path| find(files, path)).checked
}

fn runs(program: &ir::Program, source: &str) {
    let tests = run_tests(program, &InterpOptions::default());
    assert!(!tests.is_empty(), "{source}");
    for test in tests {
        assert!(
            matches!(test.outcome, Outcome::Ok { .. }),
            "{source}: {test:?}"
        );
    }
}

fn legacy(files: Files) -> Result<ir::Program, Vec<Diagnostic>> {
    milkybar_lang::compile_root(files[0].0, |path| find(files, path)).program
}

fn compared(files: Files) -> Result<Checked, Vec<Diagnostic>> {
    frontends::check(files[0].0, |path| find(files, path)).checked
}

fn passes_files(files: Files) -> Checked {
    let checked = compared(files).unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    runs(&checked.program, files[0].1);
    let legacy = legacy(files).unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    runs(&legacy, files[0].1);
    checked
}

fn passes(source: &str) -> Checked {
    passes_files(&[("main.mb", source)])
}

/// The only error of `marked`, at its mark if it has one. A test marks a place if it does not state
/// the text or if the text is on several lines.
fn only_error(marked: &str) -> Diagnostic {
    let source = unmarked(marked);
    let source = source.as_str();
    let only = |errors: Vec<Diagnostic>| match <[Diagnostic; 1]>::try_from(errors) {
        Ok([error]) => error,
        Err(errors) => panic!("expected one error for {source}: {errors:?}"),
    };
    let unified = only(compile(source).expect_err(source));
    let legacy = only(milkybar_lang::compile(source).expect_err(source));
    assert_eq!(
        (unified.code, &unified.message),
        (legacy.code, &legacy.message),
        "{source}"
    );
    if source != marked {
        assert_places(marked, slice::from_ref(&unified));
    }
    unified
}

fn text(source: &str, span: Span) -> &str {
    &source[span.start..span.end]
}

fn rejects(marked: &str, code: &str, site: &str, message: &str) -> Diagnostic {
    let error = only_error(marked);
    let source = unmarked(marked);
    assert_eq!(error.code, code, "{source}: {error:?}");
    assert_eq!(text(&source, error.span), site, "{source}: {error:?}");
    assert!(error.message.contains(message), "{source}: {error:?}");
    error
}

fn notes<'s>(source: &'s str, error: &Diagnostic) -> Vec<(String, &'s str)> {
    (error.notes.iter())
        .map(|(note, at)| (note.clone(), text(source, at.expect("a place"))))
        .collect()
}

const SUM: &str = "
fn sum<const N: usize>(xs: [u64; N]) -> u64 {
    let mut total = 0u64;
    for i in 0..N { total = total + xs[i]; }
    return total;
}
";

const POLY: &str = "
struct Poly<const N: usize> where N >= 1 { coeffs: [u64; N] }
fn poly<const N: usize>(coeffs: [u64; N]) -> Poly<N> { return Poly { coeffs: coeffs }; }
";

#[test]
fn one_definition_serves_every_length() {
    let source = format!(
        "{SUM}
test \"lengths\" {{
    assert(sum([]) == 0);
    assert(sum([7]) == 7);
    assert(sum([1, 2, 3, 4]) == 10);
    assert(sum::<4>([1, 2, 3, 5]) == 11);
}}"
    );
    let checked = passes(&source);
    let names: Vec<_> = (checked.program.funcs.iter()).map(|f| &f.name).collect();
    assert_eq!(names, ["sum<0>", "sum<1>", "sum<4>"]);
    let declared = &checked.functions;
    assert!(declared.len() == 1 && declared[0].generic);
    assert_eq!(
        checked.declaration(&checked.program.funcs[2]),
        Some(&declared[0])
    );
}

#[test]
fn an_instance_is_the_function_written_with_its_numbers() {
    let body = |header: &str, n: &str| {
        format!(
            "{header}(xs: [u64; {n}]) -> [u64; {n} + 1] {{
    let mut out = [0u64; {n} + 1];
    for i in 0..{n} {{ out[i] = xs[i]; }}
    return out;
}}
test \"t\" {{ assert(pad([1, 2, 3]) == [1, 2, 3, 0]); }}"
        )
    };
    let generic = compile(&body("fn pad<const N: usize>", "N")).unwrap();
    let written = compile(&body(&format!("{:22}", "fn pad"), "3")).unwrap();
    assert_eq!(
        pretty_program(&generic).replace("pad<3>(", "pad("),
        pretty_program(&written)
    );
}

#[test]
fn constants_are_inferred_from_operands_then_from_the_result() {
    passes(&format!(
        "{SUM}{POLY}
struct Pair {{ left: [u64; 2], right: Poly<3> }}
struct Grid<const R: usize, const C: usize> {{ cells: [[u64; C]; R] }}
const TABLE: Poly<2> = Poly {{ coeffs: [8, 9] }};
fn zeros<const N: usize>() -> [u64; N] {{ return [0; N]; }}
fn columns<const R: usize, const C: usize>(g: Grid<R, C>) -> u64 {{ return C; }}
fn twice<const N: usize>(a: [u64; N], b: [u64; N]) -> u64 {{ return sum(a) + sum(b); }}
fn size<const N: usize>(p: Checked<Poly<N>>) -> u64 {{ return N; }}
test \"inference\" {{
    let none: [u64; 5] = zeros();
    assert(sum(none) == 0 && sum(zeros::<3>()) == 0);
    let pair = Pair {{ left: [1, 2], right: poly([3, 4, 5]) }};
    assert(sum(pair.left) == 3 && sum(pair.right.coeffs) == 12);
    assert(columns(Grid {{ cells: [[1, 2, 3], [4, 5, 6]] }}) == 3);
    assert(twice([1, 2], zeros()) == 3);
    let rows = [[1u64, 2], [3, 4], [5, 6]];
    assert(sum(rows[2]) == 11 && sum([0; 2 + 1]) == 0);
    let shaped: Grid<1, 2> = Grid {{ cells: [zeros()] }};
    assert(columns(shaped) == 2 && sum(TABLE.coeffs) == 17);
}}"
    ));
    let zeros = "fn zeros<const N: usize>() -> [u64; N] { return [0; N]; }\n";
    let source = format!("{zeros}test \"t\" {{ let x = zeros(); assert(true); }}");
    let found = rejects(&source, codes::CANNOT_INFER, "zeros()", "constant `N` of");
    assert!(found.help.unwrap().contains("zeros::<N>(..)"));
}

#[test]
fn a_generic_call_nests_without_repeating_its_operands() {
    let id = "fn id<const N: usize>(xs: [u64; N]) -> [u64; N] { return xs; }";
    let nested = format!("{}[1, 2]{}", "id(".repeat(80), ")".repeat(80));
    passes(&format!(
        "{id}\ntest \"t\" {{ assert({nested} == [1, 2]); }}"
    ));
}

#[test]
fn arguments_must_agree() {
    let two = "fn both<const N: usize>(a: [u64; N], b: [u64; N]) -> u64 { return N; }\n";
    let source = format!("{two}test \"t\" {{ assert(both([1, 2], [3u64]) == 2); }}");
    rejects(&source, codes::TYPE_MISMATCH, "[3u64]", "expected 2");
    let source = format!("{SUM}test \"t\" {{ let xs = [1u64]; assert(sum::<2>(«xs») == 1); }}");
    let message = "expected `[u64; 2]`, found `[u64; 1]`";
    rejects(&source, codes::TYPE_MISMATCH, "xs", message);
    let source = format!("{SUM}test \"t\" {{ assert(sum::<1, 2>([1]) == 1); }}");
    let message = "expects 1 constant argument(s), found 2";
    rejects(&source, codes::ARITY, "sum::<1, 2>([1])", message);
    let source = "fn f(x: u64) -> u64 { return x; }\ntest \"t\" { assert(f::<1>(1) == 1); }";
    rejects(source, codes::ARITY, "f::<1>(1)", "no constant arguments");
    let source = format!("{POLY}fn f(p: Poly) -> u64 {{ return 0; }}");
    rejects(&source, codes::ARITY, "p", "expects 1 constant argument(s)");
}

#[test]
fn c64_sizes_are_compared_at_the_definition() {
    let product = |result: &str| {
        format!(
            "{POLY}
fn mul<const N: usize, const M: usize>(a: Poly<N>, b: Poly<M>) -> Poly<N + M - 1> {{
    let mut coeffs = [0u64; N + M - 1];
    for i in 0..N {{ for j in 0..M {{
        coeffs[i + j] = coeffs[i + j] + a.coeffs[i] * b.coeffs[j];
    }} }}
    return poly(coeffs);
}}
fn again<const N: usize, const M: usize>(a: Poly<N>, b: Poly<M>) -> Poly<{result}> {{
    return mul(a, b);
}}"
        )
    };
    let accepted = product("M - 1 + N");
    passes(&format!(
        "{accepted}
test \"t\" {{ assert(again(poly([1, 2, 3]), poly([1, 0, 0, 1])).coeffs == [1, 2, 3, 1, 2, 3]); }}"
    ));
    let source = product("2 * (N + M - 1) / 2");
    let message = "expected `Poly<(2 * N + 2 * M - 2) / 2>`, found `Poly<N + M - 1>`";
    let error = only_error(&source);
    assert_eq!(error.code, codes::TYPE_MISMATCH);
    assert!(error.message.contains(message), "{error:?}");
    assert_eq!(text(&source, error.span), "mul(a, b)");
}

#[test]
fn m12_equal_sizes_are_those_with_one_normal_form() {
    for (left, right, equal) in [
        ("N + M - 1", "M - 1 + N", true),
        ("2 * N", "N + N", true),
        ("N - M + M", "N", true),
        ("2 * N / 2", "N", false),
        ("(7 + N) / 8", "(N + 7) / 8", true),
        ("bit_len(N + M)", "bit_len(M + N)", true),
        ("word_bits(N)", "256 * ((bit_len(N - 1) + 255) / 256)", true),
        ("N * M", "M * N", true),
        ("N", "M", false),
        ("K * N", "3 * N", true),
    ] {
        let source = format!(
            "const K: usize = 3;
fn f<const N: usize, const M: usize>(xs: [u8; {left}]) -> [u8; {right}] {{ return xs; }}"
        );
        if equal {
            assert!(compile(&source).is_ok(), "{source}");
        } else {
            rejects(&source, codes::TYPE_MISMATCH, "xs", "type mismatch");
        }
    }
}

#[test]
fn a_definition_is_checked_without_a_use() {
    for (source, code, site) in [
        (
            "fn f<const N: usize>(xs: [u64; N]) -> u64 { return missing; }",
            codes::UNKNOWN_NAME,
            "missing",
        ),
        (
            "fn f<const N: usize>() -> [u64; N] { return [0; N + 1]; }",
            codes::TYPE_MISMATCH,
            "[0; N + 1]",
        ),
        (
            "fn f<const N: usize>() -> [u64; N] { return [1, 2]; }",
            codes::TYPE_MISMATCH,
            "[1, 2]",
        ),
        (
            "fn f<const N: usize>() -> [u64; N - N - 1] { return [0; N - N - 1]; }",
            codes::OUT_OF_RANGE,
            "N - N - 1",
        ),
        (
            "fn f<const N: usize>() -> [u64; N % 0] { return [0; 1]; }",
            codes::NOT_CONSTANT,
            "N % 0",
        ),
        (
            "struct S<const N: usize> { a: [u64; M] }",
            codes::UNKNOWN_NAME,
            "M",
        ),
        (
            "struct S<const N: usize> where 1 > 2 { a: [u64; N] }",
            codes::UNSATISFIED,
            "1 > 2",
        ),
        (
            "fn f<const N: usize, const N: nat>() -> u64 { return 0; }",
            codes::DUPLICATE,
            "N",
        ),
        (
            "fn f<const N: usize>(N: u64) -> u64 { return N; }",
            codes::DUPLICATE,
            "N",
        ),
        (
            "fn f<const N: usize>(x: u8) -> u8 { return x + N; }",
            codes::TYPE_MISMATCH,
            "x + N",
        ),
        (
            "fn f<const N: usize>() -> [u8; N as u64] { return [0; N as u64]; }",
            codes::NOT_CONSTANT,
            "N",
        ),
    ] {
        let errors = compile(source).expect_err(source);
        assert_eq!(errors[0].code, code, "{source}: {errors:?}");
        assert_eq!(text(source, errors[0].span), site, "{source}");
    }
}

#[test]
fn a_false_predicate_is_reported_at_the_use() {
    let source = format!("{POLY}test \"t\" {{ let p = poly([]); assert(true); }}");
    let message = "a `where` predicate is false: 0 >= 1";
    let error = rejects(&source, codes::UNSATISFIED, "poly([])", message);
    assert_eq!(
        notes(&source, &error),
        [
            ("in `poly<0>`".to_string(), "poly"),
            ("in `Poly<0>`".to_string(), "N >= 1"),
        ]
    );
    let source = format!("{POLY}fn f(p: Poly<0>) -> u64 {{ return 0; }}");
    rejects(&source, codes::UNSATISFIED, "p", message);
    for (predicates, holds) in [
        ("1 <= T, T <= N, N <= 16", true),
        ("T == 2, N != 3", true),
        ("bit_len(N) == T + 1", true),
        ("N - 5 < 0", true),
        ("T > 2", false),
        ("1 <= T, N < T", false),
    ] {
        let source = format!(
            "fn f<const N: usize, const T: usize>() -> u64 where {predicates} {{ return N; }}
test \"t\" {{ assert(f::<4, 2>() == 4); }}"
        );
        if holds {
            passes(&source);
        } else {
            rejects(&source, codes::UNSATISFIED, "f::<4, 2>()", "is false");
        }
    }
}

#[test]
fn a_range_fails_at_the_use_through_every_generic_caller() {
    let source = "
fn inner<const N: usize>() -> u64 { let xs = [0u64; N - 2]; return N; }
fn outer<const N: usize>() -> u64 { return inner::<N - 1>(); }
test \"t\" { assert(outer::<3>() == 2); assert(outer::<2>() == 1); }";
    let message = "array length -1 does not fit `u64`";
    let error = rejects(source, codes::OUT_OF_RANGE, "outer::<2>()", message);
    assert_eq!(
        notes(source, &error),
        [
            ("in `outer<2>`".to_string(), "inner::<N - 1>()"),
            ("in `inner<1>`".to_string(), "N - 2"),
        ]
    );
    passes(&source.replace("assert(outer::<2>() == 1);", ""));
    let source = "
fn tail<const N: usize>(xs: [u64; N]) -> [u64; N - 1] { return [0; N - 1]; }
test \"t\" { assert(tail([]) == [0]); }";
    let error = rejects(source, codes::OUT_OF_RANGE, "tail([])", "length -1");
    assert_eq!(
        notes(source, &error),
        [("in `tail<0>`".to_string(), "N - 1")]
    );
    let source = "
fn f<const N: usize>() -> u64 { return N; }
test \"t\" { assert(f::<18446744073709551616>() == 0); }";
    let site = "18446744073709551616";
    rejects(source, codes::OUT_OF_RANGE, site, "constant argument");
    passes(&source.replace("51616>() == 0", "51615>() == 18446744073709551615"));
}

#[test]
fn simplification_hides_no_failure() {
    let source = "
fn f<const N: usize>(xs: [u64; N]) -> [u64; N] {
    let ys: [u64; N + 0 * (10 / N)] = xs;
    return ys;
}
test \"t\" { assert(f([4, 5]) == [4, 5]); }";
    passes(source);
    let source = source.replace("f([4, 5]) == [4, 5]", "f([]) == []");
    let error = only_error(&source);
    assert_eq!(error.code, codes::NOT_CONSTANT);
    assert!(error.message.contains("division by zero"), "{error:?}");
    assert_eq!(text(&source, error.span), "f([])");
}

#[test]
fn c63_a_nat_is_exact_and_takes_the_type_of_its_context() {
    let reduce = "fn reduce<const M: nat>(x: u256) -> u256 where M >= 2 { return x % M; }\n";
    passes(&format!(
        "{reduce}
const WIDE: u256 = 18446744073709551616u256;
fn below<const M: nat>(x: u256) -> bool {{ return x < M && M > x && x != M - 1; }}
test \"t\" {{
    assert(reduce::<18446744073709551616>(18446744073709551621) == 5);
    assert(reduce::<WIDE>(18446744073709551621) == 5);
    assert(below::<WIDE * 2>(7));
}}"
    ));
    let source = format!("{reduce}test \"t\" {{ assert(reduce::<1>(3) == 0); }}");
    rejects(&source, codes::UNSATISFIED, "reduce::<1>(3)", "1 >= 2");
    let source = "fn f<const M: nat>() -> u64 { let m = M; return m; }";
    rejects(source, codes::CANNOT_INFER, "M", "expected integer type");
    let source = "
fn f<const M: nat>() -> u8 { return M; }
test \"t\" { assert(f::<255>() == 255); assert(f::<256>() == 0); }";
    let error = rejects(
        source,
        codes::OUT_OF_RANGE,
        "f::<256>()",
        "does not fit `u8`",
    );
    assert_eq!(notes(source, &error), [("in `f<256>`".to_string(), "M")]);
    let source = "
fn f<const M: nat>() -> u64 { return 0; }
test \"t\" { assert(f::<0 - 1>() == 0); }";
    rejects(source, codes::OUT_OF_RANGE, "0 - 1", "-1 is negative");
    let square = |n: usize| {
        let mut source = String::from(
            "const A: u256 = 0x8000000000000000000000000000000000000000000000000000000000000000u256;\n",
        );
        let product = vec!["A"; n].join(" * ");
        source += "fn f<const M: nat>() -> u64 { return 1; }\n";
        source + &format!("test \"t\" {{ assert(f::<{product}>() == 1); }}")
    };
    passes(&square(16));
    let source = square(17).replace("f::<", "f::<«");
    let error = only_error(&source.replace(">() == 1", "»>() == 1"));
    assert_eq!(error.code, codes::LIMIT);
    assert!(error.message.contains("4336 bits"), "{error:?}");
    let source = "fn f(x: [bool; 18446744073709551616]) -> u64 { return 0; }";
    let site = "18446744073709551616";
    rejects(source, codes::OUT_OF_RANGE, site, "does not fit `u64`");
}

#[test]
fn a_size_in_an_expression_is_a_checked_u64() {
    let source = "
fn last<const N: usize>(xs: [u64; N]) -> u64 { return xs[N - 1]; }
fn first<const N: usize>(xs: [u64; N], or: u64) -> u64 {
    if N == 0 { return or; }
    return xs[0];
}
fn shifted<const N: usize>(x: u64) -> u64 { if N < 64 { return x << N; } return 0; }
test \"t\" {
    assert(last([1, 2, 3]) == 3);
    assert(first([], 9) == 9 && first([4], 9) == 4);
    assert(shifted::<3>(1) == 8 && shifted::<64>(1) == 0);
}";
    passes(source);
    let source = source.replace("last([1, 2, 3]) == 3", "last([]) == 3");
    let program = compile(&source).unwrap();
    let outcome = &run_tests(&program, &InterpOptions::default())[0].outcome;
    assert!(matches!(outcome, Outcome::Trap { .. }), "{outcome:?}");
}

#[test]
fn a_parameter_is_the_innermost_name_but_for_a_local() {
    passes(
        "const N: u64 = 9;
fn f<const N: usize>(xs: [u64; N]) -> u64 { return N; }
fn g<const M: usize>(xs: [u64; M]) -> u64 { return f([0; M + N]); }
fn h<const N: usize>() -> u64 { let k = N; { let N = 7u64; return N + k; } }
test \"t\" { assert(f([1, 2]) == 2 && g([1]) == 10 && h::<1>() == 8); }",
    );
    let source = "fn f<const N: usize>() -> u64 { let N = 2u64; let xs = [0u64; N]; return N; }";
    rejects(source, codes::NOT_CONSTANT, "N", "a local variable");
}

#[test]
fn closing_brackets_split() {
    let source = format!(
        "{POLY}
fn f<const N: usize>(p: Checked<Poly<N>>) -> u64 {{ return N; }}
test \"t\" {{ let p: Poly<2>= poly([1, 2]); let q: Poly<1 + 1> = p; assert(p == q); }}"
    );
    passes(&source);
    for (source, message) in [
        (
            "fn f<«>»() -> u64 { return 0; }",
            "a type parameter or `const`",
        ),
        (
            "fn f<const N: «u64»>() -> u64 { return 0; }",
            "`usize` or `nat`",
        ),
        (
            "fn f<const N: usize>() -> u64 where «N» { return 0; }",
            "compares",
        ),
        (
            "fn f<const N: usize>() -> u64 where «N > 0 && N < 3» { return 0; }",
            "compares",
        ),
        (
            "fn f<const N: usize>() -> u64 where N < «1 << 3» { return 0; }",
            "not allowed in a constant expression",
        ),
        (
            "fn f<const N: usize>() -> u64 { return f::<«N +% 1»>(); }",
            "not allowed in a constant expression",
        ),
    ] {
        let errors = compile(&unmarked(source)).expect_err(source);
        assert_places(source, &errors);
        assert!(errors[0].message.contains(message), "{source}: {errors:?}");
    }
}

#[test]
fn an_expansion_ends() {
    let source = "fn f<const N: usize>() -> u64 { return f::<N + 1>(); }";
    rejects(source, codes::RECURSION, "f", "recursion");
    let source = "
fn f<const N: usize>() -> u64 { return g::<N>(); }
fn g<const N: usize>() -> u64 { return f::<N - 1>(); }";
    let errors = unified(&[("main.mb", source)]).unwrap_err();
    assert_eq!((errors.len(), errors[0].code), (1, codes::RECURSION));
    let source = "struct «A»<const N: usize> { next: [B<N + 1>; 1] }
struct B<const N: usize> { next: [A<N>; 1] }";
    let error = only_error(source);
    assert_eq!(error.code, codes::RECURSION);
    assert_eq!(error.notes[0].0, "A -> B -> A");
}

#[test]
fn the_number_of_instances_is_limited() {
    let tree = |levels: usize| {
        let mut source = String::new();
        for level in 0..levels {
            let next = level + 1;
            source += &format!(
                "fn f{level}<const N: usize>() -> u64 {{ return f{next}::<2 * N>() + f{next}::<2 * N + 1>(); }}\n"
            );
        }
        source
            + &format!(
                "fn f{levels}<const N: usize>() -> u64 {{ return 1; }}\ntest \"t\" {{ assert(f0::<0>() == {}); }}",
                1u64 << levels
            )
    };
    let checked = unified(&[("main.mb", &tree(11))]).unwrap();
    assert_eq!(checked.program.funcs.len(), 4095);
    let source = tree(12);
    let error = rejects(&source, codes::LIMIT, "f0::<0>()", "limit of 4096");
    assert!(error.message.starts_with("`f12<"), "{error:?}");
}

#[test]
fn a_secret_that_steers_a_definition_is_an_error_without_a_use() {
    let source = "
fn leak<const N: usize>(xs: secret [u64; N]) -> u64 {
    if xs[0] == 1 { return 1; }
    return 0;
}";
    rejects(
        source,
        codes::SECRET_BRANCH,
        "xs[0] == 1",
        "depends on a secret",
    );
    let source = "
fn steer(x: u64) -> u64 { if x == 1 { return 1; } return 0; }
fn leak<const N: usize>(xs: secret [u64; N]) -> u64 { return steer(xs[0]); }";
    rejects(source, codes::SECRET_IN_CALLEE, "steer(xs[0])", "`steer`");
}

#[test]
fn an_instance_keeps_labels_and_lists_a_release_once() {
    let source = "
fn open<const N: usize>(xs: secret [u64; N]) -> public [u64; N] {
    return declassify(xs, \"opened\");
}
fn first<const N: usize>(xs: [u64; N]) -> u64 { if xs[0] == 0 { return 1; } return 0; }
test \"t\" { assert(open([1, 2]) == [1, 2] && open([3]) == [3]); }";
    let checked = passes(source);
    let audit = secrecy::audit(&checked.program);
    assert!(audit.diagnostics.is_empty(), "{:?}", audit.diagnostics);
    assert_eq!(audit.declassified.len(), 1);
    let source = format!("{source}\nfn use_it(k: secret [u64; 2]) -> u64 {{ return first(k); }}");
    let checked = unified(&[("main.mb", &source)]).unwrap();
    let leaks = secrecy::check(&checked.program);
    assert_eq!(leaks.len(), 1, "{leaks:?}");
    assert_eq!(leaks[0].code, codes::SECRET_IN_CALLEE);
    assert!(leaks[0].message.contains("`first<2>`"), "{leaks:?}");
}

#[test]
fn a_generic_item_crosses_modules() {
    let poly = "
const EXTRA: usize = 1;
const LONG: usize = word_bits(300) / 8;
pub struct Poly<const N: usize> where N >= EXTRA { coeffs: [u64; N] }
pub fn grow<const N: usize>(p: Poly<N>) -> Poly<N + EXTRA> {
    let mut out = [0u64; N + EXTRA];
    for i in 0..N { out[i] = p.coeffs[i]; }
    return Poly { coeffs: out };
}
pub fn long() -> [u8; LONG] { return [0; LONG]; }
struct Hidden<const N: usize> { a: [u64; N] }
fn hidden<const N: usize>(h: Hidden<N>) -> u64 { return N; }
pub fn shown() -> u64 { return hidden(Hidden { a: [1, 2] }); }
";
    let main = "import \"poly.mb\" as poly;
const N: usize = 2;
fn start() -> poly::Poly<N> { return poly::Poly { coeffs: [5, 6] }; }
test \"t\" {
    let p: poly::Poly<N + 1> = poly::grow(start());
    assert(p.coeffs == [5, 6, 0] && poly::grow::<2>(start()) == p);
    assert(len(poly::long()) == 32 && poly::shown() == 2);
}";
    let checked = passes_files(&[("main.mb", main), ("poly.mb", poly)]);
    let grown = (checked.program.funcs.iter()).find(|f| f.name == "poly.mb::grow<2>");
    let declared = checked.declaration(grown.unwrap()).unwrap();
    assert_eq!((declared.name.as_str(), declared.public), ("grow", true));

    let main = "import \"poly.mb\" as poly;
test \"t\" { assert(poly::hidden::<1>() == 1); }";
    let errors = unified(&[("main.mb", main), ("poly.mb", poly)]).unwrap_err();
    assert_eq!(errors[0].code, codes::PRIVATE_ITEM, "{errors:?}");
    let exposed = "struct Hidden<const N: usize> { a: [u64; N] }
pub fn f<const N: usize>(h: Hidden<N>) -> u64 { return N; }";
    let main = "import \"p.mb\" as p;\ntest \"t\" { assert(true); }";
    let errors = unified(&[("main.mb", main), ("p.mb", exposed)]).unwrap_err();
    assert_eq!(errors[0].code, codes::PRIVATE_IN_PUBLIC, "{errors:?}");
}

#[test]
fn a_failed_use_of_an_imported_item_is_reported_in_the_importer() {
    let files = [
        (
            "main.mb",
            "import \"p.mb\" as p;\ntest \"t\" { assert(p::f::<0>() == 0); }",
        ),
        (
            "p.mb",
            "pub fn f<const N: usize>() -> u64 where N >= 1 { return N; }",
        ),
    ];
    let loaded = check("main.mb", |path| find(&files, path));
    let errors = loaded.checked.unwrap_err();
    assert_eq!(errors[0].code, codes::UNSATISFIED);
    let place = |span: Span| {
        let (start, path, text) = loaded.sources.file(span.start);
        (
            path.to_string(),
            text[span.start - start..span.end - start].to_string(),
        )
    };
    assert_eq!(
        place(errors[0].span),
        ("main.mb".into(), "p::f::<0>()".into())
    );
    let note = errors[0].notes[0].1.unwrap();
    assert_eq!(place(note), ("p.mb".into(), "N >= 1".into()));
}

#[test]
fn a_property_and_a_role_use_instances() {
    let source = format!(
        "{SUM}{POLY}
protocol P {{
    role A {{ let base: Poly<2> = Poly {{ coeffs: [1, 2] }}; }}
    role B {{}}
    step s {{
        A {{ let p = base; let total = sum(p.coeffs); }}
        A -> B: p;
        A -> B: total;
    }}
    verify B {{ assert sum(p.coeffs) == total; }}
}}
property doubles(x: u8) {{ let v = x as u64; assert sum([v, v]) == 2 * v; }}
test \"t\" {{ assert(sum([1]) == 1); }}"
    );
    let checked = unified(&[("main.mb", &source)]).unwrap();
    runs(&checked.program, &source);
    assert_eq!(checked.properties.len(), 1);
    assert_eq!(checked.properties[0].name, "doubles");
    let names: Vec<_> = (checked.program.funcs.iter()).map(|f| &f.name).collect();
    assert_eq!(names, ["sum<2>", "sum<1>"]);
    let protocol: Option<&preview::Protocol> = checked.protocol.as_ref();
    assert!(protocol.is_some());
}

#[test]
fn a_failed_operand_is_reported_instead_of_the_call_around_it() {
    for (call, code, site) in [
        ("size(poly([]))", codes::UNSATISFIED, "poly([])"),
        (
            "size(Poly { coeffs: zeros() })",
            codes::CANNOT_INFER,
            "zeros()",
        ),
        ("size(poly(zeros()))", codes::CANNOT_INFER, "zeros()"),
        ("size(poly(missing))", codes::UNKNOWN_NAME, "missing"),
        ("size(failed)", codes::UNKNOWN_NAME, "missing"),
    ] {
        let source = format!(
            "{POLY}
fn zeros<const N: usize>() -> [u64; N] {{ return [0; N]; }}
fn size<const N: usize>(p: Poly<N>) -> u64 {{ return N; }}
test \"t\" {{ let failed = {}; assert({call} == 0); }}",
            if call.contains("failed") {
                "missing"
            } else {
                "0u64"
            }
        );
        let errors = unified(&[("main.mb", &source)]).unwrap_err();
        assert_eq!(errors.len(), 1, "{source}: {errors:?}");
        assert_eq!(
            (errors[0].code, text(&source, errors[0].span)),
            (code, site)
        );
    }
}

#[test]
fn a_labelled_result_fixes_a_size() {
    passes(&format!(
        "{SUM}
fn open<const N: usize>(xs: secret [u64; N]) -> public [u64; N] {{
    return declassify(xs, \"opened\");
}}
test \"t\" {{ assert(sum(open([1, 2])) == 3); }}"
    ));
}

#[test]
fn structures_nest_64_levels() {
    let chain = |levels: usize| {
        let mut source = String::from("struct S1<const N: usize> { a: [u8; N] }\n");
        for level in 2..=levels {
            let inner = level - 1;
            source += &format!("struct S{level}<const N: usize> {{ a: S{inner}<N> }}\n");
        }
        source
            + &format!(
                "fn f(x: S{levels}<3>) -> u64 {{ return 0; }}\ntest \"t\" {{ assert(true); }}"
            )
    };
    passes(&chain(64));
    let source = chain(65);
    let errors = unified(&[("main.mb", &source)]).unwrap_err();
    assert_eq!(errors[0].code, codes::LIMIT, "{errors:?}");
    assert!(errors[0].message.contains("64 levels"), "{errors:?}");
}

#[test]
fn a_byte_literal_takes_the_length_of_an_instance_but_fixes_none() {
    let first = "fn first<const N: usize>(xs: [u8; N], all: bytes) -> u64 { return len(all) + N; }
struct Tag<const N: usize> { name: bytes, code: [u8; N] }
fn size<const N: usize>(t: Tag<N>) -> u64 { return len(t.name) + N; }\n";
    let source = format!(
        "{first}test \"t\" {{
    assert(first::<2>(b\"ab\", b\"abc\") == 5);
    let t: Tag<1> = Tag {{ name: b\"xyz\", code: b\"q\" }};
    assert(size(t) == 4);
}}"
    );
    let checked = unified(&[("main.mb", &source)]).unwrap();
    runs(&checked.program, &source);
    for (call, code) in [
        ("first::<3>(b\"ab\", b\"abc\")", codes::TYPE_MISMATCH),
        ("first(b\"ab\", b\"abc\")", codes::CANNOT_INFER),
    ] {
        let source = format!("{first}test \"t\" {{ assert({call} == 5); }}");
        let errors = unified(&[("main.mb", &source)]).unwrap_err();
        assert_eq!(errors[0].code, code, "{errors:?}");
    }
}

const FIELDS: &str = "
field F = 97;
field G = 97;
";

const NEST: &str = "
struct Leaf {}
struct Nest<T> { inner: T }
";

const ID: &str = "fn id<T>(x: T) -> T { return x; }\n";

const REVERSE: &str = "
fn reverse<T, const N: usize>(xs: [T; N]) -> [T; N] {
    let mut out = xs;
    for i in 0..N { out[i] = xs[N - 1 - i]; }
    return out;
}
";

fn function_names(checked: &Checked) -> Vec<&str> {
    let functions = checked.program.funcs.iter();
    functions.map(|f| f.name.as_str()).collect()
}

#[test]
fn one_definition_serves_every_type() {
    let source = format!(
        "{FIELDS}{ID}{REVERSE}
test \"types\" {{
    let f: [F; 3] = [1, 2, 96];
    let g: G = 96;
    assert(reverse(f) == [96, 2, 1] && reverse([g, 0]) == [0, 96]);
    assert(reverse([true, false]) == [false, true] && reverse(f)[0] + 1 == 0);
    assert(id(g) + 1 == 0 && id(id(g)) == 96 && id::<u8>(7) == 7);
}}"
    );
    let checked = passes(&source);
    assert_eq!(
        function_names(&checked),
        [
            "reverse<F, 3>",
            "reverse<G, 2>",
            "reverse<bool, 2>",
            "id<G>",
            "id<u8>"
        ]
    );
    let instance = &checked.program.funcs[4];
    let declared = checked.declaration(instance).unwrap();
    assert!(declared.generic && declared.name == "id" && instance.is_instance());
}

#[test]
fn a_type_instance_is_the_function_written_with_its_types() {
    let body = |header: &str, t: &str, n: &str| {
        format!(
            "{header}(xs: [{t}; {n}], last: {t}) -> [{t}; {n} + 1] {{
    let mut out: [{t}; {n} + 1] = [last; {n} + 1];
    for i in 0..{n} {{ out[i] = xs[i]; }}
    return out;
}}
test \"t\" {{ assert(push([1u8, 2], 3) == [1, 2, 3]); }}"
        )
    };
    let generic = compile(&body("fn push<Te, const N: usize>", "Te", "N")).unwrap();
    let written = compile(&body(&format!("{:27}", "fn push"), "u8", "2")).unwrap();
    assert_eq!(
        pretty_program(&generic).replace("push<u8, 2>(", "push("),
        pretty_program(&written)
    );
}

#[test]
fn fields_with_one_modulus_do_not_mix() {
    let both = "fn both<T>(a: T, b: T) -> [T; 2] { return [a, b]; }";
    let source = format!(
        "{FIELDS}{both}
test \"t\" {{ let f: F = 1; let g: G = 1; let x = both(f, g); assert(true); }}"
    );
    rejects(&source, codes::FIELD_MISMATCH, "g", "`F` and `G`");
    let source = format!(
        "{FIELDS}{NEST}
fn wrap(f: F) -> Nest<F> {{ return Nest {{ inner: f }}; }}
fn other(f: F) -> Nest<G> {{ return wrap(f); }}"
    );
    let message = "expected `Nest<G>`, found `Nest<F>`";
    rejects(&source, codes::TYPE_MISMATCH, "wrap(f)", message);
}

#[test]
fn a_type_is_inferred_from_every_operand_that_has_one() {
    let source = |checks: &str| {
        format!(
            "{FIELDS}{NEST}{ID}
struct Pair<A, B> {{ a: A, b: B }}
struct Row<T, const N: usize> where N >= 1 {{ cells: [T; N] }}
const TABLE: Row<u16, 2> = Row {{ cells: [8, 9] }};
fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> {{ return Pair {{ a: p.b, b: p.a }}; }}
fn row<T, const N: usize>(cells: [T; N]) -> Row<T, N> {{ return Row {{ cells: cells }}; }}
fn fill<T, const N: usize>(x: T) -> [T; N] {{ return [x; N]; }}
fn or_else<T>(c: Checked<T>, d: T) -> T {{ if c.ok {{ return c.v; }} return d; }}
fn pick<T>(a: T, b: T, c: bool) -> T {{ if c {{ return a; }} return b; }}
fn open<T>(x: secret T) -> public T {{ return declassify(x, \"opened\"); }}
fn bump(x: u8) -> u8 {{ return x + 1; }}
test \"t\" {{
    let x = 200u8;
    let f: F = 96;
    let xs = [x, 1];
{checks}
}}"
        )
    };
    passes(&source(
        "    assert(swap(Pair { a: f, b: x }).a == x && swap(Pair { a: f, b: x }).b == f);
    assert(id(x + 1) == 201 && id(1 + x) == 201 && id(x << 1u8) == 144);
    assert(id(!true) == false && id(x < 3) == false && id(true && false) == false);
    assert(id(x as u16) + 100 == 300 && id(~x) == 55 && id(-3i8) == -3 && id(-f) == 1);
    assert(id(bump(x)) == 201 && id(xs[0]) == 200 && id(len(xs)) == 2);
    assert(id(select(true, 1, x)) == 1 && id(saturating_add(x, 100)) == 255);
    assert(id(inv(f)) == f && id(F::reduce(98)) == 1 && id(to_u256(f)) == 96);
    assert(or_else(checked_add(1, 2), 7) + 0u64 == 3 && id(target_isa()) < 100);
    assert(or_else(checked_add(x, 100), 7) == 7 && or_else(try_inv(f), 0) == f);
    assert(id(TABLE.cells) == [8, 9] && row(id([x])).cells == [200]);
    assert(pick(1, x, false) == 200 && id(open(x)) == 200 && id([xs, [3, 4]])[1] == [3, 4]);
    let filled: [u16; 3] = fill(4);
    let nested: Nest<Nest<u8>> = Nest { inner: Nest { inner: 5 } };
    let five: u8 = id(5);
    assert(filled == [4, 4, 4] && nested.inner.inner == five);",
    ));
    for (call, noun) in [
        ("id(5)", "type `T`"),
        ("id([1, 2])", "type `T`"),
        ("id(1 + 2)", "type `T`"),
        ("fill(x)", "constant `N`"),
        ("row([])", "type `T`"),
        ("pick(1, 2, true)", "type `T`"),
    ] {
        let source = source(&format!("    let y = {call};\n    assert(true);"));
        rejects(&source, codes::CANNOT_INFER, call, noun);
    }
    let source = source("    let y = Nest { inner: 1 };\n    assert(true);");
    let site = "Nest { inner: 1 }";
    rejects(&source, codes::CANNOT_INFER, site, "type `T` of `Nest`");
}

#[test]
fn every_match_of_a_type_must_agree() {
    let both = "fn both<T, const N: usize>(a: [T; N], b: T) -> T { return b; }\n";
    let test = |body: &str| format!("{both}test \"t\" {{ {body} assert(true); }}");
    rejects(
        &test("let y = both([1u8, 2], 3u16);"),
        codes::TYPE_MISMATCH,
        "3u16",
        "expected `u8`, found `u16`",
    );
    rejects(
        &test("let y: u16 = both([1u8, 2], 3);"),
        codes::TYPE_MISMATCH,
        "both([1u8, 2], 3)",
        "expected `u16`, found `u8`",
    );
}

#[test]
fn an_operand_of_equality_without_a_type_takes_the_type_of_the_other() {
    passes(&format!(
        "{ID}{NEST}
fn fill<T, const N: usize>(x: T) -> [T; N] {{ return [x; N]; }}
test \"t\" {{
    let x = 5u8;
    assert(id(5) == x && x == id(5) && 2 + 3 == x);
    assert(fill(5) == [x, x] && [5, 5] == [x, x] && Nest {{ inner: 5 }} == Nest {{ inner: x }});
    assert(id(5) != 6u8);
}}"
    ));
    passes(
        "const K: u8 = 1;
const B: bool = K == ((8 >> K) >> K);
test \"t\" { let b = K == ((8 >> K) >> K); assert(b == B && !b); }",
    );
    passes(
        "const K: u8 = 3;\nconst B: bool = 1 + 2 == K && K != 2 + 2;\ntest \"t\" { assert(B); }",
    );
    let source = format!("{ID}test \"t\" {{ assert(id(5) == id(6)); }}");
    rejects(&source, codes::CANNOT_INFER, "id(5)", "type `T` of `id`");
}

#[test]
fn explicit_arguments_are_all_written_in_order() {
    let make = "fn make<T, const N: usize>(x: T) -> [T; N] { return [x; N]; }\n";
    let source = |call: &str| format!("{NEST}{make}test \"t\" {{ let y = {call}; assert(true); }}");
    for call in [
        "make::<u8, 3>(1)",
        "make::<[u8; 2], 1 + 1>([1, 2])",
        "make::<Nest<Nest<u8>>, 0>(Nest { inner: Nest { inner: 1 } })",
        "make::<Checked<u8>, 1>(checked_add(1u8, 2))",
    ] {
        passes(&source(call));
    }
    for (call, code, site, message) in [
        (
            "make::<u8>(1)",
            codes::ARITY,
            "make::<u8>(1)",
            "expects 2 type or constant argument(s), found 1",
        ),
        (
            "make::<3, u8>(1)",
            codes::TYPE_MISMATCH,
            "3",
            "`T` of `make` is a type, found a constant",
        ),
        (
            "make::<u8, [u8; 2]>(1)",
            codes::TYPE_MISMATCH,
            "[u8; 2]",
            "`N` of `make` is a constant, found a type",
        ),
        (
            "make::<Nest<u8, 2>, 1>(1)",
            codes::ARITY,
            "Nest<u8, 2>",
            "expects 1 type argument(s), found 2",
        ),
        (
            "make::<Leaf<u8>, 1>(1)",
            codes::ARITY,
            "Leaf<u8>",
            "type `Leaf` takes no type arguments",
        ),
        (
            "make::<u8, 3>(1u16)",
            codes::TYPE_MISMATCH,
            "1u16",
            "expected `u8`, found `u16`",
        ),
        (
            "make::<secret u8, 3>(1)",
            codes::QUALIFIER,
            "secret u8",
            "`secret` is not allowed here",
        ),
    ] {
        rejects(&source(call), code, site, message);
    }
    let source = "fn f(x: u64) -> u64 { return x; }\ntest \"t\" { assert(f::<u64>(1) == 1); }";
    rejects(source, codes::ARITY, "f::<u64>(1)", "no type arguments");
}

#[test]
fn malformed_type_arguments_are_one_error() {
    for (call, site) in [
        ("f::<[u8; 2] + 1>(x)", "+"),
        ("f::<[u8; 2]] >(x)", "]"),
        ("f::<Nest<u8>(x)", "("),
        ("f::<Nest<u8> u8>(x)", "u8"),
        ("f::<>(x)", ">"),
    ] {
        let source = format!("fn g(x: u8) -> u8 {{ return {call}; }}");
        let errors = compile(&source).unwrap_err();
        assert_eq!((errors.len(), errors[0].code), (1, codes::SYNTAX), "{call}");
        assert_eq!(text(&source, errors[0].span), site, "{call}");
    }
}

#[test]
fn a_definition_uses_only_what_every_type_has() {
    let source = |body: &str| {
        format!(
            "{NEST}
fn f<T>(x: T, xs: [T; 2], n: Nest<T>, i: u64) -> T {{ {body} return x; }}"
        )
    };
    for body in [
        "let mut ys = xs; ys[i] = x; let y = ys[0];",
        "let m = Nest { inner: n }; let y: T = m.inner.inner;",
        "if i == 0 { return xs[1]; } for k in 0..2 { let y = xs[k]; }",
        "let count = len(xs);",
    ] {
        let source = source(body);
        assert!(compile(&source).is_ok(), "{source}");
    }
    for (body, code, site) in [
        ("let y = x + x;", codes::TYPE_MISMATCH, "x + x"),
        ("let y = -x;", codes::TYPE_MISMATCH, "-x"),
        ("let y = !x;", codes::TYPE_MISMATCH, "!x"),
        ("let y = x < x;", codes::TYPE_MISMATCH, "x < x"),
        ("let y = x == x;", codes::TYPE_MISMATCH, "x == x"),
        ("let y = xs != xs;", codes::TYPE_MISMATCH, "xs != xs"),
        ("let y = n == n;", codes::TYPE_MISMATCH, "n == n"),
        ("let y = x as u64;", codes::TYPE_MISMATCH, "x as u64"),
        ("let y = i as T;", codes::TYPE_MISMATCH, "i as T"),
        ("let y = x.inner;", codes::TYPE_MISMATCH, "x.inner"),
        ("let y = x[0];", codes::TYPE_MISMATCH, "x[0]"),
        ("let y = len(x);", codes::TYPE_MISMATCH, "len(x)"),
        ("let y: T = 0;", codes::TYPE_MISMATCH, "0"),
        ("let y: T = i;", codes::TYPE_MISMATCH, "i"),
        (
            "let y = select(true, x, x);",
            codes::TYPE_MISMATCH,
            "select(true, x, x)",
        ),
        ("let y = «T»;", codes::UNKNOWN_NAME, "T"),
        ("let y = T(x);", codes::UNKNOWN_NAME, "T(x)"),
        (
            "let y = T { inner: x };",
            codes::UNKNOWN_NAME,
            "T { inner: x }",
        ),
        ("let y = T::zero();", codes::UNKNOWN_NAME, "T::zero()"),
        ("let y = [0u8; «T»];", codes::NOT_CONSTANT, "T"),
    ] {
        rejects(&source(body), code, site, "");
    }
    let source = "fn f<T>(x: T<u8>) -> u64 { return 0; }";
    rejects(source, codes::ARITY, "x", "`T` takes no type arguments");
    let source = "fn f<T, T>(x: T) -> u64 { return 0; }";
    rejects(source, codes::DUPLICATE, "T", "duplicate parameter name");
    for name in ["u64", "bytes", "Checked", "select"] {
        let source = format!("fn f<{name}>(x: u8) -> u8 {{ return x; }}");
        rejects(&source, codes::BUILTIN_REDEFINED, name, "is a built-in");
    }
}

#[test]
fn a_type_parameter_hides_the_items_of_its_module() {
    let module = "
field T = 97;
struct N { a: u8 }
pub fn f<T, const N: usize>(x: T, xs: [T; N]) -> [T; N] {
    let mut ys = xs;
    if N > 0 { ys[N - 1] = x; }
    return ys;
}
pub fn g(x: u256) -> u256 { return to_u256(T::reduce(x)) + f(1, [0u256; 1])[0]; }";
    let main = "import \"m.mb\" as m;
test \"t\" { assert(m::f(7u8, [1, 2]) == [1, 7] && m::g(98) == 2); }";
    passes_files(&[("main.mb", main), ("m.mb", module)]);
    for reduce in ["T::reduce(5)", "T::from_u256(5)"] {
        let source = format!("field T = 97;\nfn f<T>(x: T) -> T {{ let y = {reduce}; return x; }}");
        rejects(&source, codes::UNKNOWN_NAME, reduce, "type parameter `T`");
    }
    passes(
        "struct N { a: u8 }
struct Box<T> { value: T }
struct Line<const N: usize> { value: [u8; N] }
fn f<const N: usize>(x: Line<N>) -> u64 { return N; }
test \"t\" {
    let b: Box<N> = Box { value: N { a: 3 } };
    assert(b.value.a == 3 && f(Line { value: [1, 2] }) == 2);
}",
    );
}

#[test]
fn c64_sizes_beside_a_type_parameter_are_compared_at_the_definition() {
    let product = |result: &str| {
        format!(
            "struct Polynomial<T, const N: usize> where N >= 1 {{ coeffs: [T; N] }}
fn space<T, const N: usize, const M: usize>(
    a: Polynomial<T, N>, b: Polynomial<T, M>, zero: T
) -> Polynomial<T, N + M - 1> {{
    return Polynomial {{ coeffs: [zero; N + M - 1] }};
}}
fn again<T, const N: usize, const M: usize>(
    a: Polynomial<T, N>, b: Polynomial<T, M>, zero: T
) -> Polynomial<T, {result}> {{
    return space(a, b, zero);
}}"
        )
    };
    passes(&format!(
        "{}
test \"t\" {{
    let a = Polynomial {{ coeffs: [1u8, 2, 3] }};
    assert(again(a, Polynomial {{ coeffs: [4u8, 5, 6, 7] }}, 0).coeffs == [0; 6]);
}}",
        product("M - 1 + N")
    ));
    let message =
        "expected `Polynomial<T, (2 * N + 2 * M - 2) / 2>`, found `Polynomial<T, N + M - 1>`";
    let source = product("2 * (N + M - 1) / 2");
    rejects(&source, codes::TYPE_MISMATCH, "space(a, b, zero)", message);
}

#[test]
fn types_nest_64_levels() {
    let nested = |levels: usize| {
        let ty = format!("{}Leaf{}", "Nest<".repeat(levels), ">".repeat(levels));
        format!("{NEST}fn f(x: {ty}) -> u64 {{ return 1; }}\ntest \"t\" {{ assert(true); }}")
    };
    passes(&nested(64));
    let error = rejects(&nested(65), codes::LIMIT, "x", "more than 64 levels deep");
    assert!(error.message.starts_with("`Nest<Nest<"), "{error:?}");

    let grown = |levels: usize, ty: &str, value: &str| {
        let mut source = NEST.to_string();
        for level in 0..levels {
            source += &format!(
                "fn f{level}<T>(x: T) -> u64 {{ return f{}::<{ty}>({value}); }}\n",
                level + 1
            );
        }
        source
            + &format!(
                "fn f{levels}<T>(x: T) -> u64 {{ return 1; }}
test \"t\" {{ assert(f0(7u8) == 1); }}"
            )
    };
    for (ty, value, levels) in [("Nest<T>", "Nest { inner: x }", 64), ("[T; 1]", "[x]", 65)] {
        assert!(
            unified(&[("main.mb", &grown(levels, ty, value))]).is_ok(),
            "{ty}"
        );
        let source = grown(levels + 1, ty, value);
        let error = rejects(&source, codes::LIMIT, "f0(7u8)", "more than 64 levels deep");
        let last = notes(&source, &error).pop().unwrap();
        assert!(last.0.starts_with(&format!("in `f{levels}<")), "{last:?}");
        let call = format!("f{}::<", levels + 1);
        assert!(last.1.starts_with(&call) || last.1 == ty, "{last:?}");
    }
}

#[test]
fn an_expansion_through_types_is_bounded() {
    let source = format!("{NEST}fn f<T>(x: T) -> u64 {{ return f(Nest {{ inner: x }}); }}");
    rejects(&source, codes::RECURSION, "f", "recursion");
    let source = "struct «A»<T> { next: [A<Nest<T>>; 0] }\nstruct Nest<T> { inner: T }";
    assert_eq!(only_error(source).code, codes::RECURSION);
    let source = "struct «Nest»<T> { inner: T }\nstruct A { next: Nest<A> }";
    assert_eq!(only_error(source).code, codes::RECURSION);

    let tree = |levels: usize| {
        let mut source = String::from("struct L<T> { a: T }\nstruct R<T> { a: T }\n");
        for level in 0..levels {
            let next = level + 1;
            source += &format!(
                "fn f{level}<T>() -> u64 {{ return f{next}::<L<T>>() + f{next}::<R<T>>(); }}\n"
            );
        }
        source
            + &format!(
                "fn f{levels}<T>() -> u64 {{ return 1; }}\ntest \"t\" {{ assert(f0::<u8>() > 0); }}"
            )
    };
    let checked = unified(&[("main.mb", &tree(10))]).unwrap();
    assert_eq!(checked.program.funcs.len(), 2047);
    let error = rejects(&tree(11), codes::LIMIT, "f0::<u8>()", "limit of 4096");
    assert!(error.message.contains("is one instance more"), "{error:?}");

    let doubled = |levels: usize| {
        let mut source = String::from("struct P<A, B> {}\n");
        for level in 0..levels {
            source += &format!(
                "fn f{level}<T>() -> u64 {{ return f{}::<P<T, T>>(); }}\n",
                level + 1
            );
        }
        source
            + &format!(
                "fn f{levels}<T>() -> u64 {{ return 1; }}\ntest \"t\" {{ assert(f0::<u8>() == 1); }}"
            )
    };
    passes(&doubled(11));
    let message = "the type arguments of an instance of `P` are longer than 16384 characters";
    rejects(&doubled(60), codes::LIMIT, "f0::<u8>()", message);
}

#[test]
fn types_cross_modules() {
    let boxes = "
struct Hidden { a: u8 }
pub struct Box<T> { value: T }
pub fn wrap<T>(x: T) -> Box<T> { return Box { value: x }; }
pub fn open<T>(b: Box<T>) -> T { return b.value; }
fn inner<T>(x: T) -> T { return x; }
pub fn shown(x: u8) -> u8 { return inner(Hidden { a: x }).a; }
";
    let main = "import \"box.mb\" as box;
struct Mine { a: u8 }
fn twice(b: box::Box<Mine>) -> u8 { return box::open(b).a * 2; }
test \"t\" {
    assert(twice(box::wrap(Mine { a: 4 })) == 8 && box::shown(3) == 3);
    let b: box::Box<box::Box<u8>> = box::wrap(box::wrap(1));
    assert(box::open::<box::Box<u8>>(b).value == 1);
}";
    let checked = passes_files(&[("main.mb", main), ("box.mb", boxes)]);
    let names = function_names(&checked);
    assert!(names.contains(&"box.mb::wrap<Mine>"), "{names:?}");
    assert!(
        names.contains(&"box.mb::open<box.mb::Box<u8>>"),
        "{names:?}"
    );
    assert!(
        names.contains(&"box.mb::inner<box.mb::Hidden>"),
        "{names:?}"
    );

    let exposed = "struct Hidden { a: u8 }
pub struct Box<T> { value: T }
pub fn f(b: [Box<«Hidden»>; 1]) -> u64 { return 1; }";
    let main = "import \"p.mb\" as p;\ntest \"t\" { assert(true); }";
    let plain = unmarked(exposed);
    let files = [("main.mb", main), ("p.mb", plain.as_str())];
    let found = compared(&files).unwrap_err();
    assert_places(&format!("{main}\n{exposed}"), &found);
    for errors in [found, legacy(&files).unwrap_err()] {
        assert_eq!(
            (errors.len(), errors[0].code),
            (1, codes::PRIVATE_IN_PUBLIC)
        );
    }
}

#[test]
fn a_type_parameter_carries_the_secrecy_of_its_argument() {
    let source = "fn show<T>(x: secret T) -> public T { return x; }";
    rejects(source, codes::SECRET_TO_PUBLIC, "x", "depends on a secret");

    let keys = format!(
        "{NEST}{ID}
struct Key {{ secret_part: secret u64, public_part: u64 }}
struct prim_box {{ a: u64 }}
fn wrap<T>(x: T) -> Nest<T> {{ return Nest {{ inner: x }}; }}
fn steer<T>(x: T, n: u64) -> u64 {{ if n == 0 {{ return 1; }} return 2; }}"
    );
    let leaks = |body: &str| {
        let source = format!("{keys}\n{body}");
        match unified(&[("main.mb", &source)]) {
            Ok(checked) => secrecy::check(&checked.program),
            Err(errors) => errors,
        }
    };
    for generic in ["", "<const N: usize>"] {
        let body = |field: &str| {
            format!(
                "fn f{generic}(k: Key) -> u64 {{
    let copy = wrap(id(k));
    if copy.inner.{field} == 1 {{ return 1; }}
    return 0;
}}"
            )
        };
        assert!(leaks(&body("public_part")).is_empty(), "{generic}");
        let found = leaks(&body("secret_part"));
        assert_eq!(found.len(), 1, "{generic}: {found:?}");
        assert_eq!(found[0].code, codes::SECRET_BRANCH);
    }
    let found = leaks("fn f(k: Key) -> u64 { return steer(k, k.secret_part); }");
    assert_eq!(found[0].code, codes::SECRET_IN_CALLEE, "{found:?}");
    let module = (keys.replace("struct", "pub struct")).replace("fn ", "pub fn ");
    let through_import = |label: &str| {
        let main = format!(
            "import \"k.mb\" as k;
fn f(b: k::prim_box, n: {label} u64) -> u64 {{ return k::steer(b, n); }}"
        );
        let checked = unified(&[("main.mb", &main), ("k.mb", &module)]).unwrap();
        secrecy::check(&checked.program)
    };
    let found = through_import("public");
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(through_import("secret")[0].code, codes::SECRET_IN_CALLEE);
}

#[test]
fn aliases_and_distinct_types_are_type_arguments() {
    let source = format!(
        "{NEST}{ID}
type Id = distinct u64;
type Two = Nest<Nest<Leaf>>;
type Ids = Nest<Id>;
type Bytes4 = [u8; 4];
fn unwrap<T>(n: Nest<T>) -> T {{ return n.inner; }}
fn shadow<Id>(x: Id) -> Nest<Id> {{ return Nest {{ inner: x }}; }}
test \"t\" {{
    let two: Two = Nest {{ inner: Nest {{ inner: Leaf {{}} }} }};
    let ids: Ids = Nest {{ inner: Id(7) }};
    assert(unwrap(unwrap(two)) == Leaf {{}} && unwrap(ids).value == 7);
    assert(id::<Bytes4>([1, 2, 3, 4])[3] == 4 && id(Id(3)) == Id(3));
    assert(shadow(5u8).inner == 5 && Ids {{ inner: Id(1) }} == shadow(Id(1)));
}}"
    );
    let checked = unified(&[("main.mb", &source)]).unwrap_or_else(|e| panic!("{e:?}"));
    runs(&checked.program, &source);
    let refused = |source: &str| {
        let errors = unified(&[("main.mb", source)]).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        (errors[0].code, text(source, errors[0].span).to_string())
    };
    let mixed = format!(
        "{NEST}type Id = distinct u64;
fn f(n: Nest<u64>) -> Nest<Id> {{ return n; }}"
    );
    assert_eq!(refused(&mixed), (codes::TYPE_MISMATCH, "n".into()));
    let shadowed = "type T = distinct u64;\nfn f<T>(x: T) -> T { return T(1); }";
    assert_eq!(refused(shadowed), (codes::UNKNOWN_NAME, "T(1)".into()));
    let unknown = "type Id = distinct u64;\nfn f(x: u64) -> Id { return Id::<u64>(x); }";
    assert_eq!(refused(unknown), (codes::ARITY, "Id::<u64>(x)".into()));
}

#[test]
fn an_alias_does_not_hide_a_private_type_argument() {
    let main = "import \"p.mb\" as p;\ntest \"t\" { assert(true); }";
    for (alias, exposes) in [
        ("Box<Hidden>", true),
        ("[Box<Box<Hidden>>; 2]", true),
        ("Checked<Box<Inner>>", true),
        ("Box<Box<u8>>", false),
    ] {
        let module = format!(
            "struct Hidden {{ a: u8 }}
type Inner = Hidden;
pub struct Box<T> {{ value: T }}
type Shown = {alias};
pub fn f(b: Shown) -> u64 {{ return 1; }}"
        );
        let checked = unified(&[("main.mb", main), ("p.mb", &module)]);
        if exposes {
            let errors = checked.unwrap_err();
            assert_eq!(errors.len(), 1, "{alias}: {errors:?}");
            assert_eq!(errors[0].code, codes::PRIVATE_IN_PUBLIC, "{alias}");
            assert!(errors[0].message.contains("`Hidden`"), "{errors:?}");
        } else {
            assert!(checked.is_ok(), "{alias}: {checked:?}");
        }
    }
}

#[test]
fn the_nesting_of_a_type_does_not_depend_on_its_uses() {
    let chain = |levels: usize, before: &str| {
        let mut source = String::from("struct A1<T> { x: T }\n");
        for level in 2..=levels {
            source += &format!("struct A{level}<T> {{ x: A{}<T> }}\n", level - 1);
        }
        source
            + &format!(
                "{before}\nfn g(x: A{levels}<u8>) -> u64 {{ return 1; }}
test \"t\" {{ assert(true); }}"
            )
    };
    let early = "fn u1(x: A1<u8>) -> u64 { return 1; }\nfn u40(x: A40<u8>) -> u64 { return 1; }";
    for before in ["", early] {
        assert!(compile(&chain(64, before)).is_ok());
        let error = only_error(&chain(65, before).replace("fn g(x", "fn g(«x»"));
        assert_eq!(error.code, codes::LIMIT, "{error:?}");
        assert!(error.message.contains("64 levels"), "{error:?}");
    }
    let mut nested = String::from("u8");
    for _ in 0..40 {
        nested = format!("A1<{nested}>");
    }
    let around = chain(
        40,
        &format!("fn h(«x»: A40<{nested}>) -> u64 {{ return 1; }}"),
    );
    assert_eq!(only_error(&around).code, codes::LIMIT);
}

#[test]
fn arrays_in_nested_structures_count_as_levels() {
    let source = |structs: usize, arrays: usize| {
        let around = |ty: &str| format!("{}{ty}{}", "[".repeat(arrays), "; 1]".repeat(arrays));
        let mut source = format!("struct A0<T> {{ x: {} }}\n", around("T"));
        for level in 1..structs {
            let inner = around(&format!("A{}<T>", level - 1));
            source += &format!("struct A{level}<T> {{ x: {inner} }}\n");
        }
        source += &format!("fn f(x: A{}<u8>) -> u64 {{ return 1; }}\n", structs - 1);
        source + "test \"t\" { assert(true); }"
    };
    assert!(compile(&source(8, 7)).is_ok());
    for (structs, arrays, declaration) in [(8, 8, "fn f("), (60, 240, "struct A1<T> { ")] {
        let source = source(structs, arrays);
        let errors = compile(&source).unwrap_err();
        let marked = format!("{declaration}«x»");
        let marked = source.replace(&format!("{declaration}x"), &marked);
        assert_places(&marked, &errors[..1]);
        assert_eq!(errors[0].code, codes::LIMIT, "{errors:?}");
        assert!(errors[0].message.contains("64 levels"), "{errors:?}");
    }
}

#[test]
fn a_module_path_does_not_lower_the_nesting_limit() {
    let path = format!("{}/nest.mb", ["directory"; 12].join("/"));
    let main = |levels: usize| {
        let nested = format!("{}u8{}", "n::Nest<".repeat(levels), ">".repeat(levels));
        format!(
            "import \"{path}\" as n;
fn f(x: {nested}) -> u64 {{ return 1; }}
test \"t\" {{ assert(true); }}"
        )
    };
    let module = "pub struct Nest<T> { inner: T }";
    assert!(unified(&[("main.mb", &main(64)), (&path, module)]).is_ok());
    let errors = unified(&[("main.mb", &main(65)), (&path, module)]).unwrap_err();
    assert_eq!(errors[0].code, codes::LIMIT);
    assert!(errors[0].message.contains("64 levels"), "{errors:?}");
}

#[test]
fn a_definition_counts_only_its_own_instances() {
    let source = |name: &dyn Fn(usize) -> String| {
        let mut source = String::from("struct R<T, const N: usize> { x: T }\n");
        for f in 0..42 {
            let t = name(f);
            source += &format!("fn f{f}<{t}>(x: {t}) -> {t} {{\n");
            for n in 0..100 {
                source += &format!("let y{n}: R<{t}, {n}> = R {{ x: x }};\n");
            }
            source += "return x; }\n";
        }
        source + "test \"t\" { assert(f0(1u8) == 1); }"
    };
    passes(&source(&|_| "T".into()));
    passes(&source(&|f| format!("T{f}")));
}

#[test]
fn two_instances_never_share_a_name() {
    let width = "fn width<A, const N: usize, B, C>() -> u64 { return N; }";
    let main = format!(
        "import \"u2, a.mb\" as p;
import \"2, u3, b.mb\" as q;
import \"u, 1, u2, a.mb\" as r;
import \"b.mb\" as b;
struct u {{ e: u8 }}
struct u2 {{ e: u8 }}
struct u3 {{ e: u8 }}
{width}
test \"one\" {{ assert(width::<u, 1, p::S, q::S>() == 1); }}
test \"two\" {{ assert(width::<r::S, 2, u3, b::S>() == 2); }}"
    );
    let module = "pub struct S { a: u8 }";
    let files = [
        ("main.mb", main.as_str()),
        ("u2, a.mb", module),
        ("2, u3, b.mb", module),
        ("u, 1, u2, a.mb", module),
        ("b.mb", module),
    ];
    let alone = main.replace("test \"one\"", "test \"one\" { assert(true); }\n//");
    let mut only_two = files;
    only_two[0].1 = &alone;
    passes_files(&only_two);
    let errors = unified(&files).unwrap_err();
    assert_eq!((errors.len(), errors[0].code), (1, codes::DUPLICATE));
    assert_eq!(text(&main, errors[0].span), "width::<r::S, 2, u3, b::S>()");
    let source = "struct u8 { x: u64 }
fn id<T>(x: T) -> T { return x; }
test \"t\" { assert(id(u8 { x: 3 }).x == 3); assert(id(5u8) == 5); }";
    rejects(
        source,
        codes::DUPLICATE,
        "id(5u8)",
        "`id<u8>` is the name of two instances",
    );
}

#[test]
fn the_implementation_audit_reads_type_arguments_and_lists_a_generic_release() {
    let source = format!(
        "{ID}{NEST}
fn unused<T>(x: secret T) -> T {{ return declassify(x, \"never called\"); }}
fn twice<T>(x: secret T) -> T {{ return declassify(x, \"called twice\"); }}
fn wrap<T>(x: T) -> Nest<T> {{ return Nest {{ inner: x }}; }}
test \"t\" {{
    let p: Nest<u8> = wrap::<u8>(twice(1u8));
    assert(p.inner == 1 && twice(true) && twice(Leaf {{}}) == Leaf {{}});
}}"
    );
    let bundle = milkybar_lang::audit::Bundle::new([("main.mb", source.as_str())]);
    let report = bundle.audit(&[]).unwrap();
    for release in [
        "in `unused`: \"never called\"",
        "in `twice`: \"called twice\"",
    ] {
        assert_eq!(report.matches(release).count(), 1, "{report}");
    }
    assert!(report.ends_with("2 declassification(s), 0 secrecy error(s), 0 warning(s)\n"));
}

#[test]
fn a_generic_release_keeps_the_labels_of_its_argument() {
    let source = |body: &str| {
        format!(
            "struct S {{ k: secret u64, p: u64 }}
fn release<T>(x: T) -> T {{ return declassify(x, \"r\"); }}
fn g<U>(u: U, s: S) -> public {body} }}"
        )
    };
    let error = only_error(&source("S { return «release(s)»;"));
    assert_eq!(error.code, codes::SECRET_TO_PUBLIC);
    let error = only_error(&source(
        "bool { if «release(s) == release(s)» { return true; } return false;",
    ));
    assert_eq!(error.code, codes::SECRET_BRANCH);
    assert!(compile(&source("u64 { return release(s).p;")).is_ok());
}

#[test]
fn a_primitive_keeps_its_contract_whatever_its_module_or_arguments() {
    let module = "pub fn prim_modexp(m: u64, x: u64) -> u64 { return x ^ m; }";
    for path in ["plib.mb", "p<lib.mb"] {
        let main = format!(
            "import \"{path}\" as l;\nfn f(s: secret u64) -> u64 {{ return l::prim_modexp(s, 1); }}"
        );
        let checked = unified(&[("main.mb", &main), (path, module)]).unwrap();
        let found = secrecy::check(&checked.program);
        assert_eq!(found[0].code, codes::SECRET_PRECOMPILE, "{path}: {found:?}");
    }
    let source = "fn helper(x: u64) -> u64 { if «x == 0» { return 1; } return 0; }
fn prim_foo<T>(m: u64, x: u64, t: T) -> u64 { return helper(x); }";
    assert_eq!(only_error(source).code, codes::SECRET_IN_CALLEE);
}

#[test]
fn a_private_type_beside_a_parameter_of_its_name_is_still_private() {
    let main = "import \"m.mb\" as m;\ntest \"t\" { assert(true); }";
    for item in [
        "pub fn f<const N: usize>(«x»: N) -> u64 { return N; }",
        "pub fn f<const N: usize>(x: Q<«N», N>) -> u64 { return N; }",
        "pub struct Z<const N: usize> { a: Q<«N», 3> }",
    ] {
        let module = format!(
            "struct N {{ q: u8 }}\npub struct Q<T, const M: usize> {{ v: [T; M] }}\n{item}"
        );
        let plain = unmarked(&module);
        let files = [("main.mb", main), ("m.mb", plain.as_str())];
        let found = compared(&files).unwrap_err();
        assert_places(&format!("{main}\n{module}"), &found);
        for errors in [found, legacy(&files).unwrap_err()] {
            assert_eq!(
                (errors.len(), errors[0].code),
                (1, codes::PRIVATE_IN_PUBLIC)
            );
        }
    }
    let module = "struct N { q: u8 }\npub struct Q<T, const M: usize> { v: [T; M] }
pub fn f<const N: usize>(x: Q<u8, N>) -> u64 { return N; }
pub fn g<N>(x: Q<N, 2>) -> N { return x.v[0]; }";
    let main = "import \"m.mb\" as m;
test \"t\" { assert(m::f(m::Q { v: [1u8] }) == 1 && m::g(m::Q { v: [true, false] })); }";
    passes_files(&[("main.mb", main), ("m.mb", module)]);
}

#[test]
fn a_parameter_is_not_an_item_of_the_root() {
    for (module, root, code) in [
        (
            "pub struct P<T> { a: [u8; T] }",
            "const T: u64 = len([m::P { a: [1] }]);",
            codes::NOT_CONSTANT,
        ),
        (
            "pub fn f<T>(x: u8) -> T { return x as T; }",
            "field T = 97;",
            codes::TYPE_MISMATCH,
        ),
    ] {
        let main = format!("import \"m.mb\" as m;\n{root}\ntest \"t\" {{ assert(true); }}");
        let errors = unified(&[("main.mb", &main), ("m.mb", module)]).unwrap_err();
        assert_eq!(errors[0].code, code, "{module}: {errors:?}");
    }
    let source = format!("{NEST}test \"t\" {{ let n = Nest {{ outer: 1u8 }}; assert(true); }}");
    let message = "no field `outer` on struct `Nest`";
    rejects(&source, codes::UNKNOWN_NAME, "Nest { outer: 1u8 }", message);
}

#[test]
fn o3_a_mismatch_relates_the_argument_that_fixed_the_parameter() {
    let source = |call: &str| {
        format!(
            "struct V<T, const N: usize> {{ v: [T; N] }}
fn dot<T, const N: usize>(on: bool, a: V<T, N>, b: V<T, N>) -> bool {{ return on; }}
fn pair(p: V<u8, 2>) -> V<u8, 2> {{ return p; }}
fn f(p: V<u8, 2>, q: V<u8, 3>, r: V<u16, 2>) -> bool {{ let on = true; return {call}; }}"
        )
    };
    let ty = ("`V` is declared here", "V");
    let declared = ("`p` is a `V<u8, 2>`, declared here", "p");
    let argument = ("this argument is a `V<u8, 2>`", "pair(p)");
    for (call, site, related) in [
        ("dot(on, p, q)", "q", &[ty, declared][..]),
        ("dot(on, p, r)", "r", &[ty, declared]),
        ("dot(on, pair(p), q)", "q", &[ty, argument]),
        ("dot(on, p, 3)", "3", &[ty]),
        ("dot::<u8, 3>(on, «p», q)", "p", &[ty]),
        ("dot(1, p, p)", "1", &[]),
    ] {
        let source = source(call);
        let error = rejects(&source, codes::TYPE_MISMATCH, site, "type mismatch");
        let source = unmarked(&source);
        let mut wanted: Vec<_> = (related.iter())
            .map(|&(note, at)| (note.to_string(), at))
            .collect();
        wanted.push(("`dot` is defined here".to_string(), "dot"));
        assert_eq!(notes(&source, &error), wanted, "{call}");
    }
}
