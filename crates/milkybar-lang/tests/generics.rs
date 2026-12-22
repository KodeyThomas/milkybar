use milkybar_lang::preview::{self, Checked, check};
use milkybar_lang::{
    Diagnostic, InterpOptions, Outcome, Span, codes, compile, compile_root, ir, pretty_program,
    run_tests, secrecy,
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

fn passes_files(files: Files) -> Checked {
    let checked = unified(files).unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    runs(&checked.program, files[0].1);
    let loaded = compile_root(files[0].0, |path| find(files, path));
    let program = loaded
        .program
        .unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    runs(&program, files[0].1);
    checked
}

fn passes(source: &str) -> Checked {
    passes_files(&[("main.mb", source)])
}

fn only_error(source: &str) -> Diagnostic {
    let only = |errors: Vec<Diagnostic>| match <[Diagnostic; 1]>::try_from(errors) {
        Ok([error]) => error,
        Err(errors) => panic!("expected one error for {source}: {errors:?}"),
    };
    let unified = only(unified(&[("main.mb", source)]).expect_err(source));
    let other = only(compile(source).expect_err(source));
    assert_eq!(
        (unified.code, &unified.message),
        (other.code, &other.message),
        "{source}"
    );
    unified
}

fn text(source: &str, span: Span) -> &str {
    &source[span.start..span.end]
}

fn rejects(source: &str, code: &str, site: &str, message: &str) -> Diagnostic {
    let error = only_error(source);
    assert_eq!(error.code, code, "{source}: {error:?}");
    assert_eq!(text(source, error.span), site, "{source}: {error:?}");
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
    let source = format!("{SUM}test \"t\" {{ let xs = [1u64]; assert(sum::<2>(xs) == 1); }}");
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
            assert!(unified(&[("main.mb", &source)]).is_ok(), "{source}");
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
        let first = |errors: Vec<Diagnostic>| {
            assert_eq!(errors[0].code, code, "{source}: {errors:?}");
            errors[0].span
        };
        let span = first(unified(&[("main.mb", source)]).expect_err(source));
        first(compile(source).expect_err(source));
        assert_eq!(text(source, span), site, "{source}");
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
    let source = square(17);
    let error = only_error(&source);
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
        ("fn f<N>() -> u64 { return 0; }", "type parameter"),
        (
            "fn f<const N: u64>() -> u64 { return 0; }",
            "`usize` or `nat`",
        ),
        (
            "fn f<const N: usize>() -> u64 where N { return 0; }",
            "compares",
        ),
        (
            "fn f<const N: usize>() -> u64 where N > 0 && N < 3 { return 0; }",
            "compares",
        ),
        (
            "fn f<const N: usize>() -> u64 where N < 1 << 3 { return 0; }",
            "not allowed in a constant expression",
        ),
        (
            "fn f<const N: usize>() -> u64 { return f::<N +% 1>(); }",
            "not allowed in a constant expression",
        ),
    ] {
        let errors = unified(&[("main.mb", source)]).expect_err(source);
        assert!(errors[0].message.contains(message), "{source}: {errors:?}");
        assert!(compile(source).is_err(), "{source}");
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
    let source = "struct A<const N: usize> { next: [B<N + 1>; 1] }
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
