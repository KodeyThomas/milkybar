#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::interpret::Outcome;
use milkybar_lang::preview::{self, Loaded};
use milkybar_lang::{Diagnostic, InterpOptions, codes, pretty_program, run_tests};

fn load(files: &[(&str, &str)]) -> Loaded {
    frontends::check(files[0].0, |path| {
        files
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, text)| text.to_string())
    })
}

fn passes(files: &[(&str, &str)]) {
    let loaded = load(files);
    let checked = loaded.checked.unwrap_or_else(|errors| {
        let rendered: String = errors.iter().map(|d| loaded.sources.render(d)).collect();
        panic!("{rendered}")
    });
    let program = checked.program;
    assert!(program.warnings.is_empty(), "{:?}", program.warnings);
    let tests = run_tests(&program, &InterpOptions::default());
    assert!(!tests.is_empty(), "no tests in {files:?}");
    for test in tests {
        assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
    }
}

fn errors(src: &str) -> Vec<Diagnostic> {
    compile(src).expect_err(src)
}

fn only_error(src: &str) -> (&'static str, String, &str) {
    let errors = errors(src);
    let [error] = &errors[..] else {
        panic!("expected one error for {src}: {errors:?}")
    };
    let at = &src[error.span.start..error.span.end];
    (error.code, error.message.clone(), at)
}

const FORMS: &str = "
    fn early(a: [u8; N]) -> [u8; N] { return a; }
    struct Early { a: [u8; N], grid: [[u16; N]; N] }
    const N: u64 = 4u64;
    const ROW: [u8; N] = [1, 2, 3, 4];
    table ZEROS: [[u8; N]; N] = [[0; N]; N];
    fn checked(a: Checked<u64>) -> bool { return a.ok; }
    fn local(a: secret [u8; N]) -> secret [u8; N] {
        let mut b: secret [u8; N] = [0u8; N];
        for i in 0..len(a) { b[i] = a[i]; }
        return b;
    }
    fn grid(e: Early) -> [[u16; N]; N] { return [[e.grid[1][2]; N]; N]; }
    test \"t\" {
        let e = Early { a: early(ROW), grid: [[7; N]; N] };
        assert(grid(e)[3][3] == 7u16);
        assert(ZEROS[3][3] == 0u8);
        assert(checked(checked_add(len(ROW), N)));
    }";

#[test]
fn a_named_length_checks_to_the_same_ir_as_its_literal() {
    let literal = FORMS.replace("; N]", "; 4]");
    assert_ne!(literal, FORMS);
    let named = compile(FORMS).unwrap();
    assert_eq!(
        pretty_program(&named),
        pretty_program(&compile(&literal).unwrap())
    );
    passes(&[("m.mb", FORMS)]);
}

#[test]
fn named_and_literal_lengths_are_one_type_in_both_directions() {
    passes(&[(
        "m.mb",
        "const N: u64 = 4u64;
        struct Named { a: [u64; N] }
        struct Literal { a: [u64; 4] }
        fn named(a: [u64; N]) -> [u64; 4] { return a; }
        fn literal(a: [u64; 4]) -> [u64; N] { return a; }
        test \"t\" {
            let mut a: [u64; N] = [1u64; 4];
            let mut b: [u64; 4] = [2u64; N];
            a = b;
            b = a;
            assert(named(literal(a)) == literal(named(b)));
            let n = Named { a: Literal { a: a }.a };
            let l = Literal { a: n.a };
            assert(l.a == [2, 2, 2, 2]);
        }",
    )]);
}

#[test]
fn a_mismatch_names_the_resolved_length() {
    for (declared, given) in [("N * 2u64 + 1u64", "3"), ("9", "N - 1")] {
        let src = format!(
            "const N: u64 = 4u64; fn f(a: [u64; {declared}]) -> [u64; {given}] {{ return a; }}"
        );
        assert_eq!(
            only_error(&src),
            (
                codes::TYPE_MISMATCH,
                "type mismatch: expected `[u64; 3]`, found `[u64; 9]`".into(),
                "a"
            )
        );
    }
}

#[test]
fn a_length_is_any_integer_constant_expression() {
    passes(&[(
        "m.mb",
        "const N: u64 = 4u64;
        const SMALL: u8 = 3;
        const WIDE: u256 = 5;
        table T: [u8; 2] = [6, 7];
        const NONE: u64 = N - 4;
        fn f(a: [u64; N * 2u64 + 1u64]) -> u64 { return len(a); }
        fn g(a: [u8; (N as u8 + SMALL) as u16]) -> u64 { return len(a); }
        test \"t\" {
            assert(f([0; 9]) == 9);
            assert(g([0; 1 + 2 * 3]) == 7);
            assert(len([0u8; WIDE]) == 5);
            assert(len([0u8; T[1]]) == 7);
            assert(len([0u8; len(T) << 1]) == 4);
            assert(len([true; NONE]) == 0);
            assert(len([[0u8; N]; SMALL][0]) == 4);
        }",
    )]);
}

#[test]
fn imported_constants_are_lengths() {
    let root = "import \"lib/a.mb\" as a;
        const N: u64 = a::N + 1;
        struct S { x: [u8; a::N], y: [u8; N] }
        table T: [u8; a::N] = [9; a::N];
        fn f(x: [[u8; a::N]; a::N * 2]) -> [u8; a::N] { return x[1]; }
        test \"t\" {
            assert(f([T; 6]) == a::same([9; 3]));
            assert(a::shadow([1; 3], 5) == 3);
            assert(len(S { x: T, y: [0; 4] }.y) == 4);
        }";
    let lib = "pub const N: u64 = 3;
        const HIDDEN: u64 = N;
        pub fn same(x: [u8; HIDDEN]) -> [u8; HIDDEN] { return x; }
        fn takes(N: u64) -> u64 { return N; }
        pub fn shadow(x: [u8; N], k: u64) -> u64 { return len(x) + takes(k) - k; }";
    passes(&[("m.mb", root), ("lib/a.mb", lib)]);
}

#[test]
fn a_length_may_name_a_constant_that_needs_another_struct() {
    passes(&[(
        "m.mb",
        "struct Outer { a: [u8; COUNT] }
        struct Inner { b: [u8; N] }
        const N: u64 = 2;
        const LIST: [Inner; 3] = [Inner { b: [1; N] }; 3];
        const COUNT: u64 = len(LIST);
        field Fe = 97;
        const ONES: [Fe; N] = [1; N];
        fn f(o: Outer, x: [Fe; len(ONES)]) -> u64 { return len(o.a) + len(x); }
        test \"t\" { assert(f(Outer { a: [0; 3] }, ONES) == 5); }",
    )]);
}

#[test]
fn a_usize_constant_is_an_exact_size_and_a_u64_value() {
    let root = "import \"lib/a.mb\" as a;
        const K: u8 = 3;
        const N: usize = K - 5 + 6;
        const MAX: usize = 18446744073709551615;
        const FULL: usize = (MAX + 1) / 4611686018427387904;
        const ROW: [u8; N] = [1, 2, 3, 4];
        fn f(x: [u64; N], y: [u64; a::BYTES]) -> u64 { return len(x) + len(y) + N * 2; }
        test \"t\" {
            let n: u64 = N;
            assert(n == len(ROW) && FULL == 4);
            assert(f([0; 4], [0; 32]) == 44);
            assert(MAX +% 1 == 0);
        }";
    let lib =
        "const ORDER: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141u256;
        pub const BYTES: usize = word_bits(ORDER) / 8;";
    passes(&[("m.mb", root), ("lib/a.mb", lib)]);
}

#[test]
fn size_functions_are_lengths() {
    let root = "import \"lib/a.mb\" as a;
        const N: u64 = 300;
        fn f(x: [bool; bit_len(N)]) -> u64 { return len(x); }
        struct S { x: [u8; (bit_len(N - 1) + 7) / 8] }
        test \"t\" {
            assert(f([true; 9]) == 9);
            assert(len(S { x: [0; 2] }.x) == 2);
            assert(len([0u8; bit_len(0)]) == 0);
            assert(len([0u8; word_bits(N) / 64]) == 4);
            assert(len(a::limbs([0; 8])) == 8);
        }";
    let lib = "const M: u256 = 0x1_0000_0000_0000_0000u256;
        fn bit_len(x: u64) -> u64 { return x; }
        pub fn limbs(x: [u32; word_bits(M) / 32]) -> [u32; 8] { return x; }
        pub const USED: u64 = 1;
        pub fn call() -> u64 { return bit_len(1); }";
    passes(&[("m.mb", root), ("lib/a.mb", lib)]);
}

#[test]
fn a_length_costs_nothing_from_the_budget_of_the_tables() {
    let src = "const N: u64 = 65533;
        const T: [u8; N] = [0; N];
        fn f(a: [u8; N * 1]) -> [u8; N] { return [a[0]; N]; }";
    assert!(compile(src).is_ok());
    assert!(compile(&src.replace("; N]", "; 65533]")).is_ok());
}

#[test]
fn a_long_chain_of_constants_is_a_length() {
    let mut src = "fn f(a: [u8; C1999]) -> u64 { return len(a); } const C0: u64 = 1;".to_string();
    for i in 1..2000 {
        src += &format!("const C{i}: u64 = C{};", i - 1);
    }
    src += "test \"t\" { assert(f([0; 1]) == 1); }";
    passes(&[("m.mb", &src)]);
}

#[test]
fn a_bad_length_is_one_error_at_the_expression() {
    let max = "18446744073709551616";
    for (src, code, message, at) in [
        (
            "fn f(a: [u8; M]) -> u8 { return a[0]; }",
            codes::UNKNOWN_NAME,
            "unknown constant `M` in an array length",
            "M",
        ),
        (
            "struct S { a: [u8; 1 + M] }",
            codes::UNKNOWN_NAME,
            "unknown constant `M` in an array length",
            "M",
        ),
        (
            "fn f(a: [u8; n], n: u64) -> u8 { return a[0]; }",
            codes::NOT_CONSTANT,
            "`n` is a parameter, not a constant",
            "n",
        ),
        (
            "fn f(n: u64) -> u8 { let a = [0u8; n]; return a[0]; }",
            codes::NOT_CONSTANT,
            "`n` is a parameter, not a constant",
            "n",
        ),
        (
            "const N: u64 = 4; fn f() -> u8 { let N = 2u64; let a: [u8; N] = [0; 2]; return a[0]; }",
            codes::NOT_CONSTANT,
            "`N` is a local variable, not a constant",
            "N",
        ),
        (
            "fn g() -> u64 { return 1; } fn f(a: [u8; g]) -> u8 { return a[0]; }",
            codes::NOT_CONSTANT,
            "`g` is a function, not a constant",
            "g",
        ),
        (
            "fn g() -> u64 { return 1; } fn f(a: [u8; g()]) -> u8 { return a[0]; }",
            codes::NOT_CONSTANT,
            "function call `g()` is not allowed in a constant",
            "g()",
        ),
        (
            "const T: [u8; 2] = [0; S]; struct S { a: u8 }",
            codes::NOT_CONSTANT,
            "`S` is a struct, not a constant",
            "S",
        ),
        (
            "const B: bool = true; fn f(a: [u8; B]) -> u8 { return a[0]; }",
            codes::TYPE_MISMATCH,
            "array length must be an integer, found a `bool`",
            "B",
        ),
        (
            "const T: [u8; 2] = [1, 2]; fn f() -> u64 { return len([0u8; T]); }",
            codes::TYPE_MISMATCH,
            "array length must be an integer, found an array",
            "T",
        ),
        (
            "field Fe = 7; const X: Fe = 3; struct S { a: [u8; X] }",
            codes::TYPE_MISMATCH,
            "array length must be an integer, found a field value",
            "X",
        ),
        (
            "const N: u8 = 200; fn f(a: [u8; N + 100u8]) -> u8 { return a[0]; }",
            codes::CONST_OVERFLOW,
            "`200 + 100` overflows `u8` in a constant expression",
            "N + 100u8",
        ),
        (
            "const N: u64 = 4; struct S { a: [u8; N - 5] }",
            codes::CONST_OVERFLOW,
            "`4 - 5` overflows `u64` in a constant expression",
            "N - 5",
        ),
        (
            "const N: u64 = 4; struct S { a: [u8; 8 / (N - 4)] }",
            codes::NOT_CONSTANT,
            "division by zero in a constant expression",
            "8 / (N - 4",
        ),
        (
            "struct S { a: [u8; -1] }",
            codes::OUT_OF_RANGE,
            "array length cannot be negative",
            "-1",
        ),
        (
            &format!("struct S {{ a: [bool; {max}] }}"),
            codes::OUT_OF_RANGE,
            "array length 18446744073709551616 does not fit `u64`",
            max,
        ),
        (
            "struct S { a: [u8; bit_len(3) - 5] }",
            codes::OUT_OF_RANGE,
            "array length -3 does not fit `u64`",
            "bit_len(3) - 5",
        ),
        (
            "const N: u64 = 0; struct S { a: [u8; 1 + word_bits(N)] }",
            codes::OUT_OF_RANGE,
            "`bit_len` of the negative number -1 in a constant expression",
            "word_bits(N)",
        ),
        (
            "const N: usize = 4; const M: usize = 8 / (N - 4);",
            codes::NOT_CONSTANT,
            "division by zero in a constant expression",
            "8 / (N - 4)",
        ),
        (
            &format!("const N: usize = {max};"),
            codes::OUT_OF_RANGE,
            "`usize` constant 18446744073709551616 does not fit `u64`",
            max,
        ),
        (
            "const N: usize = true;",
            codes::TYPE_MISMATCH,
            "`usize` constant must be an integer, found a `bool`",
            "true",
        ),
        (
            "fn f(n: usize) -> u64 { return 1; }",
            codes::UNKNOWN_NAME,
            "unknown type `usize`",
            "n",
        ),
        (
            &format!("struct S {{ a: [u8; {max}u256] }}"),
            codes::OUT_OF_RANGE,
            "array length 18446744073709551616 does not fit `u64`",
            &format!("{max}u256"),
        ),
        (
            &format!("const N: u256 = {max}; fn f() -> u64 {{ return len([0u8; N]); }}"),
            codes::OUT_OF_RANGE,
            "array length 18446744073709551616 does not fit `u64`",
            "N",
        ),
    ] {
        assert_eq!(only_error(src), (code, message.to_string(), at), "{src}");
    }
}

#[test]
fn only_the_unified_frontend_reads_a_length_from_a_later_constant() {
    let source = "const T: [u8; N] = [0; 2]; const N: u64 = 2;";
    let errors = milkybar_lang::compile(source).expect_err(source);
    let [error] = &errors[..] else {
        panic!("{errors:?}")
    };
    assert_eq!(error.code, codes::NOT_CONSTANT);
    assert_eq!(
        error.message,
        "`N` is not a constant in scope here (constants may only reference constants declared earlier)"
    );
    assert_eq!(&source[error.span.start..error.span.end], "N");
    let checked = preview::check("m.mb", |_| Some(source.to_string())).checked;
    assert_eq!(checked.expect(source).program.consts.len(), 2);
}

#[test]
fn the_largest_literal_length_is_also_the_largest_named_one() {
    let src = "const N: u256 = 18446744073709551615; fn f(a: [u8; N]) -> u64 { return len(a); }";
    assert!(compile(src).is_ok());
    assert!(compile(&src.replace("; N]", "; 18446744073709551615]")).is_ok());
}

#[test]
fn a_cyclic_length_is_reported_at_the_length() {
    for (src, chain, name) in [
        (
            "const A: u64 = B; const B: u64 = A; fn f(a: [u8; A]) -> u8 { return a[0]; }",
            "A -> B -> A",
            "A",
        ),
        (
            "const A: u64 = B; const B: u64 = A; const C: u64 = A; struct S { a: [u8; C] }",
            "A -> B -> A",
            "C",
        ),
        (
            "const T: [S; 1] = [S { a: [1] }]; const N: u64 = len(T); struct S { a: [u8; N] }",
            "N -> T -> S -> N",
            "N",
        ),
    ] {
        let errors = errors(src);
        let [error] = &errors[..] else {
            panic!("expected one error for {src}: {errors:?}")
        };
        assert_eq!(error.code, codes::RECURSION, "{src}");
        assert_eq!(
            error.message,
            format!("array length `{name}` has a cyclic definition")
        );
        let before = &src[..error.span.start];
        assert!(before.ends_with("; "), "{src}: {error:?}");
        assert_eq!(&src[error.span.start..error.span.end], name, "{src}");
        assert_eq!(error.notes[0].0, chain, "{src}");
    }
}

#[test]
fn a_cycle_outside_every_signature_is_reported_at_its_first_constant() {
    for (src, chain, name, line) in [
        ("const N: [u64; N] = [1];", "N -> N", "N", 1),
        (
            "const A: u64 = B;\nconst B: u64 = A;\nfn f() -> u8 {\nlet a: [u8; A] = [0; 1];\nreturn a[0]; }",
            "A -> B -> A",
            "A",
            1,
        ),
        (
            "const B: u64 = 1;\nconst X: [u64; Y] = [1];\nconst Y: u64 = len(X);",
            "X -> Y -> X",
            "X",
            2,
        ),
    ] {
        let message = format!("`{name}` has a cyclic definition");
        assert_eq!(only_error(src), (codes::RECURSION, message, name), "{src}");
        let error = &errors(src)[0];
        assert_eq!(error.notes[0].0, chain, "{src}");
        assert_eq!(error.span.line_col(src).0, line, "{src}");
    }
}

#[test]
fn errors_across_imports_point_into_the_file_with_the_length() {
    let user = "import \"a.mb\" as a;\nfn f(x: [u8; a::N]) -> u8 { return x[0]; }";
    for (root, lib, code, message, at) in [
        (
            "import \"a.mb\" as a;\nfn f() -> u8 { return a::g([1]); }",
            "pub fn g(x: [u8; M]) -> u8 { return x[0]; }",
            codes::UNKNOWN_NAME,
            "unknown constant `M` in an array length",
            "a.mb:1:18",
        ),
        (
            "import \"a.mb\" as a;\nfn f() -> u8 { return a::g([1], 1); }",
            "pub fn g(x: [u8; n], n: u64) -> u8 { return x[0]; }",
            codes::NOT_CONSTANT,
            "`a.mb::n` is a parameter, not a constant",
            "a.mb:1:18",
        ),
        (
            user,
            "const N: u64 = 1;",
            codes::PRIVATE_ITEM,
            "`N` is private",
            "m.mb:2:14",
        ),
        (
            user,
            "pub fn M() -> u64 { return 1; }",
            codes::UNKNOWN_NAME,
            "unresolved constant `a::N`",
            "m.mb:2:14",
        ),
        (
            user,
            "pub const N: bool = true;",
            codes::TYPE_MISMATCH,
            "array length must be an integer, found a `bool`",
            "m.mb:2:14",
        ),
        (
            user,
            "pub const N: u64 = M; const M: u64 = N;",
            codes::RECURSION,
            "array length `a.mb::N` has a cyclic definition",
            "m.mb:2:14",
        ),
        (
            user,
            "pub const N: [u64; N] = [1];",
            codes::RECURSION,
            "array length `a.mb::N` has a cyclic definition",
            "m.mb:2:14",
        ),
        (
            "import \"a.mb\" as a;\nfn f(x: a::S) -> u8 { return x.a[0]; }",
            "pub const N: [u64; N] = [1]; pub struct S { a: [u8; 1] }",
            codes::RECURSION,
            "`a.mb::N` has a cyclic definition",
            "a.mb:1:11",
        ),
        (
            "import \"a.mb\" as a;\npub const N: u64 = a::N;",
            "import \"m.mb\" as m;\npub const N: u64 = m::N; pub fn f(x: [u8; N]) -> u8 { return x[0]; }",
            codes::IMPORT_CYCLE,
            "import cycle through `m.mb`",
            "a.mb:1:1",
        ),
    ] {
        let loaded = load(&[("m.mb", root), ("a.mb", lib)]);
        let errors = loaded.checked.expect_err(lib);
        let [error] = &errors[..] else {
            panic!("expected one error for {lib}: {errors:?}")
        };
        assert_eq!((error.code, &*error.message), (code, message), "{lib}");
        assert_eq!(loaded.sources.locate(error.span), at, "{lib}");
    }
}

#[test]
fn deep_nesting_through_lengths_is_a_syntax_limit() {
    let casts = |count| " as u64".repeat(count);
    for (source, code, message) in [
        (
            format!(
                "fn f(x: [u8; «[1; 1{}][0]{}»{}]) -> u8 {{ return 1; }}",
                casts(200),
                casts(53),
                casts(147)
            ),
            codes::TOO_DEEP,
            "nesting exceeds the limit of 256 levels",
        ),
        (
            format!(
                "fn f() -> u8 {{ let x: [u8; «1{}»{}] = [1]; return 1; }}",
                casts(255),
                casts(145)
            ),
            codes::TOO_DEEP,
            "nesting exceeds the limit of 256 levels",
        ),
        (
            format!(
                "fn f() -> u8 {{ return 1 as [u8; 1 «as» u64{}]{}; }}",
                casts(199),
                casts(200)
            ),
            codes::SYNTAX,
            "expected `]` after array type, found identifier `as`",
        ),
    ] {
        let errors = errors(&unmarked(&source));
        assert_places(&source, &errors);
        let found: Vec<_> = errors.iter().map(|d| (d.code, &*d.message)).collect();
        assert_eq!(found, [(code, message)]);
    }
}
