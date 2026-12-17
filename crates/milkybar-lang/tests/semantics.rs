//! End-to-end tests of the subset's typing rules, semantics, and outcome
//! taxonomy through the public API (`compile`, `run_tests`, `call_function`).

use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, Outcome, U256, call_function, compile, run_tests};

fn run_ok(src: &str) -> Vec<(String, Outcome)> {
    let program = compile(src).unwrap_or_else(|diags| {
        let rendered: Vec<String> = diags.iter().map(|d| d.render("<src>", src)).collect();
        panic!("compile failed:\n{}", rendered.join("\n"));
    });
    run_tests(&program, &InterpOptions::default())
        .into_iter()
        .map(|t| (t.name, t.outcome))
        .collect()
}

fn assert_tests_pass(src: &str) {
    let results = run_ok(src);
    assert!(!results.is_empty(), "program has no tests");
    for (name, outcome) in results {
        assert!(
            matches!(outcome, Outcome::Ok { .. }),
            "test `{name}` did not pass: {outcome:?}"
        );
    }
}

/// Returns the rendered diagnostics of a program that must be rejected.
fn compile_errors(src: &str) -> String {
    match compile(src) {
        Ok(_) => panic!("expected a compile error for:\n{src}"),
        Err(diags) => {
            assert!(!diags.is_empty());
            diags
                .iter()
                .map(|d| d.render("<src>", src))
                .collect::<Vec<_>>()
                .join("\n")
        }
    }
}

fn call_int(src: &str, fname: &str, args: &[U256]) -> U256 {
    let program = compile(src).unwrap_or_else(|diags| {
        let rendered: Vec<String> = diags.iter().map(|d| d.render("<src>", src)).collect();
        panic!("compile failed:\n{}", rendered.join("\n"));
    });
    let args: Vec<Value> = args.iter().map(|v| Value::Int(*v)).collect();
    match call_function(&program, fname, args, &InterpOptions::default()) {
        Ok(Value::Int(v)) => v,
        other => panic!("expected an integer result, got {other:?}"),
    }
}

fn u(v: u64) -> U256 {
    U256::from_u64(v)
}

// ---- integer semantics ---------------------------------------------------

#[test]
fn wrapping_arithmetic_per_width() {
    let src = r#"
        fn add8(a: u8, b: u8) -> u8 { return a + b; }
        fn sub8(a: u8, b: u8) -> u8 { return a - b; }
        fn mul8(a: u8, b: u8) -> u8 { return a * b; }
        fn add256(a: u256, b: u256) -> u256 { return a + b; }
    "#;
    assert_eq!(call_int(src, "add8", &[u(200), u(100)]), u(44));
    assert_eq!(call_int(src, "sub8", &[u(1), u(2)]), u(255));
    assert_eq!(call_int(src, "mul8", &[u(20), u(20)]), u(144));
    assert_eq!(call_int(src, "add256", &[U256::MAX, U256::ONE]), U256::ZERO);
}

#[test]
fn division_and_remainder_by_zero_are_total() {
    let src = r#"
        fn d(a: u64, b: u64) -> u64 { return a / b; }
        fn r(a: u64, b: u64) -> u64 { return a % b; }
    "#;
    assert_eq!(call_int(src, "d", &[u(7), u(0)]), u(0));
    assert_eq!(call_int(src, "r", &[u(7), u(0)]), u(0));
    assert_eq!(call_int(src, "d", &[u(7), u(2)]), u(3));
    assert_eq!(call_int(src, "r", &[u(7), u(2)]), u(1));
}

#[test]
fn shifts_are_width_bounded_not_host_bounded() {
    // Shift amount == width and beyond yields zero; no host 64-bit masking.
    let src = r#"
        fn shl64(a: u64, n: u64) -> u64 { return a << n; }
        fn shr64(a: u64, n: u64) -> u64 { return a >> n; }
        fn shl8(a: u8, n: u64) -> u8 { return a << n; }
        fn shr256(a: u256, n: u64) -> u256 { return a >> n; }
    "#;
    assert_eq!(
        call_int(src, "shl64", &[u(1), u(63)]),
        u(0x8000_0000_0000_0000)
    );
    assert_eq!(call_int(src, "shl64", &[u(1), u(64)]), u(0));
    assert_eq!(call_int(src, "shl64", &[u(1), u(255)]), u(0));
    assert_eq!(
        call_int(src, "shr64", &[u(0x8000_0000_0000_0000), u(63)]),
        u(1)
    );
    assert_eq!(call_int(src, "shr64", &[u(0xFFFF), u(64)]), u(0));
    assert_eq!(call_int(src, "shl8", &[u(1), u(8)]), u(0));
    assert_eq!(call_int(src, "shl8", &[u(1), u(7)]), u(128));
    assert_eq!(
        call_int(src, "shr256", &[U256::ONE.wrapping_shl(200), u(200)]),
        U256::ONE
    );
    assert_eq!(call_int(src, "shr256", &[U256::MAX, u(256)]), U256::ZERO);
    // Huge amounts must not be truncated through a 32-bit host cast.
    assert_eq!(call_int(src, "shl64", &[u(1), u(1 << 32)]), u(0));
    assert_eq!(call_int(src, "shl64", &[u(1), u(1 << 40)]), u(0));
    assert_eq!(call_int(src, "shl64", &[u(1), u(1 << 63)]), u(0));
    assert_eq!(call_int(src, "shr256", &[U256::MAX, U256::MAX]), U256::ZERO);
}

#[test]
fn bitwise_ops_mask_to_width() {
    let src = r#"
        fn not8(a: u8) -> u8 { return ~a; }
        fn and8(a: u8, b: u8) -> u8 { return a & b; }
        fn or8(a: u8, b: u8) -> u8 { return a | b; }
        fn xor8(a: u8, b: u8) -> u8 { return a ^ b; }
    "#;
    assert_eq!(call_int(src, "not8", &[u(0)]), u(0xFF));
    assert_eq!(call_int(src, "not8", &[u(0xFF)]), u(0));
    assert_eq!(call_int(src, "and8", &[u(0xF0), u(0x3C)]), u(0x30));
    assert_eq!(call_int(src, "or8", &[u(0xF0), u(0x0F)]), u(0xFF));
    assert_eq!(call_int(src, "xor8", &[u(0xFF), u(0x0F)]), u(0xF0));
}

#[test]
fn casts_truncate_explicitly() {
    let src = r#"
        fn to8(a: u64) -> u8 { return a as u8; }
        fn to256(a: u8) -> u256 { return a as u256; }
        fn wide(a: u256) -> u64 { return a as u64; }
    "#;
    assert_eq!(call_int(src, "to8", &[u(0x1234)]), u(0x34));
    assert_eq!(call_int(src, "to256", &[u(0xFF)]), u(0xFF));
    assert_eq!(call_int(src, "wide", &[U256::MAX]), u(u64::MAX));
}

#[test]
fn comparisons_are_unsigned() {
    let src = r#"
        fn lt(a: u8, b: u8) -> bool { return a < b; }
        fn ge(a: u8, b: u8) -> bool { return a >= b; }
    "#;
    assert_tests_pass(
        r#"
        fn lt(a: u8, b: u8) -> bool { return a < b; }
        fn ge(a: u8, b: u8) -> bool { return a >= b; }
        test "unsigned order" {
            assert(lt(1u8, 128u8));
            assert(!lt(255u8, 128u8));
            assert(ge(255u8, 128u8));
        }
    "#,
    );
    let _ = src;
}

// ---- arrays, bytes, structs ---------------------------------------------

#[test]
fn array_index_out_of_bounds_is_sticky_trap() {
    let results = run_ok(
        r#"
        fn at(a: [u8; 4], i: u64) -> u8 { return a[i]; }
        test "in bounds" { assert(at([1u8, 2u8, 3u8, 4u8], 3u64) == 4u8); }
        test "out of bounds" { assert(at([1u8, 2u8, 3u8, 4u8], 4u64) == 1u8); }
    "#,
    );
    assert!(matches!(results[0].1, Outcome::Ok { .. }));
    match &results[1].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "IndexOutOfBounds"),
        other => panic!("expected a sticky index trap, got {other:?}"),
    }
}

#[test]
fn slice_out_of_bounds_is_sticky_trap() {
    let results = run_ok(
        r#"
        fn head(b: bytes) -> bytes { return b[0..2]; }
        test "in bounds" { assert(len(head(b"\x01\x02\x03")) == 2u64); }
        test "past end" { assert(len(head(b"\x01")) == 1u64); }
    "#,
    );
    assert!(matches!(results[0].1, Outcome::Ok { .. }));
    match &results[1].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "SliceOutOfBounds"),
        other => panic!("expected a sticky slice trap, got {other:?}"),
    }
}

#[test]
fn bytes_len_concat_and_equality() {
    assert_tests_pass(
        r#"
        fn tag(a: bytes, b: bytes) -> bytes { return a + b; }
        test "concat and length" {
            let t = tag(b"\x01\x02", b"\x03");
            assert(len(t) == 3u64);
            assert(t[2] == 3u8);
            assert(t == b"\x01\x02\x03");
            assert(t != b"\x01\x02");
        }
    "#,
    );
}

#[test]
fn structs_are_values_not_references() {
    assert_tests_pass(
        r#"
        struct Pair { a: u8, b: u8 }
        fn bump(p: Pair) -> Pair {
            let mut q = p;
            q.a = q.a + 1u8;
            return q;
        }
        test "call by value" {
            let p = Pair { a: 1u8, b: 2u8 };
            let q = bump(p);
            assert(p.a == 1u8);
            assert(q.a == 2u8);
            assert(p == Pair { a: 1u8, b: 2u8 });
        }
    "#,
    );
}

#[test]
fn nested_arrays_and_struct_mutation() {
    assert_tests_pass(
        r#"
        struct Grid { cells: [[u8; 2]; 2], tag: u64 }
        test "nested mutation" {
            let mut g = Grid { cells: [[0u8; 2]; 2], tag: 7u64 };
            g.cells[1][1] = 9u8;
            assert(g.cells[1][1] == 9u8);
            assert(g.cells[0][1] == 0u8);
            assert(g.tag == 7u64);
        }
    "#,
    );
}

#[test]
fn array_repeat_and_len() {
    assert_tests_pass(
        r#"
        test "repeat" {
            let a: [u16; 8] = [513u16; 8];
            assert(len(a) == 8u64);
            assert(a[7] == 513u16);
        }
    "#,
    );
}

// ---- control flow --------------------------------------------------------

#[test]
fn for_loop_semantics_and_empty_range() {
    assert_tests_pass(
        r#"
        fn sum_to(n: u64) -> u64 {
            let mut acc: u64 = 0;
            for i in 0..n { acc = acc + i; }
            return acc;
        }
        test "sum 0..10" { assert(sum_to(10u64) == 45u64); }
        test "empty range" { assert(sum_to(0u64) == 0u64); }
        test "start past end is empty" {
            let mut n: u64 = 0;
            for i in 5..2 { n = n + 1; }
            assert(n == 0u64);
        }
    "#,
    );
}

#[test]
fn for_loop_over_full_u8_range() {
    assert_tests_pass(
        r#"
        test "255 iterations of a u8 counter, widened sum" {
            let mut count: u64 = 0;
            let mut sum: u64 = 0;
            for i in 0..255u8 {
                count = count + 1u64;
                sum = sum + (i as u64);
            }
            assert(count == 255u64);
            assert(sum == 32385u64);
        }
    "#,
    );
}

#[test]
fn if_else_and_early_return() {
    assert_tests_pass(
        r#"
        fn max(a: u8, b: u8) -> u8 {
            if a >= b { return a; } else { return b; }
        }
        fn first_nonzero(a: u8, b: u8) -> u8 {
            if a != 0u8 { return a; }
            if b != 0u8 { return b; }
            return 0u8;
        }
        test "branching" {
            assert(max(3u8, 9u8) == 9u8);
            assert(max(9u8, 3u8) == 9u8);
            assert(first_nonzero(0u8, 4u8) == 4u8);
            assert(first_nonzero(0u8, 0u8) == 0u8);
        }
    "#,
    );
}

#[test]
fn assert_failure_is_normal_reject_not_trap() {
    let results = run_ok(
        r#"
        test "rejects" { assert(1u8 == 2u8); }
    "#,
    );
    match &results[0].1 {
        Outcome::Reject { .. } => {}
        other => panic!("expected a normal Reject, got {other:?}"),
    }
}

// ---- constants -----------------------------------------------------------

#[test]
fn constants_and_tables_fold() {
    assert_tests_pass(
        r#"
        const ROUNDS: u64 = 24;
        const HALF: u64 = ROUNDS / 2;
        table SQUARES: [u16; 5] = [0u16, 1u16, 4u16, 9u16, 16u16];
        table NESTED: [[u8; 2]; 2] = [[1u8, 2u8], [3u8, 4u8]];
        struct Pt { x: u8, y: u8 }
        const ORIGIN: Pt = Pt { x: 0u8, y: 0u8 };
        test "folding" {
            assert(ROUNDS == 24u64);
            assert(HALF == 12u64);
            assert(SQUARES[3] == 9u16);
            assert(NESTED[1][0] == 3u8);
            assert(ORIGIN.x == 0u8);
            assert(len(SQUARES) == 5u64);
        }
    "#,
    );
}

#[test]
fn constant_width_is_checked() {
    let err = compile_errors("const BAD: u8 = 300;");
    assert!(
        err.contains("does not fit") || err.contains("type mismatch"),
        "{err}"
    );
}

#[test]
fn constant_overflow_arithmetic_folds_at_u256_then_range_checks() {
    // 2^64 does not fit u64 even though u256 multiplication is available.
    let err = compile_errors("const TOO_BIG: u64 = 0xFFFFFFFFFFFFFFFFu64 * 4u64;");
    assert!(!err.is_empty());
}

// ---- checker precision ---------------------------------------------------

#[test]
fn unknown_name_error_points_at_the_name() {
    let src = "fn f() -> u8 {\n    return missing;\n}\n";
    let err = compile_errors(src);
    assert!(
        err.contains("unknown variable or constant `missing`"),
        "{err}"
    );
    assert!(
        err.contains("<src>:2:12"),
        "span should point at the name: {err}"
    );
}

#[test]
fn type_mismatch_reports_both_types() {
    let err = compile_errors("fn f(a: u8) -> u16 { return a; }");
    assert!(err.contains("expected `u16`, found `u8`"), "{err}");
}

#[test]
fn width_mismatch_between_operands() {
    let err = compile_errors("fn f(a: u8, b: u16) -> u16 { return (a + b) as u16; }");
    assert!(err.contains("type mismatch"), "{err}");
}

#[test]
fn literal_too_large_for_context() {
    let err = compile_errors("fn f() -> u8 { return 300; }");
    assert!(err.contains("does not fit"), "{err}");
}

#[test]
fn immutable_assignment_rejected() {
    let err = compile_errors("fn f() -> u8 {\n    let x = 1u8;\n    x = 2u8;\n    return x;\n}");
    assert!(err.contains("immutable"), "{err}");
}

#[test]
fn recursion_rejected() {
    let err = compile_errors("fn f(n: u64) -> u64 { return f(n - 1u64); }");
    assert!(err.contains("recursion is not supported"), "{err}");
}

#[test]
fn mutual_recursion_rejected() {
    let err = compile_errors(
        "fn a(n: u64) -> u64 { return b(n); }\nfn b(n: u64) -> u64 { return a(n); }",
    );
    assert!(err.contains("recursion is not supported"), "{err}");
}

#[test]
fn missing_return_rejected() {
    let err = compile_errors("fn f(n: u8) -> u8 {\n    if n == 0u8 { return 1u8; }\n}");
    assert!(err.contains("must return a value"), "{err}");
}

#[test]
fn duplicate_definition_rejected() {
    let err = compile_errors("fn f() -> u8 { return 1u8; }\nfn f() -> u8 { return 2u8; }");
    assert!(err.contains("duplicate definition"), "{err}");
}

#[test]
fn unknown_type_rejected() {
    let err = compile_errors("fn f(a: Widget) -> u8 { return 1u8; }");
    assert!(err.contains("unknown type `Widget`"), "{err}");
}

#[test]
fn struct_literal_missing_field_rejected() {
    let err = compile_errors(
        "struct P { a: u8, b: u8 }\nfn f() -> u8 { let p = P { a: 1u8 }; return p.a; }",
    );
    assert!(err.contains("missing field"), "{err}");
}

#[test]
fn struct_literal_unknown_field_rejected() {
    let err = compile_errors(
        "struct P { a: u8 }\nfn f() -> u8 { let p = P { a: 1u8, c: 2u8 }; return p.a; }",
    );
    assert!(err.contains("no field `c`"), "{err}");
}

#[test]
fn recursive_struct_rejected() {
    let err = compile_errors("struct Node { next: Node }\nfn f() -> u8 { return 1u8; }");
    assert!(err.contains("recursive struct"), "{err}");
}

#[test]
fn arity_and_call_target_errors() {
    let err = compile_errors("fn g(a: u8) -> u8 { return a; }\nfn f() -> u8 { return g(); }");
    assert!(err.contains("expects 1 argument"), "{err}");
    let err = compile_errors("fn f() -> u8 { return nope(1u8); }");
    assert!(err.contains("unknown function `nope`"), "{err}");
}

#[test]
fn non_bool_condition_rejected() {
    let err = compile_errors("fn f(a: u8) -> u8 { if a { return 1u8; } return 0u8; }");
    assert!(err.contains("expected `bool`"), "{err}");
}

#[test]
fn statement_without_effect_rejected() {
    let err = compile_errors("fn f() -> u8 { 1u8 + 2u8; return 3u8; }");
    assert!(err.contains("no effect"), "{err}");
}

#[test]
fn indexing_non_array_rejected() {
    let err = compile_errors("fn f(a: u64) -> u8 { return a[0]; }");
    assert!(err.contains("cannot index into `u64`"), "{err}");
}

#[test]
fn function_cannot_be_called_from_a_constant() {
    let err = compile_errors("fn g() -> u8 { return 1u8; }\nconst K: u8 = g();");
    assert!(err.contains("not allowed in a constant"), "{err}");
}

// ---- outcomes ------------------------------------------------------------

#[test]
fn out_of_gas_is_sticky_and_reports_full_fuel() {
    let src = r#"
        fn spin(n: u64) -> u64 {
            let mut acc: u64 = 0;
            for i in 0..n { acc = acc + i; }
            return acc;
        }
        test "needs fuel" { assert(spin(100000u64) != 1u64); }
    "#;
    let program = compile(src).unwrap();
    let opts = InterpOptions {
        fuel: 1_000,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::OutOfGas { fuel_used, .. } => assert_eq!(*fuel_used, opts.fuel),
        other => panic!("expected OutOfGas, got {other:?}"),
    }
}

#[test]
fn traps_are_not_convertible_into_assert_failures() {
    // The `assert` around the trapping expression must never turn the trap
    // into a normal rejection: the trap aborts the whole invocation.
    let results = run_ok(
        r#"
        fn at(a: [u8; 2], i: u64) -> u8 { return a[i]; }
        test "trap inside assert" {
            assert(at([1u8, 2u8], 9u64) == 1u8);
        }
    "#,
    );
    assert!(
        matches!(results[0].1, Outcome::Trap { .. }),
        "{:?}",
        results[0].1
    );
}

#[test]
fn fuel_and_memory_accounting_are_reproducible() {
    let src = r#"
        fn work(n: u64) -> u64 {
            let mut a: [u64; 16] = [3u64; 16];
            let mut acc: u64 = 0;
            for i in 0..n { acc = acc + a[i % 16u64]; }
            return acc;
        }
        test "accounted" { assert(work(100u64) == 300u64); }
    "#;
    let program = compile(src).unwrap();
    let a = run_tests(&program, &InterpOptions::default());
    let b = run_tests(&program, &InterpOptions::default());
    match (&a[0].outcome, &b[0].outcome) {
        (
            Outcome::Ok {
                fuel_used: f1,
                mem_used: m1,
            },
            Outcome::Ok {
                fuel_used: f2,
                mem_used: m2,
            },
        ) => {
            assert_eq!(f1, f2);
            assert_eq!(m1, m2);
            assert!(*f1 > 0);
            assert!(*m1 > 0);
        }
        _ => panic!("expected both runs to succeed"),
    }
}

#[test]
fn call_depth_limit_is_a_sticky_trap() {
    // Deep but legitimate call chain: the interpreter must trap, not overflow
    // the host stack or return a value.
    let mut src = String::new();
    for i in 0..20 {
        src.push_str(&format!(
            "fn f{i}(n: u64) -> u64 {{ return f{}(n); }}\n",
            i + 1
        ));
    }
    src.push_str("fn f20(n: u64) -> u64 { return n; }\n");
    src.push_str("test \"deep\" { assert(f0(1u64) == 1u64); }\n");
    let program = compile(&src).unwrap();
    let opts = InterpOptions {
        call_depth: 5,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "CallDepth"),
        other => panic!("expected a CallDepth trap, got {other:?}"),
    }
}

// ---- pretty printing -----------------------------------------------------

#[test]
fn pretty_ir_is_stable_and_contains_spans() {
    let src = r#"
        const K: u64 = 3;
        struct S { a: u8 }
        fn f(x: u8) -> u8 {
            let mut y = x;
            for i in 0..K { y = y + (i as u8); }
            if y >= 4u8 { return y; } else { return 0u8; }
        }
        test "t" { assert(f(1u8) >= 0u8); }
    "#;
    let program = compile(src).unwrap();
    let printed = milkybar_lang::pretty_program(&program);
    assert!(printed.contains("fn f(x: u8) -> u8 {"), "{printed}");
    assert!(printed.contains("let mut y: u8"), "{printed}");
    assert!(printed.contains("for i: u64 in 0x0..K"), "{printed}");
    assert!(printed.contains("/* @"), "spans must be printed: {printed}");
    // Deterministic: printing twice yields the same text.
    assert_eq!(printed, milkybar_lang::pretty_program(&program));
}

#[test]
fn pretty_ir_roundtrips_through_semantics() {
    // The printed IR is a debugging aid; recompiling the *source* and rerunning
    // must give the same results (guards against nondeterministic lowering).
    let src = r#"
        fn f(a: u8) -> u8 { return a * 3u8 + 1u8; }
        test "a" { assert(f(2u8) == 7u8); }
    "#;
    assert_tests_pass(src);
    assert_tests_pass(src);
}

// ---- malformed input must never panic ------------------------------------

#[test]
fn non_ascii_input_yields_diagnostics_not_panics() {
    // Emoji in a byte string, in a comment, and as an identifier.
    let cases = [
        "fn f() -> bytes { return b\"\u{1F600}\"; }",
        "// \u{00E9}\u{00E8} comment\nfn f() -> u8 { return 1u8; }",
        "fn \u{00E9}() -> u8 { return 1u8; }",
        "fn f() -> u8 { return \u{00E9}; }",
        "",
        "fn",
        "fn f(",
        "fn f() -> u8 {",
        "fn f() -> u8 { return 1u8; ",
        "struct S {",
        "test \"unterminated",
        "/* unterminated",
        "fn f() -> [u8; ] { return 0u8; }",
        "fn f() -> u8 { for i in 0.. { } return 1u8; }",
    ];
    for src in cases {
        match compile(src) {
            Ok(_) => {}
            Err(diags) => {
                assert!(!diags.is_empty());
                for d in &diags {
                    // Rendering must not panic on any span the checker produced.
                    let _ = d.render("<src>", src);
                }
            }
        }
    }
}

#[test]
fn comment_with_non_ascii_does_not_shift_later_spans() {
    let src = "// \u{00E9}\nfn f() -> u8 {\n    return missing;\n}\n";
    let err = compile_errors(src);
    assert!(
        err.contains("<src>:3:12"),
        "column must count characters: {err}"
    );
}

#[test]
fn shadowing_in_an_inner_block_is_allowed() {
    assert_tests_pass(
        r#"
        fn f() -> u8 {
            let x = 1u8;
            {
                let x = 2u8;
                if x != 2u8 { return 0u8; }
            }
            return x;
        }
        test "shadow" { assert(f() == 1u8); }
    "#,
    );
}

#[test]
fn bitwise_binds_tighter_than_comparison() {
    assert_tests_pass(
        r#"
        test "precedence" {
            // (1 & 3) == 1, not 1 & (3 == 1)
            assert((1u8 & 3u8) == 1u8);
            assert(1u8 + 2u8 * 3u8 == 7u8);
            assert(1u8 << 2u8 + 1u8 == 8u8);
        }
    "#,
    );
}

#[test]
fn struct_cycle_through_zero_length_array_rejected() {
    let err = compile_errors("struct S { xs: [S; 0] }\nfn f() -> u8 { return 1u8; }");
    assert!(err.contains("recursive struct"), "{err}");
}

#[test]
fn slice_with_reversed_bounds_traps() {
    let results = run_ok(
        r#"
        fn rev(b: bytes) -> bytes { return b[2..1]; }
        test "reversed slice traps" { assert(len(rev(b"\x01\x02\x03")) == 0u64); }
    "#,
    );
    assert!(
        matches!(results[0].1, Outcome::Trap { .. }),
        "{:?}",
        results[0].1
    );
}

#[test]
fn test_blocks_cannot_call_tests() {
    let err = compile_errors("test \"a\" { }\ntest \"b\" { a(); }");
    assert!(err.contains("unknown function `a`"), "{err}");
}

// ---- regressions: duplicate items and memory accounting -------------------

#[test]
fn duplicate_struct_is_a_diagnostic_not_a_panic() {
    // A rejected duplicate definition must not shift the AST -> IR struct
    // mapping (previously an out-of-bounds index panic in the checker).
    let err =
        compile_errors("struct S { a: u8 }\nstruct S { b: u8 }\nfn f() -> u8 { return 1u8; }");
    assert!(err.contains("duplicate definition of `S`"), "{err}");
    // The surviving definition still resolves normally on its own.
    assert_tests_pass(
        r#"
        struct S { a: u8 }
        test "struct is usable" { assert(S { a: 3u8 }.a == 3u8); }
    "#,
    );
}

#[test]
fn duplicate_const_and_fn_are_diagnostics_not_panics() {
    let err = compile_errors("const K: u8 = 1;\nconst K: u8 = 2;");
    assert!(err.contains("duplicate definition of `K`"), "{err}");
    let err = compile_errors("fn f() -> u8 { return 1u8; }\nfn f() -> u8 { return 2u8; }");
    assert!(err.contains("duplicate definition of `f`"), "{err}");
    // A duplicate struct field is also a diagnostic, not an index panic.
    let err = compile_errors("struct P { a: u8, a: u8 }\nfn f() -> u8 { return 1u8; }");
    assert!(err.contains("duplicate field `a`"), "{err}");
}

#[test]
fn empty_bytes_repeat_is_charged_per_element() {
    // `[b""; N]` used to charge zero words while allocating N elements, so a
    // tiny memory cap was silently exceeded without a MemoryLimit outcome.
    let src = r#"
        fn build(n: u64) -> [bytes; 4096] {
            let a: [bytes; 4096] = [b""; 4096];
            return a;
        }
        test "many empty elements" {
            let a = build(1u64);
            assert(len(a) == 4096u64);
        }
    "#;
    let program = compile(src).unwrap();
    let opts = InterpOptions {
        mem_bytes: 1024,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "MemoryLimit"),
        other => panic!("expected a MemoryLimit trap, got {other:?}"),
    }
}

#[test]
fn aggregate_local_reads_are_charged() {
    // Repeatedly copying an aggregate through a local must consume the memory
    // budget, not clone for free.
    let src = r#"
        fn churn(n: u64) -> u64 {
            let big: [u64; 256] = [7u64; 256];
            let mut acc: u64 = 0;
            for i in 0..n {
                let copy = big;
                acc = acc + copy[0];
            }
            return acc;
        }
        test "copies are charged" { assert(churn(1000u64) == 7000u64); }
    "#;
    let program = compile(src).unwrap();
    let opts = InterpOptions {
        mem_bytes: 4096,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "MemoryLimit"),
        other => panic!("expected a MemoryLimit trap, got {other:?}"),
    }
    // With the default budget the same program completes.
    let ok = run_tests(&program, &InterpOptions::default());
    assert!(
        matches!(ok[0].outcome, Outcome::Ok { .. }),
        "{:?}",
        ok[0].outcome
    );
}
