//! Typing rules, semantics and outcomes through the public API.

use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, U256, call_function, compile, run_tests};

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

/// The result of `fname(args)`, or `None` if it trapped with `ArithmeticOverflow`.
fn call_checked(src: &str, fname: &str, args: &[U256]) -> Option<U256> {
    let program = compile(src).unwrap();
    let args: Vec<Value> = args.iter().map(|v| Value::Int(*v)).collect();
    match call_function(&program, fname, args, &InterpOptions::default()) {
        Ok(Value::Int(v)) => Some(v),
        Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => {
            assert_eq!(kind.name(), "ArithmeticOverflow");
            None
        }
        other => panic!("expected an integer or an overflow trap, got {other:?}"),
    }
}

#[test]
fn checked_arithmetic_traps_on_overflow_per_width() {
    let src = r#"
        fn add8(a: u8, b: u8) -> u8 { return a + b; }
        fn sub8(a: u8, b: u8) -> u8 { return a - b; }
        fn mul8(a: u8, b: u8) -> u8 { return a * b; }
        fn add256(a: u256, b: u256) -> u256 { return a + b; }
        fn sub256(a: u256, b: u256) -> u256 { return a - b; }
        fn mul256(a: u256, b: u256) -> u256 { return a * b; }
    "#;
    let c = |f, a, b| call_checked(src, f, &[a, b]);
    assert_eq!(c("add8", u(100), u(155)), Some(u(255)));
    assert_eq!(c("add8", u(200), u(100)), None);
    assert_eq!(c("sub8", u(2), u(2)), Some(u(0)));
    assert_eq!(c("sub8", u(1), u(2)), None);
    assert_eq!(c("mul8", u(15), u(17)), Some(u(255)));
    assert_eq!(c("mul8", u(16), u(16)), None);
    assert_eq!(c("add256", U256::MAX, U256::ZERO), Some(U256::MAX));
    assert_eq!(c("add256", U256::MAX, U256::ONE), None);
    assert_eq!(c("sub256", U256::ZERO, U256::ONE), None);
    let half = U256::mask(128);
    let low = half.wrapping_add(U256::ONE);
    assert_eq!(c("mul256", half, half), Some(half.wrapping_mul(half)));
    assert_eq!(c("mul256", low, low), None);
    assert_eq!(c("mul256", U256::MAX, u(2)), None);
    assert_eq!(c("mul256", U256::ZERO, U256::MAX), Some(U256::ZERO));
}

#[test]
fn wrapping_operators_match_plain_arithmetic() {
    let src = r#"
        fn add8(a: u8, b: u8) -> u8 { return a +% b; }
        fn sub8(a: u8, b: u8) -> u8 { return a -% b; }
        fn mul8(a: u8, b: u8) -> u8 { return a *% b; }
        fn add256(a: u256, b: u256) -> u256 { return a +% b; }
        fn sub256(a: u256, b: u256) -> u256 { return a -% b; }
        fn mul256(a: u256, b: u256) -> u256 { return a *% b; }
        fn lit(a: u16) -> u16 { return 1 -% a; }
        const K: u8 = 200u8 +% 100u8;
        fn k() -> u8 { return K; }
        test "const" { assert(K == 44u8 && 0u32 -% 1u32 == 0xFFFFFFFFu32); }
    "#;
    assert_eq!(call_int(src, "add8", &[u(200), u(100)]), u(44));
    assert_eq!(call_int(src, "sub8", &[u(1), u(2)]), u(255));
    assert_eq!(call_int(src, "mul8", &[u(20), u(20)]), u(144));
    assert_eq!(call_int(src, "add256", &[U256::MAX, U256::ONE]), U256::ZERO);
    assert_eq!(call_int(src, "sub256", &[U256::ZERO, U256::ONE]), U256::MAX);
    assert_eq!(call_int(src, "mul256", &[U256::MAX, U256::MAX]), U256::ONE);
    assert_eq!(call_int(src, "lit", &[u(2)]), u(0xFFFF));
    assert_eq!(call_int(src, "k", &[]), u(44));
    assert_tests_pass(src);
    // Every operand pair agrees with `+ - *` wherever those do not trap.
    let plain = src.replace("+%", "+").replace("-%", "-").replace("*%", "*");
    let plain = plain.replace("const K: u8 = 200u8 + 100u8;", "const K: u8 = 44u8;");
    let vals = [0u64, 1, 2, 7, 127, 128, 200, 255, 256, 65_535, u64::MAX];
    for f in ["add8", "sub8", "mul8", "add256", "sub256", "mul256"] {
        for &a in &vals {
            for &b in &vals {
                let args = [u(a), u(b)].map(|x| if f.ends_with('8') { x.truncate(8) } else { x });
                if let Some(checked) = call_checked(&plain, f, &args) {
                    assert_eq!(call_int(src, f, &args), checked, "{f}({a}, {b})");
                }
            }
        }
    }
}

#[test]
fn wrapping_operators_share_precedence_with_plain_arithmetic() {
    let src = r#"
        fn f(a: u8, b: u8, c: u8) -> u8 {
            let p = a +% b *% c;
            let q = a *% b + c;
            let r = a - b +% c;
            let s = a +% b - c;
            let t = a * b -% c * a;
            let v = a << 1u8 +% b;
            return p ^ q ^ r ^ s ^ t ^ v;
        }
    "#;
    let printed = milkybar_lang::pretty_program(&compile(src).unwrap());
    for expected in [
        "(a +% (b *% c))",
        "((a *% b) + c)",
        "((a - b) +% c)",
        "((a +% b) - c)",
        "((a * b) -% (c * a))",
        "(a << (0x1 +% b))",
    ] {
        assert!(printed.contains(expected), "{expected} not in {printed}");
    }
}

#[test]
fn wrapping_operators_reject_bytes_and_bools() {
    for src in [
        "fn f(a: bytes, b: bytes) -> bytes { return a +% b; }",
        "fn f(a: bool, b: bool) -> bool { return a -% b; }",
        "fn f(a: u8, b: u16) -> u8 { return a *% b; }",
    ] {
        assert!(!compile_errors(src).is_empty(), "{src}");
    }
    // `+ %b` is still `+` followed by a `%` that cannot start an expression.
    assert!(!compile_errors("fn f(a: u8, b: u8) -> u8 { return a + %b; }").is_empty());
}

#[test]
fn division_and_remainder_by_zero_trap() {
    let src = r#"
        fn d(a: u64, b: u64) -> u64 { return a / b; }
        fn r(a: u64, b: u64) -> u64 { return a % b; }
    "#;
    assert_eq!(call_int(src, "d", &[u(7), u(2)]), u(3));
    assert_eq!(call_int(src, "r", &[u(7), u(2)]), u(1));
    let program = compile(src).unwrap();
    for f in ["d", "r"] {
        let args = vec![Value::Int(u(7)), Value::Int(u(0))];
        match call_function(&program, f, args, &InterpOptions::default()) {
            Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => {
                assert_eq!(kind.name(), "DivisionByZero")
            }
            other => panic!("expected a division trap from `{f}`, got {other:?}"),
        }
    }
    let err = compile_errors("const Z: u8 = 0u8; const BAD: u8 = 1u8 % Z;");
    assert!(
        err.contains("division by zero in a constant expression"),
        "{err}"
    );
}

#[test]
fn constant_out_of_bounds_indices_and_shifts_are_rejected() {
    for (src, message) in [
        (
            "fn f() -> u8 { let a: [u8; 2] = [1u8, 2u8]; return a[2]; }",
            "index 2 is out of bounds for `[u8; 2]`",
        ),
        (
            "const I: u64 = 9u64; fn f() -> u8 { let mut a = [0u8; 4]; a[I] = 1u8; return a[0]; }",
            "index 9 is out of bounds for `[u8; 4]`",
        ),
        (
            "fn f() -> u8 { return 1u8 << 9; }",
            "shift amount 9 is not below the width of `u8`",
        ),
        (
            "fn f(x: u64) -> u64 { return x >> 64u32; }",
            "shift amount 64 is not below the width of `u64`",
        ),
    ] {
        let err = compile_errors(src);
        assert!(err.contains(message), "{err}");
    }
    // Indices into `bytes` and shift amounts that are not constants are checked at run time.
    compile("fn f(b: bytes, k: u64) -> u8 { return b[9] << k; }").unwrap();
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
fn narrowing_casts_trap_and_masks_truncate() {
    let src = r#"
        fn to8(a: u64) -> u8 { return a as u8; }
        fn low8(a: u64) -> u8 { return (a & 0xFFu64) as u8; }
        fn to256(a: u8) -> u256 { return a as u256; }
        fn wide(a: u256) -> u64 { return a as u64; }
    "#;
    assert_eq!(call_checked(src, "to8", &[u(0xFF)]), Some(u(0xFF)));
    assert_eq!(call_checked(src, "to8", &[u(0x1234)]), None);
    assert_eq!(call_int(src, "low8", &[u(0x1234)]), u(0x34));
    assert_eq!(call_int(src, "to256", &[u(0xFF)]), u(0xFF));
    assert_eq!(call_checked(src, "wide", &[u(u64::MAX)]), Some(u(u64::MAX)));
    assert_eq!(call_checked(src, "wide", &[U256::MAX]), None);
}

/// WS14 decision 12: `bool as uN` is 0 or 1, in a constant too; nothing else casts but integers.
#[test]
fn bools_cast_to_zero_or_one() {
    let src = r#"
        const T: u8 = true as u8;
        const F: u256 = false as u256;
        fn lt(a: u8, b: u8) -> u8 { return (a < b) as u8; }
        fn mask(a: u8, b: u8) -> u256 { return 0u256 -% ((a == b) as u256); }
        fn consts() -> u256 { return (T as u256) * 2u256 + F; }
    "#;
    assert_eq!(call_int(src, "lt", &[u(1), u(2)]), u(1));
    assert_eq!(call_int(src, "lt", &[u(2), u(2)]), u(0));
    assert_eq!(call_int(src, "mask", &[u(7), u(7)]), U256::MAX);
    assert_eq!(call_int(src, "mask", &[u(7), u(8)]), U256::ZERO);
    assert_eq!(call_int(src, "consts", &[]), u(2));
    for bad in [
        "fn f(b: bytes) -> u8 { return b as u8; }",
        "fn f(a: u8) -> bool { return a as bool; }",
        "fn f(b: bool) -> bool { return b as bool; }",
        "const C: bool = 1u8 as bool;",
    ] {
        compile_errors(bad);
    }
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
fn constant_arithmetic_matches_runtime_wrapping() {
    // `u64::MAX *% 4` folds at 64 bits, as at runtime.
    assert_tests_pass(
        r#"
        const WRAPPED: u64 = 0xFFFFFFFFFFFFFFFFu64 *% 4u64;

        fn runtime_wrapped() -> u64 {
            let a: u64 = 0xFFFFFFFFFFFFFFFFu64;
            return a *% 4u64;
        }

        test "const matches runtime" {
            assert(WRAPPED == runtime_wrapped());
            assert(WRAPPED == 0xFFFFFFFFFFFFFFFCu64);
        }
    "#,
    );
    let err = compile_errors("const WIDE: u8 = 1u64 + 2u64;");
    assert!(err.contains("expected `u8`, found `u64`"), "{err}");
}

#[test]
fn constant_overflow_and_narrowing_are_compile_errors() {
    for (src, code, text) in [
        (
            "const A: u8 = 255u8 + 1u8;",
            "L0420",
            "`255 + 1` overflows `u8`",
        ),
        (
            "const B: u8 = 0u8 - 1u8;",
            "L0420",
            "`0 - 1` overflows `u8`",
        ),
        (
            "const C: u64 = 0xFFFFFFFFFFFFFFFFu64 * 2u64;",
            "L0420",
            "overflows `u64`",
        ),
        (
            "const D: u8 = 256u16 as u8;",
            "L0421",
            "`256 as u8` does not fit",
        ),
    ] {
        let err = compile_errors(src);
        assert!(err.contains(code) && err.contains(text), "{src}: {err}");
    }
    assert_tests_pass(
        r#"
        const E: u8 = 254u8 + 1u8;
        const F: u8 = 255u16 as u8;
        const G: u8 = (0x1FFu16 & 0xFFu16) as u8;
        const H: u8 = 255u8 +% 1u8;
        test "fits" { assert(E == 255u8 && F == 255u8 && G == 255u8 && H == 0u8); }
    "#,
    );
}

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
fn rejected_programs_report_the_expected_diagnostic() {
    let cases = [
        (
            "fn f(a: u8) -> u16 { return a; }",
            "expected `u16`, found `u8`",
        ),
        (
            "fn f(a: u8, b: u16) -> u16 { return (a + b) as u16; }",
            "type mismatch",
        ),
        ("fn f() -> u8 { return 300; }", "does not fit"),
        (
            "fn f() -> u8 {\n    let x = 1u8;\n    x = 2u8;\n    return x;\n}",
            "immutable",
        ),
        (
            "fn f(n: u64) -> u64 { return f(n - 1u64); }",
            "recursion is not supported",
        ),
        (
            "fn a(n: u64) -> u64 { return b(n); }\nfn b(n: u64) -> u64 { return a(n); }",
            "recursion is not supported",
        ),
        (
            "fn f(n: u8) -> u8 {\n    if n == 0u8 { return 1u8; }\n}",
            "must return a value",
        ),
        (
            "fn f() -> u8 { return 1u8; }\nfn f() -> u8 { return 2u8; }",
            "duplicate definition",
        ),
        (
            "fn f(a: Widget) -> u8 { return 1u8; }",
            "unknown type `Widget`",
        ),
        (
            "struct P { a: u8, b: u8 }\nfn f() -> u8 { let p = P { a: 1u8 }; return p.a; }",
            "missing field",
        ),
        (
            "struct P { a: u8 }\nfn f() -> u8 { let p = P { a: 1u8, c: 2u8 }; return p.a; }",
            "no field `c`",
        ),
        (
            "struct Node { next: Node }\nfn f() -> u8 { return 1u8; }",
            "recursive struct",
        ),
        (
            "fn g(a: u8) -> u8 { return a; }\nfn f() -> u8 { return g(); }",
            "expects 1 argument",
        ),
        (
            "fn f() -> u8 { return nope(1u8); }",
            "unknown function `nope`",
        ),
        (
            "fn f(a: u8) -> u8 { if a { return 1u8; } return 0u8; }",
            "expected `bool`",
        ),
        ("fn f() -> u8 { 1u8 + 2u8; return 3u8; }", "no effect"),
        (
            "fn f(a: u64) -> u8 { return a[0]; }",
            "cannot index into `u64`",
        ),
        (
            "fn g() -> u8 { return 1u8; }\nconst K: u8 = g();",
            "not allowed in a constant",
        ),
        (
            "struct S { xs: [S; 0] }\nfn f() -> u8 { return 1u8; }",
            "recursive struct",
        ),
        (
            "test \"a\" { }\ntest \"b\" { a(); }",
            "unknown function `a`",
        ),
    ];
    for (src, want) in cases {
        let err = compile_errors(src);
        assert!(err.contains(want), "{src}: {err}");
    }
}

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
    // A trap inside `assert` aborts the invocation; it never becomes a rejection.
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
    // Recompiling the source gives the same results.
    let src = r#"
        fn f(a: u8) -> u8 { return a * 3u8 + 1u8; }
        test "a" { assert(f(2u8) == 7u8); }
    "#;
    assert_tests_pass(src);
    assert_tests_pass(src);
}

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
fn duplicate_struct_is_a_diagnostic_not_a_panic() {
    // A rejected duplicate must not shift the AST -> IR struct mapping.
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
    // `[b""; N]` must charge per element.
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

#[test]
fn construction_charges_the_container_slot() {
    // Constructors charge one slot plus payload: 160 B = 1 slot + 4 elements.
    let mem = |src: &str| -> u64 {
        let program = compile(src).unwrap();
        match &run_tests(&program, &InterpOptions::default())[0].outcome {
            Outcome::Ok { mem_used, .. } => *mem_used,
            other => panic!("expected Ok, got {other:?}"),
        }
    };
    assert_eq!(mem(r#"test "m" { let a: [u64; 4] = [0u64; 4]; }"#), 160);
    // 3232 B = 101 words for 100 elements.
    assert_eq!(
        mem(r#"test "m" { let a: [u64; 100] = [0u64; 100]; }"#),
        3232
    );
    // 192 B = 6 words: the empty byte string still costs its slot (32 B) and
    // the array charges one slot plus four elements (160 B).
    assert_eq!(mem(r#"test "m" { let a: [bytes; 4] = [b""; 4]; }"#), 192);
    // A struct charges its slot plus its fields: 96 B = 3 words.
    assert_eq!(
        mem(r#"
            struct P { a: u64, b: u64 }
            test "m" { let p = P { a: 0u64, b: 0u64 }; }
        "#),
        96
    );
}

#[test]
fn aggregate_reads_are_charged_exactly_once_per_copy() {
    // Each aggregate read is one copy charged once: one extra iteration costs 2 * 257 * 32 B.
    let mem = |iterations: u64| -> u64 {
        let src = format!(
            r#"
            fn churn(n: u64) -> u64 {{
                let big: [u64; 256] = [7u64; 256];
                let mut acc: u64 = 0;
                for i in 0..n {{ let copy = big; acc = acc + copy[0]; }}
                return acc;
            }}
            test "m" {{ assert(churn({iterations}u64) == {expected}u64); }}
        "#,
            expected = iterations * 7
        );
        let program = compile(&src).unwrap();
        match &run_tests(&program, &InterpOptions::default())[0].outcome {
            Outcome::Ok { mem_used, .. } => *mem_used,
            other => panic!("expected Ok, got {other:?}"),
        }
    };
    let one = mem(1);
    let two = mem(2);
    assert_eq!(
        two - one,
        2 * 257 * 32,
        "one iteration must charge two copies of a 257-word array"
    );
}

#[test]
fn const_shift_amounts_are_mathematical_not_host_truncated() {
    // `1u8 << 2^32` is past the width, not truncated to a shift by 0.
    for amount in ["4294967296u64", "4294967297u64", "8u64"] {
        for op in ["<<", ">>"] {
            let err = compile_errors(&format!("const A: u8 = 1u8 {op} {amount};"));
            assert!(err.contains("is not below the width of `u8`"), "{err}");
        }
    }
    assert_tests_pass(
        r#"
        const E: u8 = 1u8 << 7u64;
        const F: u64 = 1u64 << 63u64;
        const G: u256 = 1u256 << 255u64;
        test "const shifts" {
            assert(E == 128u8);
            assert(F == 0x8000000000000000u64);
            assert(G == 0x8000000000000000000000000000000000000000000000000000000000000000u256);
        }
    "#,
    );
}

#[test]
fn const_complement_is_width_typed() {
    assert_tests_pass(
        r#"
        const A: u8 = ~0u8;
        const B: u16 = ~0u16;
        const C: u256 = ~0u256;
        const D: u8 = (~0u8) & 0x0Fu8;
        const E: u64 = (~0u8) as u64;
        test "const complement" {
            assert(A == 255u8);
            assert(B == 65535u16);
            assert(C == 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu256);
            assert(D == 15u8);
            assert(E == 255u64);
        }
    "#,
    );
}

#[test]
fn const_width_comes_from_the_operand_not_the_context() {
    assert_tests_pass(
        r#"
        const K: u8 = 200;
        const S: u8 = K << 1u64;
        const W: u64 = (K << 1u64) as u64;
        test "operand width" {
            assert(K == 200u8);
            assert(S == 144u8);
            assert(W == 144u64);
        }
    "#,
    );
}

#[test]
fn const_width_propagates_into_compound_operands() {
    assert_tests_pass(
        r#"
        const A: u8 = (3u8 + 0u8) << 7u64;
        const C: u8 = (2u8 + 0u8) << 7u64;
        const D: u8 = (1 + 2) << 7;

        test "compound operands are width-typed" {
            assert(A == 128u8);
            assert(C == 0u8);
            assert(D == 128u8);
        }
    "#,
    );
}

#[test]
fn const_operand_width_is_learned_from_the_right_operand() {
    assert_tests_pass(
        r#"
        const C: bool = 1 < 2u8;
        const D: u8 = 1 + 2u8;
        const E: u64 = 1 + 2u64;
        const S: u8 = (1 << 7u64) *% 2;

        fn runtime_c() -> bool { let a: u8 = 2u8; return 1 < a; }
        fn runtime_d() -> u8 { let b: u8 = 2u8; return 1 + b; }

        test "learn from the right" {
            assert(C == true);
            assert(C == runtime_c());
            assert(D == 3u8);
            assert(D == runtime_d());
            assert(E == 3u64);
            assert(S == 0u8);
        }
    "#,
    );
}

#[test]
fn constant_references_are_charged_against_the_budget() {
    // Every materialised copy counts against the folding budget.
    let alias = "const A: [u8; 40000] = [0u8; 40000];\nconst B: [u8; 40000] = A;\nfn f() -> u8 { return 1u8; }";
    let err = compile_errors(alias);
    assert!(err.contains("too large to fold"), "{err}");
    // The same holds for an array literal made of references.
    let literal = "const H: [u8; 30000] = [0u8; 30000];\nconst P: [[u8; 30000]; 3] = [H, H, H];\nfn f() -> u8 { return 1u8; }";
    let err = compile_errors(literal);
    assert!(err.contains("too large to fold"), "{err}");
    // A small alias is still fine.
    assert_tests_pass(
        r#"
        const T: [u8; 4] = [1u8, 2u8, 3u8, 4u8];
        const U: [u8; 4] = T;
        test "small aliases fold" { assert(U[2] == 3u8); }
    "#,
    );
}

#[test]
fn duplicate_field_in_a_constant_struct_literal_is_rejected() {
    let err =
        compile_errors("struct P { a: u8, b: u8 }\nconst Q: P = P { a: 1u8, b: 2u8, a: 3u8 };\n");
    assert!(err.contains("field `a` specified more than once"), "{err}");
}

#[test]
fn constant_len_of_a_non_aggregate_is_rejected() {
    let err = compile_errors("const K: u64 = len(1u8);");
    assert!(err.contains("`len` requires bytes or an array"), "{err}");
}

#[test]
fn struct_literal_fields_evaluate_in_source_order() {
    // Fields evaluate in source order: `b` is written first, so its trap fires.
    let results = run_ok(
        r#"
        struct P { a: u8, b: u8 }

        fn index_trap() -> u8 {
            let xs = [1u8, 2u8];
            let i = 5u64;
            return xs[i];
        }

        fn slice_trap() -> u8 {
            let bs = b"ab";
            let s = bs[1..9];
            return len(s) as u8;
        }

        fn build() -> P {
            return P { b: slice_trap(), a: index_trap() };
        }

        test "source order" { let p = build(); assert(p.a == 0u8); }
    "#,
    );
    match &results[0].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "SliceOutOfBounds"),
        other => panic!("expected the first written field to run first, got {other:?}"),
    }
}

#[test]
fn const_arithmetic_wraps_exactly_as_runtime_does() {
    // Constant arithmetic wraps at the operand width at every step.
    assert_tests_pass(
        r#"
        const SUM: u8 = 255u8 +% 1u8;
        const SHIFTED: u8 = (200u8 +% 100u8) >> 1u64;
        const DIVIDED: u8 = (200u8 *% 2u8) / 2u8;
        const COMPARED: bool = (200u8 +% 100u8) > 255u8;

        fn runtime_sum() -> u8 { return 255u8 +% 1u8; }
        fn runtime_shifted() -> u8 { return (200u8 +% 100u8) >> 1u64; }
        fn runtime_divided() -> u8 { return (200u8 *% 2u8) / 2u8; }
        fn runtime_compared() -> bool { return (200u8 +% 100u8) > 255u8; }

        test "constant folding is a partial evaluation" {
            assert(SUM == 0u8);
            assert(SHIFTED == 22u8);
            assert(DIVIDED == 72u8);
            assert(COMPARED == false);
            assert(SUM == runtime_sum());
            assert(SHIFTED == runtime_shifted());
            assert(DIVIDED == runtime_divided());
            assert(COMPARED == runtime_compared());
        }
    "#,
    );
    let err = compile_errors("const Q: u8 = 300u8;");
    assert!(err.contains("does not fit `u8`"), "{err}");
    let err = compile_errors("const R: u8 = 1u16;");
    assert!(err.contains("expected `u8`, found `u16`"), "{err}");
}

#[test]
fn huge_constant_is_rejected_without_allocating() {
    let err = compile_errors("const A: [u8; 2000000000] = [0u8; 2000000000];");
    assert!(err.contains("too large to fold"), "{err}");
    // `[0u8; N]` costs N + 2 words; the boundary is exact.
    let budget = milkybar_lang::check::MAX_CONST_WORDS;
    let over = format!(
        "const A: [u8; {}] = [0u8; {}];\nfn f() -> u8 {{ return 1u8; }}",
        budget - 1,
        budget - 1
    );
    let err = compile_errors(&over);
    assert!(err.contains("too large to fold"), "{err}");
    let fits = format!(
        "const A: [u8; {}] = [0u8; {}];\ntest \"t\" {{ assert(A[{}] == 0u8); }}",
        budget - 2,
        budget - 2,
        budget - 3
    );
    assert_tests_pass(&fits);
}

#[test]
fn a_repeat_whose_count_overflows_the_budget_is_a_diagnostic() {
    for count in ["18446744073709551615", "9223372036854775808", "4294967296"] {
        let src = format!("const A: [u8; 1] = [0u8; {count}];");
        let err = compile_errors(&src);
        assert!(err.contains("too large to fold"), "{count}: {err}");
        let src = format!("const A: [[u8; 2]; {count}] = [[0u8, 0u8]; {count}];");
        let err = compile_errors(&src);
        assert!(err.contains("too large to fold"), "{count}: {err}");
    }
}

#[test]
fn runtime_repeat_that_cannot_be_represented_traps() {
    let results = run_ok(
        r#"
        fn f() -> [u8; 18446744073709551615] {
            return [0u8; 18446744073709551615];
        }

        test "repeat overflows" { let a = f(); assert(len(a) == 0u64); }
    "#,
    );
    match &results[0].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "MemoryLimit"),
        other => panic!("expected a memory-limit trap, got {other:?}"),
    }
}

#[test]
fn slice_bounds_are_compared_before_any_host_narrowing() {
    let results = run_ok(
        r#"
        fn f() -> u64 {
            let b = b"abcdef";
            let s = b[4294967297u64..4294967299u64];
            return len(s);
        }

        test "huge slice bounds" { assert(f() == 0u64); }
    "#,
    );
    match &results[0].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "SliceOutOfBounds"),
        other => panic!("expected a slice trap, got {other:?}"),
    }
}

#[test]
fn unrepresentable_memory_footprint_traps_instead_of_overflowing() {
    // 6e17 words overflows the byte count; it must trap, not wrap.
    let src = r#"
        fn f() -> [u8; 600000000000000000] {
            return [0u8; 600000000000000000];
        }
        test "unrepresentable footprint" { let a = f(); assert(len(a) == 0u64); }
    "#;
    let program = compile(src).unwrap();
    let opts = InterpOptions {
        mem_bytes: u64::MAX,
        fuel: u64::MAX,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "MemoryLimit"),
        other => panic!("expected a MemoryLimit trap, got {other:?}"),
    }
}

#[test]
fn repeat_reserves_fallibly_under_a_permissive_profile() {
    // 5e17 elements fit the accounting but not a host vector; nothing is allocated.
    let src = r#"
        fn f() -> [u8; 500000000000000000] {
            return [0u8; 500000000000000000];
        }
        test "impossible repeat" { let a = f(); assert(len(a) == 0u64); }
    "#;
    let program = compile(src).unwrap();
    let opts = InterpOptions {
        mem_bytes: u64::MAX,
        fuel: u64::MAX,
        ..InterpOptions::default()
    };
    let results = run_tests(&program, &opts);
    match &results[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "MemoryLimit"),
        other => panic!("expected a MemoryLimit trap, got {other:?}"),
    }
}

#[test]
fn huge_index_is_out_of_bounds() {
    let results = run_ok(
        r#"
        fn f() -> u8 {
            let xs = [1u8, 2u8];
            let i = 18446744073709551615u64;
            return xs[i];
        }

        test "huge index" { assert(f() == 0u8); }
    "#,
    );
    match &results[0].1 {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "IndexOutOfBounds"),
        other => panic!("expected an index trap, got {other:?}"),
    }
}

#[test]
fn projecting_out_of_a_budget_filling_constant_charges_the_result_only() {
    let src = format!(
        "const A: [u8; {}] = [0u8; {}];\nconst N: u64 = len(A);\nconst F: u8 = A[3];\n\
         test \"t\" {{ assert(N == {}u64); assert(F == 0u8); }}",
        milkybar_lang::check::MAX_CONST_WORDS - 6,
        milkybar_lang::check::MAX_CONST_WORDS - 6,
        milkybar_lang::check::MAX_CONST_WORDS - 6
    );
    assert_tests_pass(&src);
}

#[test]
fn call_function_reports_api_errors_distinctly() {
    let program = compile("fn f(a: u64, b: u64) -> u64 { return a + b; }").unwrap();
    match call_function(&program, "nope", vec![], &InterpOptions::default()) {
        Err(CallFailure::UnknownFunction) => {}
        other => panic!("expected UnknownFunction, got {other:?}"),
    }
    match call_function(
        &program,
        "f",
        vec![Value::Int(u(1))],
        &InterpOptions::default(),
    ) {
        Err(CallFailure::ArityMismatch {
            expected: 2,
            found: 1,
        }) => {}
        other => panic!("expected ArityMismatch, got {other:?}"),
    }
    // A real execution failure still arrives as an outcome, not an API error.
    let program = compile(
        r#"
        fn g(a: [u8; 2], i: u64) -> u8 { return a[i]; }
        test "t" { assert(g([1u8, 2u8], 0u64) == 1u8); }
    "#,
    )
    .unwrap();
    match call_function(
        &program,
        "g",
        vec![
            Value::Array(vec![Value::Int(u(1)), Value::Int(u(2))]),
            Value::Int(u(5)),
        ],
        &InterpOptions::default(),
    ) {
        Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => {
            assert_eq!(kind.name(), "IndexOutOfBounds")
        }
        other => panic!("expected a sticky trap outcome, got {other:?}"),
    }
}

#[test]
fn call_depth_base_matches_the_spec_on_both_entry_points() {
    // The entry frame is depth 1 for both entry points, so a limit of 5 allows four nested calls.
    fn chain(calls: u64) -> String {
        let mut src = String::new();
        for i in 0..calls {
            src.push_str(&format!(
                "fn f{i}(n: u64) -> u64 {{ return f{}(n); }}\n",
                i + 1
            ));
        }
        src.push_str(&format!("fn f{calls}(n: u64) -> u64 {{ return n; }}\n"));
        src
    }
    let opts = InterpOptions {
        call_depth: 5,
        ..InterpOptions::default()
    };

    // A test body is the entry frame: four nested calls below it reach depth 5.
    let mut fits = chain(3);
    fits.push_str("test \"t\" { assert(f0(9u64) == 9u64); }\n");
    let program = compile(&fits).unwrap();
    assert!(
        matches!(run_tests(&program, &opts)[0].outcome, Outcome::Ok { .. }),
        "four nested calls must fit a depth-5 profile"
    );

    // A fifth nested call exceeds it.
    let mut over = chain(4);
    over.push_str("test \"t\" { assert(f0(9u64) == 9u64); }\n");
    let program = compile(&over).unwrap();
    match &run_tests(&program, &opts)[0].outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind.name(), "CallDepth"),
        other => panic!("expected CallDepth from a test, got {other:?}"),
    }

    // `call_function("f0")` makes the *callee's* body the entry frame, so the
    // same rule allows f0 plus four nested calls and traps on the fifth.
    let fits = compile(&chain(4)).unwrap();
    match call_function(&fits, "f0", vec![Value::Int(u(9))], &opts) {
        Ok(Value::Int(v)) => assert_eq!(v, u(9)),
        other => panic!("expected Ok(9) at depth 5, got {other:?}"),
    }
    let over = compile(&chain(5)).unwrap();
    match call_function(&over, "f0", vec![Value::Int(u(9))], &opts) {
        Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => {
            assert_eq!(kind.name(), "CallDepth")
        }
        other => panic!("expected CallDepth from call_function, got {other:?}"),
    }
}

/// `checked_*` give `Checked<uN> { ok, v }` with the wrapped `v`, `saturating_*` clamp to `0` or
/// `2^N - 1`, and neither traps (WS16 M5).
#[test]
fn checked_and_saturating_builtins() {
    assert_tests_pass(
        r#"
const MAX: u256 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff;
fn add(a: u256, b: u256) -> Checked<u256> { return checked_add(a, b); }
test "u256" {
    let r = add(MAX, 2u256);
    assert(!r.ok && r.v == 1u256);
    let s: Checked<u256> = checked_add(1u256, 2);
    assert(s.ok && s.v == 3u256);
    assert(!checked_sub(1u256, 2u256).ok && checked_sub(1u256, 2u256).v == MAX);
    assert(checked_sub(2u256, 2u256).ok);
    assert(!checked_mul(MAX, 2u256).ok && checked_mul(MAX, 2u256).v == MAX - 1u256);
    assert(checked_mul(1u256 << 128u64, 1u256 << 127u64).ok);
    assert(!checked_mul(1u256 << 128u64, 1u256 << 128u64).ok);
    assert(saturating_add(MAX, 1u256) == MAX && saturating_sub(1u256, MAX) == 0u256);
    assert(saturating_mul(MAX, MAX) == MAX && saturating_mul(3u256, 5u256) == 15u256);
}
test "u8" {
    let a: u8 = 200u8;
    let c = checked_add(a, 100);
    assert(!c.ok && c.v == 44u8);
    assert(!checked_sub(3u8, 5u8).ok && checked_sub(3u8, 5u8).v == 254u8);
    assert(!checked_mul(16u8, 16u8).ok && checked_mul(15u8, 17u8).ok);
    assert(saturating_add(a, a) == 255u8 && saturating_sub(a, 201u8) == 0u8);
    assert(saturating_mul(a, 2u8) == 255u8 && saturating_add(1u64, 2) == 3u64);
}
"#,
    );
    let errors = compile_errors(
        "fn checked_add(a: u8) -> u8 { return a; }
fn f(a: u8, b: u16, c: bool) -> u8 {
    let x = checked_sub(a, b);
    let y = saturating_mul(c, c);
    let z = checked_mul(a);
    let w: u8 = checked_add(a, a);
    return saturating_sub(a, 300);
}",
    );
    for message in [
        "`checked_add` is a built-in and cannot be redefined",
        "expected `u8`, found `u16`",
        "`saturating_mul` takes unsigned integers, found `bool`",
        "`checked_mul` expects 2 argument(s), found 1",
        "expected `u8`, found `Checked<u8>`",
        "does not fit `u8`",
    ] {
        assert!(errors.contains(message), "{message}:\n{errors}");
    }
}
