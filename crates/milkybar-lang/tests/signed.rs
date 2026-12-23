#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::ir::{Bound, Expr, Stmt};
use milkybar_lang::property::{Case, Domain, End, describe};
use milkybar_lang::value::Value;
use milkybar_lang::{
    Bits, CallFailure, InterpOptions, Outcome, TrapKind, Type, U256, call_function, pretty_program,
    secrecy,
};

fn errors(src: &str) -> Vec<(&'static str, String)> {
    let found = compile(&unmarked(src)).err().unwrap_or_default();
    assert_places(src, &found);
    found.into_iter().map(|d| (d.code, d.message)).collect()
}

fn only_error(src: &str) -> (&'static str, String) {
    let mut errors = errors(src);
    assert_eq!(errors.len(), 1, "{src}: {errors:?}");
    errors.remove(0)
}

fn result(ty: &str, body: &str) -> Result<String, TrapKind> {
    let src = format!("fn f() -> {ty} {{ {body} }}");
    let program = compile(&src).unwrap_or_else(|errors| panic!("{src}: {errors:?}"));
    match call_function(&program, "f", Vec::new(), &InterpOptions::default()) {
        Ok(Value::Int(word)) => Ok(program.funcs[0].ret.int().unwrap().value(word).to_string()),
        Ok(Value::Bool(b)) => Ok(b.to_string()),
        Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => Err(kind),
        other => panic!("{src}: {other:?}"),
    }
}

const RANGES: [(&str, &str, &str); 6] = [
    ("i8", "128", "127"),
    ("i16", "32768", "32767"),
    ("i32", "2147483648", "2147483647"),
    ("i64", "9223372036854775808", "9223372036854775807"),
    (
        "i128",
        "170141183460469231731687303715884105728",
        "170141183460469231731687303715884105727",
    ),
    (
        "i256",
        "57896044618658097711785492504343953926634992332820282019728792003956564819968",
        "57896044618658097711785492504343953926634992332820282019728792003956564819967",
    ),
];

#[test]
fn every_width_has_the_same_edges_in_constants_and_at_run_time() {
    for (ty, min, max) in RANGES {
        let unsigned = ty.replace('i', "u");
        for (constant, body) in [
            (format!("-{min} - 1"), "return min - 1;"),
            (format!("{max} + 1"), "return max + 1;"),
            (format!("-(-{min}{ty})"), "return -min;"),
            (format!("-{min} / -1"), "return min / -1;"),
            (format!("-{min} * -1"), "return min * -1;"),
        ] {
            let found = only_error(&format!("const C: {ty} = «{constant}»;"));
            assert_eq!(found.0, "L0420", "{constant}: {found:?}");
            let body = format!("let min = -{min}{ty}; let max = {max}{ty}; {body}");
            assert_eq!(result(ty, &body), Err(TrapKind::ArithmeticOverflow));
        }
        let cast = format!("const C: {unsigned} = «-1{ty} as {unsigned}»;");
        assert_eq!(only_error(&cast).0, "L0421");
        let cast = format!("let x = -1{ty}; return x as {unsigned};");
        assert_eq!(result(&unsigned, &cast), Err(TrapKind::ArithmeticOverflow));
        for (operation, value) in [("% -1", "0"), ("-% 1", max)] {
            let folded =
                format!("const C: {ty} = -{min} {operation}; fn g() -> {ty} {{ return C; }}");
            let program = compile(&folded).unwrap();
            let expected = U256::parse(value, 10).unwrap();
            let run = call_function(&program, "g", Vec::new(), &InterpOptions::default());
            assert_eq!(run.unwrap(), Value::Int(expected), "{folded}");
            let body = format!("let min = -{min}{ty}; return min {operation};");
            assert_eq!(result(ty, &body), Ok(value.to_string()));
        }
    }
}

#[test]
fn a_literal_covers_exactly_the_range_of_its_type() {
    for (ty, min, max) in RANGES {
        for (literal, shown) in [
            (format!("-{min}"), format!("-{min}")),
            (format!("-{min}{ty}"), format!("-{min}")),
            (max.to_string(), max.to_string()),
            (format!("{max}{ty}"), max.to_string()),
            ("-0".to_string(), "0".to_string()),
        ] {
            assert_eq!(result(ty, &format!("return {literal};")), Ok(shown));
        }
        let (code, message) = only_error(&format!("fn f() -> {ty} {{ return «{min}»; }}"));
        assert_eq!(code, "L0205", "{message}");
        let above = format!("{}9", &min[..min.len() - 1]);
        let src = format!("fn f() -> {ty} {{ return «-{above}»; }}");
        assert_eq!(
            only_error(&src),
            (
                "L0205",
                format!("integer literal -{above} does not fit `{ty}`")
            )
        );
    }
}

#[test]
fn an_unsuffixed_literal_takes_its_sign_from_the_context() {
    for (ty, body, value) in [
        ("i8", "let x: i8 = 5; return -3 + x;", "2"),
        ("i8", "let x: i8 = 5; return x * -3;", "-15"),
        ("i16", "return -300 - 5;", "-305"),
        ("bool", "let x: i64 = -1; return -2 < x;", "true"),
        ("bool", "let x: i64 = -1; return x == -1;", "true"),
        ("i32", "let xs = [-1i32, 2, -3]; return xs[2u8];", "-3"),
        ("i8", "let xs: [i8; 3] = [-7; 3]; return xs[1u8];", "-7"),
    ] {
        assert_eq!(result(ty, body), Ok(value.to_string()), "{body}");
    }
    let field = "field F = 17; fn f(y: F) -> bool { return -3 + y == -4 * y; }";
    assert_eq!(errors(field), []);
    let (code, message) = only_error("fn f() -> bool { let x = «-5»; return true; }");
    assert_eq!(code, "L0204");
    assert_eq!(
        message,
        "unary `-` requires a signed integer or a field operand"
    );
    let (code, _) = only_error("fn f(x: u8) -> bool { return x == «-5»; }");
    assert_eq!(code, "L0204");
}

#[test]
fn the_operators_of_other_types_are_refused() {
    let signed = |op: &str| format!("`{op}` is not defined on the signed type `i8`");
    for (expression, message) in [
        ("«x << 1u8»", signed("<<")),
        ("«x >> 1u8»", signed(">>")),
        ("«x & x»", signed("&")),
        ("«x | x»", signed("|")),
        ("«1 ^ x»", signed("^")),
        ("«~x»", signed("~")),
        (
            "«1u8 << x»",
            "shift amount must be an unsigned integer".into(),
        ),
        ("[1u8][«x»]", "index must be an unsigned integer".into()),
        (
            "«x + 1u8»",
            "type mismatch: `+` operands are `i8` and `u8`".into(),
        ),
        (
            "«x + 1i16»",
            "type mismatch: `+` operands are `i8` and `i16`".into(),
        ),
        (
            "x == «1u8»",
            "type mismatch: expected `i8`, found `u8`".into(),
        ),
        (
            "«checked_add(x, x)»",
            "`checked_add` takes unsigned integers, found `i8`".into(),
        ),
        (
            "«saturating_sub(x, x)»",
            "`saturating_sub` takes unsigned integers, found `i8`".into(),
        ),
        (
            "«select(true, x, x)»",
            "`select` chooses between unsigned integers, `bool` values or field values, found `i8`"
                .into(),
        ),
    ] {
        let src = format!("fn f(x: i8) -> bool {{ let y = {expression}; return true; }}");
        assert_eq!(only_error(&src), ("L0204", message), "{expression}");
    }
    let field = "field F = 17; fn f(x: i8, y: F) -> bool { let z = «y + x»; return true; }";
    assert_eq!(only_error(field).0, "L0423");
}

#[test]
fn a_constant_is_folded_with_the_rules_of_execution() {
    let folded = |ty: &str, value: &str| {
        let src = format!("const C: {ty} = {value}; fn f() -> {ty} {{ return C; }}");
        let program = compile(&src).unwrap_or_else(|errors| panic!("{src}: {errors:?}"));
        match call_function(&program, "f", Vec::new(), &InterpOptions::default()) {
            Ok(Value::Int(word)) => program.funcs[0].ret.int().unwrap().value(word).to_string(),
            Ok(Value::Bool(b)) => b.to_string(),
            other => panic!("{src}: {other:?}"),
        }
    };
    for (ty, expression, value) in [
        ("i8", "-128", "-128"),
        ("i8", "-7 / 2", "-3"),
        ("i8", "7 / -2", "-3"),
        ("i8", "-7 % 2", "-1"),
        ("i8", "7 % -2", "1"),
        ("i8", "-128 % -1", "0"),
        ("i8", "-128 -% 1", "127"),
        ("i8", "127 +% 1", "-128"),
        ("i8", "-128 *% -1", "-128"),
        ("i8", "-(-127i8)", "127"),
        ("bool", "-1i8 < 0", "true"),
        ("bool", "-128i8 >= 127", "false"),
        ("i16", "-128i8 as i16", "-128"),
        ("i8", "-128i256 as i8", "-128"),
        ("i8", "true as i8", "1"),
        ("u8", "127i8 as u8", "127"),
    ] {
        assert_eq!(folded(ty, expression), value, "{expression}");
        assert_eq!(
            result(ty, &format!("return {expression};")),
            Ok(value.into())
        );
    }
    for (ty, expression, code, message) in [
        ("i8", "127 + 1", "L0420", "`127 + 1` overflows `i8`"),
        ("i8", "-128 - 1", "L0420", "`-128 - 1` overflows `i8`"),
        ("i8", "-128 / -1", "L0420", "`-128 / -1` overflows `i8`"),
        ("i8", "-(-128i8)", "L0420", "`0 - -128` overflows `i8`"),
        ("i8", "1 / 0", "L0206", "division by zero"),
        ("u8", "-1i8 as u8", "L0421", "`-1 as u8` does not fit"),
        ("i8", "128u8 as i8", "L0421", "`128 as i8` does not fit"),
        ("i8", "1 << 2", "L0204", "`<<` is not defined on the signed"),
        ("i8", "~1", "L0204", "`~` is not defined on the signed"),
    ] {
        let found = only_error(&format!("const C: {ty} = «{expression}»;"));
        assert_eq!(found.0, code, "{expression}: {found:?}");
        assert!(found.1.starts_with(message), "{expression}: {found:?}");
    }
}

#[test]
fn a_signed_constant_is_no_size_and_no_modulus() {
    let (code, message) = only_error("const N: i8 = 4; fn f(x: [u8; «N»]) -> u8 { return x[0]; }");
    assert_eq!(code, "L0204");
    assert_eq!(
        message,
        "array length must be an unsigned integer, found an `i8`"
    );
    let found = errors("const M: i16 = 17; field «F» = M; fn f(x: F) -> F { return x; }");
    assert_eq!(found[0].0, "L0426", "{found:?}");
}

#[test]
fn a_secret_reaches_no_trap() {
    let codes = |body: &str| -> Vec<_> {
        let src = format!("fn f(x: secret i8, y: secret u8) -> bool {{ {body} return true; }}");
        let program = compile(&unmarked(&src)).unwrap_or_else(|errors| panic!("{src}: {errors:?}"));
        let found = secrecy::check(&program);
        assert_places(&src, &found);
        found.iter().map(|d| d.code).collect()
    };
    for (body, code) in [
        ("let z = «x + 1»;", "L0422"),
        ("let z = «x - 1»;", "L0422"),
        ("let z = «x * 1»;", "L0422"),
        ("let z = «-x»;", "L0422"),
        ("let z = «x as u8»;", "L0422"),
        ("let z = «x as u256»;", "L0422"),
        ("let z = «(x as i16) as i8»;", "L0422"),
        ("let z = «y as i8»;", "L0422"),
        ("let z = «x» / 2;", "L0404"),
        ("let z = 2 % «x»;", "L0404"),
        ("let z = «x < 0»;", "L0405"),
    ] {
        assert_eq!(codes(body), [code], "{body}");
    }
    for body in [
        "let z = x +% 1;",
        "let z = 0 -% x;",
        "let z = x *% x;",
        "let z = x as i16;",
        "let z = y as i16;",
        "let z = (y & 127) as i8;",
        "let z = x == 1;",
    ] {
        assert_eq!(codes(body), [""; 0], "{body}");
    }
}

#[test]
fn bounds_never_hide_a_sign() {
    let bound = |body: &str| {
        let program = compile(&format!("fn f(x: i256, y: u64) -> bool {{ {body} }}")).unwrap();
        let last = program.funcs[0].body.stmts.iter().rev().nth(1).cloned();
        match last {
            Some(Stmt::Let {
                value: Expr::Cast { bound, .. } | Expr::Binary { bound, .. },
                ..
            }) => bound,
            other => panic!("{body}: {other:?}"),
        }
    };
    let known = |bits, fits| Bound { bits, fits };
    for (body, expected) in [
        ("let z = x as u256;", known(256, false)),
        ("let z = x + 1;", known(256, false)),
        ("let k: i256 = 5; let z = k as u8;", known(3, true)),
        ("let k: i256 = -5; let z = k as u256;", known(256, false)),
        ("let z = y as i64;", known(63, false)),
        ("let z = y as i128;", known(64, true)),
        (
            "let mut k = 0i16; for i in -1i16..1 { k = i; } let z = k as u16;",
            known(16, false),
        ),
    ] {
        assert_eq!(bound(&format!("{body} return true;")), expected, "{body}");
    }
}

#[test]
fn a_property_runs_from_the_least_value_to_the_greatest() {
    let params = [
        ("on".to_string(), Type::Bool),
        ("x".to_string(), Type::I(Bits::B8)),
    ];
    let program = compile("").unwrap();
    let domain = Domain::new(&program, &params).unwrap();
    assert_eq!(domain.size(), Some(512));
    let mut seen = Vec::new();
    let run = domain.enumerate(512, |input| -> Result<Case, ()> {
        seen.push(describe(&params, &[], &[], input));
        Ok(Case::Completed)
    });
    assert_eq!((run.completed, run.end), (512, End::Exhaustive));
    let ordered: Vec<_> = [false, true]
        .into_iter()
        .flat_map(|on| (-128..128).map(move |x| format!("on = {on}, x = {x}")))
        .collect();
    assert_eq!(seen, ordered);
}

#[test]
fn a_negative_value_prints_with_its_sign() {
    let src = "const C: i8 = -128; fn f(x: i8) -> i8 { return x + -1; }";
    let printed = pretty_program(&compile(src).unwrap());
    assert!(printed.contains("const C: i8 = -0x80;"), "{printed}");
    assert!(printed.contains("return (x + -0x1);"), "{printed}");
}

#[test]
fn a_loop_counts_through_zero() {
    for (bounds, body, value) in [
        ("-3i8..3", "sum = sum * 10 + (i as i64) + 3;", "12345"),
        ("-128i8..-126", "sum = sum + (i as i64);", "-255"),
        ("126i8..127", "sum = sum + (i as i64);", "126"),
        ("3i8..-3", "sum = sum + 1;", "0"),
        ("-1i8..-1", "sum = sum + 1;", "0"),
    ] {
        let body = format!("let mut sum = 0i64; for i in {bounds} {{ {body} }} return sum;");
        assert_eq!(result("i64", &body), Ok(value.to_string()), "{bounds}");
    }
}

#[test]
fn a_failed_operation_traps() {
    for body in [
        "let x = 127i8; return x + 1;",
        "let x = -128i8; return x - 1;",
        "let x = -128i8; return -x;",
        "let x = -128i8; return x / -1;",
        "let x = 200u8; return x as i8;",
        "let x = -129i16; return x as i8;",
    ] {
        assert_eq!(result("i8", body), Err(TrapKind::ArithmeticOverflow));
    }
    let body = "let x = -1i256; return x as u256;";
    assert_eq!(result("u256", body), Err(TrapKind::ArithmeticOverflow));
    for op in ["/", "%"] {
        let body = format!("let x = 0i8; return 1 {op} x;");
        assert_eq!(result("i8", &body), Err(TrapKind::DivisionByZero));
    }
}

#[test]
fn a_word_outside_the_type_is_not_a_value() {
    let int = Type::<u64>::I(Bits::B8).int().unwrap();
    assert!(!int.contains(U256::from_u64(0xff)));
    assert_eq!(int.wrap(U256::from_u64(0xff)), U256::MAX);
}
