#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::field::certificates_checked;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{Bound, Expr, Program, Stmt};
use milkybar_lang::property::{Case, Domain, End, Sampler, describe};
use milkybar_lang::value::Value;
use milkybar_lang::wide::{DEFAULT_INTEGER_BITS, MAX_INTEGER_BITS};
use milkybar_lang::{
    CallFailure, Diagnostic, InterpOptions, Outcome, TrapKind, call_function, codes,
    compile_within, pretty_program, preview, run_tests, secrecy,
};

fn errors_within(max_integer_bits: u64, src: &str) -> Vec<Diagnostic> {
    let source = |path: &str| (path == "m.mb").then(|| src.to_string());
    let legacy = compile_within("m.mb", max_integer_bits, source).program;
    let unified = preview::check_within("m.mb", max_integer_bits, |path| source(path).into());
    let unified = unified.checked;
    let (legacy, unified) = (
        legacy.err().unwrap_or_default(),
        unified.err().unwrap_or_default(),
    );
    let codes = |errors: &[Diagnostic]| errors.iter().map(|d| d.code).collect::<Vec<_>>();
    assert_eq!(codes(&legacy), codes(&unified), "{src}: {unified:?}");
    unified
}

fn only_error(src: &str) -> Diagnostic {
    let mut errors = errors_within(DEFAULT_INTEGER_BITS, src);
    assert_eq!(errors.len(), 1, "{src}: {errors:?}");
    errors.remove(0)
}

fn programs(src: &str) -> [Program; 2] {
    [milkybar_lang::compile(src), compile(src)]
        .map(|p| p.unwrap_or_else(|errors| panic!("{src}: {errors:?}")))
}

fn result(items: &str, ty: &str, body: &str) -> Result<String, TrapKind> {
    let src = format!("{items} fn f() -> {ty} {{ {body} }}");
    let [legacy, unified] = programs(&src).map(|program| {
        match call_function(&program, "f", Vec::new(), &InterpOptions::default()) {
            Ok(Value::Wide(wide)) => Ok(wide.value.to_string()),
            Ok(Value::Int(word)) => Ok(program.funcs.last().unwrap().ret.int().map_or_else(
                || Integer::from(word).to_string(),
                |int| int.value(word).to_string(),
            )),
            Ok(Value::Bool(b)) => Ok(b.to_string()),
            Err(CallFailure::Exit(Outcome::Trap { kind, .. })) => Err(kind),
            other => panic!("{src}: {other:?}"),
        }
    });
    assert_eq!(legacy, unified, "{src}");
    unified
}

fn passes(src: &str) {
    let [legacy, unified] = programs(src).map(|program| {
        let tests = run_tests(&program, &InterpOptions::default());
        for test in &tests {
            assert!(test.outcome.is_ok(), "{}: {:?}", test.name, test.outcome);
        }
        tests.into_iter().map(|test| test.name).collect::<Vec<_>>()
    });
    assert!(!legacy.is_empty());
    assert_eq!(legacy, unified);
}

fn power(exponent: u64) -> Integer {
    Integer::power_of_two(exponent)
}

fn less_one(value: &Integer) -> Integer {
    value - &1.into()
}

const EDGES: &str = "
    const UMAX: UInt<512> = 0u256 as UInt<512> -% 1;
    const SMAX: Int<512> = (UMAX >> 1) as Int<512>;
    const SMIN: Int<512> = -SMAX - 1;";

#[test]
fn c43_a_native_width_is_an_alias_and_other_widths_are_checked() {
    passes(
        "const W: u64 = 128;
         struct Pair { a: UInt<W>, b: Int<8> }
         fn f(x: u256) -> UInt<256> { return x; }
         fn g(p: Pair) -> u128 { return p.a; }
         test \"alias\" {
             let x: UInt<256> = 7;
             let y: u256 = f(x);
             let p = Pair { a: 9u128, b: -1i8 };
             assert(y == 7 && g(p) == 9 && p.b == -1);
         }",
    );
    for (width, bits) in [
        ("0", 0),
        ("257", 257),
        ("24", 24),
        ("300", 300),
        ("2 * W + 1", 513),
        ("65537", 65_537),
    ] {
        for (name, limit) in [("UInt", DEFAULT_INTEGER_BITS), ("Int", MAX_INTEGER_BITS)] {
            let src =
                format!("const W: u64 = 256; fn f(x: {name}<{width}>) -> bool {{ return true; }}");
            let errors = errors_within(limit, &src);
            assert_eq!(errors.len(), 1, "{src}: {errors:?}");
            assert_eq!(errors[0].code, codes::OUT_OF_RANGE);
            assert_eq!(
                errors[0].message,
                format!("an integer type cannot have {bits} bits")
            );
        }
    }
}

#[test]
fn a_width_is_a_public_constant_expression() {
    for (src, code) in [
        (
            "fn f(n: u64) -> UInt<«n»> { return 0; }",
            codes::NOT_CONSTANT,
        ),
        (
            "fn f(x: UInt<«256 - 512»>) -> bool { return true; }",
            codes::CONST_OVERFLOW,
        ),
        (
            "fn f(x: UInt<«true»>) -> bool { return true; }",
            codes::UNKNOWN_NAME,
        ),
        (
            "fn f(«x»: UInt) -> bool { return true; }",
            codes::UNKNOWN_NAME,
        ),
        (
            "fn «UInt»(x: u8) -> u8 { return x; }",
            codes::BUILTIN_REDEFINED,
        ),
        ("struct «Int» { a: u8 }", codes::BUILTIN_REDEFINED),
    ] {
        let errors = compile(&unmarked(src)).expect_err(src);
        assert_places(src, &errors);
        assert_eq!(errors[0].code, code, "{src}: {errors:?}");
    }
    let unknown = only_error("fn f(x: UInt<W>) -> bool { return true; }");
    assert_eq!(unknown.message, "unknown constant `W` in an integer width");
}

#[test]
fn c44_a_cast_keeps_the_value_or_traps() {
    let minus_one = "let x: Int<1024> = -1;";
    assert_eq!(result("", "Int<1024>", "return -1;").as_deref(), Ok("-1"));
    let trapped = result(
        "",
        "UInt<1024>",
        &format!("{minus_one} return x as UInt<1024>;"),
    );
    assert_eq!(trapped, Err(TrapKind::ArithmeticOverflow));
    let constant = only_error("const X: Int<1024> = -1; const Y: UInt<1024> = X as UInt<1024>;");
    assert_eq!(constant.code, codes::CONST_CAST_OVERFLOW);

    let small = power(256).to_string();
    for (from, value, to, expected) in [
        ("Int<1024>", "-1", "i8", Some("-1".to_string())),
        ("Int<1024>", "-129", "i8", None),
        ("Int<1024>", "128", "i8", None),
        ("i8", "-128", "Int<512>", Some("-128".to_string())),
        ("i8", "-128", "UInt<512>", None),
        ("u256", "7", "Int<512>", Some("7".to_string())),
        ("UInt<512>", &small, "u256", None),
        ("UInt<512>", &small, "UInt<768>", Some(small.clone())),
        ("UInt<512>", "255", "u8", Some("255".to_string())),
        ("UInt<512>", "256", "u8", None),
        ("bool", "true", "UInt<512>", Some("1".to_string())),
    ] {
        let body = format!("let x: {from} = {value}; return x as {to};");
        let expected = expected.ok_or(TrapKind::ArithmeticOverflow);
        assert_eq!(result("", to, &body), expected, "{body}");
    }
    let half = power(511);
    for (from, value, to, fits) in [
        ("UInt<512>", less_one(&half), "Int<512>", true),
        ("UInt<512>", half.clone(), "Int<512>", false),
        ("Int<512>", less_one(&half), "UInt<512>", true),
        ("Int<768>", -half.clone(), "Int<512>", true),
        ("Int<768>", less_one(&-half), "Int<512>", false),
    ] {
        let body = format!("let x: {from} = {value}; return x as {to};");
        let expected = fits
            .then(|| value.to_string())
            .ok_or(TrapKind::ArithmeticOverflow);
        assert_eq!(result("", to, &body), expected, "{body}");
    }
}

#[test]
fn c45_the_profile_limits_the_width() {
    for (declaration, bits) in [
        ("fn f(x: UInt<4352>) -> bool { return true; }", 4_352),
        ("struct S { x: Int<4352> }", 4_352),
        ("const X: UInt<8192> = 1;", 8_192),
        (
            "fn f() -> bool { let x: UInt<4096 + 256> = 1; return true; }",
            4_352,
        ),
    ] {
        let error = only_error(declaration);
        assert_eq!(error.code, codes::LIMIT, "{declaration}");
        assert!(
            error
                .message
                .ends_with(&format!("needs {bits} bits, over the limit of 4096 bits")),
            "{}",
            error.message
        );
        assert!(errors_within(MAX_INTEGER_BITS, declaration).is_empty());
    }
    let widest = "fn f(x: UInt<65536>) -> bool { return true; }";
    assert!(errors_within(MAX_INTEGER_BITS, widest).is_empty());
    let errors = errors_within(MAX_INTEGER_BITS, &widest.replace("65536", "65792"));
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code, codes::LIMIT);
    assert!(errors_within(512, "fn f(x: UInt<512>) -> bool { return true; }").is_empty());
    assert_eq!(
        errors_within(512, "struct S { x: UInt<768> }")[0].code,
        codes::LIMIT
    );
}

#[test]
fn c46_an_overflow_traps_and_an_explicit_wrap_does_not() {
    let (umax, smax, smin) = (
        less_one(&power(512)).to_string(),
        less_one(&power(511)).to_string(),
        (-power(511)).to_string(),
    );
    let zero = "0".to_string();
    let one = "1".to_string();
    for (ty, a, op, b, wrapped) in [
        ("UInt<512>", "UMAX", "+", "1", &zero),
        ("UInt<512>", "0", "-", "1", &umax),
        ("UInt<512>", "UMAX", "*", "UMAX", &one),
        ("Int<512>", "SMAX", "+", "1", &smin),
        ("Int<512>", "SMIN", "-", "1", &smax),
        ("Int<512>", "SMIN", "*", "-1", &smin),
        ("Int<512>", "SMIN", "*", "SMIN", &zero),
    ] {
        let run = |op: &str| {
            let body = format!("let a: {ty} = {a}; let b: {ty} = {b}; return a {op} b;");
            result(EDGES, ty, &body)
        };
        assert_eq!(run(op), Err(TrapKind::ArithmeticOverflow), "{a} {op} {b}");
        assert_eq!(
            run(&format!("{op}%")).as_ref(),
            Ok(wrapped),
            "{a} {op}% {b}"
        );
        let constant = format!("{EDGES} const X: {ty} = {a} {op} {b};");
        assert_eq!(
            only_error(&constant).code,
            codes::CONST_OVERFLOW,
            "{a} {op} {b}"
        );
    }
    for body in [
        "let a: Int<512> = SMIN; return -a;",
        "let a: Int<512> = SMIN; let b: Int<512> = -1; return a / b;",
    ] {
        let found = result(EDGES, "Int<512>", body);
        assert_eq!(found, Err(TrapKind::ArithmeticOverflow), "{body}");
    }
    let body = "let a: Int<512> = SMIN; let b: Int<512> = -1; return a % b;";
    assert_eq!(result(EDGES, "Int<512>", body).as_ref(), Ok(&zero));
}

const A: &str = "2878632006852039861398374444252833604607928908011031527239529357080103665536524539155621949196490440913140525952976749477520271611552307027187511041897528";
const B: &str =
    "6442967236255546380330075555878447044158540644037428889487488030790116993287147736";
const Q: &str = "446786690246311403084445995729992848531296926910655445677867447723492787";
const R: &str = "334253278027904692180820524389512269860069692464519485207371257783658712242517296";

#[test]
fn division_truncates_and_agrees_in_constants_and_at_run_time() {
    let same = |digits: &str| digits.to_string();
    let negative = |digits: &str| format!("-{digits}");
    for (ty, a, b, q, r) in [
        ("UInt<512>", A.to_string(), B.to_string(), same(Q), same(R)),
        (
            "Int<512>",
            format!("-{A}"),
            B.to_string(),
            negative(Q),
            negative(R),
        ),
        (
            "Int<512>",
            A.to_string(),
            format!("-{B}"),
            negative(Q),
            same(R),
        ),
        (
            "Int<512>",
            format!("-{A}"),
            format!("-{B}"),
            same(Q),
            negative(R),
        ),
        (
            "UInt<512>",
            B.to_string(),
            A.to_string(),
            "0".to_string(),
            same(B),
        ),
    ] {
        for (op, expected) in [("/", &q), ("%", &r)] {
            let body = format!("let a: {ty} = {a}; let b: {ty} = {b}; return a {op} b;");
            assert_eq!(result("", ty, &body).as_ref(), Ok(expected), "{body}");
            let constant = format!("const X: {ty} = {a} {op} {b};");
            assert_eq!(result(&constant, ty, "return X;").as_ref(), Ok(expected));
        }
    }
    for op in ["/", "%"] {
        let body = format!("let a: UInt<512> = 1; let b: UInt<512> = 0; return a {op} b;");
        assert_eq!(
            result("", "UInt<512>", &body),
            Err(TrapKind::DivisionByZero)
        );
        let constant = format!("const X: UInt<512> = 1 {op} 0;");
        assert_eq!(only_error(&constant).code, codes::NOT_CONSTANT);
    }
}

#[test]
fn bits_shifts_and_comparisons_use_every_word() {
    for (expression, holds) in [
        ("(one << 511) >> 511 == one", true),
        ("(one << 256) == big", true),
        ("big >> wide_amount == one", true),
        ("(umax & big) == big && (big | one) == big + one", true),
        (
            "(umax ^ umax) == 0 && ~umax == 0 && ~(big - one) == umax - big + one",
            true,
        ),
        (
            "(one << 1) << 511 == 0 && umax >> (len([0u8; 2]) * 256) == 0",
            true,
        ),
        (
            "one < big && big > one && big <= big && big >= big && one != big",
            true,
        ),
        (
            "smin < smax && smin < -one_s && -one_s < one_s && smin <= smin",
            true,
        ),
        ("smin > one_s || one_s < -one_s", false),
    ] {
        let body = format!(
            "let one: UInt<512> = 1; let big: UInt<512> = one << 256;
             let wide_amount: UInt<512> = 256; let umax = UMAX;
             let one_s: Int<512> = 1; let smin = SMIN; let smax = SMAX;
             return {expression};"
        );
        assert_eq!(
            result(EDGES, "bool", &body),
            Ok(holds.to_string()),
            "{expression}"
        );
    }
    let amount = "let x = 1u8; let n: UInt<512> = UMAX; return x << n;";
    assert_eq!(result(EDGES, "u8", amount).as_deref(), Ok("0"));
    for (expression, code) in [
        ("x << 512u64", codes::OUT_OF_RANGE),
        ("x << WIDE", codes::OUT_OF_RANGE),
        ("1u8 >> WIDE", codes::OUT_OF_RANGE),
        ("[1u8; 512][WIDE]", codes::OUT_OF_RANGE),
        ("s << 1u8", codes::TYPE_MISMATCH),
        ("s & s", codes::TYPE_MISMATCH),
        ("x << s", codes::TYPE_MISMATCH),
        ("x + s", codes::TYPE_MISMATCH),
        ("x + 1u256", codes::TYPE_MISMATCH),
    ] {
        let src = format!(
            "const WIDE: UInt<512> = 512;
             fn f(x: UInt<512>, s: Int<512>) -> bool {{ let y = {expression}; return true; }}"
        );
        assert_eq!(only_error(&src).code, code, "{src}");
    }
}

#[test]
fn a_literal_takes_its_type_from_the_context() {
    let max = less_one(&power(512));
    let body = format!("let x: UInt<512> = {max}; return x;");
    assert_eq!(result("", "UInt<512>", &body), Ok(max.to_string()));
    for (ty, value) in [
        ("UInt<512>", power(512)),
        ("UInt<512>", power(5000)),
        ("Int<512>", power(511)),
        ("Int<512>", less_one(&-power(511))),
        ("u256", power(256)),
    ] {
        let src = format!("fn f() -> {ty} {{ return {value}; }}");
        assert_eq!(only_error(&src).code, codes::OUT_OF_RANGE, "{src}");
        let src = format!("const X: {ty} = {value};");
        assert_eq!(only_error(&src).code, codes::OUT_OF_RANGE, "{src}");
    }
}

#[test]
fn a_negative_constant_is_printed_with_one_sign() {
    let src = "const X: Int<512> = -5; fn f() -> Int<512> { return X + -7; }";
    let printed = pretty_program(&compile(src).unwrap());
    for expected in ["const X: Int<512> = -0x5;", "return (X + -0x7);"] {
        assert!(printed.contains(expected), "{expected}: {printed}");
    }
}

#[test]
fn a_width_is_inferred_and_every_instance_is_checked() {
    passes(
        "fn sum<const B: usize, const N: usize>(xs: [UInt<B>; N]) -> UInt<B> {
             let mut total: UInt<B> = 0;
             for i in 0..N { total = total + xs[i]; }
             return total;
         }
         fn low<const B: usize>(x: UInt<2 * B>) -> UInt<B> { return x as UInt<B>; }
         fn negated<const B: usize>(x: Int<B>) -> Int<B> { return -x; }
         struct Both<const B: usize> { a: UInt<B>, b: Int<B> }
         test \"instances\" {
             let xs: [UInt<512>; 3] = [1, 2, 3];
             let ys: [u8; 2] = [4, 5];
             assert(sum(xs) == 6 && sum(ys) == 9);
             let wide: UInt<512> = 77;
             let narrow: u256 = low::<256>(wide);
             assert(narrow == 77);
             let s: Int<768> = 5;
             assert(negated(s) == -5 && negated(3i8) == -3);
             assert(negated(s + 1) == -6 && negated(3 as Int<512>) == -3);
             let both: Both<512> = Both { a: 1, b: -1 };
             assert(both.b == -1);
         }",
    );
    let generic = "fn twice<const B: usize>(x: UInt<B>) -> UInt<B> { return x + x; }";
    for (call, code) in [
        ("«twice::<257>(1)»", codes::OUT_OF_RANGE),
        ("«twice::<4352>(1)»", codes::LIMIT),
        ("twice::<512>(«1u8»)", codes::TYPE_MISMATCH),
        ("«twice(1i8)»", codes::CANNOT_INFER),
    ] {
        let src = format!("{generic} fn f() -> bool {{ let y = {call}; return true; }}");
        let errors = compile(&unmarked(&src)).expect_err(&src);
        assert_places(&src, &errors);
        assert_eq!(errors[0].code, code, "{src}: {errors:?}");
    }
}

const GENERIC: &str = "
    fn id<T>(x: T) -> T { return x; }
    fn same<T>(x: T, y: T) -> [T; 2] { return [x, y]; }
    struct Pair<A, B> { a: A, b: B }
    struct Row<T, const N: usize> { cells: [T; N] }
    fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> { return Pair { a: p.b, b: p.a }; }
    fn first<const N: usize>(r: Row<UInt<N>, 2>) -> UInt<N> { return r.cells[0]; }
    fn widened<T, const N: usize>(t: T, x: UInt<N>) -> Pair<T, UInt<2 * N>> {
        return Pair { a: t, b: id::<UInt<2 * N>>(x as UInt<N + N>) };
    }";

#[test]
fn a_wide_type_is_a_type_argument() {
    let source = format!(
        "{FIELDS} {GENERIC}
         test \"inferred\" {{
             let x: UInt<512> = 1 << 300;
             assert(id(x) == x && id::<UInt<512>>(7) == 7 && id::<UInt<256>>(7) == 7u256);
             assert(id(x >> 299) == 2 && id(-(1 as Int<512>)) == -1);
             let sum = checked_add(x, 1);
             assert(same(sum.v, x)[0] == x + 1 && same(id(X), 1)[0] == X);
         }}
         test \"structures\" {{
             let p = Pair {{ a: 9 as UInt<512>, b: X }};
             assert(swap(p).a == X && swap(swap(p)) == p && p != Pair {{ a: 8, b: X }});
             let r: Row<UInt<512>, 2> = Row {{ cells: [1 << 256, 2] }};
             assert(first(r) >> 256 == 1 && first(Row {{ cells: [3u8, 4] }}) == 3);
             let deep: Row<Pair<Int<512>, [UInt<768>; 2]>, 1> =
                 Row {{ cells: [Pair {{ a: -1, b: [1, 1 << 700] }}] }};
             assert(id(deep) == deep && id(deep).cells[0].b[1] >> 699 == 2);
         }}
         test \"widths\" {{
             let w = widened(true, 3 as UInt<512>);
             assert(w.a && w.b == 3 as UInt<1024> && widened(1i8, 255u8).b == 255u16);
         }}"
    );
    passes(&source);
    for program in programs(&source) {
        let names: Vec<_> = program.funcs.iter().map(|f| f.name.as_str()).collect();
        for name in ["id<UInt<512>>", "id<P257>", "widened<bool, 512>"] {
            assert_eq!(names.iter().filter(|n| **n == name).count(), 1, "{names:?}");
        }
        assert!(names.contains(&"id<u256>") && !names.contains(&"id<UInt<256>>"));
        let printed = pretty_program(&program);
        let instance = "struct Pair<bool, UInt<1024>> { a: bool, b: UInt<1024> }";
        assert!(printed.contains(instance), "{printed}");
    }
}

#[test]
fn a_wide_type_argument_has_the_limits_and_errors_of_the_type() {
    for (body, code) in [
        ("let y = id::<UInt<257>>(1);", codes::OUT_OF_RANGE),
        ("let y = id::<UInt<UInt<8>>>(1);", codes::TYPE_MISMATCH),
        ("let y = id::<UInt<512>>(1u8);", codes::TYPE_MISMATCH),
        ("let y = id::<UInt<4352>>(1);", codes::LIMIT),
        ("let y = id::<Pair<u8, UInt<4352>>>(1);", codes::LIMIT),
        ("let y = widened(1u8, 1 as UInt<4096>);", codes::LIMIT),
    ] {
        let src = format!("{GENERIC} fn f() -> bool {{ {body} return true; }}");
        let limit = errors_within(DEFAULT_INTEGER_BITS, &src);
        assert_eq!(limit[0].code, code, "{body}: {limit:?}");
    }
    let src = format!(
        "{GENERIC} fn f(p: Pair<u8, UInt<4352>>) -> UInt<8192> {{
             return widened(p, 1 as UInt<4096>).b;
         }}"
    );
    let errors = errors_within(DEFAULT_INTEGER_BITS, &src);
    assert!(!errors.is_empty());
    assert!(errors.iter().all(|e| e.code == codes::LIMIT), "{errors:?}");
    let source = |path: &str| (path == "m.mb").then(|| src.clone());
    assert!(
        compile_within("m.mb", MAX_INTEGER_BITS, source)
            .program
            .is_ok()
    );
    let unified = preview::check_within("m.mb", MAX_INTEGER_BITS, |path| source(path).into());
    let unified = unified.checked;
    assert!(unified.is_ok_and(|checked| checked.with_items(Vec::new(), Vec::new()).is_ok()));

    for (item, code) in [
        (
            "fn f<T>(x: UInt<T>) -> u8 { return 1; }",
            codes::NOT_CONSTANT,
        ),
        (
            "fn f<Int>(x: Int) -> Int { return x; }",
            codes::BUILTIN_REDEFINED,
        ),
        (
            "fn f<T>(x: T) -> UInt<512> { return x; }",
            codes::TYPE_MISMATCH,
        ),
    ] {
        assert_eq!(only_error(item).code, code, "{item}");
    }
}

#[test]
fn a_label_follows_a_wide_type_argument() {
    for (body, expected) in [
        ("return id(k) +% 1;", None),
        ("return swap(Pair { a: k, b: 1u8 }).b;", None),
        ("return id(k) + 1;", Some(codes::SECRET_CHECKED)),
        ("return id(k) / 3;", Some(codes::SECRET_DIVISION)),
        (
            "return swap(Pair { a: k, b: 1u8 }).b + 1;",
            Some(codes::SECRET_CHECKED),
        ),
    ] {
        let src = format!("{GENERIC} fn f(k: secret UInt<512>) -> secret UInt<512> {{ {body} }}");
        for program in programs(&src) {
            let found: Vec<_> = secrecy::check(&program).iter().map(|d| d.code).collect();
            assert_eq!(found, Vec::from_iter(expected), "{body}");
        }
    }
}

#[test]
fn a_wide_value_counts_indexes_and_is_copied() {
    passes(
        "struct S { x: UInt<512>, y: u8 }
         const TABLE: [Int<512>; 3] = [-1, 0, 1];
         fn pick(xs: [u8; 4], i: UInt<512>) -> u8 { return xs[i]; }
         test \"loops\" {
             let start: UInt<512> = 1 << 256;
             let mut n = 0u8;
             for i in start..start + 3 { if i > start { n = n + 1; } }
             assert(n == 2);
             let mut total: Int<512> = 0;
             for i in TABLE[0]..TABLE[2] { total = total + i; }
             assert(total == -1);
         }
         test \"copies\" {
             let a = S { x: 1, y: 2 };
             let mut b = a;
             b.x = b.x + 1;
             assert(a.x == 1 && b.x == 2 && a != b);
             let i: UInt<512> = 3;
             let mut xs = [1u8, 2, 3, 4];
             xs[i] = 9;
             assert(pick(xs, i) == 9);
             let bs: bytes = b\"abcd\";
             assert(len(bs[1..i]) == 2 && bs[i] == 100);
         }",
    );
    let body = "let xs = [1u8]; let i: UInt<512> = UMAX; return xs[i];";
    assert_eq!(result(EDGES, "u8", body), Err(TrapKind::IndexOutOfBounds));
}

#[test]
fn checked_and_saturating_functions_cover_wide_types() {
    passes(&format!(
        "{EDGES}
         test \"functions\" {{
             let max = UMAX;
             let one: UInt<512> = 1;
             let a = checked_add(max, one);
             let b = checked_add(max, 0);
             let c = checked_sub(one, max);
             let d = checked_mul(max, one + one);
             assert(!a.ok && b.ok && b.v == max && !c.ok && !d.ok);
             assert(saturating_add(max, one) == max && saturating_sub(one, max) == 0);
             assert(saturating_mul(max, max) == max && saturating_mul(max, one) == max);
             assert(select(a.ok, max, one) == one);
         }}"
    ));
}

fn bound(ty: &str, body: &str) -> Bound {
    let src = format!("fn f(a: {ty}, b: {ty}, n: u8) -> bool {{ {body} return true; }}");
    let program = compile(&src).unwrap_or_else(|errors| panic!("{src}: {errors:?}"));
    let last = |stmts: &[Stmt]| {
        stmts.iter().rev().find_map(|s| match s {
            Stmt::Let {
                name,
                value: Expr::Binary { bound, .. } | Expr::Cast { bound, .. },
                ..
            } if name == "t" => Some(*bound),
            _ => None,
        })
    };
    last(&program.funcs[0].body.stmts).unwrap_or_else(|| panic!("{src}"))
}

#[test]
fn a_bound_fits_only_when_every_value_does() {
    for (ty, body, bits, fits) in [
        ("UInt<512>", "let t = a + b;", 512, false),
        ("UInt<512>", "let t = (n as UInt<512>) + 1;", 9, true),
        (
            "UInt<512>",
            "let t = (n as UInt<512>) * (n as UInt<512>);",
            16,
            true,
        ),
        (
            "UInt<512>",
            "let t = ((n as UInt<512>) << 300) + 1;",
            309,
            true,
        ),
        (
            "UInt<512>",
            "let t = ((n as UInt<512>) << 505) + 1;",
            512,
            false,
        ),
        ("UInt<512>", "let t = (a >> 300) + (b >> 300);", 213, true),
        ("UInt<512>", "let t = a as u256;", 256, false),
        ("UInt<512>", "let t = (a >> 256) as u256;", 256, true),
        ("Int<512>", "let t = a as Int<768>;", 768, true),
        ("Int<512>", "let t = a as UInt<768>;", 512, false),
        ("i8", "let t = a as Int<512>;", 512, true),
        ("i8", "let t = (a as Int<512>) as UInt<512>;", 512, false),
        ("u8", "let t = (a as Int<512>) as UInt<512>;", 8, true),
    ] {
        let found = bound(ty, body);
        assert_eq!((found.bits, found.fits), (bits, fits), "{ty}: {body}");
    }
    let slow = "let mut x: UInt<4096> = 1;
         for i in 0..10 { x = x +% 1; }
         let t = x as UInt<512>;";
    assert!(!bound("u8", slow).fits);
}

#[test]
fn a_secret_reaches_no_checked_or_variable_time_operation() {
    let codes = |ty: &str, body: &str| {
        let src = format!("fn f(k: secret {ty}, p: {ty}) -> {ty} {{ {body} }}");
        let program = compile(&src).unwrap_or_else(|errors| panic!("{src}: {errors:?}"));
        secrecy::check(&program)
            .iter()
            .map(|d| d.code)
            .collect::<Vec<_>>()
    };
    for body in [
        "return k +% p;",
        "return k -% p;",
        "return k *% p;",
        "return (k & p) | (~k ^ p);",
        "return k << 300 >> 1;",
        "return select(k == p, k, p);",
        "return (k >> 256) + 1;",
    ] {
        assert!(codes("UInt<512>", body).is_empty(), "{body}");
    }
    for (body, code) in [
        ("return k + p;", codes::SECRET_CHECKED),
        ("return k / p;", codes::SECRET_DIVISION),
        ("return p % k;", codes::SECRET_DIVISION),
        ("return p << k;", codes::SECRET_SHIFT_OR_ORDER),
        ("return select(k < p, k, p);", codes::SECRET_SHIFT_OR_ORDER),
        (
            "return (k as UInt<256>) as UInt<512>;",
            codes::SECRET_CHECKED,
        ),
    ] {
        assert_eq!(codes("UInt<512>", body), [code], "{body}");
    }
    let negated = codes("Int<512>", "return -k;");
    assert_eq!(negated, [codes::SECRET_CHECKED]);
}

const FIELDS: &str = "
    field P257 = 116861031711507117942968879996637373555345612423250313509121155759695164604417
        by { 2^240: 5, 3^2: 5, 7349: 2 };
    field P381 = 2462933046352998322920293528217155265968069918817997406649830992882628330100865676919485385499095632250511432876033
        by { 2^360: 5, 3^4: 2, 11^2: 2, 107: 2 };
    field P384 = 19701170938771641135422761257197133105078663893908567237058111856321074566568481366767087401376662156823744947346407
        by { 2: 3, 3^228: 5, 7: 2, 231589: 2 };
    field Small = 17;
    const X: P257 = 2058526030620585316261191348933369032071534416061004474742677716688625991680;
    const E300: UInt<512> = (1 << 300) + 5;";

#[test]
fn c74_a_named_field_may_have_a_modulus_above_256_bits() {
    passes(&format!(
        "{FIELDS}
         const LAST: P257 = 0 - 1;
         test \"one\" {{
             let x = LAST;
             assert(x * x == 1 && x + 1 == 0 && -x == 1 && x - 1 == -(1 + 1));
             let bytes: [u8; 33] = to_be_bytes(x);
             assert(bytes[0] == 1 && P257::from_be_bytes(bytes).v == x);
         }}
         test \"exact\" {{
             let x = X;
             assert(x * x == 18600441569321991763537142263488650076169739662334217793938257278421517345476);
             assert(inv(x) == 3463471031155809725940947171714904978019801224823089065697616620686093375227);
             assert(1 / x == inv(x) && try_inv(x).ok && !try_inv(x - x).ok);
             assert(pow(x, E300) == 55028353051244756158564662276794950869253337354537948904930283969549984352422);
             assert(pow(x, 2) == x * x && pow(x, 3u8) == x * x * x && pow(x, 0u128) == 1);
         }}"
    ));
}

#[test]
fn a_wide_field_has_roots_bytes_and_values() {
    passes(&format!(
        "{FIELDS}
         const TOP: P384 = 0 - 1;
         const TWO: P381 = 2;
         test \"roots\" {{
             let x: P257 = X;
             let r = sqrt(x * x);
             assert(r.ok && r.v * r.v == x * x && (P257::value(r.v) & 1) == 0);
             assert(!sqrt(5 * x * x).ok && sqrt(x - x).ok);
             let y: P384 = 1311768467294899695;
             let s = sqrt(y * y);
             assert(s.ok && s.v * s.v == y * y && !sqrt(-(y * y)).ok);
         }}
         test \"values\" {{
             let v: UInt<512> = P384::value(TOP);
             assert(P384::reduce(v) == TOP && P384::reduce(v + 2) == 1);
             assert(P384::reduce(7u8) == 7 && P384::reduce(8) == 8);
             let huge: UInt<1024> = ((v as UInt<1024>) + 1) << 512;
             assert(P384::reduce(huge) == 0 && P384::reduce(huge + 3) == 3);
             assert(Small::reduce(v) == Small::reduce(((v >> 256) as u256) % 17) * Small::reduce(1 << 255) * 2
                 + Small::reduce((v & ((1 << 256) - 1)) as u256));
             let small: Small = 16;
             assert(Small::value(small) == 16u256 && pow(small, E300) == 16);
         }}
         test \"bytes\" {{
             let x: P381 = 258;
             let le: [u8; 48] = to_le_bytes(x);
             let be: [u8; 48] = to_be_bytes(x);
             assert(le[0] == 2 && le[1] == 1 && le[47] == 0 && be[47] == 2 && be[46] == 1);
             assert(P381::from_le_bytes(le).v == x && P381::from_be_bytes(be).v == x);
             let all = [0xffu8; 48];
             assert(!P381::from_le_bytes(all).ok && P381::from_le_bytes(all).v == 0);
             let mut wide = [0u8; 96];
             wide[48] = 1;
             assert(P381::reduce_le_bytes(wide) == pow(TWO, 384));
             assert(P381::reduce_be_bytes(wide) == pow(TWO, 47 * 8));
         }}"
    ));
}

#[test]
fn a_root_is_charged_for_every_product() {
    let smooth = &(&Integer::from(13) * &power(1000)) + &1.into();
    let src = format!(
        "{FIELDS}
         field Smooth = {smooth} by {{ 2^1000: 3 }};
         fn short() -> bool {{ let x: P384 = 9; return sqrt(x).ok; }}
         fn long() -> bool {{ let x: Smooth = 9; return sqrt(x).ok; }}"
    );
    let program = compile(&src).unwrap();
    let options = InterpOptions {
        fuel: 1_000_000,
        ..InterpOptions::default()
    };
    let root = |name| call_function(&program, name, Vec::new(), &options);
    assert_eq!(root("short").unwrap(), Value::Bool(true));
    let long = root("long").unwrap_err();
    assert!(
        matches!(long, CallFailure::Exit(Outcome::OutOfGas { .. })),
        "{long:?}"
    );
}

#[test]
fn a_wide_modulus_needs_evidence_and_room() {
    let with = |field: &str| only_error(&format!("{field} fn f(x: F) -> F {{ return x; }}"));
    let prime = "116861031711507117942968879996637373555345612423250313509121155759695164604417";
    let composite =
        "116861031711507117942968879996637373555345612423250313509121155759695164604419";
    for field in [
        format!("field F = {prime};"),
        format!("field F = {prime} by {{ 3^2: 5, 7349: 2 }};"),
        format!("field F = {composite};"),
        format!("field F = {composite} by {{ 2: 3 }};"),
    ] {
        assert_eq!(with(&field).code, codes::FIELD_DECL, "{field}");
    }
    let huge = &power(4096) + &1.into();
    for field in [
        format!("field F = {huge};"),
        format!("field F = {huge} by {{ 2^4096: 3 }};"),
    ] {
        let error = with(&field);
        assert_eq!(error.code, codes::LIMIT);
        assert_eq!(
            error.message,
            "the modulus of `F` needs 4097 bits, over the limit of 4096 bits"
        );
    }
    let widest = less_one(&power(MAX_INTEGER_BITS)).to_string();
    let product = format!("({})", [widest.as_str(); 5].join(" * "));
    for field in [
        format!("field F = {product};"),
        format!("field F = {prime} by {{ {product}: 3 }};"),
        format!("field F = {prime} by {{ 2^240: {product} }};"),
        "field F = 17 as UInt<8192>;".to_string(),
    ] {
        assert_eq!(with(&field).code, codes::LIMIT);
    }
    let errors = errors_within(256, FIELDS);
    assert_eq!(errors[0].code, codes::LIMIT, "{errors:?}");
}

#[test]
fn a_field_is_proven_once_for_every_pass() {
    let source = format!(
        "{FIELDS} {GENERIC} fn f(x: P257) -> P257 {{ return swap(Pair {{ a: id(x), b: X }}).a; }}"
    );
    let before = certificates_checked();
    milkybar_lang::compile(&source).unwrap();
    assert_eq!(certificates_checked(), before + 3);
    let load = |path: &str| (path == "m.mb").then(|| source.clone());
    let checked = preview::check("m.mb", load).checked.unwrap();
    assert_eq!(certificates_checked(), before + 6);
    let again = checked.with_items(Vec::new(), Vec::new()).unwrap();
    assert_eq!(certificates_checked(), before + 6);
    assert_eq!(again.fields, checked.program.fields);
}

#[test]
fn a_function_of_u256_does_not_take_a_wide_field() {
    for (body, code) in [
        ("let v = to_u256(x);", codes::FIELD_OPERATOR),
        ("let v = P257::from_u256(1);", codes::FIELD_OPERATOR),
        ("let v = P257::reduce_wide(1, 1);", codes::FIELD_OPERATOR),
        ("let v = P257::reduce(1i8);", codes::TYPE_MISMATCH),
        ("let v = pow(x, 1i8);", codes::TYPE_MISMATCH),
        ("let v = pow(x, x);", codes::FIELD_MISMATCH),
        ("let v = x as UInt<512>;", codes::FIELD_OPERATOR),
        ("let v = x < x;", codes::FIELD_OPERATOR),
        ("let v = x + P257::value(x);", codes::FIELD_MISMATCH),
        (
            "let v: P257 = 116861031711507117942968879996637373555345612423250313509121155759695164604417;",
            codes::FIELD_LITERAL,
        ),
    ] {
        let error = only_error(&format!(
            "{FIELDS} fn f(x: P257) -> bool {{ {body} return true; }}"
        ));
        assert_eq!(error.code, code, "{body}: {error:?}");
    }
    let zero = format!("{FIELDS} fn f() -> P257 {{ let z = X - X; return 1 / z; }}");
    let program = compile(&zero).unwrap();
    let outcome = call_function(&program, "f", Vec::new(), &InterpOptions::default());
    let Err(CallFailure::Exit(Outcome::Trap { kind, .. })) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(kind, TrapKind::DivisionByZero);
}

#[test]
fn a_property_draws_and_shows_wide_inputs() {
    let src =
        format!("{FIELDS} fn f(a: UInt<512>, b: Int<512>, c: P257) -> bool {{ return true; }}");
    let program = compile(&src).unwrap();
    let params = &program.funcs[0].params;
    let sampler = Sampler::new(&program, params).unwrap();
    let mut byte = 0u8;
    let fill = |bytes: &mut [u8]| {
        for b in bytes {
            byte = byte.wrapping_mul(5).wrapping_add(1);
            *b = byte;
        }
    };
    let coverage = sampler.sample(50, fill, |input| {
        match call_function(&program, "f", input.to_vec(), &InterpOptions::default()) {
            Ok(Value::Bool(true)) => Ok(Case::Completed),
            other => Err(format!("{other:?}")),
        }
    });
    assert_eq!((coverage.attempted, &coverage.end), (50, &End::Sampled));

    let ints = &params[..2];
    let domain = Domain::new(&program, ints).unwrap();
    assert_eq!(domain.size(), None);
    let mut seen = Vec::new();
    let coverage = domain.enumerate(3, |input| {
        seen.push(describe(ints, &[], &program.structs, input));
        Ok::<_, ()>(Case::Completed)
    });
    assert_eq!(coverage.end, End::CaseLimit);
    let least = |offset: u64| &-power(511) + &offset.into();
    assert_eq!(seen, [0, 1, 2].map(|n| format!("a = 0, b = {}", least(n))));
}

#[test]
fn t8_a_contract_and_a_group_protocol_obey_the_integer_limit() {
    let errors = |max_integer_bits: u64, src: &str| {
        let source = |path: &str| match path {
            "m.mb" => Some(src.to_string()),
            _ => milkybar_lang::module::std_file(path),
        };
        let loaded = preview::check_within("m.mb", max_integer_bits, |path| source(path).into());
        let errors = loaded.checked.err().unwrap_or_default();
        errors.iter().map(|d| d.code).collect::<Vec<_>>()
    };
    let group = |item: &str| {
        format!(
            "protocol P {{ group G = Ristretto255; role A {{ secret x = random(Scalar); {item} }} }}"
        )
    };
    for src in [
        "fn f(x: u8) -> bool requires (x as UInt<4352>) > 0 { return true; }",
        "fn f(x: u8) -> u8 ensures (result as UInt<4352>) > 0 { return x; }",
        "fn f<const N: usize>(xs: [u8; N]) -> u8 requires (xs[0] as UInt<256 * N>) > 0 { return xs[0]; }
         test \"t\" { assert f([3u8; 17]) == 3; }",
        &group("let y: UInt<4352> = 1;"),
    ] {
        assert_eq!(errors(DEFAULT_INTEGER_BITS, src), [codes::LIMIT], "{src}");
        assert_eq!(errors(4352, src), [""; 0], "{src}");
    }
    assert_eq!(errors(256, &group("let X = x * G;")), [""; 0]);
}
