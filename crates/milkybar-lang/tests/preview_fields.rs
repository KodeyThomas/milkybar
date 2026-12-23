use milkybar_lang::ir::ByteOrder;
use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::{
    Diagnostic, InterpOptions, Outcome, TrapKind, codes, pretty_type, run_tests, secrecy,
};
use milkybar_source::Stage;

const WRAP: &str = "field F = 17u256;
field Other = 17u256;

fn advance(x: F) -> F {
    return x + 3;
}

test \"field wrap\" {
    let before: F = 16;
    assert(advance(before) == 2);
}
";

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        let file = files.iter().find(|(p, _)| *p == path);
        file.map(|(_, text)| text.to_string())
    })
}

fn accepted(files: &[(&str, &str)]) -> Checked {
    let checked = load(files).checked;
    checked.unwrap_or_else(|errors| panic!("{files:?}: {errors:?}"))
}

fn single(source: &str) -> Checked {
    accepted(&[("main.mb", source)])
}

fn errors(files: &[(&str, &str)]) -> Vec<Diagnostic> {
    load(files).checked.expect_err("rejected")
}

fn one_error(source: &str) -> Diagnostic {
    let mut errors = errors(&[("main.mb", source)]);
    assert_eq!(errors.len(), 1, "{source}: {errors:?}");
    errors.remove(0)
}

fn outcomes(checked: &Checked) -> Vec<Outcome> {
    let results = run_tests(&checked.program, &InterpOptions::default());
    results.into_iter().map(|r| r.outcome).collect()
}

fn assert_passes(files: &[(&str, &str)]) {
    for outcome in outcomes(&accepted(files)) {
        assert!(matches!(outcome, Outcome::Ok { .. }), "{outcome:?}");
    }
}

#[test]
fn c27_a_field_wraps_and_a_literal_must_be_canonical() {
    assert_passes(&[("main.mb", WRAP)]);
    let error = one_error(&WRAP.replace("F = 16;", "F = 17;"));
    assert_eq!(error.code, codes::FIELD_LITERAL);
    let start = WRAP.find("16;").unwrap();
    assert_eq!((error.span.start, error.span.end), (start, start + 2));
}

#[test]
fn a_field_has_its_own_operations_and_no_integer_ones() {
    let arithmetic = "field F = 17u256;
        struct Pair { a: F, b: [F; 2] }
        fn swap(p: Pair) -> Pair { return Pair { a: p.b[1], b: [p.a; 2] }; }
        test \"division\" { let x: F = 7; assert x / 2 == 12 && x == 12 * 2; }
        test \"signs\" { let x: F = -1; assert x == 16 && x - 16 == 0 && -x == 1; }
        test \"functions\" {
            let x: F = 5;
            assert x * inv(x) == 1 && pow(x, 16) == 1 && to_u256(x) == 5u256;
            assert F::reduce(39) == x && F::reduce_wide(0, 1) == F::reduce(1);
            assert F::reduce(39u8) == x && F::value(x) == 5u256;
            assert to_be_bytes(x) == [5u8] && F::reduce_le_bytes([5, 0]) == x;
        }
        test \"checked\" {
            let good = F::from_u256(16); let bad = F::from_u256(17);
            assert good.ok && good.v == 16 && !bad.ok && !F::from_be_bytes([17]).ok;
            assert try_inv(good.v).ok && !try_inv(bad.v).ok && !sqrt(bad.v + 3).ok;
        }
        test \"aggregates\" {
            let p = swap(Pair { a: 1, b: [2, 3] });
            assert p == Pair { a: 3, b: [1, 1] } && p.b != [1, 3];
        }";
    assert_passes(&[("main.mb", arithmetic)]);

    for operation in [
        "x < y",
        "x >= y",
        "x % y",
        "x & y",
        "x | y",
        "x ^ y",
        "x << 1u8",
        "x >> 1u8",
        "x +% y",
        "x -% y",
        "x *% y",
        "~x",
        "x as u256",
    ] {
        let source = format!(
            "field F = 17u256; test \"t\" {{ let x: F = 1; let y = x; let z = {operation}; assert true; }}"
        );
        assert_eq!(one_error(&source).code, codes::FIELD_OPERATOR, "{source}");
    }
    let functions = "fn f(x: F) -> F { return x; } fn n(x: u256) -> bool { return x == 1; }";
    for (expression, code) in [
        ("f(1u256) == 1", codes::FIELD_MISMATCH),
        ("n(x)", codes::FIELD_MISMATCH),
        ("f(o) == 1", codes::FIELD_MISMATCH),
        ("x == o", codes::FIELD_MISMATCH),
        ("x + o == 1", codes::FIELD_MISMATCH),
        ("F::reduce(1i8) == x", codes::TYPE_MISMATCH),
        ("Other::reduce(1) == x", codes::FIELD_MISMATCH),
        ("inv(1u8) == 1", codes::TYPE_MISMATCH),
        ("F::reduce() == 1", codes::ARITY),
        ("F::order() == 1", codes::UNKNOWN_NAME),
        ("F { } == x", codes::UNKNOWN_NAME),
    ] {
        let source = format!(
            "field F = 17u256; field Other = 17u256; {functions}
             test \"t\" {{ let x: F = 1; let o: Other = 1; assert {expression}; }}"
        );
        assert_eq!(one_error(&source).code, code, "{source}");
    }
}

#[test]
fn a_zero_divisor_traps_at_the_operation() {
    let source = "field F = 17u256;
        fn over(x: F, y: F) -> F { return x / y; }
        test \"division\" { assert over(1, 0) == 0; }
        test \"inverse\" { let zero: F = 16 + 1; assert inv(zero) == 0; }";
    let checked = single(source);
    let sites: Vec<_> = (outcomes(&checked).into_iter())
        .map(|outcome| match outcome {
            Outcome::Trap { kind, span, .. } => (kind, &source[span.start..span.end]),
            other => panic!("{other:?}"),
        })
        .collect();
    let zero = TrapKind::DivisionByZero;
    assert_eq!(sites, [(zero, "x / y"), (zero, "inv(zero)")]);
}

const BLS_ORDER: &str = "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256";

#[test]
fn a_modulus_is_a_proven_prime() {
    let nested =
        "field P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffu256 by {
        2: 3, 3: 2, 5^2: 2, 17: 2, 257: 2, 641: 2, 1531: 2, 65537: 2, 490463: 2, 6700417: 2,
        0x926d1276e41fae13fdda5f78edb7802a76951509u256: 2 by {
            2^3: 7, 3^3: 2, 5: 2,
            0x22b559b5c816ae00f2378e18df38c5410ed597u256: 2 by {
                2: 3, 3^2: 2, 2411: 2, 34282281433: 2, 11290956913871: 2,
            },
        },
    };";
    let certified = format!(
        "field R = {BLS_ORDER} by {{ 2^32: 5, 3: 2, 11: 2, 19: 2, 10177: 2, 125527: 2, 859267: 2, 906349^2: 2 }};"
    );
    for (source, name, modulus) in [
        ("field F = 3;", "F", "3"),
        ("field F = 17u8;", "F", "17"),
        ("field F = 2 * 8 + 1;", "F", "17"),
        (
            "field F = 18446744073709551557;",
            "F",
            "18446744073709551557",
        ),
        (
            "field F = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;",
            "F",
            "57896044618658097711785492504343953926634992332820282019728792003956564819949",
        ),
        (
            nested,
            "P",
            "115792089210356248762697446949407573530086143415290314195533631308867097853951",
        ),
        (
            &certified,
            "R",
            "52435875175126190479447740508185965837690552500527637822603658699938581184513",
        ),
    ] {
        let program = single(source).program;
        let [field] = &program.fields[..] else {
            panic!("{source}: {:?}", program.fields);
        };
        assert_eq!(field.name, name, "{source}");
        assert_eq!(field.modulus().to_string(), modulus, "{source}");
        assert_eq!(field.encoding, ByteOrder::Big, "{source}");
        let legacy = milkybar_lang::compile(source).expect(source).fields;
        assert_eq!(program.fields, legacy, "{source}");
    }
    let uncertified = format!("field F = {BLS_ORDER};");
    let no_integer = "the modulus of `F` must be a constant integer expression";
    let even_or_small = "the modulus of `F` must be odd and at least 3";
    let unproven = "the modulus of `F` is not proven prime";
    for (source, message, note, site) in [
        ("field F = x;", no_integer, None, "F"),
        ("field F = true;", no_integer, None, "F"),
        ("field F = 1;", even_or_small, Some("it is 0x1"), "F"),
        ("field F = 3328;", even_or_small, Some("it is 0xd00"), "F"),
        (
            "field F = 3327;",
            unproven,
            Some("it is composite: 0x2 is a Miller-Rabin witness"),
            "F",
        ),
        (
            &uncertified,
            unproven,
            Some(
                "it is above 2^64, not a built-in standard prime, and has no certificate (`by { q^e: a, ... }`)",
            ),
            "F",
        ),
        (
            "field F = 3329 by { 2^4: 3 };",
            unproven,
            Some("the factors' product 0x10 is not above the square root of 0xd01"),
            "F",
        ),
        (
            "field F = 3329 by { 2^8: 1 };",
            unproven,
            Some("witness 0x1 for factor 0x2: gcd(a^((m - 1) / q) - 1, 0xd01) is not 1"),
            "F",
        ),
        (
            "field F = 3329 by { 2^8: x };",
            "a certificate entry must be constant integers",
            None,
            "2^8: x",
        ),
    ] {
        let error = one_error(source);
        assert_eq!(error.code, codes::FIELD_DECL, "{source}");
        assert_eq!(error.message, message, "{source}");
        let notes: Vec<_> = note.map(|n| (n.to_string(), None)).into_iter().collect();
        assert_eq!(error.notes, notes, "{source}");
        assert_eq!(&source[error.span.start..error.span.end], site, "{source}");
        let legacy = &milkybar_lang::compile(source).expect_err(source)[0];
        assert_eq!(error.message, legacy.message, "{source}");
        assert_eq!(error.notes, legacy.notes, "{source}");
    }
}

#[test]
fn malformed_field_items_are_rejected() {
    for source in [
        "field = 17;",
        "field F 17;",
        "field F = 17",
        "field F = 17 by 2: 3;",
        "field F = 17 by { 2^0: 3 };",
        "field F = 17 by { 2^4294967296: 3 };",
        "field F = 17 by { 2^4u8: 3 };",
        "field F = 17 by { 2^(4): 3 };",
        "field F = 17 by { 2 + 2: 3 };",
        "field F = 17 by { 2^4 };",
        "field F = 17 encoding;",
        "field F = 17 encoding middle_endian;",
        "field F = 17 encoding big_endian by { 2^4: 3 };",
        "field F = 17 encoding big_endian encoding big_endian;",
        "field let = 17;",
    ] {
        assert_eq!(one_error(source).code, codes::SYNTAX, "{source}");
    }
    let hex = one_error("field F = 0x11;");
    assert_eq!(hex.code, codes::BAD_INT_LITERAL);
    let deep = format!("field F = 17 {};", "by { 2: 3 ".repeat(100_000));
    assert_eq!(one_error(&deep).code, codes::TOO_DEEP);
    for second in [
        "field F = 19;",
        "struct F { a: u8 }",
        "fn F() -> bool { return true; }",
    ] {
        let source = format!("field F = 17; {second}");
        let errors = errors(&[("main.mb", &source)]);
        assert!(
            errors.iter().all(|e| e.code == codes::DUPLICATE),
            "{errors:?}"
        );
        assert_eq!(errors[0].span.start, source.rfind('F').unwrap());
    }
    let contextual = "field field = 17; struct S { field: field }
        fn f(field: field) -> S { return S { field: field }; }";
    single(contextual);
}

#[test]
fn a_declaration_sets_the_byte_order_of_a_message() {
    let source = "field Q = 3329u256;
        field B = 3329u256 encoding big_endian;
        pub field L = 3329u256 by { 2^8: 3 } encoding little_endian;";
    let fields = single(source).program.fields;
    let encodings: Vec<_> = fields.iter().map(|f| f.encoding).collect();
    assert_eq!(
        encodings,
        [ByteOrder::Big, ByteOrder::Big, ByteOrder::Little]
    );
}

const GROUP: &str = "pub field F = 17u256;
field Hidden = 19u256;
pub fn generator() -> F { return 3; }
fn shift(x: F) -> F { return x + 1; }
pub fn next(x: F) -> F { return shift(x); }
test \"own\" { assert shift(1) == 2; }
";

#[test]
fn n2_a_field_belongs_to_its_module() {
    let root = "import \"group.mb\" as g;
import \"other.mb\" as other;
field F = 17u256;
struct Pair { mine: F, theirs: g::F }
fn theirs(x: g::F) -> g::F { return x * g::generator(); }
test \"t\" {
    let p = Pair { mine: 5, theirs: g::F::reduce(22) };
    assert theirs(p.theirs) == 15 && to_u256(p.mine) == to_u256(p.theirs);
    assert g::next(4) == 5 && inv(p.mine) == 7 && other::same(p.theirs) == p.theirs;
}
";
    let other = "import \"group.mb\" as shared;
pub fn same(x: shared::F) -> shared::F { return x; }
";
    let files = [("main.mb", root), ("group.mb", GROUP), ("other.mb", other)];
    assert_passes(&files);
    let program = accepted(&files).program;
    let names: Vec<_> = program.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["group.mb::F", "group.mb::Hidden", "F"]);
    let theirs = program.function("theirs").unwrap();
    assert_eq!(pretty_type(&program, &theirs.ret), "group.mb::F");

    for (from, to, code, site) in [
        (
            "(p.theirs) == 15",
            "(p.mine) == 15",
            codes::FIELD_MISMATCH,
            "p.mine) == 15",
        ),
        (
            "mine: 5",
            "mine: g::generator()",
            codes::FIELD_MISMATCH,
            "g::generator(), th",
        ),
        (
            "same(p.theirs)",
            "same(p.mine)",
            codes::FIELD_MISMATCH,
            "p.mine) == p",
        ),
        (
            "theirs: g::F }",
            "theirs: g::Hidden }",
            codes::PRIVATE_ITEM,
            "theirs: g::Hidden",
        ),
        (
            "theirs: g::F }",
            "theirs: g::G }",
            codes::UNKNOWN_NAME,
            "theirs: g::G",
        ),
        (
            "theirs: g::F }",
            "theirs: Hidden }",
            codes::UNKNOWN_NAME,
            "theirs: H",
        ),
        (
            "g::F::reduce",
            "g::Hidden::reduce",
            codes::PRIVATE_ITEM,
            "g::Hidden::",
        ),
        (
            "g::F::reduce",
            "g::F::nope",
            codes::UNKNOWN_NAME,
            "g::F::nope",
        ),
        (
            "g::F::reduce",
            "g::G::reduce",
            codes::UNKNOWN_NAME,
            "g::G::reduce",
        ),
        (
            "g::F::reduce",
            "h::F::reduce",
            codes::UNKNOWN_NAME,
            "h::F::reduce",
        ),
        (
            "g::F::reduce",
            "Pair::reduce",
            codes::UNKNOWN_NAME,
            "Pair::reduce",
        ),
        (
            "g::F::reduce(22)",
            "F::reduce(22)",
            codes::FIELD_MISMATCH,
            "F::reduce(22)",
        ),
        (
            "inv(p.mine)",
            "g::shift(p.mine)",
            codes::PRIVATE_ITEM,
            "g::shift",
        ),
        (
            "inv(p.mine)",
            "g::inv(p.mine)",
            codes::UNKNOWN_NAME,
            "g::inv",
        ),
    ] {
        assert!(root.contains(from), "{from}");
        let changed = root.replacen(from, to, 1);
        let mut files = files;
        files[0].1 = &changed;
        let errors = errors(&files);
        assert_eq!(errors.len(), 1, "{to}: {errors:?}");
        assert_eq!(errors[0].code, code, "{to}: {errors:?}");
        assert_eq!(
            Some(errors[0].span.start),
            changed.rfind(site),
            "{to}: {errors:?}"
        );
    }

    let private = GROUP.replacen("pub field F", "field F", 1);
    let loaded = load(&[
        ("main.mb", root),
        ("group.mb", &private),
        ("other.mb", other),
    ]);
    let errors = loaded.checked.as_ref().expect_err("private");
    for code in [codes::PRIVATE_IN_PUBLIC, codes::PRIVATE_ITEM] {
        let error = errors.iter().find(|e| e.code == code).expect(code);
        assert_eq!(loaded.stage(error), Stage::Resolve);
    }
}

#[test]
fn a_root_function_cannot_replace_a_field_function() {
    let error = one_error("fn inv(x: u8) -> u8 { return x; } test \"t\" { assert true; }");
    assert_eq!(error.code, codes::BUILTIN_REDEFINED);
}

#[test]
fn a_failed_import_adds_no_errors_for_its_fields() {
    let root = "import \"group.mb\" as g;
        fn f(x: g::F) -> g::F { return g::F::reduce(1) + x; }";
    let broken = [("main.mb", root), ("group.mb", "field F = ;")];
    let codes_found: Vec<_> = errors(&broken).iter().map(|e| e.code).collect();
    assert_eq!(codes_found, [codes::SYNTAX]);
}

#[test]
fn m22_new_gives_some_canonical_value_or_none() {
    let generic = "field F = 17u256;
        type Same = F;
        fn or<V>(slot: Option<V>, other: V) -> V {
            return match slot { Option::Some(v) => v, Option::None => other };
        }
        fn first<const N: usize>(xs: [u8; N]) -> Option<F> { return F::new(xs[0]); }
        test \"canonical\" {
            assert F::new(0) == Option::Some(0) && F::new(16u8) == Option::Some(16);
            assert F::new(17u8) == Option::None && F::new(17) == Option::None;
            let wide: UInt<512> = 1 << 256;
            assert F::new(wide - 1) == Option::None && F::new(wide) == Option::None;
            assert F::new(wide + 5) == Option::None && F::new(wide >> 254) == Option::Some(4);
        }
        test \"inferred\" {
            assert or(F::new(9u16), 1) == 9 && or(F::new(99u16), 1) == 1;
            let all = [F::new(3u8), first([17]), first([2, 200])];
            assert all[0] != all[1] && or(all[2], 0) == 2 && Same::new(18u8) == all[1];
        }";
    assert_passes(&[("main.mb", generic)]);
    let own = "import \"group.mb\" as g;
        struct Option { some: g::F }
        test \"another option\" {
            let own = Option { some: 3 };
            assert g::is(g::F::new(3u8), own.some) && !g::is(g::F::new(20u8), own.some);
        }";
    let group = "pub field F = 17u256;
        pub fn is(slot: Option<F>, x: F) -> bool { return slot == Option::Some(x); }";
    assert_passes(&[("main.mb", own), ("group.mb", group)]);
}

#[test]
fn m22_new_takes_one_unsigned_integer_and_its_result_is_matched() {
    for (body, code, site) in [
        ("let x: F = F::new(1);", codes::FIELD_MISMATCH, "F::new(1)"),
        ("let x = F::new(1i8);", codes::TYPE_MISMATCH, "1i8"),
        ("let x = F::new(ONE);", codes::FIELD_MISMATCH, "ONE"),
        ("let x = F::new(1, 2);", codes::ARITY, "F::new(1, 2)"),
        (
            "let x: Option<G> = F::new(1);",
            codes::TYPE_MISMATCH,
            "F::new(1)",
        ),
    ] {
        let source = format!(
            "field F = 17u256; field G = 17u256; const ONE: F = 1; test \"t\" {{ {body} assert true; }}"
        );
        let error = one_error(&source);
        assert_eq!(error.code, code, "{body}: {error:?}");
        assert_eq!(&source[error.span.start..error.span.end], site, "{body}");
    }
    let legacy = "field F = 17; fn f(x: u256) -> bool { let y = F::new(x); return true; }";
    let errors = milkybar_lang::compile(legacy).unwrap_err();
    assert_eq!(errors[0].code, codes::UNKNOWN_NAME, "{errors:?}");
}

#[test]
fn e10_a_match_on_whether_a_secret_is_canonical_is_refused() {
    let source = |body: &str| {
        format!("field F = 17u256; fn f(x: secret u256) -> secret F {{ return {body}; }}")
    };
    let leaks = |body: &str| secrecy::check(&single(&source(body)).program);
    let found = leaks("match F::new(x) { Option::Some(v) => v, Option::None => 0 }");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].code, codes::SECRET_BRANCH);
    assert!(leaks("select(F::new(x) == Option::None, 0, F::reduce(x))").is_empty());
}

#[test]
fn entries_checked_later_see_the_fields() {
    let checked = accepted(&[
        ("main.mb", "import \"group.mb\" as g; field F = 97u256;"),
        ("group.mb", GROUP),
    ]);
    let program = checked.with_items(Vec::new(), Vec::new()).unwrap();
    assert_eq!(program.fields, checked.program.fields);
    assert_eq!(program.fields[2].modulus(), 97.into());
    assert!(!program.fields[2].is_wide());
}

#[test]
fn constants_fields_and_lengths_may_depend_on_each_other() {
    assert_passes(&[(
        "main.mb",
        "struct Point { x: F, tail: [F; SIZE] }
const ORIGIN: Point = Point { x: THREE, tail: [THREE * 2; SIZE] };
const THREE: F = 5;
field F = MODULUS by { 2 ^ 4: WITNESS };
const MODULUS: u256 = OFFSET + SIZE as u256;
const OFFSET: u256 = 15;
const WITNESS: u256 = 3;
const SIZE: u64 = 2;
fn shifted(xs: [F; SIZE]) -> F { let THREE: F = 1; return xs[0] + THREE; }
test \"t\" {
    assert ORIGIN.x == 5 && ORIGIN.tail == [10, 10];
    assert shifted(ORIGIN.tail) == 11;
    if true { let MODULUS = 1u256; assert F::reduce(MODULUS) == 1; }
    let mut x = ORIGIN;
    for i in 0..SIZE { x.tail[i] = x.tail[i] * F::reduce(MODULUS + 1); }
    assert x == ORIGIN;
}
",
    )]);
}

#[test]
fn a_field_and_a_constant_are_imported_together() {
    let library = "pub field F = MODULUS;
const MODULUS: u256 = 17;
pub const ROOTS: [F; COUNT] = [2, 3];
pub const COUNT: u64 = 2;
";
    let root = "import \"lib.mb\" as lib;
const MODULUS: u256 = 19;
field G = MODULUS;
const FIRST: lib::F = lib::ROOTS_FIRST;
test \"t\" {
    let all: [lib::F; lib::COUNT] = lib::ROOTS;
    assert all[1] * 6 == 1 && FIRST == 2;
    let g: G = 18;
    assert g + 1 == 0;
}
";
    let library = format!("{library}pub const ROOTS_FIRST: F = 2;\n");
    assert_passes(&[("main.mb", root), ("lib.mb", &library)]);
    let private = root.replace("lib::COUNT", "lib::MODULUS as u64");
    let found = errors(&[("main.mb", &private), ("lib.mb", &library)]);
    assert_eq!(found[0].code, codes::PRIVATE_ITEM);
}

#[test]
fn a_cycle_through_a_field_is_reported_once() {
    for source in [
        "field F = N; const N: u256 = X as u256; const X: F = 1;",
        "field F = N; const N: u256 = S as u256; const S: u64 = 1 as F as u64;",
        "struct S { x: F } const P: S = S { x: 1 }; const N: u256 = 17 + P.y; field F = N;",
        "field F = 17u256 by { 2 ^ 4: W }; const W: u256 = 3 + V as u256; const V: F = 0;",
    ] {
        assert_eq!(one_error(source).code, codes::RECURSION, "{source}");
    }
    for source in [
        "field F = N; const N: u256 = 16; const X: F = 1;",
        "field F = x;",
        "field F = N; const N: bool = true; const X: F = 1;",
    ] {
        assert!(!errors(&[("main.mb", source)]).is_empty(), "{source}");
    }
}
