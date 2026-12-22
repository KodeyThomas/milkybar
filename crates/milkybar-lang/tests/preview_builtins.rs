use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, run_tests};
use milkybar_source::Stage;

const NAMES: [&str; 20] = [
    "select",
    "checked_add",
    "checked_sub",
    "checked_mul",
    "saturating_add",
    "saturating_sub",
    "saturating_mul",
    "len",
    "target_isa",
    "declassify",
    "Checked",
    "inv",
    "try_inv",
    "sqrt",
    "pow",
    "to_u256",
    "to_le_bytes",
    "to_be_bytes",
    "UInt",
    "Int",
];

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        (files.iter())
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
}

fn passes(files: &[(&str, &str)]) -> Checked {
    let checked = load(files).checked;
    let checked = checked.unwrap_or_else(|errors| panic!("{files:?}: {errors:?}"));
    let results = run_tests(&checked.program, &InterpOptions::default());
    assert!(!results.is_empty(), "{files:?}");
    for test in results {
        assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
    }
    checked
}

fn errors(files: &[(&str, &str)]) -> Vec<(Stage, Diagnostic)> {
    let loaded = load(files);
    let errors = loaded.checked.as_ref().expect_err("rejected");
    (errors.iter())
        .map(|e| (loaded.stage(e), e.clone()))
        .collect()
}

fn rejects(files: &[(&str, &str)], code: &str, site: &str) {
    let found = errors(files);
    let [(_, error)] = found.as_slice() else {
        panic!("{files:?}: {found:?}");
    };
    assert_eq!(error.code, code, "{files:?}: {error:?}");
    let source = files[0].1;
    assert_eq!(
        &source[error.span.start..error.span.end],
        site,
        "{files:?}: {error:?}"
    );
}

#[test]
fn a_literal_takes_the_type_of_the_other_operand_or_the_expected_one() {
    passes(&[(
        "main.mb",
        "fn both(a: u8) -> Checked<u8> { return checked_add(a, 1); }
        struct Kept { sum: Checked<u16>, all: [Checked<u8>; 2] }
        test \"types\" {
            let left: u8 = select(true, 1, 2);
            let wide: u256 = saturating_mul(3, 5);
            let default = checked_add(1, 2).v;
            assert left == 1u8 && wide == 15u256 && default == 3u64;
            let kept = Kept { sum: checked_sub(1, 2u16), all: [both(255), both(1)] };
            assert kept.sum.v == 65535 && !kept.all[0].ok && kept.all[1].v == 2;
            let declared: Checked<u16> = kept.sum;
            assert declared == kept.sum;
        }",
    )]);
}

#[test]
fn x7_takes_no_other_type_and_no_other_place() {
    let reject = |body: &str, code: &str, site: &str| {
        let source = format!(
            "field F = 17u256; struct S {{ a: u8 }}
            fn f(s: S, a: [u8; 2], x: F, n: u8, c: bool) -> u8 {{ {body} return 0; }}"
        );
        rejects(&[("main.mb", &source)], code, site);
    };
    for call in [
        "select(c, s, s)",
        "select(c, a, a)",
        "checked_add(c, c)",
        "checked_add(x, x)",
        "saturating_sub(a, a)",
    ] {
        reject(&format!("let y = {call};"), codes::TYPE_MISMATCH, call);
    }
    reject("let y = len(n);", codes::TYPE_MISMATCH, "len(n)");
    reject("let y = select(n, n, n);", codes::TYPE_MISMATCH, "n");
    reject(
        "let y = checked_add(n, 1u16);",
        codes::TYPE_MISMATCH,
        "1u16",
    );
    for call in [
        "select(c, n)",
        "checked_mul(n)",
        "len()",
        "len(a, a)",
        "target_isa(n)",
        "pow(x)",
    ] {
        reject(&format!("let y = {call};"), codes::ARITY, call);
    }
    for call in [
        "select(c, n, n)",
        "saturating_add(n, n)",
        "len(a)",
        "target_isa()",
        "inv(x)",
    ] {
        reject(&format!("{call};"), codes::NO_EFFECT, call);
    }
    for call in ["Checked { ok: c, v: n }", "Checked(n)"] {
        reject(&format!("let y = {call};"), codes::UNKNOWN_NAME, call);
    }

    passes(&[(
        "main.mb",
        "table T: [u8; 3] = [1, 2, 3]; const N: u64 = len(T) + 1;
        test \"t\" { let a = [0u8; N]; assert len(a) == 4; }",
    )]);
    for call in [
        "select(true, 1, 2)",
        "saturating_add(1, 2)",
        "target_isa()",
        "to_u256(ONE)",
        "F::reduce(1)",
    ] {
        let source = format!("field F = 17; const ONE: F = 1; const N: u64 = {call};");
        rejects(&[("main.mb", &source)], codes::NOT_CONSTANT, call);
    }
}

#[test]
fn c96_every_declaration_with_a_built_in_name_is_rejected_at_the_name() {
    let library = |item: &str| {
        format!("{item} pub fn used() -> u8 {{ return 1; }} test \"t\" {{ assert true; }}")
    };
    let root = "import \"lib.mb\" as lib; test \"root\" { assert lib::used() == 1; }";
    for name in NAMES {
        for item in [
            format!("fn {name}() -> u8 {{ return 1; }}"),
            format!("pub fn {name}(x: u8) -> u8 {{ return x; }}"),
            format!("const {name}: u8 = 1;"),
            format!("table {name}: [u8; 1] = [1];"),
            format!("struct {name} {{ x: u8 }}"),
            format!("field {name} = 17u256;"),
            format!("property {name}(x: bool) {{ assert x || !x; }}"),
        ] {
            let source = library(&item);
            for (files, base) in [
                (vec![("main.mb", source.as_str())], 0),
                (vec![("main.mb", root), ("lib.mb", &source)], root.len() + 1),
            ] {
                let found = errors(&files);
                let [(stage, error)] = found.as_slice() else {
                    panic!("{item}: {found:?}");
                };
                assert_eq!(*stage, Stage::Resolve, "{item}");
                assert_eq!(error.code, codes::BUILTIN_REDEFINED, "{item}");
                let at = source.find(name).unwrap();
                assert_eq!(error.span.start - base, at, "{item}");
                assert_eq!(error.span.end - error.span.start, name.len());
            }
        }
        let alias = format!("import \"lib.mb\" as {name}; test \"t\" {{ assert true; }}");
        let files = [("main.mb", alias.as_str()), ("lib.mb", &library(""))];
        rejects(&files, codes::BUILTIN_REDEFINED, name);
        let helper = format!(
            "protocol P {{ role A {{ fn {name}() -> u8 {{ return 1; }} }} step s {{ A {{ let x = 1u8; }} }} }}"
        );
        rejects(&[("main.mb", &helper)], codes::BUILTIN_REDEFINED, name);
    }
    let twice = "fn len() -> u8 { return 1; } fn len() -> u8 { return 2; } struct select { x: u8 }";
    let found = errors(&[("main.mb", twice)]);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(
        found
            .iter()
            .all(|(_, e)| e.code == codes::BUILTIN_REDEFINED)
    );
}

#[test]
fn x8_a_call_always_means_the_built_in() {
    let other = "pub struct Row { len: u8 } pub fn row() -> Row { return Row { len: 3 }; }";
    let root = "import \"other.mb\" as other;
        struct Checks { select: bool, inv: u8 }
        fn first(select: u64, len: [u8; 2]) -> u64 { return select(true, select, len(len)); }
        fn reduce(x: u8) -> u8 { return x; }
        fn random(x: u8) -> u8 { return x + 1; }
        test \"locals\" {
            let select = 1u64;
            assert select(true, 1u64, select) == 1;
            let inv = Checks { select: false, inv: 2 };
            assert first(select, [0; 2]) == 1 && inv.inv == 2 && !inv.select;
            assert other::row().len == 3 && reduce(1) == 1 && random(1) == 2;
        }";
    passes(&[("main.mb", root), ("other.mb", other)]);
    for call in [
        "other::len([1u8])",
        "other::select(true, 1, 2)",
        "other::target_isa()",
    ] {
        let source = format!("import \"other.mb\" as other; fn f() {{ let x = {call}; }}");
        let files = [("main.mb", source.as_str()), ("other.mb", other)];
        rejects(&files, codes::UNKNOWN_NAME, call);
    }
}

#[test]
fn x9_a_free_function_takes_a_field_and_a_member_is_found_through_its_type() {
    let library = "pub field G = 3329u256; field Hidden = 17u256;";
    let source = |call: &str| {
        format!(
            "import \"lib.mb\" as lib; field F = 17u256;
            fn f(x: F, n: u256) {{ let y = {call}; }}"
        )
    };
    let check = |call: &str, code: &str| {
        let source = source(call);
        rejects(&[("main.mb", &source), ("lib.mb", library)], code, call);
    };
    for name in ["inv", "try_inv", "sqrt", "to_u256", "to_le_bytes"] {
        let source = source(&format!("{name}(n)"));
        let files = [("main.mb", source.as_str()), ("lib.mb", library)];
        rejects(&files, codes::TYPE_MISMATCH, "n");
    }
    check("F::inv(x)", codes::UNKNOWN_NAME);
    check("F::order()", codes::UNKNOWN_NAME);
    check("lib::Hidden::reduce(n)", codes::PRIVATE_ITEM);
    let good = source("to_u256(lib::G::reduce(n))");
    assert!(
        load(&[("main.mb", &good), ("lib.mb", library)])
            .checked
            .is_ok()
    );
}
