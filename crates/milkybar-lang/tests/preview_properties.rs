use milkybar_lang::preview::{Caller, Loaded, check};
use milkybar_lang::{Type, codes, secrecy};
use milkybar_source::Stage;

const CAP: &str = "fn cap(x: u8) -> u8 {
    let over = (x > 10u8) as u8;
    return x * (1u8 - over) + 10u8 * over;
}
";

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        let (_, text) = files.iter().find(|(p, _)| *p == path)?;
        Some(text.to_string())
    })
}

fn rejected(source: &str) -> Vec<(&'static str, Stage, usize)> {
    let loaded = load(&[("main.mb", source)]);
    let errors = loaded.checked.as_ref().expect_err(source);
    (errors.iter())
        .map(|d| (d.code, loaded.stage(d), d.span.start))
        .collect()
}

#[test]
fn a_property_shares_the_functions_of_its_module_and_imports() {
    let lib = format!("pub {CAP}property inner(y: bool) {{ assert y || !y; }}");
    let root = "import \"lib.mb\" as lib;
fn below(x: u8, limit: u8) -> bool { return x <= limit; }
property small_cap(x: u8) { let y = lib::cap(x); assert below(y, 10u8); }
property ordered(a: bool, n: u16) { assert a == a && n >= 0; }
test \"zero\" { assert lib::cap(0) == 0; }
";
    let loaded = load(&[("main.mb", root), ("lib.mb", &lib)]);
    assert_eq!((loaded.root_tests, loaded.root_properties), (1, 2));
    let checked = loaded.checked.expect("checks");
    let names = |funcs: &[milkybar_lang::ir::FuncDef]| -> Vec<String> {
        funcs.iter().map(|f| f.name.clone()).collect()
    };
    assert_eq!(names(&checked.properties), ["small_cap", "ordered"]);
    assert_eq!(names(&checked.program.funcs), ["lib.mb::cap", "below"]);
    assert_eq!(
        names(&checked.with_properties().funcs),
        ["lib.mb::cap", "below", "small_cap", "ordered"]
    );
    let callers: Vec<_> = (checked.calls.iter())
        .filter(|c| c.caller == Caller::Property("small_cap".into()))
        .map(|c| c.target.0)
        .collect();
    assert_eq!(callers, [0, 1]);
}

#[test]
fn a_property_input_resolves_structures_like_a_function_parameter() {
    let lib = "pub struct Pair { a: u8, b: u8 }
struct Hidden { a: u8 }
pub fn sum(p: Pair) -> u8 { return p.a; }";
    let root = |ty: &str| {
        format!(
            "import \"lib.mb\" as lib;
struct Pair {{ a: u8, b: u8 }}
fn first(p: Pair) -> u8 {{ return p.a; }}
property p(x: {ty}, n: [u8; 2]) {{ assert n[0] == n[0] && lib::sum(x) == x.a; }}"
        )
    };
    let load = |ty: &str| load(&[("main.mb", &root(ty)), ("lib.mb", lib)]);
    let checked = load("lib::Pair").checked.expect("checks");
    assert_eq!(checked.properties[0].params.len(), 2);
    for (ty, code) in [
        ("Pair", codes::TYPE_MISMATCH),
        ("lib::Hidden", codes::PRIVATE_ITEM),
        ("Missing", codes::UNKNOWN_NAME),
    ] {
        let errors = load(ty).checked.expect_err(ty);
        assert_eq!(errors[0].code, code, "{ty}");
    }
}

#[test]
fn a_property_body_follows_the_ordinary_rules() {
    for (property, code, stage, site) in [
        (
            "property p(x: u8) { assert missing(x); }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "missing",
        ),
        (
            "property p(x: u8) { assert cap(x) == y; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "y; }",
        ),
        (
            "property p(x: u16) { assert cap(x) == 0; }",
            codes::TYPE_MISMATCH,
            Stage::Type,
            "x) ==",
        ),
        (
            "property p(x: u8) { assert cap(x); }",
            codes::TYPE_MISMATCH,
            Stage::Type,
            "cap(x); }",
        ),
        (
            "property p(x: u8, x: u8) { assert x == x; }",
            codes::DUPLICATE,
            Stage::Resolve,
            "x: u8) { a",
        ),
        (
            "property cap(x: u8) { assert x == x; }",
            codes::DUPLICATE,
            Stage::Parse,
            "cap(x: u8) { a",
        ),
        (
            "property p(x: u8) { assert x == x; } test \"t\" { assert p(1); }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "p(1)",
        ),
        (
            "property p(x: [(); 1]) { assert true; }",
            codes::UNSUPPORTED,
            Stage::Type,
            "[(); 1]",
        ),
        (
            "property p(x: u8) { let y = x; }",
            codes::SYNTAX,
            Stage::Parse,
            "}",
        ),
        (
            "property p(x: u8) { assert true; return; }",
            codes::SYNTAX,
            Stage::Parse,
            "return; }",
        ),
        (
            "property p(x: u8) assert x == x; fn f(a: u8) -> u8 { return a; }",
            codes::SYNTAX,
            Stage::Parse,
            "assert x",
        ),
        (
            "property p(x: u8) where cap(x) { assert x == x; }",
            codes::TYPE_MISMATCH,
            Stage::Type,
            "cap(x)",
        ),
        (
            "property p(x: u8) where y < 9 { let y = x; assert y == x; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "y < 9",
        ),
        (
            "property p(x: u8) where { assert x == x; }",
            codes::SYNTAX,
            Stage::Parse,
            "{ assert",
        ),
        (
            "property p(x: u8) where x < 9 where x > 1 { assert x == x; }",
            codes::SYNTAX,
            Stage::Parse,
            "where x > 1",
        ),
        (
            "property p(x: u8) where x < 9; fn f(a: u8) -> u8 { return a; }",
            codes::SYNTAX,
            Stage::Parse,
            "; fn",
        ),
        (
            "property p(x: u8) where x < 9 { let y = x; }",
            codes::SYNTAX,
            Stage::Parse,
            "}",
        ),
        (
            "property p { assert true; }",
            codes::SYNTAX,
            Stage::Parse,
            "{ assert true",
        ),
        (
            "pub property p(x: u8) { assert x == x; }",
            codes::PUB_MISPLACED,
            Stage::Parse,
            "pub",
        ),
    ] {
        let source = format!("{CAP}{property}");
        let start = CAP.len() + property.rfind(site).expect(site);
        assert_eq!(rejected(&source), [(code, stage, start)], "{property}");
    }
}

#[test]
fn an_imported_property_is_checked_and_not_selected() {
    let root = "import \"lib.mb\" as lib; test \"t\" { assert lib::f(); }";
    let lib = "pub fn f() -> bool { return true; } property p(x: u8) { assert x; }";
    let errors = (load(&[("main.mb", root), ("lib.mb", lib)]).checked).expect_err("ill-typed");
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].code, codes::TYPE_MISMATCH);

    let lib = lib.replace("assert x;", "assert x == x;");
    let loaded = load(&[("main.mb", root), ("lib.mb", &lib)]);
    assert_eq!(loaded.root_properties, 0);
    assert!(loaded.checked.expect("checks").properties.is_empty());
}

#[test]
fn each_effect_is_rejected_at_its_site() {
    let protocol = "protocol P { role A {} role B {} step s { A { let x = true; } A -> B: x; } }\n";
    for (body, site) in [
        ("let y = random(u8); assert y == x;", "random"),
        ("let y = random(Bytes<32>); assert true;", "random"),
        ("assert now() >= 0u64;", "now"),
        ("set used = x; assert true;", "set"),
        ("assert A.used == x;", "A.used"),
        ("send x to B; assert true;", "send"),
        ("A -> B: x; assert true;", "A ->"),
    ] {
        let source = format!("{protocol}property p(x: u8) {{ {body} }}");
        let start = source.rfind(site).unwrap();
        let expected = [(codes::EFFECT, Stage::Effects, start)];
        assert_eq!(rejected(&source), expected, "{body}");
    }
    for (filter, site) in [
        ("random(u8) == x", "random"),
        ("x == 1 && now() == 0", "now"),
        ("(A.used == x)", "A.used"),
    ] {
        let source = format!("{protocol}property p(x: u8) where {filter} {{ assert true; }}");
        let start = source.rfind(site).unwrap();
        let expected = [(codes::EFFECT, Stage::Effects, start)];
        assert_eq!(rejected(&source), expected, "{filter}");
    }
    for two in [
        "property p(x: u8) { let y = random(u8); assert now() == 0; }",
        "property p(x: u8) where random(u8) == x { assert now() == 0; }",
    ] {
        assert_eq!(rejected(two).len(), 2, "{two}");
    }
    let through_a_function = "fn f() -> u64 { return now(); } property p() { assert f() == 0; }";
    let site = through_a_function.find("now").unwrap();
    assert_eq!(
        rejected(through_a_function),
        [(codes::UNKNOWN_NAME, Stage::Resolve, site)]
    );
}

#[test]
fn a_filter_is_an_ordinary_expression_over_the_inputs() {
    let source = "const LIMIT: u8 = 9;
struct S { a: u8 }
fn first(s: S) -> u8 { return s.a; }
property named(ok: bool) where ok { assert ok; }
property nested(x: u8) where (first(S { a: x }) < LIMIT) && [x; 2][0] > 1 { let x = 0u8; assert x == 0; }
property plain(where: u8) { assert where == where; }";
    let checked = load(&[("main.mb", source)]).checked.expect("checks");
    let returned: Vec<_> = (checked.properties.iter())
        .map(|p| (p.name.as_str(), p.ret.clone()))
        .collect();
    assert_eq!(
        returned,
        [
            ("named", Type::Bool),
            ("nested", Type::Bool),
            ("plain", Type::Unit)
        ]
    );
    let callers: Vec<_> = checked.calls.iter().map(|c| &c.caller).collect();
    assert_eq!(callers, [&Caller::Property("nested".into())]);
}

#[test]
fn a_secret_cannot_decide_which_inputs_are_admitted() {
    let source = "property p(x: u8) where hidden(x) == 1 { assert x == x; }
fn hidden(x: u8) -> secret u8 { return x; }";
    let checked = load(&[("main.mb", source)]).checked.expect("checks");
    let leaks = secrecy::check(&checked.audited());
    let found: Vec<_> = leaks.iter().map(|d| (d.code, d.span.start)).collect();
    assert_eq!(
        found,
        [(codes::SECRET_BRANCH, source.find("hidden").unwrap())]
    );
}

#[test]
fn a_function_may_have_the_name_of_an_effect() {
    let source = "property p(x: u8) { assert random(x) == now(x); }
fn random(x: u8) -> u8 { return x; }
fn now(set: u8) -> u8 { let send = set; return send; }";
    assert!(load(&[("main.mb", source)]).checked.is_ok());
}

#[test]
fn a_property_has_no_contract_and_no_effects() {
    let contract = |clause| format!("only a function has a `{clause}` clause");
    let effects = "only a function in the body of a role has an `effects` list, before any `where`"
        .to_string();
    for (source, clause, code, message) in [
        (
            "property p(x: u8) requires true { assert true; }",
            "requires",
            codes::SYNTAX,
            contract("requires"),
        ),
        (
            "property p(x: u8) where x < 9 requires true { assert true; }",
            "requires",
            codes::SYNTAX,
            contract("requires"),
        ),
        (
            "property p(x: u8) ensures true { assert true; }",
            "ensures",
            codes::SYNTAX,
            contract("ensures"),
        ),
        (
            "property p(x: u8) effects(state) { assert true; }",
            "effects",
            codes::EFFECT,
            effects.clone(),
        ),
        (
            "fn f(x: u8) -> u8 effects(state) requires x < 9 { return x; }",
            "effects",
            codes::EFFECT,
            effects,
        ),
    ] {
        let stage = if source.starts_with("fn") {
            Stage::Effects
        } else {
            Stage::Parse
        };
        let expected = [(code, stage, source.find(clause).unwrap())];
        assert_eq!(rejected(source), expected, "{source}");
        let errors = (load(&[("main.mb", source)]).checked).unwrap_err();
        assert_eq!(errors[0].message, message);
    }
}
