use milkybar_lang::ir::Blame;
use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome, Severity, Span, U256, audit, call_function, codes,
    contract, ir, secrecy,
};
use milkybar_source::Stage;

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        let (_, text) = files.iter().find(|(p, _)| *p == path)?;
        Some(text.to_string())
    })
}

fn checked(source: &str) -> Checked {
    let loaded = load(&[("main.mb", source)]);
    (loaded.checked).unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn byte(x: u64) -> Value {
    Value::Int(U256::from_u64(x))
}

fn call(program: &ir::Program, name: &str, args: &[u64]) -> Result<Value, Outcome> {
    let args = args.iter().copied().map(byte).collect();
    match call_function(program, name, args, &InterpOptions::default()) {
        Ok(value) => Ok(value),
        Err(CallFailure::Exit(outcome)) => Err(outcome),
        Err(other) => panic!("{name}: {other:?}"),
    }
}

#[test]
fn a_clause_follows_the_whole_signature_and_ends_at_the_next_one() {
    let source = "struct S { a: u8 }
const LIMIT: u8 = 9;
fn both(x: u8, s: S) -> u8
    requires x < LIMIT && (S { a: x }).a == x
    requires x as u64 < 8
    ensures result == x as u8
    ensures result <= s.a || true
{ return x; }
fn sized<const N: usize>(xs: [u8; N]) -> u64 where N > 1 requires xs[0] < 5 ensures result == N { return len(xs); }
fn nothing(x: bool) requires x ensures x {}
fn named(requires: u8) -> bool requires requires > 1 { let ensures = requires; return ensures > 1; }
test \"instances\" { assert sized([1u8, 2]) == 2; }
";
    let program = checked(source).program;
    let clauses = |name: &str| {
        let contract = &program.function(name).unwrap().contract;
        (contract.requires.len(), contract.ensures.len())
    };
    assert_eq!(clauses("both"), (2, 2));
    assert_eq!(clauses("sized<2>"), (1, 1));
    assert_eq!(clauses("nothing"), (1, 1));
    assert_eq!(clauses("named"), (1, 0));
    let both = &program.function("both").unwrap().contract;
    let text = |span: Span| &source[span.start..span.end];
    let texts: Vec<_> = both.clauses().map(|c| text(c.span)).collect();
    assert_eq!(
        texts,
        [
            "requires x < LIMIT && (S { a: x }).a == x",
            "requires x as u64 < 8",
            "ensures result == x as u8",
            "ensures result <= s.a || true",
        ]
    );
}

#[test]
fn an_invalid_clause_is_rejected_in_its_stage_although_nothing_evaluates_it() {
    for (source, code, stage, at) in [
        (
            "fn f(x: u8) -> u8 ensures result > 0 requires x > 0 { return x; }",
            codes::SYNTAX,
            Stage::Parse,
            "requires",
        ),
        (
            "fn f(x: u8) -> u8 requires { return x; }",
            codes::SYNTAX,
            Stage::Parse,
            "{",
        ),
        (
            "fn f(x: u8) -> u8 requires x > 0, x < 9 { return x; }",
            codes::SYNTAX,
            Stage::Parse,
            ",",
        ),
        (
            "fn f(x: u8) -> u8 { requires x > 0; return x; }",
            codes::SYNTAX,
            Stage::Parse,
            "x > 0;",
        ),
        (
            "fn f(x: u8) -> u8 requires result > 0 { return x; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "result",
        ),
        (
            "const result: u8 = 1; fn f(x: u8) -> u8 requires 0 < result { return x; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "result {",
        ),
        (
            "fn f(result: u8) -> u8 requires 0 < result { return 1; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "result {",
        ),
        (
            "fn f(result: u8) -> u8 ensures result > 0 { return 1; }",
            codes::DUPLICATE,
            Stage::Resolve,
            "result",
        ),
        (
            "fn f(x: u8) ensures result == x {}",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "result",
        ),
        (
            "fn f(x: u8) -> u8 ensures y == x { let y = x; return y; }",
            codes::UNKNOWN_NAME,
            Stage::Resolve,
            "y == x",
        ),
        (
            "fn f(x: u8) -> u8 requires x { return x; }",
            codes::TYPE_MISMATCH,
            Stage::Type,
            "x {",
        ),
        (
            "fn f(x: u8) -> u8 ensures result == 1u16 { return x; }",
            codes::TYPE_MISMATCH,
            Stage::Type,
            "1u16",
        ),
        (
            "fn f(x: u8) -> u8 requires random(u8) > 0 { return x; }",
            codes::EFFECT,
            Stage::Effects,
            "random",
        ),
    ] {
        let loaded = load(&[("main.mb", source)]);
        let errors = loaded.checked.as_ref().expect_err(source);
        let found = (errors[0].code, loaded.stage(&errors[0]));
        let start = errors[0].span.start;
        assert_eq!(found, (code, stage), "{source}: {errors:?}");
        assert_eq!(start, source.find(at).unwrap(), "{source}: {errors:?}");
        assert_eq!(errors.len(), 1, "{source}: {errors:?}");
    }
}

#[test]
fn a_clause_cannot_make_a_function_call_itself() {
    for source in [
        "fn f(x: u8) -> u8 ensures result == f(x) { return x; }",
        "fn f(x: u8) -> u8 requires g(x) { return x; } fn g(x: u8) -> bool { return f(x) > 0; }",
        "fn f(x: u8) -> u8 requires g(x) { return x; } fn g(x: u8) -> bool requires f(x) > 0 { return true; }",
    ] {
        let errors = load(&[("main.mb", source)]).checked.expect_err(source);
        assert_eq!(errors[0].code, codes::RECURSION, "{source}: {errors:?}");
    }
}

#[test]
fn a_clause_resolves_names_in_its_own_module() {
    let lib = "const LIMIT: u8 = 9;
fn small(x: u8) -> bool { return x < LIMIT; }
pub fn next(x: u8) -> u8 requires small(x) ensures result <= LIMIT { return x + 1; }
";
    let main = "import \"lib.mb\" as lib;
const LIMIT: u8 = 1;
fn small(x: u8) -> bool { return false; }
pub fn twice(x: u8) -> u8 { return lib::next(lib::next(x)); }
";
    let program = |lib: &str| load(&[("main.mb", main), ("lib.mb", lib)]).checked;
    let enforced = contract::enforce(program(lib).unwrap().program);
    assert_eq!(call(&enforced, "twice", &[7]).unwrap(), byte(9));
    assert!(matches!(
        call(&enforced, "twice", &[8]),
        Err(Outcome::Reject {
            blame: Some(Blame::Call(Some(_))),
            ..
        })
    ));

    let hidden = lib.replace("pub fn next", "fn next");
    let errors = program(&hidden).unwrap_err();
    assert!(errors.iter().all(|e| e.code == codes::PRIVATE_ITEM));
}

#[test]
fn contracts_change_nothing_until_they_are_enforced() {
    let plain = "pub fn f(x: u8) -> u8 { return x; }\n";
    let broken = "pub fn f(x: u8) -> u8 requires 1 / (x - x) > x ensures false { return x; }\n";
    let program = checked(broken).program;
    assert_eq!(call(&program, "f", &[3]).unwrap(), byte(3));
    let used = |program: &ir::Program| {
        let tests = milkybar_lang::run_tests(program, &InterpOptions::default());
        format!("{:?}", tests[0].outcome)
    };
    let test = "test \"t\" { assert f(3) == 3; }\n";
    let [plain, broken] = [plain, broken].map(|f| checked(&format!("{test}{f}")).program);
    assert_eq!(used(&plain), used(&broken));
    assert!(matches!(
        call(&contract::enforce(broken), "f", &[3]),
        Err(Outcome::Trap { .. })
    ));
    let same = contract::enforce(plain.clone());
    assert_eq!(format!("{same:?}"), format!("{plain:?}"));
}

#[test]
fn a_host_call_has_no_call_site_to_blame() {
    let source = "pub fn f(x: u8) -> u8 requires x > 1 { return g(x); }
pub fn g(x: u8) -> u8 requires x > 2 { return x; }
";
    let program = contract::enforce(checked(source).program);
    let blamed = |name: &str, x: u64| match call(&program, name, &[x]) {
        Ok(_) => None,
        Err(Outcome::Reject { span, blame, .. }) => {
            let site = match blame.expect("a contract") {
                Blame::Call(site) => site.map(|s| &source[s.start..s.end]),
                Blame::Return(_) => panic!("no postcondition"),
            };
            Some((&source[span.start..span.end], site))
        }
        Err(other) => panic!("{other:?}"),
    };
    assert_eq!(blamed("f", 1), Some(("requires x > 1", None)));
    assert_eq!(blamed("f", 2), Some(("requires x > 2", Some("g(x)"))));
    assert_eq!(blamed("f", 3), None);
    assert_eq!(blamed("g", 2), Some(("requires x > 2", None)));
}

#[test]
fn an_enforced_function_keeps_its_name_in_reports() {
    for (name, source) in [
        ("cap", "cap"),
        ("cap@body", "cap"),
        ("cap<3>@12", "cap<3>"),
        ("a@b/m.mb::cap", "a@b/m.mb::cap"),
        ("a@b/m.mb::cap@0", "a@b/m.mb::cap"),
    ] {
        assert_eq!(contract::source_name(name), source);
    }
}

fn leaks(source: &str) -> Vec<(&'static str, &str)> {
    (secrecy::check(&checked(source).audited()).iter())
        .filter(|d| d.severity == Severity::Error)
        .map(|d| (d.code, &source[d.span.start..d.span.end]))
        .collect()
}

#[test]
fn a_contract_that_observes_a_secret_is_a_leak_in_either_mode() {
    let direct = "fn f(k: secret u8) -> u8 requires k != 0 { return 1; }";
    assert_eq!(leaks(direct), [(codes::SECRET_ASSERT, "k != 0")]);
    let result = "fn f(k: secret u8) -> u8 ensures result != 0 { return k; }";
    assert_eq!(leaks(result), [(codes::SECRET_ASSERT, "result != 0")]);
    let labelled = "fn f(x: u8) -> secret u8 ensures result != 0 { return x; }";
    assert_eq!(leaks(labelled), [(codes::SECRET_ASSERT, "result != 0")]);
    let order = "fn f(k: secret u8) -> u8 requires k > 0 { return 1; }";
    assert_eq!(leaks(order), [(codes::SECRET_ASSERT, "k > 0")]);
    let caller = "fn f(x: u8) -> u8 requires x != 0 { return 1; }
fn g(k: secret u8) -> u8 { return f(k); }";
    assert_eq!(leaks(caller), [(codes::SECRET_IN_CALLEE, "f(k)")]);

    let shadowed =
        "fn f(x: u8, k: secret u8) -> u8 ensures x != 0 { let x = k; let y = x; return 1; }";
    assert_eq!(leaks(shadowed), []);
    let unrelated = "fn f(k: secret u8, n: u8) -> u8 requires n != 0 ensures n != 1 { return k; }";
    assert_eq!(leaks(unrelated), []);
}

#[test]
fn the_audit_lists_a_release_in_a_contract() {
    let source = "fn f(k: secret u8) -> u8
    requires declassify(k != 0, \"a zero key is refused\")
{ return 1; }
";
    let loaded = load(&[("main.mb", source)]);
    let program = loaded.checked.unwrap();
    assert_eq!(secrecy::check(&program.audited()).len(), 0);
    let imported = program.imported_releases();
    let report = audit::report(&loaded.sources, &[&*program.audited()], &imported, &[]);
    let line = "declassify main.mb:2:14 in `f`: \"a zero key is refused\"";
    assert!(report.lines().any(|l| l == line), "{report}");
}
