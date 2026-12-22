use milkybar_lang::{Diagnostic, InterpOptions, codes};
use milkybar_proto::Origin;
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::interpret;
use milkybar_proto::plan::{Program, compile};
use milkybar_vm::Profile;

const SHARED: &str = "
pub struct Key { bytes: secret [u8; 2], id: u8 }
pub fn key() -> Key { return Key { bytes: [7; 2], id: 3 }; }
pub fn made() -> secret u8 { return 7; }
pub fn released() -> u8 { return declassify(made(), \"a library release\"); }
pub fn hidden() -> u8 { let x: secret u8 = 7; return x; }
pub fn open(x: public u8) -> u8 { return x; }
pub fn tag(k: secret u8, m: u8) -> u8 { return k ^ m; }
pub fn holds(k: secret u8) -> bool { return declassify(k == 7, \"the outcome\"); }
pub fn stops(k: secret u8) -> bool { assert declassify(k == 7, \"a check\"); return true; }
pub fn nested(k: u8) -> bool { return stops(k); }
pub fn steered() -> u8 { if declassify(made() == 7, \"a branch\") { return 1; } return 2; }
pub fn deeper() -> u8 { return steered(); }
pub fn rejects(k: u8) -> bool { assert k == 7; return true; }
pub fn check(k: u8) { assert k == 7; }
pub struct Pair { a: u8, b: u8 }
pub const KEPT: Key = Key { bytes: [1; 2], id: 1 };
";

fn load(source: &str) -> Result<Program, Vec<Diagnostic>> {
    compile("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        "shared.mb" => Some(SHARED.to_string()),
        _ => None,
    })
    .map_err(|rejected| rejected.diagnostics)
}

fn run(source: &str) -> Vec<bool> {
    let program = load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    let direct = program.direct();
    let direct = direct.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    let direct = direct.unwrap();
    let options = InterpOptions::default();
    let deliver = &mut |_, bytes: &[u8]| Some(bytes.to_vec());
    let interpreted = direct.run(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        deliver,
    );
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let compiled = direct.run(|symbol, args| vm.execute(symbol, args), deliver);
    assert_eq!(interpreted, compiled, "{source}");
    interpreted.unwrap().accepted
}

fn rejected(source: &str) -> Vec<Diagnostic> {
    let errors = match load(source) {
        Ok(program) => program.direct().map(|_| ()),
        Err(errors) => Err(errors),
    };
    errors.expect_err(source)
}

fn module(setup: &str, step: &str, send: &str) -> String {
    format!(
        "import \"shared.mb\" as s;
protocol P {{
    role A {{ {setup} }}
    role B {{}}
    step first {{ A {{ let on = true; {step} }} {send} }}
    step second {{ A {{ let off = false; }} }}
}}"
    )
}

const SECRETS: [&str; 10] = [
    "s::made()",
    "s::hidden()",
    "s::released()",
    "s::key()",
    "s::key().bytes[0]",
    "s::Key { bytes: [1; 2], id: 1 }",
    "[s::key(); 2]",
    "s::made() ^ 1",
    "s::steered()",
    "s::deeper()",
];

#[test]
fn a_declared_secret_is_never_sent() {
    for value in SECRETS {
        for (setup, step) in [
            (format!("let v = {value};"), String::new()),
            (String::new(), format!("let v = {value};")),
            (String::new(), format!("secret v = {value};")),
            (String::new(), format!("let w = {value}; let v = w;")),
            (format!("let w = {value};"), "let v = w;".into()),
        ] {
            let source = module(&setup, &step, "A -> B: v;");
            let errors = rejected(&source);
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
            assert!(
                error
                    .message
                    .starts_with("sending `v`, which depends on a secret,"),
                "{source}: {error:?}"
            );
        }
    }
}

#[test]
fn a_public_binding_of_a_declared_secret_is_refused() {
    for value in SECRETS {
        let binding = format!("public v = {value};");
        for source in [module(&binding, "", ""), module("", &binding, "")] {
            let errors = rejected(&source);
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, codes::SECRET_TO_PUBLIC, "{source}: {error:?}");
            let base = SHARED.len() + 1;
            let at = [error.span.start, error.span.end];
            let at = if source.len() < at[1] {
                at.map(|at| at - base)
            } else {
                at
            };
            assert_eq!(&source[at[0]..at[1]], value);
        }
    }
}

#[test]
fn a_declared_secret_stays_secret_in_the_state_of_a_role() {
    for value in ["s::made()", "s::hidden()", "s::key().bytes[1]"] {
        for (later, code) in [
            ("let t = [1u8, 2][v];", codes::SECRET_INDEX),
            ("let t = v / 2;", codes::SECRET_DIVISION),
            ("let t = s::open(v);", codes::SECRET_IN_CALLEE),
            ("let t = s::rejects(v);", codes::SECRET_IN_CALLEE),
        ] {
            let source = module(&format!("let v = {value};"), later, "");
            let errors = rejected(&source);
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, code, "{source}: {error:?}");
        }
        let program = load(&module(&format!("let v = {value};"), "", "")).unwrap();
        let flow = &program.plan().unwrap().flow;
        assert_eq!(flow.labels[0].origin, Origin::Let);
        assert!(flow.labels[0].secret && !flow.labels[1].secret);
    }
}

#[test]
fn a_release_inside_a_function_does_not_permit_a_later_send() {
    for (setup, step) in [
        ("secret k = random(u8);", "let t = s::stops(k);"),
        ("secret k = 7u8;", "let t = s::nested(k);"),
        ("nonce k = random(u8); let t = s::stops(k);", ""),
        ("let k = s::made(); let t = s::nested(k ^ 1);", ""),
        ("", "secret k = s::made(); let j = k; let t = s::stops(j);"),
        ("let t = s::steered();", ""),
        ("", "secret t = s::deeper();"),
    ] {
        let source = module(setup, step, "A -> B: on;");
        let errors = rejected(&source);
        let [error] = errors.as_slice() else {
            panic!("{source}: {errors:?}");
        };
        assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
        assert!(
            error.message.starts_with("sending `on`, which a check"),
            "{source}: {error:?}"
        );
    }
    for step in [
        "let t = s::stops(7);",
        "secret k = 7u8; let t = s::holds(k);",
        "secret k = 7u8; let t = s::tag(k, 1);",
    ] {
        let source = module("", step, "A -> B: on;");
        assert!(load(&source).is_ok(), "{source}");
    }
}

#[test]
fn a_constant_with_a_secret_field_is_never_public() {
    for (step, send) in [
        ("let v = s::KEPT;", "A -> B: v;"),
        ("let v = s::KEPT.bytes;", "A -> B: v;"),
        ("public v = s::KEPT;", ""),
    ] {
        assert!(!rejected(&module("", step, send)).is_empty(), "{step}");
    }
}

#[test]
fn an_assertion_over_a_declared_secret_stops_later_sends() {
    for check in [
        "assert s::made() == 7;",
        "assert s::released() == 7;",
        "assert s::steered() == 1;",
        "assert s::key().bytes[0] == 7;",
        "secret k = s::made(); assert k == 7;",
        "if on { assert s::made() == 7; }",
        "for i in 0..2 { assert s::released() == 7; }",
    ] {
        after(&module("", check, "A -> B: on;"));
        let source = module("", check, "");
        let program = load(&source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let released = &program.plan().unwrap().flow.secret_checks;
        assert_eq!(released.len(), 1, "{source}");
        run(&source);
    }
    after(&module(
        "",
        "assert s::key().id == 3 && s::made() == 7;",
        "A -> B: on;",
    ));
    load(&module("", "assert s::key().id == 3;", "A -> B: on;")).expect("a public field");
}

fn after(source: &str) {
    let errors = rejected(source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
    let message = &error.message;
    assert!(
        message.starts_with("sending `on`, which a check"),
        "{source}: {message}"
    );
}

fn statement(body: &str, sent: &str) -> String {
    let locals = "let mut v = 0u8; let mut w = 0u8; let mut xs = [0u8; 4];
        let mut pair = s::Pair { a: 0, b: 0 }; let zero = 0u8;";
    module("", &format!("{locals} {body}"), &format!("A -> B: {sent};"))
}

fn sends_secret(body: &str, sent: &str) {
    let source = statement(body, sent);
    let errors = rejected(&source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
    let expected = format!("sending `{sent}`, which depends on a secret,");
    assert!(error.message.starts_with(&expected), "{source}: {error:?}");
}

const BYTES: [&str; 5] = [
    "s::made()",
    "s::released()",
    "s::steered()",
    "s::key().bytes[0]",
    "s::KEPT.bytes[1]",
];

#[test]
fn an_assigned_declared_secret_is_never_sent() {
    for value in BYTES {
        for (body, sent) in [
            ("v = VALUE;", "v"),
            ("v = VALUE; v = 0;", "v"),
            ("w = VALUE; v = w;", "v"),
            ("xs[1] = VALUE;", "xs"),
            ("pair.b = VALUE;", "pair"),
            ("if on { v = VALUE; }", "v"),
            ("for i in 0..2 { v = w; w = VALUE; }", "v"),
        ] {
            sends_secret(&body.replace("VALUE", value), sent);
        }
    }
    let public = "public p = 1u8; let mut q = p; q = s::made();";
    sends_secret(public, "q");
}

#[test]
fn a_nested_declared_secret_is_never_sent() {
    for value in BYTES {
        for body in [
            "{ let t = VALUE; v = t; }",
            "if on { let t = VALUE; let u = t ^ 1; v = u; }",
            "for i in 0..2 { let mut t = 0u8; t = VALUE; v = t; }",
            "{ let t = [VALUE; 2]; v = t[0]; }",
            "{ let on = VALUE; v = on; }",
        ] {
            sends_secret(&body.replace("VALUE", value), "v");
        }
    }
    sends_secret("{ let k = s::key(); v = k.bytes[1]; }", "v");
    sends_secret(
        "{ let k = s::made(); let t = s::holds(k); if t { v = 1; } }",
        "v",
    );
}

#[test]
fn a_condition_on_a_declared_secret_marks_what_it_decides() {
    for value in BYTES {
        for body in [
            "if VALUE == 7 { v = 1; }",
            "if VALUE == 7 {} else { v = 1; }",
            "if on {} else if VALUE == 7 { v = 1; }",
            "let t = VALUE == 7; if t { v = 1; }",
            "{ let t = VALUE; if t == 7 { v = 1; } }",
        ] {
            sends_secret(&body.replace("VALUE", value), "v");
        }
        for body in [
            "if VALUE == 7 { let t = 1 / zero; }",
            "if VALUE == 7 { assert on; }",
            "if VALUE == 7 { w = 1; }",
            "let t = VALUE == 7 && 1 / zero == 1;",
        ] {
            after(&statement(&body.replace("VALUE", value), "on"));
        }
    }
}

#[test]
fn a_loop_bound_or_index_from_a_declared_secret_marks_what_it_decides() {
    for value in BYTES {
        for (body, sent) in [
            ("for i in 0..VALUE { v = 1; }", "v"),
            ("for i in VALUE..9 { v = i; }", "v"),
            ("xs[VALUE & 3] = 1;", "xs"),
            ("v = xs[VALUE & 3];", "v"),
            ("{ let t = VALUE & 3; xs[t] = 1; }", "xs"),
        ] {
            sends_secret(&body.replace("VALUE", value), sent);
        }
        for body in [
            "for i in 0..VALUE {}",
            "xs[VALUE] = 1;",
            "w = xs[VALUE];",
            "w = 1 / VALUE;",
            "{ let t = VALUE; w = 200 + t; }",
            "if on { let t = VALUE as u8 / 2; }",
        ] {
            after(&statement(&body.replace("VALUE", value), "on"));
        }
    }
}

#[test]
fn a_function_steered_by_a_nested_secret_stops_later_sends() {
    for body in [
        "{ let k = s::made(); let t = s::stops(k); }",
        "if on { let t = s::nested(s::released()); }",
        "for i in 0..2 { let t = s::nested(w); w = s::made(); }",
        "s::check(s::made());",
    ] {
        after(&statement(body, "on"));
    }
}

#[test]
fn a_public_value_is_sent_beside_a_declared_secret_in_a_statement() {
    for body in [
        "w = s::made();",
        "for i in 0u8..4 { xs[i] = s::made(); v = i; }",
        "{ let k = s::made(); w = s::tag(k, 1); }",
        "{ let on = s::made(); w = on; }",
        "{ let k = s::key(); v = k.id; }",
    ] {
        run(&statement(body, "on"));
    }
    run(&statement("v = s::key().id;", "v"));
}

#[test]
fn labelled_functions_and_structures_run_in_a_role() {
    let source = "import \"shared.mb\" as s;
protocol P {
    role A { secret k = s::made(); let kept = s::key(); }
    role B {}
    step first {
        A {
            let t = s::tag(k, 1);
            let fine = s::holds(k);
            let id = s::open(3);
            let first = kept.bytes[0] ^ t;
        }
        A -> B: id;
    }
    verify A { assert fine; assert first == 1; assert kept.id == 3; }
    verify B { assert id == 3; }
}";
    assert_eq!(run(source), [true, true]);
}
