use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::{Diagnostic, InterpOptions, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{Abort, Session, interpret};
use milkybar_proto::plan::{Program, Site, compile};
use milkybar_proto::{AssertKind, DRAW_LEN, Origin};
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

fn engines(source: &str) -> [Result<Session<Site>, String>; 2] {
    let program = load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    assert_eq!(program.plan().unwrap().warnings, [], "{source}");
    let direct = program.direct();
    let direct = direct.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    let direct = direct.unwrap();
    let options = InterpOptions::default();
    let deliver = &mut |_, bytes: &[u8]| Some(bytes.to_vec());
    let sevens = &mut |_| Ok([7; DRAW_LEN]);
    let interpreted = direct.run_with(
        |symbol, args| interpret(direct.program(), &options, symbol, args),
        sevens,
        deliver,
    );
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let compiled = direct.run_with(|symbol, args| vm.execute(symbol, args), sevens, deliver);
    [interpreted, compiled]
}

fn run(source: &str) -> Session<Site> {
    let [interpreted, compiled] = engines(source);
    assert_eq!(interpreted, compiled, "{source}");
    interpreted.unwrap_or_else(|fault| panic!("{source}: {fault}"))
}

fn delivers(source: &str, bytes: &[u8]) {
    let session = run(source);
    assert_eq!(session.aborted, [None, None], "{source}");
    assert_eq!(session.sent, [Some(bytes.to_vec())], "{source}");
    assert_eq!(session.delivered, session.sent, "{source}");
}

fn fails_before_the_send(source: &str, assertion: &str) {
    let session = run(source);
    let [Some(Abort::Rejected(site)), Some(Abort::Blocked(0))] = &session.aborted[..] else {
        panic!("{source}: {:?}", session.aborted);
    };
    let imported = source.len() + 1;
    let at = site.span.start - imported..site.span.end - imported;
    assert_eq!(&SHARED[at], assertion, "{source}");
    assert_eq!(site.kind, AssertKind::Protocol, "{source}");
    assert_eq!(session.sent, [None], "{source}");
}

fn traps(source: &str, kind: &str) {
    let [interpreted, compiled] = engines(source).map(Result::unwrap_err);
    let expected = format!("A_step_first_0: Exit(Trap {{ kind: {kind}");
    assert!(
        interpreted.starts_with(&expected),
        "{source}: {interpreted}"
    );
    let expected = "A_step_first_0: Trap { kind: User(";
    assert!(compiled.starts_with(expected), "{source}: {compiled}");
}

fn rejected(source: &str) -> Vec<Diagnostic> {
    let errors = match load(source) {
        Ok(program) => program.direct().map(|_| ()),
        Err(errors) => Err(errors),
    };
    errors.expect_err(source)
}

fn needs_a_release(source: &str, sent: &str) {
    let Err(errors) = load(source) else {
        panic!("accepted: {source}");
    };
    let found: Vec<_> = (errors.iter())
        .map(|d| (d.code, d.span.start, d.span.end))
        .collect();
    let at = source.find("A -> B: ").unwrap() + "A -> B: ".len();
    assert_eq!(found, [(SECRET_SENT, at, at + sent.len())], "{source}");
}

fn reaches_a_sink(source: &str, code: &str) {
    let program = load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    let errors = program.direct().map(|_| ()).expect_err(source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, code, "{source}: {error:?}");
}

fn reveal(source: &str) -> String {
    source.replace("A -> B: ", "reveal A -> B: ")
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

const SECRETS: [(&str, &[u8]); 10] = [
    ("s::made()", &[7]),
    ("s::hidden()", &[7]),
    ("s::released()", &[7]),
    ("s::key()", &[7, 7, 3]),
    ("s::key().bytes[0]", &[7]),
    ("s::Key { bytes: [1; 2], id: 1 }", &[1, 1, 1]),
    ("[s::key(); 2]", &[7, 7, 3, 7, 7, 3]),
    ("s::made() ^ 1", &[6]),
    ("s::steered()", &[1]),
    ("s::deeper()", &[1]),
];

#[test]
fn a_declared_secret_is_sent_only_with_reveal() {
    for (value, bytes) in SECRETS {
        for (setup, step) in [
            (format!("let v = {value};"), String::new()),
            (String::new(), format!("let v = {value};")),
            (String::new(), format!("secret v = {value};")),
            (String::new(), format!("let w = {value}; let v = w;")),
            (format!("let w = {value};"), "let v = w;".into()),
        ] {
            let source = module(&setup, &step, "A -> B: v;");
            needs_a_release(&source, "v");
            delivers(&reveal(&source), bytes);
        }
    }
}

#[test]
fn a_public_binding_of_a_declared_secret_is_refused() {
    for (value, _) in SECRETS {
        let binding = format!("public v = {value};");
        for source in [module(&binding, "", ""), module("", &binding, "")] {
            let errors = rejected(&source);
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, SECRET_SENT, "{source}: {error:?}");
            assert_eq!(&source[error.span.start..error.span.end], value);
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
fn a_check_inside_a_function_does_not_stop_a_later_send() {
    for (setup, step) in [
        ("secret k = random(u8);", "let t = s::stops(k);"),
        ("secret k = 7u8;", "let t = s::nested(k);"),
        ("nonce k = random(u8); let t = s::stops(k);", ""),
        ("", "secret k = s::made(); let j = k; let t = s::stops(j);"),
        ("let t = s::steered();", ""),
        ("", "secret t = s::deeper();"),
        ("", "let t = s::stops(7);"),
        ("", "secret k = 7u8; let t = s::holds(k);"),
        ("", "secret k = 7u8; let t = s::tag(k, 1);"),
    ] {
        delivers(&module(setup, step, "A -> B: on;"), &[1]);
    }
    let failing = "let k = s::made(); let t = s::nested(k ^ 1);";
    fails_before_the_send(
        &module(failing, "", "A -> B: on;"),
        "assert declassify(k == 7, \"a check\")",
    );
}

#[test]
fn a_constant_with_a_secret_field_is_never_public() {
    for (step, bytes) in [
        ("let v = s::KEPT;", &[1, 1, 1][..]),
        ("let v = s::KEPT.bytes;", &[1, 1]),
    ] {
        let source = module("", step, "A -> B: v;");
        needs_a_release(&source, "v");
        delivers(&reveal(&source), bytes);
    }
    let source = module("", "public v = s::KEPT;", "");
    let errors = rejected(&source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, SECRET_SENT, "{source}: {error:?}");
    assert_eq!(&source[error.span.start..error.span.end], "s::KEPT");
}

#[test]
fn an_assertion_over_a_declared_secret_does_not_stop_later_sends() {
    for check in [
        "assert s::made() == 7;",
        "assert s::released() == 7;",
        "assert s::steered() == 1;",
        "assert s::key().bytes[0] == 7;",
        "secret k = s::made(); assert k == 7;",
        "if on { assert s::made() == 7; }",
        "for i in 0..2 { assert s::released() == 7; }",
    ] {
        delivers(&module("", check, "A -> B: on;"), &[1]);
        let source = module("", check, "");
        let program = load(&source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let released = &program.plan().unwrap().flow.secret_checks;
        assert_eq!(released.len(), 1, "{source}");
        run(&source);
    }
    for check in [
        "assert s::key().id == 3 && s::made() == 7;",
        "assert s::key().id == 3;",
    ] {
        delivers(&module("", check, "A -> B: on;"), &[1]);
    }
}

fn statement(body: &str, sent: &str) -> String {
    let locals = "let mut v = 0u8; let mut w = 0u8; let mut xs = [0u8; 4];
        let mut pair = s::Pair { a: 0, b: 0 }; let zero = 0u8;";
    module("", &format!("{locals} {body}"), &format!("A -> B: {sent};"))
}

fn sends_secret(body: &str, sent: &str) {
    needs_a_release(&statement(body, sent), sent);
}

fn sends_with_reveal(body: &str, sent: &str, bytes: &[u8]) {
    sends_secret(body, sent);
    delivers(&reveal(&statement(body, sent)), bytes);
}

const BYTES: [&str; 5] = [
    "s::made()",
    "s::released()",
    "s::steered()",
    "s::key().bytes[0]",
    "s::KEPT.bytes[1]",
];

#[test]
fn an_assigned_declared_secret_is_sent_only_with_reveal() {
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
    sends_with_reveal(public, "q", &[7]);
    sends_with_reveal("v = s::made(); v = 0;", "v", &[0]);
    sends_with_reveal("xs[1] = s::made();", "xs", &[0, 7, 0, 0]);
    sends_with_reveal("pair.b = s::released();", "pair", &[0, 7]);
}

#[test]
fn a_nested_declared_secret_is_sent_only_with_reveal() {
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
    sends_with_reveal("{ let k = s::key(); v = k.bytes[1]; }", "v", &[7]);
    sends_with_reveal(
        "{ let k = s::made(); let t = s::holds(k); if t { v = 1; } }",
        "v",
        &[1],
    );
}

fn sends_on_unless(body: &str, sink: &str, trap: Option<&str>) {
    for value in BYTES {
        let source = statement(&body.replace("VALUE", value), "on");
        match (value, trap) {
            ("s::released()", Some(kind)) => traps(&source, kind),
            ("s::released()" | "s::steered()", _) => delivers(&source, &[1]),
            _ => reaches_a_sink(&source, sink),
        }
    }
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
    }
    sends_with_reveal("if s::released() == 7 { v = 1; }", "v", &[1]);
    sends_with_reveal("if s::steered() == 7 { v = 1; }", "v", &[0]);
    let steered = statement("if s::made() == 7 { v = 1; }", "v");
    reaches_a_sink(&reveal(&steered), codes::SECRET_BRANCH);
    let division = Some("DivisionByZero");
    for (body, trap) in [
        ("if VALUE == 7 { let t = 1 / zero; }", division),
        ("if VALUE == 7 { assert on; }", None),
        ("if VALUE == 7 { w = 1; }", None),
        ("let t = VALUE == 7 && 1 / zero == 1;", division),
    ] {
        sends_on_unless(body, codes::SECRET_BRANCH, trap);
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
    }
    sends_with_reveal("for i in s::steered()..9 { v = i; }", "v", &[8]);
    sends_with_reveal("xs[s::released() & 3] = 1;", "xs", &[0, 0, 0, 1]);
    let bounds = Some("IndexOutOfBounds");
    for (body, sink, trap) in [
        ("for i in 0..VALUE {}", codes::SECRET_BRANCH, None),
        ("xs[VALUE] = 1;", codes::SECRET_INDEX, bounds),
        ("w = xs[VALUE];", codes::SECRET_INDEX, bounds),
        ("w = 1 / VALUE;", codes::SECRET_DIVISION, None),
        (
            "{ let t = VALUE; w = 200 + t; }",
            codes::SECRET_CHECKED,
            None,
        ),
        (
            "if on { let t = VALUE as u8 / 2; }",
            codes::SECRET_DIVISION,
            None,
        ),
    ] {
        sends_on_unless(body, sink, trap);
    }
}

#[test]
fn a_function_that_checks_a_nested_secret_does_not_stop_later_sends() {
    for body in [
        "{ let k = s::made(); let t = s::stops(k); }",
        "if on { let t = s::nested(s::released()); }",
    ] {
        delivers(&statement(body, "on"), &[1]);
    }
    fails_before_the_send(
        &statement(
            "for i in 0..2 { let t = s::nested(w); w = s::made(); }",
            "on",
        ),
        "assert declassify(k == 7, \"a check\")",
    );
    reaches_a_sink(
        &statement("s::check(s::made());", "on"),
        codes::SECRET_IN_CALLEE,
    );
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
        delivers(&statement(body, "on"), &[1]);
    }
}

#[test]
fn a_public_field_beside_a_declared_secret_is_sent_only_with_reveal() {
    for body in ["v = s::key().id;", "{ let k = s::key(); v = k.id; }"] {
        sends_with_reveal(body, "v", &[3]);
    }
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
    assert_eq!(run(source).accepted, [true, true]);
}
