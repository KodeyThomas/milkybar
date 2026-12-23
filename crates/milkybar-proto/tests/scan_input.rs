mod common;

use milkybar_core::ast::{self, GoalDecl, MAX_EXPAND_DEPTH};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::{Diagnostic, module, preview};
use milkybar_proto::plan::{Plan, Program, Rejected, compile};

const LIBRARY: &str = "pub type Id = distinct u64;
pub const LIMIT: u8 = 3;
pub fn not(b: bool) -> bool { return !b; }
";

const ITEMS: &str = r#"import "lib.mb" as lib;
import "std/algebra.mb" as algebra;
field F = 17;
type Id = distinct u64;
struct Two { a: bool, b: bool }
struct Pair { x: u8 }
impl algebra::Additive for Pair {
    fn zero() -> Self { return Pair { x: 0u8 }; }
    fn add(a: Self, b: Self) -> Self { let mut c = a; return c; }
}
impl algebra::AdditiveGroup for Pair { fn neg(a: Self) -> Self { let mut b = a; return b; } }
enum Opt { Some(bool), None }
const K: u64 = 4;
const TAG: Bytes<2> = b"ab";
const PAIR: Pair = Pair { x: 1u8 };
const LIST: [u8; 2] = [1, 2];
fn same<T>(x: T) -> T { return x; }
fn is(b: bool) -> bool { return b == true; }
fn twice(b: bool) -> bool { return is(is(b)); }
fn front(b: Bytes<4>) -> Bytes<2> { return b[0..2]; }
fn released(b: bool) -> bool { return declassify(b, "a test"); }
fn opposite(b: bool) -> bool { return !b; }
fn kept(b: bool) -> bool { let mut c = b; return c; }
fn bound(k: Scalar) -> Point { let twice = k + k; let P = twice * G; return P; }
fn check(b: bool) { assert b; }
fn hidden<T>(x: T) -> secret T { return x; }
fn guarded(b: bool) -> bool requires b { return b; }
"#;

fn read(source: &str, path: &str) -> Option<String> {
    match path {
        "main.mb" => Some(source.to_string()),
        "lib.mb" => Some(LIBRARY.to_string()),
        _ => module::std_file(path),
    }
}

fn load(source: &str) -> Result<Program, Rejected> {
    compile("main.mb", |path| read(source, path))
}

fn accepted(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

fn leaking(source: &str) -> Result<Program, Rejected> {
    let loaded = preview::check("main.mb", |path| read(source, path));
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    Program::with_leaks("main.mb", loaded.sources, checked)
}

fn plan(program: &Program) -> &Plan {
    program.plan().expect("a protocol has a plan")
}

fn named(program: &Program) -> Vec<(String, String)> {
    (plan(program).unrepresented.iter())
        .map(|u| {
            let (start, _, text) = program.sources().file(u.span.start);
            let text = &text[u.span.start - start..u.span.end - start];
            (u.construct.clone(), text.trim_end_matches(';').to_string())
        })
        .collect()
}

fn names(source: &str, expected: &[(&str, &str)]) {
    let found = named(&accepted(source));
    let found: Vec<_> = found.iter().map(|(c, at)| (&c[..], &at[..])).collect();
    assert_eq!(found, expected, "{source}");
}

fn protocol(setup: &str, block: &str, verify: &str, goals: &str) -> String {
    format!(
        "{ITEMS}protocol P {{
            group G = Ristretto255;
            role A {{ secret x = random(Scalar); {setup} }}
            role B {{ public X = 7 * G; }}
            step first {{ A {{ let on = true; {block} }} A -> B: on; }}
            verify B {{ assert on; {verify} }}
            {goals}
        }}"
    )
}

#[test]
fn k2_scan_names_the_construct_of_screen() {
    let source = "protocol Screen {
        group G = Ristretto255;
        role Client { secret x = random(Scalar); nonce k = random(Scalar); public limit = random(Scalar); }
        role Server {}
        step report { Client { let other = !(x == limit); } reveal Client -> Server: other; }
        verify Server { assert other; }
        goal secrecy Client.x;
    }";
    names(source, &[("`!`", "!(x == limit)")]);
    names(&source.replace("!(x == limit)", "x != limit"), &[]);
}

#[test]
fn k2_a_draw_that_the_engine_takes_for_bytes_is_named() {
    for (ty, construct) in [
        ("u64", "a draw of type `u64`"),
        ("bool", "a draw of type `bool`"),
        ("[u8; 4]", "a draw of type `[u8; 4]`"),
        ("F", "a draw of type `F`"),
        ("Id", "a draw of type `Id`"),
        ("lib::Id", "a draw of type `lib.mb::Id`"),
    ] {
        let draw = format!("secret y = random({ty});");
        names(&protocol(&draw, "", "", ""), &[(construct, ty)]);
        names(&protocol("", &draw, "", ""), &[(construct, ty)]);
    }
    for ty in ["Scalar", "Bytes<1>", "Bytes<64>"] {
        let draw = format!("secret y = random({ty});");
        names(&protocol(&draw, &draw.replace(" y ", " z "), "", ""), &[]);
    }
}

#[test]
fn k2_a_persistent_field_is_named_unless_the_engine_holds_it() {
    let source = |block: &str| {
        let field = "state public n: Counter = 0; state public s: Scalar = 1;";
        protocol(field, block, "", "goal secrecy A.x;")
    };
    let exact = "set n = n + 1; let b = be_bytes(n); let c = n < 3; let d = hash(\"t\", n);";
    names(&source(exact), &[]);
    names(&source("{ set s = s + 1; }"), &[]);
    let set = "set n = n + 1";
    let choice = format!("if on {{ {set}; }}");
    names(
        &source(&choice),
        &[("`if`", &choice), ("this `set` of `n`", set)],
    );
    let byte = "state public u: u8 = 1";
    names(
        &protocol(&format!("{byte};"), "", "", ""),
        &[("the persistent field `u`", byte), ("an integer", "1")],
    );
}

#[test]
fn k2_a_draw_inside_a_statement_is_named() {
    let draw = ("a draw inside a statement", "random(Scalar)");
    let block = "let r = random(Scalar); assert r != x;";
    names(&protocol("", &format!("{{ {block} }}"), "", ""), &[draw]);
    let choice = format!("if on {{ {block} }}");
    names(&protocol("", &choice, "", ""), &[("`if`", &choice), draw]);
}

#[test]
fn k2_each_construct_of_a_role_block_is_named_where_it_is_written() {
    let mutable = |of: &'static str| ("the mutable variable `n`", of);
    let label = "a declared `secret` label";
    let cases: &[(&str, &[(&str, &str)])] = &[
        (
            "let v = on && !on || on;",
            &[
                ("`||`", "on && !on || on"),
                ("`&&`", "on && !on"),
                ("`!`", "!on"),
            ],
        ),
        ("let v = 5u64;", &[("an integer", "5u64")]),
        (
            "let v = 5u64 == 6;",
            &[
                ("`==` on `u64`", "5u64 == 6"),
                ("an integer", "5u64"),
                ("an integer", "6"),
            ],
        ),
        (
            "let v = K < K;",
            &[
                ("`<`", "K < K"),
                ("the constant `K`", "K"),
                ("the constant `K`", "K"),
            ],
        ),
        (
            "let v = lib::LIMIT as u16;",
            &[
                ("`as`", "lib::LIMIT as u16"),
                ("the constant `LIMIT`", "lib::LIMIT"),
            ],
        ),
        ("let v = ~K;", &[("`~`", "~K"), ("the constant `K`", "K")]),
        (
            "let v: F = 3; let w = v * v; let u = -v; let t = inv(v);",
            &[
                ("a literal of type `F`", "3"),
                ("`*` on `F`", "v * v"),
                ("`-` on `F`", "-v"),
                ("a call of `inv`", "inv(v)"),
            ],
        ),
        (
            "let v: Scalar = 36893488147419103231;",
            &[(
                "a literal of type `Scalar` above 64 bits",
                "36893488147419103231",
            )],
        ),
        (
            "let mut n = x; n = x + 1; let v = n;",
            &[
                mutable("let mut n = x"),
                ("an assignment to `n`", "n = x + 1"),
            ],
        ),
        ("let mut n = x;", &[mutable("let mut n = x")]),
        ("{ let mut n = x; }", &[mutable("let mut n = x")]),
        (
            "if on { assert x == 1; }",
            &[("`if`", "if on { assert x == 1; }")],
        ),
        (
            "if on { assert on; } else if is(on) { assert x == 1; } else { assert on; }",
            &[
                (
                    "`if`",
                    "if on { assert on; } else if is(on) { assert x == 1; } else { assert on; }",
                ),
                ("`if`", "if is(on) { assert x == 1; } else { assert on; }"),
            ],
        ),
        (
            "for i in 0..2 { assert on; }",
            &[
                ("a loop", "for i in 0..2 { assert on; }"),
                ("an integer", "0"),
                ("an integer", "2"),
            ],
        ),
        (
            "let v = match Opt::Some(on) { Opt::Some(b) => b, Opt::None => on };",
            &[
                (
                    "`match`",
                    "match Opt::Some(on) { Opt::Some(b) => b, Opt::None => on }",
                ),
                ("a value of type `Opt`", "Opt::Some(on)"),
            ],
        ),
        (
            "let v = [on, on]; let w = [on; 2]; let u = v == w; let t = len(v);",
            &[
                ("an array", "[on, on]"),
                ("an array", "[on; 2]"),
                ("`==` on `[bool; 2]`", "v == w"),
                ("a call of `len`", "len(v)"),
            ],
        ),
        (
            "let v = LIST[0];",
            &[
                ("an index", "LIST[0]"),
                ("the constant `LIST`", "LIST"),
                ("an integer", "0"),
            ],
        ),
        (
            "let v = Two { a: on, b: on }; let w = v.a; let u = v != v;",
            &[
                ("a value of type `Two`", "Two { a: on, b: on }"),
                ("the field `a`", "v.a"),
                ("`!=` on `Two`", "v != v"),
            ],
        ),
        (
            "let v = PAIR; let w = v + v; let u = v - v; let t = -v; let s = v == v;",
            &[
                ("the constant `PAIR`", "PAIR"),
                ("`+` on `Pair`", "v + v"),
                ("`-` on `Pair`", "v - v"),
                ("`-` on `Pair`", "-v"),
                ("`==` on `Pair`", "v == v"),
            ],
        ),
        ("let v = kept(on);", &[("a call of `kept`", "kept(on)")]),
        ("check(on);", &[("a call of `check`", "check(on)")]),
        (
            "let v = opposite(on); let w = opposite(on);",
            &[("`!`", "!b")],
        ),
        ("let v = lib::not(on);", &[("`!`", "!b")]),
        ("let v = hidden(x); let w = v + x;", &[(label, "hidden(x)")]),
        (
            "let v = is(hidden(on));",
            &[(label, "is(hidden(on))"), (label, "hidden(on)")],
        ),
        (
            "let v = select(on, on, on);",
            &[("a call of `select`", "select(on, on, on)")],
        ),
    ];
    for (block, expected) in cases {
        names(&protocol("", block, "", ""), expected);
    }
}

#[test]
fn k2_a_construct_outside_a_role_block_is_named() {
    names(
        &protocol("let ok = true; let v = !ok;", "", "", ""),
        &[("`!`", "!ok")],
    );
    for (condition, construct) in [
        ("is(on)", "a call of `is`"),
        ("!on", "`!`"),
        ("on || on", "`||`"),
    ] {
        let source = protocol("", "", &format!("assert {condition};"), "");
        names(&source, &[(construct, condition)]);
    }
    for (condition, construct) in [
        ("is(A.on)", "a call of `is`"),
        ("!(A.on == B.on)", "`!`"),
        ("A.on && B.on", "`&&`"),
    ] {
        let goal = format!("goal secrecy A.x; goal never {{ {condition} }};");
        names(&protocol("", "", "", &goal), &[(construct, condition)]);
        let global = format!("verify {{ assert {condition}; }}");
        names(&protocol("", "", "", &global), &[(construct, condition)]);
    }
}

#[test]
fn k2_each_call_in_never_or_a_global_check_is_named() {
    let cases: [(&str, &[(&str, &str)]); 6] = [
        ("twice(A.on)", &[("a call of `twice`", "twice(A.on)")]),
        (
            "is(is(A.on))",
            &[
                ("a call of `is`", "is(is(A.on))"),
                ("a call of `is`", "is(A.on)"),
            ],
        ),
        ("lib::not(A.on)", &[("a call of `not`", "lib::not(A.on)")]),
        ("same(A.x) == A.x", &[("a call of `same`", "same(A.x)")]),
        ("guarded(A.on)", &[("a call of `guarded`", "guarded(A.on)")]),
        (
            "released(A.on)",
            &[("a call of `released`", "released(A.on)")],
        ),
    ];
    for (condition, expected) in cases {
        for place in [
            format!("goal secrecy A.x; goal never {{ {condition} }};"),
            format!("verify {{ assert {condition}; }}"),
        ] {
            names(&protocol("", "", "", &place), expected);
        }
    }
}

#[test]
fn k2_a_mutable_value_bound_for_a_send_or_a_goal_is_named_at_its_declaration() {
    let mutable = [("the mutable variable `n`", "let mut n = x")];
    let goals = "goal secrecy A.n; goal never { A.n == A.x };";
    names(&protocol("", "let mut n = x;", "", goals), &mutable);
    let sent = protocol("", "let mut n = x;", "", "")
        .replace("A -> B: on;", "A -> B: on; reveal A -> B: n;");
    names(&sent, &mutable);
}

#[test]
fn k2_a_call_beyond_the_inlining_limit_is_named() {
    let chain = |calls: usize| {
        let functions: String = (1..calls)
            .map(|n| format!("fn f{n}(b: bool) -> bool {{ return f{}(b); }}\n", n - 1))
            .collect();
        let call = format!("let v = f{}(on);", calls - 1);
        let first = "fn f0(b: bool) -> bool { return b; }\n";
        first.to_string() + &functions + &protocol("", &call, "", "")
    };
    let library = |calls| chain(calls).replacen(ITEMS, "", 1);
    names(&library(MAX_EXPAND_DEPTH), &[]);
    names(
        &library(MAX_EXPAND_DEPTH + 1),
        &[("a call of `f0`", "f0(b)")],
    );
}

#[test]
fn a_program_of_engine_constructs_has_no_unrepresented_one() {
    for block in [
        "let v = 2 * x - x * x + inv(-x); let w = v * G + X - G; let u = -w == w;",
        "let v = x == 1; let w = v != on; let u = true == false; assert u == w;",
        "let v = b\"abcd\"; let w = v[0..2] ++ TAG; assert w != v; let u = front(v) == TAG;",
        "{ let v = x; { let v = v + 1; assert v != x; } assert v == x; } assert on;",
        "let v = hash(\"t\", x, G, b\"ab\"); let w = hash_scalar(\"c\", v, v[0..2]); let u = w * G;",
        "let v = twice(on); let w = same(x) + 1; let u = same(G); is(on); assert is(v);",
        "let v = released(x == 1); let w = guarded(on);",
        "let v = bound(3); let w = bound(x);",
        "secret s = x + 1; nonce k = random(Scalar); public Y = k * G; let Bool = s + k;",
    ] {
        let source = protocol("knows B.X;", block, "assert X != G;", "goal secrecy A.x;");
        names(&source, &[]);
    }
}

#[test]
fn every_example_with_a_goal_is_fully_represented() {
    let mut scanned = 0;
    for (name, source) in common::replay::examples() {
        let compiled = compile(&name, |path| {
            if path == name {
                return Some(source.clone());
            }
            module::std_file(path)
                .or_else(|| std::fs::read_to_string(common::root().join(path)).ok())
        });
        let Ok(program) = compiled else {
            continue;
        };
        if program
            .plan()
            .is_some_and(|plan| !plan.engine_input.goals.is_empty())
        {
            assert_eq!(named(&program), [], "{name}");
            scanned += 1;
        }
    }
    assert!(scanned >= 20, "{scanned}");
}

const LEAKS: &str = "protocol P {
    group G = Ristretto255;
    role Alice { secret x = random(Scalar); nonce k = random(Scalar); }
    role Bob {}
    step s { Alice { BLOCK } SENDS }
    goal secrecy Alice.x;
}";

fn leaks(block: &str, sends: &str) -> String {
    LEAKS.replace("BLOCK", block).replace("SENDS", sends)
}

fn sites<'s>(source: &'s str, diagnostics: &[Diagnostic]) -> Vec<(&'static str, &'s str)> {
    (diagnostics.iter())
        .map(|d| (d.code, &source[d.span.start..d.span.end]))
        .collect()
}

fn verdict(goals: &[GoalDecl], input: &ast::Protocol) -> bool {
    assert_eq!(goals.len(), 1);
    let mut rng = Sha256CtrDrbg::new([0x5a; 32]);
    let report = attack(input, &AttackOptions::default(), &mut rng).expect("a report");
    matches!(report.results[0].verdict, Verdict::Violated { .. })
}

#[test]
fn e3_a_leaking_program_keeps_its_plan_and_shows_the_attack() {
    for (block, sends, errors, warnings, violated) in [
        (
            "let a = k + x; let b = k + 2 * x;",
            "reveal Alice -> Bob: a; Alice -> Bob: b;",
            &[("M0502", "b")][..],
            &[("M0509", "a")][..],
            true,
        ),
        (
            "let v = x;",
            "Alice -> Bob: v; Alice -> Bob: x;",
            &[("M0501", "v"), ("M0501", "x")],
            &[],
            true,
        ),
        (
            "let v = x * k; let one = true;",
            "reveal Alice -> Bob: v; reveal Alice -> Bob: one;",
            &[("M0503", "v")],
            &[("M0509", "one")],
            false,
        ),
        (
            "public y = x;",
            "Alice -> Bob: y;",
            &[("M0501", "x")],
            &[],
            true,
        ),
    ] {
        let source = leaks(block, sends);
        let program = leaking(&source).unwrap_or_else(|r| panic!("{:?}", r.diagnostics));
        let plan = plan(&program);
        assert_eq!(sites(&source, &plan.leaks), errors, "{source}");
        assert_eq!(sites(&source, &plan.warnings), warnings, "{source}");
        assert_eq!(named(&program), [], "{source}");
        assert_eq!(
            verdict(&plan.engine_input.goals, &plan.engine_input),
            violated,
            "{source}"
        );

        let direct = program.direct();
        let direct = direct.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let direct = direct.expect("a protocol has entries");
        assert_eq!(
            direct.schedule.len(),
            plan.sequence.transitions.len(),
            "{source}"
        );
        assert_eq!(direct.messages.len(), plan.sequence.messages.len());

        let mut merged = [&plan.leaks[..], &plan.warnings].concat();
        merged.sort_by_key(|d| (d.span.start, d.span.end));
        assert_eq!(load(&source).unwrap_err().diagnostics, merged, "{source}");
    }
}

#[test]
fn a_program_without_a_leak_is_the_same_either_way() {
    for source in [leaks("let v = k + x;", "Alice -> Bob: v;"), String::new()] {
        let program = leaking(&source).unwrap_or_else(|r| panic!("{:?}", r.diagnostics));
        assert_eq!(program.to_string(), accepted(&source).to_string());
        assert!(program.plan().is_none_or(|plan| plan.leaks.is_empty()));
    }
}

#[test]
fn an_error_that_is_no_leak_stays_fatal_beside_one() {
    let source = "fn same<T>(x: T) -> T { return x; }\n".to_string()
        + &leaks(
            "let one = true; let v = inv(same::<Scalar>(0));",
            "Alice -> Bob: x; reveal Alice -> Bob: one;",
        );
    let expected = [
        ("M0405", "same::<Scalar>(0)"),
        ("M0501", "x"),
        ("M0509", "one"),
    ];
    for rejected in [load(&source), leaking(&source)] {
        let diagnostics = rejected.unwrap_err().diagnostics;
        assert_eq!(sites(&source, &diagnostics), expected);
    }
}
