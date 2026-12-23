use std::fmt::Write;

use milkybar_core::ast::{
    BindingStmt, Expr, ExprKind, LocalStmt, MAX_EXPAND_DEPTH, MAX_EXPAND_NODES, Protocol, RoleItem,
    StepItem, UnaryOp,
};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::runtime::{RunOptions, RunReport, run};
use milkybar_lang::{Diagnostic, codes, module, preview};
use milkybar_proto::plan::{Plan, Program, compile};
use milkybar_source::scan::MAX_DEPTH;

const SEED: [u8; 32] = [0x5a; 32];

fn read(source: &str, path: &str) -> Option<String> {
    match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    }
}

/// The program of `source`, even if it leaks a secret.
fn analysed(source: &str) -> Program {
    let loaded = preview::check("main.mb", |path| read(source, path));
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    Program::with_leaks("main.mb", loaded.sources, checked)
        .unwrap_or_else(|rejected| panic!("{source}: {:?}", rejected.diagnostics))
}

fn plan(program: &Program) -> &Plan {
    program.plan().expect("a protocol has a plan")
}

fn text<'s>(source: &'s str, found: &Diagnostic) -> &'s str {
    source[found.span.start..found.span.end].trim_end_matches(';')
}

/// The code, message and place of each error and warning about secrecy, in source order.
fn findings(source: &str) -> Vec<(&'static str, String, &str)> {
    let program = analysed(source);
    let plan = plan(&program);
    if plan.leaks.is_empty() {
        let direct = program.direct();
        assert!(direct.is_ok(), "{source}: {:?}", direct.err());
    }
    let mut found = [&plan.leaks[..], &plan.warnings].concat();
    found.sort_by_key(|d| (d.span.start, d.span.end));
    (found.iter())
        .map(|d| (d.code, d.message.clone(), text(source, d)))
        .collect()
}

fn expect_findings(source: &str, expected: &[(&str, &str)]) {
    let found = findings(source);
    let found: Vec<_> = found.iter().map(|(code, _, at)| (*code, *at)).collect();
    assert_eq!(found, expected, "{source}");
}

fn refusals(source: &str) -> Vec<(&'static str, &str)> {
    let errors = match compile("main.mb", |path| read(source, path)) {
        Ok(_) => Vec::new(),
        Err(rejected) => rejected.diagnostics,
    };
    errors.iter().map(|d| (d.code, text(source, d))).collect()
}

fn shown(e: &Expr) -> String {
    match &e.kind {
        ExprKind::Ident(name) => name.clone(),
        ExprKind::Qualified { role, var } => format!("{}.{}", role.name, var.name),
        ExprKind::Int(value) => value.to_string(),
        ExprKind::String(value) => format!("{value:?}"),
        ExprKind::Bytes(value) => format!("b{:?}", String::from_utf8_lossy(value)),
        ExprKind::Bool(value) => value.to_string(),
        ExprKind::Slice { expr, start, end } => format!("{}[{start}..{end}]", shown(expr)),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => format!("-{}", shown(expr)),
        ExprKind::Binary { op, left, right } => {
            format!("({} {} {})", shown(left), op.symbol(), shown(right))
        }
        ExprKind::Call { callee, args } => {
            let args: Vec<_> = args.iter().map(shown).collect();
            format!("{}({})", callee.name, args.join(", "))
        }
    }
}

fn bound(binding: &BindingStmt) -> String {
    let ty = binding.ty.as_ref();
    let ty = ty.map_or_else(String::new, |ty| format!(": {}", ty.name));
    format!("{}{ty} = {}", binding.name.name, shown(&binding.value))
}

/// What the engine input binds and asserts for `role`, in the order in which the role runs it.
fn statements(input: &Protocol, role: &str) -> Vec<String> {
    let own = input.roles.iter().filter(|r| r.name.name == role);
    let setup = (own.flat_map(|r| &r.items)).filter_map(|item| match item {
        RoleItem::Binding(binding) => Some(bound(binding)),
        RoleItem::Knows(_) => None,
    });
    let items = input.steps.iter().flat_map(|step| &step.items);
    let blocks = items.filter_map(|item| match item {
        StepItem::RoleBlock(block) if block.role.name == role => Some(&block.stmts),
        _ => None,
    });
    let steps = blocks.flatten().map(|stmt| match stmt {
        LocalStmt::Binding(binding) => bound(binding),
        LocalStmt::Assert(assert) => format!("assert {}", shown(&assert.expr)),
        LocalStmt::Set(set) => format!("set {} = {}", set.name.name, shown(&set.value)),
    });
    setup.chain(steps).collect()
}

fn expect_statements(source: &str, role: &str, expected: &[&str]) {
    let program = analysed(source);
    let plan = plan(&program);
    assert!(plan.unrepresented.is_empty(), "{source}");
    assert_eq!(statements(&plan.engine_input, role), expected, "{source}");
}

fn ran(program: &Program) -> RunReport {
    let input = &plan(program).engine_input;
    let mut rng = Sha256CtrDrbg::new(SEED);
    run(input, &RunOptions::default(), &mut rng).expect("the engine input runs")
}

fn verdicts(program: &Program) -> Vec<Verdict> {
    let mut rng = Sha256CtrDrbg::new(SEED);
    let input = &plan(program).engine_input;
    let report = attack(input, &AttackOptions::default(), &mut rng).expect("a report");
    report.results.into_iter().map(|r| r.verdict).collect()
}

#[test]
fn x1_k2_a_call_binds_each_argument_local_and_result_once() {
    expect_statements(
        "fn pubkey(s: Scalar) -> Point { return s * G; }
        fn shifted(x: Scalar) -> Point {
            let p = pubkey(x);
            let q = pubkey(2);
            return p + q;
        }
        protocol P {
            group G = Ristretto255;
            role A { secret x = random(Scalar); let X = shifted(x + 1); let Y = pubkey(x); }
        }",
        "A",
        &[
            "x = random(Scalar)",
            "$fn_0: Scalar = (x + 1)",
            "$fn_1: Scalar = $fn_0",
            "$fn_2: Point = ($fn_1 * G)",
            "$fn_3 = $fn_2",
            "$fn_4: Scalar = 2",
            "$fn_5: Point = ($fn_4 * G)",
            "$fn_6 = $fn_5",
            "$fn_7: Point = ($fn_3 + $fn_6)",
            "X = $fn_7",
            "$fn_8: Scalar = x",
            "$fn_9: Point = ($fn_8 * G)",
            "Y = $fn_9",
        ],
    );
    expect_statements(
        "fn eq(a: Scalar, b: Scalar) -> bool { return a == b; }
        protocol P {
            group G = Ristretto255;
            role A { public x: Scalar = 1; }
            step s { A { assert eq(hash_scalar(\"t\", x), 0); } }
        }",
        "A",
        &[
            "x: Scalar = 1",
            "$fn_0: Scalar = hash_scalar(\"t\", x)",
            "$fn_1: Scalar = 0",
            "$fn_2: Bool = ($fn_0 == $fn_1)",
            "assert $fn_2",
        ],
    );
    expect_statements(
        "protocol P {
            hash H = sha256;
            role A { secret m = random(Bytes<32>); }
            step s { A { let k: Bytes<16> = H.hash(\"t\", m)[0..16]; } }
        }",
        "A",
        &["m = random(Bytes)", "k: Bytes<16> = hash(\"t\", m)[0..16]"],
    );
}

#[test]
fn x1_n4_an_argument_without_a_use_is_evaluated_and_has_the_type_of_its_parameter() {
    let source = |second: &str| {
        format!(
            "fn first(a: Scalar, b: Point) -> Scalar {{ return a; }}
            protocol P {{
                group G = Ristretto255;
                role A {{ secret x = random(Scalar); let y = first(x, {second}); }}
            }}"
        )
    };
    let expected = [
        "x = random(Scalar)",
        "$fn_0: Scalar = x",
        "$fn_1: Point = (2 * G)",
        "$fn_2: Scalar = $fn_0",
        "y = $fn_2",
    ];
    expect_statements(&source("2 * G"), "A", &expected);
    assert_eq!(refusals(&source("2")), [(codes::TYPE_MISMATCH, "2")]);
}

#[test]
fn x1_an_argument_that_is_read_twice_is_one_challenge() {
    let source = "fn zero(c: Scalar) -> Scalar { return c - c; }
        protocol ZeroTrick {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + zero(hash_scalar(\"t\", X, R)) * x;
                }
                Prover -> Verifier: R;
                Prover -> Verifier: s;
            }
            verify Verifier { assert s * G == R; }
            goal soundness Verifier accepts => knows Prover.x;
        }";
    let expected = [
        "x = random(Scalar)",
        "X = (x * G)",
        "k = random(Scalar)",
        "R = (k * G)",
        "$fn_0: Scalar = hash_scalar(\"t\", X, R)",
        "$fn_1: Scalar = ($fn_0 - $fn_0)",
        "s = (k + ($fn_1 * x))",
    ];
    expect_statements(source, "Prover", &expected);
    let program = analysed(source);
    assert!(plan(&program).leaks.is_empty());
    let report = ran(&program);
    assert!(report.checks.len() == 1 && report.all_passed());
    let verdicts = verdicts(&program);
    assert!(
        matches!(verdicts[..], [Verdict::Violated { .. }]),
        "{verdicts:?}"
    );
}

#[test]
fn n3_n4_the_names_of_a_function_and_of_its_caller_are_independent() {
    let program = analysed(
        "fn compute(x: Scalar) -> Scalar { let t = x + 10; return t * 2; }
        fn again(x: Scalar) -> Scalar { let x = x + 1; let t = compute(x); return x + t; }
        protocol Hygiene {
            group G = Ristretto255;
            role A {
                public x: Scalar = 5;
                public t: Scalar = 99;
                public r = compute(3);
                let compute = compute(x);
                let twice = compute(compute);
                let a = again(t);
            }
            verify A {
                assert x == 5;
                assert t == 99;
                assert r == 26;
                assert compute == 30;
                assert twice == 80;
                assert a == 320;
            }
        }",
    );
    assert!(plan(&program).leaks.is_empty());
    let report = ran(&program);
    let passed: Vec<_> = report.checks.iter().map(|check| check.passed).collect();
    assert_eq!(passed, [true; 6]);
}

const FUNCTIONS: &str = "fn id(a: Scalar) -> Scalar { return a; }
fn tweak(m: Scalar) -> Scalar { return m + 1; }
fn combine(a: Scalar, b: Scalar) -> Scalar { return a + b; }
fn mask_twice(n: Scalar, a: Scalar) -> Scalar { return n + n + a; }
fn generator() -> Point { return G; }
fn pubkey(a: Scalar) -> Point { return a * G; }
fn same(a: Point, b: Point) -> bool { return a == b; }
fn commit(m: Scalar, r: Scalar) -> Bytes<32> { return hash(\"t\", m, r); }
fn commit_bound(m: Scalar, r: Scalar) -> Bytes<32> { let blind = r; return hash(\"t\", m, blind); }
";

/// Two steps, each with what Alice computes and what is sent after it.
type Steps<'a> = [(&'a str, &'a str); 2];

fn exchange(setup: &str, [first, second]: Steps<'_>) -> String {
    format!(
        "{FUNCTIONS}protocol P {{
            group G = Ristretto255;
            role Alice {{ secret x = random(Scalar); secret y = random(Scalar); {setup} }}
            role Bob {{}}
            step first {{
                Alice {{ nonce k = random(Scalar); nonce j = random(Scalar); {} }}
                {}
            }}
            step second {{ Alice {{ let on = true; {} }} {} }}
        }}",
        first.0, first.1, second.0, second.1
    )
}

/// Requires `steps` to have the `expected` findings, and the same ones with each of `calls`
/// replaced by what it computes.
fn expect_as_written_out(
    setup: &str,
    steps: Steps<'_>,
    calls: &[(&str, &str)],
    expected: &[(&str, &str)],
) {
    let source = exchange(setup, steps);
    expect_findings(&source, expected);
    let written_out = calls.iter().fold(source.clone(), |text, (call, value)| {
        assert!(text.contains(call), "{call}: {text}");
        text.replace(call, value)
    });
    assert_eq!(findings(&source), findings(&written_out), "{written_out}");
}

#[test]
fn k1_a_nonce_stays_one_nonce_through_a_function() {
    let id = [("id(k)", "k")];
    let masked = ("let s = k + x;", "Alice -> Bob: s;");
    let hashed = ("let c = hash(\"t\", id(k), y, j);", "Alice -> Bob: c;");
    let reused = |at| [("M0502", at)];
    expect_as_written_out("", [masked, hashed], &id, &reused("c"));
    expect_as_written_out("", [hashed, masked], &id, &reused("s"));
    let revealed = ("", "reveal Alice -> Bob: k;");
    expect_as_written_out("", [revealed, hashed], &id, &reused("c"));
    for call in ["commit(y, k)", "commit_bound(y, k)"] {
        let block = format!("let c = {call};");
        let committed = (&*block, "Alice -> Bob: c;");
        let calls = [(call, "hash(\"t\", y, k)")];
        expect_as_written_out("", [committed, masked], &calls, &reused("s"));
        expect_as_written_out("", [masked, committed], &calls, &reused("c"));
    }
    let twice = (
        "let d = hash(\"t\", x, k);",
        "Alice -> Bob: d; reveal Alice -> Bob: x; reveal Alice -> Bob: k;",
    );
    let expected = [("M0502", "d"), ("M0508", "k")];
    expect_as_written_out("", [hashed, twice], &id, &expected);
}

#[test]
fn k1_a_commitment_through_a_function_is_opened_by_the_same_values() {
    let tweak = ("tweak(x)", "x + 1");
    let combine = ("combine(x, v)", "x + v");
    let low = "secret v: Scalar = 7;";
    let commit = ("commit(z, k)", "hash(\"t\", z, k)");
    for (setup, block, calls, opened, is_open) in [
        (
            "",
            "let c = hash(\"t\", tweak(x), k);",
            &[tweak][..],
            &["x"][..],
            true,
        ),
        (
            "",
            "let c = hash(\"t\", tweak(x), k);",
            &[tweak],
            &[],
            false,
        ),
        (
            "",
            "let c = hash(\"t\", x * generator(), y, k);",
            &[("x * generator()", "x * G")],
            &["y"],
            true,
        ),
        (
            "",
            "let z = tweak(x); let c = hash(\"t\", z, k);",
            &[tweak],
            &["z"],
            true,
        ),
        (
            "",
            "let z = tweak(x); let c = hash(\"t\", z, k);",
            &[tweak],
            &["x"],
            false,
        ),
        (
            "",
            "let z = tweak(x); let w = z; let c = hash(\"t\", w, k);",
            &[tweak],
            &["z"],
            true,
        ),
        (
            low,
            "let z = combine(x, v); let c = hash(\"t\", z, k);",
            &[combine],
            &["z"],
            true,
        ),
        (
            low,
            "let z = combine(x, v); let c = hash(\"t\", z, k);",
            &[combine],
            &["x", "v"],
            false,
        ),
        (
            "",
            "let z = tweak(x); let c = commit(z, k);",
            &[tweak, commit],
            &["z"],
            true,
        ),
        (
            "",
            "let z = tweak(x); let c = commit(z, k);",
            &[tweak, commit],
            &["x"],
            false,
        ),
        (
            "",
            "let c = commit(tweak(x), k);",
            &[("commit(tweak(x), k)", "hash(\"t\", x + 1, k)")],
            &["x"],
            true,
        ),
    ] {
        let reveals: String = (opened.iter().chain(&["k"]))
            .map(|name| format!("reveal Alice -> Bob: {name}; "))
            .collect();
        let steps = [(block, "Alice -> Bob: c;"), ("", &*reveals)];
        let expected: &[_] = if is_open { &[] } else { &[("M0508", "k")] };
        expect_as_written_out(setup, steps, calls, expected);
    }
}

#[test]
fn e3_a_function_does_not_change_what_needs_a_release() {
    let idle = [("", ""), ("", "")];
    expect_findings(&exchange("public p = id(x);", idle), &[("M0501", "id(x)")]);
    let sent = |value: &'static str| [(value, "Alice -> Bob: v;"), ("", "")];
    expect_findings(
        &exchange("", sent("let v = mask_twice(k, x);")),
        &[("M0501", "v")],
    );
    expect_findings(&exchange("", sent("let v = commit(y, k);")), &[]);
    let low = "secret low: Scalar = 42; let L = 42 * G;";
    let asserted = "assert pubkey(low) == L; assert same(pubkey(low), L);";
    let calls = [
        ("same(pubkey(low), L)", "low * G == L"),
        ("pubkey(low)", "low * G"),
    ];
    expect_as_written_out(low, [(asserted, ""), ("", "")], &calls, &[]);
    let published = format!("{low} public published = pubkey(low);");
    expect_findings(&exchange(&published, idle), &[("M0506", "a * G")]);
}

#[test]
fn m0405_only_a_literal_zero_is_followed_through_a_call() {
    let source = |body: &str| {
        format!(
            "fn inverse(a: Scalar) -> Scalar {{ return inv(a); }}
            fn negated(a: Scalar) -> Scalar {{ return inv(-a); }}
            protocol P {{ group G = Ristretto255; role A {{ {body} }} }}"
        )
    };
    for (call, at) in [("inverse(0)", "a"), ("negated(0)", "-a")] {
        let source = source(&format!("let v = {call};"));
        assert_eq!(refusals(&source), [(codes::INV_ZERO, at)], "{call}");
    }
    for call in ["inv(z)", "inverse(1)", "negated(2)"] {
        let source = source(&format!("let z: Scalar = 0; let v = {call};"));
        assert_eq!(refusals(&source), [], "{call}");
    }
}

#[test]
fn j7_a_proof_over_functions_keeps_its_verdicts() {
    let program = analysed(
        "fn pubkey(s: Scalar) -> Point { return s * G; }
        fn respond(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
        protocol Schnorr {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = pubkey(x); }
            role Verifier { knows Prover.X; }
            step commit {
                Prover { nonce k = random(Scalar); let R = pubkey(k); }
                Prover -> Verifier: R;
            }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step answer { Prover { let s = respond(k, c, x); } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            threat { sessions Prover = 2, Verifier = 2; network active; }
            goal secrecy Prover.x;
            goal soundness Verifier accepts => knows Prover.x;
        }",
    );
    let plan = plan(&program);
    assert!(plan.leaks.is_empty() && plan.unrepresented.is_empty());
    let verdicts = verdicts(&program);
    assert!(
        matches!(verdicts[..], [Verdict::Holds(_), Verdict::Unknown(_)]),
        "{verdicts:?}"
    );
}

/// A protocol that sends what `count` functions make of a secret, each calling the one before it.
fn calling(count: usize, first: &str, next: &str) -> String {
    let mut source = format!("fn f0(x: Scalar) -> Scalar {{ return {first}; }}\n");
    for n in 1..count {
        let value = next.replace("CALL", &format!("f{}(x)", n - 1));
        writeln!(source, "fn f{n}(x: Scalar) -> Scalar {{ return {value}; }}").unwrap();
    }
    let last = count - 1;
    write!(
        source,
        "protocol P {{
            group G = Ristretto255;
            role A {{ secret x = random(Scalar); }}
            role B {{}}
            step s {{ A {{ let v = f{last}(x); }} A -> B: v; }}
            goal secrecy A.x;
        }}"
    )
    .unwrap();
    source
}

#[test]
fn k2_a_call_beyond_a_limit_of_the_expansion_is_named_and_stays_secret() {
    for (source, fits) in [
        (calling(MAX_EXPAND_DEPTH, "x", "CALL"), true),
        (calling(MAX_EXPAND_DEPTH + 1, "x", "CALL"), false),
        (calling(10, "x + x", "CALL + CALL"), true),
        (calling(21, "x + x", "CALL + CALL"), false),
    ] {
        let program = analysed(&source);
        let plan = plan(&program);
        assert_eq!(plan.unrepresented.is_empty(), fits, "{source}");
        for missing in &plan.unrepresented {
            let construct = &missing.construct;
            assert!(construct.starts_with("a call of `f"), "{construct}");
        }
        let added = (statements(&plan.engine_input, "A").iter())
            .filter(|statement| statement.starts_with("$fn_"))
            .count();
        assert!(added <= MAX_EXPAND_NODES, "{added}");
        let leaks: Vec<_> = (plan.leaks.iter())
            .map(|d| (d.code, text(&source, d)))
            .collect();
        assert_eq!(leaks, [("M0501", "v")], "{source}");
    }
}

fn at_the_limit() {
    let terms = MAX_DEPTH - 4;
    for (value, scalar) in [
        (vec!["s * G"; terms].join(" + "), format!("{terms} * s")),
        (
            format!("{}s * G{}", "(".repeat(terms), " + G)".repeat(terms)),
            format!("s + {terms}"),
        ),
    ] {
        let program = analysed(&format!(
            "protocol P {{
                group G = Ristretto255;
                role A {{ secret s = random(Scalar); let X = {value}; }}
                verify A {{ assert X == ({scalar}) * G; }}
            }}"
        ));
        let plan = plan(&program);
        assert!(plan.leaks.is_empty() && plan.unrepresented.is_empty());
        let report = ran(&program);
        assert!(report.checks.len() == 1 && report.all_passed());
    }
}

#[test]
fn a_value_at_the_nesting_limit_passes_every_later_stage() {
    let thread = std::thread::Builder::new().stack_size(8 << 20);
    let thread = thread.spawn(at_the_limit).unwrap();
    thread.join().expect("the stages finish");
}
