use milkybar_core::ast::{Expr, GoalDecl, GoalKind};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::parser;
use milkybar_lang::{Diagnostic, module};
use milkybar_proto::plan::{Plan, compile};

const LOGIN: &str = "protocol Login {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }
    role Verifier { knows Prover.X; }

    step commit {
        Prover { nonce k = random(Scalar); let R = k * G; }
        Prover -> Verifier: R;
    }
    step challenge {
        Verifier { let c = random(Scalar); }
        Verifier -> Prover: c;
    }
    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
    }

    verify Verifier { assert s * G == R + c * X; }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
";

const THREAT: &str = "threat { sessions Prover = 2, Verifier = 2; network active; }";
const NETWORK: &str = "network active;";
const SECRECY: &str = "goal secrecy Prover.x;";

fn load(source: &str) -> Result<Plan, Vec<Diagnostic>> {
    let program = compile("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    });
    program
        .map(|program| program.plan().expect("a protocol has a plan").clone())
        .map_err(|rejected| rejected.diagnostics)
}

fn plan(source: &str) -> Plan {
    load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn changed(from: &str, to: &str) -> String {
    assert_eq!(LOGIN.matches(from).count(), 1, "{from}");
    LOGIN.replace(from, to)
}

fn warnings<'s>(source: &'s str, plan: &Plan) -> Vec<(&'static str, &'s str)> {
    (plan.warnings.iter())
        .map(|d| (d.code, &source[d.span.start..d.span.end]))
        .collect()
}

fn verdicts(source: &str) -> Vec<&'static str> {
    let mut rng = Sha256CtrDrbg::new([0x5a; 32]);
    let input = plan(source).engine_input;
    let report = attack(&input, &AttackOptions::default(), &mut rng).expect("a report");
    (report.results.iter())
        .map(|result| match result.verdict {
            Verdict::Holds(_) => "HOLDS",
            Verdict::Violated { .. } => "VIOLATED",
            Verdict::Unknown(_) => "UNKNOWN",
            Verdict::Unsupported(_) => "UNSUPPORTED",
            Verdict::Vacuous(_) => "VACUOUS",
        })
        .collect()
}

fn without_spans(text: &str) -> String {
    let parts = text.split("Span {");
    parts
        .map(|part| part.split_once('}').map_or(part, |(_, rest)| rest))
        .collect()
}

fn described(goals: &[GoalDecl]) -> Vec<String> {
    (goals.iter())
        .map(|goal| {
            let text = format!("{goal:?}");
            if !matches!(goal.kind, GoalKind::Never { .. }) {
                return text;
            }
            format!("{:?} {}", goal.span, without_spans(&text))
        })
        .collect()
}

#[test]
fn every_setting_and_goal_reaches_the_engine_as_it_is_written() {
    let settings = [
        "",
        "network active;",
        "network passive;",
        "sessions Verifier = 1;",
        "sessions Prover = 8; sessions Verifier = 1;",
        "corrupt Prover;",
        "corrupt Verifier, Prover; corrupt Prover;",
        "leak Prover.x; leak Verifier.s;",
        "interleave;",
        "rom programmable;",
        "corrupt Prover after step commit;",
        "corrupt Verifier, Prover after step respond; corrupt Prover;",
        "leak Prover.s after step commit; leak Prover.x;",
        "interleave; rom programmable; corrupt Verifier; leak Prover.k; network passive;",
    ];
    let threats = settings.map(|settings| changed(THREAT, &format!("threat {{ {settings} }}")));
    let goals = [
        "",
        "goal secrecy Verifier.c;",
        "goal zero_knowledge Prover.x;",
        "goal agreement Verifier accepts with Prover on { X, R } non_injective;",
        "goal never { Prover.x == Verifier.c };",
        "goal never { Prover.x * G != Verifier.X };",
        "goal secrecy Prover.k; goal secrecy Prover.k; goal secrecy Prover.x;",
        "goal secrecy Prover.x forward; goal secrecy Prover.x forward after step commit;",
        "goal secrecy Prover.s healing after step commit;",
    ]
    .map(|goals| changed(SECRECY, goals));
    let without = changed(THREAT, "");
    for source in threats.iter().chain(&goals).chain([&without]) {
        let legacy = parser::parse_str(source).unwrap_or_else(|d| panic!("{source}: {d:?}"));
        let input = plan(source).engine_input;
        assert_eq!(input.threat, legacy.threat, "{source}");
        assert_eq!(
            described(&input.goals),
            described(&legacy.goals),
            "{source}"
        );
    }
}

#[test]
fn goals_over_bytes_reach_the_engine_as_they_are_written() {
    let source = "protocol P {
        role A { let m = random(Bytes<4>); }
        role B {}
        step s { A -> B: m; }
        verify B { assert m == m; }
        threat { leak A.m; }
        goal secrecy A.m;
        goal agreement B accepts with A on { m };
        goal never { A.m[0..2] ++ B.m[2..4] == B.m };
    }";
    let legacy = parser::parse_str(source).unwrap();
    let input = plan(source).engine_input;
    assert_eq!(input.threat, legacy.threat);
    assert_eq!(described(&input.goals), described(&legacy.goals));
}

#[test]
fn a_declared_operator_in_never_is_translated_as_in_a_global_check() {
    let source = "import \"std/algebra.mb\" as algebra;
    struct Pair { x: u8, y: u8 }
    impl algebra::Additive for Pair {
        fn zero() -> Self { return Pair { x: 0u8, y: 0u8 }; }
        fn add(a: Self, b: Self) -> Self { return Pair { x: a.x + b.x, y: a.y + b.y }; }
    }
    protocol P {
        role A { let p = Pair { x: 1u8, y: 2u8 }; }
        role B {}
        step s { A -> B: p; }
        verify { assert A.p + A.p == B.p; }
        goal never { A.p + A.p == B.p };
    }";
    let input = plan(source).engine_input;
    let GoalKind::Never { expr } = &input.goals[0].kind else {
        panic!("{:?}", input.goals)
    };
    let shape = |expr: &Expr| without_spans(&format!("{expr:?}"));
    assert_eq!(shape(expr), shape(&input.verifies[0].asserts[0].expr));
    assert!(shape(expr).contains("$opaque"), "{expr:?}");
}

#[test]
fn a_named_mutable_value_is_bound_in_the_engine() {
    let source = "protocol P {
        role A { secret k = random(u64); }
        role B { let on = true; }
        step s { A { let mut sum = 0u64; if true { sum = k; } } B { let mut n = 1u8; n = 2u8; } B -> A: n; }
        step t { A { sum = 0u64; } }
        verify A { assert n == 2u8; }
        threat { leak A.sum; }
        goal secrecy A.sum; goal agreement A accepts with B on { n }; goal never { A.sum == 1u64 };
    }";
    let input = plan(source).engine_input;
    assert_eq!(input.threat.unwrap().leaks[0].var.name, "sum");
    let bound = |name: &str| {
        let text = format!("{:?}", input.steps);
        text.contains(&format!("name: Ident {{ name: {name:?}"))
    };
    assert!(bound("sum") && bound("n"), "{:?}", input.steps);
    assert!(matches!(input.goals[2].kind, GoalKind::Never { .. }));
}

#[test]
fn a_reserved_name_is_the_same_value_in_a_goal() {
    let source = LOGIN
        .replace("let s =", "let Bool =")
        .replace("Verifier: s;", "Verifier: Bool;")
        .replace("s * G ==", "Bool * G ==")
        .replace("c, s }", "c, Bool }");
    assert_eq!(verdicts(&source), verdicts(LOGIN));
}

#[test]
fn j2_different_session_counts_are_a_warning_at_the_block() {
    let source = changed("Verifier = 2;", "Verifier = 1;");
    let block = THREAT.replace("Verifier = 2;", "Verifier = 1;");
    assert_eq!(warnings(&source, &plan(&source)), [("M0801", &block[..])]);
    for settings in ["sessions Prover = 2;", "sessions Verifier = 2;", ""] {
        let source = changed("sessions Prover = 2, Verifier = 2;", settings);
        assert_eq!(warnings(&source, &plan(&source)), [], "{settings}");
    }
}

#[test]
fn j3_secrecy_of_a_public_value_is_a_warning_at_its_name() {
    let source = changed(
        SECRECY,
        "goal secrecy Prover.X; goal secrecy Verifier.X; goal secrecy Prover.R;",
    );
    assert_eq!(
        warnings(&source, &plan(&source)),
        [("M0803", "X"), ("M0803", "X")]
    );
}

#[test]
fn c119_the_engine_input_of_login_has_the_verdicts_of_j7() {
    let verify = "verify Verifier { assert s * G == R + c * X; }";
    let add = |setting: &str| changed(NETWORK, &format!("{NETWORK} {setting}"));
    for (source, expected) in [
        (LOGIN.to_string(), ["HOLDS", "HOLDS", "VIOLATED"]),
        (changed(THREAT, ""), ["HOLDS", "HOLDS", "VIOLATED"]),
        (
            changed(NETWORK, "network passive;"),
            ["HOLDS", "HOLDS", "HOLDS"],
        ),
        (
            changed(verify, "verify Verifier {}"),
            ["HOLDS", "VIOLATED", "VIOLATED"],
        ),
        (
            changed("Verifier = 2;", "Verifier = 1;"),
            ["HOLDS", "HOLDS", "UNKNOWN"],
        ),
        (add("corrupt Prover;"), ["VACUOUS", "UNKNOWN", "VACUOUS"]),
        (add("corrupt Verifier;"), ["UNKNOWN", "VACUOUS", "VACUOUS"]),
        (add("leak Prover.x;"), ["VIOLATED", "UNKNOWN", "VIOLATED"]),
        (add("interleave;"), ["UNKNOWN", "HOLDS", "VIOLATED"]),
        (add("rom programmable;"), ["UNKNOWN", "UNKNOWN", "VIOLATED"]),
    ] {
        assert_eq!(verdicts(&source), expected, "{source}");
    }
}

#[test]
fn c122_a_goal_without_an_analysis_leaves_the_others_their_verdicts() {
    let source = changed(
        SECRECY,
        "goal zero_knowledge Prover.x; goal never { Prover.x == Verifier.c }; goal secrecy Prover.x;",
    );
    let expected = ["UNSUPPORTED", "UNSUPPORTED", "HOLDS", "HOLDS", "VIOLATED"];
    assert_eq!(verdicts(&source), expected);
}

const REKEY: &str = r#"protocol Rekey {
    group G = Ristretto255;

    role Alice { knows Bob.B; }
    role Bob {
        secret b = random(Scalar);
        public B = b * G;
    }

    step first {
        Bob { secret y = random(Scalar); let Y = y * G; }
        Bob -> Alice: Y;
        Alice { secret x1 = random(Scalar); let X1 = x1 * G; }
        Alice -> Bob: X1;
    }
    step second {
        Alice {
            secret x2 = random(Scalar);
            let X2 = x2 * G;
            let old = hash("old", x1 * Y);
            let new = hash("new", x2 * Y);
            let fixed = hash("fixed", x2 * B);
        }
        Alice -> Bob: X2;
    }

    threat { network passive; }

    goal secrecy Alice.new;
    goal secrecy Alice.new forward;
    goal secrecy Alice.fixed forward;
    goal secrecy Alice.new forward after step first;
    goal secrecy Alice.new healing after step first;
    goal secrecy Alice.old healing after step first;
}
"#;

#[test]
fn c126_the_engine_input_of_rekey_has_the_verdicts_of_j10() {
    let expected = ["HOLDS", "HOLDS", "VIOLATED", "HOLDS", "HOLDS", "VIOLATED"];
    assert_eq!(verdicts(REKEY), expected);
    for (settings, expected) in [
        ("network active;", "VIOLATED"),
        ("network passive; corrupt Bob after step first;", "VIOLATED"),
        ("network passive; corrupt Alice;", "VACUOUS"),
    ] {
        let source = REKEY.replace("network passive;", settings);
        assert_eq!(verdicts(&source), [expected; 6], "{settings}");
    }
}

#[test]
fn c129_healing_is_undecided_when_sessions_overlap() {
    let settings = "sessions Alice = 2, Bob = 2; network active; interleave;";
    let source = REKEY.replace("network passive;", settings);
    assert_eq!(verdicts(&source)[4..], ["UNKNOWN", "UNKNOWN"]);
}

#[test]
fn j8_the_step_of_a_compromise_keeps_its_place_under_any_name() {
    for name in ["Bool", "Alice"] {
        let step = format!("step {name}");
        let source = REKEY.replace("step first", &step);
        assert_eq!(verdicts(&source), verdicts(REKEY), "{name}");
        let source = source.replace(
            "network passive;",
            &format!("network passive; corrupt Bob after {step}; leak Alice.x1 after {step};"),
        );
        assert_eq!(verdicts(&source), ["VIOLATED"; 6], "{name}");
    }
}

#[test]
fn c125_a_timed_corruption_reveals_what_the_role_held() {
    let source = |setting: &str| {
        format!(
            "protocol Later {{
                group G = Ristretto255;
                role A {{}}
                role B {{}}
                step s {{ B {{ let y = random(Scalar); }} B -> A: y; }}
                step t {{ B {{ let z = random(Scalar); }} }}
                threat {{ sessions A = 2, B = 2; network passive; {setting} }}
                goal secrecy B.z;
            }}"
        )
    };
    for (setting, expected) in [
        ("corrupt B after step s;", "HOLDS"),
        ("corrupt B after step t;", "VIOLATED"),
        ("leak B.z after step s;", "VIOLATED"),
        ("corrupt B;", "VACUOUS"),
    ] {
        assert_eq!(verdicts(&source(setting)), [expected], "{setting}");
    }
}

#[test]
fn c128_a_delivery_after_the_moment_leaves_a_goal_undecided() {
    let source = |network: &str| {
        format!(
            "protocol Sends {{
                group G = Ristretto255;
                role A {{}}
                role B {{}}
                step s0 {{ A {{ let t = random(Scalar); let u = random(Scalar); }} A -> B: u; }}
                step s1 {{ A {{ let v = random(Scalar); }} A -> B: v; }}
                threat {{ network {network}; }}
                goal secrecy A.t forward;
                goal secrecy A.t forward after step s0;
                goal secrecy A.t forward after step s1;
            }}"
        )
    };
    assert_eq!(verdicts(&source("active")), ["HOLDS", "UNKNOWN", "HOLDS"]);
    assert_eq!(verdicts(&source("passive")), ["HOLDS"; 3]);
}
