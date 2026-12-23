use milkybar_lang::preview::{Claim, Compromise, Name, check};
use milkybar_lang::{Severity, codes};
use milkybar_source::Stage;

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

const SECRECY: &str = "goal secrecy Prover.x;";
const NETWORK: &str = "network active;";

type Found<'s> = (Stage, &'static str, &'s str);

fn changed(from: &str, to: &str) -> String {
    assert_eq!(LOGIN.matches(from).count(), 1, "{from}");
    LOGIN.replace(from, to)
}

fn found(source: &str) -> Vec<Found<'_>> {
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => milkybar_lang::module::std_file(path),
    });
    let errors = loaded.checked.as_ref().err().into_iter().flatten();
    errors
        .inspect(|d| assert_eq!(d.severity, Severity::Error))
        .map(|d| (loaded.stage(d), d.code, &source[d.span.start..d.span.end]))
        .collect()
}

fn refused(from: &str, to: &str, expected: &[Found]) {
    let source = changed(from, to);
    assert_eq!(found(&source), expected, "{to}");
}

#[test]
fn j1_a_protocol_declares_a_threat_and_every_kind_of_goal() {
    assert_eq!(found(LOGIN), []);
    let every_goal = format!(
        "{SECRECY} goal zero_knowledge Prover.x; goal never {{ Prover.x == Verifier.c }};
        goal agreement Verifier accepts with Prover on {{ X }} non_injective;"
    );
    let source = changed(SECRECY, &every_goal);
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(source.clone()),
        _ => milkybar_lang::module::std_file(path),
    });
    let protocol = loaded.checked.unwrap().protocol.unwrap();
    let goals: Vec<_> = (protocol.goals.iter())
        .map(|goal| match &goal.claim {
            Claim::Secrecy { .. } => "secrecy",
            Claim::ZeroKnowledge(_) => "zero_knowledge",
            Claim::Never(_) => "never",
            Claim::Agreement { injective, .. } if *injective => "agreement",
            Claim::Agreement { .. } => "non_injective",
            Claim::Soundness { .. } => "soundness",
        })
        .collect();
    assert_eq!(
        goals,
        [
            "secrecy",
            "zero_knowledge",
            "never",
            "non_injective",
            "soundness",
            "agreement"
        ]
    );
    for threat in ["", "threat {}"] {
        let block = "threat { sessions Prover = 2, Verifier = 2; network active; }";
        assert_eq!(found(&changed(block, threat)), [], "{threat}");
    }
}

#[test]
fn c115_a_declaration_that_the_grammar_lacks_is_refused_at_its_word() {
    let parse = |code, at| [(Stage::Parse, code, at)];
    for (from, to, code, at) in [
        (
            SECRECY,
            "goal privacy Prover.x;",
            codes::UNKNOWN_GOAL,
            "privacy",
        ),
        (
            SECRECY,
            "goal secrecy Prover.x healing;",
            codes::GOAL_SYNTAX,
            ";",
        ),
        (
            SECRECY,
            "goal secrecy Prover.x after step commit;",
            codes::GOAL_SYNTAX,
            "after",
        ),
        (
            SECRECY,
            "goal secrecy Prover.x forward after commit;",
            codes::GOAL_SYNTAX,
            "commit",
        ),
        (
            NETWORK,
            "corrupt Prover after commit;",
            codes::GOAL_SYNTAX,
            "commit",
        ),
        (NETWORK, "quantum;", codes::BAD_THREAT, "quantum"),
        (NETWORK, "network quiet;", codes::BAD_THREAT, "quiet"),
        (NETWORK, "rom fixed;", codes::BAD_THREAT, "fixed"),
        (
            SECRECY,
            "threat { interleave; }",
            codes::DUPLICATE_THREAT,
            "threat { interleave; }",
        ),
        (
            "step respond",
            "goal secrecy Prover.x; step respond",
            codes::SYNTAX,
            "step",
        ),
        (
            "threat {",
            "goal secrecy Prover.x; threat {",
            codes::SYNTAX,
            "threat",
        ),
        ("on { X, R, c, s }", "on {}", codes::SYNTAX, "}"),
    ] {
        refused(from, to, &parse(code, at));
    }
    let named = LOGIN
        .replace(
            "let s = k + c * x;",
            "let goal = k + c * x; let threat = c;",
        )
        .replace("Verifier: s;", "Verifier: goal;")
        .replace("assert s * G", "assert goal * G")
        .replace("c, s }", "c, goal }");
    let named = named.replace(
        SECRECY,
        "goal secrecy Prover.goal; goal secrecy Prover.threat;",
    );
    assert_eq!(found(&named), []);
}

#[test]
fn c116_a_setting_that_can_be_given_once_is_not_given_twice() {
    let sessions = "sessions Prover = 2,";
    for (from, to, at) in [
        (sessions, "sessions Prover = 0,", "0"),
        (sessions, "sessions Prover = 9,", "9"),
        (sessions, "sessions Prover = 0x2,", "0x2"),
        (sessions, "sessions Prover = 2u32,", "2u32"),
        (
            sessions,
            "sessions Prover = 99999999999999999999999,",
            "99999999999999999999999",
        ),
        (sessions, "sessions Prover = Prover,", "Prover"),
        (sessions, "sessions Prover = 2, Prover = 2,", "Prover"),
        (NETWORK, "sessions Verifier = 1;", "Verifier"),
        (
            NETWORK,
            "network active; network passive;",
            "network passive",
        ),
        (NETWORK, "interleave; interleave;", "interleave"),
        (
            NETWORK,
            "rom programmable; rom programmable;",
            "rom programmable",
        ),
    ] {
        refused(from, to, &[(Stage::Parse, codes::BAD_THREAT, at)]);
    }
    for accepted in [
        "corrupt Verifier; corrupt Verifier;",
        "corrupt Verifier, Verifier; leak Prover.x; leak Prover.x;",
        "interleave; rom programmable;",
    ] {
        assert_eq!(found(&changed(NETWORK, accepted)), [], "{accepted}");
    }
    for count in ["1", "8"] {
        let source = changed(sessions, &format!("sessions Prover = {count},"));
        assert_eq!(found(&source), [], "{count}");
    }
}

#[test]
fn c117_every_name_is_resolved_without_a_scan() {
    for (from, to, at) in [
        (NETWORK, "corrupt Mallory;", "Mallory"),
        (NETWORK, "leak Mallory.x;", "Mallory"),
        (NETWORK, "leak Verifier.x;", "x"),
        (NETWORK, "leak Prover.G;", "G"),
        ("Verifier = 2;", "Verifier = 2, Mallory = 2;", "Mallory"),
        (SECRECY, "goal secrecy Mallory.x;", "Mallory"),
        (SECRECY, "goal secrecy Verifier.k;", "k"),
        (SECRECY, "goal secrecy Prover.G;", "G"),
        (SECRECY, "goal zero_knowledge Prover.y;", "y"),
        ("knows Prover.x;", "knows Prover.y;", "y"),
        ("with Prover", "with Mallory", "Mallory"),
        ("{ X, R, c, s }", "{ X, x }", "x"),
    ] {
        refused(from, to, &[(Stage::Resolve, codes::UNKNOWN_HOLDER, at)]);
    }
    for (from, to) in [
        (NETWORK, "corrupt Prover after step later;"),
        (NETWORK, "leak Prover.x after step later;"),
        (SECRECY, "goal secrecy Prover.x forward after step later;"),
        (SECRECY, "goal secrecy Prover.x healing after step later;"),
    ] {
        refused(
            from,
            to,
            &[(Stage::Resolve, codes::UNKNOWN_HOLDER, "later")],
        );
    }
    let nested = changed(
        "let s = k + c * x;",
        "let s = k + c * x; { let inner = c; }",
    )
    .replace(SECRECY, "goal secrecy Prover.inner;");
    let expected = [(Stage::Resolve, codes::UNKNOWN_HOLDER, "inner")];
    assert_eq!(found(&nested), expected);
}

#[test]
fn j8_j9_every_timed_compromise_is_kept_as_it_is_written() {
    let settings = "corrupt Prover, Verifier after step commit; corrupt Verifier;
        leak Prover.x; leak Prover.s after step challenge;";
    let goals = "goal secrecy Prover.x forward; goal secrecy Prover.x forward after step commit;
        goal secrecy Prover.s healing after step challenge;";
    let source = changed(NETWORK, settings).replace(SECRECY, goals);
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(source.clone()),
        _ => milkybar_lang::module::std_file(path),
    });
    let protocol = loaded.checked.unwrap().protocol.unwrap();
    let step = |name: &Option<Name>| name.as_ref().map(|name| name.text.clone());
    let threat = protocol.threat.unwrap();
    let corrupt: Vec<_> = (threat.corrupt.iter())
        .map(|c| (c.roles.len(), step(&c.after_step)))
        .collect();
    assert_eq!(corrupt, [(2, Some("commit".into())), (1, None)]);
    let leaks: Vec<_> = threat.leaks.iter().map(|l| step(&l.after_step)).collect();
    assert_eq!(leaks, [None, Some("challenge".into())]);
    let compromises: Vec<_> = (protocol.goals.iter())
        .filter_map(|goal| match &goal.claim {
            Claim::Secrecy { compromise, .. } => compromise.as_ref(),
            _ => None,
        })
        .map(|compromise| match compromise {
            Compromise::Forward { after_step } => ("forward", step(after_step)),
            Compromise::Healing { after_step } => ("healing", Some(after_step.text.clone())),
        })
        .collect();
    assert_eq!(
        compromises,
        [
            ("forward", None),
            ("forward", Some("commit".into())),
            ("healing", Some("challenge".into())),
        ]
    );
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
            let new = hash("new", x2 * Y);
        }
        Alice -> Bob: X2;
    }

    goal secrecy Alice.new healing after step first;
}
"#;

#[test]
fn c127_a_value_held_before_the_corruption_cannot_heal() {
    assert_eq!(found(REKEY), []);
    let goal = "Alice.new healing after step first";
    assert_eq!(REKEY.matches(goal).count(), 1);
    for (value, claim) in [
        ("new", "Alice.new healing after step second"),
        ("x1", "Alice.x1 healing after step first"),
        ("Y", "Alice.Y healing after step first"),
        ("B", "Alice.B healing after step first"),
        ("b", "Bob.b healing after step first"),
        ("X1", "Bob.X1 healing after step first"),
    ] {
        let source = REKEY.replace(goal, claim);
        let expected = [(Stage::Resolve, codes::GOAL_UNCHECKABLE, value)];
        assert_eq!(found(&source), expected, "{claim}");
    }
    for claim in [
        "Bob.X2 healing after step first",
        "Alice.x1 forward after step first",
    ] {
        assert_eq!(found(&REKEY.replace(goal, claim)), [], "{claim}");
    }
    let early = "let X1 = x1 * G; let mut sum = x1;";
    let source = (REKEY.replace("let X1 = x1 * G;", early))
        .replace("let X2 = x2 * G;", "let X2 = x2 * G; sum = sum + x2;")
        .replace(goal, "Alice.sum healing after step first");
    let expected = [(Stage::Resolve, codes::GOAL_UNCHECKABLE, "sum")];
    assert_eq!(found(&source), expected);
}

#[test]
fn c118_a_goal_that_cannot_be_checked_is_an_error_of_check() {
    let resolve = |at| (Stage::Resolve, codes::GOAL_UNCHECKABLE, at);
    let verify = "verify Verifier { assert s * G == R + c * X; }";
    refused(verify, "", &[resolve("Verifier"), resolve("Verifier")]);
    refused(
        verify,
        "verify { assert Verifier.s * G == Prover.R + Verifier.c * Prover.X; }",
        &[resolve("Verifier"), resolve("Verifier")],
    );
    refused(verify, "verify Verifier {}", &[]);

    for (goal, before) in [
        (
            "goal agreement Verifier accepts with Verifier on { X };",
            "with ",
        ),
        (
            "goal soundness Verifier accepts => knows Verifier.c;",
            "knows ",
        ),
    ] {
        let source = changed(SECRECY, goal);
        assert_eq!(found(&source), [resolve("Verifier")], "{goal}");
        let loaded = check("main.mb", |path| match path {
            "main.mb" => Some(source.clone()),
            _ => milkybar_lang::module::std_file(path),
        });
        let error = &loaded.checked.unwrap_err()[0];
        assert!(source[..error.span.start].ends_with(before), "{goal}");
    }

    let types = LOGIN
        .replace("let R = k * G;", "let R = k * G; let w = 2 * G;")
        .replace(
            "let c = random(Scalar);",
            "let c = random(Scalar); let w = c + 1;",
        )
        .replace("{ X, R, c, s }", "{ X, w }");
    assert_eq!(found(&types), [(Stage::Type, codes::GOAL_TYPES, "w")]);
}

#[test]
fn a_broken_binding_is_not_reported_again_by_a_goal() {
    let source = changed("let s = k + c * x;", "let s = nothing;");
    let expected = [(Stage::Resolve, codes::UNKNOWN_NAME, "nothing")];
    assert_eq!(found(&source), expected);
}

const FUNCTIONS: &str = "import \"std/ed25519.mb\" as ed;
fn eq(a: Scalar, b: Scalar) -> bool { return a == b; }
fn twice(a: Scalar) -> Scalar { return a + a; }
fn outer(a: Scalar) -> bool { return eq(twice(a), a); }
fn asserted(a: Scalar) { assert a == a; }
fn part(n: u8) -> bool { return 1 / n == 1; }
";

/// Loads `condition` in `never` and in a global check, after `functions`.
fn in_both_places(functions: &str, condition: &str) -> [String; 2] {
    [
        changed(SECRECY, &format!("goal never {{ {condition} }};")),
        changed(
            "    threat {",
            &format!("verify {{ assert {condition}; }} threat {{"),
        ),
    ]
    .map(|protocol| format!("{functions}{protocol}"))
}

#[test]
fn c122_a_function_can_be_called_in_never_as_in_the_global_check() {
    for condition in [
        "eq(Prover.x, Verifier.c)",
        "twice(Prover.x) == Verifier.c",
        "eq(twice(Prover.x), Verifier.c)",
        "outer(Prover.x)",
        "ed::eq32([1; 32], b\"a\")",
        "part(0)",
    ] {
        for source in in_both_places(FUNCTIONS, condition) {
            assert_eq!(found(&source), [], "{source}");
        }
    }
}

#[test]
fn c122_a_wrong_call_in_never_is_refused_as_in_the_global_check() {
    for (condition, stage, code, at) in [
        ("eq(Prover.x)", Stage::Type, codes::ARITY, "eq(Prover.x)"),
        (
            "eq(Prover.x, Prover.X)",
            Stage::Type,
            codes::TYPE_MISMATCH,
            "Prover.X",
        ),
        (
            "asserted(Prover.x)",
            Stage::Type,
            codes::TYPE_MISMATCH,
            "asserted(Prover.x)",
        ),
        (
            "twice(Prover.x)",
            Stage::Type,
            codes::FIELD_MISMATCH,
            "twice(Prover.x)",
        ),
        (
            "eq(x, Verifier.c)",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "x",
        ),
        (
            "missing(Prover.x)",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "missing(Prover.x)",
        ),
        (
            "ed::missing(Prover.x)",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "ed::missing(Prover.x)",
        ),
        (
            "eq(Prover.x, random(Scalar))",
            Stage::Secrecy,
            codes::RANDOM_PLACEMENT,
            "random(Scalar)",
        ),
    ] {
        for source in in_both_places(FUNCTIONS, condition) {
            assert_eq!(found(&source), [(stage, code, at)], "{source}");
        }
    }
    let draws = "fn fresh(a: Scalar) -> bool { return a == random(Scalar); }\n";
    for source in in_both_places(draws, "fresh(Prover.x)") {
        let expected = [(Stage::Effects, codes::EFFECT, "random(Scalar)")];
        assert_eq!(found(&source), expected, "{source}");
    }
}

#[test]
fn c122_the_condition_of_never_follows_the_global_check() {
    for (condition, stage, code, at) in [
        ("x == Verifier.c", Stage::Resolve, codes::UNKNOWN_NAME, "x"),
        (
            "Prover.x == random(Scalar)",
            Stage::Secrecy,
            codes::RANDOM_PLACEMENT,
            "Prover.x == random(Scalar)",
        ),
        ("Prover.x", Stage::Type, codes::FIELD_MISMATCH, "Prover.x"),
    ] {
        let expected = [(stage, code, at)];
        refused(
            SECRECY,
            &format!("goal never {{ {condition} }};"),
            &expected,
        );
        refused(
            "    threat {",
            &format!("verify {{ assert {condition}; }} threat {{"),
            &expected,
        );
    }
}
