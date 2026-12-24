mod common;

use common::{run_at_repo_root, temp_path, text};

const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn scan_reports_every_verdict_in_text_and_json() {
    for (file, verdict, exit) in [
        ("examples/goals/schnorr_fiat_shamir.mb", "HOLDS", 0),
        ("examples/goals/bad_nonce_reuse.mb", "VIOLATED", 2),
        ("examples/goals/half_aggregate.mb", "UNKNOWN", 3),
        (
            "examples/corpus/or_proof_hvzk_inexpressible.mb",
            "UNSUPPORTED",
            3,
        ),
        ("examples/corpus/vacuous_corrupt_goal.mb", "VACUOUS", 0),
    ] {
        for (extra, shown) in [
            (&[][..], format!("  {verdict}\n")),
            (&["--json"][..], format!("\"verdict\":\"{verdict}\"")),
        ] {
            let out = run_at_repo_root(&[&["scan", file, "--seed", SEED], extra].concat());
            assert_eq!(out.status.code(), Some(exit), "{file} {extra:?}");
            let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
            assert!(stdout.contains(&shown), "{file} {extra:?}: {stdout}");
        }
    }
}

#[test]
fn attack_is_an_unknown_command() {
    let file = "examples/goals/schnorr.mb";
    for (args, message) in [
        (&["attack", file][..], "error: unknown command 'attack'\n"),
        (&["attack", "--help"], "error: unknown command 'attack'\n"),
        (&["help", "attack"], "error: unknown help topic 'attack'\n"),
    ] {
        let out = run_at_repo_root(args);
        let stderr = String::from_utf8(out.stderr).expect("utf-8 stderr");
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(out.stdout.is_empty(), "{args:?}");
        assert!(stderr.starts_with(message), "{args:?}: {stderr}");
        assert!(!stderr.contains("scan"), "{args:?}: {stderr}");
    }
}

struct Scan {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Scan {
    fn of(args: &[&str]) -> Self {
        let out = run_at_repo_root(&[&["scan"], args, &["--seed", SEED]].concat());
        Self {
            code: out.status.code(),
            stdout: String::from_utf8(out.stdout).expect("utf-8 stdout"),
            stderr: String::from_utf8(out.stderr).expect("utf-8 stderr"),
        }
    }

    fn unified(source: &str, extra: &[&str]) -> Self {
        let path = temp_path("scan", "root.mb");
        std::fs::write(&path, source).expect("write a root");
        let file = path.to_str().expect("a utf-8 path");
        let scan = Self::of(&[&[file], extra].concat());
        std::fs::remove_file(&path).expect("remove the root");
        scan
    }

    /// The verdict on each goal, with the line of the goal.
    fn verdicts(&self) -> Vec<(usize, &str)> {
        let goals = self
            .stdout
            .lines()
            .filter_map(|l| l.strip_prefix("  line "));
        goals
            .map(|goal| {
                let (line, _) = goal.split_once(": ").expect("a line number");
                let (_, verdict) = goal.rsplit_once("  ").expect("a verdict");
                (line.parse().expect("a line number"), verdict)
            })
            .collect()
    }

    fn kinds(&self) -> Vec<&str> {
        self.verdicts().into_iter().map(|(_, kind)| kind).collect()
    }

    fn confirmed(&self) -> usize {
        self.stdout.matches("\n      vm: confirmed on ").count()
    }
}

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
const SECRECY: &str = "goal secrecy Prover.x;";
const RESPONSE: &str = "Prover -> Verifier: s;";

fn login(from: &str, to: &str) -> String {
    assert_eq!(LOGIN.matches(from).count(), 1, "{from}");
    LOGIN.replace(from, to)
}

#[test]
fn c119_login_and_its_changes_have_the_verdicts_of_j7() {
    let add = |setting: &str| login("network active;", &format!("network active; {setting}"));
    let verify = "verify Verifier { assert s * G == R + c * X; }";
    for (source, expected, exit) in [
        (LOGIN.to_string(), ["HOLDS", "HOLDS", "VIOLATED"], 2),
        (login(THREAT, ""), ["HOLDS", "HOLDS", "VIOLATED"], 2),
        (
            login("network active;", "network passive;"),
            ["HOLDS", "HOLDS", "HOLDS"],
            0,
        ),
        (
            login(verify, "verify Verifier {}"),
            ["HOLDS", "VIOLATED", "VIOLATED"],
            2,
        ),
        (
            login("Verifier = 2;", "Verifier = 1;"),
            ["HOLDS", "HOLDS", "UNKNOWN"],
            3,
        ),
        (add("corrupt Prover;"), ["VACUOUS", "UNKNOWN", "VACUOUS"], 3),
        (
            add("corrupt Verifier;"),
            ["UNKNOWN", "VACUOUS", "VACUOUS"],
            3,
        ),
        (
            add("leak Prover.x;"),
            ["VIOLATED", "UNKNOWN", "VIOLATED"],
            2,
        ),
        (add("interleave;"), ["UNKNOWN", "HOLDS", "VIOLATED"], 2),
        (
            add("rom programmable;"),
            ["UNKNOWN", "UNKNOWN", "VIOLATED"],
            2,
        ),
    ] {
        let scan = Scan::unified(&source, &[]);
        assert_eq!(scan.kinds(), expected, "{source}{}", scan.stderr);
        assert_eq!(scan.code, Some(exit), "{source}");
        let attacks = expected.iter().filter(|kind| **kind == "VIOLATED").count();
        assert_eq!(scan.confirmed(), attacks, "{}", scan.stdout);
    }
}

#[test]
fn j7_a_compromise_at_any_time_leaves_soundness_unknown_on_every_engine() {
    for (setting, soundness) in [
        ("", "HOLDS"),
        ("corrupt Prover;", "UNKNOWN"),
        ("corrupt Prover after step commit;", "UNKNOWN"),
        ("corrupt Prover after step respond;", "UNKNOWN"),
        ("leak Prover.x;", "UNKNOWN"),
        ("leak Prover.x after step commit;", "UNKNOWN"),
    ] {
        let source = login("network active;", &format!("network active; {setting}"));
        for engine in ["ast", "vm", "both"] {
            let scan = Scan::unified(&source, &["--engine", engine]);
            let shown = &scan.stdout;
            assert_eq!(scan.kinds()[1], soundness, "{engine}: {setting}: {shown}");
            assert!(!shown.contains("engines differ"), "{setting}: {shown}");
        }
    }
}

#[test]
fn j6_soundness_is_proved_only_for_a_witness_declared_secret_on_every_engine() {
    let sent = "Prover -> Verifier: s; Prover -> Verifier: x;";
    for (kind, response, soundness) in [
        ("secret", RESPONSE, "HOLDS"),
        ("public", RESPONSE, "UNKNOWN"),
        ("let", RESPONSE, "UNKNOWN"),
        ("nonce", RESPONSE, "UNKNOWN"),
        ("public", sent, "UNKNOWN"),
        ("let", sent, "UNKNOWN"),
    ] {
        let source = login("secret x", &format!("{kind} x")).replace(RESPONSE, response);
        for engine in ["ast", "vm", "both"] {
            let scan = Scan::unified(&source, &["--engine", engine]);
            let shown = &scan.stdout;
            assert_eq!(scan.kinds()[1], soundness, "{engine}: {source}{shown}");
            assert!(!shown.contains("engines differ"), "{source}{shown}");
        }
    }
}

#[test]
fn j6_the_engines_agree_on_soundness_for_a_secret_that_is_revealed() {
    let source = login(
        RESPONSE,
        &format!("{RESPONSE} reveal Prover -> Verifier: x;"),
    );
    let [ast, vm, both] =
        ["ast", "vm", "both"].map(|engine| Scan::unified(&source, &["--engine", engine]));
    assert_eq!(ast.kinds().len(), 3, "{}", ast.stderr);
    assert_eq!(ast.kinds(), vm.kinds(), "{}{}", ast.stdout, vm.stdout);
    assert_eq!(ast.kinds(), both.kinds(), "{}{}", ast.stdout, both.stdout);
}

/// What `scan` of the legacy frontend printed at commit `8ae37164`, with the seed `SEED`.
fn legacy_scan(name: &str) -> String {
    let path = common::repo_root().join("crates/milkybar-cli/tests/fixtures/legacy_scan");
    std::fs::read_to_string(path.join(name)).expect("a recorded scan")
}

fn without_version(goals: &str) -> String {
    let version = "\"v\":1,";
    let recorded = |goal: &str| {
        assert_eq!(goal.matches(version).count(), 1, "{goal}");
        format!("{}\n", goal.replace(version, ""))
    };
    goals.lines().map(recorded).collect()
}

#[test]
fn a_scan_prints_what_the_legacy_scan_printed() {
    let without_artifact = |text: &str| -> String {
        let line = |line: &str| match line.split_once(" (artifact sha256=") {
            Some((head, _)) => format!("{head}\n"),
            None => format!("{line}\n"),
        };
        text.lines().map(line).collect()
    };
    let seed = format!("seed: {SEED}\n");
    let model = legacy_scan("login.txt");
    let notes: String = (model.lines().skip(1).take(2))
        .map(|line| format!("note: {}\n", line.trim_start()))
        .collect();
    for (extra, recorded, notes) in [
        (&[][..], "login.txt", ""),
        (&["--no-confirm-vm"], "login_no_replay.txt", ""),
        (&["--budget", "50"], "login_budget.txt", ""),
        (
            &["--no-confirm-vm", "--json"],
            "login.jsonl",
            notes.as_str(),
        ),
    ] {
        let scan = Scan::unified(LOGIN, extra);
        assert_eq!(scan.code, Some(2), "{extra:?}");
        assert_eq!(scan.stderr, format!("{seed}{notes}"), "{extra:?}");
        let shown = if extra.contains(&"--json") {
            without_version(&scan.stdout)
        } else {
            scan.stdout
        };
        assert_eq!(
            without_artifact(&shown),
            without_artifact(&legacy_scan(recorded)),
            "{extra:?}"
        );
    }
}

#[test]
fn c120_secrecy_judges_what_a_role_binds_whether_or_not_it_is_sent() {
    let source = "protocol P {
    role A { secret x = random(Bytes<32>); }
    role B {}
    step s { A { public p = random(Bytes<32>); let q = random(Bytes<32>); } }
    goal secrecy A.p;
    goal secrecy A.q;
    goal secrecy A.x forward;
}
";
    let scan = Scan::unified(source, &[]);
    let expected = ["VIOLATED", "HOLDS", "VIOLATED"];
    assert_eq!(scan.kinds(), expected, "{}", scan.stdout);
    assert_eq!(scan.code, Some(2));
    let path = temp_path("scan", "secrecy.mb");
    std::fs::write(&path, source).unwrap();
    let check = run_at_repo_root(&["check", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(check.status.code(), Some(0), "{}", text(&check));
    assert_eq!(text(&check).matches("warning[M0803]").count(), 1);
}

#[test]
fn c121_an_agreement_with_a_peer_of_fewer_sessions_never_holds() {
    let source = login(
        "sessions Prover = 2, Verifier = 2",
        "sessions Prover = 1, Verifier = 2",
    )
    .replace("network active", "network passive");
    let scan = Scan::unified(&source, &[]);
    assert_ne!(scan.kinds()[2], "HOLDS", "{}", scan.stdout);
    let equal = source.replace("Prover = 1", "Prover = 2");
    assert_eq!(Scan::unified(&equal, &[]).kinds()[2], "HOLDS");
}

const NOTICE: &str = "protocol Notice {
    mac M = hmac_sha256;
    psk key: M.Key shared Sender, Reader;

    role Sender {}
    role Reader {}

    step notify {
        Sender {
            let note = random(Bytes<32>);
            let tag = M.mac(key, note);
        }
        Sender -> Reader: note;
        Sender -> Reader: tag;
    }

    verify Reader { assert tag == M.mac(key, note); }

    threat { sessions Sender = 2, Reader = 2; network active; }

    goal agreement Reader accepts with Sender on { note };
}
";

#[test]
fn c121_a_replayed_notice_violates_only_the_injective_agreement() {
    let scan = Scan::unified(NOTICE, &[]);
    assert_eq!(scan.kinds(), ["VIOLATED"], "{}", scan.stdout);
    assert_eq!((scan.code, scan.confirmed()), (Some(2), 1));
    assert!(
        scan.stdout.contains("REPLAYED from session 0"),
        "{}",
        scan.stdout
    );
    let loose = NOTICE.replace("{ note };", "{ note } non_injective;");
    let scan = Scan::unified(&loose, &[]);
    assert_eq!(scan.kinds(), ["UNKNOWN"], "{}", scan.stdout);
}

#[test]
fn c122_a_goal_without_an_analysis_is_unsupported_and_keeps_its_place() {
    let goals = "goal zero_knowledge Prover.x; goal never { Prover.x == Verifier.c };";
    let source = login(SECRECY, &format!("{goals} {SECRECY}"));
    let scan = Scan::unified(&source, &[]);
    let expected = ["UNSUPPORTED", "UNSUPPORTED", "HOLDS", "HOLDS", "VIOLATED"];
    assert_eq!(scan.kinds(), expected);
    assert_eq!(scan.code, Some(2));

    for (condition, code) in [
        ("x == Verifier.c", "error[L0203]"),
        ("Prover.x", "error[L0423]"),
    ] {
        let source = login(SECRECY, &format!("goal never {{ {condition} }};"));
        let scan = Scan::unified(&source, &[]);
        assert_eq!(scan.code, Some(1), "{condition}");
        assert_eq!(scan.stdout, "", "{condition}");
        assert!(
            scan.stderr.starts_with(code),
            "{condition}: {}",
            scan.stderr
        );
    }
}

/// The engine input holds no call in a verification or a goal, so no engine decides anything here.
#[test]
fn c122_a_call_in_never_or_a_global_check_leaves_every_goal_unsupported_on_every_engine() {
    let functions = "import \"std/ed25519.mb\" as ed;
fn eq(a: Scalar, b: Scalar) -> bool { return a == b; }
fn twice(a: Scalar) -> Scalar { return a + a; }
fn outer(a: Scalar) -> bool { return eq(twice(a), a); }
fn asserted(a: Scalar) -> bool { assert a == a; return true; }
fn part(n: u8) -> bool { return 1 / n == 1; }
";
    for (condition, function) in [
        ("eq(Prover.x, Verifier.c)", "eq"),
        ("eq(Prover.x, Prover.x)", "eq"),
        ("eq(Prover.c, Verifier.c)", "eq"),
        ("twice(Prover.x) == Verifier.c", "twice"),
        ("eq(twice(Prover.x), Verifier.c)", "eq"),
        ("outer(Prover.x)", "outer"),
        ("ed::eq32([1; 32], b\"a\")", "eq32"),
        ("asserted(Prover.c)", "asserted"),
        ("part(0)", "part"),
    ] {
        let never = login(SECRECY, &format!("goal never {{ {condition} }}; {SECRECY}"));
        let global = login(
            THREAT,
            &format!("verify {{ assert {condition}; }} {THREAT}"),
        );
        for (protocol, goals) in [(never, 4), (global, 3)] {
            let source = format!("{functions}{protocol}");
            let line = source.lines().position(|line| line.contains(condition));
            let line = line.expect("the condition") + 1;
            let reason =
                format!("\n      no analysis exists for a call of `{function}` at line {line}");
            for engine in ["ast", "vm", "both"] {
                let scan = Scan::unified(&source, &["--engine", engine]);
                let shown = format!("{engine}: {source}{}{}", scan.stdout, scan.stderr);
                assert_eq!(scan.kinds(), vec!["UNSUPPORTED"; goals], "{shown}");
                assert_eq!(scan.code, Some(3), "{shown}");
                assert_eq!(scan.stdout.matches(&reason).count(), goals, "{shown}");
            }
        }
    }
}

#[test]
fn c124_a_protocol_without_goals_gets_no_verdict_and_no_success() {
    let (body, _) = LOGIN.split_once("    threat").unwrap();
    let scan = Scan::unified(&format!("{body}}}\n"), &[]);
    assert_eq!(scan.code, Some(3), "{}", scan.stderr);
    assert_eq!(scan.verdicts(), []);
    assert_eq!(
        Scan::unified(&format!("{body}}}\n"), &["--json"]).stdout,
        ""
    );
}

#[test]
fn c109_a_construct_without_an_engine_input_is_named_and_decides_no_goal() {
    let screen = "protocol Screen {
    group G = Ristretto255;

    role Client {
        secret x = random(Scalar);
        nonce k = random(Scalar);
        public limit = random(Scalar);
    }
    role Server {}

    step report {
        Client { let other = !(x == limit); }
        reveal Client -> Server: other;
    }

    verify Server { assert other; }

    goal secrecy Client.x;
}
";
    let scan = Scan::unified(screen, &[]);
    assert_eq!(scan.verdicts(), [(18, "UNSUPPORTED")], "{}", scan.stderr);
    assert_eq!(scan.code, Some(3));
    let reason = "\n      no analysis exists for `!` at line 12\n";
    assert!(scan.stdout.contains(reason), "{}", scan.stdout);

    let guarded = |guard: &str| login(RESPONSE, &format!("Verifier {{ {guard} }} {RESPONSE}"));
    for (source, construct) in [
        (
            guarded("if c == c { assert c != R_c; }").replace("R_c", "0"),
            "`if`",
        ),
        (guarded("for i in 0..2u8 { assert c == c; }"), "a loop"),
        (guarded("let mut n = c; n = c;"), "the mutable variable `n`"),
        (guarded("let n = random(u8);"), "a draw of type `u8`"),
    ] {
        let scan = Scan::unified(&source, &[]);
        assert_eq!(scan.kinds(), ["UNSUPPORTED"; 3], "{source}{}", scan.stderr);
        assert_eq!(scan.code, Some(3), "{source}");
        let reason = format!("no analysis exists for {construct} at line 20");
        let named = scan.stdout.matches(&reason).count();
        assert_eq!(named, 3, "{construct}: {}", scan.stdout);
    }
}

#[test]
fn m19_no_goal_of_a_protocol_over_an_imported_group_is_decided() {
    let module = "std/groups/ristretto255.mb";
    let protocol = (LOGIN.replace("    group G = Ristretto255;\n", ""))
        .replace("(Scalar)", "(r::Scalar)")
        .replace("* G", "* r::Point::generator()");
    let source = format!("import \"{module}\" as r;\n{protocol}");
    let scan = Scan::unified(&source, &[]);
    assert_eq!(scan.kinds(), ["UNSUPPORTED"; 3], "{}", scan.stderr);
    assert_eq!(scan.code, Some(3), "{}", scan.stdout);
}

#[test]
fn a_secrecy_error_does_not_hide_the_attack() {
    let source = login(
        RESPONSE,
        "Prover -> Verifier: s; Prover { let t = k + x; } Prover -> Verifier: t;",
    );
    let scan = Scan::unified(&source, &[]);
    assert_eq!(scan.code, Some(2), "{}", scan.stderr);
    assert_eq!(scan.kinds()[0], "VIOLATED", "{}", scan.stdout);
    assert_eq!(
        scan.confirmed(),
        scan.kinds().iter().filter(|k| **k == "VIOLATED").count()
    );
    let note = "note: the static analyzer reports 1 error(s); run `milkybar check` for details";
    assert!(scan.stdout.contains(note), "{}", scan.stdout);
    assert!(!scan.stderr.contains("error["), "{}", scan.stderr);
}

#[test]
fn c105_a_misplaced_draw_is_analysed_where_it_is_written() {
    let protocol = |role: &str, answer: &str, end: &str| {
        format!(
            "protocol P {{
    group G = Ristretto255;
    role A {{ secret x = random(Scalar); {role} }}
    role B {{}}
    step ask {{ B {{ let c = random(Scalar); }} B -> A: c; }}
    step answer {{ A {{ let r = {answer} + c * x; }} A -> B: r; }}
    {end}
}}
"
        )
    };
    const GOAL: &str = "threat { sessions A = 2, B = 2; } goal secrecy A.x;";
    let checked = format!("verify A {{ assert random(Scalar) == r; }} {GOAL}");
    let recorded = legacy_scan("draws.jsonl");
    let mut recorded = recorded.lines();
    for (source, verdict) in [
        (protocol("", "random(Scalar)", GOAL), "HOLDS"),
        (protocol("", "random(Scalar)", &checked), "HOLDS"),
        (
            protocol("let n = 2 * random(Scalar);", "n", GOAL),
            "VIOLATED",
        ),
    ] {
        let path = temp_path("scan", "draw.mb");
        std::fs::write(&path, &source).unwrap();
        let file = path.to_str().unwrap();
        let scan = Scan::of(&[file, "--json", "--no-confirm-vm"]);
        let on_the_vm = Scan::of(&[file, "--engine", "vm"]);
        std::fs::remove_file(&path).unwrap();
        let shown = without_version(&scan.stdout);
        assert_eq!(shown.trim_end(), recorded.next().unwrap(), "{source}");
        let exit = if verdict == "HOLDS" { 0 } else { 2 };
        assert_eq!(scan.code, Some(exit), "{source}");
        let shown = format!("\"verdict\":\"{verdict}\"");
        assert!(scan.stdout.contains(&shown), "{}", scan.stdout);
        let lowers = !source.contains("verify");
        assert_eq!(
            on_the_vm.kinds(),
            [if lowers { verdict } else { "UNKNOWN" }],
            "{}",
            on_the_vm.stdout
        );
    }

    for end in [
        "goal secrecy A.x; goal never { random(Scalar) == A.x };",
        "verify { assert random(Scalar) == A.x; } goal secrecy A.x;",
    ] {
        let scan = Scan::unified(&protocol("", "1", end), &[]);
        assert_eq!(scan.code, Some(3), "{end}: {}", scan.stderr);
        assert!(scan.kinds().iter().all(|kind| *kind == "UNSUPPORTED"));
        let reason = "no analysis exists for a draw outside a role at line 7";
        assert!(scan.stdout.contains(reason), "{}", scan.stdout);
    }
}

#[test]
fn a_root_that_does_not_check_gets_no_verdict() {
    let missing = Scan::of(&["examples/unified/absent.mb"]);
    assert_eq!((missing.code, &missing.stdout[..]), (Some(1), ""));
    for (source, code) in [
        ("protocol P {".to_string(), "error[L0101]"),
        (login("s = k + c * x", "s = k + c * y"), "error[L0203]"),
        (login("s = k + c * x", "s = k + R"), "error[L0204]"),
        (login(SECRECY, "goal secrecy Prover.y;"), "error[M0304]"),
        ("fn one() -> u8 { return 1u8; }".into(), "error["),
    ] {
        let scan = Scan::unified(&source, &[]);
        assert_eq!(scan.code, Some(1), "{source}");
        assert_eq!(scan.stdout, "", "{source}");
        assert!(scan.stderr.starts_with(code), "{source}: {}", scan.stderr);
        assert!(!scan.stderr.contains("seed: "), "{source}");
    }
}

#[test]
fn a_reserved_name_is_printed_as_it_is_written() {
    let source = login("let R =", "let Bool =")
        .replace("Verifier: R;", "Verifier: Bool;")
        .replace("== R +", "== Bool +")
        .replace("{ X, R, c, s }", "{ X, Bool, c, s }");
    for extra in [&[][..], &["--json"], &["--engine", "both"]] {
        let scan = Scan::unified(&source, extra);
        assert_eq!(scan.code, Some(2), "{extra:?}: {}", scan.stderr);
        assert!(scan.stdout.contains("{X, Bool, c, s}"), "{}", scan.stdout);
        assert!(!scan.stdout.contains('$'), "{}", scan.stdout);
    }
}

#[test]
fn c113_c114_the_converted_shapes_keep_their_verdicts() {
    for (file, expected, exit) in [
        ("corpus/generator_basis_sum_leak.mb", &["VIOLATED"][..], 2),
        ("docs/corrupt_goal.mb", &["VACUOUS"], 0),
        ("docs/unsupported_goals.mb", &["UNSUPPORTED"; 2], 3),
        ("corpus/vacuous_empty_verify.mb", &["VIOLATED"], 2),
        ("corpus/vacuous_verify_tautology.mb", &["VIOLATED"], 2),
        (
            "corpus/vacuous_verify_commuted_tautology.mb",
            &["VIOLATED"],
            2,
        ),
        ("docs/vacuous_verify.mb", &["VIOLATED"], 2),
        ("corpus/vacuous_corrupt_goal.mb", &["VACUOUS"; 2], 0),
    ] {
        let file = format!("examples/{file}");
        let check = run_at_repo_root(&["check", &file]);
        assert_eq!(check.status.code(), Some(0), "{file}: {}", text(&check));
        let run = run_at_repo_root(&["run", &file, "--seed", SEED]);
        assert_eq!(run.status.code(), Some(0), "{file}: {}", text(&run));
        let scan = Scan::of(&[&file]);
        assert_eq!(scan.kinds(), expected, "{file}: {}", scan.stderr);
        assert_eq!(scan.code, Some(exit), "{file}");
    }

    let path = "examples/corpus/vacuous_empty_verify.mb";
    let source = std::fs::read_to_string(common::repo_root().join(path)).unwrap();
    let without = source.replace("    verify Bob {}\n", "");
    assert_ne!(without, source);
    let scan = Scan::unified(&without, &[]);
    assert_eq!((scan.code, &scan.stdout[..]), (Some(1), ""));
    assert!(scan.stderr.starts_with("error[M0802]"), "{}", scan.stderr);
}

fn example(name: &str, expected: &[&str], exit: i32) {
    let scan = Scan::of(&[&format!("examples/{name}.mb")]);
    assert_eq!(scan.kinds(), expected, "{name}: {}", scan.stderr);
    assert_eq!(scan.code, Some(exit), "{name}");
}

#[test]
fn c125_a_timed_compromise_takes_effect_after_its_step() {
    let verdicts = ["VIOLATED", "HOLDS", "HOLDS", "VACUOUS"];
    example("timed/corrupt_after", &verdicts, 2);
    for (setting, expected) in [
        ("corrupt B after step s;", "HOLDS"),
        ("leak B.z after step s;", "VIOLATED"),
    ] {
        let source = format!(
            "protocol Later {{
    group G = Ristretto255;
    role A {{}}
    role B {{}}
    step s {{ B {{ let y = random(Scalar); }} B -> A: y; }}
    step t {{ B {{ let z = random(Scalar); }} }}
    threat {{ sessions A = 2, B = 2; network passive; {setting} }}
    goal secrecy B.z;
}}
"
        );
        let scan = Scan::unified(&source, &[]);
        assert_eq!(scan.kinds(), [expected], "{setting}: {}", scan.stdout);
    }
}

#[test]
fn j7_soundness_is_vacuous_if_the_verifier_is_corrupted_after_a_step() {
    let corrupt = |role: &str, step: &str| {
        let setting = format!("network active; corrupt {role} after step {step};");
        login("network active;", &setting)
    };
    for engine in ["ast", "vm"] {
        let scan = |source: &str| Scan::unified(source, &["--engine", engine]);
        let honest = scan(LOGIN);
        assert_eq!(honest.kinds()[1], "HOLDS", "{engine}: {}", honest.stdout);
        let prover = scan(&corrupt("Prover", "respond"));
        assert_ne!(prover.kinds()[1], "VACUOUS", "{engine}: {}", prover.stdout);
        for step in ["commit", "challenge", "respond"] {
            let verifier = scan(&corrupt("Verifier", step));
            let shown = &verifier.stdout;
            assert_eq!(verifier.kinds()[1], "VACUOUS", "{engine}: {step}: {shown}");
            let why = format!("Verifier is corrupted after step {step}, before any role accepts\n");
            assert!(shown.contains(&why), "{engine}: {step}: {shown}");
        }
    }
}

#[test]
fn r9_a_tautology_after_the_schnorr_equation_leaves_soundness_unknown() {
    let equation = "assert s * G == R + c * X;";
    let with_tautology = login(equation, &format!("{equation} assert R == R;"));
    for engine in ["ast", "vm"] {
        for (source, soundness) in [(LOGIN, "HOLDS"), (&with_tautology, "UNKNOWN")] {
            let scan = Scan::unified(source, &["--engine", engine]);
            let expected = ["HOLDS", soundness, "VIOLATED"];
            assert_eq!(scan.kinds(), expected, "{engine}: {}", scan.stdout);
            assert_eq!(scan.code, Some(2), "{engine}: {source}");
        }
    }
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
fn c126_rekey_and_its_changes_have_the_verdicts_of_j10() {
    let expected = ["HOLDS", "HOLDS", "VIOLATED", "HOLDS", "HOLDS", "VIOLATED"];
    let scan = Scan::unified(REKEY, &[]);
    assert_eq!(scan.kinds(), expected, "{}", scan.stdout);
    for (settings, expected) in [
        ("network active;", "VIOLATED"),
        ("network passive; corrupt Bob after step first;", "VIOLATED"),
        ("network passive; corrupt Alice;", "VACUOUS"),
    ] {
        let scan = Scan::unified(&REKEY.replace("network passive;", settings), &[]);
        assert_eq!(scan.kinds(), [expected; 6], "{settings}: {}", scan.stdout);
    }
    example("timed/forward_secrecy", &["HOLDS", "HOLDS", "VIOLATED"], 2);
    example("timed/healing", &["HOLDS", "VIOLATED"], 2);
}

#[test]
fn c128_a_delivery_after_the_compromise_leaves_a_goal_unknown() {
    let source = "protocol Sends {
    group G = Ristretto255;
    role A {}
    role B {}
    step s0 { A { let t = random(Scalar); let u = random(Scalar); } A -> B: u; }
    step s1 { A { let v = random(Scalar); } A -> B: v; }
    threat { network active; }
    goal secrecy A.t forward;
    goal secrecy A.t forward after step s0;
    goal secrecy A.t forward after step s1;
}
";
    let scan = Scan::unified(source, &[]);
    assert_eq!(scan.kinds(), ["HOLDS", "UNKNOWN", "HOLDS"]);
    let passive = Scan::unified(&source.replace("active", "passive"), &[]);
    assert_eq!(passive.kinds(), ["HOLDS"; 3]);
}

#[test]
fn c129_healing_is_unknown_when_sessions_overlap() {
    let settings = "sessions Alice = 2, Bob = 2; network active; interleave;";
    let scan = Scan::unified(&REKEY.replace("network passive;", settings), &[]);
    assert_eq!(scan.kinds()[4..], ["UNKNOWN"; 2], "{}", scan.stdout);
}
