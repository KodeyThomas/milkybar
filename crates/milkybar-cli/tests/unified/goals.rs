use std::fs;

use milkybar_host::json::Json;

use super::builds::alter;
use super::common::text;
use super::{ANALYSIS, TRANSCRIPT, Workspace, notice};

/// The receiver learns the value that the goal keeps secret.
const REVEALED: &str = "protocol Revealed {
  role A { secret x = random(Bytes<32>); }
  role B {}
  step tell { reveal A -> B: x; }
  threat { sessions A = 1, B = 1; network active; }
  goal secrecy A.x;
}
";

const PROOF: &str = "protocol Proof {
  group G = Ristretto255;
  role Prover { secret x = random(Scalar); public X = x * G; }
  role Verifier { knows Prover.X; }
  step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
  step challenge { Verifier { public c = random(Scalar); } Verifier -> Prover: c; }
  step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
  verify Verifier { assert s * G == R + c * X; }
  threat { sessions Prover = 1, Verifier = 1; network active; }
";

/// The goals of each kind that a build records, as `scan` names them.
const RECORDED: [&str; 6] = [
    "zero_knowledge Prover.x",
    "secrecy Prover.x forward",
    "agreement Verifier accepts with Prover on {s} non_injective",
    "secrecy Prover.x",
    "soundness Verifier accepts => knows Prover.x",
    "agreement Verifier accepts with Prover on {X, R, c}",
];

const TWICE: &str = "pub fn twice(x: u64) -> u64 { return x + x; }\n";
const SCAN: &str = "`milkybar scan p.mb` looks for attacks on these goals";
const NO_SOURCE: &str = "`milkybar scan` needs the source `p.mb`, which a build does not hold";

fn proof(goals: &[&str]) -> String {
    let goals = goals.iter().map(|goal| format!("  goal {goal};\n"));
    format!("{PROOF}{}}}\n", goals.collect::<String>())
}

fn analysis() -> String {
    ANALYSIS.map(|stage| format!("{stage}: passed\n")).concat()
}

#[test]
fn every_command_names_the_goal_of_a_revealed_secret() {
    let ws = Workspace::new("goals-revealed");
    ws.write("p.mb", REVEALED);
    let scan = ws.run("scan p.mb");
    assert_eq!(scan.status.code(), Some(2), "{}", text(&scan));

    let goals = ["secrecy A.x"];
    let checked = format!("{}{}", analysis(), notice(&goals, SCAN));
    assert_eq!(ws.passes("check p.mb"), checked);
    for (command, help) in [
        ("check p.mb", SCAN),
        ("check p.mb --all", SCAN),
        ("build p.mb --out o", SCAN),
        ("run p.mb", SCAN),
        ("run o/Revealed", NO_SOURCE),
    ] {
        let named = notice(&goals, help);
        let shown = ws.passes(command);
        assert_eq!(shown.matches(&named).count(), 1, "{command}: {shown}");
        assert_eq!(shown.matches("unchecked: ").count(), 1, "{shown}");

        let out = ws.run(&format!("{command} --json"));
        let beside = String::from_utf8(out.stderr).unwrap();
        assert!(beside.contains(&named), "{command}: {beside}");
        let stream = ws.stream(command);
        assert!(stream.ok && stream.diagnostics.is_empty(), "{stream:?}");
        assert_eq!(stream.unchecked_goals, goals, "{command}");
        assert_eq!(stream.help.as_deref(), Some(help), "{command}");
    }
}

#[test]
fn goals_of_every_kind_are_named_in_source_order_as_scan_names_them() {
    let ws = Workspace::new("goals-kinds");
    let unrecorded = [
        "secrecy Prover.s healing after step commit",
        "never { Prover.x == Verifier.c }",
        "secrecy Prover.x forward after step commit",
    ];
    let written = [&unrecorded[..], &RECORDED].concat();
    ws.write("p.mb", &proof(&written));
    let scan = ws.run("scan p.mb --json --budget 1");
    let scanned: Vec<_> = (String::from_utf8(scan.stdout).unwrap().lines())
        .map(|line| {
            let goal = Json::parse(line).unwrap();
            goal.get("goal").unwrap().str().unwrap().to_string()
        })
        .collect();
    let named = written.iter().map(|goal| {
        let is_never = goal.starts_with("never");
        if is_never { "never { .. }" } else { *goal }
    });
    assert_eq!(scanned, named.collect::<Vec<_>>());
    for command in ["check p.mb", "check p.mb --all", "run p.mb"] {
        assert_eq!(ws.stream(command).unchecked_goals, scanned, "{command}");
    }
}

#[test]
fn a_run_of_a_build_names_the_recorded_goals_without_the_source() {
    let ws = Workspace::new("goals-build");
    ws.write("p.mb", &proof(&RECORDED));
    ws.passes("build p.mb --out o");
    fs::remove_file(ws.0.join("p.mb")).unwrap();
    let build = ws.selected("o/Proof");
    for dir in ["o/Proof", build.to_str().unwrap()] {
        let shown = ws.passes(&format!("run {dir}"));
        assert!(shown.starts_with(&notice(&RECORDED, NO_SOURCE)), "{shown}");
        let stream = ws.stream(&format!("run {dir}"));
        assert_eq!(stream.unchecked_goals, RECORDED);
        assert_eq!(stream.help.as_deref(), Some(NO_SOURCE));
    }
}

/// Anybody can make a build whose digests match.
#[test]
fn a_build_with_a_goal_that_its_protocol_cannot_have_is_refused() {
    let ws = Workspace::new("goals-forged");
    ws.write("p.mb", REVEALED);
    ws.passes("build p.mb --out o");
    let record = |role: &str, var: &str| {
        let _ = fs::remove_dir_all(ws.0.join("copy"));
        ws.copy_selected("o/Revealed", "copy");
        alter(&ws, "copy", "Revealed.manifest.json", |fields| {
            let goal = Json::obj([
                ("kind", "secrecy".into()),
                ("roles", Json::from_iter([role])),
                ("vars", Json::from_iter([var])),
                ("injective", Json::Bool(false)),
                ("forward", Json::Bool(false)),
                ("line", 6.into()),
            ]);
            fields.insert("goals".into(), Json::Arr(vec![goal]));
        });
    };
    record("B", "x");
    assert_eq!(ws.stream("run copy").unchecked_goals, ["secrecy B.x"]);
    for (role, var) in [
        ("A", "x\nverify: passed"),
        ("A", "x\u{1b}[2K"),
        ("A", "x HOLDS"),
        ("A", "1x"),
        ("A", ""),
        ("A\n", "x"),
        ("C", "x"),
    ] {
        record(role, var);
        ws.assert_unsupported_build("copy", "one of the `goals` is not supported");
    }
}

#[test]
fn a_run_of_a_build_shows_the_control_characters_of_its_root_escaped() {
    let ws = Workspace::new("goals-root");
    let root = "it's\n\u{1b}[2J.mb";
    let shown = r"it's\n\u{1b}[2J.mb";
    let verify = "  verify B { assert 1u64 == 2u64; }\n  threat {";
    ws.write(root, &REVEALED.replace("  threat {", verify));
    ws.passes(&format!("build {root} --out o"));
    let help = format!("`milkybar scan` needs the source `{shown}`, which a build does not hold");
    let out = ws.run("run o/Revealed");
    let transcript = String::from_utf8(out.stdout).unwrap();
    let named = notice(&["secrecy A.x"], &help);
    assert!(transcript.starts_with(&named), "{transcript}");
    let error = String::from_utf8(out.stderr).unwrap();
    assert!(
        error.contains(&format!("\n  --> {shown}:5:14\n")),
        "{error}"
    );
    assert_eq!(ws.stream("run o/Revealed").help, Some(help));
}

#[test]
fn a_root_without_goals_prints_nothing_new() {
    let ws = Workspace::new("goals-none");
    ws.write("twice.mb", TWICE);
    let all = analysis() + "lower: passed\nverify: passed\n";
    let summary = r#"{"errors":0,"kind":"summary","ok":true,"v":2,"warnings":0}"#;
    for (root, entry) in [("approval.mb", ""), ("twice.mb", " --entry twice")] {
        assert_eq!(ws.passes(&format!("check {root}")), analysis());
        assert_eq!(ws.passes(&format!("check {root} --all")), all);
        let build = format!("build {root}{entry} --out o");
        let built = ws.passes(&build);
        assert!(built.starts_with("built ") && built.lines().count() == 1);
        for command in [&format!("check {root}"), &build] {
            let records = ws.passes(&format!("{command} --json"));
            assert_eq!(records.lines().last(), Some(summary), "{command}");
        }
    }
    for root in ["approval.mb", "o/Approval"] {
        assert_eq!(ws.passes(&format!("run {root}")), TRANSCRIPT);
        let records = ws.passes(&format!("run {root} --json"));
        assert_eq!(records.lines().last(), Some(summary), "{root}");
    }
}

#[test]
fn a_build_of_a_function_leaves_the_goals_of_its_root_unchecked() {
    let ws = Workspace::new("goals-entry");
    ws.write("p.mb", &format!("{REVEALED}{TWICE}"));
    let stream = ws.stream("build p.mb --entry twice --out o");
    assert_eq!(stream.unchecked_goals, ["secrecy A.x"]);
}

#[test]
fn goals_that_no_analysis_covers_are_not_said_to_be_searched() {
    let ws = Workspace::new("goals-unsupported");
    ws.write("p.mb", &REVEALED.replace("Bytes<32>", "u64"));
    let scan = ws.run("scan p.mb");
    assert_eq!(scan.status.code(), Some(3), "{}", text(&scan));
    let help = "`milkybar scan p.mb` reports these goals as UNSUPPORTED";
    for command in ["check p.mb", "build p.mb --out o", "run p.mb"] {
        assert_eq!(ws.stream(command).help.as_deref(), Some(help), "{command}");
    }
}

#[test]
fn a_failed_run_names_its_goals_and_a_refused_root_only_its_errors() {
    let ws = Workspace::new("goals-failed");
    ws.write("p.mb", &proof(&["secrecy Prover.x"]));
    let stream = ws.stream("run p.mb --tamper s");
    assert_eq!(stream.status("execute"), "failed");
    assert_eq!(stream.unchecked_goals, ["secrecy Prover.x"]);

    ws.write("p.mb", &REVEALED.replace("reveal A", "A"));
    for command in ["check p.mb", "build p.mb --out o", "run p.mb"] {
        let stream = ws.stream(command);
        assert_eq!(stream.status("secrecy"), "failed", "{command}");
        assert!(stream.unchecked_goals.is_empty(), "{command}: {stream:?}");
        assert!(!text(&ws.run(command)).contains("unchecked: "), "{command}");
    }
}
