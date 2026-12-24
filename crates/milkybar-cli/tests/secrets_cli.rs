mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "common/leaks.rs"]
mod leaks;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use common::temp_path;
use json::Json;
use leaks::{bytes, holds_none};

const ALLOW: &str = "--dangerously-allow-secrets";
const HIDDEN: &str = "<secret>";
const SEED: &str = "0x5a17c0de9b3e4f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8";
const WARNING: &str = "warning: --dangerously-allow-secrets prints every secret of this run\n";

/// Both roles compute `k`, which nobody sends, and an attacker can make them compute two.
const EXCHANGE: &str = "protocol Exchange {
    group G = Ristretto255;
    role Alice { secret a = random(Scalar); public A = a * G; }
    role Bob { secret b = random(Scalar); public B = b * G; }
    step one { Alice -> Bob: A; }
    step two { Bob -> Alice: B; }
    step three {
        Alice { let k = hash(\"key\", a * B); }
        Bob { let k = hash(\"key\", b * A); }
    }
    verify Bob { assert B == b * G; }
    goal agreement Bob accepts with Alice on {k};
}
";

/// Two answers with one nonce give `x` away.
const REUSED: &str = "protocol Reused {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }
    step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
    step ask { Verifier { public c = random(Scalar); public d = random(Scalar); } Verifier -> Prover: c; Verifier -> Prover: d; }
    step answer { Prover { let s = k + c * x; let t = k + d * x; } Prover -> Verifier: s; Prover -> Verifier: t; }
    verify Verifier { assert s * G == R + c * X; }
    goal secrecy Prover.x;
}
";

struct Root(PathBuf);

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct Shown {
    code: i32,
    out: String,
    err: String,
}

impl Root {
    fn new(source: &str) -> Self {
        let root = Self(temp_path("secrets", "root.mb"));
        fs::write(&root.0, source).unwrap();
        root
    }

    fn run(&self, options: &[&str], on_a_terminal: bool) -> Shown {
        let mut command = Command::new(env!("CARGO_BIN_EXE_milkybar"));
        command.arg(options[0]).arg(&self.0).args(&options[1..]);
        command.args(["--seed", SEED]).env("NO_COLOR", "1");
        if on_a_terminal {
            command.env("MILKYBAR_TEST_FORCE_TTY", "1");
        }
        let out = command.output().unwrap();
        let text = |bytes| String::from_utf8(bytes).unwrap();
        Shown {
            code: out.status.code().unwrap(),
            out: text(out.stdout),
            err: text(out.stderr),
        }
    }

    /// What the command prints without the flag. With the flag it prints the same, except that it
    /// has the `hidden` values.
    fn hides(&self, options: &[&str], hidden: &[&str]) -> Shown {
        let shown = self.run(options, false);
        let full = self.run(&[options, &[ALLOW]].concat(), false);
        assert_eq!(shown.code, full.code, "{options:?}: {}", full.err);
        let hide = |text: &str| {
            (hidden.iter()).fold(text.to_string(), |text, value| text.replace(value, HIDDEN))
        };
        for value in hidden {
            let holds = full.out.contains(value) || full.err.contains(value);
            assert!(holds, "{options:?} never had {value}: {}", full.out);
        }
        assert_eq!(shown.out, hide(&full.out), "{options:?}");
        let warned = full.err.strip_prefix(WARNING).expect("a warning");
        assert_eq!(shown.err, hide(warned), "{options:?}");
        shown
    }

    /// The object of the first goal, with every secret.
    fn goal(&self, engine: &str) -> Json {
        let scan = self.run(&["scan", "--json", "--engine", engine, ALLOW], false);
        assert_eq!(scan.code, 2, "{engine}: {}{}", scan.out, scan.err);
        Json::parse(scan.out.lines().next().unwrap()).unwrap()
    }
}

fn string<'a>(value: &'a Json, key: &str) -> &'a str {
    value.get(key).unwrap().str().unwrap()
}

/// The value of `name` in a list of names and values.
fn named<'a>(list: &'a Json, name: &str) -> &'a str {
    let mut list = list.arr().unwrap().iter();
    let found = list.find(|item| string(item, "name") == name);
    string(found.unwrap_or_else(|| panic!("no {name}")), "value")
}

fn digits(value: &str) -> &str {
    let (_, digits) = value.strip_suffix(')').unwrap().split_once('(').unwrap();
    digits
}

fn secrets(values: &[&str]) -> Vec<Vec<u8>> {
    values.iter().map(|value| bytes(digits(value))).collect()
}

/// Every form of the report of a scan, on each engine.
fn reports(root: &Root) -> Vec<(String, String)> {
    let mut reports = Vec::new();
    for engine in ["ast", "vm", "both"] {
        for (extra, on_a_terminal) in [
            (&[][..], false),
            (&["--json"], false),
            (&["--no-confirm-vm"], false),
            (&[], true),
            (&["--full-values"], true),
        ] {
            let options = [&["scan", "--engine", engine], extra].concat();
            let scan = root.run(&options, on_a_terminal);
            assert_eq!(scan.code, 2, "{options:?}: {}{}", scan.out, scan.err);
            let shown = scan.out + &scan.err;
            reports.push((format!("{options:?} {on_a_terminal}"), shown));
        }
    }
    reports
}

#[test]
fn a_scan_hides_the_draws_and_the_secret_that_an_attack_gives_away() {
    let root = Root::new(REUSED);
    let goal = root.goal("ast");
    let trace = goal.get("attack_trace").unwrap();
    let draws = trace.get("draws").unwrap();
    let (x, k) = (named(draws, "Prover.x"), named(draws, "Prover.k#0"));
    assert_eq!(string(trace.get("claim").unwrap(), "value"), x);

    let shown = root.hides(&["scan", "--json"], &[x, k]);
    let goal = Json::parse(shown.out.trim_end()).unwrap();
    let trace = goal.get("attack_trace").unwrap();
    let draws = trace.get("draws").unwrap();
    assert_eq!(named(draws, "Prover.x"), HIDDEN);
    assert_eq!(named(draws, "Prover.k#0"), HIDDEN);
    assert_eq!(string(trace.get("claim").unwrap(), "value"), HIDDEN);
    assert_eq!(digits(named(draws, "Verifier.c#0")).len(), 64);
    let answer = trace.get("wires").unwrap().arr().unwrap().last().unwrap();
    assert_eq!(digits(string(answer, "sent")).len(), 64);

    let secrets = secrets(&[x, k]);
    for (what, shown) in reports(&root) {
        holds_none(&shown, &secrets, &what);
    }
}

#[test]
fn a_scan_hides_a_key_that_roles_should_agree_on_and_nobody_sent() {
    let root = Root::new(EXCHANGE);
    for engine in ["ast", "vm", "both"] {
        let goal = root.goal(engine);
        let trace = goal.get("attack_trace").unwrap();
        let k = named(trace.get("claim").unwrap().get("values").unwrap(), "k");
        assert!(string(&goal, "reason").contains(&format!("{{k = {k}}}")));
        for wire in trace.get("wires").unwrap().arr().unwrap() {
            assert_ne!(string(wire, "sent"), k);
        }
        let draws = trace.get("draws").unwrap();
        let (a, b) = (named(draws, "Alice.a"), named(draws, "Bob.b"));
        root.hides(&["scan", "--engine", engine], &[k]);
        root.hides(&["scan", "--engine", engine, "--json"], &[k, a, b]);

        let secrets = secrets(&[k, a, b]);
        for (what, shown) in reports(&root) {
            holds_none(&shown, &secrets, &what);
            assert!(shown.contains(&format!("k = {HIDDEN}")), "{what}: {shown}");
        }
    }
}

/// `scan` reads a draw that `check` refuses. It has the name of the binding, but not its label.
#[test]
fn a_draw_inside_a_public_expression_is_secret() {
    let root = Root::new(
        "protocol P {
    group G = Ristretto255;
    role A { public p = random(Scalar); public Q = random(Scalar) * G; }
    role B {}
    step s { A -> B: p; A -> B: Q; }
    goal secrecy A.p;
}
",
    );
    let goal = root.goal("ast");
    let draws = goal.get("attack_trace").unwrap().get("draws").unwrap();
    let shown = root.hides(&["scan", "--json"], &[named(draws, "A.Q")]);
    let goal = Json::parse(shown.out.trim_end()).unwrap();
    let trace = goal.get("attack_trace").unwrap();
    let p = named(draws, "A.p");
    assert_eq!(named(trace.get("draws").unwrap(), "A.p"), p);
    assert_eq!(string(trace.get("claim").unwrap(), "value"), p);
}

#[test]
fn a_trace_hides_secret_bindings_and_what_follows_from_them() {
    let root = Root::new(EXCHANGE);
    let full = root.run(&["run", "--trace", ALLOW], false).out;
    let value = |role: &str, name: &str| {
        let (_, role) = full.split_once(&format!("  role {role}:\n")).unwrap();
        let (_, value) = role.split_once(&format!("    {name} = ")).unwrap();
        value.lines().next().unwrap()
    };
    let hidden = [value("Alice", "a"), value("Alice", "k"), value("Bob", "b")];
    assert_eq!(hidden[1], value("Bob", "k"));

    let shown = root.hides(&["run", "--trace"], &hidden).out;
    let bindings = |role: &str, own: &str| {
        let (public, other) = (value(role, "A"), value(role, "B"));
        format!(
            "  role {role}:\n    A = {public}\n    B = {other}\n    {own} = {HIDDEN}\n    k = {HIDDEN}\n"
        )
    };
    assert!(shown.contains(&bindings("Alice", "a")), "{shown}");
    assert!(shown.contains(&bindings("Bob", "b")), "{shown}");

    root.hides(&["run", "--trace", "--json"], &hidden);
    let secrets: Vec<_> = hidden.iter().map(|value| bytes(value)).collect();
    for (options, on_a_terminal) in [
        (&["run", "--trace"][..], true),
        (&["run", "--trace", "--full-values"], true),
        (&["run", "--trace", "--json"], false),
        (&["run", "--trace", "--tamper", "A"], false),
        (&["run", "--trace", "--drop", "A"], false),
    ] {
        let run = root.run(options, on_a_terminal);
        let shown = run.out + &run.err;
        assert!(shown.contains(HIDDEN), "{options:?}: {shown}");
        holds_none(&shown, &secrets, &format!("{options:?}"));
    }
}

#[test]
fn only_a_trace_takes_the_flag_in_a_run() {
    let run = Root::new(EXCHANGE).run(&["run", ALLOW], false);
    assert_eq!((run.code, run.out.as_str()), (1, ""));
    let refused = format!("error: `{ALLOW}` needs --trace\n");
    assert!(run.err.starts_with(&refused), "{}", run.err);
}
