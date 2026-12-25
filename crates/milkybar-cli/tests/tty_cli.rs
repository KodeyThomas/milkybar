mod common;

use std::path::PathBuf;
use std::process::{Command, Output};

const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/goals/blind_schnorr.mb"
);
const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

fn attack(env: &[(&str, &str)], extra: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.args(["scan", EXAMPLE, "--seed", SEED, "--no-confirm-vm"])
        .args(extra)
        .env_remove("NO_COLOR")
        .env_remove("TERM")
        .env("LC_ALL", "C");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run milkybar")
}

fn verdict_lines(out: &Output) -> Vec<String> {
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| l.contains(" line ") || l.contains("blind_schnorr.mb:"))
        .map(String::from)
        .collect()
}

const TTY: (&str, &str) = ("MILKYBAR_TEST_FORCE_TTY", "1");

#[test]
fn piped_verdicts_are_plain() {
    let out = attack(&[], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        verdict_lines(&out),
        [
            "  line 54: secrecy Signer.x  HOLDS",
            "  line 55: soundness Verifier accepts => knows Signer.x  UNKNOWN",
            "  line 56: agreement Verifier accepts with User on {R2, s2}  VIOLATED",
        ]
    );
    assert!(!out.stderr.contains(&b'\r') && !out.stderr.contains(&0x1b));
}

#[test]
fn terminal_verdicts_get_badges() {
    let out = attack(&[TTY], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        verdict_lines(&out),
        [
            format!(
                "  \x1b[1;30;42m HOLDS       \x1b[0m secrecy Signer.x  \x1b[33mbounded search\x1b[0m  \x1b[2m{EXAMPLE}:54\x1b[0m"
            ),
            format!(
                "  \x1b[1;30;43m UNKNOWN     \x1b[0m soundness Verifier accepts => knows Signer.x  \x1b[2m{EXAMPLE}:55\x1b[0m"
            ),
            format!(
                "  \x1b[1;30;41m VIOLATED    \x1b[0m agreement Verifier accepts with User on {{R2, s2}}  \x1b[2m{EXAMPLE}:56\x1b[0m"
            ),
        ]
    );
    for (env, flags) in [
        (&[TTY, ("NO_COLOR", "1")][..], &[][..]),
        (&[TTY], &["--color", "never"]),
    ] {
        assert_eq!(
            verdict_lines(&attack(env, flags)),
            [
                format!("  [HOLDS]       secrecy Signer.x  bounded search  {EXAMPLE}:54"),
                format!(
                    "  [UNKNOWN]     soundness Verifier accepts => knows Signer.x  {EXAMPLE}:55"
                ),
                format!(
                    "  [VIOLATED]    agreement Verifier accepts with User on {{R2, s2}}  {EXAMPLE}:56"
                ),
            ],
            "{env:?} {flags:?}"
        );
    }
}

#[test]
fn terminal_progress_is_on_stderr_and_cleared() {
    let stderr = |out: &Output| String::from_utf8_lossy(&out.stderr).into_owned();
    let ascii = stderr(&attack(&[TTY, ("NO_COLOR", "1")], &[]));
    assert!(
        ascii.starts_with(&format!(
            "seed: {SEED}\n\r\x1b[2K| searching 3 goal(s), budget 20000  0."
        )),
        "{ascii:?}"
    );
    assert!(ascii.ends_with("s\r\x1b[2K"), "{ascii:?}");
    let utf8 = stderr(&attack(
        &[TTY, ("NO_COLOR", "1"), ("LC_ALL", "en_US.UTF-8")],
        &[],
    ));
    assert!(utf8.contains("\r\x1b[2K⠋ searching 3 goal(s)"), "{utf8:?}");
    let color = stderr(&attack(&[TTY], &[]));
    assert!(
        color.contains("\r\x1b[2K\x1b[36m|\x1b[0m searching"),
        "{color:?}"
    );
    let dumb = stderr(&attack(&[TTY, ("TERM", "dumb")], &[]));
    assert!(!dumb.contains('\r'), "{dumb:?}");
}

#[test]
fn a_goal_of_a_protocol_with_handlers_gets_a_badge() {
    let path = concat!(env!("CARGO_TARGET_TMPDIR"), "/tty-handlers.mb");
    let source = "protocol P { role A { state public x: u8 = 0u8; on timeout {} } role B {}
        goal zero_knowledge A.x; }";
    std::fs::write(path, source).unwrap();
    let out = milkybar(&["scan", path], &[TTY, ("NO_COLOR", "1")]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.starts_with("protocol P\n"), "{stdout}");
    let badge = "\n  [UNSUPPORTED] zero_knowledge A.x  ";
    assert_eq!(stdout.matches(badge).count(), 1, "{stdout}");
    assert!(stdout.contains(" 1 unsupported"), "{stdout}");
}

#[test]
fn json_stdout_is_the_same_on_a_terminal() {
    let piped = attack(&[], &["--json"]);
    let tty = attack(&[TTY], &["--json"]);
    assert_eq!(piped.stdout, tty.stdout);
    assert_eq!(piped.status.code(), tty.status.code());
}

fn milkybar(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.args(args)
        .env_remove("NO_COLOR")
        .env_remove("TERM")
        .env("LC_ALL", "C");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run milkybar")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn trace_lines(out: &Output) -> Vec<String> {
    let stdout = text(&out.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    let start = lines
        .iter()
        .position(|l| {
            l.trim_end_matches("\x1b[0m").ends_with(" attacker") || l.contains("session 0 [")
        })
        .expect("a trace");
    lines[start..]
        .iter()
        .take_while(|l| !l.is_empty())
        .map(std::string::ToString::to_string)
        .collect()
}

#[test]
fn piped_attack_trace_is_text() {
    let out = attack(&[], &[]);
    assert_eq!(
        trace_lines(&out),
        [
            "        session 0 [commit] Signer -> User: R  <TAMPERED (+1 / +G)>",
            "        session 0 [blind] User -> Signer: c  <honest>",
            "        session 0 [respond] Signer -> User: s  <honest>",
            "        session 0 [unblind] User -> Verifier: R2  <honest>",
            "        session 0 [unblind] User -> Verifier: s2  <TAMPERED (+1 / +G)>",
        ]
    );
}

#[test]
fn terminal_attack_trace_is_a_chart() {
    let ascii = [
        "          Signer      User     Verifier   attacker",
        "             |          |          |          |  session 0 [commit]",
        "             |----------+----------+--------->|  R, intercepted",
        "             |          |          |          *  R' = R +1 / +G",
        "             |          |<---------+----------|  R'",
        "             |          |          |          |  session 0 [blind]",
        "             |<---------|          |          |  c",
        "             |          |          |          |  session 0 [respond]",
        "             |--------->|          |          |  s",
        "             |          |          |          |  session 0 [unblind]",
        "             |          |--------->|          |  R2",
        "             |          |----------+--------->|  s2, intercepted",
        "             |          |          |          *  s2' = s2 +1 / +G",
        "             |          |          |<---------|  s2'",
        "             |          |          !          |  Verifier accepts in session 0; no distinct User session ran with its values",
    ];
    for (env, flags) in [
        (&[TTY, ("NO_COLOR", "1")][..], &[][..]),
        (&[TTY], &["--color", "never"]),
    ] {
        assert_eq!(trace_lines(&attack(env, flags)), ascii, "{env:?} {flags:?}");
    }
    let utf8 = attack(&[TTY, ("NO_COLOR", "1"), ("LC_ALL", "en_US.UTF-8")], &[]);
    let utf8 = trace_lines(&utf8);
    assert_eq!(
        utf8[2],
        "             │──────────┼──────────┼─────────▶│  R, intercepted"
    );
    assert_eq!(
        utf8[14],
        "             │          │          ★          │  Verifier accepts in session 0; no distinct User session ran with its values"
    );
    let color = trace_lines(&attack(&[TTY], &[]));
    assert_eq!(
        color[0],
        "        \x1b[1m  Signer      User     Verifier   attacker\x1b[0m"
    );
    assert_eq!(
        color[3],
        "             |          |          |          \x1b[31m*\x1b[0m  \x1b[31mR' = R +1 / +G\x1b[0m"
    );
    assert_eq!(attack(&[TTY], &[]).status.code(), Some(2));
}

fn is_bar(line: &str, indent: &str, name: &str) -> bool {
    let Some(rest) = line.strip_prefix(indent).and_then(|l| l.strip_prefix(name)) else {
        return false;
    };
    let Some((bar, gas)) = rest.trim_start().split_once("] ") else {
        return false;
    };
    bar.len() == 25
        && bar.starts_with("[#")
        && bar[1..].chars().all(|c| c == '#' || c == '.')
        && gas
            .trim_start()
            .split("  ")
            .next()
            .unwrap()
            .parse::<u64>()
            .is_ok()
}

#[test]
fn terminal_replay_gets_gas_bars() {
    let confirm = |env: &[(&str, &str)]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
        cmd.args(["scan", EXAMPLE, "--seed", SEED, "--gas-detail"])
            .env_remove("NO_COLOR")
            .env("LC_ALL", "C");
        cmd.envs(env.iter().copied());
        cmd.output().expect("run milkybar")
    };
    let piped = text(&confirm(&[]).stdout);
    let tty = text(&confirm(&[TTY, ("NO_COLOR", "1")]).stdout);
    assert!(!piped.contains("[#"), "{piped}");
    let bars: Vec<&str> = tty.lines().filter(|l| l.contains("[#")).collect();
    let names = [
        "Signer_setup",
        "User_setup",
        "Verifier_setup",
        "Verifier_verify",
    ];
    for name in names {
        assert!(
            bars.iter().any(|l| is_bar(l, "        ", name)),
            "{name}: {bars:#?}"
        );
    }
    assert!(
        bars.iter()
            .any(|l| l.contains(&format!("[{}]", "#".repeat(24))))
    );
}

const MODMUL: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/lang/modmul256.mb"
);

/// The functions of the example are private, and only a `pub fn` can be built.
fn public_mulmod() -> PathBuf {
    let dir = common::temp_path("tty", "mulmod");
    std::fs::create_dir_all(&dir).unwrap();
    let source = std::fs::read_to_string(MODMUL).unwrap();
    let public = source.replace("\nfn mulmod(", "\npub fn mulmod(");
    assert_ne!(public, source);
    std::fs::write(dir.join("mulmod.mb"), public).unwrap();
    dir
}

#[test]
fn terminal_lower_exec_gets_a_gas_bar() {
    let dir = public_mulmod();
    let source = dir.join("mulmod.mb");
    let out = dir.join("o");
    let (source, out) = (source.to_str().unwrap(), out.to_str().unwrap());
    let built = milkybar(&["build", source, "--entry", "mulmod", "--out", out], &[]);
    assert!(built.status.success(), "{}", text(&built.stderr));
    let id = std::fs::read_to_string(dir.join("o/mulmod/current")).unwrap();
    let artifact = dir.join(format!("o/mulmod/builds/{}/mulmod.mbvm", id.trim_end()));
    let run = [
        "lower",
        "exec",
        artifact.to_str().unwrap(),
        "--profile",
        "default",
        "--arg",
        "3",
        "--arg",
        "4",
        "--arg",
        "5",
    ];
    let piped = text(&milkybar(&run, &[]).stdout);
    let tty = text(&milkybar(&run, &[TTY, ("NO_COLOR", "1")]).stdout);
    let color = text(&milkybar(&run, &[TTY]).stdout);
    std::fs::remove_dir_all(&dir).unwrap();
    let bar = tty.strip_prefix(&piped).expect("the piped text first");
    assert!(
        bar.starts_with(&format!("gas [#{}] ", ".".repeat(23))),
        "{bar:?}"
    );
    assert!(bar.ends_with("  <0.01% of the limit\n"), "{bar:?}");
    assert!(color.contains("gas [\x1b[36m#\x1b[0m......."), "{color:?}");
}

#[test]
fn terminal_run_trace_gets_gas_bars() {
    let schnorr = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/schnorr.mb");
    let args = ["run", schnorr, "--trace", "--seed", SEED];
    let piped = milkybar(&args, &[]);
    let tty = milkybar(&args, &[TTY, ("NO_COLOR", "1"), ("TERM", "dumb")]);
    assert_eq!(piped.status.code(), tty.status.code());
    let (plain, table) = (text(&piped.stdout), text(&tty.stdout));
    assert!(
        plain.contains("  [commit] Prover -> Verifier send R: "),
        "{plain}"
    );
    assert!(
        table.contains("  commit     Prover   -> Verifier  R  "),
        "{table}"
    );
    assert!(table.contains("\n  role Prover\n    R  "), "{table}");
    assert!(table.contains("\n  ok verify Verifier  PASS\n"), "{table}");
    let full = milkybar(
        &[&args[..], &["--full-values"]].concat(),
        &[TTY, ("NO_COLOR", "1"), ("TERM", "dumb")],
    );
    let hex = |s: &str| {
        s.split(|c: char| !c.is_ascii_hexdigit())
            .any(|w| w.len() == 64)
    };
    assert!(hex(&plain) && hex(&text(&full.stdout)) && !hex(&table));
    let (piped, tty) = (text(&piped.stderr), text(&tty.stderr));
    let setup = piped
        .lines()
        .find(|l| l.ends_with(" Prover_setup"))
        .unwrap();
    assert!(setup.starts_with("  gas "), "{piped}");
    assert!(is_bar(
        tty.lines().find(|l| l.contains("Prover_setup")).unwrap(),
        "  ",
        "Prover_setup"
    ));
    let utf8 = text(&milkybar(&args, &[TTY, ("NO_COLOR", "1"), ("LC_ALL", "en_US.UTF-8")]).stderr);
    let line = utf8.lines().find(|l| l.contains("Prover_setup")).unwrap();
    assert!(line.contains(" ▕█") && line.contains("▏ "), "{line}");
    let total = |s: &str| s.lines().last().unwrap().to_string();
    assert_eq!(total(&tty), total(&piped));
}

#[test]
fn terminal_attack_is_laid_out_in_blocks() {
    let out = text(&attack(&[TTY, ("NO_COLOR", "1"), ("COLUMNS", "100")], &[]).stdout);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "protocol BlindSchnorr");
    for key in ["model", "sessions", "network", "corrupt", "leaks"] {
        let row = format!("  {key:<10}");
        assert!(lines.iter().any(|l| l.starts_with(&row)), "{key}: {out}");
    }
    let wide = |l: &&&str| l.chars().count() > 100;
    let unwrapped = ["  session ", " accepts in ", "  rerun ", EXAMPLE];
    assert!(
        lines
            .iter()
            .filter(wide)
            .all(|l| unwrapped.iter().any(|u| l.contains(u))),
        "{out}"
    );
    assert!(
        out.contains("      | no attack found within bounds\n      | - "),
        "{out}"
    );
    assert!(out.contains("  sessions  1 (default: "), "{out}");
    assert!(!out.contains("  threat: "), "{out}");
    let [tally, legend, rerun] = lines[lines.len() - 3..] else {
        panic!("{out}")
    };
    assert!(
        tally.starts_with("  1 holds (0 proof rule, 1 bounded) - 1 violated - 1 unknown  in "),
        "{tally}"
    );
    assert_eq!(
        legend,
        "  legend    --> attacker action - * attacker computes - x dropped - ! wrongly accepted"
    );
    assert_eq!(
        rerun,
        format!("  rerun     milkybar scan {EXAMPLE} --seed {SEED} --no-confirm-vm")
    );
    let color = text(&attack(&[TTY], &[]).stdout);
    assert!(color.contains("\x1b[32m1 holds\x1b[0m"), "{color}");
    assert!(color.contains("\x1b[31m1 violated\x1b[0m"), "{color}");
    assert!(color.contains("1 \x1b[2m(default: "), "{color}");
}

#[test]
fn terminal_attack_shortens_values_unless_asked() {
    let hex = |s: &str| {
        s.lines()
            .filter(|l| !l.starts_with("  rerun "))
            .flat_map(|l| l.split(|c: char| !c.is_ascii_hexdigit()))
            .any(|w| w.len() == 64)
    };
    let short = text(&attack(&[TTY, ("NO_COLOR", "1")], &[]).stdout);
    let full = text(&attack(&[TTY, ("NO_COLOR", "1")], &["--full-values"]).stdout);
    let piped = text(&attack(&[], &[]).stdout);
    assert!(!hex(&short), "{short}");
    assert!(hex(&full) && hex(&piped));
}

#[test]
fn terminal_run_and_test_draw_values_and_gas() {
    let schnorr = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/schnorr.mb");
    let run = ["run", schnorr, "--trace", "--seed", SEED];
    let run = [&run[..], &["--tamper", "s"]].concat();
    let plain = [TTY, ("NO_COLOR", "1")];
    let out = milkybar(&run, &plain);
    let (table, gas) = (text(&out.stdout), text(&out.stderr));
    assert!(
        table.contains("  respond    Prover   -> Verifier  s  ")
            && table.contains("TAMPERED, sent"),
        "{table}"
    );
    assert!(table.contains("\n  role Prover\n    R  "), "{table}");
    assert!(
        table.contains("\n  FAIL verify Verifier  FAIL\n"),
        "{table}"
    );
    assert!(
        gas.contains("Verifier_verify") && gas.contains(" [#"),
        "{gas}"
    );
    let longest = |table: &str| {
        let words = table.split(|c: char| !c.is_ascii_hexdigit());
        words.map(str::len).max()
    };
    assert!(longest(&table) < Some(64), "{table}");
    let full = milkybar(&[&run[..], &["--full-values"]].concat(), &plain);
    assert_eq!(longest(&text(&full.stdout)), Some(64));

    let piped = text(&milkybar(&["test", MODMUL], &[]).stdout);
    assert!(!piped.contains("compiled gas:"), "{piped}");
    let tests = text(&milkybar(&["test", MODMUL], &plain).stdout);
    let (_, bars) = tests.split_once("\ncompiled gas:\n").expect("bars");
    let bars: Vec<&str> = bars.lines().filter(|l| l.contains(" [#")).collect();
    assert_eq!(bars.len(), 5, "{bars:#?}");
    assert!(is_bar(
        bars[0],
        "  ",
        "mulmod matches reference (p-1)^2 mod p = 1"
    ));
    assert!(is_bar(bars[1], "  ", "mulmod identity and small cases"));
}

#[test]
fn terminal_run_sets_its_sessions_apart() {
    let quota = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/unified/quota.mb"
    );
    let run = ["run", quota, "--sessions", "2"];
    let shown = text(&milkybar(&run, &[TTY, ("NO_COLOR", "1")]).stdout);
    let (_, sessions) = shown.split_once("protocol Quota\n").expect("a protocol");
    let session = |number| {
        format!(
            "\nsession {number} of 2\n  request  Desk -> Client  granted  01\n\n  \
             ok verify Client  PASS\n"
        )
    };
    assert_eq!(sessions, [1, 2].map(session).concat());
}

#[test]
fn terminal_help_is_colored_and_piped_help_is_not() {
    let piped = text(&milkybar(&["--help"], &[]).stdout);
    let plain = text(&milkybar(&["--help"], &[TTY, ("NO_COLOR", "1")]).stdout);
    assert_eq!(piped, plain);
    assert!(!piped.contains('\x1b'));
    let color = text(&milkybar(&["--help"], &[TTY]).stdout);
    assert!(color.contains("\x1b[1mPrograms:\x1b[0m"), "{color}");
    assert!(
        color.contains("  \x1b[36mscan\x1b[0m \x1b[2m<file.mb>\x1b[0m"),
        "{color}"
    );
    let strip = |s: &str| {
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find('\x1b') {
            out += &rest[..i];
            rest = &rest[i + rest[i..].find('m').unwrap() + 1..];
        }
        out + rest
    };
    assert_eq!(strip(&color), piped);
}

#[test]
fn terminal_errors_use_the_shared_renderer() {
    let dir = std::env::temp_dir().join(format!("milkybar-tty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bad.mb");
    std::fs::write(&file, "fn f(a: u256) -> u256 {\n    return a + nope;\n}\n").unwrap();
    let args = ["check", file.to_str().unwrap()];
    let piped = text(&milkybar(&args, &[]).stderr);
    let tty = text(&milkybar(&args, &[TTY, ("NO_COLOR", "1")]).stderr);
    let color = text(&milkybar(&args, &[TTY]).stderr);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        piped.starts_with("error[L0203]: unknown variable or constant `nope`\n  --> "),
        "{piped}"
    );
    assert!(!piped.contains("explain"), "{piped}");
    assert!(tty.contains("`milkybar explain L0203` says more"), "{tty}");
    assert!(color.contains("\x1b["), "{color}");
}

#[test]
fn terminal_replay_gas_is_grouped_by_session() {
    let schnorr = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/goals/schnorr.mb"
    );
    let run = |extra: &[&str]| {
        let args = [&["scan", schnorr, "--seed", SEED][..], extra].concat();
        text(&milkybar(&args, &[TTY, ("NO_COLOR", "1")]).stdout)
    };
    let grouped = run(&[]);
    let bars: Vec<&str> = grouped.lines().filter(|l| l.contains("[#")).collect();
    assert_eq!(bars.len(), 3, "{grouped}");
    for (bar, name) in bars.iter().zip(["setup", "session 0", "session 1"]) {
        assert!(is_bar(bar, "        ", name), "{bar}");
    }
    assert!(grouped.contains("  proof rule  "), "{grouped}");
    assert!(grouped.contains("  bounded search  "), "{grouped}");
    assert!(
        grouped.contains("  2 holds (1 proof rule, 1 bounded) - 1 violated"),
        "{grouped}"
    );
    let detail = run(&["--gas-detail"]);
    assert_eq!(
        detail.lines().filter(|l| l.contains("[#")).count(),
        16,
        "{detail}"
    );
}
