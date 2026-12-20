use std::process::{Command, Output};

const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/goals/blind_schnorr.mb"
);
const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

fn attack(env: &[(&str, &str)], extra: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.args(["attack", EXAMPLE, "--seed", SEED, "--no-confirm-vm"])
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
        .filter(|l| l.contains(" line "))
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
            "  line 56: agreement Verifier accepts with User on {R2, s2}  ATTACK",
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
            "  \x1b[1;30;42m HOLDS       \x1b[0m line 54: secrecy Signer.x",
            "  \x1b[1;30;43m UNKNOWN     \x1b[0m line 55: soundness Verifier accepts => knows Signer.x",
            "  \x1b[1;30;41m ATTACK      \x1b[0m line 56: agreement Verifier accepts with User on {R2, s2}",
        ]
    );
    for (env, flags) in [
        (&[TTY, ("NO_COLOR", "1")][..], &[][..]),
        (&[TTY], &["--color", "never"]),
    ] {
        assert_eq!(
            verdict_lines(&attack(env, flags)),
            [
                "  [HOLDS]       line 54: secrecy Signer.x",
                "  [UNKNOWN]     line 55: soundness Verifier accepts => knows Signer.x",
                "  [ATTACK]      line 56: agreement Verifier accepts with User on {R2, s2}",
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
        cmd.args(["attack", EXAMPLE, "--seed", SEED])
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

#[test]
fn terminal_lower_gets_gas_bars() {
    let tests = ["lower", "run-tests", MODMUL, "--profile", "default"];
    let piped = milkybar(&tests, &[]);
    let tty = milkybar(&tests, &[TTY, ("NO_COLOR", "1")]);
    assert_eq!(piped.status.code(), tty.status.code());
    let (piped, tty) = (text(&piped.stdout), text(&tty.stdout));
    assert!(!piped.contains("compiled gas:"), "{piped}");
    let (head, bars) = tty.split_once("compiled gas:\n").expect("bars");
    assert_eq!(head, piped);
    let bars: Vec<&str> = bars.lines().collect();
    assert_eq!(bars.len(), 5, "{bars:#?}");
    assert!(is_bar(
        bars[0],
        "  ",
        "mulmod matches reference (p-1)^2 mod p = 1"
    ));
    assert!(is_bar(bars[1], "  ", "mulmod identity and small cases"));

    let run = [
        "lower",
        "run",
        MODMUL,
        "--profile",
        "default",
        "--entry",
        "mulmod",
        "--arg",
        "3",
        "--arg",
        "4",
        "--arg",
        "5",
    ];
    let piped = text(&milkybar(&run, &[]).stdout);
    let tty = text(&milkybar(&run, &[TTY, ("NO_COLOR", "1")]).stdout);
    let bar = tty.strip_prefix(&piped).expect("the piped text first");
    assert!(
        bar.starts_with(&format!("gas [#{}] ", ".".repeat(23))),
        "{bar:?}"
    );
    assert!(bar.ends_with("  <0.01% of the limit\n"), "{bar:?}");
    let color = text(&milkybar(&run, &[TTY]).stdout);
    assert!(color.contains("gas [\x1b[36m#\x1b[0m......."), "{color:?}");
}

#[test]
fn terminal_vm_run_trace_gets_gas_bars() {
    let schnorr = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/schnorr.mb");
    let args = [
        "vm-run",
        schnorr,
        "--profile",
        "default",
        "--trace",
        "--seed",
        SEED,
    ];
    let piped = milkybar(&args, &[]);
    let tty = milkybar(&args, &[TTY, ("NO_COLOR", "1"), ("TERM", "dumb")]);
    assert_eq!(piped.stdout, tty.stdout);
    assert_eq!(piped.status.code(), tty.status.code());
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
    assert!(
        lines.iter().all(|l| l.chars().count() <= 100
            || l.contains("  session ")
            || l.contains(" accepts in ")),
        "{out}"
    );
    assert!(
        out.contains("      | no attack found within bounds\n      | - "),
        "{out}"
    );
    assert!(!out.contains("  threat: "), "{out}");
    let last = lines.last().unwrap();
    assert!(
        last.starts_with("  1 holds - 1 attack - 1 unknown  in "),
        "{last}"
    );
    let color = text(&attack(&[TTY], &[]).stdout);
    assert!(color.contains("\x1b[32m1 holds\x1b[0m"), "{color}");
    assert!(color.contains("\x1b[31m1 attack\x1b[0m"), "{color}");
}

#[test]
fn terminal_attack_shortens_values_unless_asked() {
    let hex = |s: &str| {
        s.split(|c: char| !c.is_ascii_hexdigit())
            .any(|w| w.len() == 64)
    };
    let short = text(&attack(&[TTY, ("NO_COLOR", "1")], &[]).stdout);
    let full = text(&attack(&[TTY, ("NO_COLOR", "1")], &["--full-values"]).stdout);
    let piped = text(&attack(&[], &[]).stdout);
    assert!(!hex(&short), "{short}");
    assert!(hex(&full) && hex(&piped));
}
