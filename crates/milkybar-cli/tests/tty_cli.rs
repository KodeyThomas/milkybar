//! Verdict badges and the progress line, drawn only on a terminal: forced here
//! with `MILKYBAR_TEST_FORCE_TTY`. Piped output keeps the plain text.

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
    // ASCII fallback under the C locale.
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
    // A dumb terminal gets no progress line.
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
