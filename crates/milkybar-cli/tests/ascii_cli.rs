//! The ASCII fallback: on a terminal outside a UTF-8 locale every byte the CLI draws is ASCII,
//! while piped output keeps its text, byte for byte. The terminal is forced with
//! `MILKYBAR_TEST_FORCE_TTY`.

use std::process::{Command, Output};

const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

/// A diagnostic whose message has an em dash.
const DASHED: &str = "examples/bad_fn_nonce_hash_revealed.mb";

fn milkybar(args: &[&str], tty: bool, locale: &str) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .args(args)
        .env_remove("NO_COLOR")
        .env_remove("LC_CTYPE")
        .env_remove("LANG")
        .env("LC_ALL", locale)
        .env("TERM", "xterm");
    if tty {
        cmd.env("MILKYBAR_TEST_FORCE_TTY", "1");
    }
    cmd.output().expect("run milkybar")
}

#[test]
fn a_terminal_outside_utf8_gets_only_ascii() {
    let runs: [&[&str]; 3] = [
        &["check", DASHED],
        &["attack", "examples/goals/blind_schnorr.mb", "--seed", SEED],
        &["explain", "L0400"],
    ];
    for args in runs {
        for color in ["--color=always", "--color=never"] {
            let out = milkybar(&[args, &[color]].concat(), true, "C");
            let text = [&out.stdout[..], &out.stderr[..]].concat();
            assert!(
                text.is_ascii(),
                "{args:?} {color}: {}",
                String::from_utf8_lossy(&text)
            );
        }
    }
}

#[test]
fn the_fold_is_terminal_only() {
    let check = |tty, locale| milkybar(&["check", DASHED], tty, locale).stderr;
    let piped = check(false, "C");
    assert!(String::from_utf8(piped.clone()).unwrap().contains('—'));
    assert_eq!(check(false, "en_US.UTF-8"), piped);
    assert!(
        String::from_utf8(check(true, "en_US.UTF-8"))
            .unwrap()
            .contains('—')
    );
    let folded = String::from_utf8(check(true, "C")).unwrap();
    assert!(folded.contains(" -- "), "{folded}");
}
