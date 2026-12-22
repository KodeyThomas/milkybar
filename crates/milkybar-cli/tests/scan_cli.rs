mod common;

use common::run_at_repo_root;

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
