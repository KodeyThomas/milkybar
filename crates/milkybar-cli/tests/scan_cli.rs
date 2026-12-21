mod common;

use std::process::Output;

use common::run_at_repo_root;

const SEED: &str = "0x1111111111111111111111111111111111111111111111111111111111111111";

fn both_names(args: &[&str]) -> (Output, Output) {
    let run = |name| run_at_repo_root(&[&[name], args].concat());
    (run("scan"), run("attack"))
}

fn utf8(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).expect("utf-8 output")
}

#[test]
fn scan_and_attack_print_the_same_bytes_for_every_verdict() {
    for (file, verdict, exit) in [
        ("examples/goals/schnorr_fiat_shamir.mb", "HOLDS", 0),
        ("examples/goals/bad_nonce_reuse.mb", "ATTACK", 2),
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
            let (scan, attack) = both_names(&[&[file, "--seed", SEED], extra].concat());
            assert_eq!(scan.status.code(), Some(exit), "{file} {extra:?}");
            assert_eq!(scan, attack, "{file} {extra:?}");
            let stdout = utf8(scan.stdout);
            assert!(stdout.contains(&shown), "{file} {extra:?}: {stdout}");
        }
    }
}

#[test]
fn a_usage_error_names_the_command_as_typed() {
    let file = "examples/goals/schnorr.mb";
    for args in [
        &[][..],
        &[file, "extra"],
        &[file, "--bogus"],
        &[file, "--seed"],
        &[file, "--budget", "0"],
        &[file, "--gas", "5"],
        &[file, "--no-confirm-vm", "--confirm-vm"],
    ] {
        let (scan, attack) = both_names(args);
        assert_eq!(scan.status.code(), Some(1), "{args:?}");
        assert_eq!(attack.status.code(), Some(1), "{args:?}");
        assert!(scan.stdout.is_empty() && attack.stdout.is_empty());
        let (scan, attack) = (utf8(scan.stderr), utf8(attack.stderr));
        let usage = "\nUsage: milkybar scan <file.mb> [options]\n";
        assert!(scan.ends_with(usage), "{args:?}: {scan}");
        assert_eq!(
            scan.replace("milkybar scan", "milkybar attack"),
            attack,
            "{args:?}"
        );
    }
}

#[test]
fn help_lists_scan_and_mentions_the_alias_once() {
    let root = utf8(run_at_repo_root(&["--help"]).stdout);
    let (scan, attack) = both_names(&["--help"]);
    let (scan, attack) = (utf8(scan.stdout), utf8(attack.stdout));
    for text in [&root, &scan] {
        assert_eq!(text.matches("(alias: attack)").count(), 1, "{text}");
    }
    assert!(root.contains("\n  scan <file.mb> "), "{root}");
    assert!(!root.contains("\n  attack "), "{root}");
    assert!(scan.starts_with("Usage: milkybar scan <file.mb> [options]\n"));
    assert_eq!(scan.replacen("milkybar scan", "milkybar attack", 1), attack);
    assert_eq!(utf8(run_at_repo_root(&["help", "scan"]).stdout), scan);
}
