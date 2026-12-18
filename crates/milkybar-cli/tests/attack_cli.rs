//! CLI checks for `milkybar attack`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn attack(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(root())
        .arg("attack")
        .args(args)
        .output()
        .expect("run milkybar")
}

/// `examples/goals/schnorr_fiat_shamir.mb` with its goals replaced by `goals`.
fn schnorr_with_goals(name: &str, goals: &str) -> PathBuf {
    let source = std::fs::read_to_string(root().join("examples/goals/schnorr_fiat_shamir.mb"))
        .expect("read example");
    let body = &source[..source.find("    goal ").expect("has goals")];
    let path =
        std::env::temp_dir().join(format!("milkybar-attack-{}-{name}.mb", std::process::id()));
    std::fs::write(&path, format!("{body}{goals}}}\n")).expect("write protocol");
    path
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exited")
}

#[test]
fn exit_codes_follow_the_verdicts() {
    assert_eq!(code(&attack(&["examples/goals/schnorr_fiat_shamir.mb"])), 0);
    assert_eq!(
        code(&attack(&["examples/corpus/vacuous_corrupt_goal.mb"])),
        0
    );
    assert_eq!(code(&attack(&["examples/goals/bad_nonce_reuse.mb"])), 2);
    let unsupported = schnorr_with_goals("zk", "    goal zero_knowledge Prover.x;\n");
    assert_eq!(code(&attack(&[unsupported.to_str().unwrap()])), 3);
    let none = schnorr_with_goals("none", "");
    assert_eq!(code(&attack(&[none.to_str().unwrap()])), 3);
    let _ = [unsupported, none].map(std::fs::remove_file);
}

#[test]
fn usage_and_parse_errors_exit_1() {
    let file = "examples/goals/schnorr_fiat_shamir.mb";
    assert_eq!(code(&attack(&[file, "--budget"])), 1);
    assert_eq!(code(&attack(&[file, "--nope"])), 1);
    assert_eq!(code(&attack(&["examples/no-such-file.mb"])), 1);
    let broken = schnorr_with_goals("broken", "    goal goal;\n");
    assert_eq!(code(&attack(&[broken.to_str().unwrap()])), 1);
    let _ = std::fs::remove_file(broken);
}
