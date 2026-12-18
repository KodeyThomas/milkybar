//! CLI checks for `milkybar compile --emit-source-only`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .expect("run milkybar")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "milkybar-compile-{}-{name}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn emits_a_program_that_type_checks() {
    let dir = temp_dir("schnorr");
    let out = run(&[
        "compile",
        "examples/schnorr.mb",
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("role Prover: state 384 bytes; Prover_setup, Prover_step_commit_0")
    );
    let file = dir.join("Schnorr.mb");
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("fn Verifier_verify(state: [u8; 320]) -> ()")
    );
    let check = run(&["lang", "check", file.to_str().unwrap()]);
    assert!(check.status.success(), "{}", text(&check));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rejects_unsupported_constructs_with_a_span() {
    let dir = temp_dir("bool");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bool.mb");
    std::fs::write(
        &file,
        "protocol T {\n  role A {\n    let b = true;\n    let h = hash(\"t\", b);\n  }\n}\n",
    )
    .unwrap();
    let out = run(&[
        "compile",
        file.to_str().unwrap(),
        "--emit-source-only",
        "--out",
        dir.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("Bool hash item"), "{}", text(&out));
    assert!(text(&out).contains(":4:"), "{}", text(&out));
    assert!(!dir.join("T.mb").exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn lowering_is_not_available_yet() {
    let out = run(&["compile", "examples/schnorr.mb", "--out", "unused"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).contains("--emit-source-only"));
}
