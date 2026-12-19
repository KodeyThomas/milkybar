//! `--isa 1|2` is one flag across every command that lowers: each lists it in `--help` and
//! rejects a bad value with the same message, as a usage error that exits 1.

use std::process::{Command, Output};

const SCHNORR: &str = "../../examples/schnorr.mb";

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .unwrap()
}

/// Each command with its required flags, and its usage-error exit code (1 for all).
const COMMANDS: [(&[&str], i32); 5] = [
    (
        &[
            "compile",
            SCHNORR,
            "--profile",
            "default",
            "--out",
            "unused",
        ],
        1,
    ),
    (
        &[
            "lower",
            "run",
            SCHNORR,
            "--entry",
            "f",
            "--profile",
            "default",
        ],
        1,
    ),
    (&["vm-run", SCHNORR, "--profile", "default"], 1),
    (&["fuzz", SCHNORR, "--role", "Verifier"], 1),
    (&["attack", SCHNORR], 1),
];

#[test]
fn every_lowering_command_rejects_a_bad_isa_alike() {
    for (args, code) in COMMANDS {
        for bad in ["0", "3", "vm-isa-2", ""] {
            let out = run(&[args, &["--isa", bad]].concat());
            let err = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(code), "{args:?} --isa {bad}: {err}");
            assert!(
                err.starts_with("error: --isa needs 1 or 2"),
                "{args:?}: {err}"
            );
        }
    }
}

#[test]
fn every_lowering_command_lists_isa_in_its_help() {
    for (args, _) in COMMANDS {
        let out = run(&[args[0], "--help"]);
        let help = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && help.contains("--isa 1|2"),
            "{}: {help}",
            args[0]
        );
        assert!(help.contains("default 2"), "{}: {help}", args[0]);
    }
}

#[test]
fn isa_is_refused_without_the_vm_replay() {
    let out = run(&["attack", SCHNORR, "--no-confirm-vm", "--isa", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--no-confirm-vm takes no"));
}
