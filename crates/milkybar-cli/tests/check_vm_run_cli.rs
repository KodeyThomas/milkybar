//! CLI checks for `milkybar check`'s notes, `milkybar run` on the VM and `milkybar vm-run --seed`.

use std::path::Path;
use std::process::{Command, Output};

fn milkybar(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .expect("run milkybar")
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exited")
}

#[test]
fn vm_run_with_a_hex_seed_matches_run() {
    let seed = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let file = "examples/schnorr.mb";
    let run = milkybar(&["run", file, "--seed", seed]);
    let vm = milkybar(&["vm-run", file, "--profile", "default", "--seed", seed]);
    assert_eq!((code(&run), &run.stdout), (code(&vm), &vm.stdout));
    let engine = milkybar(&["run", file, "--engine", "vm", "--seed", seed]);
    assert_eq!((code(&run), &run.stdout), (code(&engine), &engine.stdout));
    // The AST runtime is a test oracle only (WS18 M5); usage errors exit 1 (WS19 M3).
    for gone in ["runtime", "ast"] {
        assert_eq!(
            code(&milkybar(&["run", file, "--engine", gone])),
            1,
            "{gone}"
        );
    }
    // Hex only: the decimal `SplitMix64` seed is gone (WS19 M3).
    for bad in ["5", "0x12"] {
        let out = milkybar(&["vm-run", file, "--profile", "default", "--seed", bad]);
        assert_eq!(code(&out), 1, "--seed {bad}");
    }
    // Seed stderr behavior: `run` prints `seed: 0x...`, `vm-run` does not.
    let run_stderr = String::from_utf8(run.stderr).unwrap();
    let vm_stderr = String::from_utf8(vm.stderr).unwrap();
    assert!(
        run_stderr.contains(&format!("seed: {seed}")),
        "run stderr missing seed: {run_stderr}"
    );
    assert!(
        !vm_stderr.contains("seed:"),
        "vm-run stderr unexpectedly printed seed: {vm_stderr}"
    );
}

#[test]
fn vm_run_validates_profile_before_io() {
    for (args, expected) in [
        (
            &["--profile", "researcher", "--gas", "0"][..],
            "invalid profile",
        ),
        (
            &["--profile", "researcher", "--gas", "9223372036854775808"][..],
            "invalid profile",
        ),
        (
            &["--profile", "default", "--gas", "1"][..],
            "takes no --gas",
        ),
        (&["--profile", "researcher"][..], "needs --gas N"),
        (&["--profile", "bogus"][..], "unknown profile 'bogus'"),
        (&[][..], "--profile is required"),
    ] {
        let out = milkybar(&[&["vm-run", "does-not-exist.mb"][..], args].concat());
        assert_eq!(code(&out), 1, "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(expected),
            "{args:?}: expected `{expected}` in {stderr}"
        );
        assert!(
            !stderr.contains("failed to read"),
            "{args:?}: read input before validating profile: {stderr}"
        );
    }
}

#[test]
fn run_and_vm_run_match_on_trace_and_static_errors() {
    let seed = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let file = "examples/schnorr.mb";
    let run = milkybar(&["run", file, "--seed", seed, "--trace"]);
    let vm = milkybar(&[
        "vm-run",
        file,
        "--profile",
        "default",
        "--seed",
        seed,
        "--trace",
    ]);
    assert_eq!((code(&run), &run.stdout), (code(&vm), &vm.stdout));
    let run_stderr = String::from_utf8(run.stderr).unwrap();
    let vm_stderr = String::from_utf8(vm.stderr).unwrap();
    let run_trace: Vec<&str> = run_stderr
        .lines()
        .filter(|l| !l.starts_with("seed: "))
        .collect();
    let vm_trace: Vec<&str> = vm_stderr.lines().collect();
    assert!(
        run_trace.iter().any(|l| l.contains("gas ")),
        "expected trace lines: {run_stderr}"
    );
    assert_eq!(run_trace, vm_trace);

    // Static error refusal matches between `run` and `vm-run`.
    let bad = "examples/bad_fn_inv_zero_param.mb";
    let run_err = milkybar(&["run", bad, "--seed", seed]);
    let vm_err = milkybar(&["vm-run", bad, "--profile", "default", "--seed", seed]);
    assert_eq!(code(&run_err), 1);
    assert_eq!(code(&vm_err), 1);
    assert_eq!(run_err.stderr, vm_err.stderr);
    assert!(
        String::from_utf8(vm_err.stderr)
            .unwrap()
            .contains("refusing to run:")
    );
}

#[test]
fn vm_run_exits_3_on_gas_exhaustion() {
    let seed = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let out = milkybar(&[
        "vm-run",
        "examples/schnorr.mb",
        "--profile",
        "researcher",
        "--gas",
        "1",
        "--seed",
        seed,
    ]);
    assert_eq!(
        code(&out),
        3,
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A VM trap names the protocol code behind it, as the runtime's error does, and exits 1 from
/// `run` and `vm-run` alike.
#[test]
fn run_maps_an_inv_zero_trap_to_its_protocol_line() {
    let file = "examples/bad_fn_inv_zero_param.mb";
    let vm_run = ["vm-run", file, "--unchecked", "--profile", "default"];
    for (engine, args) in [
        ("vm", &["run", file, "--unchecked", "--engine", "vm"][..]),
        ("vm-run", &vm_run),
    ] {
        let out = milkybar(args);
        assert_eq!(code(&out), 1, "{engine}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains(&format!("--> {file}:7:9")),
            "{engine}: {stderr}"
        );
        assert!(stderr.contains(" 7 |         inv(x)"), "{engine}: {stderr}");
    }
}

#[test]
fn check_prints_the_alias_note_without_failing() {
    // The one example left in the legacy form; its certificate pins its bytes.
    let out = milkybar(&["check", "examples/checks/paired_echo.mb"]);
    assert_eq!(code(&out), 0);
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.starts_with("note[M0701]: `group G = Ristretto255;` means"));
    assert!(String::from_utf8(out.stdout).unwrap().starts_with("ok: "));
}

#[test]
fn check_prints_each_generator() {
    let out = milkybar(&["check", "examples/corpus/pedersen_opening.mb"]);
    assert_eq!(code(&out), 0);
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("generator G = Point(e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76) (the group's standard generator)"));
    assert!(stdout.contains("generator H = Point(e2fc46446bbab3fe9179c23b935a395180e15894fae35fe13064eb53967c747e) (derived under `milkybar/generator/v1` from index 1"));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("warning"), "no new diagnostic: {stderr}");
}

#[test]
fn run_supports_profile_and_validates_before_io() {
    let invalid = milkybar(&["run", "missing.mb", "--profile", "researcher", "--gas", "0"]);
    assert_eq!(code(&invalid), 1);
    let err = String::from_utf8_lossy(&invalid.stderr);
    assert!(err.contains("invalid profile"), "{err}");
    assert!(!err.contains("failed to read"), "{err}");

    let exhausted = milkybar(&[
        "run",
        "examples/schnorr.mb",
        "--profile",
        "researcher",
        "--gas",
        "1",
    ]);
    assert_eq!(
        code(&exhausted),
        3,
        "stderr: {}",
        String::from_utf8_lossy(&exhausted.stderr)
    );
}
