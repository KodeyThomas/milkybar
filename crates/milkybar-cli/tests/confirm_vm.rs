use std::path::{Path, PathBuf};
use std::process::Command;

use milkybar_core::group::{self, twin};

fn attack(path: &Path, flags: &[&str]) -> (String, Option<i32>) {
    let (out, _, code) = attack_env(path, flags, false);
    (out, code)
}

fn attack_env(path: &Path, flags: &[&str], mismatch: bool) -> (String, String, Option<i32>) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_milkybar"));
    cmd.arg("scan").arg(path).args(flags);
    if mismatch {
        cmd.env("MILKYBAR_TEST_FORCE_VM_MISMATCH", "1");
    }
    let out = cmd.output().unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (text(out.stdout), text(out.stderr), out.status.code())
}

fn example(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(name)
}

fn goals_and_heldout() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut files: Vec<PathBuf> = ["goals", "heldout"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    files.sort();
    files
}

#[test]
fn every_example_attack_is_confirmed_on_the_vm() {
    assert_eq!(confirm_all(&goals_and_heldout()), 41);
}

#[test]
fn every_secp256k1_twin_attack_is_confirmed_on_the_vm() {
    let dir = std::env::temp_dir().join(format!("milkybar-confirm-secp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let twins: Vec<PathBuf> = goals_and_heldout()
        .iter()
        .map(|path| {
            let parent = path
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy();
            let name = path.file_name().unwrap().to_string_lossy();
            let out = dir.join(format!("{parent}_{name}"));
            std::fs::write(
                &out,
                twin(
                    &std::fs::read_to_string(path).unwrap(),
                    group::Profile::SECP256K1,
                )
                .unwrap(),
            )
            .unwrap();
            out
        })
        .collect();
    let confirmed = confirm_all(&twins);
    std::fs::remove_dir_all(&dir).unwrap();
    println!("confirmed {confirmed} secp256k1 attacks on the VM");
    assert_eq!(confirmed, 41);
}

fn confirm_all(files: &[PathBuf]) -> usize {
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|path| {
                scope.spawn(move || {
                    let (plain, plain_code) = attack(path, &["--no-confirm-vm"]);
                    let name = path.display();
                    let (vm, vm_code) = attack(path, &[]);
                    assert_eq!(vm_code, plain_code, "{name}");
                    confirmed_lines(&plain, &vm, &name.to_string())
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

fn confirmed_lines(plain: &str, vm: &str, name: &str) -> usize {
    let verdicts = |out: &str| -> Vec<String> {
        out.lines()
            .filter(|l| l.starts_with("  line "))
            .map(String::from)
            .collect()
    };
    assert_eq!(verdicts(plain), verdicts(vm), "{name}");
    let attacks = verdicts(vm)
        .iter()
        .filter(|l| l.ends_with("  VIOLATED"))
        .count();
    let prefix = "      vm: confirmed on vm-isa-2 (artifact sha256=";
    let confirmed = vm.lines().filter(|l| l.starts_with(prefix)).count();
    assert_eq!(confirmed, attacks, "{name}: {vm}");
    assert!(!plain.contains("      vm: "), "{name}");
    confirmed
}

#[test]
fn replay_flags() {
    let path = example("goals/bad_nonce_reuse.mb");
    for bad in [
        &["--no-confirm-vm", "--profile", "default"][..],
        &["--no-confirm-vm", "--gas", "5"],
        &["--no-confirm-vm", "--confirm-vm"],
        &["--profile", "x"],
        &["--isa", "2"],
    ] {
        assert_eq!(attack(&path, bad).1, Some(1), "{bad:?}");
    }
    for flags in [&[][..], &["--confirm-vm"], &["--profile", "default"]] {
        let (out, code) = attack(&path, flags);
        assert_eq!(code, Some(2), "{flags:?}");
        assert!(out.contains("\n      vm: confirmed on vm-isa-2 "), "{out}");
    }
}

#[test]
fn json_reports_the_replay() {
    let path = example("goals/bad_nonce_reuse.mb");
    let status = |flags: &[&str]| {
        let (out, code) = attack(&path, &[&["--json"], flags].concat());
        assert_eq!(code, Some(2));
        let at = out.find("\"vm_replay\":{").expect("vm_replay");
        out[at..]
            .split_once("\"status\":\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap()
            .to_string()
    };
    assert_eq!(status(&[]), "confirmed");
    assert_eq!(status(&["--no-confirm-vm"]), "disabled");
}

#[test]
fn an_uncompilable_protocol_keeps_its_verdict_unconfirmed() {
    // No entry can draw in a `verify` block, so the protocol has an analysis but no program.
    let source = "protocol P {
    group G = Ristretto255;
    role A { secret x = random(Scalar); let n = 2 * random(Scalar); }
    role B {}
    step ask { B { let c = random(Scalar); } B -> A: c; }
    step answer { A { let r = n + c * x; } A -> B: r; }
    verify A { assert random(Scalar) == r; }
    threat { sessions A = 2, B = 2; }
    goal secrecy A.x;
}
";
    let path =
        std::env::temp_dir().join(format!("milkybar-uncompilable-{}.mb", std::process::id()));
    std::fs::write(&path, source).unwrap();
    let (out, errors, code) = attack_env(&path, &[], false);
    let (json, json_code) = attack(&path, &["--json"]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!((code, json_code), (Some(2), Some(2)), "{out}{errors}");
    assert!(out.contains("  line 9: secrecy A.x  VIOLATED\n"), "{out}");
    let skipped = "\n      vm: replay skipped, the protocol does not compile (lowering failed: ";
    assert!(out.contains(skipped), "{out}");
    let kept = "); the AST verdict stands unconfirmed\n";
    assert!(out.contains(kept), "{out}");
    let reason = "\"vm_replay\":{\"isa\":\"vm-isa-2\",\"reason\":\"lowering failed: ";
    assert!(json.contains(reason), "{json}");
    assert!(json.contains("\"status\":\"skipped\"}"), "{json}");
}

#[test]
fn a_replay_mismatch_is_never_silent() {
    let path = example("goals/bad_nonce_reuse.mb");
    let (out, err, code) = attack_env(&path, &[], true);
    assert_eq!(code, Some(4));
    assert!(
        out.contains("  line 40: secrecy Prover.x  VIOLATED\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "\n      vm: NOT reproduced on vm-isa-2: forced by MILKYBAR_TEST_FORCE_VM_MISMATCH\n"
        ),
        "{out}"
    );
    let holds = |l: &str| l.starts_with("  line ") && l.ends_with("  HOLDS");
    assert!(!out.lines().any(holds), "{out}");
    let error =
        "error: 1 attack(s) NOT reproduced on vm-isa-2: the model and the implementation disagree";
    assert!(err.contains(error), "{err}");
    let (json, err, code) = attack_env(&path, &["--json"], true);
    assert_eq!(code, Some(4));
    assert!(json.contains("\"verdict\":\"VIOLATED\",\"vm_replay\":{\"isa\":\"vm-isa-2\",\"reason\":\"forced by MILKYBAR_TEST_FORCE_VM_MISMATCH\",\"status\":\"not_reproduced\"}"), "{json}");
    assert!(err.contains(error), "{err}");
    assert_eq!(attack_env(&path, &["--no-confirm-vm"], true).2, Some(2));
}

#[test]
fn a_primitive_attack_needs_its_vm_replay() {
    let path = example("primitives/psk_corrupt.mb");
    let verdicts = |out: &str| {
        out.lines()
            .filter(|l| l.trim_start().starts_with("line "))
            .map(|l| l.rsplit("  ").next().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    {
        let (out, code) = attack(&path, &[]);
        assert_eq!(code, Some(2), "{out}");
        assert_eq!(verdicts(&out), ["VIOLATED", "VIOLATED"], "{out}");
        assert_eq!(out.matches("vm: confirmed on vm-isa-").count(), 2, "{out}");
    }
    let (out, code) = attack(&path, &["--no-confirm-vm"]);
    assert_eq!(code, Some(3), "{out}");
    assert_eq!(verdicts(&out), ["UNKNOWN", "UNKNOWN"], "{out}");
    assert!(out.contains("the VM replay is off"), "{out}");
    let (out, err, code) = attack_env(&path, &[], true);
    assert_eq!(code, Some(4), "{out}{err}");
    assert_eq!(verdicts(&out), ["UNKNOWN", "UNKNOWN"], "{out}");
    assert!(out.contains("NOT reproduced"), "{out}");
}

#[test]
fn every_primitive_example_attack_is_confirmed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/primitives");
    let files: Vec<PathBuf> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    let confirmed: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .flat_map(|path| ["2"].map(|isa| (path, isa)))
            .map(|(path, isa)| {
                scope.spawn(move || {
                    let (out, _) = attack(path, &[]);
                    let attacks = out
                        .lines()
                        .filter(|l| l.starts_with("  line ") && l.ends_with("  VIOLATED"))
                        .count();
                    let ok = out
                        .matches(&format!("vm: confirmed on vm-isa-{isa}"))
                        .count();
                    assert_eq!(attacks, ok, "{} at vm-isa-{isa}:\n{out}", path.display());
                    ok
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert_eq!(confirmed, 13);
}
