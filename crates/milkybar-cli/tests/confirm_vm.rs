//! `milkybar attack --confirm-vm`: every `ATTACK` in `examples/goals` and `examples/heldout`, and
//! in their secp256k1 twins, is confirmed on the VM at both ISAs, and the flag changes no other
//! verdict line.

use std::path::{Path, PathBuf};
use std::process::Command;

use milkybar_core::group::{self, twin};

fn attack(path: &Path, flags: &[&str]) -> (String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .arg("attack")
        .arg(path)
        .args(flags)
        .output()
        .unwrap();
    (String::from_utf8(out.stdout).unwrap(), out.status.code())
}

/// The examples under `examples/goals` and `examples/heldout`, sorted.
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
    // 11 in examples/goals/expected.txt, 30 in examples/heldout/expected-ground-truth.txt.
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

/// Every `ATTACK` of `files` confirmed at `--isa 1` and `--isa 2`, every other verdict line
/// unchanged; the number confirmed.
fn confirm_all(files: &[PathBuf]) -> usize {
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|path| {
                scope.spawn(move || {
                    let (plain, plain_code) = attack(path, &[]);
                    let name = path.display();
                    let confirmed = ["1", "2"].map(|isa| {
                        let flags = ["--confirm-vm", "--profile", "default", "--isa", isa];
                        let (vm, vm_code) = attack(path, &flags);
                        assert_eq!(vm_code, plain_code, "{name} --isa {isa}");
                        confirmed_lines(&plain, &vm, isa, &name.to_string())
                    });
                    assert_eq!(confirmed[0], confirmed[1], "{name}");
                    confirmed[0]
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

/// The `ATTACK` lines of `plain` confirmed on `vm-isa-{isa}` in `vm`, and every other verdict
/// line the same; how many were confirmed.
fn confirmed_lines(plain: &str, vm: &str, isa: &str, name: &str) -> usize {
    let mut confirmed = 0;
    // Concrete values vary between runs: compare the verdict lines.
    let verdicts = |out: &str| -> Vec<String> {
        out.lines()
            .filter(|l| l.starts_with("  line "))
            .map(String::from)
            .collect()
    };
    for (p, v) in verdicts(plain).into_iter().zip(verdicts(vm)) {
        if p.ends_with("  ATTACK") {
            assert!(
                v.starts_with(&format!("{p}  confirmed on vm-isa-{isa} (artifact sha256=")),
                "{name}: {v}"
            );
            confirmed += 1;
        } else {
            assert_eq!(p, v, "{name}");
        }
    }
    assert_eq!(verdicts(plain).len(), verdicts(vm).len(), "{name}");
    confirmed
}

#[test]
fn profile_flags_need_confirm_vm() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/goals/schnorr.mb");
    assert_eq!(attack(&path, &["--profile", "default"]).1, Some(1));
    assert_eq!(
        attack(&path, &["--confirm-vm", "--profile", "x"]).1,
        Some(1)
    );
}
