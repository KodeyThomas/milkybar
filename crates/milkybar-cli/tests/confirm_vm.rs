//! `milkybar attack --confirm-vm`: every `ATTACK` in `examples/goals` and `examples/heldout` is
//! confirmed on the VM, and the flag changes no other verdict line.

use std::path::{Path, PathBuf};
use std::process::Command;

fn attack(path: &Path, flags: &[&str]) -> (String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .arg("attack")
        .arg(path)
        .args(flags)
        .output()
        .unwrap();
    (String::from_utf8(out.stdout).unwrap(), out.status.code())
}

#[test]
fn every_example_attack_is_confirmed_on_the_vm() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut files: Vec<PathBuf> = ["goals", "heldout"]
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).unwrap())
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    files.sort();
    let confirmed: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|path| {
                scope.spawn(move || {
                    let (plain, plain_code) = attack(path, &[]);
                    let (vm, vm_code) = attack(path, &["--confirm-vm", "--profile", "default"]);
                    let name = path.display();
                    assert_eq!(vm_code, plain_code, "{name}");
                    let mut confirmed = 0;
                    // Concrete values vary between runs: compare the verdict lines.
                    let verdicts = |out: &str| -> Vec<String> {
                        out.lines()
                            .filter(|l| l.starts_with("  line "))
                            .map(String::from)
                            .collect()
                    };
                    for (p, v) in verdicts(&plain).into_iter().zip(verdicts(&vm)) {
                        if p.ends_with("  ATTACK") {
                            assert!(
                                v.starts_with(&format!(
                                    "{p}  confirmed on vm-isa-1 (artifact sha256="
                                )),
                                "{name}: {v}"
                            );
                            confirmed += 1;
                        } else {
                            assert_eq!(p, v, "{name}");
                        }
                    }
                    assert_eq!(verdicts(&plain).len(), verdicts(&vm).len(), "{name}");
                    confirmed
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    // 9 in examples/goals/expected.txt, 30 in examples/heldout/expected-ground-truth.txt.
    assert_eq!(confirmed, 39);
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
