//! `milkybar attack --confirm-vm`: every `ATTACK` in `examples/goals` and `examples/heldout`, and
//! in their secp256k1 twins, is confirmed on the VM, and the flag changes no other verdict line.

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

const SECP: &str = "Secp256k1 encoding sec1_compressed hash sha256;";

/// The protocol over secp256k1: each `= Ristretto255;` declaration becomes a secp256k1 one,
/// and a protocol without one gets the generator-less form.
fn twin(src: &str) -> String {
    if src.contains("= Ristretto255;") {
        return src.replace("= Ristretto255;", &format!("= {SECP}"));
    }
    let open = src
        .find("protocol")
        .and_then(|p| src[p..].find('{').map(|b| p + b + 1))
        .expect("a protocol");
    format!("{} group {SECP}{}", &src[..open], &src[open..])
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
    // 9 in examples/goals/expected.txt, 30 in examples/heldout/expected-ground-truth.txt.
    assert_eq!(confirm_all(&goals_and_heldout()), 39);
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
            std::fs::write(&out, twin(&std::fs::read_to_string(path).unwrap())).unwrap();
            out
        })
        .collect();
    let confirmed = confirm_all(&twins);
    std::fs::remove_dir_all(&dir).unwrap();
    println!("confirmed {confirmed} secp256k1 attacks on the VM");
    assert_eq!(confirmed, 39);
}

/// Every `ATTACK` of `files` confirmed, every other verdict line unchanged; the number confirmed.
fn confirm_all(files: &[PathBuf]) -> usize {
    std::thread::scope(|scope| {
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
    })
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
