//! `milkybar lang audit` prints the golden lists of `milkybar-lang/tests/audit` byte for byte
//! (WS14 M3), and rejects a bad `--secret`.

use std::path::Path;
use std::process::{Command, Output};

fn audit(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib/lang"))
        .args(["lang", "audit"])
        .args(args)
        .output()
        .expect("run milkybar")
}

#[test]
fn the_cli_reproduces_each_golden_list_from_its_header() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../milkybar-lang/tests/audit");
    for name in ["ed25519", "mb_secp256k1", "keccak"] {
        let golden = std::fs::read_to_string(dir.join(format!("{name}.txt"))).unwrap();
        let header = golden
            .lines()
            .next()
            .unwrap()
            .strip_prefix("audit: ")
            .unwrap();
        let out = audit(&header.split(' ').collect::<Vec<_>>());
        assert_eq!(out.status.code(), Some(0), "{name}");
        assert_eq!(String::from_utf8(out.stdout).unwrap(), golden, "{name}");
    }
}

#[test]
fn bad_arguments_fail() {
    let out = audit(&["prims.mb", "--secret", "nope.k"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no function `nope`"));
    assert_eq!(
        audit(&["prims.mb", "--secret", "nodot"]).status.code(),
        Some(2)
    );
    assert_eq!(audit(&["--bogus"]).status.code(), Some(2));
    assert_eq!(audit(&[]).status.code(), Some(2));
}
