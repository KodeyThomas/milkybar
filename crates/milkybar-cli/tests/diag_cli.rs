//! Piped diagnostics stay plain whatever `--color` says, and `milkybar explain`
//! reads the registry.

use std::process::{Command, Output};

fn milkybar(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .args(args)
        .output()
        .expect("run milkybar")
}

#[test]
fn piped_diagnostics_are_plain_under_every_color_flag() {
    let dir = std::env::temp_dir().join(format!("milkybar-diag-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bad.mb");
    std::fs::write(&file, "protocol P {\n  x = 1 ! 2\n}\n").unwrap();
    let path = file.to_str().unwrap();
    let plain = format!(
        "error[M0004]: unexpected character `!`\n  --> {path}:2:9\n   |\n 2 |   x = 1 ! 2\n   |         ^\n   = help: did you mean `!=`?\n"
    );
    for flags in [&[][..], &["--color", "always"], &["--color=never"]] {
        let out = milkybar(&[&["check", path], flags].concat());
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&out.stderr), plain, "{flags:?}");
    }
    assert_eq!(
        milkybar(&["check", path, "--color", "sometimes"])
            .status
            .code(),
        Some(1)
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn explain_prints_an_entry_and_rejects_the_rest() {
    for code in ["m0004", "L0401"] {
        assert_eq!(
            milkybar(&["explain", code]).status.code(),
            Some(0),
            "{code}"
        );
    }
    let out = milkybar(&["explain", "m0004"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("M0004: unexpected character\n\n"));
    for code in ["M9999", "L0413", "M0250", "X1"] {
        let out = milkybar(&["explain", code]);
        assert_eq!(out.status.code(), Some(1), "{code}");
        assert!(out.stdout.is_empty());
    }
}
