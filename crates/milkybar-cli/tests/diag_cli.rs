mod common;

use common::milkybar;

#[test]
fn piped_diagnostics_are_plain_under_every_color_flag() {
    let dir = std::env::temp_dir().join(format!("milkybar-diag-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bad.mb");
    std::fs::write(
        &file,
        "fn f(k: secret u8) -> u8 {\n  if k == 1 { return 1; }\n  return 2;\n}\n",
    )
    .unwrap();
    let path = file.to_str().unwrap();
    let plain = format!(
        "error[L0401]: the `if` condition depends on a secret\n  --> {path}:2:6\n   |\n 2 |   if k == 1 {{ return 1; }}\n   |      ^^^^^^\n   = note: the branch makes control flow and gas depend on the secret\n   = help: select with masks, or `declassify(cond, \"reason\")` if this bit may be public\n"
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
    let explained = |code: &str| {
        let out = milkybar(&["explain", code]);
        assert_eq!(out.status.code(), Some(0), "{code}");
        String::from_utf8(out.stdout).unwrap()
    };
    let replaced = explained("m0002");
    assert!(
        replaced.starts_with("M0002: unterminated string literal\n\nA string literal opened"),
        "{replaced}"
    );
    assert!(
        replaced.ends_with(
            "\n\nRetired: no command reports this code any more. The code for this mistake is now `L0001`.\n"
        ),
        "{replaced}"
    );
    let split = explained("M0220");
    assert!(
        split.contains("\n\nRetired: no command reports this code any more. No single code"),
        "{split}"
    );
    assert!(!explained("L0001").contains("Retired"));
    for code in ["M9999", "L0413", "M0250", "X1"] {
        let out = milkybar(&["explain", code]);
        assert_eq!(out.status.code(), Some(1), "{code}");
        assert!(out.stdout.is_empty());
    }
}
