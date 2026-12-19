//! Module syntax (WS17 M2): `pub` is accepted and changes nothing, and every
//! import is L0440 until the loader lands in M3.

use milkybar_lang::{compile, pretty_program};

fn errors(src: &str) -> String {
    match compile(src) {
        Ok(_) => panic!("expected a compile error for:\n{src}"),
        Err(diags) => diags
            .iter()
            .map(|d| d.render("<src>", src))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

#[test]
fn pub_changes_nothing() {
    // `pub ` and four spaces are the same width, so the spans agree too.
    let items = [
        "struct P { x: u8 }",
        "const K: u8 = 1;",
        "table T: [u8; 1] = [2];",
        "fn f(p: P) -> u8 { return p.x + K + T[0]; }",
    ];
    let print = |prefix: &str| {
        let src: Vec<_> = items.iter().map(|i| format!("{prefix}{i}")).collect();
        pretty_program(&compile(&src.join("\n")).expect("checks"))
    };
    assert_eq!(print("pub "), print("    "));
}

#[test]
fn every_import_is_l0440() {
    let src = "import \"std/ed25519.mb\" as ed;\nimport \"a.mb\" as a;\n\
               fn f() -> u8 { return 1; }";
    let err = errors(src);
    assert_eq!(err.matches("error[L0440]").count(), 2, "{err}");
    assert!(
        err.contains("import not found: \"std/ed25519.mb\""),
        "{err}"
    );
}

#[test]
fn paths_do_not_resolve_yet() {
    for src in [
        "fn f() -> u8 { return ed::g(); }",
        "fn f() -> u8 { return ed::K; }",
        "fn f(p: ed::P) -> u8 { return 1; }",
        "fn f() -> u8 { let p = ed::P { x: 1 }; return 1; }",
    ] {
        errors(src);
    }
}
