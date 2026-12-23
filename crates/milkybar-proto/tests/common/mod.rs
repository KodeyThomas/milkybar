#![allow(dead_code)]

pub mod events;
pub mod expected;
pub mod passing;
pub mod replay;
pub mod session;

use std::path::Path;

pub const APPROVAL: &str = r#"fn accepted(enabled: bool) -> bool {
    return enabled;
}

protocol Approval {
    role Client {}
    role Server {}

    step submit {
        Client { let enabled = true; }
        Client -> Server: enabled;
        Server { let ok = accepted(enabled); }
    }

    verify Server { assert ok; }
}

test "enabled requests pass" {
    assert(accepted(true));
}
"#;

pub const RULES: &str = r#"pub fn accepted(enabled: bool) -> bool {
    return enabled;
}

test "library self check" {
    assert(accepted(true));
}
"#;

pub fn imported() -> String {
    let (_, rest) = APPROVAL.split_once("}\n").unwrap();
    format!("import \"rules.mb\" as rules;\n{rest}").replace("accepted(", "rules::accepted(")
}

pub fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// A module of the library by its import path, or a file by its path in the repository.
pub fn file(path: &str) -> Option<String> {
    milkybar_lang::module::std_file(path)
        .or_else(|| std::fs::read_to_string(root().join(path)).ok())
}

pub fn bundle(files: &[String]) -> (milkybar_lang::ir::Program, String) {
    let last = files.last().unwrap();
    let loaded = milkybar_lang::compile_root(last, |p| match p.starts_with("std/") {
        true => milkybar_lang::module::std_file(p),
        false => std::fs::read_to_string(root().join(p)).ok(),
    });
    let mut text = String::new();
    for _ in loaded.sources.paths() {
        let (_, _, t) = loaded.sources.file(text.len());
        text += t;
        text.push('\n');
    }
    (loaded.program.expect("compiles"), text)
}

pub fn programs() -> Vec<String> {
    let mut out = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files: Vec<String> = std::fs::read_dir(root().join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .map(|f| format!("{dir}/{f}"))
            .collect();
        files.sort();
        out.extend(files);
    }
    out
}
