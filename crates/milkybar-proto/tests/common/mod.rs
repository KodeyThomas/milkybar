#![allow(dead_code)]

pub mod events;
pub mod expected;
#[path = "../../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;
pub mod passing;
pub mod replay;
pub mod session;

use std::path::{Path, PathBuf};

use milkybar_core::ast::Protocol;
use milkybar_core::group::{Profile, twin};
use milkybar_core::runtime::OsRng;
use milkybar_core::span::Severity;
use milkybar_host::oracle::RunOptions;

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

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

pub fn sources() -> Vec<(String, String)> {
    let root = root();
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(old_text::legacy_form(&path)).unwrap();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            (name, source)
        })
        .collect()
}

fn runs(source: &str, profile: Profile) -> Option<Protocol> {
    let proto = milkybar_core::parser::parse_str(source).ok()?;
    let analysis = milkybar_core::analyzer::analyze(&proto);
    if analysis.iter().any(|d| d.severity == Severity::Error)
        || proto.group_profile().ok() != Some(profile)
    {
        return None;
    }
    match milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut OsRng) {
        Ok(r) if r.all_passed() => Some(proto),
        _ => None,
    }
}

pub fn runnable() -> Vec<(String, String, Protocol)> {
    sources()
        .into_iter()
        .filter_map(|(name, source)| Some((name, runs(&source, Profile::LEGACY)?, source)))
        .map(|(name, proto, source)| (name, source, proto))
        .collect()
}

pub fn secp256k1() -> Vec<(String, String, Protocol)> {
    let profile = Profile::SECP256K1;
    sources()
        .into_iter()
        .flat_map(|(name, source)| {
            let twin =
                runs(&source, Profile::LEGACY).and_then(|_| twin(&source, Profile::SECP256K1));
            [(name.clone(), source)]
                .into_iter()
                .chain(twin.map(|t| (format!("{name}@secp256k1"), t)))
        })
        .filter_map(|(name, source)| Some((name, runs(&source, profile)?, source)))
        .map(|(name, proto, source)| (name, source, proto))
        .collect()
}

pub fn checked() -> Vec<(String, String, Protocol)> {
    sources()
        .into_iter()
        .filter_map(|(name, source)| {
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            let asym = proto.prims.iter().any(|d| {
                use milkybar_core::ast::PrimKind::{Kem, Sig};
                (d.kind == Kem && d.scheme.name.starts_with("ml_kem"))
                    || (d.kind == Sig && d.scheme.name.starts_with("ecdsa"))
            });
            (!asym
                && !analysis
                    .iter()
                    .any(milkybar_core::span::Diagnostic::is_ill_formed))
            .then_some((name, source, proto))
        })
        .collect()
}

pub fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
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

pub fn programs() -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files: Vec<String> = std::fs::read_dir(root().join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .map(|f| format!("{dir}/{f}"))
            .collect();
        files.sort();
        out.extend(files.into_iter().map(|f| (f.clone(), vec![f])));
    }
    out
}
