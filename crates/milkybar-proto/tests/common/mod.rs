//! The protocols under `examples/` (outside `examples/lang/`) that `milkybar run` accepts: no
//! static error, and every check passes on an honest run. The legacy group profile
//! (Ristretto255), and the secp256k1 twins of those examples with the ones in `examples/groups/`.
//! Each test binary uses a part of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use milkybar_core::ast::Protocol;
use milkybar_core::group::{Profile, twin};
use milkybar_core::runtime::{OsRng, RunOptions};
use milkybar_core::span::Severity;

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

/// `(path relative to the repository, source)` of every example, sorted.
pub fn sources() -> Vec<(String, String)> {
    let root = root();
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).unwrap();
            let name = path.strip_prefix(root).unwrap().display().to_string();
            (name, source)
        })
        .collect()
}

/// The protocol, if it has `profile`, no static error and passes every check honestly.
fn runs(source: &str, profile: Profile) -> Option<Protocol> {
    let proto = milkybar_core::parser::parse_str(source).ok()?;
    let analysis = milkybar_core::analyzer::analyze(&proto);
    if analysis.iter().any(|d| d.severity == Severity::Error)
        || proto.group_profile().ok() != Some(profile)
    {
        return None;
    }
    match milkybar_core::runtime::run(&proto, &RunOptions::default(), &mut OsRng) {
        Ok(r) if r.all_passed() => Some(proto),
        _ => None,
    }
}

/// `(path relative to the repository, source, protocol)` for every runnable legacy example.
pub fn runnable() -> Vec<(String, String, Protocol)> {
    sources()
        .into_iter()
        .filter_map(|(name, source)| Some((name, runs(&source, Profile::LEGACY)?, source)))
        .map(|(name, proto, source)| (name, source, proto))
        .collect()
}

/// The runnable secp256k1 protocols: the twin of every legacy example (named `<path>@secp256k1`)
/// and the secp256k1 examples themselves.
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

/// `(path relative to the repository, source, protocol)` for every example that parses with no
/// ill-formed error, discipline errors and failing honest runs included: what `attack` compiles.
pub fn checked() -> Vec<(String, String, Protocol)> {
    sources()
        .into_iter()
        .filter_map(|(name, source)| {
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            (!analysis.iter().any(|d| d.is_ill_formed())).then_some((name, source, proto))
        })
        .collect()
}

pub fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// Concatenated program files, all but the last without their `test` blocks.
pub fn bundle(files: &[String]) -> String {
    let last = files.len() - 1;
    files
        .iter()
        .enumerate()
        .map(|(i, file)| {
            let text = std::fs::read_to_string(root().join(file)).unwrap();
            if i < last {
                milkybar_lang::stdlib::strip_tests(&text)
            } else {
                text.lines().map(|l| format!("{l}\n")).collect()
            }
        })
        .collect()
}

/// The programs `scripts/check-lower-libs.sh` runs: each library that is not the tail of a
/// bundle, each `examples/lang` program, and each bundle in `lib/lang/bundles.txt`.
pub fn programs() -> Vec<(String, Vec<String>)> {
    let bundles: Vec<(&str, Vec<String>)> = milkybar_lang::stdlib::bundles()
        .map(|(name, files)| {
            (
                name,
                files.iter().map(|f| format!("lib/lang/{f}")).collect(),
            )
        })
        .collect();
    let mut out = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files: Vec<String> = std::fs::read_dir(root().join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .map(|f| format!("{dir}/{f}"))
            .collect();
        files.sort();
        let tail = |f: &String| bundles.iter().any(|(_, b)| b.last() == Some(f));
        out.extend(
            files
                .into_iter()
                .filter(|f| !tail(f))
                .map(|f| (f.clone(), vec![f])),
        );
    }
    out.extend(
        bundles
            .into_iter()
            .map(|(n, files)| (format!("bundle {n}"), files)),
    );
    out
}
