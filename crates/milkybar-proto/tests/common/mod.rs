//! The protocols under `examples/` (outside `examples/lang/`) that `milkybar run` accepts: no
//! static error, and every check passes on an honest run. The legacy group profile
//! (Ristretto255), and the secp256k1 twins of those examples with the ones in `examples/groups/`.
//! Each test binary uses a part of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

use milkybar_core::ast::Protocol;
use milkybar_core::group::Profile;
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

const SECP: &str = "Secp256k1 encoding sec1_compressed hash sha256;";

/// `(path relative to the repository, source)` of every example, sorted.
fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .map(|path| {
            let source = std::fs::read_to_string(&path).unwrap();
            let name = path.strip_prefix(&root).unwrap().display().to_string();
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

/// The runnable secp256k1 protocols: the twin of every legacy example (named `<path>@secp256k1`)
/// and the secp256k1 examples themselves.
pub fn secp256k1() -> Vec<(String, String, Protocol)> {
    let profile = milkybar_proto::SECP256K1.profile;
    sources()
        .into_iter()
        .flat_map(|(name, source)| {
            let twin = runs(&source, Profile::LEGACY).map(|_| twin(&source));
            [(name.clone(), source)]
                .into_iter()
                .chain(twin.map(|t| (format!("{name}@secp256k1"), t)))
        })
        .filter_map(|(name, source)| Some((name, runs(&source, profile)?, source)))
        .map(|(name, proto, source)| (name, source, proto))
        .collect()
}
