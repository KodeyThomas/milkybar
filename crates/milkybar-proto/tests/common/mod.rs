//! The protocols under `examples/` (outside `examples/lang/`) that `milkybar run` accepts: no
//! static error, and every check passes on an honest run. Only the legacy group profile
//! (Ristretto255), the one the generator supports; `examples/groups/` holds the others.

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

/// `(path relative to the repository, source, protocol)` for every runnable example, sorted.
pub fn runnable() -> Vec<(String, String, Protocol)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let Ok(proto) = milkybar_core::parser::parse_str(&source) else {
            continue;
        };
        let analysis = milkybar_core::analyzer::analyze(&proto);
        if analysis.iter().any(|d| d.severity == Severity::Error)
            || proto.group_profile().ok() != Some(Profile::LEGACY)
        {
            continue;
        }
        match milkybar_core::runtime::run(&proto, &RunOptions::default(), &mut OsRng) {
            Ok(r) if r.all_passed() => {}
            _ => continue,
        }
        let name = path.strip_prefix(&root).unwrap().display().to_string();
        out.push((name, source, proto));
    }
    out
}
