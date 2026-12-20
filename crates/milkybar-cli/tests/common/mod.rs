//! Helpers shared by the CLI tests.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// The repository root directory.
#[allow(dead_code)]
pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root")
}

/// Runs the `milkybar` binary in `dir` with `args`.
#[allow(dead_code)]
pub fn run_in(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run milkybar")
}

/// Runs the `milkybar` binary in the repository root with `args`.
#[allow(dead_code)]
pub fn run_at_repo_root(args: &[&str]) -> Output {
    run_in(&repo_root(), args)
}

/// Runs the `milkybar` binary in the caller's working directory with `args`.
#[allow(dead_code)]
pub fn milkybar(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .args(args)
        .output()
        .expect("run milkybar")
}

/// Concatenated stdout and stderr, decoded lossily.
#[allow(dead_code)]
pub fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A fresh path in the system temp dir, unique to this process and moment:
/// `milkybar-{prefix}-{pid}-{name}-{nanos}`.
#[allow(dead_code)]
pub fn temp_path(prefix: &str, name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "milkybar-{prefix}-{}-{name}-{nanos}",
        std::process::id()
    ))
}
