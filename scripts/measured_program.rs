//! How the measurement scripts read a protocol. They measure the roles that `milkybar scan` replays.

use std::path::Path;

use milkybar_lang::{module, preview};
use milkybar_proto::plan::Program;

/// A module of the library by its import path, or a file by its path below `root`.
pub fn read(root: &Path, path: &str) -> Option<String> {
    module::std_file(path).or_else(|| std::fs::read_to_string(root.join(path)).ok())
}

/// The program of the file `name` below `root`, also if it leaks a secret or draws inside a larger
/// expression, or the message of its first error.
pub fn load(root: &Path, name: &str) -> Result<Program, String> {
    let mut loaded = preview::check(name, |path| read(root, path));
    let misplaced = loaded.with_misplaced_draws.take();
    let checked = match (loaded.checked, misplaced) {
        (Ok(checked), _) | (Err(_), Some(checked)) => checked,
        (Err(errors), None) => return Err(errors[0].message.clone()),
    };
    Program::with_leaks(name, loaded.sources, checked)
        .map_err(|rejected| rejected.diagnostics[0].message.clone())
}
