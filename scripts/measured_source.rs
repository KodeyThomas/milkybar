//! How the measurement scripts read a program that is a single text.

use milkybar_lang::ir::Program;
use milkybar_lang::{Diagnostic, module, preview};

/// The program that the unified frontend reads from `source`, whose imports are library modules.
pub fn compile(source: &str) -> Result<Program, Vec<Diagnostic>> {
    let loaded = preview::check(module::SOURCE, |path| match path {
        module::SOURCE => Some(source.to_string()),
        _ => module::std_file(path),
    });
    loaded.checked.map(|checked| checked.program)
}
