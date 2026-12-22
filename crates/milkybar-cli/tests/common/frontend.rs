use milkybar_lang::{Diagnostic, codes, module, preview};
use milkybar_proto::plan::{self, Program};
use milkybar_source::Stage;

use crate::common::repo_root;

pub fn waits_for_scan(text: &str) -> bool {
    let tokens = milkybar_core::lexer::lex(text).ok();
    let parsed = tokens.and_then(|t| milkybar_core::parser::parse_raw(&t).ok());
    parsed.is_some_and(|p| p.threat.is_some() || !p.goals.is_empty())
}

pub type Settled = Result<Program, Vec<Diagnostic>>;

/// Whether the unified frontend accepts `text`, or the syntax or feature that it lacks.
pub fn settle(path: &str, text: &str) -> Result<Settled, Diagnostic> {
    let source = |wanted: &str| match wanted.strip_prefix("std/") {
        _ if wanted == path => Some(text.to_string()),
        Some(_) => module::std_file(wanted),
        None => std::fs::read_to_string(repo_root().join(wanted)).ok(),
    };
    let loaded = preview::check(path, source);
    let lacks = |d: &Diagnostic, stage| stage == Stage::Parse || d.code == codes::UNSUPPORTED;
    if let Err(errors) = &loaded.checked {
        let missing = errors.iter().find(|d| lacks(d, loaded.stage(d)));
        return match missing {
            Some(missing) => Err(missing.clone()),
            None => Ok(Err(errors.clone())),
        };
    }
    let settled = (plan::compile(path, source).map_err(|rejected| rejected.diagnostics)).and_then(
        |program| match program.direct().map(drop) {
            Err(errors) if unavailable(&program).is_none() => Err(errors),
            _ => Ok(program),
        },
    );
    match settled {
        Err(errors) if errors.iter().any(|d| lacks(d, Stage::Lower)) => {
            let missing = errors.into_iter().find(|d| lacks(d, Stage::Lower));
            Err(missing.expect("an error that names what is missing"))
        }
        settled => Ok(settled),
    }
}

/// The scheme without an implementation for the VM that keeps a valid protocol from being built.
pub fn unavailable(program: &Program) -> Option<Diagnostic> {
    let refused = program.direct().err()?;
    refused
        .into_iter()
        .find(|d| d.code == codes::NOT_COMPILABLE)
}
