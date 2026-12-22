use std::process::ExitCode;

use milkybar_convert::{Error, convert};
use milkybar_core::span::Span;

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: milkybar-convert FILE.mb");
        return ExitCode::FAILURE;
    };
    let source = match std::fs::read_to_string(&path) {
        Ok(source) => source,
        Err(error) => {
            eprintln!("{path}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let report = |span: Span, message: &str| {
        let (line, column) = span.line_col(&source);
        eprintln!("{path}:{line}:{column}: {message}");
    };
    match convert(&source) {
        Ok(text) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(Error::Source(diagnostics)) => {
            for d in &diagnostics {
                report(d.span, &d.message);
            }
        }
        Err(Error::Unconvertible(u)) => report(u.span, &u.to_string()),
    }
    ExitCode::FAILURE
}
