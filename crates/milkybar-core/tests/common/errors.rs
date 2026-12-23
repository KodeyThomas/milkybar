//! Saved errors of a source that the legacy parser refuses, as text. Each has a line with its code,
//! its span and its message, and then a line that starts with `help: ` if it has a help.

use super::span::{Diagnostic, Span};

pub fn read(text: &'static str) -> Vec<Diagnostic> {
    let mut errors: Vec<Diagnostic> = Vec::new();
    for line in text.lines() {
        if let Some(help) = line.strip_prefix("help: ") {
            let error = errors.last_mut().expect("an error before its help");
            error.help = Some(help.to_string());
            continue;
        }
        let (code, rest) = line.split_once(' ').expect("a code");
        let (span, message) = rest.split_once(' ').expect("a message");
        let (start, end) = span.split_once(':').expect("a span");
        let [start, end] = [start, end].map(|at| at.parse().expect("an offset"));
        errors.push(Diagnostic::error(code, message, Span::new(start, end)));
    }
    errors
}
