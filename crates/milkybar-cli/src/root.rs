use std::fs;
use std::io::{self, Read as _};

use milkybar_lang::{SourceMap, Span, module};

pub(crate) const STDIN_DISPLAY: &str = "<stdin>";

pub(crate) fn read_input(
    path: &str,
    stdin_filename: Option<&str>,
) -> Result<(String, String), String> {
    if path == "-" {
        let display = stdin_filename.unwrap_or(STDIN_DISPLAY).to_string();
        let mut text = String::new();
        io::stdin()
            .read_to_string(&mut text)
            .map_err(|err| format!("failed to read {display}: {err}"))?;
        Ok((display, text))
    } else {
        let text =
            fs::read_to_string(path).map_err(|err| format!("failed to read {path}: {err}"))?;
        Ok((path.to_string(), text))
    }
}

pub(crate) fn logical_root(display: String) -> String {
    if display.starts_with("std/") {
        format!("./{display}")
    } else {
        display
    }
}

pub(crate) fn module_text(root: &str, text: &str, path: &str) -> Option<String> {
    if path == root {
        Some(text.to_string())
    } else if path.starts_with("std/") {
        module::std_file(path)
    } else {
        fs::read_to_string(path).ok()
    }
}

pub(crate) struct Site<'a> {
    pub line: usize,
    pub col: usize,
    pub text: &'a str,
    pub module: Option<&'a str>,
}

impl Site<'_> {
    pub fn line(&self) -> String {
        match self.module {
            None => self.line.to_string(),
            Some(path) => format!("{} in {path}", self.line),
        }
    }

    pub fn source_line(&self) -> &str {
        self.text.lines().nth(self.line - 1).unwrap_or("").trim()
    }
}

pub(crate) fn site(sources: &SourceMap, span: Span) -> Site<'_> {
    let (start, path, text) = sources.file(span.start);
    let (line, col) = sources.line_col(span.start);
    Site {
        line,
        col,
        text,
        module: (start != 0).then_some(path),
    }
}
