use std::io::{self, Read as _};
use std::{fs, process};

use milkybar_lang::{Loaded, SourceMap, Span, ir, module};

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

pub(crate) fn load_source(
    path: &str,
    stdin_filename: Option<&str>,
    max_integer_bits: u64,
) -> Result<(String, String, Loaded), i32> {
    let (display, text) = read_input(path, stdin_filename).map_err(|msg| {
        eprintln!("error: {msg}");
        1
    })?;
    let root = logical_root(display);
    let loaded =
        milkybar_lang::compile_within(&root, max_integer_bits, |p| module_text(&root, &text, p));
    Ok((root, text, loaded))
}

pub(crate) fn try_compile(
    path: &str,
    max_integer_bits: u64,
) -> Result<(ir::Program, SourceMap), i32> {
    let (_, _, loaded) = load_source(path, None, max_integer_bits)?;
    for w in &loaded.warnings {
        eprint!("{}", crate::diag::render_lang(w, &loaded.sources));
    }
    match loaded.program {
        Ok(program) => Ok((program, loaded.sources)),
        Err(diags) => {
            for d in &diags {
                eprint!("{}", crate::diag::render_lang(d, &loaded.sources));
            }
            eprintln!("\n{} error(s)", diags.len());
            Err(1)
        }
    }
}

pub(crate) fn compile(path: &str, max_integer_bits: u64) -> (ir::Program, SourceMap) {
    try_compile(path, max_integer_bits).unwrap_or_else(|code| process::exit(code))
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
    let at = span.start - start;
    let (line, col) = Span::new(at, at).line_col(text);
    Site {
        line,
        col,
        text,
        module: (start != 0).then_some(path),
    }
}
