//! Compile a `.mb` root file with its imports (WS17 M4), and locate spans in the files it loaded.
//! `std/` paths resolve to the embedded `lib/lang`, any other import to a file on disk relative
//! to its importer. Only the root's `test` blocks are kept, and diagnostics name the module file
//! they fall in. A single-file program's output is unchanged: the root starts at offset 0.
//! `--bundle NAME` loads the root after the files of a `lib/lang/bundles.txt` line, as a
//! transitional bundle (WS17 M5).

use std::{fs, process};

use milkybar_lang::{SourceMap, Span, ir, module, stdlib};

/// The `--bundle` flag's value; exits 2 without one.
pub(crate) fn bundle_flag(value: Option<&String>) -> String {
    value.cloned().unwrap_or_else(|| {
        eprintln!("error: --bundle needs a lib/lang/bundles.txt bundle name");
        process::exit(2);
    })
}

/// The root's program and the files it was loaded from. With `bundle`, the root comes after
/// that bundle's files, from the embedded `lib/lang`, except its last when the root has that
/// file name: `lib/lang/ed25519_sig.mb --bundle Ed25519` runs the bundle as written.
pub(crate) fn compile(path: &str, bundle: Option<&str>) -> (ir::Program, SourceMap) {
    let line: Vec<String> = match bundle.map(|b| (b, stdlib::bundle(b))) {
        None => Vec::new(),
        Some((_, Some(mut files))) => {
            let name = path.rsplit('/').next().unwrap_or(path);
            if files.last() == Some(&name) {
                files.pop();
            }
            files.iter().map(|f| format!("std/{f}")).collect()
        }
        Some((b, None)) => {
            eprintln!("error: no bundle `{b}` in lib/lang/bundles.txt");
            process::exit(2);
        }
    };
    let line: Vec<&str> = line.iter().map(String::as_str).collect();
    let text = crate::read_source(path);
    // A root under a local `std/` directory is a disk file, not the standard library.
    let root = match path.starts_with("std/") {
        true => format!("./{path}"),
        false => path.to_string(),
    };
    let loaded = milkybar_lang::compile_bundle(&line, &root, |p| match p {
        _ if p == root => Some(text.clone()),
        _ if p.starts_with("std/") => module::std_file(p),
        _ => fs::read_to_string(p).ok(),
    });
    for w in &loaded.warnings {
        eprint!("{}", loaded.sources.render(w));
    }
    match loaded.program {
        Ok(program) => (program, loaded.sources),
        Err(diags) => {
            for d in &diags {
                eprint!("{}", loaded.sources.render(d));
            }
            eprintln!("\n{} error(s)", diags.len());
            process::exit(1);
        }
    }
}

/// Where a span starts: its 1-indexed line and column, its file's text, and the file's path
/// unless it is the root.
pub(crate) struct Site<'a> {
    pub line: usize,
    pub col: usize,
    pub text: &'a str,
    pub module: Option<&'a str>,
}

impl Site<'_> {
    /// `L`, or `L in PATH` outside the root.
    pub fn line(&self) -> String {
        match self.module {
            None => self.line.to_string(),
            Some(path) => format!("{} in {path}", self.line),
        }
    }

    /// The line's text, trimmed.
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
