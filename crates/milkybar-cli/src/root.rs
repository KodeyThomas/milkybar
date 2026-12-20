//! Compile a `.mb` root file with its imports (WS17 M4), and locate spans in the files it loaded.
//! `std/` paths resolve to the embedded `lib/lang`, any other import to a file on disk relative
//! to its importer. Only the root's `test` blocks are kept, and diagnostics name the module file
//! they fall in. A single-file program's output is unchanged: the root starts at offset 0.
//! `--bundle NAME` loads the root after the files of a `lib/lang/bundles.txt` line, as a
//! transitional bundle (WS17 M5).

use std::io::{self, Read as _};
use std::{fs, process};

use milkybar_lang::{Loaded, SourceMap, Span, ir, module, stdlib};

/// Display path for unnamed stdin (`-`).
pub(crate) const STDIN_DISPLAY: &str = "<stdin>";

/// Read source text from disk, or from stdin when `path == "-"`.
/// Returns `(display_path, text)`. A literal `"./-"` still reads from disk.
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

/// Validate `--bundle NAME` against the embedded `lib/lang/bundles.txt` and return the bundle's
/// `std/...` file list relative to `display_path`.
fn bundle_files(display_path: &str, bundle: Option<&str>) -> Result<Vec<String>, i32> {
    match resolve_bundle(bundle) {
        Ok(None) => Ok(Vec::new()),
        Ok(Some(mut files)) => {
            let name = display_path.rsplit('/').next().unwrap_or(display_path);
            if files.last() == Some(&name) {
                files.pop();
            }
            Ok(files.iter().map(|f| format!("std/{f}")).collect())
        }
        Err(()) => Err(2),
    }
}

/// Load and compile a `.mb` root file (or buffered stdin text when `path == "-"`), without
/// printing any diagnostics. Returns `(root_path, source_text, loaded)`.
pub(crate) fn load_source(
    path: &str,
    stdin_filename: Option<&str>,
    bundle: Option<&str>,
) -> Result<(String, String, Loaded), i32> {
    let display_for_bundle = if path == "-" {
        stdin_filename.unwrap_or(STDIN_DISPLAY)
    } else {
        path
    };
    let line = bundle_files(display_for_bundle, bundle)?;
    let (display, text) = read_input(path, stdin_filename).map_err(|msg| {
        eprintln!("error: {msg}");
        1
    })?;
    let line: Vec<&str> = line.iter().map(String::as_str).collect();
    // A root under a local `std/` directory is a disk file, not the standard library.
    let root = match display.starts_with("std/") {
        true => format!("./{display}"),
        false => display,
    };
    let loaded = milkybar_lang::compile_bundle(&line, &root, |p| match p {
        _ if p == root => Some(text.clone()),
        _ if p.starts_with("std/") => module::std_file(p),
        _ => fs::read_to_string(p).ok(),
    });
    Ok((root, text, loaded))
}

/// Validate `--bundle NAME` against the embedded `lib/lang/bundles.txt`, printing an error on
/// stderr if the bundle does not exist.
pub(crate) fn resolve_bundle(bundle: Option<&str>) -> Result<Option<Vec<&'static str>>, ()> {
    let Some(b) = bundle else {
        return Ok(None);
    };
    stdlib::bundle(b).map(Some).ok_or_else(|| {
        eprintln!("error: no bundle `{b}` in lib/lang/bundles.txt");
    })
}

/// Fallibly compile a `.mb` root file with its imports (and optional transitional bundle).
/// Diagnostics are emitted to stderr; returns `Err(2)` for an unknown bundle and `Err(1)` for
/// a read or compile failure.
pub(crate) fn try_compile(
    path: &str,
    bundle: Option<&str>,
) -> Result<(ir::Program, SourceMap), i32> {
    let (_, _, loaded) = load_source(path, None, bundle)?;
    for w in &loaded.warnings {
        eprint!("{}", loaded.sources.render(w));
    }
    match loaded.program {
        Ok(program) => Ok((program, loaded.sources)),
        Err(diags) => {
            for d in &diags {
                eprint!("{}", loaded.sources.render(d));
            }
            eprintln!("\n{} error(s)", diags.len());
            Err(1)
        }
    }
}

/// The root's program and the files it was loaded from. With `bundle`, the root comes after
/// that bundle's files, from the embedded `lib/lang`, except its last when the root has that
/// file name: `lib/lang/mb_secp256k1.mb --bundle Protocol-secp256k1` runs the bundle as written.
pub(crate) fn compile(path: &str, bundle: Option<&str>) -> (ir::Program, SourceMap) {
    try_compile(path, bundle).unwrap_or_else(|code| process::exit(code))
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
