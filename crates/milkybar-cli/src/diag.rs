//! Diagnostics for a terminal, `--color` and `milkybar explain`.
//!
//! On a terminal a diagnostic is drawn by `annotate-snippets`, with its code
//! and, by `--color` and `NO_COLOR`, in color. Anywhere else (a pipe, a file,
//! a test) it is the plain text of [`Diagnostic::render`]: `error[CODE]: `,
//! the message, and the source line with carets. Outside a UTF-8 locale the
//! snippet's message and help are folded to ASCII ([`ascii`]); the source line
//! is shown as is.

use std::borrow::Cow;
use std::process;
use std::sync::OnceLock;

use annotate_snippets::{AnnotationKind, Level, Renderer, Snippet};
use milkybar_core::codes;
use milkybar_core::span::{Diagnostic, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Color {
    Auto,
    Always,
    Never,
}

impl Color {
    /// Parses `--color`'s value: `auto`, `always`, or `never`.
    pub fn parse(raw: &str) -> Option<Color> {
        match raw {
            "auto" => Some(Color::Auto),
            "always" => Some(Color::Always),
            "never" => Some(Color::Never),
            _ => None,
        }
    }
}

static COLOR: OnceLock<Color> = OnceLock::new();

/// Records the `--color` setting parsed by `flags`.
pub fn set_color(color: Color) {
    let _ = COLOR.set(color);
}

/// Whether to color terminal output: `--color always|never`, else unless
/// `NO_COLOR` is set and non-empty.
pub fn use_color() -> bool {
    match COLOR.get().copied().unwrap_or(Color::Auto) {
        Color::Always => true,
        Color::Never => false,
        Color::Auto => std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
    }
}

/// `d` as text for stderr: a snippet on a terminal, else the plain rendering.
pub fn render(d: &Diagnostic, path: &str, source: &str) -> String {
    if crate::tty::stderr_is_tty() {
        snippet(d, path, source, use_color(), crate::tty::unicode())
    } else {
        d.render(path, source)
    }
}

fn snippet(d: &Diagnostic, path: &str, source: &str, color: bool, unicode: bool) -> String {
    let text = |s: &'_ str| {
        if unicode {
            s.to_string()
        } else {
            ascii(s).into_owned()
        }
    };
    let (message, help) = (text(&d.message), d.help.as_deref().map(text));
    let start = floor_char_boundary(source, d.span.start);
    let end = floor_char_boundary(source, d.span.end).max(start);
    let level = match d.severity {
        Severity::Error => Level::ERROR,
        Severity::Warning => Level::WARNING,
    };
    let title = level.primary_title(message.as_str()).id(d.code);
    let mut group = title.element(
        Snippet::source(source)
            .path(path)
            .annotation(AnnotationKind::Primary.span(start..end)),
    );
    if let Some(help) = &help {
        group = group.element(Level::HELP.message(help.as_str()));
    }
    let explain = format!("`milkybar explain {}` says more", d.code);
    group = group.element(Level::NOTE.message(explain.as_str()));
    let renderer = if color {
        Renderer::styled()
    } else {
        Renderer::plain()
    };
    format!("{}\n", renderer.render(&[group]))
}

/// `s` in ASCII, for a terminal whose locale is not UTF-8: the punctuation the
/// diagnostics use is spelled out (`—` as `--`, `≥` as `>=`), anything else is `?`.
pub fn ascii(s: &str) -> Cow<'_, str> {
    if s.is_ascii() {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            c if c.is_ascii() => out.push(c),
            '—' => out.push_str("--"),
            '–' | '‐' | '−' => out.push('-'),
            '‘' | '’' => out.push('\''),
            '“' | '”' => out.push('"'),
            '…' => out.push_str("..."),
            '→' => out.push_str("->"),
            '≥' => out.push_str(">="),
            '≤' => out.push_str("<="),
            '≠' => out.push_str("!="),
            '×' | '·' => out.push('*'),
            '²' => out.push_str("^2"),
            '³' => out.push_str("^3"),
            _ => out.push('?'),
        }
    }
    Cow::Owned(out)
}

fn floor_char_boundary(s: &str, i: usize) -> usize {
    (0..=i.min(s.len()))
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0)
}

/// Strong-evidence check that a failed protocol parse is actually a Milkybar implementation file.
pub fn looks_like_lang(source: &str) -> bool {
    let Ok(tokens) = milkybar_lang::lexer::lex(source) else {
        return false;
    };
    let Ok(prog) = milkybar_lang::parser::parse(&tokens) else {
        return false;
    };
    !prog.fields.is_empty()
        || !prog.imports.is_empty()
        || !prog.structs.is_empty()
        || !prog.consts.is_empty()
        || !prog.funcs.is_empty()
        || !prog.tests.is_empty()
}

/// True when `diags` contains a lex or parse error (`L00xx`/`L01xx`) in the root file (base 0).
pub fn is_lang_root_parse_failure(
    sources: &milkybar_lang::SourceMap,
    diags: &[milkybar_lang::Diagnostic],
) -> bool {
    diags.iter().any(|d| {
        sources.file(d.span.start).0 == 0
            && (d.code.starts_with("L00") || d.code.starts_with("L01"))
    })
}

/// Strong-evidence check that a failed implementation parse is actually a Milkybar protocol file.
pub fn looks_like_protocol(source: &str) -> bool {
    milkybar_core::parser::parse_str(source).is_ok()
}

/// Format the command target for a wrong-dialect recovery suggestion.
pub fn suggested_target(path: &str, stdin_filename: Option<&str>) -> String {
    if path == "-" {
        match stdin_filename {
            Some(name) => format!("- --stdin-filename {name}"),
            None => "-".to_string(),
        }
    } else {
        path.to_string()
    }
}

/// Render the concise 2-line wrong-dialect message for TTY mode.
pub fn wrong_dialect_tty(kind: &str, command: &str, target: &str) -> String {
    format!("This file looks like a Milkybar {kind}.\nTry: milkybar {command} {target}")
}

/// Render the wrong-dialect hint message body (used in piped `hint:` and JSONL `note`).
pub fn wrong_dialect_hint(kind: &str, command: &str, target: &str) -> String {
    format!("this file looks like a Milkybar {kind}; try `milkybar {command} {target}`")
}

/// Structured fields for a schema-v1 JSONL `diagnostic` record.
struct JsonDiag<'a> {
    path: &'a str,
    code: &'a str,
    severity: &'static str,
    start: usize,
    end: usize,
    line: usize,
    column: usize,
    message: &'a str,
    help: Option<&'a str>,
}

fn json_diagnostic(d: &JsonDiag<'_>) -> String {
    use crate::json::Json;

    let mut map = std::collections::BTreeMap::new();
    map.insert("v".into(), Json::Num(1));
    map.insert("kind".into(), Json::Str("diagnostic".into()));
    map.insert("path".into(), Json::Str(d.path.into()));
    map.insert("code".into(), Json::Str(d.code.into()));
    map.insert("severity".into(), Json::Str(d.severity.into()));
    map.insert("start".into(), Json::Num(d.start as u64));
    map.insert("end".into(), Json::Num(d.end as u64));
    map.insert("line".into(), Json::Num(d.line as u64));
    map.insert("column".into(), Json::Num(d.column as u64));
    map.insert("message".into(), Json::Str(d.message.into()));
    if let Some(help) = d.help {
        map.insert("help".into(), Json::Str(help.into()));
    }
    Json::Obj(map).to_string()
}

/// Format a protocol-tier diagnostic as a schema-v1 JSONL `diagnostic` object.
pub fn json_core_diagnostic(d: &Diagnostic, path: &str, source: &str) -> String {
    let (line, column) = d.span.line_col(source);
    let start = d.span.start.min(source.len());
    let end = d.span.end.min(source.len()).max(start);
    let severity = match d.severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
    };
    json_diagnostic(&JsonDiag {
        path,
        code: d.code,
        severity,
        start,
        end,
        line,
        column,
        message: &d.message,
        help: d.help.as_deref(),
    })
}

/// Format an implementation-tier diagnostic as a schema-v1 JSONL `diagnostic` object,
/// resolving the module file and file-relative offsets via `sources`.
pub fn json_lang_diagnostic(
    d: &milkybar_lang::Diagnostic,
    sources: &milkybar_lang::SourceMap,
) -> String {
    let (base, path, text) = sources.file(d.span.start);
    let start = d.span.start.saturating_sub(base).min(text.len());
    let end = d.span.end.saturating_sub(base).min(text.len()).max(start);
    let (line, column) = milkybar_lang::Span::new(start, end).line_col(text);
    let severity = match d.severity {
        milkybar_lang::Severity::Error => "error",
        milkybar_lang::Severity::Warning => "warning",
    };
    json_diagnostic(&JsonDiag {
        path,
        code: d.code,
        severity,
        start,
        end,
        line,
        column,
        message: &d.message,
        help: d.help.as_deref(),
    })
}

/// Format an informational note as a schema-v1 JSONL `note` object.
pub fn json_note(message: &str) -> String {
    use crate::json::Json;

    Json::obj([
        ("v", Json::Num(1)),
        ("kind", Json::Str("note".into())),
        ("message", Json::Str(message.into())),
    ])
    .to_string()
}

/// Format the final summary as a schema-v1 JSONL `summary` object.
pub fn json_summary(ok: bool, errors: usize, warnings: usize) -> String {
    use crate::json::Json;

    Json::obj([
        ("v", Json::Num(1)),
        ("kind", Json::Str("summary".into())),
        ("ok", Json::Bool(ok)),
        ("errors", Json::Num(errors as u64)),
        ("warnings", Json::Num(warnings as u64)),
    ])
    .to_string()
}

/// `milkybar explain CODE`: print the registry entry, exit 1 if there is none.
pub fn explain_main(code: &str) {
    if let Some(c) = codes::lookup(code) {
        println!("{}: {}\n\n{}", c.code, c.title, c.explanation);
    } else if let Some((first, last, owner)) = codes::reservation(code) {
        eprintln!(
            "error: {} is reserved for {owner} ({first}-{last}) and is not in the registry yet",
            code.to_ascii_uppercase()
        );
        process::exit(1);
    } else {
        let why = if codes::is_well_formed(&code.to_ascii_uppercase()) {
            "is not a registered code"
        } else {
            "is not a code: a code is M, L or V and four digits"
        };
        eprintln!("error: `{code}` {why}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_core::span::Span;

    #[test]
    fn every_lang_code_is_registered() {
        for code in milkybar_lang::codes::ALL {
            assert!(
                codes::lookup(code).is_some(),
                "{code} has no registry entry"
            );
        }
    }

    #[test]
    fn color_parses_known_values() {
        assert_eq!(Color::parse("auto"), Some(Color::Auto));
        assert_eq!(Color::parse("always"), Some(Color::Always));
        assert_eq!(Color::parse("never"), Some(Color::Never));
        assert_eq!(Color::parse("sometimes"), None);
    }

    #[test]
    fn snippet_shows_code_help_and_explain_hint() {
        let src = "protocol P {\n  x = 1 ! 2\n}\n";
        let d = Diagnostic::error(
            codes::UNEXPECTED_CHAR,
            "unexpected character `!`",
            Span::new(21, 22),
        )
        .with_help("did you mean `!=`?");
        let out = snippet(&d, "p.mb", src, false, true);
        assert!(
            out.starts_with("error[M0004]: unexpected character `!`\n"),
            "{out}"
        );
        for needle in [
            "p.mb:2:9",
            "x = 1 ! 2",
            "help: did you mean `!=`?",
            "milkybar explain M0004",
        ] {
            assert!(out.contains(needle), "{needle} missing from\n{out}");
        }
        assert!(!out.contains('\x1b'));
        assert!(snippet(&d, "p.mb", src, true, true).contains('\x1b'));
    }

    #[test]
    fn snippet_folds_its_text_to_ascii_outside_utf8() {
        let src = "protocol P {}\n";
        let d = Diagnostic::error(
            codes::SECRET_SENT,
            "`x` is revealed — x³ ≥ p",
            Span::new(0, 8),
        )
        .with_help("use “blind” instead");
        let out = snippet(&d, "p.mb", src, false, false);
        assert!(out.is_ascii(), "{out}");
        assert!(out.contains("`x` is revealed -- x^3 >= p"), "{out}");
        assert!(out.contains("use \"blind\" instead"), "{out}");
        assert!(snippet(&d, "p.mb", src, false, true).contains('—'));
        assert_eq!(ascii("plain"), Cow::Borrowed("plain"));
        assert_eq!(ascii("a ✓ b"), "a ? b");
    }

    #[test]
    fn snippet_survives_spans_past_the_end_and_inside_a_char() {
        let src = "é";
        for (s, e) in [(1, 2), (5, 9), (0, 0)] {
            snippet(
                &Diagnostic::warning(codes::REDUNDANT_REVEAL, "w", Span::new(s, e)),
                "p.mb",
                src,
                false,
                false,
            );
        }
    }
}
