//! Diagnostics for a terminal, `--color` and `milkybar explain`.
//!
//! On a terminal a diagnostic is drawn by `annotate-snippets`, with its code
//! and, by `--color` and `NO_COLOR`, in color. Anywhere else (a pipe, a file,
//! a test) it is the plain text of [`Diagnostic::render`]: `error[CODE]: `,
//! the message, and the source line with carets.

use std::io::IsTerminal;
use std::process;
use std::sync::OnceLock;

use annotate_snippets::{AnnotationKind, Level, Renderer, Snippet};
use milkybar_core::codes;
use milkybar_core::span::{Diagnostic, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Color {
    Auto,
    Always,
    Never,
}

static COLOR: OnceLock<Color> = OnceLock::new();

/// Removes every `--color WHEN` and `--color=WHEN` from `args` and records the
/// last one. Exits 1 on a bad value.
pub fn take_color_flag(args: &mut Vec<String>) {
    let mut color = Color::Auto;
    let mut i = 1;
    while i < args.len() {
        let value = if args[i] == "--color" {
            args.remove(i);
            (i < args.len()).then(|| args.remove(i))
        } else if args[i].starts_with("--color=") {
            Some(args.remove(i).split_off(8))
        } else {
            i += 1;
            continue;
        };
        color = match value.as_deref() {
            Some("auto") => Color::Auto,
            Some("always") => Color::Always,
            Some("never") => Color::Never,
            _ => {
                eprintln!("error: --color needs auto, always or never");
                process::exit(1);
            }
        };
    }
    let _ = COLOR.set(color);
}

/// Whether to color terminal output: `--color always|never`, else unless
/// `NO_COLOR` is set and non-empty.
fn use_color() -> bool {
    match COLOR.get().copied().unwrap_or(Color::Auto) {
        Color::Always => true,
        Color::Never => false,
        Color::Auto => std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
    }
}

/// `d` as text for stderr: a snippet on a terminal, else the plain rendering.
pub fn render(d: &Diagnostic, path: &str, source: &str) -> String {
    if std::io::stderr().is_terminal() {
        snippet(d, path, source, use_color())
    } else {
        d.render(path, source)
    }
}

fn snippet(d: &Diagnostic, path: &str, source: &str, color: bool) -> String {
    let start = floor_char_boundary(source, d.span.start);
    let end = floor_char_boundary(source, d.span.end).max(start);
    let level = match d.severity {
        Severity::Error => Level::ERROR,
        Severity::Warning => Level::WARNING,
    };
    let title = level.primary_title(d.message.as_str()).id(d.code);
    let mut group = title.element(
        Snippet::source(source)
            .path(path)
            .annotation(AnnotationKind::Primary.span(start..end)),
    );
    if let Some(help) = &d.help {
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

fn floor_char_boundary(s: &str, i: usize) -> usize {
    (0..=i.min(s.len()))
        .rev()
        .find(|&i| s.is_char_boundary(i))
        .unwrap_or(0)
}

/// `milkybar explain CODE`: print the registry entry, exit 1 if there is none.
pub fn explain_main(args: &[String]) {
    let [_, _, code] = args else {
        eprintln!("error: usage: milkybar explain <CODE>");
        process::exit(1);
    };
    if let Some(c) = codes::lookup(code) {
        println!("{}: {}\n\n{}", c.code, c.title, c.explanation);
    } else if let Some((first, last, owner)) = codes::reservation(code) {
        eprintln!(
            "error: {} is reserved for {owner} ({first}–{last}) and is not in the registry yet",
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
    fn color_flag_is_taken_out() {
        let mut args: Vec<String> = ["mb", "--color", "never", "check", "--color=always", "f.mb"]
            .map(String::from)
            .to_vec();
        take_color_flag(&mut args);
        assert_eq!(args, ["mb", "check", "f.mb"]);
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
        let out = snippet(&d, "p.mb", src, false);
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
        assert!(snippet(&d, "p.mb", src, true).contains('\x1b'));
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
            );
        }
    }
}
