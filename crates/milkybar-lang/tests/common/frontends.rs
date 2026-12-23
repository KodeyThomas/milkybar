use std::fmt::{Debug, Write};

use milkybar_lang::ir::Program;
use milkybar_lang::token::TokenKind;
use milkybar_lang::{Diagnostic, SourceMap, codes, lexer, module, preview, secrecy};

/// The program that the unified frontend reads from `source`, whose imports are library modules,
/// if the legacy frontend reads the same.
pub fn compile(source: &str) -> Result<Program, Vec<Diagnostic>> {
    let loaded = check(module::SOURCE, |path| match path {
        module::SOURCE => Some(source.to_string()),
        _ => module::std_file(path),
    });
    loaded.checked.map(|checked| checked.program)
}

/// What `preview::check` returns, if the legacy frontend reads the same from `root`: a typed
/// program with the same secrecy diagnostics, or errors with the same codes.
pub fn check(root: &str, resolve: impl Fn(&str) -> Option<String>) -> preview::Loaded {
    let legacy = milkybar_lang::compile_root(root, |path| {
        resolve(path).map(|text| with_unit_results(&text))
    });
    let unified = preview::check(root, &resolve);
    let sites = [&legacy.sources, &unified.sources].map(Sites::new);
    match (&legacy.program, &unified.checked) {
        (Ok(old), Ok(new)) => {
            same_program([old, &new.program], &sites);
            let lints = |warnings: &[Diagnostic], sources: &SourceMap, sites: &Sites| {
                let shown = warnings.iter().filter(|w| {
                    is_lint(w)
                        && (root.starts_with("std/")
                            || !sources.file(w.span.start).1.starts_with("std/"))
                });
                shown
                    .map(|w| (w.code, w.message.clone(), sites.line(w.span.start)))
                    .collect::<Vec<_>>()
            };
            let old = lints(&legacy.warnings, &legacy.sources, &sites[0]);
            let new = lints(&new.program.warnings, &unified.sources, &sites[1]);
            assert_eq!(old, new, "legacy and unified lints of\n{}", sites[1].text);
        }
        (Err(old), Err(new)) => same_errors([old, new], &sites),
        (old, new) => panic!(
            "only one frontend accepts this: {:?}, {:?}\n{}",
            old.as_ref().err(),
            new.as_ref().err(),
            sites[1].text
        ),
    }
    unified
}

/// Whether the legacy loader gives this warning, which it keeps apart from those of the checker.
fn is_lint(warning: &Diagnostic) -> bool {
    [
        codes::UNUSED_IMPORT,
        codes::UNUSED_ITEM,
        codes::DUPLICATE_MODULE,
    ]
    .contains(&warning.code)
}

/// The errors that the unified frontend reports under another code: the first legacy code, the
/// only unified one and a part of its message.
const RECODED: [(&str, &str, &str); 9] = [
    (codes::NOT_CONSTANT, codes::RECURSION, "cyclic definition"),
    (codes::TOO_DEEP, codes::SYNTAX, "found identifier `as`"),
    (codes::UNRESOLVED_PATH, codes::UNKNOWN_NAME, "unresolved "),
    (codes::IMPORT_ALIAS, codes::DUPLICATE, "duplicate item"),
    (codes::IMPORT_ALIAS, codes::SYNTAX, "`import` after an item"),
    (codes::PUB_MISPLACED, codes::SYNTAX, "expected a statement"),
    (codes::NO_EFFECT, codes::SYNTAX, "expected a statement"),
    (codes::QUALIFIER, codes::UNSUPPORTED, "the value `()`"),
    (codes::SYNTAX, codes::UNKNOWN_NAME, "in an integer width"),
];

/// Compares the codes and the line of the first error. The unified frontend stops earlier, so it
/// may leave out later errors, and it does not repeat the wording or the end of a span.
fn same_errors([old, new]: [&[Diagnostic]; 2], sites: &[Sites; 2]) {
    if let [only] = new
        && RECODED.iter().any(|(was, now, message)| {
            (old[0].code, only.code) == (*was, *now) && only.message.contains(message)
        })
    {
        return;
    }
    let all = |errors: &[Diagnostic]| errors.iter().map(|d| d.code).collect::<Vec<_>>();
    assert!(
        !new.is_empty()
            && all(old).starts_with(&all(new))
            && sites[0].line(old[0].span.start) == sites[1].line(new[0].span.start),
        "legacy: {old:?}\nunified: {new:?}\n{}",
        sites[1].text
    );
}

fn same_program(programs: [&Program; 2], sites: &[Sites; 2]) {
    let [old, new] = [0, 1].map(|side| parts(programs[side], &sites[side]));
    for ((part, old), (_, new)) in old.iter().zip(&new) {
        if old != new {
            let same = old.bytes().zip(new.bytes()).take_while(|(a, b)| a == b);
            let from = same.count().saturating_sub(100);
            let [old, new] = [old, new].map(|text| {
                let end = text.len().min(from + 400);
                String::from_utf8_lossy(&text.as_bytes()[from.min(end)..end]).into_owned()
            });
            let source = &sites[1].text;
            panic!("the {part} differ\nlegacy: ..{old}\nunified: ..{new}\n{source}");
        }
    }
    assert_eq!(programs[0].operator_calls, programs[1].operator_calls);
}

/// Each part of a program with the line of every span. The unified frontend gives no warnings for
/// the modules that a root imports.
fn parts(program: &Program, sites: &Sites) -> [(&'static str, String); 9] {
    let warnings = program.warnings.iter();
    let warnings: Vec<_> = warnings
        .filter(|w| w.span.start < sites.root && !is_lint(w))
        .collect();
    [
        ("structures", sites.shown(&program.structs)),
        ("fields", sites.shown(&program.fields)),
        ("constants", sites.shown(&program.consts)),
        ("functions", sites.shown(&program.funcs)),
        ("tests", sites.shown(&program.tests)),
        ("warnings", sites.shown(&warnings)),
        ("generic audits", sites.shown(&program.generic)),
        ("encodings", sites.shown(&program.encodings)),
        ("secrecy", sites.shown(&secrecy::check(program))),
    ]
}

struct Sites {
    /// Every file of a source map, so that a span is a place in this text.
    text: String,
    /// Where the root ends.
    root: usize,
    ends: Vec<usize>,
}

impl Sites {
    fn new(sources: &SourceMap) -> Self {
        let files: Vec<_> = sources.files().map(|(_, _, text)| text).collect();
        let text = files.join("\n");
        Self {
            root: files.first().map_or(0, |root| root.len()),
            ends: text.match_indices('\n').map(|(at, _)| at).collect(),
            text,
        }
    }

    /// The line of the first token at or after `offset` that is not a parenthesis, since the spans
    /// of the unified frontend include the parentheses around an expression.
    fn line(&self, offset: usize) -> usize {
        let rest = self.text.get(offset..).unwrap_or_default();
        let rest = rest.trim_start_matches(|c: char| c == '(' || c.is_whitespace());
        (self.ends).partition_point(|end| *end < self.text.len() - rest.len())
    }

    fn shown(&self, part: &impl Debug) -> String {
        const SPAN: &str = "Span { start: ";
        let text = format!("{part:?}");
        let mut spans = text.split(SPAN);
        let mut out = spans.next().unwrap_or_default().to_string();
        for rest in spans {
            let (span, rest) = rest.split_once(" }").expect("a span ends");
            let start = span.split(',').next().expect("a start");
            let line = self.line(start.parse().expect("an offset"));
            let _ = write!(out, "line {line}{rest}");
        }
        out
    }
}

/// `text` with the `-> ()` that only the legacy frontend needs for a function without a result.
fn with_unit_results(text: &str) -> String {
    let tokens = lexer::lex(text).unwrap_or_default();
    let mut out = text.to_string();
    for start in (0..tokens.len()).rev() {
        if tokens[start].kind != TokenKind::Fn {
            continue;
        }
        let mut open = 0;
        let close = (start..tokens.len()).find(|k| {
            open += match tokens[*k].kind {
                TokenKind::LParen => 1,
                TokenKind::RParen => -1,
                _ => return false,
            };
            open == 0
        });
        if let Some(close) = close
            && tokens[close + 1].kind != TokenKind::Arrow
        {
            out.insert_str(tokens[close].span.end, " -> ()");
        }
    }
    out
}
