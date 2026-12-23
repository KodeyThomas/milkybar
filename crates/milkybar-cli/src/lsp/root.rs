use std::fmt::Write;

use milkybar_lang::preview::{self, FunctionId, ModuleText, ParsedModule, Symbol};
use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use milkybar_lang::{SourceMap, Span};
use milkybar_proto::plan::Program;
use milkybar_source::scan::{TokenKind, scan};
use milkybar_source::{Column, Diagnostic, FileSpan, Severity, SourceId, Stage, line_col};

use super::position::{Encoding, Lines};
use crate::json::Json;
use crate::root::Unread;
use crate::unified::{plain_check, unread};

/// What `check` finds in one root, and the names that it resolves there.
pub struct Root {
    path: String,
    program: Result<Program, SourceMap>,
    lines: Vec<Lines>,
    pub findings: Vec<Diagnostic>,
    /// Whether the root or an import could not be read.
    pub incomplete: bool,
    modules: Vec<ParsedModule>,
    declarations: Vec<Span>,
    calls: Vec<(FunctionId, Span)>,
}

pub fn is_embedded(path: &str) -> bool {
    path.starts_with("std/")
}

impl Root {
    pub fn check(path: &str, mut source: impl FnMut(&str) -> Result<String, Unread>) -> Self {
        let mut incomplete = false;
        let mut unreadable = None;
        let mut loaded =
            preview::check_within(path, DEFAULT_INTEGER_BITS, |file| match source(file) {
                Ok(text) => ModuleText::Found(text),
                Err(unread) => {
                    incomplete = true;
                    if file == path {
                        unreadable = Some(unread.message);
                        return ModuleText::Missing;
                    }
                    unread.into()
                }
            });
        let modules = std::mem::take(&mut loaded.modules);
        let (functions, calls) = loaded.resolved().unwrap_or_default();
        let declarations = functions.iter().map(|f| f.span).collect();
        let mut calls: Vec<_> = (calls.iter().map(|call| (call.target, call.span)))
            .chain(loaded.other_calls.iter().copied())
            .collect();
        if loaded.resolved().is_none() {
            calls.clear();
        }
        if let Ok(checked) = &loaded.checked {
            calls.retain(|(_, call)| !checked.program.operator_calls.contains(call));
        }
        let (program, findings) = match unreadable {
            Some(message) => (Err(loaded.sources), vec![(Stage::Parse, unread(message))]),
            None => plain_check(path, loaded),
        };
        let sources = program
            .as_ref()
            .map_or_else(|sources| sources, Program::sources);
        let findings = findings.iter().map(|(stage, f)| f.shared(*stage, sources));
        Self {
            path: path.to_string(),
            findings: findings.collect(),
            lines: (sources.files())
                .map(|(_, _, text)| Lines::new(text))
                .collect(),
            program,
            incomplete,
            modules,
            declarations,
            calls,
        }
    }

    fn sources(&self) -> &SourceMap {
        (self.program.as_ref()).map_or_else(|sources| sources, Program::sources)
    }

    pub fn files(&self) -> impl Iterator<Item = &str> {
        self.sources().paths()
    }

    pub fn loads(&self, path: &str) -> bool {
        path == self.path || self.files().any(|file| file == path)
    }

    fn file(&self, id: SourceId) -> Option<(&str, &str, &Lines)> {
        let registry = self.sources().registry();
        let lines = self.lines.get(id.0 as usize)?;
        Some((registry.path(id)?, registry.get(id)?, lines))
    }

    /// The file and range of `span`, unless it is in an embedded module, which has no file.
    pub fn place(&self, span: FileSpan, encoding: Encoding) -> Option<(&str, Json)> {
        let (path, text, lines) = self.file(span.file)?;
        let place = || (path, lines.range(text, span.start..span.end, encoding));
        (!is_embedded(path)).then(place)
    }

    /// The file that shows `finding`, and the range and message there. The start of the root shows
    /// a finding in an embedded module.
    pub fn shown(&self, finding: &Diagnostic, encoding: Encoding) -> (&str, Json, String) {
        let site = self.embedded(finding.span);
        let mut message = site.map_or_else(String::new, |site| format!("{site}: "));
        message += &finding.message;
        let start = FileSpan::new(SourceId(0), 0, 0);
        let place = (self.place(finding.span, encoding)).or_else(|| self.place(start, encoding));
        let nowhere = || Lines::new("").range("", 0..0, encoding);
        let (path, range) = place.unwrap_or_else(|| (&self.path, nowhere()));
        for related in &finding.related {
            if let Some(site) = self.embedded(related.span) {
                let _ = write!(message, "\nnote: {} ({site})", related.message);
            }
        }
        if let Some(help) = &finding.help {
            let _ = write!(message, "\nhelp: {help}");
        }
        (path, range, message)
    }

    fn embedded(&self, span: FileSpan) -> Option<String> {
        let (path, text, _) = self.file(span.file)?;
        let (line, column) = line_col(text, span.start, Column::Char);
        is_embedded(path).then(|| format!("{path}:{line}:{column}"))
    }

    pub fn symbols(&self, path: &str) -> &[Symbol] {
        let module = self.modules.iter().find(|module| module.path == path);
        module.map_or(&[], |module| &module.items)
    }

    pub fn range(&self, span: Span, encoding: Encoding) -> Option<Json> {
        let (_, range) = self.place(self.sources().to_file_span(span)?, encoding)?;
        Some(range)
    }

    /// The offset of a position in the whole program.
    pub fn offset(&self, path: &str, at: (u64, u64), encoding: Encoding) -> Option<usize> {
        let index = self.files().position(|file| file == path)?;
        let (base, _, text) = self.sources().files().nth(index)?;
        Some(base + self.lines[index].offset(text, at.0, at.1, encoding))
    }

    /// The function that the call at `offset` names.
    pub fn called_at(&self, offset: usize) -> Option<usize> {
        let mut calls = self.calls.iter().filter(|(_, call)| touches(*call, offset));
        calls.find_map(|(target, call)| {
            let (path, _) = self.callee(*call)?;
            touches(path, offset).then_some(target.0)
        })
    }

    pub fn declared_at(&self, offset: usize) -> Option<usize> {
        (self.declarations.iter()).position(|declaration| touches(*declaration, offset))
    }

    pub fn declaration(&self, function: usize) -> Option<FileSpan> {
        self.sources().to_file_span(self.declarations[function])
    }

    pub fn path(&self, file: SourceId) -> &str {
        self.sources().registry().path(file).unwrap_or_default()
    }

    /// The function that `path` declares at `start`.
    pub fn function(&self, path: &str, start: usize) -> Option<usize> {
        (0..self.declarations.len()).find(|&function| {
            let declaration = self.declaration(function);
            declaration.is_some_and(|span| span.start == start && self.path(span.file) == path)
        })
    }

    /// Where the calls of `function` write its name.
    pub fn calls_of(&self, function: usize) -> impl Iterator<Item = FileSpan> {
        let calls = (self.calls.iter()).filter(move |(target, _)| target.0 == function);
        calls.filter_map(|(_, call)| self.sources().to_file_span(self.callee(*call)?.1))
    }

    /// The path that a call names, and the last name in it. The span of a call can start with
    /// parentheses.
    fn callee(&self, call: Span) -> Option<(Span, Span)> {
        let (base, _, text) = self.sources().file(call.start);
        let tokens = scan(&text[call.start - base..call.end - base]).ok()?;
        let first = (tokens.iter()).position(|token| token.kind != TokenKind::LParen)?;
        let name = |at: usize| {
            let token = tokens.get(at)?;
            let span = Span::new(call.start + token.span.start, call.start + token.span.end);
            matches!(token.kind, TokenKind::Ident(_)).then_some(span)
        };
        let is_path = |at: usize| {
            tokens
                .get(at)
                .is_some_and(|t| t.kind == TokenKind::ColonColon)
        };
        let mut last = first;
        while is_path(last + 1) && name(last + 2).is_some() {
            last += 2;
        }
        Some((name(first)?.merge(name(last)?), name(last)?))
    }
}

fn touches(span: Span, offset: usize) -> bool {
    (span.start..=span.end).contains(&offset)
}

pub fn severity(finding: &Diagnostic) -> u64 {
    match finding.severity {
        Severity::Error => 1,
        Severity::Warning => 2,
    }
}
