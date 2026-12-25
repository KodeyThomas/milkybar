use std::collections::HashSet;
use std::fmt::Write;

use milkybar_lang::preview::{
    self, ModuleText, NameDeclaration, NameKind, ParsedFile, ParsedModule, ResolvedNames, Symbol,
};
use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use milkybar_lang::{SourceMap, Span};
use milkybar_proto::plan::Program;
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
    names: ResolvedNames,
    /// Where the operators that call a function of an `impl` start.
    operators: HashSet<usize>,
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
        let names = loaded.names();
        let operators = loaded.checked.as_ref().map_or_else(
            |_| HashSet::new(),
            |checked| {
                let calls = checked.program.operator_calls.iter();
                calls.map(|call| call.start).collect()
            },
        );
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
            names,
            operators,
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

    pub fn range_of(&self, span: Span, encoding: Encoding) -> Option<(&str, Json)> {
        self.place(self.sources().to_file_span(span)?, encoding)
    }

    pub fn range(&self, span: Span, encoding: Encoding) -> Option<Json> {
        self.range_of(span, encoding).map(|(_, range)| range)
    }

    /// The offset of a position in the whole program.
    pub fn offset(&self, path: &str, at: (u64, u64), encoding: Encoding) -> Option<usize> {
        let index = self.files().position(|file| file == path)?;
        let (base, _, text) = self.sources().files().nth(index)?;
        Some(base + self.lines[index].offset(text, at.0, at.1, encoding))
    }

    /// The place where the name at `offset` is declared. The alias in a path stands for the item
    /// that the path names, if that resolves.
    pub fn named_at(&self, offset: usize) -> Option<usize> {
        let mut uses = self.names.uses.range(..=offset);
        let (_, &(alias, declared)) = uses.next_back()?;
        if !touches(alias, offset) {
            return None;
        }
        let kind = self.names.declarations.get(&declared).map(|d| d.kind);
        let item = (self.names.uses.range(alias.end..).next())
            .filter(|(start, _)| kind == Some(NameKind::Import) && self.joins(alias.end, **start));
        Some(item.map_or(declared, |(_, (_, item))| *item))
    }

    /// Whether only `::` is between two names.
    fn joins(&self, end: usize, start: usize) -> bool {
        let (base, _, text) = self.sources().file(end);
        (text.get(end - base..start - base)).is_some_and(|between| between.trim() == "::")
    }

    /// As [`Self::named_at`], without a value that is the first operand of an operator that calls
    /// a function.
    pub fn defined_at(&self, offset: usize) -> Option<usize> {
        let (start, _) = self.names.uses.range(..=offset).next_back()?;
        let named = self.named_at(offset)?;
        let is_operand = self.operators.contains(start)
            && self
                .names
                .declarations
                .get(&named)
                .is_some_and(|d| matches!(d.kind, NameKind::Local | NameKind::Parameter));
        (!is_operand).then_some(named)
    }

    /// The name at `offset` alone, and where it is declared.
    pub fn name_at(&self, offset: usize) -> Option<(Span, usize)> {
        if let Some(start) = self.declared_at(offset) {
            return Some((self.declaration(start)?.span, start));
        }
        let (_, name) = self.names.uses.range(..=offset).next_back()?;
        touches(name.0, offset).then_some(*name)
    }

    /// The source of the declaration at `start`, as [`ParsedFile::declaration`] gives it.
    pub fn written(&self, start: usize) -> Option<String> {
        ParsedFile::at(self.sources(), start)?.declaration(&self.names, start)
    }

    /// The names that can be written at `offset`, if there are any.
    pub fn offered(&self, offset: usize) -> Option<Vec<(String, NameKind)>> {
        let file = ParsedFile::at(self.sources(), offset)?;
        let offered = file.offered(&self.names, &self.modules, offset);
        let offered = offered.iter().map(|o| (o.name.to_string(), o.kind));
        Some(offered.collect()).filter(|offered: &Vec<_>| !offered.is_empty())
    }

    pub fn declared_at(&self, offset: usize) -> Option<usize> {
        let (start, declared) = self.names.declarations.range(..=offset).next_back()?;
        touches(declared.span, offset).then_some(*start)
    }

    pub fn declaration(&self, start: usize) -> Option<&NameDeclaration> {
        self.names.declarations.get(&start)
    }

    /// The file of an offset in the whole program, and the offset in it.
    pub fn split(&self, offset: usize) -> (&str, usize) {
        let (base, path, _) = self.sources().file(offset);
        (path, offset - base)
    }

    fn joined(&self, path: &str, offset: usize) -> Option<usize> {
        let mut files = self.sources().files();
        let (base, ..) = files.find(|(_, file, _)| *file == path)?;
        Some(base + offset)
    }

    /// The names that mean what `path` declares at `start`, and the declaration if it is wanted.
    pub fn uses_of(&self, path: &str, start: usize, with_declaration: bool) -> Vec<Span> {
        let Some(start) = self.joined(path, start) else {
            return Vec::new();
        };
        let declaration = self.declaration(start).filter(|_| with_declaration);
        let uses = self.names.uses.values();
        let uses = uses.filter(|(_, declared)| *declared == start);
        uses.map(|(span, _)| *span)
            .chain(declaration.map(|d| d.span))
            .collect()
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
