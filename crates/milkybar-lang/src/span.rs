use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn merge(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    pub fn line_col(self, source: &str) -> (usize, usize) {
        milkybar_source::line_col(source, self.start, milkybar_source::Column::Char)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
    pub notes: Vec<(String, Option<Span>)>,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code,
            message: message.into(),
            span,
            help: None,
            notes: Vec::new(),
        }
    }

    pub fn warning(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            message: message.into(),
            span,
            help: None,
            notes: Vec::new(),
        }
    }

    pub fn with_note(mut self, note: impl Into<String>, at: Option<Span>) -> Self {
        self.notes.push((note.into(), at));
        self
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn into_shared(
        &self,
        sources: &SourceMap,
        stage: milkybar_source::Stage,
    ) -> Option<milkybar_source::Diagnostic> {
        let severity = match self.severity {
            Severity::Error => milkybar_source::Severity::Error,
            Severity::Warning => milkybar_source::Severity::Warning,
        };
        let mut shared = milkybar_source::Diagnostic {
            severity,
            code: self.code,
            stage,
            message: self.message.clone(),
            span: sources.to_file_span(self.span)?,
            related: Vec::new(),
            help: self.help.clone(),
            discipline: false,
        };
        for (note, at) in &self.notes {
            if let Some(span) = at.and_then(|s| sources.to_file_span(s)) {
                shared.related.push(milkybar_source::Related {
                    message: note.clone(),
                    span,
                });
            }
        }
        Some(shared)
    }

    pub fn render(&self, filename: &str, source: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let line_text = source.lines().nth(line.saturating_sub(1)).unwrap_or("");
        let line_chars = line_text.chars().count();
        let span_chars = source[self.span.start.min(source.len())..self.span.end.min(source.len())]
            .chars()
            .count()
            .max(1);
        let padding = " ".repeat(col.saturating_sub(1));
        let carets =
            "^".repeat(span_chars.min(line_chars.saturating_sub(col.saturating_sub(1)).max(1)));

        let mut out = format!(
            "{}\n  --> {filename}:{line}:{col}\n   |\n{line:>2} | {line_text}\n   | {padding}{carets}\n",
            self.title()
        );
        self.write_notes(&mut out, |at| {
            let (line, col) = at.line_col(source);
            format!("{filename}:{line}:{col}")
        });
        out
    }

    fn title(&self) -> String {
        let severity = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        format!("{severity}[{}]: {}", self.code, self.message)
    }

    fn write_notes(&self, out: &mut String, locate: impl Fn(Span) -> String) {
        for (note, at) in &self.notes {
            let _ = match at {
                Some(at) => writeln!(out, "   = note: {note} ({})", locate(*at)),
                None => writeln!(out, "   = note: {note}"),
            };
        }
        if let Some(help) = &self.help {
            let _ = writeln!(out, "   = help: {help}");
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SourceMap {
    registry: milkybar_source::Registry,
    bases: Vec<usize>,
}

impl SourceMap {
    /// Files whose text is not at hand. `record` adds the sites that are known.
    pub fn without_text<P: Into<String>>(paths: impl IntoIterator<Item = P>) -> Self {
        let mut registry = milkybar_source::Registry::new();
        for path in paths {
            registry.add_without_text(path);
        }
        let room = usize::MAX / registry.len().max(1);
        Self {
            bases: (0..registry.len()).map(|file| file * room).collect(),
            registry,
        }
    }

    /// The span of bytes `start` to `end` of a file without text. It starts at the line and
    /// character column `at`.
    pub fn record(
        &mut self,
        file: usize,
        (start, end): (usize, usize),
        at: (usize, usize),
    ) -> Result<Span, milkybar_source::SourceError> {
        use milkybar_source::SourceError;

        let base = *self.bases.get(file).ok_or(SourceError::UnknownFile)?;
        if end < start {
            return Err(SourceError::InvertedRange);
        }
        if end >= self.bases.get(1).copied().unwrap_or(usize::MAX) {
            return Err(SourceError::OutOfRange);
        }
        let id = milkybar_source::SourceId(file as u32);
        self.registry.record(id, start, at)?;
        Ok(Span::new(base + start, base + end))
    }

    pub fn add(&mut self, path: impl Into<String>, text: impl Into<String>) -> usize {
        let start = match self.bases.len() {
            0 => 0,
            n => {
                let prev = milkybar_source::SourceId((n - 1) as u32);
                self.bases[n - 1] + self.registry.get(prev).map_or(0, str::len) + 1
            }
        };
        self.registry.add(path, text);
        self.bases.push(start);
        start
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        (0..self.bases.len())
            .filter_map(|i| self.registry.path(milkybar_source::SourceId(i as u32)))
    }

    pub fn files(&self) -> impl Iterator<Item = (usize, &str, &str)> {
        self.bases.iter().map(|&base| self.file(base))
    }

    pub fn registry(&self) -> &milkybar_source::Registry {
        &self.registry
    }

    pub fn file_id(&self, offset: usize) -> Option<milkybar_source::SourceId> {
        let i = self.bases.partition_point(|&s| s <= offset).max(1) - 1;
        self.bases
            .get(i)
            .map(|_| milkybar_source::SourceId(i as u32))
    }

    pub fn root_line(&self, offset: usize) -> Option<usize> {
        let root = milkybar_source::SourceId(0);
        (self.file_id(offset)? == root)
            .then(|| self.registry.line(root, offset))
            .flatten()
    }

    pub fn to_file_span(&self, span: Span) -> Option<milkybar_source::FileSpan> {
        let id = self.file_id(span.start)?;
        let base = *self.bases.get(id.0 as usize)?;
        let local = milkybar_source::FileSpan::new(id, span.start - base, span.end - base);
        self.registry.validate(local).ok()?;
        Some(local)
    }

    pub fn file(&self, offset: usize) -> (usize, &str, &str) {
        match self.file_id(offset) {
            Some(id) => (
                self.bases[id.0 as usize],
                self.registry.path(id).unwrap_or(""),
                self.registry.get(id).unwrap_or(""),
            ),
            None => (0, "", ""),
        }
    }

    pub fn has_text(&self, offset: usize) -> bool {
        (self.file_id(offset)).is_some_and(|id| self.registry.get(id).is_some())
    }

    /// The line and the character column of `offset` in its file.
    pub fn line_col(&self, offset: usize) -> (usize, usize) {
        let (start, _, text) = self.file(offset);
        let at = offset - start;
        let recorded = (self.file_id(offset).filter(|_| !self.has_text(offset))).and_then(|id| {
            (self.registry).char_line_col(milkybar_source::FileSpan::new(id, at, at))
        });
        recorded.unwrap_or_else(|| Span::new(at, at).line_col(text))
    }

    pub fn locate(&self, span: Span) -> String {
        let (_, path, _) = self.file(span.start);
        let (line, col) = self.line_col(span.start);
        format!("{path}:{line}:{col}")
    }

    pub fn render(&self, d: &Diagnostic) -> String {
        if !self.has_text(d.span.start) {
            let mut out = format!("{}\n  --> {}\n", d.title(), self.locate(d.span));
            d.write_notes(&mut out, |at| self.locate(at));
            return out;
        }
        let (start, path, text) = self.file(d.span.start);
        let end = start + text.len();
        let inside = |s: Span| (start..=end).contains(&s.start);
        let shift = |s: Span| Span::new(s.start - start, s.end.min(end) - start);
        let mut d = d.clone();
        d.span = shift(d.span);
        for (note, at) in &mut d.notes {
            match *at {
                Some(s) if inside(s) => *at = Some(shift(s)),
                Some(s) => {
                    *note = format!("{note} ({})", self.locate(s));
                    *at = None;
                }
                None => {}
            }
        }
        d.render(path, text)
    }
}
