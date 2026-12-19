//! Byte spans and source diagnostics (independent of `milkybar-core`).

/// Byte-offset span `[start, end)` into the original source string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn merge(self, other: Span) -> Span {
        Span {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    /// 1-indexed `(line, col)`; `col` counts characters and the offset snaps to a char boundary.
    pub fn line_col(self, source: &str) -> (usize, usize) {
        let mut clamped = self.start.min(source.len());
        while clamped > 0 && !source.is_char_boundary(clamped) {
            clamped -= 1;
        }
        let prefix = &source[..clamped];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let line_prefix = match prefix.rfind('\n') {
            Some(pos) => &prefix[pos + 1..],
            None => prefix,
        };
        let col = line_prefix.chars().count() + 1;
        (line, col)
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
    /// A registry code such as `L0410` (see `codes`), rendered as `error[L0410]`.
    pub code: Option<&'static str>,
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
    /// Notes rendered as `= note:`, each optionally pointing at another location.
    pub notes: Vec<(String, Option<Span>)>,
}

impl Diagnostic {
    pub fn error(message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            code: None,
            message: message.into(),
            span,
            help: None,
            notes: Vec::new(),
        }
    }

    pub fn warning(message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            code: None,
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

    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Render a source snippet with carets.
    pub fn render(&self, filename: &str, source: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let severity = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let label = match self.code {
            Some(code) => format!("{severity}[{code}]"),
            None => severity.to_string(),
        };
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
            "{label}: {}\n  --> {filename}:{line}:{col}\n   |\n{line:>2} | {line_text}\n   | {padding}{carets}\n",
            self.message
        );
        for (note, at) in &self.notes {
            match at {
                Some(at) => {
                    let (line, col) = at.line_col(source);
                    out.push_str(&format!("   = note: {note} ({filename}:{line}:{col})\n"));
                }
                None => out.push_str(&format!("   = note: {note}\n")),
            }
        }
        if let Some(help) = &self.help {
            out.push_str(&format!("   = help: {help}\n"));
        }
        out
    }
}

/// Loaded files in one global byte-offset space (WS17 decision 10). Each file starts one byte
/// after the end of the one before, so the first starts at 0, a single file's spans are offsets
/// into it, and files joined with a `\n` after each are laid out exactly as their concatenation.
#[derive(Debug, Clone, Default)]
pub struct SourceMap {
    /// The start offset, path and text of each file, in offset order.
    files: Vec<(usize, String, String)>,
}

impl SourceMap {
    /// Add a file; returns its start offset.
    pub fn add(&mut self, path: impl Into<String>, text: impl Into<String>) -> usize {
        let start = self.files.last().map_or(0, |(s, _, t)| s + t.len() + 1);
        self.files.push((start, path.into(), text.into()));
        start
    }

    /// Each file's path, in offset order.
    pub fn paths(&self) -> impl Iterator<Item = &str> {
        self.files.iter().map(|(_, p, _)| p.as_str())
    }

    /// The start offset, path and text of the file that holds `offset`.
    pub fn file(&self, offset: usize) -> (usize, &str, &str) {
        let i = self.files.partition_point(|(s, ..)| *s <= offset).max(1) - 1;
        self.files
            .get(i)
            .map_or((0, "", ""), |(s, p, t)| (*s, p.as_str(), t.as_str()))
    }

    /// `path:line:col` of the start of `span`.
    pub fn locate(&self, span: Span) -> String {
        let (start, path, text) = self.file(span.start);
        let (line, col) = Span::new(span.start - start, span.end - start).line_col(text);
        format!("{path}:{line}:{col}")
    }

    /// Render `d` against the file its span falls in; a note in another file names its location.
    pub fn render(&self, d: &Diagnostic) -> String {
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
