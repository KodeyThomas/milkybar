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
