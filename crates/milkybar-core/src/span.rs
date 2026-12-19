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

    /// Convert byte offset to 1-indexed `(line, col)` in `source`.
    pub fn line_col(self, source: &str) -> (usize, usize) {
        let clamped = self.start.min(source.len());
        let prefix = &source[..clamped];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = match prefix.rfind('\n') {
            Some(pos) => clamped - pos,
            None => clamped + 1,
        };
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
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
    /// Its code in [`crate::codes::REGISTRY`].
    pub code: &'static str,
    /// A discipline error: the protocol is well formed, but the analyzer refuses an unsafe flow
    /// (labels, nonce use). `compile` and `run` refuse it like any error; `attack` still compiles
    /// it for analysis. Any other error makes the protocol ill-formed, and nothing compiles.
    pub discipline: bool,
}

impl Diagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            message: message.into(),
            span,
            help: None,
            code,
            discipline: false,
        }
    }

    pub fn warning(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            message: message.into(),
            span,
            help: None,
            code,
            discipline: false,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// An error that makes the protocol ill-formed: not a warning, not a discipline error.
    pub fn is_ill_formed(&self) -> bool {
        self.severity == Severity::Error && !self.discipline
    }

    /// Render a clean single-line source snippet with carets pointing at `self.span`.
    pub fn render(&self, filename: &str, source: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let label = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        let line_text = source.lines().nth(line.saturating_sub(1)).unwrap_or("");
        let caret_len = self.span.end.saturating_sub(self.span.start).max(1);
        let padding = " ".repeat(col.saturating_sub(1));
        let carets =
            "^".repeat(caret_len.min(line_text.len().saturating_sub(col.saturating_sub(1)).max(1)));

        let mut out = format!(
            "{label}[{}]: {}\n  --> {filename}:{line}:{col}\n   |\n{line:>2} | {line_text}\n   | {padding}{carets}\n",
            self.code, self.message
        );
        if let Some(help) = &self.help {
            out.push_str(&format!("   = help: {help}\n"));
        }
        out
    }
}

/// Keeps the first report of each unknown name: later uses of the name are
/// the same mistake, not new ones.
pub(crate) fn drop_repeated_unknown_names(diags: &mut Vec<Diagnostic>) {
    let mut seen = std::collections::HashSet::new();
    diags.retain(|d| d.code != crate::codes::UNKNOWN_NAME || seen.insert(d.message.clone()));
}
