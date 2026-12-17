//! Byte spans and precise source diagnostics for the implementation-tier
//! language. Self-contained (no dependency on `milkybar-core`) so the front
//! end cannot conflict with the engine crate.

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

    /// 1-indexed `(line, col)` of the span start. `col` counts characters, not
    /// bytes, and the offset is snapped down to a UTF-8 character boundary so
    /// malformed input can never panic the renderer.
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
    pub message: String,
    pub span: Span,
    pub help: Option<String>,
}

impl Diagnostic {
    pub fn error(message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Error,
            message: message.into(),
            span,
            help: None,
        }
    }

    pub fn warning(message: impl Into<String>, span: Span) -> Self {
        Self {
            severity: Severity::Warning,
            message: message.into(),
            span,
            help: None,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    /// Render a source snippet with carets, in the same shape as the core CLI.
    pub fn render(&self, filename: &str, source: &str) -> String {
        let (line, col) = self.span.line_col(source);
        let label = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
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
        if let Some(help) = &self.help {
            out.push_str(&format!("   = help: {help}\n"));
        }
        out
    }
}
