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
        milkybar_source::line_col(source, self.start, milkybar_source::Column::Byte)
    }

    pub fn file_span(self, file: milkybar_source::SourceId) -> milkybar_source::FileSpan {
        milkybar_source::FileSpan::new(file, self.start, self.end)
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
    pub code: &'static str,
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

    pub fn is_ill_formed(&self) -> bool {
        self.severity == Severity::Error && !self.discipline
    }

    pub fn into_shared(
        &self,
        registry: &milkybar_source::Registry,
        file: milkybar_source::SourceId,
        stage: milkybar_source::Stage,
    ) -> Option<milkybar_source::Diagnostic> {
        let span = self.span.file_span(file);
        registry.validate(span).ok()?;
        let severity = match self.severity {
            Severity::Error => milkybar_source::Severity::Error,
            Severity::Warning => milkybar_source::Severity::Warning,
        };
        Some(milkybar_source::Diagnostic {
            severity,
            code: self.code,
            stage,
            message: self.message.clone(),
            span,
            related: Vec::new(),
            help: self.help.clone(),
            discipline: self.discipline,
        })
    }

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

pub(crate) fn drop_repeated_unknown_names(diags: &mut Vec<Diagnostic>) {
    let mut seen = std::collections::HashSet::new();
    diags.retain(|d| d.code != crate::codes::UNKNOWN_NAME || seen.insert(d.message.clone()));
}
