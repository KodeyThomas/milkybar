pub mod scan;

use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SourceId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileSpan {
    pub file: SourceId,
    pub start: usize,
    pub end: usize,
}

impl FileSpan {
    pub fn new(file: SourceId, start: usize, end: usize) -> Self {
        Self { file, start, end }
    }

    pub fn merge(self, other: Self) -> Result<Self, SourceError> {
        if self.file != other.file {
            return Err(SourceError::CrossFileSpan);
        }
        if self.end < self.start || other.end < other.start {
            return Err(SourceError::InvertedRange);
        }
        Ok(Self {
            file: self.file,
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        })
    }

    pub fn is_empty(self) -> bool {
        self.start == self.end
    }

    pub fn contains(self, offset: usize) -> bool {
        self.start <= offset && offset < self.end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    UnknownFile,
    OutOfRange,
    InvertedRange,
    CrossFileSpan,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::UnknownFile => "unknown source file",
            Self::OutOfRange => "span outside the source",
            Self::InvertedRange => "span end before its start",
            Self::CrossFileSpan => "span crosses source files",
        };
        f.write_str(text)
    }
}

impl std::error::Error for SourceError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Byte,
    Char,
}

pub fn line_col(source: &str, offset: usize, column: Column) -> (usize, usize) {
    let mut clamped = offset.min(source.len());
    while clamped > 0 && !source.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let prefix = &source[..clamped];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_prefix = match prefix.rfind('\n') {
        Some(pos) => &prefix[pos + 1..],
        None => prefix,
    };
    let col = match column {
        Column::Byte => line_prefix.len() + 1,
        Column::Char => line_prefix.chars().count() + 1,
    };
    (line, col)
}

#[derive(Debug, Clone, Default)]
struct File {
    path: String,
    text: String,
    line_starts: Vec<usize>,
}

impl File {
    fn new(path: impl Into<String>, text: impl Into<String>) -> Self {
        let text = text.into();
        let mut line_starts = vec![0];
        for (i, b) in text.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self {
            path: path.into(),
            text,
            line_starts,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    files: Vec<File>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, path: impl Into<String>, text: impl Into<String>) -> SourceId {
        let id = SourceId(self.files.len() as u32);
        self.files.push(File::new(path, text));
        id
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn get(&self, id: SourceId) -> Option<&str> {
        self.files.get(id.0 as usize).map(|f| f.text.as_str())
    }

    pub fn path(&self, id: SourceId) -> Option<&str> {
        self.files.get(id.0 as usize).map(|f| f.path.as_str())
    }

    pub fn line_starts(&self, id: SourceId) -> Option<&[usize]> {
        self.files
            .get(id.0 as usize)
            .map(|f| f.line_starts.as_slice())
    }

    pub fn line(&self, id: SourceId, offset: usize) -> Option<usize> {
        let starts = self.line_starts(id)?;
        Some(starts.partition_point(|&start| start <= offset))
    }

    pub fn line_text(&self, id: SourceId, line: usize) -> Option<&str> {
        let file = self.files.get(id.0 as usize)?;
        let start = *file.line_starts.get(line.checked_sub(1)?)?;
        let end = file
            .line_starts
            .get(line)
            .map_or(file.text.len(), |&next| next.saturating_sub(1));
        Some(&file.text[start..end.min(file.text.len())])
    }

    pub fn validate(&self, span: FileSpan) -> Result<(), SourceError> {
        let Some(file) = self.files.get(span.file.0 as usize) else {
            return Err(SourceError::UnknownFile);
        };
        if span.end < span.start || span.end > file.text.len() {
            return Err(if span.end < span.start {
                SourceError::InvertedRange
            } else {
                SourceError::OutOfRange
            });
        }
        Ok(())
    }

    pub fn line_col(&self, span: FileSpan, column: Column) -> Option<(usize, usize)> {
        self.validate(span).ok()?;
        let text = self.get(span.file)?;
        Some(line_col(text, span.start, column))
    }

    pub fn byte_line_col(&self, span: FileSpan) -> Option<(usize, usize)> {
        self.line_col(span, Column::Byte)
    }

    pub fn char_line_col(&self, span: FileSpan) -> Option<(usize, usize)> {
        self.line_col(span, Column::Char)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Parse,
    Resolve,
    Type,
    Effects,
    Secrecy,
    Lower,
    Verify,
    Publish,
    Execute,
    Test,
    Property,
}

impl Stage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "parse",
            Self::Resolve => "resolve",
            Self::Type => "type",
            Self::Effects => "effects",
            Self::Secrecy => "secrecy",
            Self::Lower => "lower",
            Self::Verify => "verify",
            Self::Publish => "publish",
            Self::Execute => "execute",
            Self::Test => "test",
            Self::Property => "property",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Related {
    pub message: String,
    pub span: FileSpan,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub stage: Stage,
    pub message: String,
    pub span: FileSpan,
    pub related: Vec<Related>,
    pub help: Option<String>,
    pub discipline: bool,
}

impl Diagnostic {
    pub fn error(
        code: &'static str,
        stage: Stage,
        message: impl Into<String>,
        span: FileSpan,
    ) -> Self {
        Self {
            severity: Severity::Error,
            code,
            stage,
            message: message.into(),
            span,
            related: Vec::new(),
            help: None,
            discipline: false,
        }
    }

    pub fn warning(
        code: &'static str,
        stage: Stage,
        message: impl Into<String>,
        span: FileSpan,
    ) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            stage,
            message: message.into(),
            span,
            related: Vec::new(),
            help: None,
            discipline: false,
        }
    }

    pub fn with_help(mut self, help: impl Into<String>) -> Self {
        self.help = Some(help.into());
        self
    }

    pub fn with_related(mut self, message: impl Into<String>, span: FileSpan) -> Self {
        self.related.push(Related {
            message: message.into(),
            span,
        });
        self
    }

    pub fn with_discipline(mut self, discipline: bool) -> Self {
        self.discipline = discipline;
        self
    }

    pub fn is_ill_formed(&self) -> bool {
        self.severity == Severity::Error && !self.discipline
    }

    pub fn validate(&self, registry: &Registry) -> Result<(), SourceError> {
        registry.validate(self.span)?;
        for related in &self.related {
            registry.validate(related.span)?;
        }
        Ok(())
    }
}

fn json_escape(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    json_escape(text, &mut out);
    out
}

fn site_json(registry: &Registry, span: FileSpan) -> Option<BTreeMap<&'static str, String>> {
    let path = registry.path(span.file)?;
    let (line, column) = registry.char_line_col(span)?;
    let mut map = BTreeMap::new();
    map.insert("column", column.to_string());
    map.insert("end", span.end.to_string());
    map.insert("line", line.to_string());
    map.insert("path", json_string(path));
    map.insert("start", span.start.to_string());
    Some(map)
}

fn object_json(map: &BTreeMap<&'static str, String>) -> String {
    let mut out = String::from("{");
    for (i, (key, value)) in map.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(key);
        out.push_str("\":");
        out.push_str(value);
    }
    out.push('}');
    out
}

pub fn diagnostic_json_v2(registry: &Registry, d: &Diagnostic) -> String {
    let mut map = BTreeMap::new();
    map.insert("code", json_string(d.code));
    map.insert("discipline", d.discipline.to_string());
    map.insert("kind", json_string("diagnostic"));
    map.insert("message", json_string(&d.message));
    map.insert("severity", json_string(d.severity.as_str()));
    map.insert("stage", json_string(d.stage.as_str()));
    map.insert("v", "2".to_string());
    if let Some(help) = &d.help {
        map.insert("help", json_string(help));
    }
    let site = site_json(registry, d.span);
    map.insert(
        "site",
        site.map_or_else(|| "null".to_string(), |site| object_json(&site)),
    );
    let related: Vec<_> = (d.related.iter())
        .filter_map(|related| {
            let mut site = site_json(registry, related.span)?;
            site.insert("message", json_string(&related.message));
            Some(object_json(&site))
        })
        .collect();
    map.insert("related", format!("[{}]", related.join(",")));
    object_json(&map)
}
