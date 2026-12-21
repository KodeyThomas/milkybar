use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Io,
    Size,
    Utf8,
    Json,
    JsonOrder,
    JsonDup,
    JsonWs,
    FieldUnknown,
    FieldType,
    IntFormat,
    HexFormat,
    CertVersion,
    Version,
    Path,
    SourceHash,
    Span,
    GoalText,
    GoalShape,
    ModelId,
    ModelHash,
    ModelAssurance,
    SearchArity,
    SearchRadix,
    SearchProduct,
    ResultScope,
    EvidenceHash,
    EvidenceResult,
    Engine,
    Seed,
    SelfRef,
    Limitations,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Io => "E_IO",
            Self::Size => "E_SIZE",
            Self::Utf8 => "E_UTF8",
            Self::Json => "E_JSON",
            Self::JsonOrder => "E_JSON_ORDER",
            Self::JsonDup => "E_JSON_DUP",
            Self::JsonWs => "E_JSON_WS",
            Self::FieldUnknown => "E_FIELD_UNKNOWN",
            Self::FieldType => "E_FIELD_TYPE",
            Self::IntFormat => "E_INT_FORMAT",
            Self::HexFormat => "E_HEX_FORMAT",
            Self::CertVersion => "E_CERT_VERSION",
            Self::Version => "E_VERSION",
            Self::Path => "E_PATH",
            Self::SourceHash => "E_SOURCE_HASH",
            Self::Span => "E_SPAN",
            Self::GoalText => "E_GOAL_TEXT",
            Self::GoalShape => "E_GOAL_SHAPE",
            Self::ModelId => "E_MODEL_ID",
            Self::ModelHash => "E_MODEL_HASH",
            Self::ModelAssurance => "E_MODEL_ASSURANCE",
            Self::SearchArity => "E_SEARCH_ARITY",
            Self::SearchRadix => "E_SEARCH_RADIX",
            Self::SearchProduct => "E_SEARCH_PRODUCT",
            Self::ResultScope => "E_RESULT_SCOPE",
            Self::EvidenceHash => "E_EVIDENCE_HASH",
            Self::EvidenceResult => "E_EVIDENCE_RESULT",
            Self::Engine => "E_ENGINE",
            Self::Seed => "E_SEED",
            Self::SelfRef => "E_SELF",
            Self::Limitations => "E_LIMITATIONS",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub pointer: String,
    pub message: String,
}

impl Error {
    pub fn new(code: ErrorCode, pointer: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            pointer: pointer.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} at {}: {}",
            self.code.as_str(),
            self.pointer,
            self.message
        )
    }
}

impl std::error::Error for Error {}

pub fn pointer_join(pointer: &str, token: &str) -> String {
    let mut out = String::with_capacity(pointer.len() + token.len() + 1);
    out.push_str(pointer);
    out.push('/');
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            other => out.push(other),
        }
    }
    out
}
