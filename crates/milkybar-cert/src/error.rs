//! Typed rejection errors for the offline model-check certificate checker.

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
            ErrorCode::Io => "E_IO",
            ErrorCode::Size => "E_SIZE",
            ErrorCode::Utf8 => "E_UTF8",
            ErrorCode::Json => "E_JSON",
            ErrorCode::JsonOrder => "E_JSON_ORDER",
            ErrorCode::JsonDup => "E_JSON_DUP",
            ErrorCode::JsonWs => "E_JSON_WS",
            ErrorCode::FieldUnknown => "E_FIELD_UNKNOWN",
            ErrorCode::FieldType => "E_FIELD_TYPE",
            ErrorCode::IntFormat => "E_INT_FORMAT",
            ErrorCode::HexFormat => "E_HEX_FORMAT",
            ErrorCode::CertVersion => "E_CERT_VERSION",
            ErrorCode::Version => "E_VERSION",
            ErrorCode::Path => "E_PATH",
            ErrorCode::SourceHash => "E_SOURCE_HASH",
            ErrorCode::Span => "E_SPAN",
            ErrorCode::GoalText => "E_GOAL_TEXT",
            ErrorCode::GoalShape => "E_GOAL_SHAPE",
            ErrorCode::ModelId => "E_MODEL_ID",
            ErrorCode::ModelHash => "E_MODEL_HASH",
            ErrorCode::ModelAssurance => "E_MODEL_ASSURANCE",
            ErrorCode::SearchArity => "E_SEARCH_ARITY",
            ErrorCode::SearchRadix => "E_SEARCH_RADIX",
            ErrorCode::SearchProduct => "E_SEARCH_PRODUCT",
            ErrorCode::ResultScope => "E_RESULT_SCOPE",
            ErrorCode::EvidenceHash => "E_EVIDENCE_HASH",
            ErrorCode::EvidenceResult => "E_EVIDENCE_RESULT",
            ErrorCode::Engine => "E_ENGINE",
            ErrorCode::Seed => "E_SEED",
            ErrorCode::SelfRef => "E_SELF",
            ErrorCode::Limitations => "E_LIMITATIONS",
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

/// Escape one reference token for a JSON pointer (RFC 6901).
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
