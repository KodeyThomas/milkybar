//! Lowering diagnostics.

use std::fmt;

use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_vm::verifier::RejectReason;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LowerError {
    pub span: Span,
    pub kind: LowerErrorKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LowerErrorKind {
    UnknownEntry(String),
    /// An entry that names a function of an imported module (L0449).
    ImportedEntry(String),
    /// An entry reachable from another entry of the same artifact.
    EntryCalled(String),
    /// The same entry listed twice for one artifact.
    DuplicateEntry(String),
    UnknownFunction(String),
    /// A `prim_*` function whose signature is not its precompile's, so it
    /// cannot lower to `XOP` on `vm-isa-2`.
    PrimSignature(String),
    UnknownConstant(String),
    UnsupportedType {
        what: &'static str,
        ty: Type,
    },
    UnsupportedExpression(&'static str),
    UnsupportedPlace(&'static str),
    TooManyParameters(usize),
    MissingEntryCapacity(String),
    InvalidEntryShape(String),
    EntryWordsTooLarge {
        what: &'static str,
        words: u64,
    },
    FunctionWordsTooLarge {
        what: &'static str,
        words: u64,
    },
    LayoutTooLarge {
        words: u64,
    },
    Verification(RejectReason),
    Internal(&'static str),
}

impl fmt::Display for LowerErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LowerErrorKind::UnknownEntry(name) => {
                write!(f, "entry function `{name}` not found")
            }
            LowerErrorKind::ImportedEntry(name) => {
                write!(
                    f,
                    "entry `{name}` is a function of an imported module (L0449); wrap it in a root function"
                )
            }
            LowerErrorKind::EntryCalled(name) => {
                write!(
                    f,
                    "entry `{name}` is called by another entry of the same artifact"
                )
            }
            LowerErrorKind::DuplicateEntry(name) => write!(f, "entry `{name}` is listed twice"),
            LowerErrorKind::UnknownFunction(name) => write!(f, "unknown function `{name}`"),
            LowerErrorKind::PrimSignature(name) => write!(
                f,
                "`{name}` must take its precompile's descriptor and then its operands, each `u256` or a struct of `u256` coordinates, and return `bool` or a struct `{{ ok: bool, .. }}` holding its output (`lib/lang/prims.mb`); a hash prim takes and returns its state and block as `[u32; N]` (SHA-256) or `[u64; N]` arrays"
            ),
            LowerErrorKind::UnknownConstant(name) => write!(f, "unknown constant `{name}`"),
            LowerErrorKind::UnsupportedType { what, ty } => {
                write!(f, "unsupported {what} `{ty}`")
            }
            LowerErrorKind::UnsupportedExpression(what) => {
                write!(f, "unsupported expression: {what}")
            }
            LowerErrorKind::UnsupportedPlace(what) => {
                write!(f, "unsupported assignment target: {what}")
            }
            LowerErrorKind::TooManyParameters(count) => write!(
                f,
                "function has {count} parameters; vm-isa-1 allows at most {}",
                u16::MAX
            ),
            LowerErrorKind::MissingEntryCapacity(what) => write!(
                f,
                "entry {what} has type `bytes` and needs a word capacity in EntryShape"
            ),
            LowerErrorKind::InvalidEntryShape(message) => {
                write!(f, "invalid entry shape: {message}")
            }
            LowerErrorKind::EntryWordsTooLarge { what, words } => write!(
                f,
                "entry {what} needs {words} stack words; vm-isa-1 allows at most {}",
                u16::MAX
            ),
            LowerErrorKind::FunctionWordsTooLarge { what, words } => write!(
                f,
                "function {what} needs {words} stack words; vm-isa-1 allows at most {}",
                u16::MAX
            ),
            LowerErrorKind::LayoutTooLarge { words } => write!(
                f,
                "frame layout needs {words} words; lowering supports at most {}",
                crate::MAX_LAYOUT_WORDS
            ),
            LowerErrorKind::Verification(reason) => {
                write!(f, "lowered artifact failed verification: {reason}")
            }
            LowerErrorKind::Internal(message) => {
                write!(f, "internal lowering invariant: {message}")
            }
        }
    }
}

impl LowerError {
    /// The source span, or `None` for an error about the whole program (such as an unknown entry),
    /// which carries the placeholder span `0..0`.
    pub fn source_span(&self) -> Option<Span> {
        (self.span != Span::new(0, 0)).then_some(self.span)
    }
}

impl fmt::Display for LowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.source_span() {
            Some(span) => write!(f, "{} at bytes {}..{}", self.kind, span.start, span.end),
            None => write!(f, "{}", self.kind),
        }
    }
}

impl std::error::Error for LowerError {}
