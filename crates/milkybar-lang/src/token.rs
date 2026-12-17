//! Lexer token definitions for the implementation-tier language.

use crate::span::Span;
use crate::u256::U256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Literals and names.
    Ident(String),
    /// Unsigned integer literal with optional type suffix already stripped
    /// (the suffix is carried in `suffix`).
    Int {
        value: U256,
        suffix: Option<UIntSuffix>,
    },
    /// Byte-string literal body (raw bytes, escapes decoded).
    Bytes(Vec<u8>),
    /// A `test "name"` label.
    Str(String),

    // Keywords.
    Struct,
    Const,
    Table,
    Fn,
    Test,
    Let,
    Mut,
    If,
    Else,
    For,
    In,
    Return,
    Assert,
    As,
    True,
    False,

    // Punctuation.
    LBrace,   // {
    RBrace,   // }
    LParen,   // (
    RParen,   // )
    LBracket, // [
    RBracket, // ]
    Comma,
    Colon,
    Semicolon,
    Dot,
    Range,  // ..
    Assign, // =
    Eq,     // ==
    Ne,     // !=
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Shl,    // <<
    Shr,    // >>
    And,    // &
    Or,     // |
    Xor,    // ^
    Not,    // ~
    Bang,   // !
    AndAnd, // &&
    OrOr,   // ||
    Arrow,  // ->

    Eof,
}

/// The six fixed-width unsigned integer widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UIntSuffix {
    U8,
    U16,
    U32,
    U64,
    U128,
    U256,
}

impl UIntSuffix {
    pub fn bits(self) -> u32 {
        match self {
            UIntSuffix::U8 => 8,
            UIntSuffix::U16 => 16,
            UIntSuffix::U32 => 32,
            UIntSuffix::U64 => 64,
            UIntSuffix::U128 => 128,
            UIntSuffix::U256 => 256,
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "u8" => Some(UIntSuffix::U8),
            "u16" => Some(UIntSuffix::U16),
            "u32" => Some(UIntSuffix::U32),
            "u64" => Some(UIntSuffix::U64),
            "u128" => Some(UIntSuffix::U128),
            "u256" => Some(UIntSuffix::U256),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

impl Token {
    pub fn new(kind: TokenKind, span: Span) -> Self {
        Self { kind, span }
    }
}
