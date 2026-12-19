//! Lexer token definitions for the implementation-tier language.

use crate::span::Span;
use crate::types::Bits;
use crate::u256::U256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    /// Unsigned integer literal; the type suffix is carried in `suffix`.
    Int {
        value: U256,
        suffix: Option<Bits>,
    },
    /// Byte-string literal body (raw bytes, escapes decoded).
    Bytes(Vec<u8>),
    /// A `test "name"` label.
    Str(String),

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

    LBrace,   // {
    RBrace,   // }
    LParen,   // (
    RParen,   // )
    LBracket, // [
    RBracket, // ]
    Comma,
    Colon,
    ColonColon, // ::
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
    PlusPercent,  // +%
    MinusPercent, // -%
    StarPercent,  // *%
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
