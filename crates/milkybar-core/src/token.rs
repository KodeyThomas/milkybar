use std::fmt;

use crate::span::Span;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    // Keywords
    Protocol,
    Group,
    Fn,
    Role,
    Step,
    Verify,
    Secret,
    Public,
    Nonce,
    Let,
    Knows,
    Reveal,
    Assert,
    True,
    False,

    // Identifiers & Literals
    Ident(String),
    Int(u64),
    String(String),
    /// A byte literal, `b"..."` or `0x..` (WS20 part b).
    Bytes(Vec<u8>),

    // Punctuation
    LBrace,   // {
    RBrace,   // }
    LParen,   // (
    RParen,   // )
    Semi,     // ;
    Colon,    // :
    Comma,    // ,
    Dot,      // .
    LBracket, // [
    RBracket, // ]

    // Operators
    Arrow,    // ->
    FatArrow, // =>
    Eq,       // =
    EqEq,     // ==
    BangEq,   // !=
    Plus,     // +
    Minus,    // -
    Star,     // *
    PlusPlus, // ++
    Lt,       // <
    Gt,       // >
    Le,       // <=
    Ge,       // >=

    Eof,
}

/// How diagnostics name a token: the source text in backticks, or a description.
impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            TokenKind::Ident(name) => return write!(f, "identifier `{name}`"),
            TokenKind::Int(n) => return write!(f, "integer `{n}`"),
            TokenKind::String(s) => return write!(f, "string {s:?}"),
            TokenKind::Bytes(b) => return write!(f, "byte literal of {} bytes", b.len()),
            TokenKind::Eof => return f.write_str("end of file"),
            TokenKind::Protocol => "protocol",
            TokenKind::Group => "group",
            TokenKind::Fn => "fn",
            TokenKind::Role => "role",
            TokenKind::Step => "step",
            TokenKind::Verify => "verify",
            TokenKind::Secret => "secret",
            TokenKind::Public => "public",
            TokenKind::Nonce => "nonce",
            TokenKind::Let => "let",
            TokenKind::Knows => "knows",
            TokenKind::Reveal => "reveal",
            TokenKind::Assert => "assert",
            TokenKind::True => "true",
            TokenKind::False => "false",
            TokenKind::LBrace => "{",
            TokenKind::RBrace => "}",
            TokenKind::LParen => "(",
            TokenKind::RParen => ")",
            TokenKind::Semi => ";",
            TokenKind::Colon => ":",
            TokenKind::Comma => ",",
            TokenKind::Dot => ".",
            TokenKind::LBracket => "[",
            TokenKind::RBracket => "]",
            TokenKind::Arrow => "->",
            TokenKind::FatArrow => "=>",
            TokenKind::Eq => "=",
            TokenKind::EqEq => "==",
            TokenKind::BangEq => "!=",
            TokenKind::Plus => "+",
            TokenKind::Minus => "-",
            TokenKind::Star => "*",
            TokenKind::PlusPlus => "++",
            TokenKind::Lt => "<",
            TokenKind::Gt => ">",
            TokenKind::Le => "<=",
            TokenKind::Ge => ">=",
        };
        write!(f, "`{text}`")
    }
}
