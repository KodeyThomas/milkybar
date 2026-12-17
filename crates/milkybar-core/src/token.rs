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

    // Punctuation
    LBrace,    // {
    RBrace,    // }
    LParen,    // (
    RParen,    // )
    Semi,      // ;
    Colon,     // :
    Comma,     // ,
    Dot,       // .

    // Operators
    Arrow,     // ->
    FatArrow,  // =>
    Eq,        // =
    EqEq,      // ==
    BangEq,    // !=
    Plus,      // +
    Minus,     // -
    Star,      // *

    Eof,
}
