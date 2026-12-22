use crate::int::IntType;
use crate::integer::Integer;
use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Int {
        value: Integer,
        suffix: Option<IntType>,
    },
    Bytes(Vec<u8>),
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

    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Colon,
    ColonColon,
    Semicolon,
    Dot,
    Range,
    Assign,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Star,
    PlusPercent,
    MinusPercent,
    StarPercent,
    Slash,
    Percent,
    Shl,
    Shr,
    And,
    Or,
    Xor,
    Not,
    Bang,
    AndAnd,
    OrOr,
    Arrow,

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
