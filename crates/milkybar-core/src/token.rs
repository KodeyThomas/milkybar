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

    Ident(String),
    Int(u64),
    String(String),
    Bytes(Vec<u8>),

    LBrace,
    RBrace,
    LParen,
    RParen,
    Semi,
    Colon,
    Comma,
    Dot,
    LBracket,
    RBracket,

    Arrow,
    FatArrow,
    Eq,
    EqEq,
    BangEq,
    Plus,
    Minus,
    Star,
    PlusPlus,
    Lt,
    Gt,
    Le,
    Ge,

    Eof,
}

impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Ident(name) => return write!(f, "identifier `{name}`"),
            Self::Int(n) => return write!(f, "integer `{n}`"),
            Self::String(s) => return write!(f, "string {s:?}"),
            Self::Bytes(b) => return write!(f, "byte literal of {} bytes", b.len()),
            Self::Eof => return f.write_str("end of file"),
            Self::Protocol => "protocol",
            Self::Group => "group",
            Self::Fn => "fn",
            Self::Role => "role",
            Self::Step => "step",
            Self::Verify => "verify",
            Self::Secret => "secret",
            Self::Public => "public",
            Self::Nonce => "nonce",
            Self::Let => "let",
            Self::Knows => "knows",
            Self::Reveal => "reveal",
            Self::Assert => "assert",
            Self::True => "true",
            Self::False => "false",
            Self::LBrace => "{",
            Self::RBrace => "}",
            Self::LParen => "(",
            Self::RParen => ")",
            Self::Semi => ";",
            Self::Colon => ":",
            Self::Comma => ",",
            Self::Dot => ".",
            Self::LBracket => "[",
            Self::RBracket => "]",
            Self::Arrow => "->",
            Self::FatArrow => "=>",
            Self::Eq => "=",
            Self::EqEq => "==",
            Self::BangEq => "!=",
            Self::Plus => "+",
            Self::Minus => "-",
            Self::Star => "*",
            Self::PlusPlus => "++",
            Self::Lt => "<",
            Self::Gt => ">",
            Self::Le => "<=",
            Self::Ge => ">=",
        };
        write!(f, "`{text}`")
    }
}
