use std::cell::Cell;

use crate::codes;
use crate::int::IntType;
use crate::integer::Integer;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};
use crate::wide::MAX_INTEGER_BITS;

thread_local! {
    static LEXED: Cell<usize> = const { Cell::new(0) };
}

/// The number of texts this thread has lexed, to show that a path generates none.
pub fn lexed() -> usize {
    LEXED.get()
}

pub fn lex(source: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    LEXED.set(LEXED.get() + 1);
    Lexer::new(source).tokenize()
}

pub(crate) fn integer(literal: &str) -> Result<(Integer, Option<IntType>), Vec<Diagnostic>> {
    let mut lexer = Lexer::new(literal);
    lexer.lex_number(0);
    match lexer.tokens.pop() {
        Some(Token {
            kind: TokenKind::Int { value, suffix },
            ..
        }) if lexer.errors.is_empty() => Ok((value, suffix)),
        _ => Err(lexer.errors),
    }
}

struct Lexer<'src> {
    source: &'src str,
    bytes: &'src [u8],
    pos: usize,
    tokens: Vec<Token>,
    errors: Vec<Diagnostic>,
}

impl<'src> Lexer<'src> {
    fn new(source: &'src str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            tokens: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token>, Vec<Diagnostic>> {
        loop {
            self.skip_trivia();
            let start = self.pos;
            let Some(b) = self.peek() else {
                self.tokens
                    .push(Token::new(TokenKind::Eof, Span::new(start, start)));
                break;
            };
            self.lex_token(b, start);
        }
        if self.errors.is_empty() {
            Ok(self.tokens)
        } else {
            Err(self.errors)
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn skip_trivia(&mut self) {
        loop {
            while let Some(b) = self.peek() {
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'/') {
                self.pos += 2;
                while let Some(b) = self.peek() {
                    self.pos += 1;
                    if b == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.peek() == Some(b'/') && self.peek_next() == Some(b'*') {
                let start = self.pos;
                self.pos += 2;
                let mut closed = false;
                while let Some(b) = self.peek() {
                    if b == b'*' && self.peek_next() == Some(b'/') {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.errors.push(Diagnostic::error(
                        codes::UNTERMINATED,
                        "unterminated block comment",
                        Span::new(start, self.pos),
                    ));
                }
                continue;
            }
            break;
        }
    }

    fn lex_token(&mut self, b: u8, start: usize) {
        match b {
            b'0'..=b'9' => self.lex_number(start),
            b'b' if self.peek_next() == Some(b'"') => self.lex_bytes_literal(start),
            b'"' => self.lex_string_literal(start),
            b if b.is_ascii_alphabetic() || b == b'_' => self.lex_ident_or_keyword(start),
            b'(' => self.single(TokenKind::LParen, start),
            b')' => self.single(TokenKind::RParen, start),
            b'{' => self.single(TokenKind::LBrace, start),
            b'}' => self.single(TokenKind::RBrace, start),
            b'[' => self.single(TokenKind::LBracket, start),
            b']' => self.single(TokenKind::RBracket, start),
            b',' => self.single(TokenKind::Comma, start),
            b':' if self.peek_next() == Some(b':') => self.double(TokenKind::ColonColon, start),
            b':' => self.single(TokenKind::Colon, start),
            b';' => self.single(TokenKind::Semicolon, start),
            b'+' if self.peek_next() == Some(b'%') => self.double(TokenKind::PlusPercent, start),
            b'+' => self.single(TokenKind::Plus, start),
            b'-' if self.peek_next() == Some(b'>') => self.double(TokenKind::Arrow, start),
            b'-' if self.peek_next() == Some(b'%') => self.double(TokenKind::MinusPercent, start),
            b'-' => self.single(TokenKind::Minus, start),
            b'*' if self.peek_next() == Some(b'%') => self.double(TokenKind::StarPercent, start),
            b'*' => self.single(TokenKind::Star, start),
            b'/' => self.single(TokenKind::Slash, start),
            b'%' => self.single(TokenKind::Percent, start),
            b'~' => self.single(TokenKind::Not, start),
            b'=' if self.peek_next() == Some(b'=') => self.double(TokenKind::Eq, start),
            b'=' => self.single(TokenKind::Assign, start),
            b'!' if self.peek_next() == Some(b'=') => self.double(TokenKind::Ne, start),
            b'!' => self.single(TokenKind::Bang, start),
            b'<' if self.peek_next() == Some(b'=') => self.double(TokenKind::Le, start),
            b'<' if self.peek_next() == Some(b'<') => self.double(TokenKind::Shl, start),
            b'<' => self.single(TokenKind::Lt, start),
            b'>' if self.peek_next() == Some(b'=') => self.double(TokenKind::Ge, start),
            b'>' if self.peek_next() == Some(b'>') => self.double(TokenKind::Shr, start),
            b'>' => self.single(TokenKind::Gt, start),
            b'&' if self.peek_next() == Some(b'&') => self.double(TokenKind::AndAnd, start),
            b'&' => self.single(TokenKind::And, start),
            b'|' if self.peek_next() == Some(b'|') => self.double(TokenKind::OrOr, start),
            b'|' => self.single(TokenKind::Or, start),
            b'^' => self.single(TokenKind::Xor, start),
            b'.' if self.peek_next() == Some(b'.') => self.double(TokenKind::Range, start),
            b'.' => self.single(TokenKind::Dot, start),
            _other => {
                let len = self.source[start..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                self.pos += len;
                let ch = self.source[start..self.pos].chars().next().unwrap_or('?');
                self.errors.push(Diagnostic::error(
                    codes::UNEXPECTED_CHAR,
                    format!("unexpected character `{ch}`"),
                    Span::new(start, self.pos),
                ));
            }
        }
    }

    fn single(&mut self, kind: TokenKind, start: usize) {
        self.pos += 1;
        self.push(kind, start);
    }

    fn double(&mut self, kind: TokenKind, start: usize) {
        self.pos += 2;
        self.push(kind, start);
    }

    fn push(&mut self, kind: TokenKind, start: usize) {
        self.tokens
            .push(Token::new(kind, Span::new(start, self.pos)));
    }

    fn lex_ident_or_keyword(&mut self, start: usize) {
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = &self.source[start..self.pos];
        let kind = match text {
            "struct" => TokenKind::Struct,
            "const" => TokenKind::Const,
            "table" => TokenKind::Table,
            "fn" => TokenKind::Fn,
            "test" => TokenKind::Test,
            "let" => TokenKind::Let,
            "mut" => TokenKind::Mut,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "for" => TokenKind::For,
            "in" => TokenKind::In,
            "return" => TokenKind::Return,
            "assert" => TokenKind::Assert,
            "as" => TokenKind::As,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            _ => TokenKind::Ident(text.to_string()),
        };
        self.push(kind, start);
    }

    fn lex_number(&mut self, start: usize) {
        let mut radix = 10u32;
        if self.peek() == Some(b'0') {
            match self.peek_next() {
                Some(b'x' | b'X') => {
                    radix = 16;
                    self.pos += 2;
                }
                Some(b'b' | b'B') => {
                    radix = 2;
                    self.pos += 2;
                }
                _ => {}
            }
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'_' || b.is_ascii_hexdigit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = &self.source[digits_start..self.pos];
        let digits: String = raw.chars().filter(|&c| c != '_').collect();
        let value = Integer::parse(&digits, radix).unwrap_or_else(|| {
            let message = if digits.chars().all(|c| c.is_digit(radix)) && !digits.is_empty() {
                format!("integer literal needs more than {MAX_INTEGER_BITS} bits")
            } else {
                format!("invalid digits in an integer literal of base {radix}")
            };
            self.errors.push(Diagnostic::error(
                codes::BAD_INT_LITERAL,
                message,
                Span::new(start, self.pos),
            ));
            Integer::ZERO
        });

        let mut suffix = None;
        if let Some(b) = self.peek()
            && b.is_ascii_alphabetic()
        {
            let s_start = self.pos;
            while let Some(b) = self.peek() {
                if b.is_ascii_alphanumeric() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let text = &self.source[s_start..self.pos];
            match IntType::from_name(text) {
                Some(s) => suffix = Some(s),
                None => {
                    self.errors.push(Diagnostic::error(
                        codes::BAD_INT_LITERAL,
                        format!("invalid integer suffix `{text}`"),
                        Span::new(s_start, self.pos),
                    ));
                }
            }
        }

        self.tokens.push(Token::new(
            TokenKind::Int { value, suffix },
            Span::new(start, self.pos),
        ));
    }

    fn lex_bytes_literal(&mut self, start: usize) {
        self.pos += 1;
        self.lex_quoted(start, true);
    }

    fn lex_string_literal(&mut self, start: usize) {
        self.lex_quoted(start, false);
    }

    fn lex_quoted(&mut self, start: usize, is_bytes: bool) {
        let open = self.pos;
        self.pos += 1;
        let mut content: Vec<u8> = Vec::new();
        let mut closed = false;
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    closed = true;
                    break;
                }
                b'\n' => {
                    self.errors.push(Diagnostic::error(
                        codes::UNTERMINATED,
                        "unterminated string literal",
                        Span::new(start, self.pos),
                    ));
                    break;
                }
                b'\\' => {
                    self.pos += 1;
                    let esc_start = self.pos - 1;
                    let Some(e) = self.peek() else {
                        break;
                    };
                    self.pos += 1;
                    let decoded = match e {
                        b'\\' => Some(b'\\'),
                        b'"' => Some(b'"'),
                        b'n' => Some(b'\n'),
                        b't' => Some(b'\t'),
                        b'r' => Some(b'\r'),
                        b'0' => Some(0),
                        b'x' => {
                            let hi = self.peek().and_then(|c| (c as char).to_digit(16));
                            let lo = self.peek_next().and_then(|c| (c as char).to_digit(16));
                            if let (Some(h), Some(l)) = (hi, lo) {
                                self.pos += 2;
                                Some(((h << 4) | l) as u8)
                            } else {
                                self.errors.push(Diagnostic::error(
                                    codes::BAD_ESCAPE,
                                    "invalid \\x escape (expected two hex digits)",
                                    Span::new(esc_start, self.pos),
                                ));
                                None
                            }
                        }
                        other => {
                            self.errors.push(Diagnostic::error(
                                codes::BAD_ESCAPE,
                                format!("invalid escape `\\{}`", other as char),
                                Span::new(esc_start, self.pos),
                            ));
                            None
                        }
                    };
                    if let Some(v) = decoded {
                        content.push(v);
                    }
                }
                c if c < 0x80 => {
                    content.push(c);
                    self.pos += 1;
                }
                _ => {
                    let len = self.source[self.pos..]
                        .chars()
                        .next()
                        .map_or(1, char::len_utf8);
                    self.errors.push(Diagnostic::error(
                        codes::BAD_ESCAPE,
                        "non-ASCII character in string literal (use \\xNN escapes)",
                        Span::new(self.pos, self.pos + len),
                    ));
                    self.pos += len;
                }
            }
        }
        if !closed {
            self.errors.push(Diagnostic::error(
                codes::UNTERMINATED,
                "unterminated string literal",
                Span::new(open, self.pos),
            ));
        }
        let span = Span::new(start, self.pos);
        if is_bytes {
            self.tokens
                .push(Token::new(TokenKind::Bytes(content), span));
        } else {
            let s = String::from_utf8_lossy(&content).into_owned();
            self.tokens.push(Token::new(TokenKind::Str(s), span));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        lex(src).unwrap().into_iter().map(|t| t.kind).collect()
    }

    #[test]
    fn keywords_and_ops() {
        let k = kinds("fn foo(x: u8) -> bool { return x == 1u8 && !false; }");
        assert!(k.contains(&TokenKind::Fn));
        assert!(k.contains(&TokenKind::Arrow));
        assert!(k.contains(&TokenKind::Eq));
        assert!(k.contains(&TokenKind::AndAnd));
        assert!(k.contains(&TokenKind::Bang));
    }

    #[test]
    fn path_separator() {
        use TokenKind::{Colon, ColonColon, Ident};
        let id = |s: &str| Ident(s.into());
        assert_eq!(
            kinds("a::b: c :::"),
            [
                id("a"),
                ColonColon,
                id("b"),
                Colon,
                id("c"),
                ColonColon,
                Colon,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn int_literals() {
        let k = kinds("0 42 0x1f 0b101 1_000 7u8 1u256");
        let ints: Vec<_> = k
            .into_iter()
            .filter_map(|t| match t {
                TokenKind::Int { value, suffix } => Some((value, suffix)),
                _ => None,
            })
            .collect();
        assert_eq!(ints.len(), 7);
        assert_eq!(ints[1].0, 42.into());
        assert_eq!(ints[2].0, 31.into());
        assert_eq!(ints[3].0, 5.into());
        assert_eq!(ints[4].0, 1000.into());
        assert_eq!(ints[5].1, IntType::from_name("u8"));
        assert_eq!(ints[5].0, 7.into());
    }

    #[test]
    fn bytes_and_strings() {
        let k = kinds(r#"test "keccak" b"\x00\xff""#);
        assert_eq!(k[0], TokenKind::Test);
        assert_eq!(k[1], TokenKind::Str("keccak".into()));
        assert_eq!(k[2], TokenKind::Bytes(vec![0x00, 0xff]));
    }

    #[test]
    fn comments() {
        let k = kinds("// line\n/* block */ let x = 1; // tail");
        assert!(k.contains(&TokenKind::Let));
    }

    #[test]
    fn wrapping_operators() {
        use TokenKind as T;
        let k = kinds("a+%b -% c*%d + %e");
        let ops: Vec<_> = k
            .into_iter()
            .filter(|t| !matches!(t, T::Ident(_) | T::Eof))
            .collect();
        assert_eq!(
            ops,
            [
                T::PlusPercent,
                T::MinusPercent,
                T::StarPercent,
                T::Plus,
                T::Percent
            ]
        );
    }

    #[test]
    fn overflow_literal_is_error() {
        let widest = format!("0x{}", "f".repeat(16_384));
        assert!(lex(&widest).is_ok());
        let errors = lex(&format!("{widest}0")).unwrap_err();
        assert_eq!(
            errors[0].message,
            "integer literal needs more than 65536 bits"
        );
        assert!(lex("0x").is_err() && lex("12ab").is_err());
    }
}
