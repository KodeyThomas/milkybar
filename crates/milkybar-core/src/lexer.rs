use crate::codes;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};

/// Tokenize Milkybar source code into a stream of `Token`s ending with `TokenKind::Eof`.
pub fn lex(source: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    let mut lexer = Lexer::new(source);
    lexer.tokenize()
}

struct Lexer<'src> {
    source: &'src str,
    bytes: &'src [u8],
    pos: usize,
}

impl<'src> Lexer<'src> {
    fn new(source: &'src str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.bytes.get(self.pos + 1).copied()
    }

    fn advance(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_whitespace_and_comments(&mut self) {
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

            break;
        }
    }

    fn lex_ident_or_keyword(&mut self, start: usize) -> Token {
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = &self.source[start..self.pos];
        let kind = match text {
            "protocol" => TokenKind::Protocol,
            "group" => TokenKind::Group,
            "fn" => TokenKind::Fn,
            "role" => TokenKind::Role,
            "step" => TokenKind::Step,
            "verify" => TokenKind::Verify,
            "secret" => TokenKind::Secret,
            "public" => TokenKind::Public,
            "nonce" => TokenKind::Nonce,
            "let" => TokenKind::Let,
            "knows" => TokenKind::Knows,
            "reveal" => TokenKind::Reveal,
            "assert" => TokenKind::Assert,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            _ => TokenKind::Ident(text.to_string()),
        };
        Token::new(kind, Span::new(start, self.pos))
    }

    fn lex_int(&mut self, start: usize) -> Result<Token, Diagnostic> {
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let span = Span::new(start, self.pos);
        let text = &self.source[start..self.pos];
        match text.parse::<u64>() {
            Ok(val) => Ok(Token::new(TokenKind::Int(val), span)),
            Err(_) => Err(Diagnostic::error(
                format!("integer literal `{text}` overflows u64"),
                span,
            )
            .with_code(codes::INT_OVERFLOW)),
        }
    }

    /// `0x` and an even, non-zero number of hex digits: one byte per pair.
    fn lex_hex(&mut self, start: usize) -> Result<Token, Diagnostic> {
        self.pos += 1;
        let digits = self.pos;
        while self
            .peek()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            self.pos += 1;
        }
        let span = Span::new(start, self.pos);
        let text = &self.source[digits..self.pos];
        let bad = || {
            Diagnostic::error(format!("invalid hex literal `0x{text}`"), span)
                .with_help("a hex literal is `0x` and an even, non-zero number of hex digits")
                .with_code(codes::BAD_BYTE_LITERAL)
        };
        if text.is_empty()
            || !text.len().is_multiple_of(2)
            || !text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(bad());
        }
        let bytes = (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| bad()))
            .collect::<Result<Vec<u8>, _>>()?;
        Ok(Token::new(TokenKind::Bytes(bytes), span))
    }

    /// `b"..."` after its opening `b"`: printable ASCII and the escapes `\\`, `\"`, `\n`,
    /// `\t` and `\xNN`, at least one byte.
    fn lex_byte_string(&mut self, start: usize) -> Result<Token, Diagnostic> {
        let mut value = Vec::new();
        let bad = |msg: String, span: Span| {
            Diagnostic::error(msg, span).with_code(codes::BAD_BYTE_LITERAL)
        };
        loop {
            let at = self.pos;
            match self.advance() {
                Some(b'"') if value.is_empty() => {
                    return Err(bad(
                        "a byte literal has at least one byte".into(),
                        Span::new(start, self.pos),
                    ));
                }
                Some(b'"') => {
                    return Ok(Token::new(
                        TokenKind::Bytes(value),
                        Span::new(start, self.pos),
                    ));
                }
                Some(b'\\') => {
                    let byte = match self.advance() {
                        Some(b'"') => Some(b'"'),
                        Some(b'\\') => Some(b'\\'),
                        Some(b'n') => Some(b'\n'),
                        Some(b't') => Some(b'\t'),
                        Some(b'x') => self
                            .source
                            .get(self.pos..self.pos + 2)
                            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                            .and_then(|h| u8::from_str_radix(h, 16).ok())
                            .inspect(|_| self.pos += 2),
                        _ => None,
                    };
                    match byte {
                        Some(b) => value.push(b),
                        None => {
                            return Err(bad(
                                "unknown escape in a byte literal".into(),
                                Span::new(at, self.pos),
                            )
                            .with_help(
                                "the escapes are `\\\\`, `\\\"`, `\\n`, `\\t` and `\\xNN`",
                            ));
                        }
                    }
                }
                Some(b) if (0x20..0x7f).contains(&b) => value.push(b),
                _ => {
                    return Err(bad(
                        "unterminated byte literal, or a byte outside printable ASCII".into(),
                        Span::new(start, self.pos),
                    )
                    .with_help("write other bytes as `\\xNN`"));
                }
            }
        }
    }

    fn lex_string(&mut self, start: usize) -> Result<Token, Diagnostic> {
        // Opening `"` already consumed.
        let mut value = String::new();
        while let Some(b) = self.peek() {
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(Token::new(
                        TokenKind::String(value),
                        Span::new(start, self.pos),
                    ));
                }
                b'\n' => {
                    return Err(Diagnostic::error(
                        "unterminated string literal",
                        Span::new(start, self.pos),
                    )
                    .with_code(codes::UNTERMINATED_STRING));
                }
                b'\\' => {
                    self.pos += 1;
                    match self.advance() {
                        Some(b'"') => value.push('"'),
                        Some(b'\\') => value.push('\\'),
                        Some(b'n') => value.push('\n'),
                        Some(b't') => value.push('\t'),
                        Some(other) => {
                            let esc_span = Span::new(self.pos - 2, self.pos);
                            return Err(Diagnostic::error(
                                format!("unknown escape sequence `\\{}`", other as char),
                                esc_span,
                            )
                            .with_code(codes::UNKNOWN_ESCAPE));
                        }
                        None => {
                            return Err(Diagnostic::error(
                                "unterminated string literal",
                                Span::new(start, self.pos),
                            )
                            .with_code(codes::UNTERMINATED_STRING));
                        }
                    }
                }
                _ => {
                    let ch = self.source[self.pos..].chars().next().unwrap();
                    value.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }

        Err(
            Diagnostic::error("unterminated string literal", Span::new(start, self.pos))
                .with_code(codes::UNTERMINATED_STRING),
        )
    }

    fn tokenize(&mut self) -> Result<Vec<Token>, Vec<Diagnostic>> {
        let mut tokens = Vec::new();
        let mut diagnostics = Vec::new();

        loop {
            self.skip_whitespace_and_comments();
            let start = self.pos;
            let Some(b) = self.advance() else {
                tokens.push(Token::new(TokenKind::Eof, Span::new(self.pos, self.pos)));
                break;
            };

            let single = match b {
                b'{' => Some(TokenKind::LBrace),
                b'}' => Some(TokenKind::RBrace),
                b'(' => Some(TokenKind::LParen),
                b')' => Some(TokenKind::RParen),
                b';' => Some(TokenKind::Semi),
                b':' => Some(TokenKind::Colon),
                b',' => Some(TokenKind::Comma),
                b'.' => Some(TokenKind::Dot),
                b'[' => Some(TokenKind::LBracket),
                b']' => Some(TokenKind::RBracket),
                b'<' | b'>' if self.peek() == Some(b'=') => {
                    self.pos += 1;
                    Some(if b == b'<' {
                        TokenKind::Le
                    } else {
                        TokenKind::Ge
                    })
                }
                b'<' => Some(TokenKind::Lt),
                b'>' => Some(TokenKind::Gt),
                b'+' if self.peek() == Some(b'+') => {
                    self.pos += 1;
                    Some(TokenKind::PlusPlus)
                }
                b'+' => Some(TokenKind::Plus),
                b'*' => Some(TokenKind::Star),
                _ => None,
            };

            if let Some(kind) = single {
                tokens.push(Token::new(kind, Span::new(start, self.pos)));
                continue;
            }

            match b {
                b'-' => {
                    if self.peek() == Some(b'>') {
                        self.pos += 1;
                        tokens.push(Token::new(TokenKind::Arrow, Span::new(start, self.pos)));
                    } else {
                        tokens.push(Token::new(TokenKind::Minus, Span::new(start, self.pos)));
                    }
                }
                b'=' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        tokens.push(Token::new(TokenKind::EqEq, Span::new(start, self.pos)));
                    } else if self.peek() == Some(b'>') {
                        self.pos += 1;
                        tokens.push(Token::new(TokenKind::FatArrow, Span::new(start, self.pos)));
                    } else {
                        tokens.push(Token::new(TokenKind::Eq, Span::new(start, self.pos)));
                    }
                }
                b'!' => {
                    if self.peek() == Some(b'=') {
                        self.pos += 1;
                        tokens.push(Token::new(TokenKind::BangEq, Span::new(start, self.pos)));
                    } else {
                        diagnostics.push(
                            Diagnostic::error(
                                "unexpected character `!`",
                                Span::new(start, self.pos),
                            )
                            .with_help("did you mean `!=`?")
                            .with_code(codes::UNEXPECTED_CHAR),
                        );
                    }
                }
                b'"' => match self.lex_string(start) {
                    Ok(tok) => tokens.push(tok),
                    Err(diag) => diagnostics.push(diag),
                },
                b'b' if self.peek() == Some(b'"') => {
                    self.pos += 1;
                    match self.lex_byte_string(start) {
                        Ok(tok) => tokens.push(tok),
                        Err(diag) => diagnostics.push(diag),
                    }
                }
                b'0' if self.peek() == Some(b'x') => match self.lex_hex(start) {
                    Ok(tok) => tokens.push(tok),
                    Err(diag) => diagnostics.push(diag),
                },
                b if b.is_ascii_digit() => match self.lex_int(start) {
                    Ok(tok) => tokens.push(tok),
                    Err(diag) => diagnostics.push(diag),
                },
                b if b.is_ascii_alphabetic() || b == b'_' => {
                    tokens.push(self.lex_ident_or_keyword(start));
                }
                _ => {
                    // Advance past full UTF-8 char if non-ASCII.
                    self.pos = start;
                    let ch = self.source[start..].chars().next().unwrap();
                    self.pos += ch.len_utf8();
                    diagnostics.push(
                        Diagnostic::error(
                            format!("unexpected character `{ch}`"),
                            Span::new(start, self.pos),
                        )
                        .with_code(codes::UNEXPECTED_CHAR),
                    );
                }
            }
        }

        if diagnostics.is_empty() {
            Ok(tokens)
        } else {
            Err(diagnostics)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<TokenKind> {
        lex(src)
            .expect("expected valid tokens")
            .into_iter()
            .map(|t| t.kind)
            .collect()
    }

    #[test]
    fn lexes_punctuation_and_operators() {
        let src = "{ } ( ) ; : , . -> = == != + - *";
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::LBrace,
                TokenKind::RBrace,
                TokenKind::LParen,
                TokenKind::RParen,
                TokenKind::Semi,
                TokenKind::Colon,
                TokenKind::Comma,
                TokenKind::Dot,
                TokenKind::Arrow,
                TokenKind::Eq,
                TokenKind::EqEq,
                TokenKind::BangEq,
                TokenKind::Plus,
                TokenKind::Minus,
                TokenKind::Star,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn lexes_keywords_idents_and_literals() {
        let src = r#"
            // comment should be ignored
            protocol Schnorr {
                secret x = random(Scalar);
                let tag = "schnorr-v1";
                assert 2 == 2;
                reveal Alice -> Bob: x;
            }
        "#;
        assert_eq!(
            kinds(src),
            vec![
                TokenKind::Protocol,
                TokenKind::Ident("Schnorr".into()),
                TokenKind::LBrace,
                TokenKind::Secret,
                TokenKind::Ident("x".into()),
                TokenKind::Eq,
                TokenKind::Ident("random".into()),
                TokenKind::LParen,
                TokenKind::Ident("Scalar".into()),
                TokenKind::RParen,
                TokenKind::Semi,
                TokenKind::Let,
                TokenKind::Ident("tag".into()),
                TokenKind::Eq,
                TokenKind::String("schnorr-v1".into()),
                TokenKind::Semi,
                TokenKind::Assert,
                TokenKind::Int(2),
                TokenKind::EqEq,
                TokenKind::Int(2),
                TokenKind::Semi,
                TokenKind::Reveal,
                TokenKind::Ident("Alice".into()),
                TokenKind::Arrow,
                TokenKind::Ident("Bob".into()),
                TokenKind::Colon,
                TokenKind::Ident("x".into()),
                TokenKind::Semi,
                TokenKind::RBrace,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn reports_unterminated_string_and_unknown_char() {
        let err = lex("let x = \"unterminated").unwrap_err();
        assert!(!err.is_empty());

        let err2 = lex("let x = @;").unwrap_err();
        assert_eq!(err2.len(), 1);
        assert_eq!(err2[0].span, Span::new(8, 9));
    }

    #[test]
    fn lexes_all_example_protocols() {
        for src in [
            include_str!("../../../examples/schnorr.mb"),
            include_str!("../../../examples/diffie_hellman.mb"),
            include_str!("../../../examples/commit_reveal.mb"),
            include_str!("../../../examples/bad_secret_leak.mb"),
            include_str!("../../../examples/bad_nonce_reuse.mb"),
        ] {
            let tokens = lex(src).expect("example should lex cleanly");
            assert_eq!(tokens.last().unwrap().kind, TokenKind::Eof);
        }
    }
}
