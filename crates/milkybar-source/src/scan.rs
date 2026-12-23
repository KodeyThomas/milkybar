#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub fn merge(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDiagnostic {
    pub code: &'static str,
    pub message: String,
    pub span: Span,
}

impl ScanDiagnostic {
    pub fn error(code: &'static str, message: impl Into<String>, span: Span) -> Self {
        Self {
            code,
            message: message.into(),
            span,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Ident(String),
    Int {
        digits: String,
        radix: u32,
        suffix: Option<String>,
    },
    Hex {
        digits: String,
    },
    Bytes(Vec<u8>),
    Str(String),
    LParen,
    RParen,
    LBrace,
    RBrace,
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
    PlusPlus,
    Minus,
    Star,
    Slash,
    Percent,
    PlusPercent,
    MinusPercent,
    StarPercent,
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
    FatArrow,
    Eof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token<'src> {
    pub kind: TokenKind,
    pub span: Span,
    pub text: &'src str,
}

pub fn scan(source: &str) -> Result<Vec<Token<'_>>, Vec<ScanDiagnostic>> {
    if let Some(at) = lone_carriage_return(source) {
        return Err(vec![ScanDiagnostic::error(
            "UNEXPECTED_CHAR",
            "unexpected carriage return without a line feed",
            Span::new(at, at + 1),
        )]);
    }
    Scanner::new(source).tokenize()
}

fn lone_carriage_return(source: &str) -> Option<usize> {
    source
        .match_indices('\r')
        .map(|(at, _)| at)
        .find(|at| source.as_bytes().get(at + 1) != Some(&b'\n'))
}

struct Scanner<'src> {
    source: &'src str,
    bytes: &'src [u8],
    pos: usize,
    tokens: Vec<Token<'src>>,
    errors: Vec<ScanDiagnostic>,
}

impl<'src> Scanner<'src> {
    fn new(source: &'src str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            pos: 0,
            tokens: Vec::new(),
            errors: Vec::new(),
        }
    }

    fn tokenize(mut self) -> Result<Vec<Token<'src>>, Vec<ScanDiagnostic>> {
        loop {
            self.skip_trivia();
            let start = self.pos;
            let Some(b) = self.peek() else {
                self.push(TokenKind::Eof, start, start);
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

    fn push(&mut self, kind: TokenKind, start: usize, end: usize) {
        self.tokens.push(Token {
            kind,
            span: Span::new(start, end),
            text: &self.source[start..end],
        });
    }

    fn single(&mut self, kind: TokenKind, start: usize) {
        self.pos += 1;
        self.push(kind, start, self.pos);
    }

    fn double(&mut self, kind: TokenKind, start: usize) {
        self.pos += 2;
        self.push(kind, start, self.pos);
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
                    self.errors.push(ScanDiagnostic::error(
                        "UNTERMINATED",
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
            b'b' if self.peek_next() == Some(b'"') => {
                self.pos += 1;
                self.lex_quoted(start, true);
            }
            b'"' => self.lex_quoted(start, false),
            b if b.is_ascii_alphabetic() || b == b'_' => self.lex_ident(start),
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
            b'+' if self.peek_next() == Some(b'+') => self.double(TokenKind::PlusPlus, start),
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
            b'=' if self.peek_next() == Some(b'>') => self.double(TokenKind::FatArrow, start),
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
            _ => {
                let len = self.source[start..]
                    .chars()
                    .next()
                    .map_or(1, char::len_utf8);
                self.pos += len;
                let ch = self.source[start..self.pos].chars().next().unwrap_or('?');
                self.errors.push(ScanDiagnostic::error(
                    "UNEXPECTED_CHAR",
                    format!("unexpected character `{ch}`"),
                    Span::new(start, self.pos),
                ));
            }
        }
    }

    fn lex_ident(&mut self, start: usize) {
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = self.source[start..self.pos].to_string();
        let end = self.pos;
        self.push(TokenKind::Ident(text), start, end);
    }

    fn lex_number(&mut self, start: usize) {
        let hex = self.peek() == Some(b'0') && matches!(self.peek_next(), Some(b'x' | b'X'));
        let radix = if hex {
            16
        } else if self.peek() == Some(b'0') && matches!(self.peek_next(), Some(b'b' | b'B')) {
            self.pos += 2;
            2
        } else {
            10
        };
        if hex {
            self.pos += 2;
        }
        let digits_start = self.pos;
        while let Some(b) = self.peek() {
            let digit = match radix {
                16 => b.is_ascii_hexdigit(),
                2 => matches!(b, b'0' | b'1'),
                _ => b.is_ascii_digit(),
            };
            if digit || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = &self.source[digits_start..self.pos];
        let digits: String = raw.chars().filter(|&c| c != '_').collect();
        if digits.is_empty() || !valid_underscores(raw) {
            self.errors.push(ScanDiagnostic::error(
                "BAD_LITERAL",
                "integer literal must have digits with underscores only between digits",
                Span::new(start, self.pos),
            ));
        }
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
            suffix = Some(self.source[s_start..self.pos].to_string());
        }
        let end = self.pos;
        if hex {
            self.push(TokenKind::Hex { digits }, start, end);
        } else {
            self.push(
                TokenKind::Int {
                    digits,
                    radix,
                    suffix,
                },
                start,
                end,
            );
        }
    }

    fn lex_quoted(&mut self, start: usize, is_bytes: bool) {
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
                b'\n' => break,
                b'\\' => {
                    let esc_start = self.pos;
                    self.pos += 1;
                    let Some(e) = self.peek() else { break };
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
                            match (hi, lo) {
                                (Some(h), Some(l)) => {
                                    self.pos += 2;
                                    Some(((h << 4) | l) as u8)
                                }
                                _ => {
                                    self.errors.push(ScanDiagnostic::error(
                                        "BAD_ESCAPE",
                                        "invalid \\x escape (expected two hex digits)",
                                        Span::new(esc_start, self.pos),
                                    ));
                                    None
                                }
                            }
                        }
                        _ => {
                            let at = esc_start + 1;
                            let other = self.source[at..].chars().next().unwrap_or(e as char);
                            self.pos = at + other.len_utf8();
                            self.errors.push(ScanDiagnostic::error(
                                "BAD_ESCAPE",
                                format!("invalid escape `\\{other}`"),
                                Span::new(esc_start, self.pos),
                            ));
                            None
                        }
                    };
                    if let Some(v) = decoded {
                        content.push(v);
                    }
                }
                c if c.is_ascii() || !is_bytes => {
                    content.push(c);
                    self.pos += 1;
                }
                _ => {
                    let len = self.source[self.pos..]
                        .chars()
                        .next()
                        .map_or(1, char::len_utf8);
                    self.errors.push(ScanDiagnostic::error(
                        "BAD_ESCAPE",
                        "non-ASCII character in string literal (use \\xNN escapes)",
                        Span::new(self.pos, self.pos + len),
                    ));
                    self.pos += len;
                }
            }
        }
        if !closed {
            self.errors.push(ScanDiagnostic::error(
                "UNTERMINATED",
                "unterminated string literal",
                Span::new(start, self.pos),
            ));
        }
        let end = self.pos;
        if is_bytes {
            self.push(TokenKind::Bytes(content), start, end);
        } else {
            self.push(
                TokenKind::Str(String::from_utf8_lossy(&content).into_owned()),
                start,
                end,
            );
        }
    }
}

fn valid_underscores(raw: &str) -> bool {
    !raw.starts_with('_')
        && !raw.ends_with('_')
        && !raw.contains("__")
        && raw.bytes().any(|b| b != b'_')
}

pub const MAX_DEPTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Not,
    BitNot,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    WrapAdd,
    WrapSub,
    WrapMul,
    Div,
    Rem,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
    Concat,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinOp {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::WrapAdd => "+%",
            Self::WrapSub => "-%",
            Self::WrapMul => "*%",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Concat => "++",
            Self::And => "&&",
            Self::Or => "||",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    Int {
        digits: String,
        radix: u32,
        suffix: Option<String>,
    },
    Hex {
        digits: String,
    },
    Bytes(Vec<u8>),
    Str(String),
    Bool(bool),
    Unit,
    Name(String),
    Unary {
        op: UnOp,
        operand: Box<Expr>,
    },
    Binary {
        op: BinOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Cast {
        value: Box<Expr>,
        ty: String,
    },
    Call {
        name: String,
        type_args: Vec<TypeArg>,
        args: Vec<Expr>,
    },
    Field {
        base: Box<Expr>,
        field: String,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
    },
    Slice {
        base: Box<Expr>,
        lo: Option<Box<Expr>>,
        hi: Option<Box<Expr>>,
    },
    ArrayLit {
        elements: Vec<Expr>,
    },
    ArrayRepeat {
        element: Box<Expr>,
        count: Box<Expr>,
    },
    StructLit {
        name: String,
        fields: Vec<(String, Expr)>,
    },
    Match {
        subject: Box<Expr>,
        arms: Vec<Arm>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arm {
    /// The qualified name of the variant.
    pub variant: String,
    /// The names of the payload, or none for a pattern without parentheses.
    pub bindings: Option<Vec<(String, Span)>>,
    pub value: Expr,
    /// The pattern.
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeArg {
    /// The place of a type that is more than a name. It is not parsed.
    Type(Span),
    /// A constant expression, or a name that may also be a type.
    Const(Expr),
}

pub fn parse_expression(source: &str) -> Result<Expr, ScanDiagnostic> {
    let tokens = match scan(source) {
        Ok(tokens) => tokens,
        Err(errors) => return Err(errors.into_iter().next().expect("scan returned no errors")),
    };
    let (expr, pos) = parse_expression_at(&tokens, 0)?;
    let next = &tokens[pos];
    if !matches!(next.kind, TokenKind::Eof) {
        return Err(ScanDiagnostic::error(
            "SYNTAX",
            format!("unexpected trailing {}", describe(next)),
            next.span,
        ));
    }
    Ok(expr)
}

pub fn parse_expression_at(
    tokens: &[Token<'_>],
    pos: usize,
) -> Result<(Expr, usize), ScanDiagnostic> {
    parse_expression_within(tokens, pos, 0, true)
}

/// Parses an expression that is already nested `depth` levels deep. Without `struct_literals`, a
/// name before `{` is a value, unless a delimiter inside the expression encloses it.
pub fn parse_expression_within(
    tokens: &[Token<'_>],
    pos: usize,
    depth: usize,
    struct_literals: bool,
) -> Result<(Expr, usize), ScanDiagnostic> {
    let mut parser = Parser {
        tokens,
        pos,
        depth,
        struct_literals,
    };
    let expr = parser.parse_expr()?;
    Ok((expr, parser.pos))
}

/// Parses one operand, so an operator after it is left unread.
pub fn parse_operand_at(tokens: &[Token<'_>], pos: usize) -> Result<(Expr, usize), ScanDiagnostic> {
    let mut parser = Parser {
        tokens,
        pos,
        depth: 0,
        struct_literals: true,
    };
    let expr = parser.parse_postfix()?;
    Ok((expr, parser.pos))
}

fn describe(token: &Token<'_>) -> String {
    match &token.kind {
        TokenKind::Ident(name) => format!("identifier `{name}`"),
        TokenKind::Int { .. } => "integer literal".to_string(),
        TokenKind::Hex { .. } => "hex literal".to_string(),
        TokenKind::Bytes(_) => "byte string literal".to_string(),
        TokenKind::Str(value) => format!("string `{value}`"),
        TokenKind::Eof => "end of file".to_string(),
        kind => format!("`{}`", symbol(kind)),
    }
}

fn symbol(kind: &TokenKind) -> &'static str {
    match kind {
        TokenKind::LParen => "(",
        TokenKind::RParen => ")",
        TokenKind::LBrace => "{",
        TokenKind::RBrace => "}",
        TokenKind::LBracket => "[",
        TokenKind::RBracket => "]",
        TokenKind::Comma => ",",
        TokenKind::Colon => ":",
        TokenKind::ColonColon => "::",
        TokenKind::Semicolon => ";",
        TokenKind::Dot => ".",
        TokenKind::Range => "..",
        TokenKind::Assign => "=",
        TokenKind::Eq => "==",
        TokenKind::Ne => "!=",
        TokenKind::Lt => "<",
        TokenKind::Le => "<=",
        TokenKind::Gt => ">",
        TokenKind::Ge => ">=",
        TokenKind::Plus => "+",
        TokenKind::PlusPlus => "++",
        TokenKind::Minus => "-",
        TokenKind::Star => "*",
        TokenKind::Slash => "/",
        TokenKind::Percent => "%",
        TokenKind::PlusPercent => "+%",
        TokenKind::MinusPercent => "-%",
        TokenKind::StarPercent => "*%",
        TokenKind::Shl => "<<",
        TokenKind::Shr => ">>",
        TokenKind::And => "&",
        TokenKind::Or => "|",
        TokenKind::Xor => "^",
        TokenKind::Not => "~",
        TokenKind::Bang => "!",
        TokenKind::AndAnd => "&&",
        TokenKind::OrOr => "||",
        TokenKind::Arrow => "->",
        TokenKind::FatArrow => "=>",
        _ => "?",
    }
}

struct Parser<'t> {
    tokens: &'t [Token<'t>],
    pos: usize,
    depth: usize,
    struct_literals: bool,
}

impl<'t> Parser<'t> {
    fn peek(&self) -> &Token<'t> {
        self.tokens.get(self.pos).unwrap_or_else(|| {
            self.tokens
                .last()
                .expect("token stream always ends with Eof")
        })
    }

    fn at(&self, kind: &TokenKind) -> bool {
        std::mem::discriminant(&self.peek().kind) == std::mem::discriminant(kind)
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.at(kind) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn prev_span(&self) -> Span {
        self.tokens
            .get(self.pos.saturating_sub(1))
            .map_or(Span::new(0, 0), |t| t.span)
    }

    fn span_from(&self, start: Span) -> Span {
        start.merge(self.prev_span())
    }

    fn error(&self, code: &'static str, message: impl Into<String>) -> ScanDiagnostic {
        ScanDiagnostic::error(code, message, self.peek().span)
    }

    fn expect(&mut self, kind: &TokenKind, what: &str) -> Result<Span, ScanDiagnostic> {
        if self.at(kind) {
            let span = self.peek().span;
            self.pos += 1;
            Ok(span)
        } else {
            Err(self.error(
                "SYNTAX",
                format!("expected {what}, found {}", describe(self.peek())),
            ))
        }
    }

    fn expect_ident(&mut self, what: &str) -> Result<String, ScanDiagnostic> {
        match &self.peek().kind {
            TokenKind::Ident(name) => {
                let name = name.clone();
                self.pos += 1;
                Ok(name)
            }
            _ => Err(self.error(
                "SYNTAX",
                format!("expected {what}, found {}", describe(self.peek())),
            )),
        }
    }

    fn parse_expr(&mut self) -> Result<Expr, ScanDiagnostic> {
        self.parse_binary(0)
    }

    fn parse_delimited_expr(&mut self) -> Result<Expr, ScanDiagnostic> {
        let struct_literals = std::mem::replace(&mut self.struct_literals, true);
        let expr = self.parse_expr();
        self.struct_literals = struct_literals;
        expr
    }

    fn parse_binary(&mut self, min_level: usize) -> Result<Expr, ScanDiagnostic> {
        let mut lhs = self.parse_cast()?;
        while let Some((level, op)) =
            binop(&self.peek().kind).filter(|&(level, _)| level >= min_level)
        {
            self.pos += 1;
            let rhs = self.parse_binary(level + 1)?;
            let span = lhs.span.merge(rhs.span);
            lhs = self.fits(Expr {
                kind: ExprKind::Binary {
                    op,
                    left: Box::new(lhs),
                    right: Box::new(rhs),
                },
                span,
            })?;
        }
        Ok(lhs)
    }

    fn parse_cast(&mut self) -> Result<Expr, ScanDiagnostic> {
        let mut value = self.parse_unary()?;
        while matches!(&self.peek().kind, TokenKind::Ident(name) if name == "as") {
            self.pos += 1;
            let ty = self.parse_type_text()?;
            let span = value.span.merge(self.prev_span());
            value = self.fits(Expr {
                kind: ExprKind::Cast {
                    value: Box::new(value),
                    ty,
                },
                span,
            })?;
        }
        Ok(value)
    }

    fn parse_type_text(&mut self) -> Result<String, ScanDiagnostic> {
        if self.at(&TokenKind::LBracket) {
            self.pos += 1;
            let elem = self.expect_ident("an element type")?;
            self.expect(&TokenKind::Semicolon, "`;` in array type")?;
            let count = match &self.peek().kind {
                TokenKind::Int {
                    digits, radix: 10, ..
                } => {
                    let digits = digits.clone();
                    self.pos += 1;
                    digits
                }
                _ => {
                    return Err(self.error(
                        "SYNTAX",
                        format!("expected an array length, found {}", describe(self.peek())),
                    ));
                }
            };
            self.expect(&TokenKind::RBracket, "`]` after array type")?;
            return Ok(format!("[{elem}; {count}]"));
        }
        let mut base = self.expect_ident("a type name")?;
        let mut labels = String::new();
        while matches!(base.as_str(), "secret" | "public")
            && matches!(&self.peek().kind, TokenKind::Ident(next) if next != "as")
        {
            labels += &base;
            labels.push(' ');
            base = self.expect_ident("a type name")?;
        }
        let is_sized = matches!(base.as_str(), "UInt" | "Int");
        let base = labels + &base;
        if let [lt, width, gt, ..] = &self.tokens[self.pos.min(self.tokens.len())..]
            && let (
                TokenKind::Lt,
                TokenKind::Int {
                    digits, radix: 10, ..
                },
                TokenKind::Gt,
            ) = (&lt.kind, &width.kind, &gt.kind)
        {
            self.pos += 3;
            return Ok(format!("{base}<{digits}>"));
        }
        if is_sized && self.at(&TokenKind::Lt) {
            let start = self.pos + 1;
            self.parse_type_args()?;
            let width: Vec<_> = (self.tokens[start..self.pos - 1].iter())
                .map(|token| token.text)
                .collect();
            return Ok(format!("{base}<{}>", width.join(" ")));
        }
        Ok(base)
    }

    fn parse_unary(&mut self) -> Result<Expr, ScanDiagnostic> {
        if self.depth >= MAX_DEPTH {
            return Err(too_deep(self.peek().span));
        }
        self.depth += 1;
        let result = self.parse_unary_inner();
        self.depth -= 1;
        result
    }

    fn fits(&self, expr: Expr) -> Result<Expr, ScanDiagnostic> {
        if self.depth + height(&expr) <= MAX_DEPTH {
            Ok(expr)
        } else {
            Err(too_deep(expr.span))
        }
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, ScanDiagnostic> {
        let op = match &self.peek().kind {
            TokenKind::Bang => Some(UnOp::Not),
            TokenKind::Not => Some(UnOp::BitNot),
            TokenKind::Minus => Some(UnOp::Neg),
            _ => None,
        };
        let Some(op) = op else {
            return self.parse_postfix();
        };
        let start = self.peek().span;
        self.pos += 1;
        let operand = self.parse_unary()?;
        let span = start.merge(operand.span);
        Ok(Expr {
            kind: ExprKind::Unary {
                op,
                operand: Box::new(operand),
            },
            span,
        })
    }

    fn parse_postfix(&mut self) -> Result<Expr, ScanDiagnostic> {
        let mut expr = self.parse_primary()?;
        loop {
            match &self.peek().kind {
                TokenKind::Dot => {
                    self.pos += 1;
                    let field = self.expect_ident("a field name after `.`")?;
                    let end = self.prev_span();
                    if self.at(&TokenKind::LParen) && matches!(expr.kind, ExprKind::Name(_)) {
                        let ExprKind::Name(base) = expr.kind else {
                            unreachable!()
                        };
                        let start = expr.span;
                        let args = self.parse_args()?;
                        expr = Expr {
                            kind: ExprKind::Call {
                                name: format!("{base}.{field}"),
                                type_args: Vec::new(),
                                args,
                            },
                            span: start.merge(self.prev_span()),
                        };
                    } else {
                        let span = expr.span.merge(end);
                        expr = Expr {
                            kind: ExprKind::Field {
                                base: Box::new(expr),
                                field,
                            },
                            span,
                        };
                    }
                }
                TokenKind::LBracket => {
                    self.pos += 1;
                    let lo = if self.at(&TokenKind::Range) {
                        None
                    } else {
                        Some(Box::new(self.parse_delimited_expr()?))
                    };
                    if self.eat(&TokenKind::Range) {
                        let hi = if self.at(&TokenKind::RBracket) {
                            None
                        } else {
                            Some(Box::new(self.parse_delimited_expr()?))
                        };
                        let close = self.expect(&TokenKind::RBracket, "`]` after slice")?;
                        let span = expr.span.merge(close);
                        expr = Expr {
                            kind: ExprKind::Slice {
                                base: Box::new(expr),
                                lo,
                                hi,
                            },
                            span,
                        };
                    } else {
                        let index = lo.expect("index present");
                        let close = self.expect(&TokenKind::RBracket, "`]` after index")?;
                        let span = expr.span.merge(close);
                        expr = Expr {
                            kind: ExprKind::Index {
                                base: Box::new(expr),
                                index,
                            },
                            span,
                        };
                    }
                }
                TokenKind::LParen if matches!(expr.kind, ExprKind::Name(_)) => {
                    let ExprKind::Name(name) = expr.kind else {
                        unreachable!()
                    };
                    let start = expr.span;
                    let args = self.parse_args()?;
                    let span = start.merge(self.prev_span());
                    expr = Expr {
                        kind: ExprKind::Call {
                            name,
                            type_args: Vec::new(),
                            args,
                        },
                        span,
                    };
                }
                _ => break,
            }
            expr = self.fits(expr)?;
        }
        Ok(expr)
    }

    fn parse_path(&mut self, first: String) -> Result<String, ScanDiagnostic> {
        self.pos += 1;
        let mut path = first;
        while !self.at_type_args() && self.eat(&TokenKind::ColonColon) {
            let segment = self.expect_ident("a name after `::`")?;
            path.push_str("::");
            path.push_str(&segment);
        }
        Ok(path)
    }

    /// Whether `match` starts an expression here, and is no name.
    fn starts_match(&self) -> bool {
        let rest = &self.tokens[self.pos + 1..];
        match rest.first().map(|token| &token.kind) {
            Some(TokenKind::Ident(next)) => next != "as",
            Some(TokenKind::Int { .. } | TokenKind::Hex { .. } | TokenKind::Bytes(_)) => true,
            Some(TokenKind::LParen) => body_after(rest).is_some_and(starts_arms),
            _ => false,
        }
    }

    fn parse_match(&mut self) -> Result<Expr, ScanDiagnostic> {
        let start = self.peek().span;
        self.pos += 1;
        let struct_literals = std::mem::replace(&mut self.struct_literals, false);
        let subject = self.parse_expr();
        self.struct_literals = struct_literals;
        let subject = Box::new(subject?);
        self.expect(&TokenKind::LBrace, "`{` before the arms of a `match`")?;
        let mut arms = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            arms.push(self.parse_arm()?);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        let close = self.expect(&TokenKind::RBrace, "`,` or `}` after an arm")?;
        self.fits(Expr {
            kind: ExprKind::Match { subject, arms },
            span: start.merge(close),
        })
    }

    fn parse_arm(&mut self) -> Result<Arm, ScanDiagnostic> {
        const PATTERN: &str = "a variant, as in `Type::Variant`";
        let start = self.peek().span;
        let TokenKind::Ident(name) = &self.peek().kind else {
            return Err(self.error("SYNTAX", format!("expected {PATTERN}")));
        };
        let variant = self.parse_path(name.clone())?;
        if !variant.contains("::") {
            return Err(ScanDiagnostic::error(
                "SYNTAX",
                format!("expected {PATTERN}, found `{variant}`"),
                start,
            ));
        }
        let bindings = if self.eat(&TokenKind::LParen) {
            let mut names = Vec::new();
            while !self.at(&TokenKind::RParen) {
                let name = self.expect_ident("a name for the payload")?;
                names.push((name, self.prev_span()));
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "`)` after the names of the payload")?;
            Some(names)
        } else {
            None
        };
        let span = self.span_from(start);
        self.expect(&TokenKind::FatArrow, "`=>` after the pattern")?;
        Ok(Arm {
            variant,
            bindings,
            value: self.parse_delimited_expr()?,
            span,
        })
    }

    fn at_type_args(&self) -> bool {
        self.at(&TokenKind::ColonColon) && self.kind_at(1) == Some(&TokenKind::Lt)
    }

    fn kind_at(&self, ahead: usize) -> Option<&TokenKind> {
        self.tokens.get(self.pos + ahead).map(|t| &t.kind)
    }

    fn at_type(&self) -> bool {
        match &self.peek().kind {
            TokenKind::LBracket => true,
            TokenKind::LParen => self.kind_at(1) == Some(&TokenKind::RParen),
            TokenKind::Ident(name) => {
                let mut end = 1;
                while self.kind_at(end) == Some(&TokenKind::ColonColon)
                    && matches!(self.kind_at(end + 1), Some(TokenKind::Ident(_)))
                {
                    end += 2;
                }
                match self.kind_at(end) {
                    Some(TokenKind::Lt) => true,
                    Some(TokenKind::Ident(_) | TokenKind::LBracket) => {
                        matches!(name.as_str(), "secret" | "public")
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn parse_type_args(&mut self) -> Result<Vec<TypeArg>, ScanDiagnostic> {
        self.expect(&TokenKind::Lt, "`<`")?;
        let mut args = Vec::new();
        loop {
            if self.at_type() {
                let (at, closes) = self.skip_type();
                args.push(TypeArg::Type(at));
                if closes {
                    return Ok(args);
                }
            } else {
                args.push(TypeArg::Const(self.parse_binary(SUM_LEVEL)?));
            }
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::Gt, "`>` after the arguments")?;
        Ok(args)
    }

    fn is_after_angle(&self) -> bool {
        matches!(
            self.tokens[self.pos - 1].kind,
            TokenKind::Gt | TokenKind::Shr
        )
    }

    /// Moves past a type, and past a `>>` whose second half closes the list around it.
    fn skip_type(&mut self) -> (Span, bool) {
        let start = self.peek().span;
        let (mut angles, mut brackets) = (0usize, 0usize);
        loop {
            match self.peek().kind {
                TokenKind::Lt => angles += 1,
                TokenKind::Shr if angles == 1 && brackets == 0 => {
                    let first = self.peek().span.start;
                    self.pos += 1;
                    return (start.merge(Span::new(first, first + 1)), true);
                }
                TokenKind::Gt if angles > 0 => angles -= 1,
                TokenKind::Shr if angles > 1 => angles -= 2,
                TokenKind::LParen if self.is_after_angle() => break,
                TokenKind::LBracket | TokenKind::LParen => brackets += 1,
                TokenKind::RBracket | TokenKind::RParen if brackets > 0 => brackets -= 1,
                TokenKind::Comma | TokenKind::Gt | TokenKind::Shr | TokenKind::Ge
                    if angles == 0 && brackets == 0 =>
                {
                    break;
                }
                TokenKind::Semicolon | TokenKind::RBracket | TokenKind::RParen if brackets == 0 => {
                    break;
                }
                TokenKind::Eof | TokenKind::LBrace | TokenKind::RBrace => break,
                _ => {}
            }
            self.pos += 1;
        }
        (self.span_from(start), false)
    }

    fn parse_args(&mut self) -> Result<Vec<Expr>, ScanDiagnostic> {
        self.expect(&TokenKind::LParen, "`(`")?;
        let mut args = Vec::new();
        if !self.at(&TokenKind::RParen) {
            loop {
                args.push(self.parse_delimited_expr()?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
                if self.at(&TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen, "`)` after arguments")?;
        Ok(args)
    }

    fn parse_primary(&mut self) -> Result<Expr, ScanDiagnostic> {
        match self.peek().kind.clone() {
            TokenKind::Int {
                digits,
                radix,
                suffix,
            } => {
                let span = self.peek().span;
                self.pos += 1;
                Ok(Expr {
                    kind: ExprKind::Int {
                        digits,
                        radix,
                        suffix,
                    },
                    span,
                })
            }
            TokenKind::Hex { digits } => {
                let span = self.peek().span;
                self.pos += 1;
                Ok(Expr {
                    kind: ExprKind::Hex { digits },
                    span,
                })
            }
            TokenKind::Bytes(value) => {
                let span = self.peek().span;
                self.pos += 1;
                Ok(Expr {
                    kind: ExprKind::Bytes(value),
                    span,
                })
            }
            TokenKind::Str(value) => {
                let span = self.peek().span;
                self.pos += 1;
                Ok(Expr {
                    kind: ExprKind::Str(value),
                    span,
                })
            }
            TokenKind::Ident(name) => {
                if name == "true" || name == "false" {
                    let span = self.peek().span;
                    self.pos += 1;
                    return Ok(Expr {
                        kind: ExprKind::Bool(name == "true"),
                        span,
                    });
                }
                if name == "match" && self.starts_match() {
                    return self.parse_match();
                }
                let start = self.peek().span;
                let path = self.parse_path(name)?;
                if self.eat(&TokenKind::ColonColon) {
                    let type_args = self.parse_type_args()?;
                    let args = self.parse_args()?;
                    return self.fits(Expr {
                        kind: ExprKind::Call {
                            name: path,
                            type_args,
                            args,
                        },
                        span: self.span_from(start),
                    });
                }
                if self.struct_literals && self.at(&TokenKind::LBrace) {
                    self.pos += 1;
                    let mut fields = Vec::new();
                    while !self.at(&TokenKind::RBrace) {
                        if matches!(self.peek().kind, TokenKind::Eof) {
                            return Err(
                                self.error("SYNTAX", "unexpected end of file in struct literal")
                            );
                        }
                        let field = self.expect_ident("a field name")?;
                        self.expect(&TokenKind::Colon, "`:` after field name")?;
                        let value = self.parse_expr()?;
                        fields.push((field, value));
                        if !self.eat(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let close = self.expect(&TokenKind::RBrace, "`}` after struct literal")?;
                    return Ok(Expr {
                        kind: ExprKind::StructLit { name: path, fields },
                        span: start.merge(close),
                    });
                }
                Ok(Expr {
                    kind: ExprKind::Name(path),
                    span: self.span_from(start),
                })
            }
            TokenKind::LParen => {
                let start = self.peek().span;
                self.pos += 1;
                if self.eat(&TokenKind::RParen) {
                    return Ok(Expr {
                        kind: ExprKind::Unit,
                        span: self.span_from(start),
                    });
                }
                let inner = self.parse_delimited_expr()?;
                let close = self.expect(&TokenKind::RParen, "`)`")?;
                Ok(Expr {
                    kind: inner.kind,
                    span: start.merge(close),
                })
            }
            TokenKind::LBracket => {
                let start = self.peek().span;
                self.pos += 1;
                if self.eat(&TokenKind::RBracket) {
                    return Ok(Expr {
                        kind: ExprKind::ArrayLit {
                            elements: Vec::new(),
                        },
                        span: self.span_from(start),
                    });
                }
                let first = self.parse_delimited_expr()?;
                if self.eat(&TokenKind::Semicolon) {
                    let count = self.parse_delimited_expr()?;
                    let close = self.expect(&TokenKind::RBracket, "`]` after array")?;
                    return Ok(Expr {
                        kind: ExprKind::ArrayRepeat {
                            element: Box::new(first),
                            count: Box::new(count),
                        },
                        span: start.merge(close),
                    });
                }
                let mut elements = vec![first];
                while self.eat(&TokenKind::Comma) {
                    if self.at(&TokenKind::RBracket) {
                        break;
                    }
                    elements.push(self.parse_delimited_expr()?);
                }
                let close = self.expect(&TokenKind::RBracket, "`]` after array")?;
                Ok(Expr {
                    kind: ExprKind::ArrayLit { elements },
                    span: start.merge(close),
                })
            }
            _ => Err(self.error(
                "SYNTAX",
                format!("expected an expression, found {}", describe(self.peek())),
            )),
        }
    }
}

/// The tokens after the first `{` outside every delimiter, if the statement has one.
fn body_after<'a, 't>(tokens: &'a [Token<'t>]) -> Option<&'a [Token<'t>]> {
    let mut depth = 0usize;
    for (at, token) in tokens.iter().enumerate() {
        match token.kind {
            TokenKind::LParen | TokenKind::LBracket => depth += 1,
            TokenKind::RParen | TokenKind::RBracket => depth = depth.checked_sub(1)?,
            TokenKind::LBrace if depth == 0 => return Some(&tokens[at + 1..]),
            TokenKind::Comma | TokenKind::Semicolon | TokenKind::RBrace if depth == 0 => {
                return None;
            }
            _ => {}
        }
    }
    None
}

/// Whether a pattern and `=>` come first.
fn starts_arms(tokens: &[Token<'_>]) -> bool {
    let pattern = (tokens.iter()).take_while(|t| {
        matches!(
            t.kind,
            TokenKind::Ident(_)
                | TokenKind::ColonColon
                | TokenKind::LParen
                | TokenKind::RParen
                | TokenKind::Comma
        )
    });
    let next = pattern.count();
    next > 0 && (tokens.get(next)).is_some_and(|t| t.kind == TokenKind::FatArrow)
}

fn too_deep(span: Span) -> ScanDiagnostic {
    ScanDiagnostic::error(
        "TOO_DEEP",
        format!("nesting exceeds the limit of {MAX_DEPTH} levels"),
        span,
    )
}

fn height(expr: &Expr) -> usize {
    1 + match &expr.kind {
        ExprKind::Unary { operand: e, .. }
        | ExprKind::Cast { value: e, .. }
        | ExprKind::Field { base: e, .. } => height(e),
        ExprKind::Binary { left, right, .. }
        | ExprKind::Index {
            base: left,
            index: right,
        }
        | ExprKind::ArrayRepeat {
            element: left,
            count: right,
        } => height(left).max(height(right)),
        ExprKind::Slice { base, lo, hi } => {
            let bound = |e: &Option<Box<Expr>>| e.as_deref().map_or(0, height);
            height(base).max(bound(lo)).max(bound(hi))
        }
        ExprKind::Call {
            type_args, args, ..
        } => {
            let constants = type_args.iter().filter_map(|arg| match arg {
                TypeArg::Const(e) => Some(e),
                TypeArg::Type(_) => None,
            });
            constants.chain(args).map(height).max().unwrap_or(0)
        }
        ExprKind::ArrayLit { elements } => elements.iter().map(height).max().unwrap_or(0),
        ExprKind::StructLit { fields, .. } => {
            fields.iter().map(|(_, e)| height(e)).max().unwrap_or(0)
        }
        ExprKind::Match { subject, arms } => {
            let arms = arms.iter().map(|arm| height(&arm.value));
            arms.chain([height(subject)]).max().unwrap_or(0)
        }
        ExprKind::Int { .. }
        | ExprKind::Hex { .. }
        | ExprKind::Bytes(_)
        | ExprKind::Str(_)
        | ExprKind::Bool(_)
        | ExprKind::Unit
        | ExprKind::Name(_) => 0,
    }
}

const SUM_LEVEL: usize = 8;

fn binop(kind: &TokenKind) -> Option<(usize, BinOp)> {
    Some(match kind {
        TokenKind::OrOr => (0, BinOp::Or),
        TokenKind::AndAnd => (1, BinOp::And),
        TokenKind::Eq => (2, BinOp::Eq),
        TokenKind::Ne => (2, BinOp::Ne),
        TokenKind::Lt => (3, BinOp::Lt),
        TokenKind::Le => (3, BinOp::Le),
        TokenKind::Gt => (3, BinOp::Gt),
        TokenKind::Ge => (3, BinOp::Ge),
        TokenKind::Or => (4, BinOp::BitOr),
        TokenKind::Xor => (5, BinOp::BitXor),
        TokenKind::And => (6, BinOp::BitAnd),
        TokenKind::Shl => (7, BinOp::Shl),
        TokenKind::Shr => (7, BinOp::Shr),
        TokenKind::Plus => (SUM_LEVEL, BinOp::Add),
        TokenKind::Minus => (SUM_LEVEL, BinOp::Sub),
        TokenKind::PlusPercent => (SUM_LEVEL, BinOp::WrapAdd),
        TokenKind::MinusPercent => (SUM_LEVEL, BinOp::WrapSub),
        TokenKind::PlusPlus => (SUM_LEVEL, BinOp::Concat),
        TokenKind::Star => (9, BinOp::Mul),
        TokenKind::StarPercent => (9, BinOp::WrapMul),
        TokenKind::Slash => (9, BinOp::Div),
        TokenKind::Percent => (9, BinOp::Rem),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn show(expr: &Expr) -> String {
        match &expr.kind {
            ExprKind::Int {
                digits,
                radix,
                suffix,
            } => {
                let suffix = suffix.as_deref().map_or(String::new(), |s| format!(":{s}"));
                format!("int:{radix}:{digits}{suffix}")
            }
            ExprKind::Hex { digits } => format!("hex:{digits}"),
            ExprKind::Bytes(value) => format!("bytes:{value:?}"),
            ExprKind::Str(value) => format!("str:{value:?}"),
            ExprKind::Bool(value) => format!("bool:{value}"),
            ExprKind::Unit => "unit".to_string(),
            ExprKind::Name(name) => format!("name:{name}"),
            ExprKind::Unary { op, operand } => {
                let symbol = match op {
                    UnOp::Not => "!",
                    UnOp::BitNot => "~",
                    UnOp::Neg => "-",
                };
                format!("({symbol} {})", show(operand))
            }
            ExprKind::Binary { op, left, right } => {
                format!("({} {} {})", op.symbol(), show(left), show(right))
            }
            ExprKind::Cast { value, ty } => format!("cast:{ty}({})", show(value)),
            ExprKind::Call {
                name,
                type_args,
                args,
            } => {
                let type_arg = |arg: &TypeArg| match arg {
                    TypeArg::Type(at) => format!("type:{}..{}", at.start, at.end),
                    TypeArg::Const(e) => show(e),
                };
                let type_args = match &type_args[..] {
                    [] => String::new(),
                    args => format!(
                        "<{}>",
                        args.iter().map(type_arg).collect::<Vec<_>>().join(", ")
                    ),
                };
                let args: Vec<_> = args.iter().map(show).collect();
                format!("call:{name}{type_args}({})", args.join(", "))
            }
            ExprKind::Field { base, field } => format!("field:{}.{}", show(base), field),
            ExprKind::Index { base, index } => format!("index:{}[{}]", show(base), show(index)),
            ExprKind::Slice { base, lo, hi } => {
                let lo = lo.as_deref().map_or_else(String::new, show);
                let hi = hi.as_deref().map_or_else(String::new, show);
                format!("slice:{}[{lo}..{hi}]", show(base))
            }
            ExprKind::ArrayLit { elements } => {
                let elements: Vec<_> = elements.iter().map(show).collect();
                format!("array:[{}]", elements.join(", "))
            }
            ExprKind::ArrayRepeat { element, count } => {
                format!("repeat:[{}; {}]", show(element), show(count))
            }
            ExprKind::StructLit { name, fields } => {
                let fields: Vec<_> = fields
                    .iter()
                    .map(|(field, value)| format!("{field}: {}", show(value)))
                    .collect();
                format!("struct:{name}{{{}}}", fields.join(", "))
            }
            ExprKind::Match { subject, arms } => {
                let arms: Vec<_> = (arms.iter())
                    .map(|arm| {
                        let names = arm.bindings.as_ref().map_or_else(String::new, |names| {
                            let names: Vec<_> = names.iter().map(|(name, _)| &name[..]).collect();
                            format!("({})", names.join(", "))
                        });
                        format!("{}{names} => {}", arm.variant, show(&arm.value))
                    })
                    .collect();
                format!("match:{}{{{}}}", show(subject), arms.join(", "))
            }
        }
    }

    fn parse(src: &str) -> String {
        show(&parse_expression(src).unwrap_or_else(|d| panic!("{src:?} failed: {d:?}")))
    }

    #[test]
    fn a_brace_after_a_condition_starts_its_block() {
        let within = |src: &str, struct_literals| {
            let tokens = scan(src).unwrap();
            let (expr, end) = parse_expression_within(&tokens, 0, 0, struct_literals).unwrap();
            (show(&expr), end)
        };
        assert_eq!(within("a < b { x }", false).0, "(< name:a name:b)");
        assert_eq!(within("b {}", true), ("struct:b{}".to_string(), 3));
        assert_eq!(
            within("f(b { x: 1 }) {", false),
            ("call:f(struct:b{x: int:10:1})".to_string(), 9)
        );
        let tokens = scan("a").unwrap();
        assert!(parse_expression_within(&tokens, 0, MAX_DEPTH - 1, true).is_ok());
        assert!(parse_expression_within(&tokens, 0, MAX_DEPTH, true).is_err());
    }

    #[test]
    fn t4_match_is_a_word_only_before_a_subject() {
        assert_eq!(
            parse("match f(x) { E::A(a, b) => a + 1, m::E::B => match b { E::C => 0 }, }"),
            "match:call:f(name:x){E::A(a, b) => (+ name:a int:10:1), \
             m::E::B => match:name:b{E::C => int:10:0}}"
        );
        assert_eq!(
            parse("match (s { x: 1 }) { E::A => S { x: 2 } } == y"),
            "(== match:struct:s{x: int:10:1}{E::A => struct:S{x: int:10:2}} name:y)"
        );
        assert_eq!(parse("match x {}"), "match:name:x{}");
        for name in ["match + 1", "match[0]", "match.x", "match(x)", "match"] {
            assert!(!parse(name).contains("match:"), "{name}");
        }
        let tokens = scan("match(x) { m::f(x); }").unwrap();
        let (call, end) = parse_expression_within(&tokens, 0, 0, false).unwrap();
        assert_eq!((show(&call).as_str(), end), ("call:match(name:x)", 4));
        for (source, expected) in [
            ("match x { A => 1 }", "as in `Type::Variant`"),
            ("match x { _ => 1 }", "as in `Type::Variant`"),
            ("match x { E::A(E::B) => 1 }", "after the names"),
            ("match x { E::A = 1 }", "`=>` after the pattern"),
            ("match x { E::A => 1 E::B => 2 }", "after an arm"),
            ("match x", "before the arms"),
        ] {
            let error = parse_expression(source).unwrap_err();
            assert!(error.message.contains(expected), "{source}: {error:?}");
        }
    }

    #[test]
    fn scan_preserves_spelling_and_spans() {
        let tokens = scan("let x = 0x01 + 1_000u64; // hi").unwrap();
        assert_eq!(tokens.len(), 8);
        assert_eq!(tokens[0].text, "let");
        assert_eq!(tokens[2].kind, TokenKind::Assign);
        assert_eq!(
            tokens[3].kind,
            TokenKind::Hex {
                digits: "01".to_string()
            }
        );
        assert_eq!(tokens[3].span, Span::new(8, 12));
        assert_eq!(tokens[3].text, "0x01");
        assert_eq!(
            tokens[5].kind,
            TokenKind::Int {
                digits: "1000".to_string(),
                radix: 10,
                suffix: Some("u64".to_string()),
            }
        );
        assert_eq!(tokens[5].text, "1_000u64");
        assert_eq!(tokens[6].kind, TokenKind::Semicolon);
        assert_eq!(tokens[7].kind, TokenKind::Eof);
    }

    #[test]
    fn scan_reports_every_bad_character() {
        let errors = scan("@ $").unwrap_err();
        assert_eq!(errors.len(), 2);
        assert!(errors.iter().all(|d| d.code == "UNEXPECTED_CHAR"));
        assert_eq!(errors[1].span.start, 2);
    }

    #[test]
    fn a_carriage_return_needs_a_line_feed_everywhere() {
        for (source, at) in [
            ("// a\rb\n", 4),
            ("/* a\rb */", 4),
            ("a\rb", 1),
            ("\"a\rb\"", 2),
            ("b\"a\rb\"", 3),
            ("\"\\\r\"", 2),
            ("\ra", 0),
            ("a\r", 1),
            ("// a\r", 4),
            ("a\r\r\nb", 1),
            ("a\r\nb\n\rc", 5),
            ("@\r\"", 1),
            ("a\rb\rc", 1),
        ] {
            let errors = scan(source).unwrap_err();
            assert_eq!(errors.len(), 1, "{source:?}: {errors:?}");
            assert_eq!(errors[0].code, "UNEXPECTED_CHAR", "{source:?}");
            assert_eq!(errors[0].span, Span::new(at, at + 1), "{source:?}");
            assert!(!errors[0].message.contains('\r'), "{source:?}");
        }
        let kinds = |source| -> Vec<_> {
            let tokens = scan(source).unwrap();
            tokens.into_iter().map(|t| t.kind).collect()
        };
        assert_eq!(kinds("// a\r\nb\r\n\r\nc\r\n"), kinds("// a\nb\n\nc\n"));
        assert_eq!(
            kinds(r#"b"\r""#),
            [TokenKind::Bytes(vec![b'\r']), TokenKind::Eof]
        );
    }

    #[test]
    fn precedence_follows_spec_table() {
        assert_eq!(parse("1 + 2 * 3"), "(+ int:10:1 (* int:10:2 int:10:3))");
        assert_eq!(parse("1 * 2 + 3"), "(+ (* int:10:1 int:10:2) int:10:3)");
        assert_eq!(
            parse("1 < 2 == true"),
            "(== (< int:10:1 int:10:2) bool:true)"
        );
        assert_eq!(parse("a || b && c"), "(|| name:a (&& name:b name:c))");
        assert_eq!(
            parse("a & b | c ^ d"),
            "(| (& name:a name:b) (^ name:c name:d))"
        );
        assert_eq!(parse("1 << 2 + 3"), "(<< int:10:1 (+ int:10:2 int:10:3))");
        assert_eq!(parse("a ++ b + c"), "(+ (++ name:a name:b) name:c)");
        assert_eq!(parse("x +% y *% z"), "(+% name:x (*% name:y name:z))");
        assert_eq!(parse("-x * y"), "(* (- name:x) name:y)");
        assert_eq!(parse("!a == b"), "(== (! name:a) name:b)");
        assert_eq!(parse("~a + -b"), "(+ (~ name:a) (- name:b))");
        assert_eq!(parse("x as u64 + 1"), "(+ cast:u64(name:x) int:10:1)");
        assert_eq!(parse("x as Bytes<32>"), "cast:Bytes<32>(name:x)");
        assert_eq!(parse("x as [u8; 4]"), "cast:[u8; 4](name:x)");
        assert_eq!(
            parse("x as UInt<2 * B> >> 1 < y as Int<(N + 1) * 256>"),
            parse("((x as UInt<2 * B>) >> 1) < (y as Int<(N + 1) * 256>)"),
        );
        assert_eq!(parse("x as UInt<2 * B>"), "cast:UInt<2 * B>(name:x)");
        assert_eq!(
            parse("x as secret public u8 + 1"),
            "(+ cast:secret public u8(name:x) int:10:1)"
        );
        assert_eq!(parse("x as secret as u8"), "cast:u8(cast:secret(name:x))");
        assert_eq!(parse("x as u8 < 5"), "(< cast:u8(name:x) int:10:5)");
        assert_eq!(parse("x as u8 < y"), "(< cast:u8(name:x) name:y)");
        assert_eq!(
            parse("a.b[0..2]"),
            "slice:field:name:a.b[int:10:0..int:10:2]"
        );
        assert_eq!(parse("a[..4]"), "slice:name:a[..int:10:4]");
        assert_eq!(
            parse("f(1, 2).field"),
            "field:call:f(int:10:1, int:10:2).field"
        );
        assert_eq!(parse("a.b(1)"), "call:a.b(int:10:1)");
        assert_eq!(parse("a::b::c"), "name:a::b::c");
        assert_eq!(
            parse("a::f::<N + 1, 2>(x) > y"),
            "(> call:a::f<(+ name:N int:10:1), int:10:2>(name:x) name:y)"
        );
        for (src, shown) in [
            ("f::<[T; N], u8>(x)", "type:4..10, name:u8"),
            ("f::<a::P<Q<3>>>(x)", "type:4..14"),
            ("f::<P<3>>(x)", "type:4..8"),
            ("f::<P<Q<3>, 4>, N>(x)", "type:4..14, name:N"),
            ("f::<()>(x)", "type:4..6"),
            ("f::<(N + 1) * 2>(x)", "(* (+ name:N int:10:1) int:10:2)"),
        ] {
            assert_eq!(parse(src), format!("call:f<{shown}>(name:x)"), "{src}");
        }
        assert_eq!(parse("(1 + 2) * 3"), "(* (+ int:10:1 int:10:2) int:10:3)");
        assert_eq!(parse("0b101"), "int:2:101");
        assert_eq!(parse(r#"b"\x41""#), "bytes:[65]");
        assert_eq!(parse(r#""hi\n""#), r#"str:"hi\n""#);
        assert_eq!(parse("[1, 2,]"), "array:[int:10:1, int:10:2]");
        assert_eq!(parse("[x; 3]"), "repeat:[name:x; int:10:3]");
        assert_eq!(parse("[x; 2 * N]"), "repeat:[name:x; (* int:10:2 name:N)]");
        assert_eq!(parse("P { a: 1 }"), "struct:P{a: int:10:1}");
        assert_eq!(parse("()"), "unit");
    }

    #[test]
    fn x2_the_operators_of_a_protocol_group_as_in_the_table() {
        for (written, grouped) in [
            ("s * G == R + c * X", "(s * G) == (R + (c * X))"),
            ("-(a + b) == -a - b", "(-(a + b)) == ((-a) - b)"),
            ("a - b - c", "(a - b) - c"),
            ("a - b + c", "(a - b) + c"),
            ("-a * b", "(-a) * b"),
            ("x ++ y[0..1] ++ z", "(x ++ (y[0..1])) ++ z"),
            ("x ++ y == z", "(x ++ y) == z"),
            ("n + 1 > m", "(n + 1) > m"),
            ("a == b < c", "a == (b < c)"),
            ("a < b != c", "(a < b) != c"),
        ] {
            assert_eq!(parse(written), parse(grouped), "{written}");
        }
        assert_ne!(parse("a - (b - c)"), parse("a - b - c"));
        assert_ne!(parse("(x ++ y)[0..1]"), parse("x ++ y[0..1]"));
        assert_ne!(parse("-(a * b)"), parse("-a * b"));
    }

    #[test]
    fn malformed_expressions_report_one_diagnostic() {
        for (src, start) in [
            ("1 +", 3),
            ("(1", 2),
            ("a [", 3),
            ("1 2", 2),
            ("f::<P<3>", 8),
            ("f::<P<3>(1)", 8),
            ("f::<P<3(1)", 10),
            ("f::<[T; 3]] >(1)", 10),
            ("f::<>(1)", 4),
            ("f::<N", 5),
            ("f::<N>", 6),
        ] {
            let diag = parse_expression(src).unwrap_err();
            assert_eq!(diag.code, "SYNTAX", "{src}");
            assert_eq!(diag.span.start, start, "{src}");
        }
        let deep = format!("{}1", "(".repeat(MAX_DEPTH + 9));
        let diag = parse_expression(&deep).unwrap_err();
        assert_eq!(diag.code, "TOO_DEEP");
    }

    #[test]
    fn chains_count_towards_the_nesting_limit() {
        let chain = |links: usize| format!("a{}", " && a".repeat(links));
        assert!(parse_expression(&chain(MAX_DEPTH - 1)).is_ok());
        for src in [
            chain(MAX_DEPTH),
            chain(100_000),
            format!("a{}", "[0]".repeat(MAX_DEPTH)),
            format!("a{}", ".b".repeat(MAX_DEPTH)),
            format!("a{}", " as u8".repeat(MAX_DEPTH)),
        ] {
            assert_eq!(parse_expression(&src).unwrap_err().code, "TOO_DEEP");
        }
    }

    #[test]
    fn scanner_rejects_bad_escapes_and_unterminated_quotes() {
        let errors = scan(r#""\q""#).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, "BAD_ESCAPE");
        let errors = scan("\"abc").unwrap_err();
        assert!(errors.iter().any(|d| d.code == "UNTERMINATED"));
        for source in ["\"abc\nx", "b\"abc\nx"] {
            let errors = scan(source).unwrap_err();
            assert_eq!(errors.len(), 1, "{source:?}: {errors:?}");
            assert_eq!(errors[0].span, Span::new(0, source.len() - 2));
        }
        let errors = scan("0x_1").unwrap_err();
        assert_eq!(errors[0].code, "BAD_LITERAL");
    }
}
