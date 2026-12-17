//! Lexer for the toy implementation language (MILK-ASM).

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tok {
    Ident(String),
    Int(String), // decimal or 0x-hex digits, parsed later as U256
    KwFn,
    KwLet,
    KwIf,
    KwElse,
    KwWhile,
    KwFor,
    KwIn,
    KwReturn,
    KwAs,
    KwTrue,
    KwFalse,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    Arrow,
    DotDot,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Bang,
    AmpAmp,
    PipePipe,
    Eq,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Shl,
    Shr,
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
    pub col: usize,
}

pub fn lex(src: &str) -> Result<Vec<Token>, String> {
    let bytes: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let n = bytes.len();
    while i < n {
        let c = bytes[i];
        if c == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if c == ' ' || c == '\t' || c == '\r' {
            i += 1;
            col += 1;
            continue;
        }
        if c == '/' && i + 1 < n && bytes[i + 1] == '/' {
            while i < n && bytes[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let start_line = line;
        let start_col = col;
        let is_ident_start = c.is_ascii_alphabetic() || c == '_';
        if is_ident_start {
            let mut s = String::new();
            while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == '_') {
                s.push(bytes[i]);
                i += 1;
                col += 1;
            }
            let tok = match s.as_str() {
                "fn" => Tok::KwFn,
                "let" => Tok::KwLet,
                "if" => Tok::KwIf,
                "else" => Tok::KwElse,
                "while" => Tok::KwWhile,
                "for" => Tok::KwFor,
                "in" => Tok::KwIn,
                "return" => Tok::KwReturn,
                "as" => Tok::KwAs,
                "true" => Tok::KwTrue,
                "false" => Tok::KwFalse,
                _ => Tok::Ident(s),
            };
            out.push(Token { tok, line: start_line, col: start_col });
            continue;
        }
        if c.is_ascii_digit() {
            let mut s = String::new();
            if c == '0' && i + 1 < n && (bytes[i + 1] == 'x' || bytes[i + 1] == 'X') {
                s.push('0');
                s.push('x');
                i += 2;
                col += 2;
                let mut any = false;
                while i < n && bytes[i].is_ascii_hexdigit() {
                    s.push(bytes[i]);
                    i += 1;
                    col += 1;
                    any = true;
                }
                if !any {
                    return Err(format!("line {start_line}: invalid hex literal"));
                }
            } else {
                while i < n && bytes[i].is_ascii_digit() {
                    s.push(bytes[i]);
                    i += 1;
                    col += 1;
                }
            }
            if i < n && (bytes[i].is_ascii_alphabetic() || bytes[i] == '_') {
                return Err(format!("line {start_line}: invalid suffix on integer literal"));
            }
            out.push(Token { tok: Tok::Int(s), line: start_line, col: start_col });
            continue;
        }
        let two = if i + 1 < n { Some((c, bytes[i + 1])) } else { None };
        let (tok, len) = match two {
            Some(('-', '>')) => (Tok::Arrow, 2),
            Some(('.', '.')) => (Tok::DotDot, 2),
            Some(('&', '&')) => (Tok::AmpAmp, 2),
            Some(('|', '|')) => (Tok::PipePipe, 2),
            Some(('=', '=')) => (Tok::EqEq, 2),
            Some(('!', '=')) => (Tok::Ne, 2),
            Some(('<', '=')) => (Tok::Le, 2),
            Some(('>', '=')) => (Tok::Ge, 2),
            Some(('<', '<')) => (Tok::Shl, 2),
            Some(('>', '>')) => (Tok::Shr, 2),
            _ => match c {
                '(' => (Tok::LParen, 1),
                ')' => (Tok::RParen, 1),
                '{' => (Tok::LBrace, 1),
                '}' => (Tok::RBrace, 1),
                '[' => (Tok::LBracket, 1),
                ']' => (Tok::RBracket, 1),
                ',' => (Tok::Comma, 1),
                ';' => (Tok::Semi, 1),
                ':' => (Tok::Colon, 1),
                '+' => (Tok::Plus, 1),
                '-' => (Tok::Minus, 1),
                '*' => (Tok::Star, 1),
                '/' => (Tok::Slash, 1),
                '%' => (Tok::Percent, 1),
                '&' => (Tok::Amp, 1),
                '|' => (Tok::Pipe, 1),
                '^' => (Tok::Caret, 1),
                '~' => (Tok::Tilde, 1),
                '!' => (Tok::Bang, 1),
                '=' => (Tok::Eq, 1),
                '<' => (Tok::Lt, 1),
                '>' => (Tok::Gt, 1),
                _ => return Err(format!("line {start_line} col {start_col}: unexpected character `{c}`")),
            },
        };
        i += len;
        col += len;
        out.push(Token { tok, line: start_line, col: start_col });
    }
    out.push(Token { tok: Tok::Eof, line, col });
    Ok(out)
}
