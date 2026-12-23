use std::fs;
use std::path::Path;

use milkybar_source::scan;

use super::*;
use crate::{parser, token};

fn legacy_token(token: &Token<'_>) -> Result<Option<token::Token>, Diagnostic> {
    use token::TokenKind as Kind;

    let kind = match &token.kind {
        TokenKind::Ident(name) if name == "as" => Kind::As,
        TokenKind::Ident(name) => Kind::Ident(name.clone()),
        TokenKind::Int { .. } | TokenKind::Hex { .. } => {
            let (value, suffix) = integer(token)?;
            Kind::Int { value, suffix }
        }
        TokenKind::LParen => Kind::LParen,
        TokenKind::RParen => Kind::RParen,
        TokenKind::LBracket => Kind::LBracket,
        TokenKind::RBracket => Kind::RBracket,
        TokenKind::Lt => Kind::Lt,
        TokenKind::Gt => Kind::Gt,
        TokenKind::Ge => Kind::Ge,
        TokenKind::Comma => Kind::Comma,
        TokenKind::ColonColon => Kind::ColonColon,
        TokenKind::Semicolon => Kind::Semicolon,
        TokenKind::Plus => Kind::Plus,
        TokenKind::Minus => Kind::Minus,
        TokenKind::Star => Kind::Star,
        TokenKind::Slash => Kind::Slash,
        TokenKind::Percent => Kind::Percent,
        TokenKind::PlusPercent => Kind::PlusPercent,
        TokenKind::MinusPercent => Kind::MinusPercent,
        TokenKind::StarPercent => Kind::StarPercent,
        TokenKind::Shl => Kind::Shl,
        TokenKind::Shr => Kind::Shr,
        TokenKind::And => Kind::And,
        TokenKind::Or => Kind::Or,
        TokenKind::Xor => Kind::Xor,
        TokenKind::Not => Kind::Not,
        _ => return Ok(None),
    };
    Ok(Some(token::Token::new(kind, span(token.span))))
}

/// Reads a type with the legacy parser, as the unified frontend did before it had its own.
fn legacy_prefix(parser: &Parser<'_>, start: usize) -> Result<TypePrefix, Diagnostic> {
    let mut tokens = Vec::new();
    let mut depth = 0usize;
    let mut angles = 0usize;
    let mut next = start;
    let mut ends = Vec::new();
    while let Some(token) = parser.tokens.get(next) {
        match token.kind {
            TokenKind::Gt | TokenKind::Ge | TokenKind::Shr if angles == 0 && depth == 0 => break,
            TokenKind::Lt => angles += 1,
            TokenKind::Gt | TokenKind::Ge => angles = angles.saturating_sub(1),
            TokenKind::Shr => angles = angles.saturating_sub(2),
            TokenKind::Comma if angles == 0 => break,
            TokenKind::LBracket | TokenKind::LParen => depth += 1,
            TokenKind::RBracket | TokenKind::RParen | TokenKind::Semicolon if depth == 0 => break,
            TokenKind::RBracket | TokenKind::RParen => depth -= 1,
            _ => {}
        }
        let read = match parser.declared_type(next) {
            Some((name, at)) => {
                let kind = token::TokenKind::Ident(name);
                Some((token::Token::new(kind, at), next + 3))
            }
            None => legacy_token(token)?.map(|token| (token, next + 1)),
        };
        let Some((token, end)) = read else {
            break;
        };
        tokens.push(token);
        ends.push(end);
        next = end;
    }
    let end = &parser.tokens[next.min(parser.tokens.len() - 1)];
    tokens.push(token::Token::new(token::TokenKind::Eof, span(end.span)));
    let parser::TypePrefix { ty, len, splits } =
        parser::parse_type_prefix(&tokens).map_err(|errors| {
            let mut error = errors.into_iter().next().expect("a type has an error");
            if let Some(expected) = error.message.strip_suffix(", found end of file") {
                error.message = expected.to_string();
            }
            error
        })?;
    Ok(TypePrefix {
        ty,
        span: tokens[0].span.merge(tokens[len - 1].span),
        next: ends[len - 1],
        splits,
    })
}

fn scanned(source: &str) -> Parser<'_> {
    let tokens = scan::scan(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    Parser::new(source, 0, tokens)
}

fn compared(parser: &Parser<'_>, start: usize) -> Result<TypePrefix, Diagnostic> {
    let read = parser.type_prefix(start);
    let at = parser.tokens[start].span.start;
    assert_eq!(
        read,
        legacy_prefix(parser, start),
        "at {at}, in a protocol: {}, of {}",
        parser.in_protocol,
        parser.source
    );
    read
}

fn compare_first(source: &str) {
    for in_protocol in [false, true] {
        let mut parser = scanned(source);
        parser.in_protocol = in_protocol;
        let read = compared(&parser, 0);
        if let Ok(TypePrefix {
            next, splits: true, ..
        }) = read
        {
            parser.split_angle(next);
            let _ = compared(&parser, 0);
            let _ = compared(&parser, next);
        }
    }
}

const WORDS: [&str; 20] = [
    "T", "u8", "secret", "Checked", "UInt", "as", "1", "<", ">", ">>", ">=", "[", "]", "(", ")",
    ";", ",", "::", "+", "-",
];

const MORE_WORDS: [&str; 24] = [
    "public",
    "bool",
    "Int",
    "len",
    "declassify",
    "true",
    "3u8",
    "0xff",
    "0xffu8",
    "1u9",
    "99999999999999999999999",
    "\"reason\"",
    "b\"x\"",
    "=",
    "==",
    "&&",
    "*",
    "<<",
    "~",
    "!",
    ".",
    "..",
    "{",
    "}",
];

fn sequences(len: u32) -> impl Iterator<Item = String> {
    (0..WORDS.len().pow(len)).map(move |mut n| {
        let mut words = Vec::new();
        for _ in 0..len {
            words.push(WORDS[n % WORDS.len()]);
            n /= WORDS.len();
        }
        words.join(" ")
    })
}

fn sources(dir: &Path, found: &mut Vec<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "mb") {
            found.push(fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn every_place_in_the_corpus_reads_as_the_legacy_parser_reads_it() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let (mut types, mut splits, mut errors) = (0, 0, 0);
    for dir in ["crates", "examples", "lib"] {
        let mut found = Vec::new();
        sources(&root.join(dir), &mut found);
        assert!(!found.is_empty(), "{dir}");
        for source in &found {
            let mut parser = scanned(source);
            for in_protocol in [false, true] {
                parser.in_protocol = in_protocol;
                for start in 0..parser.tokens.len() {
                    match compared(&parser, start) {
                        Ok(read) => {
                            types += 1;
                            splits += usize::from(read.splits);
                        }
                        Err(_) => errors += 1,
                    }
                }
            }
        }
    }
    assert!(types > 0 && splits > 0 && errors > 0);
}

#[test]
fn every_short_sequence_reads_as_the_legacy_parser_reads_it() {
    for len in 1..=4 {
        for source in sequences(len) {
            compare_first(&source);
        }
    }
    for (open, close) in [
        ("[u8; ", "]"),
        ("[u8; T as ", "]"),
        ("[u8; f::<", ">(1)]"),
        ("T<", ">"),
        ("UInt<", ">>"),
        ("Checked<", ">="),
    ] {
        for len in 0..=3 {
            for source in sequences(len) {
                compare_first(&format!("{open}{source}{close}"));
            }
        }
    }
}

#[test]
fn every_edit_of_a_type_reads_as_the_legacy_parser_reads_it() {
    for source in [
        "secret [Checked<Map<K, [u8; N * 2 + 1]>>; len(T) as u64]",
        "Table<secret u8, [u16; 4], (N + 1) * word_bits(M), a::b::T<u8>, ()>",
        "UInt<word_bits(M) * 2>> 1",
        "Checked<Sum<S.Sk, 0x10u8, 5 % 3 -% 1>>= 1",
        "[[u8; f::<T<u8>>(1, -2, ~3,)[0]]; [[1, 2], [3; 4]][0][1]]",
        "[u8; a < b | c ^ d & e << 1 >> 2 +% 3 *% 4 / 5 >= 6 > 7]",
        "[u8; g::h(()) as Checked<Int<8>> as T<u8> - [][x.y]]",
        "[u8; declassify(x, \"r\")]",
    ] {
        compare_first(source);
        let tokens = scan::scan(source).unwrap();
        let words: Vec<_> = (tokens[..tokens.len() - 1].iter())
            .map(|token| token.text)
            .collect();
        for at in 0..words.len() {
            let (before, rest) = (words[..at].join(" "), &words[at..]);
            compare_first(&before);
            compare_first(&format!("{before} {}", rest[1..].join(" ")));
            for word in WORDS.into_iter().chain(MORE_WORDS).chain([rest[0]]) {
                compare_first(&format!("{before} {word} {}", rest[1..].join(" ")));
                compare_first(&format!("{before} {word} {}", rest.join(" ")));
            }
        }
    }
}

#[test]
fn nesting_ends_where_the_legacy_parser_ends_it() {
    for (levels, before, open, core, close, after) in [
        (1, "", "Checked<", "u8", ">", ""),
        (1, "", "T<", "u8", ">", ""),
        (1, "", "secret ", "u8", "", ""),
        (1, "", "[", "u8", "; 1]", ""),
        (1, "[u8; ", "(", "1", ")", "]"),
        (1, "[u8; ", "- ", "1", "", "]"),
        (1, "[u8; ", "", "1", " + 1", "]"),
        (1, "[u8; ", "", "1", " as u8", "]"),
        (1, "[u8; ", "", "x", "[0]", "]"),
        (1, "[u8; ", "f(", "1", ")", " + 1]"),
        (1, "[u8; ", "len(", "1", ")", " + 1]"),
        (1, "[u8; ", "[", "1", "]", " + 1]"),
        (1, "[u8; ", "[", "1", "; 1]", " + 1]"),
        (1, "[u8; ", "[1; ", "2 + 1", "]", " + 1]"),
        (1, "[u8; 1 as ", "Checked<", "u8", ">", "]"),
        (1, "[u8; 1 as ", "secret ", "u8", "", "]"),
        (1, "[u8; 1 as ", "T<", "u8", ">", "]"),
        (2, "", "[u8; f::<", "T", ">(1)]", ""),
        (2, "[u8; ", "1 as [u8; ", "1 + 1", "]", "]"),
    ] {
        let read = |count: usize| {
            let (open, close) = (open.repeat(count), close.repeat(count));
            compared(&scanned(&format!("{before}{open}{core}{close}{after}")), 0)
        };
        let limit = MAX_DEPTH / levels;
        for count in limit - 6..=limit + 4 {
            let result = read(count);
            if count == limit - 6 {
                assert!(result.is_ok(), "{open}{close}: {result:?}");
            } else if count == limit + 4 {
                assert_eq!(result.unwrap_err().code, codes::TOO_DEEP, "{open}{close}");
            }
        }
    }
}

#[test]
fn a_type_takes_one_angle_of_a_wider_token() {
    for (source, next, end, splits) in [
        ("T<u8> = x", 4, 5, false),
        ("T<u8>= x", 3, 4, true),
        ("T<u8>> x", 3, 4, true),
        ("T<T<u8>> = x", 6, 8, false),
        ("T<T<u8>>= x", 6, 8, false),
        ("T<T<u8> >= x", 6, 7, true),
        ("Checked<UInt<8>>, x", 6, 16, false),
        ("[u8; f::<T<u8>>(1)] x", 14, 19, false),
        ("u8 >> x", 1, 2, false),
    ] {
        let read = scanned(source).type_prefix(0).unwrap();
        let found = (read.next, read.span, read.splits);
        assert_eq!(found, (next, Span::new(0, end), splits), "{source}");
    }
}

#[test]
fn a_malformed_type_has_one_error_at_its_place() {
    for (source, code, message, start, end) in [
        ("= 1", "L0101", "expected a type", 0, 1),
        ("(u8)", "L0101", "expected `)` in unit type `()`", 0, 1),
        ("[u8; N", "L0101", "expected `]`", 6, 6),
        ("[u8; N as]", "L0101", "expected a type", 9, 10),
        (
            "[u8; 1 +]",
            "L0101",
            "expected an expression, found `]`",
            8,
            9,
        ),
        ("T<u8;", "L0101", "expected `>`", 4, 5),
        (
            "T<u8 u8>",
            "L0101",
            "expected `>`, found identifier `u8`",
            5,
            7,
        ),
        ("T::1", "L0101", "expected a name after `::`", 3, 4),
        (
            "T<N as u64>",
            "L0101",
            "this is not allowed in a constant expression",
            2,
            10,
        ),
        (
            "UInt<[u8; 1]>",
            "L0204",
            "the width of `UInt` is a constant, found a type",
            5,
            12,
        ),
        (
            "UInt<1, 2>",
            "L0207",
            "`UInt` expects 1 constant argument(s), found 2",
            4,
            10,
        ),
        (
            "[u8; declassify(x)]",
            "L0410",
            "`declassify` needs a non-empty string-literal reason",
            17,
            18,
        ),
    ] {
        let error = scanned(source).type_prefix(0).unwrap_err();
        let found = (error.code, error.message.as_str(), error.span);
        assert_eq!(found, (code, message, Span::new(start, end)), "{source}");
    }
}

#[test]
fn a_comparison_after_a_cast_to_a_named_type_is_still_a_syntax_error() {
    let source = "fn f(x: u64, y: u64) -> bool { return x as Count < y; }";
    let errors = super::super::parse(source, 0).err().unwrap();
    let end = source.find("; }").unwrap();
    let found = (
        errors[0].code,
        errors[0].message.as_str(),
        errors[0].span.start,
    );
    assert_eq!(found, ("L0101", "expected `>`", end));
}
