use milkybar_source::scan::{TokenKind, scan};

fn tokens(source: &str) -> Vec<(TokenKind, &str)> {
    let found = scan(source).unwrap_or_else(|errors| panic!("{source:?}: {errors:?}"));
    (found.into_iter())
        .map(|token| {
            let at = token.span;
            assert_eq!(&source[at.start..at.end], token.text, "{source:?}");
            (token.kind, token.text)
        })
        .collect()
}

fn texts(source: &str) -> Vec<&str> {
    (tokens(source).into_iter())
        .filter(|(kind, _)| *kind != TokenKind::Eof)
        .map(|(_, text)| text)
        .collect()
}

#[test]
fn l1_each_punctuation_is_one_token() {
    let punctuation = [
        ("(", TokenKind::LParen),
        (")", TokenKind::RParen),
        ("{", TokenKind::LBrace),
        ("}", TokenKind::RBrace),
        ("[", TokenKind::LBracket),
        ("]", TokenKind::RBracket),
        (",", TokenKind::Comma),
        (":", TokenKind::Colon),
        ("::", TokenKind::ColonColon),
        (";", TokenKind::Semicolon),
        (".", TokenKind::Dot),
        ("..", TokenKind::Range),
        ("=", TokenKind::Assign),
        ("==", TokenKind::Eq),
        ("!=", TokenKind::Ne),
        ("<", TokenKind::Lt),
        ("<=", TokenKind::Le),
        (">", TokenKind::Gt),
        (">=", TokenKind::Ge),
        ("+", TokenKind::Plus),
        ("++", TokenKind::PlusPlus),
        ("-", TokenKind::Minus),
        ("*", TokenKind::Star),
        ("/", TokenKind::Slash),
        ("%", TokenKind::Percent),
        ("+%", TokenKind::PlusPercent),
        ("-%", TokenKind::MinusPercent),
        ("*%", TokenKind::StarPercent),
        ("<<", TokenKind::Shl),
        (">>", TokenKind::Shr),
        ("&", TokenKind::And),
        ("|", TokenKind::Or),
        ("^", TokenKind::Xor),
        ("~", TokenKind::Not),
        ("!", TokenKind::Bang),
        ("&&", TokenKind::AndAnd),
        ("||", TokenKind::OrOr),
        ("->", TokenKind::Arrow),
        ("=>", TokenKind::FatArrow),
    ];
    for (text, kind) in &punctuation {
        let expected = [(kind.clone(), *text), (TokenKind::Eof, "")];
        assert_eq!(tokens(text), expected, "{text}");
    }
    let spaced = punctuation.each_ref().map(|(text, _)| *text);
    assert_eq!(texts(&spaced.join(" ")), spaced);
}

#[test]
fn l1_the_longest_punctuation_is_matched() {
    for (source, expected) in [
        ("a<=b", &["a", "<=", "b"][..]),
        (">>=", &[">>", "="]),
        ("<<=", &["<<", "="]),
        ("+++", &["++", "+"]),
        ("-->", &["-", "->"]),
        ("==>", &["==", ">"]),
        ("=>=", &["=>", "="]),
        ("!==", &["!=", "="]),
        ("...", &["..", "."]),
        (":::", &["::", ":"]),
        ("&&&", &["&&", "&"]),
        ("|||", &["||", "|"]),
        ("+%%", &["+%", "%"]),
        ("**%", &["*", "*%"]),
        ("1..2", &["1", "..", "2"]),
        ("x.y[0x1f..]", &["x", ".", "y", "[", "0x1f", "..", "]"]),
        ("b\"a\"b", &["b\"a\"", "b"]),
    ] {
        assert_eq!(texts(source), expected, "{source}");
    }
}

#[test]
fn l1_a_word_is_a_name_and_a_comment_is_no_token() {
    let source = "// protocol Q { \"\nprotocol P { // } @\n    reveal A -> B: x; // end";
    assert_eq!(
        texts(source),
        [
            "protocol", "P", "{", "reveal", "A", "->", "B", ":", "x", ";"
        ]
    );
    for word in ["protocol", "role", "secret", "true", "_", "b", "x1", "Self"] {
        let expected = (TokenKind::Ident(word.into()), word);
        assert_eq!(tokens(word)[0], expected);
    }
}

#[test]
fn l3_a_literal_keeps_its_value_and_its_spelling() {
    let int = |digits: &str, radix, suffix: Option<&str>| TokenKind::Int {
        digits: digits.into(),
        radix,
        suffix: suffix.map(Into::into),
    };
    let hex = |digits: &str| TokenKind::Hex {
        digits: digits.into(),
    };
    for (source, expected) in [
        ("42", int("42", 10, None)),
        ("1_000u64", int("1000", 10, Some("u64"))),
        ("0b101u8", int("101", 2, Some("u8"))),
        (
            "18446744073709551616",
            int("18446744073709551616", 10, None),
        ),
        ("0x00ff", hex("00ff")),
        ("0xffu8", hex("ff")),
        (
            r#"b"a\x00\"\\\n\t""#,
            TokenKind::Bytes(b"a\0\"\\\n\t".to_vec()),
        ),
        (r#"b"a//b""#, TokenKind::Bytes(b"a//b".to_vec())),
        (r#""a//b""#, TokenKind::Str("a//b".into())),
        (r#""\"é\\""#, TokenKind::Str("\"é\\".into())),
    ] {
        let eof = (TokenKind::Eof, "");
        assert_eq!(tokens(source), [(expected, source), eof], "{source}");
    }
}

#[test]
fn a_malformed_token_is_reported_once_at_its_place() {
    for (source, code, start, end) in [
        ("a @ b", "UNEXPECTED_CHAR", 2, 3),
        ("é", "UNEXPECTED_CHAR", 0, 2),
        ("\"open", "UNTERMINATED", 0, 5),
        ("\"open\nx", "UNTERMINATED", 0, 5),
        ("\"open\\", "UNTERMINATED", 0, 6),
        ("b\"open", "UNTERMINATED", 0, 6),
        ("b\"open\nx", "UNTERMINATED", 0, 6),
        ("a /* open\n", "UNTERMINATED", 2, 10),
        ("0x", "BAD_LITERAL", 0, 2),
        ("0xzz", "BAD_LITERAL", 0, 2),
        ("0b2", "BAD_LITERAL", 0, 2),
        ("1_", "BAD_LITERAL", 0, 2),
        ("1__0", "BAD_LITERAL", 0, 4),
        (r#""\q""#, "BAD_ESCAPE", 1, 3),
        (r#"b"\q""#, "BAD_ESCAPE", 2, 4),
        (r#"b"\x0g""#, "BAD_ESCAPE", 2, 4),
        (r#"b"\x+1""#, "BAD_ESCAPE", 2, 4),
        ("b\"é\"", "BAD_ESCAPE", 2, 4),
    ] {
        let errors = scan(source).expect_err(source);
        let found: Vec<_> = (errors.iter())
            .map(|e| (e.code, e.span.start, e.span.end))
            .collect();
        assert_eq!(found, [(code, start, end)], "{source:?}");
    }
}

#[test]
fn l3_an_escaped_character_of_several_bytes_is_one_error_and_scanning_goes_on() {
    for escaped in ["é", "—", "𝄞"] {
        for open in ["\"", "b\""] {
            let literal = format!("{open}\\{escaped}a\\\\\"");
            let source = format!("{literal} @ x");
            let errors = scan(&source).expect_err(&source);
            let found: Vec<_> = (errors.iter())
                .map(|e| (e.code, &source[e.span.start..e.span.end], e.span.start))
                .collect();
            let escape = format!("\\{escaped}");
            let expected = [
                ("BAD_ESCAPE", &*escape, open.len()),
                ("UNEXPECTED_CHAR", "@", literal.len() + 1),
            ];
            assert_eq!(found, expected, "{source}");
            assert_eq!(errors[0].message, format!("invalid escape `{escape}`"));
        }
    }
    for (source, value) in [
        (r#""\"é—𝄞\\" x"#, TokenKind::Str("\"é—𝄞\\".into())),
        (r#"b"\"\xf0\\" x"#, TokenKind::Bytes(b"\"\xf0\\".to_vec())),
    ] {
        let tokens = tokens(source);
        assert_eq!((&tokens[0].0, tokens[1].1), (&value, "x"), "{source}");
    }
}

#[test]
fn l2_l3_a_string_ends_once_at_a_line_break_or_at_the_end_of_the_file() {
    for open in ["\"open", "b\"open"] {
        for (end, others) in [
            ("", &[][..]),
            ("\n", &[]),
            ("\r\n", &[]),
            ("\nx", &[]),
            ("\r\nx", &[]),
            ("\n@", &["UNEXPECTED_CHAR"]),
            ("\r\n@", &["UNEXPECTED_CHAR"]),
        ] {
            let source = format!("{open}{end}");
            let errors = scan(&source).expect_err(&source);
            assert_eq!(errors[0].span.start, 0, "{source:?}");
            let found: Vec<_> = errors.iter().map(|e| e.code).collect();
            let mut expected = vec!["UNTERMINATED"];
            expected.extend(others);
            assert_eq!(found, expected, "{source:?}");
        }
    }
}

#[test]
fn every_malformed_token_of_a_file_is_reported() {
    let errors = scan("@ \"open\n# 0x \"\\q\" b\"\\x\"").unwrap_err();
    let found: Vec<_> = errors.iter().map(|e| (e.code, e.span.start)).collect();
    assert_eq!(
        found,
        [
            ("UNEXPECTED_CHAR", 0),
            ("UNTERMINATED", 2),
            ("UNEXPECTED_CHAR", 8),
            ("BAD_LITERAL", 10),
            ("BAD_ESCAPE", 14),
            ("BAD_ESCAPE", 20),
        ]
    );
}
