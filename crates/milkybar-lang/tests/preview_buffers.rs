use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, TrapKind, codes, run_tests, secrecy};
use milkybar_source::Stage;

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        (files.iter())
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
}

fn accepts(source: &str) -> Checked {
    let checked = load(&[("main.mb", source)]).checked;
    checked.unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn outcomes(source: &str) -> Vec<Outcome> {
    let results = run_tests(&accepts(source).program, &InterpOptions::default());
    results.into_iter().map(|r| r.outcome).collect()
}

fn passes(source: &str) {
    let outcomes = outcomes(source);
    assert!(!outcomes.is_empty(), "{source}");
    for outcome in outcomes {
        assert!(
            matches!(outcome, Outcome::Ok { .. }),
            "{source}: {outcome:?}"
        );
    }
}

fn traps(source: &str, kind: TrapKind, site: &str) {
    let outcomes = outcomes(source);
    let [
        Outcome::Trap {
            kind: found, span, ..
        },
    ] = outcomes.as_slice()
    else {
        panic!("{source}: {outcomes:?}");
    };
    assert_eq!(*found, kind, "{source}");
    assert_eq!(&source[span.start..span.end], site, "{source}");
}

fn errors(source: &str) -> Vec<Diagnostic> {
    let checked = load(&[("main.mb", source)]).checked;
    checked.expect_err(source)
}

fn rejects(source: &str, code: &str, site: &str) {
    let errors = errors(source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, code, "{source}: {error:?}");
    let span = error.span;
    assert_eq!(&source[span.start..span.end], site, "{source}: {error:?}");
}

const FRAMES: &str = r#"fn frame(tag: u8, body: bytes) -> bytes {
    let head: bytes = b"\x00";
    let mut out = head + body;
    out[0] = tag;
    return out;
}
fn fixed(b: bytes) -> [u8; 4] {
    assert(len(b) == 4u64);
    let mut out = [0u8; 4];
    for i in 0u64..4u64 {
        out[i] = b[i];
    }
    return out;
}
test "frames" {
    let body: bytes = b"AB";
    let framed = frame(7u8, body);
    assert(framed == b"\x07AB");
    assert(framed[1..3] == body);
    assert(len(framed) == 3);
    assert(fixed(b"wxyz") == [119u8, 120, 121, 122]);
}"#;

fn in_test(body: &str) -> String {
    format!("test \"t\" {{ let b: bytes = b\"abc\"; {body} }}")
}

#[test]
fn c98_the_frames_test_and_each_change_to_it() {
    passes(FRAMES);
    let changed = |from: &str, to: &str| {
        assert_eq!(FRAMES.matches(from).count(), 1, "{from}");
        FRAMES.replace(from, to)
    };
    let outcomes = outcomes(&changed("fixed(b\"wxyz\")", "fixed(b\"xyz\")"));
    assert!(
        matches!(outcomes.as_slice(), [Outcome::Reject { .. }]),
        "{outcomes:?}"
    );
    for (slice, kind) in [
        ("framed[1..4]", TrapKind::SliceOutOfBounds),
        ("framed[2..1]", TrapKind::SliceOutOfBounds),
    ] {
        traps(&changed("framed[1..3]", slice), kind, slice);
    }
    let read = changed("framed[1..3] == body", "framed[3] == 0");
    traps(&read, TrapKind::IndexOutOfBounds, "framed[3]");
    let returned = changed("    return out;\n}\ntest", "    return b;\n}\ntest");
    let errors = errors(&returned);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, codes::TYPE_MISMATCH);
    assert!(
        errors[0]
            .message
            .contains("expected `[u8; 4]`, found `bytes`"),
        "{errors:?}"
    );
}

#[test]
fn x11_operations_and_their_boundaries() {
    for body in [
        "assert b[0..0] == b\"\" && b[3..3] == b\"\" && b[0u8..3u256] == b;",
        "let e: bytes = b\"\"; assert len(e) == 0 && e + e == e && e + b == b && b + e == b;",
        "assert b\"ab\" + b\"c\" == b && b\"abc\" == b && b != b\"abd\" && b != b\"ab\";",
        "let joined = b\"ab\" + b\"cd\"; assert len(joined + b\"e\") == 5;",
        "assert b[0] == 97 && b[2u256] == 99 && b[1..3][0] == 98;",
        "let mut m = b; m[2u8] = 0; assert m == b\"ab\\x00\" && len(m) == 3;",
    ] {
        passes(&in_test(body));
    }
    let wide = "(1u256 << 64)";
    let index = format!("b[{wide}]");
    traps(
        &in_test(&format!("assert {index} == 97;")),
        TrapKind::IndexOutOfBounds,
        &index,
    );
    for slice in [
        format!("b[{wide}..{wide}]"),
        format!("b[0..{wide}]"),
        "b[4..4]".to_string(),
    ] {
        let source = in_test(&format!("assert {slice} == b;"));
        traps(&source, TrapKind::SliceOutOfBounds, &slice);
    }
    let empty = "test \"t\" { let e: bytes = b\"\"; assert e[0] == 0; }";
    traps(empty, TrapKind::IndexOutOfBounds, "e[0]");
    for (value, kind) in [
        ("1u8 / z", TrapKind::DivisionByZero),
        ("1u8", TrapKind::IndexOutOfBounds),
    ] {
        let source = in_test(&format!(
            "let z = 0u8; let mut m = b; m[3] = {value}; assert true;"
        ));
        let outcomes = outcomes(&source);
        assert!(
            matches!(outcomes.as_slice(), [Outcome::Trap { kind: found, .. }] if *found == kind),
            "{source}: {outcomes:?}"
        );
    }
}

#[test]
fn x11_what_a_buffer_does_not_have() {
    for (body, code, site) in [
        ("assert b < b;", codes::TYPE_MISMATCH, "b < b"),
        ("let y = b as u8;", codes::TYPE_MISMATCH, "b as u8"),
        ("let y = b - b;", codes::TYPE_MISMATCH, "b - b"),
        ("let y = b[true];", codes::TYPE_MISMATCH, "true"),
        ("let y = b[0..true];", codes::TYPE_MISMATCH, "true"),
        ("let y = b[1i64];", codes::TYPE_MISMATCH, "1i64"),
        ("let y = b[0..1i64];", codes::TYPE_MISMATCH, "1i64"),
        ("let y: [i8; 1] = b\"a\";", codes::TYPE_MISMATCH, "b\"a\""),
        ("let y = b + 1u8;", codes::TYPE_MISMATCH, "1u8"),
        ("let y = 1u8 + b\"a\";", codes::TYPE_MISMATCH, "1u8"),
        ("b[0] = 1;", codes::IMMUTABLE, "b"),
        ("let mut m = b; m[0..2] = b;", codes::SYNTAX, "m[0..2]"),
        ("let mut m = b; m[0] = 1u16;", codes::TYPE_MISMATCH, "1u16"),
        ("let y = b[..2];", codes::SYNTAX, "b[..2]"),
        ("let y = b[1..];", codes::SYNTAX, "b[1..]"),
        ("let y = b[..];", codes::SYNTAX, "b[..]"),
    ] {
        rejects(&in_test(&format!("{body} assert true;")), code, site);
    }
}

#[test]
fn x12_a_copy_and_a_slice_never_alias_their_source() {
    passes(
        "fn poke(b: bytes) -> bytes { let mut m = b; m[0] = 0; return m; }
        struct Held { all: bytes, id: u8 }
        test \"copies\" {
            let mut original: bytes = b\"abcd\";
            let mut copy = original;
            let slice = copy[1..3];
            let held = Held { all: copy, id: 1 };
            let mut list = [copy, copy];
            copy[1] = 90;
            assert original == b\"abcd\" && slice == b\"bc\" && copy == b\"aZcd\";
            assert held.all == original && poke(copy) == b\"\\x00Zcd\" && copy[0] == 97;
            list[0][3] = 33;
            assert list[0] == b\"abc!\" && list[1] == original;
            original[0] = 0;
            assert slice == b\"bc\" && held.all == b\"abcd\";
        }",
    );
}

#[test]
fn c99_a_literal_takes_its_type_from_the_context_only() {
    passes(
        "struct Tagged { tag: [u8; 3], body: bytes }
        field F = 65521;
        fn first(a: [u8; 3]) -> u8 { return a[0]; }
        fn whole() -> bytes { return b\"abc\"; }
        fn array() -> [u8; 3] { return b\"abc\"; }
        test \"contexts\" {
            let a: [u8; 3] = b\"abc\";
            let b: bytes = b\"abc\";
            let none: [u8; 0] = b\"\";
            let t = Tagged { tag: b\"abc\", body: b\"abc\" };
            let pair: [bytes; 2] = [b\"a\", b\"bc\"];
            assert a == b\"abc\" && b\"abc\" == a && len(none) == 0;
            assert first(b\"abc\") == 97 && array() == a && whole() == b;
            assert t.tag == a && t.body == b && pair[0] + pair[1] == b;
            assert F::from_be_bytes(b\"\\x01\\x02\").v == F::reduce(258);
        }",
    );
    let body = |body: &str| format!("fn f(a: [u8; 3], b: bytes) {{ {body} }}");
    for (source, site) in [
        ("let y: [u8; 2] = b\"abc\";", "b\"abc\""),
        ("let y: [u8; 4] = b\"abc\";", "b\"abc\""),
        ("let y: [u16; 3] = b\"abc\";", "b\"abc\""),
        ("let y: [u8; 1] = b\"\";", "b\"\""),
        ("let y: u8 = b\"a\";", "b\"a\""),
        ("let y: u256 = b\"abc\";", "b\"abc\""),
        ("let y = b\"\";", "b\"\""),
        ("let y = a[0..2];", "a[0..2]"),
        ("let y = a + b\"abc\";", "a"),
        ("let y = b + a;", "a"),
        ("assert b == a;", "a"),
        ("let y: bytes = a;", "a"),
        ("let y: [u8; 3] = b;", "b"),
    ] {
        let source = body(source);
        let errors = errors(&source);
        assert_eq!(errors.len(), 1, "{source}: {errors:?}");
        let expected = if source.contains("let y = b\"\"") {
            codes::CANNOT_INFER
        } else {
            codes::TYPE_MISMATCH
        };
        assert_eq!(errors[0].code, expected, "{source}: {errors:?}");
        let span = errors[0].span;
        assert_eq!(&source[span.start..span.end], site, "{source}");
    }
    for (source, site) in [
        ("let y: Bytes<3> = b\"abc\";", "Bytes"),
        ("let y = b\"abc\";", "b\"abc\""),
        ("let y = len(b\"abc\");", "b\"abc\""),
        ("let y = b\"abc\"[0..2];", "b\"abc\""),
        ("assert b\"a\" == b\"a\";", "b\"a\""),
        ("let y = b ++ b;", "b ++ b"),
    ] {
        rejects(&body(source), codes::UNSUPPORTED, site);
    }
    assert!(
        errors(&body("let y = b\"abc\";"))[0]
            .message
            .contains("Bytes<3>")
    );
}

#[test]
fn l3_a_byte_literal_has_printable_ascii_and_its_own_escapes() {
    passes(&in_test(
        r#"let all: bytes = b"\x41\"\\\n\t~ "; assert all == b"\x41\x22\x5c\x0a\x09\x7e\x20";"#,
    ));
    for (literal, site) in [
        (r#"b"a\r""#, r"\r"),
        (r#"b"a\0""#, r"\0"),
        ("b\"a\tb\"", "\t"),
        ("b\"a\x7f\"", "\x7f"),
        (r#"b"a\q""#, r"\q"),
        (r#"b"a\x4""#, r"\x"),
        ("b\"é\"", "é"),
    ] {
        let source = in_test(&format!("assert (({literal})) == b;"));
        rejects(&source, codes::BAD_ESCAPE, site);
    }
}

#[test]
fn x11_constants_join_slice_and_measure_buffers() {
    passes(
        "const NAME: bytes = b\"milky\" + b\"bar\";
        const TAG: [u8; 3] = b\"tag\";
        const PART: bytes = (NAME + b\"!\")[5..9];
        const SAME: bool = b\"bar!\" == PART;
        const N: u64 = len(PART);
        const NONE: bytes = NAME[8..8];
        table PARTS: [bytes; 2] = [b\"\", NAME[0..1]];
        test \"constants\" {
            let sized = [0u8; len(NAME)];
            assert NAME == b\"milkybar\" && PART == b\"bar!\" && SAME && N == 4;
            assert TAG == b\"tag\" && len(sized) == 8 && len(NONE) == 0;
            assert PARTS[1] == b\"m\" && len(PARTS[0]) == 0;
        }",
    );
    let constant = |c: &str| format!("const A: bytes = b\"abc\"; const X: {c};");
    for (item, code, site) in [
        ("u8 = A[0]", codes::NOT_CONSTANT, "A[0]"),
        ("bytes = A[2..4]", codes::NOT_CONSTANT, "A[2..4]"),
        ("bytes = A[2..1]", codes::NOT_CONSTANT, "A[2..1]"),
        (
            "bytes = A[0..(1u256 << 64)]",
            codes::NOT_CONSTANT,
            "A[0..(1u256 << 64)]",
        ),
        ("u64 = len(b\"abc\")", codes::UNSUPPORTED, "b\"abc\""),
        ("[u8; 2] = b\"abc\"", codes::TYPE_MISMATCH, "X"),
        ("[u8; 3] = A", codes::TYPE_MISMATCH, "X"),
        ("u8 = b\"a\"", codes::TYPE_MISMATCH, "X"),
    ] {
        rejects(&constant(item), code, site);
    }
}

#[test]
fn r6_a_role_neither_sends_nor_draws_a_buffer() {
    let protocol = |body: &str| {
        format!(
            "struct Note {{ id: u8, text: bytes }}
            protocol P {{ role A {{}} role B {{}} step s {{ A {{ {body} }} A -> B: x; }} }}"
        )
    };
    for value in [
        "let x: bytes = b\"abc\";",
        "let x = Note { id: 1, text: b\"abc\" };",
        "let x: [bytes; 1] = [b\"a\"];",
    ] {
        let source = protocol(value);
        rejects(&source, codes::TYPE_MISMATCH, "x");
        let sent = errors(&source)[0].span.start;
        assert_eq!(Some(sent), source.find("x; }"), "{value}");
    }
    let drawn = "protocol P { role A { secret k = random(bytes); } role B {}
        step s { A { let on = true; } A -> B: on; } }";
    rejects(drawn, codes::TYPE_MISMATCH, "bytes");
}

#[test]
fn e10_a_buffer_has_one_label_and_a_public_length() {
    let codes_of = |body: &str| -> Vec<&str> {
        let checked = accepts(&format!(
            "fn f(k: secret bytes, i: secret u64) {{ {body} }}"
        ));
        let found = secrecy::check(&checked.program);
        found.iter().map(|d| d.code).collect()
    };
    for body in [
        "assert len(k) == 3;",
        "let part: secret bytes = k[0..len(k)] + b\"a\";",
        "let x = k[0] ^ 1;",
    ] {
        assert!(codes_of(body).is_empty(), "{body}: {:?}", codes_of(body));
    }
    for (body, code) in [
        ("let same = k == b\"abc\";", codes::SECRET_BYTES_EQ),
        ("let same = b\"abc\" != k;", codes::SECRET_BYTES_EQ),
        ("let x = k[i];", codes::SECRET_INDEX),
        ("let x = k[0..i];", codes::SECRET_INDEX),
        (
            "let mut m: bytes = b\"ab\"; m[0] = k[0]; let x: public u8 = m[1];",
            codes::SECRET_TO_PUBLIC,
        ),
        ("let x: public bytes = k + b\"a\";", codes::SECRET_TO_PUBLIC),
    ] {
        assert_eq!(codes_of(body), [code], "{body}");
    }
}

#[test]
fn buffers_cross_an_import() {
    let library = "pub const TAG: bytes = b\"tag\";
        pub struct Item { name: bytes }
        pub fn item(b: bytes) -> Item { return Item { name: TAG + b[0..len(b)] }; }";
    let root = "import \"lib.mb\" as lib;
        fn len_of(i: lib::Item) -> u64 { return len(i.name); }
        test \"t\" { assert len_of(lib::item(b\"ab\")) == 5 && lib::TAG + b\"\" == b\"tag\"; }";
    let loaded = load(&[("main.mb", root), ("lib.mb", library)]);
    let checked = loaded.checked.unwrap_or_else(|errors| panic!("{errors:?}"));
    let results = run_tests(&checked.program, &InterpOptions::default());
    assert!(
        matches!(results.as_slice(), [r] if matches!(r.outcome, Outcome::Ok { .. })),
        "{results:?}"
    );
    let broken = [
        ("main.mb", root),
        ("lib.mb", "pub fn item() -> bytes { return b\"\\r\"; }"),
    ];
    let loaded = load(&broken);
    let errors = loaded.checked.as_ref().expect_err("a malformed import");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(loaded.stage(&errors[0]), Stage::Parse);
}
