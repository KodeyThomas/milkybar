use milkybar_lang::preview::{Declaration, Loaded, SetupItem, check};
use milkybar_lang::{InterpOptions, Outcome, codes, ir, module, pretty_expr, run_tests};
use milkybar_source::Stage;

const LINE: &str = "group G = Ristretto255;";
const HASH: &str = "hash H = sha256;";

type Found<'s> = (Stage, &'static str, &'s str);

fn load(source: &str) -> Loaded {
    check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        "lib.mb" => Some(
            "pub fn commit(x: Bytes<2>) -> Bytes<32> { return hash(\"lib\", x); }
             pub fn len2(x: Bytes<2>) -> Bytes<2> { return x; }"
                .into(),
        ),
        "own.mb" => Some("pub fn hash(x: u64) -> u64 { return x + 1; }".into()),
        _ => module::std_file(path),
    })
}

fn found(source: &str) -> Vec<Found<'_>> {
    let loaded = load(source);
    let Err(errors) = &loaded.checked else {
        return Vec::new();
    };
    (errors.iter())
        .map(|d| {
            let text = &source[d.span.start..d.span.end];
            (loaded.stage(d), d.code, text)
        })
        .collect()
}

fn alice(lines: &str, body: &str) -> String {
    format!("protocol P {{ {lines} role Alice {{ {body} }} role Bob {{}} }}")
}

#[test]
fn c131_a_wrong_call_or_declaration_is_an_error_at_the_part_at_fault() {
    let call = |call: &str| alice(LINE, &format!("let a: [u8; 2] = b\"ab\"; let h = {call};"));
    for (call_text, site) in [
        (r#"hash("", b"a")"#, r#""""#),
        (r#"hash("t")"#, r#"hash("t")"#),
        ("hash()", "hash()"),
        (r#"hash("t", true)"#, "true"),
        (r#"hash("t", b"a", "b")"#, r#""b""#),
        (r#"hash("t", a)"#, "a"),
        (r#"hash("t", 5u64)"#, "5u64"),
        (r#"hash(b"t", b"a")"#, r#"b"t""#),
        (r#"hash_scalar("", 1)"#, r#""""#),
        (r#"hash_scalar("t")"#, r#"hash_scalar("t")"#),
        (r#"hash_scalar("t", 1, true)"#, "true"),
    ] {
        let source = call(call_text);
        let expected = [(Stage::Type, codes::HASH_ARGS, site)];
        assert_eq!(found(&source), expected, "{source}");
    }
    for (lines, code, site) in [
        (
            "hash H = sha3_256;",
            codes::UNKNOWN_SCHEME,
            "sha3_256".to_string(),
        ),
        (
            "hash H = sha256; hash K = sha256;",
            codes::ONE_HASH,
            "hash K = sha256;".to_string(),
        ),
    ] {
        for lines in [lines.to_string(), format!("{LINE} {lines}")] {
            let source = alice(&lines, "let h = hash(\"t\", b\"a\");");
            let expected = [(Stage::Resolve, code, &*site)];
            assert_eq!(found(&source), expected, "{source}");
        }
    }
}

#[test]
fn y2_a_literal_is_a_scalar_only_in_a_protocol_with_a_group() {
    let body = "let h = hash(\"t\", 5, -1, 2 * 3);";
    let source = alice(LINE, body);
    let checked = load(&source).checked.unwrap();
    let protocol = checked.protocol.unwrap();
    let mut items = protocol.role_items(0);
    let Some(SetupItem::Declare(Declaration::Value {
        stmt:
            ir::Stmt::Let {
                value: value @ ir::Expr::Builtin { args, .. },
                ..
            },
        ..
    })) = items.next()
    else {
        panic!("{source}");
    };
    for operand in &args[1..] {
        let ty = ir::expr_type(operand);
        assert!(ty.is_field(), "{ty:?}");
    }
    let text = pretty_expr(&checked.program, value);
    assert!(text.starts_with("hash(\"t\", "), "{text}");

    for lines in ["", HASH] {
        let source = alice(lines, body);
        let expected = [(Stage::Type, codes::HASH_ARGS, "5")];
        assert_eq!(found(&source), expected, "{source}");
    }
}

#[test]
fn c134_a_scalar_needs_a_group_and_a_test_has_no_suite() {
    let scalar = r#"hash_scalar("t", b"a")"#;
    let body = format!("let h = {scalar};");
    for lines in ["", HASH] {
        let source = alice(lines, &body);
        let expected = [(Stage::Type, codes::NO_GROUP_VALUE, scalar)];
        assert_eq!(found(&source), expected, "{source}");
    }
    let qualified = r#"H.hash_scalar("t", b"a")"#;
    let source = alice(&format!("{LINE} {HASH}"), &format!("let h = {qualified};"));
    let expected = [(Stage::Resolve, codes::UNKNOWN_NAME, qualified)];
    assert_eq!(found(&source), expected, "{source}");

    let function = format!("fn f(x: Bytes<2>) -> bool {{ let k = {scalar}; return true; }}");
    for source in [
        function.clone(),
        format!("{function} {}", alice(LINE, "let h = f(b\"ab\");")),
    ] {
        let expected = [(Stage::Effects, codes::EFFECT, scalar)];
        assert_eq!(found(&source), expected, "{source}");
    }

    let functions = "import \"lib.mb\" as lib;
        fn inner(x: Bytes<2>) -> Bytes<32> { return hash(\"t\", x); }
        fn outer<const N: usize>(x: Bytes<N>) -> Bytes<32> { return inner(x[0..2]); }";
    for (item, site) in [
        (
            "test \"a\" { let h = SITE; assert true; }",
            "inner(b\"ab\")",
        ),
        (
            "test \"a\" { let h = SITE; assert true; }",
            "outer::<3>(b\"abc\")",
        ),
        (
            "test \"a\" { let h = SITE; assert true; }",
            "lib::commit(b\"ab\")",
        ),
        (
            "test \"a\" { let h = SITE; assert true; }",
            "hash(\"t\", b\"ab\")",
        ),
        (
            "property p(x: bool) { assert x || SITE != inner_never(); }
             fn inner_never() -> Bytes<32> { return b\"01234567890123456789012345678901\"; }",
            "inner(b\"ab\")",
        ),
        (
            "fn g(x: Bytes<2>) -> bool requires SITE == SITE2 { return true; }",
            "inner(x)",
        ),
        (
            "fn g(x: Bytes<2>) -> Bytes<32> ensures result == SITE { return inner(x); }",
            "inner(x)",
        ),
    ] {
        let item = item.replace("SITE2", "b\"01234567890123456789012345678901\"");
        let source = format!("{functions} {}", item.replace("SITE", site));
        let expected = [(Stage::Effects, codes::EFFECT, site)];
        assert_eq!(found(&source), expected, "{source}");
    }
    let source = format!("{functions} test \"a\" {{ assert lib::len2(b\"ab\") == b\"ab\"; }}");
    assert_eq!(found(&source), []);
}

#[test]
fn y2_the_names_of_the_hash_functions_are_reserved_in_a_protocol() {
    let named = |name: &str| {
        [
            alice(LINE, &format!("let {name} = true;")),
            alice(LINE, &format!("nonce {name} = random(Scalar);")),
            alice(&format!("group {name} = Ristretto255;"), ""),
            alice(&format!("hash {name} = sha256;"), ""),
            format!("protocol P {{ role {name} {{}} }}"),
            format!(
                "protocol P {{ role A {{}} step s {{ A {{ if true {{ let {name} = 1u8; }} }} }} }}"
            ),
            format!(
                "enum E {{ V(u8) }} protocol P {{ role A {{ let e = E::V(1);
                    let v = match e {{ E::V({name}) => 1u8 }}; }} }}"
            ),
            format!("fn {name}(x: u64) -> u64 {{ return x; }} {}", alice("", "")),
        ]
    };
    for name in ["hash", "hash_scalar", "be_bytes"] {
        for source in named(name) {
            let errors = found(&source);
            let [(_, code, site)] = errors[..] else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!((code, site), (codes::BUILTIN_REDEFINED, name), "{source}");
        }
    }
    for source in named("digest") {
        assert_eq!(found(&source), [], "{source}");
    }
}

#[test]
fn y1_the_name_of_the_hash_is_used_once_in_the_protocol() {
    let lines = format!("{LINE} {HASH}");
    let duplicate = |source: &str, site: &str| {
        let expected = [(Stage::Resolve, codes::DUPLICATE, site)];
        assert_eq!(found(source), expected, "{source}");
    };
    duplicate(&alice(&format!("{HASH} group H = Ristretto255;"), ""), "H");
    duplicate(&alice(&lines, "let H = true;"), "H");
    duplicate(&alice("hash Alice = sha256;", ""), "Alice");
    duplicate(
        &format!("fn H() -> u8 {{ return 1; }} {}", alice(HASH, "")),
        "H",
    );
    duplicate(&format!("const H: u8 = 1; {}", alice(HASH, "")), "H");
    for name in ["Scalar", "Bytes", "random", "len"] {
        let source = alice(&format!("hash {name} = sha256;"), "");
        let expected = [(Stage::Resolve, codes::BUILTIN_REDEFINED, name)];
        assert_eq!(found(&source), expected, "{source}");
    }
    let other = r#"K.hash("t", b"a")"#;
    let source = alice(&lines, &format!("let h = {other};"));
    let expected = [(Stage::Resolve, codes::UNKNOWN_NAME, other)];
    assert_eq!(found(&source), expected, "{source}");
}

#[test]
fn y2_a_module_without_a_protocol_may_declare_the_names() {
    let source = "import \"own.mb\" as own;
        fn hash(x: bytes) -> u64 { return len(x); }
        fn be_bytes(x: u64) -> u64 { return own::hash(x); }
        test \"own\" { assert hash(b\"abc\") == 3 && be_bytes(3) == 4; }";
    let checked = load(source).checked.unwrap_or_else(|e| panic!("{e:?}"));
    let results = run_tests(&checked.program, &InterpOptions::default());
    assert!(
        matches!(results[0].outcome, Outcome::Ok { .. }),
        "{results:?}"
    );
    let text = source.replace("hash(b\"abc\")", "hash(\"abc\")");
    let expected = [(Stage::Type, codes::UNSUPPORTED, "\"abc\"")];
    assert_eq!(found(&text), expected);
    let source = "const C: Bytes<32> = hash(\"t\", b\"a\");";
    let expected = [(Stage::Type, codes::NOT_CONSTANT, "hash(\"t\", b\"a\")")];
    assert_eq!(found(source), expected);
}

#[test]
fn a_draw_among_the_operands_is_misplaced() {
    let call = "hash(\"t\", random(Scalar))";
    let source = alice(LINE, &format!("let h = {call};"));
    let expected = [(Stage::Secrecy, codes::RANDOM_PLACEMENT, call)];
    assert_eq!(found(&source), expected);
}
