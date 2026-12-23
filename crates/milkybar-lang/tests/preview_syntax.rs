use milkybar_lang::preview::{check, imports};
use milkybar_lang::{Diagnostic, codes, module};
use milkybar_source::Stage;
use milkybar_source::scan::{MAX_DEPTH, scan};

fn errors(source: &str) -> Vec<(Stage, Diagnostic)> {
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    });
    let errors = loaded.checked.as_ref().err().into_iter().flatten();
    errors.map(|d| (loaded.stage(d), d.clone())).collect()
}

/// The only error of `source`, which must have this stage, code and start.
fn refused(source: &str, stage: Stage, code: &str, start: usize) -> Diagnostic {
    let errors = errors(source);
    let [(found, error)] = &errors[..] else {
        panic!("{source}: {errors:?}")
    };
    let expected = (stage, code, start);
    assert_eq!(
        (*found, error.code, error.span.start),
        expected,
        "{source}: {error:?}"
    );
    error.clone()
}

fn text<'s>(source: &'s str, error: &Diagnostic) -> &'s str {
    &source[error.span.start..error.span.end]
}

fn accepted(source: &str) {
    let errors = errors(source);
    assert!(errors.is_empty(), "{source}: {errors:?}");
}

const EXCHANGE: &str = "protocol P {
    role A { secret k = random(u8); public p = 1u8; }
    role B { knows A.p; }
    step s { A { let x = p; } A -> B: x; }
    verify B { assert x == p; }
}";

#[test]
fn g1_a_malformed_part_of_a_protocol_is_one_error_where_it_starts() {
    accepted(EXCHANGE);
    for (from, to, site) in [
        ("protocol P {", "protocol {", "{"),
        ("protocol P {", "protocol P", "role"),
        ("role A {", "role {", "{"),
        ("role A {", "role A", "secret"),
        ("secret k =", "secret k", "random"),
        ("random(u8);", "random(u8)", "public"),
        ("knows A.p;", "knows A p;", "p;"),
        ("knows A.p;", "knows A.;", ";"),
        ("knows A.p;", "knows p;", ";"),
        ("step s {", "step {", "{"),
        ("step s {", "step s", "A {"),
        ("let x = p;", "let x: = p;", "="),
        ("let x = p;", "let = p;", "="),
        ("let x = p;", "let x = p", "}"),
        ("A -> B: x;", "-> B: x;", "->"),
        ("A -> B: x;", "A == B;", "=="),
        ("A -> B: x;", "A, B: x;", ","),
        ("A -> B: x;", "A -> : x;", ":"),
        ("A -> B: x;", "A -> B x;", "x;"),
        ("A -> B: x;", "A -> B: ;", ";"),
        ("A -> B: x;", "A -> B: x, p;", ","),
        ("verify B {", "verify B", "assert"),
        ("assert x == p;", "x == p;", "x"),
        ("assert x == p;", "assert;", ";"),
        ("assert x == p;", "assert x == p", "}"),
        ("role A {", "knows A.p; role A {", "knows"),
        ("role B {", "fn f() -> u8 { return 1; } role B {", "fn"),
        ("verify B {", "hash H = sha256; verify B {", "hash"),
        ("verify B {", "role C {} verify B {", "role"),
    ] {
        assert_eq!(EXCHANGE.matches(from).count(), 1, "{from}");
        let source = EXCHANGE.replace(from, to);
        let at = source.find(to).unwrap();
        let start = at + source[at..].find(site).unwrap();
        refused(&source, Stage::Parse, codes::SYNTAX, start);
    }
    let closed = format!("{EXCHANGE} }}");
    refused(&closed, Stage::Parse, codes::SYNTAX, closed.len() - 1);
}

const EVERY_PART: &str = r#"protocol P {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    hash H = sha256;
    mac M = hmac_sha256;
    role B { public q: Scalar = 1; }
    role A {
        knows B.q;
        secret k = random(Scalar);
        state public n: Counter = 0;
        let t = H.hash("t", -k * (G + G), b"ab"[0..1] ++ b"c");
    }
    step s {
        A {
            nonce r = random(Scalar);
            set n = n + 1;
            if n < 3 { assert r != k; } else { let z = [1u8, 2][0]; }
        }
        reveal A -> B: t;
    }
    verify B { assert t == t; }
    verify {}
    threat {
        sessions A = 2, B = 1;
        network active;
        corrupt B after step s;
        leak A.k;
        rom programmable;
    }
    goal secrecy A.k forward after step s;
    goal agreement B accepts with A on { t } non_injective;
    goal soundness B accepts => knows A.k;
    goal never { A.k == B.q };
}"#;

#[test]
fn g1_a_protocol_that_ends_early_is_one_error_at_its_end() {
    imports(EVERY_PART).expect("the whole protocol is read");
    let tokens = scan(EVERY_PART).unwrap();
    for last in &tokens[..tokens.len() - 2] {
        let source = &EVERY_PART[..last.span.end];
        let errors = imports(source).expect_err(source);
        let [error] = &errors[..] else {
            panic!("{source}: {errors:?}")
        };
        assert_eq!(error.span.end, source.len(), "{source}: {error:?}");
    }
}

#[test]
fn m21_a_group_line_keeps_each_of_its_parts() {
    let parts = |lines: &str| -> Vec<String> {
        let source = format!("protocol P {{ {lines} role A {{}} }}");
        let loaded = check("main.mb", |path| match path {
            "main.mb" => Some(source.clone()),
            _ => module::std_file(path),
        });
        let checked = loaded.checked.unwrap_or_else(|e| panic!("{source}: {e:?}"));
        (checked.protocol.unwrap().groups.into_iter())
            .map(|line| {
                let clauses = line.clauses.map(|(encoding, hash)| [encoding, hash]);
                let names = line.generator.into_iter().chain([line.curve]);
                let names = names.chain(clauses.into_iter().flatten());
                let names: Vec<_> = names.map(|(name, _)| name).collect();
                names.join(" ")
            })
            .collect()
    };
    assert_eq!(
        parts(
            "group G = Secp256k1 encoding sec1_compressed hash sha256;
            group Secp256k1 encoding sec1_compressed hash sha256;"
        ),
        [
            "G Secp256k1 sec1_compressed sha256",
            "Secp256k1 sec1_compressed sha256"
        ]
    );
    assert_eq!(parts("group G = Ristretto255;"), ["G Ristretto255"]);
}

#[test]
fn a_syntax_error_names_what_is_expected_and_what_is_found() {
    for (source, site, message) in [
        ("protocol P { role A { let x = 1 } }", "} }", "expected `;`"),
        ("protocol P { 7 }", "7", "expected `role`"),
        ("protocol P { role 7 {} }", "7", "expected a role name"),
        (
            "protocol P { role A {} role B {} step s { A == B; } }",
            "==",
            "expected `{` or `->`",
        ),
        (
            "protocol P { role A {} } 7",
            "7",
            "expected a mixed module item",
        ),
        (
            "protocol P { role A { let x = ; } }",
            "; }",
            "expected an expression, found `;`",
        ),
        (
            "protocol P { role A { let x = (1; } }",
            "; }",
            "expected `)`, found `;`",
        ),
    ] {
        let start = source.find(site).unwrap();
        let error = refused(source, Stage::Parse, codes::SYNTAX, start);
        assert_eq!(error.message, message, "{source}");
    }
    for (token, name) in [
        ("y", "identifier `y`"),
        ("2", "integer literal"),
        ("0x1", "hex literal"),
        ("b\"c\"", "byte string literal"),
        ("\"s\"", "string `s`"),
        ("]", "`]`"),
        ("=>", "`=>`"),
    ] {
        let source = format!("protocol P {{ role A {{ let x = f(1 {token}); }} }}");
        let start = source.find("f(1 ").unwrap() + "f(1 ".len();
        let error = refused(&source, Stage::Parse, codes::SYNTAX, start);
        let expected = format!("expected `)` after arguments, found {name}");
        assert_eq!(error.message, expected, "{source}");
    }
    let open = "protocol P { role A { let x =";
    let error = refused(open, Stage::Parse, codes::SYNTAX, open.len());
    assert_eq!(error.message, "expected an expression, found end of file");
    for empty in ["", "\n", "// protocol P {"] {
        accepted(empty);
    }
}

#[test]
fn only_the_first_syntax_error_of_a_file_is_reported() {
    let both = "fn f( -> u8 { return 1; }\nconst N u8 = 1;\n";
    refused(both, Stage::Parse, codes::SYNTAX, both.find("->").unwrap());
    let fixed = both.replace("f( ->", "f() ->");
    let second = fixed.find("u8 = 1").unwrap();
    refused(&fixed, Stage::Parse, codes::SYNTAX, second);

    let unread = "fn f() -> u8 { return @; }\nconst N u8 = $;\n";
    let found: Vec<_> = (errors(unread).iter())
        .map(|(stage, error)| (*stage, error.code, text(unread, error).to_string()))
        .collect();
    let expected = ["@", "$"].map(|at| (Stage::Parse, codes::UNEXPECTED_CHAR, at.to_string()));
    assert_eq!(found, expected);
}

#[test]
fn l1_l3_a_malformed_value_of_a_role_is_one_error_at_its_place() {
    let before = "protocol P { role A { let x = ";
    let too_wide = format!("0x1{}", "0".repeat(16_384));
    let too_wide = too_wide.as_str();
    for (value, stage, code, site) in [
        ("@", Stage::Parse, codes::UNEXPECTED_CHAR, "@"),
        ("é", Stage::Parse, codes::UNEXPECTED_CHAR, "é"),
        ("0x", Stage::Parse, codes::BAD_INT_LITERAL, "0x"),
        ("0xzz", Stage::Parse, codes::BAD_INT_LITERAL, "0x"),
        ("0xabc", Stage::Parse, codes::BAD_INT_LITERAL, "0xabc"),
        ("0x00ff", Stage::Parse, codes::BAD_INT_LITERAL, "0x00ff"),
        ("0X", Stage::Parse, codes::BAD_INT_LITERAL, "0X"),
        ("0x_ff", Stage::Parse, codes::BAD_INT_LITERAL, "0x_ff"),
        ("0x1fu7", Stage::Parse, codes::BAD_INT_LITERAL, "u7"),
        (too_wide, Stage::Parse, codes::BAD_INT_LITERAL, too_wide),
        ("0b", Stage::Parse, codes::BAD_INT_LITERAL, "0b"),
        ("0B", Stage::Parse, codes::BAD_INT_LITERAL, "0B"),
        ("0b_", Stage::Parse, codes::BAD_INT_LITERAL, "0b_"),
        ("0b2", Stage::Parse, codes::BAD_INT_LITERAL, "0b"),
        ("0b1f", Stage::Parse, codes::BAD_INT_LITERAL, "0b1f"),
        ("0b12", Stage::Parse, codes::SYNTAX, "2"),
        ("1_", Stage::Parse, codes::BAD_INT_LITERAL, "1_"),
        ("1__0", Stage::Parse, codes::BAD_INT_LITERAL, "1__0"),
        ("1_u8", Stage::Parse, codes::BAD_INT_LITERAL, "1_"),
        ("1u", Stage::Parse, codes::BAD_INT_LITERAL, "u"),
        ("1u7", Stage::Parse, codes::BAD_INT_LITERAL, "u7"),
        ("1U8", Stage::Parse, codes::BAD_INT_LITERAL, "U8"),
        ("1e5", Stage::Parse, codes::BAD_INT_LITERAL, "1e5"),
        ("12abc", Stage::Parse, codes::BAD_INT_LITERAL, "12abc"),
        ("12abz", Stage::Parse, codes::BAD_INT_LITERAL, "12ab"),
        (r#""\q""#, Stage::Parse, codes::BAD_ESCAPE, r"\q"),
        (r#""\é""#, Stage::Parse, codes::BAD_ESCAPE, r"\é"),
        (r#"b"\é""#, Stage::Parse, codes::BAD_ESCAPE, r"\é"),
        (r#"b"\x0g""#, Stage::Parse, codes::BAD_ESCAPE, r"\x"),
        (r#"b"\x+1""#, Stage::Parse, codes::BAD_ESCAPE, r"\x"),
        (r#""s""#, Stage::Parse, codes::UNSUPPORTED, r#""s""#),
        ("true ! false", Stage::Parse, codes::SYNTAX, "!"),
        ("1 = 2", Stage::Parse, codes::SYNTAX, "="),
        (r#"b"""#, Stage::Type, codes::CANNOT_INFER, r#"b"""#),
        (
            "18446744073709551616",
            Stage::Type,
            codes::OUT_OF_RANGE,
            "18446744073709551616",
        ),
    ] {
        let source = format!("{before}{value}; }} }}");
        let start = before.len() + value.find(site).unwrap();
        let error = refused(&source, stage, code, start);
        assert_eq!(text(&source, &error), site, "{source}");
    }
    for (value, end) in [
        ("\"s; } }", ""),
        ("\"s; } }", "\n"),
        ("\"s; } }", "\r\n"),
        ("b\"s; } }", ""),
        ("b\"s; } }", "\n"),
        ("b\"s; } }", "\r\n"),
        ("1u8; } } /* s", "\n"),
    ] {
        let source = format!("{before}{value}{end}");
        let open = value.find("/*").unwrap_or(0);
        refused(
            &source,
            Stage::Parse,
            codes::UNTERMINATED,
            before.len() + open,
        );
    }
    // The first has 65,535 bits and the second 65,539.
    for (zeros, stage, code) in [
        (19_728, Stage::Type, codes::OUT_OF_RANGE),
        (19_729, Stage::Parse, codes::BAD_INT_LITERAL),
    ] {
        let source = format!("{before}1{}; }} }}", "0".repeat(zeros));
        refused(&source, stage, code, before.len());
    }
}

#[test]
fn l1_a_reserved_word_names_nothing() {
    for word in [
        "import", "as", "pub", "fn", "bool", "return", "test", "let", "assert", "true", "false",
        "Self",
    ] {
        for place in [
            "import \"a.mb\" as WORD;",
            "fn WORD(x: u8) -> u8 { return x; }",
            "fn f(WORD: u8) -> u8 { return 1; }",
            "fn f() -> u8 { let WORD = 1u8; return 1; }",
            "struct WORD { a: u8 }",
            "struct S { WORD: u8 }",
            "const WORD: u8 = 1;",
            "protocol WORD { role A {} }",
            "protocol P { group WORD = Ristretto255; role A {} }",
            "protocol P { hash WORD = sha256; role A {} }",
            "protocol P { role WORD {} }",
            "protocol P { role A { let WORD = 1u8; } }",
            "protocol P { role A { secret WORD = random(u8); } }",
            "protocol P { role A { knows WORD.x; } }",
            "protocol P { role A {} step WORD { A { let x = 1u8; } } }",
            "protocol P { role A {} step s { WORD { let x = 1u8; } } }",
            "protocol P { role A {} role B {} step s { A -> B: WORD; } }",
            "protocol P { role A {} role B {} step s { A -> WORD: x; } }",
        ] {
            let source = place.replace("WORD", word);
            let start = place.find("WORD").unwrap();
            let error = refused(&source, Stage::Parse, codes::SYNTAX, start);
            assert_eq!(text(&source, &error), word, "{source}");
            assert_eq!(error.message, format!("`{word}` is a reserved word"));
        }
    }
}

#[test]
fn l1_a_word_of_the_protocol_grammar_is_a_name_elsewhere() {
    accepted(
        "protocol protocol {
            role role {
                let protocol = 1u8; let group = protocol; let step = group; let verify = step;
                let secret = verify; let public = secret; let nonce = public; let knows = nonce;
                let reveal = knows; let state = reveal; let set = state;
            }
            step step { role { let goal = set; let threat = goal; assert threat == secret; } }
            verify role { assert threat == 1; }
        }",
    );
}

#[test]
fn n2_a_protocol_shares_its_name_with_no_other_item() {
    let protocol = "protocol P { role A {} }";
    for item in [
        "fn P(x: u8) -> u8 { return x; }",
        "struct P { a: u8 }",
        "const P: u8 = 1;",
    ] {
        for (first, second) in [(item, protocol), (protocol, item)] {
            let source = format!("{first} {second}");
            let start = first.len() + 1 + second.find('P').unwrap();
            let error = refused(&source, Stage::Parse, codes::DUPLICATE, start);
            assert_eq!(text(&source, &error), "P", "{source}");
            assert_eq!(error.message, "duplicate item `P`");
        }
    }
}

const HASHES: &str = "protocol P {
    group G = Ristretto255;
    hash H = sha256;
    aead E = chacha20_poly1305;
    role A { let y = b\"ab\"; let x = VALUE; }
}";

#[test]
fn l3_y2_a_string_of_a_call_has_no_escape_for_a_control_character() {
    for call in [
        "hash(\"aESCb\", y)",
        "hash_scalar(\"aESCb\", y)",
        "H.hash(\"aESCb\", y)",
        "E.enc(y, y, \"aESCb\", y)",
    ] {
        for (escape, site) in [
            (r"\n", r"\n"),
            (r"\t", r"\t"),
            (r"\r", r"\r"),
            (r"\0", r"\0"),
            (r"\x0a", r"\x"),
        ] {
            let source = HASHES.replace("VALUE", &call.replace("ESC", escape));
            let start = source.find(escape).unwrap();
            let error = refused(&source, Stage::Parse, codes::BAD_ESCAPE, start);
            assert_eq!(text(&source, &error), site, "{source}");
        }
        let broken = HASHES.replace("VALUE", &call.replace("ESC", "\n"));
        let errors = errors(&broken);
        let (stage, error) = &errors[0];
        assert_eq!((*stage, error.code), (Stage::Parse, codes::UNTERMINATED));
        assert_eq!(text(&broken, error), "\"a", "{broken}");
    }
    for tag in [r#"a\"b"#, r"a\\b", "a//b", "é"] {
        accepted(&HASHES.replace("VALUE", &format!("hash(\"{tag}\", y)")));
    }
}

#[test]
fn n3_a_type_is_no_value() {
    for (value, stage, code, site) in [
        ("Scalar", Stage::Resolve, codes::UNKNOWN_NAME, "Scalar"),
        ("Point", Stage::Resolve, codes::UNKNOWN_NAME, "Point"),
        ("Bytes", Stage::Resolve, codes::UNKNOWN_NAME, "Bytes"),
        ("bool", Stage::Resolve, codes::UNKNOWN_NAME, "bool"),
        ("u8", Stage::Resolve, codes::UNKNOWN_NAME, "u8"),
        ("S", Stage::Resolve, codes::UNKNOWN_NAME, "S"),
        ("y == S", Stage::Resolve, codes::UNKNOWN_NAME, "S"),
        (
            "hash(\"t\", Scalar)",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "Scalar",
        ),
        ("Bytes<16>", Stage::Parse, codes::SYNTAX, ";"),
        ("y == Bytes<16>", Stage::Parse, codes::SYNTAX, ";"),
    ] {
        let source = format!("struct S {{ a: u8 }} {HASHES}").replace("VALUE", value);
        let at = source.find("let x = ").unwrap() + "let x = ".len();
        let start = at + source[at..].find(site).unwrap();
        let error = refused(&source, stage, code, start);
        assert_eq!(text(&source, &error), site, "{source}");
    }
}

#[test]
fn g3_a_function_has_no_statement_of_a_role() {
    for (body, stage, code, site) in [
        ("secret y = x; return y;", Stage::Parse, codes::SYNTAX, "y"),
        ("public y = x; return y;", Stage::Parse, codes::SYNTAX, "y"),
        ("nonce y = x; return y;", Stage::Parse, codes::SYNTAX, "y"),
        ("knows A.k; return x;", Stage::Parse, codes::SYNTAX, "A"),
        ("role C {} return x;", Stage::Parse, codes::SYNTAX, "C"),
        ("step go {} return x;", Stage::Parse, codes::SYNTAX, "go"),
        ("A -> B: x; return x;", Stage::Parse, codes::SYNTAX, "->"),
        (
            "reveal A -> B: x; return x;",
            Stage::Parse,
            codes::SYNTAX,
            "A",
        ),
        ("return x", Stage::Parse, codes::SYNTAX, "}"),
        ("x + 1", Stage::Parse, codes::SYNTAX, "}"),
        ("return A.k;", Stage::Resolve, codes::UNKNOWN_NAME, "A"),
        (
            "return random(u8);",
            Stage::Effects,
            codes::EFFECT,
            "random(u8)",
        ),
    ] {
        let source = format!(
            "fn f(x: u8) -> u8 {{ {body} }}
            protocol P {{ role A {{ secret k = random(u8); }} role B {{}} }}"
        );
        let at = source.find(body).unwrap();
        let start = at + source[at..].find(site).unwrap();
        let error = refused(&source, stage, code, start);
        assert_eq!(text(&source, &error), site, "{source}");
    }
}

#[test]
fn g3_g4_a_declaration_is_refused_inside_a_function_and_inside_a_step() {
    let source = |place: &str, declaration: &str| {
        let at = |here: &str| if here == place { declaration } else { "" };
        format!(
            "{} fn f(x: u8) -> u8 {{ {} return x; }}
            protocol P {{
                role A {{ {} }}
                role B {{}}
                {}
                step s {{ {} A {{ {} let x = f(1); }} A -> B: x; }}
                {}
            }}",
            at("module"),
            at("function"),
            at("role"),
            at("roles"),
            at("step"),
            at("role block"),
            at("steps"),
        )
    };
    let function = "fn g() -> u8 { return 1; }";
    let role = "role C {}";
    let step = "step next { B { let y = x; } }";
    for (declaration, place) in [
        (function, "module"),
        (function, "role"),
        (role, "roles"),
        (step, "steps"),
    ] {
        accepted(&source(place, declaration));
    }
    for (declaration, place, code, site) in [
        (function, "function", codes::SYNTAX, "fn"),
        (function, "step", codes::SYNTAX, "fn"),
        (function, "role block", codes::SYNTAX, "fn"),
        (role, "step", codes::UNKNOWN_NAME, "role"),
        (role, "role block", codes::SYNTAX, "C"),
        (step, "step", codes::UNKNOWN_NAME, "step"),
        (step, "role block", codes::SYNTAX, "next"),
    ] {
        let source = source(place, declaration);
        let start = source.find(declaration).unwrap() + declaration.find(site).unwrap();
        let error = refused(&source, Stage::Parse, code, start);
        assert_eq!(text(&source, &error), site, "{source}");
    }
}

#[test]
fn n2_a_module_has_at_most_one_protocol() {
    let other = "protocol Q { role A {} role B {} }";
    accepted(EXCHANGE);
    accepted(other);
    for (first, second, name) in [(EXCHANGE, other, "Q"), (other, EXCHANGE, "P")] {
        let source = format!("{first}\n{second}");
        let start = source.rfind("protocol ").unwrap() + "protocol ".len();
        let error = refused(&source, Stage::Parse, codes::DUPLICATE, start);
        assert_eq!(text(&source, &error), name);
        assert_eq!(error.message, "only one protocol is allowed per module");
    }
}

#[test]
fn r1_two_steps_cannot_share_a_name() {
    let source = |name: &str| {
        let step = format!("step {name} {{ B {{ let y = x; }} }}\n    verify B");
        EXCHANGE.replace("verify B", &step)
    };
    accepted(&source("t"));
    let source = source("s");
    let start = source.rfind("step s").unwrap() + "step ".len();
    let error = refused(&source, Stage::Parse, codes::DUPLICATE, start);
    assert_eq!(text(&source, &error), "s");
}

#[test]
fn a_malformed_import_path_or_item_is_one_error_at_its_place() {
    for (source, site) in [
        ("import a as a;", "a as"),
        ("import \"a.mb\";", ";"),
        ("import \"a.mb\" as;", ";"),
        ("import \"a.mb\" as a", ""),
        ("fn f() -> u8 { return a::; }", "; }"),
        ("fn f() -> u8 { return a::1; }", "1"),
        ("fn f(x: a::) -> u8 { return 1; }", ") ->"),
        ("fn f() -> u8 { return ::a; }", "::"),
        ("fn f( -> u8 {}", "->"),
        ("oops field = 7; fn g() -> u8 { return 1; }", "oops"),
    ] {
        let start = match site {
            "" => source.len(),
            _ => source.find(site).unwrap(),
        };
        refused(source, Stage::Parse, codes::SYNTAX, start);
    }
    let twice = "pub pub fn f() -> u8 { return 1; }";
    refused(twice, Stage::Parse, codes::PUB_MISPLACED, 0);
}

#[test]
fn only_a_variable_and_its_parts_can_be_assigned_to() {
    for target in ["f()", "f().x[0]"] {
        let source = format!("fn g() -> u8 {{ {target} = 1; return 1; }}");
        let start = source.find(target).unwrap();
        let error = refused(&source, Stage::Parse, codes::SYNTAX, start);
        assert_eq!(text(&source, &error), "f()", "{source}");
        assert_eq!(
            error.message,
            "invalid assignment target (expected a variable, field, or index)"
        );
    }
}

#[test]
fn n3_an_unknown_name_is_reported_once_in_each_function() {
    let source = "fn f(y: u8) -> u8 { return x + y * x; }
        fn g(y: u8) -> u8 { return y - x; }
        protocol P { role A { let x = 1u8; let r = f(x); } }";
    let errors = errors(source);
    let found: Vec<_> = (errors.iter())
        .map(|(stage, d)| (*stage, d.code, text(source, d)))
        .collect();
    let unknown = (Stage::Resolve, codes::UNKNOWN_NAME, "x");
    assert_eq!(found, [unknown, unknown], "{errors:?}");
    let second = source.find("fn g").unwrap();
    assert!(errors[0].1.span.start < second && second < errors[1].1.span.start);
}

fn on_main_stack(run: fn()) {
    let thread = std::thread::Builder::new().stack_size(8 << 20).spawn(run);
    thread.unwrap().join().expect("the frontend finishes");
}

#[test]
fn an_expression_nests_to_the_limit_in_every_place() {
    on_main_stack(|| {
        for (place, outer) in [
            ("fn f() -> bool { return VALUE; }", 1),
            ("test \"t\" { { assert VALUE; } }", 2),
            ("protocol P { role A { let x = VALUE; } }", 0),
            (
                "protocol P { role A {} step s { A { let x = VALUE; } } }",
                0,
            ),
            (
                "protocol P { role A {} step s { A { let on = true; { assert VALUE; } } } }",
                1,
            ),
            ("protocol P { role A {} verify A { assert VALUE; } }", 0),
            ("protocol P { role A {} verify { assert VALUE; } }", 0),
        ] {
            let nested = |open: &str, close: &str, levels: usize| {
                let (open, close) = (open.repeat(levels), close.repeat(levels));
                place.replace("VALUE", &format!("{open}true{close}"))
            };
            let limit = MAX_DEPTH - 1 - outer;
            for (open, close) in [("", " && true"), ("(", ")"), ("!", "")] {
                accepted(&nested(open, close, limit));
                let source = nested(open, close, limit + 1);
                let start = place.find("VALUE").unwrap() + open.len() * (limit + 1);
                let error = refused(&source, Stage::Parse, codes::TOO_DEEP, start);
                let message = format!("nesting exceeds the limit of {MAX_DEPTH} levels");
                assert_eq!(error.message, message, "{place}");
            }
        }
    });
}
