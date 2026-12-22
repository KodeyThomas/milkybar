use milkybar_lang::{Diagnostic, codes};
use milkybar_proto::plan::{Program, compile};

fn load(source: &str) -> Result<Program, Vec<Diagnostic>> {
    compile("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    })
    .map_err(|rejected| rejected.diagnostics)
}

fn protocol(setup: &str, body: &str) -> String {
    format!(
        "fn tagged(tag: bytes, x: [u8; 2]) -> bytes {{
            let mut out = tag + b\"\\x00\\x00\";
            for i in 0u64..2 {{ out[len(tag) + i] = x[i]; }}
            return out;
        }}
        protocol P {{ role A {{ {setup} }} role B {{}}
            step s {{ A {{ let on = true; {body} }} A -> B: on; }}
            verify B {{ assert on; }} }}"
    )
}

#[test]
fn a_role_keeps_no_buffer_between_entries() {
    for binding in [
        "let kept: bytes = b\"abc\";",
        "let kept = tagged(b\"t\", x);",
        "let kept: [bytes; 1] = [b\"a\"];",
        "{ let kept: [bytes; 1] = [b\"a\"]; }",
    ] {
        let source = protocol("public x: [u8; 2] = [1, 2];", binding);
        let errors = load(&source).expect_err(binding);
        let [error] = errors.as_slice() else {
            panic!("{binding}: {errors:?}");
        };
        assert_eq!(error.code, codes::UNSUPPORTED, "{binding}: {error:?}");
        assert!(error.message.contains("bytes"), "{binding}: {error:?}");
        let site = &source[error.span.start..error.span.end];
        assert!(site.contains("let kept"), "{binding}: {site}");
    }
}

#[test]
fn a_buffer_of_a_draw_is_public_and_one_of_a_secret_is_not_compared() {
    for (setup, body) in [
        (
            "let x = random([u8; 2]);",
            "let y = tagged(b\"t\", x)[0] == 1;",
        ),
        (
            "let x = random([u8; 2]);",
            "{ let mut b: bytes = b\"ab\"; b[0] = x[0]; b[1] = 1; }",
        ),
        (
            "let x = random([u8; 2]);",
            "{ let mut b: bytes = b\"ab\"; b[0] = x[0]; let y = b[0]; }",
        ),
        (
            "let n = random(u64);",
            "{ let b: bytes = b\"ab\"; let y = len(b[n..2]); }",
        ),
        (
            "let n = random(u64);",
            "{ let b: bytes = b\"ab\"; let y = b[n]; }",
        ),
        (
            "let n = random(u64);",
            "{ let mut b: bytes = b\"ab\"; b[n] = 1; }",
        ),
    ] {
        let program = load(&protocol(setup, body));
        let program = program.unwrap_or_else(|errors| panic!("{body}: {errors:?}"));
        assert!(program.direct().is_ok(), "{body}");
        let errors = load(&protocol(&setup.replace("let ", "secret "), body))
            .and_then(|program| program.direct().map(|_| ()))
            .err();
        let expected = setup.starts_with("let n").then_some(codes::SECRET_INDEX);
        assert_eq!(errors.map(|e| e[0].code), expected, "{body}");
    }
    let source = protocol(
        "secret k: [u8; 2] = [1, 2];",
        "{ let mut b: bytes = b\"ab\"; b[0] = k[0]; assert b == b\"ab\"; }",
    );
    let errors = load(&source).unwrap().direct().expect_err(&source);
    let found: Vec<_> = errors.iter().map(|e| e.code).collect();
    assert_eq!(found, [codes::SECRET_BYTES_EQ], "{errors:?}");
}

#[test]
fn a_value_read_from_a_secret_buffer_stays_secret() {
    for value in ["b[1]", "b[0..1][0]", "(b + b\"c\")[2]"] {
        let source = format!(
            "protocol P {{ role A {{ secret k = 5u8; }} role B {{}}
                step s {{ A {{ let mut v = 0u8;
                    {{ let mut b: bytes = b\"ab\"; b[0] = k; v = {value}; }} }} A -> B: v; }} }}"
        );
        let errors = load(&source).expect_err(value);
        assert_eq!(errors.len(), 1, "{value}: {errors:?}");
        assert_eq!(errors[0].code, "M0501", "{value}: {errors:?}");
        let site = &source[errors[0].span.start..errors[0].span.end];
        assert_eq!(site, "v", "{value}: {errors:?}");
        load(&source.replace("A -> B", "reveal A -> B")).expect(value);
    }
}

#[test]
fn a_secret_buffer_reaches_the_sinks_of_e10_in_a_role() {
    for (body, code) in [
        ("let y = b == b\"ab\";", codes::SECRET_BYTES_EQ),
        ("let y = (b\"abc\" + b)[k[0]];", codes::SECRET_INDEX),
        ("let y = len(b[0..k[0]]);", codes::SECRET_INDEX),
        ("b[k[0]] = 1;", codes::SECRET_INDEX),
    ] {
        let source = format!(
            "protocol P {{ role A {{ secret k: [u8; 2] = [1, 2]; }} role B {{}}
                step s {{ A {{ let on = true; }} A -> B: on; B {{ let back = on; }} B -> A: back;
                    A {{ {{ let mut b: bytes = b\"ab\"; b[0] = k[0]; {body} }} }} }} }}"
        );
        let program = load(&source).unwrap_or_else(|errors| panic!("{body}: {errors:?}"));
        let errors = program.direct().expect_err(body);
        let found: Vec<_> = errors.iter().map(|e| e.code).collect();
        assert_eq!(found, [code], "{body}: {errors:?}");
    }
}
