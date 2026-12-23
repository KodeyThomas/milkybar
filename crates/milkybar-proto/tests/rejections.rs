mod common;

use common::replay::{Frontend, on_both};
use milkybar_lang::{codes, module};
use milkybar_proto::plan;

fn rejects(body: &str, message: &str, at: &str) {
    let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
    let proto = milkybar_core::parser::parse_str(&src).expect("parses");
    let d = milkybar_proto::generate(&proto).expect_err(body);
    assert!(d.message.contains(message), "{body}: {}", d.message);
    record(std::thread::current().name().unwrap(), &src, &d);
    let spanned = &src[d.span.start..d.span.end];
    assert!(
        spanned.contains(at),
        "{body}: span `{spanned}`, expected `{at}`"
    );
}

#[test]
fn bool_hash_item() {
    rejects(
        r#"role A { let b = true; let h = hash("t", b); }"#,
        "Bool hash item",
        "b",
    );
}

#[test]
fn string_value() {
    rejects(
        r#"role A { let s = "x"; }"#,
        "only supported as the tag",
        "\"x\"",
    );
}

#[test]
fn non_literal_hash_tag() {
    rejects(
        r"role A { secret x = random(Scalar); let h = hash_scalar(x, x); }",
        "string literal tag",
        "hash_scalar(x, x)",
    );
}

#[test]
fn qualified_name_in_a_role() {
    rejects(
        "role A { secret x = random(Scalar); } role B { let y = A.x; }",
        "only supported in a global `verify`",
        "A.x",
    );
}

#[test]
fn random_outside_a_binding() {
    rejects(
        "role A { secret x = random(Scalar); } step s { A { assert random(Scalar) == x; } }",
        "only supported in a binding",
        "random(Scalar)",
    );
}

#[test]
fn role_level_random_that_blocks() {
    rejects(
        "role A { let y = random(Scalar) + x; knows B.x; } role B { secret x = random(Scalar); }",
        "draws before it blocks",
        "let y",
    );
}

#[test]
fn circular_role_dependency() {
    rejects(
        "role A { knows B.y; let x = 1; } role B { knows A.x; let y = 2; }",
        "circular",
        "knows B.y",
    );
}

#[test]
fn rebinding_with_another_type() {
    rejects(
        "role A { let v = 1; } step s { A { let v = G; } }",
        "rebound as Point",
        "let v = G",
    );
}

#[test]
fn role_level_duplicate() {
    rejects(
        "role A { secret x = random(Scalar); let x = 1; }",
        "bound twice",
        "let x = 1",
    );
}

#[test]
fn send_to_self() {
    rejects(
        "role A { secret x = random(Scalar); } step s { A -> A: x; }",
        "send to itself",
        "A -> A",
    );
}

#[test]
fn send_of_an_unbound_name() {
    rejects(
        "role A { } role B { } step s { A -> B: z; }",
        "not bound in `A`",
        "z",
    );
}

#[test]
fn acting_role_without_state() {
    rejects(
        "role A { } step s { A { assert G == G; } }",
        "holds no state",
        "A",
    );
}

#[test]
fn unsupported_group() {
    let src = "protocol T { group G = Secp256k1; role A { } }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let d = milkybar_proto::generate(&proto).unwrap_err();
    record("unsupported_group", src, &d);
    assert!(d.message.contains("needs an explicit encoding and hash"));
    assert_eq!(&src[d.span.start..d.span.end], "Secp256k1");

    let unified = plan::compile("main.mb", |path| match path {
        "main.mb" => Some(src.to_string()),
        _ => module::std_file(path),
    });
    let d = &unified.map(|_| ()).unwrap_err().diagnostics[0];
    assert!(d.message.contains("needs an explicit encoding and hash"));
    assert_eq!(&src[d.span.start..d.span.end], "Secp256k1");
}

#[test]
fn unbound_name_in_global_verify() {
    rejects(
        "role A { secret x = random(Scalar); } verify { assert x == x; }",
        "`x` is not bound here",
        "x",
    );
}

#[test]
fn analyzer_rejects_what_the_generator_cannot_encode() {
    for body in [
        r#"role A { let b = true; let h = hash("t", b); }"#,
        r#"role A { secret x = random(Scalar); let h = hash_scalar("t", "s", x); }"#,
        r#"role A { let s = "x"; }"#,
        r#"role A { } role B { } step a { A { let s = "x"; } A -> B: s; }"#,
        r#"role A { secret x = random(Scalar); } verify A { assert "x" == "x"; }"#,
        "role A { } step s { A { assert G == G; } }",
        "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
         step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let proto = milkybar_core::parser::parse_str(&src).expect("parses");
        let refused = milkybar_proto::generate(&proto).expect_err(body);
        let name = match body {
            b if b.contains("\"t\", \"s\"") => "string_hash_item",
            b if b.contains("A -> B: s") => "string_sent",
            b if b.contains("assert \"x\"") => "string_in_an_assertion",
            _ => "",
        };
        if !name.is_empty() {
            record(name, &src, &refused);
        }
        let rejected = refused.span;
        let errors = milkybar_core::analyzer::analyze(&proto)
            .into_iter()
            .filter(milkybar_core::span::Diagnostic::is_ill_formed);
        assert!(
            errors
                .map(|d| d.span)
                .any(|s| (s.start, s.end) == (rejected.start, rejected.end)),
            "{body}: the analyzer accepts `{}`",
            &src[rejected.start..rejected.end]
        );
    }
}

#[test]
fn generated_names_collide() {
    rejects(
        "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
         step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
        "generates the name `A_step_x_step_y_0`",
        "A_step_x",
    );
}

/// What the generator refuses, the unified frontend refuses before it makes a record of the roles.
#[test]
fn the_unified_frontend_rejects_what_the_generator_rejects() {
    for (body, code, at) in [
        (
            r#"role A { let b = true; let h = hash("t", b); }"#,
            codes::HASH_ARGS,
            "b",
        ),
        (r#"role A { let s = "x"; }"#, codes::UNSUPPORTED, "\"x\""),
        (
            r"role A { secret x = random(Scalar); let h = hash_scalar(x, x); }",
            codes::HASH_ARGS,
            "x",
        ),
        (
            r#"role A { secret x = random(Scalar); let h = hash_scalar("t", "s", x); }"#,
            codes::HASH_ARGS,
            "\"s\"",
        ),
        (
            r#"role A { secret x = random(Scalar); } verify A { assert "x" == "x"; }"#,
            codes::UNSUPPORTED,
            "\"x\"",
        ),
        (
            "role A { secret x = random(Scalar); } role B { let y = A.x; }",
            codes::EFFECT,
            "A.x",
        ),
        (
            "role A { secret x = random(Scalar); } step s { A { assert random(Scalar) == x; } }",
            codes::RANDOM_PLACEMENT,
            "random(Scalar) == x",
        ),
        (
            "role A { let y = random(Scalar) + x; knows B.x; } role B { public x = random(Scalar); }",
            codes::UNKNOWN_NAME,
            "x",
        ),
        (
            "role A { knows B.y; public x = 1; } role B { knows A.x; public y = 2; }",
            codes::RECURSION,
            "y",
        ),
        (
            "role A { let v = 1; } step s { A { let v = G; } }",
            codes::DUPLICATE,
            "let v = G",
        ),
        (
            "role A { secret x = random(Scalar); let x = 1; }",
            codes::DUPLICATE,
            "let x = 1",
        ),
        (
            "role A { secret x = random(Scalar); } step s { A -> A: x; }",
            codes::DUPLICATE,
            "x",
        ),
        (
            "role A { } role B { } step s { A -> B: z; }",
            codes::UNKNOWN_NAME,
            "z",
        ),
        (
            "role A { secret x = random(Scalar); } verify { assert x == x; }",
            codes::UNKNOWN_NAME,
            "x",
        ),
        (
            r#"role A { } role B { } step a { A { let s = "x"; } A -> B: s; }"#,
            codes::UNSUPPORTED,
            "\"x\"",
        ),
        ("role A { } step s { A -> C: x; }", codes::UNKNOWN_NAME, "C"),
        ("role A { } role A { }", codes::DUPLICATE, "A"),
        ("group G = Ristretto255; role A { }", codes::DUPLICATE, "G"),
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let rejected = plan::compile("main.mb", |path| match path {
            "main.mb" => Some(src.clone()),
            _ => module::std_file(path),
        });
        let errors = rejected.map(|_| ()).expect_err(body).diagnostics;
        let found = (errors.iter())
            .map(|d| (d.code, src[d.span.start..d.span.end].trim_end_matches(';')))
            .collect::<Vec<_>>();
        assert!(found.contains(&(code, at)), "{body}: {found:?}");
    }
}

#[test]
fn a_unified_role_without_state_may_act_and_a_taken_entry_name_is_refused() {
    let lowered = |body: &str| {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let root = Frontend::Unified.read(&src).unwrap();
        root.lower(&milkybar_vm::Profile::default_profile())
    };
    let (g, _) = lowered("role A { } step s { A { assert G == G; } }").unwrap();
    assert_eq!((g.roles[0].state_len, g.asserts.len()), (0, 1));
    let clash = lowered(
        "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
         step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
    );
    let why = clash.map(|_| ()).unwrap_err();
    assert!(why.contains("`A_step_x_step_y_0`"), "{why}");
}

#[test]
fn secp256k1_profile_uses_its_backend() {
    let line = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    on_both(|frontend| {
        let kind = match frontend {
            Frontend::Legacy => "let",
            Frontend::Unified => "public",
        };
        let src = format!(
            "protocol T {{ {line} role A {{ secret x = random(Scalar); {kind} X = x * G; }} \
             role B {{ knows A.X; }} }}"
        );
        let root = frontend.read(&src).unwrap();
        let (g, _) = root
            .lower(&milkybar_vm::Profile::default_profile())
            .unwrap();
        assert!(std::ptr::eq(g.backend, &milkybar_proto::SECP256K1));
        assert_eq!(g.roles[0].state_len, 32 + 65);
        assert_eq!(g.roles[0].entries[0].outbox_len, 33);
        let encodes = milkybar_proto::AssertKind::Encode(Some(0));
        assert!(g.asserts_of("A_setup").any(|site| site.kind == encodes));
        if frontend == Frontend::Legacy {
            assert!(
                g.program()
                    .contains(r#"g::mbg_encodable(declassify(st.v_X, "knows export"))"#)
            );
            assert!(g.imports.contains("import \"std/secp256k1.mb\" as secp;"));
        }
    });
}

#[test]
fn generated_code_imports_the_adapter_and_its_curve() {
    let generate = |src: &str| {
        let proto = milkybar_core::parser::parse_str(src).expect("parses");
        milkybar_proto::generate(&proto).expect("generates")
    };
    let g = generate(
        "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); let X = x * G; } role B { knows A.X; } }",
    );
    assert_eq!(
        g.imports,
        "import \"std/mb_ristretto255.mb\" as g;\nimport \"std/ed25519.mb\" as ed;\n\n"
    );
    assert!(g.program().contains("g::mbg_mul(st.v_x, ed::B)"));
    let g = generate(include_str!("../../../examples/schnorr.mb"));
    assert!(
        g.imports
            .ends_with("import \"std/mb_wire.mb\" as wire;\n\n")
    );
    assert!(g.source.contains("g::mb_scalar_decode(wire::mb_bytes32("));
}

fn record(name: &str, src: &str, d: &milkybar_core::span::Diagnostic) {
    let path = std::env::var("RECORDS").unwrap();
    let (start, end, text) = (d.span.start, d.span.end, &src[d.span.start..d.span.end]);
    let text = format!(
        "== refused {name}\n{src}\n{} at {start}..{end}, `{text}`: {}\n",
        d.code, d.message
    );
    std::fs::write(format!("{path}/refused-{name}"), text).unwrap();
}
