mod common;

use common::replay::Frontend;
use milkybar_core::codes::{GENERATED_NAME_CLASH, HASH_ARGS, NOT_ALLOWED_HERE, NOT_COMPILABLE};
use milkybar_lang::{codes, module};
use milkybar_proto::plan;

/// A code, the offset of the reported text and that text.
type Found<'a> = (&'a str, usize, &'a str);

fn found<'a>(src: &'a str, code: &'static str, start: usize, end: usize) -> Found<'a> {
    (code, start, src[start..end].trim_end_matches(';'))
}

/// `site` is the reported text after a `|`, and before it enough of `src` to find it.
fn expected<'a>(src: &str, code: &'static str, site: &'a str) -> Found<'a> {
    let (before, text) = site.split_once('|').unwrap();
    let whole = [before, text].concat();
    let places: Vec<_> = src.match_indices(&whole).collect();
    let [(at, _)] = places[..] else {
        panic!("`{whole}` is at {} places of {src}", places.len())
    };
    (code, at + before.len(), text)
}

#[test]
fn unsupported_group() {
    let src = "protocol T { group G = Secp256k1; role A { } }";
    let unified = plan::compile("main.mb", |path| match path {
        "main.mb" => Some(src.to_string()),
        _ => module::std_file(path),
    });
    let d = &unified.map(|_| ()).unwrap_err().diagnostics[0];
    assert!(d.message.contains("needs an explicit encoding and hash"));
    assert_eq!(&src[d.span.start..d.span.end], "Secp256k1");
}

/// The analyzer refuses a protocol whose values or names have no implementation.
#[test]
fn the_analyzer_rejects_what_cannot_be_encoded() {
    for (body, code, sites) in [
        (
            r#"role A { let b = true; let h = hash("t", b); }"#,
            HASH_ARGS,
            &["\"t\", |b"][..],
        ),
        (
            r#"role A { secret x = random(Scalar); let h = hash_scalar("t", "s", x); }"#,
            NOT_ALLOWED_HERE,
            &["|\"s\""],
        ),
        (r#"role A { let s = "x"; }"#, NOT_ALLOWED_HERE, &["|\"x\""]),
        (
            r#"role A { } role B { } step a { A { let s = "x"; } A -> B: s; }"#,
            NOT_ALLOWED_HERE,
            &["|\"x\""],
        ),
        (
            r#"role A { secret x = random(Scalar); } verify A { assert "x" == "x"; }"#,
            NOT_ALLOWED_HERE,
            &["assert |\"x\"", "== |\"x\""],
        ),
        (
            "role A { } step s { A { assert G == G; } }",
            NOT_COMPILABLE,
            &["role |A"],
        ),
        (
            "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
             step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
            GENERATED_NAME_CLASH,
            &["role |A_step_x"],
        ),
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let proto = milkybar_core::parser::parse_str(&src).expect("parses");
        let errors: Vec<_> = (milkybar_core::analyzer::analyze(&proto).iter())
            .filter(|d| d.is_ill_formed())
            .map(|d| found(&src, d.code, d.span.start, d.span.end))
            .collect();
        let sites: Vec<_> = (sites.iter())
            .map(|site| expected(&src, code, site))
            .collect();
        assert_eq!(errors, sites, "{body}");
    }
}

/// The frontend refuses these before it makes a record of the roles, each for one reason.
#[test]
fn the_unified_frontend_rejects_what_has_no_roles() {
    for (body, code, site) in [
        (
            r#"role A { let b = true; let h = hash("t", b); }"#,
            codes::HASH_ARGS,
            "\"t\", |b",
        ),
        (r#"role A { let s = "x"; }"#, codes::UNSUPPORTED, "|\"x\""),
        (
            r"role A { secret x = random(Scalar); let h = hash_scalar(x, x); }",
            codes::HASH_ARGS,
            "hash_scalar(|x",
        ),
        (
            r#"role A { secret x = random(Scalar); let h = hash_scalar("t", "s", x); }"#,
            codes::HASH_ARGS,
            "|\"s\"",
        ),
        (
            r#"role A { secret x = random(Scalar); } verify A { assert "x" == "x"; }"#,
            codes::UNSUPPORTED,
            "assert |\"x\"",
        ),
        (
            "role A { secret x = random(Scalar); } role B { let y = A.x; }",
            codes::EFFECT,
            "|A.x",
        ),
        (
            "role A { secret x = random(Scalar); } step s { A { assert random(Scalar) == x; } }",
            codes::RANDOM_PLACEMENT,
            "|random(Scalar) == x",
        ),
        (
            "role A { let y = random(Scalar) + x; knows B.x; } role B { public x = random(Scalar); }",
            codes::UNKNOWN_NAME,
            "+ |x",
        ),
        (
            "role A { knows B.y; public x = 1; } role B { knows A.x; public y = 2; }",
            codes::RECURSION,
            "knows B.|y",
        ),
        (
            "role A { let v = 1; } step s { A { let v = G; } }",
            codes::DUPLICATE,
            "|let v = G",
        ),
        (
            "role A { secret x = random(Scalar); let x = 1; }",
            codes::DUPLICATE,
            "|let x = 1",
        ),
        (
            "role A { secret x = random(Scalar); } step s { A -> A: x; }",
            codes::DUPLICATE,
            "A -> A: |x",
        ),
        (
            "role A { } role B { } step s { A -> B: z; }",
            codes::UNKNOWN_NAME,
            "|z",
        ),
        (
            "role A { secret x = random(Scalar); } verify { assert x == x; }",
            codes::UNKNOWN_NAME,
            "assert |x",
        ),
        (
            r#"role A { } role B { } step a { A { let s = "x"; } A -> B: s; }"#,
            codes::UNSUPPORTED,
            "|\"x\"",
        ),
        (
            "role A { } step s { A -> C: x; }",
            codes::UNKNOWN_NAME,
            "|C",
        ),
        ("role A { } role A { }", codes::DUPLICATE, "} role |A"),
        (
            "group G = Ristretto255; role A { }",
            codes::DUPLICATE,
            "; group |G",
        ),
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let rejected = plan::compile("main.mb", |path| match path {
            "main.mb" => Some(src.clone()),
            _ => module::std_file(path),
        });
        let errors = rejected.map(|_| ()).expect_err(body).diagnostics;
        let errors: Vec<_> = (errors.iter())
            .map(|d| found(&src, d.code, d.span.start, d.span.end))
            .collect();
        assert_eq!(errors, [expected(&src, code, site)], "{body}");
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
    let src = "protocol T { group G = Secp256k1 encoding sec1_compressed hash sha256;
        role A { secret x = random(Scalar); public X = x * G; } role B { knows A.X; } }";
    let root = Frontend::Unified.read(src).unwrap();
    let (g, _) = root
        .lower(&milkybar_vm::Profile::default_profile())
        .unwrap();
    assert!(std::ptr::eq(g.backend, &milkybar_proto::SECP256K1));
    assert_eq!(g.roles[0].state_len, 32 + 65);
    assert_eq!(g.roles[0].entries[0].outbox_len, 33);
    let encodes = milkybar_proto::AssertKind::Encode(Some(0));
    assert!(g.asserts_of("A_setup").any(|site| site.kind == encodes));
}
