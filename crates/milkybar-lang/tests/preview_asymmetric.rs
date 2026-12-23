use milkybar_lang::preview::check;
use milkybar_lang::{codes, module};
use milkybar_source::Stage;

const LINES: &str = "sig S = ed25519; sig T = ed25519; kem Q = dhkem_x25519_hkdf_sha256;";

type Found<'s> = (Stage, &'static str, &'s str);

fn found(source: &str) -> Vec<Found<'_>> {
    let loaded = check("main.mb", |path| {
        (path == "main.mb")
            .then(|| source.to_string())
            .or_else(|| module::std_file(path))
    });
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

fn protocol(lines: &str, body: &str) -> String {
    format!(
        "protocol P {{ {lines}
            role Alice {{
                secret s = random(S.Sk); let v = S.pk(s); let m = S.sign(s, \"m\");
                secret t = random(T.Sk); secret d = random(Q.Sk); let e = Q.pk(d);
                secret r = random(Q.Coins); let b = b\"0123456789abcdef0123456789abcdef\";
                {body}
            }}
            role Bob {{}}
        }}"
    )
}

#[test]
fn y5_a_declared_type_has_no_conversion() {
    for body in [
        "let x: S.Pk = v; let same = v == S.pk(s); let two = [v, v];",
        "let k: Q.Key = Q.key(e, r); let c: Q.Ct = Q.encaps(e, r); let g: Q.Key = Q.decaps(d, c);",
        "let h = hash(\"t\", v, m, e);",
        "let n: Counter = 1; let x = S.sign(s, be_bytes(n));",
        "let ok = S.verify(v, \"m\", b\"m\", b[0..3] ++ b, v, e, m);",
    ] {
        assert_eq!(found(&protocol(LINES, body)), [], "{body}");
    }
    for (body, code, site) in [
        ("let x = T.pk(s);", codes::PRIMITIVE_OPERAND, "s"),
        ("let x = S.pk(b);", codes::PRIMITIVE_OPERAND, "b"),
        ("let x = S.pk(v);", codes::PRIMITIVE_OPERAND, "v"),
        ("let x = Q.encaps(v, r);", codes::PRIMITIVE_OPERAND, "v"),
        (
            "let x = S.verify(v, 1u8, m);",
            codes::PRIMITIVE_OPERAND,
            "1u8",
        ),
        (
            "let x = S.verify(v, \"m\", b);",
            codes::PRIMITIVE_OPERAND,
            "b",
        ),
        (
            "let x = S.sign(\"s\", \"m\");",
            codes::PRIMITIVE_OPERAND,
            "\"s\"",
        ),
        (
            "let n: Counter = 1; let x = S.sign(s, n);",
            codes::PRIMITIVE_OPERAND,
            "n",
        ),
        ("let x: Bytes<32> = v;", codes::TYPE_MISMATCH, "v"),
        (
            "let x: S.Pk = b\"0123456789abcdef0123456789abcdef\";",
            codes::TYPE_MISMATCH,
            "b\"0123456789abcdef0123456789abcdef\"",
        ),
        ("let x: T.Pk = v;", codes::TYPE_MISMATCH, "v"),
        ("let x = v ++ b;", codes::TYPE_MISMATCH, "v"),
        ("let x = v[0..4];", codes::TYPE_MISMATCH, "v[0..4]"),
    ] {
        let source = protocol(LINES, body);
        assert_eq!(found(&source), [(Stage::Type, code, site)], "{body}");
    }
    let compared = protocol(LINES, "let x = v == b;");
    assert!(matches!(
        found(&compared)[..],
        [(Stage::Type, codes::TYPE_MISMATCH, _)]
    ));
}

#[test]
fn y5_no_library_encodes_a_declared_type_and_no_scheme_signs_a_point_of_another_group() {
    let generic = |operand: &str| {
        let body = format!("let known = has({operand});");
        format!(
            "import \"std/algebra.mb\" as algebra;
             fn has<T: algebra::Codec>(x: T) -> bool {{ return true; }} {}",
            protocol(LINES, &body)
        )
    };
    assert_eq!(found(&generic("b")), []);
    let source = generic("v");
    let codes: Vec<_> = found(&source).iter().map(|(_, code, _)| *code).collect();
    assert_eq!(codes, [codes::MISSING_IMPL]);

    let signs = |operand: &str| {
        let body = format!("let p = g::Point::generator(); let x = S.sign(s, {operand});");
        let lines = format!("group G = Ristretto255; {LINES}");
        format!(
            "import \"std/groups/secp256k1.mb\" as g; {}",
            protocol(&lines, &body)
        )
    };
    assert_eq!(found(&signs("G")), []);
    let other = signs("p");
    let expected = [(Stage::Type, codes::PRIMITIVE_OPERAND, "p")];
    assert_eq!(found(&other), expected);
}

#[test]
fn a_role_with_declared_primitives_can_have_a_helper_that_changes_its_state() {
    let helper = "state public n: u8 = 0;
        fn next(by: u8) -> u8 effects(state) { set n = n + by; return n; }";
    assert_eq!(found(&protocol(LINES, helper)), []);
    let same_name = protocol(LINES, "fn Q(x: u8) -> u8 { return x; }");
    let codes: Vec<_> = found(&same_name).iter().map(|(_, code, _)| *code).collect();
    assert!(codes.contains(&codes::DUPLICATE), "{codes:?}");
}

#[test]
fn y5_only_the_secret_inputs_of_a_primitive_can_be_drawn() {
    for ty in ["S.Sk", "Q.Sk", "Q.Coins", "Q.Key"] {
        let source = protocol(LINES, &format!("let x = random({ty});"));
        assert_eq!(found(&source), [], "{ty}");
    }
    for ty in ["S.Pk", "S.Sig", "Q.Pk", "Q.Ct"] {
        let source = protocol(LINES, &format!("let x = random({ty});"));
        let expected = [(Stage::Resolve, codes::PRIMITIVE_TYPE, ty)];
        assert_eq!(found(&source), expected, "{ty}");
    }
}

#[test]
fn y5_a_wrong_declaration_type_or_operation_is_an_error_where_it_is_written() {
    let wrong = |from: &str, to: &str| {
        assert!(LINES.contains(from), "{from}");
        protocol(&LINES.replacen(from, to, 1), "")
    };
    for (source, stage, code, site) in [
        (
            wrong("sig S = ed25519", "sig S = hmac_sha256"),
            Stage::Resolve,
            codes::UNKNOWN_SCHEME,
            "hmac_sha256",
        ),
        (
            wrong("dhkem_x25519_hkdf_sha256", "ed25519"),
            Stage::Resolve,
            codes::UNKNOWN_SCHEME,
            "ed25519",
        ),
        (
            wrong("sig S", "sig Alice = ed25519; sig S"),
            Stage::Resolve,
            codes::DUPLICATE,
            "Alice",
        ),
        (
            wrong("sig S", "sig select = ed25519; sig S"),
            Stage::Resolve,
            codes::BUILTIN_REDEFINED,
            "select",
        ),
        (
            wrong("sig S", "hash H = sha256; sig H = ed25519; sig S"),
            Stage::Resolve,
            codes::DUPLICATE,
            "H",
        ),
        (
            protocol(LINES, "let x: S.Key = v;"),
            Stage::Resolve,
            codes::PRIMITIVE_TYPE,
            "let x: S.Key = v;",
        ),
        (
            protocol(LINES, "let S = v;"),
            Stage::Resolve,
            codes::DUPLICATE,
            "S",
        ),
        (
            protocol(LINES, "let x = S.encaps(v, r);"),
            Stage::Type,
            codes::PRIMITIVE_CALL,
            "S.encaps(v, r)",
        ),
    ] {
        assert_eq!(found(&source), [(stage, code, site)], "{source}");
    }
    let twice = protocol(&format!("{LINES} sig S = bip340;"), "");
    assert_eq!(found(&twice), [(Stage::Resolve, codes::DUPLICATE, "S")]);
    for call in [
        "S.pk()",
        "S.sign(s)",
        "S.verify(v, m)",
        "Q.encaps(e)",
        "Q.pk(d, d)",
    ] {
        let source = protocol(LINES, &format!("let x = {call};"));
        let expected = [(Stage::Type, codes::PRIMITIVE_CALL, call)];
        assert_eq!(found(&source), expected, "{call}");
    }
}

#[test]
fn y10_a_shared_key_is_the_complete_initializer_of_a_binding() {
    let c = "let c = Q.encaps(e, r);";
    for body in [
        "let x = Q.key(e, r) == Q.key(e, r);",
        "let x = [Q.decaps(d, c)];",
        "assert Q.decaps(d, c) == Q.decaps(d, c);",
    ] {
        let source = protocol(LINES, c).replace(
            "role Bob {}",
            &format!("role Bob {{}} step s {{ Alice {{ {body} }} }}"),
        );
        let found = found(&source);
        assert_eq!(found.len(), body.matches("Q.").count(), "{found:?}");
        assert!(
            found
                .iter()
                .all(|(_, code, _)| *code == codes::PRIMITIVE_PLACEMENT)
        );
    }
    let nested = protocol(LINES, c).replace(
        "role Bob {}",
        "role Bob {} step s { Alice { if v == v { let k = Q.decaps(d, c); } } }",
    );
    assert_eq!(found(&nested), []);
}

#[test]
fn y5_an_operation_belongs_to_a_role() {
    let global = protocol(LINES, "").replace(
        "role Bob {}",
        "role Bob {} verify Alice { assert S.verify(v, \"m\", m); }
         verify { assert S.verify(Alice.v, \"m\", Alice.m); }",
    );
    let site = "S.verify(Alice.v, \"m\", Alice.m)";
    assert_eq!(found(&global), [(Stage::Type, codes::UNSUPPORTED, site)]);
    let source = format!(
        "fn f(x: Bytes<2>) -> Bytes<2> {{ let y = S.pk(x); return x; }} {}",
        protocol(LINES, "")
    );
    let site = "S.pk(x)";
    assert_eq!(
        found(&source),
        [(Stage::Resolve, codes::UNKNOWN_NAME, site)]
    );
}
