use milkybar_lang::preview::{Loaded, check};
use milkybar_lang::{codes, module};
use milkybar_source::Stage;

const LINES: &str = "group G = Ristretto255; mac M = hmac_sha256; mac N = hmac_sha256;
    kdf K = hkdf_sha256; aead E = chacha20_poly1305;";
const SETUP: &str = "secret key = random(M.Key); secret prk = random(K.Prk);
    secret ek = random(E.Key); nonce n = random(E.Nonce); let one: Scalar = 1;
    let b = b\"0123456789abcdef0123456789abcdef\"; let c = E.enc(ek, n, \"ad\", b);";

type Found<'s> = (Stage, &'static str, &'s str);

fn load(source: &str) -> Loaded {
    check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    })
}

fn found(source: &str) -> Vec<Found<'_>> {
    let loaded = load(source);
    let Err(errors) = &loaded.checked else {
        return Vec::new();
    };
    (errors.iter())
        .map(|d| (loaded.stage(d), d.code, &source[d.span.start..d.span.end]))
        .collect()
}

fn alice(body: &str) -> String {
    format!("protocol P {{ {LINES} role Alice {{ {SETUP} {body} }} role Bob {{}} }}")
}

fn shared(lines: &str, alice: &str) -> String {
    format!(
        "protocol P {{ {LINES} {lines} role Alice {{ {alice} }} role Bob {{}} role Carol {{}} }}"
    )
}

#[test]
fn every_operation_accepts_its_operands() {
    for body in [
        "let t = M.mac(key, one, G, b, n, c, prk); let same = t == M.mac(key, 1, G, b, n, c, prk);",
        "let t: M.Tag = M.mac(key, b\"a\"); let other = t != M.mac(key, b\"b\");",
        "let p = K.extract(\"salt\", b, key); let q: K.Prk = K.extract(b, one); let r = K.extract(p, b);",
        "let k: E.Key = K.expand(prk, \"enc\"); let m: E.Nonce = K.expand(prk, one);
         let q: K.Prk = K.expand(prk, b); let r: Bytes<32> = K.expand(prk, k);",
        "let d: E.Ct = E.enc(ek, n, b, one); let s: Scalar = E.dec(ek, n, b, d);",
        "let d = E.enc(ek, n, c, G); let p: Point = E.dec(ek, n, c, d);",
        "let d = E.enc(ek, n, \"ad\", key); let k: M.Key = E.dec(ek, n, \"ad\", d);
         let t = M.mac(k, b);",
        "let d = E.enc(ek, n, \"ad\", n); let m: E.Nonce = E.dec(ek, n, \"ad\", d);",
        "let d = E.enc(ek, n, \"ad\", c); let same = d == E.enc(ek, n, \"ad\", c);",
        "let p: Bytes<32> = E.dec(ek, n, \"ad\", c); let same = p == b;",
    ] {
        assert_eq!(found(&alice(body)), [], "{body}");
    }
}

#[test]
fn c135_a_declared_type_has_no_conversion() {
    for (body, code, site) in [
        ("let t = N.mac(key, b);", codes::PRIMITIVE_OPERAND, "key"),
        ("let k: Bytes<32> = key;", codes::TYPE_MISMATCH, "key"),
        ("let k = key[0..4];", codes::TYPE_MISMATCH, "key[0..4]"),
        (
            "let d = E.enc(ek, b\"0123456789ab\", \"ad\", b);",
            codes::PRIMITIVE_OPERAND,
            "b\"0123456789ab\"",
        ),
        ("let t = random(M.Tag);", codes::PRIMITIVE_TYPE, "M.Tag"),
        ("let k = key ++ b;", codes::TYPE_MISMATCH, "key"),
        ("let k: M.Key = b;", codes::TYPE_MISMATCH, "b"),
        ("let d = random(E.Ct);", codes::PRIMITIVE_TYPE, "E.Ct"),
        (
            "let same = c == E.enc(ek, n, \"ad\", b\"a\");",
            codes::TYPE_MISMATCH,
            "E.enc(ek, n, \"ad\", b\"a\")",
        ),
    ] {
        let source = alice(body);
        let errors = found(&source);
        let [(_, found_code, found_site)] = errors[..] else {
            panic!("{source}: {errors:?}");
        };
        assert_eq!((found_code, found_site), (code, site), "{body}");
    }
}

#[test]
fn c136_a_shared_key_names_its_holders_and_a_key_type() {
    let accepted = shared(
        "psk k: E.Key shared Alice, Bob; psk m: N.Key shared Carol, Bob, Alice;",
        "let t = N.mac(m, b\"a\");",
    );
    assert_eq!(found(&accepted), []);
    for (lines, body, code, site) in [
        (
            "psk k: E.Key shared Alice;",
            "",
            codes::PSK_DECL,
            "psk k: E.Key shared Alice;",
        ),
        (
            "psk k: E.Key shared Alice, Dave;",
            "",
            codes::PSK_DECL,
            "Dave",
        ),
        (
            "psk k: E.Key shared Alice, Alice;",
            "",
            codes::PSK_DECL,
            "Alice",
        ),
        (
            "psk k: K.Prk shared Alice, Bob;",
            "",
            codes::PSK_DECL,
            "K.Prk",
        ),
        (
            "psk k: Bytes<32> shared Alice, Bob;",
            "",
            codes::PSK_DECL,
            "Bytes<32>",
        ),
        (
            "psk k: E.Key shared Alice, Bob;",
            "let k = true;",
            codes::DUPLICATE,
            "let k = true;",
        ),
        (
            "psk k: E.Key shared Alice, Bob; psk k: E.Key shared Alice, Bob;",
            "",
            codes::PSK_DECL,
            "k",
        ),
        ("psk G: E.Key shared Alice, Bob;", "", codes::DUPLICATE, "G"),
        (
            "psk k: E.Key shared Alice, Bob;",
            "fn k() -> bool { return true; }",
            codes::DUPLICATE,
            "k",
        ),
        (
            "psk k: E.Key shared Alice, Bob;",
            "fn holds() -> bool { let key = k; return true; }",
            codes::EFFECT,
            "k",
        ),
    ] {
        let source = shared(lines, body);
        let errors = found(&source);
        let [(_, found_code, found_site)] = errors[..] else {
            panic!("{source}: {errors:?}");
        };
        assert_eq!((found_code, found_site), (code, site), "{source}");
    }
    let hidden = "protocol P { aead E = chacha20_poly1305; psk k: E.Key shared Alice, Bob;
        role Alice {} role Bob {} role Carol { let same = k == k; } }";
    let expected = [(Stage::Resolve, codes::UNKNOWN_NAME, "k")];
    assert_eq!(found(hidden)[..1], expected);
}

#[test]
fn c138_the_annotation_of_an_expansion_fixes_its_length() {
    for (body, code, site) in [
        (
            "let s: Scalar = K.expand(prk, \"a\");",
            codes::PRIMITIVE_PLACEMENT,
            "Scalar",
        ),
        (
            "let t: M.Tag = K.expand(prk, \"a\");",
            codes::PRIMITIVE_PLACEMENT,
            "M.Tag",
        ),
        (
            "let t = K.expand(prk, \"a\");",
            codes::PRIMITIVE_PLACEMENT,
            "K.expand(prk, \"a\")",
        ),
        (
            "let t: Bytes<16> = K.expand(prk, \"a\");",
            codes::UNSUPPORTED,
            "Bytes<16>",
        ),
        (
            "let p = K.extract(one, b);",
            codes::PRIMITIVE_OPERAND,
            "one",
        ),
    ] {
        let source = alice(body);
        assert_eq!(found(&source), [(Stage::Type, code, site)], "{body}");
    }
}

#[test]
fn y8_a_decryption_is_the_initializer_of_an_annotated_binding() {
    let dec = "E.dec(ek, n, \"ad\", c)";
    for (body, code, site) in [
        ("let p = DEC;", codes::PRIMITIVE_PLACEMENT, dec),
        ("let p = DEC == b;", codes::PRIMITIVE_PLACEMENT, dec),
        ("let p: bool = DEC;", codes::PRIMITIVE_PLACEMENT, "bool"),
        ("let p: E.Ct = DEC;", codes::PRIMITIVE_PLACEMENT, "E.Ct"),
        (
            "let p: E.Nonce = DEC;",
            codes::PRIMITIVE_PLACEMENT,
            "E.Nonce",
        ),
        (
            "let p: Counter = DEC;",
            codes::PRIMITIVE_PLACEMENT,
            "Counter",
        ),
        ("let p: Bytes<16> = DEC;", codes::UNSUPPORTED, "Bytes<16>"),
    ] {
        let source = alice(&body.replace("DEC", dec));
        assert_eq!(found(&source), [(Stage::Type, code, site)], "{body}");
    }
}

#[test]
fn y6_a_shared_key_is_unsupported_between_roles_with_handlers() {
    let source = "protocol P { aead E = chacha20_poly1305; psk k: E.Key shared A, B;
        role A { on timeout { } } role B {} }";
    assert_eq!(found(source), [(Stage::Parse, codes::UNSUPPORTED, "psk")]);
}

#[test]
fn y7_a_wrong_call_is_an_error_at_the_part_at_fault() {
    for (body, code, site) in [
        ("let t = M.mac(key);", codes::PRIMITIVE_CALL, "M.mac(key)"),
        (
            "let t = M.tag(key, b);",
            codes::PRIMITIVE_CALL,
            "M.tag(key, b)",
        ),
        (
            "let t = M.mac(key, \"a\");",
            codes::PRIMITIVE_OPERAND,
            "\"a\"",
        ),
        (
            "let p = K.extract(b, \"a\");",
            codes::PRIMITIVE_OPERAND,
            "\"a\"",
        ),
        (
            "let tick: Counter = 1; let t = E.enc(ek, n, \"ad\", tick);",
            codes::PRIMITIVE_OPERAND,
            "tick",
        ),
        (
            "let t = M.mac(key, true);",
            codes::PRIMITIVE_OPERAND,
            "true",
        ),
        (
            "let t = M.mac(key, 5u64);",
            codes::PRIMITIVE_OPERAND,
            "5u64",
        ),
        (
            "let d = E.enc(ek, n, \"ad\", \"m\");",
            codes::PRIMITIVE_OPERAND,
            "\"m\"",
        ),
        (
            "let d = E.enc(ek, n, true, b);",
            codes::PRIMITIVE_OPERAND,
            "true",
        ),
        (
            "let d = E.enc(key, n, \"ad\", b);",
            codes::PRIMITIVE_OPERAND,
            "key",
        ),
        (
            "let d = E.enc(ek, n, \"ad\");",
            codes::PRIMITIVE_CALL,
            "E.enc(ek, n, \"ad\")",
        ),
    ] {
        let source = alice(body);
        let errors = found(&source);
        let [(_, found_code, found_site)] = errors[..] else {
            panic!("{source}: {errors:?}");
        };
        assert_eq!((found_code, found_site), (code, site), "{body}");
    }
}
