#[path = "common/legacy_trees.rs"]
mod legacy_trees;

use std::fmt::Write;

use legacy_trees::legacy_tree;
use milkybar_core::ast::Protocol;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{analyzer, span};
use milkybar_lang::{Diagnostic, Severity, audit, codes, module, secrecy};
use milkybar_proto::plan::{Program, compile};
use rand_core::RngCore;

type Found<'s> = (&'static str, &'s str);

fn load(source: &str) -> Result<Program, Vec<Diagnostic>> {
    compile("main.mb", |path| match path.strip_prefix("std/") {
        Some(_) => module::std_file(path),
        None => (path == "main.mb").then(|| source.to_string()),
    })
    .map_err(|rejected| rejected.diagnostics)
}

fn found(source: &str) -> (bool, Vec<Found<'_>>) {
    let (accepted, diagnostics) = match load(source) {
        Ok(program) => {
            let direct = program.direct();
            assert!(direct.is_ok(), "{source}: {:?}", direct.err());
            (true, program.plan().unwrap().warnings.clone())
        }
        Err(errors) => (false, errors),
    };
    let errors = (diagnostics.iter()).any(|d| d.severity == Severity::Error);
    assert_eq!(accepted, !errors, "{source}: {diagnostics:?}");
    (accepted, sites(source, &diagnostics))
}

fn text(source: &str, start: usize, end: usize) -> &str {
    source[start..end].trim_end_matches(';')
}

fn sites<'s>(source: &'s str, diagnostics: &[Diagnostic]) -> Vec<Found<'s>> {
    (diagnostics.iter())
        .map(|d| (d.code, text(source, d.span.start, d.span.end)))
        .collect()
}

fn legacy(source: &str) -> (bool, Vec<Found<'_>>) {
    let diagnostics = analyzer::analyze(&legacy_tree(source));
    let accepted = diagnostics
        .iter()
        .all(|d| d.severity != span::Severity::Error);
    let found = (diagnostics.iter())
        .map(|d| (d.code, text(source, d.span.start, d.span.end)))
        .collect();
    (accepted, found)
}

fn both(source: &str, accepted: bool, expected: &[Found]) {
    assert_eq!(found(source), (accepted, expected.to_vec()), "{source}");
    assert_eq!(legacy(source), (accepted, expected.to_vec()), "{source}");
}

fn only_unified(source: &str, accepted: bool, expected: &[Found]) {
    assert_eq!(found(source), (accepted, expected.to_vec()), "{source}");
}

fn alice(setup: &str, block: &str, sends: &str) -> String {
    format!(
        "protocol P {{ group G = Ristretto255;
            role Alice {{ knows Bob.B; secret x = random(Scalar); nonce k = random(Scalar);
                nonce j = random(Scalar); {setup} }}
            role Bob {{ public B = 7 * G; }}
            role Carol {{}}
            step s {{ Alice {{ let one: Scalar = 1; {block} }} {sends} }} }}"
    )
}

#[test]
fn the_examples_of_k1_have_the_listed_result() {
    for (block, sends, accepted, expected) in [
        ("let s = k + x;", "Alice -> Bob: s;", true, &[][..]),
        (
            "let s = k + x;",
            "reveal Alice -> Bob: s;",
            true,
            &[("M0509", "s")],
        ),
        (
            "let s = k + x; let t = s;",
            "Alice -> Bob: s; Alice -> Bob: t;",
            false,
            &[("M0502", "t")],
        ),
        (
            "let p = x * k;",
            "reveal Alice -> Bob: p;",
            false,
            &[("M0503", "p")],
        ),
    ] {
        both(&alice("", block, sends), accepted, expected);
    }
}

#[test]
fn c101_a_value_that_needs_a_release_is_not_sent_without_one() {
    for value in [
        "x",
        "x * B",
        "k + x - (k + 0)",
        "2 * k + x",
        "k + 2 * j",
        "k",
        "inv(x)",
        "k * G + x * B",
    ] {
        let block = format!("let v = {value};");
        both(
            &alice("", &block, "Alice -> Bob: v;"),
            false,
            &[("M0501", "v")],
        );
    }
    both(&alice("public y = x;", "", ""), false, &[("M0501", "x")]);
    both(
        &alice("", "public y = x + k;", ""),
        false,
        &[("M0501", "x + k")],
    );
    both(
        &alice("", "secret t = k + x;", "Alice -> Bob: t;"),
        false,
        &[("M0501", "t")],
    );
    for value in ["x * G", "G * k", "(x * G) + B", "one + 2", "B - G"] {
        let block = format!("let v = {value};");
        both(&alice("", &block, "Alice -> Bob: v;"), true, &[]);
    }
    for value in ["k + x", "x - k", "-(x + 3 * one) + k", "k + one * x"] {
        let block = format!("let v = {value}; let w = v;");
        both(
            &alice("", &block, "Alice -> Bob: w; Alice -> Carol: w;"),
            true,
            &[],
        );
    }
}

#[test]
fn c102_a_nonce_masks_one_binding() {
    let sends = "Alice -> Bob: s; Alice -> Bob: t;";
    for value in ["s", "k + 2 * x", "x - k"] {
        let block = format!("let s = k + x; let t = {value};");
        both(&alice("", &block, sends), false, &[("M0502", "t")]);
    }
    both(
        &alice("", "let s = k + x; let t = j + x;", sends),
        true,
        &[],
    );
    let after = "reveal Alice -> Bob: k; Alice -> Bob: s;";
    both(
        &alice("", "let s = k + x;", after),
        false,
        &[("M0502", "s")],
    );
}

#[test]
fn c103_a_role_level_nonce_masks_a_value_in_one_session_only() {
    let source = |sessions: &str, role: &str, step: &str| {
        format!(
            "protocol P {{ group G = Ristretto255;
                role A {{ secret x = random(Scalar); {role} }}
                role B {{}}
                step s {{ A {{ {step} let s = k + x; }} A -> B: s; }}
                verify B {{ assert s * G != G; }}
                threat {{ {sessions} }} }}"
        )
    };
    let nonce = "nonce k = random(Scalar);";
    let shared = &[("M0502", "s")];
    both(&source("sessions A = 2, B = 2;", nonce, ""), false, shared);
    both(&source("sessions A = 1, B = 1;", nonce, ""), true, &[]);
    both(&source("sessions A = 2, B = 2;", "", nonce), true, &[]);
}

#[test]
fn c123_a_role_without_a_session_count_has_the_largest_one() {
    let source = |threat: &str| {
        format!(
            "protocol T {{ group G = Ristretto255;
                role P {{ secret x = random(Scalar); nonce k = random(Scalar); }}
                role V {{}}
                step s {{ P {{ let s = k + x; }} P -> V: s; }} {threat} }}"
        )
    };
    let listed = source("threat { sessions V = 2; }");
    both(&listed, false, &[("M0502", "s")]);
    for threat in ["", "threat {}", "threat { sessions V = 1; }"] {
        both(&source(threat), true, &[]);
    }
    let own = source("threat { sessions V = 2, P = 1; }");
    let differ = ("M0801", "threat { sessions V = 2, P = 1; }");
    both(&own, true, &[differ]);
}

#[test]
fn c104_a_reveal_never_opens_a_mask() {
    let after = "Alice -> Bob: s; reveal Alice -> Bob: k;";
    both(
        &alice("", "let s = k + x;", after),
        false,
        &[("M0503", "k")],
    );
    for value in ["x * k", "k == x", "2 * k + x"] {
        let block = format!("let v = {value};");
        both(
            &alice("", &block, "reveal Alice -> Bob: v;"),
            false,
            &[("M0503", "v")],
        );
    }
    for (value, sends) in [
        ("x", "reveal Alice -> Bob: v; reveal Alice -> Carol: v;"),
        ("k", "reveal Alice -> Bob: v;"),
        ("x == one", "reveal Alice -> Bob: v;"),
        ("x * B", "reveal Alice -> Bob: v;"),
    ] {
        both(&alice("", &format!("let v = {value};"), sends), true, &[]);
    }
}

#[test]
fn c105_a_nonce_is_exactly_one_draw() {
    both(
        &alice("nonce n: Scalar = 5;", "", ""),
        false,
        &[("M0504", "nonce n: Scalar = 5")],
    );
    both(
        &alice("", "nonce n = x;", ""),
        false,
        &[("M0504", "nonce n = x")],
    );
    let source = alice("", "nonce n = true && one == x;", "");
    only_unified(&source, false, &[("M0504", "nonce n = true && one == x")]);
}

#[test]
fn c106_a_product_with_a_guessable_scalar_is_a_warning() {
    let product = |setup: &str, scalar: &str| alice(setup, &format!("let P = {scalar} * G;"), "");
    let known = "secret y: Scalar = 5;";
    both(&product(known, "y"), true, &[("M0506", "y * G")]);
    both(&product(known, "-y"), true, &[("M0506", "-y * G")]);
    both(&product("", "(x + 1)"), true, &[("M0506", "(x + 1) * G")]);
    both(&product("", "(k + 1)"), true, &[("M0506", "(k + 1) * G")]);
    for scalar in ["x", "-x", "inv(x)", "k", "one"] {
        both(&product("", scalar), true, &[]);
    }
    both(&product("let c = x;", "c"), true, &[]);
    both(&alice(known, "assert y * G == 5 * G;", ""), true, &[]);
    let source = alice("", "if one == 1 { let y = x + 1; let P = y * G; }", "");
    only_unified(&source, true, &[("M0506", "y * G")]);
    let source = alice(
        "",
        "{ let y = x; let P = y * G; assert (x + 1) * G != P; }",
        "",
    );
    only_unified(&source, true, &[]);
    let source = alice("", "let mut y = x; let P = y * G;", "");
    only_unified(&source, true, &[("M0506", "y * G")]);
}

#[test]
fn c107_a_reveal_without_need_is_a_warning() {
    for (value, sends) in [
        ("k + x", "reveal Alice -> Bob: v;"),
        ("x * G", "reveal Alice -> Bob: v;"),
        ("one", "reveal Alice -> Bob: v;"),
    ] {
        both(
            &alice("", &format!("let v = {value};"), sends),
            true,
            &[("M0509", "v")],
        );
    }
}

fn committed(block: &str, sends: &str) -> String {
    let block = format!("secret y = random(Scalar); {block}");
    alice("", &block, sends)
}

#[test]
fn k1_a_commitment_is_opened_by_its_nonce() {
    let h = "let h = hash(\"t\", x, k);";
    let send = "Alice -> Bob: h;";
    for (block, sends, accepted, expected) in [
        (h, send, true, &[][..]),
        ("let h = hash_scalar(\"t\", x, k);", send, true, &[]),
        (
            "let h = hash(\"t\", x * y, k); let g = h;",
            "Alice -> Bob: g;",
            true,
            &[],
        ),
        (
            h,
            "Alice -> Bob: h; reveal Alice -> Bob: k;",
            true,
            &[("M0508", "k")],
        ),
        (
            h,
            "Alice -> Bob: h; reveal Alice -> Bob: x; reveal Alice -> Bob: k;",
            true,
            &[],
        ),
        (
            "let h = hash(\"t\", x, k + 0);",
            send,
            false,
            &[("M0501", "h"), ("M0507", "h")],
        ),
        (
            "let c = k; let h = hash(\"t\", x, c);",
            send,
            false,
            &[("M0501", "h"), ("M0507", "h")],
        ),
        (
            h,
            "reveal Alice -> Bob: k; Alice -> Bob: h;",
            false,
            &[("M0502", "h")],
        ),
        (h, "reveal Alice -> Bob: h;", true, &[("M0509", "h")]),
        ("let h = hash(\"t\", x * G, B, one);", send, true, &[]),
    ] {
        both(&committed(block, sends), accepted, expected);
    }
}

#[test]
fn c102_a_nonce_blinds_one_commitment() {
    let late = |block: &str, sends: &str, name| {
        both(&committed(block, sends), false, &[("M0502", name)]);
    };
    let h = "let s = k + x; let h = hash(\"t\", x, k);";
    late(h, "Alice -> Bob: s; Alice -> Bob: h;", "h");
    late(h, "Alice -> Bob: h; Alice -> Bob: s;", "s");
    late(
        "let g = hash(\"t\", x, k); let h = hash_scalar(\"u\", y, k);",
        "Alice -> Bob: g; Alice -> Bob: h;",
        "h",
    );
    late(
        "let h = hash(\"t\", x, k);",
        "reveal Alice -> Bob: k; Alice -> Bob: h;",
        "h",
    );
    let other = "let g = hash(\"t\", x, k); let h = hash(\"t\", x, j);";
    let sends = "Alice -> Bob: g; Alice -> Bob: h; Alice -> Carol: h;";
    both(&committed(other, sends), true, &[]);
}

#[test]
fn c104_a_reveal_never_opens_another_nonce() {
    both(
        &committed("let h = hash(\"t\", k);", "reveal Alice -> Bob: h;"),
        false,
        &[("M0503", "h")],
    );
    both(
        &committed(
            "let h = hash(\"t\", x, k, j + 0);",
            "Alice -> Bob: h; reveal Alice -> Bob: k;",
        ),
        false,
        &[("M0503", "k")],
    );
}

#[test]
fn c107_a_hash_of_a_secret_is_a_warning() {
    let h = "let h = hash(\"t\", x);";
    both(
        &committed(h, "reveal Alice -> Bob: h;"),
        true,
        &[("M0507", "h")],
    );
    both(
        &committed(h, "Alice -> Bob: h;"),
        false,
        &[("M0501", "h"), ("M0507", "h")],
    );
    both(
        &committed(
            "let h = hash(\"t\", x, y, k);",
            "Alice -> Bob: h; reveal Alice -> Bob: k; reveal Alice -> Bob: x;",
        ),
        true,
        &[("M0508", "k")],
    );
}

fn sealed(setup: &str, steps: &str) -> String {
    format!(
        "protocol P {{ group G = Ristretto255; mac M = hmac_sha256; kdf K = hkdf_sha256;
            aead E = chacha20_poly1305; psk k: E.Key shared Alice, Bob;
            role Alice {{ secret x = random(Scalar); nonce n = random(E.Nonce);
                let open = random(M.Key); {setup} }}
            role Bob {{}} {steps} }}"
    )
}

#[test]
fn c107_a_nonce_encrypts_once_in_a_block() {
    let c = "let c = E.enc(k, n, \"a\", x);";
    let d = "let d = E.enc(k, n, \"b\", 7);";
    let block = |body: &str| format!("Alice {{ {body} }}");
    let send = "Alice -> Bob: n; Alice -> Bob: c; Alice -> Bob: d;";
    let step = |body: &str| format!("step s {{ {body} {send} }}");
    for (setup, steps, expected) in [
        ("", step(&block(&format!("{c} {d}"))), &[("M0502", "n")][..]),
        ("", step(&(block(c) + &block(d))), &[]),
        (&*format!("{c} {d}"), step(""), &[("M0502", "n")]),
        (c, step(&block(d)), &[]),
    ] {
        both(&sealed(setup, &steps), true, expected);
    }
}

#[test]
fn e3_a_primitive_with_a_secret_key_gives_a_public_result() {
    for (block, reveal, expected) in [
        ("let v = E.enc(k, n, \"a\", x);", "", None),
        ("let v = M.mac(open, G);", "", None),
        ("let v = M.mac(open, x);", "", Some("M0501")),
        ("let v = M.mac(open, x);", "reveal", None),
        ("let v = M.mac(open, k);", "", Some("M0501")),
        ("let v = K.extract(\"salt\", k);", "", Some("M0501")),
        ("let v = K.extract(k, G);", "", Some("M0501")),
        ("let v = K.extract(\"salt\", open);", "", None),
        (
            "let p = K.extract(\"salt\", k); let v: M.Key = K.expand(p, \"a\");",
            "",
            Some("M0501"),
        ),
        (
            "let p = K.extract(\"salt\", k); let q: M.Key = K.expand(p, \"a\"); let v = M.mac(q, x);",
            "",
            None,
        ),
        (
            "let c = E.enc(k, n, \"a\", G); let v: Point = E.dec(k, n, \"a\", c);",
            "",
            Some("M0501"),
        ),
        ("let v = k;", "", Some("M0501")),
    ] {
        let steps = format!("step s {{ Alice {{ {block} }} {reveal} Alice -> Bob: v; }}");
        let expected: Vec<_> = expected.into_iter().map(|code| (code, "v")).collect();
        both(&sealed("", &steps), expected.is_empty(), &expected);
    }
}

#[test]
fn e3_an_operand_with_a_declared_label_is_judged_like_a_secret() {
    let source = |block: &str| {
        let steps = format!("step s {{ Alice {{ {block} }} Alice -> Bob: v; }}");
        let function = "fn hidden(b: Bytes<2>) -> secret Bytes<2> { return b; }";
        format!("{function} {}", sealed("", &steps))
    };
    for (block, is_secret) in [
        ("let v = E.enc(k, n, \"a\", hidden(b\"ab\"));", false),
        ("let v = M.mac(open, hidden(b\"ab\"));", true),
        ("let v = K.extract(\"a\", hidden(b\"ab\"));", true),
        (
            "let c = E.enc(k, n, \"a\", G); let v = c == E.enc(k, n, hidden(b\"ab\"), G);",
            false,
        ),
        (
            "let t = M.mac(open, G); let v = t == M.mac(open, hidden(b\"ab\"));",
            true,
        ),
    ] {
        let source = source(block);
        let (accepted, mut found) = found(&source);
        found.retain(|(code, _)| *code != "M0502");
        let expected: &[Found] = if is_secret { &[("M0501", "v")] } else { &[] };
        assert_eq!((accepted, &*found), (!is_secret, expected), "{block}");
    }
}

const DRAWN: &str = "random(Bytes<32>)";

/// The operations whose result the library labels, each with the initializers of its operands and
/// whether a secret first operand makes the result public.
const LABELLED: [(&str, &str, &[&str], bool); 7] = [
    ("M.mac(a, b, c)", "", &["random(M.Key)", DRAWN, DRAWN], true),
    ("K.extract(a, b, c)", "", &[DRAWN, DRAWN, DRAWN], false),
    (
        "K.expand(a, b)",
        ": M.Key",
        &["random(K.Prk)", DRAWN],
        false,
    ),
    (
        "E.enc(a, b, c, d)",
        "",
        &["random(E.Key)", "random(E.Nonce)", DRAWN, DRAWN],
        true,
    ),
    (
        "E.dec(a, b, c, d)",
        ": Bytes<32>",
        &["random(E.Key)", "random(E.Nonce)", DRAWN, "sent"],
        false,
    ),
    ("Q.key(a, b)", "", &["pk", "random(Q.Coins)"], false),
    ("Q.decaps(a, b)", "", &["random(Q.Sk)", "ct"], false),
];

/// Binds the operands, of which only the one at `hidden` is secret, and the result as `v`. Then
/// branches on another result that no binding of the role holds, since the label of a binding
/// would hide a wrong release.
fn computing(operation: usize, hidden: Option<usize>, sends: &str) -> String {
    let (call, ty, operands, _) = LABELLED[operation];
    let mut block = String::new();
    for ((at, value), name) in operands.iter().enumerate().zip(["a", "b", "c", "d"]) {
        let label = if hidden == Some(at) { "secret" } else { "let" };
        write!(block, "{label} {name} = {value}; ").unwrap();
    }
    write!(
        block,
        "let v{ty} = {call}; let mut hit = false;
         {{ let w{ty} = {call}; if w == w {{ hit = true; }} }}"
    )
    .unwrap();
    operating("", &block, sends)
}

fn operating(items: &str, block: &str, sends: &str) -> String {
    format!(
        "{items} protocol P {{ mac M = hmac_sha256; kdf K = hkdf_sha256;
            aead E = chacha20_poly1305; kem Q = dhkem_x25519_hkdf_sha256; sig S = ed25519;
            role Alice {{ let sk = random(Q.Sk); let pk = Q.pk(sk); let ssk = random(S.Sk);
                let r = random(Q.Coins); let ct = Q.encaps(pk, r);
                let k = random(E.Key); let n = random(E.Nonce); let m = {DRAWN};
                let sent = E.enc(k, n, \"a\", m); }}
            role Bob {{}}
            step s {{ Alice {{ {block} }} {sends} }} }}"
    )
}

/// The errors of the program that a protocol lowers to, once the protocol itself is accepted.
fn sinks(source: &str) -> Vec<&'static str> {
    let program = load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    match program.direct() {
        Ok(_) => Vec::new(),
        Err(errors) => errors.iter().map(|d| d.code).collect(),
    }
}

#[test]
fn e3_an_operation_on_public_operands_has_a_public_result() {
    for (operation, (call, ..)) in LABELLED.iter().enumerate() {
        let source = computing(operation, None, "Alice -> Bob: v;");
        let program = load(&source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let direct = program.direct();
        let direct = direct.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let direct = direct.unwrap();
        let imported = program.checked().imported_releases();
        let report = audit::report(direct.sources(), &[direct.program()], &imported, &[]);
        let name = call.split_once('(').unwrap().0;
        let reason = format!("\"every operand of `{name}` is public, so its result is (E3)\"");
        assert!(report.contains(&reason), "{source}: {report}");
    }
}

#[test]
fn e3_one_secret_operand_keeps_the_result_of_an_operation_secret() {
    for (operation, (_, _, operands, has_key)) in LABELLED.iter().enumerate() {
        for hidden in 0..operands.len() {
            let is_public = *has_key && hidden == 0;
            let source = computing(operation, Some(hidden), "");
            let expected: &[&str] = if is_public { &[] } else { &["L0401"] };
            assert_eq!(sinks(&source), expected, "{source}");
            let source = computing(operation, Some(hidden), "Alice -> Bob: v;");
            let errors: Vec<_> = (load(&source).err().unwrap_or_default().into_iter())
                .filter(|d| d.severity == Severity::Error)
                .collect();
            let expected: &[Found] = if is_public { &[] } else { &[("M0501", "v")] };
            assert_eq!(sites(&source, &errors), expected, "{source}");
        }
    }
}

#[test]
fn e3_an_operation_is_released_only_where_the_library_labels_its_result() {
    let others = ["Q.pk(sk)", "Q.encaps(pk, r)", "S.pk(ssk)", "S.sign(ssk, m)"]
        .map(|call| operating("", &format!("let v = {call};"), "Alice -> Bob: v;"));
    let labelled = (0..LABELLED.len()).map(|at| computing(at, None, "Alice -> Bob: v;"));
    for source in labelled.chain(others) {
        let program = load(&source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let direct = program.direct();
        let direct = direct.unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
        let found = secrecy::check(direct.unwrap().program());
        assert!(found.is_empty(), "{source}: {found:?}");
    }
}

#[test]
fn e3_a_call_of_a_library_function_in_a_role_keeps_its_label() {
    let items = "import \"std/hmac_sha256.mb\" as hmac;
        fn tag() -> [u8; 32] { return hmac::mac(b\"key\", b\"message\"); }";
    for call in ["hmac::mac(b\"key\", b\"message\")", "tag()"] {
        let branch =
            format!("let mut hit = false; {{ let w = {call}; if w == w {{ hit = true; }} }}");
        assert_eq!(sinks(&operating(items, &branch, "")), ["L0401"], "{call}");
        let sending = |sends: &str| operating(items, &format!("let v = {call};"), sends);
        only_unified(&sending("Alice -> Bob: v;"), false, &[("M0501", "v")]);
        only_unified(&sending("reveal Alice -> Bob: v;"), true, &[]);
    }
}

#[test]
fn e3_an_operand_that_a_later_round_makes_secret_is_secret_in_every_round() {
    // The role holds a variable of the step. One of an inner block belongs to its statement.
    for (open, close) in [("", ""), ("{", "}")] {
        let source = |label: &str| {
            let block = format!(
                "let key = random(M.Key); {label} x = random(Bytes<4>); let mut hit = false;
                 {open} let mut b = Cell {{ value: b\"abcd\" }};
                 for i in 0..2 {{
                     let t = M.mac(key, b.value); if t == t {{ hit = true; }}
                     b = Cell {{ value: x }};
                 }} {close}"
            );
            operating("struct Cell { value: Bytes<4> }", &block, "")
        };
        assert_eq!(sinks(&source("let")), [""; 0], "{open}");
        assert_eq!(sinks(&source("secret")), ["L0401"], "{open}");
    }
}

#[test]
fn e3_an_operand_from_a_structure_has_the_label_of_its_field() {
    let source = |operands: &str| {
        let received = format!(
            "reveal Alice -> Bob: v;
             Bob {{ let key = random(M.Key); let mut hit = false;
                 {{ let t = M.mac(key, {operands}); if t == t {{ hit = true; }} }} }}"
        );
        operating(
            "struct Record { hidden: secret Bytes<2>, id: Bytes<2> }",
            "let v = Record { hidden: b\"ab\", id: b\"cd\" };",
            &received,
        )
    };
    assert_eq!(sinks(&source("v.id")), [""; 0]);
    for operands in ["v.hidden", "v.id, v.hidden", "v.hidden, v.id"] {
        assert_eq!(sinks(&source(operands)), ["L0401"], "{operands}");
    }
}

#[test]
fn a_function_that_returns_a_commitment_is_judged_as_its_body() {
    let source = |function: &str, call: &str, sends: &str| {
        format!(
            "{function} protocol P {{ hash H = sha256;
                role Alice {{ secret x = random(Bytes<32>); nonce k = random(Bytes<32>); }}
                role Bob {{}}
                step s {{ Alice {{ let h = {call}; }} {sends} }} }}"
        )
    };
    let one = "fn commit(x: Bytes<32>, k: Bytes<32>) -> Bytes<32> { return hash(\"t\", x, k); }";
    let sends = "Alice -> Bob: h; reveal Alice -> Bob: k;";
    let direct = "H.hash(\"t\", x, k)";
    only_unified(&source(one, "commit(x, k)", "Alice -> Bob: h;"), true, &[]);
    for call in ["commit(x, k)", direct] {
        only_unified(&source(one, call, sends), true, &[("M0508", "k")]);
    }
    let two = "fn commit(x: Bytes<32>, k: Bytes<32>) -> Bytes<32> {
        let h = hash(\"t\", x, k); return h; }";
    only_unified(&source(two, "commit(x, k)", "Alice -> Bob: h;"), true, &[]);
    only_unified(&source(two, "commit(x, k)", sends), true, &[("M0508", "k")]);
    only_unified(
        &source(two, "commit(x, x)", "Alice -> Bob: h;"),
        false,
        &[("M0501", "h"), ("M0507", "h")],
    );
    only_unified(
        &source(two, "commit(x, x)", "reveal Alice -> Bob: h;"),
        true,
        &[("M0507", "h")],
    );
    only_unified(
        &source(two, "commit(x, k)", "reveal Alice -> Bob: h;"),
        true,
        &[("M0509", "h")],
    );
    let public = "commit(b\"01234567890123456789012345678901\", hash(\"p\", b\"a\"))";
    only_unified(&source(two, public, "Alice -> Bob: h;"), true, &[]);
    only_unified(
        &source(one, "commit(x, x)", "Alice -> Bob: h;"),
        false,
        &[("M0501", "h"), ("M0507", "h")],
    );
}

#[test]
fn c108_a_refused_value_is_refused_at_each_send() {
    let source = "protocol P { group G = Ristretto255;
        role Alice { secret x = random(Scalar); nonce k = random(Scalar); }
        role Bob {} role Carol {}
        step s { Alice { let s = k + x; let t = k + 2 * x; }
            Alice -> Bob: s; Alice -> Bob: t; Alice -> Carol: t;
            Bob { let u = t + 1; } Bob -> Carol: u; } }";
    both(source, false, &[("M0502", "t"), ("M0502", "t")]);

    let source = "fn pk(s: Scalar) -> Point { return s * G; }
        protocol P { group G = Ristretto255;
            role Alice { secret x: Scalar = 5; secret y: Scalar = 6; let X = pk(x); let Y = pk(y); } }";
    only_unified(source, true, &[("M0506", "s * G")]);
}

const ROUNDS: &str = "{FNS}protocol P {
    group G = Ristretto255;
    group H = Ristretto255;
    {INNER}role Alice {
        secret x = random(Scalar);
        public X = pk(x);
        let Y = commit(3, pk(pk_scalar(1)));
    }
    role Bob { knows Alice.X; }
    step first {
        Alice { nonce k = random(Scalar); let R = pk(k); }
        Alice -> Bob: R;
        Bob { let c = random(Scalar); }
        Bob -> Alice: c;
    }
    step second {
        Alice { let s = respond(k, c, x); }
        Alice -> Bob: s;
        Bob { assert accepts(s, R, c, X); let ok = accepts(s, R, c, X); }
    }
    verify Bob { assert ok; }
}";

const FUNCTIONS: [(&str, &str); 5] = [
    ("fn pk(s: Scalar) -> Point {", "s * G"),
    ("fn pk_scalar(s: Scalar) -> Scalar {", "-(s + 1)"),
    (
        "fn commit(m: Scalar, P: Point) -> Point { let a = m * H; let b = pk(m) - P;",
        "a + b",
    ),
    (
        "fn respond(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x;",
        "k + cx",
    ),
    (
        "fn accepts(s: Scalar, R: Point, c: Scalar, X: Point) -> Bool {
            let left = pk(s); let right = R + c * X;",
        "left == right",
    ),
];

#[test]
fn the_engine_input_has_every_call_expanded_as_in_the_legacy_protocol() {
    let functions = |form: fn(&str) -> String| -> String {
        let text = FUNCTIONS.map(|(head, value)| format!("{head} {} }}\n", form(value)));
        text.concat()
    };
    let old = ROUNDS.replace("{FNS}", "");
    let old = old.replace("{INNER}", &functions(str::to_string));
    let new = functions(|value| format!("return {value};")).replace("Bool", "bool");
    let new = ROUNDS.replace("{INNER}", "").replace("{FNS}", &new);
    let program = load(&new).unwrap_or_else(|d| panic!("{new}: {d:?}"));
    let input = without_spans(&program.plan().unwrap().engine_input);
    assert_eq!(input, without_spans(&legacy_tree(&old)));
    assert_eq!(found(&new), (true, Vec::new()));
}

#[test]
fn e3_the_result_of_several_expressions_is_public_only_if_every_argument_is() {
    let functions = "
        fn direct(k: Scalar) -> Point { return k * G; }
        fn bound(k: Scalar) -> Point { let P = k * G; return P; }
        fn nested(k: Scalar) -> Point { return bound(k) + G; }
        fn first(a: Scalar, b: Scalar) -> Scalar { let c = a; return c; }
        fn mask(k: Scalar, x: Scalar) -> Scalar { let twice = 2 * x; return k + twice; }";
    let source =
        |value: &str, send: &str| alice("", &format!("let v = {value};"), send) + functions;
    let (send, reveal) = ("Alice -> Bob: v;", "reveal Alice -> Bob: v;");
    for value in [
        "direct(k)",
        "direct(x)",
        "bound(one)",
        "nested(one)",
        "first(one, 2)",
    ] {
        only_unified(&source(value, send), true, &[]);
        only_unified(&source(value, reveal), true, &[("M0509", "v")]);
    }
    for value in ["bound(k)", "nested(k)", "first(one, k)"] {
        only_unified(&source(value, send), false, &[("M0501", "v")]);
        only_unified(&source(value, reveal), false, &[("M0503", "v")]);
    }
    for value in ["bound(x)", "nested(x)", "first(one, x)", "first(x, one)"] {
        only_unified(&source(value, send), false, &[("M0501", "v")]);
        only_unified(&source(value, reveal), true, &[]);
    }
    only_unified(&source("mask(k, x)", send), true, &[]);
    only_unified(&source("mask(k, x)", reveal), true, &[("M0509", "v")]);
    let twice = source(
        "mask(k, x); let w = mask(k, 3 * x)",
        "Alice -> Bob: v; Alice -> Bob: w;",
    );
    only_unified(&twice, false, &[("M0502", "w")]);
}

#[test]
fn an_inverse_of_zero_through_a_call_is_refused_where_it_is_inverted() {
    let program = |value: &str| {
        alice("", &format!("let v = {value};"), "")
            + "fn my_inv(a: Scalar) -> Scalar { return inv(a); }
               fn through(a: Scalar) -> Scalar { let b = -a; return my_inv(b); }"
    };
    for value in ["my_inv(0)", "through(0)"] {
        only_unified(&program(value), false, &[("M0405", "a")]);
    }
    only_unified(&program("through(one)"), true, &[]);
}

fn with_library(root: &str, library: &str) -> Result<Program, Vec<Diagnostic>> {
    compile("main.mb", |path| match path {
        "main.mb" => Some(format!("import \"lib.mb\" as lib; {root}")),
        "lib.mb" => Some(library.to_string()),
        _ => module::std_file(path),
    })
    .map_err(|rejected| rejected.diagnostics)
}

#[test]
fn m21_the_generator_of_another_module_is_not_one_of_the_protocol() {
    let library = "pub fn base(k: Scalar) -> Point { return k * G; }
        pub fn blind(k: Scalar) -> Point { return k * H; }
        pub fn shifted(k: Scalar) -> Point { return k * (G + H); }
        pub fn over(k: Scalar, X: Point) -> Point { return k * X; }
        protocol L { group G = Ristretto255; group K = Ristretto255; group H = Ristretto255;
            role A {} }";
    let root = |call: &str, send: &str| {
        let source = alice("", &format!("let v = lib::{call}(x);"), send);
        source.replace(
            "group G = Ristretto255;",
            "group G = Ristretto255; group H = Ristretto255;",
        )
    };
    let program = with_library(&root("base", "Alice -> Bob: v;"), library).unwrap();
    let input = format!("{:?}", program.plan().unwrap().engine_input);
    assert!(!input.contains(milkybar_core::ast::OPAQUE), "{input}");

    let program = with_library(&root("blind", "Alice -> Bob: v;"), library).unwrap();
    let plan = program.plan().unwrap();
    let input = format!("{:?}", plan.engine_input);
    assert!(input.contains(milkybar_core::ast::OPAQUE), "{input}");
    assert!(!plan.unrepresented.is_empty(), "no goal can be decided");

    for source in [
        root("shifted", "Alice -> Bob: v;"),
        root("base", "Alice -> Bob: v;").replace("lib::base(x)", "lib::over(x, G + H)"),
        root("base", "Alice -> Bob: v;").replace("lib::base(x)", "lib::over(x, B)"),
    ] {
        let errors = with_library(&source, library).unwrap_err();
        let codes: Vec<_> = errors.iter().map(|d| d.code).collect();
        assert_eq!(codes, ["M0501"], "{source}: {errors:?}");
    }
}

const RISTRETTO255: &str = "group G = Ristretto255;";
const SECP256K1: &str = "group G = Secp256k1 encoding sec1_compressed hash sha256;";

const OVER_SECP256K1: &str = "import \"std/groups/secp256k1.mb\" as g;
    pub struct Box { inner: g::Scalar }
    pub opaque struct Sealed { inner: u8 }
    pub fn key(x: u8) -> g::Scalar { return g::Scalar::reduce(x as u256); }
    pub fn point(x: u8) -> g::Point { return key(x) * g::Point::generator(); }
    pub fn boxed(x: u8) -> Box { return Box { inner: key(x) }; }
    pub fn sealed(x: u8) -> Sealed { return Sealed { inner: x }; }
    pub fn digest(x: u8) -> Bytes<32> { return hash(\"t\", key(x)); }";

fn sending(line: &str, value: &str) -> Result<Program, Vec<Diagnostic>> {
    let root = format!(
        "protocol P {{ {line} role A {{ let c = random(u8); let v = {value}; }} role B {{}}
        step s {{ A -> B: v; }} }}"
    );
    with_library(&root, OVER_SECP256K1)
}

#[test]
fn m25_a_role_holds_and_sends_the_values_of_another_group_without_a_theory() {
    for line in ["", RISTRETTO255] {
        for value in ["lib::key(c)", "lib::point(c)", "lib::boxed(c)"] {
            let program = sending(line, value).unwrap_or_else(|d| panic!("{line} {value}: {d:?}"));
            assert!(program.direct().is_ok(), "{line} {value}");
            let plan = program.plan().unwrap();
            assert!(!plan.unrepresented.is_empty(), "no goal can be decided");
            let input = format!("{:?}", plan.engine_input);
            for name in ["Scalar", "Point"] {
                assert!(!input.contains(name), "{line} {value}: {input}");
            }
        }
        let errors = sending(line, "lib::sealed(c)").unwrap_err();
        assert_eq!(errors[0].code, codes::MISSING_IMPL, "{errors:?}");
    }
    for line in ["", RISTRETTO255, SECP256K1] {
        let nested = format!(
            "import \"std/groups/secp256k1.mb\" as g; protocol P {{ {line} role A {{}} role B {{}}
            step s {{ A {{ let on = true; if on {{ let v = random(g::Scalar); assert v == v; }} }}
                A -> B: on; }} }}"
        );
        let program = with_library(&nested, OVER_SECP256K1);
        let program = program.unwrap_or_else(|d| panic!("{nested}: {d:?}"));
        assert!(program.direct().is_ok(), "{nested}");
    }
}

#[test]
fn m21_y2_the_values_of_another_group_are_neither_mixed_nor_hashed() {
    for (value, code) in [
        ("G + lib::point(c)", codes::TYPE_MISMATCH),
        ("lib::key(c) * G", codes::FIELD_MISMATCH),
        ("hash(\"t\", lib::key(c))", codes::HASH_ARGS),
        ("hash(\"t\", lib::point(c))", codes::HASH_ARGS),
        ("lib::digest(c)", codes::HASH_ARGS),
    ] {
        let errors = sending(RISTRETTO255, value).unwrap_err();
        assert_eq!(errors[0].code, code, "{value}: {errors:?}");
        if code == codes::HASH_ARGS {
            let errors = sending("", value).unwrap_err();
            assert_eq!(errors[0].code, code, "{value}: {errors:?}");
        }
        let program = sending(SECP256K1, value).unwrap_or_else(|d| panic!("{value}: {d:?}"));
        assert!(program.direct().is_ok(), "{value}");
    }
}

const SCREEN: &str = "protocol Screen {
    group G = Ristretto255;

    role Client {
        secret x = random(Scalar);
        nonce k = random(Scalar);
        public limit = random(Scalar);
    }
    role Server {}

    step report {
        Client { let other = !(x == limit); }
        reveal Client -> Server: other;
    }

    verify Server { assert other; }
}";

#[test]
fn c109_the_screen_protocol_and_its_changes() {
    only_unified(SCREEN, true, &[]);
    let flags = (
        "!(x == limit);",
        "!(x == limit); let flags = [true, other];",
    );
    let first = (
        flags.0,
        "!(x == limit); let flags = [true, other]; let first = flags[0];",
    );
    let send = "reveal Client -> Server: other;";
    for (changes, accepted, expected) in [
        (
            vec![(send, "Client -> Server: other;")],
            false,
            ("M0501", "other"),
        ),
        (
            vec![("x == limit", "k == limit")],
            false,
            ("M0503", "other"),
        ),
        (
            vec![("x == limit", "limit == limit")],
            true,
            ("M0509", "other"),
        ),
        (
            vec![
                flags,
                (
                    send,
                    "reveal Client -> Server: other; Client -> Server: flags;",
                ),
            ],
            false,
            ("M0501", "flags"),
        ),
        (
            vec![
                first,
                (
                    send,
                    "reveal Client -> Server: other; Client -> Server: first;",
                ),
            ],
            false,
            ("M0501", "first"),
        ),
    ] {
        let mut source = SCREEN.to_string();
        for (from, to) in changes {
            assert_eq!(source.matches(from).count(), 1, "{from}");
            source = source.replace(from, to);
        }
        only_unified(&source, accepted, &[expected]);
    }
}

#[test]
fn c110_a_release_in_a_function_permits_no_send() {
    let source = SCREEN
        .replace("!(x == limit)", "pick(x == limit)")
        .replace("reveal ", "")
        .replace("assert other;", "assert other == 0;")
        + "fn pick(flag: bool) -> u64 {
            let mut n = 0u64; if declassify(flag, \"test\") { n = 1u64; } return n; }";
    only_unified(&source, false, &[("M0501", "other")]);
    only_unified(&source.replace("x == limit", "limit == limit"), true, &[]);
}

fn mixed(body: &str, sends: &str) -> String {
    format!(
        "struct Pair {{ a: u8, b: u8 }}
        enum Opt {{ Some(u8), None }}
        fn open(o: Opt) -> u8 {{ return match o {{ Opt::Some(x) => x, Opt::None => 0 }}; }}
        fn or(o: Opt, d: u8) -> u8 {{
            return match o {{ Opt::Some(x) => first(1, x), Opt::None => d }};
        }}
        fn id(x: u8) -> u8 {{ return x; }}
        fn first(x: u8, y: u8) -> u8 {{ return x; }}
        fn twice(x: u8, y: u8) -> u8 {{ return first(first(x, y), y); }}
        fn shown(x: u8) -> u8 {{ return declassify(x, \"no release of a message\"); }}
        fn long(x: u8, y: u8) -> u8 {{ let z = x; return z; }}
        fn hidden(x: u8) -> secret u8 {{ return x; }}
        struct Key {{ bytes: secret [u8; 2], id: u8 }}
        fn key() -> Key {{ return Key {{ bytes: [7; 2], id: 3 }}; }}
        fn name(key: Key) -> u8 {{ return key.id; }}
        protocol P {{ role A {{ secret k = random(u8); nonce n = random(u8); let c = random(u8); }}
            role B {{}} role C {{}}
            step s {{ A {{ let on = true; let mut v = 0u8; let mut w = 0u8; let mut xs = [0u8; 4];
                let mut p = Pair {{ a: 0, b: 0 }}; {body} }} {sends} }}
            step t {{ A {{ let done = true; }} }} }}"
    )
}

#[test]
fn k2_a_value_depends_on_all_its_operands() {
    let unmasked = [
        "K ^ K",
        "K == 1",
        "!(K == 1)",
        "on || K == 1",
        "~K",
        "[K, 1]",
        "[K; 3]",
        "[K, 1][1]",
        "Pair { a: K, b: 1 }",
        "Pair { a: K, b: 1 }.b",
        "long(1, K)",
        "select(K == 1, 1u8, 2u8)",
        "K as u16",
        "len([K; 3])",
        "Opt::Some(K)",
        "match Opt::Some(c) { Opt::Some(x) => K, Opt::None => 0u8 }",
        "match Opt::Some(c) { Opt::Some(k) => k, Opt::None => K }",
        "or(Opt::Some(c), K)",
    ];
    let copies = ["K", "id(K)", "first(K, 1)", "twice(K, 1)", "shown(K)"];
    let declared = [
        "hidden(1)",
        "hidden(c) ^ 1",
        "key()",
        "key().id",
        "name(key())",
        "[key().id, 1]",
    ];
    for value in unmasked.into_iter().chain(copies).chain(declared) {
        let binding = |of: &str| format!("let r = {};", value.replace('K', of));
        let (secret, nonce) = (binding("k"), binding("n"));
        only_unified(&mixed(&secret, "A -> B: r;"), false, &[("M0501", "r")]);
        only_unified(&mixed(&secret, "reveal A -> B: r;"), true, &[]);
        only_unified(&mixed(&nonce, "A -> B: r;"), false, &[("M0501", "r")]);
        let revealed = mixed(&nonce, "reveal A -> B: r;");
        if unmasked.contains(&value) {
            only_unified(&revealed, false, &[("M0503", "r")]);
        } else {
            only_unified(&revealed, true, &[]);
        }
    }
    for value in [
        "c",
        "c ^ 1",
        "[c, 1]",
        "first(1, k)",
        "twice(c, k)",
        "long(1, c)",
        "c == 1",
        "match Opt::Some(c) { Opt::Some(k) => k ^ 1, Opt::None => 0u8 }",
        "match Opt::Some(c) { Opt::Some(n) => id(n), Opt::None => c }",
        "open(Opt::Some(c))",
        "or(Opt::Some(c), 2)",
    ] {
        only_unified(
            &mixed(&format!("let r = {value};"), "A -> B: r;"),
            true,
            &[],
        );
    }
}

#[test]
fn e9_a_computation_on_a_received_secret_field_needs_a_release() {
    let program = |body: &str, send: &str| {
        format!(
            "struct Key {{ bytes: secret [u8; 2], id: u8 }}
            fn name(key: Key) -> u8 {{ return key.id; }}
            fn same(a: Key, b: Key) -> bool {{ return a == b; }}
            protocol P {{ role A {{ secret x = random([u8; 2]); }} role B {{}} role C {{}}
                step s {{ A {{ let v = Key {{ bytes: x, id: 3 }};
                        let u = Key {{ bytes: [1, 2], id: 3 }}; }}
                    reveal A -> B: v; reveal A -> B: u; B {{ {body} }} {send} }} }}"
        )
    };
    for body in [
        "let mut z = v; z.id = select(v == u, 1u8, 2u8);",
        "let mut z = v; z.id = v.bytes[0];",
        "let mut z = [u, u]; z[0] = v; z[1].id = select(z[0] == u, 1u8, 2u8);",
        "let z = v == v;",
        "let z = same(v, u);",
        "let z = v.bytes;",
        "let z = [v, u];",
    ] {
        only_unified(&program(body, "B -> C: z;"), false, &[("M0501", "z")]);
        only_unified(&program(body, "reveal B -> C: z;"), true, &[]);
    }
    for body in [
        "let z = v;",
        "let mut z = v; z = u;",
        "let z = v.id;",
        "let z = name(v);",
    ] {
        only_unified(&program(body, "B -> C: z;"), true, &[]);
    }
    only_unified(&program("assert v == u;", "B -> C: v;"), true, &[]);
}

#[test]
fn k2_a_match_depends_on_its_subject_and_every_arm() {
    let codes = |source: &str| match load(source) {
        Ok(program) => {
            let refused = program.direct().expect_err(source);
            assert!(
                refused.iter().all(|d| codes::is_secrecy(d.code)),
                "{source}: {refused:?}"
            );
            Vec::new()
        }
        Err(errors) => (errors.iter()).map(|d| d.code).collect(),
    };
    let program = |body: &str, send: &str| {
        mixed(body, send)
            .replace("protocol P {", "protocol P { group G = Ristretto255;")
            .replace("role A {", "role A { secret q = random(Scalar);")
    };
    for (body, value) in [
        (
            "let r = match Opt::Some(K) { Opt::Some(x) => x, Opt::None => 0u8 };",
            "r",
        ),
        (
            "let r = match Opt::Some(K) { Opt::Some(x) => 1u8, Opt::None => 0u8 };",
            "r",
        ),
        ("let r = open(Opt::Some(K));", "r"),
        (
            "let r = match Opt::Some(K) { Opt::Some(x) => match Opt::Some(x) {
            Opt::Some(y) => id(y), Opt::None => 0u8 }, Opt::None => 0u8 };",
            "r",
        ),
        (
            "v = match Opt::Some(K) { Opt::Some(x) => x, Opt::None => 0u8 };",
            "v",
        ),
        (
            "xs[match Opt::Some(K) { Opt::Some(x) => 1u64, Opt::None => 0u64 }] = 1;",
            "xs",
        ),
        (
            "if on { let o = Opt::Some(K); w = match o { Opt::Some(x) => 1u8, Opt::None => 0u8 }; }",
            "w",
        ),
    ] {
        let send = format!("A -> B: {value};");
        for (of, released) in [("k", None), ("n", Some("M0503"))] {
            let body = body.replace('K', of);
            assert_eq!(codes(&program(&body, &send)), ["M0501"], "{body}");
            let revealed = codes(&program(&body, &format!("reveal {send}")));
            assert_eq!(revealed, Vec::from_iter(released), "{body}");
        }
    }
    for (arm, expected) in [
        ("x * G == G", &["M0506", "M0501"][..]),
        ("x == 1", &["M0501"]),
        ("true", &["M0501"]),
    ] {
        let body = format!(
            "let r = match Option::Some(q) {{ Option::Some(x) => {arm}, Option::None => true }};"
        );
        assert_eq!(codes(&program(&body, "A -> B: r;")), expected, "{body}");
    }
    let body =
        "let r = match Option::Some(c) { Option::Some(x) => q * G == G, Option::None => true };";
    only_unified(&program(body, "A -> B: r;"), true, &[]);
}

#[test]
fn e3_a_product_with_a_labelled_scalar_is_public() {
    for block in [
        "let P = select(hidden(), one, 2 * one) * G;",
        "let q = select(hidden(), one, 2 * one); let P = q * G;",
        "let P = B + select(hidden(), one, 2 * one) * G;",
    ] {
        let source =
            alice("", block, "Alice -> Bob: P;") + "fn hidden() -> secret bool { return true; }";
        let (accepted, found) = found(&source);
        let codes: Vec<_> = found.iter().map(|(code, _)| *code).collect();
        assert_eq!((accepted, codes), (true, vec!["M0506"]), "{source}");
    }
}

#[test]
fn k2_an_instance_of_a_generic_function_is_judged_as_its_body() {
    let program = |value: &str, send: &str| {
        format!(
            "struct Two<T> {{ a: T, b: T }}
            fn left<T>(p: Two<T>) -> T {{ return p.a; }}
            fn same<T>(x: T) -> T {{ return x; }}
            fn pad<T, const N: nat>(x: T) -> [T; N] {{ return [x; N]; }}
            protocol P {{ role A {{ secret k = random(u8); nonce n = random(u8);
                let c = random(u8); }} role B {{}}
                step s {{ A {{ let r = {value}; }} {send} }} }}"
        )
    };
    for (value, revealed) in [
        ("same(k)", None),
        ("same(n)", None),
        ("left(Two { a: 1u8, b: k })", None),
        ("pad::<u8, 3>(k)", None),
        ("pad::<u8, 3>(n)", Some(("M0503", "r"))),
    ] {
        only_unified(&program(value, "A -> B: r;"), false, &[("M0501", "r")]);
        let source = program(value, "reveal A -> B: r;");
        only_unified(&source, revealed.is_none(), revealed.as_slice());
    }
    for value in ["same(c)", "pad::<u8, 3>(c)"] {
        only_unified(&program(value, "A -> B: r;"), true, &[]);
    }
}

#[test]
fn k2_a_variable_depends_on_everything_it_is_ever_assigned() {
    for (body, sent) in [
        ("v = k;", "v"),
        ("v = k; v = 0;", "v"),
        ("w = k; v = w;", "v"),
        ("xs[1] = k;", "xs"),
        ("xs[1] = k; v = xs[0];", "v"),
        ("p.b = k; v = p.a;", "v"),
        ("{ let mut t = 1u8; t = k; let u = t; v = u; }", "v"),
        ("{ let k = k; v = k; }", "v"),
        ("for i in 0..4 { v = w; w = k; }", "v"),
        ("for i in 0..4 { v = w; w = xs[0]; xs[1] = k; }", "v"),
        (
            "for i in 0..2 { let mut a = 0u8; for j in 0..2 { v = a; a = k; } }",
            "v",
        ),
        ("let r = v; v = k;", "r"),
    ] {
        only_unified(
            &mixed(body, &format!("A -> B: {sent};")),
            false,
            &[("M0501", sent)],
        );
        only_unified(&mixed(body, &format!("reveal A -> B: {sent};")), true, &[]);
        let nonce = body.replace("= k;", "= n;");
        let source = mixed(&nonce, &format!("reveal A -> B: {sent};"));
        only_unified(&source, false, &[("M0503", sent)]);
    }
    for body in [
        "v = v ^ first(1, k);",
        "v = v ^ twice(c, n); for i in 0..2 { v = first(v, k); }",
        "w = k; v = 7;",
        "p.b = k; { let k = 3u8; v = k; }",
        "if on { w = k; } v = c;",
    ] {
        only_unified(&mixed(body, "A -> B: v;"), true, &[]);
    }
}

#[test]
fn k2_a_later_assignment_counts_before_it_happens() {
    let later = |value: &str, send: &str| mixed("", &format!("{send} A {{ {value} }}"));
    let send = "A -> B: v;";
    only_unified(&later("v = k;", send), false, &[("M0501", "v")]);
    only_unified(
        &later("secret y = random(u8); v = y;", send),
        false,
        &[("M0501", "v")],
    );
    only_unified(&later("v = hidden(1);", send), false, &[("M0501", "v")]);
    only_unified(&later("let y = random(u8); v = y;", send), true, &[]);
    let reveal = "reveal A -> B: v;";
    only_unified(&later("secret y = random(u8); v = y;", reveal), true, &[]);
    only_unified(
        &later("nonce y = random(u8); v = y;", reveal),
        false,
        &[("M0503", "v")],
    );
}

#[test]
fn k2_a_name_of_the_engine_is_an_ordinary_name() {
    let renamed = |names: &[(&str, &str)]| {
        let source = SCREEN.replace("reveal ", "");
        (names.iter()).fold(source, |source, (from, to)| source.replace(from, to))
    };
    for names in [
        &[("secret x", "secret String"), ("(x ==", "(String ==")][..],
        &[("Client", "Counter")],
        &[("Client", "Counter"), ("report", "Counter")],
        &[("report", "Server")],
        &[("report", "String")],
        &[("group G", "group Counter")],
    ] {
        let source = renamed(names);
        only_unified(&source, false, &[("M0501", "other")]);
        let errors = load(&source).unwrap_err();
        assert!(!errors[0].message.contains('$'), "{errors:?}");
    }
    let source = SCREEN
        .replace("x = random", "String = random")
        .replace("(x ==", "(String ==");
    let source = source.replace("let other", "let s = k + String; let other");
    let source = source.replace(
        "reveal Client -> Server: other;",
        "Client -> Server: String;",
    );
    let errors = load(&source.replace("assert other;", "")).unwrap_err();
    assert_eq!(
        errors[0].message,
        "secret `String` cannot be sent without `reveal`"
    );
}

fn without_spans(protocol: &Protocol) -> String {
    let text = format!("{protocol:#?}");
    let mut kept = String::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line.ends_with("Span {") {
            lines.by_ref().take(3).for_each(drop);
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

#[test]
fn the_engine_input_is_the_legacy_protocol() {
    let sources = [
        alice(
            "let c = x;",
            "let s = k + x; let p = -B - G * x + 2 * B; let same = p != B; let d = inv(-x);
                assert p == p; assert same == true; let Q = B * (x + -one); secret z = s - 0;",
            "Alice -> Bob: s; Bob { let P = s * G; } reveal Alice -> Carol: x;",
        ),
        "protocol P {
            group G = Ristretto255 encoding ristretto255 hash sha256;
            group Ristretto255 encoding ristretto255 hash sha256;
            group H = Ristretto255 encoding ristretto255 hash sha256;
            role A { knows B.Y; secret x = random(Scalar); public X: Point = x * H; }
            role B { public Y = 3 * G; knows A.X; }
            step s { A { nonce k: Scalar = random(Scalar); let r = k + x; } A -> B: r; }
            step t { B { let ok = r * H == X; } B -> A: ok; }
            verify A { assert ok; assert X != Y; }
            verify B {}
            verify { assert A.x * H == B.X; assert B.ok; }
        }"
        .to_string(),
    ];
    for source in sources {
        let program = load(&source).unwrap_or_else(|d| panic!("{source}: {d:?}"));
        let input = &program.plan().unwrap().engine_input;
        let legacy = legacy_tree(&source);
        assert_eq!(without_spans(input), without_spans(&legacy), "{source}");
    }
}

#[test]
fn a_part_of_a_byte_string_is_judged_as_in_the_legacy_protocol() {
    let bytes = |block: &str, sends: &str| {
        format!(
            r#"protocol P {{
                role A {{ secret s: Bytes<32> = random(Bytes<32>); nonce n = random(Bytes<16>); let r = random(Bytes<4>); }}
                role B {{}}
                step s {{ A {{ let on = true; {block} }} {sends} }}
            }}"#
        )
    };
    let secret = &[("M0501", "x")][..];
    let nonce = &[("M0503", "x")][..];
    for (block, sends, accepted, expected) in [
        ("let x = s[0..1];", "A -> B: x;", false, secret),
        ("let x = s[0..1];", "reveal A -> B: x;", true, &[]),
        ("let x = b\"ab\" ++ s;", "A -> B: x;", false, secret),
        ("let x = (b\"ab\" ++ s)[0..2];", "A -> B: x;", false, secret),
        ("let x = s == s;", "A -> B: x;", false, secret),
        (
            "let y = b\"ab\" ++ r; let x = y[2..4];",
            "A -> B: x;",
            true,
            &[],
        ),
        (
            "let y = b\"ab\"; let x = y ++ y;",
            "reveal A -> B: x;",
            true,
            &[("M0509", "x")],
        ),
        ("let x = n ++ r;", "A -> B: x;", false, secret),
        ("let x = n ++ r;", "reveal A -> B: x;", false, nonce),
        ("let x = n[0..8];", "reveal A -> B: x;", false, nonce),
    ] {
        let source = bytes(block, sends);
        both(&source, accepted, expected);
        if let Ok(program) = load(&source) {
            let input = &program.plan().unwrap().engine_input;
            let legacy = legacy_tree(&source);
            assert_eq!(without_spans(input), without_spans(&legacy), "{source}");
        }
    }
    only_unified(
        &(bytes(
            "let x = tag(s); let y = tag(b\"abcd\");",
            "A -> B: y; A -> B: x;",
        ) + "fn tag(x: Bytes<4>) -> Bytes<2> { return x[0..2]; }")
            .replace("Bytes<32>", "Bytes<4>"),
        false,
        secret,
    );
}

struct Generator(Sha256CtrDrbg);

impl Generator {
    fn pick<'a>(&mut self, options: &[&'a str]) -> &'a str {
        options[self.0.next_u32() as usize % options.len()]
    }

    fn scalar(&mut self, bound: &[String], depth: usize) -> String {
        if depth == 0 {
            let known = ["x", "k", "j", "c", "one", "(k + x)", "(x - j)"];
            let own = bound.iter().map(String::as_str);
            return self
                .pick(&known.into_iter().chain(own).collect::<Vec<_>>())
                .into();
        }
        let (a, b) = (self.scalar(bound, depth - 1), self.scalar(bound, 0));
        match self.0.next_u32() % 7 {
            0 | 1 => format!("({a} + {b})"),
            2 | 3 => format!("({b} - {a})"),
            4 => format!("({a} * {b})"),
            5 => format!("-({a})"),
            _ => a,
        }
    }

    fn block(&mut self) -> String {
        let mut bound = Vec::new();
        let mut block = String::new();
        for id in 0..3 + self.0.next_u32() % 4 {
            let depth = self.0.next_u32() as usize % 5 / 2;
            let value = self.scalar(&bound, depth);
            match self.0.next_u32() % 9 {
                0 => write!(block, "let v{id} = {value} * G;"),
                1 => write!(block, "let v{id} = {value} * B - G * one;"),
                2 => write!(block, "let v{id} = {value} == one * 1;"),
                3 => write!(block, "secret v{id} = {value} + 0 * one;"),
                4 => write!(block, "assert {value} * G != {value} * B;"),
                5 | 6 => write!(block, "let v{id} = k + c * x;"),
                _ => {
                    bound.push(format!("v{id}"));
                    write!(block, "let v{id} = {value} + 0 * one;")
                }
            }
            .unwrap();
        }
        let names: Vec<_> = (0..7).map(|id| format!("v{id}")).collect();
        let held = |name: &&String| block.contains(&format!(" {name} = "));
        let mut sends: Vec<_> = names.iter().filter(held).map(String::as_str).collect();
        sends.push("k");
        let mut actions = String::new();
        for name in sends {
            for role in ["Bob", "Carol"] {
                let reveal = self.pick(&["", "", "", "reveal "]);
                if self.0.next_u32().is_multiple_of(3) {
                    write!(actions, "{reveal}Alice -> {role}: {name};").unwrap();
                }
            }
        }
        alice("", &format!("let c = random(Scalar); {block}"), &actions)
    }
}

#[test]
fn random_protocols_are_judged_as_their_legacy_twins() {
    let mut generator = Generator(Sha256CtrDrbg::new([0x31; 32]));
    let mut seen = std::collections::BTreeMap::new();
    for _ in 0..100 {
        let source = generator.block();
        let (accepted, expected) = legacy(&source);
        let judged = match load(&source) {
            Ok(program) => program.plan().unwrap().warnings.clone(),
            Err(errors) => errors,
        };
        assert_eq!(sites(&source, &judged), expected, "{source}");
        for code in expected
            .iter()
            .map(|(code, _)| *code)
            .chain(accepted.then_some("none"))
        {
            *seen.entry(code).or_insert(0) += 1;
        }
    }
    for code in ["M0501", "M0502", "M0503", "M0506", "M0509", "none"] {
        assert!(seen.get(code).is_some_and(|&n| n > 3), "{code}: {seen:?}");
    }
}

#[test]
fn a_misplaced_draw_belongs_to_the_secrecy_stage() {
    assert!(codes::is_secrecy("M0501") && codes::is_secrecy("M0509"));
    assert!(!codes::is_secrecy("M0405") && !codes::is_secrecy("M0601"));
}

#[test]
fn a_commitment_bound_inside_a_function_is_judged_as_in_the_legacy_language() {
    let protocol = |module: &str, own: &str, call: &str, send: &str| {
        format!(
            "{module} protocol P {{ group G = Ristretto255; {own}
                role Alice {{ secret x = random(Scalar); nonce k = random(Scalar); }}
                role Bob {{}}
                step s {{ Alice {{ let h = {call}; }} {send} }} }}"
        )
    };
    let commit = "fn commit(m: Scalar, r: Scalar) ->";
    let unified = format!("{commit} Bytes<32> {{ let h = hash(\"t\", m, r); return h; }}");
    let old = format!("{commit} Bytes {{ let h = hash(\"t\", m, r); h }}");
    for (call, send, accepted) in [
        ("commit(x, k)", "Alice -> Bob: h;", true),
        ("commit(x, x)", "Alice -> Bob: h;", false),
        ("commit(x, k)", "reveal Alice -> Bob: h;", true),
        ("commit(x, x)", "reveal Alice -> Bob: h;", true),
    ] {
        let (new, old) = (
            protocol(&unified, "", call, send),
            protocol("", &old, call, send),
        );
        let (now, before) = (found(&new), legacy(&old));
        assert_eq!(now, before, "{new}");
        assert_eq!(now.0, accepted, "{new}");
    }
}

#[test]
fn a_hash_of_a_public_product_inside_a_function_keeps_the_hash_warning() {
    let source = |body: &str| {
        format!(
            "fn tag(s: Scalar) -> Bytes<32> {{ {body} }}
            protocol P {{ group G = Ristretto255;
                role Alice {{ secret x = random(Scalar); }}
                role Bob {{}}
                step s {{ Alice {{ let h = tag(x); }} Alice -> Bob: h; }} }}"
        )
    };
    only_unified(&source("return hash(\"t\", s * G);"), true, &[]);
    only_unified(
        &source("let X = s * G; return hash(\"t\", X);"),
        false,
        &[("M0501", "h"), ("M0507", "h")],
    );
}
