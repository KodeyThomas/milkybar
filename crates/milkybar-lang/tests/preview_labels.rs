use milkybar_lang::preview::{self, Loaded};
use milkybar_lang::{Diagnostic, Label, Severity, Span, codes, module, secrecy};
use milkybar_source::Stage;

type Files<'a> = &'a [(&'a str, &'a str)];

fn read(files: Files) -> impl Fn(&str) -> Option<String> {
    move |path| {
        let found = files.iter().find(|(p, _)| *p == path);
        found.map_or_else(|| module::std_file(path), |(_, s)| Some(s.to_string()))
    }
}

fn load(files: Files) -> Loaded {
    preview::check("main.mb", read(files))
}

fn unified(files: Files) -> Vec<Diagnostic> {
    match load(files).checked {
        Ok(checked) => secrecy::check(&checked.audited()),
        Err(errors) => errors,
    }
}

fn codes_of(source: &str) -> Vec<&'static str> {
    (unified(&[("main.mb", source)]).iter())
        .map(|d| d.code)
        .collect()
}

/// Checks the code and the text of every error, which are all in the first file.
fn reports(files: Files, expected: &[(&str, &str)]) {
    let found = unified(files);
    let text = files[0].1;
    let found: Vec<_> = (found.iter())
        .map(|d| (d.code, &text[d.span.start..d.span.end]))
        .collect();
    assert_eq!(found, expected, "{files:?}");
}

const PRIMS: &str = "
fn prim_fmul(m: u256, a: u256, b: u256) -> u256 { return a; }
fn prim_sw_smul_vt(c: u256, k: u256, p: u256) -> u256 { return p; }
fn prim_sha256_block(h: u256, w: u256) -> u256 { return h ^ w; }
";

#[test]
fn each_sink_is_reported_at_its_place() {
    let sinks = [
        (
            "if k == 1u256 { return 1u256; }",
            codes::SECRET_BRANCH,
            "k == 1u256",
        ),
        (
            "for i in 0u64..(k as u64) { }",
            codes::SECRET_BRANCH,
            "(k as u64)",
        ),
        (
            "if k == 1u256 && p == 1u256 { return 1u256; }",
            codes::SECRET_BRANCH,
            "k == 1u256 && p == 1u256",
        ),
        (
            "let b = k == 1u256 || p == 1u256;",
            codes::SECRET_BRANCH,
            "k == 1u256",
        ),
        ("assert(k != 0u256);", codes::SECRET_ASSERT, "(k != 0u256)"),
        (
            "let a = [0u8; 4]; let x = a[k as u64];",
            codes::SECRET_INDEX,
            "k as u64",
        ),
        (
            "let mut a = [0u8; 4]; a[k as u64] = 1u8;",
            codes::SECRET_INDEX,
            "k as u64",
        ),
        ("let x = k / p;", codes::SECRET_DIVISION, "k"),
        ("let x = p % k;", codes::SECRET_DIVISION, "k"),
        ("let x = p << k;", codes::SECRET_SHIFT_OR_ORDER, "k"),
        ("let x = k < p;", codes::SECRET_SHIFT_OR_ORDER, "k < p"),
        (
            "let x = prim_fmul(k, p, p);",
            codes::SECRET_PRECOMPILE,
            "prim_fmul(k, p, p)",
        ),
        (
            "let x = prim_sw_smul_vt(p, k, p);",
            codes::SECRET_PRECOMPILE,
            "prim_sw_smul_vt(p, k, p)",
        ),
        (
            "let x: public u256 = k +% p;",
            codes::SECRET_TO_PUBLIC,
            "k +% p",
        ),
        ("let x = k + p;", codes::SECRET_CHECKED, "k + p"),
        ("let x = p - k;", codes::SECRET_CHECKED, "p - k"),
        ("let x = k * p;", codes::SECRET_CHECKED, "k * p"),
        ("let x = k as u8;", codes::SECRET_CHECKED, "k as u8"),
        (
            "let x = declassify(k < p, \"the order\");",
            codes::SECRET_SHIFT_OR_ORDER,
            "k < p",
        ),
        (
            "let c = checked_add(k, p); if c.ok { return 1u256; }",
            codes::SECRET_BRANCH,
            "c.ok",
        ),
    ];
    for (body, code, site) in sinks {
        let source =
            format!("{PRIMS}fn f(k: secret u256, p: u256) -> u256 {{ {body} return 0u256; }}");
        reports(&[("main.mb", &source)], &[(code, site)]);
    }

    let modules: &[(&str, &[(&str, &str)])] = &[
        (
            "fn f(k: secret u256, p: u256) -> u256 {
                let e = k == p;
                let m = [e, k != p];
                let x = prim_fmul(p, k, k) ^ prim_sha256_block(k, p) ^ (k >> 3u256);
                return (k *% p +% k -% p) ^ ~k ^ (k & p) | x;
            }",
            &[],
        ),
        (
            "fn f(k: secret u256) -> public u8 { return (k == 0u256) as u8; }",
            &[("L0409", "(k == 0u256) as u8")],
        ),
        (
            "fn f(k: u256) -> u256 { if k == 1u256 { return k / 3u256; } return k; }",
            &[],
        ),
        (
            "fn leaf(b: u256) -> u256 { if b == 0u256 { return 1u256; } return b; }
            fn mid(a: u256, b: u256) -> u256 { return leaf(b) +% a; }
            fn top(k: secret u256) -> u256 { return mid(k, 1u256) +% mid(1u256, k); }",
            &[("L0402", "mid(1u256, k)")],
        ),
        (
            "fn sel(a: u256, b: u256) -> u256 { return a ^ b; }
            fn f(k: secret u256, p: u256) -> u256 {
                if sel(p, 1u256) == 0u256 { return 0u256; }
                if sel(k, p) == 0u256 { return 1u256; }
                return 2u256;
            }",
            &[("L0401", "sel(k, p) == 0u256")],
        ),
        (
            "fn f(k: secret u256, p: u256) -> public u256 {
                if declassify(k == 0u256, \"the zero key is rejected\") { return 0u256; }
                let q = declassify(p +% 7u256, \"a parameter\") ^ declassify(7u256, \"public\");
                return declassify(k ^ q, \"test\");
            }",
            &[("L0412", "declassify(7u256, \"public\")")],
        ),
        (
            "fn f(k: secret u256) -> public u256 { return k; }",
            &[("L0409", "k")],
        ),
        (
            "fn s() -> secret u256 { return 1u256; }
            fn f() -> u256 { if s() == 1u256 { return 1u256; } return 0u256; }",
            &[("L0401", "s() == 1u256")],
        ),
        (
            "fn f(o: Out) -> u256 { if o.outbox == 0u256 { return 1u256; } if o.state == 0u256 { return 2u256; } return 0u256; }",
            &[("L0401", "o.state == 0u256")],
        ),
        (
            "fn f(k: secret u256) -> Out { return Out { state: k, outbox: k }; }",
            &[("L0409", "k")],
        ),
        (
            "fn f(k: secret u256, o: Out) -> Out { let mut p = o; p.outbox = k; return p; }",
            &[("L0409", "k")],
        ),
        (
            "fn f(k: secret u256, o: Out) -> Out { let mut p = o; p.state = k; return p; }",
            &[],
        ),
        (
            "fn f(k: secret u256) -> u256 { let mut x: public u256 = 0u256; x = k; return 0u256; }",
            &[("L0409", "k")],
        ),
        (
            "fn g(x: public u256) -> u256 { return x; } fn f(k: secret u256) -> u256 { return g(k); }",
            &[("L0402", "g(k)")],
        ),
        (
            "fn f(a: secret u256, b: secret u256) -> u256 {
                if a >= 7u256 || b >= 7u256 { return 1u256; }
                return 0u256;
            }",
            &[("L0401", "a >= 7u256 || b >= 7u256")],
        ),
        (
            "fn f(k: secret u64, p: u64) -> secret u64 {
                let c = checked_mul(k, p);
                return saturating_add(c.v, k) +% saturating_sub(p, k);
            }
            fn g(k: secret u64) -> public bool { return checked_add(k, 1u64).ok; }",
            &[("L0409", "checked_add(k, 1u64).ok")],
        ),
        (
            "field Fe = 17; fn f(k: secret Fe, p: Fe) -> secret Fe { return p / k; }",
            &[("L0427", "k")],
        ),
        (
            "field Fe = 17; fn f(k: secret Fe) -> secret Fe { return inv(k); }",
            &[("L0427", "k")],
        ),
        (
            "field Fe = 17; fn f(k: secret Fe, p: Fe) -> secret Fe {
                let t = try_inv(k); let s = sqrt(k);
                return k / p + k * k - pow(k, 3u256) + select(t.ok, k, s.v) + -k;
            }",
            &[],
        ),
    ];
    for (source, expected) in modules {
        let source =
            format!("{PRIMS}struct Out {{ state: secret u256, outbox: public u256 }}\n{source}");
        reports(&[("main.mb", &source)], expected);
    }
}

#[test]
fn a_misplaced_label_or_reason_is_reported_at_its_place() {
    for (source, site) in [
        ("fn f(x: secret public u8) -> u8 { return x; }", "x"),
        (
            "fn f(x: secret [public u8; 2]) -> u8 { return x[0u64]; }",
            "x",
        ),
        (
            "fn f(x: [public [secret u8; 2]; 2]) -> u8 { return 0u8; }",
            "x",
        ),
        ("const C: secret u8 = 1u8;", "C"),
        ("const C: [public u8; 2] = [1u8; 2];", "C"),
        ("table T: secret [u8; 2] = [1u8; 2];", "T"),
        (
            "fn f(x: u16) -> u8 { return x as secret u8; }",
            "x as secret u8",
        ),
        ("fn f(x: Checked<secret u64>) -> u8 { return 0u8; }", "x"),
        (
            "fn f() -> u8 { let x: secret [public u8; 2] = [1u8; 2]; return 0u8; }",
            "let x: secret [public u8; 2] = [1u8; 2];",
        ),
        ("struct S { x: secret [public u8; 2] }", "x"),
        ("fn f() -> secret () { return; }", "f"),
    ] {
        reports(&[("main.mb", source)], &[(codes::QUALIFIER, site)]);
    }
    let twice = "fn f(x: u16) -> u8 { return x as public secret u8; }";
    let label = (codes::QUALIFIER, "x as public secret u8");
    reports(&[("main.mb", twice)], &[label; 2]);
    for (reason, site) in [
        ("x", ")"),
        ("x, \"\"", "\"\""),
        ("x, 7u8", "7u8"),
        ("x, x", "x"),
    ] {
        let source = format!("fn f(x: u8) -> u8 {{ return declassify({reason}); }}");
        reports(&[("main.mb", &source)], &[(codes::DECLASSIFY_REASON, site)]);
    }
    let constant = "const C: u8 = declassify(1u8, \"r\");";
    let release = "declassify(1u8, \"r\")";
    reports(&[("main.mb", constant)], &[(codes::NOT_CONSTANT, release)]);
    let statement = "fn f(x: u8) -> u8 { declassify(x, \"r\"); return x; }";
    let release = "declassify(x, \"r\")";
    reports(&[("main.mb", statement)], &[(codes::NO_EFFECT, release)]);
    for arguments in ["", "x, \"r\", x", "x, \"r\","] {
        let source = format!("fn f(x: u8) -> u8 {{ return declassify({arguments}); }}");
        assert_eq!(codes_of(&source), [codes::SYNTAX], "{arguments}");
    }
    let escape = "fn f(x: u8) -> u8 { return declassify(x, \"a\\n\"); }";
    assert_eq!(codes_of(escape), [codes::BAD_ESCAPE]);
}

#[test]
fn c90_a_label_in_every_position_reaches_the_program() {
    let source = "struct secret { public: secret u8, tail: [public u8; 2] }
        fn f(secret: secret u8, open: public [u8; 2], plain: u8) -> [secret u8; 2] {
            let public: public [u8; 2] = open;
            let mut k: secret u8 = plain;
            k = secret;
            return [k, public[0]];
        }
        fn g(public: secret) -> u8 { return public.tail[1]; }";
    let loaded = load(&[("main.mb", source)]);
    let program = loaded.checked.unwrap().program;
    let [secret, public] = [Some(Label::Secret), Some(Label::Public)];
    assert_eq!(program.structs[0].labels, [secret, public]);
    assert_eq!(program.funcs[0].labels.params, [secret, public, None]);
    assert_eq!(program.funcs[0].labels.ret, secret);
    assert_eq!(program.funcs[1].labels.params, [None]);
    assert_eq!(secrecy::check(&program), []);
}

#[test]
fn e9_each_position_enforces_its_label() {
    let cases = [
        ("let x: secret u8 = 1; if x == 1 { }", "L0401"),
        ("let x: [secret u8; 2] = [1; 2]; if x[0] == 1 { }", "L0401"),
        ("let x: public u8 = k;", "L0409"),
        ("let mut x: public u8 = 1; x = k;", "L0409"),
        ("let mut x: public u8 = 1; { let x = 2u8; } x = k;", "L0409"),
        ("if needs(1) == made() { }", "L0401"),
        ("let x = needs(k);", "L0402"),
        (
            "let s = S { hidden: 1, open: 2, plain: 3 }; if s.hidden == 1 { }",
            "L0401",
        ),
        ("let s = S { hidden: 1, open: k, plain: 3 };", "L0409"),
        (
            "let mut s = S { hidden: 1, open: 2, plain: 3 }; s.open = k;",
            "L0409",
        ),
        (
            "let s = S { hidden: 1, open: 2, plain: k }; if s.plain == 1 { }",
            "L0401",
        ),
        (
            "let s = [S { hidden: 1, open: 2, plain: 3 }; 2]; if s[1].hidden == 1 { }",
            "L0401",
        ),
    ];
    let module = |body: &str| {
        format!(
            "struct S {{ hidden: secret u8, open: public u8, plain: u8 }}
            fn made() -> secret u8 {{ return 1; }}
            fn needs(x: public u8) -> u8 {{ return x; }}
            fn f(k: secret u8, p: u8) {{ {body} }}"
        )
    };
    for (body, code) in cases {
        assert_eq!(codes_of(&module(body)), [code], "{body}");
    }
    for body in [
        "let s = S { hidden: k, open: 2, plain: 3 }; if s.open == 1 && s.plain == 2 { }",
        "let a = [k; 3]; if len(a) == 3 && target_isa() == 2 { }",
        "if needs(p) == 1 { }",
    ] {
        assert_eq!(codes_of(&module(body)), [""; 0], "{body}");
    }
}

#[test]
fn c92_labels_follow_fields_elements_and_loops() {
    let module =
        |body: &str| format!("struct P {{ a: u8, b: u8 }} fn f(k: secret u8) {{ {body} }}");
    let cases: [(&str, &[&str]); 5] = [
        (
            "let mut p = P { a: 1, b: 2 }; p.a = k; if p.b == 2 { }",
            &[],
        ),
        (
            "let mut p = P { a: 1, b: 2 }; p.a = k; if p.a == 2 { }",
            &["L0401"],
        ),
        (
            "let mut a = [1u8, 2]; a[0] = k; if a[1] == 2 { }",
            &["L0401"],
        ),
        (
            "let mut x = 0u8; for i in 0..2 { if x == 1 { } x = k; }",
            &["L0401"],
        ),
        ("let mut x = k; x = 1; if x == 1 { }", &["L0401"]),
    ];
    for (body, expected) in cases {
        assert_eq!(codes_of(&module(body)), expected, "{body}");
    }
}

#[test]
fn e10_the_comparison_and_each_change_to_it() {
    let same = "fn helper(x: u8) -> u8 { if x == 1u8 { return 1u8; } return x; }
        fn same(a: secret [u8; 32], b: [u8; 32]) -> public bool {
            let mut diff = 0u8;
            for i in 0u64..32u64 {
                diff = diff | (a[i] ^ b[i]);
            }
            return declassify(diff == 0u8, \"the receiver reports the comparison\");
        }";
    let audit = secrecy::audit(&load(&[("main.mb", same)]).checked.unwrap().program);
    assert_eq!(audit.diagnostics, []);
    assert_eq!(audit.declassified.len(), 1);
    let released = "declassify(diff == 0u8, \"the receiver reports the comparison\")";
    let (body, both_sides) = ("diff = diff | (a[i] ^ b[i]);", "(a[i] ^ b[i])");
    for (from, to, code, site) in [
        (released, "diff == 0u8", "L0409", "diff == 0u8"),
        (
            body,
            "if a[i] != b[i] { return false; }",
            "L0401",
            "a[i] != b[i]",
        ),
        (both_sides, "b[a[0u64]]", "L0403", "a[0u64]"),
        ("diff == 0u8", "diff < 1u8", "L0405", "diff < 1u8"),
        (both_sides, "helper(a[0u64])", "L0402", "helper(a[0u64])"),
    ] {
        let source = same.replacen(from, to, 1);
        let mut found = unified(&[("main.mb", &source)]);
        found.retain(|d| d.code != codes::DECLASSIFY_PUBLIC);
        let [error] = found.as_slice() else {
            panic!("{to}: {found:?}");
        };
        assert_eq!(error.code, code, "{error:?}");
        assert_eq!(&source[error.span.start..error.span.end], site, "{error:?}");
    }
}

#[test]
fn c93_a_release_covers_its_result_only() {
    let module = |body: &str| {
        format!("struct S {{ hidden: secret u8, open: u8 }} fn f(s: S, k: secret u8) {{ {body} }}")
    };
    let cases: [(&str, &[&str]); 6] = [
        (
            "let t = declassify(s, \"r\"); if t.hidden == 1 { }",
            &["L0401"],
        ),
        ("if declassify(s, \"r\").hidden == 1 { }", &["L0401"]),
        (
            "if declassify(s, \"r\") == declassify(s, \"r\") { }",
            &["L0401"],
        ),
        ("if declassify(s.hidden, \"r\") == 1 { }", &[]),
        (
            "let t = declassify(k, \"r\"); if t == 1 { } if k == 1 { }",
            &["L0401"],
        ),
        ("let t = declassify(1u8, \"r\");", &["L0412"]),
    ];
    for (body, expected) in cases {
        assert_eq!(codes_of(&module(body)), expected, "{body}");
    }
}

const SHARED: &str = "pub struct Key { bytes: secret [u8; 2], id: public u8, note: u8 }
    pub fn key() -> Key { return Key { bytes: [1; 2], id: 3, note: 4 }; }
    pub fn made() -> secret u8 { return 1; }
    pub fn open(x: public u8) -> u8 { return x; }
    pub fn branch(x: u8) -> u8 { if x == 1 { return 2; } return x; }
    pub fn plain(x: u8) -> u8 { return x; }
    pub fn release(x: secret u8) -> public u8 { return declassify(x, \"shared reason\"); }";

#[test]
fn c91_c94_labels_cross_an_import() {
    let cases: [(&str, &[(&str, &str)]); 14] = [
        ("if s::made() == 1 { }", &[("L0401", "s::made() == 1")]),
        ("let x = s::open(k);", &[("L0402", "s::open(k)")]),
        ("let x = s::branch(k);", &[("L0402", "s::branch(k)")]),
        ("if s::plain(k) == 1 { }", &[("L0401", "s::plain(k) == 1")]),
        ("if s::plain(1) == 1 { }", &[]),
        ("if s::release(k) == 1 { }", &[]),
        (
            "if s::key().bytes[0] == 1 { }",
            &[("L0401", "s::key().bytes[0] == 1")],
        ),
        (
            "let v = s::key(); if v.bytes[0] == 1 { }",
            &[("L0401", "v.bytes[0] == 1")],
        ),
        (
            "let v = [s::key(); 2]; if v[1].bytes[0] == 1 { }",
            &[("L0401", "v[1].bytes[0] == 1")],
        ),
        ("let v = s::key(); if v.id == 1 && v.note == 1 { }", &[]),
        (
            "let v = s::Key { bytes: [k; 2], id: k, note: 1 };",
            &[("L0409", "k")],
        ),
        ("let v = s::Key { bytes: [k; 2], id: 1, note: 1 };", &[]),
        ("let mut v = s::key(); v.id = k;", &[("L0409", "k")]),
        (
            "let v: secret s::Key = s::key(); if v.note == 1 { }",
            &[("L0401", "v.note == 1")],
        ),
    ];
    for (body, expected) in cases {
        let main =
            format!("import \"shared.mb\" as s;\nfn f(k: secret u8) -> u8 {{ {body} return 0; }}");
        let files = [("main.mb", main.as_str()), ("shared.mb", SHARED)];
        reports(&files, expected);
    }

    let prims = |body: &str| {
        format!(
            "import \"std/prims.mb\" as p;
fn f(k: secret u256) -> u256 {{
    let c = p::PrimCurve {{ p: 7u256, a: 0u256, b: 7u256 }};
    let g = p::PrimSw {{ x: 1u256, y: 2u256, z: 1u256 }};
    return {body};
}}"
        )
    };
    let cases: [(&str, &[(&str, &str)]); 3] = [
        (
            "p::prim_sw_smul_vt(c, k, g).p.x",
            &[("L0407", "p::prim_sw_smul_vt(c, k, g)")],
        ),
        (
            "p::prim_fmul(k, 1u256, 1u256).v",
            &[("L0407", "p::prim_fmul(k, 1u256, 1u256)")],
        ),
        ("p::prim_sw_smul(c, k, g).p.x", &[]),
    ];
    for (body, expected) in cases {
        reports(&[("main.mb", &prims(body))], expected);
    }
}

#[test]
fn c91_every_sink_is_reported_directly_and_through_an_imported_function() {
    let sinks = [
        ("u8", "if k == 1 { }", "L0401", "k == 1"),
        ("u8", "let x = k == 1 && q == 1;", "L0401", "k == 1"),
        ("u8", "let x = k == 1 || q == 1;", "L0401", "k == 1"),
        ("u64", "for i in 0..k { }", "L0401", "k"),
        ("u64", "for i in k..4 { }", "L0401", "k"),
        (
            "E",
            "let x = match k { E::A => 1u8, E::B => 2 };",
            "L0401",
            "k",
        ),
        ("u8", "assert k == 1;", "L0408", "k == 1"),
        ("u64", "let a = [0u8; 4]; let x = a[k];", "L0403", "k"),
        ("u64", "let mut a = [0u8; 4]; a[k] = 1;", "L0403", "k"),
        (
            "u64",
            "let b: bytes = b\"ab\"; let x = len(b[0..k]);",
            "L0403",
            "k",
        ),
        (
            "u64",
            "let b: bytes = b\"ab\"; let x = len(b[k..2]);",
            "L0403",
            "k",
        ),
        ("Vec<u8, 2>", "let x = k[0];", "L0403", "k"),
        ("Vec<u8, 2>", "let mut v = k; v[0] = 1;", "L0403", "0"),
        ("u8", "let x = k / q;", "L0404", "k"),
        ("u8", "let x = q / k;", "L0404", "k"),
        ("u8", "let x = k % q;", "L0404", "k"),
        ("u8", "let x = q % k;", "L0404", "k"),
        ("F", "let x = q / k;", "L0427", "k"),
        ("F", "let x = inv(k);", "L0427", "k"),
        ("u8", "let x = q << k;", "L0405", "k"),
        ("u8", "let x = q >> k;", "L0405", "k"),
        ("u8", "let x = k < q;", "L0405", "k < q"),
        ("u8", "let x = q >= k;", "L0405", "q >= k"),
        ("u8", "let x = k <= q;", "L0405", "k <= q"),
        ("u8", "let x = q > k;", "L0405", "q > k"),
        ("bytes", "let x = k == q;", "L0406", "k == q"),
        ("bytes", "let x = q != k;", "L0406", "q != k"),
        ("S", "let x = k == q;", "L0406", "k == q"),
        ("u8", "let x = k + q;", "L0422", "k + q"),
        ("u8", "let x = q - k;", "L0422", "q - k"),
        ("u8", "let x = k * q;", "L0422", "k * q"),
        ("i8", "let x = -k;", "L0422", "-k"),
        ("u16", "let x = k as u8;", "L0422", "k as u8"),
        (
            "u256",
            "let x = p::prim_fmul(k, q, q);",
            "L0407",
            "p::prim_fmul(k, q, q)",
        ),
        (
            "u256",
            "let c = p::PrimCurve { p: k, a: q, b: q }; let g = p::PrimSw { x: q, y: q, z: q };
             let x = p::prim_sw_smul(c, q, g);",
            "L0407",
            "p::prim_sw_smul(c, q, g)",
        ),
        (
            "u256",
            "let c = p::PrimCurve { p: q, a: q, b: q }; let g = p::PrimSw { x: q, y: q, z: q };
             let x = p::prim_sw_smul_vt(c, k, g);",
            "L0407",
            "p::prim_sw_smul_vt(c, k, g)",
        ),
        ("u8", "let x: public u8 = k;", "L0409", "k"),
        ("u8", "let mut x: public u8 = q; x = k;", "L0409", "k"),
        ("u8", "let x = R { id: k };", "L0409", "k"),
        ("u8", "let mut x = R { id: q }; x.id = k;", "L0409", "k"),
        ("u8", "return k;", "L0409", "k"),
    ];
    for (ty, body, code, site) in sinks {
        let span_in = |source: &str| {
            let start = source.rfind(body).unwrap() + body.rfind(site).unwrap();
            Span::new(start, start + site.len())
        };
        let items = "import \"std/prims.mb\" as p; pub field F = 17; pub enum E { A, B }
            pub struct S { tag: bytes, n: u8 } pub struct R { id: public u8 }";
        let result = if body.starts_with("return") {
            " -> public u8"
        } else {
            ""
        };
        let direct = format!("{items} fn sink(k: secret {ty}, q: {ty}){result} {{ {body} }}");
        let found = unified(&[("main.mb", &direct)]);
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert_eq!(found[0].code, code, "{body}: {found:?}");
        assert_eq!(found[0].span, span_in(&direct), "{body}: {found:?}");

        let library = format!("{items} pub fn sink(k: {ty}, q: {ty}){result} {{ {body} }}");
        let own = if ["E", "F", "S"].contains(&ty) {
            format!("lib::{ty}")
        } else {
            ty.to_string()
        };
        let root = format!(
            "import \"lib.mb\" as lib; fn f(k: secret {own}, q: {own}) {{ lib::sink(k, q); }}"
        );
        let found = unified(&[("main.mb", &root), ("lib.mb", &library)]);
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert_eq!(found[0].code, codes::SECRET_IN_CALLEE, "{body}: {found:?}");
        let call = found[0].span;
        assert_eq!(&root[call.start..call.end], "lib::sink(k, q)", "{body}");
        let related: Vec<_> = found[0].notes.iter().filter_map(|(_, at)| *at).collect();
        let (library_start, sink) = (root.len() + 1, span_in(&library));
        let sink = Span::new(library_start + sink.start, library_start + sink.end);
        assert_eq!(related, [sink], "{body}: {found:?}");

        let public = root.replacen("k: secret ", "k: ", 1);
        let found = unified(&[("main.mb", &public), ("lib.mb", &library)]);
        assert_eq!(found, [], "{body}");
    }
}

#[test]
fn e10_every_function_test_and_property_is_checked() {
    let leak = "let made: secret u8 = 1; if made == 1 { }";
    for item in [
        format!("fn unused() {{ {leak} }}"),
        format!("pub fn unused() {{ {leak} }}"),
        format!("test \"t\" {{ {leak} assert true; }}"),
        format!("property p(x: bool) {{ {{ {leak} }} assert x || !x; }}"),
    ] {
        assert_eq!(codes_of(&item), ["L0401"], "{item}");
        let root = "import \"lib.mb\" as lib; fn f() { }";
        let files = [("main.mb", root), ("lib.mb", item.as_str())];
        let found = unified(&files);
        assert_eq!(found.len(), 1, "{item}: {found:?}");
        let source = root.len() + 1 + item.find("made == 1").unwrap();
        assert_eq!((found[0].code, found[0].span.start), ("L0401", source));
        let checked = load(&files).checked.unwrap();
        assert!(checked.program.tests.is_empty() && checked.properties.is_empty());
    }
}

#[test]
fn e11_the_audit_finds_the_sites_of_every_module() {
    let library = "pub fn release(x: secret u8) -> u8 { return declassify(x, \"called\"); }
        fn unused(x: secret u8) -> u8 { return declassify(x, \"never called\"); }
        test \"t\" { let x: secret u8 = 1; assert declassify(x == 1, \"imported test\"); }
        property p(x: u8) { assert declassify(x == x, \"imported property\"); }";
    let root = "import \"lib.mb\" as lib;
        fn f(k: secret u8) -> u8 { return lib::release(k); }
        test \"t\" { let x: secret u8 = 1; assert declassify(x == 1, \"root test\"); }
        property p(x: u8) { assert declassify(x == x, \"root property\"); }";
    let checked = load(&[("main.mb", root), ("lib.mb", library)]).checked;
    let audit = secrecy::audit(&checked.unwrap().audited());
    let reasons: Vec<_> = audit
        .declassified
        .iter()
        .map(|d| d.reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "root test",
            "root property",
            "called",
            "never called",
            "imported test",
            "imported property"
        ]
    );
    assert_eq!(audit.diagnostics, []);
}

type Parameter = (&'static str, &'static str);
type Keyed = (
    &'static str,
    &'static str,
    &'static [Parameter],
    &'static str,
);

const KEY: Parameter = ("key", "secret [u8; 32]");
const NONCE: Parameter = ("nonce", "[u8; 12]");

/// The functions of the library whose result is secret for every caller: the module, the name, the
/// parameters, and the part of the result that depends on the key.
const KEYED: [Keyed; 13] = [
    ("sha256", "sha256_hmac32_1", &[KEY, ("a", "[u8; 32]")], ""),
    (
        "sha256",
        "sha256_hmac32_2",
        &[KEY, ("a", "[u8; 32]"), ("sep", "u8")],
        "",
    ),
    (
        "sha256",
        "sha256_hmac32_4",
        &[
            KEY,
            ("a", "[u8; 32]"),
            ("sep", "u8"),
            ("b", "[u8; 32]"),
            ("c", "[u8; 32]"),
        ],
        "",
    ),
    (
        "hmac_sha256",
        "mac",
        &[("key", "secret bytes"), ("msg", "bytes")],
        "",
    ),
    (
        "hkdf_sha256",
        "extract",
        &[("salt", "secret bytes"), ("ikm", "secret bytes")],
        "",
    ),
    (
        "hkdf_sha256",
        "expand",
        &[("prk", "secret bytes"), ("info", "bytes"), ("l", "u64")],
        "",
    ),
    (
        "chacha20_poly1305",
        "enc",
        &[KEY, NONCE, ("ad", "bytes"), ("m", "bytes")],
        "",
    ),
    (
        "chacha20_poly1305",
        "dec",
        &[KEY, NONCE, ("ad", "bytes"), ("c", "bytes")],
        "",
    ),
    (
        "mb_sealed",
        "seal",
        &[KEY, NONCE, ("ad", "bytes"), ("item", "bytes")],
        "",
    ),
    (
        "mb_sealed",
        "open",
        &[KEY, NONCE, ("ad", "bytes"), ("c", "bytes"), ("sort", "u8")],
        "",
    ),
    (
        "dhkem_x25519_hkdf_sha256",
        "key",
        &[("pk", "[u8; 32]"), ("r", "secret [u8; 32]")],
        ".k",
    ),
    (
        "dhkem_x25519_hkdf_sha256",
        "decaps",
        &[("sk", "secret [u8; 32]"), ("c", "[u8; 32]")],
        ".k",
    ),
    (
        "ecdh_secp256k1",
        "ecdh_shared",
        &[("public_der", "bytes"), ("scalar", "secret bytes")],
        ".b",
    ),
];

/// Calls a function of `KEYED` with parameters that have the label `label`.
fn calling(at: usize, label: &str, body: &str) -> String {
    let (module, name, params, _) = KEYED[at];
    let params: Vec<_> = (params.iter())
        .map(|(param, ty)| (param, ty.trim_start_matches("secret ")))
        .collect();
    let declared: Vec<_> = (params.iter())
        .map(|(param, ty)| format!("{param}: {label}{ty}"))
        .collect();
    let args: Vec<_> = params.iter().map(|(param, _)| **param).collect();
    format!(
        "import \"std/{module}.mb\" as lib;
fn caller({}) -> u64 {{
    let r = lib::{name}({});
    {body}
    return 0;
}}",
        declared.join(", "),
        args.join(", ")
    )
}

fn errors(source: &str) -> Vec<(&'static str, String)> {
    (unified(&[("main.mb", source)]).iter())
        .filter(|d| d.severity == Severity::Error)
        .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
        .collect()
}

#[test]
fn e9_a_library_result_from_a_key_is_secret_without_a_label_on_the_key() {
    for (at, (_, name, _, part)) in KEYED.iter().enumerate() {
        let condition = format!("r{part}[0] == 1");
        let source = calling(at, "", &format!("if {condition} {{ return 1; }}"));
        let expected = [(codes::SECRET_BRANCH, condition)];
        assert_eq!(errors(&source), expected, "{name}");
    }
    let compared = "import \"std/hmac_sha256.mb\" as hmac;
fn accepts(key: bytes, message: bytes, tag: [u8; 32]) -> bool {
    if hmac::mac(key, message) == tag { return true; }
    return false;
}";
    let condition = "hmac::mac(key, message) == tag".to_string();
    assert_eq!(errors(compared), [(codes::SECRET_BRANCH, condition)]);
}

#[test]
fn e10_a_library_function_takes_a_public_argument_for_a_secret_parameter() {
    for (at, (module, name, params, _)) in KEYED.iter().enumerate() {
        assert_eq!(errors(&calling(at, "public ", "")), [], "{name}");
        let path = format!("std/{module}.mb");
        let program = load(&[("main.mb", &calling(at, "", ""))]).checked.unwrap();
        let function = (program.program.funcs.iter())
            .find(|f| f.name == format!("{path}::{name}"))
            .unwrap_or_else(|| panic!("{path} has no {name}"));
        let secret = params.iter().map(|(_, ty)| ty.starts_with("secret "));
        let expected: Vec<_> = secret.map(|s| s.then_some(Label::Secret)).collect();
        assert_eq!(function.labels.params, expected, "{name}");
    }
}

#[test]
fn e9_the_length_of_a_decryption_is_public() {
    for (at, (_, name, ..)) in KEYED.iter().enumerate() {
        if ["dec", "open"].contains(name) {
            let source = calling(at, "", "if len(r) == 0 { return 1; }");
            assert_eq!(errors(&source), [], "{name}");
        }
    }
}

#[test]
fn a_role_has_no_label_in_a_type_and_no_release() {
    let role = |setup: &str, step: &str| {
        format!(
            "protocol P {{ role A {{ {setup} }} role B {{}}
                step s {{ A {{ {step} let on = true; }} A -> B: on; }} }}"
        )
    };
    for statement in [
        "let x: secret u8 = 1;",
        "let x: public u8 = 1;",
        "let x: [secret u8; 2] = [1; 2];",
        "secret x: secret u8 = 1;",
        "public x: secret u8 = 1;",
        "let x: secret u8 = random(u8);",
        "let x = random(secret u8);",
        "secret x = random(public [u8; 4]);",
        "let x = declassify(1u8, \"r\");",
        "let x = 1 + declassify(1u8, \"r\");",
        "secret x = declassify(1u8, \"r\");",
    ] {
        for source in [role(statement, ""), role("", statement)] {
            let loaded = load(&[("main.mb", &source)]);
            let errors = loaded.checked.as_ref().expect_err(statement);
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
            assert_eq!(loaded.stage(error), Stage::Type);
            let site = &source[error.span.start..error.span.end];
            let label = ["secret ", "public ", "[secret ", "declassify("];
            assert!(
                label.iter().any(|l| site.starts_with(l)),
                "{source}: {site}"
            );
            assert!(site.len() < statement.len(), "{source}: {site}");
        }
    }
}
