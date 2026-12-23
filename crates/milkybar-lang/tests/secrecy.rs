#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::{Diagnostic, Severity, secrecy};

fn diagnostics(src: &str) -> Vec<Diagnostic> {
    let program = compile(src).unwrap_or_else(|d| panic!("{src}: {d:?}"));
    secrecy::check(&program)
        .into_iter()
        .inspect(|d| {
            let severity = match d.code {
                "L0412" => Severity::Warning,
                _ => Severity::Error,
            };
            assert_eq!(d.severity, severity, "{d:?}");
        })
        .collect()
}

fn one(src: &str) -> (&'static str, String) {
    let w = diagnostics(&unmarked(src));
    assert_places(src, &w);
    assert_eq!(w.len(), 1, "{src}: {w:?}");
    let d = w.into_iter().next().unwrap();
    (d.code, d.message)
}

const PRIMS: &str = "
fn prim_fmul(m: u256, a: u256, b: u256) -> u256 { return a; }
fn prim_sw_smul_vt(c: u256, k: u256, p: u256) -> u256 { return p; }
fn prim_sha256_block(h: u256, w: u256) -> u256 { return h ^ w; }
";

#[test]
fn every_sink_is_reported_with_its_code() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "if «k == 1u256» { return 1u256; }",
            "L0401",
            "`if` condition",
        ),
        ("for i in 0u64..«(k as u64)» { }", "L0401", "loop bound"),
        (
            "if «k == 1u256 && p == 1u256» { return 1u256; }",
            "L0401",
            "`if` condition",
        ),
        (
            "let b = «k == 1u256» || p == 1u256;",
            "L0401",
            "left operand of `&&`/`||`",
        ),
        ("assert«(k != 0u256)»;", "L0408", "`assert` condition"),
        (
            "let a = [0u8; 4]; let x = a[«k as u64»];",
            "L0403",
            "array or `bytes` index",
        ),
        (
            "let mut a = [0u8; 4]; a[«k as u64»] = 1u8;",
            "L0403",
            "array or `bytes` index",
        ),
        ("let s = bs[0u64..«(k as u64)»];", "L0403", "slice bound"),
        ("let x = «k» / p;", "L0404", "dividend of `/` or `%`"),
        ("let x = p % «k»;", "L0404", "divisor of `/` or `%`"),
        ("let x = p << «k»;", "L0405", "shift amount"),
        ("let x = «k < p»;", "L0405", "operand of `<`"),
        ("let x = «sb == bs»;", "L0406", "`==` on `bytes`"),
        (
            "let x = «prim_fmul(k, p, p)»;",
            "L0407",
            "modulus or descriptor",
        ),
        (
            "let x = «prim_sw_smul_vt(p, k, p)»;",
            "L0407",
            "variable-time precompile",
        ),
        ("let x: public u256 = «k +% p»;", "L0409", "`public` value"),
    ];
    for (body, code, message) in cases {
        let src = format!(
            "{PRIMS}fn f(k: secret u256, p: u256, sb: secret bytes, bs: bytes) -> u256 {{ {body} return 0u256; }}"
        );
        let (c, m) = one(&src);
        assert_eq!((c, m.contains(message)), (*code, true), "{body}: {m}");
    }
}

#[test]
fn constant_time_operations_are_allowed() {
    let src = format!(
        "{PRIMS}fn f(k: secret u256, p: u256, sb: secret bytes) -> u256 {{
            let e = k == p;
            let m = [e, k != p];
            let n = len(sb);
            let h = prim_sha256_block(k, p);
            let x = prim_fmul(p, k, k);
            let s = k >> 3u256;
            if n == 0u64 {{ return x ^ h ^ s; }}
            return (k *% p +% k -% p) ^ ~k ^ (k & p) | x;
        }}"
    );
    assert_eq!(diagnostics(&src), []);
}

#[test]
fn a_bool_cast_keeps_the_label() {
    let select = "fn f(k: secret u256, p: u256) -> u256 {
        let m = 0u256 -% ((k == p) as u256);
        return (k & m) | (p & ~m);
    }";
    assert_eq!(diagnostics(select), []);
    let leak = "fn f(k: secret u256) -> public u8 { return «(k == 0u256) as u8»; }";
    assert_eq!(one(leak).0, "L0409");
    let branch = "fn f(k: secret u256) -> u256 { if «(k == 0u256) as u8 == 1u8» { return 1u256; } return 0u256; }";
    assert_eq!(one(branch).0, "L0401");
}

#[test]
fn unannotated_programs_have_no_secrets() {
    let src = "fn f(k: u256) -> u256 { if k == 1u256 { return k / 3u256; } return k; }";
    assert_eq!(diagnostics(src), []);
}

#[test]
fn a_secret_argument_reaching_a_callee_sink_is_l0402_with_the_chain() {
    let marked = "fn leaf(b: u256) -> u256 { if b == 0u256 { return 1u256; } return b; }
        fn mid(a: u256, b: u256) -> u256 { return leaf(b) +% a; }
        fn top(k: secret u256) -> u256 { return mid(k, 1u256) +% «mid(1u256, k)»; }";
    let src = unmarked(marked);
    let program = compile(&src).unwrap();
    let diags = secrecy::check(&program);
    assert_places(marked, &diags);
    assert_eq!(diags.len(), 1, "{diags:?}");
    let d = &diags[0];
    assert_eq!(d.code, "L0402");
    assert!(
        d.message.contains("the `if` condition in `leaf`"),
        "{}",
        d.message
    );
    assert_eq!(
        d.notes[0].0,
        "mid(b) -> leaf(b) -> the `if` condition in `leaf`"
    );
    let rendered = d.render("f.mb", &src);
    assert!(rendered.contains("error[L0402]"), "{rendered}");
    assert!(rendered.contains("(f.mb:1:31)"), "{rendered}");
}

#[test]
fn polymorphic_callees_follow_their_arguments() {
    let src = "fn sel(a: u256, b: u256) -> u256 { return a ^ b; }
        fn f(k: secret u256, p: u256) -> u256 {
            let public_only = sel(p, 1u256);
            if public_only == 0u256 { return 0u256; }
            let s = sel(k, p);
            if «s == 0u256» { return 1u256; }
            return 2u256;
        }";
    let (code, message) = one(src);
    assert_eq!(code, "L0401");
    assert!(message.contains("`if` condition"));
}

#[test]
fn declassify_ends_the_taint_and_warns_when_redundant() {
    let src = "fn f(k: secret u256, p: u256) -> public u256 {
        if declassify(k == 0u256, \"the zero key is rejected\") { return 0u256; }
        let q = declassify(p + 7u256, \"a constant is already public\") ^ «declassify(7u256, \"already public\")»;
        return declassify(k ^ q, \"test\");
    }";
    let (code, message) = one(src);
    assert_eq!(code, "L0412");
    assert!(message.contains("already public"));
}

#[test]
fn qualified_results_fields_and_parameters() {
    let structs = "struct Out { state: secret u256, outbox: public u256 }";
    let cases: &[(&str, Option<&str>)] = &[
        (
            "fn f(k: secret u256) -> public u256 { return «k»; }",
            Some("L0409"),
        ),
        (
            "fn s() -> secret u256 { return 1u256; } fn f() -> u256 { if «s() == 1u256» { return 1u256; } return 0u256; }",
            Some("L0401"),
        ),
        (
            "fn f(o: Out) -> u256 { if o.outbox == 0u256 { return 1u256; } if «o.state == 0u256» { return 2u256; } return 0u256; }",
            Some("L0401"),
        ),
        (
            "fn f(k: secret u256) -> Out { return Out { state: k, outbox: «k» }; }",
            Some("L0409"),
        ),
        (
            "fn f(k: secret u256, o: Out) -> Out { let mut p = o; p.outbox = «k»; return p; }",
            Some("L0409"),
        ),
        (
            "fn f(k: secret u256, o: Out) -> Out { let mut p = o; p.state = k; return p; }",
            None,
        ),
        (
            "fn f(k: secret u256) -> u256 { let mut x: public u256 = 0u256; x = «k»; return 0u256; }",
            Some("L0409"),
        ),
        (
            "fn g(x: public u256) -> u256 { return x; } fn f(k: secret u256) -> u256 { return «g(k)»; }",
            Some("L0402"),
        ),
        (
            "struct P { a: u256, b: u256 } fn f(k: secret u256) -> u256 { let p = P { a: k, b: 1u256 }; if p.b == 1u256 { return p.a; } return 0u256; }",
            None,
        ),
    ];
    for (src, code) in cases {
        let src = format!("{structs}\n{src}");
        let found = diagnostics(&unmarked(&src));
        assert_places(&src, &found);
        let codes: Vec<_> = found.iter().map(|w| w.code).collect();
        assert_eq!(codes, code.iter().copied().collect::<Vec<_>>(), "{src}");
    }
}

#[test]
fn one_report_per_statement() {
    let src = "fn f(a: secret u256, b: secret u256) -> u256 {
        if «a >= 7u256 || b >= 7u256» { return 1u256; }
        return 0u256;
    }";
    let (code, message) = one(src);
    assert_eq!(code, "L0401");
    assert!(message.contains("`if` condition"));
}

#[test]
fn precompile_references_meet_their_contract() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang");
    let source = std::fs::read_to_string(format!("{root}/prims.mb")).unwrap();
    assert_eq!(diagnostics(&source), []);
}

#[test]
fn unproven_checks_on_secrets_are_l0422() {
    for body in [
        "return «k + p»;",
        "return «p - k»;",
        "return «k * p»;",
        "return «(k as u8)» as u64;",
    ] {
        let src = format!("fn f(k: secret u64, p: u64) -> u64 {{ {body} }}");
        let (code, _) = one(&src);
        assert_eq!(code, "L0422", "{body}");
    }
    for body in [
        "return (k & 255u64) + 1u64;",
        "return k +% p;",
        "return k -% p;",
        "return k *% p;",
        "return (k as u128) as u64 +% 0u64;",
        "return p + p;",
    ] {
        let src = format!("fn f(k: secret u64, p: u64) -> u64 {{ {body} }}");
        assert!(
            diagnostics(&src).is_empty(),
            "{body}: {:?}",
            diagnostics(&src)
        );
    }
}

#[test]
fn checked_and_saturating_builtins_are_not_sinks() {
    let src = "fn f(k: secret u64, p: u64) -> secret u64 {
        let c = checked_mul(k, p);
        return saturating_add(c.v, k) +% saturating_sub(p, k);
    }
    fn g(k: secret u64) -> public bool { return «checked_add(k, 1u64).ok»; }";
    assert_eq!(one(src).0, "L0409");
}

#[test]
fn an_inner_binding_leaves_the_outer_label_in_place() {
    for inner in [
        "{ let x = 1u64; }",
        "{ let x: secret u64 = 1u64; }",
        "if n == 0u64 { let x = n; }",
        "for x in 0u8..2u8 { }",
    ] {
        let (code, _) = one(&format!(
            "fn f(k: secret u64, n: u64) -> u64 {{
                let mut x: public u64 = 0u64;
                {inner}
                x = «k»;
                return x;
            }}"
        ));
        assert_eq!(code, "L0409", "{inner}");
    }
    let (code, _) = one("struct P { a: u64, b: public u64 }
        fn f(k: secret u64) -> u64 {
            let mut x = P { a: 0u64, b: 0u64 };
            { let x = 1u64; }
            x.b = «k»;
            return 0u64;
        }");
    assert_eq!(code, "L0409");
    let inner = "fn f(k: secret u64) -> u64 {
        let mut x = k;
        { let mut x: public u64 = 0u64; x = 1u64; }
        x = k;
        return x;
    }";
    assert_eq!(diagnostics(inner), []);
}

#[test]
fn an_imported_primitive_keeps_its_operand_rules() {
    let program = |body: &str| {
        format!(
            "import \"std/prims.mb\" as p;
fn f(k: secret u256) -> u256 {{
    let c = p::PrimCurve {{ p: 7u256, a: 0u256, b: 7u256 }};
    let g = p::PrimSw {{ x: 1u256, y: 2u256, z: 1u256 }};
    {body}
}}"
        )
    };
    for (body, noun) in [
        ("return «p::prim_sw_smul_vt(c, k, g)».p.x;", "scalar"),
        ("return «p::prim_fmul(k, 1u256, 1u256)».v;", "modulus"),
    ] {
        let (code, message) = one(&program(body));
        assert_eq!(code, "L0407", "{noun}: {message}");
    }
    let allowed = program("return p::prim_sw_smul(c, k, g).p.x;");
    assert_eq!(diagnostics(&allowed), []);
}

#[test]
fn a_declared_secret_leaves_a_primitive() {
    for body in [
        "-> secret u256 { return a ^ b; }",
        "-> u256 { let made: secret u256 = 1u256; return made ^ a ^ b; }",
    ] {
        let source = format!(
            "fn prim_fmul(m: u256, a: u256, b: u256) {body}
            fn f(p: u256) -> bool {{ return «prim_fmul(p, p, p) != 0u256» && p == 1u256; }}"
        );
        assert_eq!(one(&source).0, "L0401");
    }
}

#[test]
fn a_released_structure_keeps_its_secret_fields() {
    let released = |value: &str| {
        format!(
            "struct Key {{ bytes: secret u64, id: u64 }}
            fn f(k: Key) -> u64 {{ let v = {value}; if «v» {{ return 1u64; }} return k.id; }}"
        )
    };
    for value in [
        "declassify(k, \"wrong\") == declassify(k, \"wrong\")",
        "declassify([k; 1], \"wrong\")[0u64].bytes == 1u64",
    ] {
        assert_eq!(one(&released(value)).0, "L0401");
    }
    for value in [
        "declassify(k.bytes, \"one component\") == 1u64",
        "declassify(k == k, \"the comparison\")",
        "declassify(k, \"the identifier\").id == 1u64",
    ] {
        assert_eq!(diagnostics(&unmarked(&released(value))), []);
    }
}

#[test]
fn a_name_reused_for_another_structure_keeps_the_secret() {
    let program = |inner: &str, rest: &str| {
        format!(
            "struct Empty {{}}
            struct One {{ a: u8 }}
            struct Two {{ a: u8, b: u8 }}
            struct Three {{ a: u8, b: u8, c: u8 }}
            fn f(s: secret u64, t: [u64; 4]) -> public u64 {{
                let x = s;
                {inner}
                {rest}
            }}"
        )
    };
    let empty = "{ let x = Empty {}; }";
    let sizes = "{ let x = One { a: 1u8 }; } { let x = Two { a: 1u8, b: 2u8 }; }
        { let x = Three { a: 1u8, b: 2u8, c: 3u8 }; }";
    for inner in ["", empty, sizes, &format!("{sizes} {empty}")] {
        for (rest, code) in [
            ("return «x»;", "L0409"),
            ("return t[«x & 3u64»];", "L0403"),
            ("if «x == 1u64» { return 1u64; } return 0u64;", "L0401"),
        ] {
            assert_eq!(one(&program(inner, rest)).0, code, "{inner}");
        }
        assert_eq!(diagnostics(&program(inner, "return t[0u64];")), []);
    }
}
