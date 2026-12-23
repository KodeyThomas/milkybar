#[path = "common/frontends.rs"]
mod frontends;
#[path = "common/marks.rs"]
mod marks;

use frontends::compile;
use marks::{assert_places, unmarked};
use milkybar_lang::{InterpOptions, Label, Outcome, pretty_program, run_tests};

fn errors(marked: &str) -> String {
    let src = unmarked(marked);
    match compile(&src) {
        Ok(_) => panic!("expected a compile error for:\n{src}"),
        Err(diags) => {
            assert_places(marked, &diags);
            let rendered: Vec<_> = diags.iter().map(|d| d.render("<src>", &src)).collect();
            rendered.join("\n")
        }
    }
}

const ANNOTATED: &str = r#"
struct Out { state: secret [u8; 4], outbox: [public u8; 2] }
fn f(k: secret u64, m: public u64, n: u64) -> public u64 {
    let d: secret u64 = k ^ m;
    let e = declassify(d == 0u64, "the zero key is rejected");
    if e {
        return n;
    }
    return declassify(d, "test only");
}
fn g() -> Out {
    return Out { state: [1u8; 4], outbox: [2u8; 2] };
}
test "qualified" {
    assert(f(3u64, 5u64, 7u64) == 6u64);
    assert(f(5u64, 5u64, 7u64) == 7u64);
    assert(g().outbox[1u64] == 2u8);
}
"#;

#[test]
fn qualifiers_reach_the_ir_and_its_printout() {
    let program = compile(ANNOTATED).expect("annotated program checks");
    let f = program.function("f").expect("f");
    assert_eq!(
        f.labels.params,
        [Some(Label::Secret), Some(Label::Public), None]
    );
    assert_eq!(f.labels.ret, Some(Label::Public));
    assert_eq!(program.function("g").expect("g").labels.ret, None);
    assert_eq!(
        program.structs[0].labels,
        [Some(Label::Secret), Some(Label::Public)]
    );
    let printed = pretty_program(&program);
    for line in [
        "struct Out { state: secret [u8; 4], outbox: public [u8; 2] }",
        "fn f(k: secret u64, m: public u64, n: u64) -> public u64 {",
        "let d: secret u64 = (k ^ m);",
        "let e: bool = declassify((d == 0x0), \"the zero key is rejected\");",
        "return declassify(d, \"test only\");",
        "fn g() -> Out {",
    ] {
        assert!(printed.contains(line), "missing `{line}` in:\n{printed}");
    }
}

#[test]
fn qualifiers_change_no_outcome_or_fuel() {
    let plain = ANNOTATED
        .replace("secret ", "")
        .replace("public ", "")
        .replace(
            "declassify(d == 0u64, \"the zero key is rejected\")",
            "d == 0u64",
        )
        .replace("declassify(d, \"test only\")", "d");
    let run = |src: &str| run_tests(&compile(src).expect("checks"), &InterpOptions::default());
    let (annotated, plain) = (run(ANNOTATED), run(&plain));
    assert!(matches!(annotated[0].outcome, Outcome::Ok { .. }));
    assert_eq!(format!("{annotated:?}"), format!("{plain:?}"));
}

#[test]
fn secrecy_is_not_enforced_yet() {
    compile("fn h(key: secret u256) -> u256 { if key == 1u256 { return 1u256; } return 0u256; }")
        .expect("M1 accepts a branch on a secret");
}

#[test]
fn qualifier_names_stay_usable_as_identifiers() {
    let src = "struct secret { public: u8 }
        fn f(public: secret) -> u8 { let secret: secret = public; return secret.public; }";
    compile(src).expect("`secret` and `public` are contextual");
}

#[test]
fn declassify_needs_a_string_literal_reason() {
    for call in [
        "declassify(x«)»",
        "declassify(x, «\"\"»)",
        "declassify(x, «b\"bytes\"»)",
        "declassify(x, «7u8»)",
    ] {
        let src = format!("fn f(x: u8) -> u8 {{ return {call}; }}");
        let err = errors(&src);
        assert!(
            err.contains("error[L0410]: `declassify` needs a non-empty string-literal reason"),
            "{call}: {err}"
        );
    }
}

#[test]
fn misplaced_or_doubled_qualifiers_are_l0411() {
    for (src, message) in [
        (
            "fn «f»() -> secret () { return; }",
            "`()` cannot be `secret`",
        ),
        (
            "fn f(«x»: secret public u8) -> u8 { return x; }",
            "`public` on a type that is already `secret`",
        ),
        (
            "fn f(«x»: secret [public u8; 2]) -> u8 { return x[0u64]; }",
            "`public` on a type that is already `secret`",
        ),
        (
            "const «C»: secret u8 = 1u8;",
            "`secret` is not allowed here",
        ),
        (
            "fn f(x: u16) -> u8 { return «x as secret u8»; }",
            "`secret` is not allowed here",
        ),
    ] {
        let err = errors(src);
        assert!(
            err.contains(&format!("error[L0411]: {message}")),
            "{src}: {err}"
        );
    }
}

#[test]
fn declassify_is_a_reserved_name() {
    let err = errors("fn «declassify»(x: u8) -> u8 { return x; }");
    assert!(
        err.contains("`declassify` is a built-in and cannot be redefined"),
        "{err}"
    );
}
