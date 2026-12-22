use milkybar_lang::preview::check;
use milkybar_lang::{Diagnostic, codes};
use milkybar_source::Stage;

const AGREE: &str = "const Bob: Pair = Pair { a: 1u8, on: true };
struct Pair { a: u8, on: bool }
protocol Agree {
    role Alice { secret a = 3u8; let pair = Pair { a: 2u8, on: true }; }
    role Carol { let xs = [1u8, 2u8]; }
    step derive {
        Alice { let left = a; { let inner = a; } }
        Carol { let right = 3u8; }
        Alice -> Carol: pair;
    }
    verify Alice { assert left == a; }
    verify { assert Alice.left == Carol.right; assert Carol.pair.on && Carol.xs[1] == Bob.a + 1u8; }
}
";

fn load(source: &str) -> Vec<(Stage, Diagnostic)> {
    let loaded = check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    });
    let errors = loaded.checked.as_ref().err().into_iter().flatten();
    errors.map(|d| (loaded.stage(d), d.clone())).collect()
}

fn found(source: &str) -> Vec<(Stage, &'static str, &str)> {
    let errors = load(source);
    (errors.iter())
        .map(|(stage, d)| (*stage, d.code, &source[d.span.start..d.span.end]))
        .collect()
}

#[test]
fn a_global_check_reads_every_binding_of_a_role() {
    assert_eq!(found(AGREE), []);
}

#[test]
fn c112_names_in_and_outside_a_global_check() {
    let source = AGREE
        .replace(
            "assert Alice.left ==",
            "assert left == 1u8; assert Alice.missing == 1u8; assert Alice.left ==",
        )
        .replace("let right = 3u8;", "let right = Alice.a;")
        .replace("assert left == a;", "assert Alice.left == a;");
    let mut errors = found(&source);
    errors.sort_by_key(|(stage, _, at)| (*stage != Stage::Resolve, *at));
    assert_eq!(
        errors,
        [
            (Stage::Resolve, codes::UNKNOWN_NAME, "Alice.missing"),
            (Stage::Resolve, codes::UNKNOWN_NAME, "left"),
            (Stage::Effects, codes::EFFECT, "Alice.a"),
            (Stage::Effects, codes::EFFECT, "Alice.left"),
        ]
    );
}

#[test]
fn the_part_before_the_first_dot_is_a_role_only_in_a_global_check() {
    let role = |change: &str| {
        AGREE.replace(
            "role Carol { let xs",
            &format!("role Carol {{ {change} let xs"),
        )
    };
    let refused = |source: &str, code, at: &str| {
        let errors = found(source);
        let [(_, found, site)] = errors[..] else {
            panic!("{source}: {errors:?}")
        };
        assert_eq!((found, site), (code, at), "{source}");
    };
    refused(&role("let y = Alice.a;"), codes::EFFECT, "Alice.a");
    let global = |assertion: &str| AGREE.replace("assert Alice.left == Carol.right;", assertion);
    refused(
        &global("assert Alice.inner == 3u8;"),
        codes::UNKNOWN_NAME,
        "Alice.inner",
    );
    refused(
        &global("assert Dave.a == 3u8;"),
        codes::UNKNOWN_NAME,
        "Dave",
    );
    refused(
        &global("assert Alice.pair;"),
        codes::TYPE_MISMATCH,
        "Alice.pair",
    );

    let own = "let Alice = Pair { a: 4u8, on: false }; let y = Alice.a;";
    assert_eq!(found(&role(own)), []);
    let hidden = AGREE.replace("role Carol", "role Bob {} role Carol");
    refused(&hidden, codes::UNKNOWN_NAME, "Bob.a");
}

#[test]
fn a_broken_binding_is_reported_once() {
    let source = AGREE.replace("let right = 3u8;", "let right = nothing;");
    assert_eq!(
        found(&source),
        [(Stage::Resolve, codes::UNKNOWN_NAME, "nothing")]
    );
}

#[test]
fn an_imported_protocol_resolves_its_own_roles_and_constants() {
    let library = "const LEAST: u8 = 1u8;
protocol Q { role A { let x = LEAST; } verify { assert A.x == LEAST; } }
fn f() -> bool { return CHECK; }";
    for (check_name, expected) in [("true", None), ("missing", Some(codes::UNKNOWN_NAME))] {
        let loaded = check("main.mb", |path| match path {
            "main.mb" => Some("import \"q.mb\" as q;\nconst missing: bool = true;".into()),
            "q.mb" => Some(library.replace("CHECK", check_name)),
            _ => None,
        });
        let errors = loaded.checked.err().unwrap_or_default();
        let codes: Vec<_> = errors.iter().map(|d| d.code).collect();
        assert_eq!(codes, Vec::from_iter(expected), "{errors:?}");
    }
}

#[test]
fn empty_blocks_stay_in_the_checked_protocol() {
    let source = "protocol P { role A {} verify {} verify A {} verify { assert true; } }";
    let checked = check("main.mb", |_| Some(source.into())).checked.unwrap();
    let blocks = checked.protocol.unwrap().verifies;
    let blocks: Vec<_> = (blocks.iter())
        .map(|v| (v.role.map(|role| role.id), v.asserts.len()))
        .collect();
    assert_eq!(blocks, [(None, 0), (Some(0), 0), (None, 1)]);
}

#[test]
fn steps_and_assertions_are_optional_and_other_blocks_are_not_empty() {
    for body in [
        "",
        "verify {}",
        "verify A {}",
        "verify A {} verify {} verify A { assert true; } verify { assert true; }",
    ] {
        assert_eq!(found(&format!("protocol P {{ role A {{}} {body} }}")), []);
    }
    for (body, at) in [
        ("step s {}", "}"),
        ("step s { A {} }", "}"),
        ("verify { let x = true; }", "let"),
        ("verify A { let x = true; }", "let"),
        ("verify {} step s { A { let x = true; } }", "step"),
        ("verify B {}", "B"),
    ] {
        let source = format!("protocol P {{ role A {{}} {body} }}");
        let errors = found(&source);
        let [(Stage::Parse, _, site)] = errors[..] else {
            panic!("{source}: {errors:?}")
        };
        assert_eq!(site, at, "{source}");
    }
}
