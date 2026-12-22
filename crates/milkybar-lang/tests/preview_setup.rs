use milkybar_lang::preview::{Checked, Declaration, SetupItem, check, draw_len};
use milkybar_lang::{Diagnostic, codes};
use milkybar_source::Stage;

const P257: &str = "116861031711507117942968879996637373555345612423250313509121155759695164604417
    by { 2^240: 5, 3^2: 5, 7349: 2 }";

fn load(source: &str) -> Result<Checked, Vec<(Stage, Diagnostic)>> {
    let loaded = check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    });
    match &loaded.checked {
        Ok(_) => Ok(loaded.checked.unwrap()),
        Err(errors) => Err((errors.iter())
            .map(|d| (loaded.stage(d), d.clone()))
            .collect()),
    }
}

fn accepted(source: &str) -> Checked {
    load(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn order(source: &str) -> Vec<Vec<String>> {
    let checked = accepted(source);
    let program = &checked.program;
    let protocol = checked.protocol.unwrap();
    let name = |(role, item): &(usize, SetupItem)| {
        let role = &protocol.roles[*role].name;
        match item {
            SetupItem::Declare(Declaration::Draw { name, ty, .. }) => {
                format!(
                    "{role}.{name}/{}",
                    draw_len(ty, &program.structs, &program.fields).unwrap()
                )
            }
            SetupItem::Declare(Declaration::Value { stmt, .. }) => match stmt {
                milkybar_lang::ir::Stmt::Let { name, .. } => format!("{role}.{name}"),
                other => panic!("{other:?}"),
            },
            SetupItem::Import { owner, name, .. } => {
                format!("{role}<{}.{name}", protocol.roles[owner.id].name)
            }
        }
    };
    (protocol.setup.iter())
        .map(|pass| pass.iter().map(name).collect())
        .collect()
}

fn refused(source: &str, stage: Stage, code: &str, at: &str) {
    let errors = load(source).expect_err(source);
    let [(found, error)] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!((*found, error.code), (stage, code), "{source}: {error:?}");
    assert_eq!(
        &source[error.span.start..error.span.end],
        at,
        "{source}: {error:?}"
    );
}

fn roles(a: &str, b: &str) -> String {
    format!(
        "protocol P {{ role A {{ {a} }} role B {{ {b} }} step s {{ A {{ let on = true; }} }} }}"
    )
}

#[test]
fn items_run_in_declaration_order_and_wait_for_the_binding_they_import() {
    assert_eq!(
        order(&roles(
            "secret k = random([u8; 32]); nonce n: u16 = random(u16); let m = n; public p = true;",
            "let r = random(bool); knows A.p;",
        )),
        [["A.k/32", "A.n/2", "A.m", "A.p", "B.r/1", "B<A.p"]]
    );
    assert_eq!(
        order(&roles(
            "let first = 1u8; knows B.x; secret a = random(u8);",
            "public x = random(u256); let y = x;",
        )),
        [vec!["A.first", "B.x/32", "B.y"], vec!["A<B.x", "A.a/1"]]
    );
    assert_eq!(
        order(&roles(
            "knows B.x; public y = x; ",
            "public x = 1u8; knows A.y; let z = x + y;",
        )),
        [vec!["B.x"], vec!["A<B.x", "A.y", "B<A.y", "B.z"]]
    );
    let (small, wide) = ("field Small = 17;", format!("field Wide = {P257};"));
    let draws = "let i = random(UInt<512>); let j = random(Int<512>);
        let s = random(Small); let w = random(Wide);";
    assert_eq!(
        order(&format!("{small} {wide} {}", roles(draws, ""))),
        [["A.i/64", "A.j/64", "A.s/17", "A.w/49"]]
    );
}

#[test]
fn a_step_may_label_and_draw() {
    let source = "protocol P { role A { let base = 2u8; } step s { A {
        secret k = random([u8; 4]); nonce n = random(u8); public p = base; let r: bool = random(bool);
        let k0 = k[0]; assert k0 == k[0]; } } }";
    accepted(source);
}

#[test]
fn the_new_words_stay_ordinary_names() {
    accepted(
        "fn random(secret: u8) -> u8 { return secret; }
         protocol P { role A {} step s { A { let nonce = 1u8; let public = nonce; let knows = random(public) + 1; } } }",
    );
}

#[test]
fn names_are_bound_once_and_before_use() {
    let duplicate = |a: &str, b: &str, at: &str| {
        refused(&roles(a, b), Stage::Resolve, codes::DUPLICATE, at);
    };
    duplicate("let x = 1u8; secret x = 2u8;", "", "secret x = 2u8;");
    duplicate(
        "let x = 1u8; let x = random(u8);",
        "",
        "let x = random(u8);",
    );
    duplicate("public x = 1u8;", "let x = 2u8; knows A.x;", "x");
    refused(
        "protocol P { role A { let x = 1u8; } step s { A { secret x = random(u8); } } }",
        Stage::Resolve,
        codes::DUPLICATE,
        "secret x = random(u8);",
    );
    for (a, at) in [
        ("let x = y; let y = 1u8;", "y"),
        ("let x = x;", "x"),
        ("public x = other;", "other"),
    ] {
        refused(
            &roles(a, "let other = 1u8;"),
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            at,
        );
    }
}

#[test]
fn an_import_names_a_public_binding_of_another_role() {
    let unknown = |a: &str, b: &str, at: &str| {
        refused(&roles(a, b), Stage::Resolve, codes::UNKNOWN_NAME, at);
    };
    unknown("knows B.x;", "", "x");
    refused(
        &roles("knows C.x;", ""),
        Stage::Parse,
        codes::UNKNOWN_NAME,
        "C",
    );
    unknown("knows B.on;", "", "on");
    refused(
        "protocol P { role A { knows B.x; } role B {} step s { B { public x = 1u8; } } }",
        Stage::Resolve,
        codes::UNKNOWN_NAME,
        "x",
    );
    let refuses = |a: &str, b: &str| {
        refused(&roles(a, b), Stage::Effects, codes::EFFECT, "x");
    };
    refuses("public x = 1u8; knows A.x;", "");
    refuses("knows B.x;", "let x = 1u8;");
    refuses("knows B.x;", "secret x = 1u8;");
    refuses("knows B.x;", "nonce x = random(u8);");
    refuses("knows B.x;", "let x = random(u8);");
    refused(
        "protocol P { role A { public x = 1u8; } role B { knows A.x; } role C { knows B.x; }
         step s { A { let on = true; } } }",
        Stage::Effects,
        codes::EFFECT,
        "x",
    );
}

#[test]
fn a_circular_setup_is_refused_once() {
    refused(
        &roles(
            "knows B.y; public x = 1u8; let z = y;",
            "knows A.x; public y = 1u8;",
        ),
        Stage::Resolve,
        codes::RECURSION,
        "y",
    );
}

#[test]
fn a_draw_is_the_complete_initializer_of_a_binding() {
    let misplaced = |source: &str, at: &str| refused(source, Stage::Effects, codes::EFFECT, at);
    let step = |stmt: &str| {
        format!("protocol P {{ role A {{}} step s {{ A {{ let x = 1u8; {stmt} }} }} }}")
    };
    misplaced(&roles("let x = random(u8) + 1;", ""), "random(u8)");
    misplaced(&step("let y = random(u8) == x;"), "random(u8)");
    misplaced(&roles("nonce n = 1u8;", ""), "1u8");
    misplaced(&step("let y = x + random(x);"), "random(x)");
    misplaced(&step("assert random(x) == x;"), "random(x)");
    misplaced("fn f(x: u8) -> u8 { return random(x); }", "random(x)");
    misplaced(
        "test \"t\" { let x = 1u8; assert random(x) == x; }",
        "random(x)",
    );
}

#[test]
fn only_a_supported_type_is_drawn() {
    for ty in [
        "Scalar",
        "Point",
        "[u8; 0]",
        "[u8; 65]",
        "[u16; 4]",
        "[bool; 4]",
        "[[u8; 2]; 2]",
        "Pair",
        "UInt<768>",
        "Wrapped",
    ] {
        let source = format!(
            "struct Pair {{ a: u8 }} type Wrapped = distinct Pair; {}",
            roles(&format!("secret x = random({ty});"), "")
        );
        let errors = load(&source).expect_err(&source);
        assert!(!errors.is_empty(), "{source}");
        for (_, error) in &errors {
            assert_eq!(error.code, codes::UNSUPPORTED, "{source}: {error:?}");
            assert_eq!(&source[error.span.start..error.span.end], ty, "{source}");
        }
    }
    let source = roles("secret x = random(Bytes<32>);", "");
    refused(&source, Stage::Parse, codes::UNSUPPORTED, "Bytes");
    let source = roles("secret x: u16 = random(u8);", "");
    refused(&source, Stage::Type, codes::TYPE_MISMATCH, "u8");
    let source = roles("secret x = random(Missing);", "");
    assert!(load(&source).is_err());
}

#[test]
fn other_role_items_are_unsupported() {
    for (item, at) in [
        ("state n: u8 = 1;", "state"),
        ("fn f() -> u8 { return 1; }", "fn"),
        ("let mut x = 1u8;", "mut"),
        ("secret mut x = 1u8;", "mut"),
        ("let mut x = random(u8);", "mut"),
    ] {
        let errors = load(&roles(item, "")).expect_err(item);
        assert_eq!(errors.len(), 1, "{errors:?}");
        let (_, error) = &errors[0];
        assert_eq!(error.code, codes::UNSUPPORTED, "{item}: {error:?}");
        let source = roles(item, "");
        assert!(source[error.span.start..].starts_with(at), "{error:?}");
    }
}

#[test]
fn n3_a_role_binding_shadows_a_constant_from_its_declaration_on() {
    let source = format!(
        "const N: u8 = 7; {}",
        roles(
            "let before = N; public N = random(u8); let after = N;",
            "let other = N; knows A.N; let mine = N;",
        )
    );
    let text = format!("{:?}", load(&source).unwrap().protocol.unwrap().setup);
    assert_eq!(text.matches("Const { name: \"N\"").count(), 2, "{text}");
    assert_eq!(text.matches("Local { name: \"N\"").count(), 2, "{text}");
}

#[test]
fn a_drawn_type_may_name_a_constant_length() {
    let source = format!(
        "const N: u64 = 4; {}",
        roles("secret x = random([u8; N * 2]);", "")
    );
    let text = format!("{:?}", load(&source).unwrap().protocol.unwrap().setup);
    assert!(text.contains("Array(U(B8), 8)"), "{text}");
}

#[test]
fn a_draw_inside_a_statement_is_refused() {
    for body in [
        "let mut x = 1u8; x = random(u8);",
        "if true { let x = random(u8); }",
        "for i in 0..2 { let x = random(u8); }",
        "for i in 0..random(u8) { }",
    ] {
        let source = format!("protocol P {{ role A {{}} step s {{ A {{ {body} }} }} }}");
        refused(&source, Stage::Effects, codes::EFFECT, "random(u8)");
    }
}
