use milkybar_lang::preview::{
    Action, BindingKind, Checked, Declaration, Local, SetupItem, check, draw_len, is_misplaced_draw,
};
use milkybar_lang::{Diagnostic, codes, module};
use milkybar_source::Stage;

const P257: &str = "116861031711507117942968879996637373555345612423250313509121155759695164604417
    by { 2^240: 5, 3^2: 5, 7349: 2 }";

fn load(source: &str) -> Result<Checked, Vec<(Stage, Diagnostic)>> {
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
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
            SetupItem::Copy { .. } => panic!("{item:?}"),
        }
    };
    (protocol.setup.iter())
        .map(|pass| pass.iter().map(name).collect())
        .collect()
}

fn refused_at(source: &str, stage: Stage, code: &str, sites: &[&str]) {
    let errors = load(source).expect_err(source);
    let found: Vec<_> = (errors.iter())
        .map(|(stage, d)| (*stage, d.code, &source[d.span.start..d.span.end]))
        .collect();
    let expected: Vec<_> = sites.iter().map(|at| (stage, code, *at)).collect();
    assert_eq!(found, expected, "{source}: {errors:?}");
}

fn refused(source: &str, stage: Stage, code: &str, at: &str) {
    refused_at(source, stage, code, &[at]);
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
fn c105_a_misplaced_draw_is_reported_at_the_site_k1_names() {
    let group = |role: &str, step: &str, verify: &str| {
        format!(
            "const N: u64 = 4; type Tag = distinct [u8; N];
             fn f(x: u8) -> u8 {{ return x; }}
             fn zero(s: [u8; 4]) -> bool {{ return s[0] == 0; }}
             protocol P {{ group G = Ristretto255;
                role A {{ let x = 1u8; let b = [0u8; 4]; {role} }} role B {{}}
                step s {{ A {{ let on = true; {step} }} A -> B: x; }} {verify} }}"
        )
    };
    let misplaced = |source: &str, sites: &[&str]| {
        refused_at(source, Stage::Secrecy, codes::RANDOM_PLACEMENT, sites);
    };
    for (stmt, sites) in [
        ("let r = random(Scalar) + 1;", &["random(Scalar) + 1"][..]),
        ("secret r = 2 * random(Scalar);", &["2 * random(Scalar)"]),
        ("let y = x + random(u8);", &["x + random(u8)"]),
        ("public y: bool = random(u8) == x;", &["random(u8) == x"]),
        ("let y = !random(bool);", &["!random(bool)"]),
        ("let y = (random(u8));", &["(random(u8))"]),
        (
            "let y = random(u8) + random(u8);",
            &["random(u8) + random(u8)"],
        ),
        ("let R = random(Scalar) * G;", &["random(Scalar) * G"]),
        ("let y = inv(random(Scalar));", &["inv(random(Scalar))"]),
        ("let y = b == random([u8; 4]);", &["b == random([u8; 4])"]),
        ("let y = random([u8; N]) == b;", &["random([u8; N]) == b"]),
        ("let y = random([u8; 4])[0];", &["random([u8; 4])[0]"]),
        ("let y = random(Tag) == Tag(b);", &["random(Tag) == Tag(b)"]),
        ("let y = Tag(random([u8; 4]));", &["Tag(random([u8; 4]))"]),
        ("nonce k = random(u8) + 1;", &["nonce k = random(u8) + 1;"]),
        ("let y = f(random(u8));", &["random(u8)"]),
        ("let y = 1 + f(x + random(u8));", &["random(u8)"]),
        ("let y = zero(random([u8; 4]));", &["random([u8; 4])"]),
        (
            "let y = random(u16) == f(random(u8)) as u16;",
            &["random(u16) == f(random(u8)) as u16", "random(u8)"],
        ),
        (
            "let y = random(u8) + 1; let z = f(random(u8));",
            &["random(u8) + 1", "random(u8)"],
        ),
    ] {
        misplaced(&group(stmt, "", ""), sites);
        misplaced(&group("", stmt, ""), sites);
    }
    misplaced(
        &group("", "let mut y = random(u8) + 1;", ""),
        &["random(u8) + 1"],
    );
    for (cond, at) in [
        ("random(u8) == x", "random(u8) == x"),
        ("random(bool)", "random(bool)"),
        ("b == random([u8; 4])", "b == random([u8; 4])"),
        ("random(Scalar) == 1", "random(Scalar) == 1"),
        ("f(random(u8)) == 1", "random(u8)"),
    ] {
        let assertion = format!("assert {cond};");
        misplaced(&group("", &assertion, ""), &[at]);
        for (open, close) in [("if on {", "}"), ("for i in 0..2 { { let z = i;", "} }")] {
            let nested = format!("{open} {assertion} {close}");
            misplaced(&group("", &nested, ""), &[at]);
        }
        misplaced(
            &group("", "", &format!("verify A {{ {assertion} }}")),
            &[at],
        );
    }
    for (cond, at) in [
        ("random(u8) == B.x", "random(u8) == B.x"),
        ("A.b == random([u8; 4])", "A.b == random([u8; 4])"),
        ("f(random(u8)) == A.x", "random(u8)"),
    ] {
        misplaced(
            &group("", "", &format!("verify {{ assert {cond}; }}")),
            &[at],
        );
    }
    misplaced(&group("", "f(random(u8));", ""), &["random(u8)"]);
    for (open, close) in [("{", "}"), ("if on {", "}"), ("for i in 0..2 {", "}")] {
        let nested = format!("{open} let y = random(u8) + 1; {close}");
        misplaced(&group("", &nested, ""), &["random(u8) + 1"]);
    }
    misplaced(
        &group("", "if on { let y = f(random(u8)); }", ""),
        &["random(u8)"],
    );
}

#[test]
fn only_a_program_without_another_error_is_kept_with_its_misplaced_draws() {
    let kept = |stmt: &str| {
        let source = roles(stmt, "");
        let loaded = check("main.mb", |_| Some(source.clone()));
        let kept = loaded.with_misplaced_draws?;
        assert!(loaded.checked.is_err(), "{stmt}");
        let draws = kept.protocol.unwrap().setup.into_iter().flatten();
        let names = draws.filter_map(|(_, item)| match item {
            SetupItem::Declare(Declaration::Draw { name, .. }) => Some(is_misplaced_draw(&name)),
            _ => None,
        });
        Some(names.collect::<Vec<_>>())
    };
    assert_eq!(kept("let y = random(u8) + 1;"), Some(vec![true]));
    assert_eq!(
        kept("let n = random(u8); let y = random(u8) + n;"),
        Some(vec![true, false])
    );
    for stmt in [
        "let y = random(u8);",
        "let y = random(u8) + 1u16;",
        "let y = random(u8) + z;",
    ] {
        assert_eq!(kept(stmt), None, "{stmt}");
    }
}

#[test]
fn an_earlier_error_hides_a_misplaced_draw() {
    for (stmt, stage, code, at) in [
        (
            "let y = random(u8) + 1u16;",
            Stage::Type,
            codes::TYPE_MISMATCH,
            "random(u8) + 1u16",
        ),
        (
            "let y = random(u8) + 1; let z: u8 = true;",
            Stage::Type,
            codes::TYPE_MISMATCH,
            "true",
        ),
        (
            "let y = random([u16; 4])[0];",
            Stage::Type,
            codes::UNSUPPORTED,
            "[u16; 4]",
        ),
        (
            "let y = random(Missing) + 1;",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "Missing",
        ),
        (
            "let y = random(u8) + z;",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "z",
        ),
    ] {
        refused(&roles(stmt, ""), stage, code, at);
    }
}

#[test]
fn a_draw_outside_a_protocol_is_an_effect() {
    let misplaced = |source: &str| refused(source, Stage::Effects, codes::EFFECT, "random(x)");
    misplaced("fn f(x: u8) -> u8 { return random(x); }");
    misplaced("fn f(x: u8) -> u8 { return x; } fn g(x: u8) -> u8 { return f(random(x)); }");
    misplaced("test \"t\" { let x = 1u8; assert random(x) == x; }");
}

#[test]
fn a_nonce_without_a_draw_reaches_the_checked_protocol() {
    let source = "protocol P { role A { nonce k = 5u8; } step s { A { nonce n: u8 = k + 1; } } }";
    let protocol = accepted(source).protocol.unwrap();
    let kind = |declaration: &Declaration| match declaration {
        Declaration::Value { kind, stmt, .. } => {
            let span = stmt.span();
            (*kind, source[span.start..span.end].to_string())
        }
        Declaration::Draw { .. } => panic!("{declaration:?}"),
    };
    let [SetupItem::Declare(k)] = protocol.role_items(0).collect::<Vec<_>>()[..] else {
        panic!("{:?}", protocol.setup)
    };
    assert_eq!(kind(k), (BindingKind::Nonce, "nonce k = 5u8;".into()));
    let [Action::Block(block)] = &protocol.steps[0].actions[..] else {
        panic!("{:?}", protocol.steps)
    };
    let [Local::Declare(n)] = &block.body[..] else {
        panic!("{:?}", block.body)
    };
    assert_eq!(kind(n), (BindingKind::Nonce, "nonce n: u8 = k + 1;".into()));
    let source = roles("nonce k: u8 = true;", "");
    refused(&source, Stage::Type, codes::TYPE_MISMATCH, "true");
}

#[test]
fn c110_a_label_inside_a_statement_is_unsupported() {
    let step = |body: &str| {
        format!("protocol P {{ role A {{}} step s {{ A {{ let on = true; {body} }} }} }}")
    };
    for word in ["nonce", "secret", "public"] {
        for body in [
            format!("if on {{ {word} k = random(u8); }}"),
            format!("if on {{ }} else {{ {word} k: u8 = 1; }}"),
            format!("for i in 0..2 {{ {word} k = random(u8); }}"),
            format!("{{ {word} k = random(u8); }}"),
        ] {
            let source = step(&body);
            refused(&source, Stage::Parse, codes::UNSUPPORTED, word);
        }
    }
    accepted(&step(
        "if on { let mut nonce = 1u8; nonce = 2; let secret = nonce; assert secret == 2; }",
    ));
}

#[test]
fn only_a_supported_type_is_drawn() {
    for ty in [
        "Scalar",
        "Point",
        "[u8; 0]",
        "[u8; 65]",
        "Bytes<65>",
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
    let source = roles("secret x = random(Bytes);", "");
    refused(&source, Stage::Resolve, codes::UNKNOWN_NAME, "Bytes");
    let source = roles("secret x: u16 = random(u8);", "");
    refused(&source, Stage::Type, codes::TYPE_MISMATCH, "u8");
    let source = roles("secret x = random(Missing);", "");
    assert!(load(&source).is_err());
}

#[test]
fn other_role_items_are_unsupported() {
    for (item, at) in [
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
fn a_draw_that_binds_nothing_is_refused() {
    for body in [
        "let mut x = 1u8; x = random(u8);",
        "for i in 0..random(u8) { }",
        "if random(u8) == 1 { }",
        "if true { random(u8); }",
        "random(u8);",
    ] {
        let source = format!("protocol P {{ role A {{}} step s {{ A {{ {body} }} }} }}");
        refused(&source, Stage::Effects, codes::EFFECT, "random(u8)");
    }
}

fn step(body: &str) -> String {
    format!(
        "const N: u64 = 3; const LOW: i8 = -2; field F = 17;
         protocol P {{ role A {{ public n = random(u64); }} role B {{}}
            step s {{ A {{ let on = true; let xs = [0u8; 4]; {body} }} A -> B: on; }} }}"
    )
}

#[test]
fn c168_a_statement_draws_under_constant_bounds() {
    for body in [
        "{ let x = random(u8); assert x == x; }",
        "if on { let x: u16 = random(u16); } else if !on { let x = random(F); } else { let x = random([u8; N]); }",
        "for i in 0..4 { for j in LOW..3 { let x = random(UInt<512>); } }",
        "for i in 0..N * 2 - 1 { let x = random(bool); }",
        "for i in N / 2..len(xs) % 3 { let x = random(bool); }",
        "for i in 0..N as u8 { let x = random(bool); }",
        "for i in 5..2 { let x = random(bool); }",
        "for i in 0u512..2 { let x = random(bool); }",
        "for i in 0..n { let x = i; } for i in 0..2 { let x = random(u8); }",
    ] {
        let source = step(&body.replace("0u512", "0 as UInt<512>"));
        accepted(&source);
    }
    for (body, at) in [
        ("for i in 0..n { let x = random(u8); }", "n"),
        ("for i in n..9 { let x = random(u8); }", "n"),
        (
            "for i in 0..n + 1 { if on { { let x = random(u8); } } }",
            "n + 1",
        ),
        (
            "for i in 0..2 { for j in 0..i { let x = random(u8); } }",
            "i",
        ),
        (
            "for i in 0..n { for j in 0..0 { let x = random(u8); } }",
            "n",
        ),
        ("let N = 2; for i in 0..N { let x = random(u8); }", "N"),
    ] {
        let source = step(body);
        let errors = load(&source).expect_err(&source);
        let [(stage, error)] = &errors[..] else {
            panic!("{source}: {errors:?}")
        };
        assert_eq!((*stage, error.code), (Stage::Type, codes::NOT_CONSTANT));
        assert_eq!(&source[error.span.start..error.span.end], at, "{source}");
        assert!(source[..error.span.start].contains(body.split(at).next().unwrap()));
    }
}

#[test]
fn a_draw_in_a_statement_keeps_the_rules_of_a_binding() {
    for (body, stage, code, at) in [
        (
            "if on { let x: u16 = random(u8); }",
            Stage::Type,
            codes::TYPE_MISMATCH,
            "random(u8)",
        ),
        (
            "if on { let x = random([u16; 2]); }",
            Stage::Type,
            codes::UNSUPPORTED,
            "[u16; 2]",
        ),
        (
            "if on { let x = random(Missing); }",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "Missing",
        ),
        (
            "if on { let x = random(u8); } assert x == 1;",
            Stage::Resolve,
            codes::UNKNOWN_NAME,
            "x",
        ),
        (
            "if on { let mut x = random(u8); }",
            Stage::Parse,
            codes::UNSUPPORTED,
            "mut",
        ),
        (
            "if on { let x = random(u8); x = 1; }",
            Stage::Type,
            codes::IMMUTABLE,
            "x",
        ),
    ] {
        let source = step(body);
        let errors = load(&source).expect_err(&source);
        let [(found, error)] = &errors[..] else {
            panic!("{source}: {errors:?}")
        };
        let text = &source[error.span.start..error.span.end];
        assert_eq!((*found, error.code), (stage, code), "{source}: {error:?}");
        assert!(text.starts_with(at), "{source}: {error:?}");
    }
    accepted(
        "fn random(x: u8) -> u8 { return x; }
         protocol P { role A {} step s { A { let y = 1u8; if true { let mut x = random(y); x = 2; } } } }",
    );
}

#[test]
fn c169_a_send_stands_directly_in_its_step() {
    let step = |step: &str| {
        format!(
            "protocol P {{ role A {{}} role B {{}} step s {{ A {{ let x = true; }} {step} }} }}"
        )
    };
    for (body, at) in [
        ("A { if x { A -> B: x; } }", "A"),
        ("A { for i in 0..2 { reveal A -> B: x; } }", "reveal"),
        ("A { let y = x; A -> B: y; }", "A"),
        ("if x { A -> B: x; }", "if"),
        ("for i in 0..2 { A -> B: x; }", "for"),
    ] {
        refused(&step(body), Stage::Parse, codes::EFFECT, at);
    }
    accepted(
        "protocol P { role if {} role for {} step s { if { let x = true; } if -> for: x; for { let y = x; } } }",
    );
}
