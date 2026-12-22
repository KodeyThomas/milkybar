use milkybar_lang::Span;
use milkybar_lang::ir::{Expr, Stmt};
use milkybar_lang::preview::{Action, Declaration, Loaded, Local, Protocol, SetupItem, check};

const SOURCE: &str = "// é
protocol Shape {
    role A {
        let first = 1u8;
        knows B.x;
        secret k: u16 = random(u16);
        public y: u8 = x;
    }
    role B { public x = 2u8; knows A.y; let z: u8 = y; }

    step one {
        A { let mut a: u8 = 3; a = a + 1; }
        A { let r = random(bool); assert r == r; }
        B {
            { let inner = true; assert inner; }
            nonce n = random(u8);
        }
        A -> B: a;
        A -> B: first;
    }
    step two { B { let b = a; } }

    verify B { assert a == b; assert z == 2; }
}
";

fn load(source: &str) -> Loaded {
    check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    })
}

fn text(span: Span) -> &'static str {
    &SOURCE[span.start..span.end]
}

fn shape() -> Protocol {
    let checked = load(SOURCE).checked;
    checked
        .unwrap_or_else(|e| panic!("{e:?}"))
        .protocol
        .unwrap()
}

fn declared(declaration: &Declaration) -> [&'static str; 3] {
    let (name, annotation, whole) = match declaration {
        Declaration::Value {
            name_span,
            annotation,
            stmt,
            ..
        } => (name_span, *annotation, stmt.span()),
        Declaration::Draw {
            name_span,
            annotation,
            ty,
            span,
            ..
        } => {
            assert!(annotation.iter().all(|(written, _)| written == ty));
            (name_span, annotation.as_ref().map(|(_, at)| *at), *span)
        }
    };
    [text(*name), annotation.map_or("", text), text(whole)]
}

#[test]
fn role_items_keep_their_source_order_beside_the_setup_passes() {
    let protocol = shape();
    assert_eq!(protocol.setup.len(), 2);
    let items = |role| -> Vec<[&str; 3]> {
        (protocol.role_items(role))
            .map(|item| match item {
                SetupItem::Declare(declaration) => declared(declaration),
                SetupItem::Import {
                    owner,
                    span,
                    extent,
                    ..
                } => [text(owner.span), text(*span), text(*extent)],
                SetupItem::Copy { .. } => panic!("{item:?}"),
            })
            .collect()
    };
    assert_eq!(
        items(0),
        [
            ["first", "", "let first = 1u8;"],
            ["B", "x", "knows B.x;"],
            ["k", "u16", "secret k: u16 = random(u16);"],
            ["y", "u8", "public y: u8 = x;"],
        ]
    );
    assert_eq!(
        items(1),
        [
            ["x", "", "public x = 2u8;"],
            ["A", "y", "knows A.y;"],
            ["z", "u8", "let z: u8 = y;"],
        ]
    );
}

type Written = (&'static str, Vec<String>);

#[test]
fn steps_keep_every_role_block_and_send_in_source_order() {
    let protocol = shape();
    let local = |local: &Local| match local {
        Local::Declare(declaration) => declared(declaration).join("|"),
        Local::Compute(stmt) => text(stmt.span()).to_string(),
    };
    let steps: Vec<(&str, Vec<Written>)> = (protocol.steps.iter())
        .map(|step| {
            let actions = step.actions.iter().map(|action| match action {
                Action::Block(block) => {
                    let role = text(block.role.span);
                    assert_eq!(role, protocol.roles[block.role.id].name);
                    assert!(text(block.extent).starts_with(&format!("{role} {{")));
                    assert!(text(block.extent).ends_with('}'));
                    (role, block.body.iter().map(local).collect())
                }
                Action::Send(send) => {
                    assert!(!send.reveal);
                    assert_eq!(text(send.span), send.name);
                    let route = format!("{} -> {}", text(send.from.span), text(send.to.span));
                    let whole = format!("{route}: {};", send.name);
                    assert_eq!(text(send.extent), whole);
                    ("send", vec![whole])
                }
            });
            (text(step.span), actions.collect())
        })
        .collect();
    let owned = |stmts: &[&str]| stmts.iter().map(ToString::to_string).collect();
    assert_eq!(
        steps,
        [
            (
                "one",
                vec![
                    ("A", owned(&["a|u8|let mut a: u8 = 3;", "a = a + 1"])),
                    ("A", owned(&["r||let r = random(bool);", "assert r == r"])),
                    (
                        "B",
                        owned(&[
                            "{ let inner = true; assert inner; }",
                            "n||nonce n = random(u8);"
                        ])
                    ),
                    ("send", owned(&["A -> B: a;"])),
                    ("send", owned(&["A -> B: first;"])),
                ]
            ),
            ("two", vec![("B", owned(&["b||let b = a;"]))]),
        ]
    );
}

#[test]
fn names_and_whole_constructs_have_their_own_spans() {
    let protocol = shape();
    assert_eq!(text(protocol.span), "Shape");
    assert_eq!(text(protocol.extent), SOURCE["// é\n".len()..].trim_end());
    let roles: Vec<_> = (protocol.roles.iter())
        .map(|r| (text(r.span), text(r.extent).split_whitespace().last()))
        .collect();
    assert_eq!(roles, [("A", Some("}")), ("B", Some("}"))]);
    assert!(text(protocol.roles[1].extent).starts_with("role B {"));
    assert_eq!(
        text(protocol.steps[1].extent),
        "step two { B { let b = a; } }"
    );
    let [verify] = &protocol.verifies[..] else {
        panic!("{:?}", protocol.verifies)
    };
    assert_eq!(verify.role.map(|role| text(role.span)), Some("B"));
    assert!(text(verify.extent).starts_with("verify B {"));
    assert!(text(verify.extent).ends_with('}'));
    let asserted: Vec<&str> = (verify.asserts.iter())
        .map(|stmt| match stmt {
            Stmt::Assert {
                cond: Expr::Binary { lhs, .. },
                ..
            } => text(lhs.span()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(asserted, ["a", "z"]);
}

#[test]
fn a_reveal_is_a_send_and_the_word_stays_a_name() {
    let sends = |source: &str| -> Vec<(bool, String)> {
        let checked = load(source).checked.unwrap_or_else(|e| panic!("{e:?}"));
        let steps = checked.protocol.unwrap().steps;
        (steps.iter().flat_map(|step| &step.actions))
            .filter_map(|action| match action {
                Action::Send(send) => {
                    let written = &source[send.extent.start..send.extent.end];
                    Some((send.reveal, written.to_string()))
                }
                Action::Block(_) => None,
            })
            .collect()
    };
    let source = SOURCE.replace("A -> B: first;", "reveal A -> B: first;");
    let expected = [
        (false, "A -> B: a;".to_string()),
        (true, "reveal A -> B: first;".to_string()),
    ];
    assert_eq!(sends(&source), expected);

    let named = "protocol P { role reveal {} role B {}
        step s { reveal { let reveal = true; let on = reveal; }
            reveal -> B: reveal; reveal reveal -> B: on; } }";
    let expected = [
        (false, "reveal -> B: reveal;".to_string()),
        (true, "reveal reveal -> B: on;".to_string()),
    ];
    assert_eq!(sends(named), expected);

    for (malformed, at) in [
        ("reveal A { let q = true; }", "{"),
        ("reveal C -> B: a;", "C"),
        ("reveal A -> C: a;", "C"),
        ("reveal A -> B a;", "a"),
        ("reveal A -> B: a + 1;", "+"),
    ] {
        let source = SOURCE.replace("A -> B: a;", malformed);
        let errors = load(&source).checked.expect_err(malformed);
        assert_eq!(&source[errors[0].span.start..errors[0].span.end], at);
    }
}
