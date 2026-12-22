use milkybar_lang::preview::{Loaded, check};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, run_tests};

const APPROVAL: &str = r#"fn accepted(enabled: bool) -> bool {
    return enabled;
}

protocol Approval {
    role Client {}
    role Server {}

    step submit {
        Client { let enabled = true; }
        Client -> Server: enabled;
        Server { let ok = accepted(enabled); }
    }

    verify Server { assert ok; }
}

test "enabled requests pass" {
    assert(accepted(true));
}
"#;

const RULES: &str = r#"pub fn accepted(enabled: bool) -> bool {
    return enabled;
}

test "library self check" {
    assert(accepted(true));
}
"#;

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
}

fn single(source: &str) -> Loaded {
    load(&[("main.mb", source)])
}

fn errors(source: &str) -> Vec<Diagnostic> {
    single(source).checked.expect_err("rejected")
}

fn codes_of(source: &str) -> Vec<&'static str> {
    errors(source).iter().map(|d| d.code).collect()
}

#[test]
fn each_diagnostic_belongs_to_the_stage_that_found_it() {
    use milkybar_source::Stage;

    let stages = |files: &[(&str, &str)]| -> Vec<(&str, Stage)> {
        let loaded = load(files);
        let errors = loaded.checked.as_ref().expect_err("rejected");
        errors.iter().map(|d| (d.code, loaded.stage(d))).collect()
    };
    let import = "import \"lib.mb\" as lib;\nfn f() -> bool { return lib::g(); }\n";
    for (root, library, expected) in [
        (
            "test \"t\" { assert x; }",
            "",
            vec![(codes::UNKNOWN_NAME, Stage::Resolve)],
        ),
        (
            "fn f() -> bool { return f(); }",
            "",
            vec![(codes::RECURSION, Stage::Resolve)],
        ),
        (
            "fn f(x: [(); 1]) -> bool { return true; }",
            "",
            vec![(codes::UNSUPPORTED, Stage::Type)],
        ),
        (
            "test \"t\" { while true { } }",
            "",
            vec![(codes::UNSUPPORTED, Stage::Parse)],
        ),
        (
            import,
            "fn g() -> bool { return true; }",
            vec![(codes::PRIVATE_ITEM, Stage::Resolve)],
        ),
        (
            import,
            "pub fn g() -> bool { return true }",
            vec![(codes::SYNTAX, Stage::Parse)],
        ),
        (
            import,
            "import \"none.mb\" as n; pub fn g() -> bool { return true; }",
            vec![(codes::IMPORT_NOT_FOUND, Stage::Resolve)],
        ),
        (
            "fn f() -> bool { return true; } test \"t\" { assert f(true); }",
            "",
            vec![(codes::ARITY, Stage::Type)],
        ),
    ] {
        let found = stages(&[("main.mb", root), ("lib.mb", library)]);
        assert_eq!(found, expected, "{root}\n{library}");
    }
}

fn with(from: &str, to: &str) -> String {
    assert!(APPROVAL.contains(from), "{from}");
    APPROVAL.replace(from, to)
}

fn imported() -> String {
    let body = "fn accepted(enabled: bool) -> bool {\n    return enabled;\n}\n";
    with(body, "import \"rules.mb\" as rules;\n").replace("accepted(", "rules::accepted(")
}

fn outcomes(loaded: Loaded) -> Vec<(String, bool)> {
    let checked = loaded.checked.expect("checks");
    run_tests(&checked.program, &InterpOptions::default())
        .into_iter()
        .map(|t| (t.name, matches!(t.outcome, Outcome::Ok { .. })))
        .collect()
}

#[test]
fn c01_c02_approval_checks_and_runs_one_root_test() {
    let expected = [("enabled requests pass".to_string(), true)];
    assert_eq!(outcomes(single(APPROVAL)), expected);
    let root = imported();
    let files = [("main.mb", root.as_str()), ("rules.mb", RULES)];
    assert_eq!(outcomes(load(&files)), expected);
    let checked = load(&files).checked.expect("checks");
    assert_eq!(checked.functions.len(), 1);
    assert_eq!(checked.calls[0].target, checked.calls[1].target);
}

#[test]
fn c03_private_import_rejects_both_callers_at_both_sites() {
    let root = imported();
    let loaded = load(&[("main.mb", &root), ("rules.mb", &RULES[4..])]);
    let errors = loaded.checked.expect_err("private");
    assert_eq!(errors.len(), 2);
    for error in &errors {
        assert_eq!(error.code, codes::PRIVATE_ITEM);
        let definition = error.notes[0].1.expect("definition site");
        assert_eq!(loaded.sources.file(definition.start).1, "rules.mb");
        assert_eq!(loaded.sources.file(error.span.start).1, "main.mb");
    }
}

#[test]
fn a_type_error_hides_no_item_and_no_call() {
    let root = imported().replace("assert ok;", "assert ok == 1u8;");
    let files = |rules| [("main.mb", root.clone()), ("rules.mb", rules)];
    let load = |files: &[(&str, String)]| {
        let files: Vec<_> = files.iter().map(|(p, s)| (*p, s.as_str())).collect();
        load(&files)
    };
    let loaded = load(&files(RULES.to_string()));
    assert!(loaded.checked.is_err());
    let (functions, calls) = loaded.resolved().expect("the names resolve");
    assert_eq!(functions[0].name, "accepted");
    assert_eq!(calls.len(), 2);
    let [(target, at)] = loaded.other_calls[..] else {
        panic!("the test of the library calls it once")
    };
    assert_eq!(target, functions[0].id);
    assert_eq!(loaded.sources.file(at.start).1, "rules.mb");
    let outline: Vec<_> = (loaded.modules.iter())
        .map(|m| (m.path.as_str(), m.items.iter().map(|i| i.name.as_str())))
        .map(|(path, items)| (path, items.collect::<Vec<_>>()))
        .collect();
    assert_eq!(
        outline,
        [
            ("main.mb", vec!["Approval", "enabled requests pass"]),
            ("rules.mb", vec!["accepted", "library self check"]),
        ]
    );

    for (rules, modules) in [(RULES[4..].to_string(), 2), (RULES.replace(';', ""), 1)] {
        let loaded = load(&files(rules));
        assert!(loaded.resolved().is_none());
        assert_eq!(loaded.modules.len(), modules);
    }
}

#[test]
fn each_item_covers_its_declaration_and_its_name() {
    let source = "const N: u8 = 1u8;
pub type Id = distinct u8;
struct Pair { a: u8, b: u8 }
enum Choice { None, One(Id) }
field F = 7;
type Small = u8;
pub fn f() -> u8 { return N; }
property holds(x: u8) { assert x == x; }
protocol P { role A {} step s { A { let x = 1u8; } } }
test \"t\" { assert true; }";
    let loaded = single(source);
    let items = &loaded.modules[0].items;
    let text = |s: milkybar_lang::Span| &source[s.start..s.end];
    let declared: Vec<_> = items.iter().map(|i| text(i.extent)).collect();
    assert_eq!(declared, source.lines().collect::<Vec<_>>());
    let names: Vec<_> = items.iter().map(|i| text(i.span)).collect();
    assert_eq!(
        names,
        [
            "N", "Id", "Pair", "Choice", "F", "Small", "f", "holds", "P", "test"
        ]
    );
    let parts: Vec<_> = items[8].children.iter().map(|c| text(c.extent)).collect();
    assert_eq!(parts, ["role A {}", "step s { A { let x = 1u8; } }"]);
}

#[test]
fn c04_deleting_the_send_leaves_the_server_binding_unbound() {
    let source = with("        Client -> Server: enabled;\n", "");
    let errors = errors(&source);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, codes::UNKNOWN_NAME);
    assert_eq!(
        errors[0].span.start,
        source.find("enabled); }").expect("server call")
    );
}

#[test]
fn c05_parenthesised_assert_has_the_same_operand() {
    let helper = |assert: &str| {
        let source = format!("fn f(ok: bool) -> bool {{ {assert} return ok; }}");
        let checked = single(&source).checked.expect("checks");
        checked.functions[0].rejects.expect("may reject")
    };
    assert_eq!(helper("assert ok;").start, helper("assert(ok);").start);
    assert!(single(&with("assert ok;", "assert(ok);")).checked.is_ok());
}

#[test]
fn c06_unbound_name_is_located_after_a_multibyte_test_name() {
    let source = format!("{APPROVAL}test \"é\" {{ assert missing; }}\n");
    let loaded = single(&source);
    let errors = loaded.checked.expect_err("unbound");
    assert_eq!(errors.len(), 1, "{errors:?}");
    let span = loaded
        .sources
        .to_file_span(errors[0].span)
        .expect("located");
    let registry = loaded.sources.registry();
    let (line, column) = registry.char_line_col(span).expect("chars");
    assert_eq!(column, 19);
    assert_eq!(registry.byte_line_col(span), Some((line, 20)));
}

#[test]
fn c161_a_carriage_return_needs_a_line_feed() {
    let located = |files: &[(&str, &str)]| {
        let loaded = load(files);
        let errors = loaded.checked.expect_err("rejected");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::UNEXPECTED_CHAR);
        let span = loaded.sources.to_file_span(errors[0].span).unwrap();
        assert_eq!(span.end, span.start + 1);
        let registry = loaded.sources.registry();
        let (line, column) = registry.char_line_col(span).unwrap();
        let path = registry.path(span.file).unwrap().to_string();
        (path, span.start, line, column)
    };
    for (source, start, line, column) in [
        ("// note\rfn g() -> bool { return x; }\n", 7, 1, 8),
        ("fn f() -> bool {\r\n    return\rtrue;\r\n}\r\n", 28, 2, 11),
        ("// é\ntest \"é\rb\" { assert true; }\n", 14, 2, 8),
        ("fn f() -> bytes { return b\"a\rb\"; }", 28, 1, 29),
        ("fn f() -> bool { return true; }\r", 31, 1, 32),
        ("// a\r\r\nfn f() -> bool { return true; }\n", 4, 1, 5),
    ] {
        let site = ("main.mb".to_string(), start, line, column);
        assert_eq!(located(&[("main.mb", source)]), site, "{source:?}");
    }
    let root = "import \"lib.mb\" as lib;\ntest \"t\" { assert lib::g(); }\n";
    let library = "// é\npub fn g() -> bool { return true; } // a\rb\n";
    assert_eq!(
        located(&[("main.mb", root), ("lib.mb", library)]),
        ("lib.mb".to_string(), 46, 2, 41)
    );
    assert_eq!(
        outcomes(single(&APPROVAL.replace('\n', "\r\n"))),
        outcomes(single(APPROVAL))
    );
}

#[test]
fn c07_skipped_rejecting_helper_is_checked_and_not_called() {
    let source = "fn helper() -> bool { assert false; return true; }\n\
                  fn wrapper() -> bool { return true || helper(); }\n\
                  fn pure() -> bool { return true; }\n\
                  test \"skips\" { assert(wrapper()); }\n\
                  test \"calls\" { assert(false || helper()); }";
    let checked = single(source).checked.expect("checks");
    let site = checked.functions[0].rejects.expect("helper may reject");
    assert_eq!(site.start, source.find("assert false").expect("assert"));
    assert_eq!(checked.functions[1].rejects, Some(site));
    assert_eq!(checked.functions[2].rejects, None);
    assert_eq!(
        outcomes(single(source)),
        [("skips".to_string(), true), ("calls".to_string(), false)]
    );
    assert_eq!(
        codes_of("fn f() -> bool { return true || missing(); }"),
        [codes::UNKNOWN_NAME]
    );
}

#[test]
fn c07_a_skipped_helper_is_type_checked() {
    let source = "fn helper() -> bool { assert false; return helped(true); }\n\
                  fn helped() -> bool { return true; }\n\
                  test \"skips\" { assert true || helper(); }";
    let errors = errors(source);
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, codes::ARITY);
    assert_eq!(errors[0].span.start, source.find("helped(true)").unwrap());
}

#[test]
fn a_rejection_summary_keeps_its_imported_assertion_site() {
    let rules = "pub fn check(x: bool) -> bool { assert x; return x; }";
    let root = "import \"rules.mb\" as rules;\n\
                fn outer(x: bool) -> bool { return rules::check(x); }";
    let loaded = load(&[("main.mb", root), ("rules.mb", rules)]);
    let checked = loaded.checked.expect("checks");
    let site = checked.functions[1].rejects.expect("transitive");
    assert_eq!(loaded.sources.file(site.start).1, "rules.mb");
}

#[test]
fn a_non_preview_parameter_type_fails_both_callers() {
    for (ty, first) in [
        ("u8", codes::TYPE_MISMATCH),
        ("[(); 1]", codes::UNSUPPORTED),
    ] {
        let source = with("enabled: bool", &format!("enabled: {ty}"));
        let errors = errors(&source);
        assert_eq!(errors[0].code, first);
        let arguments: Vec<_> = errors
            .iter()
            .filter(|e| e.code == codes::TYPE_MISMATCH && !e.notes.is_empty())
            .map(|e| e.span.start)
            .collect();
        assert_eq!(
            arguments,
            [
                source.find("true));").expect("test argument"),
                source.find("enabled); }").expect("role argument"),
            ]
        );
    }
}

fn accepts(source: &str) {
    if let Err(errors) = single(source).checked {
        panic!("{source}: {errors:?}");
    }
}

#[test]
fn integers_use_the_expected_type_and_default_to_u64() {
    for bits in ["u8", "u16", "u32", "u64", "u128", "u256"] {
        accepts(&format!(
            "fn f(x: {bits}) -> {bits} {{ let y: {bits} = 7; return (x + y) *% 2 - 0x1{bits}; }}"
        ));
    }
    accepts("fn f() -> u64 { let x = 1_000; return x; }");
    accepts("fn f(x: u64) -> bool { return x as u8 < 5 && 0b101 < x && ~x >> 3u8 != x; }");
    for (source, code, site) in [
        (
            "fn f(x: u8, y: u64) -> bool { return x == y; }",
            codes::TYPE_MISMATCH,
            "y; }",
        ),
        (
            "fn f() -> u64 { return 1u8 + 1u64; }",
            codes::TYPE_MISMATCH,
            "1u8 +",
        ),
        ("fn f() -> bool { return 1; }", codes::TYPE_MISMATCH, "1; }"),
        (
            "fn f() -> bool { return true < false; }",
            codes::TYPE_MISMATCH,
            "true <",
        ),
        ("test \"t\" { assert 1u8; }", codes::TYPE_MISMATCH, "1u8; }"),
        (
            "fn f() -> u8 { return 256; }",
            codes::OUT_OF_RANGE,
            "256; }",
        ),
        (
            "fn f() -> u8 { return 0x100u8; }",
            codes::OUT_OF_RANGE,
            "0x100u8",
        ),
        (
            "fn f() -> u8 { return 1u512; }",
            codes::BAD_INT_LITERAL,
            "u512",
        ),
    ] {
        let errors = errors(source);
        assert_eq!(errors.len(), 1, "{source}: {errors:?}");
        assert_eq!(errors[0].code, code, "{source}");
        assert_eq!(Some(errors[0].span.start), source.find(site), "{source}");
    }
}

#[test]
fn a_hexadecimal_literal_needs_a_suffix() {
    for (literal, bytes) in [("0x41", "\\x41"), ("0xABC", "\\x0a\\xbc")] {
        let source = format!("fn f(x: u8) -> bool {{ return x == ({literal}); }}");
        let errors = errors(&source);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::BAD_INT_LITERAL);
        let start = source.find(literal).unwrap();
        assert_eq!(
            (errors[0].span.start, errors[0].span.end),
            (start, start + literal.len())
        );
        let help = errors[0].help.as_deref().expect("a suggestion");
        for form in [format!("`{literal}u64`"), format!("`b\"{bytes}\"`")] {
            assert!(help.contains(&form), "{help}");
        }
    }
}

#[test]
fn an_unsupported_type_is_named_at_its_site() {
    for ty in ["()", "[(); 4]", "secret [(); 4]", "Checked<()>"] {
        for source in [
            format!("fn f(x: {ty}) -> bool {{ return true; }}"),
            format!("fn f() -> {ty} {{ let x: bool = true; return x; }}"),
            format!("test \"t\" {{ let x: {ty} = true; assert true; }}"),
        ] {
            let errors = errors(&source);
            assert_eq!(errors[0].code, codes::UNSUPPORTED, "{source}: {errors:?}");
            assert!(errors[0].message.contains(&format!("type `{ty}`")));
            let span = errors[0].span;
            assert_eq!(&source[span.start..span.end], ty, "{source}");
        }
    }
    let cast = errors("test \"t\" { assert (true as Bytes<4>) == true; }");
    assert_eq!(cast[0].code, codes::UNSUPPORTED);
    assert_eq!(cast[0].span, milkybar_lang::Span::new(27, 32));
    for (source, site) in [
        ("fn f(x: ) -> bool { return true; }", ") ->"),
        ("fn f(x: [u8; 4) -> bool { return true; }", ") ->"),
        ("fn f(x: [u8]) -> bool { return true; }", "]) ->"),
    ] {
        let errors = errors(source);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::SYNTAX);
        assert!(!errors[0].message.contains("end of file"), "{errors:?}");
        assert_eq!(Some(errors[0].span.start), source.find(site));
    }
    let deep = format!(
        "fn f(x: {}u8) -> bool {{ return true; }}",
        "[".repeat(100_000)
    );
    assert_eq!(codes_of(&deep), [codes::TOO_DEEP]);
}

#[test]
fn roles_and_functions_cannot_capture_other_scopes() {
    let cases = [
        with(
            "accepted(enabled); }",
            "accepted(enabled); }\n        Client { assert ok; }",
        ),
        with(
            "verify Server { assert ok; }",
            "verify Client { assert ok; }",
        ),
        with("return enabled;", "return ok;"),
        with("assert(accepted(true));", "assert(enabled);"),
        with("let enabled = true;", "let enabled = enabled;"),
    ];
    for source in cases {
        assert_eq!(codes_of(&source), [codes::UNKNOWN_NAME], "{source}");
    }
}

#[test]
fn a_session_scope_rejects_a_second_binding() {
    let cases = [
        with(
            "Server { let ok = accepted(enabled); }",
            "Server { let ok = accepted(enabled); let enabled = false; }",
        ),
        with(
            "Client -> Server: enabled;",
            "Client -> Server: enabled;\n        Client -> Server: enabled;",
        ),
        with(
            "    verify Server",
            "    step again { Client { let enabled = false; } }\n\n    verify Server",
        ),
        with("enabled: bool)", "enabled: bool, enabled: bool)")
            .replace("accepted(true)", "accepted(true, true)")
            .replace("accepted(enabled)", "accepted(enabled, enabled)"),
        "fn f() -> bool { let a = true; let a = true; return a; }".to_string(),
    ];
    for source in cases {
        assert_eq!(codes_of(&source), [codes::DUPLICATE], "{source}");
    }
    let shadowed = "fn f(a: bool) -> bool { let a = !a; return a; }";
    assert!(single(shadowed).checked.is_ok());
}

#[test]
fn call_arity_recursion_and_annotations_are_checked() {
    let arity = errors(&with("accepted(true)", "accepted(true, false)"));
    assert_eq!(arity.len(), 1);
    assert_eq!(arity[0].code, codes::ARITY);
    assert_eq!(arity[0].notes.len(), 1);
    assert_eq!(
        codes_of("fn f() -> bool { return f(); }"),
        [codes::RECURSION]
    );
    let cycle = errors("fn f() -> bool { return g(); } fn g() -> bool { return f(); }");
    assert_eq!(cycle.len(), 1);
    assert_eq!(cycle[0].code, codes::RECURSION);
    assert_eq!(cycle[0].span.start, "fn ".len());
    assert_eq!(
        codes_of("fn f(x: Bool) -> bool { return true; }"),
        [codes::UNKNOWN_NAME]
    );
    assert!(
        single("fn f(x: bool) -> bool { let y: bool = x == true && x != false; return y; }")
            .checked
            .is_ok()
    );
}

#[test]
fn constructs_outside_the_preview_are_unsupported_not_accepted() {
    for source in [
        "fn f(x: u8) -> u8 { return x ++ x; }",
        "fn f() -> bool { let x = b\"a\"; return true; }",
        "fn f(x: Bytes<4>) -> bool { return true; }",
        "fn f() -> bool { let x = (); return true; }",
        "fn f() -> bool { while true {} return true; }",
        "fn f(x: bool) -> bool { match x { true => return x; } }",
        "fn f() -> bool { set a = true; return a; }",
        "trait A { fn f() -> bool; }",
        "protocol P { role A { state x = 1; } step s { A { let x = true; } } }",
    ] {
        assert_eq!(codes_of(source), [codes::UNSUPPORTED], "{source}");
    }
}

const SHAPES: &str = "pub struct Point { x: u8, y: [u16; 2] }
pub fn origin() -> Point { return Point { x: 0, y: [0; 2] }; }
struct Hidden { v: u8 }
fn empty(h: Hidden) -> bool { return h.v == 0; }
test \"t\" { assert empty(Hidden { v: 0 }); }";

#[test]
fn arrays_and_structures_are_shared_between_modules() {
    let root = "import \"shapes.mb\" as shapes;
struct Point { x: u8, y: [u16; 2] }
struct Path { ends: [shapes::Point; 2], tag: Point, }
fn path(tag: Point) -> Path { return Path { tag: tag, ends: [shapes::origin(); 2] }; }
test \"nested\" {
    let p = path(Point { y: [1, 2], x: 3 });
    assert p.tag.y[1] == 2 && p.ends[1] == shapes::Point { x: 0, y: [0, 0] };
    assert len(p.ends) == 2 && len(p.tag.y) == 2;
}
test \"index\" { let i = 2; assert path(Point { x: 0, y: [0; 2] }).tag.y[i] == 0; }";
    let files = [("main.mb", root), ("shapes.mb", SHAPES)];
    let checked = load(&files).checked.expect("checks");
    let names: Vec<_> = (checked.program.structs.iter())
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["shapes.mb::Point", "shapes.mb::Hidden", "Point", "Path"]
    );
    assert_eq!(
        outcomes(load(&files)),
        [("nested".to_string(), true), ("index".to_string(), false)]
    );
    for (from, to, code, site) in [
        (
            "(tag: Point)",
            "(tag: shapes::Point)",
            codes::TYPE_MISMATCH,
            "tag, ends",
        ),
        (
            "shapes::Point;",
            "shapes::Hidden;",
            codes::PRIVATE_ITEM,
            "ends: [",
        ),
        ("shapes::Point;", "Hidden;", codes::UNKNOWN_NAME, "ends: ["),
        (
            "shapes::Point {",
            "shapes::Hidden {",
            codes::PRIVATE_ITEM,
            "shapes::Hidden {",
        ),
        ("x: 3 }", "x: 300 }", codes::OUT_OF_RANGE, "300"),
        (
            ", x: 3 }",
            " }",
            codes::MISSING_FIELDS,
            "Point { y: [1, 2] }",
        ),
        ("p.tag.y[1]", "p.tag.z[1]", codes::UNKNOWN_NAME, "p.tag.z"),
        ("p.tag.y[1]", "p.tag.y[2]", codes::OUT_OF_RANGE, "2] =="),
        (
            "[1, 2], x",
            "[1, 2, 3], x",
            codes::TYPE_MISMATCH,
            "[1, 2, 3]",
        ),
        (
            "struct Path {",
            "struct Path { ends: u8,",
            codes::DUPLICATE,
            "ends: [",
        ),
        (
            "struct Path {",
            "struct path {",
            codes::DUPLICATE,
            "path(tag",
        ),
    ] {
        assert!(root.contains(from), "{from}");
        let changed = root.replacen(from, to, 1);
        let errors = load(&[("main.mb", &changed), ("shapes.mb", SHAPES)])
            .checked
            .expect_err(to);
        let found = errors.iter().find(|e| e.code == code);
        let found = found.unwrap_or_else(|| panic!("{to}: {errors:?}"));
        assert_eq!(
            Some(found.span.start),
            changed.find(site),
            "{to}: {errors:?}"
        );
    }
    let private = SHAPES.replacen("pub struct Point", "struct Point", 1);
    let loaded = load(&[("main.mb", root), ("shapes.mb", &private)]);
    let errors = loaded.checked.expect_err("private");
    let codes_found: Vec<_> = errors.iter().map(|e| e.code).collect();
    assert_eq!(codes_found[0], codes::PRIVATE_IN_PUBLIC);
    assert_eq!(codes_found[1..], [codes::PRIVATE_ITEM; 2]);
}

#[test]
fn malformed_modules_are_rejected() {
    for source in [
        "protocol P { role A {} step s {} }",
        "protocol P { step s { A { let x = true; } } }",
        "test \"empty\" { let x = true; }",
        "test \"a branch\" { if true { let x = true; } else {} }",
        "test \"early\" { return; assert false; }",
        "property p(x: bool) { if x { return; } assert false; }",
        "protocol P { role A {} step s { A { return; } } }",
        "fn f() -> bool { return true; } import \"a.mb\" as a;",
        "fn let() -> bool { return true; }",
        "struct S { a: u8 b: u8 }",
        "struct { a: u8 }",
    ] {
        assert_eq!(codes_of(source), [codes::SYNTAX], "{source}");
    }
    assert_eq!(
        codes_of("protocol P { role A {} step s { B { let x = true; } } }"),
        [codes::UNKNOWN_NAME]
    );
    assert_eq!(codes_of("test \"x { assert true; }"), [codes::UNTERMINATED]);
}

#[test]
fn legacy_spellings_outside_the_preview_grammar_are_rejected() {
    let cases = [
        (
            "fn f(x: bool) -> bool { return x; } test \"t\" { assert f(true,); }",
            codes::SYNTAX,
            ");",
        ),
        (
            "// a /* b\ntest \"t\" { assert /* c */ true; }",
            codes::UNSUPPORTED,
            "/* c",
        ),
        (
            "test \"\\\\n\\n\" { assert true; }",
            codes::BAD_ESCAPE,
            "\\n\" {",
        ),
        ("import \"a\\t.mb\" as a;", codes::BAD_ESCAPE, "\\t"),
    ];
    for (source, code, site) in cases {
        let errors = errors(source);
        assert_eq!(errors.len(), 1, "{source}: {errors:?}");
        assert_eq!(errors[0].code, code, "{source}");
        assert_eq!(Some(errors[0].span.start), source.rfind(site), "{source}");
    }
    let accepted = "// a /* b\ntest \"/* \\\"\\\\\" { let mut = true; assert mut; }";
    assert_eq!(outcomes(single(accepted)), [("/* \"\\".to_string(), true)]);
}

#[test]
fn a_long_operator_chain_is_a_diagnostic() {
    let source = format!(
        "test \"t\" {{ assert true{}; }}",
        " && true".repeat(100_000)
    );
    assert_eq!(codes_of(&source), [codes::TOO_DEEP]);
}

#[test]
fn imported_modules_are_checked_without_running_their_tests() {
    let rules = "pub fn f() -> bool { return true; }\ntest \"bad\" { assert missing; }";
    let loaded = load(&[
        (
            "main.mb",
            "import \"rules.mb\" as rules; test \"root\" { assert(rules::f()); }",
        ),
        ("rules.mb", rules),
    ]);
    let errors = loaded.checked.expect_err("imported test is checked");
    assert_eq!(errors.len(), 1);
    assert_eq!(loaded.sources.file(errors[0].span.start).1, "rules.mb");
}
