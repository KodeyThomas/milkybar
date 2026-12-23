use milkybar_lang::preview::{Caller, Checked, check};

fn test_names(program: &Checked) -> Vec<&str> {
    program
        .program
        .tests
        .iter()
        .map(|t| t.name.as_str())
        .collect()
}

const ROOT: &str = r#"
fn accepted(enabled: bool) -> bool { return enabled; }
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
test "enabled requests pass" { assert(accepted(true)); }
"#;

#[test]
fn one_definition_has_test_and_protocol_edges() {
    let program = check("main.mb", |path| {
        (path == "main.mb").then(|| ROOT.to_string())
    })
    .checked
    .expect("mixed module resolves");
    assert_eq!(program.functions.len(), 1);
    assert_eq!(program.calls.len(), 2);
    assert_eq!(test_names(&program), ["enabled requests pass"]);
    assert_eq!(program.protocol.expect("root protocol").name, "Approval");
    assert_eq!(program.calls[0].target, program.calls[1].target);
    assert!(
        program
            .calls
            .iter()
            .any(|c| matches!(c.caller, Caller::Test(_)))
    );
    assert!(
        program
            .calls
            .iter()
            .any(|c| matches!(c.caller, Caller::Protocol(_)))
    );
}

#[test]
fn imported_definition_is_shared_and_private_use_fails() {
    let root = ROOT
        .replace(
            "fn accepted(enabled: bool) -> bool { return enabled; }",
            "import \"rules.mb\" as rules;",
        )
        .replace("accepted(", "rules::accepted(");
    let rules = "pub fn accepted(enabled: bool) -> bool { return enabled; }\n\
                 test \"library\" { assert(accepted(true)); }";
    let load = |path: &str, rules: &str| match path {
        "main.mb" => Some(root.clone()),
        "rules.mb" => Some(rules.to_string()),
        _ => None,
    };
    let program = check("main.mb", |path| load(path, rules))
        .checked
        .expect("public call resolves");
    assert_eq!(program.functions.len(), 1);
    assert_eq!(program.calls.len(), 2);
    assert_eq!(test_names(&program), ["enabled requests pass"]);
    assert_eq!(program.calls[0].target, program.calls[1].target);
    let errors = check("main.mb", |path| load(path, &rules[4..]))
        .checked
        .unwrap_err();
    assert_eq!(errors.len(), 2);
    assert!(errors.iter().all(|e| e.message.contains("private")));
    assert_ne!(errors[0].span, errors[1].span);
}

#[test]
fn diamond_loads_a_function_once() {
    let files = [
        (
            "main.mb",
            "import \"a.mb\" as a; import \"b.mb\" as b; protocol P { role A {} step s { A { let x = true; } } } test \"x\" { assert(true); }",
        ),
        (
            "a.mb",
            "import \"shared.mb\" as shared; fn a() -> bool { return shared::f(); }",
        ),
        (
            "b.mb",
            "import \"shared.mb\" as shared; fn b() -> bool { return shared::f(); }",
        ),
        ("shared.mb", "pub fn f() -> bool { return true; }"),
    ];
    let program = check("main.mb", |path| {
        files
            .iter()
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
    .checked
    .expect("diamond resolves");
    assert_eq!(program.functions.len(), 3);
    assert_eq!(program.calls.len(), 2);
    assert_eq!(program.calls[0].target, program.calls[1].target);
}

#[test]
fn a_broken_shared_module_is_reported_once_without_unresolved_calls() {
    let importer = "import \"shared.mb\" as shared; pub fn f() -> bool { return shared::f(); }";
    let loaded = check("main.mb", |path| {
        let text = match path {
            "main.mb" => {
                "import \"a.mb\" as a; import \"b.mb\" as b; test \"x\" { assert a::f(); }"
            }
            "a.mb" | "b.mb" => importer,
            "shared.mb" => "pub fn f() -> bool { return }",
            _ => return None,
        };
        Some(text.to_string())
    });
    let errors = loaded.checked.unwrap_err();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(loaded.sources.locate(errors[0].span), "shared.mb:1:29");
}

#[test]
fn malformed_and_duplicate_items_are_rejected() {
    let malformed = "fn f() -> bool { return true; protocol P { role A {} }";
    let errors = check("main.mb", |path| {
        (path == "main.mb").then(|| malformed.to_string())
    })
    .checked
    .unwrap_err();
    assert_eq!(errors[0].code, "L0101");

    let duplicate = "fn f() -> bool { return true; } fn f() -> bool { return false; }";
    let errors = check("main.mb", |path| {
        (path == "main.mb").then(|| duplicate.to_string())
    })
    .checked
    .unwrap_err();
    assert_eq!(errors[0].code, "L0201");
}

#[test]
fn an_unknown_name_of_a_module_reads_as_written_and_takes_no_item_of_the_root() {
    let root = "import \"lib/rates.mb\" as rates;
const missing: u8 = 1;
pub fn total() -> u8 { return rates::shared() + missing; }
";
    for (body, message, at) in [
        (
            "return missing;",
            "unknown variable or constant `missing`",
            "missing",
        ),
        (
            "missing = 2; return 1;",
            "unknown variable `missing`",
            "missing",
        ),
    ] {
        let module = format!("pub fn shared() -> u8 {{ {body} }}\n");
        let loaded = check("app/main.mb", |path| match path {
            "app/main.mb" => Some(root.to_string()),
            "app/lib/rates.mb" => Some(module.clone()),
            _ => None,
        });
        let errors = loaded.checked.expect_err("the module has no such name");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].message, message);
        let (start, path, text) = loaded.sources.file(errors[0].span.start);
        assert_eq!(path, "app/lib/rates.mb");
        let site = &text[errors[0].span.start - start..errors[0].span.end - start];
        assert!(site.starts_with(at), "{site}");
    }
}

/// Two files are two modules even if their texts are equal, so no value passes between them. Two
/// spellings of one path are one module.
#[test]
fn the_types_of_equal_files_do_not_mix() {
    let key = "pub struct Key { id: u8 }
pub fn made() -> Key { return Key { id: 1 }; }
pub fn id(key: Key) -> u8 { return key.id; }
";
    let root = |second: &str| {
        format!(
            "import \"a/key.mb\" as one;
import \"{second}\" as two;
pub fn mixed() -> u8 {{ return one::id(two::made()); }}
"
        )
    };
    let load = |second: &str| {
        let root = root(second);
        check("main.mb", |path| match path {
            "main.mb" => Some(root.clone()),
            "a/key.mb" | "b/key.mb" => Some(key.to_string()),
            _ => None,
        })
        .checked
    };
    let errors = load("b/key.mb").expect_err("two types");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, milkybar_lang::codes::TYPE_MISMATCH);
    load("./b/../a/key.mb").expect("one module");
}
