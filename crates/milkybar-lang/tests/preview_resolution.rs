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
