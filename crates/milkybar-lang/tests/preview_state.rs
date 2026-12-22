use milkybar_lang::preview::{Loaded, SymbolKind, check, format};
use milkybar_lang::{codes, module};
use milkybar_source::Stage;

type Found<'s> = (Stage, &'static str, &'s str);

fn load(source: &str) -> Loaded {
    check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    })
}

fn found(source: &str) -> Vec<Found<'_>> {
    let loaded = load(source);
    let Err(errors) = &loaded.checked else {
        return Vec::new();
    };
    (errors.iter())
        .map(|d| {
            let text = &source[d.span.start..d.span.end];
            (loaded.stage(d), d.code, text)
        })
        .collect()
}

fn desk(field: &str, body: &str) -> String {
    format!(
        "protocol P {{ role Desk {{ {field} }} role Client {{ public on = true; }}
            step s {{ Desk {{ {body} }} }} }}"
    )
}

const COUNTER: &str = "state public n: Counter = 0;";
const FIELD: &str = "state public count: u64 = 0;";

#[test]
fn c144_a_counter_has_few_operations_and_needs_no_group() {
    assert_eq!(found(&desk(COUNTER, "let c = n;")), []);
    for (body, code, site) in [
        ("let m = n + 2;", codes::COUNTER_OP, "n + 2"),
        ("let m = 1 + n;", codes::COUNTER_OP, "1 + n"),
        ("let b = be_bytes(5);", codes::COUNTER_OP, "5"),
        ("let m: u64 = n;", codes::TYPE_MISMATCH, "n"),
        ("let m = n + 1u64;", codes::COUNTER_OP, "n + 1u64"),
        ("let m = n - 1;", codes::COUNTER_OP, "n - 1"),
        ("let m = n + n;", codes::COUNTER_OP, "n + n"),
        ("let m = n == 5u64;", codes::TYPE_MISMATCH, "5u64"),
        ("let m = 5u64 < n;", codes::TYPE_MISMATCH, "5u64"),
        ("let m: Counter = -1;", codes::TYPE_MISMATCH, "-1"),
        (
            "let m = n == 18446744073709551616;",
            codes::OUT_OF_RANGE,
            "18446744073709551616",
        ),
        (
            "let b = be_bytes(be_bytes(n));",
            codes::COUNTER_OP,
            "be_bytes(n)",
        ),
        ("let b = be_bytes(n, n);", codes::ARITY, "be_bytes(n, n)"),
        ("let m = random(Counter);", codes::COUNTER_OP, "Counter"),
    ] {
        let source = desk(COUNTER, body);
        assert_eq!(found(&source), [(Stage::Type, code, site)], "{body}");
    }
    for (body, site) in [
        ("let m = n.value;", "n.value"),
        ("let m = Counter { value: 1 };", "Counter { value: 1 }"),
    ] {
        let expected = [(Stage::Resolve, codes::PRIVATE_ITEM, site)];
        assert_eq!(found(&desk(COUNTER, body)), expected);
    }
    for body in [
        "assert 0 <= n; assert n < 5; assert n == n; assert n != 18446744073709551615;",
        "let m: Counter = 3; assert (n + 1) + 1 > m; let b: Bytes<8> = be_bytes(m);",
        "let all = [n, 4]; assert all[1] >= n;",
        "for i in 0..2u64 { if n > 1 { let m = n + 1; assert m != 0; } }",
    ] {
        assert_eq!(found(&desk(COUNTER, body)), [], "{body}");
    }
}

#[test]
fn y12_only_a_protocol_has_counters() {
    let source = "fn f(x: u64) -> u64 { let b = be_bytes(x); return x; }";
    let expected = (Stage::Effects, codes::EFFECT, "be_bytes(x)");
    assert_eq!(found(source), [expected]);
    let source = "fn f(n: Counter) -> bool { return true; }";
    assert_eq!(found(source)[0].1, codes::UNKNOWN_NAME);
    let source = "import \"std/counter.mb\" as c; fn f() -> bool { return true; }";
    assert_eq!(found(source)[0].1, codes::UNSUPPORTED);
    let checks =
        "verify { assert Desk.n + 1 > Desk.c; assert be_bytes(Desk.n) == be_bytes(Desk.c); } }";
    let source = desk(COUNTER, "let c = n;");
    let global = format!("{}{checks}", source.strip_suffix('}').unwrap());
    let expected = (Stage::Type, codes::UNSUPPORTED, "Desk.n + 1");
    assert_eq!(found(&global), [expected]);

    let own = format!(
        "struct Counter {{ at: u8 }} {}",
        desk("state public n = Counter { at: 1 };", "assert n.at == 1u8;")
    );
    assert_eq!(found(&own), []);
}

#[test]
fn r4_a_persistent_field_is_a_secret_or_public_binding_of_its_role() {
    for (field, body, stage, code, site) in [
        ("state let q = 1u8;", "", Stage::Parse, codes::SYNTAX, "let"),
        (
            "state nonce q = 1u8;",
            "",
            Stage::Parse,
            codes::SYNTAX,
            "nonce",
        ),
        ("state q: u8 = 1;", "", Stage::Parse, codes::SYNTAX, "q"),
        (
            "",
            "state public q = 1u8;",
            Stage::Parse,
            codes::BAD_STATE,
            "state",
        ),
    ] {
        let source = desk(
            field,
            if body.is_empty() {
                "let x = 1u8;"
            } else {
                body
            },
        );
        assert_eq!(found(&source), [(stage, code, site)], "{field} {body}");
    }
    let source = desk(FIELD, "let x = 1u8;").replace("public on = true;", "knows Desk.count;");
    let expected = (Stage::Effects, codes::BAD_STATE, "count");
    assert_eq!(found(&source), [expected]);
}

#[test]
fn r4_a_set_changes_a_persistent_field_and_nothing_else_does() {
    let error = |name| [(Stage::Effects, codes::BAD_SET, name)];
    for (body, site) in [
        ("set missing = 1;", "missing"),
        ("let x = 1u64; set x = 2;", "x"),
        ("let mut x = 1u64; set x = 2;", "x"),
        ("count = 2;", "count"),
        ("if true { let count = 1u64; set count = 2; }", "count"),
    ] {
        assert_eq!(found(&desk(FIELD, body)), error(site), "{body}");
    }
    let received = "protocol P { role A { state public n: u64 = 0; } role B {}
        step s { A -> B: n; B { set n = 1; } } }";
    assert_eq!(found(received), error("n"));
    for (body, code, site) in [
        ("set count = true;", codes::TYPE_MISMATCH, "true"),
        ("set count[0] = 1;", codes::TYPE_MISMATCH, "count[0]"),
    ] {
        let source = desk(FIELD, body);
        assert_eq!(found(&source), [(Stage::Type, code, site)], "{body}");
    }
    let expected = [(Stage::Secrecy, codes::RANDOM_PLACEMENT, "random(u64)")];
    assert_eq!(found(&desk(FIELD, "set count = random(u64);")), expected);
    for source in [
        "fn f(x: u64) -> u64 { set x = 1; return x; }",
        "test \"t\" { set x = 1; assert true; }",
    ] {
        let expected = [(Stage::Parse, codes::EFFECT, "set")];
        assert_eq!(found(source), expected, "{source}");
    }
    let plain = "fn f(set: u64) -> u64 { let mut state = set; state = set + 1; return state; }";
    assert_eq!(found(plain), []);
}

#[test]
fn c18_a_module_function_reads_no_field_of_a_role() {
    let quota = include_str!("../../../examples/unified/quota.mb");
    assert_eq!(found(quota), []);
    for read in ["used", "Desk.used"] {
        let source = format!(
            "fn left() -> bool {{ return {read} < 2u8; }} {}",
            quota.replace("return used < 2;", "return left();")
        );
        let errors = found(&source);
        let site = read.split('.').next().unwrap();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!((errors[0].1, errors[0].2), (codes::UNKNOWN_NAME, site));
    }
}

const HELPERS: &str = "protocol Tickets {
    role Desk {
        state public n: Counter = 0;

        fn next() -> Bytes<8> effects(state) {
            n = n + 1;
            return be_bytes(n);
        }
        fn seen() -> bool effects(state) { return n > 0; }
    }

    step issue {
        Desk { let ticket = next(); }
    }

    verify Desk { assert seen(); }
}
";

#[test]
fn n5_a_role_lists_its_helpers_and_keeps_their_layout() {
    let loaded = load(HELPERS);
    assert!(loaded.checked.is_ok(), "{:?}", loaded.checked);
    assert_eq!(format(HELPERS).as_deref().ok(), Some(HELPERS));
    let role = &loaded.modules[0].items[0].children[0];
    let helpers = role.children.iter().map(|helper| {
        let text = &HELPERS[helper.extent.start..helper.extent.end];
        (
            helper.kind,
            helper.name.as_str(),
            text.lines().next().unwrap(),
        )
    });
    assert_eq!(
        helpers.collect::<Vec<_>>(),
        [
            (
                SymbolKind::Function,
                "next",
                "fn next() -> Bytes<8> effects(state) {"
            ),
            (
                SymbolKind::Function,
                "seen",
                "fn seen() -> bool effects(state) { return n > 0; }"
            ),
        ]
    );
}
