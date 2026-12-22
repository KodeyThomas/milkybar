use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::property::Sampler;
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, run_tests};
use milkybar_source::Stage;

const ORDERS: &str = "type Count = u64;
type OrderId = distinct u64;
type CustomerId = distinct u64;
struct Order { id: OrderId, lines: Count }
fn serve(customer: CustomerId) -> u64 { return customer.value; }
fn next(id: OrderId) -> OrderId { return OrderId(id.value + 1); }
fn total(order: Order, more: u64) -> Count { return order.lines + more; }
const FIRST: OrderId = OrderId(7);
test \"orders\" {
    let order = Order { id: next(FIRST), lines: 2 };
    let count: Count = total(order, 3u64);
    assert order.id == OrderId(8u64) && order.id != FIRST;
    assert count == 5u64 && serve(CustomerId(order.id.value)) == 8;
}
";

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        let file = files.iter().find(|(p, _)| *p == path);
        file.map(|(_, text)| text.to_string())
    })
}

fn passes(files: &[(&str, &str)]) -> Checked {
    let checked = load(files).checked;
    let checked = checked.unwrap_or_else(|errors| panic!("{files:?}: {errors:?}"));
    let results = run_tests(&checked.program, &InterpOptions::default());
    assert!(!results.is_empty(), "{files:?}");
    for test in results {
        assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
    }
    checked
}

fn rejects(files: &[(&str, &str)], code: &str, site: &str) -> (Stage, Diagnostic) {
    let loaded = load(files);
    let errors = loaded.checked.as_ref().expect_err(files[0].1);
    let [error] = errors.as_slice() else {
        panic!("{files:?}: {errors:?}");
    };
    assert_eq!(error.code, code, "{files:?}: {error:?}");
    let source = files[0].1;
    let base = loaded.sources.file_id(error.span.start);
    assert_eq!(base, loaded.sources.file_id(0), "{files:?}: {error:?}");
    let found = &source[error.span.start..error.span.end];
    assert_eq!(found, site, "{source}: {error:?}");
    (loaded.stage(error), error.clone())
}

fn rejects_root(source: &str, code: &str, site: &str) -> (Stage, Diagnostic) {
    rejects(&[("main.mb", source)], code, site)
}

fn changed(from: &str, to: &str) -> String {
    assert!(ORDERS.contains(from), "{from}");
    ORDERS.replacen(from, to, 1)
}

#[test]
fn c11_a_distinct_type_is_not_another_one_with_the_same_storage() {
    passes(&[("main.mb", ORDERS)]);
    let wrong = changed("serve(CustomerId(order.id.value))", "serve(order.id)");
    let (stage, error) = rejects_root(&wrong, codes::TYPE_MISMATCH, "order.id");
    assert_eq!(stage, Stage::Type);
    assert_eq!(
        error.message,
        "type mismatch: expected `CustomerId`, found `OrderId`"
    );
    let related: Vec<_> = (error.notes.iter())
        .filter_map(|(_, at)| at.map(|at| &wrong[at.start..at.end]))
        .collect();
    assert_eq!(related, ["CustomerId", "OrderId", "serve"]);
}

#[test]
fn t2_no_value_becomes_or_leaves_a_distinct_type_implicitly() {
    for (from, to, site) in [
        ("next(FIRST)", "next(7u64)", "7u64"),
        ("next(FIRST)", "next(CustomerId(7))", "CustomerId(7)"),
        ("next(FIRST)", "FIRST.value", "FIRST.value"),
        ("total(order, 3u64)", "total(order, FIRST)", "FIRST"),
        ("return customer.value;", "return customer;", "customer"),
        (
            "== OrderId(8u64)",
            "== CustomerId(8u64)",
            "CustomerId(8u64)",
        ),
        ("== OrderId(8u64)", "== 8u64", "8u64"),
        ("OrderId(id.value + 1)", "OrderId(id)", "id"),
        ("OrderId(id.value + 1)", "OrderId(true)", "true"),
        ("FIRST: OrderId", "FIRST: CustomerId", "FIRST"),
        ("= OrderId(7);", "= OrderId(true);", "FIRST"),
    ] {
        rejects_root(&changed(from, to), codes::TYPE_MISMATCH, site);
    }
    for operation in ["id + id", "id < id", "id as u64", "-id", "id & id"] {
        let source = format!(
            "type Id = distinct u64; test \"t\" {{ let id = Id(1); let x = {operation}; assert true; }}"
        );
        let errors = load(&[("main.mb", &source)]).checked.expect_err(&source);
        assert_eq!(errors[0].code, codes::TYPE_MISMATCH, "{errors:?}");
    }
}

#[test]
fn t2_a_distinct_type_is_built_by_a_call_with_one_value() {
    let with = |expression: &str| {
        format!(
            "type Id = distinct u8; type Same = Id; type Raw = u8; struct Box {{ value: u8 }}
             type Case = Box; test \"t\" {{ let x = {expression}; assert true; }}"
        )
    };
    passes(&[("main.mb", &with("Same(255) == Id(255u8)"))]);
    passes(&[("main.mb", &with("Case { value: 1 } == Box { value: 1 }"))]);
    for (expression, code, site) in [
        ("Id()", codes::ARITY, "Id()"),
        ("Id(1, 2)", codes::ARITY, "Id(1, 2)"),
        ("Id::<1>(1)", codes::ARITY, "Id::<1>(1)"),
        ("Id(256)", codes::OUT_OF_RANGE, "256"),
        ("Id { value: 1 }", codes::UNKNOWN_NAME, "Id { value: 1 }"),
        (
            "Same { value: 1 }",
            codes::UNKNOWN_NAME,
            "Same { value: 1 }",
        ),
        ("Raw(1)", codes::UNKNOWN_NAME, "Raw(1)"),
        ("Raw { value: 1 }", codes::UNKNOWN_NAME, "Raw { value: 1 }"),
        ("Case(1)", codes::UNKNOWN_NAME, "Case(1)"),
        ("Id(1).inner", codes::UNKNOWN_NAME, "Id(1).inner"),
    ] {
        rejects_root(&with(expression), code, site);
    }
}

#[test]
fn t2_an_alias_means_its_type_in_every_position() {
    let source = "type Bit = bool; type Index = u8; type Line = [Index; WIDTH]; type Grid = [Line; 2];
        type Text = bytes; type Sum = Checked<Index>; type Key = F; type Three = Poly<WIDTH>;
        type Tag = distinct Line; type Outer = distinct Tag; type u512 = u256;
        const WIDTH: Index = 3; field F = 17u256;
        struct Poly<const N: usize> { coeffs: [u8; N] }
        fn at(g: Grid, row: Index, column: Index) -> Index { return g[row][column]; }
        fn first<const N: usize>(xs: [Index; N]) -> Index { return xs[0]; }
        fn own<const WIDTH: usize>(xs: [u8; WIDTH], line: Line) -> u64 { return WIDTH + len(line); }
        test \"types\" {
            let mut line: Line = [1u8, 2, 3]; line[0] = 9;
            let bit: Bit = at([line, [4; 3]], 0, 0) == 9u8;
            let text: Text = b\"ab\"; let sum: Sum = checked_add(250u8, 9u8);
            let key: Key = Key::reduce(39); let wide: u512 = 1;
            assert bit && len(text) == 2 && !sum.ok && key == 5 && first(line) == 9 && wide == 1u256;
        }
        test \"literals\" {
            let mut p = Three { coeffs: [1, 2, 3] }; let q: Poly<3> = p; p.coeffs[1] = 7;
            assert p != q && p.coeffs == [1, 7, 3];
            let mut outer = Outer(Tag([1, 2, 3])); outer.value.value[2] = 4;
            assert outer == Outer(Tag([1, 2, 4])) && outer.value.value[2] as Index == 4u8;
        }
        test \"scope\" {
            let WIDTH = 5u64; let line: Line = [1; 3];
            assert own([0; 7], line) == 10 && WIDTH == 5;
        }";
    passes(&[("main.mb", source)]);
    let wrong = source.replace("Three { coeffs: [1, 2, 3] }", "Three { coeffs: [1, 2] }");
    rejects_root(&wrong, codes::TYPE_MISMATCH, "[1, 2]");
    let checked = "type C = Checked<u8>; test \"t\" { let c = C { ok: true, v: 1 }; assert c.ok; }";
    rejects_root(checked, codes::UNKNOWN_NAME, "C { ok: true, v: 1 }");
}

#[test]
fn n2_a_type_belongs_to_its_module() {
    let library = "pub type Id = distinct u8; pub type Short = Line; pub type Named = Id;
        type Hidden = distinct u8; type Local = u8; type Line = [Local; N]; const N: u64 = 2;
        pub fn id(x: Local) -> Id { return Id(x); }
        pub field F = 17u256; pub type Key = F; type Mine = F;";
    let root = "import \"lib.mb\" as lib; type Id = distinct u8; type Theirs = lib::Named;
        const N: u64 = 9;
        fn take(x: lib::Id) -> u8 { return x.value; }
        test \"t\" {
            let line: lib::Short = [1; 2]; let key: lib::F = lib::Key::reduce(18);
            assert take(lib::id(3)) + take(lib::Id(1)) + take(Theirs(1)) == 5 && len(line) == 2;
            assert key == 1 && Id(1).value == 1;
        }";
    let with = |from: &str, to: &str| {
        assert!(root.contains(from), "{from}");
        root.replacen(from, to, 1)
    };
    let checked = passes(&[("main.mb", root), ("lib.mb", library)]);
    let names: Vec<_> = (checked.program.structs.iter())
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, ["lib.mb::Id", "lib.mb::Hidden", "Id"]);
    for (from, to, code, site) in [
        ("lib::Id(1)", "Id(1)", codes::TYPE_MISMATCH, "Id(1)"),
        (
            "lib::Id(1)",
            "lib::Hidden(1)",
            codes::PRIVATE_ITEM,
            "lib::Hidden(1)",
        ),
        (
            "lib::Key::reduce(18)",
            "lib::Mine::reduce(18)",
            codes::PRIVATE_ITEM,
            "lib::Mine::reduce(18)",
        ),
        (
            "lib::Short",
            "lib::Line",
            codes::PRIVATE_ITEM,
            "let line: lib::Line",
        ),
        (
            "= lib::Named",
            "= lib::Missing",
            codes::UNKNOWN_NAME,
            "lib::Missing",
        ),
    ] {
        let changed = with(from, to);
        let loaded = load(&[("main.mb", &changed), ("lib.mb", library)]);
        let errors = loaded.checked.expect_err(to);
        assert_eq!(errors[0].code, code, "{to}: {errors:?}");
        let span = errors[0].span;
        let start = loaded.sources.file_id(span.start);
        assert_eq!(start, loaded.sources.file_id(0), "{errors:?}");
        assert!(changed[span.start..].starts_with(site), "{to}: {errors:?}");
    }
    for exposed in [
        "type Hidden = distinct u8; type Named = [Hidden; 2]; pub fn f(x: Named) -> u8 { return 1; }",
        "type Hidden = distinct u8; pub type Named = Hidden;",
        "struct Hidden { x: u8 } pub type Named = distinct [Hidden; 2];",
    ] {
        let root = "import \"lib.mb\" as lib; test \"t\" { assert true; }";
        let loaded = load(&[("main.mb", root), ("lib.mb", exposed)]);
        let errors = loaded.checked.expect_err(exposed);
        let codes_found: Vec<_> = errors.iter().map(|e| e.code).collect();
        assert_eq!(codes_found, [codes::PRIVATE_IN_PUBLIC], "{exposed}");
        assert!(errors[0].message.contains("`Hidden`"), "{errors:?}");
    }
}

#[test]
fn a_cyclic_type_is_reported_once() {
    for (types, site, chain) in [
        ("type A = A;", "A", "A -> A"),
        ("type A = B; type B = [A; 2];", "A", "A -> B -> A"),
        ("type A = distinct A;", "A", "A -> A"),
        (
            "type A = distinct [B; 2]; type B = distinct A;",
            "A",
            "A -> B -> A",
        ),
        ("struct S { a: A } type A = [S; 2];", "A", "A -> S -> A"),
        (
            "type A = distinct [u8; N]; const N: u64 = len(X); const X: [A; 1] = [A([1])];",
            "A",
            "A -> N -> X -> A",
        ),
    ] {
        let source = format!("{types} test \"t\" {{ assert true; }}");
        let (stage, error) = rejects_root(&source, codes::RECURSION, site);
        assert_eq!(stage, Stage::Resolve);
        assert_eq!(error.notes[0].0, chain, "{source}");
    }
}

#[test]
fn malformed_type_items_are_rejected() {
    for (source, code, site) in [
        ("type A;", codes::SYNTAX, ";"),
        ("type A = ;", codes::SYNTAX, ";"),
        ("type A = u8 type B = u8;", codes::SYNTAX, "type"),
        ("type A<const N: usize> = [u8; N];", codes::UNSUPPORTED, "<"),
        ("type A = ();", codes::UNSUPPORTED, "()"),
        ("type A = distinct ();", codes::UNSUPPORTED, "()"),
        ("type A = distinct distinct u8;", codes::SYNTAX, "u8"),
        ("type A = Missing;", codes::UNKNOWN_NAME, "Missing"),
        ("type A = distinct Scalar;", codes::UNSUPPORTED, "Scalar"),
        ("type A = u8; type A = u16;", codes::DUPLICATE, "A"),
        ("struct A {} type A = distinct u8;", codes::DUPLICATE, "A"),
        ("type len = u8;", codes::BUILTIN_REDEFINED, "len"),
        (
            "type Checked = distinct u8;",
            codes::BUILTIN_REDEFINED,
            "Checked",
        ),
        ("type u64 = u8;", codes::BUILTIN_REDEFINED, "u64"),
        ("type i8 = distinct u8;", codes::BUILTIN_REDEFINED, "i8"),
        ("type bytes = [u8; 4];", codes::BUILTIN_REDEFINED, "bytes"),
        ("type bool = u8;", codes::SYNTAX, "bool"),
        (
            "type A = u8; fn f(x: A<3>) -> u8 { return 1; }",
            codes::ARITY,
            "x",
        ),
        (
            "type A = u8; const N: u64 = 1; fn f(x: [u8; A]) {}",
            codes::NOT_CONSTANT,
            "A",
        ),
        ("type A = [u8; N];", codes::UNKNOWN_NAME, "N"),
        ("type A = secret u8;", codes::QUALIFIER, "secret u8"),
        (
            "type A = [public u8; 2];",
            codes::QUALIFIER,
            "[public u8; 2]",
        ),
    ] {
        rejects_root(source, code, site);
    }
    for source in [
        "struct distinct { x: u8 } type A = distinct;
         test \"t\" { let distinct = A { x: 1 }; assert distinct.x == 1; }",
        "type A = u8; test \"t\" { let type = 1; assert type == 1; }",
        "type Bytes = [u8; 2]; test \"t\" { let b: Bytes = [1; 2]; assert b[0] == 1; }",
    ] {
        passes(&[("main.mb", source)]);
    }
}

#[test]
fn e9_a_label_follows_the_value_inside_a_distinct_type() {
    let with = |body: &str| {
        format!(
            "type Key = distinct [u8; 2]; type Raw = [u8; 2];
             fn f(k: secret Key, r: secret Raw, p: Key) -> public bool {{ {body} }}
             test \"t\" {{ assert true; }}"
        )
    };
    passes(&[("main.mb", &with("return p.value[0] == 1;"))]);
    for (body, code, site) in [
        ("return k == p;", codes::SECRET_TO_PUBLIC, "k == p"),
        (
            "return Key(r) == p;",
            codes::SECRET_TO_PUBLIC,
            "Key(r) == p",
        ),
    ] {
        let source = with(body);
        let checked = load(&[("main.mb", &source)]).checked.expect(&source);
        let leaks = milkybar_lang::secrecy::check(&checked.program);
        let found: Vec<_> = (leaks.iter())
            .map(|d| (d.code, &source[d.span.start..d.span.end]))
            .collect();
        assert_eq!(found, [(code, site)], "{source}");
    }
}

#[test]
fn f6_an_alias_is_sampled_as_its_type_and_a_distinct_type_is_not() {
    let source = "type Small = u8; type Id = distinct u8; struct Order { id: Id }
        property small(x: Small, xs: [Small; 2]) { assert x == x; }
        property id(x: Id) { assert x == x; }
        property order(x: Order) { assert x == x; }";
    let checked = load(&[("main.mb", source)]).checked.expect("checks");
    let refused: Vec<_> = (checked.properties.iter())
        .map(|p| Sampler::new(&checked.program, &p.params).is_err())
        .collect();
    assert_eq!(refused, [false, true, true]);
}
