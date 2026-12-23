use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, run_tests};

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        (files.iter())
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
}

fn passes(files: &[(&str, &str)]) -> Checked {
    let checked = load(files)
        .checked
        .unwrap_or_else(|e| panic!("{files:?}: {e:?}"));
    let outcomes = run_tests(&checked.program, &InterpOptions::default());
    assert!(!outcomes.is_empty());
    for test in outcomes {
        assert!(
            matches!(test.outcome, Outcome::Ok { .. }),
            "{}: {:?}",
            test.name,
            test.outcome
        );
    }
    checked
}

fn errors(files: &[(&str, &str)]) -> Vec<Diagnostic> {
    load(files)
        .checked
        .err()
        .unwrap_or_else(|| panic!("{files:?}"))
}

fn rejects_at(source: &str, code: &str, site: &str) {
    let errors = errors(&[("main.mb", source)]);
    assert_eq!(errors.len(), 1, "{source}: {errors:?}");
    assert_eq!(errors[0].code, code, "{source}: {errors:?}");
    let span = errors[0].span;
    assert_eq!(&source[span.start..span.end], site, "{source}");
}

const SUM: &str = "
struct Pair { left: u64, right: u64 }
const COUNT: u64 = 4;
table ROWS: [u8; COUNT + 1] = [1, 2, 3, 4, 5];
fn sum(xs: [u8; COUNT + 1]) -> u64 {
    let mut total = 0u64;
    for i in 0..COUNT + 1 { total = total + xs[i] as u64; }
    return total;
}
fn first(xs: [u8; 5], wanted: u8) -> u64 {
    for i in 0..5 { if xs[i] == wanted { return i; } }
    return 5;
}
fn sign(x: u64) -> u8 {
    if x == 0 { return 0; } else if x < 10 { return 1; } else { return 2; }
}
fn positive(x: u64) { if x > 0 { return; } assert false; }
fn swapped(p: Pair) -> Pair {
    let mut q = p;
    q.left = p.right;
    q.right = p.left;
    return q;
}
";

#[test]
fn x4_statements_compute_in_functions_and_tests() {
    let source = format!(
        "{SUM}
test \"values\" {{
    assert sum(ROWS) == 15;
    assert first(ROWS, 3) == 2;
    assert first(ROWS, 9) == 5;
    assert sign(0) == 0 && sign(9) == 1 && sign(10) == 2;
    positive(1);
    let q = swapped(Pair {{ left: 1, right: 2 }});
    assert q.left == 2 && q.right == 1;
    let mut grid = [[0u8; 2]; 3];
    for i in 0..3 {{ for j in 0..2 {{ grid[i][j] = (i * 2 + j) as u8; }} }}
    assert grid[2][1] == 5 && grid[0][1] == 1;
    let mut set = 1u8;
    set = set + 1;
    let match = 3u8;
    assert set == 2 && match == 3;
}}"
    );
    passes(&[("main.mb", &source)]);
}

#[test]
fn x6_a_loop_fixes_its_bounds_and_an_empty_range_runs_nothing() {
    passes(&[(
        "main.mb",
        "test \"bounds\" {
            let mut seen = [0u64; 5];
            let mut n = 0u64;
            for i in 2..5 { seen[n] = i; n = n + 1; }
            assert n == 3 && seen[0] == 2 && seen[1] == 3 && seen[2] == 4;
            let mut lo = 2u64;
            let mut hi = 5u64;
            let mut runs = 0u64;
            for i in lo..hi { lo = 0; hi = 100; runs = runs + 1; }
            assert runs == 3;
            for i in 3..3 { assert false; }
            for i in 5..2 { assert false; }
        }",
    )]);
    rejects_at(
        "test \"t\" { for i in 0..2 { i = 1; } assert true; }",
        codes::IMMUTABLE,
        "i",
    );
}

#[test]
fn n3_the_innermost_binding_is_the_one_read() {
    passes(&[(
        "main.mb",
        "const N: u64 = 7;
        fn param(N: u64) -> u64 { return N; }
        fn inner(x: u64) -> u64 {
            let mut out = x;
            { let x = x + 1; out = out * 10 + x; }
            if true { let x = 5u64; out = out * 10 + x; }
            for x in 8..9 { out = out * 10 + x; }
            return out * 10 + x;
        }
        fn late() -> u64 { let before = N; let N = N + 1; return before * 10 + N; }
        test \"scopes\" {
            assert param(1) == 1;
            assert inner(1) == 12581;
            assert late() == 78;
            if true { let N = 1u64; assert N == 1; }
            assert N == 7;
        }",
    )]);
    for source in [
        "test \"t\" { if true { let x = 1u8; } assert x == 1; }",
        "test \"t\" { for i in 0..1 { let x = i; } assert x == 0; }",
        "test \"t\" { { let x = 1u8; } assert x == 1; }",
        "fn f() -> u8 { x = 1; return 1; }",
    ] {
        rejects_at(source, codes::UNKNOWN_NAME, "x");
    }
}

#[test]
fn n2_constants_are_visible_throughout_their_module_and_through_an_alias() {
    let library = "
pub const SIZE: u64 = HALF * 2;
const HALF: u64 = 2;
pub table ROWS: [u16; SIZE] = [10; SIZE];
pub fn total(rows: [u16; SIZE]) -> u16 {
    let mut out = 0u16;
    for i in 0..SIZE { if i < HALF { out = out + rows[i]; } }
    { let HALF = 1u16; out = out + HALF; }
    return out;
}";
    let root = "import \"lib.mb\" as lib;
const HALF: u64 = 100;
struct Block { rows: [u16; lib::SIZE] }
test \"imported\" {
    let block = Block { rows: lib::ROWS };
    let mut copy = [0u16; lib::SIZE];
    for i in 0..lib::SIZE { copy[i] = block.rows[i]; }
    assert lib::total(copy) == 21;
    assert HALF == 100;
}";
    passes(&[("main.mb", root), ("lib.mb", library)]);

    let private = root.replace("HALF == 100", "lib::HALF == 2");
    let found = errors(&[("main.mb", &private), ("lib.mb", library)]);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].code, codes::PRIVATE_ITEM);

    let missing = "import \"lib.mb\" as lib; test \"t\" { assert lib::NONE == 2; }";
    let found = errors(&[("main.mb", missing), ("lib.mb", library)]);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn n2_an_imported_module_does_not_see_the_constants_of_the_root() {
    let root = "import \"lib.mb\" as lib; const N: u64 = 1; test \"t\" { assert lib::f() == 1; }";
    for body in [
        "return N;",
        "if true { return N; } return 0;",
        "for i in 0..N { return i; } return 0;",
        "let mut x = [0u64; 2]; x[N] = 1; return x[0];",
        "let x = [0u64; N]; return x[0];",
        "let x: [u64; N] = [0]; return x[0];",
        "{ let N = 1u64; } return N;",
    ] {
        let library = format!("pub fn f() -> u64 {{ {body} }}");
        let found = errors(&[("main.mb", root), ("lib.mb", &library)]);
        assert!(
            found
                .iter()
                .all(|e| [codes::UNKNOWN_NAME, codes::NOT_CONSTANT].contains(&e.code)),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn every_statement_form_links_the_names_inside_it() {
    let library = "pub fn id(x: u64) -> u64 { return x; } pub const ONE: u64 = 1;";
    for body in [
        "let mut x = lib::id(lib::ONE); assert x == 1;",
        "let mut x = 0u64; x = lib::id(lib::ONE); assert x == 1;",
        "let mut x = [0u64; 2]; x[lib::id(lib::ONE)] = lib::ONE; assert x[1] == 1;",
        "{ assert lib::id(lib::ONE) == 1; }",
        "if lib::id(lib::ONE) == 1 { assert lib::ONE == 1; } else { assert false; }",
        "if false {} else { assert lib::id(lib::ONE) == 1; }",
        "if false {} else if lib::id(lib::ONE) == 1 { assert lib::ONE == 1; }",
        "for i in lib::id(lib::ONE)..lib::ONE + 1 { assert lib::id(i) == 1; }",
        "lib::id(lib::ONE); assert true;",
        "let x: [u64; lib::ONE + 1] = [lib::ONE; lib::ONE + 1]; assert x[1] == 1;",
    ] {
        let root = format!("import \"lib.mb\" as lib; test \"t\" {{ {body} }}");
        passes(&[("main.mb", &root), ("lib.mb", library)]);
    }
}

#[test]
fn a_cyclic_constant_is_reported_once() {
    for source in [
        "const A: u64 = B; const B: u64 = A;",
        "const A: u64 = A + 1;",
        "const A: [u8; B] = [0; B]; const B: u64 = A[0] as u64;",
    ] {
        let found = errors(&[("main.mb", source)]);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
        assert_eq!(found[0].code, codes::RECURSION, "{source}: {found:?}");
    }
    rejects_at(
        "const A: u8 = 200 + B; const B: u8 = 100;",
        codes::CONST_OVERFLOW,
        "200 + B",
    );
    rejects_at(
        "const A: u64 = f(); fn f() -> u64 { return 1; }",
        codes::NOT_CONSTANT,
        "f()",
    );
}

#[test]
fn g4_a_path_without_a_result_is_rejected() {
    for body in [
        "assert x;",
        "let y = x;",
        "if x { return true; }",
        "if x { return true; } else if !x { return false; }",
        "for i in 0..1 { return true; }",
        "{ if x { return true; } }",
    ] {
        let found = errors(&[("main.mb", &format!("fn f(x: bool) -> bool {{ {body} }}"))]);
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert_eq!(found[0].code, codes::MISSING_RETURN, "{body}");
    }
    rejects_at(
        "fn f() -> bool { return; }",
        codes::MISSING_RETURN,
        "return",
    );
    for source in [
        "fn f() { return true; }",
        "fn f() -> bool { if true { return 1u8; } return true; }",
        "fn g() {} fn f() -> bool { return g(); }",
    ] {
        let found = errors(&[("main.mb", source)]);
        assert_eq!(found[0].code, codes::TYPE_MISMATCH, "{source}: {found:?}");
    }
}

#[test]
fn assignments_need_a_mutable_place_of_the_same_type() {
    rejects_at(
        "test \"t\" { let x = 1u8; x = 2; assert true; }",
        codes::IMMUTABLE,
        "x",
    );
    rejects_at(
        "fn f(x: [u8; 2]) -> u8 { x[0] = 1; return 1; }",
        codes::IMMUTABLE,
        "x",
    );
    rejects_at(
        "test \"t\" { let mut x = 1u8; x = 2u16; assert true; }",
        codes::TYPE_MISMATCH,
        "2u16",
    );
    rejects_at(
        "const N: u8 = 1; test \"t\" { N = 2; assert true; }",
        codes::UNKNOWN_NAME,
        "N",
    );
    for source in [
        "fn g() -> u8 { return 1; } test \"t\" { g() = 2; assert true; }",
        "test \"t\" { let mut x = 1u8; x; assert true; }",
        "test \"t\" { let mut x = 1u8; x + 1 = 2; assert true; }",
        "test \"t\" { if true assert true; }",
        "test \"t\" { for i in 0 { assert true; } }",
        "test \"t\" { else { assert true; } }",
    ] {
        let found = errors(&[("main.mb", source)]);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
        assert_eq!(found[0].code, codes::SYNTAX, "{source}: {found:?}");
    }
}

#[test]
fn e1_an_assertion_inside_a_statement_makes_its_function_reject() {
    for body in [
        "if x { assert false; }",
        "if x {} else { assert false; }",
        "if x {} else if x { assert false; }",
        "for i in 0..2 { assert false; }",
        "{ { assert false; } }",
        "helper();",
        "if x { helper(); }",
    ] {
        let source = format!(
            "fn helper() {{ if true {{ assert false; }} }}
             fn quiet(x: bool) -> bool {{ if x {{ return false; }} return true; }}
             fn f(x: bool) {{ {body} }}
             test \"t\" {{ assert quiet(false); }}"
        );
        let checked = passes(&[("main.mb", &source)]);
        let rejects = |id: usize| checked.functions[id].rejects;
        let at = rejects(2).unwrap_or_else(|| panic!("{body}"));
        assert_eq!(&source[at.start..at.end], "assert false", "{body}");
        assert!(rejects(1).is_none());
    }
}

#[test]
fn nesting_is_limited() {
    let nested = |open: &str, close: &str, depth: usize| {
        format!(
            "test \"t\" {{ {}assert true;{} }}",
            open.repeat(depth),
            close.repeat(depth)
        )
    };
    for (open, close) in [
        ("{", "}"),
        ("if true {", "}"),
        ("for i in 0..1 {", "}"),
        ("if true {} else {", "}"),
    ] {
        passes(&[("main.mb", &nested(open, close, 50))]);
        let found = errors(&[("main.mb", &nested(open, close, 100_000))]);
        assert_eq!(found[0].code, codes::TOO_DEEP, "{open}");
    }
    let chain = "if false {} else ".repeat(100_000);
    let found = errors(&[(
        "main.mb",
        &format!("test \"t\" {{ {chain} {{ assert true; }} }}"),
    )]);
    assert_eq!(found[0].code, codes::TOO_DEEP);
}

#[test]
fn a_length_uses_the_operators_of_an_expression() {
    passes(&[(
        "main.mb",
        "const W: u32 = 3;
        struct S { a: [u8; (W as u64 << 2) - 0x4u64], b: [[u8; 2 * 2]; 16 / 8 % 3] }
        test \"t\" {
            let s = S { a: [1; 8], b: [[2; 4]; 2] };
            let c: [u8; 1 | 6 & 3 ^ 1] = [0; 3];
            assert s.a[7] == 1 && s.b[1][3] == 2 && c[2] == 0;
        }",
    )]);
    for source in [
        "test \"t\" { let x: [u8; 0x4] = [0; 4]; assert true; }",
        "test \"t\" { let x = [0u8; 0x4]; assert true; }",
    ] {
        let found = errors(&[("main.mb", source)]);
        assert_eq!(found.len(), 1, "{source}: {found:?}");
    }
    for length in ["n", "1 - 2", "1 / 0", "f()"] {
        let source = format!(
            "fn f() -> u64 {{ return 1; }} test \"t\" {{ let n = 1u64; let x = [0u8; {length}]; assert true; }}"
        );
        assert!(!errors(&[("main.mb", &source)]).is_empty(), "{length}");
    }
}

#[test]
fn c63_an_array_length_outside_usize_is_rejected() {
    let length = "18446744073709551616";
    let source = format!("fn f(x: [bool; {length}]) {{}}");
    rejects_at(&source, codes::OUT_OF_RANGE, length);
}

#[test]
fn a_property_runs_statements_and_reports_a_nested_failure() {
    let source = "property p(x: u8) {
        let mut y = x;
        for i in 0..3 { y = y / 2; }
        if x < 8 { assert y == 0; } else { assert y == x / 8; }
    }";
    assert_eq!(
        load(&[("main.mb", source)])
            .checked
            .unwrap()
            .properties
            .len(),
        1
    );
    let found = errors(&[("main.mb", "property p(x: u8) { if x < 8 { let y = x; } }")]);
    assert_eq!(found[0].code, codes::SYNTAX);
}

#[test]
fn t2_a_constant_keeps_the_structure_it_was_built_as() {
    let source = "struct A { v: u64 } struct B { v: u64 }
        const ONE: A = A { v: 1 }; const SAME: A = ONE; const MANY: [A; 2] = [ONE, SAME];
        test \"t\" { assert MANY[1] == ONE; }";
    passes(&[("main.mb", source)]);
    for (from, to, site) in [
        ("ONE: A", "ONE: B", "ONE"),
        ("SAME: A", "SAME: B", "SAME"),
        ("MANY: [A; 2]", "MANY: [B; 2]", "MANY"),
    ] {
        rejects_at(&source.replace(from, to), codes::TYPE_MISMATCH, site);
    }
}

#[test]
fn a_public_constant_cannot_expose_a_private_type() {
    let library = "struct Hidden { v: u8 } pub const H: Hidden = Hidden { v: 1 };";
    let root = "import \"lib.mb\" as lib; test \"t\" { assert lib::H.v == 1; }";
    let found = errors(&[("main.mb", root), ("lib.mb", library)]);
    assert_eq!(found.len(), 1, "{found:?}");
}
