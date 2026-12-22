use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::property::{Domain, Sampler};
use milkybar_lang::{
    Diagnostic, InterpOptions, Outcome, codes, pretty_program, run_tests, secrecy,
};

fn load(source: &str) -> Loaded {
    check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    })
}

fn checked(source: &str) -> Checked {
    let checked = load(source).checked;
    checked.unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
}

fn passes(source: &str) -> Checked {
    let checked = checked(source);
    for test in run_tests(&checked.program, &InterpOptions::default()) {
        assert!(matches!(test.outcome, Outcome::Ok { .. }), "{test:?}");
    }
    checked
}

fn errors(source: &str) -> Vec<Diagnostic> {
    load(source).checked.expect_err(source)
}

fn sinks(source: &str) -> Vec<(&'static str, String)> {
    let checked = checked(source);
    (secrecy::check(&checked.audited()).iter())
        .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
        .collect()
}

#[test]
fn t5_an_empty_vector_takes_its_type_from_its_context() {
    let source = "type Bytes3 = Vec<u8, 3>;
        const NONE: Vec<u16, 2> = Vec::empty();
        struct Log { seen: Vec<u8, 3>, at: u64 }
        fn made<T, const N: usize>() -> Vec<T, N> { return Vec::empty(); }
        fn first(xs: Vec<u8, 3>) -> Option<u8> { return get(xs, 0); }
        test \"contexts\" {
            let a: Vec<u8, 3> = Vec::empty();
            let b: Bytes3 = Bytes3::empty();
            let log = Log { seen: Vec::empty(), at: 1 };
            assert a == b && a == log.seen && a == made::<u8, 3>();
            assert first(Vec::empty()) == Option::None && NONE == Vec::empty();
            let one: Result<Vec<u8, 3>, CapacityError> = push(Vec::empty(), 1);
            assert one != Result::Err(CapacityError::Full);
        }";
    let text = pretty_program(&passes(source).program);
    assert!(
        text.contains("struct Vec<u8, 3> { <length>: u32, <items>: [u8; 3] }"),
        "{text}"
    );
}

#[test]
fn t5_a_vector_is_built_and_read_only_through_its_functions() {
    for (body, code, site) in [
        ("let x = Vec::empty();", codes::CANNOT_INFER, "Vec::empty()"),
        (
            "let x: Vec<u8, 2> = Vec::empty;",
            codes::ARITY,
            "Vec::empty",
        ),
        (
            "let x: Vec<u8, 2> = Vec::empty(1u8);",
            codes::ARITY,
            "Vec::empty(1u8)",
        ),
        (
            "let x: Vec<u8, 2> = Vec::filled(1u8);",
            codes::UNKNOWN_NAME,
            "Vec::filled(1u8)",
        ),
        (
            "let x: Vec<u8, 2> = Vec { len: 1 };",
            codes::UNKNOWN_NAME,
            "Vec { len: 1 }",
        ),
        ("let n = xs.len;", codes::UNKNOWN_NAME, "xs.len"),
        ("let n = len(xs);", codes::TYPE_MISMATCH, "len(xs)"),
        ("xs[0] = 1u16;", codes::TYPE_MISMATCH, "1u16"),
        ("let x = xs[2];", codes::OUT_OF_RANGE, "2"),
        ("xs[2] = 1;", codes::OUT_OF_RANGE, "2"),
        ("let x = push(xs, 1u16);", codes::TYPE_MISMATCH, "1u16"),
        ("let x = push(xs);", codes::ARITY, "push(xs)"),
        ("let x = get(xs, 0u8);", codes::TYPE_MISMATCH, "0u8"),
        (
            "let x = get([1u8, 2], 0);",
            codes::CANNOT_INFER,
            "get([1u8, 2], 0)",
        ),
        ("let ys: Vec<u8, 3> = xs;", codes::TYPE_MISMATCH, "xs"),
        ("xs = [1u8, 2];", codes::TYPE_MISMATCH, "[1u8, 2]"),
    ] {
        let source =
            format!("test \"t\" {{ let mut xs: Vec<u8, 2> = Vec::empty(); {body} assert true; }}");
        let found = errors(&source);
        assert_eq!(found[0].code, code, "{body}: {found:?}");
        let span = found[0].span;
        assert_eq!(&source[span.start..span.end], site, "{body}: {found:?}");
    }
}

#[test]
fn t5_a_module_can_declare_its_own_vec_push_and_get() {
    let checked = passes(
        "struct Vec { len: u8 }
         fn push(xs: Vec, n: u8) -> Vec { return Vec { len: xs.len + n }; }
         test \"own\" { let get = push(Vec { len: 1 }, 2); assert get.len == 3; }",
    );
    assert!(checked.program.structs.iter().all(|s| s.vector().is_none()));

    let main = "import \"lib.mb\" as lib;
        struct Option { n: u8 }
        fn push(n: u8) -> u8 { return n; }
        test \"library\" {
            let xs = lib::two(push(7));
            assert lib::second(xs) == 8 && xs[0] == 7;
        }";
    let lib = "pub fn two(n: u8) -> Vec<u8, 2> {
            let none: Vec<u8, 2> = Vec::empty();
            return match push(none, n) {
                Result::Ok(one) => match push(one, n + 1) {
                    Result::Ok(both) => both,
                    Result::Err(full) => one,
                },
                Result::Err(full) => none,
            };
        }
        pub fn second(xs: Vec<u8, 2>) -> u8 {
            return match get(xs, 1) { Option::Some(n) => n, Option::None => 0 };
        }";
    let loaded = check("main.mb", |path| match path {
        "main.mb" => Some(main.to_string()),
        "lib.mb" => Some(lib.to_string()),
        _ => None,
    });
    let checked = loaded.checked.unwrap();
    let run = run_tests(&checked.program, &InterpOptions::default());
    assert!(matches!(run[0].outcome, Outcome::Ok { .. }), "{run:?}");
}

#[test]
fn an_import_named_like_a_library_type_keeps_its_functions() {
    for (name, constructor) in [
        ("Vec", "empty"),
        ("Vec", "make"),
        ("Option", "Some"),
        ("Option", "make"),
    ] {
        let main = format!(
            "import \"lib.mb\" as {name}; test \"a\" {{ assert {name}::{constructor}() == 4; }}"
        );
        let lib = format!("pub fn {constructor}() -> u8 {{ return 4; }}");
        let loaded = check("main.mb", |path| match path {
            "main.mb" => Some(main.clone()),
            "lib.mb" => Some(lib.clone()),
            _ => None,
        });
        let checked = loaded
            .checked
            .unwrap_or_else(|errors| panic!("{main}: {errors:?}"));
        let run = run_tests(&checked.program, &InterpOptions::default());
        assert!(matches!(run[0].outcome, Outcome::Ok { .. }), "{run:?}");
    }
}

#[test]
fn e10_an_element_with_a_secret_field_is_reported_at_the_call() {
    let key = "struct K { k: secret u8, id: u8 }";
    for (body, expected) in [
        ("fn f(n: Vec<K, 2>, k: K) -> u8 { let r = push(n, k); return 0; }", &["push(n, k)"][..]),
        ("fn f(n: Vec<K, 2>) -> u8 { let r = get(n, 0); return 0; }", &["get(n, 0)"]),
        (
            "fn f(n: Vec<K, 2>, k: K) -> u8 { let a = push(n, k); let b = push(n, k); return 0; }",
            &["push(n, k)", "push(n, k)"],
        ),
        (
            "fn g<T, const N: usize>(n: Vec<T, N>, x: T) -> bool { let r = push(n, x); return true; }
             fn f(n: Vec<K, 2>, k: K) -> bool { return g(n, k); }",
            &["push(n, x)", "g(n, k)"],
        ),
        ("fn f() -> u8 { let n: Vec<K, 2> = Vec::empty(); let r = get(n, 0); return 0; }", &["get(n, 0)"]),
    ] {
        let found = sinks(&format!("{key} {body}"));
        let sites: Vec<_> = found.iter().map(|(_, at)| &**at).collect();
        assert_eq!(sites, expected, "{body}");
        assert!(found.iter().all(|(code, _)| *code == codes::SECRET_IN_CALLEE), "{found:?}");
    }
}

#[test]
fn e10_a_vector_and_its_length_have_one_label() {
    let helper = "fn or<const N: usize>(r: Result<Vec<u8, N>, CapacityError>, xs: Vec<u8, N>) -> Vec<u8, N> {
            return match r { Result::Ok(ys) => ys, Result::Err(full) => xs };
        }";
    let cases: [(&str, &[(&str, &str)]); 11] = [
        ("return xs[i];", &[]),
        ("let r = push(xs, s); return 0;", &[]),
        (
            "let r = push(xs, s); return match r { Result::Ok(ys) => 1, Result::Err(e) => 0 };",
            &[(codes::SECRET_BRANCH, "r")],
        ),
        (
            "let ys: secret Vec<u8, 2> = xs; return ys[0];",
            &[(codes::SECRET_INDEX, "ys")],
        ),
        (
            "let mut ys: secret Vec<u8, 2> = xs; ys[0] = 1; return 0;",
            &[(codes::SECRET_INDEX, "0")],
        ),
        (
            "let mut ys = xs; ys[0] = s; return ys[1];",
            &[(codes::SECRET_INDEX, "0"), (codes::SECRET_INDEX, "ys")],
        ),
        ("return xs[s as u64];", &[(codes::SECRET_INDEX, "s as u64")]),
        (
            "let o = get(xs, s as u64); return 0;",
            &[(codes::SECRET_IN_CALLEE, "get(xs, s as u64)")],
        ),
        (
            "let ys: secret Vec<u8, 2> = xs; let a = get(ys, 0); let b = push(ys, 1); return 0;",
            &[
                (codes::SECRET_IN_CALLEE, "get(ys, 0)"),
                (codes::SECRET_IN_CALLEE, "push(ys, 1)"),
            ],
        ),
        (
            "let mut ys = xs; if s == 0 { ys = or(push(xs, 1), xs); } return 0;",
            &[(codes::SECRET_BRANCH, "s == 0")],
        ),
        (
            "let ys: secret Vec<u8, 2> = xs; return declassify(ys, \"sent\")[0];",
            &[],
        ),
    ];
    for (body, expected) in cases {
        let source =
            format!("{helper} fn f(xs: Vec<u8, 2>, i: u64, s: secret u8) -> u8 {{ {body} }}");
        let found = sinks(&source);
        let found: Vec<_> = found.iter().map(|(code, at)| (*code, &**at)).collect();
        assert_eq!(found, expected, "{body}");
    }
}

#[test]
fn f3_a_property_has_no_vectors_as_inputs() {
    let checked = checked(
        "struct Row { xs: Vec<u8, 2> }
         property p(xs: Vec<u8, 2>) { assert xs == xs; }
         property q(row: Row) { assert row == row; }",
    );
    for property in &checked.properties {
        assert!(Domain::new(&property.params, &checked.program.structs).is_err());
        assert!(Sampler::new(&checked.program, &property.params).is_err());
    }
}
