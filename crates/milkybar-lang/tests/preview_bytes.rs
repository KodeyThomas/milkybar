use milkybar_lang::preview::{Loaded, check};
use milkybar_lang::{Diagnostic, InterpOptions, Outcome, codes, pretty_program, run_tests};

fn load(files: &[(&str, &str)]) -> Loaded {
    check("main.mb", |path| {
        (files.iter())
            .find(|(p, _)| *p == path)
            .map(|(_, s)| s.to_string())
    })
}

fn passes_with(files: &[(&str, &str)]) {
    let checked = load(files).checked;
    let checked = checked.unwrap_or_else(|errors| panic!("{files:?}: {errors:?}"));
    let results = run_tests(&checked.program, &InterpOptions::default());
    assert!(!results.is_empty(), "{files:?}");
    for result in results {
        assert!(
            matches!(result.outcome, Outcome::Ok { .. }),
            "{files:?}: {result:?}"
        );
    }
}

fn passes(source: &str) {
    passes_with(&[("main.mb", source)]);
}

fn errors(source: &str) -> Vec<Diagnostic> {
    let checked = load(&[("main.mb", source)]).checked;
    checked.map(|_| ()).expect_err(source)
}

fn rejects(source: &str, code: &str, site: &str) {
    let errors = errors(source);
    let [error] = errors.as_slice() else {
        panic!("{source}: {errors:?}");
    };
    assert_eq!(error.code, code, "{source}: {error:?}");
    let span = error.span;
    assert_eq!(&source[span.start..span.end], site, "{source}: {error:?}");
}

#[test]
fn x10_a_width_is_a_constant_from_1_to_65536() {
    passes(
        "const N: usize = 2; const M: u64 = 3;
        type Tag = Bytes<N>; type Key = distinct Bytes<8>;
        struct Frame { tag: Tag, rest: [Bytes<1>; 2] }
        fn wide(x: Bytes<65536>) -> Bytes<65536> { return x; }
        fn open(k: Key) -> Bytes<8> { return k.value; }
        test \"widths\" {
            let a: Bytes<N * M + 1> = b\"seven b\";
            let f = Frame { tag: a[0..2], rest: [b\"x\", b\"y\"] };
            let k = Key(b\"12345678\");
            assert f.tag == b\"se\" && f.rest[1] == b\"y\" && open(k) == b\"12345678\";
            let mut g = f;
            g.rest[0] = g.rest[1];
            assert g != f && g.rest[0] == b\"y\" && f.rest[0] == b\"x\";
        }",
    );
    for (ty, code, site) in [
        ("Bytes", codes::UNKNOWN_NAME, "x"),
        ("Bytes<0>", codes::OUT_OF_RANGE, "0"),
        ("Bytes<65537>", codes::OUT_OF_RANGE, "65537"),
        ("Bytes<4, 5>", codes::ARITY, "x"),
        ("Bytes<u8>", codes::NOT_CONSTANT, "u8"),
        ("Bytes<K>", codes::UNKNOWN_NAME, "K"),
        ("[Bytes<0>; 2]", codes::OUT_OF_RANGE, "0"),
    ] {
        rejects(&format!("fn f(x: {ty}) {{ }}"), code, site);
    }
}

#[test]
fn x3_x10_only_values_of_fixed_width_are_joined_and_sliced() {
    passes(
        "fn swap(x: Bytes<4>) -> Bytes<4> { return x[2..4] ++ x[0..2]; }
        test \"operators\" {
            let a = b\"ab\" ++ b\"c\" ++ b\"\\x00\\xff\";
            let b: Bytes<5> = b\"abc\\x00\\xff\";
            assert a == b && b\"ab\" ++ b\"c\" == a[0..3] && a[4..5] == b\"\\xff\" && a[0..5] == a;
            assert swap(b\"abcd\") == b\"cdab\" && (a ++ b)[4..6] == b\"\\xffa\";
            assert b\"abc\"[1..3] == b\"bc\" && a[1..4][1..2] == b\"c\" && a[0..1] != a[1..2];
            let mut s = a[0..2];
            s = s[1..2] ++ s[0..1];
            assert s == b\"ba\" && a[0..2] == b\"ab\";
        }",
    );
    let body = |body: &str| {
        format!("fn f(x: Bytes<4>, y: Bytes<5>, a: [u8; 4], b: bytes, n: u64) {{ {body} }}")
    };
    for (statement, code, site) in [
        ("let z: Bytes<8> = x ++ y;", codes::TYPE_MISMATCH, "x ++ y"),
        ("let z = x ++ a;", codes::TYPE_MISMATCH, "a"),
        ("let z = b ++ b;", codes::TYPE_MISMATCH, "b"),
        ("let z = 1u8 ++ x;", codes::TYPE_MISMATCH, "1u8"),
        ("let z = b\"\" ++ x;", codes::CANNOT_INFER, "b\"\""),
        ("let z = x + x;", codes::TYPE_MISMATCH, "x + x"),
        ("let z = x + b;", codes::TYPE_MISMATCH, "x + b"),
        ("let z = b + x;", codes::TYPE_MISMATCH, "x"),
        ("let z: [u8; 4] = x;", codes::TYPE_MISMATCH, "x"),
        ("let z: Bytes<4> = a;", codes::TYPE_MISMATCH, "a"),
        ("let z: Bytes<4> = b;", codes::TYPE_MISMATCH, "b"),
        ("let z: bytes = x;", codes::TYPE_MISMATCH, "x"),
        ("let z: bytes = x[0..2];", codes::TYPE_MISMATCH, "x[0..2]"),
        ("assert x == y;", codes::TYPE_MISMATCH, "y"),
        ("assert x == a;", codes::TYPE_MISMATCH, "a"),
        ("assert x == b;", codes::TYPE_MISMATCH, "b"),
        ("assert x == b\"abc\";", codes::TYPE_MISMATCH, "b\"abc\""),
        ("let z = x < x;", codes::TYPE_MISMATCH, "x < x"),
        ("let z = x[0];", codes::TYPE_MISMATCH, "x[0]"),
        ("let mut z = x; z[0] = 1;", codes::TYPE_MISMATCH, "z[0]"),
        ("let z = len(x);", codes::TYPE_MISMATCH, "len(x)"),
        (
            "let z = len(b\"abc\");",
            codes::TYPE_MISMATCH,
            "len(b\"abc\")",
        ),
        ("let z = x as u32;", codes::TYPE_MISMATCH, "x as u32"),
        (
            "let z = n as Bytes<8>;",
            codes::TYPE_MISMATCH,
            "n as Bytes<8>",
        ),
        ("let z = x.value;", codes::UNKNOWN_NAME, "x.value"),
        ("let z = x[0..n];", codes::NOT_CONSTANT, "n"),
        ("let z = x[2..2];", codes::OUT_OF_RANGE, "x[2..2]"),
        ("let z = x[3..1];", codes::OUT_OF_RANGE, "x[3..1]"),
        ("let z = x[0..5];", codes::OUT_OF_RANGE, "x[0..5]"),
        ("let z = x[4..5];", codes::OUT_OF_RANGE, "x[4..5]"),
        ("let z = x[0..(0 - 1)];", codes::OUT_OF_RANGE, "(0 - 1)"),
        ("let z = x[true..2];", codes::TYPE_MISMATCH, "true"),
        ("let z = x[0i8..2];", codes::TYPE_MISMATCH, "0i8"),
        ("let z = a[0..2];", codes::TYPE_MISMATCH, "a[0..2]"),
    ] {
        rejects(&body(statement), code, site);
    }
    rejects(
        "fn f(x: Bytes<65536>) { let y = x ++ b\"a\"; }",
        codes::OUT_OF_RANGE,
        "x ++ b\"a\"",
    );
}

#[test]
fn x2_a_join_binds_like_a_sum() {
    passes(
        "test \"precedence\" {
            let x = b\"ab\"; let y = b\"cd\";
            assert x ++ y[0..1] == b\"abc\" && (x ++ y)[0..1] == b\"a\";
            assert x ++ y ++ x == (x ++ y) ++ x && x ++ (y ++ x) == b\"abcdab\";
            let same = x ++ y == b\"abcd\" || false;
            assert same;
        }",
    );
}

#[test]
fn a_parameter_can_be_a_width() {
    passes(
        "fn frame<const N: usize>(x: Bytes<N>) -> Bytes<N + 3> { return b\"<\" ++ x ++ b\"/>\"; }
        fn tail<const N: usize>(x: Bytes<N>) -> Bytes<N - 1> where N >= 2 { return x[1..N]; }
        fn join<const N: usize, const M: usize>(x: Bytes<N>, y: Bytes<M>) -> Bytes<N + M> { return x ++ y; }
        fn whole<const N: usize>(x: Bytes<N>, y: Bytes<N>) -> bool { return x[0..N] == y; }
        fn same<T>(x: T) -> T { return x; }
        test \"instances\" {
            let x = b\"abc\";
            assert frame(x) == b\"<abc/>\" && tail(x) == b\"bc\" && tail(tail(x)) == b\"c\";
            assert join(x, tail(x)) == b\"abcbc\" && join(x[0..1], x ++ x) == b\"aabcabc\";
            assert whole(x, b\"abc\") && same(x) == x && frame::<1>(b\"q\") == b\"<q/>\";
        }",
    );
    let generic = |body: &str| format!("fn f<const N: usize>(x: Bytes<N>) {{ {body} }}");
    for (body, code, site) in [
        ("let y = x[0..N + 1];", codes::OUT_OF_RANGE, "x[0..N + 1]"),
        ("let y = x[N..N];", codes::OUT_OF_RANGE, "x[N..N]"),
        ("let y = x[N + 1..N];", codes::OUT_OF_RANGE, "x[N + 1..N]"),
        (
            "let y: Bytes<N> = b\"abc\";",
            codes::TYPE_MISMATCH,
            "b\"abc\"",
        ),
        ("let y: Bytes<N> = x ++ x;", codes::TYPE_MISMATCH, "x ++ x"),
    ] {
        rejects(&generic(body), code, site);
    }
    let used = |call: &str| generic("let y = x[0..2];") + " fn g(x: Bytes<1>) { " + call + " }";
    rejects(&used("f(x);"), codes::OUT_OF_RANGE, "f(x)");
    rejects(&used("f(b\"abc\");"), codes::CANNOT_INFER, "f(b\"abc\")");
    rejects(
        &used("f::<65537>(x);"),
        codes::OUT_OF_RANGE,
        "f::<65537>(x)",
    );
}

#[test]
fn a_constant_joins_and_slices() {
    let source = "const MAGIC: Bytes<4> = b\"MB\" ++ b\"01\";
        const HALF: u64 = 2;
        const VERSION: Bytes<2> = MAGIC[HALF..4];
        const PAIR: [Bytes<2>; 2] = [VERSION, b\"ab\"[0..1] ++ b\"\\x00\"];
        const SEP: Bytes<1> = b\"abc\"[1..2];
        test \"constants\" {
            assert MAGIC == b\"MB01\" && VERSION == b\"01\" && PAIR[1] == b\"a\\x00\" && SEP == b\"b\";
            assert MAGIC ++ VERSION == b\"MB0101\" && MAGIC[1..3] == b\"B0\";
        }";
    passes(source);
    let checked = load(&[("main.mb", source)]).checked.unwrap();
    let printed = pretty_program(&checked.program);
    for text in [
        "= b\"MB01\"",
        "= [b\"01\", b\"a\\x00\"]",
        "(MAGIC ++ VERSION)",
        "MAGIC[0x1..0x3]",
    ] {
        assert!(printed.contains(text), "{text}: {printed}");
    }
    for (constant, code, site) in [
        ("Bytes<3> = b\"abcd\"", codes::TYPE_MISMATCH, "X"),
        ("Bytes<3> = A ++ b\"c\"", codes::TYPE_MISMATCH, "X"),
        ("Bytes<3> = A[0..5]", codes::OUT_OF_RANGE, "A[0..5]"),
        ("Bytes<3> = A[1..1]", codes::OUT_OF_RANGE, "A[1..1]"),
        ("Bytes<3> = b\"ab\" ++ B", codes::NOT_CONSTANT, "B"),
        ("Bytes<3> = b\"ab\" ++ 3", codes::NOT_CONSTANT, "3"),
        ("bytes = A", codes::TYPE_MISMATCH, "X"),
        ("[u8; 4] = A", codes::TYPE_MISMATCH, "X"),
        ("u64 = len(A)", codes::NOT_CONSTANT, "len(A)"),
    ] {
        let source =
            format!("const A: Bytes<4> = b\"abcd\"; const B: bytes = b\"x\"; const X: {constant};");
        rejects(&source, code, site);
    }
}

#[test]
fn modules_agree_on_the_type_and_may_declare_the_name() {
    let library = "pub type Tag = Bytes<2>;
        pub const TAG: Tag = b\"ok\";
        pub fn tagged(x: Bytes<3>) -> Bytes<5> { return TAG ++ x; }";
    let root = "import \"lib.mb\" as lib;
        test \"shared\" {
            let t: lib::Tag = b\"no\";
            assert lib::tagged(b\"abc\") == b\"okabc\" && lib::TAG != t;
        }";
    passes_with(&[("main.mb", root), ("lib.mb", library)]);

    for own in [
        "struct Bytes<const N: usize> { items: [u8; N] }
         fn first(x: Bytes<3>) -> u8 { return x.items[0]; }
         fn own() -> Bytes<3> { return Bytes { items: [7, 8, 9] }; }",
        "struct Bytes { items: [u8; 3] }
         fn first(x: Bytes) -> u8 { return x.items[0]; }
         fn own() -> Bytes { return Bytes { items: [7, 8, 9] }; }",
    ] {
        let root = format!(
            "import \"lib.mb\" as lib; {own}
            test \"both\" {{ assert first(own()) == 7 && lib::tagged(b\"abc\") ++ b\"d\" == b\"okabcd\"; }}"
        );
        passes_with(&[("main.mb", &root), ("lib.mb", library)]);
    }
}

#[test]
fn m14_an_implementation_is_chosen_by_the_width() {
    let tag = "trait Tag { fn tag(x: Self) -> u8; }";
    passes(&format!(
        "{tag}
        impl Tag for Bytes<4> {{ fn tag(x: Self) -> u8 {{ return 4; }} }}
        impl Tag for Bytes<5> {{ fn tag(x: Self) -> u8 {{ return 5; }} }}
        trait Any {{ fn any(x: Self) -> u8; }}
        impl<const N: usize> Any for Bytes<N> {{ fn any(x: Self) -> u8 {{ return 1; }} }}
        fn both<T: Tag + Any>(x: T) -> u8 {{ return Tag::tag(x) + Any::any(x); }}
        test \"widths\" {{
            let x = b\"abcd\";
            assert Tag::tag(x) == 4 && Tag::tag(x ++ b\"e\") == 5 && Any::any(x[0..1]) == 1;
            assert both(x) == 5;
        }}"
    ));
    let one = |header: &str| format!("{header} {{ fn tag(x: Self) -> u8 {{ return 1; }} }}");
    let general = one("impl<const N: usize> Tag for Bytes<N>");
    for (items, code, site) in [
        (
            format!("{general} {}", one("impl Tag for Bytes<5>")),
            codes::IMPL_OVERLAP,
            "Bytes<5>",
        ),
        (
            one("impl<const N: usize> Tag for Bytes<N + 1>"),
            codes::IMPL_TYPE,
            "Bytes<N + 1>",
        ),
        (one("impl Bytes<4>"), codes::IMPL_OWNER, "Bytes<4>"),
        (
            one("impl Tag for Bytes<4>") + " fn f(x: Bytes<5>) -> u8 { return Tag::tag(x); }",
            codes::MISSING_IMPL,
            "Tag::tag(x)",
        ),
    ] {
        rejects(&format!("{tag} {items}"), code, site);
    }
}
