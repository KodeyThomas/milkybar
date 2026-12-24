use milkybar_lang::preview::{Checked, Loaded, check};
use milkybar_lang::property::{Case, Domain, End, Sampler, describe};
use milkybar_lang::value::Value;
use milkybar_lang::{
    Diagnostic, InterpOptions, Outcome, Span, U256, codes, contract, pretty_program, run_tests,
    secrecy,
};

const TYPES: &str = "
struct Key { s: secret u64, id: u64 }
enum Held { Nothing, One(Key) }
enum Shape { Empty, Line(u64), Text(bytes, bool) }
";

fn checked(source: &str) -> (String, Checked) {
    let source = format!("{TYPES}{source}");
    let loaded = check("main.mb", |path| {
        (path == "main.mb").then(|| source.clone())
    });
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    (source, checked)
}

fn sinks(source: &str) -> Vec<(&'static str, String)> {
    let (source, checked) = checked(source);
    (secrecy::check(&checked.audited()).iter())
        .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
        .collect()
}

#[test]
fn matches_print_and_run_in_the_interpreter() {
    let (_, checked) = checked(
        "fn size(s: Shape, n: u64) -> u64 {
            return match s {
                Shape::Text(n, twice) => len(n) * (twice as u64 + 1),
                Shape::Empty => 10 / n,
                Shape::Line(n) => n + 1,
            };
        }
        fn kept(x: u64, s: Shape) -> u64
            ensures match s { Shape::Line(x) => x == 5, Shape::Empty => x == 1, Shape::Text(b, c) => c }
        { let x = 2u64; return x; }
        test \"payloads\" {
            assert size(Shape::Line(4), 0) == 5;
            assert size(Shape::Text(b\"abc\", true), 0) == 6;
            assert size(Shape::Empty, 5) == 2;
            assert Shape::Text(b\"abc\", true) != Shape::Text(b\"abc\", false);
        }
        test \"clauses\" {
            assert kept(1, Shape::Empty) + kept(9, Shape::Line(5)) == 4;
        }
        test \"trap\" { assert size(Shape::Empty, 0) == 0; }
        test \"broken clause\" { assert kept(5, Shape::Line(4)) == 2; }",
    );
    let text = pretty_program(&checked.program);
    for part in [
        "enum Shape { Empty, Line(u64), Text(bytes, bool) }",
        "match s { Shape::Text(n, twice) => ",
        "size(Shape::Text(b\"abc\", true), 0x0)",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    let run = run_tests(
        &contract::enforce(checked.program),
        &InterpOptions::default(),
    );
    let outcomes: Vec<_> = run.iter().map(|t| &t.outcome).collect();
    assert!(
        matches!(
            outcomes[..],
            [
                Outcome::Ok { .. },
                Outcome::Ok { .. },
                Outcome::Trap { .. },
                Outcome::Reject { .. },
            ]
        ),
        "{outcomes:?}"
    );
}

#[test]
fn c91_the_subject_of_a_match_is_a_sink() {
    let size = "fn line(s: Shape) -> bool { return match s { Shape::Line(n) => true, Shape::Empty => false, Shape::Text(b, c) => c }; }";
    for (body, expected) in [
        (
            "fn f(x: secret u64) -> bool { let s = Shape::Line(x); return match s { Shape::Line(n) => true, Shape::Empty => false, Shape::Text(b, c) => c }; }",
            &[(codes::SECRET_BRANCH, "s")][..],
        ),
        (
            "fn f(x: secret u64) -> bool { return line(Shape::Line(x)); }",
            &[(codes::SECRET_IN_CALLEE, "line(Shape::Line(x))")],
        ),
        (
            "fn f(x: secret u64) -> bool { return line(declassify(Shape::Line(x), \"sent\")); }",
            &[],
        ),
        (
            "fn f(h: Held) -> u64 { return match h { Held::One(k) => k.id, Held::Nothing => 0 }; }",
            &[(codes::SECRET_BRANCH, "h")],
        ),
        (
            "fn f(x: secret u64, s: Shape) -> public u64 { return match s { Shape::Line(n) => n, Shape::Empty => x, Shape::Text(b, c) => 0 }; }",
            &[(
                codes::SECRET_TO_PUBLIC,
                "match s { Shape::Line(n) => n, Shape::Empty => x, Shape::Text(b, c) => 0 }",
            )],
        ),
    ] {
        let found = sinks(&format!("{size}\n{body}"));
        let found: Vec<_> = found.iter().map(|(code, at)| (*code, &**at)).collect();
        assert_eq!(found, expected, "{body}");
    }
}

const DECISIONS: &str = "type OrderId = distinct u64;
enum Decision { Accepted(OrderId), Declined }
fn was_accepted(d: Decision) -> bool {
    return match d {
        Decision::Accepted(id) => true,
        Decision::Declined => false,
    };
}
test \"decisions\" {
    assert was_accepted(Decision::Accepted(OrderId(7u64)));
    assert !was_accepted(Decision::Declined);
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
        assert!(
            matches!(test.outcome, Outcome::Ok { .. }),
            "{files:?}: {test:?}"
        );
    }
    checked
}

fn rejects(files: &[(&str, &str)], code: &str, site: &str) -> Diagnostic {
    let loaded = load(files);
    let errors = loaded.checked.as_ref().expect_err(files[0].1);
    let [error] = errors.as_slice() else {
        panic!("{files:?}: {errors:?}");
    };
    assert_eq!(error.code, code, "{files:?}: {error:?}");
    let found = &files[0].1[error.span.start..error.span.end];
    assert_eq!(found, site, "{}: {error:?}", files[0].1);
    error.clone()
}

#[test]
fn c91_the_subject_of_a_match_is_a_sink_in_an_imported_function() {
    let library = "pub enum Shape { Empty, Line(u64) }
        pub fn is_line(s: Shape) -> bool {
            return match s { Shape::Line(n) => true, Shape::Empty => false };
        }
        pub fn through(s: Shape) -> bool { return is_line(s); }";
    for (call, calls) in [
        (
            "lib::is_line(lib::Shape::Line(x))",
            Some("lib.mb::is_line(s)"),
        ),
        (
            "lib::through(lib::Shape::Line(x))",
            Some("lib.mb::through(s) -> lib.mb::is_line(s)"),
        ),
        ("lib::through(lib::Shape::Line(p))", None),
        (
            "lib::through(declassify(lib::Shape::Line(x), \"sent\"))",
            None,
        ),
    ] {
        let main = format!(
            "import \"lib.mb\" as lib;
            fn f(x: secret u64, p: u64) -> bool {{ return {call}; }}
            test \"runs\" {{ assert f(3, 4) && !lib::through(lib::Shape::Empty); }}"
        );
        let checked = passes(&[("main.mb", &main), ("lib.mb", library)]);
        let found = secrecy::check(&checked.audited());
        let Some(calls) = calls else {
            assert_eq!(found, [], "{call}");
            continue;
        };
        let [error] = found.as_slice() else {
            panic!("{call}: {found:?}");
        };
        assert_eq!(error.code, codes::SECRET_IN_CALLEE, "{error:?}");
        assert_eq!(&main[error.span.start..error.span.end], call, "{error:?}");
        let related: Vec<_> = (error.notes.iter())
            .filter_map(|(note, at)| at.map(|at| (note.as_str(), at)))
            .collect();
        let note = format!("{calls} -> the subject of `match` in `lib.mb::is_line`");
        let subject = main.len() + 1 + library.find("s { Shape::Line").unwrap();
        let site = Span::new(subject, subject + 1);
        assert_eq!(related, [(note.as_str(), site)], "{error:?}");
    }
}

fn changed(from: &str, to: &str) -> String {
    assert!(DECISIONS.contains(from), "{from}");
    DECISIONS.replacen(from, to, 1)
}

#[test]
fn c41_a_match_without_an_arm_names_the_variant() {
    passes(&[("main.mb", DECISIONS)]);
    let source = changed("        Decision::Declined => false,\n", "");
    let site = "match d {\n        Decision::Accepted(id) => true,\n    }";
    let error = rejects(&[("main.mb", &source)], codes::NON_EXHAUSTIVE, site);
    assert!(
        error.message.contains("`Decision::Declined`"),
        "{}",
        error.message
    );
    let (note, at) = &error.notes[0];
    let at = at.expect("the enum has a site");
    assert_eq!(
        (&note[..], &source[at.start..at.end]),
        ("`Decision` is defined here", "Decision")
    );
}

#[test]
fn t4_construction_and_patterns_are_checked() {
    let unknown = codes::UNKNOWN_NAME;
    for (from, to, code, site) in [
        (
            "Accepted(OrderId(7u64))",
            "Accepted(7u64)",
            codes::TYPE_MISMATCH,
            "7u64",
        ),
        (
            "!was_accepted(Decision::Declined)",
            "!was_accepted(Decision::Declined())",
            codes::ARITY,
            "Decision::Declined()",
        ),
        (
            "!was_accepted(Decision::Declined)",
            "!was_accepted(Decision::Accepted)",
            codes::ARITY,
            "Decision::Accepted",
        ),
        (
            "!was_accepted(Decision::Declined)",
            "!was_accepted(Decision::Lost)",
            unknown,
            "Decision::Lost",
        ),
        (
            "!was_accepted(Decision::Declined)",
            "!was_accepted(Decision { })",
            unknown,
            "Decision { }",
        ),
        (
            "Decision::Declined => false",
            "Decision::Declined => false, Decision::Declined => true",
            codes::DUPLICATE,
            "Decision::Declined",
        ),
        (
            "Decision::Declined => false",
            "Decision::Lost => false",
            unknown,
            "Decision::Lost",
        ),
        (
            "Decision::Declined => false",
            "Option::None => false",
            codes::TYPE_MISMATCH,
            "Option::None",
        ),
        (
            "Decision::Declined => false",
            "Decision::Declined(x) => false",
            codes::ARITY,
            "Decision::Declined(x)",
        ),
        (
            "Decision::Accepted(id) =>",
            "Decision::Accepted =>",
            codes::ARITY,
            "Decision::Accepted",
        ),
        (
            "Decision::Declined => false",
            "Decision::Declined => 0u8",
            codes::TYPE_MISMATCH,
            "0u8",
        ),
        (
            "Decision::Declined => false",
            "Decision::Declined => id.value == 1",
            unknown,
            "id",
        ),
        ("match d {", "match 1u8 {", codes::TYPE_MISMATCH, "1u8"),
        (
            "Accepted(OrderId), Declined",
            "Accepted(OrderId), Declined, Accepted",
            codes::DUPLICATE,
            "Accepted",
        ),
        (
            "Accepted(OrderId)",
            "Accepted(secret OrderId)",
            codes::QUALIFIER,
            "secret OrderId",
        ),
        (
            "Accepted(OrderId)",
            "Accepted([Decision; 1])",
            codes::RECURSION,
            "OrderId",
        ),
        ("Accepted(OrderId), Declined", "", codes::SYNTAX, "}"),
        ("Accepted(OrderId)", "Accepted()", codes::SYNTAX, ")"),
    ] {
        rejects(&[("main.mb", &changed(from, to))], code, site);
    }
}

#[test]
fn a_recursive_type_is_reported_once_where_its_variants_are_built() {
    for item in [
        "fn f() -> A { return A { o: Option::None }; }",
        "fn f() -> B { return B { r: Result::Ok(1) }; }",
        "const X: Option<B> = Option::None;",
    ] {
        let source =
            format!("struct A {{ o: Option<B> }} struct B {{ r: Result<u8, [A; 2]> }} {item}");
        rejects(&[("main.mb", &source)], codes::RECURSION, "A");
    }
    let source = "enum A { More(A), None } fn f() -> A { return A::None; }";
    rejects(&[("main.mb", source)], codes::RECURSION, "A");
}

#[test]
fn t4_arms_agree_on_one_type_and_bind_only_their_payload() {
    passes(&[(
        "main.mb",
        "enum Shape { Dot, Line(u8), Box(u8, u8) }
        const UNIT: Shape = Shape::Box(1, 1);
        const SHAPES: [Shape; 2] = [Shape::Dot, Shape::Line(3)];
        fn area(s: Shape) -> u8 {
            return match s { Shape::Dot => 0, Shape::Box(w, h) => w * h, Shape::Line(w) => w };
        }
        test \"shapes\" {
            let w = 9u8;
            let sum = match Shape::Line(2) { Shape::Dot => 0, Shape::Line(w) => w, Shape::Box(a, b) => a } + w;
            assert sum == 11 && area(UNIT) == 1 && area(SHAPES[1]) == 3;
            assert UNIT != Shape::Box(1, 2) && SHAPES == [Shape::Dot, Shape::Line(3)];
            let nested = match SHAPES[0] {
                Shape::Dot => match UNIT { Shape::Box(x, y) => [x, y], Shape::Dot => [0; 2], Shape::Line(x) => [x; 2] },
                Shape::Line(x) => [x; 2],
                Shape::Box(x, y) => [y, x],
            };
            assert nested == [1, 1];
        }",
    )]);
    rejects(
        &[(
            "main.mb",
            "enum E { A(u8, u8) } fn f(e: E) -> u8 { return match e { E::A(x, x) => x }; }",
        )],
        codes::DUPLICATE,
        "x",
    );
    rejects(
        &[(
            "main.mb",
            "enum E { A } const X: u8 = match E::A { E::A => 1 };",
        )],
        codes::NOT_CONSTANT,
        "match E::A { E::A => 1 }",
    );
}

#[test]
fn n2_an_enum_belongs_to_its_module() {
    let shop = "pub enum Decision { Accepted(u8), Declined } enum Hidden { A }";
    let main = "import \"shop.mb\" as shop;
        enum Decision { Declined, Accepted(u8) }
        type Theirs = shop::Decision;
        fn paid(d: shop::Decision) -> u8 {
            return match d { shop::Decision::Accepted(n) => n, Theirs::Declined => 0 };
        }
        test \"modules\" {
            assert paid(shop::Decision::Accepted(4)) == 4 && paid(Theirs::Declined) == 0;
        }";
    passes(&[("main.mb", main), ("shop.mb", shop)]);
    for (from, to, code, site) in [
        (
            "paid(Theirs::Declined)",
            "paid(Decision::Declined)",
            codes::TYPE_MISMATCH,
            "Decision::Declined",
        ),
        (
            "Theirs::Declined =>",
            "Decision::Declined =>",
            codes::TYPE_MISMATCH,
            "Decision::Declined",
        ),
        (
            "paid(Theirs::Declined) == 0",
            "shop::Hidden::A == shop::Hidden::A",
            codes::PRIVATE_ITEM,
            "shop::Hidden::A",
        ),
    ] {
        let source = main.replacen(from, to, 1);
        let loaded = load(&[("main.mb", &source), ("shop.mb", shop)]);
        let errors = loaded.checked.expect_err(&source);
        assert_eq!(errors[0].code, code, "{errors:?}");
        let found = &source[errors[0].span.start..errors[0].span.end];
        assert_eq!(found, site, "{errors:?}");
    }
}

#[test]
fn t2_option_and_result_hold_one_presence_or_success() {
    let source = "enum Fault { Empty, Late(u64) }
        type Slot = Option<u8>;
        struct Row { slots: [Option<u8>; 3] }
        fn pick(row: Row, i: u64) -> Result<u8, Fault> {
            if i >= 3 { return Result::Err(Fault::Late(i)); }
            return match row.slots[i] {
                Option::Some(v) => Result::Ok(v),
                Option::None => Result::Err(Fault::Empty),
            };
        }
        fn filled<const N: usize>(slots: [Option<u8>; N]) -> u64 {
            let mut n = 0u64;
            for i in 0..N { n = n + match slots[i] { Option::Some(v) => 1, Option::None => 0 }; }
            return n;
        }
        test \"library\" {
            let mut row = Row { slots: [Option::None; 3] };
            row.slots[1] = Option::Some(7);
            assert pick(row, 1) == Result::Ok(7) && pick(row, 0) == Result::Err(Fault::Empty);
            assert Result::Err(Fault::Late(3)) == pick(row, 3);
            assert filled(row.slots) == 1 && filled([Slot::None; 2]) == 0;
            let nested = Option::Some(Option::Some(2u16));
            let none: Option<Option<u16>> = Option::None;
            assert nested != none && Option::None != nested && row.slots[1] == Slot::Some(7);
        }";
    let checked = passes(&[("main.mb", source)]);
    let library: Vec<_> = (checked.program.structs.iter())
        .filter(|s| s.name.starts_with(['O', 'R']) && s.is_enum())
        .map(|s| {
            let variants: Vec<_> = s.variants.iter().map(|v| &v.name[..]).collect();
            (&s.name[..], variants)
        })
        .collect();
    assert!(
        library.contains(&("Option<u8>", vec!["None", "Some"])),
        "{library:?}"
    );
    assert!(
        library.contains(&("Result<u8, Fault>", vec!["Ok", "Err"])),
        "{library:?}"
    );
    for (body, code, site) in [
        ("let x = Option::None;", codes::CANNOT_INFER, "Option::None"),
        (
            "let x = Result::Ok(1u8);",
            codes::CANNOT_INFER,
            "Result::Ok(1u8)",
        ),
        (
            "let x: Option<u8> = Option::Some(1u16);",
            codes::TYPE_MISMATCH,
            "1u16",
        ),
        (
            "let x: Option<u8> = Option::Maybe;",
            codes::UNKNOWN_NAME,
            "Option::Maybe",
        ),
        (
            "let x: Option = Option::None;",
            codes::ARITY,
            "let x: Option = Option::None;",
        ),
    ] {
        let source = format!("test \"t\" {{ {body} assert true; }}");
        rejects(&[("main.mb", &source)], code, site);
    }
}

#[test]
fn x8_a_module_may_declare_its_own_option() {
    passes(&[
        (
            "main.mb",
            "import \"lib.mb\" as lib;
            struct Option<const N: usize> { v: [u8; N] }
            enum Result { Ok, Err }
            test \"own\" {
                let o: Option<2> = Option { v: [1, 2] };
                assert o.v[1] == 2 && Result::Ok != Result::Err && lib::found(true);
            }",
        ),
        (
            "lib.mb",
            "pub fn found(b: bool) -> bool {
                let o = Option::Some(b);
                return match o { Option::Some(b) => b, Option::None => false };
            }",
        ),
    ]);
    passes(&[(
        "main.mb",
        "enum E { A(u8), B }
        fn match(x: u8) -> u8 { return x; }
        test \"word\" {
            let enum = E::A(3); let match = 4u8;
            assert match(match) == match + 0;
            if match(2) == 2 { assert match enum { E::A(match) => match, E::B => 0 } == 3; }
        }",
    )]);
}

#[test]
fn g3_an_enum_takes_constant_parameters() {
    let source = "enum Buffer<const N: usize> where 1 <= N { Empty, Full([u8; N]) }
        fn first<const N: usize>(b: Buffer<N>) -> u8 {
            return match b { Buffer::Full(xs) => xs[0], Buffer::Empty => 0 };
        }
        test \"generic\" {
            let empty: Buffer<3> = Buffer::Empty;
            assert first(empty) == 0 && first(Buffer::Full([5u8, 6])) == 5;
        }";
    passes(&[("main.mb", source)]);
    for (from, to, code, site) in [
        (
            "let empty: Buffer<3> =",
            "let empty =",
            codes::CANNOT_INFER,
            "Buffer::Empty",
        ),
        (
            "let empty: Buffer<3> = Buffer::Empty;",
            "let empty: Buffer<0> = Buffer::Empty;",
            codes::UNSATISFIED,
            "let empty: Buffer<0> = Buffer::Empty;",
        ),
    ] {
        let source = source.replacen(from, to, 1);
        let errors = load(&[("main.mb", &source)]).checked.expect_err(&source);
        assert_eq!(errors[0].code, code, "{errors:?}");
        let found = &source[errors[0].span.start..errors[0].span.end];
        assert_eq!(found, site, "{errors:?}");
    }
}

#[test]
fn a_variant_with_too_many_zeros_is_refused() {
    let mut source = String::from("struct S0 { a: u8 }\n");
    for i in 1..40 {
        source += &format!("struct S{i} {{ a: S{0}, b: S{0} }}\n", i - 1);
    }
    source += "enum E { Large(S39), Small }\n";
    for tail in [
        "test \"t\" { let e = E::Small; assert true; }",
        "const C: E = E::Small;",
    ] {
        let source = format!("{source}{tail}");
        let error = rejects(&[("main.mb", &source)], codes::LIMIT, "E::Small");
        assert!(error.message.contains("4096 parts"), "{error:?}");
    }
}

#[test]
fn f6_an_enum_without_payloads_is_enumerated_and_sampled_in_order() {
    let source = "enum Suit { Clubs, Hearts, Spades } enum Held { No, One(bool) }
        property p(s: Suit, b: bool) { assert s == s || b; }
        property q(h: Held) { assert h == h; }";
    let checked = load(&[("main.mb", source)]).checked.unwrap();
    let structs = &checked.program.structs;
    let [p, q] = &checked.properties[..] else {
        panic!("{:?}", checked.properties);
    };
    let domain = Domain::new(&checked.program, &p.params).unwrap();
    let mut seen = Vec::new();
    let run = domain.enumerate(10, |input| {
        seen.push(describe(&p.params, &[], structs, input));
        Ok::<_, ()>(Case::Completed)
    });
    assert_eq!((run.completed, domain.size()), (6, Some(6)));
    assert_eq!(run.end, End::Exhaustive);
    assert_eq!(seen[0], "s = Suit::Clubs, b = false");
    assert_eq!(seen[3], "s = Suit::Hearts, b = true");
    assert_eq!(seen[5], "s = Suit::Spades, b = true");
    let bounds: Vec<_> = domain.bounds().collect();
    assert_eq!(bounds[0], ["Suit::Clubs", "Suit::Spades"]);

    let bytes = [3, 0, 2, 1, 1, 0];
    let mut stream = bytes.iter();
    let mut drawn = Vec::new();
    Sampler::new(&checked.program, &p.params).unwrap().sample(
        2,
        |out| out.fill_with(|| *stream.next().unwrap()),
        |input| {
            drawn.push(describe(&p.params, &[], structs, input));
            Ok::<_, ()>(Case::Completed)
        },
    );
    assert_eq!(
        drawn,
        ["s = Suit::Clubs, b = false", "s = Suit::Hearts, b = true"]
    );
    assert_eq!(
        Domain::new(&checked.program, &q.params).unwrap().size(),
        Some(3)
    );
    assert!(Sampler::new(&checked.program, &q.params).is_err());
    let held = Value::Struct(vec![Value::Int(U256::ONE), Value::Bool(true)].into());
    assert_eq!(
        describe(&q.params, &[], structs, &[held]),
        "h = Held::One(true)"
    );
}
