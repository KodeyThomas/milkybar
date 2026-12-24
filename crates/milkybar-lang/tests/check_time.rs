//! Programs that no check could finish if one level of nesting doubled the work.

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use milkybar_lang::{InterpOptions, Outcome, codes, ir, module, preview, run_tests};

/// Each program takes less than a second, so this only ends a check that would run for years.
const LIMIT: Duration = Duration::from_secs(120);

const ITEMS: &str = "
    enum C { P, Q }
    struct Box<T> { v: T }
    fn pick<T>(x: T) -> T { return x; }
";
const COUNTER: &str = "protocol P { role A { state public n: Counter = 0; } }";
const GROUP: &str = "protocol P { group G = Ristretto255; role A {} }";
const BOTH: &str = "protocol P { group G = Ristretto255; role A { state public n: Counter = 0; } }";

/// What each level writes before and after the one inside it, and how many levels fit.
const FORMS: [(&str, &str, usize); 10] = [
    ("", " + x", 240),
    ("pick(", " + x)", 110),
    ("declassify(", " + x, \"r\")", 110),
    ("select(true, ", " + x, x)", 110),
    ("saturating_add(", " + x, 0)", 110),
    ("checked_add(", " + x, 0).v", 75),
    ("[", " + x][0]", 75),
    ("(Box { v: ", " + x }).v", 75),
    ("match c { C::P => ", " + x, C::Q => x }", 110),
    (
        "match Option::Some(",
        " + x) { Option::Some(v) => v, Option::None => x }",
        75,
    ),
];

type Errors = Vec<(&'static str, String)>;

/// The result of `run`, which has to come within `LIMIT`. The stack is large enough for a debug build.
fn in_time<T: Send + 'static>(run: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, receive) = mpsc::channel();
    let thread = thread::Builder::new().stack_size(64 << 20);
    thread.spawn(move || send.send(run())).unwrap();
    receive.recv_timeout(LIMIT).expect("the check finishes")
}

/// The program, or the code of each error with the text at its place.
fn checked(source: &str) -> Result<ir::Program, Errors> {
    let loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    });
    let text = |d: &milkybar_lang::Diagnostic| source[d.span.start..d.span.end].to_string();
    (loaded.checked.map(|checked| checked.program))
        .map_err(|errors| errors.iter().map(|d| (d.code, text(d))).collect())
}

fn passes(source: &str) {
    let program = checked(source).unwrap_or_else(|errors| panic!("{source}: {errors:?}"));
    let tests = run_tests(&program, &InterpOptions::default());
    assert!(!tests.is_empty(), "{source}");
    for test in tests {
        assert!(
            matches!(test.outcome, Outcome::Ok { .. }),
            "{source}: {test:?}"
        );
    }
}

fn nested(open: &str, core: &str, close: &str, levels: usize) -> String {
    format!("{}{core}{}", open.repeat(levels), close.repeat(levels))
}

/// A function for each form, with `core` at most `levels` deep.
fn functions(core: &str, levels: usize, body: impl Fn(&str) -> String) -> String {
    let function = |(at, (open, close, most)): (usize, (&str, &str, usize))| {
        let body = body(&nested(open, core, close, levels.min(most)));
        format!("fn f{at}(x: u64, c: C) -> u64 {{ {body} }}\n")
    };
    FORMS.into_iter().enumerate().map(function).collect()
}

#[test]
fn an_operand_is_looked_at_once_beside_a_group_or_a_counter() {
    in_time(|| {
        let body = |value: &str| format!("let y = {value}; assert {value} == y; return y;");
        let functions = functions("x", usize::MAX, body);
        let calls = (FORMS.iter().enumerate())
            .map(|(at, (_, _, most))| format!("assert f{at}(1, C::P) == {};", most + 1));
        let calls: String = calls.collect();
        for protocol in [COUNTER, GROUP, BOTH] {
            passes(&format!(
                "{ITEMS} {protocol} {functions} test \"totals\" {{ {calls} }}"
            ));
        }
    });
}

#[test]
fn a_mistake_in_a_nested_operand_is_reported_once_at_its_place() {
    in_time(|| {
        let body = |value: &str| format!("return {value};");
        for protocol in ["", COUNTER, GROUP, BOTH] {
            for levels in [1, 2, usize::MAX] {
                let functions = functions("x + true", levels, body);
                let mistake = (codes::TYPE_MISMATCH, "x + true".to_string());
                let expected = vec![mistake; FORMS.len()];
                let source = format!("{ITEMS} {protocol} {functions}");
                assert_eq!(checked(&source).unwrap_err(), expected, "{source}");
            }
        }
    });
}

#[test]
fn a_nested_operand_keeps_the_type_of_a_point_and_of_a_counter() {
    in_time(|| {
        let next = nested("", "n", " + 1", 240);
        let point = nested("pick(", "G", " + G)", 110);
        for (value, ty) in [(next, "Counter"), (point, "Point")] {
            let source = |ty: &str| {
                format!(
                    "{ITEMS} protocol P {{
                        group G = Ristretto255;
                        role A {{
                            state public n: Counter = 0;
                            let y = {value};
                            let z: {ty} = y;
                        }}
                    }}"
                )
            };
            assert_eq!(checked(&source(ty)).err(), None, "{ty}");
            let mismatch = (codes::TYPE_MISMATCH, "y".to_string());
            assert_eq!(checked(&source("u64")).unwrap_err(), [mismatch], "{ty}");
        }
    });
}

#[test]
fn the_element_of_a_repeat_is_checked_once() {
    in_time(|| {
        let value = nested("[", "x", "; 1][0]", 120);
        passes(&format!(
            "fn f(x: u8) -> u8 {{ let y = {value}; return y; }}
            test \"deep\" {{ assert f(7) == 7; }}
            test \"types\" {{
                let plain = [1; 3];
                let wide: u64 = plain[2];
                let narrow: [[u8; 2]; 2] = [[7; 2]; 2];
                assert wide == 1 && narrow[1][1] == 7;
            }}"
        ));
    });
    for (value, code, site) in [
        ("[a[5]; 3]", codes::OUT_OF_RANGE, "5"),
        ("[[a[5]; 3]; 2]", codes::OUT_OF_RANGE, "5"),
        ("[[a[5]; 1][0]; 2]", codes::OUT_OF_RANGE, "5"),
        ("[!1u8; 2]", codes::TYPE_MISMATCH, "!1u8"),
        ("[a[0] + true; 2]", codes::TYPE_MISMATCH, "a[0] + true"),
    ] {
        let source = format!("fn f(a: [u8; 2]) -> u8 {{ let b = {value}; return 1; }}");
        let expected = (code, site.to_string());
        assert_eq!(checked(&source).unwrap_err(), [expected], "{source}");
    }
}

#[test]
fn the_names_of_a_long_property_are_looked_up_once() {
    in_time(|| {
        for (open, close) in [
            ("id(", ")"),
            ("select(true, ", ", x)"),
            ("declassify(", ", \"r\")"),
            ("", ".v"),
        ] {
            let value = nested(open, "x", close, 100_000);
            for filter in ["", "where x"] {
                let source = format!("property p(x: bool) {filter} {{ assert {value}; }}");
                let errors = checked(&source).unwrap_err();
                let found: Vec<_> = errors.iter().map(|(code, _)| *code).collect();
                assert_eq!(found, [codes::TOO_DEEP], "{open} {close} {filter}");
            }
        }
    });
}

#[test]
fn a_property_has_an_effect_only_through_a_name_that_no_item_declares() {
    let role = "protocol P { role A { let v = 1u8; } }";
    let shadowed = format!("struct S {{ v: u8 }} {role}");
    for (items, body, sites) in [
        ("", "let y = random(u8); assert true;", &["random"][..]),
        ("", "let y = now(); assert true;", &["now"]),
        (
            "",
            "let y = random(u8); let z = now(); assert true;",
            &["random", "now"],
        ),
        (role, "assert A.v == x;", &["A"]),
        ("fn now() -> u8 { return 1; }", "assert now() == 1;", &[]),
        (
            shadowed.as_str(),
            "let A = S { v: x }; assert A.v == x;",
            &[],
        ),
    ] {
        let source = format!("{items} property p(x: u8) {{ {body} }}");
        let expected: Errors = (sites.iter())
            .map(|site| (codes::EFFECT, site.to_string()))
            .collect();
        assert_eq!(
            checked(&source).err().unwrap_or_default(),
            expected,
            "{source}"
        );
    }
}
