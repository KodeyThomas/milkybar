mod common;

use std::fs;
use std::ops::Range;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;

use common::{temp_path, text};
use milkybar_lang::{codes, preview};
use milkybar_source::scan::MAX_DEPTH;

const ITEMS: &str = "enum C { P, Q }
struct S { v: u64 }
struct Cell<T> { v: T }
trait Step { fn step(x: u64) -> u64; }
impl Step for S { fn step(x: u64) -> u64 { return x; } }
fn pick<T>(x: T) -> T { return x; }
fn same<const N: usize>(x: u64) -> u64 { return x; }
const TABLE: [u64; 2] = [0, 1];
const TEXT: bytes = b\"ab\";
";

/// What the error of a value with too many levels points at.
#[derive(Clone, Copy)]
enum Site {
    /// This text around the innermost value: with one level too many, and with two.
    Inner(&'static str, &'static str),
    /// The innermost repetition.
    Innermost,
    /// The outermost repetition that does not fit.
    Outermost,
}

const VALUE: Site = Site::Inner("x", "x");

/// A form that can repeat around the value `x` and gives that value.
#[derive(Clone, Copy)]
struct Form {
    open: &'static str,
    close: &'static str,
    /// The levels of each repetition.
    levels: usize,
    /// The levels that the innermost repetition adds to those.
    inner: usize,
    site: Site,
}

const fn form(
    (open, close): (&'static str, &'static str),
    (levels, inner): (usize, usize),
    site: Site,
) -> Form {
    Form {
        open,
        close,
        levels,
        inner,
        site,
    }
}

const DECLASSIFY: Form = form(("declassify(", ", \"r\")"), (1, 1), Site::Innermost);

/// The forms for a value of any type, which a constant may have too.
const GROUPED: [Form; 3] = [
    form(("(", ")"), (1, 0), VALUE),
    form(("[", "][0]"), (2, 1), Site::Outermost),
    form(("[", "; 1][0]"), (2, 1), Site::Outermost),
];

/// The other forms for a value of any type.
const ANY: [Form; 6] = [
    form(("pick(", ")"), (1, 1), Site::Innermost),
    form(("pick::<V>(", ")"), (1, 1), Site::Innermost),
    form(("select(true, ", ", x)"), (1, 1), Site::Innermost),
    form(
        ("(Cell { v: ", " }).v"),
        (2, 1),
        Site::Inner("(Cell { v: x }).v", "x"),
    ),
    form(
        ("match C::P { C::P => ", ", C::Q => x }"),
        (1, 1),
        Site::Innermost,
    ),
    form(
        (
            "match Option::Some(",
            ") { Option::Some(v) => v, Option::None => x }",
        ),
        (2, 1),
        Site::Inner("Option::Some(x)", "x"),
    ),
];

/// The forms for a `u64`, which a constant may have too.
const ARITHMETIC: [Form; 4] = [
    form(("", " + 0"), (1, 0), Site::Outermost),
    form(("0 + (", ")"), (1, 0), VALUE),
    form(("", " as u64"), (1, 0), Site::Outermost),
    form(("TABLE[", "]"), (1, 1), Site::Innermost),
];

/// The other forms for a `u64`, and one that no condition can have.
const INTEGER: [Form; 6] = [
    form(("S::step(", ")"), (1, 1), Site::Innermost),
    form(("same::<1>(", ")"), (1, 1), Site::Innermost),
    form(("saturating_add(", ", 0)"), (1, 1), Site::Innermost),
    form(("checked_add(", ", 0).v"), (2, 1), Site::Outermost),
    form(
        ("len(TEXT[", "..2])"),
        (2, 1),
        Site::Inner("TEXT[x..2]", "x"),
    ),
    form(("Cell { v: ", " }.v"), (2, 1), Site::Outermost),
];

impl Form {
    fn value(&self, count: usize) -> String {
        format!("{}x{}", self.open.repeat(count), self.close.repeat(count))
    }

    fn limit(&self, outer: usize) -> usize {
        (MAX_DEPTH - 1 - outer - self.inner) / self.levels
    }

    /// The place of the error in the value with one repetition more than the limit.
    fn site(&self, outer: usize) -> Range<usize> {
        let count = self.limit(outer) + 1;
        let excess = outer + self.inner + self.levels * count - (MAX_DEPTH - 1);
        let at = self.open.len() * count;
        match self.site {
            Site::Inner(one, two) => {
                let site = if excess == 1 { one } else { two };
                let start = at - site.find('x').unwrap();
                start..start + site.len()
            }
            Site::Innermost => at - self.open.len()..at + 1 + self.close.len(),
            Site::Outermost => {
                let around = excess - 1;
                let len = self.value(count).len();
                self.open.len() * around..len - self.close.len() * around
            }
        }
    }
}

/// A program with `VALUE` in it.
struct Place {
    source: &'static str,
    /// The levels around the value.
    outer: usize,
    /// The commands that the deepest accepted program has to pass.
    stages: &'static [&'static [&'static str]],
}

const TESTED: &[&[&str]] = &[&["test"], &["test", "--interpreter"]];
const BUILT: &[&[&str]] = &[&["build", "--out", "out"]];
const RUN: &[&[&str]] = &[&["run"], &["build", "--out", "out"]];

const fn place(
    source: &'static str,
    outer: usize,
    stages: &'static [&'static [&'static str]],
) -> Place {
    Place {
        source,
        outer,
        stages,
    }
}

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What `command` makes of `source` with the usual stack of a main thread, 8 MiB.
fn milkybar(source: &str, command: &[&str]) -> Output {
    let dir = Dir(temp_path("nesting", "program"));
    fs::create_dir_all(&dir.0).unwrap();
    fs::write(dir.0.join("main.mb"), source).unwrap();
    Command::new("sh")
        .current_dir(&dir.0)
        .args(["-c", "ulimit -s 8192 && exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_milkybar"))
        .args(command)
        .arg("main.mb")
        .output()
        .expect("run milkybar")
}

fn passes(source: &str, stages: &[&[&str]]) {
    for command in stages {
        let out = milkybar(source, command);
        assert!(
            out.status.success(),
            "{command:?}: {}\n{source}",
            text(&out)
        );
    }
}

/// Checks that `source` has one error, which says that `site` is nested too deeply.
fn too_deep(source: &str, site: Range<usize>) {
    let loaded = preview::check("main.mb", |path| {
        (path == "main.mb").then(|| source.to_string())
    });
    let Err(errors) = loaded.checked else {
        panic!("accepted: {source}");
    };
    let found: Vec<_> = (errors.iter())
        .map(|error| {
            let at = error.span.start..error.span.end;
            (error.code, error.message.as_str(), &source[at.clone()], at)
        })
        .collect();
    let message = format!("nesting exceeds the limit of {MAX_DEPTH} levels");
    let text = &source[site.clone()];
    assert_eq!(
        found,
        [(codes::TOO_DEEP, message.as_str(), text, site)],
        "{source}"
    );
}

/// Checks each form in each place: at its limit in every stage, and with one repetition more.
fn nest(ty: &str, places: &[Place], forms: &[&[Form]]) {
    let check = || {
        for place in places {
            let (before, after) = place.source.split_once("VALUE").unwrap();
            let before = format!("type V = {ty};\n{ITEMS}{before}");
            for form in forms.iter().copied().flatten() {
                let limit = form.limit(place.outer);
                let source = |count| format!("{before}{}{after}", form.value(count));
                passes(&source(limit), place.stages);
                let site = form.site(place.outer);
                let site = before.len() + site.start..before.len() + site.end;
                too_deep(&source(limit + 1), site);
            }
        }
    };
    thread::scope(|scope| {
        let thread = thread::Builder::new().stack_size(8 << 20);
        let checked = thread.spawn_scoped(scope, check).unwrap().join();
        checked.expect("every form nests to its limit");
    });
}

#[test]
fn a_value_nests_to_the_limit_in_a_function() {
    let places = [
        place(
            "fn f(x: V) -> V { return VALUE; }
            test \"t\" { assert f(1) == 1; }",
            1,
            TESTED,
        ),
        place(
            "fn f(x: V) -> V { let mut y: V = 0; { y = VALUE; } return y; }
            test \"t\" { assert f(1) == 1; }",
            2,
            TESTED,
        ),
        place(
            "test \"t\" { let x: V = 1; let y = VALUE; assert y == 1; }",
            1,
            TESTED,
        ),
        place(
            "property p(q: bool) { let x: V = 1; let y = VALUE; assert y == 1; }",
            1,
            TESTED,
        ),
    ];
    let forms: [&[Form]; 5] = [&GROUPED, &ANY, &ARITHMETIC, &INTEGER, &[DECLASSIFY]];
    nest("u64", &places, &forms);
}

#[test]
fn a_value_nests_to_the_limit_in_a_protocol() {
    let places = [
        place(
            "protocol P {
                role A { let x: V = 1; let y = VALUE; }
                verify A { assert y == 1; }
            }",
            0,
            RUN,
        ),
        place(
            "protocol P {
                role A { let x: V = 1; }
                step s { A { let y = VALUE; } }
                verify A { assert y == 1; }
            }",
            0,
            RUN,
        ),
        place(
            "protocol P {
                role A { on timeout { let x: V = 1; let y = VALUE; send y to B; } }
                role B { on receive(y: V) from A { assert y == 1; } }
            }",
            1,
            BUILT,
        ),
    ];
    nest("u64", &places, &[&GROUPED, &ANY, &ARITHMETIC, &INTEGER]);
}

#[test]
fn a_constant_nests_to_the_limit() {
    let places = [place(
        "const x: V = 1;
        const K: V = VALUE;
        test \"t\" { assert K == 1; }",
        0,
        TESTED,
    )];
    nest("u64", &places, &[&GROUPED, &ARITHMETIC]);
}

#[test]
fn a_condition_nests_to_the_limit() {
    let functions = [
        place(
            "fn f(x: V) -> V requires VALUE { return x; }
            test \"t\" { assert f(true); }",
            0,
            TESTED,
        ),
        place(
            "fn f(x: V) -> V ensures VALUE { return x; }
            test \"t\" { assert f(true); }",
            0,
            TESTED,
        ),
        place(
            "fn f(x: V) -> V { if VALUE { return x; } return false; }
            test \"t\" { assert f(true); }",
            2,
            TESTED,
        ),
        place("property p(x: V) where VALUE { assert x; }", 0, TESTED),
    ];
    nest("bool", &functions, &[&GROUPED, &ANY, &[DECLASSIFY]]);
    let protocols = [
        place(
            "const x: V = false;
            protocol P { role A { let y = true; } goal never { VALUE }; }",
            0,
            &[&["check"]],
        ),
        place(
            "protocol P { role A { let x: V = true; } verify A { assert VALUE; } }",
            0,
            RUN,
        ),
        place(
            "protocol P {
                role A { let x: V = true; }
                step s { A { if VALUE { let y = x; } } }
            }",
            1,
            RUN,
        ),
    ];
    nest("bool", &protocols, &[&GROUPED, &ANY]);
}

/// What a statement opens and closes, the levels of each repetition, those that the innermost one
/// adds, and the first expression in it.
const STATEMENTS: [(&str, &str, usize, usize, &str); 5] = [
    ("{ ", " }", 1, 0, ""),
    ("if yes { ", " }", 2, 0, "yes"),
    ("if no {} else { ", " }", 2, 0, "no"),
    ("for j in 0..1 { ", " }", 2, 0, "0"),
    ("if no {} else ", "", 1, 1, ""),
];

const BODIES: [Place; 5] = [
    place(
        "fn f(yes: bool, no: bool) -> bool { VALUE return yes; }
        test \"t\" { assert f(true, false); }",
        1,
        TESTED,
    ),
    place(
        "test \"t\" { let yes = true; let no = false; VALUE }",
        1,
        TESTED,
    ),
    place(
        "property p(q: bool) { let yes = true; let no = false; VALUE }",
        1,
        TESTED,
    ),
    place(
        "protocol P { role A { let yes = true; let no = false; } step s { A { VALUE } } }",
        0,
        RUN,
    ),
    place(
        "protocol P {
            role A { on timeout { let yes = true; let no = false; VALUE send yes to B; } }
            role B { on receive(y: bool) from A { assert y; } }
        }",
        1,
        BUILT,
    ),
];

/// `count` statements around an assertion, which has a block of its own after `else`.
fn statements(open: &str, close: &str, count: usize) -> String {
    let core = if open.ends_with("else ") {
        "{ assert yes; }"
    } else {
        "assert yes;"
    };
    format!("{}{core}{}", open.repeat(count), close.repeat(count))
}

#[test]
fn a_statement_nests_to_the_limit() {
    let check = || {
        for place in BODIES {
            let (before, after) = place.source.split_once("VALUE").unwrap();
            for (open, close, levels, inner, condition) in STATEMENTS {
                let source = |count| format!("{before}{}{after}", statements(open, close, count));
                let limit = (MAX_DEPTH - 1 - place.outer - inner) / levels;
                passes(&source(limit), place.stages);
                let source = source(limit + 1);
                let excess = place.outer + inner + levels * (limit + 1) - (MAX_DEPTH - 1);
                let site = if excess == 1 {
                    let start = source.find("assert yes").unwrap() + "assert ".len();
                    start..start + "yes".len()
                } else {
                    let last = before.len() + open.len() * limit;
                    let start = last + open.find(condition).unwrap();
                    start..start + condition.len()
                };
                too_deep(&source, site);
            }
        }
    };
    let thread = thread::Builder::new().stack_size(8 << 20);
    let checked = thread.spawn(check).unwrap().join();
    checked.expect("every statement nests to its limit");
}

#[test]
fn an_expression_at_the_limit_holds_a_deep_type() {
    let width = format!("{}64{}", "(".repeat(200), ")".repeat(200));
    let count = MAX_DEPTH - 4;
    let value = format!(
        "{}pick::<UInt<{width}>>(x){}",
        "(".repeat(count),
        ")".repeat(count)
    );
    for (source, stages) in [
        (
            format!("fn f(x: u64) -> u64 {{ return {value}; }} test \"t\" {{ assert f(1) == 1; }}"),
            TESTED,
        ),
        (
            format!("protocol P {{ role A {{ let x: u64 = 1; let y = {value}; }} }}"),
            RUN,
        ),
    ] {
        passes(&format!("{ITEMS}{source}"), stages);
    }
}

#[test]
fn nesting_far_beyond_the_limit_is_one_error() {
    let count = 30_000;
    let refused = |source: &str, what: &str| {
        let out = milkybar(source, &["check"]);
        let shown = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{what}");
        assert_eq!(shown.matches("error[").count(), 1, "{what}");
        assert!(shown.contains("error[L0102]: nesting exceeds"), "{what}");
    };
    let forms: [&[Form]; 5] = [&GROUPED, &ANY, &ARITHMETIC, &INTEGER, &[DECLASSIFY]];
    for place in [
        "fn f(x: V) -> V { return VALUE; }",
        "property p(q: bool) { let x: V = 1; let y = VALUE; }",
        "protocol P { role A { let x: V = 1; } step s { A { let y = VALUE; } } }",
    ] {
        for form in forms.iter().copied().flatten() {
            let program = place.replace("VALUE", &form.value(count));
            let source = format!("type V = u64;\n{ITEMS}{program}");
            refused(&source, &format!("{} in {place}", form.open));
        }
    }
    for place in BODIES {
        for (open, close, ..) in STATEMENTS {
            let source = (place.source).replace("VALUE", &statements(open, close, count));
            refused(&source, &format!("{open} in {}", place.source));
        }
    }
}
