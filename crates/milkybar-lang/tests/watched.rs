use milkybar_lang::ir::{self, Stmt};
use milkybar_lang::preview::check;
use milkybar_lang::value::Value;
use milkybar_lang::{
    Evaluated, InterpOptions, Part, PartKind, PartResult, Span, U256, call_function,
    call_function_watched, pretty_type,
};

const PRELUDE: &str = "enum E { A(u64), B }
fn is_three(x: u64) -> bool { assert x < 100; return x == 3; }
";

fn compiled(body: &str) -> ir::Program {
    let source = format!(
        "{PRELUDE}fn f(x: u64, y: u64, t: bool) -> u64 {{ {body} return x; }}
        test \"it is used\" {{ assert f(3, 3, true) == 3; }}"
    );
    let loaded = check("main.mb", |path| {
        (path == "main.mb").then(|| source.clone())
    });
    let checked = loaded.checked;
    checked
        .unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
        .program
}

fn asserts(block: &ir::Block, found: &mut Vec<Span>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Assert { span, .. } => found.push(*span),
            Stmt::For { body, .. } => asserts(body, found),
            _ => {}
        }
    }
}

fn args((x, y, t): (u64, u64, bool)) -> Vec<Value> {
    let int = |x| Value::Int(U256::from_u64(x));
    vec![int(x), int(y), Value::Bool(t)]
}

fn watched(
    program: &ir::Program,
    given: (u64, u64, bool),
    options: &InterpOptions,
    limit: usize,
) -> (String, Vec<Evaluated>) {
    let mut spans = Vec::new();
    for function in &program.funcs {
        asserts(&function.body, &mut spans);
    }
    let (result, seen) = call_function_watched(program, "f", args(given), options, &spans, limit);
    (format!("{result:?}"), seen)
}

fn shown(parts: &[Part], at: usize) -> String {
    let part = &parts[at];
    let kind = match &part.kind {
        PartKind::And => "&&",
        PartKind::Or => "||",
        PartKind::Not => "!",
        PartKind::Compare(op) => milkybar_lang::pretty::binop_str(*op),
        PartKind::Call(name) => name,
        PartKind::Value => "value",
    };
    let result = match part.result {
        PartResult::NotRun => "not run".to_string(),
        PartResult::Stopped => "stopped".to_string(),
        PartResult::Is(holds) => holds.to_string(),
    };
    let sides = part.sides.iter().map(|side| match &side.value {
        None => "-".to_string(),
        Some(Value::Int(x)) => x.as_u64().to_string(),
        Some(Value::Bool(x)) => x.to_string(),
        Some(_) => "*".to_string(),
    });
    let of = part.of.iter().map(|&part| shown(parts, part));
    let inside: Vec<_> = sides.chain(of).collect();
    format!("{kind} {result} [{}]", inside.join(", "))
}

const CASES: [(&str, (u64, u64, bool), &str); 15] = [
    ("x == y", (3, 3, true), "== true [3, 3]"),
    ("x + 1 <= y", (3, 3, true), "<= false [4, 3]"),
    ("t", (3, 3, false), "value false []"),
    (
        "x < y && y != 4",
        (3, 4, true),
        "&& false [< true [3, 4], != false [4, 4]]",
    ),
    (
        "x < y && y != 4",
        (4, 3, true),
        "&& false [< false [4, 3], != not run [-, -]]",
    ),
    (
        "t || x / y == 1",
        (3, 0, true),
        "|| true [value true [], == not run [-, -]]",
    ),
    (
        "t || x / y == 1",
        (3, 0, false),
        "|| stopped [value false [], == stopped [-, -]]",
    ),
    ("x == 1 / y", (3, 0, false), "== stopped [3, -]"),
    ("is_three(x)", (3, 0, true), "is_three true [3]"),
    ("!is_three(y)", (0, 3, true), "! false [is_three true [3]]"),
    ("is_three(x)", (100, 0, true), "is_three stopped [100]"),
    ("E::A(x) == E::A(y)", (3, 3, true), "== true [*, *]"),
    ("E::A(x) != E::B", (3, 3, true), "!= true [*, *]"),
    ("declassify(x, \"r\") == y", (3, 4, true), "== false [3, 4]"),
    (
        "(x == 3 || t) && !(y == 3)",
        (3, 3, true),
        "&& false [|| true [== true [3, 3], value not run []], ! false [== true [3, 3]]]",
    ),
];

#[test]
fn an_assertion_shows_what_it_evaluated_and_nothing_else() {
    for (cond, given, expected) in CASES {
        let program = compiled(&format!("assert {cond};"));
        let (_, seen) = watched(&program, given, &InterpOptions::default(), 64);
        let [assertion] = &seen[..] else {
            panic!("{cond}: {seen:?}")
        };
        assert_eq!(assertion.times, 1, "{cond}");
        let parts = &assertion.evaluations[0].parts;
        assert_eq!(shown(parts, 0), expected, "{cond}");
        for side in parts.iter().flat_map(|part| &part.sides) {
            let ty = pretty_type(&program, &side.ty);
            assert!(ty == "u64" || ty == "E", "{cond}: {ty}");
        }
    }
}

#[test]
fn watching_changes_no_result_fuel_memory_or_error() {
    let looped = "for i in 0..4 { assert x + i < 7 || is_three(y); }";
    let bodies = CASES
        .iter()
        .map(|(cond, given, _)| (format!("assert {cond};"), *given));
    for (body, given) in
        bodies.chain([(looped.into(), (3, 3, true)), (looped.into(), (6, 4, true))])
    {
        let program = compiled(&body);
        let same = |options: &InterpOptions| {
            let plain = format!("{:?}", call_function(&program, "f", args(given), options));
            assert_eq!(
                watched(&program, given, options, 2).0,
                plain,
                "{body}: {options:?}"
            );
        };
        for fuel in 0..300 {
            same(&InterpOptions {
                fuel,
                ..InterpOptions::default()
            });
        }
        for words in 0..40 {
            same(&InterpOptions {
                mem_bytes: 32 * words,
                ..InterpOptions::default()
            });
        }
        for call_depth in 0..4 {
            same(&InterpOptions {
                call_depth,
                ..InterpOptions::default()
            });
        }
    }
}

#[test]
fn a_loop_keeps_its_first_rounds_and_the_last() {
    let program = compiled("for i in 0..9 { assert i != y; }");
    let rounds = |y, limit| {
        let (_, seen) = watched(&program, (3, y, true), &InterpOptions::default(), limit);
        let [assertion] = &seen[..] else {
            panic!("{seen:?}")
        };
        let kept = assertion.evaluations.iter();
        let kept: Vec<_> = kept.map(|e| (e.round, shown(&e.parts, 0))).collect();
        (assertion.times, kept)
    };
    let round = |i: usize, holds: bool, y: u64| (i, format!("!= {holds} [{i}, {y}]"));
    let (times, kept) = rounds(6, 64);
    assert_eq!((times, kept.len()), (7, 7));
    let cut = vec![round(0, true, 6), round(1, true, 6), round(6, false, 6)];
    assert_eq!(rounds(6, 3), (7, cut));
    assert_eq!(rounds(20, 1), (9, vec![round(8, true, 20)]));
}
