use std::fs;
use std::process::Command;

use milkybar_lang::ir::Blame;
use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, U256, call_function};
use milkybar_proto::drive::interpret;
use milkybar_proto::plan::compile;

use super::Workspace;
use super::common::text;
use super::stream::{self, Site, Stream};

const ENGINES: [&str; 2] = ["", " --interpreter"];

pub const RATES: &str = "pub fn per_head(total: u64, heads: u64) -> u64 {
    return total / heads;
}
";
pub const GUARDED: &str = "pub fn per_head(total: u64, heads: u64) -> u64 {
    assert heads > 0u64;
    return total / heads;
}
";
const SPLIT: &str = r#"import "rates.mb" as rates;

fn share(heads: u64) -> u64 {
    return rates::per_head(100u64, heads);
}

test "a group pays" {
    assert(share(4u64) == 25u64);
    assert(share(0u64) == 0u64);
}
"#;

/// The code of a diagnostic, its primary site and the sites it relates, in order.
pub type Report = (String, Vec<String>);

fn place(site: &Site) -> String {
    format!("{}:{}:{}", site.path, site.line, site.column)
}

pub fn recorded(stream: &Stream) -> Vec<Report> {
    (stream.diagnostics.iter())
        .map(|d| {
            let sites = d.site.iter().chain(&d.related);
            (d.code.clone(), sites.map(place).collect())
        })
        .collect()
}

pub fn printed(text: &str) -> Vec<Report> {
    let mut found: Vec<Report> = Vec::new();
    for line in text.lines() {
        let heading = (line.strip_prefix("error[")).or_else(|| line.strip_prefix("warning["));
        if let Some(rest) = heading {
            let (code, _) = rest.split_once(']').unwrap();
            found.push((code.to_string(), Vec::new()));
            continue;
        }
        let site = if let Some((_, site)) = line.split_once("--> ") {
            site
        } else if line.contains("= note: ")
            && let Some((_, site)) = line.strip_suffix(')').and_then(|l| l.rsplit_once('('))
        {
            site
        } else {
            continue;
        };
        found.last_mut().unwrap().1.push(site.to_string());
    }
    found
}

pub fn on_a_terminal(ws: &Workspace, command: &str) -> (String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(&ws.0)
        .args(command.split(' '))
        .envs([
            ("MILKYBAR_TEST_FORCE_TTY", "1"),
            ("NO_COLOR", "1"),
            ("LC_ALL", "C"),
        ])
        .output()
        .unwrap();
    let decoded = |bytes| String::from_utf8(bytes).unwrap();
    (decoded(out.stdout), decoded(out.stderr))
}

/// What `command` reports, which is the same as JSON, in a pipe and on a terminal.
fn reports(ws: &Workspace, command: &str) -> Vec<Report> {
    let recorded = recorded(&ws.stream(command));
    let piped = String::from_utf8(ws.run(command).stderr).unwrap();
    assert_eq!(printed(&piped), recorded, "{command}: {piped}");
    let (_, terminal) = on_a_terminal(ws, command);
    assert_eq!(printed(&terminal), recorded, "{command}: {terminal}");
    for (code, _) in &recorded {
        ws.passes(&format!("explain {code}"));
    }
    recorded
}

pub fn expected(reports: &[(&str, &[&str])]) -> Vec<Report> {
    let owned = |sites: &[&str]| sites.iter().map(ToString::to_string).collect();
    (reports.iter())
        .map(|(code, sites)| (code.to_string(), owned(sites)))
        .collect()
}

#[test]
fn d4_1_a_failure_in_an_import_names_every_open_call() {
    let ws = Workspace::new("d4_1");
    ws.write("split.mb", SPLIT);
    for (rates, code, site) in [
        (RATES, "V0001", "rates.mb:2:12"),
        (GUARDED, "V0002", "rates.mb:2:5"),
    ] {
        ws.write("rates.mb", rates);
        for engine in ENGINES {
            assert_eq!(
                reports(&ws, &format!("test split.mb{engine}")),
                expected(&[(code, &[site, "split.mb:4:12", "split.mb:9:12"])]),
                "{engine}"
            );
        }
    }
}

#[test]
fn d4_2_a_role_block_and_both_checks_name_their_call() {
    let ws = Workspace::new("d4_2");
    ws.write("rates.mb", RATES);
    for (block, call) in [
        ("step t { B { let x = share(n); } }", "p.mb:9:22"),
        ("verify B { assert share(n) == 0; }", "p.mb:9:19"),
        ("verify { assert share(A.n) == 0; }", "p.mb:9:17"),
        ("verify { assert share(B.n) == 0; }", "p.mb:9:17"),
    ] {
        let source = format!(
            r#"import "rates.mb" as rates;
fn share(heads: u64) -> u64 {{
    return rates::per_head(100, heads);
}}
protocol P {{
    role A {{ public n: u64 = 0; }}
    role B {{}}
    step s {{ A -> B: n; }}
{block}
}}
"#
        );
        ws.write("p.mb", &source);
        assert_eq!(
            reports(&ws, "run p.mb"),
            expected(&[("V0001", &["rates.mb:2:12", "p.mb:3:12", call])]),
            "{block}"
        );
    }
}

#[test]
fn d4_2_an_event_handler_names_its_call() {
    let ws = Workspace::new("d4_2_events");
    ws.write("rates.mb", RATES);
    let source = r#"import "rates.mb" as rates;
fn share(heads: u64) -> u64 {
    return rates::per_head(100, heads);
}
protocol P {
    role A { on timeout { let x = share(0); } }
    role B {}
}
"#;
    ws.write("p.mb", source);
    let event = r#"{ "tick": 1, "to": "A", "on": "timeout" }"#;
    let events = format!(r#"{{ "format": "milkybar-events-1", "events": [{event}] }}"#);
    ws.write("events.json", &events);
    assert_eq!(
        reports(&ws, "run p.mb --events events.json"),
        expected(&[("V0001", &["rates.mb:2:12", "p.mb:3:12", "p.mb:6:35"])])
    );
}

#[test]
fn d4_3_a_generic_function_names_the_call_of_its_instance() {
    let ws = Workspace::new("d4_3");
    let source = r#"fn first<const N: usize>(xs: [u8; N], i: u64) -> u8 {
    return xs[i];
}
test "two lengths" {
    let a = first([1, 2, 3], 2);
    let b = first([1, 2], 2);
    assert a == b;
}
"#;
    ws.write("p.mb", source);
    for engine in ENGINES {
        assert_eq!(
            reports(&ws, &format!("test p.mb{engine}")),
            expected(&[("V0001", &["p.mb:2:12", "p.mb:6:13"])]),
            "{engine}"
        );
    }
}

#[test]
fn d4_4_an_operator_relates_its_implementation_before_the_calls() {
    let ws = Workspace::new("d4_4");
    ws.write("rates.mb", RATES);
    let source = r#"import "std/algebra.mb" as algebra;
import "rates.mb" as rates;
struct Small { v: u64 }
impl algebra::Additive for Small {
    fn zero() -> Self { return Small { v: 0 }; }
    fn add(a: Self, b: Self) -> Self {
        return Small { v: QUOTIENT };
    }
}
fn sum(a: u64, b: u64) -> u64 {
    let c = Small { v: a } + Small { v: b };
    return c.v;
}
test "sum" { assert sum(1, 0) == 1; }
"#;
    let (operator, call) = ("p.mb:11:13", "p.mb:14:21");
    let unused: (&str, &[&str]) = ("L0450", &["p.mb:2:1"]);
    for (quotient, found) in [
        (
            "a.v / b.v",
            &[unused, ("V0001", &[operator, "p.mb:7:27", call][..])][..],
        ),
        (
            "rates::per_head(a.v, b.v)",
            &[("V0001", &[operator, "rates.mb:2:12", "p.mb:7:27", call][..])],
        ),
    ] {
        ws.write("p.mb", &source.replace("QUOTIENT", quotient));
        for engine in ENGINES {
            assert_eq!(
                reports(&ws, &format!("test p.mb{engine}")),
                expected(found),
                "{quotient}{engine}"
            );
        }
    }
}

#[test]
fn d4_5_a_contract_relates_the_call_or_return_it_judges_first() {
    let ws = Workspace::new("d4_5");
    ws.write(
        "lib.mb",
        "pub fn half(x: u8) -> u8
    requires x < 200
    ensures result < 90
{
    return x / 2;
}
",
    );
    let source = r#"import "lib.mb" as lib;
fn mid(x: u8) -> u8 {
    return lib::half(x);
}
test "requires" { assert mid(200) == 100; }
test "ensures" { assert mid(190) == 95; }
"#;
    ws.write("p.mb", source);
    for engine in ENGINES {
        assert_eq!(
            reports(&ws, &format!("test p.mb --contracts{engine}")),
            expected(&[
                ("V0002", &["lib.mb:2:5", "p.mb:3:12", "p.mb:5:26"]),
                (
                    "V0002",
                    &["lib.mb:3:5", "lib.mb:5:5", "p.mb:3:12", "p.mb:6:25"]
                ),
            ]),
            "{engine}"
        );
    }
}

#[test]
fn d4_6_a_property_relates_its_declaration_before_the_call_and_hides_a_secret() {
    let ws = Workspace::new("d4_6");
    ws.write(
        "lib.mb",
        "pub fn refuse(x: secret u8) -> bool {
    assert declassify(x != 200 + 1, \"the test may tell\");
    return true;
}
",
    );
    let source = r#"import "lib.mb" as lib;
property never(x: secret u8, b: bool) {
    assert lib::refuse(x);
}
"#;
    ws.write("p.mb", source);
    for engine in ENGINES {
        let command = format!("test p.mb{engine}");
        assert_eq!(
            reports(&ws, &command),
            expected(&[("V0002", &["lib.mb:2:5", "p.mb:2:10", "p.mb:3:12"])]),
            "{engine}"
        );
        let shown = text(&ws.run(&command)) + &text(&ws.run(&format!("{command} --json")));
        assert!(shown.contains("x = <secret>"), "{shown}");
        assert!(!shown.contains("201"), "{shown}");
    }
}

#[test]
fn d4_7_gas_relates_no_call_and_memory_relates_its_calls() {
    let ws = Workspace::new("d4_7");
    ws.write(
        "lib.mb",
        "pub fn spun(n: u64) -> u64 {
    let mut x = 0u64;
    for i in 0..n { x = x +% i; }
    return x;
}
pub fn grown(n: u64) -> bytes {
    let mut out: bytes = b\"milky\";
    for i in 0..n { out = out + out; }
    return out;
}
",
    );
    let source = r#"import "lib.mb" as lib;
fn size(n: u64) -> u64 { return len(lib::grown(n)); }
fn spin(n: u64) -> u64 { return lib::spun(n); }
SELECTED
"#;
    let limited = |selected: &str, command: &str, stage: &str| {
        ws.write("p.mb", &source.replace("SELECTED", selected));
        let stream = ws.stream(command);
        assert_eq!(stream.status(stage), "limited", "{stream:?}");
        let message = stream.diagnostics[0].message.clone();
        (message, reports(&ws, command))
    };
    let tight = "--profile researcher --gas 10000";
    let limit = "the `researcher` profile allows at most 10000 gas";

    let gas = r#"test "gas" { assert spin(1000000000) == 0; }"#;
    let (message, found) = limited(gas, &format!("test p.mb {tight}"), "test");
    assert!(message.contains(limit), "{message}");
    assert_eq!(found, expected(&[("V0001", &["p.mb:4:1"])]));
    let (_, found) = limited(gas, "test p.mb --interpreter", "test");
    assert_eq!(found, expected(&[("V0001", &["p.mb:4:1"])]));

    let setup = "protocol P { role A { let x = spin(1000000000); } role B {} }";
    let (message, found) = limited(setup, &format!("run p.mb {tight}"), "execute");
    assert!(message.contains(limit), "{message}");
    assert_eq!(found, expected(&[("V0001", &["p.mb:4:23"])]));

    let memory = r#"test "memory" { assert size(40) == 0; }"#;
    let calls = ["p.mb:2:37", "p.mb:4:24"];
    let (message, found) = limited(memory, "test p.mb", "test");
    let limit = "the `default` profile allows at most 67108864 bytes";
    assert!(message.contains(limit), "{message}");
    let sites = ["lib.mb:8:21", calls[0], calls[1]];
    assert_eq!(found, expected(&[("V0001", &sites)]));
    let (_, found) = limited(memory, "test p.mb --interpreter", "test");
    let sites = ["lib.mb:8:27", calls[0], calls[1]];
    assert_eq!(found, expected(&[("V0001", &sites)]));
}

/// Each function fails for zero in its own way.
const FAILING: &str = "pub fn divided(n: u64) -> u64 {
    return 100 / n;
}
pub fn guarded(n: u64) -> u64 {
    assert n > 0;
    return n;
}
pub fn required(n: u64) -> u64
    requires n > 0
{
    return n;
}
pub fn ensured(n: u64) -> u64
    ensures result > 0
{
    return n;
}
pub fn grown(n: u64) -> u64 {
    let mut out: bytes = b\"milky\";
    for i in n..40 { out = out + out; }
    return len(out);
}
pub fn spun(n: u64) -> u64 {
    let mut x = 0u64;
    for i in n..1000000000 { x = x +% i; }
    return x;
}
";
const CONTRACTS: &str = " --contracts";
const IN_OUTER: &str = "p.mb:2:34";

/// Where a root calls its function `outer` with zero.
struct Place {
    source: &'static str,
    /// The declaration that a failure there relates before its calls.
    declared: &'static [&'static str],
    entry: &'static str,
    call: &'static str,
}

const PLACES: [Place; 4] = [
    Place {
        source: "property p(n: u8) { assert outer(n as u64) == 1; }",
        declared: &["p.mb:3:10"],
        entry: "p.mb:3:10",
        call: "p.mb:3:28",
    },
    Place {
        source: "step t { B { let x = outer(n); } }",
        declared: &[],
        entry: "p.mb:4:14",
        call: "p.mb:4:22",
    },
    Place {
        source: "verify B { assert outer(n) == 1; }",
        declared: &[],
        entry: "p.mb:4:12",
        call: "p.mb:4:19",
    },
    Place {
        source: "verify { assert outer(B.n) == 1; }",
        declared: &[],
        entry: "p.mb:4:10",
        call: "p.mb:4:17",
    },
];

/// What the entry of the protocol in `p.mb` that stops reports on the interpreter, which `run`
/// has no option for.
fn interpreted(ws: &Workspace, has_contracts: bool) -> Report {
    let read = |path: &str| fs::read_to_string(ws.0.join(path)).ok();
    let program = compile("p.mb", read).unwrap();
    let mut direct = program.direct().unwrap().unwrap();
    if has_contracts {
        direct = direct.with_contracts();
    }
    let (functions, options) = (direct.program(), InterpOptions::default());
    let mut stopped = Vec::new();
    let _ = direct.run(
        |symbol, args| {
            let result = interpret(functions, &options, symbol, args);
            if result.is_err() {
                let byte = |&byte: &u8| Value::Int(U256::from_u64(byte.into()));
                let array = |arg: &&[u8]| Value::Array(arg.iter().map(byte).collect());
                let args = args.iter().map(array).collect();
                let failure = call_function(functions, symbol, args, &options).unwrap_err();
                stopped.push((functions.function(symbol).unwrap().span, failure));
            }
            result
        },
        &mut |_, sent| Some(sent.to_vec()),
    );
    let [(entry, CallFailure::Exit(outcome))] = &stopped[..] else {
        panic!("{stopped:?}")
    };
    let (code, spans) = match outcome {
        Outcome::Reject {
            span, blame, open, ..
        } => {
            let judged = blame.and_then(|blame| match blame {
                Blame::Call(at) => at,
                Blame::Return(at) => Some(at),
            });
            let before = [Some(*span), judged].into_iter().flatten();
            ("V0002", before.chain(open.sites.clone()).collect())
        }
        Outcome::Trap { span, open, .. } => ("V0001", [&[*span][..], &open.sites].concat()),
        Outcome::OutOfGas { .. } => ("V0001", vec![*entry]),
        Outcome::Ok { .. } => panic!("{stopped:?}"),
    };
    let mut sites = Vec::new();
    for span in spans {
        let site = direct.sources().locate(span);
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    (code.to_string(), sites)
}

/// What the VM and the interpreter report when `outer` calls `function` of `FAILING`.
fn on_both_engines(
    ws: &Workspace,
    (function, options): (&str, &str),
    place: &Place,
    is_exhausted: bool,
) -> [Vec<Report>; 2] {
    let is_property = place.source.starts_with("property");
    let source = if is_property {
        place.source.to_string()
    } else {
        format!(
            "protocol P {{ role A {{ public n: u64 = 0; }} role B {{}} step s {{ A -> B: n; }}
{}
}}",
            place.source
        )
    };
    let root = format!(
        "import \"lib.mb\" as lib;
fn outer(n: u64) -> u64 {{ return lib::{function}(n); }}
{source}
"
    );
    ws.write("p.mb", &root);
    let (stage, exhausted) = if is_property {
        ("property", "incomplete")
    } else {
        ("execute", "limited")
    };
    let status = if is_exhausted { exhausted } else { "failed" };
    let shown = |command: &str| {
        let stream = ws.stream(command);
        assert_eq!(stream.status(stage), status, "{command}: {root}");
        reports(ws, command)
    };
    let has_contracts = options == CONTRACTS;
    if is_property {
        let contracts = if has_contracts { CONTRACTS } else { "" };
        [
            shown(&format!("test p.mb{options}")),
            shown(&format!("test p.mb --interpreter{contracts}")),
        ]
    } else {
        let compiled = shown(&format!("run p.mb{options}"));
        [compiled, vec![interpreted(ws, has_contracts)]]
    }
}

#[test]
fn c170_a_failure_in_an_import_names_its_calls_in_every_place() {
    let ws = Workspace::new("c170_failures");
    ws.write("lib.mb", FAILING);
    let in_outer = &[IN_OUTER][..];
    for (function, options, code, before, after) in [
        ("divided", "", "V0001", &["lib.mb:2:12"][..], in_outer),
        ("guarded", "", "V0002", &["lib.mb:5:5"], in_outer),
        (
            "required",
            CONTRACTS,
            "V0002",
            &["lib.mb:9:5", IN_OUTER],
            &[],
        ),
        (
            "ensured",
            CONTRACTS,
            "V0002",
            &["lib.mb:14:5", "lib.mb:16:5"],
            in_outer,
        ),
    ] {
        for place in &PLACES {
            let sites = [before, place.declared, after, &[place.call]].concat();
            let report = expected(&[(code, &sites)]);
            assert_eq!(
                on_both_engines(&ws, (function, options), place, false),
                [report.clone(), report],
                "{function}: {}",
                place.source
            );
        }
    }
}

#[test]
fn c170_exhausted_memory_in_an_import_names_its_calls_in_every_place() {
    let ws = Workspace::new("c170_memory");
    ws.write("lib.mb", FAILING);
    for place in &PLACES {
        // The VM appends in place, so its allocation is the statement and not the operator.
        let reports = ["lib.mb:20:22", "lib.mb:20:28"].map(|allocation| {
            let calls = [IN_OUTER, place.call];
            let sites = [&[allocation][..], place.declared, &calls].concat();
            expected(&[("V0001", &sites)])
        });
        assert_eq!(
            on_both_engines(&ws, ("grown", ""), place, true),
            reports,
            "{}",
            place.source
        );
    }
}

#[test]
fn c170_exhausted_gas_in_an_import_names_only_the_entry_in_every_place() {
    let ws = Workspace::new("c170_gas");
    ws.write("lib.mb", FAILING);
    let tight = " --profile researcher --gas 100000";
    for place in &PLACES {
        let report = expected(&[("V0001", &[place.entry])]);
        assert_eq!(
            on_both_engines(&ws, ("spun", tight), place, true),
            [report.clone(), report],
            "{}",
            place.source
        );
    }
}

#[test]
fn d4_8_a_type_mismatch_relates_the_declaration_of_each_type() {
    let ws = Workspace::new("d4_8");
    ws.write(
        "lib.mb",
        "pub field F = 17u256;
pub struct S { v: u64 }
pub fn one(x: F) -> bool { return x == x; }
pub fn whole(x: S) -> bool { return x.v == 0; }
pub fn all(xs: [F; 1]) -> bool { return xs[0] == xs[0]; }
pub fn any(x: Option<F>) -> bool { return true; }
pub fn byte(x: u8) -> bool { return x == 0; }
pub enum E { A, B }
",
    );
    let (f, g) = ("lib.mb:1:11", "p.mb:2:7");
    let cases: [(&str, &str, &str, &[&str]); 10] = [
        ("x: G", "lib::one(x)", "L0423", &[f, g, "lib.mb:3:8"]),
        (
            "x: T",
            "lib::whole(x)",
            "L0204",
            &["lib.mb:2:12", "p.mb:3:8", "lib.mb:4:8"],
        ),
        ("x: [G; 1]", "lib::all(x)", "L0204", &[f, g, "lib.mb:5:8"]),
        (
            "x: Option<G>",
            "lib::any(x)",
            "L0204",
            &[f, g, "lib.mb:6:8"],
        ),
        ("x: lib::F, y: G", "x + y == x", "L0423", &[f, g]),
        ("x: u64", "lib::byte(x)", "L0204", &["lib.mb:7:8"]),
        (
            "x: Box<G>, y: Box<lib::F>",
            "same::<Box<G>>(x, y)",
            "L0204",
            &["p.mb:4:8", g, f, "p.mb:7:8", "p.mb:5:4"],
        ),
        (
            "x: Checked<G>",
            "same::<Checked<lib::F>>(x, x)",
            "L0204",
            &[f, g, "p.mb:5:4"],
        ),
        (
            "x: lib::E",
            "match x { D::A => true, lib::E::B => false }",
            "L0204",
            &["lib.mb:8:10", "p.mb:6:6"],
        ),
        ("x: u8, y: u64", "x + y == x", "L0204", &[]),
    ];
    for (params, value, code, related) in cases {
        let source = format!(
            r#"import "lib.mb" as lib;
field G = 17u256;
struct T {{ v: u64 }}
struct Box<A> {{ v: A }}
fn same<A>(x: A, y: A) -> bool {{ return true; }}
enum D {{ A, B }}
fn bad({params}) -> bool {{
    return {value};
}}
"#
        );
        ws.write("p.mb", &source);
        let found = reports(&ws, "check p.mb");
        let (first, sites) = &found[0];
        assert_eq!(first, code, "{value}: {found:?}");
        assert!(sites[0].starts_with("p.mb:8:"), "{value}: {found:?}");
        assert_eq!(sites[1..], *related, "{value}: {found:?}");
    }
}

#[test]
fn d4_9_the_stream_is_the_same_in_a_pipe_and_on_a_terminal() {
    let ws = Workspace::new("d4_9");
    ws.write("rates.mb", RATES);
    ws.write("split.mb", SPLIT);
    for engine in ENGINES {
        let command = format!("test split.mb{engine}");
        let piped = ws.run(&format!("{command} --json")).stdout;
        let piped = String::from_utf8(piped).unwrap();
        let (terminal, _) = on_a_terminal(&ws, &format!("{command} --json"));
        assert_eq!(terminal, piped);
        let stream = stream::read(&piped).unwrap();
        assert_eq!(stream.diagnostics[0].related.len(), 2);
        assert_eq!(reports(&ws, &command), recorded(&stream));
    }
}

#[test]
fn a_call_that_the_language_makes_is_not_related() {
    let ws = Workspace::new("d4_supplied");
    let source = r#"import "std/algebra.mb" as algebra;
opaque struct Turn { v: u8 }
impl algebra::Equal for Turn {
    fn equal(a: Self, b: Self) -> bool { return a.v / b.v == 1; }
}
struct Pair { t: [Turn; 2] }
fn pair(a: u8) -> Pair { return Pair { t: [Turn { v: 1 }, Turn { v: a }] }; }
fn same(a: u8) -> bool { return pair(a) == pair(a); }
fn ratio(a: UInt<512>, b: UInt<512>) -> UInt<512> { return a / b; }
test "equality of parts" { assert same(0); }
test "wide division" { assert ratio(1, 0) == 0; }
"#;
    ws.write("p.mb", source);
    for engine in ENGINES {
        assert_eq!(
            reports(&ws, &format!("test p.mb{engine}")),
            expected(&[
                ("V0001", &["p.mb:8:33", "p.mb:4:49", "p.mb:10:35"]),
                ("V0001", &["p.mb:9:60", "p.mb:11:31"]),
            ]),
            "{engine}"
        );
    }
}
