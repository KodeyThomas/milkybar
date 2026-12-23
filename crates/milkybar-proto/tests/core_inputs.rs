#[path = "../../milkybar-cli/tests/common/expression.rs"]
mod expression;
#[path = "../../milkybar-core/tests/common/false_holds.rs"]
mod false_holds;
#[allow(dead_code)]
#[path = "../../milkybar-cli/tests/common/frontend.rs"]
mod frontend;
#[path = "../../milkybar-cli/tests/common/input.rs"]
mod input;
#[path = "common/inverses.rs"]
mod inverses;
#[path = "../../milkybar-cli/tests/common/judge.rs"]
mod judge;
#[path = "common/kept.rs"]
mod kept;
#[allow(dead_code)]
#[path = "../../milkybar-cli/tests/common/meaning.rs"]
mod meaning;
#[path = "../../milkybar-cli/tests/common/parsed.rs"]
mod parsed;
#[path = "../../milkybar-core/tests/common/rendered.rs"]
mod rendered;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::path::Path;

use frontend::settle;
use judge::judge_all;
use kept::Pair;
use meaning::{Finding, Legacy, compare_analysis, unified_findings};
use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{Profile, twin};
use milkybar_core::span::Span;
use milkybar_core::{analyzer, ast, lexer, parser, span};
use milkybar_lang::{Diagnostic, Severity, codes, module, preview};
use milkybar_proto::manifest::sha256_hex;
use milkybar_proto::plan::{Program, as_written};

const SEED: [u8; 32] = [0x5a; 32];
const ROOT: &str = "main.mb";
const INPUTS: &str = include_str!("../../milkybar-core/tests/inputs.txt");
const END: &str = "\n%%%%\n";

mod common {
    use std::path::{Path, PathBuf};

    pub fn repo_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
}

/// The program of `text`, also if it leaks a secret or draws inside a larger expression.
fn analysed(text: &str) -> Option<Program> {
    let mut loaded = preview::check(ROOT, |path| match path {
        ROOT => Some(text.to_string()),
        _ => module::std_file(path),
    });
    let misplaced = loaded.with_misplaced_draws.take();
    let checked = misplaced.or(loaded.checked.ok())?;
    let program = Program::with_leaks(ROOT, loaded.sources, checked).ok()?;
    program.plan().is_some().then_some(program)
}

/// What the legacy parser and the converter make of `source`, or nothing if that parser cannot
/// read it.
fn converted(source: &str) -> Option<Pair> {
    let tokens = lexer::lex(source).ok()?;
    parser::parse_raw(&tokens).ok()?;
    Some(Pair {
        old: parsed::legacy(source),
        text: canonical(source),
    })
}

/// What the converter prints for a legacy or a converted text, or what has no unified form.
fn canonical(text: &str) -> Result<String, String> {
    milkybar_convert::convert(text).map_err(|error| match error {
        milkybar_convert::Error::Unconvertible(missing) => missing.construct,
        milkybar_convert::Error::Source(errors) => panic!("{errors:?}\n{text}"),
    })
}

/// The pair of a protocol that `false_holds` rendered.
fn rendered_pair(source: &str) -> Pair {
    Pair {
        old: Legacy::new(source, rendered::tree(source)),
        text: Ok(rendered::unified(source)),
    }
}

/// Parts of the recorded protocols that have no unified form, and what replaces them so that the
/// rest is still compared.
const RESPELLED: [(&str, &str); 4] = [
    ("step pub {", "step share {"),
    ("assert 1 == 1;", "assert G == G;"),
    ("assert 0 == 1;", "assert G == G + G;"),
    ("Alice { } Alice -> Bob: w;", "Alice -> Bob: w;"),
];

/// Two errors for one mistake, where no example has the pair: legacy code, unified code and reason.
const PAIRED: [(&str, &str, &str); 28] = [
    (
        "M0102",
        "unrepresented",
        "the engine input has the limits of the expansion, and names the call that exceeds them",
    ),
    (
        "M0103",
        "unrepresented",
        "the engine input has the limits of the expansion, and names the call that exceeds them",
    ),
    ("M0107", codes::UNKNOWN_NAME, "a function sees no role"),
    ("M0107", codes::UNSUPPORTED, "a role cannot bind a string"),
    (
        "M0107",
        codes::HASH_ARGS,
        "a hash takes a string only as its tag",
    ),
    (
        "M0107",
        "unrepresented",
        "a function that returns `bool` is a call in an assertion",
    ),
    (
        "M0201",
        codes::UNSUPPORTED,
        "a protocol without a group has no `Scalar`",
    ),
    (
        "M0203",
        codes::DUPLICATE,
        "a declaration of the protocol is a name like any other",
    ),
    (
        "M0210",
        codes::PRIMITIVE_OPERAND,
        "both the operand and the call are wrong",
    ),
    ("M0221", codes::OUT_OF_RANGE, "a width is a constant"),
    ("M0222", codes::TYPE_MISMATCH, "a width is part of the type"),
    ("M0222", codes::OUT_OF_RANGE, "a joined width is a constant"),
    (
        "M0223",
        codes::OUT_OF_RANGE,
        "the bounds of a slice are constants",
    ),
    ("M0224", codes::UNSUPPORTED, "a draw has at most 64 bytes"),
    (
        "M0226",
        codes::FIELD_MISMATCH,
        "a field is assigned a value of its type",
    ),
    ("M0227", codes::FIELD_OPERATOR, "scalars have no order"),
    (
        "M0303",
        codes::DUPLICATE,
        "a generator is a name like any other",
    ),
    ("M0304", codes::SYNTAX, "a protocol has a role"),
    (
        "M0304",
        codes::UNKNOWN_NAME,
        "a role is a name like any other",
    ),
    (
        "M0304",
        codes::HASH_ARGS,
        "the operands of a hash are checked before the names of the next goal",
    ),
    (
        "M0305",
        codes::UNKNOWN_NAME,
        "a binding is in scope after its statement",
    ),
    ("M0306", codes::EFFECT, "a role knows only what is public"),
    ("M0401", codes::UNKNOWN_NAME, "`String` is no type"),
    (
        "M0401",
        codes::FIELD_MISMATCH,
        "a `Scalar` is a field element",
    ),
    ("M0403", codes::SYNTAX, "a draw names one type"),
    ("M0601", codes::DUPLICATE, "a delivery binds a new name"),
    (
        "M1001",
        codes::EFFECT,
        "a check of one role reads its own values",
    ),
    ("M1002", codes::UNSUPPORTED, "two entries need one name"),
];

/// Where only one frontend refuses a protocol, or where both accept it and differ: a part of its
/// text, the two refusals and the reason.
const ONE_SIDED: [OneSided; 16] = [
    (
        "protocol P { group G = Ristretto255; }",
        None,
        Some(codes::SYNTAX),
        "a protocol has a role",
    ),
    (
        "; group Secp256k1 encoding",
        None,
        Some(codes::SYNTAX),
        "a protocol has a role",
    ),
    (
        "protocol P { threat { interleave;",
        None,
        Some(codes::SYNTAX),
        "a protocol has a role",
    ),
    (
        "step run {",
        None,
        Some(codes::DUPLICATE),
        "a second delivery of a value to one role binds its name again",
    ),
    (
        "healing after step s",
        None,
        Some(codes::GOAL_UNCHECKABLE),
        "`check` reports a healing goal of a value that is already bound (J10)",
    ),
    (
        "step s { A -> B: m; } goal agreement",
        None,
        Some(codes::GOAL_UNCHECKABLE),
        "`check` reports a goal without an acceptance condition (J3)",
    ),
    (
        "state let q = p;",
        Some("M0225"),
        Some("unconvertible"),
        "the case also has an empty role block",
    ),
    (
        "B { set c = 1; }",
        Some("M0226"),
        Some("unconvertible"),
        "the case also has an empty role block",
    ),
    (
        "assert 1 < 2;",
        Some("M0227"),
        Some("unconvertible"),
        "two literals have no type",
    ),
    (
        "eq(hash_scalar(\"t\", x), 0)",
        Some("M0107"),
        None,
        "an argument can be a hash",
    ),
    (
        "fn f(x: Scalar) -> Scalar {",
        Some("M0303"),
        None,
        "a function and a role have scopes of their own",
    ),
    (
        "assert G == G;",
        Some("M1001"),
        None,
        "a role without a value can check something",
    ),
    (
        "public P = shifted(x);",
        None,
        None,
        "a public result of a function with a `let` needs a release (E3)",
    ),
    (
        "eq(random(Scalar), 0)",
        None,
        None,
        "both refuse a draw as an argument of a function (C105), which has no plan",
    ),
    (
        "id(random(Scalar))",
        None,
        None,
        "both refuse a draw as an argument of a function (C105), which has no plan",
    ),
    (
        "threat { interleave; sessions A = 1, B = 2;",
        None,
        None,
        "the settings are printed in another order",
    ),
];

/// What a frontend does with a protocol: the code of an error that is not about secrecy, or why it
/// gives no engine input.
type Refusal = Option<&'static str>;
type OneSided = (&'static str, Refusal, Refusal, &'static str);

enum Judged {
    SameInput,
    BothRefuse,
    Differs(Difference),
}

struct Difference {
    legacy: Refusal,
    unified: Refusal,
    what: String,
}

impl Difference {
    fn is_paired(&self) -> bool {
        let same = self.legacy.is_some() && self.legacy == self.unified;
        let is_this = |old, new| (self.legacy, self.unified) == (Some(old), Some(new));
        same || PAIRED.iter().any(|&(old, new, _)| is_this(old, new))
    }

    fn is_listed(&self, source: &str, (part, legacy, unified, _): &OneSided) -> bool {
        (self.legacy, self.unified) == (*legacy, *unified) && source.contains(part)
    }
}

fn first_refusal(errors: &[Diagnostic]) -> Refusal {
    (errors.iter())
        .find(|d| d.severity == Severity::Error && !codes::is_secrecy(d.code))
        .map(|d| d.code)
}

/// The verdict of every goal, or the code of the error that ends the search.
fn verdicts(protocol: &Protocol) -> Result<Vec<(String, &'static str)>, &'static str> {
    let mut rng = Sha256CtrDrbg::new(SEED);
    let report = attack(protocol, &AttackOptions::default(), &mut rng).map_err(|d| d.code)?;
    let verdicts = report.results.into_iter().map(|mut result| {
        as_written(&mut result.goal);
        let verdict = match result.verdict {
            Verdict::Holds(_) => "HOLDS",
            Verdict::Violated { .. } => "VIOLATED",
            Verdict::Unknown(_) => "UNKNOWN",
            Verdict::Unsupported(_) => "UNSUPPORTED",
            Verdict::Vacuous(_) => "VACUOUS",
        };
        (result.goal, verdict)
    });
    Ok(verdicts.collect())
}

/// Where the legacy tree and the unified text of a protocol come from.
#[derive(Clone, Copy)]
enum Origin {
    Kept,
    Rendered,
}

/// The operands of `inv` in a protocol that only the unified frontend refuses.
type Inverses = fn(&Protocol) -> Vec<Span>;

fn no_inverses(_: &Protocol) -> Vec<Span> {
    Vec::new()
}

/// Requires the comparisons that need neither the legacy parser nor the converter to give the
/// answers of those that use them.
fn expect_same_answers(source: &str, text: &str) {
    let Ok(settled) = settle(ROOT, text) else {
        return;
    };
    let program = analysed(text);
    let expect_shown = |text: Option<&str>| {
        let text = text.unwrap_or_default();
        assert_eq!(expression::plain(text), parsed::printed(text), "{source}");
    };
    let tree = parser::parse_str(source);
    let errors = match &tree {
        Ok(protocol) => analyzer::analyze(protocol),
        Err(errors) => errors.clone(),
    };
    for error in &errors {
        expect_shown(source.get(error.span.start..error.span.end));
    }
    for error in settled.as_ref().err().into_iter().flatten() {
        expect_shown(text.get(error.span.start..error.span.end));
    }
    if let (Ok(tree), Some(plan)) = (&tree, program.as_ref().and_then(Program::plan))
        && let Some(is_same) = parsed::same_print(tree, &plan.engine_input)
    {
        let compared = input::same_engine_input(tree, &plan.engine_input);
        assert_eq!(compared.is_ok(), is_same, "{compared:?}\n{source}");
    }
}

/// Compares what the engine reads of a legacy protocol with what it reads of its unified text.
/// Where the legacy frontend has no error, the unified one must refuse exactly the operands that
/// `inverses` names (E10), and everything else is compared as if it had not.
fn judge(source: &str, origin: Origin, inverses: Inverses) -> Judged {
    let pair = match origin {
        Origin::Kept => kept::pair(source),
        Origin::Rendered => Some(rendered_pair(source)),
    };
    let Some(Pair { old, text }) = pair else {
        let declares = |program: &Program| program.checked().protocol.is_some();
        return match settle(ROOT, source) {
            Ok(Ok(program)) if declares(&program) => Judged::Differs(Difference {
                legacy: Some("syntax"),
                unified: None,
                what: String::new(),
            }),
            _ => Judged::BothRefuse,
        };
    };
    let legacy = old.refusal();
    let differs = |unified, what| {
        Judged::Differs(Difference {
            legacy,
            unified,
            what,
        })
    };
    let text = match text {
        Ok(text) => text,
        Err(construct) => return differs(Some("unconvertible"), construct),
    };
    let mut settled = match settle(ROOT, &text) {
        Ok(settled) => settled,
        Err(missing) => return differs(Some(missing.code), missing.message),
    };
    let program = analysed(&text);
    let unrepresented = (program.iter())
        .filter_map(Program::plan)
        .find_map(|plan| plan.unrepresented.first());
    if let Some(missing) = unrepresented {
        return differs(Some("unrepresented"), missing.construct.clone());
    }
    let refused: Vec<_> = (old.accepted().map(inverses).into_iter().flatten())
        .map(|at| Finding::new(source, codes::SECRET_FIELD_ZERO, true, at.start, at.end))
        .collect();
    if !refused.is_empty() {
        let found = unified_findings(&text, &settled);
        if found != refused {
            let what = format!("the errors must be {refused:?} and are {found:?}");
            return differs(None, what);
        }
        match analysed(&text) {
            Some(program) => settled = Ok(program),
            None => return differs(None, "no engine input".into()),
        }
    }
    let differences = compare_analysis(ROOT, &old, &text, &settled, program.as_ref());
    if !differences.is_empty() {
        let lines: Vec<_> = differences.iter().map(ToString::to_string).collect();
        let unified = settled.err().and_then(|errors| first_refusal(&errors));
        return differs(unified, lines.join("\n"));
    }
    let (Some(plan), Some(protocol)) = (program.as_ref().and_then(Program::plan), old.tree())
    else {
        return match legacy {
            Some(_) => Judged::BothRefuse,
            None => differs(None, "no engine input".into()),
        };
    };
    let (before, after) = (verdicts(protocol), verdicts(&plan.engine_input));
    if before == after {
        Judged::SameInput
    } else {
        differs(
            None,
            format!("the verdicts were {before:?} and are {after:?}"),
        )
    }
}

/// Judges every protocol, and gives the number whose engine input and verdicts are the same, and
/// the others that the frontends do not both refuse with one error.
fn judge_every(
    sources: &[(String, String)],
    origin: Origin,
    inverses: Inverses,
) -> (usize, Vec<(&str, &str, Difference)>) {
    let positions: Vec<_> = (0..sources.len()).collect();
    let judged = judge_all(&positions, |&at| {
        (at, judge(&sources[at].1, origin, inverses))
    });
    let mut same = 0;
    let mut differences = Vec::new();
    for (at, judged) in judged {
        match judged {
            Judged::SameInput => same += 1,
            Judged::BothRefuse => {}
            Judged::Differs(difference) => {
                let (name, source) = &sources[at];
                differences.push((name.as_str(), source.as_str(), difference));
            }
        }
    }
    (same, differences)
}

fn expect_none(differences: &[&(&str, &str, Difference)]) {
    let lines: Vec<_> = (differences.iter())
        .map(|(name, source, difference)| {
            let Difference {
                legacy,
                unified,
                what,
            } = difference;
            format!("{name}: {legacy:?}, {unified:?}: {what}\n{source}")
        })
        .collect();
    let count = lines.len();
    assert!(lines.is_empty(), "{count} differ\n\n{}", lines.join("\n\n"));
}

fn recorded() -> Vec<(String, String)> {
    (INPUTS.split_terminator(END).enumerate())
        .map(|(at, source)| {
            let respelled = (RESPELLED.iter()).fold(source.to_string(), |text, (from, to)| {
                text.replace(from, to)
            });
            (format!("input {at}"), respelled)
        })
        .collect()
}

#[test]
fn the_protocols_of_the_core_tests_have_the_same_engine_input() {
    for (part, _) in RESPELLED {
        assert!(INPUTS.contains(part), "{part}");
    }
    let sources = recorded();
    let (same, differences) = judge_every(&sources, Origin::Kept, no_inverses);
    let unexplained: Vec<_> = (differences.iter())
        .filter(|(_, source, difference)| {
            let listed = |row| difference.is_listed(source, row);
            !difference.is_paired() && !ONE_SIDED.iter().any(listed)
        })
        .collect();
    expect_none(&unexplained);
    for (old, new, reason) in PAIRED {
        let is_this = |d: &Difference| (d.legacy, d.unified) == (Some(old), Some(new));
        let occurs = differences.iter().any(|(_, _, d)| is_this(d));
        assert!(occurs, "{old} and {new} no longer occur: {reason}");
    }
    for row in &ONE_SIDED {
        let occurs = (differences.iter()).any(|(_, source, d)| d.is_listed(source, row));
        assert!(occurs, "no longer occurs: {row:?}");
    }
    assert!(same >= 430, "only {same} of {}", sources.len());
}

fn old_texts(directory: &Path, found: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            old_texts(&path, found);
        } else {
            let text = std::fs::read_to_string(&path).unwrap();
            found.push((path.display().to_string(), text));
        }
    }
}

fn twins() -> Vec<(String, String)> {
    let mut examples = Vec::new();
    let kept = common::repo_root().join("crates/milkybar-cli/tests/conversion");
    old_texts(&kept, &mut examples);
    (examples.into_iter())
        .filter_map(|(name, text)| Some((name, twin(&text, Profile::SECP256K1)?)))
        .collect()
}

#[test]
fn the_secp256k1_twins_of_the_examples_have_the_same_engine_input() {
    let twins = twins();
    let (same, differences) = judge_every(&twins, Origin::Kept, no_inverses);
    expect_none(&differences.iter().collect::<Vec<_>>());
    assert!(same >= 165, "only {same} of {}", twins.len());
}

#[test]
fn every_kept_entry_is_of_a_compared_protocol() {
    let sources: Vec<_> = recorded().into_iter().chain(twins()).collect();
    kept::expect_only(sources.iter().map(|(_, source)| source.as_str()));
}

/// The files that no test writes, in the order in which the `provenance.txt` of each directory lists
/// their digests.
const SAVED: [(&str, &[&str]); 4] = [
    (
        "crates/milkybar-core/tests/trees",
        &["legacy.txt", "../inputs.txt"],
    ),
    ("crates/milkybar-cli/tests/inline", &["trees.txt"]),
    (
        "crates/milkybar-proto/tests/core_inputs",
        &[
            "texts.txt",
            "trees.txt",
            "errors.txt",
            "../refused_inputs.txt",
        ],
    ),
    (
        "crates/milkybar-proto/tests/expected",
        &[
            "direct.txt",
            "group.txt",
            "manifests.txt",
            "plan.txt",
            "programs.txt",
            "refusals.txt",
            "runnable.txt",
            "setup.txt",
        ],
    ),
];

#[test]
fn the_saved_files_have_their_recorded_digests() {
    for (name, files) in SAVED {
        let directory = common::repo_root().join(name);
        let provenance = std::fs::read_to_string(directory.join("provenance.txt")).unwrap();
        let listed: Vec<_> = (provenance.lines())
            .filter_map(|line| line.trim_start().split_once("  "))
            .filter(|(digest, _)| digest.len() == 64)
            .map(|(digest, file)| (digest.to_string(), file))
            .collect();
        let found: Vec<_> = (files.iter())
            .map(|file| {
                let bytes = std::fs::read(directory.join(file)).unwrap();
                (sha256_hex(&bytes), *file)
            })
            .collect();
        assert_eq!(found, listed, "{name}");
    }
}

/// Texts that an error can name, and how `Finding` compares them.
const SPELLED: [(&str, &str); 33] = [
    ("a - b - c", "a - b - c"),
    ("(a - b) - c", "a - b - c"),
    ("a - (b - c)", "a - (b - c)"),
    ("a + (b + c)", "a + (b + c)"),
    ("(a ++ b) ++ c", "a ++ b ++ c"),
    ("a ++ (b ++ c)", "a ++ (b ++ c)"),
    ("a + (b * c)", "a + b * c"),
    ("(a + b) * c", "(a + b) * c"),
    ("a * (b * c)", "a * (b * c)"),
    ("(-a) + b", "-a + b"),
    ("-(a + b)", "-(a + b)"),
    ("(-a) * b", "-a * b"),
    ("-(a * b)", "-(a * b)"),
    ("-(-a)", "--a"),
    ("a ++ (b[0..2])", "a ++ b[0..2]"),
    ("(a ++ b)[0..2]", "(a ++ b)[0..2]"),
    ("-(a[0..2])", "-a[0..2]"),
    ("(-a)[0..2]", "(-a)[0..2]"),
    ("(a[0..4])[1..2]", "a[0..4][1..2]"),
    ("(a == b) == c", "(a == b) == c"),
    ("a == (b == c)", "a == (b == c)"),
    ("(a < b) == c", "(a < b) == c"),
    ("a == (b < c)", "a == (b < c)"),
    ("(a + b) == (c * d)", "a + b == c * d"),
    ("a + (b == c)", "a + (b == c)"),
    ("f((a), (b - c) - d)", "f(a, b - c - d)"),
    ("f(a, b - (c - d))", "f(a, b - (c - d))"),
    (r#"H.hash("t", (A.k))"#, r#"H.hash("t", A.k)"#),
    ("0x6162", r#"b"ab""#),
    ("0x00ff", r#"b"\x00\xff""#),
    ("a  -  b", "a - b"),
    ("b - a", "b - a"),
    ("let  x  =  a", "let x = a"),
];

#[test]
fn a_named_expression_loses_only_the_parentheses_that_it_does_not_need() {
    for (text, expected) in SPELLED {
        assert_eq!(expression::plain(text), expected, "{text}");
        assert_eq!(expression::plain(expected), expected, "{text}");
    }
}

#[test]
fn the_converter_spells_a_named_expression_the_same() {
    for (text, expected) in SPELLED {
        assert_eq!(parsed::printed(text), expected, "{text}");
    }
}

fn parts(pair: &Pair) -> (&[Finding], &Result<String, String>, Option<&Protocol>) {
    (pair.old.findings(), &pair.text, pair.old.tree())
}

#[test]
fn the_kept_results_are_those_of_the_legacy_parser_and_the_converter() {
    let sources: Vec<_> = recorded().into_iter().chain(twins()).collect();
    kept::expect_only(sources.iter().map(|(_, source)| source.as_str()));
    let differences = judge_all(&sources, |(name, source)| {
        let (kept, now) = (kept::pair(source), converted(source));
        if let Some(Ok(text)) = now.as_ref().map(|pair| &pair.text) {
            expect_same_answers(source, text);
        }
        let (kept, now) = (kept.as_ref().map(parts), now.as_ref().map(parts));
        (kept != now).then(|| format!("{name}: kept {kept:?}, now {now:?}\n{source}"))
    });
    let differences: Vec<_> = differences.into_iter().flatten().collect();
    assert!(
        differences.is_empty(),
        "{} differ. Explain them, and never replace an entry to remove a difference.\n{}",
        differences.len(),
        differences.join("\n")
    );
}

fn generated() -> Vec<(String, String)> {
    let seed = false_holds::env_seed();
    let mut master = false_holds::Drbg::new(seed);
    (0..false_holds::case_count())
        .map(|case| {
            let case_seed = master.sub_seed();
            let text = false_holds::generate(case_seed).proto.render(&[]);
            let name = format!("case {case}, seed {}", false_holds::hex(&case_seed));
            (name, text)
        })
        .collect()
}

#[test]
fn the_generated_protocols_have_the_same_engine_input() {
    let sources = generated();
    let (same, differences) = judge_every(&sources, Origin::Rendered, inverses::refused);
    expect_none(&differences.iter().collect::<Vec<_>>());
    assert_eq!(same, sources.len());
}

fn expect_live_pair(source: &str) {
    let now = converted(source).expect("the generator writes legacy protocols");
    let pair = rendered_pair(source);
    assert_eq!(pair.old.tree(), now.old.tree(), "{source}");
    assert_eq!(pair.old.findings(), now.old.findings(), "{source}");
    let text = pair.text.expect("a unified text");
    assert_eq!(canonical(&text), now.text, "{source}\n{text}");
    expect_same_answers(source, &text);
}

#[test]
fn the_generated_pairs_are_those_of_the_legacy_parser_and_the_converter() {
    judge_all(&generated(), |(_, source)| expect_live_pair(source));
}

/// A case of the nightly job: `t` inverts `w0` twice and then the sum that `w0` is bound to.
fn generated_with_inverses() -> String {
    let case = [
        0x4a, 0x26, 0x0a, 0x18, 0x7b, 0xd4, 0xb5, 0x56, 0xc0, 0x03, 0xa7, 0x50, 0x10, 0xff, 0xf1,
        0xdb, 0x95, 0x90, 0x47, 0xa8, 0xe9, 0xae, 0xde, 0x71, 0xe2, 0xae, 0x63, 0x64, 0x6d, 0xe0,
        0xca, 0xa2,
    ];
    let text = false_holds::generate(case).proto.render(&[]);
    assert!(text.contains(TARGET), "{text}");
    text
}

const TARGET: &str = "let t = 4 * inv(w0) * inv(w0) * inv(0 - k0 + x0 + 4 * x1);";

/// The same protocol with another `t`, after Alice receives the scalar `c`.
fn with_public_scalar(target: &str) -> String {
    let step = "step s0 {";
    let sent = "step c0 { Bob { let c = random(Scalar); } Bob -> Alice: c; }";
    (generated_with_inverses().replace(TARGET, target)).replace(step, &format!("{sent}\n  {step}"))
}

fn operands(source: &str) -> Vec<&str> {
    (inverses::refused(&rendered::tree(source)).iter())
        .map(|at| &source[at.start..at.end])
        .collect()
}

fn elsewhere(protocol: &Protocol) -> Vec<Span> {
    vec![protocol.steps[0].span]
}

fn expect_same(source: &str) {
    expect_live_pair(source);
    match judge(source, Origin::Rendered, inverses::refused) {
        Judged::SameInput => {}
        Judged::BothRefuse => panic!("both refuse {source}"),
        Judged::Differs(difference) => panic!("{}\n{source}", difference.what),
    }
}

#[test]
fn a_generated_inverse_of_a_secret_is_refused_at_its_operand() {
    let secret = generated_with_inverses();
    assert_eq!(operands(&secret), ["w0"]);
    expect_same(&secret);
    let last = with_public_scalar("let t = 4 * inv(c) * inv(c) * inv(0 - k0 + x0 + 4 * x1);");
    assert_eq!(operands(&last), ["0 - k0 + x0 + 4 * x1"]);
    expect_same(&last);
    for inverses in [no_inverses as Inverses, elsewhere] {
        assert!(matches!(
            judge(&secret, Origin::Rendered, inverses),
            Judged::Differs(_)
        ));
    }
}

#[test]
fn a_generated_inverse_of_a_public_scalar_is_accepted() {
    let public = with_public_scalar("let t = 4 * inv(c) * inv(c) * inv(0 - c + 4 * c);");
    assert_eq!(operands(&public), [""; 0]);
    expect_same(&public);
    assert!(matches!(
        judge(&public, Origin::Rendered, elsewhere),
        Judged::Differs(_)
    ));
}
