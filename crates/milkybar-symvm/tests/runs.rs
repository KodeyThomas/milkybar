#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::{Node, Summary};
use milkybar_core::attack::{
    AttackOptions, AttackReport, RuleOutcome, Verdict, attack, attack_with_summary, compare_rules,
};
use milkybar_core::span::Diagnostic;
use milkybar_host::replay::StateReplay;
use milkybar_proto::Generated;
use milkybar_proto::artifact::Artifacts;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;
use rand_core::OsRng;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn mb_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            mb_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

enum Outcome {
    Agree(usize),
    Gap(String),
    Differ(Vec<String>),
}

struct Subject {
    name: String,
    proto: Protocol,
    generated: Generated,
    artifacts: Artifacts,
    summary: Summary,
}

fn subject(path: &Path) -> Option<Subject> {
    let source = std::fs::read_to_string(old_text::legacy_form(path)).unwrap();
    let proto = milkybar_core::parser::parse_str(&source).ok()?;
    let generated = milkybar_proto::generate(&proto).ok()?;
    let artifacts = milkybar_proto::artifact::lower(&generated, &profile()).expect("lowers");
    let summary = summarize(&generated, &artifacts, &profile(), 16);
    Some(Subject {
        name: path.strip_prefix(root()).unwrap().display().to_string(),
        proto,
        generated,
        artifacts,
        summary,
    })
}

fn summarized(path: &Path) -> Option<(String, Protocol, Summary)> {
    subject(path).map(|s| (s.name, s.proto, s.summary))
}

fn vm_attack(
    proto: &Protocol,
    summary: &Summary,
    options: &AttackOptions,
) -> Result<AttackReport, Diagnostic> {
    let g = milkybar_proto::generate(proto).expect("generates");
    let artifacts = milkybar_proto::artifact::lower(&g, &profile()).expect("lowers");
    replayed_attack(proto, &g, &artifacts, summary, options)
}

fn replayed_attack(
    proto: &Protocol,
    g: &Generated,
    artifacts: &Artifacts,
    summary: &Summary,
    options: &AttackOptions,
) -> Result<AttackReport, Diagnostic> {
    let replay = StateReplay::new(g, artifacts, profile()).expect("interprets");
    attack_with_summary(proto, summary, Some(&replay), options, &mut OsRng)
}

fn corpus<T: Send>(f: impl Fn(Subject) -> T + Sync) -> Vec<T> {
    let mut files = Vec::new();
    mb_files(&root().join("examples"), &mut files);
    files.sort();
    let workers = thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(path) = files.get(i) else {
                return done;
            };
            done.extend(subject(path).map(|s| (i, f(s))));
        }
    };
    let mut results: Vec<(usize, T)> = thread::scope(|s| {
        let handles: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    results.sort_by_key(|r| r.0);
    results.into_iter().map(|r| r.1).collect()
}

fn compare(proto: &Protocol, summary: &Summary) -> Outcome {
    let a = milkybar_core::attack::compare(proto, summary, 7).expect("compares");
    match (a.differ.is_empty(), a.gap) {
        (false, _) => Outcome::Differ(a.differ),
        (true, Some(gap)) => Outcome::Gap(gap),
        (true, None) => Outcome::Agree(a.runs),
    }
}

fn reason(gap: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    for c in gap.chars() {
        match c {
            '`' if !quoted => (quoted, out) = (true, out + "`_"),
            '`' => (quoted, out) = (false, out + "`"),
            _ if quoted => {}
            '(' => break,
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

struct Checked {
    name: String,
    gap: bool,
    runs: Outcome,
    closed: Option<Result<bool, String>>,
    rules: Vec<RuleOutcome>,
}

#[test]
fn the_vm_source_agrees_with_the_ast_on_every_example() {
    let results = corpus(|s| Checked {
        gap: s.summary.gap.is_some(),
        runs: compare(&s.proto, &s.summary),
        closed: fails_closed(&s),
        rules: compare_rules(&s.proto, &s.summary),
        name: s.name,
    });
    ast_and_vm_runs_agree_where_both_build(&results);
    the_vm_source_fails_closed(&results);
    rebased_rules_conclude_only_where_the_ast_does(&results);
}

fn ast_and_vm_runs_agree_where_both_build(results: &[Checked]) {
    let (mut agree, mut runs, mut gaps) = (Vec::new(), 0, BTreeMap::<String, usize>::new());
    let mut differ = Vec::new();
    for Checked { name, runs: o, .. } in results {
        match o {
            Outcome::Agree(n) => {
                agree.push(name.as_str());
                runs += n;
            }
            Outcome::Gap(g) => {
                if std::env::var("RUNS_VERBOSE").is_ok() {
                    eprintln!("  {name}: {g}");
                }
                *gaps.entry(reason(g)).or_default() += 1;
            }
            Outcome::Differ(d) => differ.push(format!("{name}: {}", d[0])),
        }
    }
    let gap: usize = gaps.values().sum();
    eprintln!(
        "{} protocols generate; built by both and agree: {} ({runs} runs); gap: {gap}; differ: {}",
        results.len(),
        agree.len(),
        differ.len()
    );
    eprintln!("agree: {agree:?}");
    for (r, n) in &gaps {
        eprintln!("  gap {n:4}  {r}");
    }
    for d in &differ {
        eprintln!("  DIFFER {d}");
    }
    assert!(differ.is_empty(), "{} protocols differ", differ.len());
    assert!(!agree.is_empty());
}

fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Violated { .. } => "VIOLATED",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

fn kinds(r: &AttackReport) -> Vec<(String, &'static str)> {
    (r.results.iter())
        .map(|g| (g.goal.clone(), kind(&g.verdict)))
        .collect()
}

fn fails_closed(s: &Subject) -> Option<Result<bool, String>> {
    let (name, summary) = (&s.name, &s.summary);
    let options = AttackOptions::default();
    let ast = attack(&s.proto, &options, &mut OsRng).ok()?;
    let vm = replayed_attack(&s.proto, &s.generated, &s.artifacts, summary, &options).ok()?;
    let (a, v) = (kinds(&ast), kinds(&vm));
    let decided = |k: &str| matches!(k, "HOLDS" | "VACUOUS");
    if summary.gap.is_some() && (vm.exhaustive || v.iter().any(|g| decided(g.1))) {
        return Some(Err(format!("{name}: a gap, yet {v:?}")));
    }
    for (goal, k) in &v {
        if *k == "VIOLATED" && !a.contains(&(goal.clone(), "VIOLATED")) {
            return Some(Err(format!(
                "{name}: a VIOLATED on {goal} the AST engine has not"
            )));
        }
    }
    Some(Ok(a == v))
}

fn the_vm_source_fails_closed(results: &[Checked]) {
    let mut failures = Vec::new();
    let mut ok = Vec::new();
    for r in results {
        match &r.closed {
            Some(Err(e)) => failures.push(e),
            Some(Ok(same)) => ok.push((r.name.as_str(), !r.gap, *same)),
            None => {}
        }
    }
    let built = ok.iter().filter(|r| r.1).count();
    let same = ok.iter().filter(|r| r.1 && r.2).count();
    let other: Vec<&str> = (ok.iter().filter(|r| r.1 && !r.2)).map(|r| r.0).collect();
    eprintln!(
        "{} protocols attacked; summaries without a gap: {built}, with the AST verdicts: {same}; \
         other verdicts: {other:?}",
        ok.len()
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_summary_off_its_path_holds_nothing() {
    let path = root().join("examples/corpus/schnorr_fiat_shamir.mb");
    let (_, proto, mut summary) = summarized(&path).unwrap();
    assert!(summary.gap.is_none(), "{:?}", summary.gap);
    let options = AttackOptions::default();
    let honest = vm_attack(&proto, &summary, &options).unwrap();
    assert!(
        honest
            .results
            .iter()
            .any(|g| matches!(g.verdict, Verdict::Holds(_)))
    );
    let guard = (summary.entries.iter_mut())
        .flat_map(|e| e.paths.iter_mut().flat_map(|l| l.guards.iter_mut()))
        .next()
        .expect("a guard");
    guard.1 = !guard.1;
    let report = vm_attack(&proto, &summary, &options).unwrap();
    assert!(!report.exhaustive);
    for g in &report.results {
        assert!(
            !matches!(g.verdict, Verdict::Holds(_) | Verdict::Vacuous(_)),
            "{g:?}"
        );
    }
}

#[test]
fn a_branching_summary_fails_closed() {
    let path = root().join("examples/corpus/schnorr_fiat_shamir.mb");
    let (_, proto, mut summary) = summarized(&path).unwrap();
    assert!(summary.gap.is_none(), "{:?}", summary.gap);
    let entry = summary
        .entries
        .iter_mut()
        .find(|e| !e.paths[0].guards.is_empty())
        .expect("an entry with a guard");
    let mut alt = entry.paths[0].clone();
    alt.guards[0].1 = !alt.guards[0].1;
    entry.paths.push(alt);
    assert!(summary.has_branches());
    let report = vm_attack(&proto, &summary, &AttackOptions::default()).unwrap();
    for g in &report.results {
        assert!(
            !matches!(g.verdict, Verdict::Holds(_) | Verdict::Vacuous(_)),
            "{g:?}"
        );
    }
    let entry = summary
        .entries
        .iter_mut()
        .find(|e| e.paths.len() == 2)
        .expect("the branching entry");
    entry.paths[1].guards[0].1 = entry.paths[0].guards[0].1;
    let overlap = vm_attack(&proto, &summary, &AttackOptions::default()).unwrap();
    assert!(!overlap.exhaustive);
    for g in &overlap.results {
        assert!(
            !matches!(g.verdict, Verdict::Holds(_) | Verdict::Vacuous(_)),
            "{g:?}"
        );
    }
}

fn rebased_rules_conclude_only_where_the_ast_does(results: &[Checked]) {
    let mut counts = BTreeMap::<(&str, &str), usize>::new();
    let mut looser = Vec::new();
    for Checked {
        name, gap, rules, ..
    } in results
    {
        for r in rules {
            let outcome = match (&r.ast, &r.vm) {
                (Some(a), Some(v)) if a == v => "both",
                (Some(_), Some(_)) => "both, for other reasons",
                (None, None) => "neither",
                (Some(_), None) if *gap => "AST only (summary gap)",
                (Some(_), None) => "AST only",
                (None, Some(_)) => {
                    looser.push(format!("{name}: {}: {}: {:?}", r.rule, r.goal, r.vm));
                    "VM only"
                }
            };
            *counts.entry((r.rule, outcome)).or_default() += 1;
            let shown = matches!(outcome, "AST only" | "both, for other reasons");
            if shown && std::env::var("RUNS_VERBOSE").is_ok() {
                eprintln!(
                    "  {name}: {}: {}\n    AST {:?}\n    VM  {:?}",
                    r.rule, r.goal, r.ast, r.vm
                );
            }
        }
    }
    let no_summary = Some(
        "the symbolic VM has no summary, or one that does not single out the proof's response"
            .to_string(),
    );
    for Checked { name, rules, .. } in results.iter().filter(|r| !r.gap) {
        for r in rules.iter().filter(|r| r.rule == "soundness_shape") {
            let gate = |d: &Option<String>| {
                d.as_deref()
                    .and_then(|d| d.split(';').next())
                    .map(String::from)
            };
            if gate(&r.vm) != no_summary {
                assert_eq!(gate(&r.ast), gate(&r.vm), "{name}: {}", r.goal);
            }
        }
    }
    for Checked { name, rules, .. } in results.iter().filter(|r| !r.gap) {
        for r in rules.iter().filter(|r| r.rule == "oracle_slots") {
            assert_eq!(r.ast, r.vm, "{name}: {}", r.goal);
        }
    }
    for ((rule, outcome), n) in &counts {
        eprintln!("  {rule:12} {outcome:24} {n:4}");
    }
    assert!(looser.is_empty(), "{looser:#?}");
    assert!(counts.contains_key(&("tag_binding", "both")));
}

const MAC: &str = r#"protocol T { group G = Ristretto255;
  role A { secret a = random(Scalar); public PA = a * G; knows B.PB; }
  role B { secret b = random(Scalar); public PB = b * G; knows A.PA; }
  step key { A { let K = hash_scalar("k", a * PB); } B { let K = hash_scalar("k", b * PA); } }
  step msg {
    A { let m = random(Scalar); let n = random(Scalar); let t = hash("mac", m, K); }
    A -> B: m; A -> B: n; reveal A -> B: t;
  }
  verify B { assert t == hash("mac", m, K); }
  threat { sessions A = 1, B = 1; network active; }
  goal agreement B accepts with A on { m, t }; }"#;

fn summarized_src(src: &str) -> (Protocol, Summary) {
    let proto = milkybar_core::parser::parse_str(src).expect("parses");
    let g = milkybar_proto::generate(&proto).expect("generates");
    let artifacts = milkybar_proto::artifact::lower(&g, &profile()).expect("lowers");
    let summary = summarize(&g, &artifacts, &profile(), 16);
    assert!(summary.gap.is_none(), "{:?}", summary.gap);
    (proto, summary)
}

fn tag_rule(proto: &Protocol, summary: &Summary) -> RuleOutcome {
    (compare_rules(proto, summary).into_iter())
        .find(|r| r.rule == "tag_binding")
        .expect("an agreement goal")
}

fn agreement(proto: &Protocol, summary: &Summary) -> Verdict {
    let r = vm_attack(proto, summary, &AttackOptions::default()).unwrap();
    (r.results.into_iter())
        .find(|g| g.goal.starts_with("agreement"))
        .expect("an agreement goal")
        .verdict
}

#[test]
fn summary_tags_that_do_not_bind_are_not_holds() {
    let (proto, summary) = summarized_src(MAC);
    let rule = |p: &Protocol, s: &Summary| tag_rule(p, s);
    let r = rule(&proto, &summary);
    assert!(r.vm.is_some() && r.vm == r.ast, "{r:?}");
    assert!(matches!(agreement(&proto, &summary), Verdict::Holds(_)));
    for (from, to, applies) in [
        ("on { m, t }", "on { m, n, t }", false),
        ("sessions A = 1, B = 1", "sessions A = 2, B = 2", true),
        ("secret a =", "public a =", true),
        ("knows A.PA; }", "} step pub { A -> B: PA; }", false),
    ] {
        let src = MAC.replace(from, to);
        assert_ne!(src, MAC);
        let (proto, summary) = summarized_src(&src);
        let r = rule(&proto, &summary);
        assert_eq!(r.vm.is_some(), applies, "{to}: {r:?}");
        let v = agreement(&proto, &summary);
        assert!(!matches!(v, Verdict::Holds(_)), "{to}: {v:?}");
    }
}

#[test]
fn summary_overwritable_imports_are_not_pinned() {
    let path = root().join("examples/corpus/commit_reveal_trusted_ok.mb");
    let src = std::fs::read_to_string(path).unwrap();
    let (proto, summary) = summarized_src(&src);
    assert!(tag_rule(&proto, &summary).vm.is_some());
    let overwritten = src.replace("Bob: blind;", "Bob: blind; Alice -> Bob: commitment;");
    assert_ne!(overwritten, src);
    let (proto, summary) = summarized_src(&overwritten);
    let r = tag_rule(&proto, &summary);
    assert!(r.vm.is_none() && r.ast.is_none(), "{r:?}");
}

fn try_summarized(src: &str) -> Result<(Protocol, Summary), String> {
    let proto = milkybar_core::parser::parse_str(src).map_err(|e| format!("{e:?}"))?;
    let g = milkybar_proto::generate(&proto).map_err(|e| format!("{e:?}"))?;
    let artifacts = milkybar_proto::artifact::lower(&g, &profile()).expect("lowers");
    let summary = summarize(&g, &artifacts, &profile(), 16);
    Ok((proto, summary))
}

fn mutate(base: &str, edits: &[(&str, &str)]) -> String {
    edits.iter().fold(base.to_string(), |src, (from, to)| {
        assert!(src.contains(from), "{from}");
        src.replace(from, to)
    })
}

fn special_mutants_are_not_holds(base: &str, mutants: &[&[(&str, &str)]]) {
    let soundness = |p: &Protocol, s: &Summary| {
        let r = vm_attack(p, s, &AttackOptions::default()).unwrap();
        let rule = compare_rules(p, s)
            .into_iter()
            .find(|r| r.rule == "special_soundness");
        let goal = r
            .results
            .into_iter()
            .find(|g| g.goal.starts_with("soundness"));
        (
            rule.expect("a soundness goal"),
            goal.expect("a soundness goal").verdict,
        )
    };
    let (proto, summary) = summarized_src(base);
    let (rule, verdict) = soundness(&proto, &summary);
    assert!(rule.vm.is_some() && rule.vm == rule.ast, "{rule:?}");
    assert!(matches!(verdict, Verdict::Holds(_)), "{verdict:?}");
    for edits in mutants {
        let src = mutate(base, edits);
        let Ok((proto, summary)) = try_summarized(&src) else {
            continue;
        };
        let (rule, verdict) = soundness(&proto, &summary);
        assert!(rule.vm.is_none(), "{edits:?}: {rule:?}");
        assert!(
            !matches!(verdict, Verdict::Holds(_)),
            "{edits:?}: {verdict:?}"
        );
    }
}

const INTERACTIVE: &str = r"protocol T { group G = Ristretto255; group H = Ristretto255;
  role P { secret x = random(Scalar); secret y = random(Scalar); public X = x * G; public Z = y * H; }
  role V { knows P.X; knows P.Z; }
  step commit { P { nonce k = random(Scalar); let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal soundness V accepts => knows P.x; }";

const CHALLENGE: &str = "step challenge { V { let c = random(Scalar); } V -> P: c; }";

#[test]
fn summary_special_soundness_interactive_mutants() {
    let early = format!("{CHALLENGE} step commit");
    special_mutants_are_not_holds(
        INTERACTIVE,
        &[
            &[(CHALLENGE, ""), ("step commit", &early)],
            &[(
                "V { let c = random(Scalar); } V -> P: c;",
                "P { let c = random(Scalar); } P -> V: c;",
            )],
            &[
                ("V { let c = random(Scalar); } ", ""),
                ("role V {", "role V { let c = random(Scalar);"),
                ("sessions P = 1, V = 1", "sessions P = 2, V = 2"),
            ],
            &[("knows P.X; ", ""), ("P -> V: R;", "P -> V: X, R;")],
            &[("P -> V: R;", "P -> V: X, R;")],
            &[
                ("let s = k + c * x", "let s = k + x"),
                ("R + c * X", "R + X"),
            ],
            &[("s * G == R", "s * G + G == G + R")],
            &[("knows P.x; }", "knows P.y; }")],
            &[("P -> V: s;", "P -> V: s; V { let s = random(Scalar); }")],
            &[("network active;", "network active; corrupt P;")],
            &[("network active;", "network active; leak V.c;")],
        ],
    );
}

#[test]
fn summary_special_soundness_okamoto_mutants() {
    let base = mutate(
        INTERACTIVE,
        &[
            ("public X = x * G;", "public X = x * G + y * H;"),
            (
                "let R = k * G;",
                "nonce j = random(Scalar); let R = k * G + j * H;",
            ),
            (
                "let s = k + c * x; } P -> V: s;",
                "let s = k + c * x; let t = j + c * y; } P -> V: s, t;",
            ),
            ("s * G == R", "s * G + t * H == R"),
        ],
    );
    special_mutants_are_not_holds(
        &base,
        &[
            &[("t * H", "t * G")],
            &[
                (
                    "public Z = y * H;",
                    "public Z = y * H; secret w = random(Scalar);",
                ),
                ("knows P.x; }", "knows P.w; }"),
            ],
        ],
    );
}

const FIAT_SHAMIR: &str = r#"protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; }
  role V { knows P.X; }
  step prove { P { nonce k = random(Scalar); let R = k * G; let c = hash_scalar("t", X, R); let s = k + c * x; } P -> V: R, s; }
  verify V { assert s * G == R + hash_scalar("t", X, R) * X; }
  threat { sessions P = 2, V = 2; network active; }
  goal soundness V accepts => knows P.x; }"#;

#[test]
fn summary_special_soundness_fiat_shamir_mutants() {
    special_mutants_are_not_holds(
        FIAT_SHAMIR,
        &[
            &[(r#""t", X, R)"#, r#""t", X)"#)],
            &[
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let r = random(Scalar); let c = hash_scalar(\"t\", X, R) + r;",
                ),
                ("P -> V: R, s;", "P -> V: R, s, r;"),
                (
                    "R + hash_scalar(\"t\", X, R) * X",
                    "R + (hash_scalar(\"t\", X, R) + r) * X",
                ),
            ],
            &[
                ("P -> V: R, s;", "P -> V: R, c, s;"),
                ("hash_scalar(\"t\", X, R) * X", "c * X"),
            ],
            &[
                (
                    "P -> V: R, s; }",
                    "P -> V: R, s; } step check { V { let z = R; } }",
                ),
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let c = hash_scalar(\"t\", X, R, R);",
                ),
                (r#"("t", X, R) * X"#, r#"("t", X, R, z) * X"#),
            ],
            &[("knows P.X; ", ""), ("P -> V: R, s;", "P -> V: X, R, s;")],
            &[
                ("knows P.X; ", ""),
                ("P -> V: R, s;", "P -> V: X, R, s;"),
                (r#""t", X, R)"#, r#""t", R)"#),
            ],
        ],
    );
    let own = mutate(
        FIAT_SHAMIR,
        &[
            (
                "P -> V: R, s; }",
                "P -> V: R, s; } step check { V { let e = hash_scalar(\"t\", X, R); } }",
            ),
            ("hash_scalar(\"t\", X, R) * X", "e * X"),
        ],
    );
    let (proto, summary) = summarized_src(&own);
    let rule = compare_rules(&proto, &summary).remove(0);
    assert!(rule.vm.is_some() && rule.vm == rule.ast, "{rule:?}");
}

#[test]
fn summary_soundness_gate_classifies_challenges() {
    let unbound = mutate(FIAT_SHAMIR, &[(r#""t", X, R)"#, r#""t", X)"#)]);
    let untrusted = mutate(
        FIAT_SHAMIR,
        &[
            ("knows P.X; ", ""),
            ("P -> V: R, s;", "P -> V: X, R, s;"),
            (r#""t", X, R)"#, r#""t", R)"#),
        ],
    );
    for (src, gate) in [
        (FIAT_SHAMIR, "soundness preconditions pass"),
        (
            &unbound,
            "the Fiat-Shamir challenge does not bind the commitment",
        ),
        (
            &untrusted,
            "the Fiat-Shamir challenge does not bind the statement",
        ),
    ] {
        let (proto, summary) = summarized_src(src);
        let rules = compare_rules(&proto, &summary);
        let shape = rules.iter().find(|r| r.rule == "soundness_shape").unwrap();
        let vm = shape.vm.as_deref().unwrap();
        assert!(vm.starts_with(gate), "{vm}");
        assert_eq!(
            shape.ast.as_deref().unwrap().split(';').next(),
            vm.split(';').next()
        );
        let options = AttackOptions::default();
        let (a, v) = (
            attack(&proto, &options, &mut OsRng).unwrap(),
            vm_attack(&proto, &summary, &options).unwrap(),
        );
        assert_eq!(kinds(&a), kinds(&v), "{gate}");
    }
}

fn rule_on(src: &str, rule: &str) -> Option<String> {
    let (proto, summary) = try_summarized(src).unwrap();
    let r = (compare_rules(&proto, &summary).into_iter())
        .find(|r| r.rule == rule)
        .unwrap();
    assert!(r.vm.is_none() || r.vm == r.ast, "{r:?}");
    r.vm
}

#[test]
fn summary_fragment_and_coverage_gaps() {
    let secret = MAC.replace("goal agreement", "goal secrecy B.b; goal agreement");
    for (src, rule, settles) in [
        (MAC.to_string(), "fragment", true),
        (MAC.to_string(), "agreement_coverage", true),
        (secret.clone(), "secrecy_coverage", true),
        (
            mutate(MAC, &[("let n = random(Scalar);", "let n = inv(m);")]),
            "fragment",
            false,
        ),
        (
            mutate(MAC, &[(r#""mac", m, K); }"#, r#""mac", m, n); }"#)]),
            "agreement_coverage",
            false,
        ),
        (
            mutate(
                MAC,
                &[
                    ("let n = random(Scalar);", "let n = inv(m);"),
                    ("on { m, t }", "on { m, n, t }"),
                ],
            ),
            "agreement_coverage",
            false,
        ),
        (
            mutate(
                &secret,
                &[("verify B", "step z { B { let z = b * m; } } verify B")],
            ),
            "secrecy_coverage",
            false,
        ),
    ] {
        assert_eq!(rule_on(&src, rule).is_some(), settles, "{rule}: {src}");
    }
}

#[test]
fn summary_oracle_forges_recomputed_tags() {
    for path in ["r07_two_step_relay", "r08_dh_mac_bound_tag"] {
        let path = root()
            .join("examples/heldout")
            .join(path)
            .with_extension("mb");
        let (_, proto, summary) = summarized(&path).unwrap();
        assert!(summary.gap.is_none(), "{:?}", summary.gap);
        let slots = (compare_rules(&proto, &summary).into_iter())
            .find(|r| r.rule == "oracle_slots")
            .unwrap();
        assert!(slots.vm.as_ref().is_some_and(|s| !s.is_empty()) && slots.vm == slots.ast);
        let Verdict::Violated { derivation, .. } = agreement(&proto, &summary) else {
            panic!("{}: expected an attack", path.display());
        };
        let derived = |l: &String| l.contains("derives before that slot");
        assert!(derivation.iter().any(derived), "{derivation:?}");
    }
}

fn verdict_of<'r>(r: &'r AttackReport, goal: &str) -> &'r Verdict {
    let g = r.results.iter().find(|g| g.goal.starts_with(goal));
    &g.expect("the goal").verdict
}

#[test]
fn summary_declared_counts() {
    let path = root().join("examples/heldout/q11_no_nonce_auth.mb");
    let (_, proto, summary) = summarized(&path).unwrap();
    assert!(summary.gap.is_none(), "{:?}", summary.gap);
    let options = AttackOptions::default();
    let replayed = vm_attack(&proto, &summary, &options).unwrap();
    let v = verdict_of(&replayed, "agreement");
    assert!(matches!(v, Verdict::Violated { .. }), "{v:?}");
    let unreplayed = attack_with_summary(&proto, &summary, None, &options, &mut OsRng).unwrap();
    let v = verdict_of(&unreplayed, "agreement");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");

    let det = r"protocol Det { group G = Ristretto255;
      role A { secret k = random(Scalar); public K = k * G; } role B { knows A.K; }
      step s1 { A { let m = K; } A -> B: m; } verify B { assert m == K; }
      threat { sessions A = 1, B = 2; network active; }
      goal agreement B accepts with A on { m }; }";
    let (proto, summary) = summarized_src(det);
    let v = verdict_of(&vm_attack(&proto, &summary, &options).unwrap(), "agreement").clone();
    assert!(!matches!(v, Verdict::Holds(_)), "{v:?}");

    let reuse = "protocol Reuse { group G = Ristretto255;
      role A { secret x = random(Scalar); public X = x * G; nonce k = random(Scalar); }
      role B { knows A.X; }
      step s1 { A { let c = random(Scalar); let s = k + c * x; } A -> B: c; A -> B: s; }
      verify B { assert s == s; }
      threat { sessions A = 1, B = 2; network active; } goal secrecy A.x; }";
    for (src, attack) in [
        (reuse.to_string(), false),
        (reuse.replace("A = 1", "A = 2"), true),
    ] {
        let (proto, summary) = summarized_src(&src);
        let r = vm_attack(&proto, &summary, &options).unwrap();
        let v = verdict_of(&r, "secrecy");
        assert_eq!(matches!(v, Verdict::Violated { .. }), attack, "{v:?}");
        if let Verdict::Unknown(why) = v {
            assert!(why.contains("beyond a declared count"), "{why}");
        }
    }
}

const FIXED_NONCE: &str = "protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; } role V { knows P.X; }
  step commit { P { let k = 0; let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x; }";

const OFFSET_RESPONSE: &str = "protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; } role V { knows P.X; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let k = 7; let s = k + c * x; } P -> V: s; }
  verify V { assert s == s; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x; }";

const CONSTANT_CHALLENGE: &str = r#"protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; } role V { knows P.X; }
  step prove { P { nonce k = random(Scalar); let R = k * G; let c = hash_scalar("const", 1);
    let s = k + c * x; } P -> V: R; P -> V: s; }
  verify V { assert s * G == R + hash_scalar("const", 1) * X; }
  goal secrecy P.x; goal soundness V accepts => knows P.x; }"#;

#[test]
fn summary_scalar_constants() {
    let cases = [
        (FIXED_NONCE.to_string(), vec!["VIOLATED"]),
        (OFFSET_RESPONSE.to_string(), vec!["VIOLATED"]),
        (
            OFFSET_RESPONSE.replace("k = 7", "k = inv(2)"),
            vec!["VIOLATED"],
        ),
        (CONSTANT_CHALLENGE.to_string(), vec!["HOLDS", "VIOLATED"]),
    ];
    for (src, want) in cases {
        let (proto, summary) = summarized_src(&src);
        let options = AttackOptions::default();
        let ast = attack(&proto, &options, &mut OsRng).unwrap();
        let vm = vm_attack(&proto, &summary, &options).unwrap();
        let got: Vec<&str> = vm.results.iter().map(|g| kind(&g.verdict)).collect();
        assert_eq!(got, want, "{src}");
        assert_eq!(kinds(&vm), kinds(&ast), "{src}");
    }

    let (_, summary) = summarized_src(CONSTANT_CHALLENGE);
    let prove = (summary.entries.iter())
        .find(|e| e.symbol == "P_step_prove_0")
        .expect("the prove entry");
    let leaf = prove.single().expect("one path");
    let c = leaf
        .writes
        .iter()
        .find(|w| w.0 == "c")
        .expect("a write of c");
    assert!(matches!(
        &leaf.nodes[c.1 as usize],
        Node::Hash { scalar: true, .. }
    ));

    let secp = OFFSET_RESPONSE.replace(
        "group G = Ristretto255;",
        "group G = Secp256k1 encoding sec1_compressed hash sha256;",
    );
    let (_, summary) = summarized_src(&secp);
    let respond = (summary.entries.iter())
        .find(|e| e.symbol == "P_step_respond_0")
        .expect("the respond entry");
    let leaf = respond.single().expect("one path");
    let k = leaf
        .writes
        .iter()
        .find(|w| w.0 == "k")
        .expect("a write of k");
    let mut seven = [0u8; 32];
    seven[0] = 7;
    assert!(matches!(&leaf.nodes[k.1 as usize], Node::Const(le) if *le == seven));
}

#[test]
fn summary_groupless_hash() {
    let src = r#"protocol T { hash H = sha256;
      role A { secret m = random(Bytes); nonce r = random(Bytes); } role B {}
      step commit { A { let c = H.hash("commit", m, r); } A -> B: c; }
      step open { reveal A -> B: r; }
      threat { sessions A = 1, B = 1; network active; }
      goal secrecy A.m; goal secrecy A.r; }"#;
    let (proto, summary) = summarized_src(src);
    let commit = (summary.entries.iter())
        .find(|e| e.symbol == "A_step_commit_0")
        .expect("the commit entry");
    let leaf = commit.single().expect("one path");
    let c = leaf
        .writes
        .iter()
        .find(|w| w.0 == "c")
        .expect("a write of c");
    let Node::Hash { scalar, tag, items } = &leaf.nodes[c.1 as usize] else {
        panic!("c is no hash: {:?}", leaf.nodes[c.1 as usize]);
    };
    assert_eq!((*scalar, tag.as_str(), items.len()), (false, "commit", 2));
    let options = AttackOptions::default();
    let ast = attack(&proto, &options, &mut OsRng).unwrap();
    let vm = vm_attack(&proto, &summary, &options).unwrap();
    let got: Vec<&str> = vm.results.iter().map(|g| kind(&g.verdict)).collect();
    assert_eq!(got, ["HOLDS", "VIOLATED"]);
    assert_eq!(kinds(&vm), kinds(&ast));
}
