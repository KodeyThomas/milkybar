#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use milkybar_core::ast::{Protocol, StepItem};
use milkybar_core::attack::summary::{Check, Message, Node, NodeId, Part, Summary};
use milkybar_core::attack::{
    AttackOptions, AttackReport, RuleOutcome, Verdict, attack, attack_with_summary, compare_rules,
};
use milkybar_core::span::Diagnostic;
use milkybar_host::replay::StateReplay;
use milkybar_lang::codes;
use milkybar_proto::Generated;
use milkybar_proto::artifact::Artifacts;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;
use rand_core::OsRng;
use replay::{Frontend, on_both};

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
    proto: Protocol,
    generated: Generated,
    artifacts: Artifacts,
    summary: Summary,
}

fn subject(frontend: Frontend, source: &str) -> Result<Subject, String> {
    let root = frontend.read(source)?;
    let refused = "generation is refused";
    let (generated, artifacts) = root.lowered(&profile()).ok_or(refused)?;
    let summary = summarize(&generated, &artifacts, &profile(), 16);
    Ok(Subject {
        proto: root.protocol().clone(),
        generated,
        artifacts,
        summary,
    })
}

fn text(frontend: Frontend, path: &Path) -> String {
    let path = match frontend {
        Frontend::Legacy => old_text::legacy_form(path),
        Frontend::Unified => path.to_path_buf(),
    };
    std::fs::read_to_string(path).unwrap()
}

/// The summary of an example, which has no gap.
fn summarized(frontend: Frontend, example: &str) -> Subject {
    let path = root().join("examples").join(example);
    summarized_src(frontend, &text(frontend, &path))
}

fn vm_attack(subject: &Subject, options: &AttackOptions) -> Result<AttackReport, Diagnostic> {
    let Subject {
        proto,
        generated,
        artifacts,
        summary,
    } = subject;
    let replay = StateReplay::new(generated, artifacts, profile()).expect("interprets");
    attack_with_summary(proto, summary, Some(&replay), options, &mut OsRng)
}

fn corpus<T: Send>(frontend: Frontend, f: impl Fn(String, Subject) -> T + Sync) -> Vec<T> {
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
            if let Ok(subject) = subject(frontend, &text(frontend, path)) {
                let name = path.strip_prefix(root()).unwrap().display().to_string();
                done.push((i, f(name, subject)));
            }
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
    the_vm_source_agrees_with_the_ast(Frontend::Legacy);
}

#[test]
fn the_vm_source_agrees_with_the_ast_on_every_unified_example() {
    the_vm_source_agrees_with_the_ast(Frontend::Unified);
}

fn the_vm_source_agrees_with_the_ast(frontend: Frontend) {
    let results = corpus(frontend, |name, s| Checked {
        gap: s.summary.gap.is_some(),
        runs: compare(&s.proto, &s.summary),
        closed: fails_closed(&name, &s),
        rules: compare_rules(&s.proto, &s.summary),
        name,
    });
    assert!(results.len() >= 130, "only {} protocols", results.len());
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

fn fails_closed(name: &str, s: &Subject) -> Option<Result<bool, String>> {
    let options = AttackOptions::default();
    let ast = attack(&s.proto, &options, &mut OsRng).ok()?;
    let vm = vm_attack(s, &options).ok()?;
    let (a, v) = (kinds(&ast), kinds(&vm));
    let decided = |k: &str| matches!(k, "HOLDS" | "VACUOUS");
    if s.summary.gap.is_some() && (vm.exhaustive || v.iter().any(|g| decided(g.1))) {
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
    on_both(nothing_holds_off_the_path);
}

fn nothing_holds_off_the_path(frontend: Frontend) {
    let mut subject = summarized(frontend, "corpus/schnorr_fiat_shamir.mb");
    let options = AttackOptions::default();
    let honest = vm_attack(&subject, &options).unwrap();
    assert!(
        honest
            .results
            .iter()
            .any(|g| matches!(g.verdict, Verdict::Holds(_)))
    );
    let guard = (subject.summary.entries.iter_mut())
        .flat_map(|e| e.paths.iter_mut().flat_map(|l| l.guards.iter_mut()))
        .next()
        .expect("a guard");
    guard.1 = !guard.1;
    let report = vm_attack(&subject, &options).unwrap();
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
    on_both(a_branch_fails_closed);
}

fn a_branch_fails_closed(frontend: Frontend) {
    let mut subject = summarized(frontend, "corpus/schnorr_fiat_shamir.mb");
    let entry = (subject.summary)
        .entries
        .iter_mut()
        .find(|e| !e.paths[0].guards.is_empty())
        .expect("an entry with a guard");
    let mut alt = entry.paths[0].clone();
    alt.guards[0].1 = !alt.guards[0].1;
    entry.paths.push(alt);
    assert!(subject.summary.has_branches());
    let report = vm_attack(&subject, &AttackOptions::default()).unwrap();
    for g in &report.results {
        assert!(
            !matches!(g.verdict, Verdict::Holds(_) | Verdict::Vacuous(_)),
            "{g:?}"
        );
    }
    let entry = (subject.summary)
        .entries
        .iter_mut()
        .find(|e| e.paths.len() == 2)
        .expect("the branching entry");
    entry.paths[1].guards[0].1 = entry.paths[0].guards[0].1;
    let overlap = vm_attack(&subject, &AttackOptions::default()).unwrap();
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

fn summarized_src(frontend: Frontend, src: &str) -> Subject {
    let subject = subject(frontend, src).unwrap_or_else(|e| panic!("{src}: {e}"));
    let gap = &subject.summary.gap;
    assert!(gap.is_none(), "{gap:?}");
    subject
}

fn tag_rule(subject: &Subject) -> RuleOutcome {
    (compare_rules(&subject.proto, &subject.summary).into_iter())
        .find(|r| r.rule == "tag_binding")
        .expect("an agreement goal")
}

fn agreement(subject: &Subject) -> Verdict {
    let r = vm_attack(subject, &AttackOptions::default()).unwrap();
    (r.results.into_iter())
        .find(|g| g.goal.starts_with("agreement"))
        .expect("an agreement goal")
        .verdict
}

#[test]
fn summary_tags_that_do_not_bind_are_not_holds() {
    on_both(tags_that_do_not_bind_are_not_holds);
}

fn tags_that_do_not_bind_are_not_holds(frontend: Frontend) {
    let subject = summarized_src(frontend, MAC);
    let r = tag_rule(&subject);
    assert!(r.vm.is_some() && r.vm == r.ast, "{r:?}");
    assert!(matches!(agreement(&subject), Verdict::Holds(_)));
    for (from, to, applies) in [
        ("on { m, t }", "on { m, n, t }", false),
        ("sessions A = 1, B = 1", "sessions A = 2, B = 2", true),
        ("secret a =", "public a =", true),
        ("knows A.PA; }", "} step open { A -> B: PA; }", false),
    ] {
        let src = MAC.replace(from, to);
        assert_ne!(src, MAC);
        let subject = summarized_src(frontend, &src);
        let r = tag_rule(&subject);
        assert_eq!(r.vm.is_some(), applies, "{to}: {r:?}");
        let v = agreement(&subject);
        assert!(!matches!(v, Verdict::Holds(_)), "{to}: {v:?}");
    }
}

#[test]
fn summary_overwritable_imports_are_not_pinned() {
    on_both(overwritable_imports_are_not_pinned);
}

fn overwritable_imports_are_not_pinned(frontend: Frontend) {
    let path = root().join("examples/corpus/commit_reveal_trusted_ok.mb");
    let src = text(frontend, &path);
    assert!(tag_rule(&summarized_src(frontend, &src)).vm.is_some());
    let overwritten = src.replace("Bob: blind;", "Bob: blind; Alice -> Bob: commitment;");
    assert_ne!(overwritten, src);
    if frontend == Frontend::Unified {
        let why = subject(frontend, &overwritten).err();
        assert!(why.is_some_and(|why| rebinds(&why)));
        return;
    }
    let r = tag_rule(&summarized_src(frontend, &overwritten));
    assert!(r.vm.is_none() && r.ast.is_none(), "{r:?}");
}

/// Makes `from` also send `var`, which `to` already has from `knows`. The unified frontend refuses
/// the text of such a protocol. The summary is the one that the code of the legacy generator had.
fn send_import(subject: &mut Subject, [from, to, var]: [&str; 3], is_decoded: bool) {
    let sends = |item: &StepItem| matches!(item, StepItem::Send(send) if send.from.name == from && send.to.name == to);
    let step = (subject.proto.steps.iter_mut())
        .find(|step| step.items.iter().any(sends))
        .expect("a message");
    let last = step.items.iter().rposition(sends).unwrap();
    let mut again = step.items[last].clone();
    if let StepItem::Send(send) = &mut again {
        send.vars[0].name = var.to_string();
        send.is_reveal = false;
    }
    step.items.insert(last + 1, again);
    let summary = &mut subject.summary;
    let import = Message {
        from: from.to_string(),
        to: to.to_string(),
        var: var.to_string(),
        known: true,
    };
    assert!(summary.messages.contains(&import));
    summary.messages.push(Message {
        known: false,
        ..import
    });
    let part = Part::Step(step.name.name.clone());
    let receives = (summary.entries.iter_mut())
        .find(|entry| entry.role == to && entry.part == part)
        .expect("an entry that receives");
    for leaf in &mut receives.paths {
        leaf.writes
            .push((var.to_string(), leaf.nodes.len() as NodeId));
        leaf.nodes.push(Node::Inbox(var.to_string()));
        if is_decoded {
            let valid = (leaf.nodes.len() as NodeId, true, Check::Decode);
            leaf.constraints.push(valid);
            leaf.nodes.push(Node::True);
        }
    }
}

#[test]
fn an_import_that_is_also_sent_is_not_pinned() {
    let mut subject = summarized(Frontend::Unified, "corpus/commit_reveal_trusted_ok.mb");
    let r = tag_rule(&subject);
    assert!(r.vm.is_some() && r.vm == r.ast, "{r:?}");
    send_import(&mut subject, ["Alice", "Bob", "commitment"], false);
    let r = tag_rule(&subject);
    assert!(r.vm.is_none() && r.ast.is_none(), "{r:?}");
}

#[test]
fn a_statement_that_is_also_sent_has_no_special_soundness() {
    let mut subject = summarized_src(Frontend::Unified, INTERACTIVE);
    send_import(&mut subject, ["P", "V", "X"], true);
    let rules = compare_rules(&subject.proto, &subject.summary);
    let rule = rules.iter().find(|r| r.rule == "special_soundness");
    let rule = rule.expect("a soundness goal");
    assert!(rule.vm.is_none() && rule.ast.is_none(), "{rule:?}");
    let options = AttackOptions::default();
    let Subject { proto, summary, .. } = &subject;
    let report = attack_with_summary(proto, summary, None, &options, &mut OsRng).unwrap();
    let v = verdict_of(&report, "soundness");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");
}

/// Whether the unified frontend refuses a program because it binds a name twice.
fn rebinds(why: &str) -> bool {
    why.contains(codes::DUPLICATE)
}

fn mutate(base: &str, edits: &[(&str, &str)]) -> String {
    edits.iter().fold(base.to_string(), |src, (from, to)| {
        assert!(src.contains(from), "{from}");
        src.replace(from, to)
    })
}

fn special_mutants_are_not_holds(frontend: Frontend, base: &str, mutants: &[&[(&str, &str)]]) {
    let soundness = |s: &Subject| {
        let r = vm_attack(s, &AttackOptions::default()).unwrap();
        let rule = compare_rules(&s.proto, &s.summary)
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
    let (rule, verdict) = soundness(&summarized_src(frontend, base));
    assert!(rule.vm.is_some() && rule.vm == rule.ast, "{rule:?}");
    assert!(matches!(verdict, Verdict::Holds(_)), "{verdict:?}");
    for edits in mutants {
        let mutant = match subject(frontend, &mutate(base, edits)) {
            Ok(mutant) => mutant,
            Err(why) => {
                let expected = frontend == Frontend::Legacy || rebinds(&why);
                assert!(expected, "{edits:?}: {why}");
                continue;
            }
        };
        let (rule, verdict) = soundness(&mutant);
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
    on_both(special_soundness_of_interactive_mutants);
}

fn special_soundness_of_interactive_mutants(frontend: Frontend) {
    let early = format!("{CHALLENGE} step commit");
    special_mutants_are_not_holds(
        frontend,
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
            &[("knows P.X; ", ""), ("P -> V: R;", "P -> V: X; P -> V: R;")],
            &[("P -> V: R;", "P -> V: X; P -> V: R;")],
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
    on_both(special_soundness_of_okamoto_mutants);
}

fn special_soundness_of_okamoto_mutants(frontend: Frontend) {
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
                "let s = k + c * x; let t = j + c * y; } P -> V: s; P -> V: t;",
            ),
            ("s * G == R", "s * G + t * H == R"),
        ],
    );
    special_mutants_are_not_holds(
        frontend,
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
  step prove { P { nonce k = random(Scalar); let R = k * G; let c = hash_scalar("t", X, R); let s = k + c * x; } P -> V: R; P -> V: s; }
  verify V { assert s * G == R + hash_scalar("t", X, R) * X; }
  threat { sessions P = 2, V = 2; network active; }
  goal soundness V accepts => knows P.x; }"#;

#[test]
fn summary_special_soundness_fiat_shamir_mutants() {
    on_both(special_soundness_of_fiat_shamir_mutants);
}

fn special_soundness_of_fiat_shamir_mutants(frontend: Frontend) {
    special_mutants_are_not_holds(
        frontend,
        FIAT_SHAMIR,
        &[
            &[(r#""t", X, R)"#, r#""t", X)"#)],
            &[
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let r = random(Scalar); let c = hash_scalar(\"t\", X, R) + r;",
                ),
                ("P -> V: s;", "P -> V: s; P -> V: r;"),
                (
                    "R + hash_scalar(\"t\", X, R) * X",
                    "R + (hash_scalar(\"t\", X, R) + r) * X",
                ),
            ],
            &[
                ("P -> V: s;", "P -> V: c; P -> V: s;"),
                ("hash_scalar(\"t\", X, R) * X", "c * X"),
            ],
            &[
                (
                    "P -> V: s; }",
                    "P -> V: s; } step check { V { let z = R; } }",
                ),
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let c = hash_scalar(\"t\", X, R, R);",
                ),
                (r#"("t", X, R) * X"#, r#"("t", X, R, z) * X"#),
            ],
            &[("knows P.X; ", ""), ("P -> V: R;", "P -> V: X; P -> V: R;")],
            &[
                ("knows P.X; ", ""),
                ("P -> V: R;", "P -> V: X; P -> V: R;"),
                (r#""t", X, R)"#, r#""t", R)"#),
            ],
        ],
    );
    let own = mutate(
        FIAT_SHAMIR,
        &[
            (
                "P -> V: s; }",
                "P -> V: s; } step check { V { let e = hash_scalar(\"t\", X, R); } }",
            ),
            ("hash_scalar(\"t\", X, R) * X", "e * X"),
        ],
    );
    let own = summarized_src(frontend, &own);
    let rule = compare_rules(&own.proto, &own.summary).remove(0);
    assert!(rule.vm.is_some() && rule.vm == rule.ast, "{rule:?}");
}

#[test]
fn summary_soundness_gate_classifies_challenges() {
    on_both(soundness_gate_classifies_challenges);
}

fn soundness_gate_classifies_challenges(frontend: Frontend) {
    let unbound = mutate(FIAT_SHAMIR, &[(r#""t", X, R)"#, r#""t", X)"#)]);
    let untrusted = mutate(
        FIAT_SHAMIR,
        &[
            ("knows P.X; ", ""),
            ("P -> V: R;", "P -> V: X; P -> V: R;"),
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
        let subject = summarized_src(frontend, src);
        let rules = compare_rules(&subject.proto, &subject.summary);
        let shape = rules.iter().find(|r| r.rule == "soundness_shape").unwrap();
        let vm = shape.vm.as_deref().unwrap();
        assert!(vm.starts_with(gate), "{vm}");
        assert_eq!(
            shape.ast.as_deref().unwrap().split(';').next(),
            vm.split(';').next()
        );
        let options = AttackOptions::default();
        let (a, v) = (
            attack(&subject.proto, &options, &mut OsRng).unwrap(),
            vm_attack(&subject, &options).unwrap(),
        );
        assert_eq!(kinds(&a), kinds(&v), "{gate}");
    }
}

fn rule_on(frontend: Frontend, src: &str, rule: &str) -> Option<String> {
    let Subject { proto, summary, .. } = subject(frontend, src).unwrap();
    let r = (compare_rules(&proto, &summary).into_iter())
        .find(|r| r.rule == rule)
        .unwrap();
    assert!(r.vm.is_none() || r.vm == r.ast, "{r:?}");
    r.vm
}

#[test]
fn summary_fragment_and_coverage_gaps() {
    on_both(fragment_and_coverage_gaps);
}

fn fragment_and_coverage_gaps(frontend: Frontend) {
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
        let settled = rule_on(frontend, &src, rule).is_some();
        assert_eq!(settled, settles, "{rule}: {src}");
    }
}

#[test]
fn summary_oracle_forges_recomputed_tags() {
    on_both(the_oracle_forges_recomputed_tags);
}

fn the_oracle_forges_recomputed_tags(frontend: Frontend) {
    for example in ["r07_two_step_relay", "r08_dh_mac_bound_tag"] {
        let subject = summarized(frontend, &format!("heldout/{example}.mb"));
        let slots = (compare_rules(&subject.proto, &subject.summary).into_iter())
            .find(|r| r.rule == "oracle_slots")
            .unwrap();
        assert!(slots.vm.as_ref().is_some_and(|s| !s.is_empty()) && slots.vm == slots.ast);
        let Verdict::Violated { derivation, .. } = agreement(&subject) else {
            panic!("{example}: expected an attack");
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
    on_both(declared_counts);
}

fn declared_counts(frontend: Frontend) {
    let subject = summarized(frontend, "heldout/q11_no_nonce_auth.mb");
    let options = AttackOptions::default();
    let replayed = vm_attack(&subject, &options).unwrap();
    let v = verdict_of(&replayed, "agreement");
    assert!(matches!(v, Verdict::Violated { .. }), "{v:?}");
    let Subject { proto, summary, .. } = &subject;
    let unreplayed = attack_with_summary(proto, summary, None, &options, &mut OsRng).unwrap();
    let v = verdict_of(&unreplayed, "agreement");
    assert!(matches!(v, Verdict::Unknown(_)), "{v:?}");

    let det = r"protocol Det { group G = Ristretto255;
      role A { secret k = random(Scalar); public K = k * G; } role B { knows A.K; }
      step s1 { A { let m = K; } A -> B: m; } verify B { assert m == K; }
      threat { sessions A = 1, B = 2; network active; }
      goal agreement B accepts with A on { m }; }";
    let det = summarized_src(frontend, det);
    let v = verdict_of(&vm_attack(&det, &options).unwrap(), "agreement").clone();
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
        let r = vm_attack(&summarized_src(frontend, &src), &options).unwrap();
        let v = verdict_of(&r, "secrecy");
        assert_eq!(matches!(v, Verdict::Violated { .. }), attack, "{v:?}");
        if let Verdict::Unknown(why) = v {
            assert!(why.contains("beyond a declared count"), "{why}");
        }
    }
}

const FIXED_NONCE: &str = "protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; } role V { knows P.X; }
  step commit { P { let k: Scalar = 0; let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x; }";

const OFFSET_RESPONSE: &str = "protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; } role V { knows P.X; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let k: Scalar = 7; let s = k + c * x; } P -> V: s; }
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
    on_both(scalar_constants);
}

fn scalar_constants(frontend: Frontend) {
    let cases = [
        (FIXED_NONCE.to_string(), vec!["VIOLATED"]),
        (OFFSET_RESPONSE.to_string(), vec!["VIOLATED"]),
        (
            OFFSET_RESPONSE.replace("k: Scalar = 7", "k = inv(2)"),
            vec!["VIOLATED"],
        ),
        (CONSTANT_CHALLENGE.to_string(), vec!["HOLDS", "VIOLATED"]),
    ];
    for (src, want) in cases {
        let subject = summarized_src(frontend, &src);
        let options = AttackOptions::default();
        let ast = attack(&subject.proto, &options, &mut OsRng).unwrap();
        let vm = vm_attack(&subject, &options).unwrap();
        let got: Vec<&str> = vm.results.iter().map(|g| kind(&g.verdict)).collect();
        assert_eq!(got, want, "{src}");
        assert_eq!(kinds(&vm), kinds(&ast), "{src}");
    }

    let summary = summarized_src(frontend, CONSTANT_CHALLENGE).summary;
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
    let summary = summarized_src(frontend, &secp).summary;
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
    on_both(a_groupless_hash_is_summarized);
}

fn a_groupless_hash_is_summarized(frontend: Frontend) {
    let src = r#"protocol T { hash H = sha256;
      role A { secret m = random(Bytes<32>); nonce r = random(Bytes<32>); } role B {}
      step commit { A { let c = H.hash("commit", m, r); } A -> B: c; }
      step open { reveal A -> B: r; }
      threat { sessions A = 1, B = 1; network active; }
      goal secrecy A.m; goal secrecy A.r; }"#;
    let subject = summarized_src(frontend, src);
    let commit = (subject.summary.entries.iter())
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
    let ast = attack(&subject.proto, &options, &mut OsRng).unwrap();
    let vm = vm_attack(&subject, &options).unwrap();
    let got: Vec<&str> = vm.results.iter().map(|g| kind(&g.verdict)).collect();
    assert_eq!(got, ["HOLDS", "VIOLATED"]);
    assert_eq!(kinds(&vm), kinds(&ast));
}
