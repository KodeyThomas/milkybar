#[path = "common/kept.rs"]
mod kept;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use kept::{GENERATED, Kept};
use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{
    AttackOptions, AttackReport, TraceReplay, Verdict, attack, attack_with_summary, compare,
};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{self, twin};
use milkybar_host::replay::StateReplay;
use milkybar_lang::module::std_file;
use milkybar_lang::preview;
use milkybar_proto::Generated;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::plan::Program;
use milkybar_proto::schemes::LangSchemes;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;

/// Directories that hold no old protocol, so that the generator gave nothing for them.
const NOT_KEPT: [&str; 2] = ["lang", "unified"];
/// The examples with an error that leaves no protocol, whose twins have none either, and a twin that
/// declares its group twice.
const WITHOUT_A_PLAN: [&str; 9] = [
    "bad_fn_arity.mb",
    "bad_fn_capture.mb",
    "bad_fn_hash_scalar.mb",
    "bad_fn_inv_zero_param.mb",
    "bad_fn_random.mb",
    "bad_fn_recursion.mb",
    "bad_fn_type_mismatch.mb",
    "bad_unknown_var.mb",
    "groups/commit_reveal_secp256k1.mb@secp256k1",
];
const WEAKER_ON_THE_VM: &str = "concurrent/response_sum.mb";

const SECP256K1: &str = r#"protocol Secp {
  group G = Secp256k1 encoding sec1_compressed hash sha256;
  role P { secret x = random(Scalar); public X = x * G; }
  role V { knows P.X; }
  step commit { P { nonce k = random(Scalar); let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x;
  goal soundness V accepts => knows P.x;
}"#;

const HELPED: &str = r#"fn pubkey(k: Scalar) -> Point { return k * G; }
fn transcript(X: Point, R: Point) -> Bytes<32> { return hash("helped", X, R); }
fn response(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
protocol Helped {
  group G = Secp256k1 encoding sec1_compressed hash sha256;
  role P { secret x = random(Scalar); public X = pubkey(x); }
  role V { knows P.X; }
  step commit {
    P {
      nonce k = random(Scalar); let R = pubkey(k);
      let t = transcript(pubkey(x), R); let u = transcript(R, X);
    }
    P -> V: R; P -> V: t; P -> V: u;
  }
  step challenge {
    V { assert t == transcript(X, R); assert u == transcript(R, X); let c = random(Scalar); }
    V -> P: c;
  }
  step respond { P { let s = response(k, c, x); } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x;
  goal soundness V accepts => knows P.x;
}"#;

/// A block and a draw in an argument, which only a unified program can have.
const NESTED: &str = "fn pubkey(k: Scalar) -> Point { return k * G; }
fn shifted(k: Scalar, by: Scalar) -> Scalar { let sum = k + by; return sum; }
protocol Nested {
  group G = Secp256k1 encoding sec1_compressed hash sha256;
  role P { secret x = random(Scalar); public X = pubkey(x); }
  role V { knows P.X; }
  step commit { P { nonce k = random(Scalar); let R = pubkey(k); } P -> V: R; }
  step challenge { V { let c = shifted(random(Scalar), 1); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  step check { V { { let S = pubkey(s); let T = R + c * X; assert S == T; } } }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal secrecy P.x;
  goal soundness V accepts => knows P.x;
}";

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn compile(text: &str) -> Option<Program> {
    let mut loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(text.to_string()),
        _ => std_file(path),
    });
    let misplaced = loaded.with_misplaced_draws.take();
    let checked = misplaced.or(loaded.checked.ok())?;
    let program = Program::with_leaks("main.mb", loaded.sources, checked).ok()?;
    program.plan().is_some().then_some(program)
}

fn roots(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !NOT_KEPT.iter().any(|d| path.ends_with(d)) {
                roots(&path, found);
            }
        } else if path.extension().is_some_and(|e| e == "mb") {
            found.push(path);
        }
    }
}

/// The name and the text of each protocol.
fn sources() -> Vec<(String, String)> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut paths = Vec::new();
    roots(&examples, &mut paths);
    let mut sources = vec![
        ("secp256k1".to_string(), SECP256K1.to_string()),
        ("helped".to_string(), HELPED.to_string()),
    ];
    for path in paths {
        let name = path.strip_prefix(&examples).unwrap().display().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        if let Some(twin) = twin(&text, group::Profile::SECP256K1).filter(|twin| *twin != text) {
            sources.push((format!("{name}@secp256k1"), twin));
        }
        sources.push((name, text));
    }
    sources.sort();
    sources
}

struct Lifted {
    gap: Option<String>,
    run_gap: Option<String>,
    differ: Vec<String>,
    verdicts: Vec<(String, &'static str)>,
}

fn verdicts(report: &AttackReport) -> Vec<(String, &'static str)> {
    let kind = |verdict: &Verdict| match verdict {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Violated { .. } => "VIOLATED",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    };
    (report.results.iter())
        .map(|result| (result.goal.clone(), kind(&result.verdict)))
        .collect()
}

fn random() -> Sha256CtrDrbg {
    Sha256CtrDrbg::new([7; 32])
}

type Compiled = Result<(Generated, Artifacts), String>;

fn lifted(
    proto: &Protocol,
    compiled: &Compiled,
    options: &AttackOptions,
) -> Result<Lifted, String> {
    let (summary, replay) = match compiled {
        Ok((record, artifacts)) => (
            summarize(record, artifacts, &profile(), 16),
            Some(StateReplay::new(record, artifacts, profile())?),
        ),
        Err(why) => {
            let unbuilt = Summary {
                gap: Some(why.clone()),
                ..Summary::default()
            };
            (unbuilt, None)
        }
    };
    let replay = replay.as_ref().map(|replay| replay as &dyn TraceReplay);
    let report = attack_with_summary(proto, &summary, replay, options, &mut random())
        .map_err(|error| error.message)?;
    let agreement = compare(proto, &summary, 7).map_err(|error| error.message)?;
    Ok(Lifted {
        gap: summary.gap,
        run_gap: agreement.gap,
        differ: agreement.differ,
        verdicts: verdicts(&report),
    })
}

struct Subject {
    name: String,
    syntax: Vec<(String, &'static str)>,
    direct: Lifted,
    kept: &'static Kept,
}

fn has_a_plan(name: &str) -> bool {
    let example = name.strip_suffix("@secp256k1").unwrap_or(name);
    ![name, example].iter().any(|n| WITHOUT_A_PLAN.contains(n))
}

fn subject(name: &str, text: &str, options: &AttackOptions) -> Result<Option<Subject>, String> {
    let program = match (compile(text), has_a_plan(name)) {
        (Some(program), true) => program,
        (None, false) => return Ok(None),
        (Some(_), false) => return Err("has a plan".to_string()),
        (None, true) => return Err("has no plan".to_string()),
    };
    let kept = GENERATED.get(name).ok_or("no kept result")?;
    let plan = program.plan().ok_or("no plan")?;
    if let Some(missing) = plan.unrepresented.first() {
        return Err(format!("the engine cannot read {}", missing.construct));
    }
    let input = &plan.engine_input;
    let compiled = program.for_replay(&profile());
    let refused = compiled.as_ref().err();
    if refused.is_some() != kept.is_refused || refused.is_some() && input.prims.is_empty() {
        return Err(format!(
            "refused: {refused:?}, the generator: {}",
            kept.is_refused
        ));
    }
    let report = attack(input, options, &mut random()).map_err(|error| error.message)?;
    Ok(Some(Subject {
        name: name.to_string(),
        syntax: verdicts(&report),
        direct: lifted(input, &compiled, options)?,
        kept,
    }))
}

fn subjects() -> (Vec<Subject>, Vec<String>) {
    let sources = sources();
    let options = AttackOptions {
        schemes: Some(Arc::new(LangSchemes::new().unwrap())),
        ..AttackOptions::default()
    };
    let next = AtomicUsize::new(0);
    let work = || {
        let (mut done, mut failures) = (Vec::new(), Vec::new());
        while let Some((name, text)) = sources.get(next.fetch_add(1, Ordering::Relaxed)) {
            match subject(name, text, &options) {
                Ok(subject) => done.extend(subject),
                Err(why) => failures.push(format!("{name}: {why}")),
            }
        }
        (done, failures)
    };
    let workers = thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let (mut subjects, mut failures) = (Vec::new(), Vec::new());
    thread::scope(|scope| {
        let handles: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        for handle in handles {
            let (done, failed) = handle.join().unwrap();
            subjects.extend(done);
            failures.extend(failed);
        }
    });
    subjects.sort_by(|a, b| a.name.cmp(&b.name));
    failures.sort();
    (subjects, failures)
}

#[test]
fn a_unified_program_decides_what_its_generated_text_decided() {
    let (subjects, mut failures) = subjects();
    let judged: BTreeSet<&str> = subjects.iter().map(|s| s.name.as_str()).collect();
    let unread = GENERATED.keys().filter(|name| !judged.contains(*name));
    failures.extend(unread.map(|name| format!("{name}: only its kept result")));
    for Subject {
        name,
        syntax,
        direct,
        kept,
    } in &subjects
    {
        if direct.gap.is_none() != kept.has_summary {
            failures.push(format!(
                "{name}: gap {:?}, the generator had a summary: {}",
                direct.gap, kept.has_summary
            ));
        }
        if direct.run_gap.is_some() && kept.has_runs {
            failures.push(format!("{name}: {:?}", direct.run_gap));
        }
        if let Some(differ) = direct.differ.first() {
            failures.push(format!("{name}: {differ}"));
        }
        let may_be_weaker = direct.run_gap.is_some() || name.starts_with(WEAKER_ON_THE_VM);
        let expected = if may_be_weaker {
            &kept.verdicts
        } else {
            syntax
        };
        if direct.verdicts != *expected {
            failures.push(format!("{name}: {:?}, not {expected:?}", direct.verdicts));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let without = |gap: fn(&Lifted) -> &Option<String>| {
        (subjects.iter())
            .filter(|s| gap(&s.direct).is_none())
            .count()
    };
    let (lifted, run) = (without(|l| &l.gap), without(|l| &l.run_gap));
    assert!(lifted >= 170, "only {lifted} summaries without a gap");
    assert!(run >= 155, "only {run} protocols whose runs have no gap");
    for name in ["secp256k1", "helped"] {
        let subject = subjects.iter().find(|s| s.name == name).unwrap();
        assert_eq!(subject.direct.run_gap, None, "{name}");
        assert_eq!(subject.syntax.len(), 2, "{name}");
    }
}

#[test]
fn a_block_and_a_draw_in_an_argument_have_the_bindings_of_the_engine_input() {
    let program = compile(NESTED).expect("an accepted program");
    let plan = program.plan().unwrap();
    assert_eq!(plan.unrepresented, []);
    let options = AttackOptions::default();
    let syntax = attack(&plan.engine_input, &options, &mut random()).unwrap();
    let compiled = program.for_replay(&profile());
    let direct = lifted(&plan.engine_input, &compiled, &options).unwrap();
    assert_eq!((direct.gap, direct.run_gap), (None, None));
    assert_eq!(direct.differ, Vec::<String>::new());
    assert_eq!(direct.verdicts.len(), 2);
    assert_eq!(direct.verdicts, verdicts(&syntax));
}
