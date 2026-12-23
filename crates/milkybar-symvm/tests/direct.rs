#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{
    AttackOptions, AttackReport, TraceReplay, Verdict, attack, attack_with_summary, compare,
};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{self, twin};
use milkybar_core::parser::parse_str;
use milkybar_host::replay::StateReplay;
use milkybar_lang::module::std_file;
use milkybar_lang::preview;
use milkybar_proto::Generated;
use milkybar_proto::artifact::{self, Artifacts};
use milkybar_proto::plan::Program;
use milkybar_proto::schemes::LangSchemes;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;

const NEVER_LEGACY_PROTOCOLS: [&str; 2] = ["lang", "unified"];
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

const HELPERS: [(&str, &str, &str); 3] = [
    ("fn pubkey(k: Scalar) -> Point", "", "k * G"),
    (
        "fn transcript(X: Point, R: Point) -> Bytes",
        "",
        r#"hash("helped", X, R)"#,
    ),
    (
        "fn response(k: Scalar, c: Scalar, x: Scalar) -> Scalar",
        "let cx = c * x;",
        "k + cx",
    ),
];

const HELPED: &str = "protocol Helped {
  group G = Secp256k1 encoding sec1_compressed hash sha256; {FNS}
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
}";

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

struct Source {
    name: String,
    unified: String,
    legacy: String,
    is_twin: bool,
}

fn roots(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            if !NEVER_LEGACY_PROTOCOLS.iter().any(|d| path.ends_with(d)) {
                roots(&path, found);
            }
        } else if path.extension().is_some_and(|e| e == "mb") {
            found.push(path);
        }
    }
}

fn helped() -> Source {
    let functions = |result: fn(&str) -> String| {
        let functions = HELPERS.map(|(head, lets, value)| {
            let result = result(value);
            format!("{head} {{ {lets} {result} }}\n")
        });
        functions.concat()
    };
    let unified = functions(|value| format!("return {value};")).replace("Bytes", "Bytes<32>");
    Source {
        name: "helped".to_string(),
        unified: unified + &HELPED.replace("{FNS}", ""),
        legacy: HELPED.replace("{FNS}", &functions(str::to_string)),
        is_twin: false,
    }
}

fn sources() -> Vec<Source> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut paths = Vec::new();
    roots(&examples, &mut paths);
    let secp256k1 = Source {
        name: "secp256k1".to_string(),
        unified: SECP256K1.to_string(),
        legacy: SECP256K1.to_string(),
        is_twin: false,
    };
    let mut sources = vec![secp256k1, helped()];
    let on_secp256k1 = |text: &str| twin(text, group::Profile::SECP256K1);
    for path in paths {
        let name = path.strip_prefix(&examples).unwrap().display().to_string();
        let unified = std::fs::read_to_string(&path).unwrap();
        let legacy = std::fs::read_to_string(old_text::legacy_form(&path)).unwrap();
        if let (Some(twin), Some(legacy)) = (on_secp256k1(&unified), on_secp256k1(&legacy))
            && twin != unified
        {
            sources.push(Source {
                name: format!("{name}@secp256k1"),
                unified: twin,
                legacy,
                is_twin: true,
            });
        }
        sources.push(Source {
            name,
            unified,
            legacy,
            is_twin: false,
        });
    }
    sources.sort_by(|a, b| a.name.cmp(&b.name));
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

fn generated(protocol: &Protocol) -> Compiled {
    let record = milkybar_proto::generate(protocol).map_err(|error| error.message)?;
    let artifacts = artifact::lower(&record, &profile())?;
    Ok((record, artifacts))
}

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
    generated: Lifted,
    refused: bool,
}

fn section(name: &str, is_refused: bool, lifted: &Lifted) -> String {
    let mut text = format!("== {name}\n");
    if is_refused {
        text += "refused\n";
    }
    if lifted.gap.is_some() {
        text += "no summary\n";
    }
    if lifted.run_gap.is_some() {
        text += "no runs\n";
    }
    for (goal, verdict) in &lifted.verdicts {
        text += &format!("{verdict} {goal}\n");
    }
    text
}

fn out(name: &str, text: &str) {
    use std::io::Write;
    let path = Path::new(&std::env::var("EXPECT_OUT").unwrap()).join(name);
    let mut options = std::fs::OpenOptions::new();
    let mut file = options.create(true).append(true).open(path).unwrap();
    file.write_all(text.as_bytes()).unwrap();
}

fn subject(source: &Source, options: &AttackOptions) -> Result<Option<Subject>, String> {
    let parsed = parse_str(&source.legacy);
    let Some(program) = compile(&source.unified) else {
        let generates = parsed.as_ref().map(|p| generated(p).err());
        let line = format!(
            "{}: twin {}, generator {generates:?}",
            source.name, source.is_twin
        );
        out("no-plan.txt", &(line.replace('\n', " ") + "\n"));
        let has_goals = parsed.is_ok_and(|protocol| !protocol.goals.is_empty());
        return if has_goals && !source.is_twin {
            Err("a root with goals has no unified plan".to_string())
        } else {
            Ok(None)
        };
    };
    let parsed = parsed.map_err(|errors| format!("no legacy protocol: {errors:?}"))?;
    let plan = program.plan().ok_or("no plan")?;
    if let Some(missing) = plan.unrepresented.first() {
        return Err(format!("the engine cannot read {}", missing.construct));
    }
    let input = &plan.engine_input;
    let from_plan = program.for_replay(&profile());
    let from_text = generated(&parsed);
    let refused = [from_plan.as_ref().err(), from_text.as_ref().err()];
    let without_an_implementation = refused.iter().all(Option::is_some) && !parsed.prims.is_empty();
    if refused.iter().any(Option::is_some) && !without_an_implementation {
        return Err(format!("no direct or no generated record: {refused:?}"));
    }
    let report = attack(input, options, &mut random()).map_err(|error| error.message)?;
    Ok(Some(Subject {
        refused: from_text.is_err(),
        name: source.name.clone(),
        syntax: verdicts(&report),
        direct: lifted(input, &from_plan, options)?,
        generated: lifted(&parsed, &from_text, options)?,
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
        while let Some(source) = sources.get(next.fetch_add(1, Ordering::Relaxed)) {
            match subject(source, &options) {
                Ok(subject) => done.extend(subject),
                Err(why) => failures.push(format!("{}: {why}", source.name)),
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
fn a_unified_program_decides_what_its_generated_text_decides() {
    let (subjects, mut failures) = subjects();
    for Subject {
        name,
        syntax,
        direct,
        generated,
        refused,
    } in &subjects
    {
        out("generated.txt", &section(name, *refused, generated));
        out("direct.txt", &section(name, *refused, direct));
        let why = format!(
            "{name}\n  generated {:?} | {:?}\n  direct {:?} | {:?}\n",
            generated.gap, generated.run_gap, direct.gap, direct.run_gap
        );
        out("gaps.txt", &why);
        if *syntax != generated.verdicts {
            out(
                "weaker.txt",
                &format!("{name}: {syntax:?} but {:?}\n", generated.verdicts),
            );
        }
        if direct.gap.is_some() != generated.gap.is_some() {
            failures.push(format!(
                "{name}: direct gap {:?}, generated gap {:?}",
                direct.gap, generated.gap
            ));
        }
        if direct.run_gap.is_some() && generated.run_gap.is_none() {
            failures.push(format!("{name}: {:?}", direct.run_gap));
        }
        if let Some(differ) = direct.differ.first() {
            failures.push(format!("{name}: {differ}"));
        }
        let may_be_weaker = direct.run_gap.is_some() || name.starts_with(WEAKER_ON_THE_VM);
        let expected = if may_be_weaker {
            &generated.verdicts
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
