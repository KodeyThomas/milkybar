use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::{
    AttackOptions, AttackReport, Verdict, attack, attack_with_summary, compare,
};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::{self, twin};
use milkybar_host::replay::StateReplay;
use milkybar_lang::module::std_file;
use milkybar_proto::Generated;
use milkybar_proto::artifact::{self, Artifacts};
use milkybar_proto::plan::{self, Program};
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;

const DIRECTORIES: [&str; 7] = [
    "goals", "corpus", "docs", "heldout", "bytes", "checks", "state",
];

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

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn compile(text: &str) -> Option<Program> {
    let source = |path: &str| {
        if path == "main.mb" {
            Some(text.to_string())
        } else {
            std_file(path)
        }
    };
    let program = plan::compile("main.mb", source).ok()?;
    program.plan().is_some().then_some(program)
}

fn sources() -> Vec<(String, String)> {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut sources = vec![("secp256k1".to_string(), SECP256K1.to_string())];
    for directory in DIRECTORIES {
        for entry in std::fs::read_dir(examples.join(directory)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "mb") {
                let name = path.file_name().unwrap().to_string_lossy();
                let text = std::fs::read_to_string(&path).unwrap();
                let name = format!("{directory}/{name}");
                if let Some(twin) = twin(&text, group::Profile::SECP256K1).filter(|t| *t != text) {
                    sources.push((format!("{name}@secp256k1"), twin));
                }
                sources.push((name, text));
            }
        }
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

fn lifted(proto: &Protocol, record: &Generated, artifacts: &Artifacts) -> Lifted {
    let summary = summarize(record, artifacts, &profile(), 16);
    let replay = StateReplay::new(record, artifacts, profile()).unwrap();
    let options = AttackOptions::default();
    let report = attack_with_summary(proto, &summary, Some(&replay), &options, &mut random());
    let agreement = compare(proto, &summary, 7).unwrap();
    Lifted {
        gap: summary.gap,
        run_gap: agreement.gap,
        differ: agreement.differ,
        verdicts: verdicts(&report.unwrap()),
    }
}

struct Subject {
    name: String,
    syntax: Vec<(String, &'static str)>,
    direct: Lifted,
    generated: Lifted,
}

fn subject(name: &str, text: &str) -> Option<Subject> {
    let program = compile(text)?;
    let input = &program.plan()?.engine_input;
    let (record, artifacts) = (program.for_replay(&profile()))
        .unwrap_or_else(|error| panic!("{name}: no direct record: {error}"));
    let direct = lifted(input, &record, &artifacts);
    let parsed = milkybar_core::parser::parse_str(text).unwrap();
    let record = milkybar_proto::generate(&parsed)
        .unwrap_or_else(|error| panic!("{name}: no generated record: {error:?}"));
    let artifacts = artifact::lower(&record, &profile()).unwrap();
    let report = attack(input, &AttackOptions::default(), &mut random()).unwrap();
    Some(Subject {
        name: name.to_string(),
        syntax: verdicts(&report),
        direct,
        generated: lifted(&parsed, &record, &artifacts),
    })
}

fn subjects() -> Vec<Subject> {
    let sources = sources();
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        while let Some((name, text)) = sources.get(next.fetch_add(1, Ordering::Relaxed)) {
            done.extend(subject(name, text));
        }
        done
    };
    let workers = thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut subjects: Vec<_> = thread::scope(|scope| {
        let handles: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        (handles.into_iter())
            .flat_map(|handle| handle.join().unwrap())
            .collect()
    });
    subjects.sort_by(|a, b| a.name.cmp(&b.name));
    subjects
}

#[test]
fn a_unified_program_decides_what_its_generated_text_decides() {
    let subjects = subjects();
    let mut failures = Vec::new();
    for Subject {
        name,
        syntax,
        direct,
        generated,
    } in &subjects
    {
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
        let decides = direct.run_gap.is_none() || generated.verdicts == *syntax;
        if decides && direct.verdicts != *syntax {
            failures.push(format!("{name}: {:?}, not {syntax:?}", direct.verdicts));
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
    let secp = subjects.iter().find(|s| s.name == "secp256k1").unwrap();
    assert_eq!(secp.direct.run_gap, None);
}
