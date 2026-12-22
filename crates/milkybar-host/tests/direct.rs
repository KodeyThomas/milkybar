use std::path::Path;

use milkybar_core::attack::{
    AttackClaim, AttackOptions, AttackTrace, TraceReplay, Verdict, attack,
};
use milkybar_host::replay::StateReplay;
use milkybar_host::{HonestNetwork, Host, Run, ScriptedNetwork, SplitMix64, TraceDraws, Unknown};
use milkybar_lang::{module, preview};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::Abort;
use milkybar_proto::plan::Program;
use milkybar_proto::{AssertKind, EntryKind, Generated};
use milkybar_vm::Profile;

fn load(source: &str) -> Option<Program> {
    let loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => module::std_file(path),
    });
    let program = Program::with_leaks("main.mb", loaded.sources, loaded.checked.ok()?);
    program.ok().filter(|program| program.plan().is_some())
}

fn attacks(program: &Program) -> Vec<(String, AttackTrace)> {
    let input = &program.plan().unwrap().engine_input;
    let report = attack(input, &AttackOptions::default(), &mut SplitMix64(7)).unwrap();
    (report.results.into_iter())
        .filter_map(|result| match result.verdict {
            Verdict::Violated { attack_trace, .. } => Some((result.goal, *attack_trace)),
            _ => None,
        })
        .collect()
}

fn replay(g: &Generated, artifacts: &Artifacts, trace: &AttackTrace) -> Run {
    let mut host = Host::new(g, artifacts, Profile::default_profile());
    host.sessions = trace.sessions;
    let mut net = ScriptedNetwork::new(g, trace).unwrap();
    let run = host.run(&mut TraceDraws::new(trace), &mut net);
    let run = run.unwrap_or_else(|unknown| panic!("{unknown}"));
    assert_eq!(net.finish(), []);
    run
}

#[test]
fn an_attack_on_a_unified_example_replays_on_its_own_roles() {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut replayed = 0;
    for dir in ["bytes", "corpus", "goals", "heldout"] {
        for entry in std::fs::read_dir(examples.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "mb") {
                continue;
            }
            let Some(program) = load(&std::fs::read_to_string(&path).unwrap()) else {
                continue;
            };
            let attacks = attacks(&program);
            if attacks.is_empty() {
                continue;
            }
            let profile = Profile::default_profile();
            let (g, artifacts) = program.for_replay(&profile).unwrap();
            let states = StateReplay::new(&g, &artifacts, profile).unwrap();
            for (goal, trace) in &attacks {
                replay(&g, &artifacts, trace);
                let read = TraceReplay::replay(&states, trace);
                assert!(read.is_ok(), "{} {goal}: {read:?}", path.display());
                replayed += 1;
            }
        }
    }
    assert!(replayed >= 12, "only {replayed} attacks replayed");
}

const ECHO: &str = "protocol Echo {
    group Bool = Ristretto255;
    role String { secret x = random(Scalar); public random = x * Bool; }
    role B { knows String.random; }
    step B { String { nonce k = random(Scalar); let Counter = k * Bool; } String -> B: Counter; }
    step inv {
        B { assert Counter != random; let Point = random(Scalar); }
        B -> String: Point;
    }
    step last { String { let s = k + Point * x; } String -> B: s; }
    verify B { assert s * Bool == Counter + Point * random; }
    threat { sessions String = 2, B = 2; }
    goal agreement B accepts with String on { Counter, Point, s };
}";

#[test]
fn reserved_names_have_the_names_of_the_engine_input() {
    let program = load(ECHO).expect("an accepted program");
    let attacks = attacks(&program);
    assert_eq!(attacks.len(), 1);
    let (g, artifacts) = program.for_replay(&Profile::default_profile()).unwrap();
    let run = replay(&g, &artifacts, &attacks[0].1);
    assert!(run.sessions.iter().any(|session| session.accepted[1]));

    let input = &program.plan().unwrap().engine_input;
    let steps: Vec<_> = input.steps.iter().map(|s| s.name.name.as_str()).collect();
    assert_eq!(steps, ["B$$", "inv$$", "last"]);
    for entry in g.roles.iter().flat_map(|role| &role.entries) {
        if let EntryKind::Step { step, .. } = &entry.kind {
            assert!(steps.contains(&step.as_str()), "{step}");
        }
    }
    assert_eq!(g.curve.generators[0].name, input.groups[0].generator.name);
}

const REJECTING: &str = "protocol P {
    group G = Ristretto255;
    role A { let on = true; let R = 2 * G; }
    role B { let off = false; }
    step s { A -> B: on; A -> B: R; B { assert R == R; assert on == off; let k = random(Scalar); } }
    verify B { assert on; }
}";

fn undrawn(source: &str) -> (Generated, Result<Run, Unknown>) {
    let program = load(source).expect("an accepted program");
    let profile = Profile::default_profile();
    let (g, artifacts) = program.for_replay(&profile).unwrap();
    let trace = AttackTrace {
        sessions: 1,
        draws: Vec::new(),
        wires: Vec::new(),
        claim: AttackClaim::SoundnessForged {
            verifier: "B".into(),
            session: 0,
        },
    };
    let run =
        Host::new(&g, &artifacts, profile).run(&mut TraceDraws::new(&trace), &mut HonestNetwork);
    (g, run)
}

#[test]
fn a_rejection_names_its_entry_and_its_place() {
    let (g, run) = undrawn(REJECTING);
    let kinds: Vec<_> = g.asserts_of("B_step_s_0").map(|site| site.kind).collect();
    let decoded = [AssertKind::Decode(0), AssertKind::Decode(1)];
    assert_eq!(kinds, [&decoded[..], &[AssertKind::Protocol; 2]].concat());

    let run = run.unwrap_or_else(|unknown| panic!("{unknown}"));
    let Some(Abort::Rejected(site)) = &run.sessions[0].aborted[1] else {
        panic!("{:?}", run.sessions[0].aborted)
    };
    assert_eq!(site.entry, "B_step_s_0");
    let text = &REJECTING[site.span.start..site.span.end];
    assert_eq!(text, "assert on == off");
}

#[test]
fn a_hashed_identity_rejects_at_the_operand_between_the_assertions() {
    let source = r#"protocol Hashed {
        group G = Secp256k1 encoding sec1_compressed hash sha256;
        role A { let on = true; }
        role B { let x: Scalar = 2; }
        step s {
            A -> B: on;
            B { assert on; let Z = x * G - x * G; assert hash("t", G, Z) == hash("t", Z); }
        }
    }"#;
    let (g, run) = undrawn(source);
    let sites: Vec<_> = g.asserts_of("B_step_s_0").collect();
    let kinds: Vec<_> = sites.iter().map(|site| site.kind).collect();
    let encoded = [AssertKind::Encode(None); 3];
    let first = [AssertKind::Decode(0), AssertKind::Protocol];
    assert_eq!(
        kinds,
        [&first[..], &encoded, &[AssertKind::Protocol]].concat()
    );

    let run = run.unwrap_or_else(|unknown| panic!("{unknown}"));
    let Some(Abort::Rejected(site)) = &run.sessions[0].aborted[1] else {
        panic!("{:?}", run.sessions[0].aborted)
    };
    assert_eq!(site, sites[3]);
    assert_eq!(&source[site.span.start..site.span.end], "Z");
}

#[test]
fn a_missing_draw_before_the_rejection_is_unknown() {
    let draw = " let k = random(Scalar);";
    let first = REJECTING
        .replace(draw, "")
        .replace("B { assert R", &format!("B {{{draw} assert R"));
    let (_, run) = undrawn(&first);
    let unknown = run.expect_err("a run without a draw that it reads");
    assert_eq!(unknown.symbol, "B_step_s_0");
    assert!(unknown.reason.contains("no draw B.k#0"), "{unknown}");
}
