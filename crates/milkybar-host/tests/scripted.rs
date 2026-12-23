#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::group::{self, twin};
use milkybar_host::{Host, RecordingNetwork, ScriptedNetwork, SplitMix64, TraceDraws};
use milkybar_vm::Profile;
use replay::Frontend;

fn replay_goals(frontend: Frontend, map: fn(&str) -> String) -> usize {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/goals");
    let mut files: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    files.sort();
    std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|path| scope.spawn(move || replay_attacks(frontend, path, map)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

fn over_secp256k1(source: &str) -> String {
    twin(source, group::Profile::SECP256K1).unwrap()
}

#[test]
fn goal_attacks_replay_on_the_vm() {
    let replayed = replay_goals(Frontend::Legacy, str::to_string);
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

#[test]
fn goal_attacks_replay_on_unified_roles() {
    let replayed = replay_goals(Frontend::Unified, str::to_string);
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

#[test]
fn secp256k1_goal_attacks_replay_on_the_vm() {
    let replayed = replay_goals(Frontend::Legacy, over_secp256k1);
    println!("replayed {replayed} secp256k1 attacks on the VM");
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

#[test]
fn secp256k1_goal_attacks_replay_on_unified_roles() {
    let replayed = replay_goals(Frontend::Unified, over_secp256k1);
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

fn replay_attacks(frontend: Frontend, path: &std::path::Path, map: fn(&str) -> String) -> usize {
    let profile = Profile::default_profile();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let source = map(&std::fs::read_to_string(path).unwrap());
    let root = (frontend.read(&source)).unwrap_or_else(|e| panic!("{name}: {e}"));
    let options = AttackOptions::default();
    let report = attack(root.protocol(), &options, &mut SplitMix64(7)).unwrap();
    let traces: Vec<_> = report
        .results
        .iter()
        .filter_map(|r| match &r.verdict {
            Verdict::Violated { attack_trace, .. } => Some((&r.goal, attack_trace)),
            _ => None,
        })
        .collect();
    if traces.is_empty() {
        return 0;
    }
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    for (goal, trace) in &traces {
        host.sessions = trace.sessions;
        let mut net = RecordingNetwork::new(ScriptedNetwork::new(&g, trace).unwrap());
        host.run(&mut TraceDraws::new(trace), &mut net)
            .unwrap_or_else(|u| panic!("{name} {goal}: {u}"));
        assert_eq!(net.log.len(), trace.wires.len(), "{name} {goal}");
        let divergences = net.inner.finish();
        assert!(divergences.is_empty(), "{name} {goal}: {divergences:?}");
        println!("PROBE {frontend:?} {name} {:?} {goal}", root.protocol().group_profile().unwrap());
    }
    traces.len()
}
