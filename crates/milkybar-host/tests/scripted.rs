//! Every `ATTACK` in `examples/goals/`, and in their secp256k1 twins, replays on the VM through
//! `ScriptedNetwork` and `TraceDraws`: each session's wire bytes are the trace's, and every
//! scripted delivery is used. `milkybar attack --confirm-vm` checks the claims.

use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_host::{Host, RecordingNetwork, ScriptedNetwork, SplitMix64, TraceDraws};
use milkybar_proto::artifact;
use milkybar_vm::Profile;

const SECP: &str = "Secp256k1 encoding sec1_compressed hash sha256;";

/// The protocol over secp256k1: each `= Ristretto255;` declaration becomes a secp256k1 one,
/// and a protocol without one gets the generator-less form.
fn twin(src: &str) -> String {
    if src.contains("= Ristretto255;") {
        return src.replace("= Ristretto255;", &format!("= {SECP}"));
    }
    let open = src
        .find("protocol")
        .and_then(|p| src[p..].find('{').map(|b| p + b + 1))
        .expect("a protocol");
    format!("{} group {SECP}{}", &src[..open], &src[open..])
}

/// The attacks replayed over every goal example, each source first passed through `map`.
fn replay_goals(map: fn(&str) -> String) -> usize {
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
            .map(|path| scope.spawn(move || replay(path, map)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

#[test]
fn goal_attacks_replay_on_the_vm() {
    let replayed = replay_goals(str::to_string);
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

#[test]
fn secp256k1_goal_attacks_replay_on_the_vm() {
    let replayed = replay_goals(twin);
    println!("replayed {replayed} secp256k1 attacks on the VM");
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

/// Replay every attack on one protocol; the number replayed.
fn replay(path: &std::path::Path, map: fn(&str) -> String) -> usize {
    let profile = Profile::default_profile();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let source = map(&std::fs::read_to_string(path).unwrap());
    let proto = milkybar_core::parser::parse_str(&source).unwrap();
    let report = attack(&proto, &AttackOptions::default(), &mut SplitMix64(7)).unwrap();
    let traces: Vec<_> = report
        .results
        .iter()
        .filter_map(|r| match &r.verdict {
            Verdict::Attack { attack_trace, .. } => Some((&r.goal, attack_trace)),
            _ => None,
        })
        .collect();
    if traces.is_empty() {
        return 0;
    }
    let g = milkybar_proto::generate(&proto).unwrap();
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile.clone());
    for (goal, trace) in &traces {
        host.sessions = trace.sessions;
        let mut net = RecordingNetwork::new(ScriptedNetwork::new(&g, trace).unwrap());
        host.run(&mut TraceDraws::new(trace), &mut net)
            .unwrap_or_else(|u| panic!("{name} {goal}: {u}"));
        assert_eq!(net.log.len(), trace.wires.len(), "{name} {goal}");
        let divergences = net.inner.finish();
        assert!(divergences.is_empty(), "{name} {goal}: {divergences:?}");
    }
    traces.len()
}
