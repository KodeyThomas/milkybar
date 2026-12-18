//! Every `ATTACK` in `examples/goals/` replays on the VM through `ScriptedNetwork` and
//! `TraceDraws`: each session's wire bytes are the trace's, and every scripted delivery is used.
//! Checking the claim itself is WS6c.

use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_host::{Host, RecordingNetwork, ScriptedNetwork, SplitMix64, TraceDraws};
use milkybar_proto::artifact;
use milkybar_vm::Profile;

#[test]
fn goal_attacks_replay_on_the_vm() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/goals");
    let mut files: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    files.sort();
    let replayed: usize = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .iter()
            .map(|path| scope.spawn(|| replay(path)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert!(replayed >= 8, "only {replayed} attacks replayed");
}

/// Replay every attack on one protocol; the number replayed.
fn replay(path: &std::path::Path) -> usize {
    let profile = Profile::default_profile();
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let source = std::fs::read_to_string(path).unwrap();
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
        assert!(
            net.inner.divergences.is_empty(),
            "{name} {goal}: {:?}",
            net.inner.divergences
        );
        assert_eq!(net.log.len(), trace.wires.len(), "{name} {goal}");
    }
    traces.len()
}
