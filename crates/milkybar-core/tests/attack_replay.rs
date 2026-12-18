//! Every `ATTACK` the engine reports replays on the concrete runtime: feeding a
//! trace's draws and delivered values to `runtime::replay` reproduces its wire
//! values and its claim.

use std::collections::BTreeMap;

use milkybar_core::attack::{AttackClaim, AttackOptions, AttackTrace, Verdict, attack};
use milkybar_core::group::Fq;
use milkybar_core::runtime::{OsRng, Replay, ReplayReport, Value, replay};

fn replay_trace(proto: &milkybar_core::ast::Protocol, trace: &AttackTrace) -> ReplayReport {
    let plan = Replay {
        sessions: trace.sessions,
        draws: trace.draws.clone(),
        deliveries: trace
            .wires
            .iter()
            .map(|w| (w.slot, w.delivered.clone()))
            .collect(),
    };
    replay(proto, &plan).expect("replays")
}

/// Why the replay fails to show the claim, if it does.
fn check(trace: &AttackTrace, run: &ReplayReport) -> Result<(), String> {
    let sent: Vec<&Value> = trace.wires.iter().map(|w| &w.sent).collect();
    let replayed: Vec<&Value> = run.wire.iter().map(|w| &w.sent).collect();
    if sent != replayed {
        return Err("replayed wire values differ from the trace".into());
    }
    let holds = |env: &BTreeMap<String, BTreeMap<String, Value>>,
                 role: &str,
                 values: &[(String, Value)]| {
        values
            .iter()
            .all(|(n, v)| env.get(role).and_then(|e| e.get(n)) == Some(v))
    };
    match &trace.claim {
        AttackClaim::SecrecyDerived {
            owner,
            var,
            session,
            value,
        } => {
            let env = session.map_or(&run.longterm, |s| &run.sessions[s]);
            let actual = env.get(owner).and_then(|e| e.get(var));
            (actual == Some(value))
                .then_some(())
                .ok_or(format!("{owner}.{var} is {actual:?}"))
        }
        AttackClaim::AgreementViolated {
            verifier,
            peer,
            session,
            injective,
            values,
        } => {
            if !run.accepted[*session].contains(verifier)
                || !holds(&run.sessions[*session], verifier, values)
            {
                return Err(format!(
                    "{verifier} does not accept with the claimed values"
                ));
            }
            let count = |role: &str| {
                run.sessions
                    .iter()
                    .enumerate()
                    .filter(|(s, env)| {
                        holds(env, role, values)
                            && (role == peer.as_str() || run.accepted[*s].contains(role))
                    })
                    .count()
            };
            let violated = if *injective {
                count(peer) < count(verifier)
            } else {
                count(peer) == 0
            };
            violated
                .then_some(())
                .ok_or(format!("a {peer} session matches"))
        }
        AttackClaim::SoundnessForged { verifier, session } => (run.accepted[*session]
            .contains(verifier))
        .then_some(())
        .ok_or(format!("{verifier} rejects")),
        AttackClaim::NoExtractor { .. } => unreachable!("not replayed"),
    }
}

#[test]
fn every_reported_attack_replays_on_the_runtime() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
    let (mut replayed, mut extractor, mut failures) = (0, 0, Vec::new());
    for dir in ["goals", "heldout", "corpus"] {
        let mut paths: Vec<_> = std::fs::read_dir(format!("{root}/{dir}"))
            .expect("examples")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "mb"))
            .collect();
        paths.sort();
        for path in paths {
            let source = std::fs::read_to_string(&path).expect("source");
            let Ok(proto) = milkybar_core::parser::parse_str(&source) else {
                continue;
            };
            let Ok(report) = attack(&proto, &AttackOptions::default(), &mut OsRng) else {
                continue;
            };
            for result in report.results {
                let Verdict::Attack { attack_trace, .. } = result.verdict else {
                    continue;
                };
                if matches!(attack_trace.claim, AttackClaim::NoExtractor { .. }) {
                    extractor += 1;
                    continue;
                }
                let run = replay_trace(&proto, &attack_trace);
                match check(&attack_trace, &run) {
                    Ok(()) => replayed += 1,
                    Err(why) => failures.push(format!("{} {}: {why}", path.display(), result.goal)),
                }
            }
        }
    }
    println!("replayed {replayed} attacks; {extractor} no-extractor verdicts not replayable");
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(replayed >= 30, "only {replayed} attacks replayed");
}

#[test]
fn a_corrupted_trace_does_not_replay() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/goals/bad_nonce_reuse.mb"
    );
    let proto = milkybar_core::parser::parse_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let report = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap();
    let mut trace = report
        .results
        .into_iter()
        .find_map(|r| match r.verdict {
            Verdict::Attack { attack_trace, .. } => Some(*attack_trace),
            _ => None,
        })
        .expect("an attack");
    assert_eq!(check(&trace, &replay_trace(&proto, &trace)), Ok(()));
    let (label, value) = trace.draws[0].clone();
    trace.draws[0].1 = match value {
        Value::Scalar(s) => Value::Scalar(s + Fq::one(s.group())),
        other => other,
    };
    assert!(
        check(&trace, &replay_trace(&proto, &trace)).is_err(),
        "draw {label} was not used"
    );
}
