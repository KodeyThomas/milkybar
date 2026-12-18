//! Every `ATTACK` the engine reports replays on the concrete runtime: feeding a
//! trace's draws and delivered values to `runtime::replay` reproduces its wire
//! values and its claim. The same holds for the secp256k1 twin of every goal,
//! held-out and corpus protocol, which also gets the Ristretto255 verdicts
//! (plan WS9.5b).

use std::collections::BTreeMap;
use std::sync::Mutex;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::{
    AttackClaim, AttackOptions, AttackReport, AttackTrace, Verdict, attack,
};
use milkybar_core::group::Fq;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{OsRng, Replay, ReplayReport, Value, replay};

const SECP: &str = "Secp256k1 encoding sec1_compressed hash sha256;";

/// `(protocol, goal, why)`: the goals whose secp256k1 twin gets `UNKNOWN`
/// where Ristretto255 gets `ATTACK`, because the attack needs the identity
/// point, which `sec1_compressed` cannot encode.
const UNKNOWN_ON_SECP: &[(&str, &str, &str)] = &[
    (
        "corpus/nonce_fixed_zero.mb",
        "secrecy Prover.x",
        "k = 0 makes R the identity: the prover aborts before it sends s = c*x, so no attack exists",
    ),
    (
        "corpus/weak_fiat_shamir.mb",
        "soundness Verifier accepts => knows Prover.x",
        "the forged transcript (X', R, s) = (identity, identity, 0) cannot be sent; one with R != identity needs X' = (s*G - R)/c, which the forger does not build",
    ),
    (
        "corpus/weak_fs_statement_not_bound_random.mb",
        "soundness Verifier accepts => knows Prover.x",
        "the forged transcript (X', R, s) = (identity, identity, 0) cannot be sent; one with R != identity needs X' = (s*G - R)/c, which the forger does not build",
    ),
];

fn replay_trace(proto: &Protocol, trace: &AttackTrace) -> ReplayReport {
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

/// `(examples/<dir>/<file>, source)` for every goal, held-out and corpus protocol.
fn protocols() -> Vec<(String, String)> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples");
    let mut out = Vec::new();
    for dir in ["goals", "heldout", "corpus"] {
        let mut paths: Vec<_> = std::fs::read_dir(format!("{root}/{dir}"))
            .expect("examples")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "mb"))
            .collect();
        paths.sort();
        for path in paths {
            let name = path.file_name().expect("name").to_string_lossy();
            let source = std::fs::read_to_string(&path).expect("source");
            out.push((format!("{dir}/{name}"), source));
        }
    }
    out
}

/// `f` on every protocol, on every core, in order.
fn each<T: Send>(f: impl Fn(&str, &str) -> T + Sync) -> Vec<T> {
    let all = protocols();
    let next = Mutex::new(0..all.len());
    let out = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(i) = next.lock().unwrap().next() {
                    let r = f(&all[i].0, &all[i].1);
                    out.lock().unwrap().push((i, r));
                }
            });
        }
    });
    let mut out = out.into_inner().unwrap();
    out.sort_by_key(|(i, _)| *i);
    out.into_iter().map(|(_, r)| r).collect()
}

/// Replays every `ATTACK` in `report`: `(replayed, no-extractor, failures)`.
fn replay_all(name: &str, proto: &Protocol, report: &AttackReport) -> (usize, usize, Vec<String>) {
    let (mut replayed, mut extractor, mut failures) = (0, 0, Vec::new());
    for result in &report.results {
        let Verdict::Attack { attack_trace, .. } = &result.verdict else {
            continue;
        };
        if matches!(attack_trace.claim, AttackClaim::NoExtractor { .. }) {
            extractor += 1;
            continue;
        }
        match check(attack_trace, &replay_trace(proto, attack_trace)) {
            Ok(()) => replayed += 1,
            Err(why) => failures.push(format!("{name} {}: {why}", result.goal)),
        }
    }
    (replayed, extractor, failures)
}

#[test]
fn every_reported_attack_replays_on_the_runtime() {
    let runs = each(|name, source| {
        let proto = parse_str(source).ok()?;
        let report = attack(&proto, &AttackOptions::default(), &mut OsRng).ok()?;
        Some(replay_all(name, &proto, &report))
    });
    let (mut replayed, mut extractor, mut failures) = (0, 0, Vec::new());
    for (r, e, f) in runs.into_iter().flatten() {
        replayed += r;
        extractor += e;
        failures.extend(f);
    }
    println!("replayed {replayed} attacks; {extractor} no-extractor verdicts not replayable");
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(replayed >= 30, "only {replayed} attacks replayed");
}

/// The protocol over secp256k1: each `= Ristretto255;` declaration becomes a
/// secp256k1 one, and a protocol without one gets the generator-less form.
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

fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Attack { .. } => "ATTACK",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

#[test]
fn secp256k1_twins_get_the_same_verdicts_and_their_attacks_replay() {
    let runs = each(|name, source| {
        let proto = parse_str(source).ok()?;
        let base = attack(&proto, &AttackOptions::default(), &mut OsRng).ok()?;
        let twin = parse_str(&twin(source)).expect("the twin parses");
        let secp = attack(&twin, &AttackOptions::default(), &mut OsRng)
            .unwrap_or_else(|d| panic!("{name}: {}", d.message));
        let mut differ = Vec::new();
        for (b, s) in base.results.iter().zip(&secp.results) {
            let (want, got) = (kind(&b.verdict), kind(&s.verdict));
            let expected = UNKNOWN_ON_SECP
                .iter()
                .any(|(f, g, _)| *f == name && *g == b.goal);
            let ok = if expected {
                (want, got) == ("ATTACK", "UNKNOWN")
            } else {
                want == got
            };
            if !ok {
                differ.push(format!("{name} | {} | {want} -> {got}", b.goal));
            }
        }
        Some((base.results.len(), differ, replay_all(name, &twin, &secp)))
    });
    let (mut goals, mut replayed, mut failures) = (0, 0, Vec::new());
    for (n, differ, (r, _, f)) in runs.into_iter().flatten() {
        goals += n;
        replayed += r;
        failures.extend(differ.into_iter().chain(f));
    }
    println!("{goals} goals compared; replayed {replayed} secp256k1 attacks");
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(goals >= 180, "only {goals} goals compared");
}

#[test]
fn a_corrupted_trace_does_not_replay() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/goals/bad_nonce_reuse.mb"
    );
    let proto = parse_str(&std::fs::read_to_string(path).unwrap()).unwrap();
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
