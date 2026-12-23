#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::BTreeMap;

use milkybar_core::attack::{AttackClaim, AttackTrace};
use milkybar_core::group::{Fq, GroupId};
use milkybar_core::runtime::{self, Replay};
use milkybar_core::term::Value;
use milkybar_host::{Delivery, Host, Network, SplitMix64, TraceDraws};
use milkybar_proto::drive::Abort;
use milkybar_proto::{Channel, Generated};
use milkybar_vm::Profile;
use rand_core::RngCore;
use replay::{Frontend, on_both};

const SRC: &str = "protocol T {
    group G = Ristretto255;
    role A { secret x = random(Scalar); public X = x * G; }
    role B { knows A.X; }
    step one {
        A { let k = random(Scalar); let R = k * G; let s = k + x; }
        A -> B: R; A -> B: s;
        B { assert s * G == R + X; let n = random(Scalar); }
        B -> A: n;
    }
    step two {
        A { let t = random(Scalar); let u = t + n; }
        A -> B: u;
    }
}";

struct Forge<'a>(&'a Generated);

impl Network for Forge<'_> {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery {
        match session == 0 && self.0.messages[message].var == "s" {
            true => Delivery::Deliver(Fq::from_u64(GroupId::Ristretto255, 7).to_bytes().to_vec()),
            false => Delivery::Deliver(sent.to_vec()),
        }
    }
}

#[test]
fn a_stopped_role_takes_no_later_draws() {
    on_both(a_stopped_role_draws_nothing);
}

#[test]
fn probe() {
    use milkybar_host::Run;
    let shape = |(report, run): (runtime::ReplayReport, Run)| {
        let sessions: Vec<_> = (run.sessions.iter())
            .map(|s| {
                let ends: Vec<_> = (s.aborted.iter())
                    .map(|end| match end {
                        Some(Abort::Rejected(at)) => format!("{} {:?}", at.entry, at.kind),
                        other => format!("{other:?}"),
                    })
                    .collect();
                format!("{:?} {:?} {:?} {:?} {ends:?}", s.states, s.sent, s.delivered, s.accepted)
            })
            .collect();
        format!("{:?} {:?} {:?} {sessions:?}", report.longterm, report.sessions, report.accepted)
    };
    let legacy = shape(a_stopped_role_gives(Frontend::Legacy));
    let unified = shape(a_stopped_role_gives(Frontend::Unified));
    println!("PROBE aborted same={}", legacy == unified);
    if legacy != unified {
        println!("PROBE legacy {legacy}\nPROBE unified {unified}");
    }
}

fn a_stopped_role_draws_nothing(frontend: Frontend) {
    a_stopped_role_gives(frontend);
}

fn a_stopped_role_gives(frontend: Frontend) -> (runtime::ReplayReport, milkybar_host::Run) {
    let root = frontend.read(SRC).unwrap();
    let mut rng = SplitMix64(3);
    let mut scalar = || {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        Value::Scalar(Fq::from_wide(GroupId::Ristretto255, &wide))
    };
    let labels = ["A.x", "A.k#0", "A.t#0", "A.k#1", "B.n#1", "A.t#1"];
    let draws: Vec<(String, Value)> = labels.iter().map(|l| (l.to_string(), scalar())).collect();
    let forged = Value::Scalar(Fq::from_u64(GroupId::Ristretto255, 7));
    let report = runtime::replay(
        root.protocol(),
        &Replay {
            sessions: 2,
            draws: draws.clone(),
            deliveries: BTreeMap::from([(1, Some(forged))]),
        },
    )
    .unwrap();

    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = 2;
    let trace = AttackTrace {
        sessions: 2,
        draws,
        wires: Vec::new(),
        claim: AttackClaim::SoundnessForged {
            verifier: "B".into(),
            session: 0,
        },
    };
    let run = host
        .run(&mut TraceDraws::new(&trace), &mut Forge(&g))
        .unwrap_or_else(|u| panic!("{u}"));

    let role = |name: &str| g.roles.iter().position(|r| r.name == name).unwrap();
    let first = &run.sessions[0];
    assert!(matches!(first.aborted[role("B")], Some(Abort::Rejected(_))));
    assert!(matches!(first.aborted[role("A")], Some(Abort::Blocked(_))));
    let mut wire: Vec<(usize, usize)> = (g.messages.iter().enumerate())
        .filter_map(|(i, m)| match m.channel {
            Channel::Wire { wire, .. } => Some((wire, i)),
            Channel::Known => None,
        })
        .collect();
    wire.sort_unstable();
    let theirs = &report.wire[report.wire.len() - wire.len()..];
    for ((_, i), w) in wire.iter().zip(theirs) {
        let ours = run.sessions[1].sent[*i].as_deref().unwrap();
        let expected = match &w.sent {
            Value::Scalar(s) => s.to_bytes().to_vec(),
            Value::Point(p) => p.encode().unwrap(),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(ours, &expected[..], "session 1 `{}`", w.var);
    }
    assert!(run.sessions[1].aborted.iter().all(Option::is_none));
    (report, run)
}
