//! A role that stops in one session takes none of its later draws, as `runtime::replay`
//! evaluates no binding of a stopped role: the next session still sees the runtime's values.

use std::collections::BTreeMap;

use milkybar_core::attack::{AttackClaim, AttackTrace};
use milkybar_core::group::{Fq, GroupId};
use milkybar_core::runtime::{Replay, replay};
use milkybar_core::term::Value;
use milkybar_host::{Delivery, Host, Network, SplitMix64, TraceDraws};
use milkybar_proto::drive::Abort;
use milkybar_proto::{Channel, Generated, artifact};
use milkybar_vm::Profile;
use rand_core::RngCore;

const SRC: &str = "protocol T {
    group G = Ristretto255;
    role A { secret x = random(Scalar); public X = x * G; }
    role B { knows A.X; }
    step one {
        A { let k = random(Scalar); let R = k * G; let s = k + x; }
        A -> B: R, s;
        B { assert s * G == R + X; let n = random(Scalar); }
        B -> A: n;
    }
    step two {
        A { let t = random(Scalar); let u = t + n; }
        A -> B: u;
    }
}";

/// Delivers `s` in session 0 as the scalar 7; everything else as sent.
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
    let proto = milkybar_core::parser::parse_str(SRC).unwrap();
    let mut rng = SplitMix64(3);
    let mut scalar = || {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        Value::Scalar(Fq::from_wide(GroupId::Ristretto255, &wide))
    };
    // Every draw but `B.n#0`: B stops at its assert in session 0, before drawing `n`.
    let labels = ["A.x", "A.k#0", "A.t#0", "A.k#1", "B.n#1", "A.t#1"];
    let draws: Vec<(String, Value)> = labels.iter().map(|l| (l.to_string(), scalar())).collect();
    let forged = Value::Scalar(Fq::from_u64(GroupId::Ristretto255, 7));
    let report = replay(
        &proto,
        &Replay {
            sessions: 2,
            draws: draws.clone(),
            deliveries: BTreeMap::from([(1, Some(forged))]),
        },
    )
    .unwrap();

    let g = milkybar_proto::generate(&proto).unwrap();
    let profile = Profile::default_profile();
    let artifacts = artifact::lower(&g, &profile).unwrap();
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
    // Session 1 sends R, s, n, u: the last four messages the replay put on the wire.
    let mut wire: Vec<(usize, usize)> = (g.messages.iter().enumerate())
        .filter_map(|(i, m)| match m.channel {
            Channel::Wire { wire, .. } => Some((wire, i)),
            Channel::Known => None,
        })
        .collect();
    wire.sort();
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
}
