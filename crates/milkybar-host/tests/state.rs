#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::BTreeMap;

use milkybar_core::attack::{AttackClaim, AttackTrace};
use milkybar_core::group::{Fq, GroupId};
use milkybar_core::runtime::{self, Replay, ReplayReport};
use milkybar_core::term::Value;
use milkybar_host::{
    Delivery, HonestNetwork, Host, Network, RngDraws, Run, SplitMix64, TraceDraws,
};
use milkybar_proto::drive::Abort;
use milkybar_proto::{AssertKind, Generated};
use milkybar_vm::Profile;
use rand_core::RngCore;
use replay::{Frontend, on_both};

fn src(check: &str) -> String {
    server(&format!("{check} set last = seq;"))
}

fn server(block: &str) -> String {
    format!(
        "protocol Seq {{
    group G = Ristretto255;
    role Client {{ secret x = random(Scalar); public X = x * G; state public seq: Counter = 0; }}
    role Server {{ knows Client.X; state public last: Counter = 0; }}
    step send {{
        Client {{
            set seq = seq + 1;
            nonce r = random(Scalar);
            let R = r * G;
            let s = r + hash_scalar(\"seq\", X, R, seq) * x;
        }}
        Client -> Server: seq; Client -> Server: R; Client -> Server: s;
        Server {{ assert s * G == R + hash_scalar(\"seq\", X, R, seq) * X; {block} }}
    }}
    verify Server {{ assert last == seq; }}
}}"
    )
}

struct Replayer<'a> {
    g: &'a Generated,
    replaying: bool,
    first: BTreeMap<usize, Vec<u8>>,
}

impl Network for Replayer<'_> {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery {
        assert!(self.g.messages[message].from == "Client");
        if session == 0 {
            self.first.insert(message, sent.to_vec());
        }
        match (self.replaying && session == 1, self.first.get(&message)) {
            (true, Some(old)) => Delivery::Deliver(old.clone()),
            _ => Delivery::Deliver(sent.to_vec()),
        }
    }
}

fn both(
    frontend: Frontend,
    src: &str,
    n: usize,
    replaying: bool,
) -> (ReplayReport, Run, Generated) {
    let root = frontend.read(src).unwrap();
    let proto = root.protocol();
    let mut rng = SplitMix64(7);
    let mut scalar = || {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        Value::Scalar(Fq::from_wide(GroupId::Ristretto255, &wide))
    };
    let labels = ["Client.x".to_string()]
        .into_iter()
        .chain((0..n).map(|s| format!("Client.r#{s}")));
    let draws: Vec<(String, Value)> = labels.map(|l| (l, scalar())).collect();
    let plan = |deliveries| Replay {
        sessions: n,
        draws: draws.clone(),
        deliveries,
    };
    let honest = runtime::replay(proto, &plan(BTreeMap::new())).unwrap();
    let report = match replaying {
        true => {
            let first = honest.wire[..3].iter().enumerate();
            let forced = first.map(|(k, w)| (3 + k, Some(w.sent.clone()))).collect();
            runtime::replay(proto, &plan(forced)).unwrap()
        }
        false => honest,
    };

    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = n;
    let trace = AttackTrace {
        sessions: n,
        draws,
        wires: Vec::new(),
        claim: AttackClaim::SoundnessForged {
            verifier: "Server".into(),
            session: 1,
        },
    };
    let mut net = Replayer {
        g: &g,
        replaying,
        first: BTreeMap::new(),
    };
    let run = host
        .run(&mut TraceDraws::new(&trace), &mut net)
        .unwrap_or_else(|u| panic!("{u}"));
    (report, run, g)
}

fn accepts(frontend: Frontend, src: &str, replaying: bool) -> [bool; 2] {
    let (report, run, g) = both(frontend, src, 2, replaying);
    let server = g.roles.iter().position(|r| r.name == "Server").unwrap();
    let ours = [0, 1].map(|s| report.accepted[s].contains("Server"));
    let vm = [0, 1].map(|s| run.sessions[s].accepted[server]);
    assert_eq!(ours, vm, "runtime and VM disagree");
    ours
}

fn shape(run: &Run) -> String {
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
    format!("{sessions:?}")
}

fn told(name: &str, [legacy, unified]: [String; 2]) {
    println!("PROBE {name} same={}", legacy == unified);
    if legacy != unified {
        println!("PROBE legacy {legacy}\nPROBE unified {unified}");
    }
}

#[test]
fn probe() {
    let checked = src("assert seq > last;");
    let over = checked.replace("seq: Counter = 0;", "seq: Counter = 18446744073709551614;");
    let kept = server("let before = last; set last = seq; assert seq != 2;");
    for (name, src, n, replaying) in [
        ("honest", &checked, 2, false),
        ("replayed", &checked, 2, true),
        ("unchecked", &src(""), 2, true),
        ("kept", &kept, 3, false),
        ("overflow", &over, 2, false),
    ] {
        let found = [Frontend::Legacy, Frontend::Unified].map(|frontend| {
            let (r, run, _) = both(frontend, src, n, replaying);
            let wire: Vec<_> = r.wire.iter().map(|w| format!("{} {:?}", w.var, w.sent)).collect();
            format!("{:?} {:?} {:?} {wire:?} {}", r.longterm, r.sessions, r.accepted, shape(&run))
        });
        told(name, found);
    }
    let ratchet = include_str!("../../../examples/state/ratchet.mb");
    let toggle = "protocol Toggle {
    group G = Secp256k1 encoding sec1_compressed hash sha256;
    role A { state public P: Point = G; state public Q: Point = G - G; }
    role B { public ready = true; }
    step swap { A { let old = P; set P = Q; set Q = old; } }
    verify A { assert P != Q; }
}";
    let carry = "protocol Carry { group G = Ristretto255;
             role A { public X = G; public E0 = 2 * G; public E1 = 3 * G; } role B { public ready = true; }
             step s { A { let y = true; } A -> B: y; } verify B { assert y; } }";
    for (name, src) in [("ratchet", ratchet), ("toggle", toggle), ("carry", carry)] {
        let found =
            [Frontend::Legacy, Frontend::Unified].map(|f| shape(&honest(f, src, 3).0));
        told(name, found);
    }
}

#[test]
fn the_counter_persists_across_sessions() {
    on_both(|frontend| {
        let (report, run, g) = both(frontend, &src("assert seq > last;"), 2, false);
        for s in 0..2 {
            let seq = Value::Counter(s as u64 + 1);
            assert_eq!(report.sessions[s]["Client"]["seq"], seq);
            assert_eq!(report.sessions[s]["Server"]["last"], seq);
            let m = g.messages.iter().position(|m| m.var == "seq").unwrap();
            let sent = run.sessions[s].sent[m].as_deref().unwrap();
            assert_eq!(sent, (s as u64 + 1).to_be_bytes());
        }
    });
}

#[test]
fn a_replayed_counter_is_rejected_with_the_check() {
    on_both(|frontend| {
        let checked = src("assert seq > last;");
        assert_eq!(accepts(frontend, &checked, false), [true, true]);
        assert_eq!(accepts(frontend, &checked, true), [true, false]);
    });
}

#[test]
fn a_replayed_counter_is_accepted_without_the_check() {
    on_both(|frontend| assert_eq!(accepts(frontend, &src(""), true), [true, true]));
}

#[test]
fn an_aborted_entry_stores_nothing() {
    on_both(an_aborted_entry_keeps_the_state);
}

fn an_aborted_entry_keeps_the_state(frontend: Frontend) {
    let src = server("let before = last; set last = seq; assert seq != 2;");
    let (report, run, g) = both(frontend, &src, 3, false);
    let server = g.roles.iter().position(|r| r.name == "Server").unwrap();
    let field = |s: usize, var: &str| {
        let v = g.roles[server]
            .state
            .iter()
            .find(|v| v.name == var)
            .unwrap();
        let state = run.sessions[s].states[server].as_deref().unwrap();
        u64::from_be_bytes(state[v.offset..v.offset + 8].try_into().unwrap())
    };
    let before: Vec<Value> = (0..3)
        .map(|s| report.sessions[s]["Server"]["before"].clone())
        .collect();
    assert_eq!(before, [0, 1, 1].map(Value::Counter));
    assert_eq!([0, 2].map(|s| field(s, "before")), [0, 1]);
    assert_eq!(
        [0, 2].map(|s| report.accepted[s].contains("Server")),
        [true, true]
    );
    assert!(!report.accepted[1].contains("Server") && !run.sessions[1].accepted[server]);
}

#[test]
fn a_counter_overflow_is_a_rejection_on_both() {
    on_both(a_counter_overflow_is_a_rejection);
}

fn a_counter_overflow_is_a_rejection(frontend: Frontend) {
    let src = src("assert seq > last;").replace(
        "state public seq: Counter = 0;",
        "state public seq: Counter = 18446744073709551614;",
    );
    let (report, run, g) = both(frontend, &src, 2, false);
    let client = g.roles.iter().position(|r| r.name == "Client").unwrap();
    let seq = g.messages.iter().position(|m| m.var == "seq").unwrap();
    assert_eq!(run.sessions[0].aborted, [None, None]);
    assert_eq!(run.sessions[0].sent[seq].as_deref(), Some(&[255; 8][..]));
    assert_eq!(run.sessions[1].sent[seq], None);
    assert!(report.accepted[0].contains("Server") && run.sessions[0].accepted[1 - client]);
    assert!(report.accepted[1].is_empty() && !run.sessions[1].accepted[1 - client]);
    let Some(Abort::Rejected(site)) = &run.sessions[1].aborted[client] else {
        panic!("{:?}", run.sessions[1].aborted)
    };
    assert_eq!(
        (site.entry.as_str(), site.kind, site.secret),
        ("Client_step_send_0", AssertKind::Protocol, false)
    );
    assert_eq!(&src[site.span.start..site.span.end], "seq + 1");
}

#[test]
fn a_trap_beside_an_increment_is_unknown() {
    let src = src("").replace("let R = r * G;", "let R = r * G; let t = inv(r - r);");
    on_both(|frontend| {
        let profile = Profile::default_profile();
        let (g, artifacts) = frontend.read(&src).unwrap().lower(&profile).unwrap();
        let unknown = Host::new(&g, &artifacts, profile)
            .run(&mut RngDraws(&mut SplitMix64(7)), &mut HonestNetwork)
            .unwrap_err();
        assert_eq!(unknown.symbol, "Client_step_send_0", "{unknown}");
        assert!(unknown.reason.starts_with("Trap"), "{unknown}");
    });
}

#[test]
fn a_secret_ratchet_moves_on_the_vm_as_in_the_runtime() {
    on_both(a_secret_ratchet_moves);
}

fn a_secret_ratchet_moves(frontend: Frontend) {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/state/ratchet.mb"
    );
    let root = (frontend.read(&std::fs::read_to_string(path).unwrap())).unwrap();
    let draws = vec![("Alice.seed".to_string(), Value::Bytes(vec![7; 32]))];
    let n = 3;
    let report = runtime::replay(
        root.protocol(),
        &Replay {
            sessions: n,
            draws: draws.clone(),
            deliveries: BTreeMap::new(),
        },
    )
    .unwrap();
    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = n;
    let trace = AttackTrace {
        sessions: n,
        draws,
        wires: Vec::new(),
        claim: AttackClaim::SoundnessForged {
            verifier: "Bob".into(),
            session: 0,
        },
    };
    let run = host
        .run(
            &mut TraceDraws::new(&trace),
            &mut milkybar_host::HonestNetwork,
        )
        .unwrap_or_else(|u| panic!("{u}"));
    let tag = g.messages.iter().position(|m| m.var == "tag").unwrap();
    let ours: Vec<Value> = (report.wire.iter().filter(|w| w.var == "tag"))
        .map(|w| w.sent.clone())
        .collect();
    let vm: Vec<Value> = (0..n)
        .map(|s| Value::Bytes(run.sessions[s].sent[tag].clone().unwrap()))
        .collect();
    assert_eq!(ours, vm);
    assert!(
        ours[0] != ours[1] && ours[1] != ours[2],
        "each session uses the next key"
    );
}

fn honest(frontend: Frontend, src: &str, sessions: usize) -> (Run, Generated) {
    let profile = Profile::default_profile();
    let (g, artifacts) = frontend.read(src).unwrap().lower(&profile).unwrap();
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = sessions;
    let run = host
        .run(
            &mut RngDraws(&mut SplitMix64(7)),
            &mut milkybar_host::HonestNetwork,
        )
        .unwrap_or_else(|u| panic!("{u}"));
    (run, g)
}

#[test]
fn an_overwritten_point_replaces_its_identity_flag() {
    on_both(an_overwritten_point_replaces_its_flag);
}

fn an_overwritten_point_replaces_its_flag(frontend: Frontend) {
    let src = "protocol Toggle {
    group G = Secp256k1 encoding sec1_compressed hash sha256;
    role A { state public P: Point = G; state public Q: Point = G - G; }
    role B { public ready = true; }
    step swap { A { let old = P; set P = Q; set Q = old; } }
    verify A { assert P != Q; }
}";
    let (run, g) = honest(frontend, src, 3);
    let fields = &g.roles[0].state;
    let field = |state: &[u8], name: &str| {
        let v = fields.iter().find(|v| v.name == name).unwrap();
        state[v.offset..v.offset + 65].to_vec()
    };
    let setup = run.setup.states[0].as_deref().unwrap();
    let (point, identity) = (field(setup, "P"), field(setup, "Q"));
    assert_eq!((point[64], identity[64]), (0, 1));
    for (s, session) in run.sessions.iter().enumerate() {
        let state = session.states[0].as_deref().unwrap();
        let expected = if s % 2 == 0 {
            [&identity, &point]
        } else {
            [&point, &identity]
        };
        assert_eq!([&field(state, "P"), &field(state, "Q")], expected, "{s}");
        assert!(session.accepted[0], "{s}");
    }
}

#[test]
fn carried_state_costs_an_entry_only_a_copy() {
    on_both(carried_state_costs_only_a_copy);
}

fn carried_state_costs_only_a_copy(frontend: Frontend) {
    let step = |extra: usize| {
        let carried: String = (0..extra)
            .map(|i| format!("public E{i} = {} * G;", i + 2))
            .collect();
        let src = format!(
            "protocol Carry {{ group G = Ristretto255;
             role A {{ public X = G; {carried} }} role B {{ public ready = true; }}
             step s {{ A {{ let y = true; }} A -> B: y; }} verify B {{ assert y; }} }}"
        );
        let (run, g) = honest(frontend, &src, 1);
        let gas = run.step(Some(0), "A_step_s_0").unwrap().gas();
        let state = run.sessions[0].states[0].as_deref().unwrap();
        let setup = run.setup.states[0].as_deref().unwrap();
        let y = g.roles[0].state.iter().find(|v| v.name == "y").unwrap();
        assert_eq!(state[..y.offset], setup[..y.offset]);
        assert_eq!(state[y.offset], 1);
        (gas, g.roles[0].state_len as u64)
    };
    let ((small, short), (large, long)) = (step(0), step(4));
    let per_byte = (large - small) / (long - short);
    assert!(per_byte < 400, "{per_byte} gas per carried byte");
}
