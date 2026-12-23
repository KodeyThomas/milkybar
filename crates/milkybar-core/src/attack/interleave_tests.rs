use std::collections::BTreeSet;

use curve25519_dalek::Scalar;
use rand_core::OsRng;

use super::Verdict;
use super::goals::check_agreement;
use super::schedule::{self, Event};
use super::sim::{Opt, interleaved_options, simulate_on};
use super::tests::{is_holds, run_src, verdict};

const DUAL: &str = include_str!("../../../../examples/corpus/interleaving_dual_confirmation.mb");

const RELAY: &str = r#"protocol Relay {
    group G = Ristretto255;
    role Alice { secret a = random(Scalar); public A = a * G; knows Bob.B; }
    role Bob { secret b = random(Scalar); public B = b * G; knows Alice.A; }
    step challenge { Bob { let c = random(Scalar); } Bob -> Alice: c; }
    step respond { Alice { let t = hash("t", c, a * B); } reveal Alice -> Bob: t; }
    verify Bob { assert t == hash("t", c, b * A); }
    threat { sessions Alice = 2, Bob = 2; interleave; }
    goal agreement Bob accepts with Alice on { c, t };
}"#;

const TAGGED: &str = r#"protocol Tagged {
    group G = Ristretto255;
    role Alice { secret a = random(Scalar); public A = a * G; knows Bob.B; }
    role Bob { secret b = random(Scalar); public B = b * G; knows Alice.A; }
    step send {
        Alice { let x = random(Scalar); let t = hash("t", x, a * B); }
        reveal Alice -> Bob: x, t;
    }
    verify Bob { assert t == hash("t", x, b * A); }
    threat { sessions Alice = 2, Bob = 2; interleave; }
    goal agreement Bob accepts with Alice on { x, t };
}"#;

fn interleave(src: &str) -> String {
    src.replacen("threat {", "threat { interleave;", 1)
}

#[test]
fn interleaving_finds_the_dual_confirmation_splice() {
    let r = run_src(&interleave(DUAL));
    let Verdict::Violated { attack_trace, .. } = verdict(&r, "agreement") else {
        panic!("{:?}", verdict(&r, "agreement"))
    };
    assert!(attack_trace.wires.iter().any(|w| matches!(
        w.action,
        super::WireAction::Replay { from_session } if from_session > w.session
    )));
}

#[test]
fn interleaving_never_keeps_an_agreement_holds() {
    let src = include_str!("../../../../examples/corpus/replay_fs_verifier_nonce_ok.mb");
    assert!(is_holds(verdict(&run_src(src), "agreement")));
    match verdict(&run_src(&interleave(src)), "agreement") {
        Verdict::Unknown(m) => assert!(m.contains("sequential schedule only"), "{m}"),
        v => panic!("{v:?}"),
    }
}

#[test]
fn interleave_is_inert_without_a_second_active_session() {
    for src in [
        RELAY.replace("Alice = 2, Bob = 2", "Alice = 1, Bob = 1"),
        RELAY.replace("interleave;", "network passive; interleave;"),
    ] {
        let a = run_src(&src);
        let b = run_src(&src.replace(" interleave;", ""));
        let show = |r: &super::AttackReport| {
            r.results
                .iter()
                .map(|g| format!("{:?}", std::mem::discriminant(&g.verdict)))
                .collect::<Vec<_>>()
        };
        assert_eq!(show(&a), show(&b));
        assert_eq!(a.configs, b.configs);
    }
}

#[test]
fn backward_copies_schedule_sequentially() {
    let proto = crate::inputs::saved_tree(RELAY).unwrap();
    let seq = schedule::sequential(&proto, 3);
    assert_eq!(
        schedule::interleaved(&proto, 3, |_| None),
        Some(seq.clone())
    );
    let back = |k: usize| (k >= 4).then_some(k - 4);
    assert_eq!(schedule::interleaved(&proto, 3, back), Some(seq));
}

#[test]
fn a_forward_copy_waits_for_its_send() {
    let proto = crate::inputs::saved_tree(RELAY).unwrap();
    let order = schedule::interleaved(&proto, 2, |k| (k == 0).then_some(2)).unwrap();
    let at = |e: Event| order.iter().position(|x| *x == e).unwrap();
    let send1 = order
        .iter()
        .position(|e| matches!(e, Event::Send { slot: 2, .. }))
        .unwrap();
    assert!(send1 < at(Event::Deliver { slot: 0 }));
}

#[test]
fn a_delivery_without_its_send_is_an_error() {
    let proto = crate::inputs::saved_tree(RELAY).unwrap();
    let events = [Event::Deliver { slot: 0 }];
    let err = simulate_on::<_, Scalar>(&proto, &mut OsRng, 1, &[], None, None, &events)
        .err()
        .expect("error");
    assert!(err.to_string().contains("nothing in flight"), "{err}");
}

type Outcome = (Vec<BTreeSet<String>>, bool);

fn outcome(proto: &crate::ast::Protocol, config: &[Opt<Scalar>], events: &[Event]) -> Outcome {
    let mut rng = OsRng;
    let run = simulate_on(proto, &mut rng, 2, config, None, None, events).expect("run");
    let names = proto.goals.iter().find_map(|g| match &g.kind {
        crate::ast::GoalKind::Agreement { vars, .. } => {
            Some(vars.iter().map(|v| v.name.clone()).collect::<Vec<_>>())
        }
        _ => None,
    });
    let violated = check_agreement(&run, "Bob", "Alice", &names.unwrap(), true).is_some();
    (run.accepted, violated)
}

fn shuffles(a: &[Vec<Event>], b: &[Vec<Event>], cur: &mut Vec<Event>, out: &mut Vec<Vec<Event>>) {
    if a.is_empty() && b.is_empty() {
        out.push(cur.clone());
    }
    let n = cur.len();
    if let Some((head, rest)) = a.split_first() {
        cur.extend(head);
        shuffles(rest, b, cur, out);
        cur.truncate(n);
    }
    if let Some((head, rest)) = b.split_first() {
        cur.extend(head);
        shuffles(a, rest, cur, out);
        cur.truncate(n);
    }
}

fn differential(src: &str, every_config_shuffles: bool) -> usize {
    let proto = crate::inputs::saved_tree(src).unwrap();
    let mut units: Vec<Vec<Event>> = Vec::new();
    let mut cur = Vec::new();
    for e in schedule::sequential(&proto, 2) {
        cur.push(e);
        if !matches!(e, Event::Step { .. }) {
            units.push(std::mem::take(&mut cur));
        }
    }
    let (first, second) = units.split_at(units.len() / 2);
    let mut all = Vec::new();
    shuffles(first, second, &mut Vec::new(), &mut all);
    let slots = super::sim::send_slots(&proto).len();
    let menus: Vec<Vec<Opt<Scalar>>> = (0..2 * slots)
        .map(|k| interleaved_options(k / slots, 2)[..2].to_vec())
        .collect();
    let mut violations = 0;
    for idx in 0..1usize << (2 * slots) {
        let config: Vec<Opt<Scalar>> = (0..2 * slots)
            .map(|k| menus[k][(idx >> k) & 1].clone())
            .collect();
        let source = |k: usize| match config[k] {
            Opt::Replay(j) => Some(j * slots + k % slots),
            _ => None,
        };
        let reduced = schedule::interleaved(&proto, 2, source).expect("schedule");
        let expected = outcome(&proto, &config, &reduced);
        violations += usize::from(expected.1);
        let mut realised = 0;
        for order in &all {
            let sent_before = |slot: usize, at: usize| {
                order[..at]
                    .iter()
                    .any(|e| matches!(e, Event::Send { slot: s, .. } if *s == slot))
            };
            let realises = order.iter().enumerate().all(|(at, e)| match e {
                Event::Deliver { slot } => source(*slot).is_none_or(|src| sent_before(src, at)),
                _ => true,
            });
            if realises {
                realised += 1;
                assert_eq!(
                    outcome(&proto, &config, order),
                    expected,
                    "{config:?} {order:?}"
                );
            }
        }
        assert!(!every_config_shuffles || realised > 0, "{config:?}");
    }
    violations
}

#[test]
fn reduction_matches_every_interleaving_of_a_challenge_response() {
    differential(RELAY, true);
}

#[test]
fn reduction_matches_every_interleaving_of_two_sends() {
    assert!(differential(TAGGED, false) > 0);
}

#[test]
fn a_declared_count_rejection_keeps_searching() {
    let src = include_str!("../../../../examples/heldout/q11_no_nonce_auth.mb");
    assert!(matches!(
        verdict(&run_src(&interleave(src)), "agreement"),
        Verdict::Violated { .. }
    ));
}
