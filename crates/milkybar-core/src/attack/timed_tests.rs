use std::collections::BTreeSet;

use curve25519_dalek::scalar::Scalar;
use rand_core::{OsRng, RngCore};

use super::algebra::Sym;
use super::budget::WorkBudget;
use super::know::{KnowledgeSpec, build_knowledge_until};
use super::sim::{Opt, RunData, options_for, send_slots, simulate};
use super::tests::{is_attack, is_holds, run_file, run_src, verdict};
use super::timed::{self, Grant};
use super::{AttackOptions, Verdict, attack};
use crate::ast::Protocol;
use crate::inputs::saved_tree;

fn parse(src: &str) -> Protocol {
    saved_tree(src).expect("parse")
}

fn values<'r, R: RngCore + rand_core::CryptoRng>(
    run: &'r RunData<'_, R, Scalar>,
) -> Vec<&'r Sym<Scalar>> {
    let wires = run
        .wires
        .iter()
        .flat_map(|w| [&w.sent.sym, &w.delivered.sym]);
    let longterm = run
        .longterm
        .values()
        .flat_map(|e| e.values().map(|d| &d.sym));
    let sessions = run
        .envs
        .iter()
        .flat_map(|s| s.values().flat_map(|e| e.values().map(|d| &d.sym)));
    wires.chain(longterm).chain(sessions).collect()
}

fn derived<R: RngCore + rand_core::CryptoRng>(
    run: &RunData<'_, R, Scalar>,
    spec: &KnowledgeSpec<'_>,
    before: Option<usize>,
    syms: &[&Sym<Scalar>],
) -> Vec<bool> {
    let know = build_knowledge_until(run, spec, before, WorkBudget::unlimited());
    assert!(!know.is_truncated());
    syms.iter().map(|s| know.derivable(s)).collect()
}

/// The step and the values, such as `Alice.a`, that each goal gives the attacker.
fn compromised(path: &str) -> Vec<Option<(Option<String>, Vec<String>)>> {
    let results = run_file(path).results.into_iter();
    let given = results.map(|r| {
        r.compromised.map(|c| {
            let values = c.values.iter().map(|(role, name)| format!("{role}.{name}"));
            (c.after_step, values.collect())
        })
    });
    given.collect()
}

#[test]
fn a_goal_tells_what_it_gives_the_attacker_and_when() {
    let after = |step: Option<&str>, values: &[&str]| {
        let values = values.iter().map(ToString::to_string).collect();
        Some((step.map(String::from), values))
    };
    assert_eq!(
        compromised("goals/diffie_hellman"),
        [None, after(None, &["Alice.a", "Bob.b"])]
    );
    let forward = [
        "Alice.SA", "Alice.SB", "Alice.sa", "Bob.SA", "Bob.SB", "Bob.sb",
    ];
    assert_eq!(
        compromised("timed/forward_secrecy"),
        [
            None,
            after(Some("exchange"), &forward),
            after(Some("exchange"), &forward)
        ]
    );
    let healing = after(Some("old"), &["Alice.SB", "Alice.X1", "Alice.x1"]);
    assert_eq!(compromised("timed/healing"), [healing.clone(), healing]);
}

fn every_grant(proto: &Protocol) -> Vec<Grant> {
    let mut out = Vec::new();
    for step in 0..proto.steps.len() {
        for r in &proto.roles {
            out.push(timed::corruption(proto, &r.name.name, step).0);
            for it in &r.items {
                if let crate::ast::RoleItem::Binding(b) = it {
                    out.push(timed::leak(proto, &r.name.name, &b.name.name, step));
                }
            }
        }
    }
    out
}

const SOURCES: [&str; 5] = [
    "timed/forward_secrecy",
    "timed/healing",
    "timed/corrupt_after",
    "goals/diffie_hellman",
    "goals/schnorr",
];

#[test]
fn knowledge_is_monotone_in_time() {
    let mut rng = OsRng;
    for name in SOURCES {
        let path = format!("{}/../../examples/{name}.mb", env!("CARGO_MANIFEST_DIR"));
        let proto = parse(&std::fs::read_to_string(path).unwrap());
        let grants = every_grant(&proto);
        let none = BTreeSet::new();
        let spec = KnowledgeSpec {
            corrupt: &none,
            leaks: &[],
            forward: false,
            timed: &grants,
        };
        let slots = send_slots(&proto).len();
        for round in 0..4 {
            let config: Vec<Opt<Scalar>> = (0..slots)
                .map(|_| {
                    let opts = options_for(0, false);
                    match round {
                        0 => Opt::Honest,
                        _ => opts[(rng.next_u64() as usize) % opts.len()].clone(),
                    }
                })
                .collect();
            let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &config, None, None).unwrap();
            let syms = values(&run);
            let end = derived(&run, &spec, None, &syms);
            let mut prev = vec![false; syms.len()];
            for t in 0..=slots + 1 {
                let now = derived(&run, &spec, Some(t), &syms);
                for (i, s) in syms.iter().enumerate() {
                    assert!(
                        !prev[i] || now[i],
                        "{name}: {s:?} lost between {t} and its predecessor"
                    );
                    assert!(
                        !now[i] || end[i],
                        "{name}: {s:?} known before {t} but not untimed"
                    );
                }
                prev = now;
            }
        }
    }
}

#[test]
fn a_timed_leak_arrives_at_its_slot() {
    let proto = parse(
        r"protocol L {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            role B {}
            step s0 { A { let m = random(Scalar); } A -> B: m; }
            step s1 { A { let n = random(Scalar); } A -> B: n; }
        }",
    );
    let mut rng = OsRng;
    let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &[], None, None).unwrap();
    let grants = [timed::leak(&proto, "A", "x", 0)];
    assert_eq!(grants[0].at, 1);
    let none = BTreeSet::new();
    let spec = KnowledgeSpec {
        corrupt: &none,
        leaks: &[],
        forward: false,
        timed: &grants,
    };
    let x = &run.longterm["A"]["x"].sym;
    let at = |before| derived(&run, &spec, before, &[x])[0];
    assert!(!at(Some(1)), "the leak is not usable before step s0 ends");
    assert!(at(Some(2)), "the delivery at slot 1 may use it");
    assert!(at(None));
}

#[test]
fn corruption_at_the_end_equals_untimed_corruption() {
    let mut rng = OsRng;
    for name in SOURCES {
        let path = format!("{}/../../examples/{name}.mb", env!("CARGO_MANIFEST_DIR"));
        let proto = parse(&std::fs::read_to_string(path).unwrap());
        let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &[], None, None).unwrap();
        let syms = values(&run);
        let last = proto.steps.len() - 1;
        for r in &proto.roles {
            let role = r.name.name.clone();
            let (grant, exact) = timed::corruption(&proto, &role, last);
            assert!(exact, "{name}: nothing is bound after the last step");
            let (none, one) = (BTreeSet::new(), BTreeSet::from([role.clone()]));
            let grants = [grant];
            let timed_spec = KnowledgeSpec {
                corrupt: &none,
                leaks: &[],
                forward: false,
                timed: &grants,
            };
            let untimed = KnowledgeSpec {
                corrupt: &one,
                leaks: &[],
                forward: false,
                timed: &[],
            };
            assert_eq!(
                derived(&run, &timed_spec, None, &syms),
                derived(&run, &untimed, None, &syms),
                "{name}: corrupting {role} after the last step"
            );
        }
    }
}

#[test]
fn held_state_is_what_is_bound_by_the_step() {
    let proto = parse(
        r"protocol H {
            group G = Ristretto255;
            role A { secret s = random(Scalar); }
            role B {}
            step s0 { A { let x = random(Scalar); let r = x; } B { let m = random(Scalar); } B -> A: m; }
            step s1 { A { let y = random(Scalar); let r = y; } }
        }",
    );
    let (held, exact) = timed::held_after(&proto, "A", 0);
    assert_eq!(held, BTreeSet::from(["m".into(), "x".into()]));
    assert!(!exact, "`r` is rebound across s0");
    assert_eq!(
        timed::held_after(&proto, "A", 1),
        (
            BTreeSet::from(["m".into(), "r".into(), "x".into(), "y".into()]),
            true
        )
    );
    assert_eq!(timed::cut(&proto, 0), 1);
    assert!(timed::bound_by(&proto, "A", "s", 0));
    assert!(!timed::bound_by(&proto, "A", "y", 0));
}

#[test]
fn timed_syntax_parses() {
    let p = parse(
        r"protocol P {
            role A { secret x = random(Scalar); }
            role B {}
            step s { A { let k = random(Scalar); } }
            threat { corrupt A, B after step s; corrupt B; }
            goal secrecy A.k forward after step s;
            goal secrecy A.k healing after step s;
            goal secrecy A.k forward;
        }",
    );
    let t = p.threat.as_ref().unwrap();
    assert_eq!(t.corrupt.len(), 1);
    let timed: Vec<_> = t
        .corrupt_after
        .iter()
        .map(|c| (c.role.name.as_str(), c.after_step.name.as_str()))
        .collect();
    assert_eq!(timed, [("A", "s"), ("B", "s")]);
    let modes: Vec<_> = p
        .goals
        .iter()
        .map(|g| match &g.kind {
            crate::ast::GoalKind::Secrecy { forward, timed, .. } => {
                (*forward, timed.as_ref().map(|t| t.healing))
            }
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(
        modes,
        [(true, Some(false)), (false, Some(true)), (true, None)]
    );
    for bad in [
        "goal secrecy A.k after step s;",
        "goal secrecy A.k healing;",
    ] {
        let src = format!(
            "protocol P {{ role A {{}} step s {{ A {{ let k = random(Scalar); }} }} {bad} }}"
        );
        assert!(saved_tree(&src).is_err(), "{bad} must not parse");
    }
}

fn attack_err(src: &str) -> String {
    let proto = parse(src);
    match attack(&proto, &AttackOptions::default(), &mut OsRng) {
        Err(d) => d.message,
        Ok(r) => panic!("expected an error, got {:?}", r.results),
    }
}

#[test]
fn unknown_steps_and_held_healing_targets_are_errors() {
    let base = |extra: &str| {
        format!(
            r"protocol P {{
                group G = Ristretto255;
                role A {{ secret x = random(Scalar); }}
                role B {{}}
                step s0 {{ A {{ let k = random(Scalar); }} A -> B: k; }}
                step s1 {{ A {{ let j = random(Scalar); }} }}
                {extra}
            }}"
        )
    };
    for extra in [
        "threat { corrupt B after step nope; }",
        "threat { leak A.x after step nope; }",
        "goal secrecy A.j forward after step nope;",
    ] {
        assert!(
            attack_err(&base(extra)).contains("unknown step `nope`"),
            "{extra}"
        );
        let diags = crate::analyzer::analyze(&parse(&base(extra)));
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("unknown step `nope`")),
            "check must reject {extra}"
        );
    }
    for held in ["A.k", "A.x"] {
        let msg = attack_err(&base(&format!(
            "goal secrecy {held} healing after step s0;"
        )));
        assert!(msg.contains("already held"), "{held}: {msg}");
    }
}

#[test]
fn forward_secrecy_is_decided_both_ways() {
    let r = run_file("timed/forward_secrecy");
    assert!(is_holds(verdict(
        &r,
        "secrecy Alice.k_eph forward after step exchange"
    )));
    assert!(is_attack(verdict(
        &r,
        "secrecy Alice.k_static forward after step exchange"
    )));
}

#[test]
fn healing_recovers_only_with_fresh_draws() {
    let r = run_file("timed/healing");
    assert!(is_holds(verdict(&r, "secrecy Alice.k_new healing")));
    assert!(is_attack(verdict(&r, "secrecy Alice.k_stale healing")));
}

#[test]
fn timed_corruption_reveals_state_then_and_keeps_later_goals() {
    let r = run_file("timed/corrupt_after");
    assert!(is_attack(verdict(&r, "secrecy Alice.k")));
    assert!(is_holds(verdict(&r, "secrecy Alice.sa")));
    assert!(is_holds(verdict(&r, "secrecy Bob.z")));
    assert!(matches!(verdict(&r, "agreement"), Verdict::Vacuous(_)));
}

#[test]
fn no_holds_while_a_chosen_delivery_follows_the_compromise() {
    let src = |goal: &str, threat: &str| {
        format!(
            r"protocol P {{
                group G = Ristretto255;
                role A {{ secret x = random(Scalar); }}
                role B {{}}
                step s0 {{ A {{ let m = random(Scalar); let t = random(Scalar); }} A -> B: m; }}
                step s1 {{ A {{ let n = random(Scalar); }} A -> B: n; }}
                threat {{ {threat} }}
                goal secrecy A.t{goal};
            }}"
        )
    };
    let only = |goal: &str, threat: &str| run_src(&src(goal, threat)).results[0].verdict.clone();
    assert!(is_holds(&only(" forward", "")));
    assert!(is_holds(&only(" forward after step s1", "")));
    let early = only(" forward after step s0", "");
    assert!(
        matches!(&early, Verdict::Unknown(m) if m.contains("forge a later delivery")),
        "{early:?}"
    );
    assert!(is_holds(&only(
        " forward after step s0",
        "network passive;"
    )));
    let corrupt = only("", "corrupt B after step s0;");
    assert!(
        matches!(&corrupt, Verdict::Unknown(m) if m.contains("forge a later delivery")),
        "{corrupt:?}"
    );
    assert!(is_holds(&only("", "corrupt B after step s1;")));
    let interleaved = only(
        "",
        "sessions A = 2, B = 2; interleave; corrupt B after step s1;",
    );
    assert!(!is_holds(&interleaved), "{interleaved:?}");
}

#[test]
fn an_inexact_corruption_never_holds() {
    let r = run_src(
        r"protocol P {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            role B {}
            step s0 { B { let r = random(Scalar); } }
            step s1 { B { let r = random(Scalar); } }
            threat { network passive; corrupt B after step s0; }
            goal secrecy A.x;
        }",
    );
    let v = &r.results[0].verdict;
    assert!(
        matches!(v, Verdict::Unknown(m) if m.contains("not exact")),
        "{v:?}"
    );
}
