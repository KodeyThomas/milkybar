#[path = "common/inputs.rs"]
mod inputs;

use inputs::saved_tree;
use milkybar_core::analyzer::analyze;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::lexer::lex;
use milkybar_core::runtime::{OsRng, Replay, replay};
use milkybar_core::span::Severity;
use milkybar_core::term::Value;
use milkybar_core::token::TokenKind;
use milkybar_core::{ast, group, parser, span};

fn proto(items: &str, body: &str) -> String {
    format!(
        "protocol P {{ group G = Ristretto255; \
         role A {{ secret k = random(Scalar); public p = k * G; {items} }} role B {{ knows A.p; }} \
         step go {{ A {{ {body} }} }} }}"
    )
}

fn codes(src: &str) -> Vec<&'static str> {
    match saved_tree(src) {
        Ok(p) => (analyze(&p).into_iter())
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.code)
            .collect(),
        Err(d) => d.iter().map(|d| d.code).collect(),
    }
}

const COUNTER: &str = "state public c: Counter = 0;";

#[test]
fn lexes_the_orderings() {
    let kinds: Vec<TokenKind> = (lex("< <= > >=").unwrap().into_iter())
        .map(|t| t.kind)
        .collect();
    use TokenKind::*;
    assert_eq!(kinds, [Lt, Le, Gt, Ge, Eof]);
}

#[test]
fn accepts_state_set_and_counters() {
    for (items, body) in [
        (COUNTER, "set c = c + 1;"),
        (
            COUNTER,
            "assert c < 5; assert c <= c; assert c > 0; assert c >= 0; set c = 0;",
        ),
        (COUNTER, "let b = be_bytes(c); let h = hash(\"h\", c, b);"),
        (
            "state secret ck = hash(\"ck\", k);",
            "set ck = hash(\"next\", ck);",
        ),
        ("state public n: Counter = 7;", "assert n != 7;"),
    ] {
        assert_eq!(
            codes(&proto(items, body)),
            Vec::<&str>::new(),
            "{items} {body}"
        );
    }
}

#[test]
fn rejects_bad_state() {
    assert_eq!(codes(&proto("state let q = p;", "")), ["M0225"]);
    let src = "protocol P { group G = Ristretto255; role A { state public p = 0 * G; } \
               role B { knows A.p; } step go { A { let q = p; } } }";
    assert_eq!(codes(src), ["M0225"]);
}

#[test]
fn rejects_bad_set() {
    for (items, body) in [
        ("", "set p = p;"),
        (COUNTER, "let c2 = c; set c2 = c;"),
        (COUNTER, "set c = c + 1; set c = c + 1;"),
        (COUNTER, "set c = k;"),
        ("secret t = k * G; state public q = 0 * G;", "set q = t;"),
    ] {
        assert_eq!(codes(&proto(items, body)), ["M0226"], "{items} {body}");
    }
    let src = proto(COUNTER, "").replace(
        "role B { knows A.p; }",
        "role B { knows A.p; } step b { B { set c = 1; } }",
    );
    assert!(codes(&src).contains(&"M0226"));
}

#[test]
fn a_nonce_outlives_no_session_in_state() {
    let kept = |value: &str| {
        let body = format!(
            "nonce r = random(Scalar); let copy = r; let h = hash_scalar(\"h\", r); set s = {value};"
        );
        codes(&proto("state secret s: Scalar = 0;", &body))
    };
    for value in ["r", "copy", "r + k", "r * k"] {
        assert_eq!(kept(value), ["M0502"], "{value}");
    }
    for value in ["k", "h", "hash_scalar(\"n\", s, r)"] {
        assert_eq!(kept(value), Vec::<&str>::new(), "{value}");
    }
}

#[test]
fn rejects_other_counter_operations() {
    for body in [
        "let d = c + 2;",
        "let d = c + c;",
        "let d = 1 + c;",
        "let d = c * c;",
        "let d = c - 1;",
        "assert k < k;",
        "assert 1 < 2;",
        "let d = be_bytes(k);",
        "let d = c + k;",
    ] {
        assert_eq!(codes(&proto(COUNTER, body)), ["M0227"], "{body}");
    }
}

const SEQ: &str = "protocol Seq {
    group G = Ristretto255;
    role Client { state public seq: Counter = 0; }
    role Server { state public last: Counter = 0; }
    step send {
        Client { set seq = seq + 1; }
        Client -> Server: seq;
        Server { assert seq > last; set last = seq; }
    }
    verify Server { assert last == seq; }
    goal agreement Server accepts with Client on { seq };
}";

#[test]
fn state_persists_and_a_failed_block_stores_nothing() {
    let proto = saved_tree(SEQ).unwrap();
    let plan = |deliveries| Replay {
        sessions: 3,
        draws: Vec::new(),
        deliveries,
    };
    let r = replay(&proto, &plan(Default::default())).unwrap();
    let last = |r: &milkybar_core::runtime::ReplayReport, s: usize| {
        r.sessions[s]["Server"]["last"].clone()
    };
    assert_eq!(
        (0..3).map(|s| last(&r, s)).collect::<Vec<_>>(),
        [1, 2, 3].map(Value::Counter)
    );
    let r = replay(&proto, &plan([(2, Some(Value::Counter(1)))].into())).unwrap();
    assert!(r.accepted[1].contains("Server") && !r.accepted[2].contains("Server"));
    let r2 = replay(&proto, &plan([(1, Some(Value::Counter(1)))].into())).unwrap();
    assert!(!r2.accepted[1].contains("Server"));
    assert!(
        r2.accepted[2].contains("Server"),
        "session 2 still loads last = 1"
    );
}

#[test]
fn a_counter_overflow_aborts_the_role() {
    let src = SEQ.replace(
        "state public seq: Counter = 0;",
        "state public seq: Counter = 18446744073709551614;",
    );
    let r = replay(
        &saved_tree(&src).unwrap(),
        &Replay {
            sessions: 2,
            draws: Vec::new(),
            deliveries: Default::default(),
        },
    )
    .unwrap();
    assert!(r.accepted[0].contains("Server"));
    assert!(
        r.accepted[1].is_empty() && r.wire.len() == 1,
        "the client stops before sending"
    );
}

#[test]
fn the_engine_leaves_state_unknown() {
    let report = attack(
        &saved_tree(SEQ).unwrap(),
        &AttackOptions::default(),
        &mut OsRng,
    )
    .unwrap();
    assert!(matches!(&report.results[0].verdict,
        Verdict::Unknown(m) if m.contains("persistent state")));
}
