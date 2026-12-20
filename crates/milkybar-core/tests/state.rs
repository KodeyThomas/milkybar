//! Persistent state (WS20 part b, M3): `state`, `set`, `Counter`, the orderings and `be_bytes`
//! in the lexer, parser, analyzer and runtime, and the engine's runs over them (M4).

use milkybar_core::analyzer::analyze;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::lexer::lex;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{OsRng, Replay, replay};
use milkybar_core::span::Severity;
use milkybar_core::term::Value;
use milkybar_core::token::TokenKind;

/// Role `A` with the role-level items `items` and the step block `body`; role `B` imports `A.p`.
fn proto(items: &str, body: &str) -> String {
    format!(
        "protocol P {{ group G = Ristretto255; \
         role A {{ secret k = random(Scalar); public p = k * G; {items} }} role B {{ knows A.p; }} \
         step go {{ A {{ {body} }} }} }}"
    )
}

fn codes(src: &str) -> Vec<&'static str> {
    match parse_str(src) {
        Ok(p) => (analyze(&p).into_iter())
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.code.unwrap_or("-"))
            .collect(),
        Err(d) => d.iter().map(|d| d.code.unwrap_or("parse")).collect(),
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
    // Only a role-level `secret` or `public` binding is `state`, and none is imported.
    assert_eq!(codes(&proto("state let q = p;", "")), ["M0225"]);
    let src = "protocol P { group G = Ristretto255; role A { state public p = 0 * G; } \
               role B { knows A.p; } step go { A { let q = p; } } }";
    assert_eq!(codes(src), ["M0225"]);
}

#[test]
fn rejects_bad_set() {
    for (items, body) in [
        ("", "set p = p;"),                                          // not a state binding
        (COUNTER, "let c2 = c; set c2 = c;"),                        // a step binding
        (COUNTER, "set c = c + 1; set c = c + 1;"),                  // twice in one block
        (COUNTER, "set c = k;"),                                     // another type
        ("secret t = k * G; state public q = 0 * G;", "set q = t;"), // a secret into `state public`
    ] {
        assert_eq!(codes(&proto(items, body)), ["M0226"], "{items} {body}");
    }
    // Another role's state.
    let src = proto(COUNTER, "").replace(
        "role B { knows A.p; }",
        "role B { knows A.p; } step b { B { set c = 1; } }",
    );
    assert!(codes(&src).contains(&"M0226"));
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
    let proto = parse_str(SEQ).unwrap();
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
    // Session 1's counter replayed in session 2 is rejected, and `last` stays 2.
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
        &parse_str(&src).unwrap(),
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

fn verdicts(src: &str) -> Vec<Verdict> {
    let report = attack(
        &parse_str(src).unwrap(),
        &AttackOptions::default(),
        &mut OsRng,
    )
    .unwrap();
    report.results.into_iter().map(|r| r.verdict).collect()
}

fn example(name: &str) -> String {
    let path = format!("{}/../../examples/state/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn the_engine_threads_state_through_its_sessions() {
    let two = example("ratchet.mb").replace(
        "goal secrecy",
        "threat { sessions Alice = 2, Bob = 2; network active; } goal secrecy",
    );
    for src in [example("ratchet.mb"), two] {
        assert!(matches!(&verdicts(&src)[0], Verdict::Holds(_)), "{src}");
    }
    // Session 1's key is derivable only from what session 0 stored.
    assert!(matches!(
        &verdicts(&example("leaky_ratchet.mb"))[0],
        Verdict::Attack { .. }
    ));
    assert!(matches!(
        &verdicts(&example("sequence_unchecked.mb"))[0],
        Verdict::Attack { .. }
    ));
}

#[test]
fn a_counter_far_from_the_honest_one_is_found() {
    let src = SEQ.replace("assert seq > last;", "assert seq > 999;");
    assert!(matches!(&verdicts(&src)[0], Verdict::Attack { .. }));
}

#[test]
fn the_engine_stays_unknown_outside_its_state_model() {
    let unknown = |src: &str, why: &str| {
        let v = verdicts(src);
        assert!(
            matches!(&v[0], Verdict::Unknown(m) if m.contains(why)),
            "{why}: {v:?}"
        );
    };
    // A nonce-derived value kept in state would be treated as fresh in later sessions.
    let kept = example("ratchet.mb")
        .replace(
            "secret mk = hash(\"mk\", ck, n);",
            "nonce r = random(Bytes); secret mk = hash(\"mk\", ck, n, r);",
        )
        .replace(
            "set ck = hash(\"next\", ck);",
            "set ck = hash(\"next\", mk);",
        );
    unknown(&kept, "`nonce`");
    let interleaved = example("ratchet.mb").replace(
        "goal secrecy",
        "threat { sessions Alice = 2, Bob = 2; network active; interleave; } goal secrecy",
    );
    unknown(&interleaved, "interleave");
    let clocked = example("ratchet.mb").replace("secret tag", "let t = now(); secret tag");
    unknown(&clocked, "now()");
    let kept = example("ratchet.mb")
        .replace(
            "role Bob {}",
            "role Bob { state public seen = hash(\"seen\"); }",
        )
        .replace(
            "goal secrecy",
            "step keep { Bob { set seen = tag; } } goal secrecy",
        );
    unknown(&kept, "delivered value");
}
