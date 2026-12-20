use crate::runtime::{Replay, replay};

use super::AttackClaim;
use super::Verdict;
use super::tests::{is_attack, is_holds, run_file, run_src, verdict};

/// `src`'s secrecy goal is an attack through `delivered`: the derivation is
/// confirmed on concrete values, and the runtime, fed the trace's draws and
/// deliveries, reproduces every wire value and the claimed secret.
fn confirmed(src: &str, delivered: &[&str]) {
    let r = run_src(src);
    let v = verdict(&r, "secrecy");
    let Verdict::Attack {
        summary,
        derivation,
        attack_trace,
        ..
    } = v
    else {
        panic!("expected ATTACK, got {v:?}")
    };
    assert!(
        summary.contains("confirmed against concrete values"),
        "{summary}"
    );
    for d in delivered {
        assert!(
            derivation.iter().any(|x| x == d),
            "{d} not in {derivation:?}"
        );
    }
    let AttackClaim::SecrecyDerived {
        owner,
        var,
        session,
        value,
    } = &attack_trace.claim
    else {
        panic!("not a secrecy claim")
    };
    let plan = Replay {
        sessions: attack_trace.sessions,
        draws: attack_trace.draws.clone(),
        deliveries: attack_trace
            .wires
            .iter()
            .map(|w| (w.slot, w.delivered.clone()))
            .collect(),
    };
    let proto = crate::parser::parse_str(src).expect("parse");
    let run = replay(&proto, &plan).expect("replays");
    let sent: Vec<_> = attack_trace.wires.iter().map(|w| &w.sent).collect();
    assert_eq!(sent, run.wire.iter().map(|w| &w.sent).collect::<Vec<_>>());
    let env = session.map_or(&run.longterm, |s| &run.sessions[s]);
    assert_eq!(env.get(owner).and_then(|e| e.get(var)), Some(value));
}

/// Respond with `body` (computing `s` from the nonce `k`, challenge `c` and,
/// when it names one, a second delivered `u`), Schnorr-style.
fn prover(body: &str, sessions: usize) -> String {
    format!(
        r#"protocol P {{ group G = Ristretto255;
          role Prover {{ secret x = random(Scalar); public X = x * G; }}
          role Verifier {{ knows Prover.X; }}
          step commit {{ Prover {{ nonce k = random(Scalar); let R = k * G; }} Prover -> Verifier: R; }}
          step challenge {{ Verifier {{ let c = random(Scalar); {u} }} Verifier -> Prover: c{send}; }}
          step respond {{ Prover {{ {body} }} Prover -> Verifier: s; }}
          threat {{ sessions Prover = {sessions}, Verifier = {sessions}; network active; }}
          goal secrecy Prover.x; }}"#,
        u = if body.contains(" u") {
            "let u = random(Scalar);"
        } else {
            ""
        },
        send = if body.contains(" u") { ", u" } else { "" },
    )
}

#[test]
fn related_deliveries_cancel_a_mask() {
    confirmed(
        r#"protocol SecComp { group G = Ristretto255;
          role Server { secret x = random(Scalar); public X = x * G; }
          role Client { knows Server.X; }
          step ask { Client { let u = random(Scalar); let v = random(Scalar); } Client -> Server: u; Client -> Server: v; }
          step answer {
            Server { let k = random(Scalar); let r = k * (u - 2 * v - 3) + x; let R = k * G; }
            reveal Server -> Client: r; Server -> Client: R;
          }
          threat { sessions Server = 1, Client = 1; network active; }
          goal secrecy Server.x; }"#,
        &["u' = 3", "v' = 0"],
    );
}

#[test]
fn three_related_deliveries_cancel_a_mask() {
    confirmed(
        r#"protocol Three { group G = Ristretto255;
          role Server { secret x = random(Scalar); }
          role Client { }
          step ask { Client { let u = random(Scalar); let v = random(Scalar); let w = random(Scalar); }
            Client -> Server: u, v, w; }
          step answer { Server { let k = random(Scalar); let r = k * (u + 2 * v - w - 4) + 5 * x; }
            reveal Server -> Client: r; }
          threat { sessions Server = 1, Client = 1; network active; }
          goal secrecy Server.x; }"#,
        &["u' = 4", "v' = 0", "w' = 0"],
    );
}

/// `P = 2*H` over a second generator makes `C = key`.
#[test]
fn a_point_over_a_second_generator_cancels_a_mask() {
    confirmed(
        r#"protocol TwoGen { group G = Ristretto255; group H = Ristretto255;
          role Alice { secret a = random(Scalar); knows Bob.B; }
          role Bob { secret b = random(Scalar); public B = b * G; }
          step s1 { Bob { let k = random(Scalar); let P = k * H; } Bob -> Alice: P; }
          step s2 { Alice { let r = random(Scalar); let key = a * B; let C = key + r * (P - 2 * H); }
            reveal Alice -> Bob: C; }
          goal secrecy Alice.key; }"#,
        &["P' = 2*H"],
    );
}

/// Two related point deliveries: `P - Q = G` makes `C = key`.
#[test]
fn related_point_deliveries_cancel_a_mask() {
    confirmed(
        r#"protocol Points { group G = Ristretto255;
          role Alice { secret a = random(Scalar); knows Bob.B; }
          role Bob { secret b = random(Scalar); public B = b * G; }
          step s1 { Bob { let p = random(Scalar); let q = random(Scalar); let P = p * G; let Q = q * G; }
            Bob -> Alice: P, Q; }
          step s2 { Alice { let r = random(Scalar); let key = a * B; let C = key + r * (P - Q - G); }
            reveal Alice -> Bob: C; }
          threat { sessions Alice = 1, Bob = 1; network active; }
          goal secrecy Alice.key; }"#,
        &["P' = G", "Q' = 0"],
    );
}

/// `d*(x + k) + k` with `d = -1` is `-x`.
#[test]
fn a_delivered_coefficient_cancels_a_mask() {
    confirmed(
        r#"protocol Neg { group G = Ristretto255;
          role Server { secret x = random(Scalar); }
          role Client { }
          step ask { Client { let d = random(Scalar); } Client -> Server: d; }
          step answer { Server { let k = random(Scalar); let r = d * (x + k) + k; }
            reveal Server -> Client: r; }
          threat { sessions Server = 1, Client = 1; network active; }
          goal secrecy Server.x; }"#,
        &["d' = -1"],
    );
}

// The masked shape: every observed scalar carries a fresh draw of its own.

#[test]
fn schnorr_secrecy_holds_over_every_delivery() {
    for sessions in [1, 2] {
        let r = run_src(&prover("let s = k + c * x;", sessions));
        let v = verdict(&r, "secrecy");
        assert!(
            matches!(v, Verdict::Holds(m) if m.contains("fresh draw of its own")),
            "{sessions} session(s): {v:?}"
        );
    }
    let r = run_file("goals/schnorr");
    assert!(is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
    let r = run_file("corpus/schnorr_fiat_shamir");
    assert!(is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

/// Two Fiat-Shamir sessions overflow the product closure's row cap, but the
/// masking proof covers every product the attacker can form, so it still
/// settles secrecy (close-out §1.7, the product-closure budget).
#[test]
fn masking_settles_secrecy_past_the_product_closure_budget() {
    let r = run_file("corpus/replay_fs_verifier_nonce_ok");
    let v = verdict(&r, "secrecy Prover.x");
    assert!(
        matches!(v, Verdict::Holds(m) if m.contains("fresh draw of its own")),
        "{v:?}"
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit its budget") && n.contains("masking argument")),
        "the report must still name the cap: {:?}",
        r.notes
    );
}

/// A cut closure without the masked shape stays UNKNOWN: every observed row
/// shares one nonce, so no row carries a draw of its own.
#[test]
fn a_cut_closure_without_masking_stays_unknown() {
    let n = super::budget::MAX_PRODUCT_SINGLES + 1;
    let lets: String = (0..n)
        .map(|i| format!("let m{i} = k + {}; ", i + 1))
        .collect();
    let sent: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
    let src = format!(
        "protocol Wide {{ group G = Ristretto255;
          role A {{ secret x = random(Scalar); nonce k = random(Scalar); }}
          role B {{}}
          step send {{ A {{ {lets} }} A -> B: {}; }}
          threat {{ network active; }}
          goal secrecy A.x; }}",
        sent.join(", ")
    );
    let r = run_src(&src);
    let v = verdict(&r, "secrecy");
    assert!(
        matches!(v, Verdict::Unknown(m) if m.contains("product closure hit its budget")),
        "{v:?}"
    );
}

/// The masking proof's field argument knows only group and hash terms, so with
/// a primitive declared it does not stand in for a cut closure.
#[test]
fn masking_does_not_override_a_cut_closure_with_primitives() {
    let path = format!(
        "{}/../../examples/corpus/replay_fs_verifier_nonce_ok.mb",
        env!("CARGO_MANIFEST_DIR")
    );
    let src = std::fs::read_to_string(path).unwrap().replacen(
        "group G = Ristretto255;",
        "group G = Ristretto255;\n    mac M = hmac_sha256;",
        1,
    );
    let r = run_src(&src);
    let v = verdict(&r, "secrecy Prover.x");
    assert!(
        matches!(v, Verdict::Unknown(m) if m.contains("product closure hit its budget")),
        "{v:?}"
    );
}

#[test]
fn diffie_hellman_scalars_hold_over_every_delivery() {
    for file in [
        "corpus/dh_unauth",
        "corpus/elgamal_exchange",
        "goals/bad_ecdh_leak",
    ] {
        let r = run_file(file);
        for g in r.results.iter().filter(|g| g.goal.starts_with("secrecy")) {
            let scalar = ["Alice.a", "Bob.b", "Alice.m", "Alice.r"]
                .iter()
                .any(|t| g.goal.ends_with(t));
            if scalar {
                assert!(is_holds(&g.verdict), "{file} {}: {:?}", g.goal, g.verdict);
            }
        }
    }
}

/// Mutants of the Schnorr response that must not be `HOLDS`.
#[test]
fn schnorr_mutants_are_not_holds() {
    let attacks = [
        // An extra delivered term on the mask: `u = -1` leaves `c*x`.
        ("let s = k * (1 + u) + c * x;", 1),
        // The mask leaks through a second scalar.
        ("let s = k + c * x; let t = k + u;", 1),
        // A role-level nonce, reused across two sessions.
        ("let s = k + c * x;", 2),
    ];
    for (body, sessions) in attacks {
        let mut src = prover(body, sessions);
        if body.contains("let t") {
            src = src.replace("Verifier: s;", "Verifier: s, t;");
        }
        if sessions == 2 {
            src = src.replace("nonce k = random(Scalar); ", "").replace(
                "public X = x * G;",
                "public X = x * G; let k = random(Scalar);",
            );
        }
        let r = run_src(&src);
        assert!(is_attack(verdict(&r, "secrecy")), "{body}: {:?}", r.results);
    }
    let unknown = [
        // The mask is not alone: its coefficient holds the target.
        "let s = k * x + c;",
        // The mask is squared.
        "let s = k * k + c * x;",
        // A delivered coefficient on the mask, with the target squared:
        // `u = 0` leaves `x*x`, whose root the closure does not take.
        "let s = k * u + x * x;",
    ];
    for body in unknown {
        let r = run_src(&prover(body, 1));
        let v = verdict(&r, "secrecy");
        assert!(!is_holds(v), "{body}: {v:?}");
    }
}

/// Mutants of the Diffie-Hellman exchange that must not be `HOLDS`.
#[test]
fn diffie_hellman_mutants_are_not_holds() {
    let dh = |body: &str, send: &str| {
        format!(
            r#"protocol DH {{ group G = Ristretto255;
              role Alice {{ secret a = random(Scalar); public A = a * G; }}
              role Bob {{ secret b = random(Scalar); public B = b * G; }}
              step exchange {{ Bob {{ let u = random(Scalar); }} Alice -> Bob: A; Bob -> Alice: B, u; }}
              step derive {{ Alice {{ let S = a * B; let k = random(Scalar); {body} }} Alice -> Bob: {send}; }}
              threat {{ sessions Alice = 1, Bob = 1; network active; }}
              goal secrecy Alice.a; }}"#
        )
    };
    let r = run_src(&dh("let z = k * u + a;", "z"));
    assert!(is_attack(verdict(&r, "secrecy")), "{:?}", r.results);
    let r = run_src(&dh("let z = a * u;", "z"));
    assert!(is_attack(verdict(&r, "secrecy")), "{:?}", r.results);
    let r = run_src(&dh("let z = k * a;", "z"));
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
    let r = run_src(&dh("let P = a * B;", "P"));
    assert!(is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

/// Bytes deliveries are unknowns too: here the honest run hashes the same
/// bytes twice, so `z = x * (h - h) = 0`, but a replaced `nb2` leaves
/// `z = x * (h1 - h2)` with both hashes computable.
#[test]
fn delivered_bytes_are_not_assumed_honest() {
    let r = run_src(
        r#"protocol Echo { group G = Ristretto255;
          role Alice { secret x = random(Scalar); }
          role Bob { }
          step one { Alice { let nb = random(Bytes); } Alice -> Bob: nb; }
          step two { Bob { let nb2 = nb; } Bob -> Alice: nb2; }
          step three { Alice { let z = x * (hash_scalar("t", nb) - hash_scalar("t", nb2)) + x; } Alice -> Bob: z; }
          threat { sessions Alice = 1, Bob = 1; network active; }
          goal secrecy Alice.x; }"#,
    );
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

/// A scalar target behind a hash is outside the masked shape; only the shield
/// certificate (`shield.rs`) settles it.
#[test]
fn hashed_targets_are_outside_the_masked_shape() {
    let r = run_file("corpus/kex_static_auth_fix_ok");
    assert!(is_holds(verdict(&r, "secrecy Alice.a")), "{:?}", r.results);
    assert!(
        matches!(verdict(&r, "secrecy Alice.K_a"),
            Verdict::Holds(m) if m.contains("shield certificate") && !m.contains("fresh draw")),
        "{:?}",
        r.results
    );
}

/// The honest run aborts before `s` is sent, so the generic run does not see
/// every observation and proves nothing; delivering `c = 5` reveals `x`.
#[test]
fn an_honest_abort_proves_nothing() {
    let r = run_src(&prover("assert c == 5; let s = (c - 4) * x + 0 * k;", 1));
    assert!(is_attack(verdict(&r, "secrecy")), "{:?}", r.results);
}
