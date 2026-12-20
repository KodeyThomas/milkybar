use rand_core::OsRng;

use super::Verdict;
use super::budget::{MAX_ATTACK_WORK, WorkBudget};
use super::shield::certify;
use super::source::Ast;
use super::tests::{is_attack, is_holds, run_src, verdict};
use crate::group::GroupId;

/// [`certify`] for `owner.var` of `src`, in the protocol's group.
fn shield(src: &str, owner: &str, var: &str, forward: bool) -> Result<&'static str, String> {
    let proto = crate::parser::parse_str(src).expect("parse");
    let budget = WorkBudget::new(MAX_ATTACK_WORK / 8);
    match proto.group_profile().expect("group").group {
        GroupId::Ristretto255 => certify::<_, curve25519_dalek::Scalar, _>(
            &proto,
            &Ast(&proto),
            &mut OsRng,
            owner,
            var,
            forward,
            budget,
        ),
        GroupId::Secp256k1 => certify::<_, k256::Scalar, _>(
            &proto,
            &Ast(&proto),
            &mut OsRng,
            owner,
            var,
            forward,
            budget,
        ),
    }
}

fn example(path: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../examples/{path}.mb",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn refused(src: &str, owner: &str, var: &str, condition: &str) {
    match shield(src, owner, var, false) {
        Ok(_) => panic!("{owner}.{var} certified"),
        Err(why) => assert!(why.starts_with(condition), "{why}"),
    }
}

/// The nine corpus goals the cross-wire gap leaves UNKNOWN, all HOLDS by ground truth.
#[test]
fn hashed_session_keys_are_certified() {
    for (file, goals) in [
        (
            "corpus/dh_mac_hash",
            &["Alice.K_a", "Bob.K_b", "Alice.S_a", "Bob.S_b"][..],
        ),
        (
            "corpus/kex_static_auth_fix_ok",
            &["Alice.K_a", "Bob.K_b", "Alice.S_a", "Bob.S_b"],
        ),
        ("corpus/key_confusion_unknown_key_share", &["Alice.K_a"]),
    ] {
        let src = example(file);
        for g in goals {
            let (owner, var) = g.split_once('.').unwrap();
            assert!(
                shield(&src, owner, var, false).is_ok(),
                "{file} {g}: {:?}",
                shield(&src, owner, var, false)
            );
        }
    }
}

/// Bob's key is a hash of the delivered `A` alone (ground truth ATTACK).
#[test]
fn a_key_over_a_delivered_point_is_refused() {
    let src = example("corpus/key_confusion_unknown_key_share");
    refused(&src, "Bob", "K_b", "S4");
    assert!(is_attack(verdict(&run_src(&src), "secrecy Bob.K_b")));
}

/// Bob hashes whatever point he is sent under Alice's label: delivering `A` makes his
/// revealed tag Alice's key.
#[test]
fn a_shared_label_with_an_oracle_hash_is_refused() {
    let src = r#"protocol O { group G = Ristretto255;
      role Alice { secret a = random(Scalar); public A = a * G; knows Bob.B; }
      role Bob { secret b = random(Scalar); public B = b * G; }
      step s1 { Alice { nonce r = random(Scalar); let P = r * G; } Alice -> Bob: P; }
      step s2 { Bob { let T = hash("L", b * P); } reveal Bob -> Alice: T; }
      step s3 { Alice { let K = hash("L", a * B); } }
      threat { sessions Alice = 1, Bob = 1; network active; }
      goal secrecy Alice.K; }"#;
    refused(src, "Alice", "K", "S2");
    assert!(!is_holds(verdict(&run_src(src), "secrecy")));
}

/// The oracle hash is observed in one session and the target hash is computed in another:
/// delivering session 0's `N` to Bob in session 1 makes his tag session 0's key.
#[test]
fn a_shared_label_across_sessions_is_refused() {
    let src = r#"protocol O { group G = Ristretto255;
      role Alice { knows Bob.B; }
      role Bob { secret b = random(Scalar); public B = b * G; }
      step s1 { Alice { nonce q = random(Scalar); let Q = q * G; } Alice -> Bob: Q; }
      step s2 { Bob { let T = hash("L", b * Q); } reveal Bob -> Alice: T; }
      step s3 { Alice { nonce n = random(Scalar); let N = n * G; let K = hash("L", n * B); } Alice -> Bob: N; }
      threat { sessions Alice = 2, Bob = 2; network active; }
      goal secrecy Alice.K; }"#;
    refused(src, "Alice", "K", "S2");
    assert!(!is_holds(verdict(&run_src(src), "secrecy")));
}

/// `u` is chosen after the attacker sees `h`; delivering `u = h` cancels the mask on `x`.
#[test]
fn an_adaptive_delivery_that_cancels_a_mask_is_refused() {
    let src = r#"protocol A { group G = Ristretto255;
      role Alice { secret x = random(Scalar); }
      role Bob { }
      step s1 { Alice { nonce k = random(Scalar); let h = hash_scalar("c", k * G); } reveal Alice -> Bob: h; }
      step s2 { Bob { let u = random(Scalar); } Bob -> Alice: u; }
      step s3 { Alice { let s = k * (u - h) + x; } Alice -> Bob: s; }
      threat { sessions Alice = 1, Bob = 1; network active; }
      goal secrecy Alice.x; }"#;
    refused(src, "Alice", "x", "S1");
    assert!(!is_holds(verdict(&run_src(src), "secrecy")));
}

/// The same adaptive choice of `u`, but `u` reaches the attacker only through a hash under its
/// own label, so no choice of `u` reveals `x`.
#[test]
fn an_adaptive_delivery_into_a_hash_is_certified() {
    let src = r#"protocol A { group G = Ristretto255;
      role Alice { secret x = random(Scalar); }
      role Bob { }
      step s1 { Alice { nonce k = random(Scalar); let h = hash_scalar("c", k * G); } reveal Alice -> Bob: h; }
      step s2 { Bob { let u = random(Scalar); } Bob -> Alice: u; }
      step s3 { Alice { let s = hash_scalar("s", k * (u - h) + x); } reveal Alice -> Bob: s; }
      threat { sessions Alice = 1, Bob = 1; network active; }
      goal secrecy Alice.x; }"#;
    assert!(
        shield(src, "Alice", "x", false).is_ok(),
        "{:?}",
        shield(src, "Alice", "x", false)
    );
}

/// Shapes outside S1: a delivery in a sent polynomial, Fiat-Shamir style, and under `inv`.
#[test]
fn deliveries_outside_hashes_are_refused() {
    let respond = |body: &str| {
        format!(
            r#"protocol P {{ group G = Ristretto255;
              role Prover {{ secret x = random(Scalar); public X = x * G; }}
              role Verifier {{ knows Prover.X; }}
              step commit {{ Prover {{ nonce k = random(Scalar); let R = k * G; }} Prover -> Verifier: R; }}
              step challenge {{ Verifier {{ let c = random(Scalar); let v = random(Scalar); }} Verifier -> Prover: c, v; }}
              step respond {{ Prover {{ {body} }} Prover -> Verifier: s; }}
              threat {{ sessions Prover = 1, Verifier = 1; network active; }}
              goal secrecy Prover.x; }}"#
        )
    };
    for body in [
        "let s = k * (c - 2 * v - 3) + x;",
        r#"let s = k + hash_scalar("fs", R, c) * x;"#,
        "let s = inv(c + x);",
    ] {
        refused(&respond(body), "Prover", "x", "S1");
    }
}

/// A point target reached by repeated multiplication with observed scalar products, which
/// the closure's single round of products does not model (pullfrog, #191).
#[test]
fn a_point_target_outside_the_closure_fragment_is_refused() {
    let src = r#"protocol P { group G = Ristretto255;
      role Alice {
        secret x = random(Scalar); secret y = random(Scalar); secret z = random(Scalar);
        secret w = random(Scalar); secret u = random(Scalar); secret v = random(Scalar);
        secret t = random(Scalar);
        public A = x * y; public B = z * w; public C = u * v; public P = t * G;
        let K = A * B * C * P;
      }
      threat { sessions Alice = 1; network active; }
      goal secrecy Alice.K; }"#;
    refused(src, "Alice", "K", "S4a");
}

/// The completeness test `check_secrecy` uses refuses these too: an unknown scalar on a second
/// generator (`A*H`), which the closure multiplies into the first generator only, and a hash
/// whose input the attacker computes as `D*D*E` from affine rows, a product of three the
/// closure's single round of products never forms.
#[test]
fn second_generator_and_hash_input_targets_are_refused() {
    for (publics, key, why) in [
        ("public A = x + y;", "A * H", "first generator"),
        (
            "public A = x * y; public P = t * G;",
            "A * H + P",
            "first generator",
        ),
        (
            "public D = x + y; public E = x + z;",
            "hash_scalar(\"k\", D * D * E)",
            "degree 3",
        ),
    ] {
        let src = format!(
            "protocol P {{ group G = Ristretto255; group H = Ristretto255;
      role Alice {{
        secret x = random(Scalar); secret y = random(Scalar); secret z = random(Scalar);
        secret t = random(Scalar);
        {publics}
        let K = {key};
      }}
      threat {{ sessions Alice = 1; network active; }}
      goal secrecy Alice.K; }}"
        );
        match shield(&src, "Alice", "K", false) {
            Ok(_) => panic!("{key} certified"),
            Err(e) => assert!(e.starts_with("S4a") && e.contains(why), "{key}: {e}"),
        }
    }
}

#[test]
fn corruption_leaks_and_forward_goals_are_out_of_scope() {
    let src = example("corpus/dh_mac_hash");
    assert!(
        shield(&src, "Alice", "K_a", true)
            .unwrap_err()
            .starts_with("S0")
    );
    let corrupt = src.replace("network active;", "network active; corrupt Bob;");
    refused(&corrupt, "Alice", "K_a", "S0");
    let passive = src.replace("network active;", "network passive;");
    refused(&passive, "Alice", "K_a", "S0");
}

/// Report-only sweep: every secrecy goal of `examples/heldout` and `examples/corpus`, whether
/// the certificate would decide it, and its ground truth. A certified goal whose ground truth is
/// not HOLDS fails. `cargo test -p milkybar-core shield_sweep -- --nocapture` prints the table.
#[test]
fn shield_sweep() {
    let root = format!("{}/../../examples", env!("CARGO_MANIFEST_DIR"));
    let mut wrong = Vec::new();
    let mut certified = 0;
    println!("| set | file | goal | ground truth | certified |");
    println!("|---|---|---|---|---|");
    for set in ["heldout", "corpus"] {
        let truth =
            std::fs::read_to_string(format!("{root}/{set}/expected-ground-truth.txt")).unwrap();
        for line in truth.lines().filter(|l| !l.starts_with('#')) {
            let parts: Vec<&str> = line.split('|').map(str::trim).collect();
            let [file, "attack", goal, expected] = parts[..] else {
                continue;
            };
            let Some(rest) = goal.strip_prefix("secrecy ") else {
                continue;
            };
            let forward = rest.ends_with(" forward");
            let (owner, var) = rest.trim_end_matches(" forward").split_once('.').unwrap();
            let src = std::fs::read_to_string(format!("{root}/{set}/{file}")).unwrap();
            let got = shield(&src, owner, var, forward);
            let cell = match &got {
                Ok(_) => "**yes**".to_string(),
                Err(why) => format!("no ({})", why.split(':').next().unwrap_or("")),
            };
            println!("| {set} | {file} | {goal} | {expected} | {cell} |");
            if got.is_ok() {
                certified += 1;
                if expected != "HOLDS" {
                    wrong.push(format!("{set}/{file} {goal}: ground truth {expected}"));
                }
            }
        }
    }
    println!("certified: {certified}");
    assert!(
        wrong.is_empty(),
        "certified against ground truth: {wrong:#?}"
    );
}

/// WS8 P1 PR2: the driver settles the nine certified corpus goals as HOLDS.
#[test]
fn certified_corpus_goals_hold_end_to_end() {
    for (file, goals) in [
        (
            "corpus/dh_mac_hash",
            &["Alice.K_a", "Bob.K_b", "Alice.S_a", "Bob.S_b"][..],
        ),
        (
            "corpus/kex_static_auth_fix_ok",
            &["Alice.K_a", "Bob.K_b", "Alice.S_a", "Bob.S_b"],
        ),
        ("corpus/key_confusion_unknown_key_share", &["Alice.K_a"]),
    ] {
        let r = run_src(&example(file));
        for g in goals {
            let v = verdict(&r, &format!("secrecy {g}"));
            assert!(
                matches!(v, Verdict::Holds(m) if m.contains("shield certificate")),
                "{file} {g}: {v:?}"
            );
        }
    }
}

/// Near misses of `dh_mac_hash` that `certify` refuses keep the cross-wire gap's UNKNOWN:
/// the revealed tag shares its label with the marker-free static-key hash (S2), or Alice
/// also sends the delivery-dependent point `ea * EB` outside any hash (S1).
#[test]
fn refused_near_misses_stay_unknown() {
    let src = example("corpus/dh_mac_hash");
    let s2 = src.replace("\"mac-a\"", "\"static-key\"");
    let s1 = src.replace(
        "let S_a = hash_scalar(\"session-key\", ea * EB, K_a);\n        }",
        "let S_a = hash_scalar(\"session-key\", ea * EB, K_a);\n            let D = ea * EB;\n        }\n        Alice -> Bob: D;",
    );
    for (mutant, condition) in [(s2, "S2"), (s1, "S1")] {
        assert_ne!(mutant, src, "{condition}: the mutation did not apply");
        refused(&mutant, "Alice", "S_a", condition);
        let r = run_src(&mutant);
        let v = verdict(&r, "secrecy Alice.S_a");
        assert!(
            matches!(v, Verdict::Unknown(m) if m.contains("deliveries related across wires")),
            "{condition}: {v:?}"
        );
    }
}
