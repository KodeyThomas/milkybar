//! The symmetric theories: `mac`, `kdf`, `aead` and `psk` (attack README,
//! WS15 M15.8).

use super::Verdict;
use super::symmetric::{open, seal, static_gap};
use super::tests::{is_holds, run_file, run_src, verdict};
use crate::group::Profile;
use crate::parser::parse_str;
use crate::runtime::Value;

fn unknown(v: &Verdict, why: &str) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains(why))
}

const IDEAL: &str = "cannot replay on the VM";

#[test]
fn the_examples_have_their_verdicts() {
    let r = run_file("primitives/psk_channel");
    for goal in ["secrecy Client.m", "secrecy Client.k", "secrecy Server.m"] {
        assert!(
            is_holds(verdict(&r, goal)),
            "{goal}: {:?}",
            verdict(&r, goal)
        );
    }
    let r = run_file("primitives/psk_corrupt");
    for goal in ["secrecy Client.m", "secrecy Client.k"] {
        assert!(unknown(verdict(&r, goal), IDEAL), "{goal}");
    }
    let r = run_file("primitives/nonce_reuse");
    for goal in ["secrecy Client.m2", "secrecy Client.k"] {
        assert!(unknown(verdict(&r, goal), "nonce"), "{goal}");
    }
    let r = run_file("primitives/kdf_labels");
    assert!(is_holds(verdict(&r, "secrecy Client.m")));
    assert!(is_holds(verdict(&r, "secrecy Client.ek")));
    assert!(unknown(verdict(&r, "secrecy Client.mk"), IDEAL));
    assert!(matches!(verdict(&r, "agreement"), Verdict::Unknown(_)));
    let r = run_file("primitives/kdf_confusion");
    for goal in ["secrecy Client.m", "secrecy Client.ek", "secrecy Client.mk"] {
        assert!(unknown(verdict(&r, goal), IDEAL), "{goal}");
    }
}

#[test]
fn the_ideal_aead_opens_only_its_own_ciphertexts() {
    let p = Profile::LEGACY;
    let v = |b: u8| Value::Bytes(vec![b; 32]);
    let (k, n, ad, m) = (v(1), v(2), v(3), v(4));
    let c = seal(p, "E", &k, &n, &ad, &m).unwrap();
    assert_eq!(
        open(p, "E", [&k, &n, &ad, &c], Some("Bytes")),
        Some(m.clone())
    );
    assert_eq!(open(p, "E", [&k, &n, &ad, &c], None), Some(m));
    // Another key, nonce, associated data or scheme, a flipped bit, or a
    // plaintext of another sort, is rejected.
    assert_eq!(open(p, "E", [&v(9), &n, &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &v(9), &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &n, &v(9), &c], None), None);
    assert_eq!(open(p, "F", [&k, &n, &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &n, &ad, &c], Some("Scalar")), None);
    let Value::Bytes(mut b) = c else { panic!() };
    b[0] ^= 1;
    assert_eq!(open(p, "E", [&k, &n, &ad, &Value::Bytes(b)], None), None);
}

/// A protocol with every primitive declared, a psk `k` and a step `body`.
fn with(body: &str) -> String {
    format!(
        r#"protocol P {{
            group G = Ristretto255;
            mac M = hmac_sha256; kdf K = hkdf_sha256; aead E = chacha20_poly1305;
            psk k: E.Key shared A, B;
            role A {{}} role B {{}}
            {body}
            threat {{ sessions A = 1, B = 1; network active; }}
            goal secrecy A.x;
        }}"#
    )
}

#[test]
fn static_gaps_name_what_the_theory_does_not_model() {
    let gap = |body: &str| static_gap(&parse_str(&with(body)).expect("parse"));
    let fresh = r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); } A -> B: n; A -> B: c; }"#;
    assert_eq!(gap(fresh), None);
    let cases = [
        // One nonce, two encryptions.
        (
            r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); let d = E.enc(k, n, "b", x); } A -> B: c; A -> B: d; }"#,
            "nonce",
        ),
        // A delivered nonce.
        (
            r#"step s { B { nonce n = random(E.Nonce); } B -> A: n; } step t { A { secret x = random(Bytes); let c = E.enc(k, n, "a", x); } A -> B: c; }"#,
            "nonce",
        ),
        // A 12-byte and a 32-byte output of one KDF.
        (
            r#"step s { A { let p = K.extract("s", k); let a: E.Key = K.expand(p, "i"); let b: E.Nonce = K.expand(p, "j"); secret x = random(Bytes); } }"#,
            "lengths",
        ),
        // An HMAC key the attacker delivers, with `kdf` declared.
        (
            r#"step s { B { let j = random(M.Key); } B -> A: j; } step t { A { secret x = random(Bytes); let t = M.mac(j, x); } }"#,
            "steer",
        ),
    ];
    for (body, why) in cases {
        let g = gap(body);
        assert!(
            g.as_deref().is_some_and(|g| g.contains(why)),
            "{body}: {g:?}"
        );
    }
}

#[test]
fn a_known_key_decrypts_bytes_and_group_elements() {
    for (sort, plain) in [("Bytes", "Bytes"), ("Scalar", "Scalar")] {
        let src = with(&format!(
            r#"step s {{ A {{ let j = random(E.Key); secret x = random({sort}); nonce n = random(E.Nonce); let c = E.enc(j, n, "a", x); }} A -> B: j; A -> B: n; A -> B: c; }}
            step r {{ B {{ let p: {plain} = E.dec(j, n, "a", c); }} }}"#
        ));
        let r = run_src(&src);
        let v = verdict(&r, "secrecy A.x");
        assert!(
            matches!(v, Verdict::Unknown(m) if m.contains(IDEAL) && m.contains("E.enc(..)")),
            "{sort}: {v:?}"
        );
    }
}

#[test]
fn a_forgeable_decryption_key_is_unknown() {
    // B decrypts under a key on the wire, and a step asserts: the attacker
    // could forge what B accepts, which the per-slot menu does not build.
    let src = with(
        r#"step s { A { let j = random(E.Key); nonce n = random(E.Nonce); let q = random(Bytes); let c = E.enc(j, n, "a", q); } A -> B: j; A -> B: n; A -> B: c; }
        step r { B { let p: Bytes = E.dec(j, n, "a", c); assert p == p; } }
        step z { A { secret x = random(Bytes); } }"#,
    );
    let r = run_src(&src);
    assert!(
        unknown(verdict(&r, "secrecy A.x"), "forged"),
        "{:?}",
        verdict(&r, "secrecy A.x")
    );
}

#[test]
fn psks_are_long_term_and_shared() {
    // Two sessions of each role: `k` is one value, so a ciphertext from
    // session 0 opens in session 1, and the secret stays secret.
    let src = r#"protocol P {
        group G = Ristretto255;
        aead E = chacha20_poly1305;
        psk k: E.Key shared A, B;
        role A {} role B {}
        step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); } A -> B: n; A -> B: c; }
        step r { B { let p: Bytes = E.dec(k, n, "a", c); } }
        threat { sessions A = 2, B = 2; network active; }
        goal secrecy A.x;
        goal secrecy B.k;
    }"#;
    let r = run_src(src);
    assert!(is_holds(verdict(&r, "secrecy A.x")));
    assert!(is_holds(verdict(&r, "secrecy B.k")));
}
