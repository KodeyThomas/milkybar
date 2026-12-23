use super::Verdict;
use super::symmetric::{open, seal, static_gap};
use super::tests::{is_holds, run_file, run_src, verdict};
use crate::group::Profile;
use crate::inputs::saved_tree;
use crate::term::Value;

fn unknown(v: &Verdict, why: &str) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains(why))
}

const IDEAL: &str = "to replay it on the VM";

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
    assert_eq!(open(p, "E", [&v(9), &n, &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &v(9), &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &n, &v(9), &c], None), None);
    assert_eq!(open(p, "F", [&k, &n, &ad, &c], None), None);
    assert_eq!(open(p, "E", [&k, &n, &ad, &c], Some("Scalar")), None);
    let Value::Bytes(mut b) = c else { panic!() };
    b[0] ^= 1;
    assert_eq!(open(p, "E", [&k, &n, &ad, &Value::Bytes(b)], None), None);
}

fn with(body: &str) -> String {
    format!(
        r"protocol P {{
            group G = Ristretto255;
            mac M = hmac_sha256; kdf K = hkdf_sha256; aead E = chacha20_poly1305;
            psk k: E.Key shared A, B;
            role A {{}} role B {{}}
            {body}
            threat {{ sessions A = 1, B = 1; network active; }}
            goal secrecy A.x;
        }}"
    )
}

#[test]
fn static_gaps_name_what_the_theory_does_not_model() {
    let gap = |body: &str| static_gap(&saved_tree(&with(body)).expect("parse"));
    let fresh = r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); } A -> B: n; A -> B: c; }"#;
    assert_eq!(gap(fresh), None);
    let cases = [
        (
            r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); let d = E.enc(k, n, "b", x); } A -> B: c; A -> B: d; }"#,
            "nonce",
        ),
        (
            r#"step s { B { nonce n = random(E.Nonce); } B -> A: n; } step t { A { secret x = random(Bytes); let c = E.enc(k, n, "a", x); } A -> B: c; }"#,
            "nonce",
        ),
        (
            r#"step s { A { let p = K.extract("s", k); let a: E.Key = K.expand(p, "i"); let b: E.Nonce = K.expand(p, "j"); secret x = random(Bytes); } }"#,
            "lengths",
        ),
        (
            r"step s { B { let j = random(M.Key); } B -> A: j; } step t { A { secret x = random(Bytes); let t = M.mac(j, x); } }",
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

#[derive(Debug)]
struct Toy;

impl Toy {
    fn h(parts: &[&[u8]]) -> Vec<u8> {
        use sha2::Digest;
        let mut d = sha2::Sha256::new();
        parts.iter().for_each(|p| d.update(p));
        d.finalize().to_vec()
    }
    fn stream(key: &[u8], nonce: &[u8], m: &[u8]) -> Vec<u8> {
        let pad = Self::h(&[b"stream", key, nonce]);
        m.iter()
            .zip(pad.iter().cycle())
            .map(|(a, b)| a ^ b)
            .collect()
    }
}

impl super::Schemes for Toy {
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        Some(Self::h(&[key, msg]))
    }
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        Some(Self::h(&[prk, info])[..len].to_vec())
    }
    fn seal(&self, key: &[u8], nonce: &[u8], ad: &[u8], m: &[u8]) -> Option<Vec<u8>> {
        let c = Self::stream(key, nonce, m);
        let tag = Self::h(&[b"tag", key, nonce, ad, &c]);
        Some([&c[..], &tag[..16]].concat())
    }
    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], c: &[u8]) -> Option<Vec<u8>> {
        let Some(at) = c.len().checked_sub(16) else {
            return Some(Vec::new());
        };
        let (body, tag) = c.split_at(at);
        let ok = Self::h(&[b"tag", key, nonce, ad, body])[..16] == *tag;
        Some(if ok {
            Self::stream(key, nonce, body)
        } else {
            Vec::new()
        })
    }
    fn asym(&self, scheme: &str, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        let sig = |pk: &[u8], msg: &[u8]| [Self::h(&[pk, msg]), Self::h(&[msg])].concat();
        match (scheme, op, args) {
            ("ed25519" | "bip340", "pk", [sk]) => Some(Self::h(&[sk])),
            ("ed25519" | "bip340", "sign", [sk, msg]) => Some(sig(&Self::h(&[sk]), msg)),
            ("ed25519" | "bip340", "verify", [pk, msg, t]) => {
                Some(vec![u8::from(sig(pk, msg) == *t)])
            }
            ("dhkem_x25519_hkdf_sha256", "pk", [sk]) => Some(Self::h(&[sk])),
            ("dhkem_x25519_hkdf_sha256", "encaps", [_, r]) => Some(Self::h(&[r])),
            ("dhkem_x25519_hkdf_sha256", "key", [pk, r]) => Some(Self::h(&[pk, &Self::h(&[r])])),
            ("dhkem_x25519_hkdf_sha256", "decaps", [sk, c]) => Some(Self::h(&[&Self::h(&[sk]), c])),
            _ => None,
        }
    }
}

#[test]
fn with_schemes_an_attack_stands_pending_its_replay() {
    use super::{AttackOptions, attack};
    let run = |path: &str| {
        let src = std::fs::read_to_string(format!(
            "{}/../../examples/primitives/{path}.mb",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let options = AttackOptions {
            schemes: Some(std::sync::Arc::new(Toy)),
            ..AttackOptions::default()
        };
        attack(&saved_tree(&src).unwrap(), &options, &mut rand_core::OsRng).unwrap()
    };
    let r = run("psk_corrupt");
    assert!(r.replay_required);
    for goal in ["secrecy Client.m", "secrecy Client.k"] {
        assert!(
            matches!(verdict(&r, goal), Verdict::Violated { .. }),
            "{goal}"
        );
    }
    let r = run("kdf_labels");
    assert!(is_holds(verdict(&r, "secrecy Client.m")));
    assert!(is_holds(verdict(&r, "secrecy Client.ek")));
    assert!(matches!(
        verdict(&r, "secrecy Client.mk"),
        Verdict::Violated { .. }
    ));
    let r = run("psk_channel");
    assert!(is_holds(verdict(&r, "secrecy Client.m")));
    for path in ["unbound_dh", "unbound_dh_bip340"] {
        let r = run(path);
        assert!(r.replay_required);
        assert!(
            matches!(verdict(&r, "secrecy Client.k"), Verdict::Violated { .. }),
            "{path}"
        );
    }
    for (path, goal) in [
        ("signed_kem", "secrecy Server.k"),
        ("kem_unsigned", "secrecy Client.k"),
    ] {
        let r = run(path);
        assert!(
            matches!(verdict(&r, goal), Verdict::Violated { .. }),
            "{path}"
        );
    }
    let r = run("signed_kem_ecdsa");
    assert!(unknown(
        verdict(&r, "secrecy Server.k"),
        "which has no implementation of `S` (ecdsa_secp256k1) yet"
    ));
}

#[test]
fn a_groupless_protocol_has_its_twins_verdicts() {
    let kinds = |path: &str| {
        let r = run_file(path);
        r.results
            .iter()
            .map(|g| (g.goal.clone(), std::mem::discriminant(&g.verdict)))
            .collect::<Vec<_>>()
    };
    let (none, group) = (
        kinds("primitives/hash_commit"),
        kinds("primitives/hash_commit_group"),
    );
    assert_eq!(none, group);
    assert!(is_holds(verdict(
        &run_file("primitives/hash_commit"),
        "secrecy Alice.choice"
    )));
}
