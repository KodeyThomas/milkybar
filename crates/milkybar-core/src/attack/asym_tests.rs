//! The signature and KEM theories and the probabilistic rule (attack README,
//! WS15 M15.9).

use super::Verdict;
use super::tests::{is_holds, run_file, run_src, verdict};

fn unknown(v: &Verdict, why: &str) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains(why))
}

/// DHKEM runs on the VM (WS20 part a M5b), so its attack waits only for the schemes and the
/// replay, which these runs, with no schemes, do not have.
const NO_SCHEMES: &str = "this run had no implementation";
const FAILURE: &str = "decryption-failure event";

#[test]
fn the_examples_have_their_verdicts() {
    let r = run_file("primitives/kem_static");
    assert!(is_holds(verdict(&r, "secrecy Client.k")));
    assert!(is_holds(verdict(&r, "secrecy Server.sk")));
    assert!(unknown(verdict(&r, "secrecy Server.k"), NO_SCHEMES));
    let r = run_file("primitives/kem_static_mlkem");
    assert!(is_holds(verdict(&r, "secrecy Client.k")));
    assert!(is_holds(verdict(&r, "secrecy Server.sk")));
    assert!(unknown(verdict(&r, "secrecy Server.k"), FAILURE));
    let r = run_file("primitives/signed_kem");
    assert!(is_holds(verdict(&r, "secrecy Client.k")));
    assert!(is_holds(verdict(&r, "secrecy Server.ssk")));
    assert!(unknown(verdict(&r, "secrecy Server.k"), NO_SCHEMES));
    let r = run_file("primitives/signed_kem_ecdsa");
    for goal in ["secrecy Client.k", "secrecy Server.ssk"] {
        assert!(unknown(verdict(&r, goal), "best-effort"), "{goal}");
    }
    let r = run_file("primitives/kem_unsigned");
    assert!(unknown(
        verdict(&r, "secrecy Client.k"),
        "decapsulated from"
    ));
    assert!(is_holds(verdict(&r, "secrecy Server.esk")));
}

/// A signed KEM offer with `body` in place of Client's step.
fn offer(body: &str, extra: &str) -> String {
    format!(
        r#"protocol P {{
            group G = Ristretto255;
            sig S = ed25519;
            kem Q = dhkem_x25519_hkdf_sha256;
            role Server {{ secret ssk = random(S.Sk); public vk = S.pk(ssk); }}
            role Client {{ knows Server.vk; }}
            step offer {{
                Server {{ secret esk = random(Q.Sk); let epk = Q.pk(esk); let t = S.sign(ssk, epk); }}
                Server -> Client: epk; Server -> Client: t;
            }}
            step answer {{
                Client {{ {body} secret r = random(Q.Coins); let c = Q.encaps(epk, r); secret k = Q.key(epk, r); }}
                Client -> Server: c;
            }}
            {extra}
            threat {{ sessions Client = 2, Server = 2; network active; }}
            goal secrecy Client.k;
        }}"#
    )
}

#[test]
fn a_step_signature_check_keeps_the_key_secret() {
    let r = run_src(&offer("assert S.verify(vk, epk, t);", ""));
    assert!(is_holds(verdict(&r, "secrecy Client.k")));
}

#[test]
fn a_check_only_in_verify_does_not_protect_the_step() {
    // The offer is checked after Client has encapsulated: the attacker's epk.
    let r = run_src(&offer("", "verify Client { assert S.verify(vk, epk, t); }"));
    assert!(unknown(
        verdict(&r, "secrecy Client.k"),
        "decapsulated from"
    ));
}

#[test]
fn a_known_signing_key_is_a_gap() {
    // The menu builds no signature, so a forgeable check is UNKNOWN, not HOLDS.
    let src = offer("assert S.verify(vk, epk, t);", "")
        .replace("network active;", "network active; leak Server.ssk;");
    let r = run_src(&src);
    assert!(unknown(verdict(&r, "secrecy Client.k"), "forged signature"));
}

#[test]
fn a_second_signing_site_is_a_gap() {
    let src = offer("assert S.verify(vk, epk, t);", "").replace(
        "let t = S.sign(ssk, epk);",
        "let t = S.sign(ssk, epk); let u = S.sign(ssk, esk);",
    );
    let r = run_src(&src);
    assert!(unknown(verdict(&r, "secrecy Client.k"), "sites"));
}

#[test]
fn a_signature_reveals_its_message() {
    let r = run_src(
        &offer("assert S.verify(vk, epk, t);", "")
            .replace("goal secrecy Client.k;", "goal secrecy Server.esk;")
            .replace(
                "let t = S.sign(ssk, epk);",
                "let t = S.sign(ssk, epk, esk);",
            )
            .replace("S.verify(vk, epk, t)", "S.verify(vk, epk, esk, t)"),
    );
    assert!(!is_holds(verdict(&r, "secrecy Server.esk")));
}

#[test]
fn reused_coins_are_a_gap() {
    let src = r#"protocol P {
        group G = Ristretto255;
        kem Q = dhkem_x25519_hkdf_sha256;
        role A { secret sk = random(Q.Sk); public pk = Q.pk(sk); }
        role B { knows A.pk; }
        step s { B { secret r = random(Q.Coins); let c = Q.encaps(pk, r); let d = Q.encaps(pk, r); secret k = Q.key(pk, r); } B -> A: c; B -> A: d; }
        threat { sessions A = 1, B = 1; network active; }
        goal secrecy B.k;
    }"#;
    let r = run_src(src);
    assert!(unknown(verdict(&r, "secrecy B.k"), "coin reuse"));
}
