use super::Verdict;
use super::tests::{is_attack, run_file, run_src, verdict};

/// Held-out r06 (an inverse of the attacker's own `m'`), r07 and r08 (a MAC
/// keyed by DH with an attacker-chosen point) are forged by recomputing the tag.
#[test]
fn recomputed_tags_forge_agreement() {
    for path in [
        "heldout/r06_inv_tag",
        "heldout/r07_two_step_relay",
        "heldout/r08_dh_mac_bound_tag",
    ] {
        let r = run_file(path);
        let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else {
            panic!("{path}: expected an attack");
        };
        assert!(
            derivation
                .iter()
                .any(|l| l.contains("derives before that slot")),
            "{path}: {derivation:?}"
        );
    }
}

/// A tag keyed by a static DH secret is never recomputed or reflected.
#[test]
fn keyed_tags_are_not_forged() {
    for path in ["corpus/dh_mac_hash", "corpus/kex_static_auth_fix_ok"] {
        let r = run_file(path);
        assert!(r.results.iter().all(|g| !is_attack(&g.verdict)), "{path}");
    }
}

/// The verifier draws `y` after it receives `t`, so no attacker can send
/// `hash_scalar("late", y)` in time; the value is on the wire only later.
#[test]
fn oracle_values_must_be_derivable_before_their_slot() {
    let r = run_src(
        r#"protocol P { group G = Ristretto255; role A { } role B { }
          step one { A { let t = random(Scalar); } A -> B: t; }
          step two { B { let y = random(Scalar); } B -> A: y; }
          verify B { assert t == hash_scalar("late", y); }
          threat { sessions A = 1, B = 1; network active; }
          goal agreement B accepts with A on { t }; }"#,
    );
    assert!(!is_attack(verdict(&r, "agreement")));
}
