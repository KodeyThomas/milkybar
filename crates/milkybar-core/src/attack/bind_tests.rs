use super::bind::tag_binding;
use super::goals::Agreement;
use super::tests::{is_holds, run_file, run_src, verdict};

/// MAC and commitment tags that bind the agreed values hold: a static DH key
/// the attacker never derives, or a commitment pinned with `knows`.
#[test]
fn binding_tags_settle_agreement() {
    for path in [
        "corpus/dh_mac_hash",
        "corpus/kex_static_auth_fix_ok",
        "corpus/reflection_role_bound_fix_ok",
        "corpus/commit_reveal_trusted_ok",
    ] {
        let r = run_file(path);
        for g in r.results.iter().filter(|g| g.goal.starts_with("agreement")) {
            assert!(is_holds(&g.verdict), "{path}: {}: {:?}", g.goal, g.verdict);
        }
    }
}

const MAC: &str = r#"protocol T { group G = Ristretto255;
  role A { secret a = random(Scalar); public PA = a * G; knows B.PB; }
  role B { secret b = random(Scalar); public PB = b * G; knows A.PA; }
  step key { A { let K = hash_scalar("k", a * PB); } B { let K = hash_scalar("k", b * PA); } }
  step msg {
    A { let m = random(Scalar); let n = random(Scalar); let t = hash("mac", m, K); }
    A -> B: m; A -> B: n; reveal A -> B: t;
  }
  verify B { assert t == hash("mac", m, K); }
  threat { sessions A = 1, B = 1; network active; }
  goal agreement B accepts with A on { m, t }; }"#;

/// Each guard of the rule: an agreed value the tag does not bind, several
/// sessions (replay), a key the attacker derives, and a key computed from a
/// delivered value. None of them may be HOLDS.
#[test]
fn tags_that_do_not_bind_are_not_holds() {
    assert!(is_holds(verdict(&run_src(MAC), "agreement")));
    for (from, to) in [
        ("on { m, t }", "on { m, n, t }"),
        ("sessions A = 1, B = 1", "sessions A = 2, B = 2"),
        ("secret a =", "public a ="),
        ("knows A.PA; }", "} step pub { A -> B: PA; }"),
    ] {
        let src = MAC.replace(from, to);
        assert_ne!(src, MAC);
        let r = run_src(&src);
        assert!(!is_holds(verdict(&r, "agreement")), "{to}: {:?}", r.results);
    }
}

/// A `knows` import that a wire to the verifier can overwrite is not pinned,
/// even when the oracle search is capped before it finds the forgery.
#[test]
fn overwritable_imports_are_not_pinned() {
    let path = format!(
        "{}/../../examples/corpus/commit_reveal_trusted_ok.mb",
        env!("CARGO_MANIFEST_DIR")
    );
    let src = std::fs::read_to_string(path).unwrap();
    let vars = ["commitment", "choice", "blind"].map(String::from);
    let goal = Agreement {
        verifier: "Bob",
        peer: "Alice",
        vars: &vars,
        injective: false,
    };
    let binding = |src: &str| tag_binding(&crate::parser::parse_str(src).expect("parse"), &goal);
    assert!(binding(&src).is_some());
    let overwritten = src.replace("choice, blind;", "choice, blind, commitment;");
    assert_ne!(overwritten, src);
    assert!(binding(&overwritten).is_none());
}
