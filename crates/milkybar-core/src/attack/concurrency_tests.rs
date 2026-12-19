use super::Verdict;
use super::concurrency::{REASON, shape};
use super::tests::{is_holds, run_file, verdict};

fn shape_of(name: &str) -> Option<String> {
    let path = format!("{}/../../examples/{name}.mb", env!("CARGO_MANIFEST_DIR"));
    shape(&crate::parser::parse_str(&std::fs::read_to_string(path).unwrap()).unwrap())
}

fn guarded(v: &Verdict) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains(REASON))
}

#[test]
fn musig_aggregates_two_signers_nonces() {
    let s = shape_of("goals/musig_2of2").expect("shape");
    assert!(s.contains("sums nonces of"), "{s}");
    let r = run_file("goals/musig_2of2");
    assert!(is_holds(verdict(&r, "secrecy A.xa")));
    for g in ["soundness", "agreement"] {
        assert!(!is_holds(verdict(&r, g)), "{g}");
    }
}

#[test]
fn blind_schnorr_unblinds_the_signers_response() {
    let s = shape_of("goals/blind_schnorr").expect("shape");
    assert_eq!(s, "`s2` in User unblinds the response of Signer");
    let r = run_file("goals/blind_schnorr");
    assert!(is_holds(verdict(&r, "secrecy")));
    for g in ["soundness", "agreement"] {
        assert!(!is_holds(verdict(&r, g)), "{g}");
    }
}

/// Two signers that each sign on their own keep their special-soundness HOLDS.
#[test]
fn separate_signers_are_not_guarded() {
    assert_eq!(shape_of("goals/two_signers"), None);
    let r = run_file("goals/two_signers");
    for g in ["secrecy A", "secrecy B", "soundness VA", "soundness VB"] {
        assert!(is_holds(verdict(&r, g)), "{g}");
    }
}

/// The same signers with their responses summed into one output: each
/// soundness HOLDS becomes UNKNOWN, with the special-soundness reasoning kept.
#[test]
fn summed_responses_turn_soundness_holds_unknown() {
    let s = shape_of("goals/half_aggregate").expect("shape");
    assert_eq!(s, "`s` in Agg sums nonces of A and B");
    let r = run_file("goals/half_aggregate");
    for g in ["soundness VA", "soundness VB"] {
        let v = verdict(&r, g);
        assert!(guarded(v), "{g}: {v:?}");
        assert!(matches!(v, Verdict::Unknown(m) if m.starts_with("special soundness")));
    }
}

/// One proof with a response per secret (Okamoto's `s1*G + s2*H`) is not two
/// signing sessions, and neither is plain Schnorr.
#[test]
fn single_proofs_are_not_guarded() {
    for name in ["corpus/okamoto", "corpus/chaum_pedersen", "goals/schnorr"] {
        assert_eq!(shape_of(name), None, "{name}");
    }
}

/// A sum inside a product is multiplied out: `(sa + sb) * G` aggregates too.
#[test]
fn a_sum_inside_a_product_is_an_aggregate() {
    let path = format!(
        "{}/../../examples/goals/half_aggregate.mb",
        env!("CARGO_MANIFEST_DIR")
    );
    let src = std::fs::read_to_string(path).unwrap();
    let inline = src.replace("let s = sa + sb;", "let S = (sa + sb) * G;");
    assert_ne!(inline, src);
    let s = shape(&crate::parser::parse_str(&inline).unwrap()).expect("shape");
    assert_eq!(s, "`S` in Agg sums nonces of A and B");
}

/// `name` with `threat { rom programmable; }` added after its group line.
fn rom_programmable(name: &str) -> super::AttackReport {
    let path = format!("{}/../../examples/{name}.mb", env!("CARGO_MANIFEST_DIR"));
    let src = std::fs::read_to_string(path).unwrap().replacen(
        "hash sha256;",
        "hash sha256;\n    threat { rom programmable; }",
        1,
    );
    super::tests::run_src(&src)
}

/// Under `rom programmable` a guarded HOLDS carries a RosLinear note.
#[test]
fn rom_programmable_notes_the_guarded_goals() {
    let plain = run_file("goals/half_aggregate");
    assert!(!plain.notes.iter().any(|n| n.starts_with("RosLinear")));
    let r = rom_programmable("goals/half_aggregate");
    for g in ["soundness VA", "soundness VB"] {
        assert!(guarded(verdict(&r, g)), "{g}");
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with(&format!("RosLinear: `{g}")) && n.contains("README.md §4.5")),
            "{g}: {:?}",
            r.notes
        );
    }
}

/// `rom programmable` never gives HOLDS, and notes nothing off the guarded shapes.
#[test]
fn rom_programmable_never_holds() {
    let r = rom_programmable("goals/two_signers");
    assert!(!r.notes.iter().any(|n| n.starts_with("RosLinear")));
    for g in ["secrecy A", "secrecy B", "soundness VA", "soundness VB"] {
        let v = verdict(&r, g);
        assert!(
            matches!(v, Verdict::Unknown(m) if m.contains("rom programmable")),
            "{g}: {v:?}"
        );
    }
}
