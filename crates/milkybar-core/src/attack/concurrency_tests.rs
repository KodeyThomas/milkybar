use super::Verdict;
use super::concurrency::{Kind, LIFTED, REASON, ros_risk, shape, shapes};
use super::tests::{is_holds, run_file, run_src, verdict};

fn example(name: &str) -> String {
    let path = format!("{}/../../examples/{name}.mb", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(path).unwrap()
}

fn parse(src: &str) -> crate::ast::Protocol {
    crate::parser::parse_str(src).unwrap()
}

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

/// The guard lifts for the aggregate shape (README §4.7): interleaved,
/// exhaustive, and no signer's challenge steerable after its nonce is out.
#[test]
fn an_aggregate_with_no_ros_precondition_lifts_the_guard() {
    let src = example("concurrent/nonce_fold");
    let p = parse(&src);
    assert_eq!(
        shapes(&p),
        [(
            Kind::Aggregate,
            "`R` in A sums nonces of A and B".to_string()
        )]
    );
    assert_eq!(ros_risk(&p), None);
    let r = run_src(&src);
    assert!(r.exhaustive);
    let v = verdict(&r, "soundness A");
    assert!(
        matches!(v, Verdict::Holds(m) if m.contains(LIFTED)),
        "{v:?}"
    );
}

/// Without interleaving, or with a sampled menu, the guard stays; with a leak
/// or a corruption the goal is not HOLDS either way.
#[test]
fn the_guard_stays_without_each_condition() {
    let src = example("concurrent/nonce_fold");
    let line = "threat { sessions B = 2; interleave; }";
    assert!(src.contains(line));
    for (threat, sampled) in [
        ("threat { sessions B = 2; }", false),
        ("threat { sessions B = 3; interleave; }", true),
    ] {
        let r = run_src(&src.replace(line, threat));
        assert_eq!(r.exhaustive, !sampled, "{threat}");
        let v = verdict(&r, "soundness A");
        assert!(guarded(v), "{threat}: {v:?}");
    }
    for threat in [
        "threat { sessions B = 2; interleave; leak A.xa; }",
        "threat { sessions B = 2; interleave; corrupt A; }",
    ] {
        let r = run_src(&src.replace(line, threat));
        let v = verdict(&r, "soundness A");
        assert!(!is_holds(v), "{threat}: {v:?}");
    }
}

/// Two-round MuSig and blind Schnorr hand the signer its challenge after its
/// nonce is out, which is ROS's precondition, so they keep their UNKNOWN.
#[test]
fn a_challenge_delivered_after_the_nonce_is_a_ros_risk() {
    for (name, role) in [
        ("concurrent/musig_2of2", "`sb` of B"),
        ("concurrent/blind_schnorr", "`s` of Signer"),
        ("goals/musig_2of2", "`sb` of B"),
    ] {
        let why = ros_risk(&parse(&example(name))).expect(name);
        assert!(
            why.contains(role) && why.contains("depends on `c`"),
            "{name}: {why}"
        );
    }
}

/// Three-round MuSig: each signer commits to its nonce point before either
/// reveals one and checks the other's reveal against that commitment.
const MUSIG_3ROUND: &str = r#"protocol MuSig3 {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    threat { sessions B = 2; interleave; }
    role B { secret xb = random(Scalar); public XB = xb * G; knows A.X; }
    role A { secret xa = random(Scalar); knows B.XB; public X = xa * G + XB; }
    role V { knows A.X; }
    step commit_b { B { nonce kb = random(Scalar); let RB = kb * G; let tb = hash("com", RB); } B -> A: tb; }
    step commit_a { A { nonce ka = random(Scalar); let RA = ka * G; let ta = hash("com", RA); } A -> B: ta; }
    step reveal_b { B -> A: RB; }
    step reveal_a { A { assert hash("com", RB) == tb; } A -> B: RA; }
    step cosign {
        B { assert hash("com", RA) == ta; let RS = RA + RB; let cb = hash_scalar("musig", X, RS); let sb = kb + cb * xb; }
        B -> A: sb;
    }
    step sign { A { let R = RA + RB; let c = hash_scalar("musig", X, R); let s = ka + c * xa + sb; } A -> V: R, s; }
    verify V { assert s * G == R + hash_scalar("musig", X, R) * X; }
    goal soundness V accepts => knows A.xa;
}"#;

/// A commitment received before the reveal and checked before the response
/// binds the late value; without the check, or with the commitment arriving
/// after the reveal, the late value is a ROS risk.
#[test]
fn a_commitment_binds_a_value_received_after_the_nonce() {
    assert_eq!(ros_risk(&parse(MUSIG_3ROUND)), None);
    let unchecked = MUSIG_3ROUND.replace(r#"assert hash("com", RA) == ta; "#, "");
    let why = ros_risk(&parse(&unchecked)).expect("unchecked");
    assert!(why.contains("`sb` of B depends on `RA`"), "{why}");
    let late = MUSIG_3ROUND
        .replace("} A -> B: ta; }", "} }")
        .replace("A -> B: RA;", "A -> B: RA, ta;");
    let why = ros_risk(&parse(&late)).expect("late");
    assert!(why.contains("`sb` of B depends on `RA`"), "{why}");
}

/// Three-round MuSig also unblinds (A offsets B's response by its own
/// nonce). Its six wire slots per session give a sampled menu, so the guard
/// stays even though no signer's challenge is steerable.
#[test]
fn three_round_musig_stays_guarded_on_a_sampled_menu() {
    let kinds: Vec<Kind> = shapes(&parse(MUSIG_3ROUND))
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert!(kinds.contains(&Kind::Aggregate) && kinds.contains(&Kind::Unblinding));
    let r = run_src(MUSIG_3ROUND);
    assert!(!r.exhaustive);
    let v = verdict(&r, "soundness V");
    assert!(!is_holds(v), "{v:?}");
}

/// The summed-responses and unblinding shapes lift as the aggregate does
/// (README §4.7), each on its acceptance example, and stay guarded when the
/// interleaved menu is sampled or sessions run sequentially.
#[test]
fn summed_responses_and_unblinding_lift_the_guard() {
    for (name, kind, shape, goal) in [
        (
            "concurrent/response_sum",
            Kind::Responses,
            "`s` in V sums responses of S to different nonces",
            "soundness V",
        ),
        (
            "concurrent/unblind_offset",
            Kind::Unblinding,
            "`s2` in U unblinds the response of S",
            "soundness U",
        ),
    ] {
        let src = example(name);
        let p = parse(&src);
        assert_eq!(shapes(&p), [(kind, shape.to_string())], "{name}");
        assert_eq!(ros_risk(&p), None, "{name}");
        let r = run_src(&src);
        assert!(r.exhaustive, "{name}");
        let v = verdict(&r, goal);
        assert!(
            matches!(v, Verdict::Holds(m) if m.contains(LIFTED)),
            "{name}: {v:?}"
        );
        let line = "threat { sessions S = 2; interleave; }";
        assert!(src.contains(line), "{name}");
        for (threat, sampled) in [
            ("threat { sessions S = 2; }", false),
            ("threat { sessions S = 3; interleave; }", true),
        ] {
            let r = run_src(&src.replace(line, threat));
            assert_eq!(r.exhaustive, !sampled, "{name}");
            let v = verdict(&r, goal);
            assert!(guarded(v), "{name}, sampled {sampled}: {v:?}");
        }
    }
}

/// A `public` binding reveals a nonce as a send does: published before the
/// other signer's commitment arrives, B's nonce leaves that commitment late.
#[test]
fn a_public_binding_reveals_the_nonce() {
    let published = MUSIG_3ROUND.replace("let RB = kb * G;", "public RB = kb * G;");
    assert_ne!(published, MUSIG_3ROUND);
    let why = ros_risk(&parse(&published)).expect("published");
    assert!(why.contains("`sb` of B depends on `RA`"), "{why}");
}
