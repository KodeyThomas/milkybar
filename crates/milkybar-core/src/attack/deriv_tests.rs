use std::collections::BTreeSet;

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use super::algebra::Poly;
use super::attack;
use super::budget::MAX_KNOW_CELLS;
use super::budget::WorkBudget;
use super::deriv::DAtom;
use super::deriv::Deriv;
use super::deriv::DerivTerm;
use super::deriv::ItemPath;
use super::fragment::in_fragment;
use super::goals::agreement_violated_target;
use super::know::KnowledgeSpec;
use super::know::build_knowledge;
use super::linalg::Space;
use super::search::prettify;
use super::search::solution_score;
use super::sim::Opt;
use super::sim::send_slots;
use super::sim::simulate;
use super::tests::{is_secrecy_gap, run_src as attack_report, run_src as report, verdict};
use super::{AttackOptions, AttackReport, GoalResult, Verdict};

fn only(r: &AttackReport) -> &Verdict {
    assert_eq!(r.results.len(), 1, "these protocols declare one goal");
    &r.results[0].verdict
}

fn is_attack(v: &Verdict) -> bool {
    matches!(v, Verdict::Violated { .. })
}

fn is_holds(v: &Verdict) -> bool {
    matches!(v, Verdict::Holds(_))
}

fn derivation(v: &Verdict) -> Option<String> {
    match v {
        Verdict::Violated { derivation, .. } if !derivation.is_empty() => {
            Some(derivation.join(", "))
        }
        _ => None,
    }
}

#[test]
fn b1_large_basis_still_yields_the_forgery() {
    let r = attack_report(
        r"protocol MaxDerivSeeds {
            group G = Ristretto255;
            role Params {
                public p1 = random(Scalar); public p2 = random(Scalar);
                public p3 = random(Scalar); public p4 = random(Scalar);
                public p5 = random(Scalar);
            }
            role Prover { secret x = random(Scalar); public X = x * G; secret a = random(Scalar); }
            role Verifier {
                knows Prover.X; knows Prover.a;
                secret c1 = random(Scalar); secret c2 = random(Scalar);
            }
            step prove {
                Prover { nonce k = random(Scalar); let u = a; let R = k * G; let s = 2 * k + x; }
                Prover -> Verifier: u, R, s;
            }
            verify Verifier {
                assert u == a;
                assert (c1 + c2) * s * G == (c1 + c2) * (2 * R + X);
            }
            goal agreement Verifier accepts with Prover on { u, R, s };
        }",
    );
    assert!(is_attack(only(&r)), "expected the forgery: {:?}", only(&r));
}

#[test]
fn b2_scaling_a_delivered_message_is_found() {
    let r = attack_report(
        r"protocol ScaleOnly {
            group G = Ristretto255;
            role Prover {
                secret c = random(Scalar);
                nonce k = random(Scalar);
                let R = k * G;
                let s = c * (k - 1) + 1;
            }
            role Verifier { knows Prover.c; }
            step send { Prover -> Verifier: R, s; }
            verify Verifier { assert (s - 1) * G == c * (R - G); }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert!(
        is_attack(only(&r)),
        "expected R' = 2R - G to be replayed: {:?}",
        only(&r)
    );
}

#[test]
fn b3a_an_unconstrained_message_does_not_mask_the_forgery() {
    let r = attack_report(
        r"protocol UnconstrainedFirst {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let aux = random(Scalar); let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: aux, R, s;
            }
            verify Verifier { assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert!(
        is_attack(only(&r)),
        "expected the forgery on R and s: {:?}",
        only(&r)
    );
}

#[test]
fn b3b_a_dependent_basis_row_does_not_mask_the_forgery() {
    let r = attack_report(
        r"protocol LinDepBasis {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let pk = X; let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: pk, R, s;
            }
            verify Verifier { assert pk == X; assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert!(
        is_attack(only(&r)),
        "expected the forgery on R and s: {:?}",
        only(&r)
    );
}

#[test]
fn b4_out_of_fragment_and_budget_cuts_are_unknown() {
    let r = attack_report(
        r"protocol TruncatedBasis {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar); let R = k * G; let s = 2 * k + 3 * x;
                    let a0 = random(Scalar); let b0 = random(Scalar);
                    let a1 = random(Scalar); let b1 = random(Scalar);
                    let a2 = random(Scalar); let b2 = random(Scalar);
                    let a3 = random(Scalar); let b3 = random(Scalar);
                    let a4 = random(Scalar); let b4 = random(Scalar);
                    let a5 = random(Scalar); let b5 = random(Scalar);
                    let a6 = random(Scalar); let b6 = random(Scalar);
                    let a7 = random(Scalar); let b7 = random(Scalar);
                    let a8 = random(Scalar); let b8 = random(Scalar);
                    let a9 = random(Scalar); let b9 = random(Scalar);
                    let q1 = (a0 + b0) * (a1 + b1); let q2 = q1 * (a2 + b2);
                    let q3 = q2 * (a3 + b3);        let q4 = q3 * (a4 + b4);
                    let q5 = q4 * (a5 + b5);        let q6 = q5 * (a6 + b6);
                    let q7 = q6 * (a7 + b7);        let q8 = q7 * (a8 + b8);
                    let aux = q8 * (a9 + b9);
                }
                Prover -> Verifier: R, s, aux;
            }
            verify Verifier { assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert_out_of_fragment(&r, &["degree above 2"]);
    assert_unknown_out_of_fragment(only(&r));

    let mut src = String::from("protocol BigBasis { group G = Ristretto255; role Params {");
    for i in 0..20 {
        src.push_str(&format!("public p{i} = random(Scalar); "));
    }
    src.push_str(
        "} role Prover { knows Params.p0; } role Verifier { knows Params.p0; } \
         step s1 { Prover { let m = p0; } Prover -> Verifier: m; } \
         verify Verifier { assert m == p0; } goal agreement Verifier accepts with Prover on { m }; }",
    );
    let r = attack_report(&src);
    assert_stopped_unknown(only(&r));
    assert!(
        r.notes.iter().any(
            |n| n.contains("hit a budget") && (n.contains("too large") || n.contains("budget"))
        ),
        "a budget-cut in-fragment search must say so in a note: {:?}",
        r.notes
    );
}

#[test]
fn b5_passive_network_yields_no_derived_tampering() {
    let r = attack_report(
        r"protocol PassiveSchnorr {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            threat { network passive; }
            goal agreement Verifier accepts with Prover on { X, R, c, s };
        }",
    );
    assert!(
        !r.has_attack(),
        "a passive network must not be attacked: {:?}",
        only(&r)
    );
    assert_out_of_fragment(&r, &["passive"]);
    assert!(
        is_holds(only(&r)),
        "passive menu verdict is HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn b6_rejected_derivation_is_not_reported_as_confirmed() {
    let r = attack_report(
        r#"protocol FalseConfirmExact {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover {
                    nonce k = random(Scalar); let R = k * G; let s = k + 3 * x;
                    let h = hash_scalar("bind", R); let tag = random(Scalar);
                }
                Prover -> Verifier: R, s, h;
            }
            step guard {
                Verifier { assert h == hash_scalar("bind", R); let tag = random(Scalar); }
            }
            verify Verifier { assert s * G == R + 3 * X; }
            threat { sessions Prover = 2, Verifier = 2; }
            goal agreement Verifier accepts with Prover on { tag };
        }"#,
    );
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            derivation.is_empty(),
            "a derivation the target session rejects must never be reported as confirmed: {derivation:?}"
        );
    }
}

#[test]
fn b7_step_level_hash_is_seen_as_nonlinear() {
    let r = attack_report(
        r#"protocol StepHashHidesAttack {
            group G = Ristretto255;
            role Prover {}
            role Verifier {}
            step s1 {
                Prover {
                    let a = random(Scalar); let h = hash_scalar("t", a);
                    let d = random(Scalar); let c = 2 * d + 1;
                }
                Prover -> Verifier: a, h, d, c;
            }
            step s2 { Verifier { let hv = hash_scalar("t", a); } }
            verify Verifier { assert hv == h; assert c == 2 * d + 1; }
            goal agreement Verifier accepts with Prover on { a, h, d, c };
        }"#,
    );
    assert_oracle_attack(only(&r));
}

#[test]
fn b8a_unused_bytes_is_out_of_fragment() {
    let r = attack_report(
        r"protocol ForgeWithBytes {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { let tag = random(Bytes); nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: tag, R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert_out_of_fragment(&r, &["Bytes"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn b8b_a_reachable_bytes_message_is_out_of_fragment() {
    let r = attack_report(
        r"protocol BytesPresent {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    let tag = random(Bytes);
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + 3 * x;
                }
                Prover -> Verifier: tag, R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert_out_of_fragment(&r, &["Bytes"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn b9_a_seen_scalar_times_the_generator_is_in_the_span() {
    let r = attack_report(
        r"protocol MissingScalarTimesG {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier {}
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let R = x * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c * G; }
            goal agreement Verifier accepts with Prover on { R, c };
        }",
    );
    assert!(is_attack(only(&r)), "expected R' = c * G: {:?}", only(&r));
}

#[test]
fn b10_a_public_value_survives_a_later_wire_with_the_same_name() {
    let r = attack_report(
        r"protocol PublicDropped {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            role Observer {}
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; }
                Prover -> Verifier: R;
                Prover -> Observer: X;
            }
            verify Verifier { assert R == 5 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }",
    );
    match only(&r) {
        Verdict::Violated { derivation, .. } => {
            assert!(
                derivation.iter().any(|d| d.contains("Prover.X")),
                "the forged R must use the public X, not just scale R: {derivation:?}"
            );
        }
        other => panic!("expected R' = 5 * Prover.X: {other:?}"),
    }
}

#[test]
fn b11a_corrupt_threat_model_is_out_of_fragment() {
    let r = attack_report(
        r"protocol CorruptHelperNeeded {
            group G = Ristretto255;
            role Helper { secret h = random(Scalar); }
            role Prover { knows Helper.h; secret x = random(Scalar); }
            role Verifier { knows Helper.h; }
            step prove { Prover { let m = x; } Prover -> Verifier: m; }
            verify Verifier { assert m == h; }
            threat { corrupt Helper; }
            goal agreement Verifier accepts with Prover on { m };
        }",
    );
    assert_out_of_fragment(&r, &["corrupt"]);
    assert_oracle_attack(only(&r));
}

#[test]
fn b11b_secrecy_does_not_claim_a_derivation_search() {
    let r = attack_report(
        r"protocol LinearMaskZero {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob { let c = random(Scalar); }
            step s1 { Bob -> Alice: c; }
            step s2 { Alice { nonce k = random(Scalar); let m = (c - 2) * k + x; } Alice -> Bob: m; }
            goal secrecy Alice.x;
        }",
    );
    match only(&r) {
        Verdict::Violated { derivation, .. } => {
            assert!(
                derivation.iter().any(|d| d.contains("c' = 2")),
                "expected c' = 2: {derivation:?}"
            );
        }
        other => panic!("delivering 2 zeroes the mask, so x leaks: {other:?}"),
    }
    let holds = report(
        r"protocol S {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; } Prover -> Verifier: R; }
            goal secrecy Prover.x;
        }",
    );
    if let Verdict::Holds(msg) = only(&holds) {
        assert!(
            !msg.contains("derivation search"),
            "secrecy has no derivation search: {msg}"
        );
    }
}

fn assert_stopped_unknown(v: &Verdict) {
    assert!(
        matches!(v, Verdict::Unknown(m) if m.contains("derivation search stopped early")),
        "a cut-short derivation search leaves the goal UNKNOWN: {v:?}"
    );
}

#[test]
fn b11c_tampering_a_message_to_the_prover_is_stopped_with_a_note() {
    let r = attack_report(
        r"protocol TamperProver {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier { knows Prover.x; }
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let s = c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s == c * x; }
            goal agreement Verifier accepts with Prover on { c, s };
        }",
    );
    assert_stopped_unknown(only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("computed from an earlier delivered value")),
        "the note must say why the search stopped: {:?}",
        r.notes
    );
}

#[test]
fn b12_verifier_feedback_never_reports_holds() {
    let r = attack_report(
        r"protocol VerifierFeedback {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier {}
            step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; }
            step s2 { Verifier { let b = a + 1; } Verifier -> Prover: b; }
            step s3 { Prover { let s = b + 2; } Prover -> Verifier: s; }
            verify Verifier { assert s == a + 7; }
            goal agreement Verifier accepts with Prover on { a, s };
        }",
    );
    assert!(
        !is_holds(only(&r)),
        "the s' = s + 4 forgery must not be a HOLDS: {:?}",
        only(&r)
    );
    if let Some(d) = derivation(only(&r)) {
        assert!(d.contains("' ="), "{d}");
    }
}

#[test]
fn a_product_of_seen_scalars_times_the_generator_is_in_the_span() {
    let r = attack_report(
        r"protocol ProductTimesG {
            group G = Ristretto255;
            role Verifier { secret c1 = random(Scalar); secret c2 = random(Scalar); }
            role Prover {}
            step s1 { Verifier -> Prover: c1, c2; }
            step s2 { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c1 * c2 * G; }
            goal agreement Verifier accepts with Prover on { R, c1 };
        }",
    );
    assert!(is_attack(only(&r)), "expected R' = c1*c2*G: {:?}", only(&r));
}

#[test]
fn a_non_equality_assert_is_out_of_fragment() {
    let r = attack_report(
        r"protocol Neq {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; } Prover -> Verifier: R, s; }
            verify Verifier { assert s * G == R + 5 * X; assert R != 0 * G; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert_out_of_fragment(&r, &["not an equality"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn a_step_level_assert_is_out_of_fragment() {
    let r = attack_report(
        r"protocol StepAssert {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: R, s;
            }
            step check { Verifier { assert R == R; } }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert_out_of_fragment(&r, &["asserts inside a step"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn a_protocol_without_messages_needs_no_derivation_search() {
    let src = include_str!("../../../../examples/corpus/multiple_generators_distinct.mb");
    let r = attack_report(src);
    assert!(
        matches!(only(&r), Verdict::Holds(m) if m.contains("no step sends a message")),
        "{:?}",
        only(&r)
    );
    let sent = src.replace(
        "Bob {\n            assert G != H;\n        }",
        "Bob {\n            assert G != H;\n            let n = random(Scalar);\n        }\n        Bob -> Alice: n;",
    );
    assert_ne!(sent, src, "the step block was not rewritten");
    let r = attack_report(&sent);
    assert_out_of_fragment(&r, &["not an equality"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn b13_inv_with_no_argument_does_not_panic() {
    let proto = crate::inputs::saved_tree(
        "protocol InvPanic { role A { let x = inv(); } role B {} goal secrecy A.x; }",
    )
    .expect("parse");
    let _ = attack(&proto, &AttackOptions::default(), &mut OsRng);

    let proto = crate::inputs::saved_tree(
        "protocol InvPanic2 { role A { let x = inv(random(Scalar)); } role B {} step s { A -> B: x; } goal secrecy A.x; }",
    )
    .expect("parse");
    let _ = attack(&proto, &AttackOptions::default(), &mut OsRng);
}

#[test]
fn a_derived_delivery_never_falls_back_to_honest() {
    let proto = crate::inputs::saved_tree(
        r"protocol Fallback {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    )
    .expect("parse");
    let d = Deriv {
        point: true,
        terms: vec![DerivTerm {
            atom: DAtom::Item(ItemPath::Wire { slot: 999 }),
            coef: Scalar::ONE,
        }],
        text: "R' = (a wire that does not exist)".into(),
    };
    let config = vec![Opt::Derived(d)];
    let mut rng = OsRng;
    let res = simulate::<_, Scalar>(&proto, &mut rng, 1, &config, None, None);
    assert!(
        res.is_err(),
        "an unresolvable derivation must be an error, not a quiet fallback"
    );
}

#[test]
fn a_plain_run_has_no_markers() {
    let proto = crate::inputs::saved_tree(
        r"protocol Plain {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { let R = x * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == X; }
            goal agreement Verifier accepts with Prover on { R };
        }",
    )
    .expect("parse");
    let mut rng = OsRng;
    let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &[], None, None).expect("run");
    assert!(run.ctx.markers.is_empty());
    assert!(run.solve.is_none());
}

fn assert_out_of_fragment(r: &AttackReport, needles: &[&str]) {
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied")
                || n.contains("derivation search for") && n.contains("stopped early")),
        "the report must say the derivation search did not cover the goal: {:?}",
        r.notes
    );
    for n in needles {
        assert!(
            r.notes.iter().any(|note| note.contains(n)),
            "expected `{n}` in notes: {:?}",
            r.notes
        );
    }
    if let Verdict::Holds(msg) = only(r) {
        assert!(
            !msg.contains("complete for its whitelisted fragment"),
            "{msg}"
        );
        assert!(
            !msg.contains("plus a best-effort"),
            "a search that did not run must not claim it ran: {msg}"
        );
    }
}

fn assert_unknown_out_of_fragment(v: &Verdict) {
    match v {
        Verdict::Unknown(why) => assert!(
            why.contains("derivation search does not cover this protocol")
                || why.contains("derivation search stopped early"),
            "{why}"
        ),
        other => panic!("an out-of-fragment agreement miss must be UNKNOWN: {other:?}"),
    }
}

fn assert_holds_or_out_of_fragment(v: &Verdict) {
    match v {
        Verdict::Holds(why) => assert!(why.contains("hash that only"), "{why}"),
        other => assert_unknown_out_of_fragment(other),
    }
}

fn assert_free_hash_holds(r: &AttackReport, x: &GoalResult) {
    assert!(
        matches!(&x.verdict, Verdict::Holds(m) if m.contains("plus a best-effort")),
        "{:?}",
        x.verdict
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains(&format!("`{}`", x.goal)) && n.contains("hash.free/1")),
        "{:?}",
        r.notes
    );
}

fn assert_no_complete_claim(r: &AttackReport) {
    let dump = format!("{r:?}");
    assert!(
        !dump.contains("complete for its whitelisted fragment"),
        "{dump}"
    );
    for res in &r.results {
        if let Verdict::Holds(msg) = &res.verdict {
            assert!(
                !msg.contains("complete for its whitelisted fragment"),
                "{msg}"
            );
        }
    }
}

fn assert_oracle_attack(v: &Verdict) {
    match v {
        Verdict::Violated { trace, .. } => {
            assert!(trace.iter().any(|l| l.contains("DERIVED")), "{trace:?}");
        }
        other => panic!("expected the oracle search's attack: {other:?}"),
    }
}

fn assert_fragment_ok(src: &str, verifier: &str) {
    let proto = crate::inputs::saved_tree(src).expect("parse");
    assert!(
        in_fragment(&proto, verifier).is_ok(),
        "{:?}",
        in_fragment(&proto, verifier)
    );
}

#[test]
fn r2_b1_nested_hash_is_out_of_fragment() {
    let r = attack_report(
        r#"protocol NestedHashBytesVerify {
            group G = Ristretto255;
            role Prover {}
            role Verifier {}
            step s1 {
                Prover {
                    let a = random(Scalar);
                    let h = hash_scalar("h2", hash("h1", a));
                    let d = random(Scalar);
                    let e = 2 * d + 1;
                }
                Prover -> Verifier: a, h, d, e;
            }
            verify Verifier {
                assert hash_scalar("h2", hash("h1", a)) == h;
                assert e == 2 * d + 1;
            }
            goal agreement Verifier accepts with Prover on { a, h, d, e };
        }"#,
    );
    assert_out_of_fragment(&r, &["hash"]);
    assert_oracle_attack(only(&r));

    let r = attack_report(
        r#"protocol NestedHashFiatShamir {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar); let R = k * G;
                    let c = hash_scalar("c", hash("transcript", X, R));
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("c", hash("transcript", X, R)) * X; }
            goal agreement Verifier accepts with Prover on { X, R, s };
        }"#,
    );
    assert_out_of_fragment(&r, &["hash"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn r2_b2_prover_side_hash_or_inv_is_out_of_fragment() {
    let r = attack_report(
        r#"protocol ProverHashHidesForgery {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let h = hash_scalar("t", c); let d = random(Scalar); let e = 2 * d + 1; }
                Prover -> Verifier: h, d, e;
            }
            verify Verifier { assert h == hash_scalar("t", c); assert e == 2 * d + 1; }
            goal agreement Verifier accepts with Prover on { c, h, d, e };
        }"#,
    );
    assert_oracle_attack(only(&r));

    let r = attack_report(
        r"protocol ProverInvHidesForgery {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let ic = inv(c + 1); let d = random(Scalar); let e = 2 * d + 1; }
                Prover -> Verifier: ic, d, e;
            }
            verify Verifier { assert ic == inv(c + 1); assert e == 2 * d + 1; }
            goal agreement Verifier accepts with Prover on { c, ic, d, e };
        }",
    );
    assert_out_of_fragment(&r, &["inv"]);
    assert_oracle_attack(only(&r));
}

#[test]
fn r2_b3_on_vars_are_matched_by_identity_not_bare_name() {
    let r = attack_report(
        r"protocol ObserverMasksForgery {
            group G = Ristretto255;
            role Prover {}
            role Verifier {}
            role Observer {}
            step s1 {
                Prover { let a = random(Scalar); let b = 2 * a + 1; let tag = 2 * b; }
                Prover -> Observer: tag;
                Prover -> Verifier: a, b;
            }
            step s2 { Verifier { let tag = 2 * b; } }
            verify Verifier { assert b == 2 * a + 1; }
            goal agreement Verifier accepts with Prover on { tag };
        }",
    );
    match only(&r) {
        Verdict::Violated { derivation, .. } => {
            assert!(!derivation.is_empty(), "expected a derivation");
        }
        other => panic!("expected the forgery to change the verifier's tag: {other:?}"),
    }

    let r = attack_report(
        r"protocol OverwrittenOnVar {
            group G = Ristretto255;
            role Prover {}
            role Verifier {}
            step s1 {
                Prover { let a = random(Scalar); let b = 2 * a + 1; let tag = 2 * b; }
                Prover -> Verifier: tag, a, b;
            }
            step s2 { Verifier { let tag = 2 * b; } }
            verify Verifier { assert b == 2 * a + 1; }
            goal agreement Verifier accepts with Prover on { tag };
        }",
    );
    match only(&r) {
        Verdict::Violated { derivation, .. } => {
            assert!(!derivation.is_empty(), "expected a derivation");
        }
        other => panic!("expected the forgery to change the overwritten tag: {other:?}"),
    }
}

#[test]
fn r2_b4_leak_after_step_is_out_of_fragment() {
    let r = attack_report(
        r"protocol LeakAfterStepCausality {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            step s2 { Prover { let done = random(Scalar); } Prover -> Verifier: done; }
            verify Verifier { assert m * G == X; }
            threat { leak Prover.x after step s2; }
            goal agreement Verifier accepts with Prover on { m };
        }",
    );
    assert!(
        !r.has_attack(),
        "no derivation may use the leaked key before the leak: {:?}",
        only(&r)
    );
    assert_out_of_fragment(&r, &["leak"]);
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn r2_b5_large_coefficients_render_exactly() {
    let r = attack_report(
        r"protocol LargeCoefAgreement {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + 100 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains("97"),
        "the real coefficient 97 must be printed: {joined}"
    );
    assert!(
        !joined.contains("+ 0"),
        "no coefficient may be printed as 0: {joined}"
    );

    let r = attack_report(
        r"protocol LargeCoefSecrecy {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob { let c = random(Scalar); }
            step s1 { Bob -> Alice: c; }
            step s2 { Alice { nonce k = random(Scalar); let m = (c - 100) * k + x; } Alice -> Bob: m; }
            goal secrecy Alice.x;
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    assert!(
        derivation.iter().any(|d| d.contains("100")),
        "the delivered constant 100 must be printed exactly: {derivation:?}"
    );
}

#[test]
fn r2_b6_solution_score_never_underflows() {
    let sol: Vec<Scalar> = [101u64, 103, 107, 109, 113, 127]
        .iter()
        .map(|n| Scalar::from(*n))
        .collect();
    let _ = solution_score(&sol);
    let _ = prettify(&sol);
    assert!(solution_score(&[Scalar::from(101u64)]) > 0);

    let r = attack_report(
        r"protocol SolScoreUnderflow {
            group G = Ristretto255;
            role Prover {}
            role Verifier {}
            step prove {
                Prover {
                    let a = random(Scalar);
                    let b = 101 * a;
                    let c = 103 * a;
                    let d = 107 * a;
                }
                Prover -> Verifier: a, b, c, d;
            }
            verify Verifier { assert b == 101 * a; assert c == 103 * a; assert d == 107 * a; }
            goal agreement Verifier accepts with Prover on { a, b, c, d };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    assert!(
        derivation.iter().all(|d| !d.contains("+ 0")),
        "no lossy zero coefficient: {derivation:?}"
    );
}

#[test]
fn r2_b7_degree_chains_and_huge_products_are_refused_fast() {
    let src = r"protocol SubstPolyHang {
        group G = Ristretto255;
        role Prover {}
        role Verifier {}
        step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; }
        step s2 {
            Verifier {
                let a1 = a * a; let a2 = a1 * a1; let a3 = a2 * a2; let a4 = a3 * a3;
                let a5 = a4 * a4; let a6 = a5 * a5; let a7 = a6 * a6; let a8 = a7 * a7;
                let a9 = a8 * a8; let a10 = a9 * a9; let a11 = a10 * a10; let a12 = a11 * a11;
                let a13 = a12 * a12; let a14 = a13 * a13;
            }
        }
        verify Verifier { assert a14 == a14; }
        goal agreement Verifier accepts with Prover on { a };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree chain must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let _ = attack_report(src);

    let src = r"protocol BuildBasisHang10 {
        group G = Ristretto255;
        role Prover {}
        role Verifier {}
        step s1 {
            Prover {
                let a0 = random(Scalar); let b0 = random(Scalar);
                let a1 = random(Scalar); let b1 = random(Scalar);
                let a2 = random(Scalar); let b2 = random(Scalar);
                let a3 = random(Scalar); let b3 = random(Scalar);
                let a4 = random(Scalar); let b4 = random(Scalar);
                let a5 = random(Scalar); let b5 = random(Scalar);
                let a6 = random(Scalar); let b6 = random(Scalar);
                let a7 = random(Scalar); let b7 = random(Scalar);
                let a8 = random(Scalar); let b8 = random(Scalar);
                let a9 = random(Scalar); let b9 = random(Scalar);
                let p0 = a0 + b0; let p1 = p0 * (a1 + b1); let p2 = p1 * (a2 + b2);
                let p3 = p2 * (a3 + b3); let p4 = p3 * (a4 + b4); let p5 = p4 * (a5 + b5);
                let p6 = p5 * (a6 + b6); let p7 = p6 * (a7 + b7); let p8 = p7 * (a8 + b8);
                let big_s = p8 * (a9 + b9);
                let big_p = big_s * G;
            }
            Prover -> Verifier: big_s, big_p;
        }
        verify Verifier { assert big_s == big_s; }
        goal agreement Verifier accepts with Prover on { big_s };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree chain must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let _ = attack_report(src);
}

#[test]
fn r2_b8_zero_delivery_is_kept() {
    let r = attack_report(
        r"protocol ZeroDropped {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + 3 * x;
                    let z = random(Scalar);
                }
                Prover -> Verifier: R, s, z;
            }
            verify Verifier {
                assert z == 0;
                assert s * G == R + 5 * X;
            }
            goal agreement Verifier accepts with Prover on { z, R, s };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack: {:?}", only(&r))
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains("z' = 0"),
        "the zero delivery must be reported: {joined}"
    );
    assert!(
        joined.contains("R' = R"),
        "the R forgery must be reported: {joined}"
    );
}

#[test]
fn str_message_is_out_of_fragment() {
    let r = attack_report(
        r#"protocol StrMessage {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover { let tag = "hello"; let h = random(Scalar); }
                Prover -> Verifier: tag, h;
            }
            verify Verifier { assert h == h; }
            goal agreement Verifier accepts with Prover on { h };
        }"#,
    );
    assert_out_of_fragment(&r, &["Str"]);
    assert_no_complete_claim(&r);
}

#[test]
fn r3_b1_inhomogeneous_disagreement_finds_forgery() {
    let src = r"protocol OnUnknownsEmptyFalseHolds {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step prove {
            Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; let tag = random(Scalar); }
            Prover -> Verifier: R, s;
        }
        step local {
            Verifier { let tag = random(Scalar); }
        }
        verify Verifier { assert s * G == R + 5 * X; }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_ok());
    let r = attack_report(src);
    assert!(
        is_attack(only(&r)),
        "expected the inhomogeneous forgery: {:?}",
        only(&r)
    );
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
    assert_no_complete_claim(&r);

    let src = r"protocol InhomTouchesFalseHolds {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step prove {
            Prover {
                nonce k = random(Scalar);
                let R = k * G;
                let s = k + 3 * x;
                let a = X;
                let tag = a + G;
            }
            Prover -> Verifier: R, s, a;
        }
        step finish { Verifier { let tag = a; } }
        verify Verifier {
            assert a == X;
            assert s * G == R + 5 * X;
        }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let r = attack_report(src);
    assert!(
        is_attack(only(&r)),
        "expected the inhomogeneous forgery: {:?}",
        only(&r)
    );
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
    assert_no_complete_claim(&r);
}

#[test]
fn r3_b2_nullspace_multiples_find_forgery_and_no_complete_claim() {
    let src = r"protocol HomogeneousSingleSessionFalseHolds {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 {
            Prover { let m = 0; let R = X; let tag = m * (2 * m + 1); }
            Prover -> Verifier: m, R;
        }
        step s2 { Verifier { let tag = m * (2 * m + 1); } }
        verify Verifier { assert R == X - 2 * m * G; }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_ok());
    let r = attack_report(src);
    assert!(
        is_attack(only(&r)),
        "2*n must be tried, not only n: {:?}",
        only(&r)
    );
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(!derivation.is_empty(), "expected a confirmed derivation");
    }
    assert_no_complete_claim(&r);

    let src = r"protocol Inhom1NMatchesProverFalseHolds {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 {
            Prover {
                nonce k = random(Scalar);
                let m = 0;
                let R = k * G;
                let s = k + 3 * x;
                let tag = 1;
            }
            Prover -> Verifier: m, R, s;
        }
        step s2 { Verifier { let tag = m; } }
        verify Verifier { assert s * G == R + 5 * X; }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let r = attack_report(src);
    assert!(
        is_attack(only(&r)),
        "expected the inhomogeneous forgery: {:?}",
        only(&r)
    );
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(!derivation.is_empty(), "expected a confirmed derivation");
    }
    assert_no_complete_claim(&r);
}

#[test]
fn r3_b3_generator_shadowing_is_rejected_fast() {
    let src = r"protocol GeneratorShadowCubicFalseHolds {
        group G = Ristretto255;
        role Verifier { secret G = random(Scalar); }
        role Prover {}
        step s1 { Verifier -> Prover: G; }
        step s2 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
        verify Verifier { assert m == G * G * G; }
        goal agreement Verifier accepts with Prover on { m, G };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("shadowing must be refused");
    assert!(why.contains("shadows the generator"), "{why}");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("menu report");
    assert_out_of_fragment(&r, &["shadows the generator"]);
    assert_oracle_attack(only(&r));
    assert_no_complete_claim(&r);

    let mut dos = String::from(
        "protocol GeneratorShadowDoS {\n group G = Ristretto255;\n group H = Ristretto255;\n \
         role Prover { let G = random(Scalar); let H = random(Scalar); let p0 = G + H;\n",
    );
    for i in 1..=13 {
        dos.push_str(&format!(" let p{i} = p{} * p{};\n", i - 1, i - 1));
    }
    dos.push_str(
        " let m = p13; } role Verifier { knows Prover.m; } step s1 { Prover -> Verifier: m; } \
         verify Verifier { assert m == m; } goal agreement Verifier accepts with Prover on { m }; }",
    );
    let proto = crate::inputs::saved_tree(&dos).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("shadowing must be refused");
    assert!(why.contains("shadows the generator"), "{why}");
    let err = attack(&proto, &AttackOptions::default(), &mut OsRng)
        .expect_err("rejected before simulate");
    assert!(
        err.message.contains("shadows the generator"),
        "{}",
        err.message
    );
}

#[test]
fn r3_b4_confirmation_checks_only_the_target_session() {
    let src = r"protocol RepairReportedAsForgery {
        group G = Ristretto255;
        role Prover {}
        role Verifier {}
        step s1 {
            Prover { let a = random(Scalar); let m = a; }
            Prover -> Verifier: m;
        }
        step s2 { Verifier { let a = m - 1; } }
        verify Verifier { assert a == a; }
        threat { sessions Prover = 2, Verifier = 2; }
        goal agreement Verifier accepts with Prover on { a };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let mut rng = OsRng;
    let honest =
        simulate::<_, Scalar>(&proto, &mut rng, 2, &[Opt::Honest, Opt::Honest], None, None)
            .expect("run");
    assert!(agreement_violated_target(
        &honest,
        "Verifier",
        "Prover",
        &["a".into()],
        true,
        0
    ));
    let d = Deriv {
        point: false,
        terms: vec![
            DerivTerm {
                atom: DAtom::Base,
                coef: Scalar::ONE,
            },
            DerivTerm {
                atom: DAtom::One,
                coef: Scalar::ONE,
            },
        ],
        text: "m' = m + 1".into(),
    };
    let repaired = simulate::<_, Scalar>(
        &proto,
        &mut rng,
        2,
        &[Opt::Derived(d), Opt::Honest],
        None,
        None,
    )
    .expect("run");
    assert!(repaired.accepted[0].contains("Verifier"));
    assert!(
        !agreement_violated_target(&repaired, "Verifier", "Prover", &["a".into()], true, 0),
        "a repaired target session must not be confirmed as a forgery"
    );
    assert!(
        agreement_violated_target(&repaired, "Verifier", "Prover", &["a".into()], true, 1),
        "the untouched disagreing session is still violated"
    );
    let r = attack_report(src);
    assert!(is_attack(only(&r)));
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            !derivation.iter().any(|d| d == "m' = m + 1"),
            "the repairing derivation must never be reported: {derivation:?}"
        );
    }
    let d2 = Deriv {
        point: false,
        terms: vec![
            DerivTerm {
                atom: DAtom::Base,
                coef: Scalar::ONE,
            },
            DerivTerm {
                atom: DAtom::One,
                coef: Scalar::from(2u64),
            },
        ],
        text: "m' = m + 2".into(),
    };
    let forged = simulate::<_, Scalar>(
        &proto,
        &mut rng,
        2,
        &[Opt::Derived(d2), Opt::Honest],
        None,
        None,
    )
    .expect("run");
    assert!(agreement_violated_target(
        &forged,
        "Verifier",
        "Prover",
        &["a".into()],
        true,
        0
    ));
}

#[test]
fn r3_b5_public_shadowing_does_not_leak_secrets() {
    let r = attack_report(
        r"protocol RolePublicShadowedBySecret {
            group G = Ristretto255;
            role Prover {
                public x = random(Scalar);
                secret x = random(Scalar);
                public X = x * G;
            }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            verify Verifier { assert m * G == X; }
            goal agreement Verifier accepts with Prover on { m };
        }",
    );
    assert!(
        !r.has_attack(),
        "the shadowed secret must not enter the basis: {:?}",
        only(&r)
    );
    assert!(is_holds(only(&r)));

    let src = r"protocol StepPublicShadowsRoleSecret {
        group G = Ristretto255;
        role Alice { secret x = random(Scalar); }
        role Bob {}
        step s1 { Alice { assert 0 == 1; public x = G; } }
        goal secrecy Alice.x;
    }";
    let r = attack_report(src);
    assert!(
        !r.has_attack(),
        "a step-level public must not expose the role secret: {:?}",
        only(&r)
    );
    assert!(is_holds(only(&r)));

    let executed = r"protocol StepPublicExecutes {
        group G = Ristretto255;
        role Alice { secret x = random(Scalar); }
        role Bob {}
        step s1 { Alice { public x = G; } }
        goal secrecy Alice.x;
    }";
    let proto = crate::inputs::saved_tree(executed).expect("parse");
    let mut rng = OsRng;
    let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &[], None, None).expect("run");
    let spec = KnowledgeSpec {
        corrupt: &BTreeSet::new(),
        leaks: &[],
        forward: false,
        timed: &[],
    };
    let know = build_knowledge(&run, &spec);
    let longterm_secret = run
        .longterm
        .get("Alice")
        .and_then(|e| e.get("x"))
        .expect("secret");
    assert!(
        !know.derivable(&longterm_secret.sym),
        "the role-level secret must never be added to the attacker's basis"
    );
}

#[test]
fn r3_b6_unknown_role_names_return_clean_errors() {
    let protos = [
        r"protocol UnknownRoleInStepPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { Ghost { let y = 1; } }
            goal secrecy A.x;
        }",
        r"protocol UnknownRoleInSendTargetPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { A -> Ghost: x; }
            goal secrecy A.x;
        }",
        r"protocol UnknownRoleInSendSourcePanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { Ghost -> A: x; }
            goal secrecy A.x;
        }",
        r"protocol UnknownRoleInVerifyPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { A { let y = x; } }
            verify Ghost { assert 1 == 1; }
            goal secrecy A.x;
        }",
    ];
    for src in protos {
        let proto = crate::inputs::saved_tree(src).expect("parse");
        let err = attack(&proto, &AttackOptions::default(), &mut OsRng)
            .expect_err("unknown role must error");
        assert!(
            err.message.contains("unknown role `Ghost`"),
            "{}",
            err.message
        );
    }
}

#[test]
fn r3_relay_valid_agreement_works() {
    let r = attack_report(
        r"protocol RelayValidAgreement {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Relay {}
            role Verifier { knows Prover.X; }
            step s1 {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Relay: R, s;
            }
            step s2 {
                Relay { let R = R; let s = s; }
                Relay -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    );
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
}

#[test]
fn r3_big_denominator_and_u64_max_render_exactly() {
    let r = attack_report(
        r"protocol BigDenomRendering {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * G; } Prover -> Verifier: R; }
            verify Verifier { assert 1000000007 * R == 999999937 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack: {:?}", only(&r))
    };
    assert!(!derivation.is_empty(), "expected derivation");
    let joined = derivation.join(", ");
    assert!(joined.contains("*Prover.X"), "{joined}");
    assert!(!joined.contains("..."), "{joined}");
    let coef = joined
        .split("R' = ")
        .nth(1)
        .and_then(|x| x.split('*').next())
        .unwrap_or("");
    assert!(
        coef.chars().all(|c| c.is_ascii_digit()),
        "exact decimal coefficient: {joined}"
    );
    assert!(
        coef.len() > 20,
        "large field coefficient must be printed in full: {joined}"
    );

    let r = attack_report(
        r"protocol U64MaxLiteral {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == 18446744073709551615 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack: {:?}", only(&r))
    };
    assert!(
        derivation
            .iter()
            .any(|d| d.contains("18446744073709551615*Prover.X")),
        "u64::MAX literal must render exactly: {derivation:?}"
    );
}

#[test]
fn r3_secrecy_and_out_of_fragment_agreement() {
    let r = attack_report(
        r#"protocol SecrecyAndOutOfFragAgreement {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover { nonce k = random(Scalar); let R = k * G; let h = hash_scalar("fs", R); let s = k + h * x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("fs", R) * X; }
            goal secrecy Prover.x;
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    assert_eq!(r.results.len(), 2);
    assert!(
        is_holds(&r.results[0].verdict),
        "{:?}",
        r.results[0].verdict
    );
    assert_free_hash_holds(&r, &r.results[1]);
    if let Verdict::Holds(msg) = &r.results[1].verdict {
        assert!(
            msg.contains("16 configuration(s)"),
            "menu count must not include secrecy extras: {msg}"
        );
        assert!(!msg.contains("78 configuration(s)"), "{msg}");
    }
    if let Verdict::Holds(msg) = &r.results[0].verdict {
        assert!(
            !msg.contains("derivation search"),
            "secrecy has no derivation search: {msg}"
        );
    }
}

#[test]
fn r3_two_verifiers() {
    let r = attack_report(
        r"protocol TwoVerifiers {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role V1 { knows Prover.X; }
            role V2 { knows Prover.X; }
            step s1 {
                Prover { let R = random(Scalar) * G; }
                Prover -> V1: R;
                Prover -> V2: R;
            }
            verify V1 { assert R == X; }
            verify V2 { assert R == R; }
            goal agreement V1 accepts with Prover on { R };
            goal agreement V2 accepts with Prover on { R };
        }",
    );
    assert_eq!(r.results.len(), 2);
    assert_oracle_attack(&r.results[0].verdict);
    assert!(
        is_attack(&r.results[1].verdict),
        "{:?}",
        r.results[1].verdict
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("another role `V2` has a verify block")),
        "{:?}",
        r.notes
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("another role `V1` has a verify block")),
        "{:?}",
        r.notes
    );
    assert_no_complete_claim(&r);
}

#[test]
fn r3_asymmetric_sessions_advisory() {
    let r = attack_report(
        r"protocol AsymmetricSessions {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            verify Verifier { assert m == m; }
            threat { sessions Prover = 1, Verifier = 2; }
            goal agreement Verifier accepts with Prover on { m };
        }",
    );
    assert_eq!(r.sessions, 2, "the counts collapse to their max");
    assert!(
        matches!(only(&r), Verdict::Violated { .. }),
        "{:?}",
        r.results
    );
    assert_no_complete_claim(&r);
}

#[test]
fn r3_degree3_through_knows_is_out_of_fragment() {
    let src = r"protocol Degree3ThroughKnows {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; public Y = x * x * x; }
        role Verifier { knows Prover.Y; }
        step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
        verify Verifier { assert m == Y; }
        goal agreement Verifier accepts with Prover on { m };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree 3 must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let r = attack_report(src);
    assert_out_of_fragment(&r, &["degree above 2"]);
    assert_oracle_attack(only(&r));
    assert_no_complete_claim(&r);
}

#[test]
fn r4_b1_injective_target_confirmation_branches() {
    let src = r"protocol InjectiveFalseConfirm3Sess {
        group G = Ristretto255;
        role Prover {}
        role Verifier {}
        step s1 { Verifier { let c = 0; } Verifier -> Prover: c; }
        step s2 { Prover { let tag = c; let m = c; } Prover -> Verifier: m; }
        step s3 { Verifier { let tag = 1 - m; } }
        verify Verifier { assert 1 == 1; }
        threat { sessions Prover = 3, Verifier = 3; }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let mut rng = OsRng;
    let nslots = send_slots(&proto).len();
    let mut config = vec![Opt::Honest; nslots * 3];
    let d1 = Deriv {
        point: false,
        terms: vec![
            DerivTerm {
                atom: DAtom::Base,
                coef: Scalar::ONE,
            },
            DerivTerm {
                atom: DAtom::One,
                coef: Scalar::ONE,
            },
        ],
        text: "c' = c + 1".into(),
    };
    config[0] = Opt::Derived(d1);
    let run = simulate::<_, Scalar>(&proto, &mut rng, 3, &config, None, None).expect("run");
    for (s, accepted) in run.accepted.iter().enumerate() {
        assert!(accepted.contains("Verifier"), "session {s} accepts");
    }
    let vars = vec!["tag".to_string()];
    assert!(
        !agreement_violated_target(&run, "Verifier", "Prover", &vars, true, 0),
        "session 0 matches Prover(1,2) and is not part of the injectivity conflict"
    );
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 1
    ));
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 2
    ));

    let r = attack_report(src);
    assert!(is_attack(only(&r)));
    if let Verdict::Violated { derivation, .. } = only(&r) {
        assert!(
            !derivation.iter().any(|d| d == "c' = c + 1"),
            "c' = c + 1 is not a target-confirmed forgery on session 0: {derivation:?}"
        );
    }

    let conflict_src = r"protocol InjectiveConflictDirect {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 { Prover { let tag = random(Scalar); } Prover -> Verifier: tag; }
        verify Verifier { assert 1 == 1; }
        threat { sessions Prover = 2, Verifier = 2; }
        goal agreement Verifier accepts with Prover on { tag };
    }";
    let proto = crate::inputs::saved_tree(conflict_src).expect("parse");
    let mut run = simulate::<_, Scalar>(&proto, &mut rng, 2, &[], None, None).expect("run");
    let p0_tag = run.envs[0]["Prover"]["tag"].clone();
    for s in 0..2 {
        assert!(run.accepted[s].contains("Verifier"));
        run.envs[s]
            .get_mut("Verifier")
            .expect("verifier env")
            .insert("tag".into(), p0_tag.clone());
    }
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 0
    ));
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 1
    ));
}

#[test]
fn r4_b2_knows_shadowing_does_not_leak_secrets() {
    let src = r"protocol KnowsShadowsPublicValidCheck {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Helper {
            public x = random(Scalar);
            knows Prover.x;
        }
        role Verifier { knows Prover.X; }
        step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
        verify Verifier { assert m * G == X; }
        goal agreement Verifier accepts with Prover on { m };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let mut rng = OsRng;
    let run = simulate::<_, Scalar>(&proto, &mut rng, 1, &[], None, None).expect("run");
    assert!(
        !run.role_publics
            .get("Helper")
            .is_some_and(|s| s.contains("x")),
        "knows must clear the earlier public binding: {:?}",
        run.role_publics
    );
    assert!(
        !run.session_publics[0]
            .get("Helper")
            .is_some_and(|s| s.contains("x")),
        "session public set must clear knows shadow too: {:?}",
        run.session_publics
    );
    let r = attack_report(src);
    assert!(
        !r.has_attack(),
        "the knows-shadowed public must not leak Prover.x: {:?}",
        only(&r)
    );
    assert!(is_holds(only(&r)));

    let r = attack_report(
        r"protocol KnowsShadowsPublicSecrecy {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob {
                public x = random(Scalar);
                knows Alice.x;
            }
            step s1 { Alice { let y = random(Scalar); } Alice -> Bob: y; }
            goal secrecy Alice.x;
        }",
    );
    assert!(
        !r.has_attack(),
        "Bob.x must not leak Alice.x into secrecy knowledge: {:?}",
        only(&r)
    );
    assert!(is_holds(only(&r)));
}

#[test]
fn r4_b3_budget_cuts_are_notes_and_unknown() {
    let r = attack_report(
        r"protocol ReplayBudgetWeakerThanMain {
            group G = Ristretto255;
            role Prover { public p = random(Scalar); }
            role Verifier { knows Prover.p; }
            step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; }
            verify Verifier { assert a == a; }
            goal agreement Verifier accepts with Prover on { p };
        }",
    );
    assert_stopped_unknown(only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("replay budget")),
        "replay budget cut must be a note: {:?}",
        r.notes
    );

    let r = attack_report(
        r"protocol PointBasisBudgetWeakerThanMain {
            group G = Ristretto255;
            role Params {
                public p0 = random(Scalar); public p1 = random(Scalar);
                public p2 = random(Scalar); public p3 = random(Scalar);
                public p4 = random(Scalar);
                public Q0 = random(Scalar) * G; public Q1 = random(Scalar) * G;
                public Q2 = random(Scalar) * G; public Q3 = random(Scalar) * G;
                public Q4 = random(Scalar) * G; public Q5 = random(Scalar) * G;
            }
            role Prover { knows Params.Q0; }
            role Verifier { knows Params.Q0; }
            step s1 { Prover { let m = Q0; } Prover -> Verifier: m; }
            verify Verifier { assert m == Q0; }
            goal agreement Verifier accepts with Prover on { m };
        }",
    );
    assert_stopped_unknown(only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("too large")),
        "point span budget cut must be a note: {:?}",
        r.notes
    );

    let r = attack_report(
        r"protocol BudgetCutSwallowedByNonBudget {
            group G = Ristretto255;
            role Params { public p0 = random(Scalar); public p1 = random(Scalar); public p2 = random(Scalar); }
            role Prover { secret x = random(Scalar); knows Params.p0; }
            role Verifier { knows Prover.x; knows Params.p0; }
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let e0 = random(Scalar); let s = c * x; } Prover -> Verifier: s, e0; }
            verify Verifier { assert s == c * x; }
            goal agreement Verifier accepts with Prover on { c, s };
        }",
    );
    assert_stopped_unknown(only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("replay budget")),
        "a budget cut after a non-budget restriction must not be swallowed: {:?}",
        r.notes
    );
}

#[test]
fn r4_aborted_sender_still_delivers_attacker_values() {
    let src = r#"// Ground truth (derived by hand):
//   Symmetric challenge-response built on a shared key K derived from static-static DH
//   (K_a = Hscalar("sym-key", a*B) = K_b = Hscalar("sym-key", b*A)). Bob authenticates
//   Alice by checking rA == H("auth", cA, K_b); the tag function is symmetric (no role,
//   sender, or direction binding) and Alice's own response rA is the same value as Bob's
//   response rB = H("auth", cA, K_b).
//   secrecy Alice.a / Bob.b / Alice.K_a: HOLDS; static secrets and shared key stay
//     unrecoverable from points and hashes.
//   agreement Bob accepts with Alice on {cA, rA}: ground truth VIOLATED. In a Dolev-Yao
//     attacker model an attacker can run a session with Bob as Alice: send challenge cA,
//     receive Bob's own rB = H("auth", cA, K), and reflect rB back as rA; Bob accepts
//     without Alice participating and without knowing K. The symmetric tag fails to bind
//     sender/role.
//   Milkybar engine verdict is HOLDS, classified (a) engine false HOLDS (worst), for two
//     independent reasons that stay inside the declared sessions=2 active model:
//     (1) Sequential injective-agreement replay: session 0 runs honestly and Bob accepts
//     {cA_0, rA_0}. In session 1 Alice draws fresh cA_1, the attacker replays cA_0 to Bob
//     (Opt::Replay(0)); Bob replies rB_1 = rB_0, Alice's assert fails so Alice aborts, and
//     the attacker replays rA_0 (Opt::Replay(0)) to Bob, who accepts {cA_0, rA_0} a second
//     time although only Alice session 0 ran with those values, violating injective
//     agreement. The configuration [Honest,Honest,Honest,Replay(0),Honest,Replay(0)] is
//     in the enumerated 8000, but attack.rs simulate::<_, Scalar>() checks
//     `if aborted.contains(&sd.from.name) { continue; }` BEFORE applying delivery, so it
//     drops the replayed rA_0 delivery because nominal sender Alice aborted: an engine
//     bug in attack.rs, not a model limit (agy verified in a temp copy that allowing
//     delivery reports VIOLATED).
//     (2) Single-session cross-slot reflection (same gap as blinding_inv.mb): deliver
//     cA' != cA (e.g. 0 or cA + 1) to Bob; Bob outputs rB = H("auth", cA', K_b); Alice
//     aborts because her own cA differs, and the attacker reflects Bob's already-sent rB
//     into the Alice->Bob rA slot; verify Bob passes on {cA', rB} while Alice held cA != cA'.
//     The engine's per-wire options cannot copy a cross-wire observed value into rA, and
//     the abort check at attack.rs:811 also skips delivering rA once nominal sender Alice
//     aborts.
// Expected milkybar on current main: check accepts (2 warnings); secrecy HOLDS (x3),
//   agreement HOLDS (mismatch with ground truth VIOLATED, classified (a) in RESULTS.md).
protocol ReflectionSymmetric {
    group G = Ristretto255;

    role Alice {
        secret a = random(Scalar);
        public A = a * G;
        knows Bob.B;
    }

    role Bob {
        secret b = random(Scalar);
        public B = b * G;
        knows Alice.A;
    }

    step key {
        Alice { let K_a = hash_scalar("sym-key", a * B); }
        Bob { let K_b = hash_scalar("sym-key", b * A); }
    }

    step challenge {
        Alice { let cA = random(Scalar); }
        Alice -> Bob: cA;
    }

    step respond {
        Bob { let rB = hash("auth", cA, K_b); }
        reveal Bob -> Alice: rB;
    }

    step confirm {
        Alice {
            assert rB == hash("auth", cA, K_a);
            let rA = hash("auth", cA, K_a);
        }
        reveal Alice -> Bob: rA;
    }

    verify Alice {
        assert rB == hash("auth", cA, K_a);
    }

    verify Bob {
        assert rA == hash("auth", cA, K_b);
    }

    threat { sessions Alice = 2, Bob = 2; network active; }

    goal secrecy Alice.a;
    goal secrecy Bob.b;
    goal secrecy Alice.K_a;
    goal agreement Bob accepts with Alice on { cA, rA };
}
"#;
    let r = attack_report(src);
    assert_eq!(r.sessions, 2);
    let goal = r
        .results
        .iter()
        .find(|res| res.goal.starts_with("agreement Bob"))
        .expect("agreement goal");
    assert!(
        matches!(goal.verdict, Verdict::Violated { .. }),
        "reflection_symmetric must report VIOLATED once aborted-sender deliveries work: {:?}",
        goal.verdict
    );
}

#[test]
fn r4_advisory_reduce_uses_binary_exponentiation() {
    let mut src = String::from(
        "protocol KnowReduceSquaringHang28 { group G = Ristretto255; role Prover {} role Verifier {} \
         step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; } \
         step s2 { Verifier {",
    );
    let mut prev = String::from("a");
    for i in 1..=28 {
        src.push_str(&format!(" let a{i} = {prev} * {prev};"));
        prev = format!("a{i}");
    }
    src.push_str(" } } verify Verifier { assert a28 == a28; } goal secrecy Verifier.a28; }");
    let start = std::time::Instant::now();
    let _ = attack_report(&src);
    assert!(
        start.elapsed().as_secs() < 2,
        "Know::reduce must use fast exponentiation"
    );
}

#[test]
fn r4_advisory_receipt_uses_declared_generator_name() {
    let r = attack_report(
        r"protocol NonGGroupWithGenInDeriv {
            group H = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * H; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * H; } Prover -> Verifier: R; }
            verify Verifier { assert R == X + H; }
            goal agreement Verifier accepts with Prover on { R };
        }",
    );
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected attack: {:?}", only(&r))
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains('H'),
        "the declared generator H must be named: {joined}"
    );
    assert!(!joined.contains('G'), "no hardcoded G: {joined}");
}

#[test]
fn whitelist_accepts_the_plain_schnorr_shape() {
    assert_fragment_ok(
        r"protocol Ok {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            goal agreement Verifier accepts with Prover on { X, R, c, s };
        }",
        "Verifier",
    );
}

#[test]
fn r5_b1_multi_generator_protocols_split_or_stop() {
    let stopped = |r: &AttackReport, why: &str| {
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("stopped early") && n.contains(why)),
            "{:?}",
            r.notes
        );
    };
    let src = r"protocol TwoGenFalseAttack {
        group G = Ristretto255;
        group H = Ristretto255;
        role Prover { secret x = random(Scalar); nonce r = random(Scalar); public C = x * G + r * H; }
        role Verifier { knows Prover.C; }
        step open { reveal Prover -> Verifier: x, r; }
        verify Verifier { assert C == x * G + r * H; }
        goal agreement Verifier accepts with Prover on { C, x, r };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_ok());
    for src in [
        src,
        include_str!("../../../../examples/corpus/pedersen_opening.mb"),
    ] {
        let r = attack_report(src);
        let v = verdict(&r, "agreement");
        assert!(
            matches!(v, Verdict::Holds(m) if m.contains("derivation search")),
            "{v:?}"
        );
    }

    let r = attack_report(
        r"protocol RFree { group G = Ristretto255; group H = Ristretto255;
          role Alice { secret x = random(Scalar); nonce r = random(Scalar); public C = x * G; }
          role Bob { knows Alice.C; }
          step open { reveal Alice -> Bob: x, r; }
          verify Bob { assert x * G + r * H == C + r * H; }
          goal agreement Bob accepts with Alice on { x, r }; }",
    );
    assert!(is_attack(only(&r)), "{:?}", only(&r));

    let r = attack_report(
        r"protocol CDelivered { group G = Ristretto255; group H = Ristretto255;
          role Alice { secret x = random(Scalar); nonce r = random(Scalar); }
          role Bob { }
          step open { Alice { let C = x * G + r * H; } Alice -> Bob: C, x, r; }
          verify Bob { assert C == x * G + r * H; }
          goal agreement Bob accepts with Alice on { C, x, r }; }",
    );
    assert!(!is_holds(only(&r)), "{:?}", only(&r));
    stopped(&r, "a point is delivered");

    let r = attack_report(
        r#"protocol Hashed { group G = Ristretto255; group H = Ristretto255;
          role Alice { secret x = random(Scalar); nonce r = random(Scalar); public C = x * G + r * H; }
          role Bob { knows Alice.C; }
          step open { Alice { let h = hash_scalar("t", C); } reveal Alice -> Bob: x, r; }
          verify Bob { assert C == x * G + r * H; }
          goal agreement Bob accepts with Alice on { C, x, r }; }"#,
    );
    assert!(!is_holds(only(&r)), "{:?}", only(&r));
    stopped(&r, "a hash or `inv` is computed");

    let chaum = include_str!("../../../../examples/corpus/chaum_pedersen.mb");
    let r = attack_report(chaum);
    let Verdict::Violated { derivation, .. } = verdict(&r, "agreement") else {
        panic!("chaum_pedersen menu attack should stand: {:?}", r.results);
    };
    assert!(
        derivation.is_empty(),
        "no multi-generator point derivation may be attached: {derivation:?}"
    );
    stopped(&r, "a point is delivered");

    let h_only = r"protocol TwoGenWithHOnlyUsedInDerive {
        group G = Ristretto255;
        group H = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 { Prover { let k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
        verify Verifier { assert R == X + H; }
        goal agreement Verifier accepts with Prover on { R };
    }";
    let r = attack_report(h_only);
    assert!(!is_holds(only(&r)), "{:?}", only(&r));
    stopped(&r, "a point is delivered");
}

#[test]
fn r5_b2_product_cut_is_tracked_per_goal() {
    let mut src = String::from(
        "protocol TwoGoalsProductCutDowngradesAgreement { group G = Ristretto255; role Params { nonce k = random(Scalar);",
    );
    for i in 0..100 {
        src.push_str(&format!(" public p{i} = k + {};", i + 1));
    }
    src.push_str(
        " } role Prover { secret x = random(Scalar); public X = x * G; } \
         role Verifier { knows Prover.X; } \
         step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; } \
         verify Verifier { assert m * G == X; } \
         goal secrecy Prover.x; \
         goal agreement Verifier accepts with Prover on { m }; }",
    );
    let r = attack_report(&src);
    assert_eq!(r.results.len(), 2);
    assert!(
        r.results[0].goal.starts_with("secrecy Prover.x"),
        "{}",
        r.results[0].goal
    );
    assert!(
        matches!(r.results[0].verdict, Verdict::Unknown(_)),
        "the cut secrecy goal stays UNKNOWN: {:?}",
        r.results[0].verdict
    );
    assert!(
        r.results[1].goal.starts_with("agreement Verifier"),
        "{}",
        r.results[1].goal
    );
    assert!(
        !matches!(&r.results[1].verdict, Verdict::Unknown(m) if m.contains("product closure")),
        "an unrelated agreement goal must not inherit the product cut: {:?}",
        r.results[1].verdict
    );
    let cut_notes: Vec<&String> = r
        .notes
        .iter()
        .filter(|n| n.contains("product closure hit its budget"))
        .collect();
    assert_eq!(
        cut_notes.len(),
        1,
        "one note per affected goal: {:?}",
        r.notes
    );
    assert!(
        cut_notes[0].contains("secrecy Prover.x"),
        "the note must name the affected goal: {:?}",
        r.notes
    );
}

#[test]
fn r5_advisory_aborted_sender_uses_current_step_type() {
    let r = attack_report(
        r"protocol AbortedSenderTypeMismatch {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover { let m = random(Scalar); assert 0 == 1; let m = random(Scalar) * G; }
                Prover -> Verifier: m;
                Verifier { let n = m + G; }
            }
            verify Verifier { assert n == n; }
            goal secrecy Prover.x;
        }",
    );
    assert!(
        is_holds(only(&r)),
        "stale scalar type must not fatal the run: {:?}",
        only(&r)
    );
}

#[test]
fn r5_advisory_inv_zero_on_attacker_delivery_aborts_recipient() {
    let r = attack_report(
        r"protocol AbortedSenderInvZero {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover { let c = random(Scalar); assert c == 0; let m = x; }
                Prover -> Verifier: m;
                Verifier { let y = inv(m); }
            }
            verify Verifier { assert y * G == X; }
            goal secrecy Prover.x;
        }",
    );
    assert!(
        is_holds(only(&r)),
        "inv(0) delivery must abort the verifier, not error: {:?}",
        only(&r)
    );
}

#[test]
fn r6_b1_multi_generator_secrecy_paths_are_disabled() {
    let scalar_src = r"protocol TwoGenSecrecyClean {
        group G = Ristretto255;
        group H = Ristretto255;
        role Alice { secret a = random(Scalar); knows Bob.B; }
        role Bob { secret b = random(Scalar); public B = b * G; }
        step s1 { Bob { let c = random(Scalar); } Bob -> Alice: c; }
        step s2 {
            Alice {
                let r = random(Scalar);
                let key = a * B;
                let C = key + r * (c * G - H);
            }
            reveal Alice -> Bob: C;
        }
        goal secrecy Alice.key;
    }";
    let r = attack_report(scalar_src);
    assert!(
        is_secrecy_gap(only(&r)),
        "multi-generator scalar secrecy must not derive c' = 1, and is not claimed: {:?}",
        only(&r)
    );
    assert!(!r.has_attack());

    let point_src = r"protocol TwoGenSecrecyPointClean {
        group G = Ristretto255;
        group H = Ristretto255;
        role Alice { secret a = random(Scalar); knows Bob.B; }
        role Bob { secret b = random(Scalar); public B = b * G; }
        step s1 { Bob { let k = random(Scalar); let P = k * H; } Bob -> Alice: P; }
        step s2 {
            Alice {
                let r = random(Scalar);
                let key = a * B;
                let C = key + r * (P - 2 * H);
            }
            reveal Alice -> Bob: C;
        }
        goal secrecy Alice.key;
    }";
    let r = attack_report(point_src);
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("multi-generator point secrecy is an attack: {:?}", only(&r))
    };
    assert_eq!(derivation, &["P' = 2*H"]);
}

#[test]
fn r6_advisory_aborted_sender_temp_rebind() {
    let r = attack_report(
        r"protocol AbortedSenderTempRebind {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 {
                Prover {
                    let m = random(Scalar);
                    assert 0 == 1;
                    let tmp = random(Scalar) * G;
                    let m = tmp;
                }
                Prover -> Verifier: m;
                Verifier { let n = m + G; }
            }
            verify Verifier { assert n == n; }
            goal secrecy Prover.x;
        }",
    );
    assert!(
        is_holds(only(&r)),
        "indirect rebinding must not fatal the run: {:?}",
        only(&r)
    );
}

#[test]
fn r7_b1_secrecy_extra_respects_budget() {
    let mut src = String::from(
        "protocol SecrecyExtraBudgetBypass { group G = Ristretto255; role Alice { secret x = random(Scalar); } role Bob {} step s1 { Alice {",
    );
    for i in 0..30 {
        src.push_str(&format!(
            " let r{i} = random(Scalar); let m{i} = r{i} + {};",
            100 + i
        ));
    }
    src.push_str(" } Alice -> Bob: ");
    let names: Vec<String> = (0..30).map(|i| format!("m{i}")).collect();
    src.push_str(&names.join(", "));
    src.push_str(
        "; } threat { sessions Alice = 8, Bob = 8; network active; } goal secrecy Alice.x; }",
    );
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(
        &proto,
        &AttackOptions {
            budget: 1,
            ..AttackOptions::default()
        },
        &mut OsRng,
    )
    .expect("attack");
    assert!(
        matches!(only(&r), Verdict::Unknown(_)),
        "a capped secrecy constant-delivery search must be UNKNOWN, never HOLDS: {:?}",
        only(&r)
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("constant-delivery search hit its budget")),
        "the cap must be noted: {:?}",
        r.notes
    );
}

#[test]
fn r7_b1_secrecy_extra_stops_when_resolved() {
    let mut src = String::from(
        "protocol SecrecyExtraNoEarlyBreak { group G = Ristretto255; \
         role Alice { secret a = random(Scalar); knows Bob.B; } \
         role Bob { secret b = random(Scalar); public B = b * G; } \
         step s1 { Bob { let c = random(Scalar);",
    );
    for i in 0..24 {
        src.push_str(&format!(" let a{i} = random(Scalar);"));
    }
    src.push_str(" } Bob -> Alice: c");
    for i in 0..24 {
        src.push_str(&format!(", a{i}"));
    }
    src.push_str(
        "; } step s2 { Alice { let r = random(Scalar); let key = a * B; \
         let C = key + r * (c * G - 2 * G); } reveal Alice -> Bob: C; } \
         threat { sessions Alice = 4, Bob = 4; network active; } goal secrecy Alice.key; }",
    );
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(
        &proto,
        &AttackOptions {
            budget: 5,
            ..AttackOptions::default()
        },
        &mut OsRng,
    )
    .expect("attack");
    let Verdict::Violated { derivation, .. } = only(&r) else {
        panic!("expected c' = 2 to resolve secrecy: {:?}", only(&r));
    };
    assert!(
        derivation.iter().any(|d| d.contains("c' = 2")),
        "{derivation:?}"
    );
    assert!(
        !r.notes
            .iter()
            .any(|n| n.contains("constant-delivery search hit its budget")),
        "the pass must stop as soon as the only secrecy goal resolves, before its cap: {:?}",
        r.notes
    );
}

#[test]
fn r7_b2_dense_closure_degrades_to_unknown() {
    let mut src = String::from(
        "protocol CleanDense95x4 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
    );
    for i in 0..95 {
        src.push_str(&format!(" let r{i} = random(Scalar);"));
    }
    for i in 0..95 {
        src.push_str(&format!(
            " public m{i} = 1 * r{i} + 2 * r{} + 3 * r{} + 4 * r{};",
            (i + 1) % 95,
            (i + 2) % 95,
            (i + 3) % 95
        ));
    }
    src.push_str(" } role Bob {} threat { network passive; } goal secrecy Alice.x; }");
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(r.exhaustive, "one passive configuration is exhaustive");
    assert!(
        matches!(only(&r), Verdict::Unknown(_)),
        "a cut dense closure must degrade to UNKNOWN, never HOLDS: {:?}",
        only(&r)
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the closure cut must be noted: {:?}",
        r.notes
    );
}

#[test]
fn r8_b1_disjoint_and_matrix_caps_are_bounded() {
    let mut src = String::from(
        "protocol Disjoint31x20 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
    );
    for i in 0..620 {
        src.push_str(&format!(" let r{i} = random(Scalar);"));
    }
    for i in 0..31 {
        let terms: Vec<String> = (0..20).map(|j| format!("r{}", i * 20 + j)).collect();
        src.push_str(&format!(" public m{i} = {};", terms.join(" + ")));
    }
    src.push_str(" } role Bob {} threat { network passive; } goal secrecy Alice.x; }");
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(r.exhaustive);
    assert!(
        matches!(only(&r), Verdict::Unknown(_)),
        "a capped disjoint closure must degrade to UNKNOWN, never HOLDS: {:?}",
        only(&r)
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the closure cut must be noted: {:?}",
        r.notes
    );

    let mut polys = Vec::new();
    let mut id = 0usize;
    for _ in 0..200 {
        let mut p = Poly::<Scalar>::default();
        for _ in 0..100 {
            p = p.add(&Poly::atom(id));
            id += 1;
        }
        polys.push(p);
    }
    let (space, cut) = Space::build_bounded(&polys, false, WorkBudget::unlimited());
    assert!(
        cut,
        "a matrix above MAX_KNOW_CELLS must be truncated before allocation"
    );
    assert!(
        space.echelon.rows.len().saturating_mul(space.monos.len()) <= MAX_KNOW_CELLS,
        "bounded matrix must stay within MAX_KNOW_CELLS"
    );
}

#[test]
fn r8_b2_dense_active_point_closures_are_bounded() {
    let mut src = String::from(
        "protocol Dense31x8Pts1 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
    );
    for i in 0..31 {
        src.push_str(&format!(" let r{i} = random(Scalar);"));
    }
    for i in 0..31 {
        let terms: Vec<String> = (0..8)
            .map(|j| format!("{} * r{}", j + 1, (i + j) % 31))
            .collect();
        src.push_str(&format!(" public m{i} = {};", terms.join(" + ")));
    }
    src.push_str(
        " } role Bob {} step s1 { Alice { let a0 = random(Scalar); let P0 = a0 * G; } \
         Alice -> Bob: P0; } threat { network active; } goal secrecy Alice.x; }",
    );
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(
        matches!(only(&r), Verdict::Unknown(_)),
        "capped dense active closure must be UNKNOWN: {:?}",
        only(&r)
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the shared work budget must have been exhausted, not a silent cut: {:?}",
        r.notes
    );

    let mut multi = String::from(
        "protocol Dense31x4Pts4 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
    );
    for i in 0..31 {
        multi.push_str(&format!(" let r{i} = random(Scalar);"));
    }
    for i in 0..31 {
        let terms: Vec<String> = (0..4)
            .map(|j| format!("{} * r{}", j + 1, (i + j) % 31))
            .collect();
        multi.push_str(&format!(" public m{i} = {};", terms.join(" + ")));
    }
    multi.push_str(
        " } role Bob {} step s1 { Alice { let a0 = random(Scalar); let P0 = a0 * G; \
         let a1 = random(Scalar); let P1 = a1 * G; \
         let a2 = random(Scalar); let P2 = a2 * G; \
         let a3 = random(Scalar); let P3 = a3 * G; } \
         Alice -> Bob: P0, P1, P2, P3; } threat { network active; } goal secrecy Alice.x; }",
    );
    let proto = crate::inputs::saved_tree(&multi).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the shared work budget must have been exhausted, not a silent cut: {:?}",
        r.notes
    );
}

#[test]
fn r8_b1_active_disjoint_point_wires_are_bounded() {
    let mut src = String::from(
        "protocol Disjoint20x20Pts1 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
    );
    for i in 0..400 {
        src.push_str(&format!(" let r{i} = random(Scalar);"));
    }
    for i in 0..20 {
        let terms: Vec<String> = (0..20).map(|j| format!("r{}", i * 20 + j)).collect();
        src.push_str(&format!(" public m{i} = {};", terms.join(" + ")));
    }
    src.push_str(
        " } role Bob {} step s1 { Alice { let a0 = random(Scalar); let P0 = a0 * G; } \
         Alice -> Bob: P0; } threat { network active; } goal secrecy Alice.x; }",
    );
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(
        matches!(only(&r), Verdict::Unknown(_))
            || matches!(only(&r), Verdict::Holds(m) if m.contains("fresh draw of its own")),
        "active disjoint point closure must degrade to UNKNOWN or the masking proof: {:?}",
        only(&r)
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the closure cut must be noted: {:?}",
        r.notes
    );
}

#[test]
fn r9_b1_multi_goal_sessions_do_not_starve_soundness() {
    let cases: [(&str, &str, &str); 3] = [
        (
            "schnorr_interactive",
            include_str!("../../../../examples/corpus/schnorr_interactive.mb"),
            "sessions Prover = 1, Verifier = 1;",
        ),
        (
            "replay_fiat_shamir",
            include_str!("../../../../examples/corpus/replay_fiat_shamir.mb"),
            "sessions Prover = 2, Verifier = 2;",
        ),
        (
            "chaum_pedersen",
            include_str!("../../../../examples/corpus/chaum_pedersen.mb"),
            "sessions Prover = 1, Verifier = 1;",
        ),
    ];
    for (name, source, old_threat) in cases {
        let src = source.replace(old_threat, "sessions Prover = 3, Verifier = 3;");
        let proto = crate::inputs::saved_tree(&src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        let soundness: Vec<_> = r
            .results
            .iter()
            .filter(|res| res.goal.starts_with("soundness "))
            .collect();
        assert!(!soundness.is_empty(), "{name}: expected a soundness goal");
        for res in soundness {
            assert!(
                matches!(&res.verdict, Verdict::Holds(why) if why.starts_with("special soundness")),
                "{name}: soundness must not be starved by sibling goals: {:?}",
                res.verdict
            );
        }
    }
}

#[test]
fn r9_b2_dense13_row_cap_uses_real_columns() {
    for cols in [8usize, 13] {
        let mut src = String::from(
            "protocol Dense13 { group G = Ristretto255; role Alice { secret x = random(Scalar);",
        );
        for i in 0..13 {
            src.push_str(&format!(" let r{i} = random(Scalar);"));
        }
        for i in 0..13 {
            let terms: Vec<String> = (0..cols)
                .map(|j| format!("{} * r{}", j + 1, (i + j) % 13))
                .collect();
            src.push_str(&format!(" public m{i} = {};", terms.join(" + ")));
        }
        src.push_str(" } role Bob {} threat { network passive; } goal secrecy Alice.x; }");
        let proto = crate::inputs::saved_tree(&src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert!(
            is_holds(only(&r)),
            "Dense13x{cols} must not be truncated by a nonzero-based row cap: {:?}",
            only(&r)
        );
        assert!(
            !r.notes
                .iter()
                .any(|n| n.contains("product closure hit its budget")),
            "Dense13x{cols} within MAX_KNOW_CELLS must have no cut note: {:?}",
            r.notes
        );
    }
}

#[test]
fn kod33_challenge_omitting_statement_forges() {
    let r = attack_report(
        r#"protocol WeakFS {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier {}
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("weak-fs", R);
                    let s = k + c * x;
                }
                Prover -> Verifier: X, R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("weak-fs", R) * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    let v = only(&r);
    assert!(
        is_attack(v),
        "a challenge that omits an untrusted statement must be forgeable, not HOLDS: {v:?}"
    );
    let Verdict::Violated { summary, .. } = v else {
        unreachable!()
    };
    assert!(
        summary.contains("confirmed against concrete values"),
        "{summary}"
    );
}

#[test]
fn kod33_constant_challenge_forges() {
    let r = attack_report(
        r#"protocol ConstantChallenge {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    let c = hash_scalar("const", 0);
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("const", 0) * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    assert!(
        is_attack(only(&r)),
        "a constant challenge proves nothing and must not report HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn kod33_challenge_before_commit_forges() {
    let r = attack_report(
        r#"protocol ChallengeBeforeCommit {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    let c = hash_scalar("before", X);
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("before", X) * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    assert!(
        is_attack(only(&r)),
        "a challenge that ignores the commitment must not report HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn kod33_vacuous_verify_is_attack() {
    let r = attack_report(
        r#"protocol VacuousVerify {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("fs", X, R);
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert true; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    assert!(
        is_attack(only(&r)),
        "a vacuous verify block must not report soundness HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn kod33_bound_challenge_holds() {
    let r = attack_report(
        r#"protocol BoundFS {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("fs", X, R);
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("fs", X, R) * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    assert!(
        !is_attack(only(&r)),
        "a well-bound Fiat-Shamir challenge must not be called unsound: {:?}",
        only(&r)
    );
    assert!(
        matches!(only(&r), Verdict::Holds(w) if w.starts_with("special soundness")),
        "{:?}",
        only(&r)
    );
}

#[test]
fn kod33_interactive_challenge_holds() {
    let r = attack_report(
        r"protocol Interactive {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }",
    );
    assert!(
        !is_attack(only(&r)),
        "an interactive challenge must not be called unsound: {:?}",
        only(&r)
    );
    assert!(
        matches!(only(&r), Verdict::Holds(w) if w.starts_with("special soundness")),
        "{:?}",
        only(&r)
    );
}

#[test]
fn kod33_wrapped_challenge_is_read_as_a_weak_challenge() {
    let src = include_str!("../../../../examples/corpus/weak_fs_wrapped_challenge.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "a challenge that never hashes R cannot reach the extractor"
    );
}

#[test]
fn kod33_alias_chain_does_not_hide_a_weak_challenge() {
    let src = include_str!("../../../../examples/corpus/weak_fs_alias_challenge.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "an alias must not turn a weak challenge into a sound one"
    );
}

#[test]
fn kod33_tautological_verify_is_vacuous() {
    let src = include_str!("../../../../examples/corpus/vacuous_verify_tautology.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "a verify block that never reads the response is vacuous"
    );
}

#[test]
fn kod33_statement_not_bound_hash_challenge_forges() {
    let src = include_str!("../../../../examples/corpus/weak_fs_statement_not_bound_random.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "a challenge that binds no statement must not reach the extractor"
    );
}

#[test]
fn kod33_hash_plus_owner_random_is_not_a_challenge() {
    let src = include_str!("../../../../examples/corpus/weak_fs_random_mask.mb");
    let r = attack_report(src);
    assert!(
        !is_holds(only(&r)),
        "a challenge the attacker can steer must never be HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn kod33_commuted_tautology_is_vacuous() {
    let src = include_str!("../../../../examples/corpus/vacuous_verify_commuted_tautology.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "a commuted tautology constrains nothing"
    );
}

#[test]
fn kod36_distinct_generators_are_not_aliased() {
    let src = r"protocol TwoGen {
        group G = Ristretto255;
        group H = Ristretto255;
        role Alice { secret x = random(Scalar); public X = x * G; }
        role Bob { knows Alice.X; }
        step check { Bob { assert G != H; } }
        verify Bob { assert G != H; }
        goal agreement Bob accepts with Alice on { X };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let run = crate::runtime::run(&proto, &crate::runtime::RunOptions::default(), &mut OsRng)
        .expect("run");
    assert!(
        run.checks.iter().all(|c| c.passed),
        "assert G != H must pass once generators are distinct: {:?}",
        run.checks
    );
    let r = attack_report(src);
    assert!(
        matches!(only(&r), Verdict::Holds(m) if m.contains("no step sends a message")),
        "{:?}",
        only(&r)
    );
}

#[test]
fn kod36_two_generator_mask_keeps_the_secret() {
    let r = attack_report(
        r#"protocol MaskTrap {
            group G = Ristretto255;
            group H = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob {}
            step publish {
                Alice {
                    let D = G - H;
                    let P = x * D;
                    let h = hash_scalar("alias-mask", P);
                    let out = x + h;
                }
                reveal Alice -> Bob: out;
            }
            goal secrecy Alice.x;
        }"#,
    );
    assert!(
        is_holds(only(&r)),
        "x*(G-H) must not collapse to the identity: {:?}",
        only(&r)
    );
}

#[test]
fn kod36_points_over_a_second_generator_are_derivable() {
    let src = include_str!("../../../../examples/corpus/generator_basis_sum_leak.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "X + H is a public point, not a secret"
    );
}

#[test]
fn kod36_generator_difference_is_public() {
    let src = include_str!("../../../../examples/corpus/generator_basis_difference_leak.mb");
    assert!(
        is_attack(only(&attack_report(src))),
        "G - H is computable from the public declarations"
    );
}

#[test]
fn kod36_two_generator_dleq_stays_malleable() {
    let src = include_str!("../../../../examples/corpus/chaum_pedersen.mb");
    let r = attack_report(src);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("goal");
    assert!(
        is_attack(&agreement.verdict),
        "the coordinated (R1+G, R2+H, s+1) attack must still be found: {:?}",
        agreement.verdict
    );
}

#[test]
fn blinding_reflection_is_an_attack() {
    let src = include_str!("../../../../examples/corpus/blinding_inv.mb");
    let r = attack_report(src);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("goal");
    assert_oracle_attack(&agreement.verdict);
}

#[test]
fn agreement_without_a_wire_copy_is_unchanged() {
    let src = include_str!("../../../../examples/corpus/dh_mac_hash.mb");
    let r = attack_report(src);
    for x in r.results.iter().filter(|x| x.goal.starts_with("agreement")) {
        assert_holds_or_out_of_fragment(&x.verdict);
    }
}

#[test]
fn agreement_hash_tag_gaps_are_attacks() {
    for src in [
        include_str!("../../../../examples/corpus/commit_reveal.mb"),
        include_str!("../../../../examples/corpus/reflection_tag_confirmation.mb"),
        include_str!("../../../../examples/corpus/key_confusion_unknown_key_share.mb"),
    ] {
        let r = attack_report(src);
        let agreement = r
            .results
            .iter()
            .find(|x| x.goal.starts_with("agreement"))
            .expect("agreement goal");
        assert_oracle_attack(&agreement.verdict);
    }
}

#[test]
fn supported_agreement_holds_are_unchanged() {
    for src in [
        include_str!("../../../../examples/corpus/commit_reveal_trusted_ok.mb"),
        include_str!("../../../../examples/corpus/dh_mac_hash.mb"),
        include_str!("../../../../examples/corpus/kex_static_auth_fix_ok.mb"),
        include_str!("../../../../examples/corpus/multiple_generators_distinct.mb"),
        include_str!("../../../../examples/corpus/pedersen_opening.mb"),
        include_str!("../../../../examples/corpus/reflection_role_bound_fix_ok.mb"),
        include_str!("../../../../examples/corpus/replay_fs_verifier_nonce_ok.mb"),
    ] {
        let r = attack_report(src);
        let agreements: Vec<_> = r
            .results
            .iter()
            .filter(|x| x.goal.starts_with("agreement"))
            .collect();
        assert!(!agreements.is_empty());
        for x in &agreements {
            match &x.verdict {
                Verdict::Holds(why) if why.contains("no step sends a message") => {}
                Verdict::Holds(why) if src.contains("group H") && !src.contains("hash") => {
                    assert!(why.contains("plus a best-effort"), "{why}");
                }
                Verdict::Holds(why) if !why.contains("hash that only") => {
                    assert_free_hash_holds(&r, x);
                }
                v => assert_holds_or_out_of_fragment(v),
            }
            if let Verdict::Unknown(why) = &x.verdict {
                assert!(
                    !why.contains("the search does not cover this goal"),
                    "no per-pattern coverage gate may fire: {why}"
                );
            }
        }
    }
}

#[test]
fn wire_computable_inv_gap_is_unknown_but_secret_inverse_holds() {
    let r = attack_report(
        r"protocol ProverInvHidesForgery {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let ic = inv(c + 1); let d = random(Scalar); let e = 2 * d + 1; }
                Prover -> Verifier: ic, d, e;
            }
            verify Verifier { assert ic == inv(c + 1); assert e == 2 * d + 1; }
            goal agreement Verifier accepts with Prover on { c, ic, d, e };
        }",
    );
    assert_oracle_attack(only(&r));

    let r = attack_report(
        r"protocol NestedInvHidesForgery {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let ic = 2 * inv(c + 1); let d = random(Scalar); let e = 4 * d + 2; }
                Prover -> Verifier: ic, d, e;
            }
            verify Verifier { assert ic == 2 * inv(c + 1); assert e == 4 * d + 2; }
            goal agreement Verifier accepts with Prover on { c, ic, d, e };
        }",
    );
    assert_oracle_attack(only(&r));

    let r = attack_report(
        r"protocol AliasNestedInvHidesForgery {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let a = 2 * inv(c + 1); let ic = a; let d = random(Scalar); let e = 4 * d + 2; }
                Prover -> Verifier: ic, d, e;
            }
            verify Verifier { assert ic == 2 * inv(c + 1); assert e == 4 * d + 2; }
            goal agreement Verifier accepts with Prover on { c, ic, d, e };
        }",
    );
    assert_oracle_attack(only(&r));

    let r = attack_report(
        r"protocol SecretInvAgreement {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob { knows Alice.X; }
            step show { Alice { let ix = inv(x); } Alice -> Bob: ix; }
            verify Bob { assert ix * X == G; }
            goal agreement Bob accepts with Alice on { X, ix };
        }",
    );
    assert_unknown_out_of_fragment(only(&r));

    let r = attack_report(
        r"protocol SecretNestedInvAgreement {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob { knows Alice.X; }
            step show { Alice { let ix = 2 * inv(x); } Alice -> Bob: ix; }
            verify Bob { assert ix * X == 2 * G; }
            goal agreement Bob accepts with Alice on { X, ix };
        }",
    );
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn public_hash_and_inv_generation_aliases_hold() {
    let hash_alias = attack_report(
        r#"protocol PublicHashGenAlias {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public h = hash("t", x * G); }
            role Bob { knows Alice.h; }
            step s { Alice { let y = h; } reveal Alice -> Bob: y; }
            verify Bob { assert y == h; }
            goal agreement Bob accepts with Alice on { y };
        }"#,
    );
    match only(&hash_alias) {
        Verdict::Holds(_) => {}
        other => panic!("the hash alias goal is decided since M15.3: {other:?}"),
    }
    let inv_alias = attack_report(
        r#"protocol PublicInvGenAlias {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public h = inv(hash_scalar("t", x * G)); }
            role Bob { knows Alice.h; }
            step s { Alice { let y = h; } reveal Alice -> Bob: y; }
            verify Bob { assert y == h; }
            goal agreement Bob accepts with Alice on { y };
        }"#,
    );
    assert_unknown_out_of_fragment(only(&inv_alias));
}

#[test]
fn nested_hash_gap_is_unknown_not_holds() {
    let r = attack_report(
        r#"protocol NestedHashArithmetic {
            group G = Ristretto255;
            role Verifier {}
            role Prover {}
            step s1 { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step s2 {
                Prover { let h = 3 * hash_scalar("t", c); let d = random(Scalar); let e = 2 * d + 1; }
                Prover -> Verifier: h, d, e;
            }
            verify Verifier { assert h == 3 * hash_scalar("t", c); assert e == 2 * d + 1; }
            goal agreement Verifier accepts with Prover on { c, h, d, e };
        }"#,
    );
    assert_oracle_attack(only(&r));
}

#[test]
fn reflection_gate_requires_distinct_roles_and_direction_literal() {
    for src in [
        r#"protocol SameLabelPayloadDirection {
            group G = Ristretto255;
            role Alice { secret a = random(Scalar); public A = a * G; knows Bob.B; }
            role Bob { secret b = random(Scalar); public B = b * G; knows Alice.A; }
            step key {
                Alice { let K_a = hash_scalar("rbf-key", a * B); }
                Bob { let K_b = hash_scalar("rbf-key", b * A); }
            }
            step hello_a { Alice { let cA = random(Scalar); } Alice -> Bob: cA; }
            step hello_b { Bob { let cB = random(Scalar); } Bob -> Alice: cB; }
            step confirm_b {
                Bob { let tB = hash("rbf-tag", "bob-to-alice", cA, cB, K_b); }
                reveal Bob -> Alice: tB;
            }
            step confirm_a {
                Alice {
                    assert tB == hash("rbf-tag", "bob-to-alice", cA, cB, K_a);
                    let tA = hash("rbf-tag", "alice-to-bob", cA, cB, K_a);
                }
                reveal Alice -> Bob: tA;
            }
            verify Alice { assert tB == hash("rbf-tag", "bob-to-alice", cA, cB, K_a); }
            verify Bob { assert tA == hash("rbf-tag", "alice-to-bob", cA, cB, K_b); }
            threat { sessions Alice = 1, Bob = 1; network active; }
            goal agreement Alice accepts with Bob on { cA, cB, tB };
            goal agreement Bob accepts with Alice on { cA, cB, tA };
        }"#,
        r#"protocol SameRoleTwoTags {
            group G = Ristretto255;
            role Alice { secret a = random(Scalar); public A = a * G; knows Bob.B; }
            role Bob { secret b = random(Scalar); public B = b * G; knows Alice.A; }
            step exchange {
                Alice { nonce ea = random(Scalar); let EA = ea * G; }
                Bob { nonce eb = random(Scalar); let EB = eb * G; }
                Alice -> Bob: EA;
                Bob -> Alice: EB;
            }
            step key {
                Alice { let K_a = hash_scalar("k", a * B); }
                Bob { let K_b = hash_scalar("k", b * A); }
            }
            step mac {
                Alice {
                    let t1 = hash("mac", EA, EB, K_a);
                    let t2 = hash("mac", EA, EB, t1, K_a);
                }
                reveal Alice -> Bob: t1, t2;
            }
            verify Bob {
                assert t1 == hash("mac", EA, EB, K_b);
                assert t2 == hash("mac", EA, EB, t1, K_b);
            }
            threat { sessions Alice = 1, Bob = 1; network active; }
            goal agreement Bob accepts with Alice on { EA, EB, t1, t2 };
        }"#,
    ] {
        let r = attack_report(src);
        let agreements: Vec<_> = r
            .results
            .iter()
            .filter(|x| x.goal.starts_with("agreement"))
            .collect();
        assert!(!agreements.is_empty());
        for x in &agreements {
            assert_unknown_out_of_fragment(&x.verdict);
            if let Verdict::Unknown(why) = &x.verdict {
                assert!(
                    !why.contains("reflection"),
                    "the reflection branch must not fire on role- or direction-separated tags: {why}"
                );
            }
        }
    }
}

#[test]
fn kod52_product_row_outside_the_fragment_is_unknown() {
    for src in [
        include_str!("../../../../examples/corpus/product_row_single.mb"),
        include_str!("../../../../examples/corpus/product_rows_unknown_factor.mb"),
    ] {
        let r = attack_report(src);
        assert!(
            matches!(only(&r), Verdict::Unknown(_)),
            "a degree-2 row must not yield HOLDS: {:?}",
            only(&r)
        );
    }
}

#[test]
fn kod52_product_target_outside_the_fragment_is_unknown() {
    let src = include_str!("../../../../examples/corpus/prod3_leak.mb");
    let r = attack_report(src);
    assert!(
        matches!(only(&r), Verdict::Unknown(_)),
        "a product target must not be reported as HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn kod52_quotient_target_is_attack() {
    let src = include_str!("../../../../examples/corpus/ratio_composite_divisor.mb");
    let r = attack_report(src);
    assert!(
        matches!(only(&r), Verdict::Violated { summary, .. } if summary.contains("(r2)/(r1)")),
        "{:?}",
        only(&r)
    );
}

#[test]
fn kod52_affine_secrecy_still_holds() {
    let src = include_str!("../../../../examples/corpus/schnorr_fiat_shamir.mb");
    let r = attack_report(src);
    let secrecy = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("secrecy"))
        .expect("goal");
    assert!(
        is_holds(&secrecy.verdict),
        "x is masked by a fresh nonce, so this stays HOLDS: {:?}",
        secrecy.verdict
    );
}

#[test]
fn kod33_challenge_binding_a_decoy_wire_forges() {
    let r = attack_report(
        r#"protocol DecoyFS {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier {}
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let z = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("decoy-fs", X, z);
                    let s = k + c * x;
                }
                Prover -> Verifier: X, z, R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("decoy-fs", X, z) * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#,
    );
    assert!(
        is_attack(only(&r)),
        "a decoy wire is not the commitment, so this must not be HOLDS: {:?}",
        only(&r)
    );
}

#[test]
fn ws15_a_hash_in_verify_is_inside_the_fragment() {
    let proto = crate::inputs::saved_tree(
        r#"protocol HashInVerify {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G;
                         let c = hash_scalar("ch", R, X); let s = k + c * x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("ch", R, X) * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    )
    .expect("parse");
    assert!(
        in_fragment(&proto, "Verifier").is_ok(),
        "a tagged hash is an opaque atom, not an unsupported construct: {:?}",
        in_fragment(&proto, "Verifier")
    );
}

#[test]
fn ws15_a_hash_without_a_string_tag_stays_out_of_fragment() {
    let proto = crate::inputs::saved_tree(
        r"protocol UntaggedHash {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar(X) * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    )
    .expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("an untagged hash is refused");
    assert!(why.contains("string tag"), "{why}");
}

#[test]
fn ws15_inv_in_verify_is_still_out_of_fragment() {
    let proto = crate::inputs::saved_tree(
        r"protocol InvInVerify {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + inv(s) * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }",
    )
    .expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("inv is refused");
    assert!(why.contains("inv"), "{why}");
}

#[test]
fn ws15_hash_recomputation_attack_survives_hashes_being_in_fragment() {
    let r = attack_report(
        r#"protocol RecomputableTag {
            group G = Ristretto255;
            role Alice { public ka = 7; }
            role Bob { knows Alice.ka; }
            step msg {
                Alice { let m = random(Scalar); let t = hash_scalar("mac", m, ka); }
                Alice -> Bob: m;
                reveal Alice -> Bob: t;
            }
            verify Bob { assert t == hash_scalar("mac", m, ka); }
            goal agreement Bob accepts with Alice on { m };
        }"#,
    );
    assert!(
        r.has_attack(),
        "every input of the tag is public, so the attacker recomputes it: {:?}",
        only(&r)
    );
}

#[test]
fn ws15_a_computable_hash_outside_the_span_never_holds() {
    let cases: [(&str, Option<bool>); 9] = [
        (
            r#"protocol HashOfDeliveredNonce {
                group G = Ristretto255;
                role A {}
                role B {}
                step ch { B { let n = random(Scalar); } B -> A: n; }
                step resp { A { let m = random(Scalar); let s = hash_scalar("h", n) * m; } A -> B: m, s; }
                verify B { assert s == hash_scalar("h", n) * m; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { m, s };
            }"#,
            Some(true),
        ),
        (
            r#"protocol HashOfConstant {
                group G = Ristretto255;
                role A {}
                role B { public p = random(Scalar); }
                step resp { A { let m = random(Scalar); let s = hash_scalar("h", 5) * m; } A -> B: m, s; }
                verify B { assert s == hash_scalar("h", 5) * m; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { m, s };
            }"#,
            Some(true),
        ),
        (
            r#"protocol HashOfNonceScalesAPoint {
                group G = Ristretto255;
                role A { secret x = random(Scalar); public X = x * G; }
                role B { knows A.X; }
                step ch { B { let n = random(Scalar); } B -> A: n; }
                step resp { A { let m = random(Scalar); let M = m * G; let s = hash_scalar("h", n) * m + x; } A -> B: M; reveal A -> B: s; }
                verify B { assert s * G == hash_scalar("h", n) * M + X; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { M, s };
            }"#,
            None,
        ),
        (
            r#"protocol HashOfPublicKeyScalesAPoint {
                group G = Ristretto255;
                role A { secret x = random(Scalar); public X = x * G; }
                role B { knows A.X; }
                step resp { A { let m = random(Scalar); let M = m * G; let s = hash_scalar("h", X) * m + x; } A -> B: M; reveal A -> B: s; }
                verify B { assert s * G == hash_scalar("h", X) * M + X; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { M, s };
            }"#,
            None,
        ),
        (
            r#"protocol HashTimesAZeroWire {
                group G = Ristretto255;
                role A { secret x = random(Scalar); public X = x * G; }
                role B { knows A.X; }
                step resp { A { let m = random(Scalar); let d = m - m; let s = m + hash_scalar("h", X) * d; } A -> B: m, d, s; }
                verify B { assert s == m + hash_scalar("h", X) * d; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { d };
            }"#,
            Some(true),
        ),
        (
            r#"protocol ComputableHashNeeded {
                group G = Ristretto255;
                role A { secret m = random(Scalar); public M = m * G; secret x = random(Scalar); public X = x * G; }
                role B { knows A.M; knows A.X; }
                step resp { A { let d = random(Scalar); let s = m + hash_scalar("h", X) * d; } A -> B: d; reveal A -> B: s; }
                verify B { assert s * G == M + hash_scalar("h", X) * d * G; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { d };
            }"#,
            None,
        ),
        (
            r#"protocol ComputableHashSentLater {
                group G = Ristretto255;
                role A { secret m = random(Scalar); public M = m * G; secret x = random(Scalar); public X = x * G; }
                role B { knows A.M; knows A.X; }
                step resp { A { let d = random(Scalar); let s = m + hash_scalar("h", X) * d; } A -> B: d; reveal A -> B: s; }
                step late { A { let t = hash_scalar("h", X); } A -> B: t; }
                verify B { assert s * G == M + hash_scalar("h", X) * d * G; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { d };
            }"#,
            None,
        ),
        (
            r#"protocol HashOfASquareRoot {
                group G = Ristretto255;
                role A { secret m = random(Scalar); public M = m * G; secret p = random(Scalar); }
                role B { knows A.M; knows A.p; }
                step one { A { let w = p * p; } A -> B: w; }
                step resp { A { let d = random(Scalar); let s = m + hash_scalar("h", p) * d; } A -> B: d; reveal A -> B: s; }
                verify B { assert s * G == M + hash_scalar("h", p) * d * G; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { d };
            }"#,
            None,
        ),
        (
            r#"protocol HashOfDeliveredUnmasks {
                group G = Ristretto255;
                role A { knows B.b; }
                role B { secret b = random(Scalar); }
                step one { A { let n = random(Scalar); } A -> B: n; }
                step two { B { let u = hash_scalar("h", n) + b; } B -> A: u; }
                step three { A { let m = random(Scalar); let s = b * m + b * b; } A -> B: m, s; }
                verify B { assert s == b * m + b * b; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { m };
            }"#,
            None,
        ),
    ];
    for (src, attack_expected) in cases {
        let r = attack_report(src);
        match only(&r) {
            Verdict::Holds(why) => panic!("a forgery exists, so HOLDS is false: {why}\n{src}"),
            v if attack_expected == Some(true) => {
                assert!(r.has_attack(), "the forgery is found today: {v:?}\n{src}");
            }
            _ => {}
        }
    }
}

#[test]
fn ws15_b_free_hash_decides_the_section_3_goals() {
    for (src, goal) in [
        (
            include_str!("../../../../examples/heldout/q10_challenge_resp_auth.mb"),
            "agreement B accepts with A on {n}",
        ),
        (
            include_str!("../../../../examples/corpus/replay_fs_verifier_nonce_ok.mb"),
            "agreement Verifier accepts with Prover on {n, R, s}",
        ),
    ] {
        let r = attack_report(src);
        let x = r.results.iter().find(|x| x.goal == goal).expect("goal");
        assert_free_hash_holds(&r, x);
    }
}

#[test]
fn ws15_b_free_hash_never_holds_over_a_forgery() {
    for src in [
        r#"protocol FreshAnswerForges {
            group G = Ristretto255;
            role A { secret k = random(Scalar); public K = k * G; }
            role B { knows A.K; }
            step one { A { let r = random(Scalar); let R = r * G; let s = hash_scalar("h", R) + k; } A -> B: R; reveal A -> B: s; }
            verify B { assert s * G == hash_scalar("h", R) * G + K; }
            threat { sessions A = 1, B = 1; network active; }
            goal agreement B accepts with A on { R };
        }"#,
        r#"protocol ComputableCheck {
            group G = Ristretto255;
            role A {}
            role B {}
            step one { A { let r = random(Scalar); let R = r * G; let s = 3 * hash_scalar("h", R); } A -> B: R, s; }
            verify B { assert s == 3 * hash_scalar("h", R); }
            threat { sessions A = 1, B = 1; network active; }
            goal agreement B accepts with A on { R };
        }"#,
        r#"protocol NestedHash {
            group G = Ristretto255;
            role A {}
            role B {}
            step one { A { let r = random(Scalar); let R = r * G; let s = hash_scalar("o", hash_scalar("i", R)); } A -> B: R, s; }
            verify B { assert s == hash_scalar("o", hash_scalar("i", R)); }
            threat { sessions A = 1, B = 1; network active; }
            goal agreement B accepts with A on { R };
        }"#,
        r#"protocol ChallengeUnbound {
            group G = Ristretto255;
            role A { secret x = random(Scalar); public X = x * G; }
            role B { knows A.X; }
            step ch { B { let n = random(Scalar); } B -> A: n; }
            step sign { A { nonce k = random(Scalar); let R = k * G; let c = hash_scalar("sig", X, R); let s = k + c * x; } A -> B: R; A -> B: s; }
            verify B { assert s * G == R + hash_scalar("sig", X, R) * X; }
            threat { sessions A = 1, B = 1; network active; }
            goal agreement B accepts with A on { n };
        }"#,
    ] {
        let r = attack_report(src);
        if let Verdict::Holds(why) = only(&r) {
            panic!("a forgery exists, so HOLDS is false: {why}\n{src}");
        }
    }
}
