//! Regression tests for the review of A1 (`agy-review-a1.txt`, findings B1..B13).
//!
//! Every test is a minimal protocol from that review. The rule they enforce is
//! the one the review is about: the derivation search may only turn a goal into
//! `HOLDS` when it actually searched its whole fragment, and it may only report
//! an attack it replayed concretely.

use super::*;
use rand_core::OsRng;

fn report(src: &str) -> AttackReport {
    let proto = crate::parser::parse_str(src).expect("parse");
    attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
}

fn attack_report(src: &str) -> AttackReport {
    report(src)
}

fn only(r: &AttackReport) -> &Verdict {
    assert_eq!(r.results.len(), 1, "these protocols declare one goal");
    &r.results[0].verdict
}

fn is_attack(v: &Verdict) -> bool {
    matches!(v, Verdict::Attack { .. })
}

fn is_holds(v: &Verdict) -> bool {
    matches!(v, Verdict::Holds(_))
}

fn is_unknown(v: &Verdict) -> bool {
    matches!(v, Verdict::Unknown(_))
}

fn derivation(v: &Verdict) -> Option<String> {
    match v {
        Verdict::Attack { derivation, .. } if !derivation.is_empty() => Some(derivation.join(", ")),
        _ => None,
    }
}

/// B1: the seed cutoff used to leave `nvars > 12` systems unsolved and print
/// `HOLDS`. The full null space is searched now, so the forgery is found.
#[test]
fn b1_large_basis_still_yields_the_forgery() {
    let r = attack_report(
        r#"protocol MaxDerivSeeds {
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
        }"#,
    );
    assert!(is_attack(only(&r)), "expected the forgery: {:?}", only(&r));
}

/// B2: a forgery that scales a delivered message (`R' = 2R - G`) needs the
/// message itself in the span, and the replay must not fall back to honest.
#[test]
fn b2_scaling_a_delivered_message_is_found() {
    let r = attack_report(
        r#"protocol ScaleOnly {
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
        }"#,
    );
    assert!(is_attack(only(&r)), "expected R' = 2R - G to be replayed: {:?}", only(&r));
}

/// B3a: a message the verifier does not constrain must not swallow the search.
#[test]
fn b3a_an_unconstrained_message_does_not_mask_the_forgery() {
    let r = attack_report(
        r#"protocol UnconstrainedFirst {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let aux = random(Scalar); let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: aux, R, s;
            }
            verify Verifier { assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected the forgery on R and s: {:?}", only(&r));
}

/// B3b: a linearly dependent basis row (`pk = X` on the wire) must not mask the
/// forgery with a net-zero perturbation.
#[test]
fn b3b_a_dependent_basis_row_does_not_mask_the_forgery() {
    let r = attack_report(
        r#"protocol LinDepBasis {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let pk = X; let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: pk, R, s;
            }
            verify Verifier { assert pk == X; assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected the forgery on R and s: {:?}", only(&r));
}

/// B4: a span cut by a budget must never be reported as `HOLDS`.
#[test]
fn b4_a_budget_cut_span_never_reports_holds() {
    let r = attack_report(
        r#"protocol TruncatedBasis {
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
        }"#,
    );
    assert!(!is_holds(only(&r)), "a cut span must not hold: {:?}", only(&r));
}

/// B5: a passive network cannot be tampered with, so no derivation is applied.
#[test]
fn b5_passive_network_yields_no_derived_tampering() {
    let r = attack_report(
        r#"protocol PassiveSchnorr {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            threat { network passive; }
            goal agreement Verifier accepts with Prover on { X, R, c, s };
        }"#,
    );
    assert!(!r.has_attack(), "a passive network must not be attacked: {:?}", only(&r));
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    let Verdict::Holds(msg) = only(&r) else { unreachable!() };
    assert!(!msg.contains("derivation search"), "no derivation claim under a passive network: {msg}");
}

/// B6: a derivation that the target session rejects must never be reported as
/// confirmed just because another session disagreed.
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
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            derivation.is_empty(),
            "a derivation the target session rejects must never be reported as confirmed: {derivation:?}"
        );
    }
}

/// B7: a hash computed inside a step must be recognised as depending on a
/// delivered value, so the search declines instead of missing the forgery.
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
    assert!(!is_holds(only(&r)), "a hash of a delivered value is outside the fragment: {:?}", only(&r));
}

/// B8a: a `Bytes` message that the acceptance condition never reaches must not
/// stop the search.
#[test]
fn b8a_an_unused_bytes_message_does_not_stop_the_search() {
    let r = attack_report(
        r#"protocol ForgeWithBytes {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { let tag = random(Bytes); nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: tag, R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected the forgery behind the unused tag: {:?}", only(&r));
}

/// B8b: a `Bytes` message that the acceptance condition does reach cannot be
/// rewritten, so the search must say it is incomplete.
#[test]
fn b8b_a_reachable_bytes_message_makes_the_search_incomplete() {
    let r = attack_report(
        r#"protocol BytesReaches {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    let tag = random(Bytes);
                    nonce k = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("bind", tag, R);
                    let s = k + c * x;
                }
                Prover -> Verifier: tag, R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("bind", tag, R) * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    assert!(!is_holds(only(&r)), "unrewritable message, so no HOLDS: {:?}", only(&r));
}

/// B9: `s * G` — a seen scalar times the generator — belongs in the span.
#[test]
fn b9_a_seen_scalar_times_the_generator_is_in_the_span() {
    let r = attack_report(
        r#"protocol MissingScalarTimesG {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier {}
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let R = x * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c * G; }
            goal agreement Verifier accepts with Prover on { R, c };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected R' = c * G: {:?}", only(&r));
}

/// B10: a `public` value must not be dropped because a later wire reuses its name.
#[test]
fn b10_a_public_value_survives_a_later_wire_with_the_same_name() {
    let r = attack_report(
        r#"protocol PublicDropped {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            role Observer {}
            step prove {
                Prover { let R = 3 * X; }
                Prover -> Verifier: R;
                Prover -> Observer: X;
            }
            verify Verifier { assert R == 5 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected R' = 5 * X: {:?}", only(&r));
}

/// B11a: a corrupted role's secret is in the attacker's basis.
#[test]
fn b11a_a_corrupted_roles_secret_is_available() {
    let r = attack_report(
        r#"protocol CorruptHelperNeeded {
            group G = Ristretto255;
            role Helper { secret h = random(Scalar); }
            role Prover { knows Helper.h; secret x = random(Scalar); }
            role Verifier { knows Helper.h; }
            step prove { Prover { let m = x; } Prover -> Verifier: m; }
            verify Verifier { assert m == h; }
            threat { corrupt Helper; }
            goal agreement Verifier accepts with Prover on { m };
        }"#,
    );
    assert!(
        is_attack(only(&r)),
        "the corrupted role's secret makes m' = h possible: {:?}",
        only(&r)
    );
}

/// B11b: a secrecy goal must not claim a derivation search it never ran.
#[test]
fn b11b_secrecy_does_not_claim_a_derivation_search() {
    let r = attack_report(
        r#"protocol LinearMaskZero {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob { let c = random(Scalar); }
            step s1 { Bob -> Alice: c; }
            step s2 { Alice { nonce k = random(Scalar); let m = (c - 2) * k + x; } Alice -> Bob: m; }
            goal secrecy Alice.x;
        }"#,
    );
    match only(&r) {
        Verdict::Attack { derivation, .. } => {
            assert!(derivation.iter().any(|d| d.contains("c' = 2")), "expected c' = 2: {derivation:?}");
        }
        other => panic!("delivering 2 zeroes the mask, so x leaks: {other:?}"),
    }
    // And a secrecy goal that does hold must not claim a derivation search it
    // never ran.
    let holds = report(
        r#"protocol S {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; } Prover -> Verifier: R; }
            goal secrecy Prover.x;
        }"#,
    );
    if let Verdict::Holds(msg) = only(&holds) {
        assert!(!msg.contains("derivation search"), "secrecy has no derivation search: {msg}");
    }
}

/// B11c: tampering a message *to the prover* is inside the search.
#[test]
fn b11c_tampering_a_message_to_the_prover_is_considered() {
    let r = attack_report(
        r#"protocol TamperProver {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier { knows Prover.x; }
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let s = c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s == c * x; }
            goal agreement Verifier accepts with Prover on { c, s };
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(msg) => assert!(
            msg.contains("computed from an earlier delivered value"),
            "the reason must say why the search stopped: {msg}"
        ),
        other => panic!("not a HOLDS, and the fragment cannot scale a derived message: {other:?}"),
    }
}

/// B12: a message computed from an earlier delivered value must not leave
/// dangling unknowns that turn the forgery into `HOLDS`.
#[test]
fn b12_verifier_feedback_never_reports_holds() {
    let r = attack_report(
        r#"protocol VerifierFeedback {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier {}
            step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; }
            step s2 { Verifier { let b = a + 1; } Verifier -> Prover: b; }
            step s3 { Prover { let s = b + 2; } Prover -> Verifier: s; }
            verify Verifier { assert s == a + 7; }
            goal agreement Verifier accepts with Prover on { a, s };
        }"#,
    );
    assert!(!is_holds(only(&r)), "the s' = s + 4 forgery must not be a HOLDS: {:?}", only(&r));
    if let Some(d) = derivation(only(&r)) {
        assert!(d.contains("' ="), "{d}");
    }
}

/// A product of two seen scalars times `G` is in the point span too.
#[test]
fn a_product_of_seen_scalars_times_the_generator_is_in_the_span() {
    let r = attack_report(
        r#"protocol ProductTimesG {
            group G = Ristretto255;
            role Verifier { secret c1 = random(Scalar); secret c2 = random(Scalar); }
            role Prover {}
            step s1 { Verifier -> Prover: c1, c2; }
            step s2 { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c1 * c2 * G; }
            goal agreement Verifier accepts with Prover on { R, c1 };
        }"#,
    );
    assert!(is_attack(only(&r)), "expected R' = c1*c2*G: {:?}", only(&r));
}

/// An acceptance condition with a `!=` assert is outside the linear fragment.
#[test]
fn a_non_equality_assert_makes_the_search_incomplete() {
    let r = attack_report(
        r#"protocol Neq {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; } Prover -> Verifier: R, s; }
            verify Verifier { assert s * G == R + 5 * X; assert R != 0 * G; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(msg) => assert!(msg.contains("not an equality"), "{msg}"),
        other => panic!("a non-equality assert must leave the search incomplete: {other:?}"),
    }
}

/// An assert inside a step is part of acceptance and is not modelled.
#[test]
fn a_step_level_assert_makes_the_search_incomplete() {
    let r = attack_report(
        r#"protocol StepAssert {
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
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(msg) => assert!(msg.contains("asserts inside a step"), "{msg}"),
        other => panic!("a step-level assert must leave the search incomplete: {other:?}"),
    }
}

/// B13: `inv()` with no argument must not panic.
#[test]
fn b13_inv_with_no_argument_does_not_panic() {
    let proto = crate::parser::parse_str(
        "protocol InvPanic { role A { let x = inv(); } role B {} goal secrecy A.x; }",
    )
    .expect("parse");
    let _ = attack(&proto, &AttackOptions::default(), &mut OsRng);

    let proto = crate::parser::parse_str(
        "protocol InvPanic2 { role A { let x = inv(random(Scalar)); } role B {} step s { A -> B: x; } goal secrecy A.x; }",
    )
    .expect("parse");
    let _ = attack(&proto, &AttackOptions::default(), &mut OsRng);
}

/// A derived delivery that cannot be rebuilt is an error, never a silent fall
/// back to the honest value.
#[test]
fn a_derived_delivery_never_falls_back_to_honest() {
    let proto = crate::parser::parse_str(
        r#"protocol Fallback {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    )
    .expect("parse");
    let d = Deriv {
        point: true,
        terms: vec![DerivTerm { atom: DAtom::Item(ItemPath::Wire { slot: 999 }), coef: Scalar::ONE }],
        text: "R' = (a wire that does not exist)".into(),
    };
    // Slot 999 does not exist in this protocol, so the derivation cannot resolve.
    let config = vec![Opt::Derived(d)];
    let mut rng = OsRng;
    let res = simulate(&proto, &mut rng, 1, &config, None, None);
    assert!(res.is_err(), "an unresolvable derivation must be an error, not a quiet fallback");
}

/// The empty-config run of a protocol with a marker plan is only used by the
/// search; make sure a normal run never sees a marker.
#[test]
fn a_plain_run_has_no_markers() {
    let proto = crate::parser::parse_str(
        r#"protocol Plain {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { let R = x * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == X; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    )
    .expect("parse");
    let mut rng = OsRng;
    let run = simulate(&proto, &mut rng, 1, &[], None, None).expect("run");
    assert!(run.ctx.markers.is_empty());
    assert!(run.solve.is_none());
}
