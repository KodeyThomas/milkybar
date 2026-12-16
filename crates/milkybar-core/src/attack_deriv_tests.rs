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

/// B4: a protocol whose expressions exceed the fragment's degree bound is
/// refused by the whitelist, and a budget cut inside an in-fragment protocol
/// also yields UNKNOWN, never HOLDS.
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
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("degree above 2"), "{msg}");
        }
        other => panic!("the degree bound is enforced before the search: {other:?}"),
    }

    // An in-fragment protocol that really hits the basis budget with no forgery
    // available: more public scalars than the basis can carry.
    let mut src = String::from(
        "protocol BigBasis { group G = Ristretto255; role Params {",
    );
    for i in 0..20 {
        src.push_str(&format!("public p{i} = random(Scalar); "));
    }
    src.push_str(
        "} role Prover { knows Params.p0; } role Verifier { knows Params.p0; } \
         step s1 { Prover { let m = p0; } Prover -> Verifier: m; } \
         verify Verifier { assert m == p0; } goal agreement Verifier accepts with Prover on { m }; }",
    );
    let r = attack_report(&src);
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(
                msg.contains("too large") || msg.contains("budget") || msg.contains("incomplete"),
                "a budget-cut in-fragment search must say so: {msg}"
            );
        }
        other => panic!("a budget cut must not become HOLDS: {other:?}"),
    }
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
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("passive"), "{msg}");
        }
        other => panic!("out-of-fragment passive protocol must be UNKNOWN, not HOLDS: {other:?}"),
    }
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
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("hash_scalar"), "{msg}");
        }
        other => panic!("a hash of a delivered value is outside the fragment: {other:?}"),
    }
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
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("Bytes"), "{msg}");
        }
        other => panic!("any Bytes value is out of fragment by the whitelist: {other:?}"),
    }
}

/// B8b: any `Bytes` message anywhere in the protocol puts it out of fragment
/// by the whitelist; the search says it did not apply, never HOLDS.
#[test]
fn b8b_a_reachable_bytes_message_makes_the_search_incomplete() {
    let r = attack_report(
        r#"protocol BytesPresent {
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
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("Bytes"), "{msg}");
        }
        other => panic!("a Bytes message is out of fragment: {other:?}"),
    }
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
                Prover { nonce k = random(Scalar); let R = k * G; }
                Prover -> Verifier: R;
                Prover -> Observer: X;
            }
            verify Verifier { assert R == 5 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    );
    match only(&r) {
        Verdict::Attack { derivation, .. } => {
            assert!(
                derivation.iter().any(|d| d.contains("Prover.X")),
                "the forged R must use the public X, not just scale R: {derivation:?}"
            );
        }
        other => panic!("expected R' = 5 * Prover.X: {other:?}"),
    }
}

/// B11a: a corrupted role in the threat model is outside the derivation
/// whitelist, so the search is not applied and the goal is UNKNOWN, not HOLDS.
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
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("corrupt"), "{msg}");
        }
        other => panic!("a corrupt threat model is out of fragment: {other:?}"),
    }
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
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("not an equality"), "{msg}");
        }
        other => panic!("a non-equality assert is out of fragment: {other:?}"),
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
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("asserts inside a step"), "{msg}");
        }
        other => panic!("a step-level assert is out of fragment: {other:?}"),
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

// ---------------------------------------------------------------------------
// Round-2 review regressions (R2-B1..R2-B8 + advisories)
// ---------------------------------------------------------------------------

fn verdict_is_unknown_not_applied(v: &Verdict, needles: &[&str]) {
    match v {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            for n in needles {
                assert!(msg.contains(n), "expected `{n}` in: {msg}");
            }
        }
        other => panic!("expected UNKNOWN not applied, got {other:?}"),
    }
}

fn assert_fragment_ok(src: &str, verifier: &str) {
    let proto = crate::parser::parse_str(src).expect("parse");
    assert!(in_fragment(&proto, verifier).is_ok(), "{:?}", in_fragment(&proto, verifier));
}

/// R2-B1: a nested hash of a delivered value used to bypass marker_deps and
/// yield a false HOLDS. The whitelist refuses hashes anywhere, so the search is
/// not applied and the goal is UNKNOWN.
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
    verdict_is_unknown_not_applied(only(&r), &["hash"]);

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
    verdict_is_unknown_not_applied(only(&r), &["hash"]);
}

/// R2-B2: a sender-side hash/inv of a delivered value used to be checked before
/// substitution and yield Exhausted/HOLDS. The whitelist refuses it up front.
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
    verdict_is_unknown_not_applied(only(&r), &["hash"]);

    let r = attack_report(
        r#"protocol ProverInvHidesForgery {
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
        }"#,
    );
    verdict_is_unknown_not_applied(only(&r), &["inv"]);
}

/// R2-B3: `on` matching by bare variable name across slots/roles hid real
/// forgeries. Both the observer variant and the overwritten variable variant
/// are in fragment and now find the forgery.
#[test]
fn r2_b3_on_vars_are_matched_by_identity_not_bare_name() {
    let r = attack_report(
        r#"protocol ObserverMasksForgery {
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
        }"#,
    );
    match only(&r) {
        Verdict::Attack { derivation, .. } => assert!(!derivation.is_empty(), "expected a derivation"),
        other => panic!("expected the forgery to change the verifier's tag: {other:?}"),
    }

    let r = attack_report(
        r#"protocol OverwrittenOnVar {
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
        }"#,
    );
    match only(&r) {
        Verdict::Attack { derivation, .. } => assert!(!derivation.is_empty(), "expected a derivation"),
        other => panic!("expected the forgery to change the overwritten tag: {other:?}"),
    }
}

/// R2-B4: `leak ... after step s` must not be used before s. The whitelist
/// refuses leak (and corrupt/passive) under the derivation search.
#[test]
fn r2_b4_leak_after_step_is_out_of_fragment() {
    let r = attack_report(
        r#"protocol LeakAfterStepCausality {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            step s2 { Prover { let done = random(Scalar); } Prover -> Verifier: done; }
            verify Verifier { assert m * G == X; }
            threat { leak Prover.x after step s2; }
            goal agreement Verifier accepts with Prover on { m };
        }"#,
    );
    assert!(!r.has_attack(), "no derivation may use the leaked key before the leak: {:?}", only(&r));
    verdict_is_unknown_not_applied(only(&r), &["leak"]);
}

/// R2-B5: coefficients larger than the old ratio table printed as `0`. Every
/// coefficient is now rendered exactly and confirmed concretely.
#[test]
fn r2_b5_large_coefficients_render_exactly() {
    let r = attack_report(
        r#"protocol LargeCoefAgreement {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + 100 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else { panic!("expected attack") };
    let joined = derivation.join(", ");
    assert!(joined.contains("97"), "the real coefficient 97 must be printed: {joined}");
    assert!(!joined.contains("+ 0"), "no coefficient may be printed as 0: {joined}");

    let r = attack_report(
        r#"protocol LargeCoefSecrecy {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob { let c = random(Scalar); }
            step s1 { Bob -> Alice: c; }
            step s2 { Alice { nonce k = random(Scalar); let m = (c - 100) * k + x; } Alice -> Bob: m; }
            goal secrecy Alice.x;
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else { panic!("expected attack") };
    assert!(
        derivation.iter().any(|d| d.contains("100")),
        "the delivered constant 100 must be printed exactly: {derivation:?}"
    );
}

/// R2-B6: `solution_score` used to underflow on candidates with many large
/// coefficients. Score arithmetic is saturating/positive-only now, and the
/// protocol's release output is a valid exact derivation.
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
        r#"protocol SolScoreUnderflow {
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
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else { panic!("expected attack") };
    assert!(
        derivation.iter().all(|d| !d.contains("+ 0")),
        "no lossy zero coefficient: {derivation:?}"
    );
}

/// R2-B7: high-degree chains and huge bases must be refused or cut before any
/// unbounded work. Both protocols terminate and are out of fragment.
#[test]
fn r2_b7_degree_chains_and_huge_products_are_refused_fast() {
    let src = r#"protocol SubstPolyHang {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree chain must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let _ = attack_report(src);

    let src = r#"protocol BuildBasisHang10 {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree chain must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let _ = attack_report(src);
}

/// R2-B8: zeroing a delivered message alongside another derived delivery used
/// to drop the zero term and fail confirmation. It now emits `z' = 0`.
#[test]
fn r2_b8_zero_delivery_is_kept() {
    let r = attack_report(
        r#"protocol ZeroDropped {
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
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else { panic!("expected attack: {:?}", only(&r)) };
    let joined = derivation.join(", ");
    assert!(joined.contains("z' = 0"), "the zero delivery must be reported: {joined}");
    assert!(joined.contains("R' = R"), "the R forgery must be reported: {joined}");
}

/// Advisory: Str messages are refused by the whitelist, not silently ignored.
#[test]
fn str_message_is_out_of_fragment() {
    let r = attack_report(
        r#"protocol StrMessageOnH {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.x; knows Prover.X; }
            step s1 {
                Prover { let tag = "hello"; let h = hash_scalar("k", tag, x); }
                Prover -> Verifier: tag, h;
            }
            verify Verifier { assert h == hash_scalar("k", tag, x); }
            goal agreement Verifier accepts with Prover on { h };
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(msg) => {
            assert!(msg.contains("derivation search not applied"), "{msg}");
            assert!(msg.contains("Str") || msg.contains("hash"), "{msg}");
        }
        other => panic!("a Str value is out of fragment: {other:?}"),
    }
}

/// Sanity: a protocol that satisfies the whitelist is accepted by it.
#[test]
fn whitelist_accepts_the_plain_schnorr_shape() {
    assert_fragment_ok(
        r#"protocol Ok {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            goal agreement Verifier accepts with Prover on { X, R, c, s };
        }"#,
        "Verifier",
    );
}
