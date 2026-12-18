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
use super::{AttackOptions, AttackReport, Verdict};

fn report(src: &str) -> AttackReport {
    let proto = crate::parser::parse_str(src).expect("parse");
    attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
}

macro_rules! cases {
    ($($name:ident: $check:ident$(($($arg:expr),*))? => $src:expr;)*) => {$(
        #[test]
        fn $name() {
            $check(&report($src) $($(, $arg)*)?);
        }
    )*};
}

fn attack_found(r: &AttackReport) {
    assert!(is_attack(only(r)), "{:?}", only(r));
}

fn holds(r: &AttackReport) {
    assert!(is_holds(only(r)), "{:?}", only(r));
}

fn not_holds(r: &AttackReport) {
    assert!(!is_holds(only(r)), "{:?}", only(r));
}

fn unknown(r: &AttackReport) {
    assert!(matches!(only(r), Verdict::Unknown(_)), "{:?}", only(r));
}

fn out_of_fragment(r: &AttackReport, needle: &str) {
    assert_out_of_fragment(r, &[needle]);
    assert_unknown_out_of_fragment(only(r));
}

fn only(r: &AttackReport) -> &Verdict {
    assert_eq!(r.results.len(), 1);
    &r.results[0].verdict
}

fn is_attack(v: &Verdict) -> bool {
    matches!(v, Verdict::Attack { .. })
}

fn is_holds(v: &Verdict) -> bool {
    matches!(v, Verdict::Holds(_))
}

fn derivation(v: &Verdict) -> Option<String> {
    match v {
        Verdict::Attack { derivation, .. } if !derivation.is_empty() => Some(derivation.join(", ")),
        _ => None,
    }
}

#[test]
fn b4_out_of_fragment_and_budget_cuts_keep_menu_verdict() {
    let r = report(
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
    let r = report(&src);
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    if let Verdict::Holds(msg) = only(&r) {
        assert!(msg.contains("plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions"), "{msg}");
    }
    assert!(
        r.notes.iter().any(
            |n| n.contains("hit a budget") && (n.contains("too large") || n.contains("budget"))
        ),
        "{:?}",
        r.notes
    );
}

#[test]
fn b5_passive_network_yields_no_derived_tampering() {
    let r = report(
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
    assert!(!r.has_attack(), "{:?}", only(&r));
    assert_out_of_fragment(&r, &["passive"]);
    assert!(is_holds(only(&r)), "{:?}", only(&r));
}

#[test]
fn b6_rejected_derivation_is_not_reported_as_confirmed() {
    let r = report(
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
        assert!(derivation.is_empty(), "{derivation:?}");
    }
}

#[test]
fn b7_step_level_hash_is_seen_as_nonlinear() {
    let r = report(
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
    assert_out_of_fragment(&r, &["hash_scalar"]);
    match only(&r) {
        Verdict::Unknown(why) => assert!(why.contains("computable from the wire"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn b10_a_public_value_survives_a_later_wire_with_the_same_name() {
    let r = report(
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
                "{derivation:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn b11b_secrecy_does_not_claim_a_derivation_search() {
    let r = report(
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
            assert!(
                derivation.iter().any(|d| d.contains("c' = 2")),
                "{derivation:?}"
            );
        }
        other => panic!("{other:?}"),
    }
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
        assert!(!msg.contains("derivation search"), "{msg}");
    }
}

#[test]
fn b11c_tampering_a_message_to_the_prover_is_stopped_as_a_note() {
    let r = report(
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
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    if let Verdict::Holds(msg) = only(&r) {
        assert!(msg.contains("plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions"), "{msg}");
        assert!(
            !msg.contains("complete for its whitelisted fragment"),
            "{msg}"
        );
    }
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("computed from an earlier delivered value")),
        "{:?}",
        r.notes
    );
}

#[test]
fn b12_verifier_feedback_never_reports_holds() {
    let r = report(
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
    assert!(!is_holds(only(&r)), "{:?}", only(&r));
    if let Some(d) = derivation(only(&r)) {
        assert!(d.contains("' ="), "{d}");
    }
}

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
        terms: vec![DerivTerm {
            atom: DAtom::Item(ItemPath::Wire { slot: 999 }),
            coef: Scalar::ONE,
        }],
        text: "R' = (a wire that does not exist)".into(),
    };
    let config = vec![Opt::Derived(d)];
    let mut rng = OsRng;
    let res = simulate(&proto, &mut rng, 1, &config, None, None);
    assert!(res.is_err());
}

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

fn assert_out_of_fragment(r: &AttackReport, needles: &[&str]) {
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied")),
        "{:?}",
        r.notes
    );
    for n in needles {
        assert!(
            r.notes.iter().any(|note| note.contains(n)),
            "{n} {:?}",
            r.notes
        );
    }
    if let Verdict::Holds(msg) = only(r) {
        assert!(
            !msg.contains("complete for its whitelisted fragment"),
            "{msg}"
        );
        assert!(!msg.contains("plus a best-effort"), "{msg}");
    }
}

fn assert_unknown_out_of_fragment(v: &Verdict) {
    match v {
        Verdict::Unknown(why) => assert!(
            why.contains("derivation search does not cover this protocol"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }
}

fn assert_no_complete_claim(r: &AttackReport) {
    let dump = format!("{r:?}");
    assert!(
        !dump.contains("complete for its whitelisted fragment"),
        "{dump}"
    );
}

fn assert_fragment_ok(src: &str, verifier: &str) {
    let proto = crate::parser::parse_str(src).expect("parse");
    assert!(
        in_fragment(&proto, verifier).is_ok(),
        "{:?}",
        in_fragment(&proto, verifier)
    );
}

#[test]
fn r2_b1_nested_hash_is_out_of_fragment() {
    let r = report(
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
    match only(&r) {
        Verdict::Unknown(why) => assert!(why.contains("computable from the wire"), "{why}"),
        other => panic!("{other:?}"),
    }

    let r = report(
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
    let r = report(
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
    assert_out_of_fragment(&r, &["hash"]);
    match only(&r) {
        Verdict::Unknown(why) => assert!(why.contains("computable from the wire"), "{why}"),
        other => panic!("{other:?}"),
    }

    let r = report(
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
    assert_out_of_fragment(&r, &["inv"]);
    match only(&r) {
        Verdict::Unknown(why) => assert!(why.contains("computable from the wire"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn r2_b3_on_vars_are_matched_by_identity_not_bare_name() {
    let r = report(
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
        Verdict::Attack { derivation, .. } => {
            assert!(!derivation.is_empty())
        }
        other => panic!("{other:?}"),
    }

    let r = report(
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
        Verdict::Attack { derivation, .. } => {
            assert!(!derivation.is_empty())
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn r2_b5_large_coefficients_render_exactly() {
    let r = report(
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
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    let joined = derivation.join(", ");
    assert!(joined.contains("97"), "{joined}");
    assert!(!joined.contains("+ 0"), "{joined}");

    let r = report(
        r#"protocol LargeCoefSecrecy {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); }
            role Bob { let c = random(Scalar); }
            step s1 { Bob -> Alice: c; }
            step s2 { Alice { nonce k = random(Scalar); let m = (c - 100) * k + x; } Alice -> Bob: m; }
            goal secrecy Alice.x;
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    assert!(
        derivation.iter().any(|d| d.contains("100")),
        "{derivation:?}"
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

    let r = report(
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
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("expected attack")
    };
    assert!(
        derivation.iter().all(|d| !d.contains("+ 0")),
        "{derivation:?}"
    );
}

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
    let _ = report(src);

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
    let _ = report(src);
}

#[test]
fn r2_b8_zero_delivery_is_kept() {
    let r = report(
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
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("{:?}", only(&r))
    };
    let joined = derivation.join(", ");
    assert!(joined.contains("z' = 0"), "{joined}");
    assert!(joined.contains("R' = R"), "{joined}");
}

#[test]
fn str_message_is_out_of_fragment() {
    let r = report(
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
    let src = r#"protocol OnUnknownsEmptyFalseHolds {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_ok());
    let r = report(src);
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
    assert_no_complete_claim(&r);

    let src = r#"protocol InhomTouchesFalseHolds {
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
    }"#;
    let r = report(src);
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
    assert_no_complete_claim(&r);
}

#[test]
fn r3_b2_nullspace_multiples_find_forgery_and_no_complete_claim() {
    let src = r#"protocol HomogeneousSingleSessionFalseHolds {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_ok());
    let r = report(src);
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(!derivation.is_empty());
    }
    assert_no_complete_claim(&r);

    let src = r#"protocol Inhom1NMatchesProverFalseHolds {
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
    }"#;
    let r = report(src);
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(!derivation.is_empty());
    }
    assert_no_complete_claim(&r);
}

#[test]
fn r3_b3_generator_shadowing_is_rejected_fast() {
    let src = r#"protocol GeneratorShadowCubicFalseHolds {
        group G = Ristretto255;
        role Verifier { secret G = random(Scalar); }
        role Prover {}
        step s1 { Verifier -> Prover: G; }
        step s2 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
        verify Verifier { assert m == G * G * G; }
        goal agreement Verifier accepts with Prover on { m, G };
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("shadowing must be refused");
    assert!(why.contains("shadows the generator"), "{why}");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("menu report");
    assert_out_of_fragment(&r, &["shadows the generator"]);
    assert_unknown_out_of_fragment(only(&r));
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
    let proto = crate::parser::parse_str(&dos).expect("parse");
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
    let src = r#"protocol RepairReportedAsForgery {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let mut rng = OsRng;
    let honest =
        simulate(&proto, &mut rng, 2, &[Opt::Honest, Opt::Honest], None, None).expect("run");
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
    let repaired = simulate(
        &proto,
        &mut rng,
        2,
        &[Opt::Derived(d), Opt::Honest],
        None,
        None,
    )
    .expect("run");
    assert!(repaired.accepted[0].contains("Verifier"));
    assert!(!agreement_violated_target(
        &repaired,
        "Verifier",
        "Prover",
        &["a".into()],
        true,
        0
    ));
    assert!(agreement_violated_target(
        &repaired,
        "Verifier",
        "Prover",
        &["a".into()],
        true,
        1
    ));
    let r = report(src);
    assert!(is_attack(only(&r)));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            !derivation.iter().any(|d| d == "m' = m + 1"),
            "{derivation:?}"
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
    let forged = simulate(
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
    let r = report(
        r#"protocol RolePublicShadowedBySecret {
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
        }"#,
    );
    assert!(!r.has_attack(), "{:?}", only(&r));
    assert!(is_holds(only(&r)));

    let src = r#"protocol StepPublicShadowsRoleSecret {
        group G = Ristretto255;
        role Alice { secret x = random(Scalar); }
        role Bob {}
        step s1 { Alice { assert 0 == 1; public x = G; } }
        goal secrecy Alice.x;
    }"#;
    let r = report(src);
    assert!(!r.has_attack(), "{:?}", only(&r));
    assert!(is_holds(only(&r)));

    let executed = r#"protocol StepPublicExecutes {
        group G = Ristretto255;
        role Alice { secret x = random(Scalar); }
        role Bob {}
        step s1 { Alice { public x = G; } }
        goal secrecy Alice.x;
    }"#;
    let proto = crate::parser::parse_str(executed).expect("parse");
    let mut rng = OsRng;
    let run = simulate(&proto, &mut rng, 1, &[], None, None).expect("run");
    let spec = KnowledgeSpec {
        corrupt: &BTreeSet::new(),
        leaks: &[],
        forward: false,
    };
    let know = build_knowledge(&run, &spec);
    let longterm_secret = run
        .longterm
        .get("Alice")
        .and_then(|e| e.get("x"))
        .expect("secret");
    assert!(!know.derivable(&longterm_secret.sym));
}

#[test]
fn r3_b6_unknown_role_names_return_clean_errors() {
    let protos = [
        r#"protocol UnknownRoleInStepPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { Ghost { let y = 1; } }
            goal secrecy A.x;
        }"#,
        r#"protocol UnknownRoleInSendTargetPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { A -> Ghost: x; }
            goal secrecy A.x;
        }"#,
        r#"protocol UnknownRoleInSendSourcePanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { Ghost -> A: x; }
            goal secrecy A.x;
        }"#,
        r#"protocol UnknownRoleInVerifyPanic {
            group G = Ristretto255;
            role A { secret x = random(Scalar); }
            step s { A { let y = x; } }
            verify Ghost { assert 1 == 1; }
            goal secrecy A.x;
        }"#,
    ];
    for src in protos {
        let proto = crate::parser::parse_str(src).expect("parse");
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
    let r = report(
        r#"protocol RelayValidAgreement {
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
        }"#,
    );
    assert!(is_attack(only(&r)), "{:?}", only(&r));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            derivation.iter().any(|d| d.contains("R' = R")),
            "{derivation:?}"
        );
    }
}

#[test]
fn r3_big_denominator_and_u64_max_render_exactly() {
    let r = report(
        r#"protocol BigDenomRendering {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * G; } Prover -> Verifier: R; }
            verify Verifier { assert 1000000007 * R == 999999937 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("{:?}", only(&r))
    };
    assert!(!derivation.is_empty());
    let joined = derivation.join(", ");
    assert!(joined.contains("*Prover.X"), "{joined}");
    assert!(!joined.contains("..."), "{joined}");
    let coef = joined
        .split("R' = ")
        .nth(1)
        .and_then(|x| x.split('*').next())
        .unwrap_or("");
    assert!(coef.chars().all(|c| c.is_ascii_digit()), "{joined}");
    assert!(coef.len() > 20, "{joined}");

    let r = report(
        r#"protocol U64MaxLiteral {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == 18446744073709551615 * X; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("{:?}", only(&r))
    };
    assert!(
        derivation
            .iter()
            .any(|d| d.contains("18446744073709551615*Prover.X")),
        "{derivation:?}"
    );
}

#[test]
fn r3_secrecy_and_out_of_fragment_agreement() {
    let r = report(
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
    assert_unknown_out_of_fragment(&r.results[1].verdict);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied") && n.contains("hash_scalar")),
        "{:?}",
        r.notes
    );
    if let Verdict::Unknown(msg) = &r.results[1].verdict {
        assert!(msg.contains("16 configuration(s)"), "{msg}");
        assert!(!msg.contains("78 configuration(s)"), "{msg}");
        assert!(
            !msg.contains("complete for its whitelisted fragment"),
            "{msg}"
        );
        assert!(!msg.contains("plus a best-effort"), "{msg}");
    }
    if let Verdict::Holds(msg) = &r.results[0].verdict {
        assert!(!msg.contains("derivation search"), "{msg}");
    }
}

#[test]
fn r3_two_verifiers() {
    let r = report(
        r#"protocol TwoVerifiers {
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
        }"#,
    );
    assert_eq!(r.results.len(), 2);
    assert_unknown_out_of_fragment(&r.results[0].verdict);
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
    let r = report(
        r#"protocol AsymmetricSessions {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            verify Verifier { assert m == m; }
            threat { sessions Prover = 1, Verifier = 2; }
            goal agreement Verifier accepts with Prover on { m };
        }"#,
    );
    assert_eq!(r.sessions, 2);
    assert_no_complete_claim(&r);
}

#[test]
fn r3_degree3_through_knows_is_out_of_fragment() {
    let src = r#"protocol Degree3ThroughKnows {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; public Y = x * x * x; }
        role Verifier { knows Prover.Y; }
        step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
        verify Verifier { assert m == Y; }
        goal agreement Verifier accepts with Prover on { m };
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("degree 3 must be refused");
    assert!(why.contains("degree above 2"), "{why}");
    let r = report(src);
    assert_out_of_fragment(&r, &["degree above 2"]);
    assert_unknown_out_of_fragment(only(&r));
    assert_no_complete_claim(&r);
}

#[test]
fn r4_b1_injective_target_confirmation_branches() {
    let src = r#"protocol InjectiveFalseConfirm3Sess {
        group G = Ristretto255;
        role Prover {}
        role Verifier {}
        step s1 { Verifier { let c = 0; } Verifier -> Prover: c; }
        step s2 { Prover { let tag = c; let m = c; } Prover -> Verifier: m; }
        step s3 { Verifier { let tag = 1 - m; } }
        verify Verifier { assert 1 == 1; }
        threat { sessions Prover = 3, Verifier = 3; }
        goal agreement Verifier accepts with Prover on { tag };
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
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
    let run = simulate(&proto, &mut rng, 3, &config, None, None).expect("run");
    for (s, accepted) in run.accepted.iter().enumerate() {
        assert!(accepted.contains("Verifier"), "{s}");
    }
    let vars = vec!["tag".to_string()];
    assert!(!agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 0
    ));
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 1
    ));
    assert!(agreement_violated_target(
        &run, "Verifier", "Prover", &vars, true, 2
    ));

    let r = report(src);
    assert!(is_attack(only(&r)));
    if let Verdict::Attack { derivation, .. } = only(&r) {
        assert!(
            !derivation.iter().any(|d| d == "c' = c + 1"),
            "{derivation:?}"
        );
    }

    let conflict_src = r#"protocol InjectiveConflictDirect {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 { Prover { let tag = random(Scalar); } Prover -> Verifier: tag; }
        verify Verifier { assert 1 == 1; }
        threat { sessions Prover = 2, Verifier = 2; }
        goal agreement Verifier accepts with Prover on { tag };
    }"#;
    let proto = crate::parser::parse_str(conflict_src).expect("parse");
    let mut run = simulate(&proto, &mut rng, 2, &[], None, None).expect("run");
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
    let src = r#"protocol KnowsShadowsPublicValidCheck {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let mut rng = OsRng;
    let run = simulate(&proto, &mut rng, 1, &[], None, None).expect("run");
    assert!(
        !run.role_publics
            .get("Helper")
            .is_some_and(|s| s.contains("x")),
        "{:?}",
        run.role_publics
    );
    assert!(
        !run.session_publics[0]
            .get("Helper")
            .is_some_and(|s| s.contains("x")),
        "{:?}",
        run.session_publics
    );
    let r = report(src);
    assert!(!r.has_attack(), "{:?}", only(&r));
    assert!(is_holds(only(&r)));

    let r = report(
        r#"protocol KnowsShadowsPublicSecrecy {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob {
                public x = random(Scalar);
                knows Alice.x;
            }
            step s1 { Alice { let y = random(Scalar); } Alice -> Bob: y; }
            goal secrecy Alice.x;
        }"#,
    );
    assert!(!r.has_attack(), "{:?}", only(&r));
    assert!(is_holds(only(&r)));
}

#[test]
fn r4_b3_budget_cuts_are_notes_and_do_not_weaken_main() {
    let r = report(
        r#"protocol ReplayBudgetWeakerThanMain {
            group G = Ristretto255;
            role Prover { public p = random(Scalar); }
            role Verifier { knows Prover.p; }
            step s1 { Prover { let a = random(Scalar); } Prover -> Verifier: a; }
            verify Verifier { assert a == a; }
            goal agreement Verifier accepts with Prover on { p };
        }"#,
    );
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    if let Verdict::Holds(msg) = only(&r) {
        assert!(msg.contains("plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions"), "{msg}");
    }
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("replay budget")),
        "{:?}",
        r.notes
    );

    let r = report(
        r#"protocol PointBasisBudgetWeakerThanMain {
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
        }"#,
    );
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("too large")),
        "{:?}",
        r.notes
    );

    let r = report(
        r#"protocol BudgetCutSwallowedByNonBudget {
            group G = Ristretto255;
            role Params { public p0 = random(Scalar); public p1 = random(Scalar); public p2 = random(Scalar); }
            role Prover { secret x = random(Scalar); knows Params.p0; }
            role Verifier { knows Prover.x; knows Params.p0; }
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let e0 = random(Scalar); let s = c * x; } Prover -> Verifier: s, e0; }
            verify Verifier { assert s == c * x; }
            goal agreement Verifier accepts with Prover on { c, s };
        }"#,
    );
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("hit a budget") && n.contains("replay budget")),
        "{:?}",
        r.notes
    );
}

#[test]
fn r4_aborted_sender_still_delivers_attacker_values() {
    let src = include_str!("../../../../examples/corpus/reflection_symmetric.mb");
    let r = report(src);
    assert_eq!(r.sessions, 2);
    let goal = r
        .results
        .iter()
        .find(|res| res.goal.starts_with("agreement Bob"))
        .expect("agreement goal");
    assert!(
        matches!(goal.verdict, Verdict::Attack { .. }),
        "{:?}",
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
    let _ = report(&src);
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn r4_advisory_receipt_uses_declared_generator_name() {
    let r = report(
        r#"protocol NonGGroupWithGenInDeriv {
            group H = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * H; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let R = random(Scalar) * H; } Prover -> Verifier: R; }
            verify Verifier { assert R == X + H; }
            goal agreement Verifier accepts with Prover on { R };
        }"#,
    );
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("{:?}", only(&r))
    };
    let joined = derivation.join(", ");
    assert!(joined.contains('H'), "{joined}");
    assert!(!joined.contains('G'), "{joined}");
}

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

#[test]
fn r5_b1_multi_generator_protocols_are_out_of_fragment() {
    let src = r#"protocol TwoGenFalseAttack {
        group G = Ristretto255;
        group H = Ristretto255;
        role Prover { secret x = random(Scalar); nonce r = random(Scalar); public C = x * G + r * H; }
        role Verifier { knows Prover.C; }
        step open { reveal Prover -> Verifier: x, r; }
        verify Verifier { assert C == x * G + r * H; }
        goal agreement Verifier accepts with Prover on { C, x, r };
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let why = in_fragment(&proto, "Verifier").expect_err("multiple generators must be refused");
    assert!(why.contains("multiple generators"), "{why}");
    let r = report(src);
    assert_out_of_fragment(&r, &["multiple generators"]);
    assert!(!is_attack(only(&r)), "{:?}", only(&r));
    assert_unknown_out_of_fragment(only(&r));
    assert_no_complete_claim(&r);

    let pedersen = include_str!("../../../../examples/corpus/pedersen_opening.mb");
    let r = report(pedersen);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("agreement goal");
    assert!(!is_attack(&agreement.verdict), "{:?}", agreement.verdict);
    assert_unknown_out_of_fragment(&agreement.verdict);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied")
                && n.contains("multiple generators")),
        "{:?}",
        r.notes
    );

    let chaum = include_str!("../../../../examples/corpus/chaum_pedersen.mb");
    let r = report(chaum);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("agreement goal");
    let Verdict::Attack { derivation, .. } = &agreement.verdict else {
        panic!("{:?}", agreement.verdict);
    };
    assert!(derivation.is_empty(), "{derivation:?}");
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied")
                && n.contains("multiple generators")),
        "{:?}",
        r.notes
    );

    let h_only = r#"protocol TwoGenWithHOnlyUsedInDerive {
        group G = Ristretto255;
        group H = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step s1 { Prover { let k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
        verify Verifier { assert R == X + H; }
        goal agreement Verifier accepts with Prover on { R };
    }"#;
    let proto = crate::parser::parse_str(h_only).expect("parse");
    assert!(in_fragment(&proto, "Verifier").is_err());
    let r = report(h_only);
    assert_out_of_fragment(&r, &["multiple generators"]);
}

#[test]
fn r5_b2_product_cut_is_tracked_per_goal() {
    let mut src = String::from(
        "protocol TwoGoalsProductCutDowngradesAgreement { group G = Ristretto255; role Params {",
    );
    for i in 0..100 {
        src.push_str(&format!(" public p{i} = random(Scalar);"));
    }
    src.push_str(
        " } role Prover { secret x = random(Scalar); public X = x * G; } \
         role Verifier { knows Prover.X; } \
         step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; } \
         verify Verifier { assert m * G == X; } \
         goal secrecy Prover.x; \
         goal agreement Verifier accepts with Prover on { m }; }",
    );
    let r = report(&src);
    assert_eq!(r.results.len(), 2);
    assert!(
        r.results[0].goal.starts_with("secrecy Prover.x"),
        "{}",
        r.results[0].goal
    );
    assert!(
        matches!(r.results[0].verdict, Verdict::Unknown(_)),
        "{:?}",
        r.results[0].verdict
    );
    assert!(
        r.results[1].goal.starts_with("agreement Verifier"),
        "{}",
        r.results[1].goal
    );
    assert!(
        is_holds(&r.results[1].verdict),
        "{:?}",
        r.results[1].verdict
    );
    let cut_notes: Vec<&String> = r
        .notes
        .iter()
        .filter(|n| n.contains("product closure hit its budget"))
        .collect();
    assert_eq!(cut_notes.len(), 1, "{:?}", r.notes);
    assert!(cut_notes[0].contains("secrecy Prover.x"), "{:?}", r.notes);
}

#[test]
fn r6_b1_multi_generator_secrecy_paths_are_disabled() {
    let scalar_src = r#"protocol TwoGenSecrecyClean {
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
    }"#;
    let r = report(scalar_src);
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    assert!(!r.has_attack());

    let point_src = r#"protocol TwoGenSecrecyPointClean {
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
    }"#;
    let r = report(point_src);
    assert!(is_holds(only(&r)), "{:?}", only(&r));
    assert!(!r.has_attack());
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions { budget: 1 }, &mut OsRng).expect("attack");
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("constant-delivery search hit its budget")),
        "{:?}",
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions { budget: 5 }, &mut OsRng).expect("attack");
    let Verdict::Attack { derivation, .. } = only(&r) else {
        panic!("{:?}", only(&r));
    };
    assert!(
        derivation.iter().any(|d| d.contains("c' = 2")),
        "{derivation:?}"
    );
    assert!(
        !r.notes
            .iter()
            .any(|n| n.contains("constant-delivery search hit its budget")),
        "{:?}",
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(r.exhaustive);
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "{:?}",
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(r.exhaustive);
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "{:?}",
        r.notes
    );

    let mut polys = Vec::new();
    let mut id = 0usize;
    for _ in 0..200 {
        let mut p = Poly::default();
        for _ in 0..100 {
            p = p.add(&Poly::atom(id));
            id += 1;
        }
        polys.push(p);
    }
    let (space, cut) = Space::build_bounded(&polys, false, WorkBudget::unlimited());
    assert!(cut);
    assert!(space.echelon.rows.len().saturating_mul(space.monos.len()) <= MAX_KNOW_CELLS);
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "{:?}",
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
    let proto = crate::parser::parse_str(&multi).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "{:?}",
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
    let proto = crate::parser::parse_str(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "{:?}",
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
        let proto = crate::parser::parse_str(&src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        let soundness: Vec<_> = r
            .results
            .iter()
            .filter(|res| res.goal.starts_with("soundness "))
            .collect();
        assert!(!soundness.is_empty(), "{name}");
        for res in soundness {
            assert!(
                matches!(&res.verdict, Verdict::Unknown(why) if why.contains("second accepting transcript")),
                "{name} {:?}",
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
        let proto = crate::parser::parse_str(&src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert!(is_holds(only(&r)), "{cols} {:?}", only(&r));
        assert!(
            !r.notes
                .iter()
                .any(|n| n.contains("product closure hit its budget")),
            "{cols} {:?}",
            r.notes
        );
    }
}

#[test]
fn kod33_challenge_omitting_statement_forges() {
    let r = report(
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
    assert!(is_attack(v), "{v:?}");
    let Verdict::Attack { summary, .. } = v else {
        unreachable!()
    };
    assert!(
        summary.contains("confirmed against concrete values"),
        "{summary}"
    );
}

#[test]
fn kod36_distinct_generators_are_not_aliased() {
    let src = r#"protocol TwoGen {
        group G = Ristretto255;
        group H = Ristretto255;
        role Alice { secret x = random(Scalar); public X = x * G; }
        role Bob { knows Alice.X; }
        step check { Bob { assert G != H; } }
        verify Bob { assert G != H; }
        goal agreement Bob accepts with Alice on { X };
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let run = crate::runtime::run(&proto, &crate::runtime::RunOptions::default(), &mut OsRng)
        .expect("run");
    assert!(run.checks.iter().all(|c| c.passed), "{:?}", run.checks);
    let r = report(src);
    assert!(!is_attack(only(&r)), "{:?}", only(&r));
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn kod36_two_generator_dleq_stays_malleable() {
    let src = include_str!("../../../../examples/corpus/chaum_pedersen.mb");
    let r = report(src);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("goal");
    assert!(is_attack(&agreement.verdict), "{:?}", agreement.verdict);
}

#[test]
fn blinding_reflection_coverage_is_not_holds() {
    let src = include_str!("../../../../examples/corpus/blinding_inv.mb");
    let r = report(src);
    let agreement = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("agreement"))
        .expect("goal");
    assert!(
        matches!(agreement.verdict, Verdict::Unknown(_)),
        "{:?}",
        agreement.verdict
    );
}

#[test]
fn agreement_without_a_wire_copy_is_unchanged() {
    let src = include_str!("../../../../examples/corpus/dh_mac_hash.mb");
    let r = report(src);
    for x in r.results.iter().filter(|x| x.goal.starts_with("agreement")) {
        assert_unknown_out_of_fragment(&x.verdict);
        if let Verdict::Unknown(why) = &x.verdict {
            assert!(!why.contains("plain copy"), "{why}");
        }
    }
}

#[test]
fn agreement_hash_tag_gaps_are_not_holds() {
    for (src, needle) in [
        (
            include_str!("../../../../examples/corpus/commit_reveal.mb"),
            "commitment",
        ),
        (
            include_str!("../../../../examples/corpus/reflection_tag_confirmation.mb"),
            "rt-confirm",
        ),
        (
            include_str!("../../../../examples/corpus/key_confusion_unknown_key_share.mb"),
            "knows",
        ),
    ] {
        let r = report(src);
        let agreement = r
            .results
            .iter()
            .find(|x| x.goal.starts_with("agreement"))
            .expect("agreement goal");
        match &agreement.verdict {
            Verdict::Unknown(why) => assert!(why.contains(needle), "{why}"),
            other => panic!("{other:?}"),
        }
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
        let r = report(src);
        let agreements: Vec<_> = r
            .results
            .iter()
            .filter(|x| x.goal.starts_with("agreement"))
            .collect();
        assert!(!agreements.is_empty());
        for x in &agreements {
            assert!(!is_attack(&x.verdict), "{:?}", x.verdict);
            assert_unknown_out_of_fragment(&x.verdict);
            if let Verdict::Unknown(why) = &x.verdict {
                assert!(
                    !why.contains("the search does not cover this goal"),
                    "{why}"
                );
            }
        }
    }
}

#[test]
fn wire_computable_inv_gap_is_unknown_but_secret_inverse_holds() {
    let r = report(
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
    match only(&r) {
        Verdict::Unknown(why) => assert!(
            why.contains("wire-delivered `inv`") && why.contains("computable from the wire"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }

    let r = report(
        r#"protocol NestedInvHidesForgery {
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
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(why) => assert!(
            why.contains("expression containing `inv`") && why.contains("computable from the wire"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }

    let r = report(
        r#"protocol AliasNestedInvHidesForgery {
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
        }"#,
    );
    match only(&r) {
        Verdict::Unknown(why) => assert!(
            why.contains("expression containing `inv`") && why.contains("computable from the wire"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }

    let r = report(
        r#"protocol SecretInvAgreement {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob { knows Alice.X; }
            step show { Alice { let ix = inv(x); } Alice -> Bob: ix; }
            verify Bob { assert ix * X == G; }
            goal agreement Bob accepts with Alice on { X, ix };
        }"#,
    );
    assert_unknown_out_of_fragment(only(&r));

    let r = report(
        r#"protocol SecretNestedInvAgreement {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public X = x * G; }
            role Bob { knows Alice.X; }
            step show { Alice { let ix = 2 * inv(x); } Alice -> Bob: ix; }
            verify Bob { assert ix * X == 2 * G; }
            goal agreement Bob accepts with Alice on { X, ix };
        }"#,
    );
    assert_unknown_out_of_fragment(only(&r));
}

#[test]
fn public_hash_and_inv_generation_aliases_hold() {
    for src in [
        r#"protocol PublicHashGenAlias {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public h = hash("t", x * G); }
            role Bob { knows Alice.h; }
            step s { Alice { let y = h; } reveal Alice -> Bob: y; }
            verify Bob { assert y == h; }
            goal agreement Bob accepts with Alice on { y };
        }"#,
        r#"protocol PublicInvGenAlias {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); public h = inv(hash_scalar("t", x * G)); }
            role Bob { knows Alice.h; }
            step s { Alice { let y = h; } reveal Alice -> Bob: y; }
            verify Bob { assert y == h; }
            goal agreement Bob accepts with Alice on { y };
        }"#,
    ] {
        let r = report(src);
        assert_unknown_out_of_fragment(only(&r));
    }
}

#[test]
fn nested_hash_gap_is_unknown_not_holds() {
    let r = report(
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
    match only(&r) {
        Verdict::Unknown(why) => assert!(
            why.contains("expression containing a `t` hash")
                && why.contains("computable from the wire"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }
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
        let r = report(src);
        let agreements: Vec<_> = r
            .results
            .iter()
            .filter(|x| x.goal.starts_with("agreement"))
            .collect();
        assert!(!agreements.is_empty());
        for x in &agreements {
            assert_unknown_out_of_fragment(&x.verdict);
            if let Verdict::Unknown(why) = &x.verdict {
                assert!(!why.contains("reflection"), "{why}");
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
        let r = report(src);
        assert!(matches!(only(&r), Verdict::Unknown(_)), "{:?}", only(&r));
    }
}

#[test]
fn kod52_affine_secrecy_still_holds() {
    let src = include_str!("../../../../examples/corpus/schnorr_fiat_shamir.mb");
    let r = report(src);
    let secrecy = r
        .results
        .iter()
        .find(|x| x.goal.starts_with("secrecy"))
        .expect("goal");
    assert!(is_holds(&secrecy.verdict), "{:?}", secrecy.verdict);
}

cases! {
    b1_large_basis_still_yields_the_forgery: attack_found => r#"protocol MaxDerivSeeds {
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
        }"#;
    b2_scaling_a_delivered_message_is_found: attack_found => r#"protocol ScaleOnly {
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
        }"#;
    b3a_an_unconstrained_message_does_not_mask_the_forgery: attack_found => r#"protocol UnconstrainedFirst {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let aux = random(Scalar); let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: aux, R, s;
            }
            verify Verifier { assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#;
    b3b_a_dependent_basis_row_does_not_mask_the_forgery: attack_found => r#"protocol LinDepBasis {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { nonce k = random(Scalar); let pk = X; let R = k * G; let s = 2 * k + 3 * x; }
                Prover -> Verifier: pk, R, s;
            }
            verify Verifier { assert pk == X; assert s * G == 2 * R + 3 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#;
    b8a_unused_bytes_is_out_of_fragment: out_of_fragment("Bytes") => r#"protocol ForgeWithBytes {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover { let tag = random(Bytes); nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; }
                Prover -> Verifier: tag, R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#;
    b8b_a_reachable_bytes_message_is_out_of_fragment: out_of_fragment("Bytes") => r#"protocol BytesPresent {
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
        }"#;
    b9_a_seen_scalar_times_the_generator_is_in_the_span: attack_found => r#"protocol MissingScalarTimesG {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); }
            role Verifier {}
            step chall { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step resp  { Prover { let R = x * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c * G; }
            goal agreement Verifier accepts with Prover on { R, c };
        }"#;
    b11a_corrupt_threat_model_is_out_of_fragment: out_of_fragment("corrupt") => r#"protocol CorruptHelperNeeded {
            group G = Ristretto255;
            role Helper { secret h = random(Scalar); }
            role Prover { knows Helper.h; secret x = random(Scalar); }
            role Verifier { knows Helper.h; }
            step prove { Prover { let m = x; } Prover -> Verifier: m; }
            verify Verifier { assert m == h; }
            threat { corrupt Helper; }
            goal agreement Verifier accepts with Prover on { m };
        }"#;
    a_product_of_seen_scalars_times_the_generator_is_in_the_span: attack_found => r#"protocol ProductTimesG {
            group G = Ristretto255;
            role Verifier { secret c1 = random(Scalar); secret c2 = random(Scalar); }
            role Prover {}
            step s1 { Verifier -> Prover: c1, c2; }
            step s2 { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            verify Verifier { assert R == c1 * c2 * G; }
            goal agreement Verifier accepts with Prover on { R, c1 };
        }"#;
    a_non_equality_assert_is_out_of_fragment: out_of_fragment("not an equality") => r#"protocol Neq {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove { Prover { nonce k = random(Scalar); let R = k * G; let s = k + 3 * x; } Prover -> Verifier: R, s; }
            verify Verifier { assert s * G == R + 5 * X; assert R != 0 * G; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#;
    a_step_level_assert_is_out_of_fragment: out_of_fragment("asserts inside a step") => r#"protocol StepAssert {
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
        }"#;
    r2_b4_leak_after_step_is_out_of_fragment: out_of_fragment("leak") => r#"protocol LeakAfterStepCausality {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step s1 { Prover { let m = random(Scalar); } Prover -> Verifier: m; }
            step s2 { Prover { let done = random(Scalar); } Prover -> Verifier: done; }
            verify Verifier { assert m * G == X; }
            threat { leak Prover.x after step s2; }
            goal agreement Verifier accepts with Prover on { m };
        }"#;
    r5_advisory_aborted_sender_uses_current_step_type: holds => r#"protocol AbortedSenderTypeMismatch {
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
        }"#;
    r5_advisory_inv_zero_on_attacker_delivery_aborts_recipient: holds => r#"protocol AbortedSenderInvZero {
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
        }"#;
    r6_advisory_aborted_sender_temp_rebind: holds => r#"protocol AbortedSenderTempRebind {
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
        }"#;
    kod33_constant_challenge_forges: attack_found => r#"protocol ConstantChallenge {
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
        }"#;
    kod33_challenge_before_commit_forges: attack_found => r#"protocol ChallengeBeforeCommit {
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
        }"#;
    kod33_vacuous_verify_is_attack: attack_found => r#"protocol VacuousVerify {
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
        }"#;
    kod33_bound_challenge_fails_closed: unknown => r#"protocol BoundFS {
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
        }"#;
    kod33_interactive_challenge_fails_closed: unknown => r#"protocol Interactive {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step commit { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
            step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
            step respond { Prover { let s = k + c * x; } Prover -> Verifier: s; }
            verify Verifier { assert s * G == R + c * X; }
            goal soundness Verifier accepts => knows Prover.x;
        }"#;
    kod33_wrapped_challenge_is_read_as_a_weak_challenge: attack_found => include_str!("../../../../examples/corpus/weak_fs_wrapped_challenge.mb");
    kod33_alias_chain_does_not_hide_a_weak_challenge: attack_found => include_str!("../../../../examples/corpus/weak_fs_alias_challenge.mb");
    kod33_tautological_verify_is_vacuous: attack_found => include_str!("../../../../examples/corpus/vacuous_verify_tautology.mb");
    kod33_statement_not_bound_hash_challenge_forges: attack_found => include_str!("../../../../examples/corpus/weak_fs_statement_not_bound_random.mb");
    kod33_hash_plus_owner_random_is_not_a_challenge: not_holds => include_str!("../../../../examples/corpus/weak_fs_random_mask.mb");
    kod33_commuted_tautology_is_vacuous: attack_found => include_str!("../../../../examples/corpus/vacuous_verify_commuted_tautology.mb");
    kod36_two_generator_mask_keeps_the_secret: holds => r#"protocol MaskTrap {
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
        }"#;
    kod36_points_over_a_second_generator_are_derivable: attack_found => include_str!("../../../../examples/corpus/generator_basis_sum_leak.mb");
    kod36_generator_difference_is_public: attack_found => include_str!("../../../../examples/corpus/generator_basis_difference_leak.mb");
    kod52_product_target_outside_the_fragment_is_unknown: unknown => include_str!("../../../../examples/corpus/prod3_leak.mb");
    kod52_quotient_target_outside_the_fragment_is_unknown: unknown => include_str!("../../../../examples/corpus/ratio_composite_divisor.mb");
    kod33_challenge_binding_a_decoy_wire_forges: attack_found => r#"protocol DecoyFS {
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
        }"#;
}
