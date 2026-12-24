use std::collections::BTreeMap;

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use super::algebra::Poly;
use super::attack;
use super::budget::MAX_PRODUCT_SINGLES;
use super::budget::WorkBudget;
use super::know::push_products;
use super::{AttackOptions, AttackReport, Basis, GoalResult, SPECIAL_SOUNDNESS, Verdict};

fn run_example(name: &str) -> AttackReport {
    run_file(&format!("goals/{name}"))
}

pub(super) fn run_file(path: &str) -> AttackReport {
    let path = format!("{}/../../examples/{path}.mb", env!("CARGO_MANIFEST_DIR"));
    run_src(&std::fs::read_to_string(path).unwrap())
}

pub(super) fn run_src(src: &str) -> AttackReport {
    let proto = crate::inputs::saved_tree(src).expect("parse");
    attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
}

pub(super) fn verdict<'a>(r: &'a AttackReport, prefix: &str) -> &'a Verdict {
    &r.results
        .iter()
        .find(|g| g.goal.starts_with(prefix))
        .unwrap_or_else(|| panic!("no goal {prefix}"))
        .verdict
}

pub(super) fn is_attack(v: &Verdict) -> bool {
    matches!(v, Verdict::Violated { .. })
}

pub(super) fn is_holds(v: &Verdict) -> bool {
    matches!(v, Verdict::Holds(_))
}

pub(super) fn is_secrecy_gap(v: &Verdict) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains("multiplies a delivered value"))
}

#[test]
fn schnorr_secrecy_and_soundness_hold() {
    let r = run_example("schnorr");
    assert!(r.exhaustive);
    assert!(is_holds(verdict(&r, "secrecy")));
    assert!(is_holds(verdict(&r, "soundness")));
}

#[test]
fn a_proof_whose_functions_are_inlined_keeps_its_verdicts() {
    let r = run_src(
        "fn pubkey(s: Scalar) -> Point { return s * G; }
fn respond(k: Scalar, c: Scalar, x: Scalar) -> Scalar { let cx = c * x; return k + cx; }
protocol Schnorr {
    group G = Ristretto255;
    role Prover { secret x = random(Scalar); public X = pubkey(x); }
    role Verifier { knows Prover.X; }
    step commit {
        Prover { nonce k = random(Scalar); let R = pubkey(k); }
        Prover -> Verifier: R;
    }
    step challenge { Verifier { let c = random(Scalar); } Verifier -> Prover: c; }
    step answer { Prover { let s = respond(k, c, x); } Prover -> Verifier: s; }
    verify Verifier { assert s * G == R + c * X; }
    threat { sessions Prover = 2, Verifier = 2; network active; }
    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
}
",
    );
    assert!(is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
    let soundness = verdict(&r, "soundness");
    assert!(matches!(soundness, Verdict::Unknown(_)), "{soundness:?}");
}

#[test]
fn schnorr_transcript_is_malleable() {
    let r = run_example("schnorr");
    let Verdict::Violated { trace, .. } = verdict(&r, "agreement") else {
        panic!("expected attack")
    };
    assert!(trace.iter().any(|l| l.contains("TAMPERED")));
}

#[test]
fn nonce_reuse_leaks_key() {
    let r = run_example("bad_nonce_reuse");
    let Verdict::Violated { summary, .. } = verdict(&r, "secrecy") else {
        panic!("expected attack")
    };
    assert!(
        summary.contains("confirmed against concrete values"),
        "{summary}"
    );
    assert!(
        summary.contains("s1") && summary.contains("s2"),
        "{summary}"
    );
}

#[test]
fn mask_cancellation_leaks_key() {
    assert!(is_attack(verdict(
        &run_example("bad_mask_cancel"),
        "secrecy"
    )));
}

#[test]
fn dh_shared_point_leak_found_but_key_is_safe() {
    let r = run_example("bad_ecdh_leak");
    assert!(is_holds(verdict(&r, "secrecy Alice.a")));
    assert!(is_attack(verdict(&r, "secrecy Alice.shared")));
}

#[test]
fn unauthenticated_dh_is_broken_by_active_attacker() {
    let r = run_example("diffie_hellman");
    let v = verdict(&r, "secrecy Alice.shared_a");
    let Verdict::Violated { trace, .. } = v else {
        panic!("expected attack")
    };
    assert!(trace.iter().any(|l| l.contains("ATTACKER-CHOSEN")));
}

#[test]
fn revealed_values_are_not_secret() {
    assert!(is_attack(verdict(&run_example("commit_reveal"), "secrecy")));
}

#[test]
fn fiat_shamir_schnorr_is_sound() {
    let r = run_example("schnorr_fiat_shamir");
    assert!(is_holds(verdict(&r, "secrecy")));
    assert!(is_holds(verdict(&r, "soundness")));
}

#[test]
fn proof_without_challenge_is_not_sound() {
    assert!(is_attack(verdict(
        &run_example("unsound_no_challenge"),
        "soundness"
    )));
}

#[test]
fn unbound_acceptance_breaks_agreement() {
    assert!(is_attack(verdict(
        &run_example("unbound_echo"),
        "agreement"
    )));
}

#[test]
fn corrupted_owner_makes_secrecy_vacuous() {
    let src = "protocol T { group G = Ristretto255; threat { corrupt A; } role A { secret x = random(Scalar); } role B {} goal secrecy A.x; }";
    let proto = crate::inputs::saved_tree(src).unwrap();
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap();
    assert!(matches!(r.results[0].verdict, Verdict::Vacuous(_)));
}

#[test]
fn goal_on_unknown_variable_is_an_error() {
    let src = "protocol T { role A { secret x = random(Scalar); } goal secrecy A.nope; }";
    let proto = crate::inputs::saved_tree(src).unwrap();
    assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
}

#[test]
fn malformed_hash_call_is_reported_at_the_call() {
    let src = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); public P = x * G; let c = hash_scalar(P, x); } goal secrecy A.x; }";
    let proto = crate::inputs::saved_tree(src).unwrap();
    let err = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap_err();
    assert_eq!(err.message, "hash expects a string tag");
    assert_eq!(&src[err.span.start..err.span.end], "hash_scalar(P, x)");
}

#[test]
fn agreement_needs_a_verify_block() {
    let src = "protocol T { role A { let m = random(Scalar); } role B {} step s { A -> B: m; } goal agreement B accepts with A on { m }; }";
    let proto = crate::inputs::saved_tree(src).unwrap();
    assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
}

#[test]
fn schnorr_agreement_attack_names_a_derivation() {
    let r = run_example("schnorr");
    let Verdict::Violated { derivation, .. } = verdict(&r, "agreement") else {
        panic!("expected attack")
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains("R' = "),
        "the report must name how R was built: {joined}"
    );
    assert!(
        derivation.iter().all(|d| d.contains("' = ")),
        "every derivation must be of the form x' = ..: {joined}"
    );
}

fn goal<'a>(r: &'a AttackReport, prefix: &str) -> &'a GoalResult {
    let found = r.results.iter().find(|g| g.goal.starts_with(prefix));
    found.unwrap_or_else(|| panic!("no goal {prefix}"))
}

#[test]
fn a_goal_names_its_search_or_its_rule() {
    let r = run_example("schnorr");
    let searched = Basis::Search {
        sessions: 2,
        configurations: r.configs,
        exhaustive: true,
    };
    assert_eq!(goal(&r, "secrecy").basis, Some(searched));
    let rule = Some(Basis::Rule(SPECIAL_SOUNDNESS));
    assert_eq!(goal(&r, "soundness").basis, rule);
    assert_eq!(goal(&r, "agreement").basis, None);

    let schnorr = include_str!("../../../../examples/goals/schnorr.mb");
    let r = run_src(&schnorr.replace("network active;", "network active; rom programmable;"));
    let soundness = goal(&r, "soundness");
    assert!(matches!(soundness.verdict, Verdict::Unknown(_)));
    assert_eq!(soundness.basis, None, "the rule no longer decides the goal");
}

#[test]
fn two_forgeries_of_one_goal_stay_apart() {
    let r = run_example("schnorr");
    let agreement = goal(&r, "agreement");
    let Verdict::Violated {
        summary,
        derivation,
        ..
    } = &agreement.verdict
    else {
        panic!("expected attack")
    };
    let [shown, other] = &agreement.forgeries[..] else {
        panic!("expected two forgeries: {:?}", agreement.forgeries)
    };
    assert!(shown.derivation.is_empty(), "{:?}", shown.derivation);
    assert_eq!(&other.derivation, derivation);
    assert!(other.summary.contains("accepted with"), "{}", other.summary);
    assert_eq!(
        *summary,
        format!(
            "{}; a derivation search independently confirmed a forgery for the same goal: {}",
            shown.summary,
            derivation.join(", ")
        )
    );
    assert!(goal(&r, "secrecy").forgeries.is_empty());
}

#[test]
fn a_commitment_outside_the_menu_is_derived() {
    let src = r"protocol Forge {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step prove {
            Prover {
                nonce k = random(Scalar);
                let R = k * G;
                let s = k + 3 * x;
            }
            Prover -> Verifier: R, s;
        }
        verify Verifier { assert s * G == R + 5 * X; }
        goal agreement Verifier accepts with Prover on { R, s };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    let Verdict::Violated {
        derivation, trace, ..
    } = verdict(&r, "agreement")
    else {
        panic!("expected the derivation search to forge an acceptance")
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains('X'),
        "the forgery must use the public key: {joined}"
    );
    assert!(
        joined.contains("R' = R"),
        "the forged commitment must be named: {joined}"
    );
    assert!(
        trace.iter().any(|l| l.contains("DERIVED")),
        "the trace must show the derived delivery: {trace:?}"
    );
}

#[test]
fn derivations_satisfy_several_asserts_together() {
    let src = r"protocol TwoRounds {
        group G = Ristretto255;
        role Prover { secret x = random(Scalar); public X = x * G; }
        role Verifier { knows Prover.X; }
        step round {
            Prover { nonce k = random(Scalar); let R = k * G; }
            Verifier { let c1 = random(Scalar); let c2 = random(Scalar); }
            Prover -> Verifier: R;
            Verifier -> Prover: c1, c2;
        }
        step respond {
            Prover { let s1 = k + c1 * x; let s2 = k + c2 * x; }
            Prover -> Verifier: s1, s2;
        }
        verify Verifier {
            assert s1 * G == R + c1 * X;
            assert s2 * G == R + c2 * X;
        }
        goal agreement Verifier accepts with Prover on { R, s1, s2 };
    }";
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    let Verdict::Violated { derivation, .. } = verdict(&r, "agreement") else {
        panic!("expected attack")
    };
    assert!(
        !derivation.is_empty() && derivation.iter().all(|d| d.contains("' = ")),
        "one derivation must satisfy both asserts: {derivation:?}"
    );
    assert!(is_attack(verdict(&r, "agreement")));
}

#[test]
fn nonlinear_acceptance_gets_no_invented_derivation() {
    let src = r#"protocol FSHash {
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
        goal agreement Verifier accepts with Prover on { X, R, s };
    }"#;
    let proto = crate::inputs::saved_tree(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(
        !r.has_attack(),
        "a hashed transcript must not yield a forged acceptance"
    );
    match verdict(&r, "agreement") {
        Verdict::Holds(msg) => assert!(msg.contains("plus a best-effort"), "{msg}"),
        other => panic!("Fiat-Shamir Schnorr is decided: {other:?}"),
    }
    assert!(
        r.notes.iter().any(|n| n.contains("hash.free/1")),
        "{:?}",
        r.notes
    );
}

#[test]
fn a_cut_product_closure_downgrades_holds_to_unknown() {
    let mut src = String::from(
        "protocol Wide { group G = Ristretto255;\
         role A { secret x = random(Scalar); nonce k = random(Scalar); }\
         role B {} step send { A {",
    );
    let n = MAX_PRODUCT_SINGLES + 1;
    for i in 0..n {
        src.push_str(&format!("let m{i} = k + {}; ", i + 1));
    }
    src.push_str("} A -> B: ");
    let names: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
    src.push_str(&names.join(", "));
    src.push_str("; } threat { network passive; } goal secrecy A.x; }");
    let proto = crate::inputs::saved_tree(&src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(r.exhaustive);
    assert!(
        matches!(r.results[0].verdict, Verdict::Unknown(_)),
        "a cut product closure must not report HOLDS"
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("product closure hit its budget")),
        "the report must name the cap: {:?}",
        r.notes
    );
}

#[test]
fn the_product_closure_reports_when_it_is_cut() {
    let mut sc = vec![("1".to_string(), Poly::constant(Scalar::ONE), Scalar::ONE)];
    for i in 0..MAX_PRODUCT_SINGLES - 1 {
        sc.push((format!("s{i}"), Poly::atom(i + 1), Scalar::ONE));
    }
    let singles = sc.len();
    assert!(
        !push_products(&mut sc, singles, false, &WorkBudget::unlimited()),
        "a small closure is complete"
    );
    assert!(sc.len() > singles, "and it does add products");

    let mut sc = vec![("1".to_string(), Poly::constant(Scalar::ONE), Scalar::ONE)];
    for i in 0..=MAX_PRODUCT_SINGLES {
        sc.push((format!("s{i}"), Poly::atom(i + 1), Scalar::ONE));
    }
    let singles = sc.len();
    assert!(
        push_products(&mut sc, singles, false, &WorkBudget::unlimited()),
        "an oversized closure must say so"
    );
}

#[test]
fn an_observed_inverse_is_inverted() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let s = inv(x); } A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    let Verdict::Violated { summary, .. } = verdict(&r, "secrecy A.x") else {
        panic!("expected attack: {:?}", r.results)
    };
    assert!(
        summary.contains("confirmed against concrete values"),
        "{summary}"
    );
    assert!(
        summary.contains("inversion step"),
        "the explanation must say an inversion was used: {summary}"
    );
}

#[test]
fn an_inverse_behind_a_public_offset_is_inverted() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let c = random(Scalar); let s = inv(x) + c; } A -> B: c; A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
}

#[test]
fn an_inverse_of_a_sum_is_inverted() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let k = random(Scalar); let s = inv(x + k); } A -> B: k; A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
}

#[test]
fn an_underived_inverse_in_an_observed_row_is_not_holds() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let r = random(Scalar); let s = inv(x) + r; let t = x + r; } A -> B: s; A -> B: t; }
          threat { network active; } goal secrecy A.x; }",
    );
    match verdict(&r, "secrecy A.x") {
        Verdict::Unknown(why) => assert!(why.contains("inv(..)"), "{why}"),
        other => panic!("expected UNKNOWN: {other:?}"),
    }
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let T = inv(x) * (x * G); } }
          threat { network active; } goal secrecy A.T; }",
    );
    assert!(
        matches!(verdict(&r, "secrecy A.T"), Verdict::Unknown(_)),
        "{:?}",
        r.results
    );
}

#[test]
fn an_inverse_tag_agreement_is_not_holds() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step s { A { let m = random(Scalar); let t = inv(m); } A -> B: m; A -> B: t; }
          verify B { assert t == inv(m); }
          threat { network active; } goal agreement B accepts with A on { m }; }",
    );
    let v = verdict(&r, "agreement");
    assert!(!is_holds(v), "{v:?}");
    if let Verdict::Unknown(why) = v {
        assert!(why.contains("derivation search does not cover"), "{why}");
    }
}

#[test]
fn a_hash_tag_under_an_unauthenticated_dh_key_is_not_holds() {
    for src in [
        "protocol P { group G = Ristretto255; role A { secret a = random(Scalar); } role B { secret b = random(Scalar); }
          step ex { A { let Ap = a * G; } B { let Bp = b * G; } A -> B: Ap; B -> A: Bp; }
          step msg { A { let m = random(Scalar); let t = hash(\"mac\", a * Bp, m); } A -> B: m; reveal A -> B: t; }
          step chk { B { assert Ap != 0 * G; } }
          verify B { assert t == hash(\"mac\", b * Ap, m); }
          threat { network active; } goal agreement B accepts with A on { m }; }",
        "protocol P { group G = Ristretto255; role A { secret a = random(Scalar); } role B { secret b = random(Scalar); }
          step ex { A { let Ap = a * G; } B { let Bp = b * G; } A -> B: Ap; B -> A: Bp; }
          step msg { A { let m = random(Scalar); let t = hash(\"mac\", a * Bp, Ap, Bp, m); } A -> B: m; reveal A -> B: t; }
          verify B { assert t == hash(\"mac\", b * Ap, Ap, Bp, m); }
          threat { network active; } goal agreement B accepts with A on { m }; }",
    ] {
        let r = run_src(src);
        let v = verdict(&r, "agreement");
        assert!(!is_holds(v), "{v:?}");
    }
}

#[test]
fn inv_free_and_passive_holds_are_unchanged() {
    let r = run_src(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let X = x * G; } A -> B: X; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_holds(verdict(&r, "secrecy A.x")), "{:?}", r.results);
    let r = run_src(
        "protocol P { group G = Ristretto255;
          role Prover { secret x = random(Scalar); public X = x * G; } role Verifier { knows Prover.X; }
          step prove { Prover { nonce k = random(Scalar); let R = k * G; let c = hash_scalar(\"fs\", X, R); let s = k + c * x; }
            Prover -> Verifier: R, s; }
          verify Verifier { assert s * G == R + hash_scalar(\"fs\", X, R) * X; }
          threat { network passive; } goal agreement Verifier accepts with Prover on { R, s }; }",
    );
    assert!(is_holds(verdict(&r, "agreement")), "{:?}", r.results);
    assert!(is_holds(verdict(&run_example("schnorr"), "secrecy")));
}

#[test]
fn inv_free_corpus_secrecy_verdicts_are_unchanged() {
    let dir = format!("{}/../../examples/corpus", env!("CARGO_MANIFEST_DIR"));
    let truth = std::fs::read_to_string(format!("{dir}/expected-ground-truth.txt")).unwrap();
    let mut by_file: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for line in truth.lines() {
        let f: Vec<&str> = line.split('|').map(str::trim).collect();
        if line.trim_start().starts_with('#') || f.len() != 4 || f[1] != "attack" {
            continue;
        }
        if f[2].starts_with("secrecy ") {
            by_file
                .entry(f[0].to_string())
                .or_default()
                .push((f[2].to_string(), f[3].to_string()));
        }
    }
    let mut checked = 0;
    for (file, goals) in by_file {
        let src = std::fs::read_to_string(format!("{dir}/{file}")).unwrap();
        if src.contains("inv(") {
            continue;
        }
        let r = run_src(&src);
        for (goal, want) in goals {
            let got = &r
                .results
                .iter()
                .find(|g| g.goal == goal)
                .unwrap_or_else(|| panic!("{file}: no goal {goal}"))
                .verdict;
            if want == "HOLDS" && is_secrecy_gap(got) {
                checked += 1;
                continue;
            }
            let got = match got {
                Verdict::Holds(_) => "HOLDS",
                Verdict::Violated { .. } => "VIOLATED",
                Verdict::Unknown(_) => "UNKNOWN",
                Verdict::Unsupported(_) => "UNSUPPORTED",
                Verdict::Vacuous(_) => "VACUOUS",
            };
            assert_eq!(got, want, "{file}: {goal}");
            checked += 1;
        }
    }
    assert!(checked > 20, "only {checked} secrecy goals checked");
}

#[test]
fn a_leak_of_a_value_the_role_never_holds_is_an_error() {
    let source = |leak: &str| {
        format!(
            "protocol T {{ group G = Ristretto255; role A {{ secret x = random(Scalar); public X = x * G; }} role B {{}}
                step s {{ A -> B: X; }}
                threat {{ {leak} }}
                goal secrecy A.x; }}"
        )
    };
    for leak in ["leak A.y;", "leak B.x after step s;"] {
        let proto = crate::inputs::saved_tree(&source(leak)).unwrap();
        let error = attack(&proto, &AttackOptions::default(), &mut OsRng).expect_err(leak);
        assert!(error.message.contains("never holds a value"), "{error:?}");
    }
    assert!(is_attack(verdict(
        &run_src(&source("leak A.x;")),
        "secrecy"
    )));
}

#[test]
fn a_saved_tree_has_the_threat_and_the_goals_of_its_text() {
    let src = r"protocol T { role A { secret x = random(Scalar); } role B {}
        threat { sessions A = 2, B = 3; network passive; corrupt B; leak A.x after step s; }
        goal secrecy A.x forward;
        goal zero_knowledge A.x;
        goal never { true };
    }";
    let p = crate::inputs::saved_tree(src).unwrap();
    let t = p.threat.unwrap();
    assert_eq!(t.sessions.len(), 2);
    assert!(t.passive);
    assert_eq!(t.leaks[0].after_step.as_ref().unwrap().name, "s");
    assert_eq!(p.goals.len(), 3);
}

#[test]
fn stopped_derivation_search_is_not_holds() {
    let r = run_src(
        r"protocol MulForge { group G = Ristretto255;
          role Prover { secret x = random(Scalar); public X = x * G; }
          role Verifier { knows Prover.X; }
          step send {
            Prover { let a = random(Scalar); let b = random(Scalar); let P = a * b * G - G; }
            Prover -> Verifier: a; Prover -> Verifier: b; Prover -> Verifier: P;
          }
          verify Verifier { assert a * b * G == P + G; }
          threat { sessions Prover = 1, Verifier = 1; network active; }
          goal agreement Verifier accepts with Prover on { a, b, P }; }",
    );
    assert!(!is_holds(verdict(&r, "agreement")), "{:?}", r.results);
}
#[test]
fn same_named_values_of_other_roles_do_not_hide_the_secrecy_gap() {
    let r = run_src(
        r"protocol SecCompNames { group G = Ristretto255;
          role Server { secret x = random(Scalar); public X = x * G; secret k = random(Scalar); }
          role Client { knows Server.X; }
          role Obs { }
          step ask {
            Client { let u = random(Scalar); let v = random(Scalar); let k = random(Scalar); }
            Client -> Server: u; Client -> Server: v; Client -> Obs: k;
          }
          step answer { Server { let r = k * (u - 2 * v - 3) + x; } reveal Server -> Client: r; }
          threat { sessions Server = 1, Client = 1, Obs = 1; network active; }
          goal secrecy Server.x; }",
    );
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

#[test]
fn a_sent_step_local_value_does_not_hide_a_same_named_secret() {
    let r = run_src(
        r"protocol SecCompShadow { group G = Ristretto255;
          role Server { secret x = random(Scalar); public X = x * G; secret k = random(Scalar); }
          role Client { knows Server.X; }
          step ask { Client { let u = random(Scalar); let v = random(Scalar); } Client -> Server: u; Client -> Server: v; }
          step answer { Server { let r = k * (u - 2 * v - 3) + x; } reveal Server -> Client: r; }
          step bye { Server { let k = random(Scalar); } Server -> Client: k; }
          threat { sessions Server = 1, Client = 1; network active; }
          goal secrecy Server.x; }",
    );
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

#[test]
fn knows_of_the_identity_aborts_owner_and_importer_in_the_simulation() {
    let src = "protocol T { group G = Secp256k1 encoding sec1_compressed hash sha256; \
               role A { let Z = G - G; } role B { knows A.Z; } \
               role C { secret c = random(Scalar); } \
               step s { C { let d = c; } C -> B: d; } \
               verify B { assert true; } verify C { assert true; } }";
    let proto = crate::inputs::saved_tree(src).unwrap();
    let mut rng = OsRng;
    let run = super::sim::simulate::<_, k256::Scalar>(&proto, &mut rng, 2, &[], None, None)
        .expect("simulates");
    let both = ["A".to_string(), "B".to_string()].into();
    assert_eq!(run.aborted, [&both, &both].map(Clone::clone));
    assert!(run.accepted.iter().all(|a| *a == ["C".to_string()].into()));
}

#[test]
fn a_peer_running_fewer_sessions_never_holds_agreement() {
    for network in ["active", "passive"] {
        let r = run_src(&format!(
            "protocol Det {{ group G = Ristretto255; role A {{ secret k = random(Scalar); public K = k * G; }} role B {{ knows A.K; }}
              step s1 {{ A {{ let m = K; }} A -> B: m; }} verify B {{ assert m == K; }}
              threat {{ sessions A = 1, B = 2; network {network}; }} goal agreement B accepts with A on {{ m }}; }}"
        ));
        assert!(
            !is_holds(verdict(&r, "agreement")),
            "{network}: {:?}",
            r.results
        );
    }
}

#[test]
fn an_attack_within_the_declared_counts_stands() {
    let r = run_file("heldout/q11_no_nonce_auth");
    assert!(is_attack(verdict(&r, "agreement")), "{:?}", r.results);
}

#[test]
fn an_attack_needing_an_out_of_count_session_is_unknown() {
    let src = "protocol Reuse { group G = Ristretto255;
      role A { secret x = random(Scalar); public X = x * G; nonce k = random(Scalar); } role B { knows A.X; }
      step s1 { A { let c = random(Scalar); let s = k + c * x; } A -> B: c; A -> B: s; }
      verify B { assert s == s; }
      threat { sessions A = 1, B = 2; network active; } goal secrecy A.x; }";
    let r = run_src(src);
    let Verdict::Unknown(why) = verdict(&r, "secrecy") else {
        panic!("{:?}", r.results)
    };
    assert!(why.contains("beyond a declared count"), "{why}");
    assert!(is_attack(verdict(
        &run_src(&src.replace("A = 1", "A = 2")),
        "secrecy"
    )));
}
