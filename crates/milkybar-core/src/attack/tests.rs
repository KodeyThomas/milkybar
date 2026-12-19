use std::collections::BTreeMap;

use curve25519_dalek::scalar::Scalar;
use rand_core::OsRng;

use super::algebra::Poly;
use super::attack;
use super::budget::MAX_PRODUCT_SINGLES;
use super::budget::WorkBudget;
use super::know::push_products;
use super::{AttackOptions, AttackReport, Verdict};

fn run_example(name: &str) -> AttackReport {
    run_file(&format!("goals/{name}"))
}

/// Attack `examples/<path>.mb`.
pub(super) fn run_file(path: &str) -> AttackReport {
    let path = format!("{}/../../examples/{path}.mb", env!("CARGO_MANIFEST_DIR"));
    run_src(&std::fs::read_to_string(path).unwrap())
}

pub(super) fn run_src(src: &str) -> AttackReport {
    let proto = crate::parser::parse_str(src).expect("parse");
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
    matches!(v, Verdict::Attack { .. })
}

pub(super) fn is_holds(v: &Verdict) -> bool {
    matches!(v, Verdict::Holds(_))
}

/// A secrecy goal the search does not cover: a delivered value multiplies a
/// hidden one, and deliveries related across wires are not searched.
pub(super) fn is_secrecy_gap(v: &Verdict) -> bool {
    matches!(v, Verdict::Unknown(m) if m.contains("multiplies a delivered value"))
}

/// Secrecy holds over every delivery, since `s = k + c*x` is masked by the
/// fresh `k`; soundness holds by special soundness.
#[test]
fn schnorr_secrecy_and_soundness_hold() {
    let r = run_example("schnorr");
    assert!(r.exhaustive);
    assert!(is_holds(verdict(&r, "secrecy")));
    assert!(is_holds(verdict(&r, "soundness")));
}

#[test]
fn schnorr_transcript_is_malleable() {
    let r = run_example("schnorr");
    let Verdict::Attack { trace, .. } = verdict(&r, "agreement") else {
        panic!("expected attack")
    };
    assert!(trace.iter().any(|l| l.contains("TAMPERED")));
}

#[test]
fn nonce_reuse_leaks_key() {
    let r = run_example("bad_nonce_reuse");
    let Verdict::Attack { summary, .. } = verdict(&r, "secrecy") else {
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
    let Verdict::Attack { trace, .. } = v else {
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
    let proto = crate::parser::parse_str(src).unwrap();
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap();
    assert!(matches!(r.results[0].verdict, Verdict::Vacuous(_)));
}

#[test]
fn goal_on_unknown_variable_is_an_error() {
    let src = "protocol T { role A { secret x = random(Scalar); } goal secrecy A.nope; }";
    let proto = crate::parser::parse_str(src).unwrap();
    assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
}

#[test]
fn malformed_hash_call_is_reported_at_the_call() {
    let src = "protocol T { group G = Ristretto255; role A { secret x = random(Scalar); public P = x * G; let c = hash_scalar(P, x); } goal secrecy A.x; }";
    let proto = crate::parser::parse_str(src).unwrap();
    let err = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap_err();
    assert_eq!(err.message, "hash expects a string tag");
    assert_eq!(&src[err.span.start..err.span.end], "hash_scalar(P, x)");
}

#[test]
fn agreement_needs_a_verify_block() {
    let src = "protocol T { role A { let m = random(Scalar); } role B {} step s { A -> B: m; } goal agreement B accepts with A on { m }; }";
    let proto = crate::parser::parse_str(src).unwrap();
    assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
}

#[test]
fn schnorr_agreement_attack_names_a_derivation() {
    let r = run_example("schnorr");
    let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else {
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

/// The verifier checks `s * G == R + 5 * X` while the prover answers with
/// `s = k + 3 * x`, so no menu option (honest, replay, fresh, offset,
/// identity) makes it accept. The only way in is a commitment of the
/// attacker's own making: `R' = R - 2 * X`.
#[test]
fn a_commitment_outside_the_menu_is_derived() {
    let src = r#"protocol Forge {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    let Verdict::Attack {
        derivation, trace, ..
    } = verdict(&r, "agreement")
    else {
        panic!("expected the derivation search to forge an acceptance")
    };
    let joined = derivation.join(", ");
    assert!(
        joined.contains("X"),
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

/// Several asserts at once: the derivation has to satisfy them jointly, not
/// one at a time.
#[test]
fn derivations_satisfy_several_asserts_together() {
    let src = r#"protocol TwoRounds {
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
    }"#;
    let proto = crate::parser::parse_str(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else {
        panic!("expected attack")
    };
    assert!(
        !derivation.is_empty() && derivation.iter().all(|d| d.contains("' = ")),
        "one derivation must satisfy both asserts: {derivation:?}"
    );
    assert!(is_attack(verdict(&r, "agreement")));
}

/// A hash of a delivered value is outside the linear model, so the search
/// must decline rather than guess: no attack is invented for Fiat-Shamir.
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
    let proto = crate::parser::parse_str(src).expect("parse");
    let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(
        !r.has_attack(),
        "a hashed transcript must not yield a forged acceptance"
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("derivation search not applied") || n.contains("stopped early")),
        "the report must say the derivation search did not cover the goal: {:?}",
        r.notes
    );
    // Fiat-Shamir Schnorr really holds, but nothing synthesised a hashed
    // delivery, so the menu's miss is not a HOLDS.
    match verdict(&r, "agreement") {
        Verdict::Unknown(msg) => {
            assert!(
                msg.contains("derivation search does not cover this protocol")
                    || msg.contains("derivation search stopped early"),
                "{msg}"
            );
            assert!(
                !msg.contains("plus a best-effort"),
                "the search did not run: {msg}"
            );
        }
        other => panic!("an out-of-fragment agreement miss must be UNKNOWN: {other:?}"),
    }
}

/// A product closure that was cut short must never leave a goal at HOLDS.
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
    let proto = crate::parser::parse_str(&src).expect("parse");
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

fn report_of(src: &str) -> AttackReport {
    let proto = crate::parser::parse_str(src).expect("parse");
    attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
}

/// `s = inv(x)` on the wire: the attacker inverts it. Formerly a false HOLDS.
#[test]
fn an_observed_inverse_is_inverted() {
    let r = report_of(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let s = inv(x); } A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    let Verdict::Attack { summary, .. } = verdict(&r, "secrecy A.x") else {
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

/// `s = inv(x) + c` with `c` on the wire: `inv(x) = s - c`, then invert.
#[test]
fn an_inverse_behind_a_public_offset_is_inverted() {
    let r = report_of(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let c = random(Scalar); let s = inv(x) + c; } A -> B: c; A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
}

/// `s = inv(x + k)` with `k` on the wire: `x = inv(s) - k`.
#[test]
fn an_inverse_of_a_sum_is_inverted() {
    let r = report_of(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let k = random(Scalar); let s = inv(x + k); } A -> B: k; A -> B: s; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
}

/// `inv(x) + r` next to `x + r` gives a quadratic in `x` the span cannot
/// see. The closure is not complete there, so the goal is UNKNOWN.
#[test]
fn an_underived_inverse_in_an_observed_row_is_not_holds() {
    let r = report_of(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let r = random(Scalar); let s = inv(x) + r; let t = x + r; } A -> B: s; A -> B: t; }
          threat { network active; } goal secrecy A.x; }",
    );
    match verdict(&r, "secrecy A.x") {
        Verdict::Unknown(why) => assert!(why.contains("inv(..)"), "{why}"),
        other => panic!("expected UNKNOWN: {other:?}"),
    }
    // `inv(x) * (x * G)` is `G`: the target itself hides the identity.
    let r = report_of(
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

/// The verifier checks `t == inv(m)` on wire values; any `m'` with `inv(m')`
/// forges it. The menu cannot compute `inv(m')`, so the goal is not HOLDS.
#[test]
fn an_inverse_tag_agreement_is_not_holds() {
    let r = report_of(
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

/// Unauthenticated DH then a keyed hash tag: the attacker delivers
/// `Ap' = z*G` and computes the tag under `z*Bp`. Both the step-assert
/// variant and the plain one must not be HOLDS.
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
        let r = report_of(src);
        let v = verdict(&r, "agreement");
        assert!(!is_holds(v), "{v:?}");
    }
}

/// Protocols with no `inv` and no hash keep their HOLDS: the secrecy gate
/// never fires without an `inv` atom, and a passive network's menu is the
/// whole attacker even outside the derivation search's fragment.
#[test]
fn inv_free_and_passive_holds_are_unchanged() {
    let r = report_of(
        "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
          step one { A { let X = x * G; } A -> B: X; }
          threat { network active; } goal secrecy A.x; }",
    );
    assert!(is_holds(verdict(&r, "secrecy A.x")), "{:?}", r.results);
    let r = report_of(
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

/// The inversion deduction and the `inv` gate only act on `inv` atoms, so no
/// secrecy verdict of an `inv`-free corpus protocol may move. Every such
/// verdict must equal the hand-derived ground truth, except the recorded
/// pre-existing UNKNOWN in `replay_fs_verifier_nonce_ok.mb` and a HOLDS the
/// secrecy search does not claim because a delivered value multiplies a
/// hidden one outside the masked shape.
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
    let known_open = [("replay_fs_verifier_nonce_ok.mb", "secrecy Prover.x")];
    let mut checked = 0;
    for (file, goals) in by_file {
        let src = std::fs::read_to_string(format!("{dir}/{file}")).unwrap();
        if src.contains("inv(") {
            continue;
        }
        let r = report_of(&src);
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
                Verdict::Attack { .. } => "ATTACK",
                Verdict::Unknown(_) => "UNKNOWN",
                Verdict::Unsupported(_) => "UNSUPPORTED",
                Verdict::Vacuous(_) => "VACUOUS",
            };
            let want = if known_open.contains(&(file.as_str(), goal.as_str())) {
                "UNKNOWN"
            } else {
                want.as_str()
            };
            assert_eq!(got, want, "{file}: {goal}");
            checked += 1;
        }
    }
    assert!(checked > 20, "only {checked} secrecy goals checked");
}

#[test]
fn goals_syntax_roundtrips_through_parser() {
    let src = r#"protocol T { role A { secret x = random(Scalar); } role B {}
        threat { sessions A = 2, B = 3; network passive; corrupt B; leak A.x after step s; }
        goal secrecy A.x forward;
        goal zero_knowledge A.x;
        goal never { true };
    }"#;
    let p = crate::parser::parse_str(src).unwrap();
    let t = p.threat.unwrap();
    assert_eq!(t.sessions.len(), 2);
    assert!(t.passive);
    assert_eq!(t.leaks[0].after_step.as_ref().unwrap().name, "s");
    assert_eq!(p.goals.len(), 3);
}

/// A derivation search that stopped early (here on a product of two
/// delivered values) is no evidence of agreement: delivering `a + 1` and
/// `P + b*G` is accepted, so the verdict must not be HOLDS.
#[test]
fn stopped_derivation_search_is_not_holds() {
    let r = run_src(
        r#"protocol MulForge { group G = Ristretto255;
          role Prover { secret x = random(Scalar); public X = x * G; }
          role Verifier { knows Prover.X; }
          step send {
            Prover { let a = random(Scalar); let b = random(Scalar); let P = a * b * G - G; }
            Prover -> Verifier: a; Prover -> Verifier: b; Prover -> Verifier: P;
          }
          verify Verifier { assert a * b * G == P + G; }
          threat { sessions Prover = 1, Verifier = 1; network active; }
          goal agreement Verifier accepts with Prover on { a, b, P }; }"#,
    );
    assert!(!is_holds(verdict(&r, "agreement")), "{:?}", r.results);
}
/// Hidden values are resolved per role: an unrelated `Client.k` on a wire must
/// not make `Server.k` look known and hide the gap.
#[test]
fn same_named_values_of_other_roles_do_not_hide_the_secrecy_gap() {
    let r = run_src(
        r#"protocol SecCompNames { group G = Ristretto255;
          role Server { secret x = random(Scalar); public X = x * G; secret k = random(Scalar); }
          role Client { knows Server.X; }
          role Obs { }
          step ask {
            Client { let u = random(Scalar); let v = random(Scalar); let k = random(Scalar); }
            Client -> Server: u; Client -> Server: v; Client -> Obs: k;
          }
          step answer { Server { let r = k * (u - 2 * v - 3) + x; } reveal Server -> Client: r; }
          threat { sessions Server = 1, Client = 1, Obs = 1; network active; }
          goal secrecy Server.x; }"#,
    );
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

/// A step-local `k` the server sends in a later step must not make its
/// role-level secret `k`, used earlier, look known and hide the gap.
#[test]
fn a_sent_step_local_value_does_not_hide_a_same_named_secret() {
    let r = run_src(
        r#"protocol SecCompShadow { group G = Ristretto255;
          role Server { secret x = random(Scalar); public X = x * G; secret k = random(Scalar); }
          role Client { knows Server.X; }
          step ask { Client { let u = random(Scalar); let v = random(Scalar); } Client -> Server: u; Client -> Server: v; }
          step answer { Server { let r = k * (u - 2 * v - 3) + x; } reveal Server -> Client: r; }
          step bye { Server { let k = random(Scalar); } Server -> Client: k; }
          threat { sessions Server = 1, Client = 1; network active; }
          goal secrecy Server.x; }"#,
    );
    assert!(!is_holds(verdict(&r, "secrecy")), "{:?}", r.results);
}

/// Over secp256k1 a `knows` import of the identity, which has no encoding, aborts its owner and
/// the importer in every simulated session, as in a replay and in the generated code.
#[test]
fn knows_of_the_identity_aborts_owner_and_importer_in_the_simulation() {
    let src = "protocol T { group G = Secp256k1 encoding sec1_compressed hash sha256; \
               role A { let Z = G - G; } role B { knows A.Z; } \
               role C { secret c = random(Scalar); } \
               step s { C { let d = c; } C -> B: d; } \
               verify B { assert true; } verify C { assert true; } }";
    let proto = crate::parser::parse_str(src).unwrap();
    let mut rng = OsRng;
    let run = super::sim::simulate::<_, k256::Scalar>(&proto, &mut rng, 2, &[], None, None)
        .expect("simulates");
    let both = ["A".to_string(), "B".to_string()].into();
    assert_eq!(run.aborted, [&both, &both].map(Clone::clone));
    assert!(run.accepted.iter().all(|a| *a == ["C".to_string()].into()));
}

/// `sessions A = 1, B = 2` with a value A sends every session unchanged: under
/// the declared counts B's second acceptance has no distinct A session, but the
/// collapsed run gives A a second, matching session, so it must not be HOLDS.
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

/// The replay attack reuses only A's session-0 messages, so it holds with one A session.
#[test]
fn an_attack_within_the_declared_counts_stands() {
    let r = run_file("heldout/q11_no_nonce_auth");
    assert!(is_attack(verdict(&r, "agreement")), "{:?}", r.results);
}

/// With a role-level nonce, two A sessions reveal `x`; one cannot. The
/// collapsed run finds the two-session attack, which the declared counts rule out.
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
