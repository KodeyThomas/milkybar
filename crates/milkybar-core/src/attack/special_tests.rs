use rand_core::OsRng;

use super::sim::simulate;
use super::special::special_soundness;
use super::tests::{is_holds, run_file, run_src, verdict};
use curve25519_dalek::Scalar;

/// Schnorr, Chaum-Pedersen and Okamoto, interactive and Fiat-Shamir, with and
/// without replayable transcripts: the hand-derived ground truth is HOLDS.
#[test]
fn schnorr_family_soundness_holds() {
    for path in [
        "corpus/schnorr_interactive",
        "corpus/schnorr_fiat_shamir",
        "corpus/chaum_pedersen",
        "corpus/okamoto",
        "corpus/replay_fiat_shamir",
        "corpus/weak_fs_missing_message_binding",
        "corpus/replay_fs_verifier_nonce_ok",
        "goals/schnorr",
        "goals/schnorr_fiat_shamir",
    ] {
        let r = run_file(path);
        let v = verdict(&r, "soundness");
        assert!(
            matches!(v, super::Verdict::Holds(w) if w.starts_with("special soundness")),
            "{path}: {v:?}"
        );
    }
}

/// The rule's own answer on `src`, before any other check of the driver.
fn rule(src: &str) -> Option<String> {
    let proto = crate::parser::parse_str(src).expect("parse");
    let sessions = proto
        .threat
        .as_ref()
        .and_then(|t| t.sessions.iter().map(|(_, n)| *n as usize).max())
        .unwrap_or(1);
    let mut rng = OsRng;
    let run = simulate::<_, Scalar>(&proto, &mut rng, sessions, &[], None, None).ok()?;
    let witness = proto.goals.iter().find_map(|g| match &g.kind {
        crate::ast::GoalKind::Soundness { var, .. } => Some(var.name.clone()),
        _ => None,
    })?;
    special_soundness(&proto, &run, "V", "P", &witness)
}

/// Apply every `(from, to)` edit to `base`, each of which must change it.
fn mutate(base: &str, edits: &[(&str, &str)]) -> String {
    edits.iter().fold(base.to_string(), |src, (from, to)| {
        assert!(src.contains(from), "{from}");
        src.replace(from, to)
    })
}

/// Neither the rule nor the whole engine may report HOLDS for any mutant.
fn assert_not_holds(base: &str, mutants: &[&[(&str, &str)]]) {
    assert!(rule(base).is_some());
    assert!(is_holds(verdict(&run_src(base), "soundness")));
    for edits in mutants {
        let src = mutate(base, edits);
        assert!(rule(&src).is_none(), "{edits:?}");
        let v = verdict(&run_src(&src), "soundness").clone();
        assert!(!is_holds(&v), "{edits:?}: {v:?}");
    }
}

const INTERACTIVE: &str = r#"protocol T { group G = Ristretto255; group H = Ristretto255;
  role P { secret x = random(Scalar); secret y = random(Scalar); public X = x * G; public Z = y * H; }
  role V { knows P.X; knows P.Z; }
  step commit { P { nonce k = random(Scalar); let R = k * G; } P -> V: R; }
  step challenge { V { let c = random(Scalar); } V -> P: c; }
  step respond { P { let s = k + c * x; } P -> V: s; }
  verify V { assert s * G == R + c * X; }
  threat { sessions P = 1, V = 1; network active; }
  goal soundness V accepts => knows P.x; }"#;

const CHALLENGE: &str = "step challenge { V { let c = random(Scalar); } V -> P: c; }";

/// Each condition of the interactive rule: the challenge must be the
/// verifier's fresh value drawn after the commitment, the statement trusted
/// and never overwritten, the witness bound by the checked statement, and the
/// threat free of corruption and leaks.
#[test]
fn interactive_mutants_are_not_holds() {
    assert_not_holds(
        INTERACTIVE,
        &[
            // Challenge drawn before the commitment is fixed.
            &[
                (CHALLENGE, ""),
                ("step commit", &format!("{CHALLENGE} step commit")),
            ],
            // Challenge chosen by the prover.
            &[(
                "V { let c = random(Scalar); } V -> P: c;",
                "P { let c = random(Scalar); } P -> V: c;",
            )],
            // Long-term challenge, reused across two sessions.
            &[
                ("V { let c = random(Scalar); } ", ""),
                ("role V {", "role V { let c = random(Scalar);"),
                ("sessions P = 1, V = 1", "sessions P = 2, V = 2"),
            ],
            // Statement delivered on a wire instead of imported.
            &[("knows P.X; ", ""), ("P -> V: R;", "P -> V: X, R;")],
            // Imported statement that a wire can overwrite.
            &[("P -> V: R;", "P -> V: X, R;")],
            // No challenge at all.
            &[
                ("let s = k + c * x", "let s = k + x"),
                ("R + c * X", "R + X"),
            ],
            // An extra term outside the sigma shape.
            &[("s * G == R", "s * G + G == G + R")],
            // The witness is not what the checked statement binds.
            &[("knows P.x; }", "knows P.y; }")],
            // A response that does not come from the prover.
            &[("P -> V: s;", "P -> V: s; V { let s = random(Scalar); }")],
            &[("network active;", "network active; corrupt P;")],
            &[("network active;", "network active; leak V.c;")],
        ],
    );
}

/// Okamoto: both secrets behind distinct generators.
#[test]
fn okamoto_needs_every_generator_of_the_statement() {
    let base = mutate(
        INTERACTIVE,
        &[
            ("public X = x * G;", "public X = x * G + y * H;"),
            (
                "let R = k * G;",
                "nonce j = random(Scalar); let R = k * G + j * H;",
            ),
            (
                "let s = k + c * x; } P -> V: s;",
                "let s = k + c * x; let t = j + c * y; } P -> V: s, t;",
            ),
            ("s * G == R", "s * G + t * H == R"),
        ],
    );
    assert_not_holds(
        &base,
        &[
            // The same generator twice: no longer a representation.
            &[("t * H", "t * G")],
            // A witness outside the statement.
            &[
                (
                    "public Z = y * H;",
                    "public Z = y * H; secret w = random(Scalar);",
                ),
                ("knows P.x; }", "knows P.w; }"),
            ],
        ],
    );
}

const FIAT_SHAMIR: &str = r#"protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; }
  role V { knows P.X; }
  step prove { P { nonce k = random(Scalar); let R = k * G; let c = hash_scalar("t", X, R); let s = k + c * x; } P -> V: R, s; }
  verify V { assert s * G == R + hash_scalar("t", X, R) * X; }
  threat { sessions P = 2, V = 2; network active; }
  goal soundness V accepts => knows P.x; }"#;

/// Each condition of the Fiat-Shamir rule: the verifier's own hash must cover
/// the commitment with nothing added, and the statement must be trusted.
#[test]
fn fiat_shamir_mutants_are_not_holds() {
    assert_not_holds(
        FIAT_SHAMIR,
        &[
            // Challenge does not bind the commitment.
            &[(r#""t", X, R)"#, r#""t", X)"#)],
            // Challenge masked by a prover-chosen value.
            &[
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let r = random(Scalar); let c = hash_scalar(\"t\", X, R) + r;",
                ),
                ("P -> V: R, s;", "P -> V: R, s, r;"),
                (
                    "R + hash_scalar(\"t\", X, R) * X",
                    "R + (hash_scalar(\"t\", X, R) + r) * X",
                ),
            ],
            // Challenge chosen by the prover.
            &[
                ("P -> V: R, s;", "P -> V: R, c, s;"),
                ("hash_scalar(\"t\", X, R) * X", "c * X"),
            ],
            // The verifier hashes a value it computed itself. Only delivered,
            // imported or freshly drawn names are trusted, since a computed
            // one could alias a response, which the fork would then fix too.
            &[
                (
                    "P -> V: R, s; }",
                    "P -> V: R, s; } step check { V { let z = R; } }",
                ),
                (
                    "let c = hash_scalar(\"t\", X, R);",
                    "let c = hash_scalar(\"t\", X, R, R);",
                ),
                (r#"("t", X, R) * X"#, r#"("t", X, R, z) * X"#),
            ],
            // Statement on a wire, hashed or not.
            &[("knows P.X; ", ""), ("P -> V: R, s;", "P -> V: X, R, s;")],
            &[
                ("knows P.X; ", ""),
                ("P -> V: R, s;", "P -> V: X, R, s;"),
                (r#""t", X, R)"#, r#""t", R)"#),
            ],
        ],
    );
    // The verifier may hash in a step of its own once the commitment arrived.
    let own = mutate(
        FIAT_SHAMIR,
        &[
            (
                "P -> V: R, s; }",
                "P -> V: R, s; } step check { V { let e = hash_scalar(\"t\", X, R); } }",
            ),
            ("hash_scalar(\"t\", X, R) * X", "e * X"),
        ],
    );
    assert!(rule(&own).is_some());
}

/// A response `s = a*k + c*x` with a nonzero literal `a`, checked as
/// `s*G == a*R + c*X`: two transcripts with the same `R` still subtract to
/// `(c - c')*X`, so the rule holds; with the literal on both scaled terms, or
/// on none, the commitment is ambiguous and the rule declines.
#[test]
fn a_literal_nonce_coefficient_keeps_special_soundness() {
    let scaled = mutate(
        FIAT_SHAMIR,
        &[
            ("let s = k + c * x;", "let s = 3 * k + c * x;"),
            ("s * G == R +", "s * G == R * 3 +"),
        ],
    );
    let why = rule(&scaled).expect("rule");
    assert!(why.contains("{s*G == 3*R + c*X}"), "{why}");
    assert!(is_holds(verdict(&run_src(&scaled), "soundness")));
    assert_not_holds(
        &scaled,
        &[
            // The challenge a literal too: which term is the commitment?
            &[
                ("let s = 3 * k + c * x;", "let s = 3 * k + 2 * x;"),
                ("hash_scalar(\"t\", X, R) * X", "2 * X"),
            ],
            // A scale the verifier reads from a variable, not a literal.
            &[
                ("let s = 3 * k + c * x;", "let s = k + c * x;"),
                ("R * 3 +", "R * c +"),
            ],
            // A zero scale drops the commitment.
            &[("R * 3 +", "R * 0 +")],
        ],
    );
}

/// The forger scales by the nonce coefficient: with the challenge fixed before
/// the commitment, `R' = -(c/a)*X` and `s' = 0` are accepted.
#[test]
fn the_forger_divides_by_the_nonce_coefficient() {
    let src = r#"protocol T { group G = Ristretto255;
  role P { secret x = random(Scalar); public X = x * G; }
  role V { knows P.X; }
  step prove { P { nonce k = random(Scalar); let R = k * G; let s = 3 * k + 2 * x; } P -> V: R, s; }
  verify V { assert s * G == 3 * R + 2 * X; }
  goal soundness V accepts => knows P.x; }"#;
    let r = run_src(src);
    let v = verdict(&r, "soundness");
    assert!(
        matches!(v, super::Verdict::Attack { derivation, .. } if derivation.iter().any(|d| d == "R' = -2/3*X")),
        "{v:?}"
    );
}
