use super::analyze;
use crate::parser::parse_str;
use crate::span::Severity;

fn diags_for(file: &str) -> Vec<crate::span::Diagnostic> {
    let path = format!("{}/../../examples/{}", env!("CARGO_MANIFEST_DIR"), file);
    let source = std::fs::read_to_string(&path).unwrap();
    let ast = parse_str(&source).unwrap();
    analyze(&ast)
}

fn expect_no_errors(file: &str) {
    let diags = diags_for(file);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{file} {errors:?}");
}

fn expect_errors(file: &str, needle: &str) {
    let diags = diags_for(file);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(
        errors.iter().any(|d| d.message.contains(needle)),
        "{needle} {file} {:?}",
        errors.iter().map(|d| &d.message).collect::<Vec<_>>()
    );
}

#[test]
fn schnorr_passes() {
    expect_no_errors("schnorr.mb");
}

#[test]
fn diffie_hellman_passes_without_kdf_warning() {
    let diags = diags_for("diffie_hellman.mb");
    let bad: Vec<_> = diags
        .iter()
        .filter(|d| d.message.contains("deterministic hash"))
        .collect();
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn commit_reveal_passes() {
    expect_no_errors("commit_reveal.mb");
}

#[test]
fn bad_secret_leak_errors() {
    expect_errors("bad_secret_leak.mb", "cannot be sent without `reveal`");
}

#[test]
fn bad_nonce_reuse_errors() {
    expect_errors("bad_nonce_reuse.mb", "already linearly consumed");
}

#[test]
fn bad_ecdh_leak_errors() {
    expect_errors("bad_ecdh_leak.mb", "cannot be sent without `reveal`");
}

#[test]
fn bad_mask_cancel_errors() {
    expect_errors("bad_mask_cancel.mb", "cannot be sent without `reveal`");
}

#[test]
fn bad_unknown_var_errors() {
    expect_errors("bad_unknown_var.mb", "unknown identifier `nope`");
}

#[test]
fn bad_unblinded_hash_errors_and_warns() {
    let diags = diags_for("bad_unblinded_hash.mb");
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    let warnings: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .collect();
    assert!(
        errors
            .iter()
            .any(|d| d.message.contains("cannot be sent without `reveal`"))
    );
    assert!(
        warnings
            .iter()
            .any(|d| d.message.contains("dictionary/brute-force risk"))
    );
}

#[test]
fn public_rejects_affine_masked_rhs() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().all(|d| !d.message.contains("strictly public")),
        "{diags:?}"
    );

    let src2 = "protocol T2 {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public bad = x + 1;\n  }\n  role Bob {}\n}\n";
    let ast2 = parse_str(src2).unwrap();
    let diags2 = analyze(&ast2);
    assert!(
        diags2.iter().any(|d| d.message.contains("strictly public")),
        "{diags2:?}"
    );
}

#[test]
fn qualified_ref_in_local_verify_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  verify Bob {\n    assert Alice.x == Alice.x;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("qualified `Role.var`")),
        "{diags:?}"
    );
}

#[test]
fn bare_random_in_compound_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar) + 1;\n  }\n  role Bob {}\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("direct RHS")),
        "{diags:?}"
    );
}

#[test]
fn global_verify_qualified_refs_and_generators() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {\n    knows Alice.X;\n  }\n  verify {\n    assert Alice.X == Bob.X;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn inv_of_zero_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step run {\n    Alice {\n      let y = inv(0);\n    }\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("inv(0)")),
        "{diags:?}"
    );
}

#[test]
fn known_benign_multi_party_protocols() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n  role Charlie {}\n  step run {\n    Alice -> Bob: X;\n    Alice -> Charlie: X;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn nonce_reuse_via_alias_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step run {\n    Alice {\n      nonce k = random(Scalar);\n      let m1 = k + x;\n      let m2 = k + 2 * x;\n    }\n    Alice -> Bob: m1, m2;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("already linearly consumed")),
        "{diags:?}"
    );
}

#[test]
fn imp1_transitive_cancellation_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step leak {\n    Alice {\n      nonce k = random(Scalar);\n      secret y = x - k;\n      let leak = k + y;\n    }\n    Alice -> Bob: leak;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("cannot be sent without `reveal`")),
        "{diags:?}"
    );
}

#[test]
fn imp1_secret_bound_nonce_reveal_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step leak {\n    Alice {\n      nonce k = random(Scalar);\n      secret y = k;\n    }\n    reveal Alice -> Bob: y;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("contains nonce")),
        "{diags:?}"
    );
}

#[test]
fn imp2_inv_of_nonce_does_not_panic() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    nonce k = random(Scalar);\n    let ik = inv(k);\n  }\n  role Bob {}\n}\n";
    let ast = parse_str(src).unwrap();
    let _ = analyze(&ast);
}

#[test]
fn imp2_inv_of_nonce_reveal_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    nonce k = random(Scalar);\n    let ik = inv(k);\n  }\n  role Bob {}\n  step boom {\n    reveal Alice -> Bob: ik;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("contains nonce")),
        "{diags:?}"
    );
}

#[test]
fn imp3_hash_of_nonce_without_secret_reveal_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce k = random(Scalar);\n    let h = hash(\"t\", k);\n  }\n  role Bob {}\n  step boom {\n    reveal Alice -> Bob: h;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("contains nonce")),
        "{diags:?}"
    );
}

#[test]
fn imp4_compound_secret_hash_masks() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce blind = random(Scalar);\n  }\n  role Bob {}\n  step commit {\n    Alice {\n      let c = hash(\"commit-v1\", x + 1, blind);\n    }\n    Alice -> Bob: c;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn imp5_type_annotations_checked() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x: Point = random(Scalar);\n    let tag: String = \"hello\";\n  }\n  role Bob {}\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("conflicts with the inferred type")),
        "{diags:?}"
    );
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("unknown type annotation")),
        "{diags:?}"
    );
}

#[test]
fn imp6_unary_minus_type_check() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    let b = -true;\n  }\n  role Bob {}\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("unary `-` requires")),
        "{diags:?}"
    );
}

#[test]
fn imp7_failed_binding_propagates_poison() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step boom {\n    Alice {\n      let y = nope * G;\n    }\n    Alice -> Bob: y;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        !diags
            .iter()
            .any(|d| d.message.contains("unknown identifier `y`")),
        "{diags:?}"
    );
}

#[test]
fn new1_hash_with_linearly_consumed_direct_nonce_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    secret dummy = random(Scalar);\n  }\n  role Bob {}\n  step s1 {\n    Alice {\n      nonce k1 = random(Scalar);\n      nonce blind = random(Scalar);\n      let sig = k1 + x;\n    }\n    Alice -> Bob: sig;\n  }\n  step s2 {\n    Alice {\n      let c = hash(\"t\", k1, dummy, blind);\n    }\n    Alice -> Bob: c;\n    reveal Alice -> Bob: dummy, blind;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags
            .iter()
            .any(|d| d.message.contains("already linearly consumed")),
        "{diags:?}"
    );
}

#[test]
fn new1_hash_with_residual_nonce_reveal_errors() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    secret dummy = random(Scalar);\n  }\n  role Bob {}\n  step attack {\n    Alice {\n      nonce k1 = random(Scalar);\n      nonce blind = random(Scalar);\n      let sig = k1 + x;\n      let c = hash(\"t\", k1 + 0, dummy, blind);\n    }\n    Alice -> Bob: c;\n    Alice -> Bob: sig;\n    reveal Alice -> Bob: dummy, blind;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    assert!(
        diags.iter().any(|d| d.message.contains("de-blind")
            || d.message.contains("already linear")
            || d.message.contains("de-blind")),
        "{diags:?}"
    );
}

#[test]
fn new2_recursive_committed_secrets_warnings() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce blind = random(Scalar);\n  }\n  role Bob {}\n  step commit {\n    Alice {\n      let c = hash(\"commit-v1\", x + 1, blind);\n    }\n    Alice -> Bob: c;\n  }\n  step open {\n    reveal Alice -> Bob: x, blind;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let warnings: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Warning)
        .collect();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn new4_public_resend_different_reveal_mode_allowed() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n  step run {\n    Alice -> Bob: X;\n    reveal Alice -> Bob: X;\n  }\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn new5_role_level_binding_references_knows_import() {
    let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret a = random(Scalar);\n    public A = a * G;\n  }\n  role Bob {\n    knows Alice.A;\n    secret b = random(Scalar);\n    let shared = b * A;\n  }\n  role Charlie {}\n}\n";
    let ast = parse_str(src).unwrap();
    let diags = analyze(&ast);
    let errors: Vec<_> = diags
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
}

#[test]
fn advisory1_masked_resend_with_flipped_reveal_mode_is_allowed_and_warns() {
    let affine_a = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
nonce k = random(Scalar);
let m = k + x;
  }
  role Bob {}
  step run {
Alice -> Bob: m;
reveal Alice -> Bob: m;
  }
}"#;
    let affine_b = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
nonce k = random(Scalar);
let m = k + x;
  }
  role Bob {}
  step run {
reveal Alice -> Bob: m;
Alice -> Bob: m;
  }
}"#;
    let hash_a = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
nonce blind = random(Scalar);
let c = hash("t", x, blind);
  }
  role Bob {}
  step run {
Alice -> Bob: c;
reveal Alice -> Bob: c;
  }
}"#;
    let hash_b = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
nonce blind = random(Scalar);
let c = hash("t", x, blind);
  }
  role Bob {}
  step run {
reveal Alice -> Bob: c;
Alice -> Bob: c;
  }
}"#;
    for (label, src) in [
        ("affine non-reveal then reveal", affine_a),
        ("affine reveal then non-reveal", affine_b),
        ("hash non-reveal then reveal", hash_a),
        ("hash reveal then non-reveal", hash_b),
    ] {
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{label} {errors:?}");
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Warning
                    && d.message.contains("redundant `reveal` of a masked value")
            }),
            "{label} {diags:?}"
        );
    }
}

#[test]
fn advisory1_public_resend_with_reveal_warns_redundant() {
    let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
public X = x * G;
  }
  role Bob {}
  step run {
Alice -> Bob: X;
reveal Alice -> Bob: X;
  }
}"#;
    let diags = analyze(&parse_str(src).unwrap());
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Warning
                && d.message.contains("redundant `reveal` of a public value")
        }),
        "{diags:?}"
    );
}

#[test]
fn advisory2_local_verify_preserves_dlog_warning_suppression() {
    let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
public X = x * G;
  }
  role Bob {
knows Alice.X;
  }
  verify Bob {
assert X == X;
  }
  verify {
assert (Alice.x + 1) * G == Alice.X + G;
  }
}"#;
    let diags = analyze(&parse_str(src).unwrap());
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    let warnings: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .collect();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn advisory3_same_role_forward_references_are_rejected() {
    let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
public X = x * G;
secret x = random(Scalar);
  }
  role Bob {}
}"#;
    let diags = analyze(&parse_str(src).unwrap());
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(
        errors.iter().any(|d| {
            d.message.contains("forward reference") && d.message.contains("before it is declared")
        }),
        "{errors:?}"
    );

    let knows_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret a = random(Scalar);
public A = a * G;
  }
  role Bob {
let shared = b * A;
knows Alice.A;
secret b = random(Scalar);
  }
  role Charlie {}
}"#;
    let knows_diags = analyze(&parse_str(knows_src).unwrap());
    let knows_errors: Vec<_> = knows_diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(
        knows_errors.iter().any(|d| {
            d.message.contains("forward reference") && d.message.contains("before it is declared")
        }),
        "{knows_errors:?}"
    );
}

#[test]
fn advisory4_alias_committed_secret_tracks_underlying_secret() {
    let reveal_x = r#"protocol T {
  role Alice {
secret x = random(Scalar);
nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
Alice {
  let y = x;
  let c = hash("t", y, blind);
}
Alice -> Bob: c;
  }
  step open {
reveal Alice -> Bob: x, blind;
  }
}"#;
    let reveal_y = r#"protocol T {
  role Alice {
secret x = random(Scalar);
nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
Alice {
  let y = x;
  let c = hash("t", y, blind);
}
Alice -> Bob: c;
  }
  step open {
reveal Alice -> Bob: y, blind;
  }
}"#;
    for (label, src) in [("reveal x", reveal_x), ("reveal y", reveal_y)] {
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{label} {errors:?}");
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert!(warnings.is_empty(), "{label} {warnings:?}");
    }
}

#[test]
fn advisory4_generator_alias_uses_flow_generator_for_dlog_skip() {
    for decl in ["public myG = G;", "let myG = G;"] {
        let src = format!(
            r#"protocol T {{
  group G = Ristretto255;
  role Alice {{
secret x = random(Scalar);
{decl}
secret y = random(Scalar);
nonce blind = random(Scalar);
  }}
  role Bob {{}}
  step commit {{
Alice {{
  let c = hash("t", x * myG, y, blind);
}}
Alice -> Bob: c;
  }}
  step open {{
reveal Alice -> Bob: y, blind;
  }}
}}"#
        );
        let diags = analyze(&parse_str(&src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{decl} {errors:?}");
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert!(warnings.is_empty(), "{decl} {warnings:?}");
    }

    let negated = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
let ng = -G;
secret y = random(Scalar);
nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
Alice {
  let c = hash("t", x * ng, y, blind);
}
Alice -> Bob: c;
  }
  step open {
reveal Alice -> Bob: y, blind;
  }
}"#;
    let diags = analyze(&parse_str(negated).unwrap());
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
        }),
        "{diags:?}"
    );
}

#[test]
fn advisory5_random_wrong_arity_reports_arity_error() {
    for (label, decl) in [
        ("zero args secret", "secret x = random();"),
        ("two args let", "let x = random(Scalar, Scalar);"),
        ("zero args public", "public p = random();"),
    ] {
        let src = format!(
            r#"protocol T {{
  group G = Ristretto255;
  role Alice {{
{decl}
  }}
  role Bob {{}}
}}"#
        );
        let diags = analyze(&parse_str(&src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors
                .iter()
                .any(|d| { d.message.contains("random() takes exactly one argument") }),
            "{label} {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|d| d.message.contains("only allowed as the direct RHS")),
            "{label} {errors:?}"
        );
    }
}

#[test]
fn advisory5_failed_send_poisons_receiver_so_verify_has_no_unknown_cascade() {
    let nonce_reuse = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
  }
  role Bob {}
  step boom {
Alice {
  nonce k = random(Scalar);
  let m1 = k + x;
  let m2 = k + 2 * x;
}
Alice -> Bob: m1, m2;
  }
  verify Bob {
assert m2 == m2;
  }
}"#;
    let secret_reveal = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
  }
  role Bob {}
  step boom {
Alice -> Bob: x;
  }
  verify Bob {
assert x == x;
  }
}"#;
    for (label, src, needle, missing) in [
        (
            "nonce reuse",
            nonce_reuse,
            "already linearly consumed",
            "m2",
        ),
        (
            "missing reveal",
            secret_reveal,
            "cannot be sent without `reveal`",
            "x",
        ),
    ] {
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.iter().any(|d| d.message.contains(needle)),
            "{label} {errors:?}"
        );
        assert!(
            !errors.iter().any(|d| {
                d.message
                    .contains(&format!("unknown identifier `{missing}`"))
            }),
            "{label} {errors:?}"
        );
    }

    for file in ["bad_nonce_reuse.mb", "goals/bad_nonce_reuse.mb"] {
        let diags = diags_for(file);
        assert!(
            !diags
                .iter()
                .any(|d| d.message.contains("unknown identifier `s2`")),
            "{file} {diags:?}"
        );
    }
}

#[test]
fn advisory1_secret_resend_still_requires_matching_reveal_mode_and_nonce_stays_consumed() {
    let secret_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
  }
  role Bob {}
  step run {
reveal Alice -> Bob: x;
Alice -> Bob: x;
  }
}"#;
    let diags = analyze(&parse_str(secret_src).unwrap());
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Error && d.message.contains("must use the same reveal mode")
        }),
        "{diags:?}"
    );

    let masked_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
nonce k = random(Scalar);
let m = k + x;
  }
  role Bob {}
  step run {
Alice -> Bob: m;
reveal Alice -> Bob: m;
  }
  step reuse {
Alice {
  let m2 = k + 2 * x;
}
Alice -> Bob: m2;
  }
}"#;
    let diags = analyze(&parse_str(masked_src).unwrap());
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Error && d.message.contains("already linearly consumed")
        }),
        "{diags:?}"
    );
}

#[test]
fn advisory4_partial_reveal_of_derived_commitment_still_warns() {
    let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
secret y = random(Scalar);
nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
Alice {
  let z = x + y;
  let c = hash("t", z, blind);
}
Alice -> Bob: c;
  }
  step open {
reveal Alice -> Bob: x, blind;
  }
}"#;
    let diags = analyze(&parse_str(src).unwrap());
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
        }),
        "{diags:?}"
    );
}

#[test]
fn advisory4_derived_reveal_does_not_mark_inputs_revealed() {
    let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
secret x = random(Scalar);
secret y = random(Scalar);
nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
Alice {
  let z = x + y;
  let c = hash("t", x, blind);
}
Alice -> Bob: c;
  }
  step open {
reveal Alice -> Bob: z, blind;
  }
}"#;
    let diags = analyze(&parse_str(src).unwrap());
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(
        diags.iter().any(|d| {
            d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
        }),
        "{diags:?}"
    );
}

#[test]
fn every_bad_example_is_still_rejected() {
    let examples_dir = format!("{}/../../examples", env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in [examples_dir.clone(), format!("{examples_dir}/goals")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with("bad_") && name.ends_with(".mb") {
                files.push(path);
            }
        }
    }
    files.sort();
    assert!(!files.is_empty(), "{examples_dir}");
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let diags = match parse_str(&source) {
            Ok(ast) => analyze(&ast),
            Err(errs) => errs,
        };
        assert!(
            diags.iter().any(|d| d.severity == Severity::Error),
            "{} {diags:?}",
            path.display()
        );
    }
}

#[test]
fn all_good_examples_have_no_errors() {
    let examples_dir = format!("{}/../../examples", env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    for dir in [examples_dir.clone(), format!("{examples_dir}/goals")] {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name.ends_with(".mb") && !name.starts_with("bad_") {
                files.push(path);
            }
        }
    }
    files.sort();
    assert!(!files.is_empty(), "{examples_dir}");
    for path in files {
        let source = std::fs::read_to_string(&path).unwrap();
        let ast = parse_str(&source).unwrap_or_else(|e| panic!("{} {e:?}", path.display()));
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{} {errors:?}", path.display());
    }
}
