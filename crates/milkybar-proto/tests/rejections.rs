//! Constructs outside the generator's slice are rejected with a span, never approximated.

fn rejects(body: &str, message: &str, at: &str) {
    let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
    let proto = milkybar_core::parser::parse_str(&src).expect("parses");
    let d = milkybar_proto::generate(&proto).expect_err(body);
    assert!(d.message.contains(message), "{body}: {}", d.message);
    let spanned = &src[d.span.start..d.span.end];
    assert!(
        spanned.contains(at),
        "{body}: span `{spanned}`, expected `{at}`"
    );
}

#[test]
fn bool_hash_item() {
    rejects(
        r#"role A { let b = true; let h = hash("t", b); }"#,
        "Bool hash item",
        "b",
    );
}

#[test]
fn string_value() {
    rejects(
        r#"role A { let s = "x"; }"#,
        "only supported as the tag",
        "\"x\"",
    );
}

#[test]
fn non_literal_hash_tag() {
    rejects(
        r#"role A { secret x = random(Scalar); let h = hash_scalar(x, x); }"#,
        "string literal tag",
        "hash_scalar(x, x)",
    );
}

#[test]
fn qualified_name_in_a_role() {
    rejects(
        "role A { secret x = random(Scalar); } role B { let y = A.x; }",
        "only supported in a global `verify`",
        "A.x",
    );
}

#[test]
fn random_outside_a_binding() {
    rejects(
        "role A { secret x = random(Scalar); } step s { A { assert random(Scalar) == x; } }",
        "only supported in a binding",
        "random(Scalar)",
    );
}

#[test]
fn role_level_random_that_blocks() {
    rejects(
        "role A { let y = random(Scalar) + x; knows B.x; } role B { secret x = random(Scalar); }",
        "draws before it blocks",
        "let y",
    );
}

#[test]
fn circular_role_dependency() {
    rejects(
        "role A { knows B.y; let x = 1; } role B { knows A.x; let y = 2; }",
        "circular",
        "knows B.y",
    );
}

#[test]
fn rebinding_with_another_type() {
    rejects(
        "role A { let v = 1; } step s { A { let v = G; } }",
        "rebound as Point",
        "let v = G",
    );
}

#[test]
fn role_level_duplicate() {
    rejects(
        "role A { secret x = random(Scalar); let x = 1; }",
        "bound twice",
        "let x = 1",
    );
}

#[test]
fn send_to_self() {
    rejects(
        "role A { secret x = random(Scalar); } step s { A -> A: x; }",
        "send to itself",
        "A -> A",
    );
}

#[test]
fn send_of_an_unbound_name() {
    rejects(
        "role A { } role B { } step s { A -> B: z; }",
        "not bound in `A`",
        "z",
    );
}

#[test]
fn acting_role_without_state() {
    rejects(
        "role A { } step s { A { assert G == G; } }",
        "holds no state",
        "A",
    );
}

#[test]
fn unsupported_group() {
    let src = "protocol T { group G = Secp256k1; role A { } }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let d = milkybar_proto::generate(&proto).unwrap_err();
    assert!(d.message.contains("needs an explicit encoding and hash"));
    assert_eq!(&src[d.span.start..d.span.end], "Secp256k1");
}

#[test]
fn unbound_name_in_global_verify() {
    rejects(
        "role A { secret x = random(Scalar); } verify { assert x == x; }",
        "`x` is not bound here",
        "x",
    );
}

/// `check` and `run` refuse the values the generator has no encoding for, at the same span, so
/// `run` and `compile` agree on which protocols are valid.
#[test]
fn analyzer_rejects_what_the_generator_cannot_encode() {
    for body in [
        r#"role A { let b = true; let h = hash("t", b); }"#,
        r#"role A { secret x = random(Scalar); let h = hash_scalar("t", "s", x); }"#,
        r#"role A { let s = "x"; }"#,
        r#"role A { } role B { } step a { A { let s = "x"; } A -> B: s; }"#,
        r#"role A { secret x = random(Scalar); } verify A { assert "x" == "x"; }"#,
        "role A { } step s { A { assert G == G; } }",
        "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
         step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
    ] {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let proto = milkybar_core::parser::parse_str(&src).expect("parses");
        let rejected = milkybar_proto::generate(&proto).expect_err(body).span;
        let errors = milkybar_core::analyzer::analyze(&proto)
            .into_iter()
            .filter(|d| d.is_ill_formed());
        assert!(
            errors
                .map(|d| d.span)
                .any(|s| (s.start, s.end) == (rejected.start, rejected.end)),
            "{body}: the analyzer accepts `{}`",
            &src[rejected.start..rejected.end]
        );
    }
}

#[test]
fn generated_names_collide() {
    // `A_step_x` acting in step `y` and `A` acting in step `x_step_y` both make `A_step_x_step_y_0`.
    rejects(
        "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
         step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }",
        "generates the name `A_step_x_step_y_0`",
        "A_step_x",
    );
}

#[test]
fn secp256k1_profile_uses_its_backend() {
    let line = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    let src = format!(
        "protocol T {{ {line} role A {{ secret x = random(Scalar); let X = x * G; }} \
         role B {{ knows A.X; }} }}"
    );
    let proto = milkybar_core::parser::parse_str(&src).expect("parses");
    let g = milkybar_proto::generate(&proto).expect("secp256k1 generates");
    assert!(std::ptr::eq(g.backend, &milkybar_proto::SECP256K1));
    assert_eq!(g.roles[0].state_len, 32 + 65);
    assert_eq!(g.roles[0].entries[0].outbox_len, 33);
    // `X` reads the secret `x`, so the export declassifies it (WS14 M8).
    assert!(
        g.program()
            .contains(r#"mbg_encodable(declassify(st.v_X, "knows export"))"#)
    );
}

/// No library name has the shape of a role's state or entry name, so only two roles' names can
/// collide, which the analyzer checks.
#[test]
fn library_names_never_look_generated() {
    for b in [&milkybar_proto::RISTRETTO255, &milkybar_proto::SECP256K1] {
        for line in b.prelude().lines() {
            let Some(rest) = ["fn ", "struct ", "const "]
                .iter()
                .find_map(|k| line.strip_prefix(k))
            else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            let numbered = |tag: &str| {
                name.rsplit_once('_')
                    .is_some_and(|(head, n)| n.parse::<u32>().is_ok() && head.contains(tag))
            };
            let generated = ["_State", "_setup", "_verify"]
                .iter()
                .any(|s| name.ends_with(s))
                || numbered("_setup")
                || numbered("_step_");
            assert!(!generated, "library name `{name}` looks generated");
        }
    }
}
