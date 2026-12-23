use super::Verdict;
use super::tests::{run_src, verdict};

const BASE: &str = r#"protocol A { group G = Ristretto255 encoding ristretto255 hash sha256; role A { secret b = random(Bytes<1>); secret x = hash_scalar("k", b); public X = x * G; } role B { knows A.X; } step x { A { let r = random(Scalar); } A -> B: r; } verify B { assert r == r; } goal secrecy A.x; }"#;

fn unknown_with(src: &str, goal: &str, name: &str, width: &str) {
    let r = run_src(src);
    assert!(
        matches!(verdict(&r, goal), Verdict::Unknown(why) if why.contains(name) && why.contains(width)),
        "{:?}",
        r.results
    );
}

fn holds(src: &str, goal: &str) {
    let r = run_src(src);
    assert!(
        matches!(verdict(&r, goal), Verdict::Holds(why) if why.contains("uniform and unguessable")),
        "{:?}",
        r.results
    );
}

#[test]
fn short_draw_hash_scalar_is_not_a_secrecy_proof() {
    unknown_with(BASE, "secrecy", "A.b", "8 bits");
}

#[test]
fn slices_helpers_and_derived_values_keep_the_source_width() {
    let slice = BASE.replace(
        "secret b = random(Bytes<1>);",
        "secret wide = random(Bytes<32>); secret b = wide[0..1];",
    );
    unknown_with(&slice, "secrecy", "A.wide", "8 bits");
    let helper = BASE
        .replace(
            "secret x = hash_scalar(\"k\", b);",
            "secret x = hash_scalar(\"k\", narrow(b));",
        )
        .replace("role A {", "fn narrow(v: Bytes) -> Bytes { v } role A {");
    unknown_with(&helper, "secrecy", "A.b", "8 bits");
    let derived = BASE.replace(
        "secret x = hash_scalar(\"k\", b);",
        "secret x = hash_scalar(\"k\", hash(\"h\", b));",
    );
    unknown_with(&derived, "secrecy", "A.b", "8 bits");
}

#[test]
fn short_kdf_output_has_eight_bits_even_from_a_wide_input() {
    let src = BASE.replace("role A {", "kdf K = hkdf_sha256; role A {")
        .replace("secret b = random(Bytes<1>); secret x = hash_scalar(\"k\", b);", "secret b = random(Bytes<32>); secret short = K.expand(b, \"k\")[0..1]; secret x = hash_scalar(\"k\", short);");
    let report = run_src(&src);
    assert!(
        matches!(verdict(&report, "secrecy"), Verdict::Unknown(why) if why.contains("bytes/1"))
    );
    let proto = crate::inputs::saved_tree(&src).unwrap();
    assert!(
        super::low_entropy::reason(&proto, &proto.goals[0].kind)
            .is_some_and(|why| why.contains("A.b") && why.contains("8 bits"))
    );
}

#[test]
fn unrelated_narrow_draw_and_wide_source_keep_holds() {
    holds(&BASE.replace("Bytes<1>", "Bytes<32>"), "secrecy");
    let unrelated = BASE.replace(
        "secret b = random(Bytes<1>);",
        "secret tiny = random(Bytes<1>); secret b = random(Bytes<32>);",
    );
    holds(&unrelated, "secrecy");
}

#[test]
fn independent_parts_add_but_reuse_does_not() {
    let independent = BASE.replace(
        "secret b = random(Bytes<1>);",
        "secret left = random(Bytes<8>); secret right = random(Bytes<8>); secret b = left ++ right;",
    );
    holds(&independent, "secrecy");
    let repeated = BASE.replace(
        "secret b = random(Bytes<1>);",
        "secret left = random(Bytes<8>); secret b = left ++ left;",
    );
    unknown_with(&repeated, "secrecy", "A.left", "64 bits");
}

#[test]
fn state_and_knows_preserve_narrow_provenance() {
    let state = BASE.replace(
        "secret b = random(Bytes<1>);",
        "state secret b = random(Bytes<1>);",
    );
    let r = run_src(&state);
    assert!(
        matches!(verdict(&r, "secrecy"), Verdict::Unknown(why) if why.contains("persistent state"))
    );
    let proto = crate::inputs::saved_tree(&state).unwrap();
    assert!(
        super::low_entropy::reason(&proto, &proto.goals[0].kind)
            .is_some_and(|why| why.contains("A.b") && why.contains("8 bits"))
    );
    let knows = BASE
        .replace("role B { knows A.X; }", "role B { knows A.X; knows A.b; }")
        .replace("goal secrecy A.x;", "goal secrecy B.b;");
    unknown_with(&knows, "secrecy", "A.b", "8 bits");
}

#[test]
fn soundness_and_agreement_depend_on_the_short_key() {
    holds(
        include_str!("../../../../examples/goals/schnorr_fiat_shamir.mb"),
        "soundness",
    );
    holds(
        include_str!("../../../../examples/corpus/dh_mac_hash.mb"),
        "agreement Alice",
    );
    let src = include_str!("../../../../examples/goals/schnorr_fiat_shamir.mb").replace(
        "secret x = random(Scalar);",
        "secret b = random(Bytes<1>); secret x = hash_scalar(\"k\", b);",
    );
    let report = run_src(&src);
    assert!(
        matches!(verdict(&report, "soundness"), Verdict::Unknown(why) if why.contains("soundness declined"))
    );
    let proto = crate::inputs::saved_tree(&src).unwrap();
    assert!(
        super::low_entropy::reason(&proto, &proto.goals[1].kind)
            .is_some_and(|why| why.contains("Prover.b") && why.contains("8 bits"))
    );
    let agreement = include_str!("../../../../examples/corpus/dh_mac_hash.mb").replace(
        "secret a = random(Scalar);",
        "secret seed = random(Bytes<1>); secret a = hash_scalar(\"k\", seed);",
    );
    unknown_with(&agreement, "agreement Alice", "Alice.seed", "8 bits");
    unknown_with(&agreement, "agreement Bob", "Alice.seed", "8 bits");
}

#[test]
fn timed_healing_depends_on_the_short_fresh_value() {
    holds(
        include_str!("../../../../examples/timed/healing.mb"),
        "secrecy Alice.k_new",
    );
    let src = include_str!("../../../../examples/timed/healing.mb").replace(
        "let x2 = random(Scalar);",
        "let b = random(Bytes<1>); let x2 = hash_scalar(\"k\", b);",
    );
    unknown_with(&src, "secrecy Alice.k_new", "Alice.b", "8 bits");
}

#[test]
fn a_doubling_chain_is_resolved_once_per_binding() {
    let chain: String = (1..48)
        .map(|i| format!("secret x{i} = x{} + x{};", i - 1, i - 1))
        .collect();
    let src = format!(
        "protocol T {{ group G = Ristretto255 encoding ristretto255 hash sha256; role A {{ secret x0 = random(Scalar); {chain} }} role B {{}} step x {{ A {{ let R = x47 * G; }} A -> B: R; }} goal secrecy A.x47; }}"
    );
    let proto = crate::inputs::saved_tree(&src).unwrap();
    assert_eq!(
        super::low_entropy::reason(&proto, &proto.goals[0].kind),
        None
    );
}

#[test]
fn a_wide_draw_sent_in_the_clear_adds_no_entropy() {
    let src = r#"protocol T { group G = Ristretto255 encoding ristretto255 hash sha256; role A { secret b = random(Bytes<1>); } role B {} step x { A { let salt = random(Bytes<32>); secret k = hash("k", salt, b); let t = hash("t", k); } A -> B: salt; reveal A -> B: t; } goal secrecy A.k; }"#;
    unknown_with(src, "secrecy", "A.b", "8 bits");
    holds(&src.replace("Bytes<1>", "Bytes<32>"), "secrecy");
}

#[test]
fn field_arithmetic_with_a_wide_secret_does_not_hide_a_narrow_one() {
    let cancel = BASE.replace(
        "secret x = hash_scalar(\"k\", b);",
        "secret w = random(Scalar); secret t = w + hash_scalar(\"k\", b); secret x = t - w;",
    );
    unknown_with(&cancel, "secrecy", "A.b", "8 bits");
    let product = BASE.replace(
        "secret x = hash_scalar(\"k\", b);",
        "secret w = random(Scalar); secret t = w * hash_scalar(\"k\", b); secret x = t * inv(w);",
    );
    let proto = crate::inputs::saved_tree(&product).unwrap();
    assert!(
        super::low_entropy::reason(&proto, &proto.goals[0].kind)
            .is_some_and(|why| why.contains("A.b") && why.contains("8 bits"))
    );
}

#[test]
fn a_received_value_keeps_its_senders_narrow_provenance() {
    let masked = r#"protocol T { group G = Ristretto255 encoding ristretto255 hash sha256; role A { secret a = random(Scalar); public PA = a * G; knows B.PB; secret s = random(Bytes<1>); secret m = hash_scalar("m", s); } role B { secret b = random(Scalar); public PB = b * G; knows A.PA; } step x { A { let c = m + hash_scalar("k", a * PB); } reveal A -> B: c; B { secret v = c - hash_scalar("k", b * PA); let V = v * G; } B -> A: V; } goal secrecy B.v; }"#;
    unknown_with(masked, "secrecy", "A.s", "8 bits");
}

#[test]
fn revealing_more_of_a_draw_than_the_target_spans_still_counts() {
    let src = r#"protocol T { group G = Ristretto255 encoding ristretto255 hash sha256; role A { secret s = random(Bytes<32>); secret k = s[16..32]; } role B {} step x { A { secret lo = s[0..24]; } reveal A -> B: lo; } goal secrecy A.k; }"#;
    unknown_with(src, "secrecy", "A.s", "64 bits");
    holds(&src.replace("s[0..24]", "s[0..16]"), "secrecy");
}

#[test]
fn a_repeated_slice_of_two_draws_counts_once() {
    let src = r#"protocol T { group G = Ristretto255 encoding ristretto255 hash sha256; role A { secret l = random(Bytes<8>); secret r = random(Bytes<8>); secret w = l ++ r; secret k = w[0..8] ++ w[0..8]; } role B {} step x { A { let h = hash("h", k); } reveal A -> B: h; } goal secrecy A.k; }"#;
    unknown_with(src, "secrecy", "A.l", "64 bits");
    holds(&src.replace("w[0..8] ++ w[0..8]", "w"), "secrecy");
}

#[test]
fn a_decrypted_value_has_the_plaintexts_entropy_not_the_keys() {
    let src = r#"protocol T { aead E = chacha20_poly1305; psk p: E.Key shared A, B; role A {} role B {} step x { A { secret b = random(Bytes<1>); secret m = hash("m", b); nonce n = random(E.Nonce); let c = E.enc(p, n, "h", m); } A -> B: n; A -> B: c; B { secret m: Bytes = E.dec(p, n, "h", c); } } goal secrecy B.m; }"#;
    let proto = crate::inputs::saved_tree(src).unwrap();
    assert!(
        super::low_entropy::reason(&proto, &proto.goals[0].kind)
            .is_some_and(|why| why.contains("A.b") && why.contains("8 bits"))
    );
    let wide = crate::inputs::saved_tree(&src.replace("Bytes<1>", "Bytes<32>")).unwrap();
    assert_eq!(super::low_entropy::reason(&wide, &wide.goals[0].kind), None);
}

const ONE_BYTE_CHALLENGES: &str = r#"protocol T { group G = Ristretto255; role Alice {} role Bob { secret x = random(Scalar); } step answer { Bob { secret r = random(Scalar); let d1 = random(Bytes<1>); let d2 = random(Bytes<1>); let s1 = r + hash_scalar("c", d1) * x; let s2 = r + hash_scalar("c", d2) * x; } Bob -> Alice: d1; Bob -> Alice: d2; reveal Bob -> Alice: s1; reveal Bob -> Alice: s2; } threat { sessions Alice = 1, Bob = 1; network passive; } goal secrecy Bob.x; }"#;

fn run_seeded(src: &str, seed: u64) -> super::AttackReport {
    let mut master = [0_u8; 32];
    master[24..].copy_from_slice(&seed.to_be_bytes());
    let proto = crate::inputs::saved_tree(src).expect("parse");
    super::attack(
        &proto,
        &super::AttackOptions::default(),
        &mut crate::drbg::Sha256CtrDrbg::new(master),
    )
    .expect("attack")
}

fn unknown_at(src: &str, seed: u64, name: &str, width: &str) {
    let r = run_seeded(src, seed);
    assert!(
        matches!(verdict(&r, "secrecy Bob.x"), Verdict::Unknown(why) if why.contains(name) && why.contains(width)),
        "{:?}",
        r.results
    );
}

#[test]
fn equal_one_byte_challenges_under_a_shared_tape_are_not_holds() {
    let src = r#"protocol T { group G = Ristretto255; aead E = chacha20_poly1305; role Alice {} role Bob { secret x = random(Scalar); } step answer { Bob { let key = random(E.Key); nonce n1 = random(E.Nonce); nonce n2 = random(E.Nonce); secret r = random(Scalar); let d1 = random(Bytes<1>); let d2 = random(Bytes<1>); let c1 = E.enc(key, n1, "s", r + hash_scalar("c", d1) * x); let c2 = E.enc(key, n2, "s", r + hash_scalar("c", d2) * x); } reveal Bob -> Alice: key; Bob -> Alice: n1; Bob -> Alice: n2; Bob -> Alice: d1; Bob -> Alice: d2; reveal Bob -> Alice: c1; reveal Bob -> Alice: c2; } threat { sessions Alice = 1, Bob = 1; network active; } goal secrecy Bob.x; }"#;
    unknown_at(src, 171, "Bob.d1", "8 bits");
}

#[test]
fn equal_one_byte_challenges_on_a_passive_network_are_not_holds() {
    unknown_at(ONE_BYTE_CHALLENGES, 269, "Bob.d1", "8 bits");
}

#[test]
fn one_byte_slices_of_wide_draws_and_hashes_are_not_holds() {
    let draw = ONE_BYTE_CHALLENGES
        .replace("Bytes<1>", "Bytes<32>")
        .replace("hash_scalar(\"c\", d1)", "hash_scalar(\"c\", d1[0..1])")
        .replace("hash_scalar(\"c\", d2)", "hash_scalar(\"c\", d2[0..1])");
    unknown_at(&draw, 163, "Bob.d1", "8 bits");
    let hash = ONE_BYTE_CHALLENGES
        .replace(
            "let d1 = random(Bytes<1>);",
            "let e1 = random(Bytes<32>); let d1 = hash(\"h\", e1)[0..1];",
        )
        .replace(
            "let d2 = random(Bytes<1>);",
            "let e2 = random(Bytes<32>); let d2 = hash(\"h\", e2)[0..1];",
        );
    unknown_at(&hash, 449, "Bob.e1", "8 bits");
}

#[test]
fn an_aead_nonce_keeps_holds() {
    let r = run_seeded(
        include_str!("../../../../examples/primitives/psk_channel.mb"),
        1,
    );
    for goal in ["secrecy Client.m", "secrecy Client.k", "secrecy Server.m"] {
        assert!(
            matches!(verdict(&r, goal), Verdict::Holds(why) if why.contains("uniform and unguessable")),
            "{goal}: {:?}",
            r.results
        );
    }
}

const PADDED: &str = r#"protocol T { group G = Ristretto255; role Alice {} role Bob { secret x = random(Scalar); } step answer { Bob { secret r = random(Scalar); let d1 = random(Bytes<1>); let d2 = random(Bytes<1>); let w = random(Bytes<32>); let s1 = r + hash_scalar("c", d1 ++ w) * x; let s2 = r + hash_scalar("c", d2 ++ w) * x; } Bob -> Alice: d1; Bob -> Alice: d2; Bob -> Alice: w; reveal Bob -> Alice: s1; reveal Bob -> Alice: s2; } threat { sessions Alice = 1, Bob = 1; network passive; } goal secrecy Bob.x; }"#;

#[test]
fn one_byte_challenges_padded_with_a_shared_value_are_not_holds() {
    unknown_at(PADDED, 1057, "Bob.d1", "8 bits");
    let derived = PADDED.replace(
        "let w = random(Bytes<32>);",
        "let w0 = random(Bytes<32>); let w = hash(\"h\", w0);",
    );
    unknown_at(&derived, 1057, "Bob.d1", "8 bits");
}

#[test]
fn one_byte_challenges_padded_with_a_role_or_received_value_are_not_holds() {
    let role = PADDED
        .replace(
            "role Bob { secret x = random(Scalar); }",
            "role Bob { secret x = random(Scalar); secret w = random(Bytes<32>); }",
        )
        .replace(" let w = random(Bytes<32>);", "");
    unknown_at(&role, 601, "Bob.d1", "8 bits");
    let received = PADDED
        .replace(
            "step answer {",
            "step pad { Alice { let w = random(Bytes<32>); } Alice -> Bob: w; } step answer {",
        )
        .replace(" let w = random(Bytes<32>);", "")
        .replace(" Bob -> Alice: w;", "");
    unknown_at(&received, 601, "Bob.d1", "8 bits");
}

#[test]
fn a_one_byte_challenge_padded_with_a_role_value_is_not_holds_across_sessions() {
    let src = r#"protocol T { group G = Ristretto255; role Alice {} role Bob { secret x = random(Scalar); secret r = random(Scalar); secret w = random(Bytes<32>); } step answer { Bob { let d = random(Bytes<1>); let s = r + hash_scalar("c", d ++ w) * x; } Bob -> Alice: d; Bob -> Alice: w; reveal Bob -> Alice: s; } threat { sessions Alice = 2, Bob = 2; network passive; } goal secrecy Bob.x; }"#;
    unknown_at(src, 601, "Bob.d", "8 bits");
}
