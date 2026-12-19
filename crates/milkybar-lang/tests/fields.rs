//! Field types (WS16 M6): declarations and their primality proofs, the type rules, and the
//! interpreter's native field arithmetic. One fixture per diagnostic, L0423–L0427.

use milkybar_lang::{InterpOptions, Outcome, TrapKind, compile, run_tests, secrecy};

const FIELDS: &str = "
const P: u256 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
field Fe = P;
field Scalar = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256;
field Zq = 3329;
field K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fu256;
";

/// Run every test of `FIELDS + src` and return `(name, outcome)`.
fn run(src: &str) -> Vec<(String, Outcome)> {
    let src = format!("{FIELDS}{src}");
    let program = compile(&src).unwrap_or_else(|d| {
        let r: Vec<String> = d.iter().map(|d| d.render("<src>", &src)).collect();
        panic!("{}", r.join("\n"))
    });
    run_tests(&program, &InterpOptions::default())
        .into_iter()
        .map(|t| (t.name, t.outcome))
        .collect()
}

fn passes(src: &str) {
    for (name, outcome) in run(src) {
        assert!(matches!(outcome, Outcome::Ok { .. }), "{name}: {outcome:?}");
    }
}

/// `(code, message)` of every error for `FIELDS + src`.
fn errors(src: &str) -> Vec<(Option<&'static str>, String)> {
    let src = format!("{FIELDS}{src}");
    compile(&src)
        .expect_err("rejected")
        .into_iter()
        .map(|d| (d.code, d.message))
        .collect()
}

fn one_error(code: &str, src: &str) -> String {
    let e = errors(src);
    assert_eq!(e.len(), 1, "{src}: {e:?}");
    assert_eq!(e[0].0, Some(code), "{src}: {e:?}");
    e[0].1.clone()
}

#[test]
fn arithmetic_is_mod_m() {
    passes(
        "
test \"ring\" {
    let a: Fe = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEC;
    assert(a + 1 == 0);
    assert(0 - a == 1);
    assert(-a == 1);
    let z: Fe = 0;
    assert(-z == 0);
    assert(a * a == 1);
    let two: Fe = 2;
    assert(two * inv(two) == 1);
    assert(1 / two * 2 == 1);
    assert(to_u256(inv(two)) == (P + 1u256) >> 1u256);
    let q: Zq = 3328;
    assert(q * q == 1);
    assert(q + q == 3327);
    assert(to_u256(q / 2) == 1664u256);
}
test \"pow and roots\" {
    let z: Fe = 0;
    assert(pow(z, 0u256) == 1);
    let two: Fe = 2;
    assert(pow(two, 255u256) == 19);
    let i = pow(two, (P - 1u256) >> 2u256);
    assert(i * i == -1);
    let m1: Fe = -1;
    let r = sqrt(m1);
    assert(r.ok && r.v * r.v == m1 && to_u256(r.v) & 1u256 == 0u256);
    let n = sqrt(two);
    assert(!n.ok && n.v == 0);
    assert(sqrt(z).ok);
    let t = try_inv(z);
    assert(!t.ok && t.v == 0);
    let u: Checked<Fe> = try_inv(two);
    assert(u.ok && u.v * two == 1);
}
test \"conversions\" {
    let p = Fe::from_u256(P);
    assert(!p.ok && p.v == 0);
    let m = Fe::from_u256(P - 1u256);
    assert(m.ok && m.v == -1);
    assert(Fe::reduce(P + 5u256) == 5);
    assert(Fe::reduce(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu256) == 37);
    assert(Fe::reduce_wide(0u256, 1u256) == 38);
    assert(Scalar::reduce_wide(3u256, 0u256) == 3);
    let b: [u8; 32] = to_le_bytes(Fe::reduce(0x0102u256));
    assert(b[0] == 2u8 && b[1] == 1u8 && b[31] == 0u8);
    let c: [u8; 32] = to_be_bytes(Fe::reduce(0x0102u256));
    assert(c[31] == 2u8 && c[30] == 1u8);
    assert(Fe::from_le_bytes(b).v == 0x0102 && Fe::from_be_bytes(c).ok);
    let k: [u8; 2] = to_le_bytes(Zq::reduce(3328u256));
    assert(k[0] == 0x00u8 && k[1] == 0x0Du8);
    let big: [u8; 2] = [0x01u8, 0x0Du8];
    assert(!Zq::from_le_bytes(big).ok);
    // Non-canonical encodings are rejected: P itself, little-endian.
    let mut e = [0xFFu8; 32];
    e[0] = 0xEDu8;
    e[31] = 0x7Fu8;
    assert(!Fe::from_le_bytes(e).ok);
    let w = [0xFFu8; 64];
    assert(Fe::reduce_le_bytes(w) == Fe::reduce_wide(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu256, 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFu256));
    let mut v = [0u8; 4];
    v[0] = 1u8;
    assert(Zq::reduce_be_bytes(v) == Zq::reduce(0x01000000u256));
    assert(Zq::reduce_le_bytes(v) == 1);
}
test \"select\" {
    let a: Fe = 5;
    assert(select(true, a, 7) == 5 && select(false, a, 7) == 7);
    assert(select(false, 1u8, 2u8) == 2u8 && select(true, 1, 2u8) == 1u8);
}
test \"secp256k1\" {
    let x: K1 = 7;
    let y = sqrt(x * x * x + 7);
    assert(!y.ok || y.v * y.v == x * x * x + 7);
    assert(inv(x) * x == 1);
}
",
    );
}

const C: &str = "const C: Fe = 3; const D: Fe = -C * 2 + 1; const E: Fe = D / 5;";

#[test]
fn constants_fold_mod_m() {
    passes(&format!(
        "{C}\ntest \"c\" {{ assert(D == -5); assert(E * 5 == D); assert(C == 3); }}"
    ));
}

#[test]
fn zero_divisors_trap() {
    let out = run("
fn d(a: Fe, b: Fe) -> Fe { return a / b; }
fn i(a: Fe) -> Fe { return inv(a); }
test \"div\" { let z: Fe = 0; let x = d(1, z); }
test \"inv\" { let z: Fe = 0; let x = i(z); }
");
    for (name, outcome) in out {
        assert!(
            matches!(
                outcome,
                Outcome::Trap {
                    kind: TrapKind::DivisionByZero,
                    ..
                }
            ),
            "{name}: {outcome:?}"
        );
    }
}

#[test]
fn moduli_below_2_64_are_proven() {
    for m in ["3", "7", "3329", "8380417", "18446744073709551557"] {
        compile(&format!("field F = {m}u64;")).unwrap_or_else(|e| panic!("{m}: {e:?}"));
    }
}

/// Certificates for primes off the built-in list (generated offline, checked here).
#[test]
fn certificates_prove_primes_above_2_64() {
    let ok = [
        // BLS12-381 scalar order.
        "field R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256 by {
            2^32: 5, 3: 2, 11: 2, 19: 2, 10177: 2, 125527: 2, 859267: 2, 906349^2: 2,
        };",
        // BN254 scalar order.
        "field R = 0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001u256 by {
            2^28: 5, 3^2: 3, 13: 5, 29: 2, 983: 2, 11003: 2, 237073: 2, 405928799: 2,
            1670836401704629: 2,
        };",
        // BN254 base field: one factor above 2^64, with its own certificate.
        "const Q: u256 = 0x2775dec4d2fd445d02a32aa0f59b66aa11u256;
        field P = 0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47u256 by {
            2: 3, 3^2: 3, 13: 2, 29: 2, 67: 2, 229: 2, 311: 2, 983: 2, 11003: 2, 405928799: 2,
            11465965001: 2,
            Q: 2 by { 2^4: 17, 3: 2, 7: 2, 11: 2, 1853641: 2, 4562087: 2, 173171039: 2 },
        };",
        // P-256's field prime: on the list, and also certified, two levels deep.
        "field P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffu256 by {
            2: 3, 3: 2, 5^2: 2, 17: 2, 257: 2, 641: 2, 1531: 2, 65537: 2, 490463: 2, 6700417: 2,
            0x926d1276e41fae13fdda5f78edb7802a76951509u256: 2 by {
                2^3: 7, 3^3: 2, 5: 2,
                0x22b559b5c816ae00f2378e18df38c5410ed597u256: 2 by {
                    2: 3, 3^2: 2, 2411: 2, 34282281433: 2, 11290956913871: 2,
                },
            },
        };",
    ];
    for src in ok {
        compile(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
    }
}

#[test]
fn l0423_fields_do_not_mix() {
    let m = one_error("L0423", "fn f(a: Fe) -> Fe { return a * 2u256; }");
    assert_eq!(m, "mismatched types: `Fe` and `u256`");
    one_error("L0423", "fn f(a: Fe, b: Scalar) -> Fe { return a + b; }");
    one_error("L0423", "fn f(a: Fe) -> u256 { return a; }");
    one_error("L0423", "fn f(a: u256) -> Fe { return a; }");
    one_error("L0423", "fn f(a: Fe) -> bool { return a == 1u256; }");
    one_error("L0423", "const X: Fe = 1u256;");
    one_error(
        "L0423",
        "fn f(a: Scalar) -> Fe { return select(true, a, a); }",
    );
}

#[test]
fn l0424_operators_fields_do_not_have() {
    for body in [
        "a < b",
        "a % b",
        "a & b",
        "a ^ b",
        "a << 1u8",
        "a +% b",
        "a -% b",
        "a *% b",
        "~a",
        "a as u256",
    ] {
        let ty = if body == "a < b" {
            "bool"
        } else if body == "a as u256" {
            "u256"
        } else {
            "Fe"
        };
        let m = one_error(
            "L0424",
            &format!("fn f(a: Fe, b: Fe) -> {ty} {{ return {body}; }}"),
        );
        assert!(m.contains("not defined on field types"), "{body}: {m}");
    }
    one_error("L0424", "fn f(a: u256) -> Fe { return a as Fe; }");
}

#[test]
fn l0425_literals_are_canonical() {
    let m = one_error(
        "L0425",
        "fn f() -> Scalar { return 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EE; }",
    );
    assert!(m.contains("not below the modulus of `Scalar`"), "{m}");
    one_error("L0425", "const X: Zq = 3329;");
    one_error("L0425", "fn f(a: Zq) -> bool { return a == 3329; }");
}

#[test]
fn l0426_invalid_declarations() {
    let cases = [
        ("field F = x;", "constant integer expression"),
        ("field F = 3328;", "odd and at least 3"),
        ("field F = 1;", "odd and at least 3"),
        ("field F = 3327;", "not proven prime"),
        ("field F = 3215031751u64;", "not proven prime"),
        // 2^255 - 19 + 2 is composite (divisible by 3).
        (
            "field F = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFu256;",
            "not proven prime",
        ),
        // The BLS12-381 scalar order is prime, but needs a certificate.
        (
            "field F = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256;",
            "not proven prime",
        ),
        ("field F = 3329 by { 2^4: 3 };", "not proven prime"),
        ("field F = 3329 by { 2^8: 1 };", "not proven prime"),
        ("field F = 3329 by { 2^8: x };", "certificate entry"),
    ];
    for (src, want) in cases {
        let e = compile(src).expect_err(src);
        assert_eq!(e.len(), 1, "{src}: {e:?}");
        assert_eq!(e[0].code, Some("L0426"), "{src}");
        assert!(e[0].message.contains(want), "{src}: {}", e[0].message);
    }
    let notes = |src: &str| -> String {
        let e = compile(src).expect_err(src);
        e[0].notes
            .iter()
            .map(|n| n.0.clone())
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(notes("field F = 3215031751u64;").contains("Miller-Rabin witness"));
    assert!(
        notes("field F = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256;")
            .contains("no certificate")
    );
    assert!(notes("field F = 3329 by { 2^4: 3 };").contains("square root"));
}

#[test]
fn l0427_secret_zero_tests() {
    let warnings = |body: &str| -> Vec<&'static str> {
        let src = format!("{FIELDS}fn f(k: secret Fe, p: Fe) -> secret Fe {{ {body} }}");
        let program = compile(&src).unwrap();
        secrecy::check(&program)
            .iter()
            .filter_map(|d| d.code)
            .collect()
    };
    assert_eq!(warnings("return p / k;"), ["L0427"]);
    assert_eq!(warnings("return inv(k);"), ["L0427"]);
    // Every other field operation is constant time, and a secret dividend is fine.
    assert_eq!(
        warnings(
            "let t = try_inv(k); let s = sqrt(k); return k / p + k * k - pow(k, 3u256) + select(t.ok, k, s.v) + -k;"
        ),
        Vec::<&str>::new()
    );
}

#[test]
fn built_in_names_are_reserved() {
    for name in ["inv", "select", "pow", "to_u256"] {
        let e = compile(&format!("fn {name}() -> u8 {{ return 1u8; }}")).expect_err(name);
        assert!(e[0].message.contains("built-in"), "{name}");
    }
    let e = errors("fn f() -> Fe { return Fe::nope(1u256); }");
    assert_eq!(e[0].1, "no built-in `nope` on field `Fe`");
}
