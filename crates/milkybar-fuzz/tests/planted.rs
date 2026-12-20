//! Bugs planted in test-only generated source are each found within a fixed budget; the honest
//! Schnorr and Fiat-Shamir verifiers give no finding; a run is a function of its seed.

use milkybar_fuzz::{Class, Config, Fuzzer, Report};
use milkybar_proto::{Generated, artifact};
use milkybar_vm::Profile;

const SCHNORR: &str = include_str!("../../../examples/schnorr.mb");
const FIAT_SHAMIR: &str = include_str!("../../../examples/corpus/schnorr_fiat_shamir.mb");
const BUDGET: usize = 120;

/// Fuzz `role` of `src` for `n` cases after `plant` edits the generated code. A plant must keep
/// every line where it is: rejections map to protocol asserts by line.
fn fuzz(src: &str, role: &str, n: usize, plant: impl Fn(&mut Generated)) -> Report {
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let mut g = milkybar_proto::generate(&proto).unwrap();
    let lines = g.source.lines().count();
    plant(&mut g);
    assert_eq!(g.source.lines().take(lines).count(), lines);
    let profile = Profile::default_profile();
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let f = Fuzzer::new(&proto, &g, &artifacts, profile, Config::new(role, 7)).unwrap();
    f.fuzz(n)
}

/// The little-endian value of `b[0..32]`, for the planted decoders (`ristretto255.mb`'s
/// `rist_le` is private).
const LE: &str = "
fn mbx_le(b: bytes) -> u256 {
    let mut v: u256 = 0u256;
    for i in 0..32u64 {
        v = v | ((b[i] as u256) << (8u64 * i));
    }
    return v;
}
";

/// Route every call of `from(` in the generated entries to `to(`, defined after them.
fn reroute(g: &mut Generated, from: &str, to: &str, def: &str) {
    assert!(g.source.contains(from));
    g.source = g.source.replace(from, to) + def;
}

fn found(r: &Report, classes: &[Class], field: &str) -> bool {
    r.findings
        .iter()
        .any(|f| classes.contains(&f.class) && f.summary.contains(field))
}

#[test]
fn a_decode_without_the_canonical_scalar_check() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        reroute(
            g,
            "g::mb_scalar_decode(",
            "mbx_lax_scalar(",
            &format!(
                "fn mbx_lax_scalar(b: bytes) -> ed::FRes {{\n    return ed::FRes {{ ok: true, v: mbx_le(b) % ed::L }};\n}}\n{LE}"
            ),
        )
    });
    let classes = [Class::Malleability, Class::Divergence];
    assert!(found(&r, &classes, "respond.s"), "{r:#?}");
}

#[test]
fn a_decode_without_point_validation() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_lax_point(b: bytes) -> ed::ERes {
    let s = mbx_abs(mbx_le(b) % ed::P);
    let ss = ed::fe_mul(s, s);
    let u1 = ed::fe_sub(1u256, ss);
    let u2 = ed::fe_add(1u256, ss);
    let u2_sqr = ed::fe_mul(u2, u2);
    let v = ed::fe_sub(ed::fe_sub(0u256, ed::fe_mul(ed::D, ed::fe_mul(u1, u1))), u2_sqr);
    let inv = rist::rist_sqrt_ratio(1u256, ed::fe_mul(v, u2_sqr));
    let den_x = ed::fe_mul(inv.v, u2);
    let x = mbx_abs(ed::fe_mul(ed::fe_add(s, s), den_x));
    let y = ed::fe_mul(u1, ed::fe_mul(ed::fe_mul(inv.v, den_x), v));
    return ed::ERes { ok: true, p: ed::EPoint { x: x, y: y, z: 1u256, t: ed::fe_mul(x, y) } };
}

fn mbx_abs(x: u256) -> u256 {
    return ed::ct_select(0u256 -% (x & 1u256), ed::fe_sub(0u256, x), x);
}
";
        g.imports = g
            .imports
            .replacen('\n', "\nimport \"std/ristretto255.mb\" as rist;\n", 1);
        reroute(
            g,
            "g::mbg_decode(g::mbg_wire_bytes(",
            "mbx_lax_point(g::mbg_wire_bytes(",
            &(def.to_string() + LE),
        )
    });
    let classes = [Class::Malleability, Class::Divergence];
    assert!(found(&r, &classes, "commit.R"), "{r:#?}");
}

#[test]
fn an_array_indexed_by_an_attacker_byte() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_indexed_scalar(b: bytes) -> ed::FRes {
    let lut: [u8; 17] = [0u8; 17];
    if lut[b[31u64] as u64] != 0u8 {
        return ed::fres_bad();
    }
    return g::mb_scalar_decode(b);
}
";
        reroute(
            g,
            "g::mb_scalar_decode(wire::mb_bytes32(",
            "mbx_indexed_scalar(wire::mb_bytes32(",
            def,
        )
    });
    assert!(found(&r, &[Class::Crash], "respond.s"), "{r:#?}");
}

#[test]
fn a_loop_bounded_by_an_attacker_byte() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_slow_scalar(b: bytes) -> ed::FRes {
    let mut acc = 0u64;
    for i in 0..(b[31u64] as u64) * 4000u64 {
        acc = acc + i;
    }
    return g::mb_scalar_decode(b);
}
";
        reroute(
            g,
            "g::mb_scalar_decode(wire::mb_bytes32(",
            "mbx_slow_scalar(wire::mb_bytes32(",
            def,
        )
    });
    assert!(found(&r, &[Class::Exhaustion], "respond.s"), "{r:#?}");
}

#[test]
fn rejection_gas_tells_which_secret_check_failed() {
    let src = "protocol Timing {
        group G = Ristretto255;
        role A { secret a = random(Scalar); public X = a * G; }
        role B { knows A.X; secret b = random(Scalar); }
        step s {
            A { let u = a * G; let v = u + G; }
            A -> B: u, v;
        }
        verify B {
            assert b * u == b * X;
            assert b * v == b * X + b * G;
        }
    }";
    let r = fuzz(src, "B", BUDGET, |_| {});
    let timing: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.class == Class::Timing)
        .collect();
    assert!(
        timing
            .iter()
            .any(|f| f.summary.contains("which secret-dependent check failed")),
        "{r:#?}"
    );
}

#[test]
fn honest_verifiers_give_no_finding() {
    for (src, role) in [
        (SCHNORR, "Verifier"),
        (SCHNORR, "Prover"),
        (FIAT_SHAMIR, "Verifier"),
    ] {
        let r = fuzz(src, role, BUDGET, |_| {});
        assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
        assert_eq!(r.cases, BUDGET);
    }
}

#[test]
fn a_run_is_a_function_of_its_seed() {
    let proto = milkybar_core::parser::parse_str(SCHNORR).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let profile = Profile::default_profile();
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let new = |seed| {
        let config = Config::new("Verifier", seed);
        Fuzzer::new(&proto, &g, &artifacts, profile.clone(), config).unwrap()
    };
    let (a, b, c) = (new(1), new(1), new(2));
    assert_eq!(a.cases(BUDGET), b.cases(BUDGET));
    assert_ne!(a.cases(BUDGET), c.cases(BUDGET));
    let outcomes = |f: &Fuzzer| {
        let cases = f.cases(40);
        let trials = f.trials(&cases);
        trials
            .iter()
            .map(|t| (t.accepted, t.reference, t.verdict.is_some(), t.rejection))
            .collect::<Vec<_>>()
    };
    assert_eq!(outcomes(&a), outcomes(&b));
}
