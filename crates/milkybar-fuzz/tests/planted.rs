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
            "mb_scalar_decode(",
            "mbx_lax_scalar(",
            "fn mbx_lax_scalar(b: bytes) -> FRes {\n    return FRes { ok: true, v: rist_le(b) % L };\n}\n",
        )
    });
    let classes = [Class::Malleability, Class::Divergence];
    assert!(found(&r, &classes, "respond.s"), "{r:#?}");
}

#[test]
fn a_decode_without_point_validation() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_lax_point(b: bytes) -> ERes {
    let s = rist_abs(rist_le(b) % P);
    let ss = fe_mul(s, s);
    let u1 = fe_sub(1u256, ss);
    let u2 = fe_add(1u256, ss);
    let u2_sqr = fe_mul(u2, u2);
    let v = fe_sub(fe_sub(0u256, fe_mul(D, fe_mul(u1, u1))), u2_sqr);
    let inv = rist_sqrt_ratio(1u256, fe_mul(v, u2_sqr));
    let den_x = fe_mul(inv.v, u2);
    let x = rist_abs(fe_mul(fe_add(s, s), den_x));
    let y = fe_mul(u1, fe_mul(fe_mul(inv.v, den_x), v));
    return ERes { ok: true, p: EPoint { x: x, y: y, z: 1u256, t: fe_mul(x, y) } };
}
";
        reroute(
            g,
            "mbg_decode(mbg_wire_bytes(",
            "mbx_lax_point(mbg_wire_bytes(",
            def,
        )
    });
    let classes = [Class::Malleability, Class::Divergence];
    assert!(found(&r, &classes, "commit.R"), "{r:#?}");
}

#[test]
fn an_array_indexed_by_an_attacker_byte() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_indexed_scalar(b: bytes) -> FRes {
    let lut: [u8; 17] = [0u8; 17];
    if lut[b[31u64] as u64] != 0u8 {
        return fres_bad();
    }
    return mb_scalar_decode(b);
}
";
        reroute(
            g,
            "mb_scalar_decode(mb_bytes32(",
            "mbx_indexed_scalar(mb_bytes32(",
            def,
        )
    });
    assert!(found(&r, &[Class::Crash], "respond.s"), "{r:#?}");
}

#[test]
fn a_loop_bounded_by_an_attacker_byte() {
    let r = fuzz(SCHNORR, "Verifier", BUDGET, |g| {
        let def = "
fn mbx_slow_scalar(b: bytes) -> FRes {
    let mut acc = 0u64;
    for i in 0..(b[31u64] as u64) * 4000u64 {
        acc = acc + i;
    }
    return mb_scalar_decode(b);
}
";
        reroute(
            g,
            "mb_scalar_decode(mb_bytes32(",
            "mbx_slow_scalar(mb_bytes32(",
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
