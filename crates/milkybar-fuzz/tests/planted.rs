#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_fuzz::{Class, Config, Fuzzer, Report};
use milkybar_lang::module::std_file;
use milkybar_vm::Profile;
use replay::{Frontend, Root, load};

const SCHNORR: &str = include_str!("../../../examples/schnorr.mb");
const FIAT_SHAMIR: &str = include_str!("../../../examples/corpus/schnorr_fiat_shamir.mb");
const BUDGET: usize = 120;
const GROUP: &str = "std/groups/ristretto255.mb";

/// Changes the text of the group library that a role is compiled with.
type Fault = fn(&mut String);

const NO_FAULT: Fault = |_| {};

fn fuzz(src: &str, role: &str, n: usize, fault: Fault) -> Report {
    let profile = Profile::default_profile();
    let program = load(src, |path| {
        let mut text = std_file(path)?;
        if path == GROUP {
            fault(&mut text);
        }
        Some(text)
    });
    let root = Root::unified(program.unwrap()).unwrap();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let config = Config::new(role, 7);
    let f = Fuzzer::new(root.protocol(), &g, &artifacts, profile, config).unwrap();
    f.fuzz(n)
}

const LE: &str = "
fn mbx_le(b: bytes) -> u256 {
    let mut v: u256 = 0u256;
    for i in 0..32u64 {
        v = v | ((b[i] as u256) << (8u64 * i));
    }
    return v;
}
";

fn replace(text: &mut String, from: &str, to: &str, def: &str) {
    assert!(text.contains(from));
    *text = text.replace(from, to) + def;
}

const DECODE_SCALAR: &str = "fn decode_scalar(b: [u8; 32]) -> DecodedScalar {\n";

fn before_the_scalar_check(library: &mut String, statements: &str) {
    let with_statements = format!("{DECODE_SCALAR}{statements}");
    replace(library, DECODE_SCALAR, &with_statements, "");
}

fn found(r: &Report, classes: &[Class], field: &str) -> bool {
    r.findings
        .iter()
        .any(|f| classes.contains(&f.class) && f.summary.contains(field))
}

#[test]
fn a_decode_without_the_canonical_scalar_check() {
    let fault: Fault = |library| {
        before_the_scalar_check(
            library,
            "    return DecodedScalar { ok: true, v: Scalar::reduce(ed::from_le32(b)) };\n}\n
fn mbx_checked_scalar(b: [u8; 32]) -> DecodedScalar {\n",
        );
    };
    let classes = [Class::Malleability, Class::Divergence];
    let r = fuzz(SCHNORR, "Verifier", BUDGET, fault);
    assert!(found(&r, &classes, "respond.s"), "{r:#?}");
}

const LAX_POINT: &str = "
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

#[test]
fn a_decode_without_point_validation() {
    let fault: Fault = |library| {
        replace(
            library,
            "g::mbg_decode(g::mbg_wire_bytes(",
            "mbx_lax_point(g::mbg_wire_bytes(",
            &(LAX_POINT.to_string() + LE),
        );
    };
    let classes = [Class::Malleability, Class::Divergence];
    let r = fuzz(SCHNORR, "Verifier", BUDGET, fault);
    assert!(found(&r, &classes, "commit.R"), "{r:#?}");
}

#[test]
fn an_array_indexed_by_an_attacker_byte() {
    let fault: Fault = |library| {
        before_the_scalar_check(
            library,
            "    let lut: [u8; 17] = [0u8; 17];
    if lut[b[31u64] as u64] != 0u8 {
        return DecodedScalar { ok: false, v: 0 };
    }
",
        );
    };
    let r = fuzz(SCHNORR, "Verifier", BUDGET, fault);
    assert!(found(&r, &[Class::Crash], "respond.s"), "{r:#?}");
}

#[test]
fn a_loop_bounded_by_an_attacker_byte() {
    let fault: Fault = |library| {
        before_the_scalar_check(
            library,
            "    let mut acc = 0u64;
    for i in 0..(b[31u64] as u64) * 4000u64 {
        acc = acc + i;
    }
",
        );
    };
    let r = fuzz(SCHNORR, "Verifier", BUDGET, fault);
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
            A -> B: u; A -> B: v;
        }
        verify B {
            assert b * u == b * X;
            assert b * v == b * X + b * G;
        }
    }";
    let r = fuzz(src, "B", BUDGET, NO_FAULT);
    let check = "which secret-dependent check failed";
    assert!(found(&r, &[Class::Timing], check), "{r:#?}");
}

#[test]
fn honest_verifiers_give_no_finding() {
    for (src, role) in [
        (SCHNORR, "Verifier"),
        (SCHNORR, "Prover"),
        (FIAT_SHAMIR, "Verifier"),
    ] {
        let r = fuzz(src, role, BUDGET, NO_FAULT);
        assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
        assert_eq!(r.cases, BUDGET);
    }
}

#[test]
fn a_run_is_a_function_of_its_seed() {
    let root = Frontend::Unified.read(SCHNORR).unwrap();
    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile).unwrap();
    let new = |seed| {
        let config = Config::new("Verifier", seed);
        Fuzzer::new(root.protocol(), &g, &artifacts, profile.clone(), config).unwrap()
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
