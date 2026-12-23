#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use milkybar_fuzz::{Class, Config, Fuzzer, Report};
use milkybar_lang::module::std_file;
use milkybar_proto::{Generated, artifact};
use milkybar_vm::Profile;
use replay::{Frontend, Root, load, on_both};

const SCHNORR: &str = include_str!("../../../examples/schnorr.mb");
const FIAT_SHAMIR: &str = include_str!("../../../examples/corpus/schnorr_fiat_shamir.mb");
const BUDGET: usize = 120;
const GROUP: &str = "std/groups/ristretto255.mb";

/// One fault for both frontends: in the generated text, and in the group library that a unified
/// role is compiled with.
struct Fault {
    in_text: fn(&mut Generated),
    in_library: fn(&mut String),
}

const NO_FAULT: Fault = Fault {
    in_text: |_| {},
    in_library: |_| {},
};

fn fuzz(src: &str, role: &str, n: usize, fault: &Fault) -> [Report; 2] {
    [Frontend::Legacy, Frontend::Unified].map(|frontend| {
        let profile = Profile::default_profile();
        let (root, g, artifacts) = match frontend {
            Frontend::Legacy => {
                let root = frontend.read(src).unwrap();
                let mut g = milkybar_proto::generate(root.protocol()).unwrap();
                let lines = g.source.lines().count();
                (fault.in_text)(&mut g);
                assert_eq!(g.source.lines().take(lines).count(), lines);
                let artifacts = artifact::lower(&g, &profile).unwrap();
                (root, g, artifacts)
            }
            Frontend::Unified => {
                let program = load(src, |path| {
                    let mut text = std_file(path)?;
                    if path == GROUP {
                        (fault.in_library)(&mut text);
                    }
                    Some(text)
                });
                let root = Root::unified(program.unwrap()).unwrap();
                let (g, artifacts) = root.lower(&profile).unwrap();
                (root, g, artifacts)
            }
        };
        let config = Config::new(role, 7);
        let f = Fuzzer::new(root.protocol(), &g, &artifacts, profile, config).unwrap();
        let report = f.fuzz(n);
        println!("PROBE {frontend:?} {} of {}", report.accepted, report.cases);
        for finding in &report.findings {
            println!("PROBE {frontend:?} {:?} {} cases: {}", finding.class, finding.cases.len(), finding.summary);
        }
        report
    })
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

fn reroute(g: &mut Generated, from: &str, to: &str, def: &str) {
    replace(&mut g.source, from, to, def);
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
    let fault = Fault {
        in_text: |g| {
            reroute(
                g,
                "g::mb_scalar_decode(",
                "mbx_lax_scalar(",
                &format!(
                    "fn mbx_lax_scalar(b: bytes) -> ed::FRes {{\n    return ed::FRes {{ ok: true, v: mbx_le(b) % ed::L }};\n}}\n{LE}"
                ),
            );
        },
        in_library: |library| {
            before_the_scalar_check(
                library,
                "    return DecodedScalar { ok: true, v: Scalar::reduce(ed::from_le32(b)) };\n}\n
fn mbx_checked_scalar(b: [u8; 32]) -> DecodedScalar {\n",
            );
        },
    };
    let classes = [Class::Malleability, Class::Divergence];
    for r in fuzz(SCHNORR, "Verifier", BUDGET, &fault) {
        assert!(found(&r, &classes, "respond.s"), "{r:#?}");
    }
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
    let fault = Fault {
        in_text: |g| {
            g.imports = g
                .imports
                .replacen('\n', "\nimport \"std/ristretto255.mb\" as rist;\n", 1);
            reroute(
                g,
                "g::mbg_decode(g::mbg_wire_bytes(",
                "mbx_lax_point(g::mbg_wire_bytes(",
                &(LAX_POINT.to_string() + LE),
            );
        },
        in_library: |library| {
            replace(
                library,
                "g::mbg_decode(g::mbg_wire_bytes(",
                "mbx_lax_point(g::mbg_wire_bytes(",
                &(LAX_POINT.to_string() + LE),
            );
        },
    };
    let classes = [Class::Malleability, Class::Divergence];
    for r in fuzz(SCHNORR, "Verifier", BUDGET, &fault) {
        assert!(found(&r, &classes, "commit.R"), "{r:#?}");
    }
}

#[test]
fn an_array_indexed_by_an_attacker_byte() {
    let fault = Fault {
        in_text: |g| {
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
            );
        },
        in_library: |library| {
            before_the_scalar_check(
                library,
                "    let lut: [u8; 17] = [0u8; 17];
    if lut[b[31u64] as u64] != 0u8 {
        return DecodedScalar { ok: false, v: 0 };
    }
",
            );
        },
    };
    for r in fuzz(SCHNORR, "Verifier", BUDGET, &fault) {
        assert!(found(&r, &[Class::Crash], "respond.s"), "{r:#?}");
    }
}

#[test]
fn a_loop_bounded_by_an_attacker_byte() {
    let fault = Fault {
        in_text: |g| {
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
            );
        },
        in_library: |library| {
            before_the_scalar_check(
                library,
                "    let mut acc = 0u64;
    for i in 0..(b[31u64] as u64) * 4000u64 {
        acc = acc + i;
    }
",
            );
        },
    };
    for r in fuzz(SCHNORR, "Verifier", BUDGET, &fault) {
        assert!(found(&r, &[Class::Exhaustion], "respond.s"), "{r:#?}");
    }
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
    for r in fuzz(src, "B", BUDGET, &NO_FAULT) {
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
}

#[test]
fn honest_verifiers_give_no_finding() {
    for (src, role) in [
        (SCHNORR, "Verifier"),
        (SCHNORR, "Prover"),
        (FIAT_SHAMIR, "Verifier"),
    ] {
        for r in fuzz(src, role, BUDGET, &NO_FAULT) {
            assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
            assert_eq!(r.cases, BUDGET);
        }
    }
}

#[test]
fn a_run_is_a_function_of_its_seed() {
    on_both(|frontend| {
        let root = frontend.read(SCHNORR).unwrap();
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
    });
}
