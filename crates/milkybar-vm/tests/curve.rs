//! `vm-isa-2` curve precompiles: the pinned formulas against an affine group
//! law built from the field ops, the group ops' validation and status rules on
//! both shapes, and through the VM the operand layout, gas, events, aliasing and
//! constant-time event streams.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::gas::*;
use milkybar_vm::opcode::*;
use milkybar_vm::precompile::{self, *};
use milkybar_vm::{Event, Isa, Outcome, Profile, RejectReason, TraceDigest, TraceRecorder, U256};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

fn n(v: u64) -> U256 {
    U256::from_u64(v)
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn word(&mut self) -> U256 {
        U256(std::array::from_fn(|_| {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }))
    }
}

/// Arithmetic modulo `p` through the field precompiles.
#[derive(Clone, Copy)]
struct Fp {
    p: U256,
    /// A non-residue, for `F_SQRT`.
    z: U256,
}

impl Fp {
    fn op(&self, op: u8, args: &[U256]) -> (U256, bool) {
        let words: Vec<U256> = args.iter().copied().chain([self.p]).collect();
        run(op, &words)
    }
    fn add(&self, a: U256, b: U256) -> U256 {
        self.op(F_ADD, &[a, b]).0
    }
    fn sub(&self, a: U256, b: U256) -> U256 {
        self.op(F_SUB, &[a, b]).0
    }
    fn mul(&self, a: U256, b: U256) -> U256 {
        self.op(F_MUL, &[a, b]).0
    }
    fn neg(&self, a: U256) -> U256 {
        self.op(F_NEG, &[a]).0
    }
    fn inv(&self, a: U256) -> U256 {
        let (r, ok) = self.op(F_INV, &[a]);
        assert!(ok, "inverse of {a:?}");
        r
    }
    fn sqrt(&self, a: U256) -> Option<U256> {
        let (r, ok) = self.op(F_SQRT, &[a, self.z]);
        ok.then_some(r)
    }
    fn rand(&self, rng: &mut Rng) -> U256 {
        rng.word().div_rem(self.p).1
    }
    fn nonzero(&self, rng: &mut Rng) -> U256 {
        loop {
            let x = self.rand(rng);
            if !x.is_zero() {
                return x;
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Curve {
    shape: Shape,
    f: Fp,
    a: U256,
    b: U256,
}

/// An affine point; `None` is the Weierstrass point at infinity.
type Aff = Option<(U256, U256)>;

impl Curve {
    fn mode(&self) -> u8 {
        match self.shape {
            Shape::Weierstrass => SW_256,
            Shape::Edwards => TE_256,
        }
    }
    fn desc(&self) -> [U256; 3] {
        [self.f.p, self.a, self.b]
    }

    /// `op` on points given as coordinate lists, through `run_op`.
    fn run(&self, op: u8, points: &[&[U256]]) -> (Vec<U256>, bool) {
        let words: Vec<U256> = points
            .iter()
            .flat_map(|p| p.iter().copied())
            .chain(self.desc())
            .collect();
        let (out, ok) = run_op(op, self.mode(), &words);
        let slots = operands(op, self.mode()).unwrap().output;
        assert!(out[slots..].iter().all(U256::is_zero));
        (out[..slots].to_vec(), ok)
    }

    fn identity(&self) -> Aff {
        match self.shape {
            Shape::Weierstrass => None,
            Shape::Edwards => Some((U256::ZERO, U256::ONE)),
        }
    }

    /// A random point: a random `x` (Weierstrass) or `y` (Edwards) until the
    /// curve equation has a root.
    fn point(&self, rng: &mut Rng) -> Aff {
        let f = self.f;
        loop {
            let t = f.rand(rng);
            let found = match self.shape {
                Shape::Weierstrass => {
                    let rhs = f.add(f.add(f.mul(f.mul(t, t), t), f.mul(self.a, t)), self.b);
                    f.sqrt(rhs).map(|y| (t, y))
                }
                Shape::Edwards => {
                    // x^2 = (1 - y^2) / (a - d y^2).
                    let yy = f.mul(t, t);
                    let den = f.sub(self.a, f.mul(self.b, yy));
                    if den.is_zero() {
                        continue;
                    }
                    f.sqrt(f.mul(f.sub(U256::ONE, yy), f.inv(den)))
                        .map(|x| (x, t))
                }
            };
            if let Some((x, y)) = found {
                let y = if rng.word().0[0] & 1 == 1 {
                    f.neg(y)
                } else {
                    y
                };
                return Some((x, y));
            }
        }
    }

    /// Projective coordinates of `p` scaled by a random non-zero `l`.
    fn proj(&self, p: Aff, rng: &mut Rng) -> Vec<U256> {
        let f = self.f;
        let l = f.nonzero(rng);
        match (self.shape, p) {
            (Shape::Weierstrass, None) => vec![U256::ZERO, l, U256::ZERO],
            (Shape::Weierstrass, Some((x, y))) => vec![f.mul(l, x), f.mul(l, y), l],
            (Shape::Edwards, Some((x, y))) => {
                vec![f.mul(l, x), f.mul(l, y), l, f.mul(l, f.mul(x, y))]
            }
            (Shape::Edwards, None) => unreachable!(),
        }
    }

    /// The normalised coordinates `EC_TO_AFFINE` must return for `p`.
    fn normal(&self, p: Aff) -> Vec<U256> {
        match (self.shape, p) {
            (Shape::Weierstrass, None) => vec![U256::ZERO, U256::ONE, U256::ZERO],
            (Shape::Weierstrass, Some((x, y))) => vec![x, y, U256::ONE],
            (Shape::Edwards, Some((x, y))) => vec![x, y, U256::ONE, self.f.mul(x, y)],
            (Shape::Edwards, None) => unreachable!(),
        }
    }

    fn neg(&self, p: Aff) -> Aff {
        let f = self.f;
        p.map(|(x, y)| match self.shape {
            Shape::Weierstrass => (x, f.neg(y)),
            Shape::Edwards => (f.neg(x), y),
        })
    }

    /// The affine group law: the chord-and-tangent rule, or the Edwards
    /// unified addition.
    fn add(&self, p: Aff, q: Aff) -> Aff {
        let f = self.f;
        match self.shape {
            Shape::Weierstrass => {
                let ((x1, y1), (x2, y2)) = match (p, q) {
                    (None, _) => return q,
                    (_, None) => return p,
                    (Some(p), Some(q)) => (p, q),
                };
                let l = if x1 != x2 {
                    f.mul(f.sub(y2, y1), f.inv(f.sub(x2, x1)))
                } else if y1 == y2 && !y1.is_zero() {
                    let num = f.add(f.mul(n(3), f.mul(x1, x1)), self.a);
                    f.mul(num, f.inv(f.add(y1, y1)))
                } else {
                    return None;
                };
                let x3 = f.sub(f.sub(f.mul(l, l), x1), x2);
                Some((x3, f.sub(f.mul(l, f.sub(x1, x3)), y1)))
            }
            Shape::Edwards => {
                let ((x1, y1), (x2, y2)) = (p.unwrap(), q.unwrap());
                let t = f.mul(self.b, f.mul(f.mul(x1, x2), f.mul(y1, y2)));
                let x3 = f.mul(
                    f.add(f.mul(x1, y2), f.mul(y1, x2)),
                    f.inv(f.add(U256::ONE, t)),
                );
                let y3 = f.mul(
                    f.sub(f.mul(y1, y2), f.mul(self.a, f.mul(x1, x2))),
                    f.inv(f.sub(U256::ONE, t)),
                );
                Some((x3, y3))
            }
        }
    }

    fn affine(&self, coords: &[U256]) -> Vec<U256> {
        let (out, ok) = self.run(EC_TO_AFFINE, &[coords]);
        assert!(ok, "EC_TO_AFFINE of {coords:?}");
        out
    }
}

fn p25519() -> U256 {
    hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
}

fn curves(rng: &mut Rng) -> Vec<(&'static str, Curve)> {
    let secp = Fp {
        p: hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f"),
        z: n(3),
    };
    let p256 = Fp {
        p: hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        z: hex("ffffffff00000001000000000000000000000000fffffffffffffffffffffffe"),
    };
    let f25519 = Fp {
        p: p25519(),
        z: n(2),
    };
    let w = |f: Fp, a, b| Curve {
        shape: Shape::Weierstrass,
        f,
        a,
        b,
    };
    let e = |f: Fp, a, d| Curve {
        shape: Shape::Edwards,
        f,
        a,
        b: d,
    };
    let (r, s) = (f25519.nonzero(rng), f25519.nonzero(rng));
    vec![
        ("secp256k1", w(secp, U256::ZERO, n(7))),
        (
            "P-256",
            w(
                p256,
                p256.neg(n(3)),
                hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
            ),
        ),
        (
            "random a, b mod 2^255-19",
            w(f25519, f25519.rand(rng), f25519.rand(rng)),
        ),
        (
            "Ed25519",
            e(
                f25519,
                f25519.neg(U256::ONE),
                hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
            ),
        ),
        (
            "a square, d non-square mod 2^255-19",
            e(f25519, f25519.mul(r, r), f25519.mul(n(2), f25519.mul(s, s))),
        ),
    ]
}

#[test]
fn the_pinned_formulas_follow_the_group_law() {
    let mut rng = Rng(1);
    for (name, c) in curves(&mut rng) {
        for i in 0..48 {
            let p = c.point(&mut rng);
            let q = match i % 4 {
                0 => p,
                1 => c.neg(p),
                2 => c.identity(),
                _ => c.point(&mut rng),
            };
            let (pp, qp) = (c.proj(p, &mut rng), c.proj(q, &mut rng));
            let (sum, ok) = c.run(EC_ADD, &[&pp, &qp]);
            assert!(ok, "{name}");
            assert_eq!(
                c.affine(&sum),
                c.normal(c.add(p, q)),
                "{name}: P + Q, case {i}"
            );
            let (dbl, ok) = c.run(EC_DBL, &[&pp]);
            assert!(ok);
            assert_eq!(c.affine(&dbl), c.normal(c.add(p, p)), "{name}: 2P");
            let (neg, ok) = c.run(EC_NEG, &[&pp]);
            assert!(ok);
            assert_eq!(c.affine(&neg), c.normal(c.neg(p)), "{name}: -P");
            // Equality is up to the projective scale; on the curve by construction.
            for (a, b, want) in [(p, p, true), (p, q, p == q)] {
                let (ap, bp) = (c.proj(a, &mut rng), c.proj(b, &mut rng));
                assert_eq!(c.run(EC_EQ, &[&ap, &bp]).1, want, "{name}: EC_EQ");
            }
            assert!(c.run(EC_ON_CURVE, &[&pp]).1, "{name}: on the curve");
            assert!(c.run(EC_ON_CURVE, &[&sum]).1, "{name}: P + Q on the curve");
        }
        // The identity: doubling and negating it, and its normal form.
        let id = c.proj(c.identity(), &mut rng);
        assert_eq!(c.affine(&c.run(EC_DBL, &[&id]).0), c.normal(c.identity()));
        assert_eq!(c.affine(&id), c.normal(c.identity()), "{name}");
    }
}

#[test]
fn off_curve_and_malformed_points_fail_the_group_ops() {
    let mut rng = Rng(2);
    for (name, c) in curves(&mut rng) {
        let f = c.f;
        let p = c.proj(c.point(&mut rng), &mut rng);
        let mut off = p.clone();
        off[1] = f.add(off[1], U256::ONE);
        let mut cases = vec![
            ("off the curve", off),
            ("non-canonical", {
                let mut q = p.clone();
                q[0] = q[0].wrapping_add(f.p);
                q
            }),
        ];
        match c.shape {
            Shape::Weierstrass => cases.push(("all zero", vec![U256::ZERO; 3])),
            Shape::Edwards => {
                let mut t = p.clone();
                t[3] = f.add(t[3], U256::ONE);
                cases.push(("XY != ZT", t));
                cases.push((
                    "Z = 0",
                    vec![U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO],
                ));
            }
        }
        for (what, bad) in cases {
            if what == "non-canonical" && bad[0] < f.p {
                continue; // the sum wrapped: not a non-canonical encoding
            }
            assert!(!c.run(EC_ON_CURVE, &[&bad]).1, "{name}: {what}");
            assert!(!c.run(EC_EQ, &[&bad, &bad]).1, "{name}: {what}");
            assert!(!c.run(EC_EQ, &[&p, &bad]).1, "{name}: {what}");
            let (out, ok) = c.run(EC_TO_AFFINE, &[&bad]);
            assert!(!ok && out.iter().all(U256::is_zero), "{name}: {what}");
        }
        // Formula ops check only canonical inputs: a non-canonical coordinate fails,
        // an off-curve one computes.
        let mut nc = p.clone();
        nc[1] = f.p;
        for op in [EC_ADD, EC_DBL, EC_NEG] {
            let args: Vec<&[U256]> = if op == EC_ADD {
                vec![&nc, &p]
            } else {
                vec![&nc]
            };
            let (out, ok) = c.run(op, &args);
            assert!(!ok && out.iter().all(U256::is_zero), "{name}: op {op:#x}");
        }
        assert!(c.run(EC_ADD, &[&off_curve(&c, &p), &p]).1, "{name}");
    }
}

fn off_curve(c: &Curve, p: &[U256]) -> Vec<U256> {
    let mut q = p.to_vec();
    q[0] = c.f.add(q[0], U256::ONE);
    q
}

#[test]
fn group_ops_validate_the_descriptor_and_formula_ops_do_not() {
    let mut rng = Rng(3);
    let all = curves(&mut rng);
    let (_, secp) = all[0];
    let (_, ed) = all[3];
    let f = ed.f;
    // A point on y^2 = x^3 (singular: a = b = 0) and points on Edwards curves
    // whose a is a non-square, d a square, a = d, or a or d is zero.
    let singular = Curve {
        a: U256::ZERO,
        b: U256::ZERO,
        ..secp
    };
    let mut bad: Vec<(&str, Curve, Vec<U256>)> =
        vec![("singular", singular, vec![n(4), n(8), n(1)])];
    for (what, a, d) in [
        ("a non-square", n(2), f.neg(U256::ONE)),
        ("d square", f.neg(U256::ONE), n(4)),
        ("a = d", n(4), n(4)),
        ("d = 0", f.neg(U256::ONE), U256::ZERO),
    ] {
        let c = Curve { a, b: d, ..ed };
        // (0, 1) is on every Edwards curve.
        bad.push((what, c, vec![U256::ZERO, U256::ONE, U256::ONE, U256::ZERO]));
    }
    let a0 = Curve {
        a: U256::ZERO,
        ..ed
    };
    bad.push((
        "a = 0",
        a0,
        vec![U256::ZERO, U256::ONE, U256::ONE, U256::ZERO],
    ));
    for (what, c, p) in &bad {
        assert!(!c.run(EC_ON_CURVE, &[p]).1, "{what}");
        assert!(!c.run(EC_EQ, &[p, p]).1, "{what}");
        assert!(!c.run(EC_TO_AFFINE, &[p]).1, "{what}");
        assert!(
            c.run(EC_ADD, &[p, p]).1 && c.run(EC_DBL, &[p]).1,
            "{what}: formula ops run"
        );
    }
    // A valid descriptor with the same points: the group ops accept them.
    assert!(secp.run(EC_ON_CURVE, &[&[n(0), n(1), n(0)]]).1);
    assert!(
        ed.run(
            EC_ON_CURVE,
            &[&[U256::ZERO, U256::ONE, U256::ONE, U256::ZERO]]
        )
        .1
    );
}

#[test]
fn invalid_moduli_and_non_canonical_constants_give_status_zero() {
    let mut rng = Rng(4);
    for (name, c) in curves(&mut rng) {
        let p = c.proj(c.point(&mut rng), &mut rng);
        let ops: [(u8, Vec<&[U256]>); 6] = [
            (EC_ADD, vec![&p, &p]),
            (EC_DBL, vec![&p]),
            (EC_NEG, vec![&p]),
            (EC_EQ, vec![&p, &p]),
            (EC_ON_CURVE, vec![&p]),
            (EC_TO_AFFINE, vec![&p]),
        ];
        for (op, args) in &ops {
            assert!(c.run(*op, args).1, "{name}: op {op:#x} on a valid input");
            let mut bad = vec![
                Curve {
                    f: Fp {
                        p: U256::ZERO,
                        ..c.f
                    },
                    ..c
                },
                Curve {
                    f: Fp {
                        p: U256::ONE,
                        ..c.f
                    },
                    ..c
                },
                Curve {
                    f: Fp {
                        p: c.f.p.wrapping_add(U256::ONE),
                        ..c.f
                    },
                    ..c
                },
                Curve { a: c.f.p, ..c },
                Curve { b: U256::MAX, ..c },
            ];
            if c.a.is_zero() {
                bad.pop(); // keep b canonical only where it is the varied constant
                bad.push(Curve { b: c.f.p, ..c });
            }
            for bc in bad {
                let (out, ok) = bc.run(*op, args);
                assert!(!ok && out.iter().all(U256::is_zero), "{name}: op {op:#x}");
            }
        }
    }
}

/// A program that stores `args` at offset 0 onwards (operand by operand, in
/// pop order), runs `XOP op mode` with `dst` after them, and returns the
/// output slots then the status.
fn program(op: u8, mode: u8, alias: bool) -> milkybar_vm::VerifiedArtifact {
    msm_program(op, mode, alias, 1, 1)
}

/// `program` for `stored` terms of an `EC_MSM*`, pushing `count` as its `n`.
fn msm_program(
    op: u8,
    mode: u8,
    alias: bool,
    stored: usize,
    count: u64,
) -> milkybar_vm::VerifiedArtifact {
    let layout = operands(op, mode).unwrap();
    let total = layout.input_slots(stored) as u64;
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(total as u16, 0);
    for i in (0..total).rev() {
        f.push_u64(32 * i).op(MSTORE);
    }
    let dst = if alias { 0 } else { 32 * total };
    let mut offsets = Vec::new();
    let mut at = 0;
    for slots in &layout.slots(stored)[..layout.inputs.len()] {
        offsets.push(at);
        at += 32 * *slots as u64;
    }
    for (i, &o) in offsets.iter().enumerate().rev() {
        f.push_u64(o);
        if layout.terms && i == offsets.len() - 1 {
            f.push_u64(count);
        }
    }
    if layout.output > 0 {
        f.push_u64(dst);
    }
    f.xop(op, mode);
    let out = 32 * layout.output as u64;
    f.push_u64(dst + out).op(MSTORE);
    f.push_u64(out + 32).push_u64(dst).op(RETURN);
    p.build(&profile(), Some(0)).expect("verifies")
}

#[test]
fn through_the_vm_the_layout_gas_and_events_match() {
    let mut rng = Rng(5);
    for (name, c) in curves(&mut rng) {
        let p = c.proj(c.point(&mut rng), &mut rng);
        let q = c.proj(c.point(&mut rng), &mut rng);
        for op in [EC_ADD, EC_DBL, EC_NEG, EC_EQ, EC_ON_CURVE, EC_TO_AFFINE] {
            let layout = operands(op, c.mode()).unwrap();
            let points: Vec<&[U256]> = [&p[..], &q[..]][..layout.inputs.len() - 1].to_vec();
            let args: Vec<U256> = points
                .iter()
                .flat_map(|p| p.iter().copied())
                .chain(c.desc())
                .collect();
            let (want, ok) = c.run(op, &points);
            for alias in [false, true] {
                let art = program(op, c.mode(), alias);
                let mut rec = TraceRecorder::new(usize::MAX);
                let out = art
                    .execute_observed(0, &args, &profile(), &mut rec)
                    .unwrap();
                let Outcome::Success { output, .. } = out else {
                    panic!("{out}")
                };
                let words: Vec<U256> = output.chunks(32).map(U256::from_be_slice).collect();
                assert_eq!(words[..layout.output], want[..], "{name}: op {op:#x}");
                assert_eq!(words[layout.output], n(ok.into()));
                // The op's events: Precompile, a MemRead per operand, a MemWrite for dst.
                let at = rec
                    .events
                    .iter()
                    .position(|e| matches!(e, Event::Precompile { .. }))
                    .unwrap();
                let step = rec.events[..at]
                    .iter()
                    .rposition(|e| matches!(e, Event::Step { opcode: XOP, .. }))
                    .unwrap();
                let Event::Step { gas_before, .. } = rec.events[step] else {
                    unreachable!()
                };
                // Memory expansion for `dst`, charged between the step and the op.
                let expansion: u64 = rec.events[step..at]
                    .iter()
                    .map(|e| match *e {
                        Event::DynamicGas { amount, .. } => amount,
                        _ => 0,
                    })
                    .sum();
                let gas = precompile::info(op, c.mode()).unwrap().gas;
                assert!(
                    matches!(rec.events[at], Event::Precompile { op: o, gas: g, digest: 0, .. } if o == op && g == gas)
                );
                let mut k = at + 1;
                let mut off = 0;
                for &slots in layout.inputs {
                    assert_eq!(
                        rec.events[k],
                        Event::MemRead {
                            frame_depth: 0,
                            offset: off,
                            len: 32 * slots as u64
                        }
                    );
                    off += 32 * slots as u64;
                    k += 1;
                }
                if layout.output > 0 {
                    let dst = if alias { 0 } else { off };
                    assert_eq!(
                        rec.events[k],
                        Event::MemWrite {
                            frame_depth: 0,
                            offset: dst,
                            len: 32 * layout.output as u64
                        }
                    );
                    k += 1;
                }
                let Event::Step {
                    gas_before: next, ..
                } = rec.events[k]
                else {
                    panic!("{:?}", rec.events[k])
                };
                assert_eq!(
                    next - gas_before,
                    gas + expansion,
                    "{name}: op {op:#x}: static gas plus expansion"
                );
            }
        }
    }
}

#[test]
fn prices_include_the_shape_validation() {
    let price = |op, mode| precompile::info(op, mode).unwrap().gas;
    assert_eq!(price(EC_ADD, TE_256), 144);
    assert_eq!(price(EC_ADD, SW_256), 200);
    assert_eq!(price(EC_DBL, TE_256), 136);
    assert_eq!(price(EC_DBL, SW_256), 200);
    assert_eq!(price(EC_NEG, TE_256), 16);
    assert_eq!(price(EC_NEG, SW_256), 16);
    assert_eq!(price(EC_EQ, TE_256), 5_778);
    assert_eq!(price(EC_EQ, SW_256), 228);
    assert_eq!(price(EC_ON_CURVE, TE_256), 5_778);
    assert_eq!(price(EC_ON_CURVE, SW_256), 228);
    assert_eq!(price(EC_TO_AFFINE, TE_256), 8_550);
    assert_eq!(price(EC_TO_AFFINE, SW_256), 3_000);
    assert_eq!(price(EC_SMUL, TE_256), 25_750);
    assert_eq!(price(EC_SMUL, SW_256), 45_300);
    assert_eq!(price(EC_SMUL_VT, TE_256), 24_050);
    assert_eq!(price(EC_SMUL_VT, SW_256), 40_900);
    // An MSM's static price is one term's; each further term is dynamic.
    assert_eq!(price(EC_MSM, TE_256), price(EC_SMUL, TE_256));
    assert_eq!(price(EC_MSM, SW_256), price(EC_SMUL, SW_256));
    assert_eq!(price(EC_MSM_VT, TE_256), price(EC_SMUL_VT, TE_256));
    assert_eq!(price(EC_MSM_VT, SW_256), price(EC_SMUL_VT, SW_256));
    let term = |op, mode| precompile::dynamic_gas(op, mode, 2, &[]);
    assert_eq!(term(EC_MSM, TE_256), G_EC_MSM_TE);
    assert_eq!(term(EC_MSM, SW_256), G_EC_MSM_SW);
    assert_eq!(term(EC_MSM_VT, TE_256), G_EC_MSM_VT_TE);
    assert_eq!(term(EC_MSM_VT, SW_256), G_EC_MSM_VT_SW);
    assert_eq!(precompile::dynamic_gas(EC_MSM, TE_256, 1, &[]), 0);
    assert_eq!(G_EC_EQ + G_EC_V_TE, 5_778);
}

#[test]
fn the_verifier_knows_each_curve_op_and_mode() {
    let ops = [
        EC_ADD,
        EC_DBL,
        EC_NEG,
        EC_EQ,
        EC_ON_CURVE,
        EC_TO_AFFINE,
        EC_SMUL,
        EC_SMUL_VT,
        EC_MSM,
        EC_MSM_VT,
    ];
    for op in ops {
        for mode in [SW_256, TE_256] {
            let layout = operands(op, mode).unwrap();
            let k = layout.pops() as u64;
            let mut p = Program::with_isa(Isa::V2);
            let f = p.func(0, 0);
            (0..k - 1).for_each(|_| {
                f.push_u64(0);
            });
            f.xop(op, mode).op(STOP);
            let err = p.build(&profile(), Some(0)).unwrap_err();
            assert!(
                matches!(err, RejectReason::StackUnderflow { needed, height, .. } if (needed, height) == (k, k - 1))
            );
        }
        // Field mode, the reserved shape, a wider width.
        for mode in [FIELD_256, 3 << 2, SW_256 | 1] {
            assert!(
                precompile::info(op, mode).is_none(),
                "op {op:#x} mode {mode}"
            );
        }
    }
    for op in [F_ADD, F_SQRT] {
        assert!(precompile::info(op, SW_256).is_none() && precompile::info(op, TE_256).is_none());
    }
}

#[test]
fn secret_coordinates_do_not_change_gas_or_events() {
    let mut rng = Rng(6);
    for (name, c) in curves(&mut rng) {
        for op in [EC_ADD, EC_DBL, EC_NEG, EC_EQ, EC_ON_CURVE, EC_TO_AFFINE] {
            let layout = operands(op, c.mode()).unwrap();
            let art = program(op, c.mode(), false);
            let mut first = None;
            for i in 0..24 {
                // Valid points, the identity, off-curve and non-canonical coordinates.
                let pt = |rng: &mut Rng| match i % 4 {
                    0 => c.proj(c.point(rng), rng),
                    1 => c.proj(c.identity(), rng),
                    2 => (0..c.shape.coords()).map(|_| c.f.rand(rng)).collect(),
                    _ => (0..c.shape.coords()).map(|_| rng.word()).collect(),
                };
                let args: Vec<U256> = (0..layout.inputs.len() - 1)
                    .flat_map(|_| pt(&mut rng))
                    .chain(c.desc())
                    .collect();
                let mut digest = TraceDigest::new();
                let out = art
                    .execute_observed(0, &args, &profile(), &mut digest)
                    .unwrap();
                let Outcome::Success { gas_used, .. } = out else {
                    panic!("{out}")
                };
                let seen = (gas_used, digest.finish());
                assert_eq!(
                    *first.get_or_insert(seen),
                    seen,
                    "{name}: op {op:#x}, sample {i}"
                );
            }
        }
    }
}

/// The pinned formulas written out over the field precompiles, an arithmetic
/// path independent of the curve ops' Montgomery handling.
fn pinned(c: &Curve, op: u8, p: &[U256], q: &[U256]) -> Vec<U256> {
    let f = c.f;
    let (m, s, d) = (|x, y| f.mul(x, y), |x, y| f.add(x, y), |x, y| f.sub(x, y));
    let a = c.a;
    match (c.shape, op) {
        (Shape::Weierstrass, EC_ADD) => {
            // Renes-Costello-Batina 2016, algorithm 1.
            let (x1, y1, z1, x2, y2, z2) = (p[0], p[1], p[2], q[0], q[1], q[2]);
            let b3 = s(s(c.b, c.b), c.b);
            let (t0, t1, t2) = (m(x1, x2), m(y1, y2), m(z1, z2));
            let t3 = d(m(s(x1, y1), s(x2, y2)), s(t0, t1));
            let t4 = d(m(s(x1, z1), s(x2, z2)), s(t0, t2));
            let t5 = d(m(s(y1, z1), s(y2, z2)), s(t1, t2));
            let z3 = s(m(b3, t2), m(a, t4));
            let (x3, z3) = (d(t1, z3), s(t1, z3));
            let y3 = m(x3, z3);
            let t1 = s(s(s(t0, t0), t0), m(a, t2));
            let t4 = s(m(b3, t4), m(a, d(t0, m(a, t2))));
            vec![
                d(m(t3, x3), m(t5, t4)),
                s(y3, m(t1, t4)),
                s(m(t5, z3), m(t3, t1)),
            ]
        }
        (Shape::Weierstrass, _) => {
            // Algorithm 3.
            let (x, y, z) = (p[0], p[1], p[2]);
            let b3 = s(s(c.b, c.b), c.b);
            let (t0, t1, t2) = (m(x, x), m(y, y), m(z, z));
            let t3 = s(m(x, y), m(x, y));
            let z3 = s(m(x, z), m(x, z));
            let y3 = s(m(a, z3), m(b3, t2));
            let (x3, y3) = (d(t1, y3), s(t1, y3));
            let (y3, x3) = (m(x3, y3), m(t3, x3));
            let z3 = m(b3, z3);
            let t2 = m(a, t2);
            let t3 = s(m(a, d(t0, t2)), z3);
            let t0 = m(s(s(s(t0, t0), t0), t2), t3);
            let t2 = s(m(y, z), m(y, z));
            let z3 = m(t2, t1);
            vec![d(x3, m(t2, t3)), s(y3, t0), s(s(z3, z3), s(z3, z3))]
        }
        (Shape::Edwards, EC_ADD) => {
            // add-2008-hwcd.
            let (aa, bb) = (m(p[0], q[0]), m(p[1], q[1]));
            let (cc, dd) = (m(m(p[3], c.b), q[3]), m(p[2], q[2]));
            let e = d(d(m(s(p[0], p[1]), s(q[0], q[1])), aa), bb);
            let (ff, g, h) = (d(dd, cc), s(dd, cc), d(bb, m(a, aa)));
            vec![m(e, ff), m(g, h), m(ff, g), m(e, h)]
        }
        (Shape::Edwards, _) => {
            // dbl-2008-hwcd.
            let (aa, bb) = (m(p[0], p[0]), m(p[1], p[1]));
            let cc = s(m(p[2], p[2]), m(p[2], p[2]));
            let dd = m(a, aa);
            let e = d(d(m(s(p[0], p[1]), s(p[0], p[1])), aa), bb);
            let g = s(dd, bb);
            let (ff, h) = (d(g, cc), d(dd, bb));
            vec![m(e, ff), m(g, h), m(ff, g), m(e, h)]
        }
    }
}

#[test]
fn formula_ops_return_the_exact_projective_coordinates() {
    let mut rng = Rng(7);
    for (name, c) in curves(&mut rng) {
        for i in 0..32 {
            let p = c.proj(c.point(&mut rng), &mut rng);
            // On and off the curve: the formulas are pinned for any canonical input.
            let q: Vec<U256> = if i % 2 == 0 {
                c.proj(c.point(&mut rng), &mut rng)
            } else {
                (0..c.shape.coords()).map(|_| c.f.rand(&mut rng)).collect()
            };
            assert_eq!(
                c.run(EC_ADD, &[&p, &q]).0,
                pinned(&c, EC_ADD, &p, &q),
                "{name}: EC_ADD"
            );
            assert_eq!(
                c.run(EC_DBL, &[&q]).0,
                pinned(&c, EC_DBL, &q, &q),
                "{name}: EC_DBL"
            );
        }
    }
}

/// `k P` by double-and-add on the affine law, over all 256 bits of `k`.
fn mul_ref(c: &Curve, k: U256, p: Aff) -> Aff {
    (0..256).rev().fold(c.identity(), |acc, i| {
        let acc = c.add(acc, acc);
        if (k.0[i / 64] >> (i % 64)) & 1 == 1 {
            c.add(acc, p)
        } else {
            acc
        }
    })
}

/// The group order `n` of the named curves with a known one.
fn order(name: &str) -> Option<U256> {
    match name {
        "secp256k1" => Some(hex(
            "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        )),
        "P-256" => Some(hex(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        )),
        // Ed25519's prime subgroup order; the curve's is 8 times it.
        "Ed25519" => Some(hex(
            "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
        )),
        _ => None,
    }
}

/// Scalars every multiplication test runs: the small ones, multiples of the
/// Edwards cofactor 8, `n - 1`, `n`, `n + 1` where `n` is known, all ones, and
/// random 256-bit values (not reduced).
fn scalars(name: &str, rng: &mut Rng) -> Vec<U256> {
    let mut ks = vec![
        U256::ZERO,
        n(1),
        n(2),
        n(3),
        n(8),
        n(15),
        n(16),
        n(17),
        n(64),
    ];
    ks.push(U256([u64::MAX; 4]));
    if let Some(o) = order(name) {
        let one = U256::ONE;
        ks.extend([
            o.wrapping_sub(one),
            o,
            o.wrapping_add(one),
            o.wrapping_add(o),
        ]);
        ks.push(
            o.wrapping_add(o)
                .wrapping_add(o)
                .wrapping_add(o)
                .wrapping_add(o),
        );
    }
    ks.extend((0..3).map(|_| rng.word()));
    ks
}

/// `EC_SMUL` and `EC_SMUL_VT` of `k` and `p` (coordinates), checked to agree.
fn smul(c: &Curve, k: U256, p: &[U256]) -> (Vec<U256>, bool) {
    let ct = c.run(EC_SMUL, &[&[k], p]);
    assert_eq!(
        c.run(EC_SMUL_VT, &[&[k], p]),
        ct,
        "EC_SMUL_VT against EC_SMUL"
    );
    ct
}

#[test]
fn scalar_multiplication_follows_the_group_law() {
    let mut rng = Rng(7);
    for (name, c) in curves(&mut rng) {
        let p = c.point(&mut rng);
        for k in scalars(name, &mut rng) {
            let want = c.normal(mul_ref(&c, k, p));
            assert_eq!(
                smul(&c, k, &c.proj(p, &mut rng)),
                (want, true),
                "{name}: k = {k:?}"
            );
        }
        let id = c.proj(c.identity(), &mut rng);
        assert_eq!(smul(&c, rng.word(), &id), (c.normal(c.identity()), true));
        if let Some(order) = order(name) {
            // n P is the identity for P in the prime-order subgroup: P = 8 Q on Ed25519.
            let q = if c.shape == Shape::Edwards {
                mul_ref(&c, n(8), p)
            } else {
                p
            };
            let r = smul(&c, order, &c.proj(q, &mut rng));
            assert_eq!(r, (c.normal(c.identity()), true), "{name}: n P");
        }
    }
}

/// Small curves with every point: Weierstrass curves with a point of order 2,
/// where the pinned addition fails when `P - Q` has order 2, and an Edwards
/// curve, against the affine law for every point and many scalars.
#[test]
fn scalar_multiplication_on_small_curves_with_two_torsion() {
    let mut rng = Rng(8);
    let mut curves = Vec::new();
    for p in [13u64, 17, 19, 23] {
        let found = (0..p)
            .flat_map(|a| (0..p).map(move |b| (a, b)))
            .filter(|&(a, b)| {
                (4 * a * a * a + 27 * b * b) % p != 0
                    && (0..p).any(|x| (x * x * x + a * x + b) % p == 0)
            });
        let f = Fp {
            p: n(p),
            z: U256::ZERO,
        };
        curves.extend(found.take(3).map(|(a, b)| Curve {
            shape: Shape::Weierstrass,
            f,
            a: n(a),
            b: n(b),
        }));
    }
    curves.push(Curve {
        shape: Shape::Edwards,
        f: Fp {
            p: n(13),
            z: U256::ZERO,
        },
        a: n(1),
        b: n(2),
    });
    let mut checked = 0;
    for c in curves {
        let p = c.f.p.0[0];
        let on = |x: u64, y: u64| match c.shape {
            Shape::Weierstrass => {
                (y * y + p * p * p) % p == (x * x * x + c.a.0[0] * x + c.b.0[0]) % p
            }
            Shape::Edwards => (x * x + y * y) % p == (1 + c.b.0[0] * x * x % p * y * y) % p,
        };
        let mut points: Vec<Aff> = (0..p)
            .flat_map(|x| (0..p).map(move |y| (x, y)))
            .filter(|&(x, y)| on(x, y))
            .map(|(x, y)| Some((n(x), n(y))))
            .collect();
        if c.shape == Shape::Weierstrass {
            points.push(None);
        }
        let ks: Vec<U256> = (0..2 * points.len() as u64 + 2)
            .map(n)
            .chain([U256([u64::MAX; 4]), rng.word()])
            .collect();
        for &pt in &points {
            for &k in &ks {
                let want = c.normal(mul_ref(&c, k, pt));
                let got = smul(&c, k, &c.proj(pt, &mut rng));
                assert_eq!(
                    got,
                    (want, true),
                    "p = {p}, a = {:?}, b = {:?}, {pt:?}, k = {k:?}",
                    c.a,
                    c.b
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 5_000, "{checked}");
}

#[test]
fn scalar_multiplication_validates_its_inputs() {
    let mut rng = Rng(9);
    for (name, c) in curves(&mut rng) {
        let p = c.proj(c.point(&mut rng), &mut rng);
        let k = rng.word();
        let zeros = vec![U256::ZERO; c.shape.coords()];
        let fails =
            |c: &Curve, p: &[U256]| assert_eq!(smul(c, k, p), (zeros.clone(), false), "{name}");
        fails(&c, &off_curve(&c, &p));
        let mut big = p.clone();
        big[1] = big[1].wrapping_add(c.f.p);
        fails(&c, &big);
        fails(&Curve { a: c.f.p, ..c }, &p);
        let invalid = match c.shape {
            Shape::Weierstrass => Curve {
                a: U256::ZERO,
                b: U256::ZERO,
                ..c
            },
            // d = a is never a valid Edwards descriptor.
            Shape::Edwards => Curve { b: c.a, ..c },
        };
        fails(&invalid, &p);
        fails(
            &Curve {
                f: Fp {
                    p: n(1 << 20),
                    ..c.f
                },
                ..c
            },
            &p,
        );
    }
}

#[test]
fn scalar_multiplication_through_the_vm_and_its_digest() {
    let mut rng = Rng(10);
    for (name, c) in curves(&mut rng) {
        let p = c.proj(c.point(&mut rng), &mut rng);
        let mut digests = Vec::new();
        for op in [EC_SMUL, EC_SMUL_VT] {
            let layout = operands(op, c.mode()).unwrap();
            assert_eq!(layout.inputs, [1, c.shape.coords(), 3]);
            for k in [n(5), rng.word()] {
                let args: Vec<U256> = [k]
                    .into_iter()
                    .chain(p.iter().copied())
                    .chain(c.desc())
                    .collect();
                let (want, ok) = c.run(op, &[&[k], &p]);
                let mut rec = TraceRecorder::new(usize::MAX);
                let out = program(op, c.mode(), false)
                    .execute_observed(0, &args, &profile(), &mut rec)
                    .unwrap();
                let Outcome::Success { output, .. } = out else {
                    panic!("{out}")
                };
                let words: Vec<U256> = output.chunks(32).map(U256::from_be_slice).collect();
                assert_eq!(
                    (words[..layout.output].to_vec(), words[layout.output]),
                    (want, n(ok.into()))
                );
                let digest = rec
                    .events
                    .iter()
                    .find_map(|e| match *e {
                        Event::Precompile { digest, gas, .. } => {
                            assert_eq!(gas, precompile::info(op, c.mode()).unwrap().gas);
                            Some(digest)
                        }
                        _ => None,
                    })
                    .unwrap();
                assert_eq!(digest, precompile::digest(op, 1, &args), "{name}");
                digests.push((op, digest));
            }
        }
        // Zero for the constant-time op; the scalar's for the variable-time one.
        assert!(digests[..2].iter().all(|&(_, d)| d == 0), "{name}");
        assert!(digests[2].1 != 0 && digests[2].1 != digests[3].1, "{name}");
    }
}

#[test]
fn secret_scalars_and_points_do_not_change_ec_smul_gas_or_events() {
    let mut rng = Rng(11);
    for (name, c) in curves(&mut rng) {
        let art = program(EC_SMUL, c.mode(), false);
        // A point of order 2 on Ed25519, (0, -1).
        let small = vec![U256::ZERO, c.f.neg(U256::ONE), U256::ONE, U256::ZERO];
        let mut first = None;
        for (i, k) in scalars(name, &mut rng).into_iter().enumerate() {
            for j in 0..5 {
                let pt = match j {
                    0 => c.proj(c.point(&mut rng), &mut rng),
                    1 => c.proj(c.identity(), &mut rng),
                    2 if c.shape == Shape::Edwards => small.clone(),
                    3 => (0..c.shape.coords()).map(|_| c.f.rand(&mut rng)).collect(),
                    _ => (0..c.shape.coords()).map(|_| rng.word()).collect(),
                };
                let args: Vec<U256> = [k].into_iter().chain(pt).chain(c.desc()).collect();
                let mut digest = TraceDigest::new();
                let out = art
                    .execute_observed(0, &args, &profile(), &mut digest)
                    .unwrap();
                let Outcome::Success { gas_used, .. } = out else {
                    panic!("{out}")
                };
                let seen = (gas_used, digest.finish());
                assert_eq!(
                    *first.get_or_insert(seen),
                    seen,
                    "{name}: scalar {i}, point {j}"
                );
            }
        }
    }
}

/// `EC_MSM` and `EC_MSM_VT` of `terms` (scalar, coordinates), checked to agree.
fn msm(c: &Curve, terms: &[(U256, Vec<U256>)]) -> (Vec<U256>, bool) {
    let ks: Vec<U256> = terms.iter().map(|t| t.0).collect();
    let ps: Vec<U256> = terms.iter().flat_map(|t| t.1.iter().copied()).collect();
    let ct = c.run(EC_MSM, &[&ks, &ps]);
    assert_eq!(
        c.run(EC_MSM_VT, &[&ks, &ps]),
        ct,
        "EC_MSM_VT against EC_MSM"
    );
    ct
}

/// `sum k_i P_i` on the affine law.
fn msm_ref(c: &Curve, terms: &[(U256, Aff)]) -> Aff {
    terms
        .iter()
        .fold(c.identity(), |acc, &(k, p)| c.add(acc, mul_ref(c, k, p)))
}

#[test]
fn multi_scalar_multiplication_follows_the_group_law() {
    let mut rng = Rng(12);
    for (name, c) in curves(&mut rng) {
        let ks = scalars(name, &mut rng);
        let (p, q) = (c.point(&mut rng), c.point(&mut rng));
        let k = rng.word();
        let mut cases: Vec<Vec<(U256, Aff)>> = vec![
            vec![(k, p)],
            vec![(k, p), (rng.word(), q)],
            // Duplicate points, the identity, zero scalars, cancelling terms.
            vec![(k, p), (rng.word(), p), (k, p)],
            vec![(k, c.identity()), (U256::ZERO, q), (rng.word(), p)],
            vec![(U256::ZERO, p), (U256::ZERO, q)],
            vec![(k, p), (k, c.neg(p))],
            vec![(k, p), (n(1), q), (k, c.neg(p)), (n(1), c.neg(q))],
        ];
        cases.push(
            (0..9)
                .map(|i| (ks[i % ks.len()], c.point(&mut rng)))
                .collect(),
        );
        cases.push(
            ks.iter()
                .map(|&k| (k, if k.0[0] & 1 == 1 { p } else { q }))
                .collect(),
        );
        for terms in cases {
            let coords: Vec<(U256, Vec<U256>)> = terms
                .iter()
                .map(|&(k, p)| (k, c.proj(p, &mut rng)))
                .collect();
            let want = c.normal(msm_ref(&c, &terms));
            assert_eq!(
                msm(&c, &coords),
                (want, true),
                "{name}: {} terms",
                terms.len()
            );
        }
    }
}

/// Every pair of points on small curves with a point of order 2, so that sums
/// inside the MSM hit the Weierstrass fallback.
#[test]
fn multi_scalar_multiplication_on_small_curves_with_two_torsion() {
    let mut rng = Rng(13);
    let mut checked = 0;
    for (p, a, b) in [(13u64, 2u64, 3u64), (19, 2, 3), (17, 1, 0)] {
        let c = Curve {
            shape: Shape::Weierstrass,
            f: Fp {
                p: n(p),
                z: U256::ZERO,
            },
            a: n(a),
            b: n(b),
        };
        assert!((0..p).any(|x| (x * x * x + a * x + b) % p == 0));
        let mut points: Vec<Aff> = (0..p)
            .flat_map(|x| (0..p).map(move |y| (x, y)))
            .filter(|&(x, y)| (y * y) % p == (x * x * x + a * x + b) % p)
            .map(|(x, y)| Some((n(x), n(y))))
            .collect();
        points.push(None);
        for &p1 in &points {
            for &p2 in &points {
                let terms = [(n(rng.word().0[0] % 8), p1), (rng.word(), p2)];
                let coords: Vec<_> = terms
                    .iter()
                    .map(|&(k, p)| (k, c.proj(p, &mut rng)))
                    .collect();
                assert_eq!(
                    msm(&c, &coords),
                    (c.normal(msm_ref(&c, &terms)), true),
                    "p = {p}, a = {a}, b = {b}, {terms:?}"
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 800, "{checked}");
}

#[test]
fn multi_scalar_multiplication_validates_every_term() {
    let mut rng = Rng(14);
    for (name, c) in curves(&mut rng) {
        let good: Vec<(U256, Vec<U256>)> = (0..3)
            .map(|_| (rng.word(), c.proj(c.point(&mut rng), &mut rng)))
            .collect();
        let zeros = vec![U256::ZERO; c.shape.coords()];
        assert!(msm(&c, &good).1, "{name}");
        for i in 0..3 {
            let mut bad = good.clone();
            bad[i].1 = off_curve(&c, &bad[i].1);
            assert_eq!(msm(&c, &bad), (zeros.clone(), false), "{name}: term {i}");
            let mut big = good.clone();
            big[i].1[0] = big[i].1[0].wrapping_add(c.f.p);
            assert_eq!(msm(&c, &big), (zeros.clone(), false), "{name}: term {i}");
        }
        let invalid = match c.shape {
            Shape::Weierstrass => Curve {
                a: U256::ZERO,
                b: U256::ZERO,
                ..c
            },
            Shape::Edwards => Curve { b: c.a, ..c },
        };
        assert_eq!(msm(&invalid, &good), (zeros.clone(), false), "{name}");
        // No terms at all (`run_op` sees only the descriptor).
        assert_eq!(msm(&c, &[]), (zeros, false), "{name}");
    }
}

/// Runs `art` on `args`, returning the output words, the status word, the
/// recorded events and the gas used.
fn execute(art: &milkybar_vm::VerifiedArtifact, args: &[U256]) -> (Vec<U256>, Vec<Event>, u64) {
    let mut rec = TraceRecorder::new(usize::MAX);
    let out = art.execute_observed(0, args, &profile(), &mut rec).unwrap();
    let Outcome::Success {
        output, gas_used, ..
    } = out
    else {
        panic!("{out}")
    };
    let words = output.chunks(32).map(U256::from_be_slice).collect();
    (words, rec.events, gas_used)
}

#[test]
fn multi_scalar_multiplication_through_the_vm() {
    let mut rng = Rng(15);
    for (name, c) in curves(&mut rng) {
        let pts = c.shape.coords();
        for op in [EC_MSM, EC_MSM_VT] {
            let layout = operands(op, c.mode()).unwrap();
            assert_eq!(
                (layout.inputs, layout.terms, layout.pops()),
                (&[1, pts, 3][..], true, 5)
            );
            let per_term = precompile::dynamic_gas(op, c.mode(), 2, &[]);
            for count in [1usize, 2, 5] {
                let terms: Vec<(U256, Vec<U256>)> = (0..count)
                    .map(|_| (rng.word(), c.proj(c.point(&mut rng), &mut rng)))
                    .collect();
                let ks: Vec<U256> = terms.iter().map(|t| t.0).collect();
                let ps: Vec<U256> = terms.iter().flat_map(|t| t.1.clone()).collect();
                let args: Vec<U256> = ks.iter().chain(&ps).copied().chain(c.desc()).collect();
                let (want, ok) = c.run(op, &[&ks, &ps]);
                let art = msm_program(op, c.mode(), false, count, count as u64);
                let (words, events, _) = execute(&art, &args);
                assert_eq!((words[..pts].to_vec(), words[pts]), (want, n(ok.into())));
                let at = events
                    .iter()
                    .position(|e| matches!(e, Event::Precompile { .. }))
                    .unwrap();
                let digest = precompile::digest(op, count, &args);
                if op == EC_MSM_VT {
                    // Over every scalar: changing the last one changes it.
                    let mut other = args.clone();
                    other[count - 1] = other[count - 1].wrapping_add(U256::ONE);
                    assert_ne!(digest, precompile::digest(op, count, &other));
                    assert_eq!(
                        count == 1,
                        digest == precompile::digest(EC_SMUL_VT, 1, &args)
                    );
                } else {
                    assert_eq!(digest, 0);
                }
                assert!(
                    matches!(events[at], Event::Precompile { digest: d, .. } if d == digest),
                    "{name}: {:?}",
                    events[at]
                );
                let reads = [32 * count, 32 * pts * count, 96].map(|l| l as u64);
                for (i, len) in reads.into_iter().enumerate() {
                    assert!(
                        matches!(events[at + 1 + i], Event::MemRead { len: l, .. } if l == len)
                    );
                }
                let extra = (count as u64 - 1) * per_term;
                let charged = match events[at + 4] {
                    Event::DynamicGas { amount, .. } => amount,
                    _ => 0,
                };
                assert_eq!(charged, extra, "{name}: {count} terms");
            }
            // A term count of 0 or above 256 reads neither array: status 0,
            // one term's price, no scalar or point reads.
            for count in [0, 257, u64::MAX] {
                let (ks, ps) = (vec![rng.word()], c.proj(c.point(&mut rng), &mut rng));
                let args: Vec<U256> = ks.iter().chain(&ps).copied().chain(c.desc()).collect();
                let art = msm_program(op, c.mode(), false, 1, count);
                let (words, events, _) = execute(&art, &args);
                assert!(words.iter().all(U256::is_zero), "{name}: n = {count}");
                let at = events
                    .iter()
                    .position(|e| matches!(e, Event::Precompile { .. }))
                    .unwrap();
                assert!(matches!(events[at + 1], Event::MemRead { len: 96, .. }));
                assert!(matches!(events[at + 2], Event::MemWrite { .. }));
            }
        }
    }
}

#[test]
fn secret_scalars_and_points_do_not_change_ec_msm_gas_or_events() {
    let mut rng = Rng(16);
    for (name, c) in curves(&mut rng) {
        let art = msm_program(EC_MSM, c.mode(), false, 3, 3);
        let small = vec![U256::ZERO, c.f.neg(U256::ONE), U256::ONE, U256::ZERO];
        let ks = scalars(name, &mut rng);
        let mut first = None;
        for i in 0..ks.len() {
            let pt = |j: usize, rng: &mut Rng| match j % 5 {
                0 => c.proj(c.point(rng), rng),
                1 => c.proj(c.identity(), rng),
                2 if c.shape == Shape::Edwards => small.clone(),
                3 => (0..c.shape.coords()).map(|_| c.f.rand(rng)).collect(),
                _ => (0..c.shape.coords())
                    .map(|_| rng.word())
                    .collect::<Vec<_>>(),
            };
            let p = c.point(&mut rng);
            // Three terms: edge scalars, duplicates, cancelling pairs, invalid points.
            let terms = [
                (ks[i], pt(i, &mut rng)),
                (ks[(i + 1) % ks.len()], c.proj(p, &mut rng)),
                (
                    ks[(i + 1) % ks.len()],
                    c.proj(if i % 2 == 0 { c.neg(p) } else { p }, &mut rng),
                ),
            ];
            let args: Vec<U256> = terms
                .iter()
                .map(|t| t.0)
                .chain(terms.iter().flat_map(|t| t.1.clone()))
                .chain(c.desc())
                .collect();
            let mut digest = TraceDigest::new();
            let out = art
                .execute_observed(0, &args, &profile(), &mut digest)
                .unwrap();
            let Outcome::Success { gas_used, .. } = out else {
                panic!("{out}")
            };
            let seen = (gas_used, digest.finish());
            assert_eq!(*first.get_or_insert(seen), seen, "{name}: sample {i}");
        }
    }
}
