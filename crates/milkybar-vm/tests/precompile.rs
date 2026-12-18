//! `vm-isa-2` field precompiles through the VM: results, the status and
//! zeroed output on invalid operands, the verifier's stack rules, gas, events
//! and constant-time event streams.

mod support;

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::gas::{G_F_ADD, G_F_MUL};
use milkybar_vm::opcode::*;
use milkybar_vm::precompile::*;
use milkybar_vm::{
    Event, Isa, Outcome, Profile, RejectReason, TraceDigest, TraceRecorder, TrapKind, U256,
    VerifiedArtifact,
};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

const OPS: [u8; 8] = [F_ADD, F_SUB, F_NEG, F_MUL, F_SQR, F_INV, F_POW, F_SQRT];

fn arity(op: u8) -> usize {
    inputs(op, FIELD_256).expect("assigned")
}

/// Stores the `n` input arguments at `32 i` and `0xFF..` at `dst = 32 n`, runs
/// `XOP op 0`, and returns `result ++ status`.
fn field_program(op: u8) -> VerifiedArtifact {
    let n = arity(op) as u64;
    let mut p = Program::with_isa(Isa::V2);
    let f: &mut FuncAsm = p.func(n as u16, 0);
    for i in (0..n).rev() {
        f.push_u64(32 * i).op(MSTORE);
    }
    f.push_u256(U256::MAX).push_u64(32 * n).op(MSTORE);
    for i in (0..n).rev() {
        f.push_u64(32 * i);
    }
    f.push_u64(32 * n).xop(op, FIELD_256);
    f.push_u64(32 * (n + 1)).op(MSTORE);
    f.push_u64(64).push_u64(32 * n).op(RETURN);
    p.build(&profile(), Some(0)).expect("verifies")
}

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

fn eval(op: u8, args: &[U256]) -> (U256, bool) {
    let out = support::execute(&field_program(op), 0, args, &profile()).unwrap();
    let Outcome::Success { output, .. } = out else {
        panic!("{out}")
    };
    let status = U256::from_be_slice(&output[32..]);
    assert!(status <= U256::ONE);
    (U256::from_be_slice(&output[..32]), status == U256::ONE)
}

fn n(v: u64) -> U256 {
    U256::from_u64(v)
}

/// `2^255 - 19`.
fn p25519() -> U256 {
    hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
}

#[test]
fn field_ops_compute_modulo_m() {
    let (p, top) = (p25519(), U256::MAX);
    let pm1 = p.wrapping_sub(U256::ONE);
    let cases = [
        (F_ADD, vec![n(7), n(9), n(13)], n(3)),
        (F_ADD, vec![pm1, pm1, p], p.wrapping_sub(n(2))),
        (F_ADD, vec![top.wrapping_sub(n(1)), n(1), top], U256::ZERO),
        (F_SUB, vec![n(3), n(9), n(13)], n(7)),
        (F_SUB, vec![U256::ZERO, U256::ONE, p], pm1),
        (F_NEG, vec![U256::ZERO, p], U256::ZERO),
        (F_NEG, vec![U256::ONE, p], pm1),
        (F_MUL, vec![n(7), n(9), n(13)], n(11)),
        (F_MUL, vec![pm1, pm1, p], U256::ONE),
        (
            F_MUL,
            vec![n(1 << 63).shift_left(65), n(1 << 63).shift_left(65), p],
            n(38),
        ),
        (
            F_MUL,
            vec![top.wrapping_sub(n(1)), n(2), top],
            top.wrapping_sub(n(2)),
        ),
        (F_MUL, vec![n(2), n(2), n(3)], n(1)),
        (F_SQR, vec![n(5), n(13)], n(12)),
        (F_SQR, vec![pm1, p], U256::ONE),
        (F_INV, vec![n(3), n(13)], n(9)),
        (F_INV, vec![n(2), n(15)], n(8)),
        (F_INV, vec![pm1, p], pm1),
        (
            F_INV,
            vec![top.wrapping_sub(n(1)), top],
            top.wrapping_sub(n(1)),
        ),
        (F_POW, vec![n(2), n(10), n(13)], n(10)),
        (F_POW, vec![U256::ZERO, U256::ZERO, n(13)], U256::ONE),
        (F_POW, vec![n(2), top, n(13)], n(8)),
        (F_POW, vec![n(2), pm1, p], U256::ONE),
        (F_SQRT, vec![n(4), n(2), n(13)], n(2)),
        (F_SQRT, vec![n(10), n(2), n(13)], n(6)),
        (F_SQRT, vec![U256::ZERO, n(2), n(13)], U256::ZERO),
        (F_SQRT, vec![n(2), n(3), n(17)], n(6)),
        (F_SQRT, vec![n(4), n(2), p], n(2)),
    ];
    for (op, args, want) in cases {
        assert_eq!(eval(op, &args), (want, true), "op {op} on {args:?}");
    }
}

#[test]
fn invalid_operands_give_status_zero_and_a_zeroed_result() {
    let p = p25519();
    for op in OPS {
        let k = arity(op) - 1;
        // Invalid moduli: zero, one, even, and 2^256 - 2.
        for m in [
            U256::ZERO,
            U256::ONE,
            n(2),
            n(14),
            U256::MAX.wrapping_sub(U256::ONE),
        ] {
            let mut args = vec![U256::ONE; k];
            args.push(m);
            assert_eq!(eval(op, &args), (U256::ZERO, false), "op {op} m {m:?}");
        }
        // Each element (not `F_POW`'s exponent) at m and at 2^256 - 1.
        for bad in [p, U256::MAX] {
            for i in 0..if op == F_POW { 1 } else { k } {
                let mut args = vec![U256::ONE; k];
                args[i] = bad;
                args.push(p);
                assert_eq!(eval(op, &args), (U256::ZERO, false), "op {op} {args:?}");
            }
        }
    }
    // No inverse of zero or of a non-unit modulo a composite.
    for (a, m) in [(0, 13), (5, 15), (3, 15)] {
        assert_eq!(eval(F_INV, &[n(a), n(m)]), (U256::ZERO, false));
    }
    // No root of a non-residue, nor with a residue (or zero) as `z`.
    for (a, z) in [(2, 2), (4, 3), (4, 1), (4, 0)] {
        assert_eq!(eval(F_SQRT, &[n(a), n(z), n(13)]), (U256::ZERO, false));
    }
}

#[test]
fn outputs_may_alias_inputs() {
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(0, 0);
    f.push_u64(7).push_u64(0).op(MSTORE);
    f.push_u64(13).push_u64(32).op(MSTORE);
    f.push_u64(32).push_u64(0).push_u64(0).push_u64(0);
    f.xop(F_MUL, FIELD_256).op(POP);
    support::return_top(f.push_u64(0).op(MLOAD));
    let art = p.build(&profile(), Some(0)).unwrap();
    let Outcome::Success { output, .. } = support::execute(&art, 0, &[], &profile()).unwrap()
    else {
        panic!("runs")
    };
    assert_eq!(U256::from_be_slice(&output), n(49 % 13));
}

#[test]
fn the_verifier_applies_each_op_stack_effect() {
    for op in [F_ADD, F_NEG] {
        let mut p = Program::with_isa(Isa::V2);
        let k = arity(op) as u64;
        let f = p.func(0, 0);
        (0..k).for_each(|_| {
            f.push_u64(0);
        });
        f.xop(op, FIELD_256).op(STOP);
        let err = p.build(&profile(), Some(0)).unwrap_err();
        assert!(
            matches!(err, RejectReason::StackUnderflow { needed, height, .. } if (needed, height) == (k + 1, k))
        );
    }
    // A full call leaves exactly the status: one more pop underflows.
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(0, 0);
    (0..4).for_each(|_| {
        f.push_u64(0);
    });
    f.xop(F_MUL, FIELD_256).op(POP).op(POP).op(STOP);
    let err = p.build(&profile(), Some(0)).unwrap_err();
    assert!(matches!(
        err,
        RejectReason::StackUnderflow { height: 0, .. }
    ));
}

#[test]
fn gas_and_events_cover_the_op_and_its_operand_ranges() {
    let art = field_program(F_MUL);
    let args = [n(7), n(9), n(13)];
    let mut rec = TraceRecorder::new(usize::MAX);
    art.execute_observed(0, &args, &profile(), &mut rec)
        .unwrap();
    let at = rec
        .events
        .iter()
        .position(|e| matches!(e, Event::Step { opcode: XOP, .. }))
        .unwrap();
    let Event::Step { pc, gas_before, .. } = rec.events[at] else {
        unreachable!()
    };
    assert_eq!(
        rec.events[at + 1..at + 6],
        [
            Event::Precompile {
                pc,
                op: F_MUL,
                mode: FIELD_256,
                gas: G_F_MUL,
                digest: 0
            },
            Event::MemRead {
                frame_depth: 0,
                offset: 0,
                len: 32
            },
            Event::MemRead {
                frame_depth: 0,
                offset: 32,
                len: 32
            },
            Event::MemRead {
                frame_depth: 0,
                offset: 64,
                len: 32
            },
            Event::MemWrite {
                frame_depth: 0,
                offset: 96,
                len: 32
            },
        ]
    );
    let Event::Step {
        gas_before: next, ..
    } = rec.events[at + 6]
    else {
        panic!("the next step follows the op's events")
    };
    assert_eq!(next - gas_before, G_F_MUL);

    // Memory is expanded and charged as for `MCOPY`, from the highest operand.
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(0, 0);
    f.push_u64(13).push_u64(0).op(MSTORE);
    f.push_u64(0)
        .push_u64(1000)
        .push_u64(32)
        .xop(F_NEG, FIELD_256);
    support::return_top(f);
    let art = p.build(&profile(), Some(0)).unwrap();
    let mut rec = TraceRecorder::new(usize::MAX);
    let out = art.execute_observed(0, &[], &profile(), &mut rec).unwrap();
    let dynamic: Vec<u64> = rec
        .events
        .iter()
        .filter_map(|e| match *e {
            Event::DynamicGas { amount, .. } => Some(amount),
            _ => None,
        })
        .collect();
    let expansion = milkybar_vm::gas::memexp(32, 1056);
    assert_eq!(
        dynamic[..2],
        [3, expansion],
        "the first MSTORE, then the op"
    );
    assert!(matches!(out, Outcome::Success { gas_used, .. } if gas_used > G_F_ADD + expansion));
}

#[test]
fn f_sqrt_charges_16_s_squared_for_the_public_two_adicity() {
    let art = field_program(F_SQRT);
    // 2-adicity of m - 1: 2 for 13, 4 for 17, 0 extra for an invalid modulus.
    for (m, extra) in [(13, 16 * 4), (17, 16 * 16), (14, 0)] {
        let mut rec = TraceRecorder::new(usize::MAX);
        art.execute_observed(0, &[n(4), n(3), n(m)], &profile(), &mut rec)
            .unwrap();
        let at = rec
            .events
            .iter()
            .position(|e| matches!(e, Event::Precompile { .. }))
            .unwrap();
        let charged: Vec<u64> = rec.events[at..at + 6]
            .iter()
            .filter_map(|e| match *e {
                Event::DynamicGas { amount, .. } => Some(amount),
                _ => None,
            })
            .collect();
        assert_eq!(charged, if extra == 0 { vec![] } else { vec![extra] });
    }
}

#[test]
fn an_operand_past_the_memory_limit_traps() {
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(0, 0);
    f.push_u64(0)
        .push_u64(0)
        .push_u256(U256::ONE.shift_left(64))
        .push_u64(0);
    f.xop(F_ADD, FIELD_256).op(STOP);
    let art = p.build(&profile(), Some(0)).unwrap();
    let out = support::execute(&art, 0, &[], &profile()).unwrap();
    assert!(matches!(
        out,
        Outcome::Trap {
            kind: TrapKind::MemoryLimit,
            ..
        }
    ));
}

/// SplitMix64.
fn words(seed: u64) -> impl Iterator<Item = U256> {
    let mut s = seed;
    let mut next = move || {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    std::iter::repeat_with(move || U256([next(), next(), next(), next()]))
}

#[test]
fn secret_operands_do_not_change_gas_or_events() {
    let moduli = [p25519(), n(13), U256::MAX, n(2)];
    for op in OPS {
        let art = field_program(op);
        let k = arity(op) - 1;
        for (mi, &m) in moduli.iter().enumerate() {
            let mut rng = words(op as u64 * 16 + mi as u64);
            let mut first = None;
            for i in 0..64 {
                // Edge values first, then canonical and non-canonical randoms.
                let mut args: Vec<U256> = (0..k)
                    .map(|j| match i {
                        0 => U256::ZERO,
                        1 => m.wrapping_sub(U256::ONE),
                        2 => m,
                        3 => U256::MAX,
                        _ if j % 2 == 1 => rng.next().unwrap(),
                        _ => rng.next().unwrap().shift_right(i % 200),
                    })
                    .collect();
                args.push(m);
                let mut digest = TraceDigest::new();
                let out = art
                    .execute_observed(0, &args, &profile(), &mut digest)
                    .unwrap();
                let seen = (out.gas_used(), digest.count, digest.finish());
                assert_eq!(
                    *first.get_or_insert(seen),
                    seen,
                    "op {op} m {m:?} args {args:?}"
                );
            }
        }
    }
}
