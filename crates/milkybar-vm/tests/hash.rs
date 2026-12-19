//! The `vm-isa-2` hash compression ops through the VM: in-place results, the
//! verifier's stack rules, gas, events and constant-time event streams. The
//! oracle crate checks the compressions themselves against the FIPS vectors.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::gas::{G_KECCAK_F1600, G_SHA256_BLOCK, G_SHA512_BLOCK};
use milkybar_vm::opcode::*;
use milkybar_vm::precompile::*;
use milkybar_vm::{
    Event, Isa, Outcome, Profile, RejectReason, TraceDigest, TraceRecorder, U256, VerifiedArtifact,
};

const OPS: [(u8, u64); 3] = [
    (SHA256_BLOCK, G_SHA256_BLOCK),
    (SHA512_BLOCK, G_SHA512_BLOCK),
    (KECCAK_F1600, G_KECCAK_F1600),
];

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

/// Stores the state and block arguments from 0, runs `XOP op 0` on them and
/// returns the state.
fn program(op: u8) -> VerifiedArtifact {
    let layout = operands(op, 0).expect("assigned");
    let k: usize = layout.inputs.iter().sum();
    let mut p = Program::with_isa(Isa::V2);
    let f = p.func(k as u16, 0);
    for i in (0..k as u64).rev() {
        f.push_u64(32 * i).op(MSTORE);
    }
    // The block (if any) follows the state; the state is popped first.
    if let [state, _] = layout.inputs {
        f.push_u64(32 * *state as u64);
    }
    f.push_u64(0).xop(op, 0);
    f.push_u64(32 * layout.output as u64).push_u64(0).op(RETURN);
    p.build(&profile(), Some(0)).expect("verifies")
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

fn args(op: u8, seed: u64) -> Vec<U256> {
    let k = operands(op, 0).unwrap().inputs.iter().sum();
    words(seed).take(k).collect()
}

#[test]
fn the_ops_update_the_state_in_place_and_push_nothing() {
    for (op, _) in OPS {
        let art = program(op);
        for seed in 0..32 {
            let args = args(op, seed);
            let out = support::execute(&art, 0, &args, &profile()).unwrap();
            let Outcome::Success { output, .. } = out else {
                panic!("{out}")
            };
            let got: Vec<U256> = output.chunks(32).map(U256::from_be_slice).collect();
            let want = run_hash(op, &args);
            assert_eq!(got, want, "op {op:#x} seed {seed}");
            // Only the low 32 or 64 bits of each slot are read and written.
            let bits = if op == SHA256_BLOCK { 32 } else { 64 };
            assert!(got.iter().all(|w| w.shift_right(bits) == U256::ZERO));
            let low: Vec<U256> = args
                .iter()
                .map(|w| U256::from_u64(w.0[0] & (u64::MAX >> (64 - bits))))
                .collect();
            assert_eq!(run_hash(op, &low), want, "op {op:#x} seed {seed}");
        }
    }
}

#[test]
fn the_verifier_applies_each_op_stack_effect() {
    for (op, _) in OPS {
        let k = operands(op, 0).unwrap().inputs.len() as u64;
        let build = |pushes: u64, pops: u64| {
            let mut p = Program::with_isa(Isa::V2);
            let f = p.func(0, 0);
            (0..pushes).for_each(|_| {
                f.push_u64(0);
            });
            f.xop(op, 0);
            (0..pops).for_each(|_| {
                f.op(POP);
            });
            f.op(STOP);
            p.build(&profile(), Some(0))
        };
        assert!(build(k, 0).is_ok(), "op {op:#x}");
        let err = build(k - 1, 0).unwrap_err();
        assert!(
            matches!(err, RejectReason::StackUnderflow { needed, height, .. } if (needed, height) == (k, k - 1)),
            "op {op:#x}: {err:?}"
        );
        // Nothing is pushed: a pop after the op underflows.
        let err = build(k, 1).unwrap_err();
        assert!(
            matches!(err, RejectReason::StackUnderflow { height: 0, .. }),
            "op {op:#x}: {err:?}"
        );
    }
}

#[test]
fn gas_and_events_cover_the_op_and_its_operand_ranges() {
    for (op, gas) in OPS {
        let layout = operands(op, 0).unwrap();
        let mut rec = TraceRecorder::new(usize::MAX);
        program(op)
            .execute_observed(0, &args(op, 1), &profile(), &mut rec)
            .unwrap();
        let at = rec
            .events
            .iter()
            .position(|e| matches!(e, Event::Step { opcode: XOP, .. }))
            .unwrap();
        let Event::Step { pc, gas_before, .. } = rec.events[at] else {
            unreachable!()
        };
        // Memory expansion, if any, is charged first.
        let at = at + usize::from(matches!(rec.events[at + 1], Event::DynamicGas { .. }));
        let mut want = vec![Event::Precompile {
            pc,
            op,
            mode: 0,
            gas,
            digest: 0,
        }];
        let mut offset = 0;
        for &slots in layout.inputs {
            let len = 32 * slots as u64;
            want.push(Event::MemRead {
                frame_depth: 0,
                offset,
                len,
            });
            offset += len;
        }
        want.push(Event::MemWrite {
            frame_depth: 0,
            offset: 0,
            len: 32 * layout.output as u64,
        });
        assert_eq!(rec.events[at + 1..at + 1 + want.len()], want, "op {op:#x}");
        let Event::Step {
            gas_before: next, ..
        } = rec.events[at + 1 + want.len()]
        else {
            panic!("the next step follows the op's events")
        };
        let expansion: u64 = rec.events[..at + 1]
            .iter()
            .rev()
            .take_while(|e| !matches!(e, Event::Step { .. }))
            .map(|e| match *e {
                Event::DynamicGas { amount, .. } => amount,
                _ => 0,
            })
            .sum();
        assert_eq!(next - gas_before, gas + expansion, "op {op:#x}");
    }
}

#[test]
fn the_input_does_not_change_gas_or_events() {
    for (op, _) in OPS {
        let art = program(op);
        let k = args(op, 0).len();
        let mut first = None;
        for seed in 0..64 {
            let args = match seed {
                0 => vec![U256::ZERO; k],
                1 => vec![U256::MAX; k],
                _ => args(op, seed),
            };
            let mut digest = TraceDigest::new();
            let out = art
                .execute_observed(0, &args, &profile(), &mut digest)
                .unwrap();
            let seen = (out.gas_used(), digest.count, digest.finish());
            assert_eq!(*first.get_or_insert(seen), seen, "op {op:#x} seed {seed}");
        }
    }
}
