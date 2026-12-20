//! `vm-isa-2` argument and result buffers (rework M4a, `README.md` R5): a `MARGS` `CALL` copies
//! `mem[offset, offset + len)` of the caller into the callee's argument buffer, which
//! `ARGDATASIZE` and `ARGDATACOPY` read; an `MRETS` `RET` copies a range of the callee's memory
//! into the caller's return data. Each copy costs `3 * words(len)` plus the copying frame's
//! memory expansion.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::{
    Event, FuncMeta, HostError, Isa, Outcome, Profile, TraceRecorder, TrapKind, U256,
    VerifiedArtifact,
};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000)
    }
}

/// Bytes `1..=64`, which the entry of [`echo`] stores at 0.
fn pattern() -> Vec<u8> {
    (1..=64).collect()
}

/// Function 0 (`MARGS | MRETS`, one argument, one result) copies its argument buffer to its
/// memory at 0 and returns `x + 1` and that buffer. Function 1, the entry, takes `(offset, len)`,
/// stores [`pattern`] at 0, calls 0 with `x = 41` and `mem[offset, offset + len)`, copies the
/// result buffer to 100, stores the word result at 200 and returns `mem[100, 232)`.
fn echo() -> VerifiedArtifact {
    let mut p = Program::with_isa(Isa::V2);
    p.func(1, 1)
        .flags(FuncMeta::MARGS | FuncMeta::MRETS)
        .op(ARGDATASIZE)
        .op(PUSH0)
        .op(PUSH0)
        .op(ARGDATACOPY)
        .push_u64(1)
        .op(ADD)
        .op(PUSH0)
        .op(ARGDATASIZE)
        .op(RET);
    let bytes = pattern();
    let (low, high) = bytes.split_at(32);
    let entry = p.func(2, 0);
    entry.push_bytes(low).op(PUSH0).op(MSTORE);
    entry.push_bytes(high).push_u64(32).op(MSTORE);
    entry.push_u64(41).op(SWAP1 + 1).op(SWAP1).call(0);
    entry
        .op(RETURNDATASIZE)
        .op(PUSH0)
        .push_u64(100)
        .op(RETURNDATACOPY);
    entry.push_u64(200).op(MSTORE);
    entry.push_u64(132).push_u64(100).op(RETURN);
    p.build(&profile(), Some(1)).expect("verifies")
}

fn run(art: &VerifiedArtifact, entry: usize, args: &[U256], p: &Profile) -> (Outcome, Vec<Event>) {
    let out = support::execute(art, entry, args, p).expect("executes");
    let mut trace = TraceRecorder::new(usize::MAX);
    art.execute_observed(entry, args, p, &mut trace).unwrap();
    (out, trace.events)
}

/// The pc of the first step with opcode `op` in function `func`.
fn pc_of(events: &[Event], func: usize, op: u8) -> u32 {
    events
        .iter()
        .find_map(|e| match *e {
            Event::Step {
                func: f,
                pc,
                opcode,
                ..
            } if (f, opcode) == (func, op) => Some(pc),
            _ => None,
        })
        .expect("the step ran")
}

/// The dynamic gas charged at `pc`, in order.
fn dynamic_at(events: &[Event], at: u32) -> Vec<u64> {
    events
        .iter()
        .filter_map(|e| match *e {
            Event::DynamicGas { pc, amount } if pc == at => Some(amount),
            _ => None,
        })
        .collect()
}

fn words(args: [u64; 2]) -> [U256; 2] {
    args.map(U256::from_u64)
}

#[test]
fn buffers_carry_exact_byte_ranges_both_ways() {
    let art = echo();
    let (out, events) = run(&art, 1, &words([3, 37]), &profile());
    let Outcome::Success { output, gas_used } = out else {
        panic!("{out}")
    };
    assert_eq!(output[..37], pattern()[3..40]);
    assert!(output[37..100].iter().all(|&b| b == 0));
    assert_eq!(U256::from_be_slice(&output[100..]), U256::from_u64(42));
    // Both buffers lie in memory already there: each copy is `3 * words(37)`.
    let (call, ret) = (pc_of(&events, 1, CALL), pc_of(&events, 0, RET));
    assert_eq!(dynamic_at(&events, call), [6]);
    assert_eq!(dynamic_at(&events, ret), [6]);
    // Each copy reads its source range in the copying frame.
    let read = |frame_depth, offset| Event::MemRead {
        frame_depth,
        offset,
        len: 37,
    };
    let at = |e: Event| events.iter().position(|x| *x == e).expect("event");
    assert!(at(read(0, 3)) < at(Event::Call { target: 0 }));
    assert!(at(read(1, 0)) < at(Event::Ret));
    // Gas is the static prices plus every dynamic charge.
    let total: u64 = events
        .iter()
        .map(|e| match *e {
            Event::Step { opcode, .. } => Isa::V2.info(opcode).unwrap().gas,
            Event::DynamicGas { amount, .. } => amount,
            _ => 0,
        })
        .sum();
    assert_eq!(gas_used, total);
}

#[test]
fn a_buffer_past_the_callers_memory_expands_it() {
    let art = echo();
    let (out, events) = run(&art, 1, &words([60, 40]), &profile());
    let Outcome::Success { output, .. } = out else {
        panic!("{out}")
    };
    assert_eq!(output[..4], pattern()[60..]);
    assert!(output[4..40].iter().all(|&b| b == 0));
    // 64 to 128 bytes of caller memory (6 gas), then `3 * words(40)`.
    assert_eq!(dynamic_at(&events, pc_of(&events, 1, CALL)), [12]);
}

#[test]
fn an_empty_buffer_ignores_its_offset() {
    let art = echo();
    let args = [U256::MAX, U256::ZERO];
    let (out, events) = run(&art, 1, &args, &profile());
    let Outcome::Success { output, .. } = out else {
        panic!("{out}")
    };
    assert!(output[..100].iter().all(|&b| b == 0));
    assert_eq!(U256::from_be_slice(&output[100..]), U256::from_u64(42));
    assert!(dynamic_at(&events, pc_of(&events, 1, CALL)).is_empty());
    assert!(dynamic_at(&events, pc_of(&events, 0, RET)).is_empty());
}

#[test]
fn buffer_limits_trap_before_any_dynamic_gas() {
    let art = echo();
    let p = profile();
    // An argument buffer longer than the memory bound.
    let (out, events) = run(&art, 1, &words([0, p.memory_bytes + 1]), &p);
    let call = pc_of(&events, 1, CALL);
    assert!(
        matches!(out, Outcome::Trap { kind: TrapKind::MemoryLimit, pc, .. } if pc == call),
        "{out}"
    );
    assert!(dynamic_at(&events, call).is_empty());
    // A result buffer longer than the memory bound.
    let mut prog = Program::with_isa(Isa::V2);
    prog.func(0, 0)
        .flags(FuncMeta::MRETS)
        .op(PUSH0)
        .push_u64(p.memory_bytes + 1)
        .op(RET);
    prog.func(0, 0).call(0).op(STOP);
    let art = prog.build(&p, Some(1)).unwrap();
    let (out, events) = run(&art, 1, &[], &p);
    let ret = pc_of(&events, 0, RET);
    assert!(
        matches!(out, Outcome::Trap { kind: TrapKind::MemoryLimit, pc, .. } if pc == ret),
        "{out}"
    );
    // Out of gas at the copy itself.
    let art = echo();
    let (_, events) = run(&art, 1, &words([3, 37]), &p);
    let before = events
        .iter()
        .find_map(|e| match *e {
            Event::Step {
                opcode: CALL,
                gas_before,
                ..
            } => Some(gas_before),
            _ => None,
        })
        .unwrap();
    let tight = Profile {
        gas_limit: before + 40 + 5,
        ..p
    };
    let (out, events) = run(&art, 1, &words([3, 37]), &tight);
    assert_eq!(
        out,
        Outcome::OutOfGas {
            gas_used: before + 45
        }
    );
    assert_eq!(dynamic_at(&events, pc_of(&events, 1, CALL)), [6]);
}

#[test]
fn argdatacopy_past_the_buffer_traps() {
    let p = profile();
    // The callee copies `ARGDATASIZE` bytes from `src`.
    let program = |src: U256| {
        let mut prog = Program::with_isa(Isa::V2);
        prog.func(0, 0)
            .flags(FuncMeta::MARGS)
            .op(ARGDATASIZE)
            .push_u256(src)
            .op(PUSH0)
            .op(ARGDATACOPY)
            .op(RET);
        prog.func(0, 0).op(PUSH0).push_u64(5).call(0).op(STOP);
        prog.build(&p, Some(1)).unwrap()
    };
    let ok = program(U256::ZERO);
    assert!(matches!(run(&ok, 1, &[], &p).0, Outcome::Success { .. }));
    for src in [U256::ONE, U256::MAX] {
        let art = program(src);
        let (out, events) = run(&art, 1, &[], &p);
        let copy = pc_of(&events, 0, ARGDATACOPY);
        assert!(
            matches!(out, Outcome::Trap { kind: TrapKind::ArgdataOutOfBounds, pc, .. } if pc == copy),
            "{out}"
        );
    }
    assert_eq!(
        TrapKind::ArgdataOutOfBounds.to_string(),
        "ArgdataOutOfBounds"
    );
}

#[test]
fn a_buffer_function_is_no_entry() {
    let art = echo();
    let got = art.execute(0, &[U256::ONE], &profile());
    let want = HostError::EntryUsesBuffer {
        entry: 0,
        fflags: FuncMeta::MARGS | FuncMeta::MRETS,
    };
    assert_eq!(got, Err(want.clone()));
    assert_eq!(
        want.to_string(),
        "entry function 0 has buffer flags 0x03; an entry must have none"
    );
}

/// The argument buffer counts toward live memory while the callee runs: the smallest memory
/// bound a call fits in grows by exactly the buffer's length when nothing else changes.
#[test]
fn the_argument_buffer_counts_toward_live_memory() {
    // The entry writes 64 bytes, then passes `len` of them to a callee that only returns.
    let mut prog = Program::with_isa(Isa::V2);
    prog.func(0, 0).flags(FuncMeta::MARGS).op(RET);
    prog.func(1, 0)
        .op(PUSH0)
        .push_u64(32)
        .op(MSTORE)
        .op(PUSH0)
        .op(SWAP1)
        .call(0)
        .op(STOP);
    let art = prog.build(&profile(), Some(1)).unwrap();
    let fits = |len: u64, memory_bytes: u64| {
        let p = Profile {
            memory_bytes,
            ..profile()
        };
        let out = art.execute(1, &[U256::from_u64(len)], &p).unwrap();
        matches!(out, Outcome::Success { .. })
    };
    let smallest = |len| (1..1 << 12).find(|&m| fits(len, m)).expect("fits");
    assert_eq!(smallest(64) - smallest(33), 31);
    assert_eq!(smallest(1) - smallest(0), 1);
}
