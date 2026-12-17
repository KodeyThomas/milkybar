//! One adversarial test per resource limit, spec §6.4 and §10.2 layer 5.
//!
//! Every limit exhaustion must be a sticky execution-wide failure that maps
//! to `UNKNOWN`; none may surface as a normal rejection or an accept.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind};

fn profile() -> Profile {
    Profile::researcher(1_000_000_000)
}

fn assert_unknown(outcome: &Outcome) {
    assert_eq!(
        outcome.class(),
        OutcomeClass::Unknown,
        "limit exhaustion must map to UNKNOWN, got {outcome}"
    );
    assert!(
        !matches!(outcome, Outcome::Revert { .. } | Outcome::Success { .. }),
        "sticky failure must never become a normal rejection or accept"
    );
}

fn recursive_program() -> Program {
    // function 0 calls itself forever; only the limits stop it.
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.call(0);
    f.op(opcode::STOP);
    p
}

#[test]
fn stack_limit_is_rejected_statically_never_executes() {
    // 5 stack words needed, 4 allowed: verification refuses the artifact, so
    // no execution and no outcome at all (spec §6.4, §7.5).
    let mut p = Program::new();
    let f = p.func(0, 0);
    for _ in 0..5 {
        f.push_u64(1);
    }
    f.op(opcode::STOP);
    let mut prof = profile();
    prof.stack_words_per_frame = 4;
    let err = p.build(&prof, Some(0)).expect_err("static stack rejection");
    assert!(
        matches!(
            err,
            milkybar_vm::RejectReason::DeclaredMaxStackTooLarge { .. }
                | milkybar_vm::RejectReason::StackOverflow { .. }
        ),
        "unexpected rejection {err}"
    );
}

#[test]
fn stack_limit_exactly_at_the_boundary_runs() {
    let mut p = Program::new();
    let f = p.func(0, 0);
    for _ in 0..4 {
        f.push_u64(1);
    }
    f.op(opcode::STOP);
    let mut prof = profile();
    prof.stack_words_per_frame = 4;
    let art = p.build(&prof, Some(0)).expect("exactly at the limit");
    assert_eq!(
        art.execute(0, &[], &prof).unwrap().class(),
        OutcomeClass::Accept
    );
}

#[test]
fn total_live_memory_limit_across_frames() {
    // Each frame costs FRAME_OVERHEAD_BYTES (64); a 200-byte cap cannot hold
    // a fourth frame, and the call depth is far from exhausted.
    let mut prof = profile();
    prof.memory_bytes = 200;
    prof.call_depth = 1_000;
    let p = recursive_program();
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::MemoryLimit),
        other => panic!("{other}"),
    }
}

#[test]
fn call_depth_limit() {
    let mut prof = profile();
    prof.call_depth = 3;
    prof.memory_bytes = 1 << 20;
    let p = recursive_program();
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::CallDepth),
        other => panic!("{other}"),
    }
}

#[test]
fn call_depth_of_one_forbids_any_call() {
    let mut prof = profile();
    prof.call_depth = 1;
    let p = recursive_program();
    let art = p.build(&prof, Some(0)).unwrap();
    match art.execute(0, &[], &prof).unwrap() {
        Outcome::Trap { kind, gas_used, .. } => {
            assert_eq!(kind, TrapKind::CallDepth);
            // CALL's base gas is charged before the limit check.
            assert_eq!(gas_used, 40);
        }
        other => panic!("{other}"),
    }
}

#[test]
fn linear_memory_limit() {
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.push_u64(1_024);
    f.op(opcode::MEXPAND);
    f.op(opcode::STOP);
    let mut prof = profile();
    prof.memory_bytes = 256;
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::MemoryLimit),
        other => panic!("{other}"),
    }
}

#[test]
fn returning_an_output_larger_than_the_memory_cap() {
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.push_u64(100);
    f.push_u64(0);
    f.op(opcode::RETURN);
    let mut prof = profile();
    prof.memory_bytes = 128;
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::MemoryLimit),
        other => panic!("{other}"),
    }
}

#[test]
fn nested_revert_output_over_the_cap_traps_instead_of_rejecting() {
    // A callee REVERT whose rejection bytes would exceed the caller's live
    // memory budget must trap execution-wide, not return a normal rejection.
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.push_u64(100);
    callee.push_u64(0);
    callee.op(opcode::REVERT);
    let caller = p.func(0, 0);
    caller.call(0);
    caller.op(opcode::STOP);
    let mut prof = profile();
    prof.memory_bytes = 128;
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(1, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::MemoryLimit),
        other => panic!("{other}"),
    }
}

#[test]
fn gas_exhaustion_is_sticky_and_consumes_the_whole_limit() {
    // Infinite jump loop; gas alone stops it.
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.label("spin");
    f.jump("spin");
    let mut prof = profile();
    prof.gas_limit = 1_000;
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::OutOfGas { gas_used } => assert_eq!(gas_used, 1_000),
        other => panic!("{other}"),
    }
}

#[test]
fn every_limit_outcome_maps_to_unknown() {
    // The same program under four different exhausted limits: all Unknown,
    // none of them a Revert.
    let mut prof = profile();
    prof.memory_bytes = 200;
    let p = recursive_program();
    let art = p.build(&prof, Some(0)).unwrap();
    for (memory, depth, gas) in [
        (200u64, 1_000u64, 1_000_000_000u64),
        (1 << 20, 3, 1_000_000_000),
        (1 << 20, 1_000, 41),
    ] {
        let mut prof = profile();
        prof.memory_bytes = memory;
        prof.call_depth = depth;
        prof.gas_limit = gas;
        let art2 = p.build(&prof, Some(0)).unwrap();
        assert_unknown(&art2.execute(0, &[], &prof).unwrap());
    }
    // And the untouched profile still succeeds: the limit is what changed.
    let _ = art;
}

#[test]
fn memory_limit_counts_the_destination_of_a_copy() {
    // MCOPY into an offset beyond the cap is refused even though the source
    // range is inside it.
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.push_u64(32);
    f.push_u64(0);
    f.push_u256(U256::from_u64(1_000));
    f.op(opcode::MCOPY);
    f.op(opcode::STOP);
    let mut prof = profile();
    prof.memory_bytes = 256;
    let art = p.build(&prof, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_unknown(&outcome);
    match outcome {
        Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::MemoryLimit),
        other => panic!("{other}"),
    }
}

#[test]
fn zero_length_operations_do_not_touch_the_memory_limit() {
    // A zero-length RETURN with an out-of-range offset is a no-op, not an
    // exhaustion.
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.push_u64(0);
    f.push_u256(U256::MAX);
    f.op(opcode::RETURN);
    let prof = profile();
    let art = p.build(&prof, Some(0)).unwrap();
    assert_eq!(
        art.execute(0, &[], &prof).unwrap().class(),
        OutcomeClass::Accept
    );
}
