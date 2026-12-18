//! Call protocol: a nested `REVERT` returns status 0 to the caller, while any
//! sticky failure aborts the whole invocation.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind};

fn profile() -> Profile {
    Profile::researcher(1_000_000_000)
}

fn output(p: &Program, entry: usize) -> Vec<u8> {
    match execute(p, entry, &profile()) {
        Outcome::Success { output, .. } => output,
        other => panic!("{other}"),
    }
}

fn execute(p: &Program, entry: usize, prof: &Profile) -> Outcome {
    let art = p.build(prof, Some(entry)).expect("verifies");
    support::execute(&art, entry, &[], prof).expect("executes")
}

/// Adds function 0 (`nrets = 2`), which reverts with the bytes `AB CD`.
fn reverting_callee(p: &mut Program) {
    p.func(0, 2)
        .push_u64(0xAB)
        .push_u64(0)
        .op(MSTORE8)
        .push_u64(0xCD)
        .push_u64(1)
        .op(MSTORE8)
        .push_u64(2)
        .push_u64(0)
        .op(REVERT);
}

#[test]
fn nested_revert_returns_status_zero_placeholders_and_returndata() {
    let mut p = Program::new();
    reverting_callee(&mut p);
    p.func(0, 0)
        .call(0)
        .op(DUP1)
        .push_u64(0)
        .op(MSTORE) // mem[0..32] = status
        .op(POP)
        .op(RETURNDATASIZE)
        .push_u64(32)
        .op(MSTORE) // mem[32..64] = returndatasize
        .push_u64(2) // len
        .push_u64(0) // src
        .push_u64(64) // dest
        .op(RETURNDATACOPY)
        .push_u64(96)
        .push_u64(0)
        .op(RETURN);
    let out = output(&p, 1);
    assert_eq!(out.len(), 96);
    assert_eq!((out[31], out[63]), (0, 2), "status 0, returndatasize 2");
    assert_eq!(&out[64..66], &[0xAB, 0xCD]);
}

#[test]
fn success_return_sets_status_one_and_clears_returndata() {
    let mut p = Program::new();
    p.func(0, 2).push_u64(7).push_u64(9).op(RET);
    p.func(0, 0)
        .call(0) // [7, 9, status]
        .op(DUP1)
        .push_u64(0)
        .op(MSTORE)
        .op(POP)
        .push_u64(32)
        .op(MSTORE)
        .push_u64(64)
        .op(MSTORE)
        .op(RETURNDATASIZE)
        .push_u64(96)
        .op(MSTORE)
        .push_u64(128)
        .push_u64(0)
        .op(RETURN);
    let out = output(&p, 1);
    assert_eq!(out.len(), 128);
    // status, ret_1, ret_0, returndatasize
    assert_eq!((out[31], out[63], out[95], out[127]), (1, 9, 7, 0));
}

#[test]
fn call_clears_stale_returndata() {
    let mut p = Program::new();
    reverting_callee(&mut p);
    p.func(0, 1).push_u64(1).op(RET);
    p.func(0, 0)
        .call(0)
        .op(POP)
        .call(1)
        .op(POP)
        .op(RETURNDATASIZE)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .push_u64(0)
        .op(RETURN);
    assert_eq!(output(&p, 2)[31], 0);
}

#[test]
fn top_level_revert_is_a_decidable_non_accept() {
    let mut p = Program::new();
    reverting_callee(&mut p);
    let art = p.build(&profile(), None).unwrap();
    let outcome = support::execute(&art, 0, &[], &profile()).unwrap();
    assert_eq!(outcome.class(), OutcomeClass::NormalRejection);
    assert!(!outcome.is_exhaustion());
    assert!(matches!(outcome, Outcome::Revert { ref output, .. } if output == &[0xAB, 0xCD]));
}

#[test]
fn sticky_failure_in_a_callee_aborts_the_invocation() {
    let mut p = Program::new();
    p.func(0, 0).push_u64(7).op(POP).trap(9);
    p.func(0, 0).call(0).op(STOP);
    let got = execute(&p, 1, &profile());
    assert!(
        matches!(
            got,
            Outcome::Trap {
                kind: TrapKind::User(9),
                ..
            }
        ),
        "{got}"
    );
    assert_eq!(got.class(), OutcomeClass::Unknown);

    // Gas for the CALL's base cost only: the callee runs out, never the caller.
    let mut p = Program::new();
    p.func(0, 0).push_u64(1).op(STOP);
    p.func(0, 0).call(0).push_u64(0).push_u64(0).op(RETURN);
    let mut prof = profile();
    prof.gas_limit = 41;
    assert_eq!(execute(&p, 1, &prof), Outcome::OutOfGas { gas_used: 41 });
}

#[test]
fn callee_memory_is_private_and_zeroed() {
    let mut p = Program::new();
    p.func(0, 0)
        .push_u64(0)
        .op(MLOAD)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .push_u64(0)
        .op(RETURN);
    p.func(0, 0)
        .push_u64(0xDEAD)
        .push_u64(0)
        .op(MSTORE)
        .call(0)
        .op(STOP);
    assert_eq!(output(&p, 1), vec![0u8; 32]);
}

#[test]
fn stop_inside_a_callee_ends_the_invocation_successfully() {
    let mut p = Program::new();
    p.func(0, 0).op(STOP);
    p.func(0, 0).call(0).op(STOP);
    assert!(output(&p, 1).is_empty());
}

#[test]
fn arguments_are_passed_in_order() {
    // The caller passes (1, 2): arg_0 = 1 is deepest, arg_1 = 2 on top.
    let mut p = Program::new();
    p.func(2, 2)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .op(MSTORE)
        .push_u64(32)
        .op(MLOAD)
        .push_u64(0)
        .op(MLOAD)
        .op(RET);
    p.func(0, 0)
        .push_u64(1)
        .push_u64(2)
        .call(0)
        .op(POP)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .op(MSTORE)
        .push_u64(64)
        .push_u64(0)
        .op(RETURN);
    let out = output(&p, 1);
    assert_eq!((out.len(), out[31], out[63]), (64, 2, 1));
}
