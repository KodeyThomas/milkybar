//! Call protocol: every `REVERT` ends the execution with its origin, and
//! `CALL`/`RET` carry no status word. Any sticky failure aborts the whole
//! invocation.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::{
    Event, FuncMeta, Isa, Outcome, OutcomeClass, RejectReason, RevertOrigin, TraceRecorder,
    TrapKind,
};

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
fn success_return_clears_returndata() {
    let mut p = Program::new();
    p.func(0, 2).push_u64(7).push_u64(9).op(RET);
    p.func(0, 0)
        .call(0) // [7, 9]
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .op(MSTORE)
        .op(RETURNDATASIZE)
        .push_u64(64)
        .op(MSTORE)
        .push_u64(96)
        .push_u64(0)
        .op(RETURN);
    let out = output(&p, 1);
    assert_eq!(out.len(), 96);
    // ret_1, ret_0, returndatasize
    assert_eq!((out[31], out[63], out[95]), (9, 7, 0));
}

#[test]
fn call_clears_stale_returndata() {
    // Function 0 returns two bytes through its result buffer; function 1 returns none.
    let mut p = Program::new();
    p.func(0, 0)
        .flags(FuncMeta::MRETS)
        .op(PUSH0)
        .push_u64(2)
        .op(RET);
    p.func(0, 1).push_u64(1).op(RET);
    p.func(0, 0)
        .call(0)
        .op(RETURNDATASIZE)
        .push_u64(32)
        .op(MSTORE)
        .call(1)
        .op(POP)
        .op(RETURNDATASIZE)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(64)
        .push_u64(0)
        .op(RETURN);
    let out = output(&p, 2);
    assert_eq!((out[31], out[63]), (0, 2), "cleared after 2 bytes");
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

/// Function 0 reverts with `AB CD`, function 1
/// (`nrets = 2`) returns `7, 9`, and function 2, the entry, calls 1 and then
/// 0, storing what it can between them.
fn revert_program() -> Program {
    let mut p = Program::new();
    reverting_callee(&mut p);
    p.func(0, 2).push_u64(7).push_u64(9).op(RET);
    p.func(0, 0)
        .call(1) // [7, 9]: no status word
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .op(MSTORE)
        .call(0)
        .op(POP)
        .op(POP)
        .push_u64(64)
        .push_u64(0)
        .op(RETURN);
    p
}

#[test]
fn callee_revert_ends_the_execution_with_its_origin() {
    let p = revert_program();
    let art = p.build(&profile(), Some(2)).expect("verifies");
    let mut trace = TraceRecorder::new(1 << 10);
    let got = art
        .execute_observed(2, &[], &profile(), &mut trace)
        .unwrap();
    assert_eq!(got, support::execute(&art, 2, &[], &profile()).unwrap());
    // `REVERT` is function 0's last instruction, at offset 12.
    let origin = RevertOrigin {
        function: 0,
        offset: 12,
    };
    let Outcome::Revert {
        ref output,
        origin: got_origin,
        ..
    } = got
    else {
        panic!("{got}")
    };
    assert_eq!((output.as_slice(), got_origin), (&[0xAB, 0xCD][..], origin));
    assert_eq!(got.class(), OutcomeClass::NormalRejection);
    // One `RET` from function 1, none from the reverting call, and nothing of
    // the entry runs after it.
    let rets = trace
        .events
        .iter()
        .filter(|e| matches!(e, Event::Ret))
        .count();
    assert_eq!(rets, 1);
    let Some(Event::Step { func, opcode, .. }) = trace
        .events
        .iter()
        .rev()
        .find(|e| matches!(e, Event::Step { .. }))
    else {
        panic!("no steps")
    };
    assert_eq!((*func, *opcode), (0, REVERT));
    // The callee's `REVERT` is the outcome's whole gas: nothing is charged
    // for a return to the entry.
    let steps: u64 = trace
        .events
        .iter()
        .filter_map(|e| match e {
            Event::Step { opcode, .. } => Isa::V2.info(*opcode).map(|i| i.gas),
            _ => None,
        })
        .sum();
    let dynamic: u64 = trace
        .events
        .iter()
        .filter_map(|e| match e {
            Event::DynamicGas { amount, .. } => Some(*amount),
            _ => None,
        })
        .sum();
    assert_eq!(got.gas_used(), steps + dynamic);
}

#[test]
fn call_and_ret_push_exactly_the_results() {
    // Without the revert, the entry returns `9, 7` as function 1 left them.
    let mut p = Program::new();
    p.func(0, 2).push_u64(7).push_u64(9).op(RET);
    p.func(0, 0)
        .call(0)
        .push_u64(0)
        .op(MSTORE)
        .push_u64(32)
        .op(MSTORE)
        .push_u64(64)
        .push_u64(0)
        .op(RETURN);
    let art = p.build(&profile(), Some(1)).expect("verifies");
    let Outcome::Success { output, .. } = support::execute(&art, 1, &[], &profile()).unwrap()
    else {
        panic!("not a success")
    };
    assert_eq!((output[31], output[63]), (9, 7));

    // A `POP` of a status word that is not there underflows the verifier.
    let mut p = Program::new();
    p.func(0, 0).op(RET);
    p.func(0, 0).call(0).op(POP).op(STOP);
    let got = p.build(&profile(), Some(1)).unwrap_err();
    assert!(
        matches!(got, RejectReason::StackUnderflow { func: 1, pc: 6, .. }),
        "{got}"
    );
}
