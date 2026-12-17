//! Call protocol: normal rejection vs sticky failure, spec §3.4, §10.2
//! layer 11.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind};

fn profile() -> Profile {
    Profile::researcher(1_000_000_000)
}

/// Function 0 rejects with the two bytes 0xAB 0xCD.
fn reverting_callee(p: &mut Program) {
    let f = p.func(0, 2);
    f.push_u64(0xAB);
    f.push_u64(0);
    f.op(opcode::MSTORE8);
    f.push_u64(0xCD);
    f.push_u64(1);
    f.op(opcode::MSTORE8);
    f.push_u64(2);
    f.push_u64(0);
    f.op(opcode::REVERT);
}

/// Function 1 returns the two words 7 and 9.
fn returning_callee(p: &mut Program) {
    let f = p.func(0, 2);
    f.push_u64(7);
    f.push_u64(9);
    f.op(opcode::RET);
}

#[test]
fn nested_revert_returns_status_zero_placeholders_and_returndata() {
    let mut p = Program::new();
    reverting_callee(&mut p);
    let caller = p.func(0, 0);
    caller.call(0); // [status]
    caller.op(opcode::DUP1);
    caller.push_u64(0);
    caller.op(opcode::MSTORE); // mem[0..32] = status
    caller.op(opcode::POP);
    caller.op(opcode::RETURNDATASIZE); // [2]
    caller.push_u64(32);
    caller.op(opcode::MSTORE); // mem[32..64] = returndatasize
    caller.push_u64(2); // len
    caller.push_u64(0); // src
    caller.push_u64(64); // dest
    caller.op(opcode::RETURNDATACOPY);
    caller.push_u64(96);
    caller.push_u64(0);
    caller.op(opcode::RETURN);

    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(output.len(), 96);
            assert_eq!(output[31], 0x00, "status word must be 0");
            assert_eq!(output[63], 0x02, "returndatasize must be 2");
            assert_eq!(&output[64..66], &[0xAB, 0xCD]);
        }
        other => panic!("nested REVERT must return to the caller, got {other}"),
    }
}

#[test]
fn success_return_sets_status_one_and_clears_returndata() {
    let mut p = Program::new();
    returning_callee(&mut p);
    let caller = p.func(0, 0);
    caller.call(0); // [7, 9, status]
    caller.op(opcode::DUP1);
    caller.push_u64(0);
    caller.op(opcode::MSTORE); // status
    caller.op(opcode::POP);
    caller.push_u64(32);
    caller.op(opcode::MSTORE); // 9
    caller.push_u64(64);
    caller.op(opcode::MSTORE); // 7
    caller.op(opcode::RETURNDATASIZE);
    caller.push_u64(96);
    caller.op(opcode::MSTORE); // 0
    caller.push_u64(128);
    caller.push_u64(0);
    caller.op(opcode::RETURN);

    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(output.len(), 128);
            assert_eq!(output[31], 0x01, "status word must be 1");
            assert_eq!(output[63], 9, "ret_1 is pushed last, just below status");
            assert_eq!(output[95], 7, "ret_0 sits beneath ret_1");
            assert_eq!(output[127], 0, "returndata is cleared by a successful RET");
        }
        other => panic!("{other}"),
    }
}

#[test]
fn call_clears_stale_returndata() {
    let mut p = Program::new();
    reverting_callee(&mut p); // function 0
    let ok = p.func(0, 1); // function 1
    ok.push_u64(1);
    ok.op(opcode::RET);
    let caller = p.func(0, 0); // function 2
    caller.call(0);
    caller.op(opcode::POP);
    caller.call(1);
    caller.op(opcode::POP);
    caller.op(opcode::RETURNDATASIZE);
    caller.push_u64(0);
    caller.op(opcode::MSTORE);
    caller.push_u64(32);
    caller.push_u64(0);
    caller.op(opcode::RETURN);

    let prof = profile();
    let art = p.build(&prof, Some(2)).unwrap();
    match art.execute(2, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(output[31], 0, "a new CALL must clear stale rejection bytes")
        }
        other => panic!("{other}"),
    }
}

#[test]
fn top_level_revert_is_a_decidable_non_accept() {
    let mut p = Program::new();
    reverting_callee(&mut p);
    let prof = profile();
    let art = p.build(&prof, None).unwrap();
    let outcome = art.execute(0, &[], &prof).unwrap();
    assert_eq!(outcome.class(), OutcomeClass::NormalRejection);
    assert!(!outcome.is_exhaustion());
    match outcome {
        Outcome::Revert { output, .. } => assert_eq!(output, vec![0xAB, 0xCD]),
        other => panic!("{other}"),
    }
}

#[test]
fn sticky_trap_in_a_callee_aborts_the_whole_invocation() {
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.push_u64(7);
    callee.op(opcode::POP);
    callee.trap(9);
    let caller = p.func(0, 0);
    caller.call(0);
    caller.op(opcode::STOP);

    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Trap { kind, .. } => {
            assert_eq!(kind, TrapKind::User(9));
        }
        other => panic!("a callee trap must not produce a status word, got {other}"),
    }
    assert_eq!(
        art.execute(1, &[], &prof).unwrap().class(),
        OutcomeClass::Unknown
    );
}

#[test]
fn gas_exhaustion_in_a_callee_never_returns_to_the_caller() {
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.push_u64(1);
    callee.op(opcode::STOP);
    let caller = p.func(0, 0);
    caller.call(0);
    caller.push_u64(0);
    caller.push_u64(0);
    caller.op(opcode::RETURN);

    let mut prof = profile();
    prof.gas_limit = 41; // the CALL's base cost, nothing left for the callee
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::OutOfGas { gas_used } => assert_eq!(gas_used, 41),
        other => panic!("callee OutOfGas must be sticky, got {other}"),
    }
}

#[test]
fn callee_cannot_read_the_callers_memory() {
    // The callee's linear memory starts zeroed and is private: it returns its
    // own memory contents, which must be zero even though the caller wrote a
    // marker into its own frame first.
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.push_u64(0);
    callee.op(opcode::MLOAD);
    callee.push_u64(0);
    callee.op(opcode::MSTORE);
    callee.push_u64(32);
    callee.push_u64(0);
    callee.op(opcode::RETURN);
    let caller = p.func(0, 0);
    caller.push_u64(0xDEAD);
    caller.push_u64(0);
    caller.op(opcode::MSTORE);
    caller.call(0);
    caller.op(opcode::STOP);

    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(
                output,
                vec![0u8; 32],
                "callee memory must be private and zeroed"
            )
        }
        other => panic!("{other}"),
    }
}

#[test]
fn stop_inside_a_callee_ends_the_invocation_successfully() {
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.op(opcode::STOP);
    let caller = p.func(0, 0);
    caller.call(0);
    caller.op(opcode::STOP);
    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => assert!(output.is_empty()),
        other => panic!("{other}"),
    }
}

#[test]
fn arguments_are_passed_in_order() {
    // Callee takes two words and returns them; the caller passes (1, 2) so
    // arg_0 = 1 is deepest and arg_1 = 2 is on top.
    let mut p = Program::new();
    let callee = p.func(2, 2);
    callee.push_u64(0);
    callee.op(opcode::MSTORE); // arg_1 (top) to mem[0]
    callee.push_u64(32);
    callee.op(opcode::MSTORE); // arg_0 to mem[32]
    callee.push_u64(32);
    callee.op(opcode::MLOAD); // arg_0
    callee.push_u64(0);
    callee.op(opcode::MLOAD); // arg_1
    callee.op(opcode::RET);
    let caller = p.func(0, 0);
    caller.push_u64(1);
    caller.push_u64(2);
    caller.call(0); // [1, 2, status]
    caller.op(opcode::POP);
    caller.push_u64(0);
    caller.op(opcode::MSTORE);
    caller.push_u64(32);
    caller.op(opcode::MSTORE);
    caller.push_u64(64);
    caller.push_u64(0);
    caller.op(opcode::RETURN);

    let prof = profile();
    let art = p.build(&prof, Some(1)).unwrap();
    match art.execute(1, &[], &prof).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(output.len(), 64);
            assert_eq!(output[31], 2, "top of stack is arg_1");
            assert_eq!(output[63], 1, "arg_0 is the deepest argument");
        }
        other => panic!("{other}"),
    }
}
