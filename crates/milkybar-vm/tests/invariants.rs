//! Live-memory and precedence boundaries around `CALL`, `RETURNDATACOPY` and
//! a callee's `REVERT`, each cross-checked against the reference interpreter.

mod support;

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::{Outcome, OutcomeClass, RevertOrigin, TrapKind};
use support::run_both;

fn profile(stack: u64, memory: u64, depth: u64) -> Profile {
    let mut p = Profile::researcher(1_000_000_000);
    p.stack_words_per_frame = stack;
    p.memory_bytes = memory;
    p.call_depth = depth;
    p
}

/// Function 0 (`nargs = 1`, `nrets = 50`) runs `callee`; function 1 pushes
/// 900 words and calls it.
fn deep_call(callee: impl FnOnce(&mut FuncAsm)) -> Program {
    let mut p = Program::new();
    callee(p.func(1, 50));
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.call(0).op(STOP);
    p
}

#[test]
fn call_checks_post_return_live_memory_not_only_the_current_state() {
    // During the call 28,928 bytes fit; after return 30,464 would not.
    let p = deep_call(|f| {
        f.op(STOP);
    });
    let got = run_both(&p, 1, &[], &profile(1_000, 29_000, 10));
    // 900 PUSH1 plus the CALL base; the CALL sits at pc 1 + 900 * 2.
    assert_eq!(
        got,
        Outcome::Trap {
            kind: TrapKind::MemoryLimit,
            pc: 1_801,
            gas_used: 900 * 3 + 40
        }
    );
    assert_eq!(got.class(), OutcomeClass::Unknown);
}

#[test]
fn call_succeeds_when_the_post_return_state_fits() {
    let p = deep_call(|f| {
        f.op(STOP);
    });
    let got = run_both(&p, 1, &[], &profile(1_000, 30_464, 10));
    assert_eq!(
        got,
        Outcome::Success {
            output: vec![],
            gas_used: 900 * 3 + 40
        }
    );
}

#[test]
fn returndatacopy_reports_source_bounds_before_destination_memory() {
    // No returndata, `len = 1000`, 256-byte memory.
    let mut p = Program::new();
    p.func(0, 0)
        .push_u64(1_000)
        .push_u64(0)
        .push_u64(0)
        .op(RETURNDATACOPY)
        .op(STOP);
    let got = run_both(&p, 0, &[], &profile(64, 256, 4));
    assert!(
        matches!(
            got,
            Outcome::Trap {
                kind: TrapKind::ReturndataOutOfBounds,
                ..
            }
        ),
        "{got}"
    );
}

/// Function 0 (`nargs = 1`) reverts with 64 zero bytes; function 1 pushes 900
/// words and calls it.
fn revert_64() -> Program {
    let mut p = Program::new();
    p.func(1, 0).push_u64(64).op(PUSH0).op(REVERT);
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.call(0).op(STOP);
    p
}

#[test]
fn callee_revert_traps_before_dynamic_gas() {
    // The CALL fits at 29,055 bytes, but the `REVERT`'s expansion and output need 29,056.
    let got = run_both(&revert_64(), 1, &[], &profile(1_000, 29_055, 10));
    // 900 PUSH1 and the CALL base; the callee's PUSH1, PUSH0 and `REVERT` base; no expansion
    // or copy gas.
    assert_eq!(
        got,
        Outcome::Trap {
            kind: TrapKind::MemoryLimit,
            pc: 3, // the callee's `REVERT`
            gas_used: 900 * 3 + 40 + 3 + 2 + 5
        }
    );
}

#[test]
fn callee_revert_ends_the_execution_when_it_fits() {
    let got = run_both(&revert_64(), 1, &[], &profile(1_000, 29_056, 10));
    assert_eq!(
        got,
        Outcome::Revert {
            output: vec![0; 64],
            gas_used: 900 * 3 + 40 + 3 + 2 + 5 + 6 + 6,
            origin: RevertOrigin {
                function: 0,
                offset: 3
            },
        }
    );
    assert_eq!(got.class(), OutcomeClass::NormalRejection);
}
