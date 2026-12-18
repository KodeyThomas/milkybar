//! Live-memory and precedence boundaries around `CALL`, `RETURNDATACOPY` and
//! nested `REVERT`, each cross-checked against the reference interpreter.

mod support;

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind};
use support::run_both;

fn profile(stack: u64, memory: u64, depth: u64) -> Profile {
    let mut p = Profile::researcher(1_000_000_000);
    p.stack_words_per_frame = stack;
    p.memory_bytes = memory;
    p.call_depth = depth;
    p
}

/// Reverts with the single byte `0xAB`.
fn revert_ab(f: &mut FuncAsm) {
    f.push_u64(0xAB).push_u64(0).op(MSTORE8);
    f.push_u64(1).push_u64(0).op(REVERT);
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
    // One byte of returndata, `len = 1000`, 256-byte memory.
    let mut p = Program::new();
    revert_ab(p.func(0, 0));
    let caller = p.func(0, 0);
    caller.call(0).op(POP);
    caller
        .push_u64(1_000)
        .push_u64(0)
        .push_u64(0)
        .op(RETURNDATACOPY)
        .op(STOP);
    let got = run_both(&p, 1, &[], &profile(64, 256, 4));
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

#[test]
fn nested_revert_traps_before_dynamic_gas() {
    // The CALL fits at 30,464 bytes but installing the REVERT needs 30,465.
    let p = deep_call(revert_ab);
    let got = run_both(&p, 1, &[], &profile(1_000, 30_464, 10));
    match got {
        Outcome::Trap { kind, gas_used, .. } => {
            assert_eq!(kind, TrapKind::MemoryLimit);
            // Callee: PUSH1, PUSH0, MSTORE8 (3+3), PUSH1, PUSH0, REVERT base;
            // no copy gas.
            assert_eq!(gas_used, 900 * 3 + 40 + 3 + 2 + 6 + 3 + 2 + 5);
        }
        other => panic!("expected a trap, got {other}"),
    }
}

#[test]
fn nested_revert_still_installs_returndata_when_it_fits() {
    let mut p = Program::new();
    let caller = p.func(0, 0);
    for _ in 0..901 {
        caller.push_u64(1);
    }
    caller.call(1).op(RETURNDATASIZE).op(POP).op(STOP);
    revert_ab(p.func(1, 50));
    let got = run_both(&p, 0, &[], &profile(1_000, 30_600, 10));
    assert!(
        matches!(got, Outcome::Success { ref output, .. } if output.is_empty()),
        "{got}"
    );
}
