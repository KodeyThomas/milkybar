//! Gas exactness. Expected gas is computed by hand from the schedule.

mod support;

use milkybar_vm::asm::FuncAsm;
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, OutcomeClass, RejectReason, RevertOrigin, TrapKind};
use support::{return_top, run, single};

fn profile(gas: u64, memory: u64) -> Profile {
    let mut p = Profile::default_profile();
    p.gas_limit = gas;
    p.memory_bytes = memory;
    p.stack_words_per_frame = 64;
    p
}

const GAS: u64 = 1_000_000;
const MEM: u64 = 1 << 20;

fn exec(gas: u64, memory: u64, body: impl FnOnce(&mut FuncAsm)) -> Outcome {
    run(&profile(gas, memory), body)
}

fn success_gas(body: impl FnOnce(&mut FuncAsm)) -> u64 {
    match exec(GAS, MEM, body) {
        Outcome::Success { gas_used, .. } => gas_used,
        other => panic!("{other}"),
    }
}

/// `return 1 + 2`: 3+3+3 (push, push, add) + 2+6 (push0, mstore) + 3+2
/// (push 32, push 0) + 8 (return 32 bytes) = 30.
fn add(f: &mut FuncAsm) {
    f.push_u64(1).push_u64(2).op(ADD);
    return_top(f);
}

fn mexpand(size: u64) -> impl FnOnce(&mut FuncAsm) {
    move |f| {
        f.push_u64(size).op(MEXPAND).op(STOP);
    }
}

#[test]
fn per_instruction_gas_and_the_exact_boundary() {
    assert_eq!(success_gas(add), 30);
    assert!(matches!(
        exec(30, MEM, add),
        Outcome::Success { gas_used: 30, .. }
    ));
    assert_eq!(exec(29, MEM, add), Outcome::OutOfGas { gas_used: 29 });
}

#[test]
fn base_gas_is_charged_before_a_limit_trap() {
    // PUSH2 (3) and MEXPAND's base (3); the expansion is refused.
    let trap = Outcome::Trap {
        kind: TrapKind::MemoryLimit,
        pc: 3,
        gas_used: 6,
    };
    assert_eq!(exec(GAS, 128, mexpand(1024)), trap);
    assert_eq!(trap.class(), OutcomeClass::Unknown);
    assert!(trap.is_exhaustion());
    // With only the push affordable, the outcome is OutOfGas, not a trap.
    let oog = exec(5, 128, mexpand(1024));
    assert_eq!(oog, Outcome::OutOfGas { gas_used: 5 });
    assert!(oog.is_exhaustion());
    assert_eq!(
        exec(1, 128, mexpand(1024)),
        Outcome::OutOfGas { gas_used: 1 }
    );
}

#[test]
fn out_of_gas_at_the_dynamic_gas_boundary() {
    // PUSH1 3 + MEXPAND base 3 + C_mem(2) = 6.
    let exact = 12;
    assert!(matches!(
        exec(exact, MEM, mexpand(64)),
        Outcome::Success { gas_used: 12, .. }
    ));
    assert_eq!(
        exec(exact - 1, MEM, mexpand(64)),
        Outcome::OutOfGas { gas_used: 11 }
    );
}

#[test]
fn stack_limit_is_enforced_statically_before_execution() {
    let p = single(0, |f| {
        f.push_u64(1).push_u64(2).op(STOP);
    });
    let mut prof = profile(GAS, MEM);
    prof.stack_words_per_frame = 1;
    let err = p.build(&prof, Some(0)).expect_err("stack limit is static");
    assert!(
        matches!(
            err,
            RejectReason::DeclaredMaxStackTooLarge { .. } | RejectReason::StackOverflow { .. }
        ),
        "{err}"
    );
}

#[test]
fn memory_expansion_is_incremental_and_quadratic() {
    let mload_at = |offsets: &'static [u64]| {
        move |f: &mut FuncAsm| {
            for off in offsets {
                f.push_u64(*off).op(MLOAD).op(POP);
            }
            f.op(STOP);
        }
    };
    // PUSH0 2 + MLOAD (3 + C_mem(1) 3) + POP 2.
    assert_eq!(success_gas(mload_at(&[0])), 2 + 6 + 2);
    // Unaligned: PUSH1 3 + MLOAD (3 + C_mem(2) 6) + POP 2.
    assert_eq!(success_gas(mload_at(&[1])), 3 + 9 + 2);
    // A second access inside the expanded size charges no expansion.
    assert_eq!(success_gas(mload_at(&[0, 0])), (2 + 6 + 2) + (2 + 3 + 2));
    // C_mem(512) = 3*512 + 512*512/512 = 2048.
    assert_eq!(success_gas(mexpand(32 * 512)), 3 + 3 + 2048);
}

#[test]
fn exp_gas_scales_with_exponent_bytes() {
    for (exp, exp_cost) in [
        (0u64, 10u64),
        (1, 60),
        (255, 60),
        (256, 110),
        (u64::MAX, 410),
    ] {
        let push_exp = if exp == 0 { 2 } else { 3 };
        let got = success_gas(|f| {
            f.push_u64(exp).push_u64(3).op(EXP).op(POP).op(STOP);
        });
        assert_eq!(got, push_exp + 3 + exp_cost + 2, "exp {exp}");
    }
}

#[test]
fn copy_gas_rounds_up_by_word() {
    // (size, push cost, memexp, copy gas)
    for (size, push, memexp, copy) in [(0u64, 2, 0, 0), (1, 3, 3, 3), (32, 3, 3, 3), (33, 3, 6, 6)]
    {
        let got = success_gas(|f| {
            f.push_u64(size).push_u64(0).op(RETURN);
        });
        assert_eq!(got, push + 2 + 5 + copy + memexp, "size {size}");
    }
}

#[test]
fn zero_length_operations_ignore_offsets() {
    let ret = exec(GAS, MEM, |f| {
        f.push_u64(0).push_u256(U256::MAX).op(RETURN);
    });
    assert_eq!(
        ret,
        Outcome::Success {
            output: vec![],
            gas_used: 2 + 3 + 5
        }
    );
    for op in [MCOPY, RETURNDATACOPY] {
        let got = success_gas(|f| {
            f.push_u64(0)
                .push_u256(U256::MAX)
                .push_u256(U256::MAX)
                .op(op)
                .op(STOP);
        });
        assert_eq!(got, 2 + 3 + 3 + 3, "{op:#04x}");
    }
}

#[test]
fn revert_charges_only_what_ran() {
    let got = exec(100, MEM, |f| {
        f.push_u64(0).push_u64(0).op(REVERT);
    });
    assert_eq!(
        got,
        Outcome::Revert {
            output: vec![],
            gas_used: 2 + 2 + 5,
            origin: RevertOrigin {
                function: 0,
                offset: 2
            }
        }
    );
}
