//! Gas exactness vectors, spec §10.2 layer 2.
//!
//! Expected gas is computed by hand from the §5.1 schedule, not read back
//! from the VM.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind, VerifiedArtifact};

fn profile_with(gas: u64, memory: u64, stack: u64) -> Profile {
    let mut p = Profile::default_profile();
    p.gas_limit = gas;
    p.memory_bytes = memory;
    p.stack_words_per_frame = stack;
    p
}

/// `return 1 + 2` as 32 bytes: 3+3+3 (push,push,add) + 2+6 (push0,mstore)
/// + 3+2 (push 32, push 0) + 8 (return 32 bytes).
fn add_program() -> VerifiedArtifact {
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(1);
    f.push_u64(2);
    f.op(opcode::ADD);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    prog.build(&profile_with(1_000_000, 1 << 20, 64), Some(0))
        .unwrap()
}

#[test]
fn per_instruction_gas() {
    let art = add_program();
    let expected = 3 + 3 + 3 + 2 + 6 + 3 + 2 + 8;
    match art
        .execute(0, &[], &profile_with(1_000_000, 1 << 20, 64))
        .unwrap()
    {
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, expected),
        other => panic!("{other}"),
    }
}

#[test]
fn out_of_gas_at_exact_boundary() {
    let art = add_program();
    let total = 30;
    // Exactly enough gas: success consuming everything.
    match art
        .execute(0, &[], &profile_with(total, 1 << 20, 64))
        .unwrap()
    {
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, total),
        other => panic!("{other}"),
    }
    // One gas short: sticky OutOfGas that consumes the whole limit.
    match art
        .execute(0, &[], &profile_with(total - 1, 1 << 20, 64))
        .unwrap()
    {
        Outcome::OutOfGas { gas_used } => assert_eq!(gas_used, total - 1),
        other => panic!("{other}"),
    }
}

#[test]
fn base_gas_is_charged_before_a_limit_trap() {
    // MEXPAND(1024) with a 64-byte memory cap: base 3 is charged, then the
    // memory limit traps.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(1024);
    f.op(opcode::MEXPAND);
    f.op(opcode::STOP);
    let p = profile_with(1_000_000, 128, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Trap { kind, gas_used, pc } => {
            assert_eq!(kind, TrapKind::MemoryLimit);
            // PUSH2 (3) then MEXPAND's base (3); the expansion is refused.
            assert_eq!(gas_used, 6);
            assert_eq!(pc, 3);
        }
        other => panic!("{other}"),
    }

    // With only the push affordable, the outcome is OutOfGas, not a trap.
    let p = profile_with(5, 128, 64);
    match art.execute(0, &[], &p).unwrap() {
        Outcome::OutOfGas { gas_used } => assert_eq!(gas_used, 5),
        other => panic!("{other}"),
    }
}

#[test]
fn stack_limit_is_enforced_statically_before_execution() {
    // A program needing two stack words cannot be verified against a
    // one-word profile, so it never runs (spec §6.4, §7.5).
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(1);
    f.push_u64(2);
    f.op(opcode::STOP);
    let p = profile_with(1_000_000, 1 << 20, 1);
    let err = prog.build(&p, Some(0)).expect_err("stack limit is static");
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
fn memory_expansion_formula_and_incremental_charge() {
    // MLOAD at 0 expands one word: memexp = 3, base 3.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.op(opcode::MLOAD);
    f.op(opcode::POP);
    f.op(opcode::STOP);
    let p = profile_with(1_000_000, 1 << 20, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        // PUSH0 (2) + MLOAD (3 + memexp 3) + POP (2) + STOP (0).
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, 2 + 6 + 2),
        other => panic!("{other}"),
    }

    // Unaligned MLOAD at 1 needs two words: C_mem(2) = 6.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(1);
    f.op(opcode::MLOAD);
    f.op(opcode::POP);
    f.op(opcode::STOP);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        // PUSH1 (3) + MLOAD (3 + memexp 6) + POP (2).
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, 3 + 9 + 2),
        other => panic!("{other}"),
    }

    // A second access inside the expanded size charges no expansion gas.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.op(opcode::MLOAD);
    f.op(opcode::POP);
    f.push_u64(0);
    f.op(opcode::MLOAD);
    f.op(opcode::POP);
    f.op(opcode::STOP);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { gas_used, .. } => {
            // Second MLOAD inside the expanded size charges no expansion.
            assert_eq!(gas_used, (2 + 6 + 2) + (2 + 3 + 2))
        }
        other => panic!("{other}"),
    }
}

#[test]
fn memory_expansion_quadratic_term() {
    // MEXPAND(32 * 512) => C_mem(512) = 3*512 + 512*512/512 = 2048.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(32 * 512);
    f.op(opcode::MEXPAND);
    f.op(opcode::STOP);
    let p = profile_with(1_000_000, 1 << 20, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        // PUSH2 (3) + MEXPAND (3 + 2048).
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, 3 + 2051),
        other => panic!("{other}"),
    }
}

#[test]
fn exp_gas_scales_with_exponent_bytes() {
    let cases = [
        (0u64, 10u64),
        (1, 60),
        (255, 60),
        (256, 110),
        (u64::MAX, 10 + 50 * 8),
    ];
    for (exp, expected_exp_cost) in cases {
        let mut prog = Program::new();
        let f = prog.func(0, 0);
        f.push_u64(exp);
        f.push_u64(3);
        f.op(opcode::EXP);
        f.op(opcode::POP);
        f.op(opcode::STOP);
        let p = profile_with(1_000_000, 1 << 20, 64);
        let art = prog.build(&p, Some(0)).unwrap();
        match art.execute(0, &[], &p).unwrap() {
            Outcome::Success { gas_used, .. } => {
                let push_exp = if exp == 0 { 2 } else { 3 };
                assert_eq!(gas_used, push_exp + 3 + expected_exp_cost + 2, "exp {exp}");
            }
            other => panic!("exp {exp}: {other}"),
        }
    }
}

#[test]
fn copy_gas_rounds_up_by_word() {
    for (size, expected) in [(0u64, 5u64), (1, 5 + 3), (32, 5 + 3), (33, 5 + 6)] {
        let mut prog = Program::new();
        let f = prog.func(0, 0);
        f.push_u64(size);
        f.push_u64(0);
        f.op(opcode::RETURN);
        let p = profile_with(1_000_000, 1 << 20, 64);
        let art = prog.build(&p, Some(0)).unwrap();
        match art.execute(0, &[], &p).unwrap() {
            Outcome::Success { gas_used, .. } => {
                let push_size = if size == 0 { 2 } else { 3 };
                let memexp = match size {
                    0 => 0,
                    1 | 32 => 3,
                    _ => 6,
                };
                assert_eq!(gas_used, push_size + 2 + expected + memexp, "size {size}");
            }
            other => panic!("size {size}: {other}"),
        }
    }
}

#[test]
fn zero_length_carve_outs_ignore_offsets() {
    // RETURN with size 0 and a huge offset costs exactly the base 5.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.push_u256(U256::MAX);
    f.op(opcode::RETURN);
    let p = profile_with(1_000_000, 1 << 20, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { output, gas_used } => {
            assert!(output.is_empty());
            assert_eq!(gas_used, 2 + 3 + 5);
        }
        other => panic!("{other}"),
    }

    // MCOPY with len 0 and huge offsets costs the base 3.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.push_u256(U256::MAX);
    f.push_u256(U256::MAX);
    f.op(opcode::MCOPY);
    f.op(opcode::STOP);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, 2 + 3 + 3 + 3),
        other => panic!("{other}"),
    }

    // RETURNDATACOPY with len 0 is a no-op regardless of source bounds.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.push_u256(U256::MAX);
    f.push_u256(U256::MAX);
    f.op(opcode::RETURNDATACOPY);
    f.op(opcode::STOP);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, 2 + 3 + 3 + 3),
        other => panic!("{other}"),
    }
}

#[test]
fn revert_is_not_refunded() {
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(0);
    f.push_u64(0);
    f.op(opcode::REVERT);
    let p = profile_with(100, 1 << 20, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Revert { gas_used, .. } => {
            assert_eq!(gas_used, 2 + 2 + 5);
            assert!(
                gas_used < 100,
                "no refund happens, but unused gas stays unused"
            );
        }
        other => panic!("{other}"),
    }
}

#[test]
fn trap_and_exhaustion_classes() {
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(1024);
    f.op(opcode::MEXPAND);
    f.op(opcode::STOP);
    let p = profile_with(1_000_000, 128, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &p).unwrap();
    assert_eq!(outcome.class(), OutcomeClass::Unknown);
    assert!(outcome.is_exhaustion());

    // OutOfGas is also Unknown and consumes the whole limit.
    let p = profile_with(1, 128, 64);
    let outcome = art.execute(0, &[], &p).unwrap();
    assert_eq!(outcome.class(), OutcomeClass::Unknown);
    assert!(outcome.is_exhaustion());
    assert_eq!(outcome.gas_used(), 1);
}

#[test]
fn out_of_gas_at_the_dynamic_gas_boundary() {
    // MEXPAND(64): base 3 plus memexp(0 -> 64) = C_mem(2) = 6. PUSH1 costs 3.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_u64(64);
    f.op(opcode::MEXPAND);
    f.op(opcode::STOP);
    let exact = 3 + 3 + 6;
    let p = profile_with(exact, 1 << 20, 64);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { gas_used, .. } => assert_eq!(gas_used, exact),
        other => panic!("{other}"),
    }
    let p = profile_with(exact - 1, 1 << 20, 64);
    match art.execute(0, &[], &p).unwrap() {
        Outcome::OutOfGas { gas_used } => assert_eq!(gas_used, exact - 1),
        other => panic!("dynamic gas shortfall must be OutOfGas, got {other}"),
    }
}
