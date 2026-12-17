//! Regression tests for the three conformance defects found in the
//! independent review of #34 (MILK-28): post-return live memory at `CALL`,
//! `RETURNDATACOPY` source-bounds precedence, and step-2 ordering for a
//! nested `REVERT`. Each case is also run through the independent reference
//! interpreter so the oracle covers the boundary too.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::{Outcome, OutcomeClass, TrapKind};
use support::reference::{RefOutcome, RefProfile};

fn profile(stack: u64, memory: u64, depth: u64) -> Profile {
    let mut p = Profile::researcher(1_000_000_000);
    p.stack_words_per_frame = stack;
    p.memory_bytes = memory;
    p.call_depth = depth;
    p
}

fn raw_bytes(art: &milkybar_vm::VerifiedArtifact) -> Vec<u8> {
    let code = art.code();
    let funcs = art.funcs();
    let mut out = Vec::new();
    out.extend_from_slice(&milkybar_vm::verifier::MAGIC);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&(code.len() as u32).to_be_bytes());
    out.extend_from_slice(&(funcs.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    for f in funcs {
        out.extend_from_slice(&f.entry_pc.to_be_bytes());
        out.extend_from_slice(&f.nargs.to_be_bytes());
        out.extend_from_slice(&f.nrets.to_be_bytes());
        out.extend_from_slice(&f.declared_max_stack.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
    }
    out.extend_from_slice(code);
    out
}

fn assert_matches_reference(
    art: &milkybar_vm::VerifiedArtifact,
    entry: usize,
    args: &[milkybar_vm::u256::U256],
    prof: &Profile,
    got: &Outcome,
) {
    let refp = RefProfile {
        stack: prof.stack_words_per_frame,
        depth: prof.call_depth,
        mem: prof.memory_bytes,
        gas: prof.gas_limit,
    };
    let words: Vec<[u8; 32]> = args.iter().map(|a| a.to_be_bytes()).collect();
    let want = support::reference::run(&raw_bytes(art), entry, &words, refp);
    let kind = match got {
        Outcome::Success { output, gas_used } => RefOutcome::Success(output.clone(), *gas_used),
        Outcome::Revert { output, gas_used } => RefOutcome::Revert(output.clone(), *gas_used),
        Outcome::Trap { kind, pc, gas_used } => RefOutcome::Trap(kind.as_str(), *pc, *gas_used),
        Outcome::OutOfGas { gas_used } => RefOutcome::OutOfGas(*gas_used),
    };
    assert_eq!(
        kind, want,
        "reference interpreter disagrees on this boundary"
    );
}

#[test]
fn call_checks_post_return_live_memory_not_only_the_current_state() {
    // The state during the call fits (28,928 <= 29,000) but the caller's
    // post-return state does not (64 + 950 words = 30,464). Spec §5.2 step
    // 2(b) and §4.2 require the CALL itself to trap.
    let mut p = Program::new();
    let callee = p.func(1, 50);
    callee.op(opcode::STOP);
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.call(0);
    caller.op(opcode::STOP);

    let prof = profile(1_000, 29_000, 10);
    let art = p.build(&prof, Some(1)).expect("verifies");
    let got = art.execute(1, &[], &prof).expect("executes");
    match &got {
        Outcome::Trap { kind, gas_used, pc } => {
            assert_eq!(*kind, TrapKind::MemoryLimit);
            // 900 PUSH1 (3 each) plus the CALL base, no callee execution.
            assert_eq!(*gas_used, 900 * 3 + 40);
            // The callee occupies byte 0, so the CALL sits at 1 + 900 * 2.
            assert_eq!(*pc, 1_801);
        }
        other => panic!("post-return live memory must trap at CALL, got {other}"),
    }
    assert_eq!(got.class(), OutcomeClass::Unknown);
    assert_matches_reference(&art, 1, &[], &prof, &got);
}

#[test]
fn call_succeeds_when_the_post_return_state_fits() {
    // One byte of headroom over the failing case: same program, 30,465-byte
    // profile. The call must run and the callee's STOP must win.
    let mut p = Program::new();
    let callee = p.func(1, 50);
    callee.op(opcode::STOP);
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.call(0);
    caller.op(opcode::STOP);

    let prof = profile(1_000, 30_464, 10);
    let art = p.build(&prof, Some(1)).expect("verifies");
    let got = art.execute(1, &[], &prof).expect("executes");
    match &got {
        Outcome::Success { gas_used, .. } => assert_eq!(*gas_used, 900 * 3 + 40),
        other => panic!("a fitting call must succeed, got {other}"),
    }
    assert_matches_reference(&art, 1, &[], &prof, &got);
}

#[test]
fn returndatacopy_reports_source_bounds_before_destination_memory() {
    // One byte of returndata, `len = 1000`, 256-byte memory: the sticky kind
    // must be ReturndataOutOfBounds (spec §5.2 step 2(c), §4.2), not
    // MemoryLimit.
    let mut p = Program::new();
    let callee = p.func(0, 0);
    callee.push_u64(0xAB);
    callee.push_u64(0);
    callee.op(opcode::MSTORE8);
    callee.push_u64(1);
    callee.push_u64(0);
    callee.op(opcode::REVERT);
    let caller = p.func(0, 0);
    caller.call(0);
    caller.op(opcode::POP);
    caller.push_u64(1_000); // len
    caller.push_u64(0); // src
    caller.push_u64(0); // dest
    caller.op(opcode::RETURNDATACOPY);
    caller.op(opcode::STOP);

    let prof = profile(64, 256, 4);
    let art = p.build(&prof, Some(1)).expect("verifies");
    let got = art.execute(1, &[], &prof).expect("executes");
    match &got {
        Outcome::Trap { kind, .. } => assert_eq!(*kind, TrapKind::ReturndataOutOfBounds),
        other => panic!("expected ReturndataOutOfBounds, got {other}"),
    }
    assert_matches_reference(&art, 1, &[], &prof, &got);
}

#[test]
fn nested_revert_traps_at_step_two_with_base_gas_only() {
    // The post-install live memory of the caller continuation exceeds the
    // 30,000-byte profile, so the nested REVERT must trap with base gas and
    // no dynamic copy/expansion gas charged (spec §5.2 step 2 before step 3).
    let mut p = Program::new();
    let callee = p.func(1, 50);
    callee.push_u64(0xAB);
    callee.push_u64(0);
    callee.op(opcode::MSTORE8);
    callee.push_u64(1);
    callee.push_u64(0);
    callee.op(opcode::REVERT);
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.call(0);
    caller.op(opcode::STOP);

    // The CALL post-return state needs 30,464 bytes and the REVERT install
    // needs 30,465, so 30,464 passes the call and traps in the REVERT.
    let prof = profile(1_000, 30_464, 10);
    let art = p.build(&prof, Some(1)).expect("verifies");
    let got = art.execute(1, &[], &prof).expect("executes");
    match &got {
        Outcome::Trap { kind, gas_used, .. } => {
            assert_eq!(*kind, TrapKind::MemoryLimit);
            // 900 PUSH1 + CALL 40 + callee PUSH1/PUSH0/MSTORE8(3+3)/PUSH1/PUSH0
            // + REVERT base 5; the copy gas (3) must not be charged.
            assert_eq!(*gas_used, 900 * 3 + 40 + 3 + 2 + 6 + 3 + 2 + 5);
        }
        other => panic!("step-2 trap expected, got {other}"),
    }
    assert_eq!(got.class(), OutcomeClass::Unknown);
    assert_matches_reference(&art, 1, &[], &prof, &got);
}

#[test]
fn nested_revert_still_installs_returndata_when_it_fits() {
    // Same call shape with room for the caller continuation: the rejection
    // returns to the caller as status 0 with the one-byte buffer.
    let mut p = Program::new();
    let caller = p.func(0, 0);
    for _ in 0..900 {
        caller.push_u64(1);
    }
    caller.push_u64(1);
    caller.call(1);
    caller.op(opcode::RETURNDATASIZE);
    caller.op(opcode::POP);
    caller.op(opcode::STOP);
    let callee = p.func(1, 50);
    callee.push_u64(0xAB);
    callee.push_u64(0);
    callee.op(opcode::MSTORE8);
    callee.push_u64(1);
    callee.push_u64(0);
    callee.op(opcode::REVERT);

    let prof = profile(1_000, 30_600, 10);
    let art = p.build(&prof, Some(0)).expect("verifies");
    let got = art.execute(0, &[], &prof).expect("executes");
    match &got {
        Outcome::Success { output, .. } => assert!(output.is_empty()),
        other => panic!("fitting nested REVERT must return to the caller, got {other}"),
    }
    assert_matches_reference(&art, 0, &[], &prof, &got);
}
