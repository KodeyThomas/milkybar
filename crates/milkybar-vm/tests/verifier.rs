//! Verifier conformance corpus, spec §10.2 layer 3.
//!
//! Malformed artifacts must be rejected before execution, with the reason
//! class named by §7. Negative vectors use only bytes that are genuinely
//! unassigned in `vm-isa-1`; `0x54`/`0x55`/`0x3D`/`0x3E` are valid here.

mod support;

use milkybar_vm::opcode;
use milkybar_vm::profile::{MAX_ARTIFACT_BYTES, MAX_CODE_BYTES, Profile};
use milkybar_vm::verifier::MAGIC;
use milkybar_vm::{RejectReason, verify};

fn profile() -> Profile {
    Profile::default_profile()
}

fn header(code_len: u32, func_count: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&MAGIC);
    v.extend_from_slice(&1u16.to_be_bytes()); // isa_version
    v.extend_from_slice(&0u16.to_be_bytes()); // flags
    v.extend_from_slice(&1u32.to_be_bytes()); // gas_schedule_id
    v.extend_from_slice(&code_len.to_be_bytes());
    v.extend_from_slice(&func_count.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // reserved
    v
}

fn func_entry(entry_pc: u32, nargs: u16, nrets: u16, max_stack: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&entry_pc.to_be_bytes());
    v.extend_from_slice(&nargs.to_be_bytes());
    v.extend_from_slice(&nrets.to_be_bytes());
    v.extend_from_slice(&max_stack.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

/// Single-function artifact.
fn artifact(code: &[u8], max_stack: u32) -> Vec<u8> {
    let mut v = header(code.len() as u32, 1);
    v.extend(func_entry(0, 0, 0, max_stack));
    v.extend_from_slice(code);
    v
}

fn reject(bytes: &[u8]) -> RejectReason {
    verify(bytes, &profile(), None).expect_err("expected rejection")
}

#[test]
fn accepts_valid_artifacts_including_reassigned_slots() {
    // STOP only.
    let a = artifact(&[opcode::STOP], 0);
    assert!(verify(&a, &profile(), None).is_ok());

    // MLOAD8 (0x54), MEXPAND (0x55), RETURNDATASIZE (0x3D),
    // RETURNDATACOPY (0x3E) are all valid in this ISA.
    let code = [
        opcode::PUSH0,
        opcode::MLOAD8,
        opcode::POP,
        opcode::PUSH0,
        opcode::MEXPAND,
        opcode::RETURNDATASIZE,
        opcode::POP,
        opcode::PUSH0,
        opcode::PUSH0,
        opcode::PUSH0,
        opcode::RETURNDATACOPY,
        opcode::STOP,
    ];
    let a = artifact(&code, 3);
    let art = verify(&a, &profile(), None).expect("reassigned slots are valid");
    assert_eq!(art.funcs().len(), 1);
    assert_eq!(art.gas_schedule_id(), 1);
    assert_eq!(art.isa_version(), 1);
}

#[test]
fn rejects_header_lies() {
    let code = [opcode::STOP];
    // Too short.
    assert_eq!(reject(&[0u8; 10]), RejectReason::ArtifactTooShort);

    // Bad magic.
    let mut a = artifact(&code, 0);
    a[0] = b'X';
    assert_eq!(reject(&a), RejectReason::BadMagic);

    // Bad ISA version.
    let mut a = artifact(&code, 0);
    a[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(reject(&a), RejectReason::BadIsaVersion(2));

    // Nonzero flags.
    let mut a = artifact(&code, 0);
    a[6..8].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(reject(&a), RejectReason::BadFlags(1));

    // Unknown gas schedule.
    let mut a = artifact(&code, 0);
    a[8..12].copy_from_slice(&7u32.to_be_bytes());
    assert_eq!(reject(&a), RejectReason::UnknownGasSchedule(7));

    // Nonzero reserved header field.
    let mut a = artifact(&code, 0);
    a[20] = 1;
    assert_eq!(reject(&a), RejectReason::NonZeroReservedHeader);

    // Zero code length.
    let mut a = header(0, 1);
    a.extend(func_entry(0, 0, 0, 0));
    assert_eq!(reject(&a), RejectReason::CodeLenOutOfRange(0));

    // Code length above the cap.
    let mut a = header(MAX_CODE_BYTES + 1, 1);
    a.extend(func_entry(0, 0, 0, 0));
    assert_eq!(
        reject(&a),
        RejectReason::CodeLenOutOfRange(MAX_CODE_BYTES + 1)
    );

    // Zero function count.
    let mut a = header(1, 0);
    a.push(opcode::STOP);
    assert_eq!(reject(&a), RejectReason::FuncCountOutOfRange(0));

    // Trailing bytes.
    let mut a = artifact(&code, 0);
    a.push(0);
    assert!(matches!(reject(&a), RejectReason::LengthMismatch { .. }));

    // Artifact larger than the outer bound.
    let big = vec![0u8; MAX_ARTIFACT_BYTES as usize + 1];
    assert_eq!(reject(&big), RejectReason::ArtifactTooLarge);
}

#[test]
fn rejects_function_table_lies() {
    let code = [opcode::STOP];

    // Function 0 must start at 0.
    let mut a = header(2, 1);
    a.extend(func_entry(1, 0, 0, 0));
    a.extend_from_slice(&code);
    a.push(opcode::STOP);
    assert_eq!(reject(&a), RejectReason::FunctionZeroEntryNotZero);

    // Entry pc out of range.
    let mut a = header(1, 1);
    a.extend(func_entry(9, 0, 0, 0));
    a.extend_from_slice(&code);
    assert!(matches!(reject(&a), RejectReason::EntryPcOutOfRange { .. }));

    // Entry pcs must strictly increase.
    let mut a = header(2, 2);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend(func_entry(0, 0, 0, 0));
    a.extend_from_slice(&[opcode::STOP, opcode::STOP]);
    assert!(matches!(
        reject(&a),
        RejectReason::EntryPcNotIncreasing { .. }
    ));

    // Entry pc inside a PUSH immediate.
    let mut a = header(3, 2);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend(func_entry(1, 0, 0, 0));
    a.extend_from_slice(&[0x61, 0x00, 0x00]);
    assert!(matches!(
        reject(&a),
        RejectReason::EntryPcNotBoundary { .. }
    ));

    // Nonzero reserved entry field.
    let mut a = header(1, 1);
    let mut e = func_entry(0, 0, 0, 0);
    e[12] = 1;
    a.extend(e);
    a.extend_from_slice(&code);
    assert_eq!(reject(&a), RejectReason::NonZeroReservedEntry(0));

    // nargs above the profile stack limit.
    let mut a = header(1, 1);
    a.extend(func_entry(0, 2_000, 0, 0));
    a.extend_from_slice(&code);
    assert!(matches!(reject(&a), RejectReason::NargsTooLarge { .. }));

    // declared_max_stack above the profile stack limit.
    let mut a = header(1, 1);
    a.extend(func_entry(0, 0, 0, 5_000));
    a.extend_from_slice(&code);
    assert!(matches!(
        reject(&a),
        RejectReason::DeclaredMaxStackTooLarge { .. }
    ));

    // declared_max_stack must equal the computed maximum.
    let a = artifact(&code, 3);
    assert!(matches!(
        reject(&a),
        RejectReason::DeclaredMaxStackMismatch { .. }
    ));
}

#[test]
fn rejects_truncated_and_invalid_opcodes() {
    // PUSH32 with only two immediate bytes.
    let mut a = header(3, 1);
    a.extend(func_entry(0, 0, 0, 1));
    a.extend_from_slice(&[opcode::PUSH32, 0x00, 0x00]);
    assert!(matches!(
        reject(&a),
        RejectReason::TruncatedInstruction { .. }
    ));

    // JUMP missing three immediate bytes.
    let mut a = header(2, 1);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend_from_slice(&[opcode::JUMP, 0x00]);
    assert!(matches!(
        reject(&a),
        RejectReason::TruncatedInstruction { .. }
    ));

    // TRAP without its reason byte.
    let mut a = header(1, 1);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend_from_slice(&[opcode::TRAP]);
    assert!(matches!(
        reject(&a),
        RejectReason::TruncatedInstruction { .. }
    ));

    // Unassigned and EVM-removed opcodes, including reserved GAS (0x5A).
    for op in [
        0x0Cu8, 0x0F, 0x1A, 0x20, 0x30, 0x3F, 0x4F, 0x58, 0x59, 0x5A, 0x5C, 0x5D, 0xA0, 0xA4, 0xF2,
        0xF4, 0xFA, 0xFC, 0xFF,
    ] {
        let a = artifact(&[op], 0);
        assert!(
            matches!(reject(&a), RejectReason::InvalidOpcode { op: got, .. } if got == op),
            "opcode {op:#04x} should be rejected"
        );
    }
}

#[test]
fn rejects_jump_violations() {
    // Jump into a PUSH immediate that happens to contain JUMPDEST bytes.
    let mut code = vec![0x61, 0x5B, 0x5B, opcode::JUMP];
    code.extend_from_slice(&1u32.to_be_bytes());
    code.push(opcode::STOP);
    let a = artifact(&code, 1);
    assert!(matches!(reject(&a), RejectReason::BadJumpTarget { .. }));

    // Jump to a byte that is not a JUMPDEST.
    let mut code = vec![opcode::JUMP];
    code.extend_from_slice(&5u32.to_be_bytes());
    code.push(opcode::STOP);
    let a = artifact(&code, 0);
    assert!(matches!(
        reject(&a),
        RejectReason::JumpTargetNotJumpdest { .. }
    ));

    // Cross-function jump: function 0 jumps into function 1's JUMPDEST.
    let mut a = header(8, 2);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend(func_entry(6, 0, 0, 0));
    a.push(opcode::JUMP);
    a.extend_from_slice(&6u32.to_be_bytes());
    a.push(opcode::STOP);
    a.push(opcode::JUMPDEST);
    a.push(opcode::STOP);
    assert!(matches!(
        reject(&a),
        RejectReason::JumpCrossesFunction { .. }
    ));

    // Fallthrough past the end of a function region.
    let a = artifact(&[opcode::PUSH0], 1);
    assert!(matches!(
        reject(&a),
        RejectReason::RegionEndNotTerminal { .. } | RejectReason::FallthroughPastRegion { .. }
    ));
}

#[test]
fn rejects_unreachable_code() {
    let a = artifact(&[opcode::STOP, opcode::STOP], 0);
    assert!(matches!(
        reject(&a),
        RejectReason::UnreachableInstruction { .. }
    ));
}

#[test]
fn rejects_stack_protocol_violations() {
    // POP on an empty stack.
    let a = artifact(&[opcode::POP, opcode::STOP], 0);
    assert!(matches!(reject(&a), RejectReason::StackUnderflow { .. }));

    // Two paths reach one JUMPDEST at different heights.
    let mut code = vec![opcode::PUSH0, opcode::PUSH0, opcode::PUSH0, opcode::JUMPI];
    code.extend_from_slice(&9u32.to_be_bytes());
    code.push(opcode::PUSH0);
    code.push(opcode::JUMPDEST);
    code.push(opcode::STOP);
    let a = artifact(&code, 3);
    assert!(matches!(
        reject(&a),
        RejectReason::HeightJoinMismatch { .. }
    ));

    // RET with the wrong height.
    let mut a = header(2, 1);
    a.extend(func_entry(0, 0, 1, 0));
    a.extend_from_slice(&[opcode::RET]);
    a.push(opcode::STOP);
    let err = verify(&a, &profile(), None).expect_err("RET height mismatch");
    assert!(matches!(err, RejectReason::ReturnHeightMismatch { .. }));

    // A call site whose result would overflow the profile stack: three words
    // plus the status word is four, and the profile allows three.
    let mut a = header(10, 2);
    a.extend(func_entry(0, 0, 0, 0));
    a.extend(func_entry(1, 0, 0, 3));
    a.push(opcode::STOP);
    a.push(opcode::PUSH0);
    a.push(opcode::PUSH0);
    a.push(opcode::PUSH0);
    a.push(opcode::CALL);
    a.extend_from_slice(&0u32.to_be_bytes());
    a.push(opcode::STOP);
    let mut prof = profile();
    prof.stack_words_per_frame = 3;
    let err = verify(&a, &prof, None).expect_err("call result overflows the stack");
    assert!(
        matches!(
            err,
            RejectReason::CallResultStackOverflow { .. } | RejectReason::StackOverflow { .. }
        ),
        "unexpected rejection {err}"
    );

    // CALL to a function index outside the table.
    let mut code = vec![opcode::CALL];
    code.extend_from_slice(&3u32.to_be_bytes());
    code.push(opcode::STOP);
    let a = artifact(&code, 1);
    assert!(matches!(
        reject(&a),
        RejectReason::CallIndexOutOfRange { .. }
    ));
}

#[test]
fn rejects_top_level_entry_that_returns_values() {
    // Function 0 returns one word; a manifest-selected top-level entry must
    // declare nrets = 0.
    let mut a = header(2, 1);
    a.extend(func_entry(0, 0, 1, 1));
    a.extend_from_slice(&[opcode::PUSH0, opcode::RET]);
    let err = verify(&a, &profile(), Some(0)).expect_err("top entry returns values");
    assert!(matches!(
        err,
        RejectReason::TopLevelEntryReturnsValues { .. }
    ));

    let err = verify(&a, &profile(), Some(4)).expect_err("entry out of range");
    assert!(matches!(err, RejectReason::TopLevelEntryOutOfRange(4)));
}

#[test]
fn verifier_output_is_deterministic_and_hashed() {
    let code = [opcode::PUSH0, opcode::POP, opcode::STOP];
    let a = artifact(&code, 1);
    let one = verify(&a, &profile(), None).unwrap();
    let two = verify(&a, &profile(), None).unwrap();
    assert_eq!(one.artifact_hash(), two.artifact_hash());
    // The hash covers the exact bytes: a different artifact hashes differently.
    // A different but equally valid artifact (one argument instead of none)
    // hashes differently: the identity covers the exact bytes.
    let mut b = header(3, 1);
    b.extend(func_entry(0, 1, 0, 2));
    b.extend_from_slice(&code);
    let other = verify(&b, &profile(), None).unwrap();
    assert_ne!(one.artifact_hash(), other.artifact_hash());
}
