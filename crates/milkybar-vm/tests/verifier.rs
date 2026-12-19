//! Malformed artifacts are rejected before execution with the named reason.

use milkybar_vm::opcode::*;
use milkybar_vm::profile::{MAX_ARTIFACT_BYTES, MAX_CODE_BYTES, Profile};
use milkybar_vm::verifier::MAGIC;
use milkybar_vm::{RejectReason, verify};

fn header(code_len: u32, func_count: u32) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(&1u16.to_be_bytes()); // isa_version
    v.extend_from_slice(&0u16.to_be_bytes()); // flags
    v.extend_from_slice(&1u32.to_be_bytes()); // gas_schedule_id
    v.extend_from_slice(&code_len.to_be_bytes());
    v.extend_from_slice(&func_count.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes()); // reserved
    v
}

/// `(entry_pc, nargs, nrets, declared_max_stack)`
type Func = (u32, u16, u16, u32);

fn func_entry((entry_pc, nargs, nrets, max_stack): Func) -> Vec<u8> {
    let mut v = entry_pc.to_be_bytes().to_vec();
    v.extend_from_slice(&nargs.to_be_bytes());
    v.extend_from_slice(&nrets.to_be_bytes());
    v.extend_from_slice(&max_stack.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

/// An artifact whose header matches `funcs` and `code`.
fn container(funcs: &[Func], code: &[u8]) -> Vec<u8> {
    let mut v = header(code.len() as u32, funcs.len() as u32);
    for f in funcs {
        v.extend(func_entry(*f));
    }
    v.extend_from_slice(code);
    v
}

/// Single-function artifact.
fn artifact(code: &[u8], max_stack: u32) -> Vec<u8> {
    container(&[(0, 0, 0, max_stack)], code)
}

fn with(mut a: Vec<u8>, at: usize, bytes: &[u8]) -> Vec<u8> {
    a[at..at + bytes.len()].copy_from_slice(bytes);
    a
}

fn imm(op: u8, target: u32) -> Vec<u8> {
    let mut v = vec![op];
    v.extend_from_slice(&target.to_be_bytes());
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// The `Debug` text of `reason`, or just its variant name.
fn matches_reason(reason: &RejectReason, expected: &str) -> bool {
    let debug = format!("{reason:?}");
    let name = debug.split([' ', '(', '{']).next().unwrap();
    debug == expected || name == expected
}

#[test]
fn accepts_valid_artifacts_including_reassigned_slots() {
    let profile = Profile::default_profile();
    assert!(verify(&artifact(&[STOP], 0), &profile, None).is_ok());
    // 0x54, 0x55, 0x3D and 0x3E are assigned in this ISA.
    let code = [
        PUSH0,
        MLOAD8,
        POP,
        PUSH0,
        MEXPAND,
        RETURNDATASIZE,
        POP,
        PUSH0,
        PUSH0,
        PUSH0,
        RETURNDATACOPY,
        STOP,
    ];
    let art = verify(&artifact(&code, 3), &profile, None).expect("valid");
    assert_eq!(art.funcs().len(), 1);
    assert_eq!(art.gas_schedule_id(), 1);
    assert_eq!(art.isa_version(), 1);
}

fn reject(bytes: &[u8], entry: Option<usize>, stack: u64) -> RejectReason {
    let mut profile = Profile::default_profile();
    profile.stack_words_per_frame = stack;
    verify(bytes, &profile, entry).expect_err("expected a rejection")
}

#[test]
fn rejections() {
    let stop = artifact(&[STOP], 0);
    let mut reserved_entry = func_entry((0, 0, 0, 0));
    reserved_entry[12] = 1;
    let two = [(0, 0, 0, 0), (0, 0, 0, 0)];
    let returns_one = container(&[(0, 0, 1, 1)], &[PUSH0, RET]);
    let mut cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0; 10], "ArtifactTooShort"),
        (vec![0; MAX_ARTIFACT_BYTES as usize + 1], "ArtifactTooLarge"),
        (with(stop.clone(), 0, b"X"), "BadMagic"),
        (with(stop.clone(), 4, &[0, 3]), "BadIsaVersion(3)"),
        (with(stop.clone(), 6, &[0, 1]), "BadFlags(1)"),
        (
            with(stop.clone(), 8, &7u32.to_be_bytes()),
            "UnknownGasSchedule(7)",
        ),
        (with(stop.clone(), 20, &[1]), "NonZeroReservedHeader"),
        (container(&[(0, 0, 0, 0)], &[]), "CodeLenOutOfRange(0)"),
        (container(&[], &[STOP]), "FuncCountOutOfRange(0)"),
        (cat(&[&stop, &[0]]), "LengthMismatch"),
        (
            container(&[(1, 0, 0, 0)], &[STOP, STOP]),
            "FunctionZeroEntryNotZero",
        ),
        (container(&[(9, 0, 0, 0)], &[STOP]), "EntryPcOutOfRange"),
        (container(&two, &[STOP, STOP]), "EntryPcNotIncreasing"),
        (
            container(&[(0, 0, 0, 0), (1, 0, 0, 0)], &[0x61, 0, 0]),
            "EntryPcNotBoundary",
        ),
        (
            cat(&[&header(1, 1), &reserved_entry, &[STOP]]),
            "NonZeroReservedEntry(0)",
        ),
        (container(&[(0, 2_000, 0, 0)], &[STOP]), "NargsTooLarge"),
        (
            container(&[(0, 0, 0, 5_000)], &[STOP]),
            "DeclaredMaxStackTooLarge",
        ),
        (artifact(&[STOP], 3), "DeclaredMaxStackMismatch"),
        (artifact(&[PUSH32, 0, 0], 1), "TruncatedInstruction"),
        (artifact(&[JUMP, 0], 0), "TruncatedInstruction"),
        (artifact(&[TRAP], 0), "TruncatedInstruction"),
        (
            artifact(
                &cat(&[&[0x61, JUMPDEST, JUMPDEST], &imm(JUMP, 1), &[STOP]]),
                1,
            ),
            "BadJumpTarget",
        ),
        (
            artifact(&cat(&[&imm(JUMP, 5), &[STOP]]), 0),
            "JumpTargetNotJumpdest",
        ),
        (
            container(
                &[(0, 0, 0, 0), (6, 0, 0, 0)],
                &cat(&[&imm(JUMP, 6), &[STOP, JUMPDEST, STOP]]),
            ),
            "JumpCrossesFunction",
        ),
        (artifact(&[PUSH0], 1), "RegionEndNotTerminal"),
        (artifact(&[STOP, STOP], 0), "UnreachableInstruction"),
        (artifact(&[POP, STOP], 0), "StackUnderflow"),
        (
            artifact(
                &cat(&[&[PUSH0; 3], &imm(JUMPI, 9), &[PUSH0, JUMPDEST, STOP]]),
                3,
            ),
            "HeightJoinMismatch",
        ),
        (
            container(&[(0, 0, 1, 0)], &[RET, STOP]),
            "ReturnHeightMismatch",
        ),
        (
            artifact(&cat(&[&imm(CALL, 3), &[STOP]]), 1),
            "CallIndexOutOfRange",
        ),
        (
            cat(&[&header(MAX_CODE_BYTES + 1, 1), &func_entry((0, 0, 0, 0))]),
            "CodeLenOutOfRange(16777217)",
        ),
    ];
    // Unassigned and EVM-removed opcodes, including reserved `GAS` (0x5A).
    for op in [
        0x0Cu8, 0x0F, 0x1A, 0x20, 0x30, 0x3F, 0x4F, 0x58, 0x59, 0x5A, 0x5C, 0x5D, 0xA0, 0xA4, 0xF2,
        0xF4, 0xFA, 0xFC, 0xFF,
    ] {
        let expected = format!("InvalidOpcode {{ pc: 0, op: {op} }}").leak();
        cases.push((artifact(&[op], 0), expected));
    }
    for (bytes, expected) in cases {
        let err = reject(&bytes, None, 1024);
        assert!(
            matches_reason(&err, expected),
            "got {err:?}, expected {expected}"
        );
    }

    // Three result words plus the status word exceed a three-word limit.
    let call = cat(&[&[STOP, PUSH0, PUSH0, PUSH0], &imm(CALL, 0), &[STOP]]);
    let err = reject(&container(&[(0, 0, 0, 0), (1, 0, 0, 3)], &call), None, 3);
    assert!(matches_reason(&err, "CallResultStackOverflow"), "{err:?}");
    // A top-level entry must exist and return nothing.
    let err = reject(&returns_one, Some(0), 1024);
    assert!(
        matches_reason(&err, "TopLevelEntryReturnsValues"),
        "{err:?}"
    );
    assert_eq!(
        reject(&returns_one, Some(4), 1024),
        RejectReason::TopLevelEntryOutOfRange(4)
    );
}

#[test]
fn artifact_hash_covers_the_exact_bytes() {
    let profile = Profile::default_profile();
    let code = [PUSH0, POP, STOP];
    let a = artifact(&code, 1);
    let one = verify(&a, &profile, None).unwrap();
    assert_eq!(
        one.artifact_hash(),
        verify(&a, &profile, None).unwrap().artifact_hash()
    );
    let other = verify(&container(&[(0, 1, 0, 2)], &code), &profile, None).unwrap();
    assert_ne!(one.artifact_hash(), other.artifact_hash());
}

#[test]
fn reasons_display_in_words() {
    let mut entry = func_entry((0, 0, 0, 0));
    entry[12] = 1;
    let reason = verify(
        &cat(&[&header(1, 1), &entry, &[STOP]]),
        &Profile::default_profile(),
        None,
    )
    .unwrap_err();
    assert_eq!(reason, RejectReason::NonZeroReservedEntry(0));
    assert_eq!(
        reason.to_string(),
        "function 0: reserved table bytes are not zero"
    );
}
