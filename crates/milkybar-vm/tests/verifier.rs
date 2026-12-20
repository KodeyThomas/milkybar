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

/// `bytes` re-declared as a `vm-isa-2` container: version 2, flags bit 0 and
/// schedule 2.
fn v2(bytes: Vec<u8>) -> Vec<u8> {
    let bytes = with(bytes, 4, &[0, 2, 0, 1]);
    with(bytes, 8, &2u32.to_be_bytes())
}

fn profile_v2() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

/// Function 1 at pc 1 jumps over itself to `JUMPDEST` at offset 5 (pc 6).
fn two_with_jump(offset: u32) -> Vec<u8> {
    container(
        &[(0, 0, 0, 0), (1, 0, 0, 0)],
        &cat(&[&[STOP], &imm(JUMP, offset), &[JUMPDEST, STOP]]),
    )
}

#[test]
fn isa2_jumps_are_entry_relative() {
    let art = verify(&v2(two_with_jump(5)), &profile_v2(), None).expect("valid");
    assert_eq!((art.isa_version(), art.gas_schedule_id()), (2, 2));
    // The same bytes at version 1 name absolute pc 5, inside the immediate.
    let v1 = verify(&two_with_jump(5), &Profile::default_profile(), None).unwrap_err();
    assert_eq!(v1, RejectReason::BadJumpTarget { pc: 1, target: 5 });
    // And version 1's absolute target 6 is past function 1's 7 bytes at version 2.
    let v1 = verify(&two_with_jump(6), &Profile::default_profile(), None);
    assert!(v1.is_ok());
    let v2_abs = verify(&v2(two_with_jump(6)), &profile_v2(), None).unwrap_err();
    assert_eq!(
        v2_abs,
        RejectReason::JumpTargetNotJumpdest { pc: 1, target: 7 }
    );
}

#[test]
fn isa2_rejections() {
    let ok = v2(two_with_jump(5));
    // Byte offsets of function 1's table entry fields.
    let (imports, fflags, reserved) = (24 + 16 + 12, 24 + 16 + 14, 24 + 16 + 15);
    let cases: Vec<(Vec<u8>, RejectReason)> = vec![
        (with(ok.clone(), 6, &[0, 0]), RejectReason::BadFlags(0)),
        (with(ok.clone(), 6, &[0, 3]), RejectReason::BadFlags(3)),
        (
            with(ok.clone(), 6, &[0x80, 1]),
            RejectReason::BadFlags(0x8001),
        ),
        // `import_count` and `imports` are fields now: each sizes the import
        // section, so changing one alone breaks the length or the sum.
        (
            with(ok.clone(), 20, &1u32.to_be_bytes()),
            RejectReason::LengthMismatch {
                expected: ok.len() + 4,
                actual: ok.len(),
            },
        ),
        (
            with(ok.clone(), reserved, &[1]),
            RejectReason::NonZeroReservedEntry(1),
        ),
        (
            with(ok.clone(), imports, &[0, 1]),
            RejectReason::ImportCountMismatch {
                header: 0,
                table: 1,
            },
        ),
        (
            with(ok.clone(), fflags, &[4]),
            RejectReason::UnknownFuncFlags { func: 1, fflags: 4 },
        ),
        (
            with(ok.clone(), fflags, &[0x80]),
            RejectReason::UnknownFuncFlags {
                func: 1,
                fflags: 0x80,
            },
        ),
        (
            v2(two_with_jump(7)),
            RejectReason::JumpOutOfFunction { pc: 1, offset: 7 },
        ),
        (
            v2(two_with_jump(u32::MAX)),
            RejectReason::JumpOutOfFunction {
                pc: 1,
                offset: u32::MAX,
            },
        ),
        (
            v2(two_with_jump(2)),
            RejectReason::BadJumpTarget { pc: 1, target: 3 },
        ),
        (
            v2(two_with_jump(0)),
            RejectReason::JumpTargetNotJumpdest { pc: 1, target: 1 },
        ),
    ];
    for (bytes, expected) in cases {
        let got = verify(&bytes, &profile_v2(), None).unwrap_err();
        assert_eq!(got, expected);
    }
    // Version 1 keeps all four entry bytes and `import_count` reserved.
    for at in [24 + 16 + 12, 24 + 16 + 14] {
        let v1 = with(two_with_jump(6), at, &[1]);
        let got = verify(&v1, &Profile::default_profile(), None).unwrap_err();
        assert_eq!(got, RejectReason::NonZeroReservedEntry(1));
    }
    let v1 = with(two_with_jump(6), 20, &1u32.to_be_bytes());
    let got = verify(&v1, &Profile::default_profile(), None).unwrap_err();
    assert_eq!(got, RejectReason::NonZeroReservedHeader);
    assert_eq!(
        RejectReason::UnknownFuncFlags { func: 1, fflags: 2 }.to_string(),
        "function 1: unknown function flags 0x02"
    );
    assert_eq!(
        RejectReason::JumpOutOfFunction { pc: 1, offset: 7 }.to_string(),
        "pc 1: jump offset 7 is past the function"
    );
}

/// A `vm-isa-2` container: each function's code, with no arguments or
/// results, and its import list, laid out in order.
fn container_v2(funcs: &[(Vec<u8>, &[u32])]) -> Vec<u8> {
    let code: Vec<u8> = funcs.iter().flat_map(|(c, _)| c.clone()).collect();
    let count: usize = funcs.iter().map(|(_, list)| list.len()).sum();
    let mut v = v2(header(code.len() as u32, funcs.len() as u32));
    v[20..24].copy_from_slice(&(count as u32).to_be_bytes());
    let mut entry_pc = 0;
    for (c, list) in funcs {
        let mut entry = func_entry((entry_pc, 0, 0, 0));
        entry[12..14].copy_from_slice(&(list.len() as u16).to_be_bytes());
        v.extend(entry);
        entry_pc += c.len() as u32;
    }
    v.extend(
        funcs
            .iter()
            .flat_map(|(_, l)| l.iter().flat_map(|g| g.to_be_bytes())),
    );
    v.extend(code);
    v
}

/// `CALL k` for each import slot `k` in turn, then `STOP`. A `vm-isa-2`
/// `CALL` of a function with no results pushes nothing.
fn calls(slots: &[u32]) -> Vec<u8> {
    let mut v: Vec<u8> = slots.iter().flat_map(|&k| imm(CALL, k)).collect();
    v.push(STOP);
    v
}

#[test]
fn isa2_import_tables() {
    let profile = profile_v2();
    // 0 calls 2 then 1, and 1 calls 2: accepted, each slot naming its entry.
    let ok = container_v2(&[
        (calls(&[0, 1]), &[2, 1]),
        (calls(&[0]), &[2]),
        (calls(&[]), &[]),
    ]);
    let art = verify(&ok, &profile, None).unwrap();
    assert_eq!(art.imports(0), &[2, 1]);
    assert_eq!(art.imports(1), &[2]);
    assert!(art.imports(2).is_empty());
    let leaf = (calls(&[]), &[][..]);
    let cases: Vec<(Vec<u8>, RejectReason)> = vec![
        (
            container_v2(&[(calls(&[0]), &[5]), leaf.clone()]),
            RejectReason::ImportOutOfRange {
                func: 0,
                slot: 0,
                index: 5,
            },
        ),
        (
            container_v2(&[(calls(&[0, 1]), &[1, 1]), leaf.clone()]),
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
        ),
        // Slot 1 is never called.
        (
            container_v2(&[(calls(&[0]), &[1, 2]), leaf.clone(), leaf.clone()]),
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
        ),
        // Slot 1 is first called before slot 0.
        (
            container_v2(&[(calls(&[1, 0]), &[1, 2]), leaf.clone(), leaf.clone()]),
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
        ),
        (
            container_v2(&[(calls(&[0, 1]), &[1]), leaf.clone()]),
            RejectReason::CallIndexOutOfRange { pc: 5, index: 1 },
        ),
        // 0 and 1 call each other.
        (
            container_v2(&[(calls(&[0]), &[1]), (calls(&[0]), &[0])]),
            RejectReason::CallCycle { func: 0 },
        ),
        // 0 -> 1 -> 2 -> 1, where 1 also calls itself.
        (
            container_v2(&[
                (calls(&[0]), &[1]),
                (calls(&[0, 1]), &[1, 2]),
                (calls(&[0]), &[1]),
            ]),
            RejectReason::CallCycle { func: 1 },
        ),
    ];
    for (bytes, expected) in cases {
        assert_eq!(verify(&bytes, &profile, None).unwrap_err(), expected);
    }
    for (reason, text) in [
        (
            RejectReason::ImportCountMismatch {
                header: 1,
                table: 2,
            },
            "header import count 1, but the function table lists 2",
        ),
        (
            RejectReason::ImportOutOfRange {
                func: 0,
                slot: 0,
                index: 5,
            },
            "function 0: import 0 names function 5, which does not exist",
        ),
        (
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
            "function 0: import 1 is a duplicate, unused or out of first-use order",
        ),
        (
            RejectReason::CallCycle { func: 3 },
            "function 3 is on a call cycle through two or more functions",
        ),
    ] {
        assert_eq!(reason.to_string(), text);
    }
}

#[test]
fn isa2_self_import_is_accepted() {
    // Function 1 imports itself; the call is never taken, so it verifies and runs.
    let skipped = cat(&[
        &[PUSH1, 1],
        &imm(JUMPI, 12),
        &imm(CALL, 0),
        &[JUMPDEST, STOP],
    ]);
    let mut bytes = container_v2(&[(calls(&[0]), &[1]), (skipped, &[1])]);
    // Function 1's `declared_max_stack` is 1: the condition.
    bytes[24 + 16 + 8..24 + 16 + 12].copy_from_slice(&1u32.to_be_bytes());
    let art = verify(&bytes, &profile_v2(), Some(0)).unwrap();
    assert_eq!(art.imports(1), &[1]);
    let out = art.execute(0, &[], &profile_v2()).unwrap();
    assert!(matches!(out, milkybar_vm::Outcome::Success { .. }), "{out}");
}

/// Rework M4a: `MARGS` and `MRETS` change the `CALL` and `RET` stack effects, `ARGDATA*` need an
/// argument buffer, and the top-level entry takes none.
#[test]
fn isa2_buffer_flags() {
    use milkybar_vm::FuncMeta;
    use milkybar_vm::asm::Program;
    let both = FuncMeta::MARGS | FuncMeta::MRETS;
    // Function 0 takes one word and a buffer, and returns one word and a buffer.
    let program = |caller_pushes: u64, ret_height: u64| {
        let mut p = Program::with_isa(milkybar_vm::Isa::V2);
        let f = p.func(1, 1).flags(both);
        for _ in 1..ret_height {
            f.op(ARGDATASIZE);
        }
        f.op(RET);
        let entry = p.func(0, 0);
        for i in 0..caller_pushes {
            entry.push_u64(i);
        }
        entry.call(0).op(POP).op(STOP);
        p
    };
    // A call pops `nargs + 2` and pushes `nrets`; `RET` needs `nrets + 2`.
    let art = program(3, 3).build(&profile_v2(), Some(1)).unwrap();
    assert_eq!(art.funcs()[0].fflags, both);
    assert_eq!(
        (art.funcs()[0].call_pops(), art.funcs()[0].ret_height()),
        (3, 3)
    );
    let cases = [
        (
            program(2, 3),
            RejectReason::CallHeightUnderflow { func: 1, pc: 6 },
        ),
        (
            program(3, 1),
            RejectReason::ReturnHeightMismatch {
                func: 0,
                pc: 0,
                height: 1,
                expected: 3,
            },
        ),
    ];
    for (p, want) in cases {
        assert_eq!(p.build(&profile_v2(), Some(1)).unwrap_err(), want);
    }
    // `ARGDATA*` without `MARGS`, also under `MRETS` alone.
    for (op, flags) in [(ARGDATASIZE, 0), (ARGDATACOPY, FuncMeta::MRETS)] {
        let mut p = Program::with_isa(milkybar_vm::Isa::V2);
        p.func(3, 0).flags(flags).op(op).op(STOP);
        let got = p.build(&profile_v2(), None).unwrap_err();
        assert_eq!(got, RejectReason::ArgdataWithoutBuffer { func: 0, pc: 0 });
    }
    // A buffer function verifies on its own but is no top-level entry.
    for flags in [FuncMeta::MARGS, FuncMeta::MRETS] {
        let mut p = Program::with_isa(milkybar_vm::Isa::V2);
        p.func(0, 0).flags(flags).op(STOP);
        p.build(&profile_v2(), None).unwrap();
        let got = p.build(&profile_v2(), Some(0)).unwrap_err();
        assert_eq!(
            got,
            RejectReason::TopLevelEntryUsesBuffer {
                func: 0,
                fflags: flags
            }
        );
    }
    let mut p = Program::with_isa(milkybar_vm::Isa::V2);
    p.func(0, 0).flags(4).op(STOP);
    let got = p.build(&profile_v2(), None).unwrap_err();
    assert_eq!(got, RejectReason::UnknownFuncFlags { func: 0, fflags: 4 });
    for (reason, text) in [
        (
            RejectReason::ArgdataWithoutBuffer { func: 2, pc: 9 },
            "function 2, pc 9: reads an argument buffer it does not take",
        ),
        (
            RejectReason::TopLevelEntryUsesBuffer { func: 0, fflags: 3 },
            "top-level entry 0 has buffer flags 0x03; it must have none",
        ),
        (
            RejectReason::ReturnHeightMismatch {
                func: 0,
                pc: 4,
                height: 1,
                expected: 3,
            },
            "function 0, pc 4: returns with stack height 1, not 3",
        ),
    ] {
        assert_eq!(reason.to_string(), text);
    }
}
