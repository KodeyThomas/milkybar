use milkybar_vm::opcode::*;
use milkybar_vm::profile::{MAX_ARTIFACT_BYTES, MAX_CODE_BYTES, Profile};
use milkybar_vm::verifier::MAGIC;
use milkybar_vm::{RejectReason, verify};

fn header(code_len: u32, func_count: u32) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.extend_from_slice(&2u16.to_be_bytes());
    v.extend_from_slice(&1u16.to_be_bytes());
    v.extend_from_slice(&2u32.to_be_bytes());
    v.extend_from_slice(&code_len.to_be_bytes());
    v.extend_from_slice(&func_count.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

type Func = (u32, u16, u16, u32);

fn func_entry((entry_pc, nargs, nrets, max_stack): Func) -> Vec<u8> {
    let mut v = entry_pc.to_be_bytes().to_vec();
    v.extend_from_slice(&nargs.to_be_bytes());
    v.extend_from_slice(&nrets.to_be_bytes());
    v.extend_from_slice(&max_stack.to_be_bytes());
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

fn container(funcs: &[Func], code: &[u8]) -> Vec<u8> {
    let mut v = header(code.len() as u32, funcs.len() as u32);
    for f in funcs {
        v.extend(func_entry(*f));
    }
    v.extend_from_slice(code);
    v
}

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

fn matches_reason(reason: &RejectReason, expected: &str) -> bool {
    let debug = format!("{reason:?}");
    let name = debug.split([' ', '(', '{']).next().unwrap();
    debug == expected || name == expected
}

#[test]
fn accepts_valid_artifacts_including_reassigned_slots() {
    let profile = Profile::default_profile();
    assert!(verify(&artifact(&[STOP], 0), &profile, None).is_ok());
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
    assert_eq!(art.gas_schedule_id(), 2);
    assert_eq!(art.isa_version(), 2);
}

fn profile() -> Profile {
    Profile::default_profile()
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
    reserved_entry[15] = 1;
    let two = [(0, 0, 0, 0), (0, 0, 0, 0)];
    let returns_one = container(&[(0, 0, 1, 1)], &[PUSH0, RET]);
    let mut cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0; 10], "ArtifactTooShort"),
        (vec![0; MAX_ARTIFACT_BYTES as usize + 1], "ArtifactTooLarge"),
        (with(stop.clone(), 0, b"X"), "BadMagic"),
        (with(stop.clone(), 4, &[0, 3]), "BadIsaVersion(3)"),
        (with(stop.clone(), 4, &[0, 1]), "BadIsaVersion(1)"),
        (with(stop.clone(), 6, &[0, 0]), "BadFlags(0)"),
        (
            with(stop.clone(), 8, &7u32.to_be_bytes()),
            "UnknownGasSchedule(7)",
        ),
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
            "JumpOutOfFunction",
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
    for op in [
        0x0Fu8, 0x1A, 0x20, 0x30, 0x3F, 0x4F, 0x58, 0x59, 0x5A, 0x5C, 0x5D, 0xA0, 0xA4, 0xF2, 0xF4,
        0xFA, 0xFC, 0xFF,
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

    let mut call = container(
        &[(0, 0, 1, 1), (2, 0, 0, 3)],
        &cat(&[&[PUSH0, RET, PUSH0, PUSH0, PUSH0], &imm(CALL, 0), &[STOP]]),
    );
    call[20..24].copy_from_slice(&1u32.to_be_bytes());
    call[24 + 16 + 12..24 + 16 + 14].copy_from_slice(&1u16.to_be_bytes());
    let call = cat(&[&call[..24 + 32], &0u32.to_be_bytes(), &call[24 + 32..]]);
    let err = reject(&call, None, 3);
    assert!(matches_reason(&err, "CallResultStackOverflow"), "{err:?}");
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
    entry[15] = 1;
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

fn two_with_jump(offset: u32) -> Vec<u8> {
    container(
        &[(0, 0, 0, 0), (1, 0, 0, 0)],
        &cat(&[&[STOP], &imm(JUMP, offset), &[JUMPDEST, STOP]]),
    )
}

#[test]
fn isa2_jumps_are_entry_relative() {
    let art = verify(&two_with_jump(5), &profile(), None).expect("valid");
    assert_eq!((art.isa_version(), art.gas_schedule_id()), (2, 2));
    let v2_abs = verify(&two_with_jump(6), &profile(), None).unwrap_err();
    assert_eq!(
        v2_abs,
        RejectReason::JumpTargetNotJumpdest { pc: 1, target: 7 }
    );
}

#[test]
fn isa2_rejections() {
    let ok = two_with_jump(5);
    let (imports, fflags, reserved) = (24 + 16 + 12, 24 + 16 + 14, 24 + 16 + 15);
    let cases: Vec<(Vec<u8>, RejectReason)> = vec![
        (with(ok.clone(), 6, &[0, 0]), RejectReason::BadFlags(0)),
        (with(ok.clone(), 6, &[0, 3]), RejectReason::BadFlags(3)),
        (
            with(ok.clone(), 6, &[0x80, 1]),
            RejectReason::BadFlags(0x8001),
        ),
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
            with(ok, fflags, &[0x80]),
            RejectReason::UnknownFuncFlags {
                func: 1,
                fflags: 0x80,
            },
        ),
        (
            (two_with_jump(7)),
            RejectReason::JumpOutOfFunction { pc: 1, offset: 7 },
        ),
        (
            (two_with_jump(u32::MAX)),
            RejectReason::JumpOutOfFunction {
                pc: 1,
                offset: u32::MAX,
            },
        ),
        (
            (two_with_jump(2)),
            RejectReason::BadJumpTarget { pc: 1, target: 3 },
        ),
        (
            (two_with_jump(0)),
            RejectReason::JumpTargetNotJumpdest { pc: 1, target: 1 },
        ),
    ];
    for (bytes, expected) in cases {
        let got = verify(&bytes, &profile(), None).unwrap_err();
        assert_eq!(got, expected);
    }
    assert_eq!(
        RejectReason::UnknownFuncFlags { func: 1, fflags: 2 }.to_string(),
        "function 1: unknown function flags 0x02"
    );
    assert_eq!(
        RejectReason::JumpOutOfFunction { pc: 1, offset: 7 }.to_string(),
        "pc 1: jump offset 7 is past the function"
    );
}

fn container_v2(funcs: &[(Vec<u8>, &[u32])]) -> Vec<u8> {
    let code: Vec<u8> = funcs.iter().flat_map(|(c, _)| c.clone()).collect();
    let count: usize = funcs.iter().map(|(_, list)| list.len()).sum();
    let mut v = header(code.len() as u32, funcs.len() as u32);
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

fn calls(slots: &[u32]) -> Vec<u8> {
    let mut v: Vec<u8> = slots.iter().flat_map(|&k| imm(CALL, k)).collect();
    v.push(STOP);
    v
}

#[test]
fn isa2_import_tables() {
    let profile = profile();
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
        (
            container_v2(&[(calls(&[0]), &[1, 2]), leaf.clone(), leaf.clone()]),
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
        ),
        (
            container_v2(&[(calls(&[1, 0]), &[1, 2]), leaf.clone(), leaf.clone()]),
            RejectReason::ImportNotCanonical { func: 0, slot: 1 },
        ),
        (
            container_v2(&[(calls(&[0, 1]), &[1]), leaf.clone()]),
            RejectReason::CallIndexOutOfRange { pc: 5, index: 1 },
        ),
        (
            container_v2(&[(calls(&[0]), &[1]), (calls(&[0]), &[0])]),
            RejectReason::CallCycle { func: 0 },
        ),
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
    let skipped = cat(&[
        &[PUSH1, 1],
        &imm(JUMPI, 12),
        &imm(CALL, 0),
        &[JUMPDEST, STOP],
    ]);
    let mut bytes = container_v2(&[(calls(&[0]), &[1]), (skipped, &[1])]);
    bytes[24 + 16 + 8..24 + 16 + 12].copy_from_slice(&1u32.to_be_bytes());
    let art = verify(&bytes, &profile(), Some(0)).unwrap();
    assert_eq!(art.imports(1), &[1]);
    let out = art.execute(0, &[], &profile()).unwrap();
    assert!(matches!(out, milkybar_vm::Outcome::Success { .. }), "{out}");
}

#[test]
fn isa2_buffer_flags() {
    use milkybar_vm::FuncMeta;
    use milkybar_vm::asm::Program;
    let both = FuncMeta::MARGS | FuncMeta::MRETS;
    let program = |caller_pushes: u64, ret_height: u64| {
        let mut p = Program::new();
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
    let art = program(3, 3).build(&profile(), Some(1)).unwrap();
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
        assert_eq!(p.build(&profile(), Some(1)).unwrap_err(), want);
    }
    for (op, flags) in [(ARGDATASIZE, 0), (ARGDATACOPY, FuncMeta::MRETS)] {
        let mut p = Program::new();
        p.func(3, 0).flags(flags).op(op).op(STOP);
        let got = p.build(&profile(), None).unwrap_err();
        assert_eq!(got, RejectReason::ArgdataWithoutBuffer { func: 0, pc: 0 });
    }
    for flags in [FuncMeta::MARGS, FuncMeta::MRETS] {
        let mut p = Program::new();
        p.func(0, 0).flags(flags).op(STOP);
        p.build(&profile(), None).unwrap();
        let got = p.build(&profile(), Some(0)).unwrap_err();
        assert_eq!(
            got,
            RejectReason::TopLevelEntryUsesBuffer {
                func: 0,
                fflags: flags
            }
        );
    }
    let mut p = Program::new();
    p.func(0, 0).flags(4).op(STOP);
    let got = p.build(&profile(), None).unwrap_err();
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

#[test]
fn an_entry_of_a_verified_artifact_is_rejected_as_if_verified_alone() {
    use milkybar_vm::FuncMeta;
    use milkybar_vm::asm::Program;
    let mut p = Program::new();
    p.func(0, 0).op(STOP);
    p.func(0, 1).op(PUSH0).op(RET);
    p.func(0, 0).flags(FuncMeta::MARGS).op(STOP);
    p.func(2, 0).op(STOP);
    let (bytes, artifact) = p.build_with_bytes(&profile(), None).unwrap();
    let expected = [
        Ok(()),
        Err(RejectReason::TopLevelEntryReturnsValues { func: 1, nrets: 1 }),
        Err(RejectReason::TopLevelEntryUsesBuffer {
            func: 2,
            fflags: FuncMeta::MARGS,
        }),
        Ok(()),
        Err(RejectReason::TopLevelEntryOutOfRange(4)),
    ];
    for (entry, expected) in expected.into_iter().enumerate() {
        let alone = verify(&bytes, &profile(), Some(entry)).map(|_| ());
        assert_eq!(alone, expected, "entry {entry} alone");
        assert_eq!(artifact.check_top_entry(entry), expected, "entry {entry}");
    }
}

#[test]
fn heights_in_one_pass_match_one_function_at_a_time() {
    use milkybar_vm::VerifiedArtifact;
    use milkybar_vm::asm::{FuncAsm, Program};
    type Built = Result<(Vec<u8>, VerifiedArtifact), RejectReason>;

    fn one_at_a_time(p: &Program, funcs: usize, profile: &Profile, entry: Option<usize>) -> Built {
        let mut declared = vec![0; funcs];
        loop {
            let bytes = p.assemble_with_declared(&declared);
            match verify(&bytes, profile, entry) {
                Ok(artifact) => return Ok((bytes, artifact)),
                Err(RejectReason::DeclaredMaxStackMismatch { func, computed, .. }) => {
                    declared[func] = computed as u32;
                }
                Err(reason) => return Err(reason),
            }
        }
    }

    let pushes = |height: usize| {
        let mut f = FuncAsm::new(0, 0);
        for _ in 0..height {
            f.op(PUSH0);
        }
        f.op(STOP);
        f
    };
    let after = |op: u8| {
        let mut f = FuncAsm::new(0, 0);
        f.op(op).op(STOP);
        f
    };
    let calls = |callee: u32| {
        let mut f = FuncAsm::new(0, 0);
        f.call(callee).op(STOP);
        f
    };
    let returns = {
        let mut f = FuncAsm::new(0, 1);
        f.op(PUSH0).op(RET);
        f
    };
    let (low, high, tall) = (pushes(1), pushes(8), pushes(9));
    let (underflow, invalid) = (after(POP), after(0x0F));
    let (there, back) = (calls(1), calls(0));
    let cases: [(&str, &[&FuncAsm]); 11] = [
        ("", &[&low]),
        ("", &[&high, &low, &high]),
        ("", &[&returns, &low]),
        ("DeclaredMaxStackTooLarge", &[&low, &tall, &low]),
        ("DeclaredMaxStackTooLarge", &[&low, &tall, &underflow]),
        ("DeclaredMaxStackTooLarge", &[&tall, &tall]),
        ("StackUnderflow", &[&low, &underflow, &tall]),
        ("InvalidOpcode", &[&tall, &invalid]),
        ("InvalidOpcode", &[&underflow, &invalid]),
        ("CallCycle", &[&there, &back, &tall]),
        ("CodeLenOutOfRange", &[]),
    ];
    let profile = Profile {
        stack_words_per_frame: 8,
        ..profile()
    };
    for (expected, funcs) in cases {
        let mut p = Program::new();
        for &func in funcs {
            p.push_func(func.clone());
        }
        let hashed =
            |built: Built| built.map(|(bytes, artifact)| (bytes, artifact.artifact_hash()));
        for entry in [None, Some(0), Some(funcs.len())] {
            assert_eq!(
                hashed(p.build_with_bytes(&profile, entry)),
                hashed(one_at_a_time(&p, funcs.len(), &profile, entry)),
                "{expected}, entry {entry:?}"
            );
        }
        match p.build(&profile, None) {
            Ok(_) => assert_eq!(expected, ""),
            Err(reason) => assert!(matches_reason(&reason, expected), "{reason:?}"),
        }
    }
}
