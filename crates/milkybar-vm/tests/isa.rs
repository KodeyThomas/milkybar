//! ISA versioning: `vm-isa-1` pairs with schedule 1 and `vm-isa-2` with schedule 2, which
//! adds the `XOP` precompile prefix, `CSELECT` and `ARGDATA*`, and reprices `MULMOD`.

mod support;

use milkybar_vm::gas::{G_MID, G_MULMOD_V2};
use milkybar_vm::opcode::*;
use milkybar_vm::precompile::{self, F_ADD, F_MUL, XopOp};
use milkybar_vm::{HostError, Outcome, Profile, RejectReason, verify};
use support::{execute, return_top, single};

/// `bytes` re-declared as `(isa_version, gas_schedule_id)`, with the header
/// flags version 2 requires. The code must not jump: version 2 jumps are
/// entry-relative.
fn declare(mut bytes: Vec<u8>, isa: u16, schedule: u32) -> Vec<u8> {
    bytes[4..6].copy_from_slice(&isa.to_be_bytes());
    bytes[6..8].copy_from_slice(&u16::from(isa == 2).to_be_bytes());
    bytes[8..12].copy_from_slice(&schedule.to_be_bytes());
    bytes
}

fn profile(schedule: u32) -> Profile {
    Profile {
        gas_schedule_id: schedule,
        ..Profile::default_profile()
    }
}

/// `return 7 * 9 mod 11` as v1 bytes.
fn mulmod_program() -> Vec<u8> {
    let p = single(0, |f| {
        f.push_u64(11).push_u64(9).push_u64(7).op(MULMOD);
        return_top(f);
    });
    p.build_with_bytes(&profile(1), Some(0)).unwrap().0
}

/// One function whose code is `code`, as v1 bytes with a declared stack of `max_stack`.
fn raw(code: &[u8], max_stack: u32) -> Vec<u8> {
    let mut v = b"MBVM".to_vec();
    for word in [1u16.to_be_bytes().as_slice(), &[0, 0], &1u32.to_be_bytes()] {
        v.extend_from_slice(word);
    }
    for n in [code.len() as u32, 1, 0, 0] {
        v.extend_from_slice(&n.to_be_bytes());
    }
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&max_stack.to_be_bytes());
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(code);
    v
}

#[test]
fn each_isa_requires_its_own_gas_schedule() {
    let bytes = mulmod_program();
    for (isa, schedule) in [(1, 1), (2, 2)] {
        let art = verify(
            &declare(bytes.clone(), isa, schedule),
            &profile(schedule),
            None,
        );
        let art = art.expect("a matching pair verifies");
        assert_eq!((art.isa_version(), art.gas_schedule_id()), (isa, schedule));
    }
    for (isa, schedule, reason) in [
        (1, 2, RejectReason::UnknownGasSchedule(2)),
        (2, 1, RejectReason::UnknownGasSchedule(1)),
        (0, 1, RejectReason::BadIsaVersion(0)),
        (3, 3, RejectReason::BadIsaVersion(3)),
    ] {
        let got = verify(&declare(bytes.clone(), isa, schedule), &profile(1), None);
        assert_eq!(got.unwrap_err(), reason);
    }
    assert!(profile(2).validate().is_ok());
    assert!(profile(3).validate().is_err());
}

#[test]
fn schedule_2_reprices_only_mulmod_and_runs_under_its_own_profile() {
    let bytes = mulmod_program();
    let run = |isa: u16| {
        let art = verify(
            &declare(bytes.clone(), isa, isa.into()),
            &profile(isa.into()),
            None,
        );
        let art = art.unwrap();
        let other = profile(3 - u32::from(isa));
        assert!(matches!(
            art.execute(0, &[], &other),
            Err(HostError::GasScheduleMismatch { .. })
        ));
        execute(&art, 0, &[], &profile(isa.into())).unwrap()
    };
    let (
        Outcome::Success {
            output: a,
            gas_used: v1,
        },
        Outcome::Success {
            output: b,
            gas_used: v2,
        },
    ) = (run(1), run(2))
    else {
        panic!("both runs succeed");
    };
    assert_eq!((a[31], &a), (63 % 11, &b));
    assert_eq!(v2 - v1, G_MULMOD_V2 - G_MID);
}

#[test]
fn xop_is_invalid_in_v1_and_checks_op_and_mode_in_v2() {
    let v1 = verify(&raw(&[XOP, F_MUL, 0, STOP], 0), &profile(1), None).unwrap_err();
    assert_eq!(v1, RejectReason::InvalidOpcode { pc: 0, op: XOP });
    // Unassigned ops; widths 384, 512 and reserved; curve shapes; reserved bits.
    for (op, mode) in [(0, 0), (0x09, 0), (0x7F, 0), (F_MUL, 1), (F_MUL, 2)]
        .into_iter()
        .chain([
            (F_MUL, 3),
            (F_ADD, 4),
            (F_ADD, 8),
            (F_ADD, 0x10),
            (F_ADD, 0x80),
        ])
    {
        let code = [XOP, op, mode, STOP];
        let v2 = verify(&declare(raw(&code, 0), 2, 2), &profile(2), None);
        assert_eq!(
            v2.unwrap_err(),
            RejectReason::InvalidPrecompile { pc: 0, op, mode }
        );
    }
    let short = verify(
        &declare(raw(&[STOP, XOP, 0x04], 0), 2, 2),
        &profile(2),
        None,
    );
    assert_eq!(
        short.unwrap_err(),
        RejectReason::TruncatedInstruction { pc: 1 }
    );
}

/// `mb-vm-gas-v2` is frozen (`README.md`, section 6): every precompile price as calibrated at
/// M8. Changing one needs schedule 3, not an edit here.
#[test]
fn schedule_2_precompile_prices_are_frozen() {
    use milkybar_vm::precompile::*;
    let fixed: [(u8, u8, u64); 31] = [
        (F_ADD, FIELD_256, 8),
        (F_SUB, FIELD_256, 8),
        (F_NEG, FIELD_256, 8),
        (F_MUL, FIELD_256, 56),
        (F_SQR, FIELD_256, 56),
        (F_INV, FIELD_256, 3_300),
        (F_POW, FIELD_256, 3_300),
        (F_SQRT, FIELD_256, 6_600),
        (EC_ADD, SW_256, 256),
        (EC_ADD, TE_256, 184),
        (EC_DBL, SW_256, 240),
        (EC_DBL, TE_256, 168),
        (EC_NEG, SW_256, 8),
        (EC_NEG, TE_256, 8),
        (EC_EQ, SW_256, 316),
        (EC_EQ, TE_256, 6_816),
        (EC_ON_CURVE, SW_256, 188),
        (EC_ON_CURVE, TE_256, 6_688),
        (EC_TO_AFFINE, SW_256, 2_300),
        (EC_TO_AFFINE, TE_256, 8_800),
        (EC_SMUL, SW_256, 57_800),
        (EC_SMUL, TE_256, 33_400),
        (EC_SMUL_VT, SW_256, 52_100),
        (EC_SMUL_VT, TE_256, 31_300),
        (EC_MSM, SW_256, 57_800),
        (EC_MSM, TE_256, 33_400),
        (EC_MSM_VT, SW_256, 52_100),
        (EC_MSM_VT, TE_256, 31_300),
        (SHA256_BLOCK, 0, 96),
        (SHA512_BLOCK, 0, 216),
        (KECCAK_F1600, 0, 112),
    ];
    for (op, mode, gas) in fixed {
        assert_eq!(info(op, mode).unwrap().gas, gas, "op {op:#04x} mode {mode}");
    }
    let per_term = [
        (EC_MSM, SW_256, 20_700),
        (EC_MSM, TE_256, 7_200),
        (EC_MSM_VT, SW_256, 15_500),
        (EC_MSM_VT, TE_256, 5_400),
    ];
    for (op, mode, gas) in per_term {
        assert_eq!(
            dynamic_gas(op, mode, 2, &[]),
            gas,
            "op {op:#04x} mode {mode}"
        );
    }
    // `F_SQRT` adds 16 s^2: s = 2 for 2^255 - 19.
    let p25519 = milkybar_vm::U256::MAX
        .shift_right(1)
        .wrapping_sub(milkybar_vm::U256::from_u64(18));
    assert_eq!(dynamic_gas(F_SQRT, FIELD_256, 1, &[p25519]), 64);
    assert_eq!(G_MULMOD_V2, 52);
}

/// `Op` and `XopOp` name exactly the assigned bytes, and round-trip.
#[test]
fn opcode_enums_cover_the_tables() {
    for byte in 0..=u8::MAX {
        let op = Op::decode(byte);
        assert_eq!(op.is_some(), Isa::V2.info(byte).is_some(), "{byte:#04x}");
        let v2_only = [Op::Xop, Op::CSelect, Op::ArgDataSize, Op::ArgDataCopy];
        assert_eq!(
            info(byte).is_some(),
            op.is_some_and(|op| !v2_only.contains(&op))
        );
        assert_eq!(Isa::V1.info(byte), info(byte));
        assert_eq!(op.map(Op::byte), op.map(|_| byte));
        let xop = XopOp::decode(byte);
        let assigned = (0..=u8::MAX).any(|mode| precompile::info(byte, mode).is_some());
        assert_eq!(xop.is_some(), assigned, "precompile {byte:#04x}");
        assert_eq!(xop.map(XopOp::byte), xop.map(|_| byte));
    }
}

/// Rework M4a's rows of schedule 2 (`README.md`, R6a and R5): `CSELECT` at `G_VERYLOW`,
/// `ARGDATASIZE` at `G_BASE` and `ARGDATACOPY` at `G_VERYLOW` plus its copy and expansion.
/// Version 1 has none of the three.
#[test]
fn isa2_buffer_and_select_opcodes() {
    for (op, len, gas, stack) in [
        (CSELECT, 1, 3, (3, 1)),
        (ARGDATASIZE, 1, 2, (0, 1)),
        (ARGDATACOPY, 1, 3, (3, 0)),
    ] {
        let want = Info {
            len,
            gas,
            stack: Some(stack),
        };
        assert_eq!(Isa::V2.info(op), Some(want), "{op:#04x}");
        assert_eq!(Isa::V1.info(op), None, "{op:#04x}");
        let v1 = verify(&raw(&[op, STOP], 0), &profile(1), None).unwrap_err();
        assert_eq!(v1, RejectReason::InvalidOpcode { pc: 0, op });
    }
    assert_eq!((CSELECT, ARGDATASIZE, ARGDATACOPY), (0x0C, 0x36, 0x37));
}
