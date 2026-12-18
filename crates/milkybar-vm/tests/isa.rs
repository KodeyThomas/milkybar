//! ISA versioning: `vm-isa-1` pairs with schedule 1 and `vm-isa-2` with schedule 2, which
//! adds the `XOP` precompile prefix and reprices `MULMOD`.

mod support;

use milkybar_vm::gas::{G_MID, G_MULMOD_V2};
use milkybar_vm::opcode::*;
use milkybar_vm::precompile::{F_ADD, F_MUL};
use milkybar_vm::{HostError, Outcome, Profile, RejectReason, verify};
use support::{execute, return_top, single};

/// `bytes` re-declared as `(isa_version, gas_schedule_id)`.
fn declare(mut bytes: Vec<u8>, isa: u16, schedule: u32) -> Vec<u8> {
    bytes[4..6].copy_from_slice(&isa.to_be_bytes());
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
