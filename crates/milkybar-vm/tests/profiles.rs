mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::profile::{
    AdmissionError, Cap, HARD_MAX_CALL_DEPTH, HARD_MAX_MEMORY_BYTES,
    HARD_MAX_STACK_WORDS_PER_FRAME, HOST_OVERHEAD_BYTES, MAX_ARTIFACT_BYTES, Profile, ProfileError,
    ProfileName,
};
use milkybar_vm::{HostError, OutcomeClass};
use support::single;

fn push_n(n: u64) -> Program {
    single(0, |f| {
        for _ in 0..n {
            f.push_u64(1);
        }
        f.op(STOP);
    })
}

fn custom(
    stack: Option<u64>,
    depth: Option<u64>,
    mem: Option<u64>,
    allow: bool,
) -> Result<Profile, ProfileError> {
    Profile::custom(&Profile::default_profile(), stack, depth, mem, None, allow)
}

#[test]
fn named_profiles_and_records() {
    let p = Profile::default_profile();
    assert_eq!(p.name, ProfileName::Default);
    assert!(p.validate().is_ok());
    assert_eq!(
        p.record(),
        "profile_version=1 name=default base_profile=null stack_words_per_frame=1024 call_depth=256 memory_bytes=67108864 gas_limit=10000000000 gas_schedule_id=2 hard_cap_override=false overridden_caps=[]"
    );

    let r = Profile::researcher(5_000_000_000);
    assert_eq!(
        (
            r.stack_words_per_frame,
            r.call_depth,
            r.memory_bytes,
            r.gas_limit
        ),
        (65_536, 2_048, 4 << 30, 5_000_000_000)
    );
    assert!(r.validate().is_ok());

    let c = Profile::custom(&p, Some(2_048), None, Some(1 << 20), Some(42), false).unwrap();
    assert_eq!(
        c.record(),
        "profile_version=1 name=custom base_profile=default stack_words_per_frame=2048 call_depth=256 memory_bytes=1048576 gas_limit=42 gas_schedule_id=2 hard_cap_override=false overridden_caps=[]"
    );
}

#[test]
fn a_custom_profile_keeps_the_integer_limit_of_its_base() {
    for (base, bits) in [
        (Profile::default_profile(), 4_096),
        (Profile::researcher(1), 65_536),
    ] {
        assert_eq!(base.max_integer_bits(), bits);
        let custom = Profile::custom(&base, Some(8), Some(2), None, Some(9), false).unwrap();
        assert_eq!(custom.max_integer_bits(), bits);
    }
}

#[test]
fn hard_ceilings_need_the_recorded_override() {
    let cases = [
        (
            custom(Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1), None, None, false),
            Cap::StackWordsPerFrame,
        ),
        (
            custom(None, Some(HARD_MAX_CALL_DEPTH + 1), None, false),
            Cap::CallDepth,
        ),
        (
            custom(None, None, Some(HARD_MAX_MEMORY_BYTES + 1), false),
            Cap::MemoryBytes,
        ),
    ];
    for (got, cap) in cases {
        assert_eq!(got, Err(ProfileError::HardCapExceeded(cap)));
    }

    let over = custom(Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1), None, None, true).unwrap();
    assert!(over.hard_cap_override);
    assert_eq!(over.overridden_caps, vec![Cap::StackWordsPerFrame]);
    assert!(
        over.record()
            .ends_with("hard_cap_override=true overridden_caps=[stack_words_per_frame]")
    );

    let p = push_n(HARD_MAX_STACK_WORDS_PER_FRAME + 1);
    let art = p.build(&over, Some(0)).expect("verifies above the ceiling");
    assert_eq!(
        art.profile_stack_limit(),
        HARD_MAX_STACK_WORDS_PER_FRAME + 1
    );
    assert!(p.build(&Profile::default_profile(), Some(0)).is_err());
}

#[test]
fn invalid_limits_are_refused() {
    let mut p = Profile::default_profile();
    p.gas_limit = (1u64 << 63) + 1;
    p.hard_cap_override = true;
    assert_eq!(
        p.validate(),
        Err(ProfileError::GasAboveAbsMax((1u64 << 63) + 1))
    );
    for field in 0..4 {
        let mut p = Profile::default_profile();
        match field {
            0 => p.stack_words_per_frame = 0,
            1 => p.call_depth = 0,
            2 => p.memory_bytes = 0,
            _ => p.gas_limit = 0,
        }
        assert!(matches!(p.validate(), Err(ProfileError::ZeroLimit(_))));
    }
}

#[test]
fn admission_refuses_before_execution() {
    let prof = Profile::default_profile();
    let required = prof.memory_bytes + HOST_OVERHEAD_BYTES + MAX_ARTIFACT_BYTES as u64;
    assert!(prof.admit(required).is_ok());
    let err = prof.admit(required - 1).expect_err("refused");
    assert_eq!(
        err,
        AdmissionError::MemoryUnavailable {
            required,
            available: required - 1
        }
    );
    assert!(err.to_string().contains("MemoryUnavailable"));

    let art = push_n(1).build(&prof, Some(0)).unwrap();
    assert!(matches!(
        art.execute_admitted(0, &[], &prof, 0),
        Err(HostError::Admission(
            AdmissionError::MemoryUnavailable { .. }
        ))
    ));
    let ok = art.execute_admitted(0, &[], &prof, u64::MAX).unwrap();
    assert_eq!(ok.class(), OutcomeClass::Accept);
}

#[test]
fn host_refuses_mismatched_profiles() {
    let art = push_n(2_000)
        .build(&Profile::researcher(1_000_000), Some(0))
        .unwrap();
    let mut small = Profile::default_profile();
    small.gas_limit = 1_000_000;
    assert!(matches!(
        support::execute(&art, 0, &[], &small),
        Err(HostError::ProfileStackTooSmall { .. })
    ));

    let prof = Profile::default_profile();
    let art = push_n(1).build(&prof, Some(0)).unwrap();
    let mut other = prof;
    other.gas_schedule_id = 1;
    assert!(matches!(
        support::execute(&art, 0, &[], &other),
        Err(HostError::GasScheduleMismatch { .. })
    ));
}

#[test]
fn stack_depth_and_gas_boundaries() {
    let mut one = Profile::default_profile();
    one.stack_words_per_frame = 1;
    assert!(push_n(1).build(&one, Some(0)).is_ok());
    let d = Profile::default_profile();
    assert!(push_n(1_024).build(&d, Some(0)).is_ok());
    assert!(push_n(1_025).build(&d, Some(0)).is_err());

    let recurse = single(0, |f| {
        f.call(0).op(STOP);
    });
    for depth in [1, 2] {
        let mut p = Profile::default_profile();
        p.call_depth = depth;
        let art = recurse.build(&p, Some(0)).unwrap();
        assert!(
            support::execute(&art, 0, &[], &p).unwrap().is_exhaustion(),
            "depth {depth}"
        );
    }

    let art = push_n(1).build(&d, Some(0)).unwrap();
    for (gas, class) in [(3, OutcomeClass::Accept), (2, OutcomeClass::Unknown)] {
        let mut p = d.clone();
        p.gas_limit = gas;
        assert_eq!(support::execute(&art, 0, &[], &p).unwrap().class(), class);
    }
}
