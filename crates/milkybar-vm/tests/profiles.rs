//! Resource profile, hard ceiling and admission tests, spec §6 and §10.2
//! layer 5.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::{
    AdmissionError, Cap, DEFAULT_GAS_LIMIT, HARD_MAX_CALL_DEPTH, HARD_MAX_MEMORY_BYTES,
    HARD_MAX_STACK_WORDS_PER_FRAME, Profile, ProfileError, ProfileName,
};
use milkybar_vm::{HostError, OutcomeClass};

fn push_n(n: usize) -> Program {
    let mut p = Program::new();
    let f = p.func(0, 0);
    for _ in 0..n {
        f.push_u64(1);
    }
    f.op(opcode::STOP);
    p
}

#[test]
fn default_profile_matches_the_spec() {
    let p = Profile::default_profile();
    assert_eq!(p.name, ProfileName::Default);
    assert_eq!(p.stack_words_per_frame, 1_024);
    assert_eq!(p.call_depth, 256);
    assert_eq!(p.memory_bytes, 64 * (1 << 20));
    assert_eq!(p.gas_limit, DEFAULT_GAS_LIMIT);
    assert_eq!(p.gas_schedule_id, 1);
    assert!(!p.hard_cap_override);
    assert!(p.overridden_caps.is_empty());
    assert!(p.validate().is_ok());
    let record = p.record();
    assert!(record.contains("name=default"));
    assert!(record.contains("stack_words_per_frame=1024"));
    assert!(record.contains("call_depth=256"));
    assert!(record.contains("memory_bytes=67108864"));
    assert!(record.contains("gas_limit=10000000000"));
    assert!(record.contains("hard_cap_override=false"));
}

#[test]
fn researcher_profile_matches_the_spec() {
    let p = Profile::researcher(5_000_000_000);
    assert_eq!(p.stack_words_per_frame, 65_536);
    assert_eq!(p.call_depth, 2_048);
    assert_eq!(p.memory_bytes, 4 * (1 << 30));
    assert_eq!(p.gas_limit, 5_000_000_000);
    assert!(p.validate().is_ok());
}

#[test]
fn custom_overrides_are_recorded_against_their_base() {
    let base = Profile::default_profile();
    let p = Profile::custom(&base, Some(2_048), None, Some(1 << 20), Some(42), false).unwrap();
    assert_eq!(p.name, ProfileName::Custom);
    assert_eq!(p.base_profile, Some(ProfileName::Default));
    assert_eq!(p.stack_words_per_frame, 2_048);
    assert_eq!(p.memory_bytes, 1 << 20);
    assert_eq!(p.gas_limit, 42);
    assert_eq!(p.call_depth, base.call_depth);
    let record = p.record();
    assert!(record.contains("name=custom"));
    assert!(record.contains("base_profile=default"));
}

#[test]
fn hard_ceilings_refuse_without_the_recorded_override() {
    let base = Profile::default_profile();
    let err = Profile::custom(
        &base,
        Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1),
        None,
        None,
        None,
        false,
    )
    .expect_err("over the hard stack ceiling");
    assert_eq!(err, ProfileError::HardCapExceeded(Cap::StackWordsPerFrame));

    let err = Profile::custom(
        &base,
        None,
        Some(HARD_MAX_CALL_DEPTH + 1),
        None,
        None,
        false,
    )
    .expect_err("over the hard call-depth ceiling");
    assert_eq!(err, ProfileError::HardCapExceeded(Cap::CallDepth));

    let err = Profile::custom(
        &base,
        None,
        None,
        Some(HARD_MAX_MEMORY_BYTES + 1),
        None,
        false,
    )
    .expect_err("over the hard memory ceiling");
    assert_eq!(err, ProfileError::HardCapExceeded(Cap::MemoryBytes));
}

#[test]
fn hard_ceiling_override_is_recorded() {
    let base = Profile::default_profile();
    let p = Profile::custom(
        &base,
        Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1),
        None,
        None,
        None,
        true,
    )
    .expect("explicit override is allowed");
    assert!(p.hard_cap_override);
    assert_eq!(p.overridden_caps, vec![Cap::StackWordsPerFrame]);
    let record = p.record();
    assert!(record.contains("hard_cap_override=true"));
    assert!(record.contains("overridden_caps=[stack_words_per_frame]"));
}

#[test]
fn gas_ceiling_is_never_overridable() {
    let mut p = Profile::default_profile();
    p.gas_limit = (1u64 << 63) + 1;
    assert_eq!(
        p.validate(),
        Err(ProfileError::GasAboveAbsMax((1u64 << 63) + 1))
    );
    p.hard_cap_override = true;
    assert!(p.validate().is_err(), "no override relaxes the gas ceiling");
}

#[test]
fn zero_limits_are_refused() {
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
fn admission_refuses_before_execution_as_memory_unavailable() {
    let p = Profile::default_profile();
    let required = p.memory_bytes
        + milkybar_vm::profile::HOST_OVERHEAD_BYTES
        + milkybar_vm::profile::MAX_ARTIFACT_BYTES as u64;
    assert!(p.admit(required).is_ok());
    let err = p.admit(required - 1).expect_err("refused");
    match err {
        AdmissionError::MemoryUnavailable {
            required: want,
            available,
        } => {
            assert_eq!(want, required);
            assert_eq!(available, required - 1);
        }
        other => panic!("{other}"),
    }
    assert!(err.to_string().contains("MemoryUnavailable"));
}

#[test]
fn admission_refusal_never_starts_execution() {
    let prof = Profile::default_profile();
    let p = push_n(1);
    let art = p.build(&prof, Some(0)).unwrap();
    let err = art
        .execute_admitted(0, &[], &prof, 0)
        .expect_err("admission refused");
    assert!(matches!(
        err,
        HostError::Admission(AdmissionError::MemoryUnavailable { .. })
    ));
    // With enough memory the same invocation runs.
    assert_eq!(
        art.execute_admitted(0, &[], &prof, u64::MAX)
            .unwrap()
            .class(),
        OutcomeClass::Accept
    );
}

#[test]
fn execution_under_a_smaller_stack_profile_is_refused() {
    let big = Profile::researcher(1_000_000);
    let p = push_n(2_000);
    let art = p.build(&big, Some(0)).unwrap();

    let mut small = Profile::default_profile();
    small.gas_limit = 1_000_000;
    let err = art.execute(0, &[], &small).expect_err("stack too small");
    assert!(matches!(err, HostError::ProfileStackTooSmall { .. }));
}

#[test]
fn stack_boundaries_one_default_and_above() {
    // Exactly one word works under a one-word profile.
    let mut one = Profile::default_profile();
    one.stack_words_per_frame = 1;
    let p = push_n(1);
    assert!(p.build(&one, Some(0)).is_ok());

    // The default profile allows exactly 1,024 words and rejects 1,025.
    let d = Profile::default_profile();
    assert!(push_n(1_024).build(&d, Some(0)).is_ok());
    assert!(push_n(1_025).build(&d, Some(0)).is_err());
}

#[test]
fn call_depth_boundary_of_one_and_two() {
    // One frame allows no nested call.
    let mut p = Program::new();
    let f = p.func(0, 0);
    f.call(0);
    f.op(opcode::STOP);

    let mut depth_one = Profile::default_profile();
    depth_one.call_depth = 1;
    let art = p.build(&depth_one, Some(0)).unwrap();
    assert!(art.execute(0, &[], &depth_one).unwrap().is_exhaustion());

    let mut depth_two = Profile::default_profile();
    depth_two.call_depth = 2;
    let art = p.build(&depth_two, Some(0)).unwrap();
    let outcome = art.execute(0, &[], &depth_two).unwrap();
    assert!(
        outcome.is_exhaustion(),
        "depth 2 still recurses to the limit"
    );
}

#[test]
fn gas_schedule_mismatch_is_refused() {
    let prof = Profile::default_profile();
    let p = push_n(1);
    let art = p.build(&prof, Some(0)).unwrap();
    let mut other = prof.clone();
    other.gas_schedule_id = 2;
    assert!(matches!(
        art.execute(0, &[], &other),
        Err(HostError::GasScheduleMismatch { .. })
    ));
}

#[test]
fn gas_boundary_is_exact() {
    // push 1 (3) + stop (0) = 3.
    let prof = Profile::default_profile();
    let p = push_n(1);
    let art = p.build(&prof, Some(0)).unwrap();
    let mut exact = prof.clone();
    exact.gas_limit = 3;
    assert_eq!(
        art.execute(0, &[], &exact).unwrap().class(),
        OutcomeClass::Accept
    );
    let mut short = prof.clone();
    short.gas_limit = 2;
    assert_eq!(
        art.execute(0, &[], &short).unwrap().class(),
        OutcomeClass::Unknown
    );
}

#[test]
fn above_ceiling_execution_requires_the_recorded_override() {
    // A program needing 2^20 + 1 stack words is above the hard stack ceiling.
    let words = (HARD_MAX_STACK_WORDS_PER_FRAME + 1) as usize;
    let mut p = Program::new();
    let f = p.func(0, 0);
    for _ in 0..words {
        f.push_u64(1);
    }
    f.op(opcode::STOP);

    let base = Profile::default_profile();
    assert!(matches!(
        Profile::custom(
            &base,
            Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1),
            None,
            None,
            None,
            false
        ),
        Err(ProfileError::HardCapExceeded(Cap::StackWordsPerFrame))
    ));

    let over = Profile::custom(
        &base,
        Some(HARD_MAX_STACK_WORDS_PER_FRAME + 1),
        None,
        None,
        None,
        true,
    )
    .expect("override is recorded");
    assert!(
        over.record().contains("hard_cap_override=true"),
        "the override must be visible in the profile record"
    );
    // The program verifies only under the recorded override.
    let artifact = p.build(&over, Some(0)).expect("verifies above the ceiling");
    assert_eq!(
        artifact.profile_stack_limit(),
        HARD_MAX_STACK_WORDS_PER_FRAME + 1
    );
    assert!(p.build(&base, Some(0)).is_err());
}
