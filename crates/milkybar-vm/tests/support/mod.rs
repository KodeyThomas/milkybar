#![allow(dead_code)]

pub mod programs;
pub mod reference;

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::{MSTORE, RETURN};
use milkybar_vm::{
    HostError, Observer, Outcome, Profile, TraceDigest, TraceRecorder, U256, VerifiedArtifact,
};
use reference::{RefOutcome, RefProfile};

/// Stores the top word at offset 0 and returns those 32 bytes.
pub fn return_top(f: &mut FuncAsm) {
    f.push_u64(0).op(MSTORE).push_u64(32).push_u64(0).op(RETURN);
}

/// Builds a one-function program (entry 0) with `nargs` arguments.
pub fn single(nargs: u16, body: impl FnOnce(&mut FuncAsm)) -> Program {
    let mut p = Program::new();
    body(p.func(nargs, 0));
    p
}

/// Executes `entry` unobserved, then under both stock observers (once through
/// `&mut dyn Observer`), and asserts all three results are identical.
pub fn execute(
    art: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
) -> Result<Outcome, HostError> {
    let plain = art.execute(entry, args, profile);
    let mut recorder = TraceRecorder::new(1 << 16);
    let recorded = art.execute_observed(entry, args, profile, &mut recorder);
    assert_eq!(
        recorded, plain,
        "observing with TraceRecorder changed the outcome"
    );
    let digest: &mut dyn Observer = &mut TraceDigest::new();
    let digested = art.execute_observed(entry, args, profile, digest);
    assert_eq!(
        digested, plain,
        "observing with TraceDigest changed the outcome"
    );
    plain
}

/// Builds and runs a zero-argument, one-function program.
pub fn run(profile: &Profile, body: impl FnOnce(&mut FuncAsm)) -> Outcome {
    let art = single(0, body).build(profile, Some(0)).expect("verifies");
    execute(&art, 0, &[], profile).expect("executes")
}

/// Runs `entry` on both the VM and the reference interpreter, asserts they
/// agree exactly, and returns the VM outcome.
pub fn run_both(p: &Program, entry: usize, args: &[U256], profile: &Profile) -> Outcome {
    let (bytes, art) = p.build_with_bytes(profile, Some(entry)).expect("verifies");
    run_both_artifact(&bytes, &art, entry, args, profile)
}

pub fn run_both_artifact(
    bytes: &[u8],
    art: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
) -> Outcome {
    let got = execute(art, entry, args, profile).expect("executes");
    let refp = RefProfile {
        stack: profile.stack_words_per_frame,
        depth: profile.call_depth,
        mem: profile.memory_bytes,
        gas: profile.gas_limit,
    };
    let words: Vec<_> = args.iter().map(|a| a.to_be_bytes()).collect();
    let want = reference::run(bytes, entry, &words, refp);
    let as_ref = match &got {
        Outcome::Success { output, gas_used } => RefOutcome::Success(output.clone(), *gas_used),
        Outcome::Revert {
            output, gas_used, ..
        } => RefOutcome::Revert(output.clone(), *gas_used),
        Outcome::Trap { kind, pc, gas_used } => RefOutcome::Trap(kind.as_str(), *pc, *gas_used),
        Outcome::OutOfGas { gas_used } => RefOutcome::OutOfGas(*gas_used),
    };
    assert_eq!(as_ref, want, "VM and reference interpreter disagree");
    got
}

/// Parses big-endian hex of any length up to 64 digits.
pub fn hex_word(s: &str) -> U256 {
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    let bytes: Vec<u8> = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&bytes)
}
