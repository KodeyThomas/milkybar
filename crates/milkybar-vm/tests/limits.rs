//! Every resource-limit exhaustion is a sticky failure mapping to `UNKNOWN`,
//! never a normal rejection or an accept.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, OutcomeClass, RejectReason, TrapKind};
use support::single;

/// Researcher profile with `(memory, call depth, gas)` overrides.
fn profile(memory: u64, depth: u64, gas: u64) -> Profile {
    let mut p = Profile::researcher(gas);
    p.memory_bytes = memory;
    p.call_depth = depth;
    p
}

fn base() -> Profile {
    Profile::researcher(1_000_000_000)
}

fn execute(p: &Program, entry: usize, prof: &Profile) -> Outcome {
    let art = p.build(prof, Some(entry)).expect("verifies");
    support::execute(&art, entry, &[], prof).expect("executes")
}

/// Function 0 calls itself forever.
fn recursive() -> Program {
    single(0, |f| {
        f.call(0).op(STOP);
    })
}

fn assert_unknown(outcome: &Outcome) {
    assert_eq!(outcome.class(), OutcomeClass::Unknown, "{outcome}");
}

#[test]
fn stack_limit_is_static() {
    let pushes = |n| {
        single(0, move |f| {
            for _ in 0..n {
                f.push_u64(1);
            }
            f.op(STOP);
        })
    };
    let mut prof = base();
    prof.stack_words_per_frame = 4;
    let art = pushes(4)
        .build(&prof, Some(0))
        .expect("exactly at the limit");
    assert_eq!(
        support::execute(&art, 0, &[], &prof).unwrap().class(),
        OutcomeClass::Accept
    );
    let err = pushes(5).build(&prof, Some(0)).expect_err("never executes");
    assert!(
        matches!(
            err,
            RejectReason::DeclaredMaxStackTooLarge { .. } | RejectReason::StackOverflow { .. }
        ),
        "{err}"
    );
}

#[test]
fn recursion_exhausts_memory_depth_or_gas() {
    // Each frame costs 64 bytes of overhead, so 200 bytes cannot hold a fourth.
    let cases = [
        (
            profile(200, 1_000, 1_000_000_000),
            Some(TrapKind::MemoryLimit),
        ),
        (
            profile(1 << 20, 3, 1_000_000_000),
            Some(TrapKind::CallDepth),
        ),
        (profile(1 << 20, 1_000, 41), None),
    ];
    for (prof, kind) in cases {
        let got = execute(&recursive(), 0, &prof);
        assert_unknown(&got);
        let got_kind = match got {
            Outcome::Trap { kind, .. } => Some(kind),
            _ => None,
        };
        assert_eq!(got_kind, kind, "{got}");
    }
    // Depth 1 forbids any call; CALL's base gas is charged first.
    let got = execute(&recursive(), 0, &profile(1 << 20, 1, 1_000_000_000));
    assert!(
        matches!(
            got,
            Outcome::Trap {
                kind: TrapKind::CallDepth,
                gas_used: 40,
                ..
            }
        ),
        "{got}"
    );
}

#[test]
fn memory_limit_traps() {
    let cases: [(u64, Program, usize); 4] = [
        // Linear memory growth.
        (
            256,
            single(0, |f| {
                f.push_u64(1_024).op(MEXPAND).op(STOP);
            }),
            0,
        ),
        // A RETURN larger than the cap.
        (
            128,
            single(0, |f| {
                f.push_u64(100).push_u64(0).op(RETURN);
            }),
            0,
        ),
        // MCOPY destination beyond the cap with the source inside it.
        (
            256,
            single(0, |f| {
                f.push_u64(32)
                    .push_u64(0)
                    .push_u256(U256::from_u64(1_000))
                    .op(MCOPY)
                    .op(STOP);
            }),
            0,
        ),
        // A nested REVERT whose bytes exceed the caller's budget traps
        // instead of rejecting.
        (
            128,
            {
                let mut p = Program::new();
                p.func(0, 0).push_u64(100).push_u64(0).op(REVERT);
                p.func(0, 0).call(0).op(STOP);
                p
            },
            1,
        ),
    ];
    for (memory, p, entry) in cases {
        let got = execute(&p, entry, &profile(memory, 2_048, 1_000_000_000));
        assert!(
            matches!(
                got,
                Outcome::Trap {
                    kind: TrapKind::MemoryLimit,
                    ..
                }
            ),
            "{got}"
        );
    }
}

#[test]
fn gas_exhaustion_consumes_the_whole_limit() {
    let spin = single(0, |f| {
        f.label("spin").jump("spin");
    });
    let mut prof = base();
    prof.gas_limit = 1_000;
    assert_eq!(
        execute(&spin, 0, &prof),
        Outcome::OutOfGas { gas_used: 1_000 }
    );
}

#[test]
fn zero_length_return_ignores_the_memory_limit() {
    let p = single(0, |f| {
        f.push_u64(0).push_u256(U256::MAX).op(RETURN);
    });
    assert_eq!(execute(&p, 0, &base()).class(), OutcomeClass::Accept);
}
