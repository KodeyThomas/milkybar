//! Execution observers: event semantics, determinism, and the cost of observing.

mod support;

use std::time::Instant;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::*;
use milkybar_vm::{Event, Observer, Profile, TraceDigest, TraceRecorder, U256, VerifiedArtifact};
use support::programs::keccak_f_program;

fn profile() -> Profile {
    Profile::researcher(1_000_000_000_000)
}

/// Entry 0 calls 1 to compute `2^x`, then stores and returns it if non-zero
/// (`x = 256` wraps to zero and stops instead).
fn pow2_artifact() -> VerifiedArtifact {
    let mut p = Program::new();
    let entry = p.func(1, 0);
    entry
        .call(1)
        .op(POP)
        .op(DUP1)
        .jumpi("nonzero")
        .op(STOP)
        .label("nonzero");
    support::return_top(entry);
    p.func(1, 1).push_u64(2).op(EXP).op(RET);
    p.build(&profile(), Some(0)).expect("verifies")
}

fn record(art: &VerifiedArtifact, args: &[U256]) -> Vec<Event> {
    let mut recorder = TraceRecorder::new(usize::MAX);
    art.execute_observed(0, args, &profile(), &mut recorder)
        .expect("executes");
    assert!(!recorder.truncated());
    recorder.events
}

fn digest(art: &VerifiedArtifact, args: &[U256]) -> [u8; 32] {
    let mut digest = TraceDigest::new();
    art.execute_observed(0, args, &profile(), &mut digest)
        .expect("executes");
    digest.finish()
}

#[test]
fn events_follow_control_flow_calls_memory_and_dynamic_gas() {
    let art = pow2_artifact();
    let taken = record(&art, &[U256::from_u64(1)]);
    let others: Vec<Event> = taken
        .iter()
        .copied()
        .filter(|e| !matches!(e, Event::Step { .. }))
        .collect();
    assert!(others.contains(&Event::Call { target: 1 }), "{others:?}");
    assert!(others.contains(&Event::Ret), "{others:?}");
    assert!(
        others.contains(&Event::Branch { pc: 7, taken: true }),
        "{others:?}"
    );
    let word = (0, 0, 32);
    assert!(others.iter().any(|e| matches!(*e, Event::MemWrite { frame_depth, offset, len } if (frame_depth, offset, len) == word)));
    assert!(others.iter().any(|e| matches!(*e, Event::MemRead { frame_depth, offset, len } if (frame_depth, offset, len) == word)));
    // The callee touches no memory, so its only dynamic gas is EXP's.
    let callee = art.funcs()[1].entry_pc..art.region_end(1);
    let exp_gas = |events: &[Event]| {
        events.iter().find_map(|e| match *e {
            Event::DynamicGas { pc, amount } if callee.contains(&pc) => Some(amount),
            _ => None,
        })
    };
    let not_taken = record(&art, &[U256::from_u64(256)]);
    assert!(not_taken.contains(&Event::Branch {
        pc: 7,
        taken: false
    }));
    // EXP charges per exponent byte: 1 byte for 1, 2 bytes for 256.
    let one_byte = exp_gas(&taken).expect("EXP dynamic gas");
    let two_bytes = exp_gas(&not_taken).expect("EXP dynamic gas");
    assert_eq!(two_bytes, 2 * one_byte);
    // Every step names a real opcode at a pc inside its function.
    assert!(taken.iter().all(|e| match *e {
        Event::Step { func, pc, .. } =>
            (art.funcs()[func].entry_pc..art.region_end(func)).contains(&pc),
        _ => true,
    }));
}

#[test]
fn traces_are_deterministic_and_input_sensitive() {
    let art = pow2_artifact();
    let one = [U256::from_u64(1)];
    assert_eq!(record(&art, &one), record(&art, &one));
    assert_eq!(digest(&art, &one), digest(&art, &one));
    assert_ne!(digest(&art, &one), digest(&art, &[U256::from_u64(256)]));

    let (program, entry) = keccak_f_program();
    let art = program.build(&profile(), None).expect("verifies");
    let mut args = vec![U256::ZERO; 25];
    args.push(U256::from_u64(1));
    let run = |args: &[U256]| {
        let mut recorder = TraceRecorder::new(usize::MAX);
        let mut digest = TraceDigest::new();
        art.execute_observed(entry, args, &profile(), &mut recorder)
            .expect("executes");
        art.execute_observed(entry, args, &profile(), &mut digest)
            .expect("executes");
        (recorder.events, digest.finish())
    };
    let first = run(&args);
    assert_eq!(first, run(&args));
    // Keccak-f has no data-dependent control flow or addressing.
    args[0] = U256::from_u64(0xdead_beef);
    assert_eq!(first.1, run(&args).1);
}

#[test]
fn recorder_cap_counts_past_the_limit() {
    let art = pow2_artifact();
    let full = record(&art, &[U256::from_u64(1)]);
    let mut capped = TraceRecorder::new(3);
    art.execute_observed(0, &[U256::from_u64(1)], &profile(), &mut capped)
        .expect("executes");
    assert_eq!(capped.events, full[..3]);
    assert_eq!(capped.total, full.len() as u64);
    assert!(capped.truncated());
}

/// Not timing-asserted: prints throughput so a regression is visible in the log.
#[test]
fn observer_throughput_on_keccak_f() {
    #[derive(Default)]
    struct Steps(u64);
    impl Observer for Steps {
        fn event(&mut self, event: Event) {
            self.0 += u64::from(matches!(event, Event::Step { .. }));
        }
    }
    let (program, entry) = keccak_f_program();
    let art = program.build(&profile(), None).expect("verifies");
    let mut args = vec![U256::ZERO; 25];
    args.push(U256::from_u64(200));
    let mut steps = Steps::default();
    art.execute_observed(entry, &args, &profile(), &mut steps)
        .expect("executes");
    let rate = |label: &str, run: &mut dyn FnMut()| {
        let start = Instant::now();
        run();
        let secs = start.elapsed().as_secs_f64();
        println!(
            "keccak-f x200: {label}: {} steps in {secs:.3}s = {:.0} steps/s",
            steps.0,
            steps.0 as f64 / secs
        );
    };
    rate("unobserved", &mut || {
        drop(art.execute(entry, &args, &profile()))
    });
    rate("TraceDigest", &mut || {
        drop(art.execute_observed(entry, &args, &profile(), &mut TraceDigest::new()))
    });
    rate("TraceRecorder", &mut || {
        drop(art.execute_observed(
            entry,
            &args,
            &profile(),
            &mut TraceRecorder::new(usize::MAX),
        ))
    });
}

/// `CSELECT` takes no decision: gas and the whole event trace are the same for `c = 0` and
/// `c != 0`, and only the output differs.
#[test]
fn cselect_trace_does_not_depend_on_the_condition() {
    let profile = Profile {
        gas_schedule_id: 2,
        ..profile()
    };
    let mut p = Program::with_isa(milkybar_vm::Isa::V2);
    support::return_top(p.func(3, 0).op(CSELECT));
    let art = p.build(&profile, Some(0)).expect("verifies");
    let (a, b) = (U256::from_u64(0xA), U256::MAX);
    let run = |c: U256| {
        let mut recorder = TraceRecorder::new(usize::MAX);
        let out = art
            .execute_observed(0, &[b, a, c], &profile, &mut recorder)
            .expect("executes");
        (out, recorder.events)
    };
    let (zero, zero_trace) = run(U256::ZERO);
    for c in [U256::ONE, U256::MAX, U256::ONE.shift_left(255)] {
        let (other, trace) = run(c);
        assert_eq!(trace, zero_trace, "c = {c:?}");
        assert_eq!(other.gas_used(), zero.gas_used());
        assert_ne!(other, zero);
    }
}
