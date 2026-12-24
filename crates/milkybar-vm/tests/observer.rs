mod support;

use std::time::Instant;

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::*;
use milkybar_vm::{
    Event, Observer, Outcome, Profile, RevertOrigin, TraceDigest, TraceRecorder, TrapKind, U256,
    VerifiedArtifact,
};
use support::programs::keccak_f_program;

fn profile() -> Profile {
    Profile::researcher(1_000_000_000_000)
}

fn pow2_artifact() -> VerifiedArtifact {
    let mut p = Program::new();
    let entry = p.func(1, 0);
    entry
        .call(1)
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
        others.contains(&Event::Branch { pc: 6, taken: true }),
        "{others:?}"
    );
    let word = (0, 0, 32);
    assert!(others.iter().any(|e| matches!(*e, Event::MemWrite { frame_depth, offset, len } if (frame_depth, offset, len) == word)));
    assert!(others.iter().any(|e| matches!(*e, Event::MemRead { frame_depth, offset, len } if (frame_depth, offset, len) == word)));
    let callee = art.funcs()[1].entry_pc..art.region_end(1);
    let exp_gas = |events: &[Event]| {
        events.iter().find_map(|e| match *e {
            Event::DynamicGas { pc, amount } if callee.contains(&pc) => Some(amount),
            _ => None,
        })
    };
    let not_taken = record(&art, &[U256::from_u64(256)]);
    assert!(not_taken.contains(&Event::Branch {
        pc: 6,
        taken: false
    }));
    let one_byte = exp_gas(&taken).expect("EXP dynamic gas");
    let two_bytes = exp_gas(&not_taken).expect("EXP dynamic gas");
    assert_eq!(two_bytes, 2 * one_byte);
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
    args[0] = U256::from_u64(0xdead_beef);
    assert_eq!(first.1, run(&args).1);
}

fn traced_steps(gas_limit: u64, body: impl FnOnce(&mut FuncAsm)) -> (Vec<(u32, u8, u64)>, Outcome) {
    let profile = Profile::researcher(gas_limit);
    let art = support::single(0, body)
        .build(&profile, Some(0))
        .expect("verifies");
    let mut recorder = TraceRecorder::new(usize::MAX);
    let outcome = art
        .execute_observed(0, &[], &profile, &mut recorder)
        .expect("executes");
    assert_eq!(art.execute(0, &[], &profile), Ok(outcome.clone()));
    let steps = recorder
        .events
        .into_iter()
        .filter_map(|event| {
            if let Event::Step {
                pc,
                opcode,
                gas_before,
                ..
            } = event
            {
                Some((pc, opcode, gas_before))
            } else {
                None
            }
        })
        .collect();
    (steps, outcome)
}

#[test]
fn steps_end_at_the_instruction_that_ends_the_run() {
    let add = |f: &mut FuncAsm| {
        f.push_u64(1).push_u64(2).op(ADD).op(POP).op(STOP);
    };
    let (steps, outcome) = traced_steps(1_000, add);
    let full = [
        (0, PUSH1, 0),
        (2, PUSH1, 3),
        (4, ADD, 6),
        (5, POP, 9),
        (6, STOP, 11),
    ];
    assert_eq!(steps, full);
    assert_eq!(
        outcome,
        Outcome::Success {
            output: Vec::new(),
            gas_used: 11
        }
    );

    let (steps, outcome) = traced_steps(8, add);
    assert_eq!(steps, full[..3]);
    assert_eq!(outcome, Outcome::OutOfGas { gas_used: 8 });

    let (steps, outcome) = traced_steps(1_000, |f| {
        f.push_u64(0).push_u64(0).op(REVERT);
    });
    assert_eq!(steps, [(0, PUSH0, 0), (1, PUSH0, 2), (2, REVERT, 4)]);
    assert_eq!(
        outcome,
        Outcome::Revert {
            output: Vec::new(),
            gas_used: 9,
            origin: RevertOrigin {
                function: 0,
                offset: 2
            },
        }
    );

    let (steps, outcome) = traced_steps(1_000, |f| {
        f.push_u64(1).op(POP).trap(9);
    });
    assert_eq!(steps, [(0, PUSH1, 0), (2, POP, 3), (3, TRAP, 5)]);
    assert_eq!(
        outcome,
        Outcome::Trap {
            kind: TrapKind::User(9),
            pc: 3,
            gas_used: 5
        }
    );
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

#[test]
fn an_observer_sees_the_state_before_each_instruction() {
    #[derive(Default)]
    struct States {
        steps: Vec<u8>,
        seen: Vec<(Vec<U256>, Vec<u8>)>,
    }
    impl Observer for States {
        fn event(&mut self, event: Event) {
            if let Event::Step { opcode, .. } = event {
                assert_eq!(self.steps.len(), self.seen.len());
                self.steps.push(opcode);
            }
        }

        fn state(&mut self, stack: &[U256], memory: &[u8]) {
            self.seen.push((stack.to_vec(), memory.to_vec()));
        }
    }
    let mut p = Program::new();
    p.func(1, 0).op(DUP1).op(PUSH0).op(MSTORE).call(1).op(STOP);
    p.func(1, 1).push_u64(2).op(ADD).op(RET);
    let art = p.build(&profile(), Some(0)).expect("verifies");
    let mut states = States::default();
    art.execute_observed(0, &[U256::from_u64(5)], &profile(), &mut states)
        .expect("executes");
    let ops = [DUP1, PUSH0, MSTORE, CALL, PUSH1, ADD, RET, STOP];
    assert_eq!(states.steps, ops);
    let stacks: Vec<Vec<u64>> = (states.seen.iter())
        .map(|(stack, _)| stack.iter().map(|word| word.as_u64().unwrap()).collect())
        .collect();
    let expected: [&[u64]; 8] = [&[5], &[5, 5], &[5, 5, 0], &[5], &[5], &[5, 2], &[7], &[7]];
    assert_eq!(stacks, expected);
    let five = U256::from_u64(5).to_be_bytes().to_vec();
    assert_eq!(states.seen[2].1, []);
    assert_eq!(states.seen[3].1, five);
    assert_eq!(states.seen[4].1, [], "a call has its own memory");
    assert_eq!(states.seen[7].1, five);
}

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
        drop(art.execute(entry, &args, &profile()));
    });
    rate("TraceDigest", &mut || {
        drop(art.execute_observed(entry, &args, &profile(), &mut TraceDigest::new()));
    });
    rate("TraceRecorder", &mut || {
        drop(art.execute_observed(
            entry,
            &args,
            &profile(),
            &mut TraceRecorder::new(usize::MAX),
        ));
    });
}

#[test]
fn cselect_trace_does_not_depend_on_the_condition() {
    let profile = Profile {
        gas_schedule_id: 2,
        ..profile()
    };
    let mut p = Program::new();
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
