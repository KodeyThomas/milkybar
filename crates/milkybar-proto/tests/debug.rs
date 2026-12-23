mod common;

use common::session::{Script, program, text};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::debug::{Direction, Entry, Failure, MAX_STEPS, record};
use milkybar_proto::plan::{Direct, Program};
use milkybar_proto::slots_len;
use milkybar_vm::Profile;
use milkybar_vm::opcode::{RETURN, REVERT, STOP, TRAP};

fn direct(program: &Program) -> (Direct<'_>, Artifacts) {
    let direct = program.direct().unwrap().unwrap();
    let artifacts = direct.lower(&Profile::default_profile()).unwrap();
    (direct, artifacts)
}

/// Records a session and checks each step against the code of its artifact.
fn recorded(
    (direct, artifacts): &(Direct, Artifacts),
    gas_limit: u64,
    script: Script,
) -> Vec<Entry> {
    let profile = Profile {
        gas_limit,
        ..Profile::default_profile()
    };
    let mut draws = |draw: usize| Ok(vec![7u8; slots_len(direct.draws[draw].len)]);
    let mut network = |message: usize, sent: &[u8]| {
        let changed = script.iter().find(|(m, _)| *m == message);
        Some(changed.map_or(sent, |(_, bytes)| bytes).to_vec())
    };
    let entries = record(direct, artifacts, profile, &mut draws, &mut network).unwrap();
    for entry in &entries {
        let (set, manifest) = artifacts.get(&entry.symbol).unwrap();
        let code = set.artifact.code();
        let start = set.artifact.funcs()[manifest.function_index].entry_pc;
        assert_eq!(entry.steps[0].pc, start, "{}", entry.symbol);
        for step in &entry.steps {
            assert_eq!(code[step.pc as usize], step.opcode, "{}", entry.symbol);
        }
        let role = entry.role.map(|role| &direct.roles[role]);
        assert!(role.is_none_or(|role| role.entries.iter().any(|e| e.symbol == entry.symbol)));
    }
    entries
}

fn gas() -> u64 {
    Profile::default_profile().gas_limit
}

fn symbols(entries: &[Entry]) -> Vec<&str> {
    entries.iter().map(|entry| entry.symbol.as_str()).collect()
}

fn last_opcode(entry: &Entry) -> u8 {
    assert_eq!(entry.steps.len() as u64, entry.executed);
    entry.steps.last().unwrap().opcode
}

#[test]
fn entries_run_in_the_order_of_the_schedule_with_their_messages() {
    let program = program(
        "protocol P {
            role A { public n: u64 = 7; }
            role B { knows A.n; }
            step ask {
                B { let q = 3u16; } B -> A: q;
                A { let r = n + 1; let ok = true; } A -> B: r; A -> B: ok;
            }
            verify B { assert r == n + 1 && ok; }
            verify { assert A.n == B.n; }
        }",
    );
    let protocol = direct(&program);
    let (direct, _) = &protocol;
    let entries = recorded(&protocol, gas(), &[]);

    let scheduled = (direct.schedule.iter())
        .map(|call| direct.roles[call.role].entries[call.entry].symbol.as_str());
    let expected: Vec<_> = scheduled.chain(["verify_global"]).collect();
    assert_eq!(symbols(&entries), expected);
    let (global, of_roles) = entries.split_last().unwrap();
    assert_eq!(global.role, None);
    assert!(of_roles.iter().all(|entry| entry.role.is_some()));
    for entry in &entries {
        assert_eq!(entry.failure, None, "{}", entry.symbol);
        assert!([RETURN, STOP].contains(&last_opcode(entry)));
    }

    let moved = |direction: Direction| -> Vec<_> {
        (entries.iter().flat_map(|entry| &entry.messages))
            .filter(|transfer| transfer.direction == direction)
            .map(|transfer| {
                let name = direct.messages[transfer.message].var.as_str();
                (name, transfer.len)
            })
            .collect()
    };
    let wire = [("q", 2), ("r", 8), ("ok", 1)];
    assert_eq!(moved(Direction::Send), wire, "a known value is not sent");
    assert_eq!(moved(Direction::Receive), wire);
}

#[test]
fn a_rejection_sends_nothing_and_an_entry_that_waits_for_it_is_absent() {
    let source = "protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x; B { assert x == 1; let y = 2u8; } B -> A: y; }
        step t { A { let z = y; } } }";
    let program = program(source);
    let entries = recorded(&direct(&program), gas(), &[(0, &[9])]);
    assert_eq!(symbols(&entries), ["A_step_s_0", "B_step_s_0"]);
    assert_eq!(entries[0].failure, None);
    let (failure, at) = entries[1].failure.unwrap();
    assert_eq!(failure, Failure::Rejected);
    assert_eq!(text(source, at), "assert x == 1");
    assert_eq!(last_opcode(&entries[1]), REVERT);
    let directions: Vec<_> = (entries[1].messages.iter())
        .map(|transfer| (transfer.direction, transfer.len))
        .collect();
    assert_eq!(directions, [(Direction::Receive, 1)]);
}

#[test]
fn a_trap_and_exhausted_gas_end_the_session_where_they_happen() {
    let source = "protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x; B { let y = 1u8 / x; } }
        step t { A { let mut n = 0u64; for i in 0..1000000 { n = n + i; } } }
        step u { B { let on = true; } } }";
    let program = program(source);
    let protocol = direct(&program);

    let entries = recorded(&protocol, gas(), &[(0, &[0])]);
    assert_eq!(symbols(&entries), ["A_step_s_0", "B_step_s_0"]);
    let (failure, at) = entries[1].failure.unwrap();
    assert_eq!((failure, text(source, at)), (Failure::Trapped, "1u8 / x"));
    assert_eq!(last_opcode(&entries[1]), TRAP);

    let entries = recorded(&protocol, 100_000, &[]);
    assert_eq!(
        symbols(&entries),
        ["A_step_s_0", "B_step_s_0", "A_step_t_0"]
    );
    let (failure, at) = entries[2].failure.unwrap();
    assert_eq!(failure, Failure::Exhausted);
    let looped = source.find("for i").unwrap()..source.find("step u").unwrap();
    assert!(looped.contains(&at.start), "{}", text(source, at));
}

#[test]
fn an_entry_that_draws_on_demand_is_recorded_once() {
    let program = program(
        "protocol P { role A {} role B {}
            step s { A { let on = true; } A -> B: on;
                B { if on { let y = random(u8); let z = random(u8); } } } }",
    );
    let protocol = direct(&program);
    let (direct, artifacts) = &protocol;
    assert!(direct.roles[1].entries[0].on_demand.is_some());
    let mut drawn = 0;
    let mut draws = |draw: usize| {
        drawn += 1;
        Ok(vec![7u8; slots_len(direct.draws[draw].len)])
    };
    let mut network = |_: usize, sent: &[u8]| Some(sent.to_vec());
    let profile = Profile::default_profile();
    let entries = record(direct, artifacts, profile, &mut draws, &mut network).unwrap();
    assert_eq!(drawn, 2);
    assert_eq!(symbols(&entries), ["A_step_s_0", "B_step_s_0"]);
    assert_eq!(entries[1].failure, None);
    assert!([RETURN, STOP].contains(&last_opcode(&entries[1])));
}

#[test]
fn long_entries_share_the_steps_that_short_ones_leave() {
    let count = "let mut n = 0u64; for i in 0..20000 { n = n + i; }";
    let program = program(&format!(
        "protocol P {{ role A {{}} role B {{}}
            step s {{ A {{ {count} let on = true; }} A -> B: on; B {{ {count} }} }}
            step t {{ A {{ let off = false; }} }} }}"
    ));
    let entries = recorded(&direct(&program), gas(), &[]);
    let [first, second, short] = &entries[..] else {
        panic!("{:?}", symbols(&entries));
    };
    assert_eq!(short.steps.len() as u64, short.executed);
    assert_eq!(first.steps.len(), second.steps.len());
    for long in [first, second] {
        assert!(long.executed > long.steps.len() as u64);
    }
    let kept: usize = entries.iter().map(|entry| entry.steps.len()).sum();
    assert!((MAX_STEPS - 1..=MAX_STEPS).contains(&kept), "{kept}");
}
