mod common;

use common::session::{Script, program, text};
use milkybar_lang::Span;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::debug::path::{Effect, Part, codes, sites};
use milkybar_proto::debug::{Entry, Failure, Recording, record};
use milkybar_proto::drive::Abort;
use milkybar_proto::plan::{Direct, Program};
use milkybar_proto::slots_len;
use milkybar_vm::Profile;

fn direct(program: &Program) -> (Direct<'_>, Artifacts) {
    let direct = program.direct().unwrap().unwrap();
    let artifacts = direct.lower(&Profile::default_profile()).unwrap();
    (direct, artifacts)
}

fn spans(program: &Program) -> Vec<Span> {
    let assertions = program.plan().unwrap().assertions();
    assertions.iter().map(|assertion| assertion.span).collect()
}

fn recorded(program: &Program, gas_limit: u64, script: Script) -> Recording {
    let (direct, artifacts) = direct(program);
    let profile = Profile {
        gas_limit,
        ..Profile::default_profile()
    };
    let mut draws = |draw: usize| Ok(vec![7u8; slots_len(direct.draws[draw].len)]);
    let mut network = |message: usize, sent: &[u8]| {
        let changed = script.iter().find(|(m, _)| *m == message);
        Some(changed.map_or(sent, |(_, bytes)| bytes).to_vec())
    };
    let spans = spans(program);
    let sites = sites(program.plan().unwrap(), Some("verify_global"));
    record(
        &direct,
        &artifacts,
        profile,
        (&spans, &codes(&artifacts, &sites)),
        &mut draws,
        &mut network,
    )
    .unwrap()
}

fn gas() -> u64 {
    Profile::default_profile().gas_limit
}

fn symbols(entries: &[Entry]) -> Vec<&str> {
    let symbols = entries.iter().map(|entry| entry.call.symbol.as_str());
    symbols.collect()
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
    let (direct, _) = direct(&program);
    let run = recorded(&program, gas(), &[]);
    let scheduled = (direct.schedule.iter())
        .map(|call| direct.roles[call.role].entries[call.entry].symbol.as_str());
    let expected: Vec<_> = scheduled.chain(["verify_global"]).collect();
    assert_eq!(symbols(&run.entries), expected);
    for entry in &run.entries {
        assert!(entry.outcome.is_ok() && entry.call.instructions > 0 && entry.gas > 0);
    }
    let sent = |name: &str| {
        let message = direct.messages.iter().position(|m| m.var == name).unwrap();
        run.messages[message].sent.clone().unwrap()
    };
    assert_eq!(sent("n"), 7u64.to_be_bytes());
    assert_eq!(sent("q"), 3u16.to_be_bytes());
    assert_eq!(sent("r"), 8u64.to_be_bytes());
    let reached = |symbol: &str| {
        let entry = run.entries.iter().find(|e| e.call.symbol == symbol);
        entry.unwrap().call.reached.clone()
    };
    assert_eq!(reached("B_verify"), [0]);
    assert_eq!(reached("verify_global"), [1]);
    let session = run.session.unwrap();
    assert_eq!(
        (session.accepted, session.global),
        (vec![false, true], Some(Ok(())))
    );
}

#[test]
fn a_rejection_sends_nothing_and_an_entry_that_waits_for_it_is_absent() {
    let source = "protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x;
            B { assert x > 0; assert x == 1; let y = 2u8; assert y == 2; } B -> A: y; }
        step t { A { let z = y; } } }";
    let run = recorded(&program(source), gas(), &[(0, &[9])]);
    assert_eq!(symbols(&run.entries), ["A_step_s_0", "B_step_s_0"]);
    let (failure, at) = *run.entries[1].outcome.as_ref().unwrap_err();
    assert_eq!(
        (failure, text(source, at)),
        (Failure::Rejected, "assert x == 1")
    );
    let call = &run.entries[1].call;
    assert_eq!((&call.reached[..], call.last), (&[0, 1][..], Some(1)));
    assert_eq!(run.messages[0].sent.as_deref(), Some(&[1][..]));
    assert_eq!(run.messages[0].delivered.as_deref(), Some(&[9][..]));
    assert_eq!(run.messages[1].sent, None);
    let session = run.session.unwrap();
    assert_eq!(session.aborted[0], Some(Abort::Blocked(1)));
}

#[test]
fn an_assertion_that_no_branch_comes_to_is_not_reached() {
    let source = "fn holds(x: u8) -> bool { assert x < 5; return true; }
        protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x;
            B { if x == 2 { assert x == 3; } assert holds(x); let y = x; } } }";
    let program = program(source);
    let assertions = program.plan().unwrap().assertions();
    let shown: Vec<_> = assertions.iter().map(|a| text(source, a.span)).collect();
    assert_eq!(shown, ["assert x == 3", "assert holds(x)"]);
    let bindings = &program.plan().unwrap().sequence.bindings;
    let uses = &assertions[1].uses;
    assert_eq!((uses.len(), bindings[uses[0]].name.as_str()), (1, "x"));

    let entry = |script: Script| recorded(&program, gas(), script).entries.pop().unwrap();
    assert_eq!(entry(&[]).call.reached, [1]);
    let inside = entry(&[(0, &[9])]);
    let (failure, at) = *inside.outcome.as_ref().unwrap_err();
    assert_eq!(
        (failure, text(source, at)),
        (Failure::Rejected, "assert x < 5")
    );
    assert_eq!(
        inside.call.last,
        Some(1),
        "it stopped while it evaluated the second"
    );
}

#[test]
fn a_trap_and_exhausted_gas_end_the_session_where_they_happen() {
    let source = "protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x; B { let y = 1u8 / x; } }
        step t { A { let mut n = 0u64; for i in 0..1000000 { n = n + i; } } }
        step u { B { let on = true; } } }";
    let program = program(source);
    let run = recorded(&program, gas(), &[(0, &[0])]);
    assert_eq!(symbols(&run.entries), ["A_step_s_0", "B_step_s_0"]);
    let (failure, at) = *run.entries[1].outcome.as_ref().unwrap_err();
    assert_eq!((failure, text(source, at)), (Failure::Trapped, "1u8 / x"));
    assert_eq!(run.session, None);

    let run = recorded(&program, 100_000, &[]);
    let entries = ["A_step_s_0", "B_step_s_0", "A_step_t_0"];
    assert_eq!(symbols(&run.entries), entries);
    let (failure, at) = *run.entries[2].outcome.as_ref().unwrap_err();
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
    let (direct, artifacts) = direct(&program);
    assert!(direct.roles[1].entries[0].on_demand.is_some());
    let mut drawn = 0;
    let mut draws = |draw: usize| {
        drawn += 1;
        Ok(vec![7u8; slots_len(direct.draws[draw].len)])
    };
    let mut network = |_: usize, sent: &[u8]| Some(sent.to_vec());
    let profile = Profile::default_profile();
    let run = record(
        &direct,
        &artifacts,
        profile,
        (&[], &[]),
        &mut draws,
        &mut network,
    )
    .unwrap();
    assert_eq!(drawn, 2);
    assert_eq!(symbols(&run.entries), ["A_step_s_0", "B_step_s_0"]);
    assert!(run.entries[1].outcome.is_ok());
}

#[test]
fn a_path_repeats_the_stack_and_its_blocks_cover_it() {
    let program = program(
        "protocol P {
            role A { public n: u64 = 7; }
            role B { knows A.n; }
            step ask {
                B { let q = 3u16; } B -> A: q;
                A { let mut r = n; for i in 0..3 { r = r + i; } } A -> B: r;
            }
            verify B { assert r == n + 3; }
            verify { assert A.n == B.n; }
        }",
    );
    let run = recorded(&program, gas(), &[]);
    let (direct, _) = direct(&program);
    let asked = direct.messages.iter().position(|m| m.var == "r").unwrap();
    let changed = recorded(&program, gas(), &[(asked, &[0, 0, 0, 0, 0, 0, 0, 10])]);
    for entry in &run.entries {
        let path = entry.call.path.as_ref().unwrap();
        assert_eq!(path.steps as u64, entry.call.instructions);
        let mut gives = 0;
        path.walk(|_, index, used, frames| {
            assert_eq!(used, gives);
            assert!(!frames.is_empty());
            let effect = path.code.instructions[index].effect;
            gives += usize::from(matches!(effect, Effect::Other { gives: 1.., .. }));
        });
        assert_eq!(path.results.len(), gives);
        let blocks = path.blocks();
        let mut next = 0;
        for block in &blocks {
            assert_eq!(block.start, next);
            next += block.steps;
        }
        assert_eq!(next, path.steps);
        assert_eq!(blocks.iter().map(|b| b.gas).sum::<u64>(), entry.gas);
        assert_eq!(blocks[0].site.part, Part::Enter);
        assert!(path.difference(path).unwrap().ranges.is_empty());
    }
    let parts = |symbol: &str| -> Vec<Part> {
        let entry = run.entries.iter().find(|e| e.call.symbol == symbol);
        let path = entry.unwrap().call.path.as_ref().unwrap();
        path.blocks().iter().map(|b| b.site.part).collect()
    };
    assert!(parts("B_verify").contains(&Part::Check));
    let asked = &run.entries.last().unwrap().call.symbol;
    assert!(parts(asked).contains(&Part::Check));
    let all: Vec<_> = (run.entries.iter())
        .flat_map(|entry| parts(&entry.call.symbol))
        .collect();
    for part in [
        Part::Load,
        Part::Save,
        Part::Encode,
        Part::Decode,
        Part::Compute,
    ] {
        assert!(all.contains(&part), "{part:?} in {all:?}");
    }
    let differ = run.entries.iter().zip(&changed.entries).any(|(a, b)| {
        let (a, b) = (a.call.path.as_ref().unwrap(), b.call.path.as_ref().unwrap());
        !b.difference(a).unwrap().ranges.is_empty()
    });
    assert!(differ, "a changed message changes a stack");
}
