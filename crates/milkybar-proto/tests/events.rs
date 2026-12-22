use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::{InterpOptions, Span, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::attempt;
use milkybar_proto::events::{
    Cause, DEFAULT_EVENT_LIMIT, End, Event, Input, Limits, Place, Run, Verdict,
};
use milkybar_proto::plan::{Events, Program, Rejected, compile};
use milkybar_vm::Profile;
use rand_core::RngCore;

const JOBS: &str = include_str!("../../../examples/unified/jobs.mb");
const SEED: [u8; 32] = [0; 32];

fn load(source: &str) -> Result<Program, Rejected> {
    compile("events.mb", |path| {
        (path == "events.mb")
            .then(|| source.to_string())
            .or_else(|| milkybar_lang::module::std_file(path))
    })
}

fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

fn events(program: &Program) -> Events<'_> {
    program.events().unwrap().expect("a protocol with handlers")
}

fn timeout(tick: u64, to: &str) -> Event {
    Event {
        tick,
        to: to.into(),
        input: Input::Timeout,
    }
}

fn delivery(tick: u64, from: &str, to: &str, ty: &str, payload: &[u8]) -> Event {
    Event {
        tick,
        to: to.into(),
        input: Input::Delivery {
            from: from.into(),
            ty: ty.into(),
            payload: payload.into(),
        },
    }
}

fn job(tick: u64, good: bool) -> Event {
    delivery(tick, "Coordinator", "Worker", "bool", &[good.into()])
}

fn seeded() -> impl FnMut(usize) -> Option<Vec<u8>> {
    let mut stream = Sha256CtrDrbg::new(SEED);
    move |slots| {
        let mut bytes = vec![0; 64 * slots];
        stream.fill_bytes(&mut bytes);
        Some(bytes)
    }
}

fn recorded(slots: usize) -> impl FnMut(usize) -> Option<Vec<u8>> {
    let (mut stream, mut left) = (seeded(), slots);
    move |slots| {
        left = left.checked_sub(slots)?;
        stream(slots)
    }
}

/// Runs the events twice on the interpreter and on the VM under two profiles.
fn replay_with(
    source: &str,
    list: &[Event],
    limit: u64,
    slots: impl Fn() -> Box<dyn FnMut(usize) -> Option<Vec<u8>>>,
) -> Run<Span> {
    let program = program(source);
    let events = events(&program);
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let interpret = || {
        let mut execute =
            |symbol: &str, args: &[&[u8]]| attempt(events.program(), &options, symbol, args);
        (events.replay(list, limit, &mut execute, &mut *slots())).unwrap()
    };
    let run = interpret();
    assert_eq!(interpret(), run);
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let artifacts = events.lower(&profile).unwrap();
        for _ in 0..2 {
            let mut vm = Vm::new(&artifacts, profile.clone());
            let mut execute = |symbol: &str, args: &[&[u8]]| vm.attempt(symbol, args);
            let compiled = events.replay(list, limit, &mut execute, &mut *slots());
            assert_eq!(compiled.unwrap(), run);
        }
    }
    run
}

fn replay(source: &str, list: &[Event]) -> Run<Span> {
    replay_with(source, list, DEFAULT_EVENT_LIMIT, || Box::new(seeded()))
}

fn sent(run: &Run<Span>) -> Vec<u64> {
    (run.messages.iter())
        .map(|m| u64::from_be_bytes(m.payload[..].try_into().unwrap()))
        .collect()
}

fn state(run: &Run<Span>, role: usize) -> &[u8] {
    run.states[role].as_deref().expect("the setup finished")
}

#[test]
fn c14_simultaneous_events_run_in_the_order_of_the_input() {
    let run = replay(JOBS, &[job(7, true), timeout(7, "Worker")]);
    assert_eq!(sent(&run), [1, 1]);
    let run = replay(JOBS, &[timeout(7, "Worker"), job(7, true)]);
    assert_eq!(sent(&run), [0, 1]);
    assert_eq!(run.end, End::Complete);
}

#[test]
fn c40_the_worker_replays_its_four_events() {
    let list = [
        job(7, true),
        timeout(7, "Worker"),
        job(9, true),
        job(10, false),
    ];
    let run = replay(JOBS, &list);
    assert_eq!(sent(&run), [1, 1, 2]);
    assert_eq!(state(&run, 0), 2u64.to_be_bytes());
    let End::Stopped {
        at: Place::Dispatch(3),
        cause: Cause::Rejected(at),
    } = run.end
    else {
        panic!("{:?}", run.end);
    };
    assert_eq!(&JOBS[at.start..at.end], "assert job");
    let selected: Vec<_> = run.dispatches.iter().map(|d| d.handler).collect();
    assert_eq!(selected, [(0, 0), (0, 1), (0, 0), (0, 0)].map(Some));
    assert!(run.dispatches[3].sent.is_empty());

    let unsorted = [&list[2], &list[3], &list[0], &list[1]].map(Clone::clone);
    let run = replay(JOBS, &unsorted);
    assert_eq!(sent(&run), [1, 1, 2]);
    let order: Vec<_> = run.dispatches.iter().map(|d| d.event).collect();
    assert_eq!(order, [2, 3, 0, 1]);
}

#[test]
fn c10_a_rejected_entry_commits_neither_its_update_nor_its_message() {
    let source = "protocol P {
        role Counter { state public count: u64 = 0;
            on receive(keep: bool) from Desk {
                set count = count + 1; send count to Desk; assert keep; } }
        role Desk { on receive(count: u64) from Counter {} on timeout { send true to Counter; } } }";
    let supply = |keep: bool| delivery(1, "Desk", "Counter", "bool", &[keep.into()]);
    let run = replay(source, &[supply(true), supply(false)]);
    assert_eq!(state(&run, 0), 1u64.to_be_bytes());
    assert_eq!(sent(&run), [1]);
    assert!(run.dispatches[1].sent.is_empty());
    assert!(matches!(
        run.end,
        End::Stopped {
            at: Place::Dispatch(1),
            cause: Cause::Rejected(_)
        }
    ));
}

#[test]
fn c24_now_is_the_tick_of_the_event_in_the_whole_handler() {
    let source = "protocol P {
        role Clock { state public same: bool = false;
            on timeout { let first = now(); send first to Desk; set same = first == now(); send now() to Desk; } }
        role Desk { on receive(tick: u64) from Clock {} }
        verify Clock { assert same; } }";
    let run = replay(source, &[timeout(7, "Clock"), timeout(u64::MAX, "Clock")]);
    assert_eq!(sent(&run), [7, 7, u64::MAX, u64::MAX]);
    assert!(run.is_accepting());
    let step = "protocol P { role A {} role B {} step s { A { let t = now(); } } }";
    refused(step, "L0464", "now()");
    let verify = source.replace("assert same;", "assert now() == 7;");
    refused(&verify, "L0464", "now()");
    let helper = source.replace("protocol P", "fn f() -> u64 { return now(); } protocol P");
    refused(&helper, "L0203", "now()");
}

const CLOCK: &str = "protocol P {
    role Clock {
        state public count: u64 = 0;
        fn tick() -> u64 effects(time) { return now(); }
        fn stamp(extra: u64) -> u64 effects(state, time) {
            count = count + 1;
            return tick() + count + extra;
        }
        on timeout {
            let first = tick();
            send first to Desk;
            send tick() to Desk;
            let stamped = stamp(first);
            send stamped to Desk;
            assert count < 3;
        }
    }
    role Desk { on receive(tick: u64) from Clock {} }
}";

#[test]
fn c24_a_time_helper_reads_the_tick_in_a_handler_and_not_in_a_step() {
    let run = replay(CLOCK, &[7, 7, 9].map(|tick| timeout(tick, "Clock")));
    assert_eq!(sent(&run), [7, 7, 15, 7, 7, 16]);
    assert_eq!(state(&run, 0), 2u64.to_be_bytes());
    let End::Stopped {
        at: Place::Dispatch(2),
        cause: Cause::Rejected(at),
    } = run.end
    else {
        panic!("{:?}", run.end);
    };
    assert_eq!(&CLOCK[at.start..at.end], "assert count < 3");

    let step = "protocol P { role A { fn tick() -> u64 effects(time) { return now(); } }
        role B {} step s { A { let t = tick(); } A -> B: t; } }";
    refused(step, "L0464", "tick()");
    let setup = CLOCK.replace("on timeout", "let start = tick(); on timeout");
    refused(&setup, "L0464", "tick()");
    let verify = CLOCK.replace(
        "Clock {} }\n}",
        "Clock {} }\n verify Clock { assert tick() == 9; } }",
    );
    refused(&verify, "L0464", "tick()");
}

#[test]
fn e7_a_helper_reads_the_time_with_its_permission_only() {
    let pure = CLOCK.replace("u64 effects(time)", "u64");
    refused(&pure, "L0464", "now()");
    let state = CLOCK.replace("effects(state, time)", "effects(state)");
    refused(&state, "L0464", "tick()");
    let time = CLOCK.replace("effects(state, time)", "effects(time)");
    refused(&time, "L0464", "count");
}

#[test]
fn e6_a_helper_updates_a_field_once_on_a_path_of_a_handler() {
    let calls = |body: &str| worker("fn next() effects(state) { n = n + 1; }", body);
    for body in [
        "next(); next();",
        "set n = 5; next();",
        "if m == 1 { next(); } next();",
        "for i in 0..2 { next(); }",
    ] {
        let found = refusals(&calls(body));
        assert_eq!(found, [("M0226", "next()".to_string())], "{body}");
    }
    let run = replay(
        &calls("if m == 1 { next(); } else { set n = 9; }"),
        &[1, 1, 2].map(|m| delivery(1, "D", "W", "u8", &[m])),
    );
    assert_eq!(state(&run, 0), 9u64.to_be_bytes());
    let twice = worker("fn next() effects(state) { n = 1; n = 2; }", "next();");
    let found = refusals(&twice);
    assert!(matches!(&found[..], [("M0226", _)]), "{found:?}");
    refused(&calls("send next() to D;"), "L0460", "next()");
}

const SAMPLER: &str = "protocol Sampling {
    role Sampler {
        state public kept: u64 = 0u64;
        state secret last: u8 = 0u8;

        on receive(keep: bool) from Desk {
            let first = random(u8);
            if keep {
                let second = random(u8);
                set last = second;
            }
            assert keep;
            set kept = kept + 1u64;
        }
    }
    role Desk { on timeout { send true to Sampler; } }
}";

fn keep(payloads: &[bool]) -> Vec<Event> {
    (payloads.iter().zip(1..))
        .map(|(&keep, tick)| delivery(tick, "Desk", "Sampler", "bool", &[keep.into()]))
        .collect()
}

#[test]
fn c84_a_rejected_handler_keeps_only_the_draws_it_made() {
    let slots = |run: &Run<Span>| run.dispatches.iter().map(|d| d.slots).collect::<Vec<_>>();
    let run = replay(SAMPLER, &keep(&[true, true, false]));
    assert_eq!(slots(&run), [2, 2, 1]);
    assert_eq!(run.slots(), 5);
    assert_eq!(state(&run, 0), [0, 0, 0, 0, 0, 0, 0, 2, 21]);

    let run = replay(SAMPLER, &keep(&[false, true, true]));
    assert_eq!(slots(&run), [1]);
    assert_eq!(state(&run, 0), [0; 9]);
    assert!(matches!(
        run.end,
        End::Stopped {
            at: Place::Dispatch(0),
            cause: Cause::Rejected(_)
        }
    ));
}

#[test]
fn h15_a_draw_without_a_recorded_slot_stops_the_run() {
    let run = |slots| {
        replay_with(SAMPLER, &keep(&[true, true]), 10, || {
            Box::new(recorded(slots))
        })
    };
    let short = run(3);
    assert_eq!(short.slots(), 3);
    assert_eq!(
        short.end,
        End::Stopped {
            at: Place::Dispatch(1),
            cause: Cause::NoSlots { needed: 1 }
        }
    );
    assert_eq!(state(&short, 0), [0, 0, 0, 0, 0, 0, 0, 1, 151]);
    assert_eq!(run(4).end, End::Complete);
}

const P521: &str = "6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151
    by { 145295143558111: 3, 108140989558681: 3, 65427463921: 3, 2400573761: 3, 308761441: 3, 34110701: 3, 7623851: 3, 5746001: 3, 858001: 3 }";

#[test]
fn c100_a_field_draw_of_a_handler_reads_its_own_slots() {
    let fields = "field F = 17u256;
        field Q = 3329; field L = 3329 encoding little_endian;";
    let source = |fields: &str, ty: &str, at_setup: bool| {
        let (setup, handler) = if at_setup {
            (format!("state secret x: {ty} = random({ty});"), "")
        } else {
            (
                format!("state secret x: {ty} = 0;"),
                "let y = random(T); set x = y;",
            )
        };
        let handler = handler.replace('T', ty);
        format!(
            "{fields} protocol P {{ role A {{ {setup} on timeout {{ {handler} }} }} role B {{}} }}"
        )
    };
    let cases: [(&str, &str, &[u8]); 3] = [
        (fields, "F", &[12]),
        (fields, "Q", &1262u16.to_be_bytes()),
        (fields, "L", &1117u16.to_le_bytes()),
    ];
    for (fields, ty, value) in cases {
        for at_setup in [false, true] {
            let run = replay(&source(fields, ty, at_setup), &[timeout(0, "A")]);
            assert_eq!(state(&run, 0), value, "{ty}");
            assert_eq!(run.slots(), 1, "{ty}");
        }
    }
    for at_setup in [false, true] {
        let run = replay(
            &source(&format!("field Large = {P521};"), "Large", at_setup),
            &[timeout(0, "A")],
        );
        assert_eq!(run.slots(), 2);
        assert!(state(&run, 0).ends_with(&0x9e1a_7200_4db6_1f12_u64.to_be_bytes()));
    }
}

#[test]
fn h15_setup_draws_come_first_in_the_order_of_the_roles() {
    let source = "protocol P {
        role A { state secret a: u8 = random(u8); let b = random(u8); on timeout { let c = random(u8); set a = c; } }
        role B { secret d = random(u8); on timeout { let e = random(u8); assert declassify(d != e, \"differs\"); } } }";
    let run = replay(source, &[timeout(3, "B"), timeout(2, "A")]);
    assert_eq!(run.setup_slots, 3);
    assert_eq!(state(&run, 0), [21, 151]);
    assert_eq!(state(&run, 1), [147]);
    assert_eq!(run.end, End::Complete);
}

#[test]
fn h3_an_event_without_a_handler_stops_the_run() {
    let unmatched = [
        timeout(8, "Nobody"),
        delivery(8, "Worker", "Worker", "bool", &[1]),
        delivery(8, "Nobody", "Worker", "bool", &[1]),
        delivery(8, "Coordinator", "Worker", "u8", &[1]),
    ];
    for event in unmatched {
        let run = replay(JOBS, &[job(7, true), event, job(9, true)]);
        assert_eq!(
            run.end,
            End::Stopped {
                at: Place::Dispatch(1),
                cause: Cause::Unmatched
            }
        );
        assert_eq!(run.dispatches[1].handler, None);
        assert_eq!(state(&run, 0), 1u64.to_be_bytes());
        assert_eq!(run.verdicts, [Verdict::Undecided, Verdict::NoClaim]);
        assert!(!run.is_accepting());
    }
}

#[test]
fn h4_an_invalid_payload_rejects_the_handler_of_its_declared_type() {
    for payload in [&[2][..], &[], &[1, 0]] {
        let run = replay(
            JOBS,
            &[delivery(1, "Coordinator", "Worker", "bool", payload)],
        );
        let End::Stopped {
            at: Place::Dispatch(0),
            cause: Cause::Malformed { component, .. },
        } = &run.end
        else {
            panic!("{:?}", run.end);
        };
        assert_eq!(component, "job");
        assert_eq!(run.dispatches[0].handler, Some((0, 0)));
    }
}

#[test]
fn h9_pending_events_at_the_limit_leave_the_run_incomplete() {
    let list = [job(7, true), job(9, true), timeout(8, "Worker")];
    let run = |limit| replay_with(JOBS, &list, limit, || Box::new(seeded()));
    let short = run(2);
    assert_eq!(short.end, End::Incomplete { next: 1 });
    assert_eq!(short.dispatches.len(), 2);
    assert_eq!(short.verdicts[0], Verdict::Undecided);
    assert!(!short.is_accepting());
    assert_eq!(state(&short, 0), 1u64.to_be_bytes());
    assert_eq!(run(3).end, End::Complete);
    assert!(run(3).is_accepting());
}

#[test]
fn h16_each_role_of_a_complete_run_is_verified() {
    let empty = replay(JOBS, &[]);
    assert_eq!(empty.end, End::Complete);
    assert!(matches!(empty.verdicts[0], Verdict::Rejects(_)));
    assert!(!empty.is_accepting());

    let blocks = |checks: &str| {
        let source = JOBS.replace("verify Worker { assert completed > 0u64; }", checks);
        replay(&source, &[job(1, true)])
    };
    let run = blocks("");
    assert_eq!(run.verdicts, [Verdict::NoClaim, Verdict::NoClaim]);
    assert!(!run.is_accepting());
    let run = blocks("verify Worker {} verify Coordinator { assert last == 1u64; }");
    assert_eq!(run.verdicts[0], Verdict::Accepts);
    assert!(matches!(run.verdicts[1], Verdict::Rejects(_)));
    assert!(!run.is_accepting());
    let run = blocks(
        "verify Worker { assert completed == 2u64; } verify Coordinator {}
         verify Worker { assert 1u64 / completed == 0u64; }",
    );
    assert!(matches!(run.verdicts[0], Verdict::Rejects(_)));
    assert_eq!(run.verdicts[1], Verdict::Accepts);
}

#[test]
fn h16_a_trap_during_verification_stops_the_run() {
    let source = "protocol P {
        role A { state public n: u64 = 0; on timeout { set n = n + 0; } }
        role B { on timeout {} } role C { on timeout {} }
        verify B {} verify A { assert 1u64 / n == 1u64; } verify C {} verify B {} }";
    let run = replay(source, &[]);
    assert!(matches!(
        run.end,
        End::Stopped {
            at: Place::Verify(1),
            cause: Cause::Trapped(_)
        }
    ));
    assert_eq!(run.verdicts, [const { Verdict::Undecided }; 3]);
}

#[test]
fn a_trap_and_a_failed_setup_stop_the_run_with_their_site() {
    let source = "fn positive(x: u64) -> u64 { assert x > 0; return x; } protocol P {
        role A { state public n: u64 = positive(START); on timeout { set n = n - 1; } } role B {} }";
    let run = |start: &str| {
        let source = source.replace("START", start);
        let run = replay(&source, &[timeout(1, "A"), timeout(2, "A")]);
        let End::Stopped { at, cause } = run.end else {
            panic!("{run:?}");
        };
        let (Cause::Trapped(site) | Cause::Rejected(site)) = cause else {
            panic!("{cause:?}");
        };
        (
            at,
            source[site.start..site.end].to_string(),
            run.states[0].clone(),
        )
    };
    let zero = Some(vec![0; 8]);
    assert_eq!(run("1"), (Place::Dispatch(1), "n - 1".into(), zero));
    assert_eq!(run("0"), (Place::Setup(0), "assert x > 0".into(), None));
}

#[test]
fn an_exhausted_entry_is_not_a_failed_one() {
    let program = program(
        "protocol P { role A { state public n: u64 = 0;
            on timeout { let mut m = n; for i in 0..1000 { m = m +% 1; } set n = m; } } role B {} }",
    );
    let events = events(&program);
    let list = [timeout(1, "A")];
    let exhausted = |run: Run<Span>| {
        assert!(matches!(
            run.end,
            End::Stopped {
                at: Place::Dispatch(0),
                cause: Cause::Exhausted(_)
            }
        ));
        assert_eq!(run.states[0], Some(vec![0; 8]));
    };
    let options = InterpOptions {
        fuel: 5_000,
        ..InterpOptions::default()
    };
    let mut execute =
        |symbol: &str, args: &[&[u8]]| attempt(events.program(), &options, symbol, args);
    exhausted(
        events
            .replay(&list, 1, &mut execute, &mut seeded())
            .unwrap(),
    );
    let profile = Profile::researcher(5_000);
    let artifacts = events.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let mut execute = |symbol: &str, args: &[&[u8]]| vm.attempt(symbol, args);
    exhausted(
        events
            .replay(&list, 1, &mut execute, &mut seeded())
            .unwrap(),
    );
}

#[test]
fn h12_sends_in_branches_and_loops_leave_in_execution_order() {
    let source = "struct Receipt { number: u16, paid: bool }
        enum Reply { Taken(Receipt), Refused }
        fn reply(slot: Option<u16>, paid: bool) -> Reply {
            return match slot {
                Option::Some(number) => Reply::Taken(Receipt { number: number, paid: paid }),
                Option::None => Reply::Refused,
            };
        }
        protocol P {
        role A { state public runs: u8 = 0;
            on receive(many: Vec<u16, 3>) from B {
                for i in 0u64..3u64 {
                    if i < 1 { send Reply::Refused to B; }
                    else { send reply(get(many, i), i == 1) to B; }
                }
                send b\"\\x01\\x02\" to B; let own = now(); send own to C;
                set runs = runs + 1; } }
        role B { on receive(r: Reply) from A {} on receive(tag: Bytes<2>) from A {}
            on timeout { let mut v: Vec<u16, 3> = Vec::empty(); send v to A; } }
        role C { on receive(at: u64) from A {} } }";
    let run = replay(
        source,
        &[
            delivery(5, "B", "A", "Vec<u16, 3>", &[0, 0, 0, 2, 0, 9, 1, 2]),
            timeout(6, "B"),
        ],
    );
    assert_eq!(run.end, End::Complete);
    let messages: Vec<_> = (run.messages.iter())
        .map(|m| (m.from, m.to, m.ty.as_str(), &m.payload[..]))
        .collect();
    let expected: [(usize, usize, &str, &[u8]); 6] = [
        (0, 1, "Reply", &[0, 0, 0, 1]),
        (0, 1, "Reply", &[0, 0, 0, 0, 1, 2, 1]),
        (0, 1, "Reply", &[0, 0, 0, 1]),
        (0, 1, "Bytes<2>", &[1, 2]),
        (0, 2, "u64", &[0, 0, 0, 0, 0, 0, 0, 5]),
        (1, 0, "Vec<u16, 3>", &[0, 0, 0, 0]),
    ];
    assert_eq!(messages, expected);
}

#[test]
fn a_group_works_in_handlers_with_explicit_releases() {
    let source = "protocol Exchange { group G = Ristretto255;
        role A { secret a = random(Scalar); state public shared: bool = false;
            on receive(Y: Point) from B { set shared = declassify(a * Y == Y * a, \"both ways\"); }
            on timeout { send declassify(a * G, \"public key\") to B; } }
        role B { on receive(X: Point) from A {}
            on timeout { let b = random(Scalar); send declassify(b * G, \"public key\") to A; } }
        verify A { assert shared; } }"
        .replace("Y * a", "a * Y");
    let first = replay(&source, &[timeout(1, "B"), timeout(1, "A")]);
    let key = first.messages[0].payload.clone();
    assert_eq!(key.len(), 32);
    let run = replay(&source, &[delivery(2, "B", "A", "Point", &key)]);
    assert!(run.is_accepting());
    let run = replay(&source, &[delivery(2, "B", "A", "Point", &[0xff; 32])]);
    assert!(matches!(
        run.end,
        End::Stopped {
            cause: Cause::Malformed { .. },
            ..
        }
    ));
}

#[test]
fn y5_a_handler_signs_and_verifies_and_a_scheme_without_an_implementation_is_refused() {
    let source = "protocol P { sig S = ed25519;
        role A { secret sk = random(S.Sk); public vk = declassify(S.pk(sk), \"public key\");
            state public seen: u8 = 0;
            on timeout { send declassify(S.sign(sk, \"dh\", b\"abc\"), \"signature\") to B; }
            on receive(t: S.Sig) from B {
                assert S.verify(vk, \"dh\", b\"abc\", t);
                set seen = seen + 1;
            } }
        role B { on receive(t: S.Sig) from A {} } }";
    let run = replay(source, &[timeout(1, "A")]);
    assert_eq!(run.end, End::Complete);
    let mut signature = run.messages[0].payload.clone();
    assert_eq!(signature.len(), 64);
    let run = replay(source, &[delivery(1, "B", "A", "S.Sig", &signature)]);
    assert_eq!(run.end, End::Complete);
    assert_eq!(state(&run, 0)[64..], [1]);
    signature[0] ^= 1;
    let run = replay(source, &[delivery(1, "B", "A", "S.Sig", &signature)]);
    assert!(matches!(
        run.end,
        End::Stopped {
            cause: Cause::Rejected(_),
            ..
        }
    ));
    assert_eq!(state(&run, 0)[64..], [0]);
    let scheme = "ecdsa_secp256k1";
    refused(&source.replace("ed25519", scheme), "M1001", scheme);
}

#[test]
fn m25_a_handler_receives_and_sends_an_opaque_value_in_its_own_encoding() {
    let source = "import \"std/algebra.mb\" as algebra;
        opaque struct Even { v: u8 }
        fn next(e: Even) -> Even { return Even { v: e.v + 2 }; }
        impl algebra::Codec for Even {
            const SIZE: usize = 2;
            fn encode(value: Self) -> Option<[u8; Self::SIZE]> {
                if value.v == 6 { return Option::None; }
                return Option::Some([value.v, 255u8]);
            }
            fn decode(wire: [u8; Self::SIZE]) -> Option<Self> {
                if wire[0] % 2 == 1 { return Option::None; }
                return Option::Some(Even { v: wire[0] });
            }
        }
        protocol P {
            role A { state public last: Even = Even { v: 0 };
                on receive(e: Even) from B { set last = next(e); send next(e) to B; } }
            role B { on receive(e: Even) from A {} } }";
    let run = replay(source, &[delivery(1, "B", "A", "Even", &[2, 255])]);
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.messages[0].payload, [4, 255]);
    assert_eq!(state(&run, 0), [4]);
    for payload in [[3, 255], [2, 0], [4, 255]] {
        let run = replay(source, &[delivery(1, "B", "A", "Even", &payload)]);
        let end = &run.end;
        assert!(
            matches!(
                end,
                End::Stopped {
                    at: Place::Dispatch(0),
                    cause: Cause::Rejected(_)
                }
            ),
            "{payload:?}: {end:?}"
        );
        assert_eq!(state(&run, 0), [0]);
        assert!(run.messages.is_empty());
    }
}

fn refusals(source: &str) -> Vec<(&'static str, String)> {
    let found = match load(source) {
        Err(rejected) => rejected.diagnostics,
        Ok(program) => match program.events() {
            Err(errors) => errors,
            Ok(_) => panic!("accepted: {source}"),
        },
    };
    (found.into_iter())
        .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
        .collect()
}

#[track_caller]
fn refused(source: &str, code: &'static str, at: &str) {
    assert_eq!(refusals(source), [(code, at.to_string())], "{source}");
}

fn worker(fields: &str, body: &str) -> String {
    format!(
        "fn id(x: u8) -> u8 {{ return x; }} fn narrow(x: public u8) -> u8 {{ return x; }}
         protocol P {{ role W {{ state public n: u64 = 0; {fields} on receive(m: u8) from D {{ {body} }} }}
         role D {{ on receive(x: u8) from W {{}} on timeout {{ send 1u8 to W; }} }} }}"
    )
}

#[test]
fn e12_a_secret_leaves_a_handler_only_through_a_release() {
    let secret = "state secret k: u8 = 7;";
    let cases = [
        ("send k to D;", "L0409", "k"),
        ("send id(k) to D;", "L0409", "id(k)"),
        ("let d = random(u8); send d to D;", "L0409", "d"),
        ("let d = random(u8); assert d == m;", "L0408", "d == m"),
        ("assert k == m;", "L0408", "k == m"),
        ("if k == m { set n = 1; }", "L0401", "k == m"),
        ("let d = random(bool); if d { send m to D; }", "L0401", "d"),
        ("let v: secret u8 = m; send v to D;", "L0409", "v"),
    ];
    for (body, code, at) in cases {
        refused(&worker(secret, body), code, at);
    }
    let released = "let d = random(u8); set k = k ^ d; assert declassify(k != m, \"checked\");
        let v: secret u8 = m; send declassify(v ^ d, \"masked\") to D; send m to D;";
    let run = replay(
        &worker(secret, released),
        &[delivery(1, "D", "W", "u8", &[5])],
    );
    let payloads: Vec<_> = run.messages.iter().map(|m| m.payload[0]).collect();
    assert_eq!(payloads, [5 ^ 44, 5]);
}

#[test]
fn y3_a_handler_hashes_under_the_suite_of_its_protocol() {
    use milkybar_core::group::Profile as Suite;
    use milkybar_core::term::{Value, hash};
    let source = "protocol P { LINES
        role A {
            state public last: Bytes<32> = hash(\"start\", b\"a\");
            on receive(m: Bytes<2>) from B {
                set last = hash(\"next\", last, m);
                send hash(\"sent\", last) to B;
            }
        }
        role B {
            on receive(d: Bytes<32>) from A { assert true; }
            on timeout { send b\"xy\" to A; }
        }
    }";
    let list = [
        delivery(1, "B", "A", "Bytes<2>", b"xy"),
        delivery(2, "B", "A", "Bytes<2>", b"zw"),
    ];
    for (lines, suite) in [("hash H = sha256;", Suite::NONE), ("", Suite::LEGACY)] {
        let digest = |tag: &str, items: &[&[u8]]| {
            let items: Vec<_> = items.iter().map(|b| Value::Bytes(b.to_vec())).collect();
            match hash(suite, false, tag, &items) {
                Some(Value::Bytes(digest)) => digest,
                other => panic!("{other:?}"),
            }
        };
        let run = replay(&source.replace("LINES", lines), &list);
        assert_eq!(run.end, End::Complete);
        let first = digest("next", &[&digest("start", &[b"a"]), b"xy"]);
        let second = digest("next", &[&first, b"zw"]);
        assert_eq!(state(&run, 0), second);
        let sent: Vec<_> = run.messages.iter().map(|m| &m.payload[..]).collect();
        assert_eq!(
            sent,
            [digest("sent", &[&first]), digest("sent", &[&second])]
        );
    }
}

#[test]
fn e11_a_release_of_a_public_value_is_a_warning() {
    let warnings = |body: &str| {
        let source = worker("state secret k: u8 = 7;", body);
        let program = program(&source);
        let found = events(&program).warnings().to_vec();
        (found.into_iter())
            .map(|d| (d.code, source[d.span.start..d.span.end].to_string()))
            .collect::<Vec<_>>()
    };
    let public = "declassify(3u8, \"public\")";
    assert_eq!(
        warnings(&format!("send {public} to D;")),
        [("L0412", public.to_string())]
    );
    assert_eq!(warnings("send declassify(k, \"opened\") to D;"), []);
    assert_eq!(warnings("set n = n + 1; send m to D;"), []);
}

#[test]
fn e12_a_public_field_takes_no_secret_and_a_let_takes_the_label_of_its_value() {
    let refused_fields = [
        ("secret k = 7u8; state public p: u8 = k;", ""),
        ("state public p: u8 = random(u8);", ""),
        ("secret k = 7u8; let l = id(k); public p = l;", ""),
        ("secret k = 7u8; state public p: u8 = 0;", "set p = k;"),
        ("let l = random(u8);", "send l to D;"),
        ("secret k = 7u8; let l = k; let o = l;", "send o to D;"),
    ];
    for (fields, body) in refused_fields {
        let source = worker(fields, body);
        let codes: Vec<_> = refusals(&source)
            .into_iter()
            .map(|(code, _)| code)
            .collect();
        assert_eq!(codes, ["L0409"], "{source}");
    }
    let public = worker(
        "let l = id(3); let o = l; state secret s: u8 = o;",
        "send narrow(o) to D; set s = m;",
    );
    let run = replay(&public, &[delivery(1, "D", "W", "u8", &[9])]);
    assert_eq!(run.messages[0].payload, [3]);
    assert_eq!(state(&run, 0)[8..], [3, 3, 9]);
}

#[test]
fn h1_a_protocol_has_steps_or_handlers() {
    let handler = "role A { on timeout {} } role B {}";
    refused(
        &format!("protocol P {{ {handler} step s {{ A {{ let x = true; }} }} }}"),
        "L0464",
        "step",
    );
    refused(
        &format!("protocol P {{ {handler} verify {{}} }}"),
        "L0464",
        "verify",
    );
    refused(
        "protocol P { role A { nonce k = random(u8); on timeout {} } role B {} }",
        "L0464",
        "nonce",
    );
    refused(
        "protocol P { role A { public x = 1u8; } role B { knows A.x; on timeout {} } }",
        "L0460",
        "knows",
    );
    refused(&worker("", "W -> D: m;"), "L0464", "W");
}

#[test]
fn h2_and_h7_every_message_has_exactly_one_handler() {
    let protocol = |a: &str, b: &str| format!("protocol P {{ role A {{ {a} }} role B {{ {b} }} }}");
    refused(
        &protocol("on timeout {} on timeout {}", ""),
        "L0201",
        "on timeout",
    );
    refused(
        &protocol(
            "on receive(x: u8) from B {} on receive(y: u8) from B {}",
            "",
        ),
        "L0201",
        "on receive(y: u8) from B",
    );
    refused(&protocol("on receive(x: u8) from A {}", ""), "L0464", "A");
    refused(&protocol("on receive(x: u8) from C {}", ""), "L0203", "C");
    refused(
        &protocol("on timeout { send 1u8 to A; }", ""),
        "L0464",
        "1u8",
    );
    refused(&protocol("on timeout { send 1u8 to C; }", ""), "L0203", "C");
    refused(
        &protocol("on timeout { send 1u8 to B; }", ""),
        "L0203",
        "1u8",
    );
    refused(
        &protocol(
            "on timeout { send 1u8 to B; }",
            "on receive(x: u16) from A {}",
        ),
        "L0204",
        "1u8",
    );
    let distinct = "on receive(x: u8) from B {} on receive(y: Id) from B {}";
    let source = format!("type Id = distinct u8; {}", protocol(distinct, ""));
    let run = replay(&source, &[delivery(1, "B", "A", "Id", &[1])]);
    assert_eq!(run.dispatches[0].handler, Some((0, 1)));
}

#[test]
fn e6_a_handler_updates_a_field_once() {
    let twice = [
        "set n = 1; set n = 2;",
        "if m == 1 { set n = 1; } set n = 2;",
        "set n = 1; { if m == 1 {} else { set n = 2; } }",
        "for i in 0..2 { set n = 1; }",
        "for i in 0..(m as u64) { set n = 1; }",
    ];
    for body in twice {
        let found = refusals(&worker("", body));
        assert!(matches!(&found[..], [("M0226", _)]), "{body}: {found:?}");
    }
    let once = "if m == 1 { set n = 1; } else if m == 2 { set n = 2; } else { for i in 0..1 { set n = 3; } }";
    for (payload, n) in [(1, 1), (2, 2), (7, 3)] {
        let run = replay(
            &worker("", once),
            &[delivery(1, "D", "W", "u8", &[payload])],
        );
        assert_eq!(state(&run, 0), u64::to_be_bytes(n));
    }
    refused(&worker("", "n = 1;"), "M0226", "n");
    refused(
        &worker("let fixed = 1u8;", "set fixed = 2;"),
        "M0226",
        "fixed",
    );
    refused(&worker("", "set m = 2;"), "M0226", "m");
    refused(&worker("", "set missing = 2;"), "M0226", "missing");
    refused(&worker("", "let n = 1u8;"), "L0201", "let n = 1u8;");
    let inner = "{ let mut n = m; n = 9; } for n in 0..2 { assert n < 2; } set n = 4;";
    let run = replay(&worker("", inner), &[delivery(1, "D", "W", "u8", &[1])]);
    assert_eq!(state(&run, 0), 4u64.to_be_bytes());
    refused(&worker("", "return;"), "L0101", "return");
}

#[test]
fn c83_a_handler_sets_a_persistent_slot_by_its_index() {
    let source = |guard: &str| {
        format!(
            "struct Vote {{ at: u64, value: u8 }}
             protocol P {{ role A {{ state public slots: [Option<u8>; 3] = [Option::None; 3];
                on receive(vote: Vote) from B {{
                    let empty = match slots[vote.at] {{ Option::None => true, Option::Some(v) => false }};
                    {guard} }} }}
             role B {{ on timeout {{ send Vote {{ at: 1, value: 7 }} to A; }} }} }}"
        )
    };
    let vote = |tick, at: u64, value| {
        let payload = [&at.to_be_bytes()[..], &[value]].concat();
        delivery(tick, "B", "A", "Vote", &payload)
    };
    let twice = [vote(1, 1, 7), vote(2, 1, 9)];
    let once = [0, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0, 0];
    let set = "set slots[vote.at] = Option::Some(vote.value);";
    let asserted = replay(&source(&format!("assert empty; {set}")), &twice);
    assert!(matches!(
        asserted.end,
        End::Stopped {
            at: Place::Dispatch(1),
            cause: Cause::Rejected(_)
        }
    ));
    assert_eq!(state(&asserted, 0), once);
    let tolerated = replay(&source(&format!("if empty {{ {set} }}")), &twice);
    assert_eq!(tolerated.end, End::Complete);
    assert_eq!(state(&tolerated, 0), once);
    let outside = replay(&source(set), &[vote(1, 3, 7)]);
    assert!(matches!(
        outside.end,
        End::Stopped {
            at: Place::Dispatch(0),
            cause: Cause::Trapped(_)
        }
    ));
    let two = source(&format!("{set} set slots[0] = Option::None;"));
    refused(&two, "M0226", "set slots[0] = Option::None;");
}

#[test]
fn h18_an_entry_has_a_maximum_of_sends_and_draws() {
    let body = |body: &str| worker("", body);
    refused(&body("for i in 0..m { send m to D; }"), "L0206", "m");
    refused(&body("for i in 0..m { let d = random(u8); }"), "L0206", "m");
    let largest = |body: &str| {
        let source = worker("", body);
        let program = program(&source);
        let events = events(&program);
        let entry = &events.machine.roles[0].handlers[0].entry;
        let limited = [Profile::default_profile(), Profile::researcher(1)]
            .map(|profile| events.over_limit(&profile).len());
        (entry.max_sends, entry.max_draws, limited)
    };
    let branches = "if m == 1 { send m to D; let d = random(u8); } else { for i in 0..3 { send m to D; } } send m to D;";
    assert_eq!(largest(branches), (4, 1, [0, 0]));
    assert_eq!(
        largest("for i in 0..4097 { send m to D; }"),
        (4097, 0, [1, 0])
    );
    assert_eq!(
        largest("for i in 0..257 { let d = random(u8); }"),
        (0, 257, [1, 0])
    );
    assert_eq!(
        refusals(&body("for i in 0..262145 { send m to D; }"))[0].0,
        "L0214"
    );
    assert_eq!(
        refusals(&body("for i in 0..4097 { let d = random(u8); }"))[0].0,
        "L0214"
    );
    let profile = Profile::default_profile();
    let researcher = Profile::researcher(1);
    assert_eq!(Limits::of(&profile).max_entry_sends, 4_096);
    assert_eq!(Limits::of(&researcher), Limits::LARGEST);
}

#[test]
fn a_handler_holds_a_value_of_another_group_but_neither_mixes_nor_hashes_it() {
    let library = |curve: &str| {
        format!(
            "import \"std/groups/{curve}.mb\" as g;
            pub fn one() -> g::Scalar {{ return 1; }}
            pub fn tag() -> Bytes<32> {{ let k: g::Scalar = 5; return hash(\"t\", k); }}"
        )
    };
    let refused_with = |curve: &str, field: &str, body: &str| -> Vec<&'static str> {
        let root = format!(
            "import \"lib.mb\" as lib; import \"std/groups/{curve}.mb\" as g;
            protocol P {{ group G = Ristretto255;
                role W {{ state public n: u64 = 0; {field} on receive(m: u8) from D {{ {body} }} }}
                role D {{ on receive(x: u8) from W {{}} on timeout {{ send 1u8 to W; }} }} }}"
        );
        let compiled = compile("main.mb", |path| match path {
            "main.mb" => Some(root.clone()),
            "lib.mb" => Some(library(curve)),
            _ => milkybar_lang::module::std_file(path),
        });
        let errors = compiled.err().map(|rejected| rejected.diagnostics);
        errors.iter().flatten().map(|d| d.code).collect()
    };
    for (field, body, code) in [
        ("let q = lib::one();", "", None),
        ("on receive(k: g::Scalar) from D {}", "", None),
        ("on receive(X: g::Point) from D {}", "", None),
        (
            "",
            "let y = lib::one() * G; assert y == y;",
            Some(codes::FIELD_MISMATCH),
        ),
        (
            "",
            "let h = lib::tag(); assert h == h;",
            Some(codes::HASH_ARGS),
        ),
        ("let h = lib::tag();", "", Some(codes::HASH_ARGS)),
    ] {
        let expected: Vec<_> = code.into_iter().collect();
        let found = refused_with("secp256k1", field, body);
        assert_eq!(found, expected, "{field} {body}");
        let found = refused_with("ristretto255", field, body);
        assert!(found.is_empty(), "{field} {body}: {found:?}");
    }
}

#[test]
fn m25_a_handler_sends_a_scalar_of_another_group_in_its_own_encoding() {
    let source = "import \"std/groups/secp256k1.mb\" as g;
        protocol P { group G = Ristretto255;
            role A { on receive(k: g::Scalar) from B { send k + k to B; } }
            role B { on receive(k: g::Scalar) from A {} } }";
    let scalar = |value: u8| {
        let mut wire = [0; 32];
        wire[31] = value;
        wire
    };
    let run = replay(source, &[delivery(1, "B", "A", "Scalar", &scalar(5))]);
    assert_eq!(run.end, End::Complete);
    assert_eq!(run.messages[0].payload, scalar(10));
}
