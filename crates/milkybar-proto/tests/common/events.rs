use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::{InterpOptions, Span};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::attempt;
use milkybar_proto::events::{DEFAULT_EVENT_LIMIT, Event, Input, Policy, Run, Supply};
use milkybar_proto::plan::{Events, Program, Rejected, compile};
use milkybar_vm::Profile;
use rand_core::RngCore;

const SEED: [u8; 32] = [0; 32];

pub fn load(source: &str) -> Result<Program, Rejected> {
    compile("events.mb", |path| {
        (path == "events.mb")
            .then(|| source.to_string())
            .or_else(|| milkybar_lang::module::std_file(path))
    })
}

pub fn program(source: &str) -> Program {
    load(source).unwrap_or_else(|r| panic!("{source}: {:?}", r.diagnostics))
}

pub fn events(program: &Program) -> Events<'_> {
    program.events().unwrap().expect("a protocol with handlers")
}

pub fn timeout(tick: u64, to: &str) -> Event {
    Event {
        tick,
        to: to.into(),
        input: Input::Timeout,
    }
}

pub fn delivery(tick: u64, from: &str, to: &str, ty: &str, payload: &[u8]) -> Event {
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

pub fn seeded() -> impl FnMut(usize) -> Option<Vec<u8>> {
    let mut stream = Sha256CtrDrbg::new(SEED);
    move |slots| {
        let mut bytes = vec![0; 64 * slots];
        stream.fill_bytes(&mut bytes);
        Some(bytes)
    }
}

pub fn recorded(slots: usize) -> impl FnMut(usize) -> Option<Vec<u8>> {
    let (mut stream, mut left) = (seeded(), slots);
    move |slots| {
        left = left.checked_sub(slots)?;
        stream(slots)
    }
}

pub type Slots = Box<dyn FnMut(usize) -> Option<Vec<u8>>>;

pub fn supply(policy: Policy, list: &[Event], limit: u64) -> Supply {
    Supply {
        policy,
        events: list.to_vec(),
        limit,
    }
}

fn replayed(list: &[Event]) -> Supply {
    supply(Policy::Replay, list, DEFAULT_EVENT_LIMIT)
}

pub fn replay_with(
    source: &str,
    list: &[Event],
    limit: u64,
    slots: impl Fn() -> Slots,
) -> Run<Span> {
    let supply = supply(Policy::Replay, list, limit);
    run_with(&events(&program(source)), &supply, slots)
}

/// Runs the protocol twice on the interpreter and on the VM under two profiles.
pub fn run_with(events: &Events, supply: &Supply, slots: impl Fn() -> Slots) -> Run<Span> {
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        ..InterpOptions::default()
    };
    let interpret = || {
        let mut execute =
            |symbol: &str, args: &[&[u8]]| attempt(events.program(), &options, symbol, args);
        (events.run(supply, &mut execute, &mut *slots())).unwrap()
    };
    let run = interpret();
    assert_eq!(interpret(), run);
    for profile in [Profile::default_profile(), Profile::researcher(1 << 30)] {
        let artifacts = events.lower(&profile).unwrap();
        for _ in 0..2 {
            let mut vm = Vm::new(&artifacts, profile.clone());
            let mut execute = |symbol: &str, args: &[&[u8]]| vm.attempt(symbol, args);
            let compiled = events.run(supply, &mut execute, &mut *slots());
            assert_eq!(compiled.unwrap(), run);
        }
    }
    run
}

/// Runs the protocol once on the VM.
pub fn run_on_vm(events: &Events, supply: &Supply) -> Run<Span> {
    let profile = Profile::researcher(1 << 40);
    let artifacts = events.lower(&profile).unwrap();
    let mut vm = Vm::new(&artifacts, profile);
    let mut execute = |symbol: &str, args: &[&[u8]]| vm.attempt(symbol, args);
    events.run(supply, &mut execute, &mut seeded()).unwrap()
}

pub fn run_once(events: &Events, list: &[Event]) -> Run<Span> {
    run_on_vm(events, &replayed(list))
}

pub fn run(events: &Events, list: &[Event]) -> Run<Span> {
    run_with(events, &replayed(list), || Box::new(seeded()))
}

/// Runs the events with the policy `fifo-v1`.
pub fn fifo(source: &str, list: &[Event], limit: u64) -> Run<Span> {
    let supply = supply(Policy::Fifo, list, limit);
    run_with(&events(&program(source)), &supply, || Box::new(seeded()))
}

pub fn replay(source: &str, list: &[Event]) -> Run<Span> {
    replay_with(source, list, DEFAULT_EVENT_LIMIT, || Box::new(seeded()))
}

pub fn state(run: &Run<Span>, role: usize) -> &[u8] {
    run.states[role].as_deref().expect("the setup finished")
}

pub fn refusals(source: &str) -> Vec<(&'static str, String)> {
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
pub fn refused(source: &str, code: &'static str, at: &str) {
    assert_eq!(refusals(source), [(code, at.to_string())], "{source}");
}
