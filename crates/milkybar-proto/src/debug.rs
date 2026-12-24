pub mod path;

use std::collections::HashMap;
use std::sync::Arc;

use milkybar_lang::Span;
use milkybar_lower::LoweredSet;
use milkybar_vm::{Event, Observer, Profile, U256};

use crate::artifact::{Artifacts, Vm};
use crate::drive::{Draws, Network, Session, Stop};
use crate::events::Halt;
use crate::plan::{Direct, Site};
use path::{Code, Path, Recorder};

pub const MAX_ENTRIES: usize = 4_096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Rejected,
    Trapped,
    Exhausted,
}

/// What an execution of an entry showed of its path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub symbol: String,
    pub args: Vec<Vec<u8>>,
    pub instructions: u64,
    /// The assertions that it came to, by their index.
    pub reached: Vec<usize>,
    /// The assertion that it was evaluating last, if the entry itself was at one.
    pub last: Option<usize>,
    /// How it ran, if the code was given.
    pub path: Option<Path>,
}

/// Whether the source of an instruction is an assertion, another statement or unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Unknown,
    Other,
    Assertion(usize),
}

/// Watches the entries of `Artifacts` as they run. `begin` comes before each execution.
#[derive(Debug)]
pub struct Calls {
    /// By symbol, an index into `places`.
    entries: HashMap<String, usize>,
    /// By the place in the code of each artifact.
    places: Vec<Vec<Place>>,
    current: usize,
    pc: u32,
    codes: Vec<Arc<Code>>,
    recorder: Option<Recorder>,
    pub calls: Vec<Call>,
}

impl Calls {
    /// Watches for the assertions at these spans. With the `codes` of the artifacts it records paths.
    pub fn new(artifacts: &Artifacts, assertions: &[Span], codes: &[Arc<Code>]) -> Self {
        let mut entries = HashMap::new();
        let places = (artifacts.all().enumerate())
            .map(|(id, set)| {
                entries.extend(set.entries.iter().map(|m| (m.symbol.clone(), id)));
                places(set, assertions)
            })
            .collect();
        Self {
            entries,
            places,
            current: 0,
            pc: 0,
            codes: codes.to_vec(),
            recorder: None,
            calls: Vec::new(),
        }
    }

    pub fn begin(&mut self, symbol: &str, args: &[&[u8]]) {
        self.current = self.entries[symbol];
        let code = self.codes.get(self.current);
        self.recorder = code.map(|code| Recorder::new(code.clone()));
        self.calls.push(Call {
            symbol: symbol.to_string(),
            args: args.iter().map(|arg| arg.to_vec()).collect(),
            instructions: 0,
            reached: Vec::new(),
            last: None,
            path: None,
        });
    }

    /// Ends the execution that `begin` began.
    pub fn end(&mut self, gas_used: u64) {
        if let Some(call) = self.calls.last_mut() {
            call.path = self
                .recorder
                .take()
                .map(|recorder| recorder.finish(gas_used));
        }
    }

    fn ran(&self) -> bool {
        self.calls.last().is_some_and(|call| call.instructions > 0)
    }
}

fn places(set: &LoweredSet, assertions: &[Span]) -> Vec<Place> {
    let mut places = vec![Place::Unknown; set.artifact.code().len()];
    let is_entry: Vec<_> = (set.functions.iter())
        .map(|f| !f.is_wrapper && set.entries.iter().any(|m| m.symbol == f.name))
        .collect();
    for at in set.source_map.iter().filter(|at| is_entry[at.function]) {
        // Code that loads the state has an empty span where the first statement starts.
        let is_state = at.span.start == at.span.end;
        let inside =
            |outer: &Span| !is_state && outer.start <= at.span.start && at.span.end <= outer.end;
        let place = assertions.iter().position(inside);
        places[at.pc as usize] = place.map_or(Place::Other, Place::Assertion);
    }
    places
}

impl Observer for Calls {
    fn event(&mut self, event: Event) {
        let Event::Step { pc, .. } = event else {
            return;
        };
        if let Some(recorder) = &mut self.recorder {
            recorder.event(event);
        }
        let call = self.calls.last_mut().expect("`begin` comes first");
        call.instructions += 1;
        self.pc = pc;
        match self.places[self.current][pc as usize] {
            Place::Unknown => {}
            Place::Other => call.last = None,
            Place::Assertion(assertion) => {
                call.last = Some(assertion);
                if !call.reached.contains(&assertion) {
                    call.reached.push(assertion);
                }
            }
        }
    }

    fn state(&mut self, stack: &[U256], memory: &[u8]) {
        if let Some(recorder) = &mut self.recorder {
            recorder.state(stack, memory);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub call: Call,
    pub gas: u64,
    /// What it returned, or how and where it stopped.
    pub outcome: Result<Vec<u8>, (Failure, Span)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Carried {
    pub sent: Option<Vec<u8>>,
    pub delivered: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// The entries that ran, in their order.
    pub entries: Vec<Entry>,
    /// Each message of the protocol.
    pub messages: Vec<Carried>,
    /// How the session ended, or none if its last entry trapped or exhausted a resource.
    pub session: Option<Session<Site>>,
}

/// Runs one session on the VM and records the entries that run, in their order. An entry that draws
/// on demand is recorded once, as its last run. With the `codes` of the artifacts, entries have paths.
pub fn record<B: AsRef<[u8]>>(
    direct: &Direct,
    artifacts: &Artifacts,
    profile: Profile,
    (assertions, codes): (&[Span], &[Arc<Code>]),
    draws: &mut Draws<B>,
    network: &mut Network,
) -> Result<Recording, String> {
    let mut vm = Vm::new(artifacts, profile);
    let mut calls = Calls::new(artifacts, assertions, codes);
    let mut entries: Vec<Entry> = Vec::new();
    let mut messages = vec![Carried::default(); direct.messages.len()];
    let execute = |symbol: &str, args: &[&[u8]]| {
        if entries
            .last()
            .is_some_and(|last| last.call.symbol == symbol)
        {
            entries.pop();
        }
        if entries.len() == MAX_ENTRIES {
            let reason = format!("the session runs more than {MAX_ENTRIES} entries");
            return Err(Stop::Fault(reason));
        }
        calls.begin(symbol, args);
        let result = vm.attempt_observed(symbol, args, &mut calls);
        let gas = vm.gas.last().map_or(0, |(_, gas)| *gas);
        calls.end(gas);
        let (result, outcome) = match result {
            Ok(out) => (Ok(out.clone()), Ok(out)),
            Err(Halt::Rejected(at)) => (Err(Stop::Reject(at)), Err((Failure::Rejected, at))),
            Err(Halt::Trapped(at)) => (Err(ended()), Err((Failure::Trapped, at))),
            Err(Halt::Exhausted(at)) => {
                let last = artifacts.get(symbol).filter(|_| calls.ran());
                let last = last.and_then(|(set, _)| set.span_at(calls.pc));
                (Err(ended()), Err((Failure::Exhausted, last.unwrap_or(at))))
            }
            Err(Halt::Fault(reason)) => return Err(Stop::Fault(reason)),
        };
        entries.push(Entry {
            call: calls.calls.pop().expect("begun above"),
            gas,
            outcome,
        });
        result
    };
    let mut deliver = |message: usize, bytes: &[u8]| {
        let arrived = network(message, bytes);
        messages[message] = Carried {
            sent: Some(bytes.to_vec()),
            delivered: arrived.clone(),
        };
        arrived
    };
    let ran = direct.run_with(execute, draws, &mut deliver);
    let has_ended = matches!(
        entries.last().map(|last| &last.outcome),
        Some(Err((Failure::Trapped | Failure::Exhausted, _)))
    );
    let session = if has_ended { None } else { Some(ran?) };
    Ok(Recording {
        entries,
        messages,
        session,
    })
}

/// Ends the session at an entry whose failure is recorded.
fn ended() -> Stop<Span> {
    Stop::Fault(String::new())
}
