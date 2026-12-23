use std::collections::HashMap;

use milkybar_lang::Span;
use milkybar_vm::{Event, Observer, Profile};

use crate::artifact::{Artifacts, Vm};
use crate::drive::{Draws, Network, Stop};
use crate::events::Halt;
use crate::plan::Direct;
use crate::{Channel, Slot};

pub const MAX_ENTRIES: usize = 4_096;
/// The most steps of a whole recording.
pub const MAX_STEPS: usize = 65_536;

/// An executed instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// Its place in the code of the artifact.
    pub pc: u32,
    pub opcode: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Rejected,
    Trapped,
    Exhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Receive,
    Send,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    pub direction: Direction,
    /// Its index in the messages of the protocol.
    pub message: usize,
    /// The bytes that were delivered or sent.
    pub len: usize,
}

/// What an entry did, without the values that it read or computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub symbol: String,
    /// The index of its role, or none for the global verification.
    pub role: Option<usize>,
    pub failure: Option<(Failure, Span)>,
    /// The messages on the wire that it received, and then those it sent.
    pub messages: Vec<Transfer>,
    /// The number of instructions that it executed.
    pub executed: u64,
    /// The first of these instructions.
    pub steps: Vec<Step>,
}

#[derive(Default)]
struct Trace {
    steps: Vec<Step>,
    executed: u64,
    last: Option<u32>,
}

impl Observer for Trace {
    fn event(&mut self, event: Event) {
        let Event::Step { pc, opcode, .. } = event else {
            return;
        };
        if self.steps.len() < MAX_STEPS {
            self.steps.push(Step { pc, opcode });
        }
        self.executed += 1;
        self.last = Some(pc);
    }
}

/// Runs one session on the VM and records the entries that run, in their order. An entry that draws
/// on demand is recorded once, as its last run.
pub fn record<B: AsRef<[u8]>>(
    direct: &Direct,
    artifacts: &Artifacts,
    profile: Profile,
    draws: &mut Draws<B>,
    network: &mut Network,
) -> Result<Vec<Entry>, String> {
    let mut vm = Vm::new(artifacts, profile);
    let mut entries: Vec<Entry> = Vec::new();
    let mut sent = vec![None; direct.messages.len()];
    let mut delivered = sent.clone();
    let execute = |symbol: &str, args: &[&[u8]]| {
        if entries.last().is_some_and(|last| last.symbol == symbol) {
            entries.pop();
        }
        if entries.len() == MAX_ENTRIES {
            let reason = format!("the session runs more than {MAX_ENTRIES} entries");
            return Err(Stop::Fault(reason));
        }
        let mut trace = Trace::default();
        let (result, failure) = match vm.attempt_observed(symbol, args, &mut trace) {
            Ok(out) => (Ok(out), None),
            Err(Halt::Rejected(at)) => (Err(Stop::Reject(at)), Some((Failure::Rejected, at))),
            Err(Halt::Trapped(at)) => (Err(ended()), Some((Failure::Trapped, at))),
            Err(Halt::Exhausted(at)) => {
                let last = (trace.last.zip(artifacts.get(symbol)))
                    .and_then(|(pc, (set, _))| set.span_at(pc));
                let at = last.unwrap_or(at);
                (Err(ended()), Some((Failure::Exhausted, at)))
            }
            Err(Halt::Fault(reason)) => return Err(Stop::Fault(reason)),
        };
        entries.push(Entry {
            symbol: symbol.to_string(),
            role: None,
            failure,
            messages: Vec::new(),
            executed: trace.executed,
            steps: trace.steps,
        });
        share_steps(&mut entries);
        result
    };
    let mut deliver = |message: usize, bytes: &[u8]| {
        let arrived = network(message, bytes);
        sent[message] = Some(bytes.len());
        delivered[message] = arrived.as_ref().map(Vec::len);
        arrived
    };
    let ran = direct.run_with(execute, draws, &mut deliver);
    let has_ended = matches!(
        entries.last().and_then(|last| last.failure),
        Some((Failure::Trapped | Failure::Exhausted, _))
    );
    if !has_ended {
        ran?;
    }

    let declared: HashMap<_, _> = (direct.roles.iter().enumerate())
        .flat_map(|(role, r)| {
            r.entries
                .iter()
                .map(move |e| (e.symbol.as_str(), (role, e)))
        })
        .collect();
    for entry in &mut entries {
        let Some(&(role, declared)) = declared.get(entry.symbol.as_str()) else {
            continue;
        };
        let on_wire = |direction, slots: &[Slot], lens: &[Option<usize>]| -> Vec<Transfer> {
            (slots.iter().map(|slot| slot.message))
                .filter(|&message| direct.messages[message].channel != Channel::Known)
                .filter_map(|message| {
                    Some(Transfer {
                        direction,
                        message,
                        len: lens[message]?,
                    })
                })
                .collect()
        };
        entry.role = Some(role);
        entry.messages = on_wire(Direction::Receive, &declared.inbox, &delivered);
        (entry.messages).extend(on_wire(Direction::Send, &declared.outbox, &sent));
    }
    Ok(entries)
}

/// Ends the session at an entry whose failure is recorded.
fn ended() -> Stop<Span> {
    Stop::Fault(String::new())
}

/// Cuts the longest entries to one length with which all fit in `MAX_STEPS`.
fn share_steps(entries: &mut [Entry]) {
    let mut lengths: Vec<usize> = entries.iter().map(|entry| entry.steps.len()).collect();
    if lengths.iter().sum::<usize>() <= MAX_STEPS {
        return;
    }
    lengths.sort_unstable();
    let mut left = MAX_STEPS;
    let mut most = 0;
    for (shorter, &length) in lengths.iter().enumerate() {
        most = left / (lengths.len() - shorter);
        if length > most {
            break;
        }
        left -= length;
    }
    for entry in entries {
        entry.steps.truncate(most);
        entry.steps.shrink_to_fit();
    }
}
