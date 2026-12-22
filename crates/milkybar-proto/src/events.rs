use std::ops::Range;

use milkybar_vm::Profile;
use milkybar_vm::profile::ProfileName;

use crate::encoding::{Defect, Encoding};
use crate::{DRAW_LEN, slots_len};

pub const POLICY: &str = "replay-v1";
pub const DEFAULT_EVENT_LIMIT: u64 = 10_000;
pub(crate) const USED_LEN: usize = 8;
pub(crate) const ROUTE_LEN: usize = 4;

/// The most that one entry may send and draw (SPEC H18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_entry_sends: u64,
    pub max_entry_draws: u64,
}

impl Limits {
    pub const LARGEST: Self = Self {
        max_entry_sends: 262_144,
        max_entry_draws: 4_096,
    };

    pub fn of(profile: &Profile) -> Self {
        match profile.name {
            ProfileName::Researcher => Self::LARGEST,
            ProfileName::Default | ProfileName::Custom => Self {
                max_entry_sends: 4_096,
                max_entry_draws: 256,
            },
        }
    }
}

/// One type of message to or from a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub role: usize,
    /// The type as an event names it.
    pub ty: String,
    pub encoding: Encoding,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trigger {
    Timeout,
    Receive { name: String, from: Route },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draw {
    pub var: String,
    pub ty: String,
    pub slots: usize,
}

/// A compiled entry. It takes the state, the payload, the time, the draw slots and the number of
/// bytes in them that are given, each only if it needs it. It returns the state and the outbox,
/// which starts with its length in use and holds the index of a route before each message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub symbol: String,
    pub takes_state: bool,
    pub takes_now: bool,
    pub sends: Vec<Route>,
    pub outbox_len: usize,
    pub draws: Vec<Draw>,
    /// The most messages and draw slots of one execution.
    pub max_sends: u64,
    pub max_draws: u64,
}

impl Entry {
    pub fn rand_len(&self) -> usize {
        self.max_draws as usize * DRAW_LEN
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handler {
    pub trigger: Trigger,
    pub entry: Entry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub ty: String,
    pub offset: usize,
    pub len: usize,
    pub persistent: bool,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub state: Vec<Field>,
    pub state_len: usize,
    pub setup: Option<Entry>,
    pub handlers: Vec<Handler>,
}

/// An event protocol whose entries are compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub protocol: String,
    pub roles: Vec<Role>,
    /// The verification blocks in declaration order, each with its role.
    pub verifies: Vec<(usize, Entry)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub tick: u64,
    pub to: String,
    pub input: Input,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Timeout,
    Delivery {
        from: String,
        ty: String,
        payload: Vec<u8>,
    },
}

/// Why an entry did not finish. The site says where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Halt<S> {
    Rejected(S),
    Trapped(S),
    Exhausted(S),
    /// The entry could not be run at all.
    Fault(String),
}

/// Runs the entry with this symbol.
pub type Execute<'a, S> = dyn FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Halt<S>> + 'a;

pub struct Host<'a, S> {
    pub execute: &'a mut Execute<'a, S>,
    /// How many slots the draw takes that rejected an entry there for want of them, or none if
    /// the rejection is one of the program.
    pub wanted: &'a dyn Fn(&str, &S) -> Option<usize>,
    /// The next slots of the run, or none if fewer are left.
    pub slots: &'a mut dyn FnMut(usize) -> Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cause<S> {
    /// No handler of the receiver is for this event.
    Unmatched,
    /// The payload is no value of the declared type.
    Malformed {
        component: String,
        defect: Defect,
    },
    Rejected(S),
    Trapped(S),
    Exhausted(S),
    /// The recorded draw slots ran out.
    NoSlots {
        needed: usize,
    },
}

/// Where a run stopped: the setup of a role, a dispatch or a verification block, by its index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Setup(usize),
    Dispatch(usize),
    Verify(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End<S> {
    Complete,
    /// The limit was reached before the event with this position in the input.
    Incomplete {
        next: usize,
    },
    Stopped {
        at: Place,
        cause: Cause<S>,
    },
}

/// An attempted dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatch {
    /// The position of the event in the input.
    pub event: usize,
    /// The selected handler: a role and the index in its handlers.
    pub handler: Option<(usize, usize)>,
    /// The draw slots that it consumed, also if it failed.
    pub slots: usize,
    /// Its messages in `Run::messages`.
    pub sent: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub from: usize,
    pub to: usize,
    pub ty: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<S> {
    /// The role has no verification block.
    NoClaim,
    Undecided,
    Accepts,
    Rejects(S),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run<S> {
    /// The committed state of each role, or none if its setup did not finish.
    pub states: Vec<Option<Vec<u8>>>,
    pub setup_slots: usize,
    pub dispatches: Vec<Dispatch>,
    pub messages: Vec<Message>,
    pub end: End<S>,
    /// For each role.
    pub verdicts: Vec<Verdict<S>>,
}

impl<S> Run<S> {
    pub fn is_accepting(&self) -> bool {
        let claims = || (self.verdicts.iter()).filter(|v| !matches!(v, Verdict::NoClaim));
        matches!(self.end, End::Complete)
            && claims().next().is_some()
            && claims().all(|v| matches!(v, Verdict::Accepts))
    }

    pub fn slots(&self) -> usize {
        self.setup_slots + self.dispatches.iter().map(|d| d.slots).sum::<usize>()
    }
}

enum Failure<S> {
    Cause(Cause<S>),
    Fault(String),
}

struct Called<S> {
    slots: usize,
    result: Result<Vec<u8>, Failure<S>>,
}

struct Inputs<'a> {
    state: &'a [u8],
    payload: &'a [u8],
    tick: u64,
}

fn call<S>(entry: &Entry, inputs: &Inputs, host: &mut Host<S>) -> Called<S> {
    let now = inputs.tick.to_be_bytes();
    let mut rand = vec![0; entry.rand_len()];
    let mut given = 0;
    let result = loop {
        let given_bytes = (given as u64).to_be_bytes();
        let mut args: Vec<&[u8]> = Vec::with_capacity(5);
        if entry.takes_state {
            args.push(inputs.state);
        }
        if !inputs.payload.is_empty() {
            args.push(inputs.payload);
        }
        if entry.takes_now {
            args.push(&now);
        }
        if !rand.is_empty() {
            args.extend([&rand[..], &given_bytes]);
        }
        let site = match (host.execute)(&entry.symbol, &args) {
            Ok(out) => break Ok(out),
            Err(Halt::Rejected(site)) => site,
            Err(Halt::Trapped(site)) => break Err(Failure::Cause(Cause::Trapped(site))),
            Err(Halt::Exhausted(site)) => break Err(Failure::Cause(Cause::Exhausted(site))),
            Err(Halt::Fault(reason)) => break Err(Failure::Fault(reason)),
        };
        let Some(needed) = (host.wanted)(&entry.symbol, &site) else {
            break Err(Failure::Cause(Cause::Rejected(site)));
        };
        let end = given + needed * DRAW_LEN;
        if end > rand.len() {
            let symbol = &entry.symbol;
            break Err(Failure::Fault(format!(
                "`{symbol}` draws more than its maximum"
            )));
        }
        match (host.slots)(needed) {
            Some(slots) if slots.len() == end - given => {
                rand[given..end].copy_from_slice(&slots);
                given = end;
            }
            Some(_) => break Err(Failure::Fault("a draw slot has 64 bytes".into())),
            None => break Err(Failure::Cause(Cause::NoSlots { needed })),
        }
    };
    Called {
        slots: slots_len(given) / DRAW_LEN,
        result,
    }
}

impl Entry {
    fn outbox(&self, from: usize, outbox: &[u8]) -> Result<Vec<Message>, String> {
        if self.sends.is_empty() {
            return Ok(Vec::new());
        }
        let bad = || format!("`{}` returned a bad outbox", self.symbol);
        let (used, _) = outbox.split_first_chunk::<USED_LEN>().ok_or_else(bad)?;
        let used = usize::try_from(u64::from_be_bytes(*used)).map_err(|_| bad())?;
        let mut rest = outbox.get(USED_LEN..used).ok_or_else(bad)?;
        let mut messages = Vec::new();
        while let Some((route, after)) = rest.split_first_chunk::<ROUTE_LEN>() {
            let route = (self.sends.get(u32::from_be_bytes(*route) as usize)).ok_or_else(bad)?;
            let (value, after) = (after.split_at_checked(route.encoding.len())).ok_or_else(bad)?;
            messages.push(Message {
                from,
                to: route.role,
                ty: route.ty.clone(),
                payload: route.encoding.pack(value).ok_or_else(bad)?,
            });
            rest = after;
        }
        if rest.is_empty() {
            Ok(messages)
        } else {
            Err(bad())
        }
    }
}

impl Machine {
    /// Selects the handler for an event by its receiver, kind, sender and declared type.
    pub fn select(&self, event: &Event) -> Option<(usize, usize)> {
        let id = |name: &str| self.roles.iter().position(|role| role.name == name);
        let to = id(&event.to)?;
        let handler = self.roles[to].handlers.iter().position(|handler| {
            match (&handler.trigger, &event.input) {
                (Trigger::Timeout, Input::Timeout) => true,
                (Trigger::Receive { from: route, .. }, Input::Delivery { from, ty, .. }) => {
                    Some(route.role) == id(from) && route.ty == *ty
                }
                _ => false,
            }
        })?;
        Some((to, handler))
    }

    /// Runs every setup, then the events by time and position, and then the verification blocks
    /// if no event is left. An error means that the entries do not fit this machine.
    pub fn replay<S>(
        &self,
        events: &[Event],
        limit: u64,
        host: &mut Host<S>,
    ) -> Result<Run<S>, String> {
        let claims = |role| self.verifies.iter().any(|(owner, _)| *owner == role);
        let mut run = Run {
            states: vec![None; self.roles.len()],
            setup_slots: 0,
            dispatches: Vec::new(),
            messages: Vec::new(),
            end: End::Complete,
            verdicts: (0..self.roles.len())
                .map(|role| {
                    if claims(role) {
                        Verdict::Undecided
                    } else {
                        Verdict::NoClaim
                    }
                })
                .collect(),
        };
        let stopped = |at, cause| End::Stopped { at, cause };
        for (id, role) in self.roles.iter().enumerate() {
            let Some(setup) = &role.setup else {
                run.states[id] = Some(Vec::new());
                continue;
            };
            let inputs = Inputs {
                state: &[],
                payload: &[],
                tick: 0,
            };
            let called = call(setup, &inputs, host);
            run.setup_slots += called.slots;
            match called.result {
                Ok(state) if state.len() == role.state_len => run.states[id] = Some(state),
                Ok(_) => return Err(format!("`{}` returned a bad state", setup.symbol)),
                Err(Failure::Fault(reason)) => return Err(reason),
                Err(Failure::Cause(cause)) => {
                    run.end = stopped(Place::Setup(id), cause);
                    return Ok(run);
                }
            }
        }
        let mut order: Vec<usize> = (0..events.len()).collect();
        order.sort_by_key(|&event| events[event].tick);
        for (count, event) in (0..limit).zip(&order) {
            if let Some(cause) = self.dispatch(*event, &events[*event], &mut run, host)? {
                run.end = stopped(Place::Dispatch(count as usize), cause);
                return Ok(run);
            }
        }
        if let Some(&next) = order.get(run.dispatches.len()) {
            run.end = End::Incomplete { next };
            return Ok(run);
        }
        self.verify(&mut run, host)?;
        Ok(run)
    }

    fn dispatch<S>(
        &self,
        position: usize,
        event: &Event,
        run: &mut Run<S>,
        host: &mut Host<S>,
    ) -> Result<Option<Cause<S>>, String> {
        let selected = self.select(event);
        let first = run.messages.len();
        run.dispatches.push(Dispatch {
            event: position,
            handler: selected,
            slots: 0,
            sent: first..first,
        });
        let Some((id, handler)) = selected else {
            return Ok(Some(Cause::Unmatched));
        };
        let role = &self.roles[id];
        let Handler { trigger, entry } = &role.handlers[handler];
        let mut payload = Vec::new();
        if let (Trigger::Receive { name, from }, Input::Delivery { payload: wire, .. }) =
            (trigger, &event.input)
        {
            // The entry itself rejects bytes from which the module of an opaque type reads no value.
            if let Some((path, defect)) = from.encoding.defect(wire, &|_, _| true) {
                let component = format!("{name}{path}");
                return Ok(Some(Cause::Malformed { component, defect }));
            }
            (from.encoding.unpack(wire, &mut payload))
                .ok_or_else(|| format!("`{}` has a bad payload", entry.symbol))?;
        }
        let inputs = Inputs {
            state: run.states[id].as_deref().unwrap_or_default(),
            payload: &payload,
            tick: event.tick,
        };
        let called = call(entry, &inputs, host);
        let dispatch = run.dispatches.last_mut().expect("pushed above");
        dispatch.slots = called.slots;
        let out = match called.result {
            Ok(out) => out,
            Err(Failure::Fault(reason)) => return Err(reason),
            Err(Failure::Cause(cause)) => return Ok(Some(cause)),
        };
        if out.len() != role.state_len + entry.outbox_len {
            return Err(format!("`{}` returned a bad result", entry.symbol));
        }
        let (state, outbox) = out.split_at(role.state_len);
        run.messages.extend(entry.outbox(id, outbox)?);
        dispatch.sent.end = run.messages.len();
        run.states[id] = Some(state.to_vec());
        Ok(None)
    }

    fn verify<S>(&self, run: &mut Run<S>, host: &mut Host<S>) -> Result<(), String> {
        for (block, (id, entry)) in self.verifies.iter().enumerate() {
            if matches!(run.verdicts[*id], Verdict::Rejects(_)) {
                continue;
            }
            let inputs = Inputs {
                state: run.states[*id].as_deref().unwrap_or_default(),
                payload: &[],
                tick: 0,
            };
            match call(entry, &inputs, host).result {
                Ok(_) => {
                    let mut later = self.verifies[block + 1..].iter();
                    if !later.any(|(owner, _)| owner == id) {
                        run.verdicts[*id] = Verdict::Accepts;
                    }
                }
                Err(Failure::Cause(Cause::Rejected(site))) => {
                    run.verdicts[*id] = Verdict::Rejects(site);
                }
                Err(Failure::Cause(cause)) => {
                    run.end = End::Stopped {
                        at: Place::Verify(block),
                        cause,
                    };
                    return Ok(());
                }
                Err(Failure::Fault(reason)) => return Err(reason),
            }
        }
        Ok(())
    }
}
