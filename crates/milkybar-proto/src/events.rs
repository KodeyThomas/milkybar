use std::ops::Range;
use std::sync::Arc;

use milkybar_lang::preview::{MAX_ROLE_INSTANCES, Members};
use milkybar_vm::Profile;
use milkybar_vm::profile::ProfileName;

use crate::encoding::{Defect, Encoding};
use crate::{DRAW_LEN, slots_len};

pub const DEFAULT_EVENT_LIMIT: u64 = 10_000;
pub(crate) const USED_LEN: usize = 8;
pub(crate) const ROUTE_LEN: usize = 4;
pub(crate) const INDEX_LEN: usize = 8;

/// What a run does with the messages that its entries send (SPEC H8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Policy {
    /// Records them only.
    #[default]
    Replay,
    /// Also delivers each at the tick of its sender, in the order they were sent.
    Fifo,
}

impl Policy {
    pub const ALL: [Self; 2] = [Self::Replay, Self::Fifo];

    pub fn name(self) -> &'static str {
        match self {
            Self::Replay => "replay-v1",
            Self::Fifo => "fifo-v1",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|policy| policy.name() == name)
    }
}

/// What a run is given before it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supply {
    pub policy: Policy,
    pub events: Vec<Event>,
    /// The most events that are dispatched, of those here and those that `policy` adds.
    pub limit: u64,
}

/// The most instances of a protocol, and the most that one entry may send and draw (SPEC H18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_role_instances: u64,
    pub max_entry_sends: u64,
    pub max_entry_draws: u64,
}

impl Limits {
    pub const LARGEST: Self = Self {
        max_role_instances: MAX_ROLE_INSTANCES,
        max_entry_sends: 262_144,
        max_entry_draws: 4_096,
    };

    pub fn of(profile: &Profile) -> Self {
        match profile.name {
            ProfileName::Researcher => Self::LARGEST,
            ProfileName::Default | ProfileName::Custom => Self {
                max_role_instances: 1_024,
                max_entry_sends: 4_096,
                max_entry_draws: 256,
            },
        }
    }
}

/// One type of message to or from the members of a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub role: usize,
    /// One member without an index is one that the sending entry computes.
    pub members: Members<Option<u64>>,
    /// The type as an event names it.
    pub ty: Arc<str>,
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

/// A compiled entry, which the members of a family share. It takes the state, the payload, the
/// time, the index of its instance, that of the sender, the draw slots and the number of bytes in
/// them that are given, each only if it needs it. It returns the state and the outbox, which
/// starts with its length in use. Before each message it holds the index of a route, and that of
/// the receiving member if the route leaves it open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub symbol: String,
    pub takes_state: bool,
    pub takes_now: bool,
    pub takes_index: bool,
    pub takes_sender: bool,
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

/// A field of a role that holds what a field of another role has after its setup, or an array of
/// what it has at each member of a family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import {
    /// The index of the field in the state of its role.
    pub field: usize,
    pub from: usize,
    pub members: Members,
    /// The index of the field in the state of the role `from`.
    pub source: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    /// The number of members of a family, or none for a single role.
    pub size: Option<u64>,
    pub state: Vec<Field>,
    pub state_len: usize,
    pub imports: Vec<Import>,
    pub setup: Option<Entry>,
    pub handlers: Vec<Handler>,
}

impl Role {
    /// The number of its instances.
    pub fn count(&self) -> usize {
        self.size.map_or(1, |size| size as usize)
    }
}

/// A single role or a member of a family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instance {
    pub role: usize,
    pub member: u64,
}

/// An event protocol whose entries are compiled. Its instances are numbered by role and then by
/// member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Machine {
    pub protocol: String,
    pub roles: Vec<Role>,
    /// The verification blocks in declaration order, each with its role.
    pub verifies: Vec<(usize, Entry)>,
    /// The number of the first instance of each role, and the number of instances.
    firsts: Vec<usize>,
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

/// Where a run stopped: the setup of an instance, a dispatch, or a verification block for an
/// instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    Setup(usize),
    Dispatch(usize),
    Verify { block: usize, instance: usize },
}

/// An event of a run. The supplied ones come first among those of one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventId {
    /// The position in the input.
    Supplied(usize),
    /// The delivery of the message with this position in `Run::messages`.
    Sent(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End<S> {
    Complete,
    /// The limit was reached before this event.
    Incomplete {
        next: EventId,
        tick: u64,
    },
    Stopped {
        at: Place,
        cause: Cause<S>,
    },
}

/// An attempted dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatch {
    pub event: EventId,
    pub tick: u64,
    /// The receiving instance and the index of the selected handler in its role.
    pub handler: Option<(usize, usize)>,
    /// The draw slots that it consumed, also if it failed.
    pub slots: usize,
    /// Its messages in `Run::messages`.
    pub sent: Range<usize>,
}

/// A message from one instance to another. Those of one `send` share their payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub from: usize,
    pub to: usize,
    pub ty: Arc<str>,
    pub payload: Arc<[u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict<S> {
    /// The role of the instance has no verification block.
    NoClaim,
    Undecided,
    Accepts,
    Rejects(S),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run<S> {
    /// The committed state of each instance, or none if its setup did not finish.
    pub states: Vec<Option<Vec<u8>>>,
    pub setup_slots: usize,
    pub dispatches: Vec<Dispatch>,
    pub messages: Vec<Message>,
    pub end: End<S>,
    /// For each instance.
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

/// The events that wait. All messages that do were sent at the current tick, because each leaves
/// the queue before the tick advances.
struct Queue<'a> {
    supply: &'a Supply,
    /// The positions of the supplied events by tick.
    order: Vec<usize>,
    /// How many supplied events and messages were taken.
    supplied: usize,
    delivered: usize,
    tick: u64,
}

impl<'a> Queue<'a> {
    fn new(supply: &'a Supply) -> Self {
        let mut order: Vec<usize> = (0..supply.events.len()).collect();
        order.sort_by_key(|&event| supply.events[event].tick);
        Self {
            supply,
            order,
            supplied: 0,
            delivered: 0,
            tick: 0,
        }
    }

    /// The first event and its tick, after `sent` messages.
    fn first(&self, sent: usize) -> Option<(EventId, u64)> {
        let is_pending = self.supply.policy == Policy::Fifo && self.delivered < sent;
        let message = is_pending.then_some((EventId::Sent(self.delivered), self.tick));
        let supplied = (self.order.get(self.supplied))
            .map(|&event| (EventId::Supplied(event), self.supply.events[event].tick));
        match supplied {
            Some((_, tick)) if message.is_none() || tick == self.tick => supplied,
            _ => message,
        }
    }

    fn take(&mut self, event: EventId, tick: u64) {
        self.tick = tick;
        match event {
            EventId::Supplied(_) => self.supplied += 1,
            EventId::Sent(_) => self.delivered += 1,
        }
    }
}

/// An event whose endpoints are resolved. A name that no instance has gives none.
struct Arrival<'a> {
    to: Option<usize>,
    delivery: Option<Delivery<'a>>,
}

struct Delivery<'a> {
    from: Option<usize>,
    ty: &'a str,
    payload: &'a [u8],
}

enum Failure<S> {
    Cause(Cause<S>),
    Fault(String),
}

struct Called<S> {
    slots: usize,
    result: Result<Vec<u8>, Failure<S>>,
}

#[derive(Default)]
struct Inputs<'a> {
    state: &'a [u8],
    payload: &'a [u8],
    tick: u64,
    index: u64,
    sender: u64,
}

fn call<S>(entry: &Entry, inputs: &Inputs, host: &mut Host<S>) -> Called<S> {
    let now = inputs.tick.to_be_bytes();
    let (index, sender) = (inputs.index.to_be_bytes(), inputs.sender.to_be_bytes());
    let mut rand = vec![0; entry.rand_len()];
    let mut given = 0;
    let result = loop {
        let given_bytes = (given as u64).to_be_bytes();
        let mut args: Vec<&[u8]> = Vec::with_capacity(7);
        if entry.takes_state {
            args.push(inputs.state);
        }
        if !inputs.payload.is_empty() {
            args.push(inputs.payload);
        }
        if entry.takes_now {
            args.push(&now);
        }
        if entry.takes_index {
            args.push(&index);
        }
        if entry.takes_sender {
            args.push(&sender);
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

impl Machine {
    pub fn new(protocol: String, roles: Vec<Role>, verifies: Vec<(usize, Entry)>) -> Self {
        let mut firsts = Vec::with_capacity(roles.len() + 1);
        let mut first = 0;
        firsts.push(first);
        for role in &roles {
            first += role.count();
            firsts.push(first);
        }
        Self {
            protocol,
            roles,
            verifies,
            firsts,
        }
    }

    pub fn instance_count(&self) -> usize {
        self.firsts[self.roles.len()]
    }

    /// The numbers of the instances of `role`.
    pub fn instances_of(&self, role: usize) -> Range<usize> {
        self.firsts[role]..self.firsts[role + 1]
    }

    /// The instance with this number.
    pub fn instance(&self, number: usize) -> Instance {
        let role = self.firsts.partition_point(|&first| first <= number) - 1;
        Instance {
            role,
            member: (number - self.firsts[role]) as u64,
        }
    }

    /// The name of an instance as an event writes it.
    pub fn name(&self, number: usize) -> String {
        let Instance { role, member } = self.instance(number);
        let Role { name, size, .. } = &self.roles[role];
        match size {
            Some(_) => format!("{name}[{member}]"),
            None => name.clone(),
        }
    }

    /// The number of the instance with this name.
    fn number(&self, name: &str) -> Option<usize> {
        let (name, member) = match name.strip_suffix(']') {
            Some(name) => {
                let (name, digits) = name.split_once('[')?;
                let member = digits.parse::<u64>().ok()?;
                (name, Some(member).filter(|m| m.to_string() == digits))
            }
            None => (name, None),
        };
        let role = self.roles.iter().position(|role| role.name == name)?;
        match (self.roles[role].size, member) {
            (None, None) => Some(self.firsts[role]),
            (Some(size), Some(member)) if member < size => {
                Some(self.firsts[role] + member as usize)
            }
            _ => None,
        }
    }

    /// Selects the receiving instance and its handler for an event by the receiver, kind, sender
    /// and declared type.
    fn select(&self, arrival: &Arrival) -> Option<(usize, usize)> {
        let to = arrival.to?;
        let sender = match &arrival.delivery {
            None => None,
            Some(Delivery { from, ty, .. }) => {
                let from = from.filter(|&from| from != to)?;
                Some((self.instance(from), *ty))
            }
        };
        let handlers = &self.roles[self.instance(to).role].handlers;
        let handler = (handlers.iter()).position(|handler| match (&handler.trigger, sender) {
            (Trigger::Timeout, None) => true,
            (Trigger::Receive { from: route, .. }, Some((from, ty))) => {
                route.role == from.role
                    && *route.ty == *ty
                    && match route.members {
                        Members::Only | Members::Every => true,
                        Members::One(member) => member == Some(from.member),
                    }
            }
            _ => false,
        })?;
        Some((to, handler))
    }

    /// The messages in the outbox of an entry that the instance `from` ran.
    fn outbox(&self, entry: &Entry, from: usize, outbox: &[u8]) -> Result<Vec<Message>, String> {
        if entry.sends.is_empty() {
            return Ok(Vec::new());
        }
        let bad = || format!("`{}` returned a bad outbox", entry.symbol);
        let (used, _) = outbox.split_first_chunk::<USED_LEN>().ok_or_else(bad)?;
        let used = usize::try_from(u64::from_be_bytes(*used)).map_err(|_| bad())?;
        let mut rest = outbox.get(USED_LEN..used).ok_or_else(bad)?;
        let mut messages = Vec::new();
        while let Some((route, mut after)) = rest.split_first_chunk::<ROUTE_LEN>() {
            let route = (entry.sends.get(u32::from_be_bytes(*route) as usize)).ok_or_else(bad)?;
            let members = self.instances_of(route.role);
            let to = match route.members {
                Members::Only | Members::Every => members,
                Members::One(member) => {
                    let member = match member {
                        Some(member) => member,
                        None => {
                            let index;
                            (index, after) =
                                after.split_first_chunk::<INDEX_LEN>().ok_or_else(bad)?;
                            u64::from_be_bytes(*index)
                        }
                    };
                    let mut members = members;
                    let to = usize::try_from(member).ok().and_then(|m| members.nth(m));
                    let to = to.filter(|&to| to != from).ok_or_else(bad)?;
                    to..to + 1
                }
            };
            let (value, after) = (after.split_at_checked(route.encoding.len())).ok_or_else(bad)?;
            let payload: Arc<[u8]> = route.encoding.pack(value).ok_or_else(bad)?.into();
            messages.extend(to.filter(|&to| to != from).map(|to| Message {
                from,
                to,
                ty: route.ty.clone(),
                payload: payload.clone(),
            }));
            rest = after;
        }
        if rest.is_empty() {
            Ok(messages)
        } else {
            Err(bad())
        }
    }

    /// Runs every setup and import, then the events in the order of the policy, and then the
    /// verification blocks if no event is left. An error means that the entries do not fit this
    /// machine.
    pub fn run<S>(&self, supply: &Supply, host: &mut Host<S>) -> Result<Run<S>, String> {
        let claims = |role| self.verifies.iter().any(|(owner, _)| *owner == role);
        let verdicts = self.roles.iter().enumerate().flat_map(|(id, role)| {
            let claims = claims(id);
            (0..role.count()).map(move |_| {
                if claims {
                    Verdict::Undecided
                } else {
                    Verdict::NoClaim
                }
            })
        });
        let mut run = Run {
            states: vec![None; self.instance_count()],
            setup_slots: 0,
            dispatches: Vec::new(),
            messages: Vec::new(),
            end: End::Complete,
            verdicts: verdicts.collect(),
        };
        if let Some((at, cause)) = self.set_up(&mut run, host)? {
            run.end = End::Stopped { at, cause };
            return Ok(run);
        }
        let mut queue = Queue::new(supply);
        while let Some((event, tick)) = queue.first(run.messages.len()) {
            let number = run.dispatches.len();
            if number as u64 == supply.limit {
                run.end = End::Incomplete { next: event, tick };
                return Ok(run);
            }
            queue.take(event, tick);
            if let Some(cause) = self.dispatch((event, tick), &supply.events, &mut run, host)? {
                let at = Place::Dispatch(number);
                run.end = End::Stopped { at, cause };
                return Ok(run);
            }
        }
        self.verify(&mut run, host)?;
        Ok(run)
    }

    /// Runs the setup of every instance and then makes the imports.
    fn set_up<S>(
        &self,
        run: &mut Run<S>,
        host: &mut Host<S>,
    ) -> Result<Option<(Place, Cause<S>)>, String> {
        for (id, role) in self.roles.iter().enumerate() {
            for (index, instance) in (0..).zip(self.instances_of(id)) {
                let Some(setup) = &role.setup else {
                    run.states[instance] = Some(Vec::new());
                    continue;
                };
                let inputs = Inputs {
                    index,
                    ..Inputs::default()
                };
                let called = call(setup, &inputs, host);
                run.setup_slots += called.slots;
                match called.result {
                    Ok(state) if state.len() == role.state_len => {
                        run.states[instance] = Some(state);
                    }
                    Ok(_) => return Err(format!("`{}` returned a bad state", setup.symbol)),
                    Err(Failure::Fault(reason)) => return Err(reason),
                    Err(Failure::Cause(cause)) => return Ok(Some((Place::Setup(instance), cause))),
                }
            }
        }
        for (id, role) in self.roles.iter().enumerate() {
            for import in &role.imports {
                let value = self.imported(import, &run.states);
                let start = role.state[import.field].offset;
                for state in run.states[self.instances_of(id)].iter_mut().flatten() {
                    state[start..start + value.len()].copy_from_slice(&value);
                }
            }
        }
        Ok(None)
    }

    fn imported(&self, import: &Import, states: &[Option<Vec<u8>>]) -> Vec<u8> {
        let mut from = self.instances_of(import.from);
        if let Members::One(member) = import.members {
            let start = from.start + member as usize;
            from = start..start + 1;
        }
        let Field { offset, len, .. } = self.roles[import.from].state[import.source];
        let values = states[from].iter().flatten();
        values
            .flat_map(|state| &state[offset..offset + len])
            .copied()
            .collect()
    }

    fn dispatch<S>(
        &self,
        (event, tick): (EventId, u64),
        supplied: &[Event],
        run: &mut Run<S>,
        host: &mut Host<S>,
    ) -> Result<Option<Cause<S>>, String> {
        let message;
        let arrival = match event {
            EventId::Supplied(at) => Arrival {
                to: self.number(&supplied[at].to),
                delivery: match &supplied[at].input {
                    Input::Timeout => None,
                    Input::Delivery { from, ty, payload } => Some(Delivery {
                        from: self.number(from),
                        ty,
                        payload,
                    }),
                },
            },
            EventId::Sent(at) => {
                message = run.messages[at].clone();
                Arrival {
                    to: Some(message.to),
                    delivery: Some(Delivery {
                        from: Some(message.from),
                        ty: &message.ty,
                        payload: &message.payload,
                    }),
                }
            }
        };
        let selected = self.select(&arrival);
        let first = run.messages.len();
        run.dispatches.push(Dispatch {
            event,
            tick,
            handler: selected,
            slots: 0,
            sent: first..first,
        });
        let Some((number, handler)) = selected else {
            return Ok(Some(Cause::Unmatched));
        };
        let instance = self.instance(number);
        let role = &self.roles[instance.role];
        let Handler { trigger, entry } = &role.handlers[handler];
        let mut payload = Vec::new();
        let mut sender = 0;
        if let (Trigger::Receive { name, from }, Some(delivery)) = (trigger, &arrival.delivery) {
            // The entry itself rejects bytes from which the module of an opaque type reads no value.
            if let Some((path, defect)) = from.encoding.defect(delivery.payload, &|_, _| true) {
                let component = format!("{name}{path}");
                return Ok(Some(Cause::Malformed { component, defect }));
            }
            (from.encoding.unpack(delivery.payload, &mut payload))
                .ok_or_else(|| format!("`{}` has a bad payload", entry.symbol))?;
            if entry.takes_sender {
                sender = (delivery.from).map_or(0, |from| self.instance(from).member);
            }
        }
        let inputs = Inputs {
            state: run.states[number].as_deref().unwrap_or_default(),
            payload: &payload,
            tick,
            index: instance.member,
            sender,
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
        run.messages.extend(self.outbox(entry, number, outbox)?);
        dispatch.sent.end = run.messages.len();
        run.states[number] = Some(state.to_vec());
        Ok(None)
    }

    fn verify<S>(&self, run: &mut Run<S>, host: &mut Host<S>) -> Result<(), String> {
        for (block, (id, entry)) in self.verifies.iter().enumerate() {
            let is_last = !(self.verifies[block + 1..].iter()).any(|(owner, _)| owner == id);
            for (index, instance) in (0..).zip(self.instances_of(*id)) {
                if matches!(run.verdicts[instance], Verdict::Rejects(_)) {
                    continue;
                }
                let inputs = Inputs {
                    state: run.states[instance].as_deref().unwrap_or_default(),
                    index,
                    ..Inputs::default()
                };
                match call(entry, &inputs, host).result {
                    Ok(_) if is_last => run.verdicts[instance] = Verdict::Accepts,
                    Ok(_) => {}
                    Err(Failure::Cause(Cause::Rejected(site))) => {
                        run.verdicts[instance] = Verdict::Rejects(site);
                    }
                    Err(Failure::Cause(cause)) => {
                        let at = Place::Verify { block, instance };
                        run.end = End::Stopped { at, cause };
                        return Ok(());
                    }
                    Err(Failure::Fault(reason)) => return Err(reason),
                }
            }
        }
        Ok(())
    }
}
