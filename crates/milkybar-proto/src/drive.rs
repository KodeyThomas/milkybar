use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, Span, TrapKind, U256, ir};
use milkybar_lower::RejectTag;

use crate::encoding::Encoding;
use crate::events::Halt;
use crate::{
    AssertSite, Backend, Call, DRAW_LEN, EntryKind, Generated, GlobalVerify, Message, Role,
};

/// Where an entry stopped, as the engine that ran it tells. `Generated::site` finds the assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    Tag(RejectTag),
    /// The statement in the text of the roles that ran.
    At(Span),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop<S = Rejection> {
    Reject(S),
    Fault(String),
}

impl<S> Stop<S> {
    pub fn map<T>(self, site: impl FnOnce(S) -> T) -> Stop<T> {
        match self {
            Self::Reject(at) => Stop::Reject(site(at)),
            Self::Fault(reason) => Stop::Fault(reason),
        }
    }
}

/// Yields the slots of a draw. It is asked each time a draw is made, in the order of the draws in
/// the source, or in the order of execution for an entry that draws on demand.
pub type Draws<'a, B = [u8; DRAW_LEN]> = dyn FnMut(usize) -> Result<B, String> + 'a;

pub type Network<'a> = dyn FnMut(usize, &[u8]) -> Option<Vec<u8>> + 'a;

/// A `Network` that knows the session of each message, or 0 for one of the setup.
pub type SessionNetwork<'a> = dyn FnMut(usize, usize, &[u8]) -> Option<Vec<u8>> + 'a;

pub trait Executor {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop>;
}

pub struct Interp {
    program: ir::Program,
    pub options: InterpOptions,
}

impl Interp {
    pub fn new(g: &Generated, options: InterpOptions) -> Result<Self, String> {
        let program = milkybar_lang::compile(&g.program())
            .map_err(|d| format!("generated source does not type-check: {}", d[0].message))?;
        Ok(Self { program, options })
    }
}

impl Executor for Interp {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        interpret(&self.program, &self.options, symbol, args)
            .map_err(|stop| stop.map(Rejection::At))
    }
}

pub fn interpret(
    program: &ir::Program,
    options: &InterpOptions,
    symbol: &str,
    args: &[&[u8]],
) -> Result<Vec<u8>, Stop<Span>> {
    match milkybar_lang::call_function(program, symbol, byte_arrays(args), options) {
        Ok(v) => returned(&v).map_err(Stop::Fault),
        Err(CallFailure::Exit(Outcome::Reject { span, .. })) => Err(Stop::Reject(span)),
        Err(e) => Err(Stop::Fault(format!("{symbol}: {e:?}"))),
    }
}

/// As `interpret`, and tells a trap from an exhausted resource.
pub fn attempt(
    program: &ir::Program,
    options: &InterpOptions,
    symbol: &str,
    args: &[&[u8]],
) -> Result<Vec<u8>, Halt<Span>> {
    let failure = match milkybar_lang::call_function(program, symbol, byte_arrays(args), options) {
        Ok(v) => return returned(&v).map_err(Halt::Fault),
        Err(failure) => failure,
    };
    let CallFailure::Exit(outcome) = failure else {
        return Err(Halt::Fault(format!("{symbol}: {failure:?}")));
    };
    Err(match outcome {
        Outcome::Reject { span, .. } => Halt::Rejected(span),
        Outcome::Trap {
            kind: TrapKind::CallDepth | TrapKind::MemoryLimit,
            span,
            ..
        } => Halt::Exhausted(span),
        Outcome::Trap { span, .. } => Halt::Trapped(span),
        Outcome::OutOfGas { .. } => Halt::Exhausted(
            (program.function(symbol)).map_or_else(|| Span::new(0, 0), |function| function.span),
        ),
        Outcome::Ok { .. } => Halt::Fault(format!("{symbol}: {outcome:?}")),
    })
}

pub(crate) fn byte_arrays(args: &[&[u8]]) -> Vec<Value> {
    let byte = |b: &u8| Value::Int(U256::from_u64(u64::from(*b)));
    (args.iter())
        .map(|a| Value::Array(a.iter().map(byte).collect()))
        .collect()
}

fn returned(v: &Value) -> Result<Vec<u8>, String> {
    if *v == Value::Unit {
        return Ok(Vec::new());
    }
    bytes(v).ok_or_else(|| format!("unexpected result {v:?}"))
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|v| match v {
                Value::Int(x) => Some(x.as_u64() as u8),
                _ => None,
            })
            .collect(),
        Value::Struct(fields) => Some(
            fields
                .iter()
                .map(bytes)
                .collect::<Option<Vec<_>>>()?
                .concat(),
        ),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abort<S = AssertSite> {
    Rejected(S),
    Blocked(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session<S = AssertSite> {
    pub states: Vec<Option<Vec<u8>>>,
    pub sent: Vec<Option<Vec<u8>>>,
    pub delivered: Vec<Option<Vec<u8>>>,
    pub aborted: Vec<Option<Abort<S>>>,
    pub accepted: Vec<bool>,
    pub global: Option<Result<(), S>>,
}

impl<S> Default for Session<S> {
    fn default() -> Self {
        Self {
            states: Vec::new(),
            sent: Vec::new(),
            delivered: Vec::new(),
            aborted: Vec::new(),
            accepted: Vec::new(),
            global: None,
        }
    }
}

impl Session {
    pub fn all_accepted(&self, g: &Generated) -> bool {
        self.aborted.iter().all(Option::is_none)
            && (g.roles.iter().zip(&self.accepted))
                .all(|(r, &a)| a || !r.entries.iter().any(|e| e.kind == EntryKind::Verify))
            && !matches!(self.global, Some(Err(_)))
    }
}

pub fn run(
    g: &Generated,
    exec: &mut dyn Executor,
    draws: &[[u8; 64]],
    network: &mut Network,
) -> Result<Session, String> {
    let schedule = Schedule {
        roles: &g.roles,
        messages: &g.messages,
        calls: &g.schedule,
        global_verify: g.global_verify.as_ref(),
        backend: g.backend,
        variants: &[],
    };
    let mut call = |symbol: &str, args: &[&[u8]]| {
        exec.call(symbol, args).map_err(|stop| match stop {
            Stop::Reject(rejection) => g.site(symbol, &rejection).cloned().map_or_else(
                || Stop::Fault(format!("`{symbol}` has no assertion for {rejection:?}")),
                Stop::Reject,
            ),
            Stop::Fault(reason) => Stop::Fault(reason),
        })
    };
    let malformed = |message| Stop::Fault(format!("message {message} has the wrong length"));
    schedule.run(
        &mut call,
        &malformed,
        &|_| None,
        &mut |draw| Ok(draws[draw]),
        network,
    )
}

pub type Invoke<'a, S> = dyn FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<S>> + 'a;

struct Host<'h, 'e, 'd, S, B> {
    exec: &'h mut Invoke<'e, S>,
    malformed: &'h dyn Fn(usize) -> Stop<S>,
    wanted: &'h dyn Fn(&S) -> Option<usize>,
    draws: &'h mut Draws<'d, B>,
}

pub struct Schedule<'a> {
    pub roles: &'a [Role],
    pub messages: &'a [Message],
    pub calls: &'a [Call],
    pub global_verify: Option<&'a GlobalVerify>,
    pub backend: &'static Backend,
    /// For each message, its encoding if that has variants. The network carries such a message
    /// as its encoding says, and every other one as the bytes in the buffers of the entries.
    pub variants: &'a [Option<Encoding>],
}

impl Schedule<'_> {
    fn skips<S>(&self, session: &Session<S>, draw: usize) -> bool {
        let owner = (self.roles.iter().enumerate()).find_map(|(role, r)| {
            let entry = r.entries.iter().find(|e| e.draws.contains(&draw))?;
            Some((role, entry))
        });
        owner.is_none_or(|(role, entry)| {
            entry.on_demand.is_some() || session.aborted[role].is_some()
        })
    }

    pub fn run<S: Clone, B: AsRef<[u8]>>(
        &self,
        exec: &mut Invoke<S>,
        malformed: &dyn Fn(usize) -> Stop<S>,
        wanted: &dyn Fn(&S) -> Option<usize>,
        draws: &mut Draws<B>,
        network: &mut Network,
    ) -> Result<Session<S>, String> {
        let mut deliver = |_, message, sent: &[u8]| network(message, sent);
        let mut ran = self.run_sessions(1, exec, malformed, wanted, draws, &mut deliver)?;
        Ok(ran.pop().unwrap_or_default())
    }

    /// Runs the setup once and then the steps and the verification of each session. A session
    /// starts from the setup, with the persistent fields that the entries before it left.
    pub fn run_sessions<S: Clone, B: AsRef<[u8]>>(
        &self,
        sessions: usize,
        exec: &mut Invoke<S>,
        malformed: &dyn Fn(usize) -> Stop<S>,
        wanted: &dyn Fn(&S) -> Option<usize>,
        draws: &mut Draws<B>,
        network: &mut SessionNetwork,
    ) -> Result<Vec<Session<S>>, String> {
        let n = self.roles.len();
        let mut setup = Session {
            states: vec![None; n],
            sent: vec![None; self.messages.len()],
            delivered: vec![None; self.messages.len()],
            aborted: std::iter::repeat_with(|| None).take(n).collect(),
            accepted: vec![false; n],
            global: None,
        };
        let is_setup = |call: &Call| {
            matches!(
                self.roles[call.role].entries[call.entry].kind,
                EntryKind::Setup(_)
            )
        };
        let steps =
            (self.calls.iter().position(|call| !is_setup(call))).unwrap_or(self.calls.len());
        let (before, steps) = self.calls.split_at(steps);
        let mut drawn = Vec::new();
        let mut known = |message, sent: &[u8]| network(0, message, sent);
        let mut host = Host {
            exec,
            malformed,
            wanted,
            draws,
        };
        self.play(before, &mut setup, &mut drawn, &mut host, &mut known)?;
        let after_setup = drawn.len();
        let mut ran: Vec<Session<S>> = Vec::with_capacity(sessions);
        for id in 0..sessions {
            let mut session = setup.clone();
            if let Some(last) = ran.last() {
                self.carry(last, &mut session);
            }
            drawn.truncate(after_setup);
            let mut deliver = |message, sent: &[u8]| network(id, message, sent);
            self.play(steps, &mut session, &mut drawn, &mut host, &mut deliver)?;
            self.verify_all(&mut session, host.exec)?;
            ran.push(session);
        }
        Ok(ran)
    }

    /// Copies the persistent fields of every role from the end of one session to the next one.
    fn carry<S>(&self, from: &Session<S>, to: &mut Session<S>) {
        let states = from.states.iter().zip(&mut to.states);
        for (role, states) in self.roles.iter().zip(states) {
            let (Some(from), Some(to)) = states else {
                continue;
            };
            for field in role.state.iter().filter(|field| field.persistent) {
                let bytes = field.offset..field.offset + self.backend.state_len(field.ty);
                to[bytes.clone()].copy_from_slice(&from[bytes]);
            }
        }
    }

    fn play<S, B: AsRef<[u8]>>(
        &self,
        calls: &[Call],
        s: &mut Session<S>,
        drawn: &mut Vec<Option<B>>,
        host: &mut Host<S, B>,
        network: &mut Network,
    ) -> Result<(), String> {
        let Host {
            exec,
            malformed,
            wanted,
            draws,
        } = host;
        let wire_len = |message: usize| self.backend.wire_len(self.messages[message].ty);
        let variants = |message: usize| self.variants.get(message).and_then(Option::as_ref);
        for call in calls {
            let role = &self.roles[call.role];
            let e = &role.entries[call.entry];
            if s.aborted[call.role].is_some() {
                continue;
            }
            let mut inbox = Vec::with_capacity(e.inbox_len);
            let mut unreadable = None;
            let mut missing = None;
            for slot in &e.inbox {
                match &s.delivered[slot.message] {
                    Some(bytes) => {
                        let read = match variants(slot.message) {
                            Some(encoding) => encoding.unpack(bytes, &mut inbox).is_some(),
                            None if bytes.len() == wire_len(slot.message) => {
                                inbox.extend(bytes);
                                true
                            }
                            None => false,
                        };
                        if !read {
                            unreadable = unreadable.or(Some(slot.message));
                        }
                    }
                    None => missing = missing.or(Some(slot.message)),
                }
            }
            if let Some(message) = missing {
                s.aborted[call.role] = Some(Abort::Blocked(message));
                continue;
            }
            if unreadable.is_none() {
                let ready = match e.on_demand {
                    Some(_) => e.draws.first().copied(),
                    None => e.draws.last().map(|last| last + 1),
                };
                for draw in drawn.len()..ready.unwrap_or(0) {
                    drawn.push(if self.skips(s, draw) {
                        None
                    } else {
                        Some(draws(draw)?)
                    });
                }
            }
            let slots = (e.draws.iter()).filter_map(|&d| drawn.get(d)?.as_ref().map(B::as_ref));
            let mut rand = slots.collect::<Vec<_>>().concat();
            if let Some(most) = e.on_demand {
                rand.resize(most, 0);
            }
            let state = s.states[call.role].as_deref().unwrap_or_default();
            let mut given = 0;
            let result = loop {
                if let Some(message) = unreadable {
                    break Err(malformed(message));
                }
                let given_bytes = (given as u64).to_be_bytes();
                let mut args: Vec<&[u8]> = Vec::new();
                if e.takes_state {
                    args.push(state);
                }
                if !inbox.is_empty() {
                    args.push(&inbox);
                }
                if !rand.is_empty() {
                    args.push(&rand);
                }
                if e.on_demand.is_some() {
                    args.push(&given_bytes);
                }
                let result = exec(&e.symbol, &args);
                let next = match &result {
                    Err(Stop::Reject(site)) => wanted(site),
                    _ => None,
                };
                let Some(draw) = next else {
                    break result;
                };
                let slots = draws(draw)?;
                let slots = slots.as_ref();
                rand[given..given + slots.len()].copy_from_slice(slots);
                given += slots.len();
            };
            match result {
                Ok(_) if e.kind == EntryKind::Verify => s.accepted[call.role] = true,
                Ok(out) => {
                    if out.len() != role.state_len + e.outbox_len {
                        return Err(format!("{}: result is {} bytes", e.symbol, out.len()));
                    }
                    for slot in &e.outbox {
                        let at = role.state_len + slot.offset;
                        let bytes = &out[at..at + wire_len(slot.message)];
                        let bytes = match variants(slot.message) {
                            Some(encoding) => encoding.pack(bytes).ok_or_else(|| {
                                format!(
                                    "{}: message {} has an unknown variant",
                                    e.symbol, slot.message
                                )
                            })?,
                            None => bytes.to_vec(),
                        };
                        s.delivered[slot.message] = network(slot.message, &bytes);
                        s.sent[slot.message] = Some(bytes);
                    }
                    s.states[call.role] = Some(out[..role.state_len].to_vec());
                }
                Err(Stop::Reject(site)) => s.aborted[call.role] = Some(Abort::Rejected(site)),
                Err(Stop::Fault(f)) => return Err(f),
            }
        }
        Ok(())
    }

    fn verify_all<S>(&self, s: &mut Session<S>, exec: &mut Invoke<S>) -> Result<(), String> {
        if let Some(gv) = self.global_verify {
            let states: Option<Vec<&[u8]>> = gv
                .roles
                .iter()
                .map(|&r| {
                    s.aborted[r]
                        .is_none()
                        .then_some(s.states[r].as_deref())
                        .flatten()
                })
                .collect();
            if let Some(states) = states {
                s.global = Some(match exec(&gv.symbol, &states) {
                    Ok(_) => Ok(()),
                    Err(Stop::Reject(site)) => Err(site),
                    Err(Stop::Fault(f)) => return Err(f),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Channel, Entry, NOGROUP, Slot, Ty};

    const BUFFER: usize = 7;

    fn role(name: &str, state_len: usize, inbox: Vec<Slot>, outbox: Vec<Slot>) -> Role {
        let entry = Entry {
            symbol: name.into(),
            kind: EntryKind::Setup(0),
            takes_state: false,
            inbox_len: BUFFER * inbox.len(),
            inbox,
            outbox_len: BUFFER * outbox.len(),
            outbox,
            draws: Vec::new(),
            on_demand: None,
        };
        Role {
            name: name.into(),
            state: Vec::new(),
            state_len,
            labels: Vec::new(),
            entries: vec![entry],
        }
    }

    #[test]
    fn a_variant_is_packed_for_the_network_and_unpacked_for_its_receiver() {
        let slots = || {
            [0, 1].map(|message| Slot {
                message,
                offset: BUFFER * message,
            })
        };
        let roles = [
            role("A", 1, Vec::new(), slots().into()),
            role("B", 2 * BUFFER, slots().into(), Vec::new()),
        ];
        let message = |var: &str| Message {
            from: "A".into(),
            to: "B".into(),
            var: var.into(),
            ty: Ty::Bytes(BUFFER),
            channel: Channel::Known,
        };
        let schedule = Schedule {
            roles: &roles,
            messages: &[message("plain"), message("choice")],
            calls: &[0, 1].map(|role| Call { role, entry: 0 }),
            global_verify: None,
            backend: &NOGROUP,
            variants: &[None, Encoding::parse("enum(A: u16-be, B, C: u8)", None)],
        };
        let plain = [9; BUFFER];
        let run = |choice: [u8; BUFFER], change: Option<&[u8]>| {
            let mut received = None;
            let session = schedule.run(
                &mut |symbol, args| {
                    if symbol == "A" {
                        return Ok([&[1], &plain[..], &choice].concat());
                    }
                    received = Some(args[0].to_vec());
                    Ok(args[0].to_vec())
                },
                &Stop::Reject,
                &|_| None,
                &mut |_| Err::<[u8; 0], _>("no draws".into()),
                &mut |message, sent| {
                    let changed = change.filter(|_| message == 1);
                    Some(changed.unwrap_or(sent).to_vec())
                },
            );
            (session, received)
        };
        let sent: [([u8; BUFFER], &[u8]); 3] = [
            ([0, 0, 0, 0, 1, 2, 0], &[0, 0, 0, 0, 1, 2]),
            ([0, 0, 0, 1, 0, 0, 0], &[0, 0, 0, 1]),
            ([0, 0, 0, 2, 0, 0, 5], &[0, 0, 0, 2, 5]),
        ];
        for (buffer, wire) in sent {
            let (session, received) = run(buffer, None);
            let session = session.unwrap();
            assert_eq!(session.sent, [Some(plain.to_vec()), Some(wire.to_vec())]);
            assert_eq!(session.delivered, session.sent);
            assert_eq!(received, Some([plain, buffer].concat()));

            let (session, received) = run(sent[0].0, Some(wire));
            assert_eq!(session.unwrap().delivered[1].as_deref(), Some(wire));
            assert_eq!(received, Some([plain, buffer].concat()));
        }
        let malformed: [&[u8]; 6] = [
            &[],
            &[0, 0, 0, 3],
            &[1, 0, 0, 1],
            &[0, 0, 0, 0, 1],
            &[0, 0, 0, 1, 0],
            &[0, 0, 0, 2, 5, 0, 0],
        ];
        for wire in malformed {
            let (session, received) = run(sent[0].0, Some(wire));
            let session = session.unwrap();
            assert_eq!(
                session.aborted,
                [None, Some(Abort::Rejected(1))],
                "{wire:?}"
            );
            assert_eq!(session.states[1], None);
            assert_eq!(received, None);
        }
        assert!(run([0, 0, 0, 3, 0, 0, 0], None).0.is_err());
    }
}
