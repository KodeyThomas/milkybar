use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, Span, U256, ir};

use crate::{
    AssertSite, Backend, Call, DRAW_LEN, EntryKind, Generated, GlobalVerify, Message, Role,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop<S = usize> {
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

/// Yields the slot of a draw. It is asked once for each draw an entry takes, in the order of the
/// draws in the source.
pub type Draws<'a> = dyn FnMut(usize) -> Result<[u8; DRAW_LEN], String> + 'a;

pub type Network<'a> = dyn FnMut(usize, &[u8]) -> Option<Vec<u8>> + 'a;

pub trait Executor {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop>;
}

pub struct Interp {
    program: ir::Program,
    source: String,
    pub options: InterpOptions,
}

impl Interp {
    pub fn new(g: &Generated, options: InterpOptions) -> Result<Self, String> {
        let source = g.program();
        let program = milkybar_lang::compile(&source)
            .map_err(|d| format!("generated source does not type-check: {}", d[0].message))?;
        Ok(Self {
            program,
            source,
            options,
        })
    }
}

impl Executor for Interp {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        interpret(&self.program, &self.options, symbol, args)
            .map_err(|stop| stop.map(|span| crate::program_line(&self.source, span)))
    }
}

pub fn interpret(
    program: &ir::Program,
    options: &InterpOptions,
    symbol: &str,
    args: &[&[u8]],
) -> Result<Vec<u8>, Stop<Span>> {
    let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
    let args = args
        .iter()
        .map(|a| Value::Array(a.iter().map(byte).collect()))
        .collect();
    match milkybar_lang::call_function(program, symbol, args, options) {
        Ok(Value::Unit) => Ok(Vec::new()),
        Ok(v) => bytes(&v).ok_or_else(|| Stop::Fault(format!("unexpected result {v:?}"))),
        Err(CallFailure::Exit(Outcome::Reject { span, .. })) => Err(Stop::Reject(span)),
        Err(e) => Err(Stop::Fault(format!("{symbol}: {e:?}"))),
    }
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
    };
    let mut call = |symbol: &str, args: &[&[u8]]| {
        exec.call(symbol, args).map_err(|stop| match stop {
            Stop::Reject(line) => g.assert_at(line).cloned().map_or_else(
                || {
                    Stop::Fault(format!(
                        "rejection at line {line} is not a generated assert"
                    ))
                },
                Stop::Reject,
            ),
            Stop::Fault(reason) => Stop::Fault(reason),
        })
    };
    let malformed = |message| Stop::Fault(format!("message {message} has the wrong length"));
    schedule.run(&mut call, &malformed, &mut |draw| Ok(draws[draw]), network)
}

pub type Invoke<'a, S> = dyn FnMut(&str, &[&[u8]]) -> Result<Vec<u8>, Stop<S>> + 'a;

pub struct Schedule<'a> {
    pub roles: &'a [Role],
    pub messages: &'a [Message],
    pub calls: &'a [Call],
    pub global_verify: Option<&'a GlobalVerify>,
    pub backend: &'static Backend,
}

impl Schedule<'_> {
    fn stopped<S>(&self, session: &Session<S>, draw: usize) -> bool {
        let owner =
            (self.roles.iter()).position(|r| r.entries.iter().any(|e| e.draws.contains(&draw)));
        owner.is_none_or(|role| session.aborted[role].is_some())
    }

    pub fn run<S>(
        &self,
        exec: &mut Invoke<S>,
        malformed: &dyn Fn(usize) -> Stop<S>,
        draws: &mut Draws,
        network: &mut Network,
    ) -> Result<Session<S>, String> {
        let n = self.roles.len();
        let wire_len = |message: usize| self.backend.wire_len(self.messages[message].ty);
        let mut s = Session {
            states: vec![None; n],
            sent: vec![None; self.messages.len()],
            delivered: vec![None; self.messages.len()],
            aborted: std::iter::repeat_with(|| None).take(n).collect(),
            accepted: vec![false; n],
            global: None,
        };
        let mut drawn = Vec::new();
        for call in self.calls {
            let role = &self.roles[call.role];
            let e = &role.entries[call.entry];
            if s.aborted[call.role].is_some() {
                continue;
            }
            let mut inbox = Vec::with_capacity(e.inbox_len);
            let mut wrong_length = None;
            let mut missing = None;
            for slot in &e.inbox {
                match &s.delivered[slot.message] {
                    Some(bytes) if bytes.len() == wire_len(slot.message) => inbox.extend(bytes),
                    Some(_) => wrong_length = wrong_length.or(Some(slot.message)),
                    None => missing = missing.or(Some(slot.message)),
                }
            }
            if let Some(message) = missing {
                s.aborted[call.role] = Some(Abort::Blocked(message));
                continue;
            }
            if wrong_length.is_none()
                && let Some(&last) = e.draws.last()
            {
                for draw in drawn.len()..=last {
                    drawn.push(if self.stopped(&s, draw) {
                        None
                    } else {
                        Some(draws(draw)?)
                    });
                }
            }
            let slots = e
                .draws
                .iter()
                .filter_map(|&d| drawn.get(d).copied().flatten());
            let rand: Vec<u8> = slots.flatten().collect();
            let state = s.states[call.role].as_deref().unwrap_or_default();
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
            let result = match wrong_length {
                Some(message) => Err(malformed(message)),
                None => exec(&e.symbol, &args),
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
                        s.sent[slot.message] = Some(bytes.to_vec());
                        s.delivered[slot.message] = network(slot.message, bytes);
                    }
                    s.states[call.role] = Some(out[..role.state_len].to_vec());
                }
                Err(Stop::Reject(site)) => s.aborted[call.role] = Some(Abort::Rejected(site)),
                Err(Stop::Fault(f)) => return Err(f),
            }
        }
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
        Ok(s)
    }
}
