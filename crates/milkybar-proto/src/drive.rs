use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, U256};

use crate::{AssertSite, EntryKind, Generated};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    Reject(usize),
    Fault(String),
}

pub type Network<'a> = dyn FnMut(usize, &[u8]) -> Option<Vec<u8>> + 'a;

pub trait Executor {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop>;
}

pub struct Interp {
    program: milkybar_lang::ir::Program,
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
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let args = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        match milkybar_lang::call_function(&self.program, symbol, args, &self.options) {
            Ok(Value::Unit) => Ok(Vec::new()),
            Ok(v) => bytes(&v).ok_or_else(|| Stop::Fault(format!("unexpected result {v:?}"))),
            Err(CallFailure::Exit(Outcome::Reject { span, .. })) => {
                Err(Stop::Reject(crate::program_line(&self.source, span)))
            }
            Err(e) => Err(Stop::Fault(format!("{symbol}: {e:?}"))),
        }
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
pub enum Abort {
    Rejected(AssertSite),
    Blocked(usize),
}

#[derive(Debug, Clone, Default)]
pub struct Session {
    pub states: Vec<Option<Vec<u8>>>,
    pub sent: Vec<Option<Vec<u8>>>,
    pub delivered: Vec<Option<Vec<u8>>>,
    pub aborted: Vec<Option<Abort>>,
    pub accepted: Vec<bool>,
    pub global: Option<Result<(), AssertSite>>,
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
    let n = g.roles.len();
    let mut s = Session {
        states: vec![None; n],
        sent: vec![None; g.messages.len()],
        delivered: vec![None; g.messages.len()],
        aborted: vec![None; n],
        accepted: vec![false; n],
        global: None,
    };
    let reject = |line: usize| {
        g.assert_at(line)
            .cloned()
            .ok_or_else(|| format!("rejection at line {line} is not a generated assert"))
    };
    for call in &g.schedule {
        let (role, e) = (&g.roles[call.role], &g.roles[call.role].entries[call.entry]);
        if s.aborted[call.role].is_some() {
            continue;
        }
        if let Some(missing) = e
            .inbox
            .iter()
            .find(|slot| s.delivered[slot.message].is_none())
        {
            s.aborted[call.role] = Some(Abort::Blocked(missing.message));
            continue;
        }
        let inbox: Vec<u8> = e
            .inbox
            .iter()
            .flat_map(|slot| s.delivered[slot.message].clone().unwrap_or_default())
            .collect();
        let rand: Vec<u8> = e.draws.iter().flat_map(|&d| draws[d]).collect();
        let state = s.states[call.role].clone().unwrap_or_default();
        let mut args: Vec<&[u8]> = Vec::new();
        if e.takes_state {
            args.push(&state);
        }
        if !inbox.is_empty() {
            args.push(&inbox);
        }
        if !rand.is_empty() {
            args.push(&rand);
        }
        match exec.call(&e.symbol, &args) {
            Ok(_) if e.kind == EntryKind::Verify => s.accepted[call.role] = true,
            Ok(out) => {
                if out.len() != role.state_len + e.outbox_len {
                    return Err(format!("{}: result is {} bytes", e.symbol, out.len()));
                }
                for slot in &e.outbox {
                    let at = role.state_len + slot.offset;
                    let bytes = &out[at..at + g.backend.wire_len(g.messages[slot.message].ty)];
                    s.sent[slot.message] = Some(bytes.to_vec());
                    s.delivered[slot.message] = network(slot.message, bytes);
                }
                s.states[call.role] = Some(out[..role.state_len].to_vec());
            }
            Err(Stop::Reject(line)) => s.aborted[call.role] = Some(Abort::Rejected(reject(line)?)),
            Err(Stop::Fault(f)) => return Err(f),
        }
    }
    if let Some(gv) = &g.global_verify {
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
            s.global = Some(match exec.call(&gv.symbol, &states) {
                Ok(_) => Ok(()),
                Err(Stop::Reject(line)) => Err(reject(line)?),
                Err(Stop::Fault(f)) => return Err(f),
            });
        }
    }
    Ok(s)
}
