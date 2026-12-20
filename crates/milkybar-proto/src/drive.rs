//! Run one session of a generated protocol: every entry in [`Generated::schedule`] order on an
//! [`Executor`], with the randomness and the network supplied by the caller.

use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, InterpOptions, Outcome, U256};

use crate::{AssertSite, EntryKind, Generated};

/// Why an entry produced no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// A `REVERT`: the failing `assert`, as a 1-based line of [`Generated::program`].
    Reject(usize),
    /// A trap, exhaustion or harness error: the run is inconclusive.
    Fault(String),
}

/// What the network delivers for each sent message (by index): `None` drops it.
pub type Network<'a> = dyn FnMut(usize, &[u8]) -> Option<Vec<u8>> + 'a;

/// Runs one entry of the generated program on byte-array arguments.
pub trait Executor {
    /// The result bytes (empty for a unit result).
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop>;
}

/// The reference interpreter as an [`Executor`].
pub struct Interp {
    program: milkybar_lang::ir::Program,
    source: String,
    pub options: InterpOptions,
}

impl Interp {
    pub fn new(g: &Generated, options: InterpOptions) -> Result<Interp, String> {
        let source = g.program();
        let program = milkybar_lang::compile(&source)
            .map_err(|d| format!("generated source does not type-check: {}", d[0].message))?;
        Ok(Interp {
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
            // A `<symbol>_Out { state, outbox }` result is its fields' bytes in order (WS14 M7).
            Ok(v) => bytes(&v).ok_or_else(|| Stop::Fault(format!("unexpected result {v:?}"))),
            Err(CallFailure::Exit(Outcome::Reject { span, .. })) => {
                Err(Stop::Reject(crate::program_line(&self.source, span)))
            }
            Err(e) => Err(Stop::Fault(format!("{symbol}: {e:?}"))),
        }
    }
}

/// The bytes of a byte array, or of a struct of byte arrays, in order.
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

/// Why a role stopped before the end of the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Abort {
    /// An `assert` failed (a protocol check or a malformed incoming encoding).
    Rejected(AssertSite),
    /// A message it needs was dropped or never sent.
    Blocked(usize),
}

/// The result of one session.
#[derive(Debug, Clone, Default)]
pub struct Session {
    /// Each role's serialised state after its last entry (`None` before its first).
    pub states: Vec<Option<Vec<u8>>>,
    /// Each message's bytes as sent, and as delivered by the network.
    pub sent: Vec<Option<Vec<u8>>>,
    pub delivered: Vec<Option<Vec<u8>>>,
    pub aborted: Vec<Option<Abort>>,
    /// Roles whose `verify` entry ran and accepted.
    pub accepted: Vec<bool>,
    /// The global `verify` block: `None` if absent or a role it reads aborted.
    pub global: Option<Result<(), AssertSite>>,
}

impl Session {
    /// Every role that ran finished, and every `verify` (role and global) accepted.
    pub fn all_accepted(&self, g: &Generated) -> bool {
        self.aborted.iter().all(Option::is_none)
            && (g.roles.iter().zip(&self.accepted))
                .all(|(r, &a)| a || !r.entries.iter().any(|e| e.kind == EntryKind::Verify))
            && !matches!(self.global, Some(Err(_)))
    }
}

/// Run every scheduled entry once. `draws[i]` is the 64-byte value of [`Generated::draws`]`[i]`
/// (a `Bytes` draw uses its first 32 bytes). A [`Stop::Fault`] ends the run with an error.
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
