//! What the host asks the outside world for: a delivery for each wire message, and the value of
//! each `random(...)` draw.

use std::collections::{HashMap, VecDeque};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use milkybar_core::attack::AttackTrace;
use milkybar_core::runtime::{Fault, Value};
use milkybar_proto::{Channel, Draw, Generated, Message, Ty};
use rand_core::{CryptoRng, RngCore};

/// What the network does with one sent message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Deliver(Vec<u8>),
    Drop,
}

/// Decides the delivery of every wire message. `message` indexes [`Generated::messages`] and is
/// always a [`Channel::Wire`] message; `knows` imports never reach the network.
pub trait Network {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery;
}

/// Delivers every message as sent.
pub struct HonestNetwork;

impl Network for HonestNetwork {
    fn deliver(&mut self, _: usize, _: usize, sent: &[u8]) -> Delivery {
        Delivery::Deliver(sent.to_vec())
    }
}

/// `milkybar run --tamper VAR --drop VAR`: corrupts or drops every wire message carrying a named
/// variable, with the runtime's corruption (scalar `+ 1`, point `+ G`, first byte `^ 1`, bool
/// negated). A drop wins over a tamper, as in the runtime.
pub struct FaultNetwork<'a> {
    pub messages: &'a [Message],
    pub faults: Vec<Fault>,
}

impl Network for FaultNetwork<'_> {
    fn deliver(&mut self, _: usize, message: usize, sent: &[u8]) -> Delivery {
        let m = &self.messages[message];
        let has = |f: Fault| self.faults.contains(&f);
        if has(Fault::Drop(m.var.clone())) {
            Delivery::Drop
        } else if has(Fault::Tamper(m.var.clone())) {
            Delivery::Deliver(corrupt(m.ty, sent))
        } else {
            Delivery::Deliver(sent.to_vec())
        }
    }
}

/// The runtime's `--tamper` corruption of a wire encoding. A sender only encodes valid values;
/// an undecodable one is returned unchanged, so its receiver rejects it.
fn corrupt(ty: Ty, b: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    match ty {
        Ty::Scalar => {
            if let Some(s) = <[u8; 32]>::try_from(b)
                .ok()
                .and_then(|b| Option::<Scalar>::from(Scalar::from_canonical_bytes(b)))
            {
                out = (s + Scalar::ONE).to_bytes().to_vec();
            }
        }
        Ty::Point => {
            if let Some(p) = CompressedRistretto::from_slice(b)
                .ok()
                .and_then(|c| c.decompress())
            {
                out = (p + RISTRETTO_BASEPOINT_POINT)
                    .compress()
                    .to_bytes()
                    .to_vec();
            }
        }
        Ty::Bytes => out[0] ^= 1,
        Ty::Bool => out[0] = (b[0] == 0) as u8,
    }
    out
}

/// A runtime value's wire encoding (`None` for a string, which never travels).
pub(crate) fn wire_bytes(v: &Value) -> Option<Vec<u8>> {
    Some(match v {
        Value::Scalar(s) => s.to_bytes().to_vec(),
        Value::Point(p) => p.compress().to_bytes().to_vec(),
        Value::Bytes(b) => b.clone(),
        Value::Bool(b) => vec![*b as u8],
        Value::Str(_) => return None,
    })
}

/// Replays the deliveries of an [`AttackTrace`] by run slot (`session * wire messages per
/// session + wire index`); an unscripted slot is delivered as sent. Every slot whose sent bytes
/// differ from the trace's, or that the trace never saw, is a divergence: the model and the
/// implementation disagree.
pub struct ScriptedNetwork<'a> {
    messages: &'a [Message],
    per_session: usize,
    /// By slot: the trace's sent bytes and delivery.
    script: HashMap<usize, (Vec<u8>, Option<Vec<u8>>)>,
    pub divergences: Vec<Divergence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub session: usize,
    pub message: usize,
    /// The trace's sent bytes, `None` if the trace has no such send.
    pub expected: Option<Vec<u8>>,
    pub got: Vec<u8>,
}

impl<'a> ScriptedNetwork<'a> {
    pub fn new(g: &'a Generated, trace: &AttackTrace) -> Result<ScriptedNetwork<'a>, String> {
        let bytes = |v: &Value| wire_bytes(v).ok_or_else(|| format!("string on the wire: {v:?}"));
        let script = trace
            .wires
            .iter()
            .map(|w| {
                let delivered = w.delivered.as_ref().map(bytes).transpose()?;
                Ok((w.slot, (bytes(&w.sent)?, delivered)))
            })
            .collect::<Result<_, String>>()?;
        Ok(ScriptedNetwork {
            messages: &g.messages,
            per_session: g
                .messages
                .iter()
                .filter(|m| matches!(m.channel, Channel::Wire { .. }))
                .count(),
            script,
            divergences: Vec::new(),
        })
    }
}

impl Network for ScriptedNetwork<'_> {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery {
        let Channel::Wire { wire, .. } = self.messages[message].channel else {
            return Delivery::Deliver(sent.to_vec());
        };
        let scripted = self.script.get(&(session * self.per_session + wire));
        if scripted.is_none_or(|(expected, _)| expected != sent) {
            self.divergences.push(Divergence {
                session,
                message,
                expected: scripted.map(|(e, _)| e.clone()),
                got: sent.to_vec(),
            });
        }
        match scripted {
            Some((_, Some(d))) => Delivery::Deliver(d.clone()),
            Some((_, None)) => Delivery::Drop,
            None => Delivery::Deliver(sent.to_vec()),
        }
    }
}

/// One delivery decision, as [`RecordingNetwork`] saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub session: usize,
    pub message: usize,
    pub sent: Vec<u8>,
    pub delivered: Option<Vec<u8>>,
}

/// Records every decision of the network it wraps.
pub struct RecordingNetwork<N> {
    pub inner: N,
    pub log: Vec<Record>,
}

impl<N: Network> RecordingNetwork<N> {
    pub fn new(inner: N) -> RecordingNetwork<N> {
        RecordingNetwork {
            inner,
            log: Vec::new(),
        }
    }
}

impl<N: Network> Network for RecordingNetwork<N> {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery {
        let d = self.inner.deliver(session, message, sent);
        self.log.push(Record {
            session,
            message,
            sent: sent.to_vec(),
            delivered: match &d {
                Delivery::Deliver(b) => Some(b.clone()),
                Delivery::Drop => None,
            },
        });
        d
    }
}

/// The value of each `random(...)` draw as a 64-byte slot (a `Bytes` draw uses the first 32),
/// for the role-level setup (`session` `None`) or a session.
///
/// By default the host asks for a draw only when the entry holding it runs, in that entry's
/// order, as `runtime::replay` evaluates only the bindings of roles that have not stopped.
pub trait Draws {
    fn draw(&mut self, session: Option<usize>, index: usize, d: &Draw) -> Result<[u8; 64], String>;

    /// Ask for every draw of the setup and of each session at its start, executed or not, in
    /// [`Generated::draws`] order (the runtime's evaluation order), as `milkybar run`, which
    /// never stops a role, draws for every binding. A stopped role then shifts no other value.
    fn whole_session(&self) -> bool {
        false
    }
}

/// Draws from an RNG exactly as `milkybar run` does: every binding of a session, in the runtime's
/// order, 64 bytes for a scalar and 32 for bytes, one `fill_bytes` call each. Under the same RNG
/// a single session sees the runtime's values, even after the host stops a role.
pub struct RngDraws<'a>(pub &'a mut dyn RngCore);

impl Draws for RngDraws<'_> {
    fn whole_session(&self) -> bool {
        true
    }

    fn draw(&mut self, _: Option<usize>, _: usize, d: &Draw) -> Result<[u8; 64], String> {
        let mut slot = [0u8; 64];
        let len = if d.ty == Ty::Scalar { 64 } else { 32 };
        self.0.fill_bytes(&mut slot[..len]);
        Ok(slot)
    }
}

/// The draws of an [`AttackTrace`], by label: `Role.var` at role level, `Role.var#s` in session
/// `s`, consumed in order, and only for entries that run, as `runtime::replay` forces them. A
/// missing draw is an error, never a fresh value.
pub struct TraceDraws(HashMap<String, VecDeque<Value>>);

impl TraceDraws {
    pub fn new(trace: &AttackTrace) -> TraceDraws {
        let mut map: HashMap<String, VecDeque<Value>> = HashMap::new();
        for (label, v) in &trace.draws {
            map.entry(label.clone()).or_default().push_back(v.clone());
        }
        TraceDraws(map)
    }
}

impl Draws for TraceDraws {
    fn draw(&mut self, session: Option<usize>, _: usize, d: &Draw) -> Result<[u8; 64], String> {
        let label = match session {
            None => format!("{}.{}", d.role, d.var),
            Some(s) => format!("{}.{}#{s}", d.role, d.var),
        };
        let value = self.0.get_mut(&label).and_then(VecDeque::pop_front);
        // A canonical scalar in the low half reduces to itself.
        let bytes = value
            .as_ref()
            .and_then(wire_bytes)
            .filter(|b| b.len() == 32)
            .ok_or_else(|| format!("the trace has no draw {label}"))?;
        let mut slot = [0u8; 64];
        slot[..32].copy_from_slice(&bytes);
        Ok(slot)
    }
}

/// A seeded, deterministic RNG (splitmix64) for reproducible runs, e.g. `vm-run --seed`. Not
/// cryptographic: the `CryptoRng` marker only lets the runtime accept it.
pub struct SplitMix64(pub u64);

impl RngCore for SplitMix64 {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_le_bytes()[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SplitMix64 {}
