//! What the host asks the outside world for: a delivery for each wire message, and the value of
//! each `random(...)` draw.

use std::collections::{HashMap, HashSet, VecDeque};

use milkybar_core::attack::AttackTrace;
use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_core::runtime::Fault;
use milkybar_core::term::Value;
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

    /// A wire message whose sender stopped (rejected or blocked) before sending it: what the
    /// attacker delivers in its name, if anything. Nothing by default.
    fn inject(&mut self, _session: usize, _message: usize) -> Option<Vec<u8>> {
        None
    }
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
/// negated). A drop wins over a tamper, as in the runtime; a corruption the group cannot encode
/// (the secp256k1 identity) is lost, as the runtime's codec loses it.
pub struct FaultNetwork<'a> {
    pub messages: &'a [Message],
    pub group: GroupId,
    pub faults: Vec<Fault>,
}

impl Network for FaultNetwork<'_> {
    fn deliver(&mut self, _: usize, message: usize, sent: &[u8]) -> Delivery {
        let m = &self.messages[message];
        let has = |f: Fault| self.faults.contains(&f);
        if has(Fault::Drop(m.var.clone())) {
            Delivery::Drop
        } else if has(Fault::Tamper(m.var.clone())) {
            corrupt(self.group, m.ty, sent).map_or(Delivery::Drop, Delivery::Deliver)
        } else {
            Delivery::Deliver(sent.to_vec())
        }
    }
}

/// The runtime's `--tamper` corruption of a wire encoding: `None` when the corrupted value has
/// no encoding. A sender only encodes valid values; an undecodable one is returned unchanged, so
/// its receiver rejects it.
fn corrupt(group: GroupId, ty: Ty, b: &[u8]) -> Option<Vec<u8>> {
    let mut out = b.to_vec();
    match ty {
        Ty::Scalar => {
            if let Some(s) = Fq::from_canonical(group, b) {
                out = (s + Fq::one(group)).to_bytes().to_vec();
            }
        }
        Ty::Point => {
            if let Some(p) = Elem::decode(group, b) {
                out = (p + Elem::generator(group)).encode()?;
            }
        }
        Ty::Bytes(_) => out[0] ^= 1,
        Ty::Bool => out[0] = (b[0] == 0) as u8,
        Ty::Counter => out[7] ^= 1,
    }
    Some(out)
}

/// A runtime value's wire encoding (`None` for a string, which never travels, or a
/// point the group's encoding cannot represent).
pub fn wire_bytes(v: &Value) -> Option<Vec<u8>> {
    Some(match v {
        Value::Scalar(s) => s.to_bytes().to_vec(),
        Value::Point(p) => p.encode()?,
        Value::Bytes(b) => b.clone(),
        Value::Bool(b) => vec![*b as u8],
        Value::Counter(c) => c.to_be_bytes().to_vec(),
        Value::Str(_) => return None,
    })
}

/// Replays the deliveries of an [`AttackTrace`] by run slot (`session * wire messages per
/// session + wire index`); an unscripted slot is delivered as sent. A trace value injected for a
/// sender that had stopped is delivered through [`Network::inject`]. Every slot whose sent bytes
/// differ from the trace's, that only one side sent, or that the trace never saw, is a
/// divergence: the model and the implementation disagree.
pub struct ScriptedNetwork<'a> {
    messages: &'a [Message],
    per_session: usize,
    script: HashMap<usize, Scripted>,
    /// The slots the host asked about.
    seen: HashSet<usize>,
    pub divergences: Vec<Divergence>,
}

/// A slot of the trace: its sent bytes (`None` for an injection) and its delivery.
#[derive(Debug, Clone)]
struct Scripted {
    sent: Option<Vec<u8>>,
    delivered: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub session: usize,
    pub message: usize,
    /// The trace's sent bytes, `None` if the trace has no such send.
    pub expected: Option<Vec<u8>>,
    /// The VM's sent bytes, `None` if its sender stopped or never ran.
    pub got: Option<Vec<u8>>,
}

impl<'a> ScriptedNetwork<'a> {
    pub fn new(g: &'a Generated, trace: &AttackTrace) -> Result<ScriptedNetwork<'a>, String> {
        let bytes = |v: &Value| wire_bytes(v).ok_or_else(|| format!("string on the wire: {v:?}"));
        let script = trace
            .wires
            .iter()
            .map(|w| {
                let delivered = w.delivered.as_ref().map(bytes).transpose()?;
                let sent = (!w.injected).then(|| bytes(&w.sent)).transpose()?;
                Ok((w.slot, Scripted { sent, delivered }))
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
            seen: HashSet::new(),
            divergences: Vec::new(),
        })
    }

    /// The divergences, followed by every scripted slot the run never reached.
    pub fn finish(mut self) -> Vec<Divergence> {
        let mut unseen: Vec<_> = self
            .script
            .iter()
            .filter(|(slot, _)| !self.seen.contains(slot))
            .collect();
        unseen.sort_by_key(|(slot, _)| **slot);
        for (slot, w) in unseen {
            let wire = slot % self.per_session;
            let message = self
                .messages
                .iter()
                .position(|m| matches!(m.channel, Channel::Wire { wire: w, .. } if w == wire))
                .expect("a scripted slot is a wire message");
            self.divergences.push(Divergence {
                session: slot / self.per_session,
                message,
                expected: w.sent.clone().or_else(|| w.delivered.clone()),
                got: None,
            });
        }
        self.divergences
    }

    /// The trace's entry for a wire message, marking its slot seen.
    fn scripted(&mut self, session: usize, message: usize) -> Option<Scripted> {
        let Channel::Wire { wire, .. } = self.messages[message].channel else {
            unreachable!("the network only sees wire messages")
        };
        let slot = session * self.per_session + wire;
        self.seen.insert(slot);
        self.script.get(&slot).cloned()
    }
}

impl Network for ScriptedNetwork<'_> {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery {
        let scripted = self.scripted(session, message);
        let delivery = match &scripted {
            Some(w) => w
                .delivered
                .clone()
                .map_or(Delivery::Drop, Delivery::Deliver),
            None => Delivery::Deliver(sent.to_vec()),
        };
        let expected = scripted.and_then(|w| w.sent);
        if expected.as_deref() != Some(sent) {
            self.divergences.push(Divergence {
                session,
                message,
                expected,
                got: Some(sent.to_vec()),
            });
        }
        delivery
    }

    fn inject(&mut self, session: usize, message: usize) -> Option<Vec<u8>> {
        match self.scripted(session, message)? {
            Scripted {
                sent: None,
                delivered,
            } => delivered,
            Scripted {
                sent: Some(expected),
                ..
            } => {
                self.divergences.push(Divergence {
                    session,
                    message,
                    expected: Some(expected),
                    got: None,
                });
                None
            }
        }
    }
}

/// One delivery decision, as [`RecordingNetwork`] saw it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub session: usize,
    pub message: usize,
    /// `None` for an injection in the name of a stopped sender.
    pub sent: Option<Vec<u8>>,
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
            sent: Some(sent.to_vec()),
            delivered: match &d {
                Delivery::Deliver(b) => Some(b.clone()),
                Delivery::Drop => None,
            },
        });
        d
    }

    fn inject(&mut self, session: usize, message: usize) -> Option<Vec<u8>> {
        let delivered = self.inner.inject(session, message);
        if delivered.is_some() {
            self.log.push(Record {
                session,
                message,
                sent: None,
                delivered: delivered.clone(),
            });
        }
        delivered
    }
}

/// The value of each `random(...)` draw as a 64-byte slot (a `Bytes<N>` draw uses the first N),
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
/// order, the draw's length (the group's wide length for a scalar, N for `Bytes<N>`), one
/// `fill_bytes` call each. Under the same RNG
/// a single session sees the runtime's values, even after the host stops a role.
pub struct RngDraws<'a>(pub &'a mut dyn RngCore);

impl Draws for RngDraws<'_> {
    fn whole_session(&self) -> bool {
        true
    }

    fn draw(&mut self, _: Option<usize>, _: usize, d: &Draw) -> Result<[u8; 64], String> {
        let mut slot = [0u8; 64];
        self.0.fill_bytes(&mut slot[..d.len]);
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
        let len = match d.ty {
            Ty::Bytes(n) => n,
            Ty::Counter => 8,
            _ => 32,
        };
        let bytes = value
            .as_ref()
            .and_then(wire_bytes)
            .filter(|b| b.len() == len)
            .ok_or_else(|| format!("the trace has no draw {label}"))?;
        // A canonical scalar reduces to itself from the low end of the draw: the front for
        // little-endian Ristretto255, the end of the 48 bytes for big-endian secp256k1.
        let at = match value {
            Some(Value::Scalar(s)) if s.group() == GroupId::Secp256k1 => d.len - 32,
            _ => 0,
        };
        let mut slot = [0u8; 64];
        slot[at..at + len].copy_from_slice(&bytes);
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
