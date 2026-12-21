use std::collections::{HashMap, HashSet, VecDeque};

use milkybar_core::attack::AttackTrace;
use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_core::runtime::Fault;
use milkybar_core::term::Value;
use milkybar_proto::{Channel, Draw, Generated, Message, Ty};
use rand_core::{CryptoRng, RngCore};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    Deliver(Vec<u8>),
    Drop,
}

pub trait Network {
    fn deliver(&mut self, session: usize, message: usize, sent: &[u8]) -> Delivery;

    fn inject(&mut self, _session: usize, _message: usize) -> Option<Vec<u8>> {
        None
    }
}

pub struct HonestNetwork;

impl Network for HonestNetwork {
    fn deliver(&mut self, _: usize, _: usize, sent: &[u8]) -> Delivery {
        Delivery::Deliver(sent.to_vec())
    }
}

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

pub struct ScriptedNetwork<'a> {
    messages: &'a [Message],
    per_session: usize,
    script: HashMap<usize, Scripted>,
    seen: HashSet<usize>,
    pub divergences: Vec<Divergence>,
}

#[derive(Debug, Clone)]
struct Scripted {
    sent: Option<Vec<u8>>,
    delivered: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    pub session: usize,
    pub message: usize,
    pub expected: Option<Vec<u8>>,
    pub got: Option<Vec<u8>>,
}

impl<'a> ScriptedNetwork<'a> {
    pub fn new(g: &'a Generated, trace: &AttackTrace) -> Result<Self, String> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub session: usize,
    pub message: usize,
    pub sent: Option<Vec<u8>>,
    pub delivered: Option<Vec<u8>>,
}

pub struct RecordingNetwork<N> {
    pub inner: N,
    pub log: Vec<Record>,
}

impl<N: Network> RecordingNetwork<N> {
    pub fn new(inner: N) -> Self {
        Self {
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

pub trait Draws {
    fn draw(&mut self, session: Option<usize>, index: usize, d: &Draw) -> Result<[u8; 64], String>;

    fn whole_session(&self) -> bool {
        false
    }
}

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

pub struct TraceDraws(HashMap<String, VecDeque<Value>>);

impl TraceDraws {
    pub fn new(trace: &AttackTrace) -> Self {
        let mut map: HashMap<String, VecDeque<Value>> = HashMap::new();
        for (label, v) in &trace.draws {
            map.entry(label.clone()).or_default().push_back(v.clone());
        }
        Self(map)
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
            _ => 32,
        };
        let bytes = value
            .as_ref()
            .and_then(wire_bytes)
            .filter(|b| b.len() == len)
            .ok_or_else(|| format!("the trace has no draw {label}"))?;
        let at = match value {
            Some(Value::Scalar(s)) if s.group() == GroupId::Secp256k1 => d.len - 32,
            _ => 0,
        };
        let mut slot = [0u8; 64];
        slot[at..at + len].copy_from_slice(&bytes);
        Ok(slot)
    }
}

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
