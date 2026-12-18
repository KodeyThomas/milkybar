//! Execution observers: a read-only view of what the VM does, for trace
//! comparison and leak checking. Observing never changes an [`Outcome`].
//!
//! [`Outcome`]: crate::Outcome

use crate::sha256::Sha256;

/// One observable execution event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    /// An instruction is about to execute; `gas_before` is the gas used so far.
    Step {
        func: usize,
        pc: u32,
        opcode: u8,
        gas_before: u64,
    },
    /// A `JUMPI` resolved.
    Branch { pc: u32, taken: bool },
    /// A frame-memory read by `MLOAD`, `MLOAD8`, `MCOPY`, `RETURN` or `REVERT`.
    MemRead {
        frame_depth: usize,
        offset: u64,
        len: u64,
    },
    /// A frame-memory write by `MSTORE`, `MSTORE8`, `MCOPY` or `RETURNDATACOPY`.
    MemWrite {
        frame_depth: usize,
        offset: u64,
        len: u64,
    },
    /// A `CALL` entered function `target`.
    Call { target: usize },
    /// A callee frame returned to its caller (`RET`, or `REVERT` from a nested frame).
    Ret,
    /// Gas charged beyond the static cost: memory expansion, copy or `EXP` bytes.
    DynamicGas { pc: u32, amount: u64 },
    /// A `vm-isa-2` precompile ran, charged `gas` statically. `digest` is 0
    /// for a constant-time op.
    Precompile {
        pc: u32,
        op: u8,
        mode: u8,
        gas: u64,
        digest: u64,
    },
}

impl Event {
    /// A fixed, unambiguous byte encoding: tag, then big-endian fields.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut put = |tag: u8, fields: &[u64]| {
            out.push(tag);
            for field in fields {
                out.extend_from_slice(&field.to_be_bytes());
            }
        };
        match *self {
            Event::Step {
                func,
                pc,
                opcode,
                gas_before,
            } => put(0, &[func as u64, pc.into(), opcode.into(), gas_before]),
            Event::Branch { pc, taken } => put(1, &[pc.into(), taken.into()]),
            Event::MemRead {
                frame_depth,
                offset,
                len,
            } => put(2, &[frame_depth as u64, offset, len]),
            Event::MemWrite {
                frame_depth,
                offset,
                len,
            } => put(3, &[frame_depth as u64, offset, len]),
            Event::Call { target } => put(4, &[target as u64]),
            Event::Ret => put(5, &[]),
            Event::DynamicGas { pc, amount } => put(6, &[pc.into(), amount]),
            Event::Precompile {
                pc,
                op,
                mode,
                gas,
                digest,
            } => put(7, &[pc.into(), op.into(), mode.into(), gas, digest]),
        }
    }
}

/// Receives every [`Event`] of one execution, in order.
pub trait Observer {
    fn event(&mut self, _event: Event) {}
}

impl<T: Observer + ?Sized> Observer for &mut T {
    fn event(&mut self, event: Event) {
        (**self).event(event);
    }
}

/// Observes nothing; the unobserved execution path is monomorphised over it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoObserver;

impl Observer for NoObserver {}

/// Records events up to a cap; past it, only counts them.
#[derive(Clone, Debug)]
pub struct TraceRecorder {
    pub events: Vec<Event>,
    pub cap: usize,
    /// Every event seen, including those past the cap.
    pub total: u64,
}

impl TraceRecorder {
    pub fn new(cap: usize) -> TraceRecorder {
        TraceRecorder {
            events: Vec::new(),
            cap,
            total: 0,
        }
    }

    /// Whether events past the cap were dropped.
    pub fn truncated(&self) -> bool {
        self.total > self.events.len() as u64
    }
}

impl Observer for TraceRecorder {
    fn event(&mut self, event: Event) {
        self.total += 1;
        if self.events.len() < self.cap {
            self.events.push(event);
        }
    }
}

/// A running SHA-256 over the [`Event::encode`] of every event; constant memory.
#[derive(Clone, Debug, Default)]
pub struct TraceDigest {
    hasher: Sha256,
    scratch: Vec<u8>,
    pub count: u64,
}

impl TraceDigest {
    pub fn new() -> TraceDigest {
        TraceDigest::default()
    }

    pub fn finish(self) -> [u8; 32] {
        self.hasher.finish()
    }
}

impl Observer for TraceDigest {
    fn event(&mut self, event: Event) {
        self.count += 1;
        self.scratch.clear();
        event.encode(&mut self.scratch);
        self.hasher.update(&self.scratch);
    }
}
