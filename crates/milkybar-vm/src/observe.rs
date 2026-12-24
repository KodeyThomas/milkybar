use crate::sha256::Sha256;
use crate::u256::U256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Event {
    Step {
        func: usize,
        pc: u32,
        opcode: u8,
        gas_before: u64,
    },
    Branch {
        pc: u32,
        taken: bool,
    },
    MemRead {
        frame_depth: usize,
        offset: u64,
        len: u64,
    },
    MemWrite {
        frame_depth: usize,
        offset: u64,
        len: u64,
    },
    Call {
        target: usize,
    },
    Ret,
    DynamicGas {
        pc: u32,
        amount: u64,
    },
    Precompile {
        pc: u32,
        op: u8,
        mode: u8,
        gas: u64,
        digest: u64,
    },
}

impl Event {
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut put = |tag: u8, fields: &[u64]| {
            out.push(tag);
            for field in fields {
                out.extend_from_slice(&field.to_be_bytes());
            }
        };
        match *self {
            Self::Step {
                func,
                pc,
                opcode,
                gas_before,
            } => put(0, &[func as u64, pc.into(), opcode.into(), gas_before]),
            Self::Branch { pc, taken } => put(1, &[pc.into(), taken.into()]),
            Self::MemRead {
                frame_depth,
                offset,
                len,
            } => put(2, &[frame_depth as u64, offset, len]),
            Self::MemWrite {
                frame_depth,
                offset,
                len,
            } => put(3, &[frame_depth as u64, offset, len]),
            Self::Call { target } => put(4, &[target as u64]),
            Self::Ret => put(5, &[]),
            Self::DynamicGas { pc, amount } => put(6, &[pc.into(), amount]),
            Self::Precompile {
                pc,
                op,
                mode,
                gas,
                digest,
            } => put(7, &[pc.into(), op.into(), mode.into(), gas, digest]),
        }
    }
}

pub trait Observer {
    fn event(&mut self, _event: Event) {}

    /// The stack and the memory of the running frame, after each `Event::Step` and before the
    /// instruction has an effect.
    fn state(&mut self, _stack: &[U256], _memory: &[u8]) {}
}

impl<T: Observer + ?Sized> Observer for &mut T {
    fn event(&mut self, event: Event) {
        (**self).event(event);
    }

    fn state(&mut self, stack: &[U256], memory: &[u8]) {
        (**self).state(stack, memory);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoObserver;

impl Observer for NoObserver {}

#[derive(Clone, Debug)]
pub struct TraceRecorder {
    pub events: Vec<Event>,
    pub cap: usize,
    pub total: u64,
}

impl TraceRecorder {
    pub fn new(cap: usize) -> Self {
        Self {
            events: Vec::new(),
            cap,
            total: 0,
        }
    }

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

#[derive(Clone, Debug, Default)]
pub struct TraceDigest {
    hasher: Sha256,
    scratch: Vec<u8>,
    pub count: u64,
}

impl TraceDigest {
    pub fn new() -> Self {
        Self::default()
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
