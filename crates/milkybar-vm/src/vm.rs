//! The interpreter. A trap, limit exhaustion or out-of-gas aborts the whole
//! invocation; only `REVERT` is a normal rejection.

use std::fmt;

use crate::gas::{self, memexp};
use crate::observe::{Event, NoObserver, Observer};
use crate::opcode::{self, Isa};
use crate::outcome::{Outcome, RevertOrigin, TrapKind};
use crate::precompile;
use crate::profile::{AdmissionError, FRAME_OVERHEAD_BYTES, Profile, ProfileError};
use crate::u256::U256;
use crate::verifier::{FuncMeta, VerifiedArtifact};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    EntryOutOfRange(usize),
    WrongArgumentCount {
        expected: usize,
        got: usize,
    },
    /// `vm-isa-2`: the entry declares `MARGS` or `MRETS`, so it is no top-level entry.
    EntryUsesBuffer {
        entry: usize,
        fflags: u8,
    },
    ProfileStackTooSmall {
        profile: u64,
        verified: u64,
    },
    GasScheduleMismatch {
        artifact: u32,
        profile: u32,
    },
    InvalidProfile(ProfileError),
    Admission(AdmissionError),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::EntryOutOfRange(i) => write!(f, "entry function {i} out of range"),
            HostError::WrongArgumentCount { expected, got } => {
                write!(f, "entry function takes {expected} arguments, got {got}")
            }
            HostError::EntryUsesBuffer { entry, fflags } => write!(
                f,
                "entry function {entry} has buffer flags {fflags:#04x}; an entry must have none"
            ),
            HostError::ProfileStackTooSmall { profile, verified } => write!(
                f,
                "profile stack limit {profile} is below the verified requirement {verified}"
            ),
            HostError::GasScheduleMismatch { artifact, profile } => write!(
                f,
                "artifact gas schedule {artifact} does not match profile schedule {profile}"
            ),
            HostError::InvalidProfile(e) => write!(f, "invalid profile: {e}"),
            HostError::Admission(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HostError {}

struct Frame {
    func: usize,
    pc: u32,
    stack: Vec<U256>,
    mem: Vec<u8>,
    returndata: Vec<u8>,
    /// `vm-isa-2`: the argument buffer a `MARGS` call copied in.
    argdata: Vec<u8>,
}

impl Frame {
    fn new(func: usize, pc: u32, stack: Vec<U256>, argdata: Vec<u8>) -> Frame {
        Frame {
            func,
            pc,
            stack,
            mem: Vec::new(),
            returndata: Vec::new(),
            argdata,
        }
    }
}

fn frame_total(f: &Frame) -> u64 {
    FRAME_OVERHEAD_BYTES
        + 32 * f.stack.len() as u64
        + f.mem.len() as u64
        + f.returndata.len() as u64
        + f.argdata.len() as u64
}

/// A `CALL` or `RET` buffer: `[off, off + len)` of the current frame, which
/// `mem_gas` grows to `mem` bytes.
struct Buffer {
    off: usize,
    len: u64,
    mem: u64,
    mem_gas: u64,
}

/// Exact 256-bit addition: `None` on overflow, never wrapping.
fn exact_add(a: U256, b: U256) -> Option<U256> {
    let sum = a.wrapping_add(b);
    if sum < a { None } else { Some(sum) }
}

struct Machine<'a, O: Observer> {
    code: &'a [u8],
    funcs: &'a [FuncMeta],
    region_end: &'a [u32],
    /// Each function's import list (empty in `vm-isa-1`).
    imports: &'a [Vec<u32>],
    isa: Isa,
    profile: &'a Profile,
    frames: Vec<Frame>,
    remaining: u64,
    obs: O,
}

macro_rules! trap_at {
    ($self:ident, $kind:expr, $pc:expr) => {
        return Err($self.trap_out($kind, $pc))
    };
}

impl<O: Observer> Machine<'_, O> {
    fn live_mem(&self) -> u64 {
        self.frames.iter().map(frame_total).sum()
    }

    fn gas_used(&self) -> u64 {
        self.profile.gas_limit - self.remaining
    }

    fn trap_out(&self, kind: TrapKind, pc: u32) -> Outcome {
        Outcome::Trap {
            kind,
            pc,
            gas_used: self.gas_used(),
        }
    }

    fn oog(&self) -> Outcome {
        Outcome::OutOfGas {
            gas_used: self.profile.gas_limit,
        }
    }

    fn charge(&mut self, cost: u64) -> Result<(), Outcome> {
        if self.remaining < cost {
            return Err(self.oog());
        }
        self.remaining -= cost;
        Ok(())
    }

    /// Charges gas beyond an instruction's static cost, reporting it first.
    fn charge_dynamic(&mut self, pc: u32, amount: u64) -> Result<(), Outcome> {
        if amount > 0 {
            self.obs.event(Event::DynamicGas { pc, amount });
        }
        self.charge(amount)
    }

    fn mem_read(&mut self, offset: usize, len: u64) {
        let (frame_depth, offset) = (self.top(), offset as u64);
        self.obs.event(Event::MemRead {
            frame_depth,
            offset,
            len,
        });
    }

    fn mem_write(&mut self, offset: usize, len: u64) {
        let (frame_depth, offset) = (self.top(), offset as u64);
        self.obs.event(Event::MemWrite {
            frame_depth,
            offset,
            len,
        });
    }

    fn top(&self) -> usize {
        self.frames.len() - 1
    }

    fn set_pc(&mut self, pc: u32) {
        let fi = self.frames.len() - 1;
        self.frames[fi].pc = pc;
    }

    fn height(&self) -> u64 {
        self.frames[self.top()].stack.len() as u64
    }

    fn peek(&self, depth: usize) -> U256 {
        let s = &self.frames[self.top()].stack;
        s[s.len() - 1 - depth]
    }

    fn pop(&mut self) -> U256 {
        let fi = self.frames.len() - 1;
        self.frames[fi].stack.pop().unwrap()
    }

    fn push(&mut self, v: U256) {
        let fi = self.frames.len() - 1;
        self.frames[fi].stack.push(v);
    }

    /// Per-frame stack limit and total live memory after `count` pushes.
    fn ensure_push(&self, count: u64, pc: u32) -> Result<(), Outcome> {
        let h = self.height() + count;
        if h > self.profile.stack_words_per_frame {
            trap_at!(self, TrapKind::StackOverflow, pc);
        }
        if self.live_mem() + 32 * count > self.profile.memory_bytes {
            trap_at!(self, TrapKind::MemoryLimit, pc);
        }
        Ok(())
    }

    /// Exact `offset + len` with no 256-bit wrap, capped by the profile's
    /// total memory bound.
    fn end_offset(&self, offset: U256, len: u64, pc: u32) -> Result<u64, Outcome> {
        let cap = U256::from_u64(self.profile.memory_bytes);
        if offset > cap {
            trap_at!(self, TrapKind::MemoryLimit, pc);
        }
        let off = offset.as_u64().unwrap();
        match off.checked_add(len) {
            Some(end) if end <= self.profile.memory_bytes => Ok(end),
            _ => trap_at!(self, TrapKind::MemoryLimit, pc),
        }
    }

    fn size_u64(&self, v: U256, pc: u32) -> Result<u64, Outcome> {
        if v > U256::from_u64(self.profile.memory_bytes) {
            trap_at!(self, TrapKind::MemoryLimit, pc);
        }
        Ok(v.as_u64().unwrap())
    }

    /// Plans growth of the current frame's linear memory to cover `end` bytes.
    /// Returns the new logical size and the expansion gas; commits nothing.
    fn plan_mem(&self, fi: usize, end: u64, pc: u32) -> Result<(u64, u64), Outcome> {
        let old = self.frames[fi].mem.len() as u64;
        let new = match gas::words(end).checked_mul(32) {
            Some(v) => v,
            None => trap_at!(self, TrapKind::MemoryLimit, pc),
        };
        if new <= old {
            return Ok((old, 0));
        }
        let live_after = self.live_mem() - old + new;
        if live_after > self.profile.memory_bytes {
            trap_at!(self, TrapKind::MemoryLimit, pc);
        }
        Ok((new, memexp(old, new)))
    }

    fn commit_mem(&mut self, fi: usize, new_size: u64) {
        if new_size as usize > self.frames[fi].mem.len() {
            self.frames[fi].mem.resize(new_size as usize, 0);
        }
    }

    /// Bounds-checks `[offset, offset+len)`, charges and commits any growth,
    /// and returns the byte offset.
    fn touch(&mut self, offset: U256, len: u64, pc: u32) -> Result<usize, Outcome> {
        let end = self.end_offset(offset, len, pc)?;
        let fi = self.top();
        let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
        self.charge_dynamic(pc, mem_gas)?;
        self.commit_mem(fi, new_size);
        Ok(offset.as_u64().unwrap() as usize)
    }

    fn imm_u32(&self, pc: u32) -> u32 {
        let o = pc as usize + 1;
        u32::from_be_bytes([
            self.code[o],
            self.code[o + 1],
            self.code[o + 2],
            self.code[o + 3],
        ])
    }

    fn push_imm(&mut self, pc: u32, n: usize) {
        let o = pc as usize + 1;
        self.push(U256::from_be_slice(&self.code[o..o + n]));
    }

    fn read_word(&self, off: usize) -> U256 {
        let mem = &self.frames[self.top()].mem;
        let mut b = [0u8; 32];
        b.copy_from_slice(&mem[off..off + 32]);
        U256::from_be_bytes(&b)
    }

    fn write_word(&mut self, off: usize, v: U256) {
        let bytes = v.to_be_bytes();
        let fi = self.frames.len() - 1;
        self.frames[fi].mem[off..off + 32].copy_from_slice(&bytes);
    }

    /// Copies `[off, off+size)` out of the current frame's memory.
    fn read_mem(&self, fi: usize, off: usize, size: usize) -> Vec<u8> {
        self.frames[fi].mem[off..off + size].to_vec()
    }

    fn run(&mut self) -> Outcome {
        loop {
            match self.step() {
                Ok(()) => {}
                Err(outcome) => return outcome,
            }
        }
    }

    fn step(&mut self) -> Result<(), Outcome> {
        let pc = self.frames[self.top()].pc;
        let op = match self.code.get(pc as usize) {
            Some(op) => *op,
            None => trap_at!(self, TrapKind::InvalidOpcode, pc),
        };
        let info = match self.isa.info(op) {
            Some(info) => info,
            None => trap_at!(self, TrapKind::InvalidOpcode, pc),
        };
        if pc as usize + info.len > self.code.len() {
            trap_at!(self, TrapKind::InvalidOpcode, pc);
        }
        let info = match op {
            opcode::XOP => {
                let at = pc as usize;
                match precompile::info(self.code[at + 1], self.code[at + 2]) {
                    Some(info) => info,
                    None => trap_at!(self, TrapKind::InvalidOpcode, pc),
                }
            }
            _ => info,
        };
        // Defensive: verified code never underflows.
        if let Some((needed, _)) = info.stack
            && self.height() < needed
        {
            trap_at!(self, TrapKind::StackUnderflow, pc);
        }
        self.obs.event(Event::Step {
            func: self.frames[self.top()].func,
            pc,
            opcode: op,
            gas_before: self.gas_used(),
        });
        self.charge(info.gas)?;

        match op {
            opcode::STOP => {
                return Err(Outcome::Success {
                    output: Vec::new(),
                    gas_used: self.gas_used(),
                });
            }
            opcode::POP => {
                self.pop();
                self.set_pc(pc + 1);
            }
            opcode::JUMPDEST => {
                self.set_pc(pc + 1);
            }
            opcode::PUSH0 => {
                self.ensure_push(1, pc)?;
                self.push(U256::ZERO);
                self.set_pc(pc + 1);
            }
            opcode::PUSH1..=opcode::PUSH32 => {
                self.ensure_push(1, pc)?;
                self.push_imm(pc, op as usize - opcode::PUSH1 as usize + 1);
                self.set_pc(pc + 1 + (op - opcode::PUSH1) as u32 + 1);
            }
            opcode::DUP1..=opcode::DUP16 => {
                let n = (op - opcode::DUP1) as usize;
                self.ensure_push(1, pc)?;
                let v = self.peek(n);
                self.push(v);
                self.set_pc(pc + 1);
            }
            opcode::SWAP1..=opcode::SWAP16 => {
                let n = (op - opcode::SWAP1) as usize + 1;
                let fi = self.top();
                let s = &mut self.frames[fi].stack;
                let l = s.len();
                s.swap(l - 1, l - 1 - n);
                self.frames[fi].pc = pc + 1;
            }
            opcode::JUMP => {
                let Some(target) = self.jump_target(pc) else {
                    trap_at!(self, TrapKind::InvalidJump, pc);
                };
                self.set_pc(target);
            }
            opcode::JUMPI => {
                let cond = self.pop();
                self.obs.event(Event::Branch {
                    pc,
                    taken: !cond.is_zero(),
                });
                if cond.is_zero() {
                    self.set_pc(pc + 5);
                } else {
                    let Some(target) = self.jump_target(pc) else {
                        trap_at!(self, TrapKind::InvalidJump, pc);
                    };
                    self.set_pc(target);
                }
            }
            opcode::CALL => {
                let caller = self.frames[self.top()].func;
                let imports = self.imports.get(caller).map_or(&[][..], Vec::as_slice);
                let index = match self.isa.call_target(imports, self.imm_u32(pc)) {
                    Some(index) if (index as usize) < self.funcs.len() => index as usize,
                    _ => trap_at!(self, TrapKind::InvalidCallTarget, pc),
                };
                let callee = self.funcs[index];
                let pops = callee.call_pops();
                let nrets = callee.nrets as u64;
                if (self.frames.len() as u64) + 1 > self.profile.call_depth {
                    trap_at!(self, TrapKind::CallDepth, pc);
                }
                let h = self.height();
                if h < pops {
                    trap_at!(self, TrapKind::StackUnderflow, pc);
                }
                let status = self.isa.call_status_words();
                let h_after = h - pops + nrets + status;
                if h_after > self.profile.stack_words_per_frame {
                    trap_at!(self, TrapKind::StackOverflow, pc);
                }
                let fi = self.top();
                let buffer = match callee.margs() {
                    true => self.plan_buffer(pc)?,
                    false => None,
                };
                // Live memory must fit both during the call and after a normal
                // return; a terminal callee never reaches RET's check. The
                // buffer grows the caller's memory and is copied to the callee.
                let cap = self.profile.memory_bytes as i128;
                let caller_rd = self.frames[fi].returndata.len() as i128;
                let (grow, copied) = buffer.as_ref().map_or((0, 0), |b| {
                    let old = self.frames[fi].mem.len() as i128;
                    (b.mem as i128 - old, b.len as i128)
                });
                let live_now = self.live_mem() as i128 - caller_rd + grow;
                let moved = 32 * (h_after as i128 - h as i128);
                let live_during = live_now + FRAME_OVERHEAD_BYTES as i128 + copied
                    - 32 * (pops as i128 - callee.nargs as i128);
                if live_during > cap {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                if live_now + moved > cap {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                let argdata = match buffer {
                    Some(b) => self.read_buffer(&b, pc)?,
                    None => Vec::new(),
                };
                let fi = self.top();
                let split = self.frames[fi].stack.len() - pops as usize;
                let mut args = self.frames[fi].stack.split_off(split);
                args.truncate(callee.nargs as usize);
                self.frames[fi].returndata.clear();
                self.frames[fi].pc = pc + 5;
                self.frames
                    .push(Frame::new(index, callee.entry_pc, args, argdata));
                self.obs.event(Event::Call { target: index });
            }
            opcode::RET => {
                let fi = self.top();
                let callee = self.funcs[self.frames[fi].func];
                if self.height() != callee.ret_height() {
                    trap_at!(self, TrapKind::InvalidReturn, pc);
                }
                if fi == 0 {
                    return Err(Outcome::Success {
                        output: Vec::new(),
                        gas_used: self.gas_used(),
                    });
                }
                let nrets = callee.nrets as u64;
                let caller = fi - 1;
                let status = self.isa.call_status_words();
                let h_after = self.frames[caller].stack.len() as u64 + nrets + status;
                if h_after > self.profile.stack_words_per_frame {
                    trap_at!(self, TrapKind::StackOverflow, pc);
                }
                let buffer = match callee.mrets() {
                    true => self.plan_buffer(pc)?,
                    false => None,
                };
                let copied = buffer.as_ref().map_or(0, |b| b.len);
                // The callee's grown memory and the copy coexist until the frame goes.
                if let Some(b) = &buffer
                    && self.live_mem() - self.frames[fi].mem.len() as u64 + b.mem + b.len
                        > self.profile.memory_bytes
                {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                let callee_total = frame_total(&self.frames[fi]);
                let live_after = self.live_mem() - callee_total + 32 * (nrets + status) + copied;
                if live_after > self.profile.memory_bytes {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                let returndata = match buffer {
                    Some(b) => self.read_buffer(&b, pc)?,
                    None => Vec::new(),
                };
                let mut rets = self.frames.pop().expect("a callee frame").stack;
                rets.truncate(nrets as usize);
                self.obs.event(Event::Ret);
                for w in rets {
                    self.push(w);
                }
                if status == 1 {
                    self.push(U256::ONE);
                }
                self.frames[caller].returndata = returndata;
            }
            opcode::RETURN => {
                let offset = self.pop();
                let size = self.pop();
                if size.is_zero() {
                    return Err(Outcome::Success {
                        output: Vec::new(),
                        gas_used: self.gas_used(),
                    });
                }
                let len = self.size_u64(size, pc)?;
                let end = self.end_offset(offset, len, pc)?;
                let fi = self.top();
                let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                if self.live_mem() - self.frames[fi].mem.len() as u64 + new_size + len
                    > self.profile.memory_bytes
                {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                self.charge_dynamic(pc, mem_gas + gas::copy_gas(len))?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
                self.mem_read(off, len);
                let output = self.read_mem(fi, off, len as usize);
                return Err(Outcome::Success {
                    output,
                    gas_used: self.gas_used(),
                });
            }
            opcode::REVERT => {
                let offset = self.pop();
                let size = self.pop();
                let fi = self.top();
                // Only `vm-isa-1` returns a callee's rejection to its caller.
                let nested = fi > 0 && self.isa == Isa::V1;
                let nrets = self.funcs[self.frames[fi].func].nrets as u64;
                let caller = fi.saturating_sub(1);
                // Every limit check precedes dynamic gas.
                let mut expansion = None;
                let output_len = if size.is_zero() {
                    0
                } else {
                    let len = self.size_u64(size, pc)?;
                    let end = self.end_offset(offset, len, pc)?;
                    let plan = self.plan_mem(fi, end, pc)?;
                    expansion = Some(plan);
                    len
                };
                if !nested {
                    if self.live_mem() - self.frames[fi].mem.len() as u64
                        + expansion
                            .map(|(new, _)| new)
                            .unwrap_or(self.frames[fi].mem.len() as u64)
                        + output_len
                        > self.profile.memory_bytes
                    {
                        trap_at!(self, TrapKind::MemoryLimit, pc);
                    }
                } else {
                    let h_after = self.frames[caller].stack.len() as u64 + nrets + 1;
                    if h_after > self.profile.stack_words_per_frame {
                        trap_at!(self, TrapKind::StackOverflow, pc);
                    }
                    let live_after = self.live_mem() as i128
                        - frame_total(&self.frames[fi]) as i128
                        + output_len as i128
                        + 32 * (nrets as i128 + 1);
                    if live_after > self.profile.memory_bytes as i128 {
                        trap_at!(self, TrapKind::MemoryLimit, pc);
                    }
                }
                let output = match expansion {
                    None => Vec::new(),
                    Some((new_size, mem_gas)) => {
                        self.charge_dynamic(pc, mem_gas + gas::copy_gas(output_len))?;
                        self.commit_mem(fi, new_size);
                        let off = offset.as_u64().unwrap() as usize;
                        self.mem_read(off, output_len);
                        self.read_mem(fi, off, output_len as usize)
                    }
                };
                if !nested {
                    let func = self.frames[fi].func;
                    return Err(Outcome::Revert {
                        output,
                        gas_used: self.gas_used(),
                        origin: RevertOrigin {
                            function: func as u32,
                            offset: pc - self.funcs[func].entry_pc,
                        },
                    });
                }
                self.frames.pop();
                self.obs.event(Event::Ret);
                for _ in 0..nrets {
                    self.push(U256::ZERO);
                }
                self.push(U256::ZERO);
                self.frames[caller].returndata = output;
            }
            opcode::RETURNDATASIZE => {
                self.ensure_push(1, pc)?;
                let n = self.frames[self.top()].returndata.len() as u64;
                self.push(U256::from_u64(n));
                self.set_pc(pc + 1);
            }
            opcode::RETURNDATACOPY => self.data_copy(pc, false)?,
            opcode::ARGDATASIZE => {
                self.ensure_push(1, pc)?;
                let n = self.frames[self.top()].argdata.len() as u64;
                self.push(U256::from_u64(n));
                self.set_pc(pc + 1);
            }
            opcode::ARGDATACOPY => self.data_copy(pc, true)?,
            opcode::CSELECT => {
                let c = self.pop();
                let a = self.pop();
                let b = self.pop();
                self.push(U256::cselect(c, a, b));
                self.set_pc(pc + 1);
            }
            opcode::TRAP => {
                let reason = self.code[pc as usize + 1];
                trap_at!(self, TrapKind::User(reason), pc);
            }
            opcode::ADD => self.word_op(pc, U256::wrapping_add),
            opcode::SUB => self.word_op(pc, U256::wrapping_sub),
            opcode::MUL => self.word_op(pc, U256::wrapping_mul),
            opcode::MULHI => self.word_op(pc, U256::mul_hi),
            opcode::DIV => self.word_op(pc, |a, b| {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).0
                }
            }),
            opcode::MOD => self.word_op(pc, |a, b| {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).1
                }
            }),
            opcode::SDIV => self.word_op(pc, U256::sdiv),
            opcode::SMOD => self.word_op(pc, U256::smod),
            opcode::ADDMOD | opcode::MULMOD => {
                let a = self.pop();
                let b = self.pop();
                let n = self.pop();
                self.push(if op == opcode::ADDMOD {
                    a.addmod(b, n)
                } else {
                    a.mulmod(b, n)
                });
                self.set_pc(pc + 1);
            }
            opcode::EXP => {
                let base = self.pop();
                let exp = self.pop();
                self.charge_dynamic(pc, gas::G_EXP_BYTE * gas::exp_byte_len(exp))?;
                self.push(base.wrapping_pow(exp));
                self.set_pc(pc + 1);
            }
            opcode::LT => self.bool_op(pc, |a, b| a < b),
            opcode::GT => self.bool_op(pc, |a, b| a > b),
            opcode::SLT => self.bool_op(pc, |a, b| a.slt(b)),
            opcode::SGT => self.bool_op(pc, |a, b| b.slt(a)),
            opcode::EQ => self.bool_op(pc, |a, b| a == b),
            opcode::AND => self.word_op(pc, |a, b| a & b),
            opcode::OR => self.word_op(pc, |a, b| a | b),
            opcode::XOR => self.word_op(pc, |a, b| a ^ b),
            opcode::ISZERO => self.unary_op(pc, |a| U256::from_u64(a.is_zero() as u64)),
            opcode::NOT => self.unary_op(pc, |a| !a),
            opcode::SHL => self.word_op(pc, |shift, value| match shift.as_u64() {
                Some(s) if s < 256 => value.shift_left(s as u32),
                _ => U256::ZERO,
            }),
            opcode::SHR => self.word_op(pc, |shift, value| match shift.as_u64() {
                Some(s) if s < 256 => value.shift_right(s as u32),
                _ => U256::ZERO,
            }),
            opcode::SAR => self.word_op(pc, |shift, value| match shift.as_u64() {
                Some(s) if s < 256 => value.sar(s as u32),
                _ if value.is_neg() => U256::MAX,
                _ => U256::ZERO,
            }),
            opcode::ROL => self.word_op(pc, |shift, value| value.rotl((shift.0[0] & 0xFF) as u32)),
            opcode::ROR => self.word_op(pc, |shift, value| value.rotr((shift.0[0] & 0xFF) as u32)),
            opcode::MLOAD => {
                let offset = self.pop();
                let off = self.touch(offset, 32, pc)?;
                self.mem_read(off, 32);
                let v = self.read_word(off);
                self.push(v);
                self.set_pc(pc + 1);
            }
            opcode::MSTORE => {
                let offset = self.pop();
                let value = self.pop();
                let off = self.touch(offset, 32, pc)?;
                self.mem_write(off, 32);
                self.write_word(off, value);
                self.set_pc(pc + 1);
            }
            opcode::MSTORE8 => {
                let offset = self.pop();
                let value = self.pop();
                let off = self.touch(offset, 1, pc)?;
                self.mem_write(off, 1);
                let fi = self.top();
                self.frames[fi].mem[off] = (value.0[0] & 0xFF) as u8;
                self.set_pc(pc + 1);
            }
            opcode::MLOAD8 => {
                let offset = self.pop();
                let off = self.touch(offset, 1, pc)?;
                self.mem_read(off, 1);
                let b = self.frames[self.top()].mem[off];
                self.push(U256::from_u64(b as u64));
                self.set_pc(pc + 1);
            }
            opcode::MEXPAND => {
                let size = self.pop();
                if size.is_zero() {
                    self.set_pc(pc + 1);
                } else {
                    let len = self.size_u64(size, pc)?;
                    let fi = self.top();
                    let (new_size, mem_gas) = self.plan_mem(fi, len, pc)?;
                    self.charge_dynamic(pc, mem_gas)?;
                    self.commit_mem(fi, new_size);
                    self.set_pc(pc + 1);
                }
            }
            opcode::MCOPY => {
                let dst = self.pop();
                let src = self.pop();
                let len = self.pop();
                if len.is_zero() {
                    self.set_pc(pc + 1);
                } else {
                    let len64 = self.size_u64(len, pc)?;
                    let src_end = self.end_offset(src, len64, pc)?;
                    let dst_end = self.end_offset(dst, len64, pc)?;
                    let fi = self.top();
                    let (new_size, mem_gas) = self.plan_mem(fi, src_end.max(dst_end), pc)?;
                    self.charge_dynamic(pc, gas::copy_gas(len64) + mem_gas)?;
                    self.commit_mem(fi, new_size);
                    let s = src.as_u64().unwrap() as usize;
                    let d = dst.as_u64().unwrap() as usize;
                    self.mem_read(s, len64);
                    self.mem_write(d, len64);
                    let n = len64 as usize;
                    self.frames[fi].mem.copy_within(s..s + n, d);
                    self.set_pc(pc + 1);
                }
            }
            opcode::XOP => self.precompile(pc, info.gas)?,
            _ => trap_at!(self, TrapKind::InvalidOpcode, pc),
        }
        Ok(())
    }

    /// `XOP op mode`: pops `dst` (if the op has an output) and the input
    /// offsets, expands memory over every operand's slots as `MCOPY` does,
    /// then reads the inputs and writes the result and status. The op's
    /// static `gas` is already charged; any dynamic part, from the public
    /// descriptor, follows the reads.
    fn precompile(&mut self, pc: u32, gas: u64) -> Result<(), Outcome> {
        let (op, mode) = (self.code[pc as usize + 1], self.code[pc as usize + 2]);
        let layout = precompile::operands(op, mode).expect("verified precompile");
        let dst = (layout.output > 0 && !layout.in_place).then(|| self.pop());
        let mut offsets = [U256::ZERO; precompile::MAX_OPERANDS];
        let k = layout.inputs.len();
        let mut n = 1;
        for (i, o) in offsets[..k].iter_mut().enumerate() {
            if layout.terms && i == k - 1 {
                n = precompile::terms(self.pop());
            }
            *o = self.pop();
        }
        // An out-of-range term count reads no scalars or points: status 0.
        let slots = layout.slots(n);
        let operands = || offsets.iter().zip(slots).take(k).filter(|(_, s)| *s > 0);
        let mut end = 0;
        if let Some(dst) = dst {
            end = self.end_offset(dst, 32 * layout.output as u64, pc)?;
        }
        for (&offset, slots) in operands() {
            end = end.max(self.end_offset(offset, 32 * slots as u64, pc)?);
        }
        let fi = self.top();
        let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
        self.charge_dynamic(pc, mem_gas)?;
        self.commit_mem(fi, new_size);
        let total = slots.iter().sum();
        let mut fixed = [U256::ZERO; precompile::MAX_INPUT_SLOTS];
        let mut large = Vec::new();
        let inputs = if total <= fixed.len() {
            &mut fixed[..total]
        } else {
            large.resize(total, U256::ZERO);
            &mut large[..]
        };
        let mut w = 0;
        for (&offset, slots) in operands() {
            let off = offset.as_u64().unwrap() as usize;
            for i in 0..slots {
                inputs[w] = self.read_word(off + 32 * i);
                w += 1;
            }
        }
        self.obs.event(Event::Precompile {
            pc,
            op,
            mode,
            gas,
            digest: precompile::digest(op, n, inputs),
        });
        for (&offset, slots) in operands() {
            self.mem_read(offset.as_u64().unwrap() as usize, 32 * slots as u64);
        }
        self.charge_dynamic(pc, precompile::dynamic_gas(op, mode, n, inputs))?;
        if layout.in_place {
            let state = precompile::run_hash(op, inputs);
            let d = offsets[0].as_u64().unwrap() as usize;
            self.mem_write(d, 32 * layout.output as u64);
            for (i, &word) in state.iter().enumerate() {
                self.write_word(d + 32 * i, word);
            }
            self.set_pc(pc + 3);
            return Ok(());
        }
        let (result, ok) = precompile::run_op(op, mode, inputs);
        if let Some(dst) = dst {
            let d = dst.as_u64().unwrap() as usize;
            self.mem_write(d, 32 * layout.output as u64);
            for (i, &word) in result.iter().take(layout.output).enumerate() {
                self.write_word(d + 32 * i, word);
            }
        }
        self.push(U256::from_u64(ok.into()));
        self.set_pc(pc + 3);
        Ok(())
    }

    /// `RETURNDATACOPY`, or `ARGDATACOPY` when `args`: pops `dest`, `src` and
    /// `len` and copies `len` bytes of the return data or argument buffer from
    /// `src` to memory at `dest`.
    fn data_copy(&mut self, pc: u32, args: bool) -> Result<(), Outcome> {
        let dest = self.pop();
        let src = self.pop();
        let len = self.pop();
        if len.is_zero() {
            self.set_pc(pc + 1);
            return Ok(());
        }
        // The exact `src + len` bound precedes destination checks.
        let fi = self.top();
        let (available, oob) = match args {
            false => (&self.frames[fi].returndata, TrapKind::ReturndataOutOfBounds),
            true => (&self.frames[fi].argdata, TrapKind::ArgdataOutOfBounds),
        };
        let src_end_word = match exact_add(src, len) {
            Some(end) if end <= U256::from_u64(available.len() as u64) => end,
            _ => trap_at!(self, oob, pc),
        };
        let s = src.as_u64().unwrap() as usize;
        let src_end = src_end_word.as_u64().unwrap() as usize;
        let len64 = self.size_u64(len, pc)?;
        let end = self.end_offset(dest, len64, pc)?;
        let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
        self.charge_dynamic(pc, gas::copy_gas(len64) + mem_gas)?;
        self.commit_mem(fi, new_size);
        let d = dest.as_u64().unwrap() as usize;
        self.mem_write(d, len64);
        let frame = &mut self.frames[fi];
        let data = match args {
            false => &frame.returndata,
            true => &frame.argdata,
        };
        frame.mem[d..d + len64 as usize].copy_from_slice(&data[s..src_end]);
        self.set_pc(pc + 1);
        Ok(())
    }

    /// Pops nothing: reads the `CALL`/`RET` buffer operands `len` (top) and
    /// `offset`, checks them against the profile and plans the current frame's
    /// growth over them. `None` for an empty buffer, whose offset is unused.
    fn plan_buffer(&self, pc: u32) -> Result<Option<Buffer>, Outcome> {
        let len = self.size_u64(self.peek(0), pc)?;
        if len == 0 {
            return Ok(None);
        }
        let end = self.end_offset(self.peek(1), len, pc)?;
        let (mem, mem_gas) = self.plan_mem(self.top(), end, pc)?;
        Ok(Some(Buffer {
            off: (end - len) as usize,
            len,
            mem,
            mem_gas,
        }))
    }

    /// Charges for, grows to and copies out a planned buffer.
    fn read_buffer(&mut self, b: &Buffer, pc: u32) -> Result<Vec<u8>, Outcome> {
        self.charge_dynamic(pc, b.mem_gas + gas::copy_gas(b.len))?;
        let fi = self.top();
        self.commit_mem(fi, b.mem);
        self.mem_read(b.off, b.len);
        Ok(self.read_mem(fi, b.off, b.len as usize))
    }

    /// The target of the jump at `pc`, if it is a `JUMPDEST` in the current
    /// function; the verifier already guarantees this.
    fn jump_target(&self, pc: u32) -> Option<u32> {
        let f = self.frames[self.top()].func;
        let entry_pc = self.funcs[f].entry_pc;
        let target = self.isa.jump_base(entry_pc).checked_add(self.imm_u32(pc))?;
        ((entry_pc..self.region_end[f]).contains(&target)
            && self.code.get(target as usize) == Some(&opcode::JUMPDEST))
        .then_some(target)
    }

    fn bool_op(&mut self, pc: u32, f: impl Fn(U256, U256) -> bool) {
        self.word_op(pc, |a, b| U256::from_u64(f(a, b) as u64));
    }

    /// Pops `a` (top) then `b`, pushes `f(a, b)`.
    fn word_op(&mut self, pc: u32, f: impl Fn(U256, U256) -> U256) {
        let a = self.pop();
        let b = self.pop();
        self.push(f(a, b));
        self.set_pc(pc + 1);
    }

    fn unary_op(&mut self, pc: u32, f: impl Fn(U256) -> U256) {
        let a = self.pop();
        self.push(f(a));
        self.set_pc(pc + 1);
    }
}

impl VerifiedArtifact {
    /// Executes `entry` with `args` under `profile`.
    ///
    /// The artifact must have been verified against a stack limit no larger
    /// than the profile's; otherwise execution is refused.
    pub fn execute(
        &self,
        entry: usize,
        args: &[U256],
        profile: &Profile,
    ) -> Result<Outcome, HostError> {
        self.execute_observed(entry, args, profile, &mut NoObserver)
    }

    /// [`VerifiedArtifact::execute`], reporting every [`Event`] to `observer`.
    /// The outcome, including `gas_used`, is identical to an unobserved run.
    pub fn execute_observed<O: Observer + ?Sized>(
        &self,
        entry: usize,
        args: &[U256],
        profile: &Profile,
        observer: &mut O,
    ) -> Result<Outcome, HostError> {
        if entry >= self.funcs().len() {
            return Err(HostError::EntryOutOfRange(entry));
        }
        let f = &self.funcs()[entry];
        if args.len() != f.nargs as usize {
            return Err(HostError::WrongArgumentCount {
                expected: f.nargs as usize,
                got: args.len(),
            });
        }
        if f.fflags != 0 {
            return Err(HostError::EntryUsesBuffer {
                entry,
                fflags: f.fflags,
            });
        }
        if profile.stack_words_per_frame < self.profile_stack_limit() {
            return Err(HostError::ProfileStackTooSmall {
                profile: profile.stack_words_per_frame,
                verified: self.profile_stack_limit(),
            });
        }
        if profile.gas_schedule_id != self.gas_schedule_id() {
            return Err(HostError::GasScheduleMismatch {
                artifact: self.gas_schedule_id(),
                profile: profile.gas_schedule_id,
            });
        }
        profile.validate().map_err(HostError::InvalidProfile)?;

        let mut m = Machine {
            code: self.code(),
            funcs: self.funcs(),
            region_end: self.region_ends(),
            imports: self.import_lists(),
            isa: self.isa(),
            profile,
            frames: vec![Frame::new(entry, f.entry_pc, args.to_vec(), Vec::new())],
            remaining: profile.gas_limit,
            obs: observer,
        };
        if m.live_mem() > profile.memory_bytes {
            return Ok(Outcome::Trap {
                kind: TrapKind::MemoryLimit,
                pc: f.entry_pc,
                gas_used: 0,
            });
        }
        Ok(m.run())
    }

    /// Executes after the host admission check; a refusal never starts.
    pub fn execute_admitted(
        &self,
        entry: usize,
        args: &[U256],
        profile: &Profile,
        available_bytes: u64,
    ) -> Result<Outcome, HostError> {
        profile
            .admit(available_bytes)
            .map_err(HostError::Admission)?;
        self.execute(entry, args, profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm::Program;
    use crate::opcode;

    fn machine<'a>(
        code: &'a [u8],
        funcs: &'a [FuncMeta],
        region_end: &'a [u32],
        profile: &'a Profile,
        pc: u32,
    ) -> Machine<'a, NoObserver> {
        Machine {
            code,
            funcs,
            region_end,
            imports: &[],
            isa: Isa::V1,
            profile,
            frames: vec![Frame::new(0, pc, Vec::new(), Vec::new())],
            remaining: profile.gas_limit,
            obs: NoObserver,
        }
    }

    /// Verified code cannot reach these traps; the runtime still checks.
    #[test]
    fn defensive_stack_overflow() {
        let big = Profile::researcher(1_000_000);
        let mut p = Program::new();
        let f = p.func(0, 0);
        f.push_u64(1);
        f.push_u64(2);
        f.op(opcode::STOP);
        let art = p.build(&big, Some(0)).unwrap();

        let mut small = Profile::default_profile();
        small.stack_words_per_frame = 1;
        let mut m = machine(art.code(), art.funcs(), art.region_ends(), &small, 0);
        match m.run() {
            Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::StackOverflow),
            other => panic!("{other}"),
        }
    }

    #[test]
    fn defensive_call_target_and_return() {
        let profile = Profile::default_profile();
        // CALL to index 0 in a one-function table is valid; index 1 is not.
        let mut p = Program::new();
        let f = p.func(0, 0);
        f.call(0);
        f.op(opcode::STOP);
        let art = p.build(&profile, Some(0)).unwrap();

        // Overwrite the CALL index with an out-of-range value.
        let mut code = art.code().to_vec();
        code[1..5].copy_from_slice(&1u32.to_be_bytes());
        let funcs = art.funcs().to_vec();
        let mut m = machine(&code, &funcs, art.region_ends(), &profile, 0);
        match m.run() {
            Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::InvalidCallTarget),
            other => panic!("{other}"),
        }

        // RET with the wrong stack height.
        let mut p = Program::new();
        let f = p.func(0, 1);
        f.push_u64(1);
        f.op(opcode::RET);
        let art = p.build(&profile, None).unwrap();
        let funcs = art.funcs().to_vec();
        let mut m = machine(art.code(), &funcs, art.region_ends(), &profile, 0);
        m.frames[0].stack.clear();
        m.frames[0].pc = 2;
        match m.run() {
            Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::InvalidReturn),
            other => panic!("{other}"),
        }
    }

    #[test]
    fn defensive_invalid_opcode_and_jump() {
        let profile = Profile::default_profile();
        let funcs = [FuncMeta {
            entry_pc: 0,
            nargs: 0,
            nrets: 0,
            declared_max_stack: 0,
            fflags: 0,
        }];
        let region_end = [1u32];
        // 0x5A (reserved GAS) must trap if it ever executes.
        let code = [0x5Au8];
        let mut m = machine(&code, &funcs, &region_end, &profile, 0);
        match m.run() {
            Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::InvalidOpcode),
            other => panic!("{other}"),
        }

        // A jump to a non-JUMPDEST target.
        let mut code = vec![opcode::JUMP];
        code.extend_from_slice(&2u32.to_be_bytes());
        code.push(opcode::STOP);
        let region_end = [5u32];
        let mut m = machine(&code, &funcs, &region_end, &profile, 0);
        match m.run() {
            Outcome::Trap { kind, .. } => assert_eq!(kind, TrapKind::InvalidJump),
            other => panic!("{other}"),
        }
    }
}
