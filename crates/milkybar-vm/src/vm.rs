//! The interpreter for verified `vm-isa-1` artifacts, spec §2, §4 and §5.
//!
//! Sticky failure (trap, limit exhaustion, out of gas) aborts the whole
//! invocation immediately: no caller continuation, no status word, no
//! returndata. Only an executing `REVERT` produces a normal rejection.

use std::fmt;

use crate::gas::{self, memexp};
use crate::opcode::{self, base_gas, insn_len};
use crate::outcome::{Outcome, TrapKind};
use crate::profile::{AdmissionError, FRAME_OVERHEAD_BYTES, Profile, ProfileError};
use crate::u256::U256;
use crate::verifier::{FuncMeta, VerifiedArtifact};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    EntryOutOfRange(usize),
    WrongArgumentCount { expected: usize, got: usize },
    ProfileStackTooSmall { profile: u64, verified: u64 },
    GasScheduleMismatch { artifact: u32, profile: u32 },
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
}

fn frame_total(f: &Frame) -> u64 {
    FRAME_OVERHEAD_BYTES
        + 32 * f.stack.len() as u64
        + f.mem.len() as u64
        + f.returndata.len() as u64
}

/// Exact 256-bit addition: `None` on overflow, never wrapping.
fn exact_add(a: U256, b: U256) -> Option<U256> {
    let sum = a.wrapping_add(b);
    if sum < a { None } else { Some(sum) }
}

struct Machine<'a> {
    code: &'a [u8],
    funcs: &'a [FuncMeta],
    region_end: &'a [u32],
    profile: &'a Profile,
    frames: Vec<Frame>,
    remaining: u64,
}

macro_rules! trap_at {
    ($self:ident, $kind:expr, $pc:expr) => {
        return Err($self.trap_out($kind, $pc))
    };
}

impl<'a> Machine<'a> {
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
        let len = match insn_len(op) {
            Some(len) => len,
            None => trap_at!(self, TrapKind::InvalidOpcode, pc),
        };
        if pc as usize + len > self.code.len() {
            trap_at!(self, TrapKind::InvalidOpcode, pc);
        }

        // Step 0: defensive stack-height precondition.
        if let Some(needed) = opcode::min_height(op)
            && self.height() < needed
        {
            trap_at!(self, TrapKind::StackUnderflow, pc);
        }

        // Step 1: base gas.
        let base = base_gas(op);
        self.charge(base)?;

        // Steps 2-5.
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
                let target = self.imm_u32(pc);
                if !self.jump_valid(target) {
                    trap_at!(self, TrapKind::InvalidJump, pc);
                }
                self.set_pc(target);
            }
            opcode::JUMPI => {
                let cond = self.pop();
                let target = self.imm_u32(pc);
                if cond.is_zero() {
                    self.set_pc(pc + 5);
                } else {
                    if !self.jump_valid(target) {
                        trap_at!(self, TrapKind::InvalidJump, pc);
                    }
                    self.set_pc(target);
                }
            }
            opcode::CALL => {
                let index = self.imm_u32(pc) as usize;
                if index >= self.funcs.len() {
                    trap_at!(self, TrapKind::InvalidCallTarget, pc);
                }
                let callee = &self.funcs[index];
                let nargs = callee.nargs as u64;
                let nrets = callee.nrets as u64;
                if (self.frames.len() as u64) + 1 > self.profile.call_depth {
                    trap_at!(self, TrapKind::CallDepth, pc);
                }
                let h = self.height();
                if h < nargs {
                    trap_at!(self, TrapKind::StackUnderflow, pc);
                }
                let h_after = h - nargs + nrets + 1;
                if h_after > self.profile.stack_words_per_frame {
                    trap_at!(self, TrapKind::StackOverflow, pc);
                }
                // Two total-live-memory conditions belong to step 2: the state
                // during the call (caller returndata cleared, argument words
                // moved into the new frame, frame overhead added) and the
                // caller state after a normal return (status word and return
                // values pushed, callee frame gone). A terminal callee never
                // reaches the check in RET, so both are enforced here.
                let fi = self.top();
                let cap = self.profile.memory_bytes as i128;
                let caller_rd = self.frames[fi].returndata.len() as i128;
                let live_now = self.live_mem() as i128;
                let live_during = live_now - caller_rd + FRAME_OVERHEAD_BYTES as i128;
                if live_during > cap {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                let live_after_return = live_now - caller_rd + 32 * (h_after as i128 - h as i128);
                if live_after_return > cap {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                let fi = self.top();
                let split = self.frames[fi].stack.len() - nargs as usize;
                let args = self.frames[fi].stack.split_off(split);
                self.frames[fi].returndata.clear();
                self.frames[fi].pc = pc + 5;
                let entry_pc = callee.entry_pc;
                self.frames.push(Frame {
                    func: index,
                    pc: entry_pc,
                    stack: args,
                    mem: Vec::new(),
                    returndata: Vec::new(),
                });
            }
            opcode::RET => {
                let fi = self.top();
                let nrets = self.funcs[self.frames[fi].func].nrets as u64;
                if self.height() != nrets {
                    trap_at!(self, TrapKind::InvalidReturn, pc);
                }
                if fi == 0 {
                    return Err(Outcome::Success {
                        output: Vec::new(),
                        gas_used: self.gas_used(),
                    });
                }
                let rets = self.frames[fi].stack.clone();
                let callee_total = frame_total(&self.frames[fi]);
                let caller = fi - 1;
                let h_after = self.frames[caller].stack.len() as u64 + nrets + 1;
                if h_after > self.profile.stack_words_per_frame {
                    trap_at!(self, TrapKind::StackOverflow, pc);
                }
                let live_after = self.live_mem() - callee_total + 32 * (nrets + 1);
                if live_after > self.profile.memory_bytes {
                    trap_at!(self, TrapKind::MemoryLimit, pc);
                }
                self.frames.pop();
                for w in rets {
                    self.push(w);
                }
                self.push(U256::ONE);
                self.frames[caller].returndata.clear();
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
                self.charge(mem_gas + gas::copy_gas(len))?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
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
                let nested = fi > 0;
                let nrets = self.funcs[self.frames[fi].func].nrets as u64;
                let caller = fi.saturating_sub(1);
                // Step 2: every stack and total-live-memory condition is
                // decided before any dynamic gas is charged, so a step-2 trap
                // keeps only the base gas already charged.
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
                        self.charge(mem_gas + gas::copy_gas(output_len))?;
                        self.commit_mem(fi, new_size);
                        let off = offset.as_u64().unwrap() as usize;
                        self.read_mem(fi, off, output_len as usize)
                    }
                };
                if !nested {
                    return Err(Outcome::Revert {
                        output,
                        gas_used: self.gas_used(),
                    });
                }
                self.frames.pop();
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
            opcode::RETURNDATACOPY => {
                let dest = self.pop();
                let src = self.pop();
                let len = self.pop();
                if len.is_zero() {
                    self.set_pc(pc + 1);
                } else {
                    // Step 2(c) precedence: the exact 256-bit `src + len`
                    // source-bounds check comes before any destination size or
                    // memory-cap decision.
                    let fi = self.top();
                    let rd_len = self.frames[fi].returndata.len() as u64;
                    let src_end_word = match exact_add(src, len) {
                        Some(end) if end <= U256::from_u64(rd_len) => end,
                        _ => trap_at!(self, TrapKind::ReturndataOutOfBounds, pc),
                    };
                    let s = src.as_u64().unwrap();
                    let src_end = src_end_word.as_u64().unwrap();
                    let len64 = self.size_u64(len, pc)?;
                    let end = self.end_offset(dest, len64, pc)?;
                    let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                    self.charge(gas::copy_gas(len64) + mem_gas)?;
                    self.commit_mem(fi, new_size);
                    let d = dest.as_u64().unwrap() as usize;
                    let bytes = self.frames[fi].returndata[s as usize..src_end as usize].to_vec();
                    self.frames[fi].mem[d..d + len64 as usize].copy_from_slice(&bytes);
                    self.set_pc(pc + 1);
                }
            }
            opcode::TRAP => {
                let reason = self.code[pc as usize + 1];
                trap_at!(self, TrapKind::User(reason), pc);
            }
            opcode::ADD => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.wrapping_add(b));
                self.set_pc(pc + 1);
            }
            opcode::SUB => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.wrapping_sub(b));
                self.set_pc(pc + 1);
            }
            opcode::MUL => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.wrapping_mul(b));
                self.set_pc(pc + 1);
            }
            opcode::MULHI => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.mul_hi(b));
                self.set_pc(pc + 1);
            }
            opcode::DIV => {
                let a = self.pop();
                let b = self.pop();
                self.push(if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).0
                });
                self.set_pc(pc + 1);
            }
            opcode::MOD => {
                let a = self.pop();
                let b = self.pop();
                self.push(if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).1
                });
                self.set_pc(pc + 1);
            }
            opcode::SDIV => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.sdiv(b));
                self.set_pc(pc + 1);
            }
            opcode::SMOD => {
                let a = self.pop();
                let b = self.pop();
                self.push(a.smod(b));
                self.set_pc(pc + 1);
            }
            opcode::ADDMOD => {
                let a = self.pop();
                let b = self.pop();
                let n = self.pop();
                self.push(a.addmod(b, n));
                self.set_pc(pc + 1);
            }
            opcode::MULMOD => {
                let a = self.pop();
                let b = self.pop();
                let n = self.pop();
                self.push(a.mulmod(b, n));
                self.set_pc(pc + 1);
            }
            opcode::EXP => {
                let base = self.pop();
                let exp = self.pop();
                self.charge(gas::G_EXP_BYTE * gas::exp_byte_len(exp))?;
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
            opcode::ISZERO => {
                let a = self.pop();
                self.push(U256::from_u64(a.is_zero() as u64));
                self.set_pc(pc + 1);
            }
            opcode::NOT => {
                let a = self.pop();
                self.push(!a);
                self.set_pc(pc + 1);
            }
            opcode::SHL => {
                let shift = self.pop();
                let value = self.pop();
                self.push(match shift.as_u64() {
                    Some(s) if s < 256 => value.shift_left(s as u32),
                    _ => U256::ZERO,
                });
                self.set_pc(pc + 1);
            }
            opcode::SHR => {
                let shift = self.pop();
                let value = self.pop();
                self.push(match shift.as_u64() {
                    Some(s) if s < 256 => value.shift_right(s as u32),
                    _ => U256::ZERO,
                });
                self.set_pc(pc + 1);
            }
            opcode::SAR => {
                let shift = self.pop();
                let value = self.pop();
                self.push(match shift.as_u64() {
                    Some(s) if s < 256 => value.sar(s as u32),
                    _ => {
                        if value.is_neg() {
                            U256::MAX
                        } else {
                            U256::ZERO
                        }
                    }
                });
                self.set_pc(pc + 1);
            }
            opcode::ROL => {
                let shift = self.pop();
                let value = self.pop();
                let r = (shift.0[0] & 0xFF) as u32;
                self.push(value.rotl(r));
                self.set_pc(pc + 1);
            }
            opcode::ROR => {
                let shift = self.pop();
                let value = self.pop();
                let r = (shift.0[0] & 0xFF) as u32;
                self.push(value.rotr(r));
                self.set_pc(pc + 1);
            }
            opcode::MLOAD => {
                let offset = self.pop();
                let end = self.end_offset(offset, 32, pc)?;
                let fi = self.top();
                let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                self.charge(mem_gas)?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
                let v = self.read_word(off);
                self.push(v);
                self.set_pc(pc + 1);
            }
            opcode::MSTORE => {
                let offset = self.pop();
                let value = self.pop();
                let end = self.end_offset(offset, 32, pc)?;
                let fi = self.top();
                let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                self.charge(mem_gas)?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
                self.write_word(off, value);
                self.set_pc(pc + 1);
            }
            opcode::MSTORE8 => {
                let offset = self.pop();
                let value = self.pop();
                let end = self.end_offset(offset, 1, pc)?;
                let fi = self.top();
                let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                self.charge(mem_gas)?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
                self.frames[fi].mem[off] = (value.0[0] & 0xFF) as u8;
                self.set_pc(pc + 1);
            }
            opcode::MLOAD8 => {
                let offset = self.pop();
                let end = self.end_offset(offset, 1, pc)?;
                let fi = self.top();
                let (new_size, mem_gas) = self.plan_mem(fi, end, pc)?;
                self.charge(mem_gas)?;
                self.commit_mem(fi, new_size);
                let off = offset.as_u64().unwrap() as usize;
                let b = self.frames[fi].mem[off];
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
                    self.charge(mem_gas)?;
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
                    self.charge(gas::copy_gas(len64) + mem_gas)?;
                    self.commit_mem(fi, new_size);
                    let s = src.as_u64().unwrap() as usize;
                    let d = dst.as_u64().unwrap() as usize;
                    let n = len64 as usize;
                    self.frames[fi].mem.copy_within(s..s + n, d);
                    self.set_pc(pc + 1);
                }
            }
            _ => trap_at!(self, TrapKind::InvalidOpcode, pc),
        }
        Ok(())
    }

    fn jump_valid(&self, target: u32) -> bool {
        let fi = self.top();
        let f = self.frames[fi].func;
        target < self.code.len() as u32
            && target >= self.funcs[f].entry_pc
            && target < self.region_end[f]
            && self.code[target as usize] == opcode::JUMPDEST
    }

    fn bool_op<F: Fn(U256, U256) -> bool>(&mut self, pc: u32, f: F) {
        let a = self.pop();
        let b = self.pop();
        self.push(U256::from_u64(f(a, b) as u64));
        self.set_pc(pc + 1);
    }

    fn word_op<F: Fn(U256, U256) -> U256>(&mut self, pc: u32, f: F) {
        let a = self.pop();
        let b = self.pop();
        self.push(f(a, b));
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
            profile,
            frames: vec![Frame {
                func: entry,
                pc: f.entry_pc,
                stack: args.to_vec(),
                mem: Vec::new(),
                returndata: Vec::new(),
            }],
            remaining: profile.gas_limit,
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

    /// Executes after the in-memory admission check (spec §6.5). A refused
    /// admission never starts execution and is `UNKNOWN`.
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
    ) -> Machine<'a> {
        Machine {
            code,
            funcs,
            region_end,
            profile,
            frames: vec![Frame {
                func: 0,
                pc,
                stack: Vec::new(),
                mem: Vec::new(),
                returndata: Vec::new(),
            }],
            remaining: profile.gas_limit,
        }
    }

    /// Verified bytecode cannot violate these, but the runtime must still
    /// trap defensively if a verifier bug or a malformed machine state
    /// reaches it (spec §7.6 item 16).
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
