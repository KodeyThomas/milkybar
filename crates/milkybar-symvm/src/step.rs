//! The per-opcode rules: one exhaustive `match` on [`Op`], [`XopOp`] and [`Isa`], with no
//! wildcard arm, so a new opcode fails to compile here (README, section 4.9). Every table comes
//! from `milkybar-vm`: lengths, static gas and stack effects from [`Isa::info`] and
//! [`precompile::info`], memory and copy gas from [`gas`], operand layouts from
//! [`precompile::operands`], and precompile results from [`precompile::run_op`] and
//! [`precompile::run_hash`]. Limit checks, gas charges and observer events happen in the same
//! order as `VerifiedArtifact::execute`, so the outcome and the event trace are equal.

use milkybar_vm::gas::{self, memexp};
use milkybar_vm::opcode::{Isa, Op};
use milkybar_vm::precompile::{self, XopOp};
use milkybar_vm::profile::FRAME_OVERHEAD_BYTES;
use milkybar_vm::{Event, FuncMeta, Observer, Outcome, Profile, RevertOrigin, TrapKind, U256};

pub(crate) struct Frame {
    pub(crate) func: usize,
    /// The next instruction: in a caller frame, the return address.
    pub(crate) pc: u32,
    pub(crate) stack: Vec<U256>,
    pub(crate) mem: Vec<u8>,
    pub(crate) returndata: Vec<u8>,
    /// The argument buffer of a `MARGS` call.
    pub(crate) argdata: Vec<u8>,
}

impl Frame {
    pub(crate) fn new(func: usize, pc: u32, stack: Vec<U256>) -> Frame {
        Frame {
            func,
            pc,
            stack,
            mem: Vec::new(),
            returndata: Vec::new(),
            argdata: Vec::new(),
        }
    }

    /// Bytes this frame holds against the profile's memory bound.
    fn bytes(&self) -> u64 {
        FRAME_OVERHEAD_BYTES
            + 32 * self.stack.len() as u64
            + self.mem.len() as u64
            + self.returndata.len() as u64
            + self.argdata.len() as u64
    }
}

/// Why the loop stopped: a final outcome. Every rule returns `Err(outcome)` to stop.
type Step = Result<(), Outcome>;

/// Sees every instruction around its rule: `before` once its gas is charged and `pc` has moved
/// past it, `after` unless it stopped the run. The tags of M8 (`lift.rs`) are one; `()` is the
/// concrete loop, monomorphised away.
pub(crate) trait Hook {
    fn before(&mut self, op: Op, pc: u32, frames: &[Frame]);
    fn after(&mut self, op: Op, pc: u32, frames: &[Frame]);
}

impl Hook for () {
    fn before(&mut self, _: Op, _: u32, _: &[Frame]) {}
    fn after(&mut self, _: Op, _: u32, _: &[Frame]) {}
}

pub(crate) struct Machine<'a, O, H = ()> {
    pub(crate) code: &'a [u8],
    pub(crate) funcs: &'a [FuncMeta],
    /// Exclusive end of each function's region.
    pub(crate) region_end: Vec<u32>,
    /// Each function's import list (empty in `vm-isa-1`).
    pub(crate) imports: Vec<&'a [u32]>,
    pub(crate) isa: Isa,
    pub(crate) profile: &'a Profile,
    pub(crate) frames: Vec<Frame>,
    pub(crate) remaining: u64,
    pub(crate) obs: O,
    pub(crate) hook: H,
}

impl<O: Observer, H: Hook> Machine<'_, O, H> {
    pub(crate) fn live_mem(&self) -> u64 {
        self.frames.iter().map(Frame::bytes).sum()
    }

    fn gas_used(&self) -> u64 {
        self.profile.gas_limit - self.remaining
    }

    fn trap(&self, kind: TrapKind, pc: u32) -> Outcome {
        Outcome::Trap {
            kind,
            pc,
            gas_used: self.gas_used(),
        }
    }

    fn success(&self, output: Vec<u8>) -> Outcome {
        Outcome::Success {
            output,
            gas_used: self.gas_used(),
        }
    }

    /// `Err(trap)` when `bad`.
    fn check(&self, bad: bool, kind: TrapKind, pc: u32) -> Step {
        if bad {
            Err(self.trap(kind, pc))
        } else {
            Ok(())
        }
    }

    fn charge(&mut self, cost: u64) -> Step {
        if self.remaining < cost {
            return Err(Outcome::OutOfGas {
                gas_used: self.profile.gas_limit,
            });
        }
        self.remaining -= cost;
        Ok(())
    }

    /// Gas beyond the static price, reported before it is charged.
    fn charge_dynamic(&mut self, pc: u32, amount: u64) -> Step {
        if amount > 0 {
            self.obs.event(Event::DynamicGas { pc, amount });
        }
        self.charge(amount)
    }

    fn depth(&self) -> usize {
        self.frames.len() - 1
    }

    fn frame(&mut self) -> &mut Frame {
        self.frames.last_mut().expect("a live frame")
    }

    fn mem_event(&mut self, write: bool, offset: usize, len: u64) {
        let (frame_depth, offset) = (self.depth(), offset as u64);
        self.obs.event(match write {
            false => Event::MemRead {
                frame_depth,
                offset,
                len,
            },
            true => Event::MemWrite {
                frame_depth,
                offset,
                len,
            },
        });
    }

    fn height(&self) -> u64 {
        self.frames[self.depth()].stack.len() as u64
    }

    fn pop(&mut self) -> U256 {
        self.frame().stack.pop().expect("verified stack height")
    }

    fn push(&mut self, word: U256) {
        self.frame().stack.push(word);
    }

    /// Room for `count` more words in the frame and in live memory.
    fn ensure_push(&self, count: u64, pc: u32) -> Step {
        let p = self.profile;
        self.check(
            self.height() + count > p.stack_words_per_frame,
            TrapKind::StackOverflow,
            pc,
        )?;
        self.check(
            self.live_mem() + 32 * count > p.memory_bytes,
            TrapKind::MemoryLimit,
            pc,
        )
    }

    /// `offset + len` exactly, within the profile's memory bound.
    fn end_offset(&self, offset: U256, len: u64, pc: u32) -> Result<u64, Outcome> {
        let cap = self.profile.memory_bytes;
        offset
            .as_u64()
            .filter(|&o| o <= cap)
            .and_then(|o| o.checked_add(len))
            .filter(|&end| end <= cap)
            .ok_or_else(|| self.trap(TrapKind::MemoryLimit, pc))
    }

    /// A size operand within the profile's memory bound.
    fn size(&self, v: U256, pc: u32) -> Result<u64, Outcome> {
        v.as_u64()
            .filter(|&n| n <= self.profile.memory_bytes)
            .ok_or_else(|| self.trap(TrapKind::MemoryLimit, pc))
    }

    /// The top frame's memory size to cover `end` bytes, and its expansion gas; commits nothing.
    fn plan_mem(&self, end: u64, pc: u32) -> Result<(u64, u64), Outcome> {
        let old = self.frames[self.depth()].mem.len() as u64;
        let new = gas::words(end)
            .checked_mul(32)
            .ok_or_else(|| self.trap(TrapKind::MemoryLimit, pc))?;
        if new <= old {
            return Ok((old, 0));
        }
        self.check(
            self.live_mem() - old + new > self.profile.memory_bytes,
            TrapKind::MemoryLimit,
            pc,
        )?;
        Ok((new, memexp(old, new)))
    }

    fn grow(&mut self, size: u64) {
        let mem = &mut self.frame().mem;
        if size as usize > mem.len() {
            mem.resize(size as usize, 0);
        }
    }

    /// Plans, charges `extra` plus the expansion gas, and grows memory to cover `end`.
    fn expand(&mut self, end: u64, extra: u64, pc: u32) -> Step {
        let (size, mem_gas) = self.plan_mem(end, pc)?;
        self.charge_dynamic(pc, mem_gas + extra)?;
        self.grow(size);
        Ok(())
    }

    /// Bounds-checks and expands over `[offset, offset + len)`; returns the byte offset.
    fn touch(&mut self, offset: U256, len: u64, pc: u32) -> Result<usize, Outcome> {
        let end = self.end_offset(offset, len, pc)?;
        self.expand(end, 0, pc)?;
        Ok(end as usize - len as usize)
    }

    fn word_at(&self, off: usize) -> U256 {
        let mem = &self.frames[self.depth()].mem;
        U256::from_be_slice(&mem[off..off + 32])
    }

    fn set_word(&mut self, off: usize, word: U256) {
        self.frame().mem[off..off + 32].copy_from_slice(&word.to_be_bytes());
    }

    fn imm_u32(&self, pc: u32) -> u32 {
        let at = pc as usize + 1;
        u32::from_be_bytes(
            self.code[at..at + 4]
                .try_into()
                .expect("verified immediate"),
        )
    }

    /// Jumps to the target of the `JUMP`/`JUMPI` at `pc`, whose immediate
    /// counts from [`Isa::jump_base`].
    fn jump(&mut self, pc: u32) -> Step {
        let f = self.frames[self.depth()].func;
        let entry_pc = self.funcs[f].entry_pc;
        let target = self
            .isa
            .jump_base(entry_pc)
            .checked_add(self.imm_u32(pc))
            .filter(|&t| {
                (entry_pc..self.region_end[f]).contains(&t)
                    && self.code.get(t as usize) == Some(&Op::JumpDest.byte())
            });
        let Some(target) = target else {
            return Err(self.trap(TrapKind::InvalidJump, pc));
        };
        self.frame().pc = target;
        Ok(())
    }

    /// Pops `a` (the top) then `b`, pushes `f(a, b)`.
    fn binary(&mut self, f: impl Fn(U256, U256) -> U256) -> Step {
        let a = self.pop();
        let b = self.pop();
        self.push(f(a, b));
        Ok(())
    }

    /// Pops `a`, `b` and `n` (from the top), pushes `f(a, b, n)`.
    fn ternary(&mut self, f: impl Fn(U256, U256, U256) -> U256) -> Step {
        let (a, b, n) = (self.pop(), self.pop(), self.pop());
        self.push(f(a, b, n));
        Ok(())
    }

    fn push_checked(&mut self, word: U256, pc: u32) -> Step {
        self.ensure_push(1, pc)?;
        self.push(word);
        Ok(())
    }

    /// Pops an offset and reads `len` bytes there: the byte offset.
    fn load(&mut self, len: u64, pc: u32) -> Result<usize, Outcome> {
        let offset = self.pop();
        let off = self.touch(offset, len, pc)?;
        self.mem_event(false, off, len);
        Ok(off)
    }

    /// Pops an offset and a value and writes `len` bytes there: the byte offset and the value.
    fn store(&mut self, len: u64, pc: u32) -> Result<(usize, U256), Outcome> {
        let (offset, value) = (self.pop(), self.pop());
        let off = self.touch(offset, len, pc)?;
        self.mem_event(true, off, len);
        Ok((off, value))
    }

    fn compare(&mut self, f: impl Fn(U256, U256) -> bool) -> Step {
        self.binary(|a, b| U256::from_u64(f(a, b).into()))
    }

    fn unary(&mut self, f: impl Fn(U256) -> U256) -> Step {
        let a = self.pop();
        self.push(f(a));
        Ok(())
    }

    /// Pops `shift` (the top) then `value`; a shift of 256 or more gives `wide(value)`.
    fn shift(&mut self, f: impl Fn(U256, u32) -> U256, wide: impl Fn(U256) -> U256) -> Step {
        self.binary(|shift, value| match shift.as_u64() {
            Some(s) if s < 256 => f(value, s as u32),
            _ => wide(value),
        })
    }

    pub(crate) fn run(&mut self) -> Outcome {
        loop {
            if let Err(outcome) = self.step() {
                return outcome;
            }
        }
    }

    /// Decodes, checks and charges the instruction at the top frame's `pc`, then applies it.
    fn step(&mut self) -> Step {
        let pc = self.frames[self.depth()].pc;
        let at = pc as usize;
        let byte = *self
            .code
            .get(at)
            .ok_or_else(|| self.trap(TrapKind::InvalidOpcode, pc))?;
        let mut info = self
            .isa
            .info(byte)
            .ok_or_else(|| self.trap(TrapKind::InvalidOpcode, pc))?;
        self.check(at + info.len > self.code.len(), TrapKind::InvalidOpcode, pc)?;
        let op = Op::decode(byte).ok_or_else(|| self.trap(TrapKind::InvalidOpcode, pc))?;
        if op == Op::Xop {
            info = precompile::info(self.code[at + 1], self.code[at + 2])
                .ok_or_else(|| self.trap(TrapKind::InvalidOpcode, pc))?;
        }
        if let Some((needs, _)) = info.stack {
            self.check(self.height() < needs, TrapKind::StackUnderflow, pc)?;
        }
        self.obs.event(Event::Step {
            func: self.frames[self.depth()].func,
            pc,
            opcode: byte,
            gas_before: self.gas_used(),
        });
        self.charge(info.gas)?;
        // Fall through by default; jumps and frame changes overwrite it.
        self.frame().pc = pc + info.len as u32;
        self.hook.before(op, pc, &self.frames);
        self.apply(op, pc)?;
        self.hook.after(op, pc, &self.frames);
        Ok(())
    }

    fn apply(&mut self, op: Op, pc: u32) -> Step {
        match op {
            Op::Stop => Err(self.success(Vec::new())),
            Op::JumpDest => Ok(()),
            Op::Pop => {
                self.pop();
                Ok(())
            }
            Op::Push0 => self.push_checked(U256::ZERO, pc),
            Op::Push(n) => {
                let at = pc as usize + 1;
                self.push_checked(U256::from_be_slice(&self.code[at..at + n as usize]), pc)
            }
            Op::Dup(n) => {
                let s = &self.frames[self.depth()].stack;
                self.push_checked(s[s.len() - n as usize], pc)
            }
            Op::ReturnDataSize => {
                let n = self.frames[self.depth()].returndata.len() as u64;
                self.push_checked(U256::from_u64(n), pc)
            }
            Op::Swap(n) => {
                let s = &mut self.frame().stack;
                let top = s.len() - 1;
                s.swap(top, top - n as usize);
                Ok(())
            }
            Op::Jump => self.jump(pc),
            Op::JumpI => {
                let taken = !self.pop().is_zero();
                self.obs.event(Event::Branch { pc, taken });
                match taken {
                    true => self.jump(pc),
                    false => Ok(()),
                }
            }
            Op::Call => self.call(pc),
            Op::Ret => self.ret(pc),
            Op::Return => self.return_(pc),
            Op::Revert => self.revert(pc),
            Op::ReturnDataCopy => self.data_copy(pc, false),
            Op::ArgDataSize => {
                let n = self.frames[self.depth()].argdata.len() as u64;
                self.push_checked(U256::from_u64(n), pc)
            }
            Op::ArgDataCopy => self.data_copy(pc, true),
            Op::CSelect => self.ternary(U256::cselect),
            Op::Trap => Err(self.trap(TrapKind::User(self.code[pc as usize + 1]), pc)),
            Op::Add => self.binary(U256::wrapping_add),
            Op::Sub => self.binary(U256::wrapping_sub),
            Op::Mul => self.binary(U256::wrapping_mul),
            Op::MulHi => self.binary(U256::mul_hi),
            Op::Div => self.binary(|a, b| {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).0
                }
            }),
            Op::Mod => self.binary(|a, b| {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    a.div_rem(b).1
                }
            }),
            Op::SDiv => self.binary(U256::sdiv),
            Op::SMod => self.binary(U256::smod),
            Op::AddMod => self.ternary(U256::addmod),
            Op::MulMod => self.ternary(U256::mulmod),
            Op::Exp => {
                let (base, exp) = (self.pop(), self.pop());
                self.charge_dynamic(pc, gas::G_EXP_BYTE * gas::exp_byte_len(exp))?;
                self.push(base.wrapping_pow(exp));
                Ok(())
            }
            Op::Lt => self.compare(|a, b| a < b),
            Op::Gt => self.compare(|a, b| a > b),
            Op::SLt => self.compare(U256::slt),
            Op::SGt => self.compare(|a, b| b.slt(a)),
            Op::Eq => self.compare(|a, b| a == b),
            Op::And => self.binary(|a, b| a & b),
            Op::Or => self.binary(|a, b| a | b),
            Op::Xor => self.binary(|a, b| a ^ b),
            Op::IsZero => self.unary(|a| U256::from_u64(a.is_zero().into())),
            Op::Not => self.unary(|a| !a),
            Op::Shl => self.shift(U256::shift_left, |_| U256::ZERO),
            Op::Shr => self.shift(U256::shift_right, |_| U256::ZERO),
            Op::Sar => self.shift(
                U256::sar,
                |v| if v.is_neg() { U256::MAX } else { U256::ZERO },
            ),
            Op::Rol => self.binary(|s, v| v.rotl((s.0[0] & 0xFF) as u32)),
            Op::Ror => self.binary(|s, v| v.rotr((s.0[0] & 0xFF) as u32)),
            Op::MLoad => {
                let off = self.load(32, pc)?;
                self.push(self.word_at(off));
                Ok(())
            }
            Op::MLoad8 => {
                let off = self.load(1, pc)?;
                self.push(U256::from_u64(self.frames[self.depth()].mem[off].into()));
                Ok(())
            }
            Op::MStore => {
                let (off, value) = self.store(32, pc)?;
                self.set_word(off, value);
                Ok(())
            }
            Op::MStore8 => {
                let (off, value) = self.store(1, pc)?;
                self.frame().mem[off] = value.0[0] as u8;
                Ok(())
            }
            Op::MExpand => match self.pop() {
                size if size.is_zero() => Ok(()),
                size => {
                    let end = self.size(size, pc)?;
                    self.expand(end, 0, pc)
                }
            },
            Op::MCopy => {
                let (dst, src, len) = (self.pop(), self.pop(), self.pop());
                if len.is_zero() {
                    return Ok(());
                }
                let n = self.size(len, pc)?;
                let src_end = self.end_offset(src, n, pc)?;
                let dst_end = self.end_offset(dst, n, pc)?;
                self.expand(src_end.max(dst_end), gas::copy_gas(n), pc)?;
                let (s, d) = (src_end - n, dst_end - n);
                self.mem_event(false, s as usize, n);
                self.mem_event(true, d as usize, n);
                let (s, d, n) = (s as usize, d as usize, n as usize);
                self.frame().mem.copy_within(s..s + n, d);
                Ok(())
            }
            Op::Xop => match self.isa {
                Isa::V1 => Err(self.trap(TrapKind::InvalidOpcode, pc)),
                Isa::V2 => self.precompile(pc),
            },
        }
    }

    fn call(&mut self, pc: u32) -> Step {
        let caller = self.frames[self.depth()].func;
        let index = self
            .isa
            .call_target(self.imports[caller], self.imm_u32(pc))
            .map_or(usize::MAX, |g| g as usize);
        let callee = *self
            .funcs
            .get(index)
            .ok_or_else(|| self.trap(TrapKind::InvalidCallTarget, pc))?;
        let p = self.profile;
        let (pops, nrets) = (callee.call_pops(), u64::from(callee.nrets));
        let h = self.height();
        let after = (h + nrets + self.isa.call_status_words()).saturating_sub(pops);
        self.check(
            self.frames.len() as u64 + 1 > p.call_depth,
            TrapKind::CallDepth,
            pc,
        )?;
        self.check(h < pops, TrapKind::StackUnderflow, pc)?;
        self.check(after > p.stack_words_per_frame, TrapKind::StackOverflow, pc)?;
        let buffer = match callee.margs() {
            true => self.out_range(self.peek(1), self.peek(0), pc)?,
            false => None,
        };
        // Live memory must fit during the call and after a normal return. A buffer grows the
        // caller's memory and is copied to the callee, and its two operands leave the stack.
        let cap = i128::from(p.memory_bytes);
        let own = self.frames[self.depth()].mem.len() as i128;
        let (grow, copied) = buffer
            .as_ref()
            .map_or((0, 0), |b| (b.mem as i128 - own, i128::from(b.len)));
        let live =
            i128::from(self.live_mem()) - self.frames[self.depth()].returndata.len() as i128 + grow;
        let operands = 32 * (pops - u64::from(callee.nargs));
        let during = live + i128::from(FRAME_OVERHEAD_BYTES) + copied - i128::from(operands);
        self.check(during > cap, TrapKind::MemoryLimit, pc)?;
        let returned = live + 32 * (i128::from(after) - i128::from(h));
        self.check(returned > cap, TrapKind::MemoryLimit, pc)?;
        let argdata = match &buffer {
            Some(b) => self.read_out(b, pc)?,
            None => Vec::new(),
        };
        let caller = self.frame();
        let mut args = caller.stack.split_off(caller.stack.len() - pops as usize);
        args.truncate(callee.nargs.into());
        caller.returndata.clear();
        let mut frame = Frame::new(index, callee.entry_pc, args);
        frame.argdata = argdata;
        self.frames.push(frame);
        self.obs.event(Event::Call { target: index });
        Ok(())
    }

    /// The `depth`-th word below the top.
    fn peek(&self, depth: usize) -> U256 {
        let s = &self.frames[self.depth()].stack;
        s[s.len() - 1 - depth]
    }

    /// The caller's stack height and live memory once the top frame returns `nrets` words and
    /// the ISA's status words, with `output` bytes of return data (a `vm-isa-1` revert's
    /// output, or an `MRETS` result buffer).
    fn check_return(&self, nrets: u64, output: u64, pc: u32) -> Step {
        let top = self.depth();
        let nrets = nrets + self.isa.call_status_words();
        let after = self.frames[top - 1].stack.len() as u64 + nrets;
        self.check(
            after > self.profile.stack_words_per_frame,
            TrapKind::StackOverflow,
            pc,
        )?;
        let live = i128::from(self.live_mem()) - i128::from(self.frames[top].bytes())
            + i128::from(output)
            + 32 * i128::from(nrets);
        self.check(
            live > i128::from(self.profile.memory_bytes),
            TrapKind::MemoryLimit,
            pc,
        )
    }

    /// Pops the top frame and pushes `rets` onto its caller, then `status` if the ISA has one.
    fn pop_frame(&mut self, rets: Vec<U256>, status: U256, returndata: Vec<u8>) {
        self.frames.pop();
        self.obs.event(Event::Ret);
        let words = self.isa.call_status_words();
        let caller = self.frame();
        caller.stack.extend(rets);
        caller.stack.extend((words == 1).then_some(status));
        caller.returndata = returndata;
    }

    fn nrets(&self) -> u64 {
        self.funcs[self.frames[self.depth()].func].nrets.into()
    }

    fn ret(&mut self, pc: u32) -> Step {
        let callee = self.funcs[self.frames[self.depth()].func];
        self.check(
            self.height() != callee.ret_height(),
            TrapKind::InvalidReturn,
            pc,
        )?;
        if self.depth() == 0 {
            return Err(self.success(Vec::new()));
        }
        let nrets = u64::from(callee.nrets);
        // `check_return`'s stack check comes before the buffer's, its memory check after.
        let top = self.depth();
        let after = self.frames[top - 1].stack.len() as u64 + nrets + self.isa.call_status_words();
        self.check(
            after > self.profile.stack_words_per_frame,
            TrapKind::StackOverflow,
            pc,
        )?;
        let buffer = match callee.mrets() {
            true => self.out_range(self.peek(1), self.peek(0), pc)?,
            false => None,
        };
        if let Some(b) = &buffer {
            // The callee's grown memory and the copy coexist until the frame goes.
            self.check_output(b.mem, b.len, pc)?;
        }
        self.check_return(nrets, buffer.as_ref().map_or(0, |b| b.len), pc)?;
        let returndata = match &buffer {
            Some(b) => self.read_out(b, pc)?,
            None => Vec::new(),
        };
        let mut rets = std::mem::take(&mut self.frame().stack);
        rets.truncate(nrets as usize);
        self.pop_frame(rets, U256::ONE, returndata);
        Ok(())
    }

    /// `[offset, offset + size)` of the top frame for `RETURN`/`REVERT`: its byte range and the
    /// memory size and expansion gas to cover it, or `None` for an empty range.
    fn out_range(&self, offset: U256, size: U256, pc: u32) -> Result<Option<Out>, Outcome> {
        if size.is_zero() {
            return Ok(None);
        }
        let len = self.size(size, pc)?;
        let end = self.end_offset(offset, len, pc)?;
        let (mem, gas) = self.plan_mem(end, pc)?;
        Ok(Some(Out {
            off: (end - len) as usize,
            len,
            mem,
            gas,
        }))
    }

    /// Charges for, grows to and reads an output range.
    fn read_out(&mut self, out: &Out, pc: u32) -> Result<Vec<u8>, Outcome> {
        self.charge_dynamic(pc, out.gas + gas::copy_gas(out.len))?;
        self.grow(out.mem);
        self.mem_event(false, out.off, out.len);
        Ok(self.frame().mem[out.off..out.off + out.len as usize].to_vec())
    }

    /// Live memory once the top-level frame's memory is `mem` bytes and `output` is copied out.
    fn check_output(&self, mem: u64, output: u64, pc: u32) -> Step {
        let own = self.frames[self.depth()].mem.len() as u64;
        self.check(
            self.live_mem() - own + mem + output > self.profile.memory_bytes,
            TrapKind::MemoryLimit,
            pc,
        )
    }

    fn return_(&mut self, pc: u32) -> Step {
        let (offset, size) = (self.pop(), self.pop());
        let Some(out) = self.out_range(offset, size, pc)? else {
            return Err(self.success(Vec::new()));
        };
        self.check_output(out.mem, out.len, pc)?;
        let output = self.read_out(&out, pc)?;
        Err(self.success(output))
    }

    /// A normal rejection: it ends the execution, except in a `vm-isa-1` callee, which returns
    /// zero results and status 0 to its caller.
    fn revert(&mut self, pc: u32) -> Step {
        let (offset, size) = (self.pop(), self.pop());
        let nested = self.depth() > 0 && self.isa == Isa::V1;
        let nrets = self.nrets();
        let out = self.out_range(offset, size, pc)?;
        let len = out.as_ref().map_or(0, |o| o.len);
        match nested {
            true => self.check_return(nrets, len, pc)?,
            false => {
                let own = self.frames[self.depth()].mem.len() as u64;
                self.check_output(out.as_ref().map_or(own, |o| o.mem), len, pc)?
            }
        }
        let output = match &out {
            Some(out) => self.read_out(out, pc)?,
            None => Vec::new(),
        };
        if !nested {
            let func = self.frames[self.depth()].func;
            return Err(Outcome::Revert {
                output,
                gas_used: self.gas_used(),
                origin: RevertOrigin {
                    function: func as u32,
                    offset: pc - self.funcs[func].entry_pc,
                },
            });
        }
        self.pop_frame(vec![U256::ZERO; nrets as usize], U256::ZERO, output);
        Ok(())
    }

    /// `RETURNDATACOPY`, or `ARGDATACOPY` when `args`.
    fn data_copy(&mut self, pc: u32, args: bool) -> Step {
        let (dest, src, len) = (self.pop(), self.pop(), self.pop());
        if len.is_zero() {
            return Ok(());
        }
        // The exact `src + len` bound precedes the destination checks.
        let frame = &self.frames[self.depth()];
        let (available, oob) = match args {
            false => (frame.returndata.len(), TrapKind::ReturndataOutOfBounds),
            true => (frame.argdata.len(), TrapKind::ArgdataOutOfBounds),
        };
        let sum = src.wrapping_add(len);
        let in_bounds = sum >= src && sum <= U256::from_u64(available as u64);
        self.check(!in_bounds, oob, pc)?;
        let n = self.size(len, pc)?;
        let end = self.end_offset(dest, n, pc)?;
        self.expand(end, gas::copy_gas(n), pc)?;
        let (s, d) = (sum.0[0] as usize - n as usize, (end - n) as usize);
        self.mem_event(true, d, n);
        let frame = self.frame();
        let data = match args {
            false => &frame.returndata,
            true => &frame.argdata,
        };
        frame.mem[d..d + n as usize].copy_from_slice(&data[s..s + n as usize]);
        Ok(())
    }

    /// `XOP op mode`: pops `dst` (for an op with an output) and the input offsets, expands
    /// memory over every operand, reads the inputs, charges the dynamic gas, then writes the
    /// result and pushes the status. A hash op updates its first input in place and pushes
    /// nothing.
    fn precompile(&mut self, pc: u32) -> Step {
        let at = pc as usize;
        let (byte, mode) = (self.code[at + 1], self.code[at + 2]);
        let gas = precompile::info(byte, mode).expect("checked in step").gas;
        let xop = XopOp::decode(byte).expect("an assigned precompile");
        let layout = precompile::operands(byte, mode).expect("checked in step");
        let dst = (layout.output > 0 && !layout.in_place).then(|| self.pop());
        let k = layout.inputs.len();
        let mut offsets = [U256::ZERO; precompile::MAX_OPERANDS];
        let mut n = 1;
        for (i, o) in offsets[..k].iter_mut().enumerate() {
            if layout.terms && i == k - 1 {
                n = precompile::terms(self.pop());
            }
            *o = self.pop();
        }
        // An out-of-range term count reads no scalars or points: status 0.
        let slots = layout.slots(n);
        let operands: Vec<(U256, usize)> = (offsets.into_iter().zip(slots).take(k))
            .filter(|&(_, s)| s > 0)
            .collect();
        let mut end = match dst {
            Some(dst) => self.end_offset(dst, 32 * layout.output as u64, pc)?,
            None => 0,
        };
        for &(offset, s) in &operands {
            end = end.max(self.end_offset(offset, 32 * s as u64, pc)?);
        }
        self.expand(end, 0, pc)?;
        let inputs: Vec<U256> = operands
            .iter()
            .flat_map(|&(offset, s)| (0..s).map(move |i| (offset.0[0] as usize, i)))
            .map(|(off, i)| self.word_at(off + 32 * i))
            .collect();
        let digest = precompile::digest(byte, n, &inputs);
        self.obs.event(Event::Precompile {
            pc,
            op: byte,
            mode,
            gas,
            digest,
        });
        for &(offset, s) in &operands {
            self.mem_event(false, offset.0[0] as usize, 32 * s as u64);
        }
        self.charge_dynamic(pc, precompile::dynamic_gas(byte, mode, n, &inputs))?;
        let (words, status) = match xop {
            XopOp::Sha256Block | XopOp::Sha512Block | XopOp::KeccakF1600 => {
                (precompile::run_hash(byte, &inputs), None)
            }
            XopOp::FAdd
            | XopOp::FSub
            | XopOp::FNeg
            | XopOp::FMul
            | XopOp::FSqr
            | XopOp::FInv
            | XopOp::FPow
            | XopOp::FSqrt
            | XopOp::EcAdd
            | XopOp::EcDbl
            | XopOp::EcNeg
            | XopOp::EcEq
            | XopOp::EcOnCurve
            | XopOp::EcToAffine
            | XopOp::EcSmul
            | XopOp::EcSmulVt
            | XopOp::EcMsm
            | XopOp::EcMsmVt => {
                let (result, ok) = precompile::run_op(byte, mode, &inputs);
                (result[..layout.output].to_vec(), Some(ok))
            }
        };
        let target = match status {
            None => Some(offsets[0]),
            Some(_) => dst,
        };
        if let Some(target) = target {
            let d = target.0[0] as usize;
            self.mem_event(true, d, 32 * layout.output as u64);
            for (i, &word) in words.iter().enumerate() {
                self.set_word(d + 32 * i, word);
            }
        }
        if let Some(ok) = status {
            self.push(U256::from_u64(ok.into()));
        }
        Ok(())
    }
}

/// An output range of `RETURN` or `REVERT`.
struct Out {
    off: usize,
    len: u64,
    /// The frame's memory size once it covers the range, and the expansion gas.
    mem: u64,
    gas: u64,
}
