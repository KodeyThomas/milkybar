//! The artifact's control flow, for the branch rules of README section 4.5: which successors
//! only reject, and which branches sit on a cycle. Jump targets are immediates, so each
//! function's graph is static; both answers are memoised per pc.

use std::collections::{HashMap, HashSet};

use milkybar_vm::opcode::{Isa, Op};
use milkybar_vm::{FuncMeta, VerifiedArtifact};

use crate::step::Frame;

/// Instructions a reject-only path may run before the answer is "no".
const REJECT_PATH: usize = 256;

pub(crate) struct Cfg<'a> {
    code: &'a [u8],
    funcs: &'a [FuncMeta],
    region_end: Vec<u32>,
    imports: Vec<&'a [u32]>,
    isa: Isa,
    reject: HashMap<u32, bool>,
    cycle: HashMap<u32, bool>,
}

impl<'a> Cfg<'a> {
    pub(crate) fn new(artifact: &'a VerifiedArtifact) -> Cfg<'a> {
        Cfg {
            code: artifact.code(),
            funcs: artifact.funcs(),
            region_end: (0..artifact.funcs().len())
                .map(|i| artifact.region_end(i))
                .collect(),
            imports: (0..artifact.funcs().len())
                .map(|i| artifact.imports(i))
                .collect(),
            isa: artifact.isa(),
            reject: HashMap::new(),
            cycle: HashMap::new(),
        }
    }

    fn op(&self, pc: u32) -> Option<(Op, u32)> {
        let byte = *self.code.get(pc as usize)?;
        let len = self.isa.info(byte)?.len as u32;
        Some((Op::decode(byte)?, len))
    }

    fn imm(&self, pc: u32) -> u32 {
        let at = pc as usize + 1;
        u32::from_be_bytes(
            self.code[at..at + 4]
                .try_into()
                .expect("verified immediate"),
        )
    }

    /// The target of the `JUMP`/`JUMPI` at `pc` of function `func`: its immediate counts from
    /// [`Isa::jump_base`].
    pub(crate) fn target(&self, func: usize, pc: u32) -> u32 {
        let base = self.isa.jump_base(self.funcs[func].entry_pc);
        base.saturating_add(self.imm(pc))
    }

    /// The global function the `CALL` at `pc` of function `func` names, through its import
    /// list ([`Isa::call_target`]).
    pub(crate) fn callee(&self, func: usize, pc: u32) -> Option<&'a FuncMeta> {
        let g = self.isa.call_target(self.imports[func], self.imm(pc))?;
        self.funcs.get(g as usize)
    }

    fn within(&self, func: usize, pc: u32) -> bool {
        (self.funcs[func].entry_pc..self.region_end[func]).contains(&pc)
    }

    /// Successors within the function; `None` for an instruction that leaves it.
    fn next(&self, func: usize, pc: u32) -> Option<Vec<u32>> {
        let (op, len) = self.op(pc)?;
        Some(match op {
            Op::Stop | Op::Ret | Op::Return | Op::Revert | Op::Trap => Vec::new(),
            Op::Jump => vec![self.target(func, pc)],
            Op::JumpI => vec![pc + len, self.target(func, pc)],
            _ => vec![pc + len],
        })
    }

    /// Every path from `pc` reaches `REVERT` within the function, through no call, return,
    /// stop, trap or backward jump, in at most [`REJECT_PATH`] instructions.
    fn reject_only(&mut self, func: usize, pc: u32) -> bool {
        if let Some(&r) = self.reject.get(&pc) {
            return r;
        }
        let (mut work, mut seen) = (vec![pc], HashSet::new());
        let mut ok = true;
        while let Some(at) = work.pop() {
            if !seen.insert(at) {
                continue;
            }
            let leaves = !self.within(func, at)
                || matches!(
                    self.op(at),
                    None | Some((Op::Call | Op::Ret | Op::Return | Op::Stop | Op::Trap, _))
                );
            let next = self.next(func, at).unwrap_or_default();
            if leaves || seen.len() > REJECT_PATH || next.iter().any(|&n| n <= at) {
                ok = false;
                break;
            }
            work.extend(next);
        }
        self.reject.insert(pc, ok);
        ok
    }

    /// Not reaching `pc` in the top frame leaves the entry without output: `pc` only rejects,
    /// and so does each caller once the callee returns status 0 (its `JUMPI` on the status
    /// falls through to a reject-only path).
    pub(crate) fn rejects(&mut self, frames: &[Frame], pc: u32) -> bool {
        let (top, callers) = frames.split_last().expect("a live frame");
        self.reject_only(top.func, pc)
            && callers.iter().all(|f| {
                matches!(self.op(f.pc), Some((Op::JumpI, len)) if self.reject_only(f.func, f.pc + len))
            })
    }

    /// `pc` of function `func` lies on a cycle of its graph.
    pub(crate) fn on_cycle(&mut self, func: usize, pc: u32) -> bool {
        if let Some(&c) = self.cycle.get(&pc) {
            return c;
        }
        let (mut work, mut seen) = (self.next(func, pc).unwrap_or_default(), HashSet::new());
        let mut found = false;
        while let Some(at) = work.pop() {
            if at == pc {
                found = true;
                break;
            }
            if self.within(func, at) && seen.insert(at) {
                work.extend(self.next(func, at).unwrap_or_default());
            }
        }
        self.cycle.insert(pc, found);
        found
    }
}
