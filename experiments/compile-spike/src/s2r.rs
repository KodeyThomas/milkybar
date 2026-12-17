//! S2r — 256-bit register VM with the same locked-down feature set as the
//! stack tiers: 256-bit words, explicit GAS metering, sparse bounded memory,
//! named resource profiles, validated immediate jumps and trap semantics, no
//! precompiles.
//!
//! Scalars (locals, scalar parameters and expression temporaries) are allocated
//! to a fixed per-frame register file by the compiler; arrays remain in linear
//! memory with the same static layout, parameter/return ABI and call staging as
//! S2b. The validator checks register bounds, call/return ABI, gas metadata,
//! jump targets (instruction-aligned, in-range) and CFG reachability.

use crate::lang::ast::*;
use crate::lang::u256::{addmod, mulmod, U256};
use crate::lang::{Trap, Val};
use crate::s2b_compiler::{align8, layout_program, FuncLayout};
use crate::s2b_opt::{load_at, store_at, Bin, GState, MemSize, Un};
use crate::s2b_vm::{
    addr_of, val_to_u256, ExecResult, Memory, ParamKind, ParamMeta, ResourceProfile, RetMeta, HARD_MAX_STACK_WORDS,
};

pub const NO_REG: u16 = u16::MAX;

#[derive(Clone, Copy, Debug)]
pub enum ROp {
    Const { dst: u16, val: U256 },
    Mov { dst: u16, src: u16 },
    Bin { op: Bin, dst: u16, a: u16, b: u16 },
    AddMod { dst: u16, a: u16, b: u16, n: u16 },
    MulMod { dst: u16, a: u16, b: u16, n: u16 },
    Un { op: Un, dst: u16, a: u16 },
    Load { size: MemSize, dst: u16, addr: u16 },
    Store { size: MemSize, addr: u16, val: u16 },
    LoadImm { size: MemSize, dst: u16, addr: u32 },
    StoreImm { size: MemSize, addr: u32, val: u16 },
    Jump { target: u32 },
    JumpI { cond: u16, target: u32 },
    Call { fid: u16, dst: u16 },
    Ret { src: u16 },
    Trap,
}

#[derive(Clone, Copy, Debug)]
pub struct RInst {
    pub op: ROp,
    pub gas: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub start: u32,
    pub end: u32,
    pub gas: u64,
}

#[derive(Clone, Debug)]
pub struct RFunc {
    pub name: String,
    pub code: Vec<RInst>,
    pub num_regs: u32,
    pub params: Vec<ParamMeta>,
    pub ret: RetMeta,
    pub blocks: Vec<Block>,
    pub head_block: Vec<u32>,
}

#[derive(Clone, Debug)]
pub struct S2rModule {
    pub funcs: Vec<RFunc>,
    pub by_name: Vec<(String, usize)>,
    pub memory_size: u32,
}

pub fn rop_gas(op: &ROp) -> u64 {
    match op {
        ROp::Const { val, .. } => {
            if val.is_zero() {
                2
            } else {
                3
            }
        }
        ROp::Mov { .. } => 2,
        ROp::Bin { op, .. } => match op {
            Bin::Mul | Bin::Div | Bin::Mod => 5,
            _ => 3,
        },
        ROp::AddMod { .. } | ROp::MulMod { .. } => 8,
        ROp::Un { .. } => 3,
        ROp::Load { .. } | ROp::Store { .. } | ROp::LoadImm { .. } | ROp::StoreImm { .. } => 3,
        ROp::Jump { .. } => 8,
        ROp::JumpI { .. } => 10,
        ROp::Call { .. } => 10,
        ROp::Ret { .. } => 5,
        ROp::Trap => 0,
    }
}

fn imm_len(v: U256) -> usize {
    let b = v.to_be_bytes();
    match b.iter().position(|&x| x != 0) {
        Some(i) => 32 - i,
        None => 0,
    }
}

fn u32_imm_len(v: u32) -> usize {
    if v == 0 {
        0
    } else {
        4 - (v.leading_zeros() / 8) as usize
    }
}

impl ROp {
    /// Encoded-size model: opcode byte (sub-op/immediate width in opcode
    /// family), register operands (1 byte when <=256 registers, else 2),
    /// function ids 2 bytes, jump targets 4 bytes.
    pub fn encoded_size(&self, reg_bytes: usize) -> usize {
        match self {
            ROp::Const { val, .. } => 1 + reg_bytes + imm_len(*val),
            ROp::Mov { .. } => 1 + 2 * reg_bytes,
            ROp::Bin { .. } => 1 + 3 * reg_bytes,
            ROp::AddMod { .. } | ROp::MulMod { .. } => 1 + 4 * reg_bytes,
            ROp::Un { .. } | ROp::Load { .. } | ROp::Store { .. } => 1 + 2 * reg_bytes,
            ROp::LoadImm { addr, .. } => 1 + reg_bytes + u32_imm_len(*addr),
            ROp::StoreImm { addr, .. } => 1 + reg_bytes + u32_imm_len(*addr),
            ROp::Jump { .. } => 1 + 4,
            ROp::JumpI { .. } => 1 + reg_bytes + 4,
            ROp::Call { dst, .. } => 1 + 2 + if *dst != NO_REG { reg_bytes } else { 0 },
            ROp::Ret { src } => 1 + if *src != NO_REG { reg_bytes } else { 0 },
            ROp::Trap => 1,
        }
    }
}

impl S2rModule {
    pub fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }

    pub fn bytecode_size(&self) -> usize {
        self.funcs
            .iter()
            .map(|f| {
                let rb = if f.num_regs <= 256 { 1 } else { 2 };
                f.code.iter().map(|i| i.op.encoded_size(rb)).sum::<usize>()
            })
            .sum()
    }

    pub fn instruction_count(&self) -> usize {
        self.funcs.iter().map(|f| f.code.len()).sum()
    }
}

fn store_size(sc: Scalar) -> MemSize {
    match sc {
        Scalar::U8 => MemSize::B8,
        Scalar::U32 => MemSize::B32,
        Scalar::U64 => MemSize::B64,
        Scalar::U256 => MemSize::Word,
    }
}

fn load_size(sc: Scalar) -> MemSize {
    store_size(sc)
}

fn mask_of(sc: Scalar) -> U256 {
    match sc {
        Scalar::U8 => U256::from_u64(0xff),
        Scalar::U32 => U256::from_u64(0xffff_ffff),
        Scalar::U64 => U256::from_u64(u64::MAX),
        Scalar::U256 => U256::MAX,
    }
}

fn compute_blocks(code: &[RInst]) -> (Vec<Block>, Vec<u32>) {
    let n = code.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut heads = vec![false; n];
    heads[0] = true;
    for i in 0..n {
        let op = &code[i].op;
        if let ROp::Jump { target } | ROp::JumpI { target, .. } = op {
            let t = *target as usize;
            if t < n {
                heads[t] = true;
            }
        }
        if matches!(op, ROp::Jump { .. } | ROp::JumpI { .. } | ROp::Call { .. } | ROp::Ret { .. } | ROp::Trap)
            && i + 1 < n
        {
            heads[i + 1] = true;
        }
    }
    let mut blocks = Vec::new();
    let mut head_block = vec![u32::MAX; n];
    let mut i = 0usize;
    while i < n {
        if !heads[i] {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < n && !heads[i] {
            i += 1;
        }
        let end = i;
        let gas: u64 = code[start..end].iter().map(|x| x.gas).sum();
        head_block[start] = blocks.len() as u32;
        blocks.push(Block { start: start as u32, end: end as u32, gas });
    }
    (blocks, head_block)
}

// ---------------------------------------------------------------------------
// Compiler
// ---------------------------------------------------------------------------

pub fn compile_s2r(prog: &TProgram) -> Result<S2rModule, String> {
    let (layouts, cursor) = layout_program(prog)?;
    let mut funcs = Vec::new();
    for (fi, f) in prog.funcs.iter().enumerate() {
        let layout = &layouts[fi];
        let mut slot_reg: Vec<Option<u16>> = vec![None; f.slots.len()];
        let mut base_regs: u32 = 0;
        for (slot, ty) in f.slots.iter().enumerate() {
            if !matches!(ty, Ty::Arr(_, _)) {
                if base_regs >= NO_REG as u32 {
                    return Err("too many scalar slots for 16-bit register encoding".into());
                }
                slot_reg[slot] = Some(base_regs as u16);
                base_regs += 1;
            }
        }
        let mut e = Emitter {
            prog,
            layouts: &layouts,
            layout,
            fi,
            code: Vec::new(),
            labels: Vec::new(),
            patches: Vec::new(),
            slot_reg,
            next_temp: base_regs as u16,
            num_regs_hi: base_regs,
            call_cursor: 0,
        };
        for (p_idx, slot) in f.params.iter().enumerate() {
            if let Some(reg) = e.slot_reg[*slot] {
                let off = layout.param_meta[p_idx].offset;
                e.emit(ROp::LoadImm { size: MemSize::Word, dst: reg, addr: off });
            }
        }
        let terminated = e.compile_block(&f.body)?;
        if !terminated {
            e.emit(ROp::Trap);
        }
        e.patch_all()?;
        if e.num_regs_hi > HARD_MAX_STACK_WORDS as u32 {
            return Err("register file exceeds hard ceiling".into());
        }
        let (blocks, head_block) = compute_blocks(&e.code);
        funcs.push(RFunc {
            name: f.name.clone(),
            code: e.code,
            num_regs: e.num_regs_hi,
            params: layout.param_meta.clone(),
            ret: layout.ret_meta.clone(),
            blocks,
            head_block,
        });
    }
    let module = S2rModule {
        funcs,
        by_name: prog.by_name.clone(),
        memory_size: align8(cursor),
    };
    validate_s2r_module_with_profile(&module, &ResourceProfile::default_conservative())
        .map_err(|err| format!("internal S2r validation failure: {err}"))?;
    Ok(module)
}

struct Emitter<'a> {
    prog: &'a TProgram,
    layouts: &'a [FuncLayout],
    layout: &'a FuncLayout,
    fi: usize,
    code: Vec<RInst>,
    labels: Vec<Option<u32>>,
    patches: Vec<(usize, usize)>,
    slot_reg: Vec<Option<u16>>,
    next_temp: u16,
    num_regs_hi: u32,
    call_cursor: usize,
}

impl<'a> Emitter<'a> {
    fn func(&self) -> &'a TFunc {
        &self.prog.funcs[self.fi]
    }

    fn slot_addr(&self, slot: usize) -> u32 {
        self.layout.slot_addr[slot]
    }

    fn slot_ty(&self, slot: usize) -> &Ty {
        &self.func().slots[slot]
    }

    fn alloc_temp(&mut self) -> u16 {
        let r = self.next_temp;
        self.next_temp = self
            .next_temp
            .checked_add(1)
            .expect("register temp overflow");
        if self.next_temp as u32 > self.num_regs_hi {
            self.num_regs_hi = self.next_temp as u32;
        }
        r
    }

    fn emit(&mut self, op: ROp) {
        let gas = rop_gas(&op);
        self.code.push(RInst { op, gas });
    }

    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn place_label(&mut self, l: usize) {
        self.labels[l] = Some(self.code.len() as u32);
    }

    fn emit_jump(&mut self, label: usize) {
        let idx = self.code.len();
        self.emit(ROp::Jump { target: 0 });
        self.patches.push((idx, label));
    }

    fn emit_jumpi(&mut self, cond: u16, label: usize) {
        let idx = self.code.len();
        self.emit(ROp::JumpI { cond, target: 0 });
        self.patches.push((idx, label));
    }

    fn patch_all(&mut self) -> Result<(), String> {
        for (idx, label) in self.patches.clone() {
            let target = self.labels[label].ok_or_else(|| "unplaced label".to_string())?;
            if target as usize >= self.code.len() {
                return Err("jump target falls off end of function".into());
            }
            match &mut self.code[idx].op {
                ROp::Jump { target: t } | ROp::JumpI { target: t, .. } => *t = target,
                _ => return Err("internal jump patch error".into()),
            }
        }
        Ok(())
    }

    fn emit_mask(&mut self, reg: u16, sc: Scalar) {
        if sc == Scalar::U256 {
            return;
        }
        let mark = self.next_temp;
        let m = self.alloc_temp();
        self.emit(ROp::Const { dst: m, val: mask_of(sc) });
        self.emit(ROp::Bin { op: Bin::And, dst: reg, a: reg, b: m });
        self.next_temp = mark;
    }

    fn copy_mem(&mut self, sc: Scalar, len: usize, dest: u32, src: u32) {
        if dest == src {
            return;
        }
        let mark = self.next_temp;
        let tmp = self.alloc_temp();
        match sc {
            Scalar::U8 => {
                let mut off = 0usize;
                while off + 8 <= len {
                    self.emit(ROp::LoadImm { size: MemSize::B64, dst: tmp, addr: src + off as u32 });
                    self.emit(ROp::StoreImm { size: MemSize::B64, addr: dest + off as u32, val: tmp });
                    off += 8;
                }
                while off < len {
                    self.emit(ROp::LoadImm { size: MemSize::B8, dst: tmp, addr: src + off as u32 });
                    self.emit(ROp::StoreImm { size: MemSize::B8, addr: dest + off as u32, val: tmp });
                    off += 1;
                }
            }
            Scalar::U32 => {
                for i in 0..len {
                    let o = (i * 4) as u32;
                    self.emit(ROp::LoadImm { size: MemSize::B32, dst: tmp, addr: src + o });
                    self.emit(ROp::StoreImm { size: MemSize::B32, addr: dest + o, val: tmp });
                }
            }
            Scalar::U64 => {
                for i in 0..len {
                    let o = (i * 8) as u32;
                    self.emit(ROp::LoadImm { size: MemSize::B64, dst: tmp, addr: src + o });
                    self.emit(ROp::StoreImm { size: MemSize::B64, addr: dest + o, val: tmp });
                }
            }
            Scalar::U256 => {
                for i in 0..len {
                    let o = (i * 32) as u32;
                    self.emit(ROp::LoadImm { size: MemSize::Word, dst: tmp, addr: src + o });
                    self.emit(ROp::StoreImm { size: MemSize::Word, addr: dest + o, val: tmp });
                }
            }
        }
        self.next_temp = mark;
    }

    fn compile_block(&mut self, b: &TBlock) -> Result<bool, String> {
        for s in &b.stmts {
            if self.compile_stmt(s)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn compile_stmt(&mut self, s: &TStmt) -> Result<bool, String> {
        let mark = self.next_temp;
        let out = match s {
            TStmt::Let { slot, init } | TStmt::Assign { slot, value: init } => {
                let addr = self.slot_addr(*slot);
                match self.slot_ty(*slot) {
                    Ty::Arr(_, _) => {
                        self.compile_array_into(init, addr)?;
                    }
                    _ => {
                        let reg = self.slot_reg[*slot].ok_or("scalar slot without register")?;
                        self.compile_scalar_into(init, reg)?;
                    }
                }
                Ok(false)
            }
            TStmt::AssignIndex { slot, idx, value } => {
                let sc = match self.slot_ty(*slot) {
                    Ty::Arr(sc, _) => *sc,
                    _ => return Err("AssignIndex on non-array".into()),
                };
                let addr_t = self.compile_index_addr(*slot, idx)?;
                let val_t = self.alloc_temp();
                self.compile_scalar_into(value, val_t)?;
                self.emit(ROp::Store { size: store_size(sc), addr: addr_t, val: val_t });
                Ok(false)
            }
            TStmt::Return(e) => {
                if matches!(self.func().ret, Ty::Arr(_, _)) {
                    let addr = self.layout.ret_addr.ok_or("missing ret buffer")?;
                    self.compile_array_into(e, addr)?;
                    self.emit(ROp::Ret { src: NO_REG });
                } else {
                    let t = self.alloc_temp();
                    self.compile_scalar_into(e, t)?;
                    self.emit(ROp::Ret { src: t });
                }
                Ok(true)
            }
            TStmt::ExprStmt(e) => match &e.ty {
                Ty::Arr(_, _) => {
                    if let TExprKind::Call(fid, args) = &e.kind {
                        self.compile_call(*fid, args, None)?;
                        Ok(false)
                    } else {
                        Err("S2r compiler does not support discarded non-call array expressions".into())
                    }
                }
                _ => {
                    let t = self.alloc_temp();
                    self.compile_scalar_into(e, t)?;
                    Ok(false)
                }
            },
            TStmt::If { cond, then, els } => {
                let cond_reg = self.alloc_temp();
                self.compile_scalar_into(cond, cond_reg)?;
                self.emit(ROp::Un { op: Un::IsZero, dst: cond_reg, a: cond_reg });
                let else_lbl = self.new_label();
                self.emit_jumpi(cond_reg, else_lbl);
                let then_term = self.compile_block(then)?;
                if let Some(eb) = els {
                    let end_lbl = if !then_term { Some(self.new_label()) } else { None };
                    if let Some(el) = end_lbl {
                        self.emit_jump(el);
                    }
                    self.place_label(else_lbl);
                    let else_term = self.compile_block(eb)?;
                    if let Some(el) = end_lbl {
                        self.place_label(el);
                    }
                    Ok(then_term && else_term)
                } else {
                    self.place_label(else_lbl);
                    Ok(false)
                }
            }
            TStmt::While { cond, body } => {
                let head = self.new_label();
                let end = self.new_label();
                self.place_label(head);
                let cond_reg = self.alloc_temp();
                self.compile_scalar_into(cond, cond_reg)?;
                self.emit(ROp::Un { op: Un::IsZero, dst: cond_reg, a: cond_reg });
                self.emit_jumpi(cond_reg, end);
                let body_term = self.compile_block(body)?;
                if !body_term {
                    self.emit_jump(head);
                }
                self.place_label(end);
                Ok(false)
            }
            TStmt::For { slot, start, end, body } => {
                let reg = self.slot_reg[*slot].ok_or("for loop slot must be scalar")?;
                self.compile_scalar_into(start, reg)?;
                let end_reg = self.alloc_temp();
                self.compile_scalar_into(end, end_reg)?;
                let head = self.new_label();
                let done = self.new_label();
                self.place_label(head);
                let cond_reg = self.alloc_temp();
                self.emit(ROp::Bin { op: Bin::Lt, dst: cond_reg, a: reg, b: end_reg });
                self.emit(ROp::Un { op: Un::IsZero, dst: cond_reg, a: cond_reg });
                self.emit_jumpi(cond_reg, done);
                let body_term = self.compile_block(body)?;
                if !body_term {
                    let one = self.alloc_temp();
                    self.emit(ROp::Const { dst: one, val: U256::ONE });
                    self.emit(ROp::Bin { op: Bin::Add, dst: reg, a: reg, b: one });
                    self.emit_jump(head);
                }
                self.place_label(done);
                Ok(false)
            }
        };
        self.next_temp = mark;
        out
    }

    fn arr_info(&self, e: &TExpr) -> Result<(Scalar, usize), String> {
        match &e.ty {
            Ty::Arr(sc, n) => Ok((*sc, *n)),
            other => Err(format!("expected array type, got {}", other.name())),
        }
    }

    fn compile_array_into(&mut self, e: &TExpr, dest_addr: u32) -> Result<(), String> {
        let mark = self.next_temp;
        let (sc, len) = self.arr_info(e)?;
        let res = match &e.kind {
            TExprKind::Var(slot) => {
                let src = self.slot_addr(*slot);
                self.copy_mem(sc, len, dest_addr, src);
                Ok(())
            }
            TExprKind::ArrayRepeat(el, n) => {
                if *n != len {
                    return Err("array repeat length mismatch".into());
                }
                let t = self.alloc_temp();
                self.compile_scalar_into(el, t)?;
                let es = sc.elem_size() as u32;
                for i in 0..len {
                    self.emit(ROp::StoreImm {
                        size: store_size(sc),
                        addr: dest_addr + i as u32 * es,
                        val: t,
                    });
                }
                Ok(())
            }
            TExprKind::ArrayList(els) => {
                if els.len() != len {
                    return Err("array literal length mismatch".into());
                }
                let t = self.alloc_temp();
                let es = sc.elem_size() as u32;
                for (i, el) in els.iter().enumerate() {
                    self.compile_scalar_into(el, t)?;
                    self.emit(ROp::StoreImm {
                        size: store_size(sc),
                        addr: dest_addr + i as u32 * es,
                        val: t,
                    });
                }
                Ok(())
            }
            TExprKind::Call(fid, args) => {
                let (rsc, rlen, roff) = match &self.layouts[*fid].ret_meta {
                    RetMeta::Arr(s, n, off) => (*s, *n, *off),
                    RetMeta::Scalar(_) => return Err("scalar call used as array".into()),
                };
                if rsc != sc || rlen != len {
                    return Err("callee array return type mismatch".into());
                }
                self.compile_call(*fid, args, None)?;
                self.copy_mem(sc, len, dest_addr, roff);
                Ok(())
            }
            _ => Err("unsupported array-valued expression in S2r compiler".into()),
        };
        self.next_temp = mark;
        res
    }

    fn compile_call(&mut self, fid: usize, args: &[TExpr], dst: Option<u16>) -> Result<(), String> {
        let nparams = self.prog.funcs[fid].params.len();
        let param_meta = self.layouts[fid].param_meta.clone();
        let stage = self.layout.call_stages.get(self.call_cursor).cloned();
        self.call_cursor += 1;
        if args.len() != nparams {
            return Err("call arity mismatch".into());
        }
        match &self.layouts[fid].ret_meta {
            RetMeta::Scalar(_) => {
                if dst.is_none() {
                    return Err("scalar return call requires destination register".into());
                }
            }
            RetMeta::Arr(_, _, _) => {
                if dst.is_some() {
                    return Err("array return call used in scalar context".into());
                }
            }
        }
        let mark = self.next_temp;
        let tmp = self.alloc_temp();
        if let Some(Some(stage)) = stage {
            if stage.arg_temps.len() != args.len() {
                return Err("internal call staging layout mismatch".into());
            }
            for (arg, tmp_addr) in args.iter().zip(stage.arg_temps.iter()) {
                match &arg.ty {
                    Ty::Arr(_, _) => self.compile_array_into(arg, *tmp_addr)?,
                    _ => {
                        self.compile_scalar_into(arg, tmp)?;
                        self.emit(ROp::StoreImm { size: MemSize::Word, addr: *tmp_addr, val: tmp });
                    }
                }
            }
            for ((arg, pm), tmp_addr) in args.iter().zip(param_meta.iter()).zip(stage.arg_temps.iter()) {
                match &pm.kind {
                    ParamKind::Scalar(_) => {
                        self.emit(ROp::LoadImm { size: MemSize::Word, dst: tmp, addr: *tmp_addr });
                        self.emit(ROp::StoreImm { size: MemSize::Word, addr: pm.offset, val: tmp });
                    }
                    ParamKind::Arr(sc, len) => {
                        let (sc, len) = (*sc, *len);
                        let (asc, alen) = self.arr_info(arg)?;
                        if asc != sc || alen != len {
                            return Err("call array argument type mismatch".into());
                        }
                        self.copy_mem(sc, len, pm.offset, *tmp_addr);
                    }
                }
            }
        } else {
            for (arg, pm) in args.iter().zip(param_meta.iter()) {
                match &pm.kind {
                    ParamKind::Scalar(_) => {
                        self.compile_scalar_into(arg, tmp)?;
                        self.emit(ROp::StoreImm { size: MemSize::Word, addr: pm.offset, val: tmp });
                    }
                    ParamKind::Arr(sc, len) => {
                        let (sc, len) = (*sc, *len);
                        let (asc, alen) = self.arr_info(arg)?;
                        if asc != sc || alen != len {
                            return Err("call array argument type mismatch".into());
                        }
                        self.compile_array_into(arg, pm.offset)?;
                    }
                }
            }
        }
        self.emit(ROp::Call { fid: fid as u16, dst: dst.unwrap_or(NO_REG) });
        self.next_temp = mark;
        Ok(())
    }

    fn compile_index_addr(&mut self, slot: usize, idx: &TExpr) -> Result<u16, String> {
        let (sc, len) = match self.slot_ty(slot) {
            Ty::Arr(sc, len) => (*sc, *len),
            _ => return Err("index base is not an array".into()),
        };
        let base = self.slot_addr(slot);
        let idx_t = self.alloc_temp();
        self.compile_scalar_into(idx, idx_t)?;
        let cond = self.alloc_temp();
        let len_t = self.alloc_temp();
        self.emit(ROp::Const { dst: len_t, val: U256::from_u64(len as u64) });
        self.emit(ROp::Bin { op: Bin::Lt, dst: cond, a: idx_t, b: len_t });
        let ok = self.new_label();
        self.emit_jumpi(cond, ok);
        self.emit(ROp::Trap);
        self.place_label(ok);
        let addr_t = if sc.elem_size() == 1 {
            idx_t
        } else {
            let es_t = self.alloc_temp();
            self.emit(ROp::Const { dst: es_t, val: U256::from_u64(sc.elem_size() as u64) });
            let at = self.alloc_temp();
            self.emit(ROp::Bin { op: Bin::Mul, dst: at, a: idx_t, b: es_t });
            at
        };
        let base_t = self.alloc_temp();
        self.emit(ROp::Const { dst: base_t, val: U256::from_u64(base as u64) });
        self.emit(ROp::Bin { op: Bin::Add, dst: addr_t, a: addr_t, b: base_t });
        self.next_temp = addr_t + 1;
        Ok(addr_t)
    }

    fn compile_scalar_into(&mut self, e: &TExpr, dst: u16) -> Result<(), String> {
        let mark = self.next_temp;
        match &e.kind {
            TExprKind::Int(v) => {
                self.emit(ROp::Const { dst, val: *v });
            }
            TExprKind::Bool(b) => {
                self.emit(ROp::Const { dst, val: U256::from_u64(*b as u64) });
            }
            TExprKind::Var(slot) => {
                let r = self.slot_reg[*slot].ok_or("scalar variable without register")?;
                if r != dst {
                    self.emit(ROp::Mov { dst, src: r });
                }
            }
            TExprKind::Unary(op, inner) => {
                self.compile_scalar_into(inner, dst)?;
                match op {
                    TUnOp::NotLog => self.emit(ROp::Un { op: Un::IsZero, dst, a: dst }),
                    TUnOp::BitNot => {
                        self.emit(ROp::Un { op: Un::Not, dst, a: dst });
                        if let Some(sc) = inner.ty.scalar() {
                            if sc != Scalar::U256 {
                                self.emit_mask(dst, sc);
                            }
                        }
                    }
                }
            }
            TExprKind::Binary(op, l, r) => {
                if matches!(op, TBinOp::And | TBinOp::Or) {
                    let res = self.alloc_temp();
                    self.compile_scalar_into(l, res)?;
                    let end_lbl = self.new_label();
                    if *op == TBinOp::And {
                        let cond = self.alloc_temp();
                        self.emit(ROp::Un { op: Un::IsZero, dst: cond, a: res });
                        self.emit_jumpi(cond, end_lbl);
                    } else {
                        self.emit_jumpi(res, end_lbl);
                    }
                    self.compile_scalar_into(r, res)?;
                    self.place_label(end_lbl);
                    if dst != res {
                        self.emit(ROp::Mov { dst, src: res });
                    }
                    self.next_temp = mark;
                    return Ok(());
                }
                let t1 = self.alloc_temp();
                self.compile_scalar_into(l, t1)?;
                self.compile_scalar_into(r, dst)?;
                let oty = if matches!(
                    op,
                    TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge
                ) {
                    l.ty.clone()
                } else {
                    e.ty.clone()
                };
                let sc = oty.scalar().ok_or("binary op on non-scalar")?;
                match op {
                    TBinOp::Add | TBinOp::Sub | TBinOp::Mul => {
                        let bop = match op {
                            TBinOp::Add => Bin::Add,
                            TBinOp::Sub => Bin::Sub,
                            _ => Bin::Mul,
                        };
                        self.emit(ROp::Bin { op: bop, dst, a: t1, b: dst });
                        if sc != Scalar::U256 {
                            self.emit_mask(dst, sc);
                        }
                    }
                    TBinOp::Div | TBinOp::Rem => {
                        let bop = if *op == TBinOp::Div { Bin::Div } else { Bin::Mod };
                        let rhs_const_nonzero = matches!(&r.kind, TExprKind::Int(v) if !v.is_zero());
                        if rhs_const_nonzero {
                            self.emit(ROp::Bin { op: bop, dst, a: t1, b: dst });
                        } else {
                            let cond = self.alloc_temp();
                            self.emit(ROp::Un { op: Un::IsZero, dst: cond, a: dst });
                            let trap_lbl = self.new_label();
                            let end_lbl = self.new_label();
                            self.emit_jumpi(cond, trap_lbl);
                            self.emit(ROp::Bin { op: bop, dst, a: t1, b: dst });
                            self.emit_jump(end_lbl);
                            self.place_label(trap_lbl);
                            self.emit(ROp::Trap);
                            self.place_label(end_lbl);
                        }
                    }
                    TBinOp::BitAnd => self.emit(ROp::Bin { op: Bin::And, dst, a: t1, b: dst }),
                    TBinOp::BitOr => self.emit(ROp::Bin { op: Bin::Or, dst, a: t1, b: dst }),
                    TBinOp::BitXor => self.emit(ROp::Bin { op: Bin::Xor, dst, a: t1, b: dst }),
                    TBinOp::Shl | TBinOp::Shr => {
                        let mask_k: u64 = match sc {
                            Scalar::U8 => 7,
                            Scalar::U32 => 31,
                            Scalar::U64 => 63,
                            Scalar::U256 => 0xff,
                        };
                        let mk = self.alloc_temp();
                        self.emit(ROp::Const { dst: mk, val: U256::from_u64(mask_k) });
                        self.emit(ROp::Bin { op: Bin::And, dst, a: dst, b: mk });
                        let bop = if *op == TBinOp::Shl { Bin::Shl } else { Bin::Shr };
                        self.emit(ROp::Bin { op: bop, dst, a: t1, b: dst });
                        if *op == TBinOp::Shl && sc != Scalar::U256 {
                            self.emit_mask(dst, sc);
                        }
                    }
                    TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                        match op {
                            TBinOp::Eq => self.emit(ROp::Bin { op: Bin::Eq, dst, a: t1, b: dst }),
                            TBinOp::Ne => {
                                self.emit(ROp::Bin { op: Bin::Eq, dst, a: t1, b: dst });
                                self.emit(ROp::Un { op: Un::IsZero, dst, a: dst });
                            }
                            TBinOp::Lt => self.emit(ROp::Bin { op: Bin::Lt, dst, a: t1, b: dst }),
                            TBinOp::Gt => self.emit(ROp::Bin { op: Bin::Gt, dst, a: t1, b: dst }),
                            TBinOp::Le => {
                                self.emit(ROp::Bin { op: Bin::Gt, dst, a: t1, b: dst });
                                self.emit(ROp::Un { op: Un::IsZero, dst, a: dst });
                            }
                            TBinOp::Ge => {
                                self.emit(ROp::Bin { op: Bin::Lt, dst, a: t1, b: dst });
                                self.emit(ROp::Un { op: Un::IsZero, dst, a: dst });
                            }
                            _ => unreachable!(),
                        }
                    }
                    TBinOp::And | TBinOp::Or => unreachable!(),
                }
            }
            TExprKind::Cast(inner) => {
                self.compile_scalar_into(inner, dst)?;
                let from = inner.ty.scalar().ok_or("cast of non-scalar")?;
                let to = e.ty.scalar().ok_or("cast target non-scalar")?;
                if to != Scalar::U256 && (from == Scalar::U256 || from.bits() > to.bits()) {
                    self.emit_mask(dst, to);
                }
            }
            TExprKind::Call(fid, args) => {
                if matches!(self.layouts[*fid].ret_meta, RetMeta::Arr(_, _, _)) {
                    return Err("array call in scalar context".into());
                }
                self.compile_call(*fid, args, Some(dst))?;
            }
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let left = matches!(e.kind, TExprKind::Rotl(_, _));
                let t1 = self.alloc_temp();
                self.compile_scalar_into(l, t1)?;
                self.compile_scalar_into(r, dst)?;
                if e.ty == Ty::U256 {
                    let bop = if left { Bin::Rotl } else { Bin::Rotr };
                    self.emit(ROp::Bin { op: bop, dst, a: t1, b: dst });
                } else {
                    let sc = e.ty.scalar().ok_or("rotate on non-integer")?;
                    let bits = sc.bits();
                    let mk = self.alloc_temp();
                    self.emit(ROp::Const { dst: mk, val: U256::from_u64((bits - 1) as u64) });
                    self.emit(ROp::Bin { op: Bin::And, dst, a: dst, b: mk });
                    let r1 = self.alloc_temp();
                    let b1 = if left { Bin::Shl } else { Bin::Shr };
                    self.emit(ROp::Bin { op: b1, dst: r1, a: t1, b: dst });
                    let bits_t = self.alloc_temp();
                    self.emit(ROp::Const { dst: bits_t, val: U256::from_u64(bits as u64) });
                    let s = self.alloc_temp();
                    self.emit(ROp::Bin { op: Bin::Sub, dst: s, a: bits_t, b: dst });
                    let m2 = self.alloc_temp();
                    self.emit(ROp::Const { dst: m2, val: U256::from_u64((bits - 1) as u64) });
                    self.emit(ROp::Bin { op: Bin::And, dst: s, a: s, b: m2 });
                    let r2 = self.alloc_temp();
                    let b2 = if left { Bin::Shr } else { Bin::Shl };
                    self.emit(ROp::Bin { op: b2, dst: r2, a: t1, b: s });
                    self.emit(ROp::Bin { op: Bin::Or, dst, a: r1, b: r2 });
                    self.emit_mask(dst, sc);
                }
            }
            TExprKind::Index { slot, idx } => {
                let (sc, _) = match self.slot_ty(*slot) {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("index base is not an array".into()),
                };
                let addr_t = self.compile_index_addr(*slot, idx)?;
                self.emit(ROp::Load { size: load_size(sc), dst, addr: addr_t });
            }
            TExprKind::ArrayRepeat(_, _) | TExprKind::ArrayList(_) => {
                return Err("array literal in scalar context".into());
            }
        }
        self.next_temp = mark;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Validator
// ---------------------------------------------------------------------------

fn check_reg(r: u16, num_regs: u32, fname: &str) -> Result<(), String> {
    if r == NO_REG || r as u32 >= num_regs {
        Err(format!("register operand {r} out of range in `{fname}` (num_regs {num_regs})"))
    } else {
        Ok(())
    }
}

pub fn validate_s2r_module(module: &S2rModule) -> Result<(), String> {
    validate_s2r_module_with_profile(module, &ResourceProfile::default_conservative())
}

pub fn validate_s2r_module_with_profile(module: &S2rModule, profile: &ResourceProfile) -> Result<(), String> {
    profile.validate()?;
    for (fi, f) in module.funcs.iter().enumerate() {
        validate_s2r_function(module, fi, f, profile.max_stack_words)?;
    }
    Ok(())
}

fn validate_s2r_function(
    module: &S2rModule,
    _fi: usize,
    f: &RFunc,
    max_reg_words: usize,
) -> Result<(), String> {
    let n = f.code.len();
    if n == 0 {
        return Err(format!("function `{}` has empty S2r code", f.name));
    }
    if f.num_regs as usize > max_reg_words {
        return Err(format!(
            "function `{}` register file {} exceeds profile max_stack_words {max_reg_words}",
            f.name, f.num_regs
        ));
    }
    for (i, inst) in f.code.iter().enumerate() {
        if inst.gas != rop_gas(&inst.op) {
            return Err(format!("gas metadata mismatch at instruction {i} in `{}`", f.name));
        }
        match inst.op {
            ROp::Const { dst, .. } => check_reg(dst, f.num_regs, &f.name)?,
            ROp::Mov { dst, src } => {
                check_reg(dst, f.num_regs, &f.name)?;
                check_reg(src, f.num_regs, &f.name)?;
            }
            ROp::Bin { dst, a, b, .. } => {
                check_reg(dst, f.num_regs, &f.name)?;
                check_reg(a, f.num_regs, &f.name)?;
                check_reg(b, f.num_regs, &f.name)?;
            }
            ROp::AddMod { dst, a, b, n } | ROp::MulMod { dst, a, b, n } => {
                check_reg(dst, f.num_regs, &f.name)?;
                check_reg(a, f.num_regs, &f.name)?;
                check_reg(b, f.num_regs, &f.name)?;
                check_reg(n, f.num_regs, &f.name)?;
            }
            ROp::Un { dst, a, .. } => {
                check_reg(dst, f.num_regs, &f.name)?;
                check_reg(a, f.num_regs, &f.name)?;
            }
            ROp::Load { dst, addr, .. } => {
                check_reg(dst, f.num_regs, &f.name)?;
                check_reg(addr, f.num_regs, &f.name)?;
            }
            ROp::Store { addr, val, .. } => {
                check_reg(addr, f.num_regs, &f.name)?;
                check_reg(val, f.num_regs, &f.name)?;
            }
            ROp::LoadImm { dst, .. } => check_reg(dst, f.num_regs, &f.name)?,
            ROp::StoreImm { val, .. } => check_reg(val, f.num_regs, &f.name)?,
            ROp::Jump { target } => {
                if target as usize >= n {
                    return Err(format!("jump target {target} out of range in `{}`", f.name));
                }
            }
            ROp::JumpI { cond, target } => {
                check_reg(cond, f.num_regs, &f.name)?;
                if target as usize >= n {
                    return Err(format!("jump target {target} out of range in `{}`", f.name));
                }
            }
            ROp::Call { fid, dst } => {
                if fid as usize >= module.funcs.len() {
                    return Err(format!("CALL to out-of-range function {fid} in `{}`", f.name));
                }
                let scalar_ret = matches!(module.funcs[fid as usize].ret, RetMeta::Scalar(_));
                if scalar_ret {
                    check_reg(dst, f.num_regs, &f.name)?;
                } else if dst != NO_REG {
                    return Err(format!("array-return CALL with dst register in `{}`", f.name));
                }
            }
            ROp::Ret { src } => {
                let scalar_ret = matches!(f.ret, RetMeta::Scalar(_));
                if scalar_ret {
                    check_reg(src, f.num_regs, &f.name)?;
                } else if src != NO_REG {
                    return Err(format!("array-return RET with src register in `{}`", f.name));
                }
            }
            ROp::Trap => {}
        }
    }
    let (blocks, head_block) = compute_blocks(&f.code);
    if blocks != f.blocks || head_block != f.head_block {
        return Err(format!("block metadata mismatch in `{}`", f.name));
    }
    let mut visited = vec![false; n];
    let mut work = vec![0usize];
    while let Some(i) = work.pop() {
        if i >= n {
            return Err(format!("control falls off end of `{}`", f.name));
        }
        if visited[i] {
            continue;
        }
        visited[i] = true;
        match f.code[i].op {
            ROp::Jump { target } => work.push(target as usize),
            ROp::JumpI { target, .. } => {
                work.push(target as usize);
                if i + 1 >= n {
                    return Err(format!("conditional jump falls off end of `{}`", f.name));
                }
                work.push(i + 1);
            }
            ROp::Ret { .. } | ROp::Trap => {}
            _ => {
                if i + 1 >= n {
                    return Err(format!("control falls off end of `{}`", f.name));
                }
                work.push(i + 1);
            }
        }
    }
    for i in 0..n {
        if !visited[i] {
            return Err(format!("unreachable instruction {i} in `{}`", f.name));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

pub fn run_s2r<const GAS: bool>(
    module: &S2rModule,
    entry: usize,
    args: &[Val],
    gas_limit: u64,
) -> Result<ExecResult, Trap> {
    let profile = ResourceProfile::default_conservative().with_gas_limit(gas_limit);
    run_s2r_inner::<GAS, false>(module, entry, args, &profile)
}

pub fn run_s2r_with_profile<const GAS: bool>(
    module: &S2rModule,
    entry: usize,
    args: &[Val],
    profile: &ResourceProfile,
) -> Result<ExecResult, Trap> {
    run_s2r_inner::<GAS, true>(module, entry, args, profile)
}

enum Term {
    Fallthrough,
    Jump(u32),
    JumpI { taken: bool, target: u32 },
    Call { fid: usize, dst: u16 },
    Ret { src: u16 },
}

struct Frame {
    func: usize,
    pc: usize,
    regs: Vec<U256>,
    ret_dst: u16,
}

fn run_s2r_inner<const GAS: bool, const PEAKS: bool>(
    module: &S2rModule,
    entry: usize,
    args: &[Val],
    profile: &ResourceProfile,
) -> Result<ExecResult, Trap> {
    profile.validate().map_err(Trap::InvalidBytecode)?;
    if entry >= module.funcs.len() {
        return Err(Trap::InvalidBytecode("entry function out of range".into()));
    }
    let f = &module.funcs[entry];
    if args.len() != f.params.len() {
        return Err(Trap::InvalidBytecode("argument count mismatch".into()));
    }
    let max_call_depth = profile.max_call_depth;
    let gas_limit = profile.gas_limit;
    let mut mem = Memory::new(profile.max_memory_bytes);
    for (pm, arg) in f.params.iter().zip(args.iter()) {
        let off = pm.offset as usize;
        match &pm.kind {
            ParamKind::Scalar(_) => {
                let v = val_to_u256(arg)?;
                mem.prewrite(off, &v.to_le_bytes())?;
            }
            ParamKind::Arr(sc, len) => match (sc, arg) {
                (Scalar::U8, Val::A8(v)) if v.len() == *len => mem.prewrite(off, v)?,
                (Scalar::U32, Val::A32(v)) if v.len() == *len => {
                    let mut b = Vec::with_capacity(len * 4);
                    for x in v {
                        b.extend_from_slice(&x.to_le_bytes());
                    }
                    mem.prewrite(off, &b)?;
                }
                (Scalar::U64, Val::A64(v)) if v.len() == *len => {
                    let mut b = Vec::with_capacity(len * 8);
                    for x in v {
                        b.extend_from_slice(&x.to_le_bytes());
                    }
                    mem.prewrite(off, &b)?;
                }
                (Scalar::U256, Val::A256(v)) if v.len() == *len => {
                    let mut b = Vec::with_capacity(len * 32);
                    for x in v {
                        b.extend_from_slice(&x.to_le_bytes());
                    }
                    mem.prewrite(off, &b)?;
                }
                _ => return Err(Trap::InvalidBytecode("argument type mismatch".into())),
            },
        }
    }

    let mut frames: Vec<Frame> = vec![Frame {
        func: entry,
        pc: 0,
        regs: vec![U256::ZERO; f.num_regs as usize],
        ret_dst: NO_REG,
    }];
    let mut gas = gas_limit;
    let mut steps: u64 = 0;
    let mut host_scalar: Option<U256> = None;
    let mut done = false;
    let mut peak_stack_words = if PEAKS { f.num_regs as usize } else { 0 };
    let mut peak_call_frames = if PEAKS { 1 } else { 0 };

    while !done {
        let (fi, pc) = {
            let fr = frames.last().unwrap();
            (fr.func, fr.pc)
        };
        let func = &module.funcs[fi];
        if pc >= func.code.len() || pc >= func.head_block.len() {
            return Err(Trap::InvalidBytecode("pc out of range".into()));
        }
        let bi = func.head_block[pc];
        if bi == u32::MAX || bi as usize >= func.blocks.len() {
            return Err(Trap::InvalidBytecode("pc not at a basic-block head".into()));
        }
        let block = func.blocks[bi as usize];
        let mut gs = GState::for_block::<GAS>(gas, block.gas);
        let code = &func.code;
        let res: Result<Term, Trap> = (|| {
            let frame = frames.last_mut().unwrap();
            let regs = &mut frame.regs;
            for idx in block.start as usize..block.end as usize {
                let inst = code[idx];
                gs.begin_inst::<GAS>(inst.gas)?;
                steps += 1;
                match inst.op {
                    ROp::Const { dst, val } => {
                        regs[dst as usize] = val;
                    }
                    ROp::Mov { dst, src } => {
                        if dst != src {
                            regs[dst as usize] = regs[src as usize];
                        }
                    }
                    ROp::Bin { op, dst, a, b } => {
                        let av = regs[a as usize];
                        let bv = regs[b as usize];
                        regs[dst as usize] = op.apply(av, bv);
                    }
                    ROp::AddMod { dst, a, b, n } => {
                        let av = regs[a as usize];
                        let bv = regs[b as usize];
                        let nv = regs[n as usize];
                        regs[dst as usize] = addmod(av, bv, nv);
                    }
                    ROp::MulMod { dst, a, b, n } => {
                        let av = regs[a as usize];
                        let bv = regs[b as usize];
                        let nv = regs[n as usize];
                        regs[dst as usize] = mulmod(av, bv, nv);
                    }
                    ROp::Un { op, dst, a } => {
                        let av = regs[a as usize];
                        regs[dst as usize] = op.apply(av);
                    }
                    ROp::Load { size, dst, addr } => {
                        let addr_v = regs[addr as usize];
                        let a = addr_of(addr_v)?;
                        gs.ensure_mem::<GAS>(&mut mem, a, size.bytes())?;
                        regs[dst as usize] = load_at(&mem, a, size);
                    }
                    ROp::Store { size, addr, val } => {
                        let addr_v = regs[addr as usize];
                        let v = regs[val as usize];
                        let a = addr_of(addr_v)?;
                        gs.ensure_mem::<GAS>(&mut mem, a, size.bytes())?;
                        store_at(&mut mem, a, size, v)?;
                    }
                    ROp::LoadImm { size, dst, addr } => {
                        let a = addr as usize;
                        gs.ensure_mem::<GAS>(&mut mem, a, size.bytes())?;
                        regs[dst as usize] = load_at(&mem, a, size);
                    }
                    ROp::StoreImm { size, addr, val } => {
                        let v = regs[val as usize];
                        let a = addr as usize;
                        gs.ensure_mem::<GAS>(&mut mem, a, size.bytes())?;
                        store_at(&mut mem, a, size, v)?;
                    }
                    ROp::Jump { target } => {
                        return Ok(Term::Jump(target));
                    }
                    ROp::JumpI { cond, target } => {
                        let c = regs[cond as usize];
                        return Ok(Term::JumpI { taken: !c.is_zero(), target });
                    }
                    ROp::Call { fid, dst } => {
                        return Ok(Term::Call { fid: fid as usize, dst });
                    }
                    ROp::Ret { src } => {
                        return Ok(Term::Ret { src });
                    }
                    ROp::Trap => return Err(Trap::TrapOpcode),
                }
            }
            Ok(Term::Fallthrough)
        })();
        let term = match res {
            Ok(t) => t,
            Err(e) => return Err(e),
        };
        gas = gs.final_gas();
        match term {
            Term::Fallthrough => {
                frames.last_mut().unwrap().pc = block.end as usize;
            }
            Term::Jump(target) => {
                frames.last_mut().unwrap().pc = target as usize;
            }
            Term::JumpI { taken, target } => {
                frames.last_mut().unwrap().pc = if taken { target as usize } else { block.end as usize };
            }
            Term::Call { fid, dst } => {
                frames.last_mut().unwrap().pc = block.end as usize;
                if frames.len() >= max_call_depth {
                    return Err(Trap::CallDepth);
                }
                let nregs = module.funcs[fid].num_regs as usize;
                frames.push(Frame {
                    func: fid,
                    pc: 0,
                    regs: vec![U256::ZERO; nregs],
                    ret_dst: dst,
                });
                if PEAKS {
                    if frames.len() > peak_call_frames {
                        peak_call_frames = frames.len();
                    }
                    if nregs > peak_stack_words {
                        peak_stack_words = nregs;
                    }
                }
            }
            Term::Ret { src } => {
                let callee = frames.pop().unwrap();
                let scalar_ret = matches!(module.funcs[callee.func].ret, RetMeta::Scalar(_));
                if scalar_ret {
                    let v = if src != NO_REG { callee.regs[src as usize] } else { U256::ZERO };
                    if let Some(caller) = frames.last_mut() {
                        if callee.ret_dst != NO_REG {
                            caller.regs[callee.ret_dst as usize] = v;
                        }
                    } else {
                        host_scalar = Some(v);
                        done = true;
                    }
                } else if frames.is_empty() {
                    done = true;
                }
                if done {
                    break;
                }
            }
        }
    }

    let ret = &module.funcs[entry].ret;
    let val = match ret {
        RetMeta::Scalar(ty) => {
            let v = host_scalar.ok_or(Trap::NoReturn)?;
            match ty {
                Ty::U8 => Val::U8(v.low_u64() as u8),
                Ty::U32 => Val::U32(v.low_u64() as u32),
                Ty::U64 => Val::U64(v.low_u64()),
                Ty::U256 => Val::U256(v),
                Ty::Bool => Val::Bool(!v.is_zero()),
                _ => return Err(Trap::InvalidBytecode("bad scalar return type".into())),
            }
        }
        RetMeta::Arr(sc, len, off) => {
            let base = *off as usize;
            let es = sc.elem_size();
            let bytes: Vec<u8> = (0..(*len * es)).map(|i| mem.read_byte(base + i)).collect();
            match sc {
                Scalar::U8 => Val::A8(bytes),
                Scalar::U32 => Val::A32(
                    bytes
                        .chunks_exact(4)
                        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                        .collect(),
                ),
                Scalar::U64 => Val::A64(
                    bytes
                        .chunks_exact(8)
                        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                        .collect(),
                ),
                Scalar::U256 => Val::A256(
                    bytes
                        .chunks_exact(32)
                        .map(|c| U256::from_le_bytes(c.try_into().unwrap()))
                        .collect(),
                ),
            }
        }
    };
    let gas_used = if GAS { gas_limit - gas } else { 0 };
    let peak_memory_bytes = std::cmp::max(mem.logical_words() * 32, mem.prewrite_end());
    Ok(ExecResult {
        val,
        gas_used,
        steps,
        peak_stack_words: if PEAKS { peak_stack_words } else { 0 },
        peak_call_frames: if PEAKS { peak_call_frames } else { 0 },
        peak_memory_bytes: if PEAKS { peak_memory_bytes } else { 0 },
    })
}
