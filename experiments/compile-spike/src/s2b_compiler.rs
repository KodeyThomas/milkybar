//! Compiler from the typed toy-language AST to S2b stack-VM bytecode.
//!
//! Memory model: a single byte-addressed linear memory. Each function has a
//! static frame region (non-overlapping across functions, legal because the
//! toy language forbids recursion): scalar slots are 32-byte little-endian
//! words, arrays are packed little-endian elements, plus a return buffer for
//! array-returning functions. Caller copies arguments into the callee's
//! parameter region, executes CALL, then copies the callee's return buffer.
//! Incorrect-arity/type programs are rejected by the front end before this
//! compiler runs.

use crate::lang::ast::*;
use crate::lang::u256::{U256, SECP256K1_P};
use crate::s2b_vm::*;

pub(crate) fn align8(x: u32) -> u32 {
    (x + 7) & !7
}

fn alloc_mem(cursor: &mut u32, size: usize) -> Result<u32, String> {
    let off = align8(*cursor);
    let end = off as usize + size;
    if end > HARD_MAX_MEMORY_BYTES {
        return Err(format!("static memory layout exceeds {HARD_MAX_MEMORY_BYTES} bytes"));
    }
    *cursor = end as u32;
    Ok(off)
}

fn slot_size(t: &Ty) -> usize {
    match t {
        Ty::Arr(s, n) => s.elem_size() * n,
        _ => 32,
    }
}

fn count_for_block(b: &TBlock) -> usize {
    b.stmts.iter().map(count_for_stmt).sum()
}

fn count_for_stmt(s: &TStmt) -> usize {
    match s {
        TStmt::If { then, els, .. } => count_for_block(then) + els.as_ref().map(count_for_block).unwrap_or(0),
        TStmt::While { body, .. } => count_for_block(body),
        TStmt::For { body, .. } => 1 + count_for_block(body),
        _ => 0,
    }
}

#[derive(Clone)]
pub(crate) struct CallStage {
    pub(crate) arg_temps: Vec<u32>,
}

#[derive(Clone)]
pub(crate) struct FuncLayout {
    pub(crate) slot_addr: Vec<u32>,
    pub(crate) param_meta: Vec<ParamMeta>,
    pub(crate) ret_meta: RetMeta,
    pub(crate) ret_addr: Option<u32>,
    pub(crate) for_end_addrs: Vec<u32>,
    pub(crate) call_stages: Vec<Option<CallStage>>,
}

fn expr_contains_call(e: &TExpr) -> bool {
    match &e.kind {
        TExprKind::Call(_, _) => true,
        TExprKind::Unary(_, x) | TExprKind::Cast(x) | TExprKind::ArrayRepeat(x, _) => expr_contains_call(x),
        TExprKind::Binary(_, a, b) | TExprKind::Rotl(a, b) | TExprKind::Rotr(a, b) => {
            expr_contains_call(a) || expr_contains_call(b)
        }
        TExprKind::Index { idx, .. } => expr_contains_call(idx),
        TExprKind::ArrayList(xs) => xs.iter().any(expr_contains_call),
        _ => false,
    }
}

fn arg_temp_size(ty: &Ty) -> usize {
    match ty {
        Ty::Arr(s, n) => s.elem_size() * n,
        _ => 32,
    }
}

fn collect_call_stages_expr(e: &TExpr, cursor: &mut u32, out: &mut Vec<Option<CallStage>>) -> Result<(), String> {
    match &e.kind {
        TExprKind::Call(_, args) => {
            let needs_stage = args.iter().any(expr_contains_call);
            if needs_stage {
                let mut temps = Vec::new();
                for a in args {
                    temps.push(alloc_mem(cursor, arg_temp_size(&a.ty))?);
                }
                out.push(Some(CallStage { arg_temps: temps }));
            } else {
                out.push(None);
            }
            for a in args {
                collect_call_stages_expr(a, cursor, out)?;
            }
        }
        TExprKind::Unary(_, x) | TExprKind::Cast(x) | TExprKind::ArrayRepeat(x, _) => {
            collect_call_stages_expr(x, cursor, out)?;
        }
        TExprKind::Binary(_, a, b) | TExprKind::Rotl(a, b) | TExprKind::Rotr(a, b) => {
            collect_call_stages_expr(a, cursor, out)?;
            collect_call_stages_expr(b, cursor, out)?;
        }
        TExprKind::Index { idx, .. } => collect_call_stages_expr(idx, cursor, out)?,
        TExprKind::ArrayList(xs) => {
            for x in xs {
                collect_call_stages_expr(x, cursor, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_call_stages_block(b: &TBlock, cursor: &mut u32, out: &mut Vec<Option<CallStage>>) -> Result<(), String> {
    for s in &b.stmts {
        collect_call_stages_stmt(s, cursor, out)?;
    }
    Ok(())
}

fn collect_call_stages_stmt(s: &TStmt, cursor: &mut u32, out: &mut Vec<Option<CallStage>>) -> Result<(), String> {
    match s {
        TStmt::Let { init, .. } => collect_call_stages_expr(init, cursor, out),
        TStmt::Assign { value, .. } => collect_call_stages_expr(value, cursor, out),
        TStmt::AssignIndex { idx, value, .. } => {
            collect_call_stages_expr(idx, cursor, out)?;
            collect_call_stages_expr(value, cursor, out)
        }
        TStmt::Return(e) | TStmt::ExprStmt(e) => collect_call_stages_expr(e, cursor, out),
        TStmt::If { cond, then, els } => {
            collect_call_stages_expr(cond, cursor, out)?;
            collect_call_stages_block(then, cursor, out)?;
            if let Some(eb) = els {
                collect_call_stages_block(eb, cursor, out)?;
            }
            Ok(())
        }
        TStmt::While { cond, body } => {
            collect_call_stages_expr(cond, cursor, out)?;
            collect_call_stages_block(body, cursor, out)
        }
        TStmt::For { start, end, body, .. } => {
            collect_call_stages_expr(start, cursor, out)?;
            collect_call_stages_expr(end, cursor, out)?;
            collect_call_stages_block(body, cursor, out)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrecompileKind {
    KeccakF,
    Secp256k1Mulmod,
}

/// Experimental study options. `compile_s2b` always passes `None`, so fair
/// and production paths are byte-identical to before. Study modules opt in to
/// candidate opcodes and set `precompiles_allowed = true` solely as the
/// validator's opt-in gate.
#[derive(Clone, Copy, Debug, Default)]
pub struct StudyConfig {
    /// Lower u64 rotate/xor/and-not operations to width-64 candidate opcodes.
    pub l64_alu: bool,
    /// Lower array copies in `copy_mem` to a bulk memory-copy candidate.
    pub bulk_memcopy: bool,
    /// Lower the `fp_mul` function body to the existing wide MULMOD opcode.
    pub fp_mul_mulmod: bool,
}

pub(crate) fn layout_program(prog: &TProgram) -> Result<(Vec<FuncLayout>, u32), String> {
    let mut cursor: u32 = 0;
    let mut layouts: Vec<FuncLayout> = Vec::new();
    for f in &prog.funcs {
        let mut slot_addr = vec![0u32; f.slots.len()];
        let mut param_meta = Vec::new();
        for slot in &f.params {
            let ty = &f.slots[*slot];
            let size = slot_size(ty);
            let off = alloc_mem(&mut cursor, size)?;
            slot_addr[*slot] = off;
            let kind = match ty {
                Ty::Arr(s, n) => ParamKind::Arr(*s, *n),
                other => ParamKind::Scalar(other.clone()),
            };
            param_meta.push(ParamMeta { offset: off, kind });
        }
        for (slot, ty) in f.slots.iter().enumerate() {
            if f.params.contains(&slot) {
                continue;
            }
            let off = alloc_mem(&mut cursor, slot_size(ty))?;
            slot_addr[slot] = off;
        }
        let ret_addr = match &f.ret {
            Ty::Arr(s, n) => Some(alloc_mem(&mut cursor, s.elem_size() * n)?),
            _ => None,
        };
        let ret_meta = match &f.ret {
            Ty::Arr(s, n) => RetMeta::Arr(*s, *n, ret_addr.unwrap()),
            other => RetMeta::Scalar(other.clone()),
        };
        let nfor = count_for_block(&f.body);
        let mut for_end_addrs = Vec::new();
        for _ in 0..nfor {
            for_end_addrs.push(alloc_mem(&mut cursor, 32)?);
        }
        let mut call_stages: Vec<Option<CallStage>> = Vec::new();
        collect_call_stages_block(&f.body, &mut cursor, &mut call_stages)?;
        layouts.push(FuncLayout { slot_addr, param_meta, ret_meta, ret_addr, for_end_addrs, call_stages });
    }
    Ok((layouts, cursor))
}

pub fn compile_s2b(prog: &TProgram, precompiles: bool) -> Result<S2bModule, String> {
    compile_s2b_impl(prog, precompiles, None)
}

/// Compile a study variant on the optimized-stack experiment path. The
/// resulting module opts in to study opcodes; it is not accepted by the fair
/// S2b/S2b_opt baselines.
pub fn compile_s2b_study(prog: &TProgram, study: StudyConfig) -> Result<S2bModule, String> {
    compile_s2b_impl(prog, false, Some(study))
}

fn compile_s2b_impl(prog: &TProgram, precompiles: bool, study: Option<StudyConfig>) -> Result<S2bModule, String> {
    let (layouts, cursor) = layout_program(prog)?;
    // Pass 2: emit bytecode per function.
    let mut funcs = Vec::new();
    for (fi, f) in prog.funcs.iter().enumerate() {
        let layout = &layouts[fi];
        let pre = if precompiles {
            match f.name.as_str() {
                "keccak_f" => Some(PrecompileKind::KeccakF),
                "fp_mul" => Some(PrecompileKind::Secp256k1Mulmod),
                _ => None,
            }
        } else {
            None
        };
        let mut c = Emitter {
            prog,
            layouts: &layouts,
            layout,
            fi,
            code: Vec::new(),
            labels: Vec::new(),
            patches: Vec::new(),
            for_cursor: 0,
            call_cursor: 0,
            study,
        };
        let study_fp_mul = study.map(|cfg| cfg.fp_mul_mulmod).unwrap_or(false) && f.name == "fp_mul";
        let terminated = if let Some(pk) = pre {
            c.emit_precompile_body(pk, f)?;
            true
        } else if study_fp_mul {
            c.emit_study_fp_mul(f)?;
            true
        } else {
            c.compile_block(&f.body)?
        };
        if !terminated {
            c.code.push(OP_TRAP);
        }
        c.patch_all()?;
        funcs.push(S2bFunc {
            name: f.name.clone(),
            code: c.code,
            params: layout.param_meta.clone(),
            ret: layout.ret_meta.clone(),
        });
    }
    let module = S2bModule {
        funcs,
        by_name: prog.by_name.clone(),
        memory_size: align8(cursor),
        precompiles_allowed: precompiles || study.is_some(),
    };
    validate_module(&module).map_err(|e| format!("internal S2b validation failure: {e}"))?;
    Ok(module)
}

struct Emitter<'a> {
    prog: &'a TProgram,
    layouts: &'a [FuncLayout],
    layout: &'a FuncLayout,
    fi: usize,
    code: Vec<u8>,
    labels: Vec<Option<u32>>,
    patches: Vec<(usize, usize)>,
    for_cursor: usize,
    call_cursor: usize,
    study: Option<StudyConfig>,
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

    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn place_label(&mut self, l: usize) {
        let pos = self.code.len() as u32;
        self.code.push(OP_JUMPDEST);
        self.labels[l] = Some(pos);
    }

    fn emit_jump(&mut self, op: u8, label: usize) {
        self.code.push(op);
        let pos = self.code.len();
        self.code.extend_from_slice(&[0, 0, 0, 0]);
        self.patches.push((pos, label));
    }

    fn patch_all(&mut self) -> Result<(), String> {
        for (pos, label) in self.patches.clone() {
            let target = self.labels[label].ok_or_else(|| "unplaced label".to_string())?;
            self.code[pos..pos + 4].copy_from_slice(&target.to_be_bytes());
        }
        Ok(())
    }

    fn push_u256(&mut self, v: U256) {
        if v.is_zero() {
            self.code.push(OP_PUSH0);
            return;
        }
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap();
        let n = 32 - first;
        self.code.push(OP_PUSH1 + (n as u8 - 1));
        self.code.extend_from_slice(&be[first..]);
    }

    fn push_u64(&mut self, v: u64) {
        self.push_u256(U256::from_u64(v));
    }

    fn push_addr(&mut self, a: u32) {
        self.push_u64(a as u64);
    }

    fn mask_of(sc: Scalar) -> U256 {
        match sc {
            Scalar::U8 => U256::from_u64(0xff),
            Scalar::U32 => U256::from_u64(0xffff_ffff),
            Scalar::U64 => U256::from_u64(u64::MAX),
            Scalar::U256 => U256::MAX,
        }
    }

    fn emit_mask_and(&mut self, sc: Scalar) {
        let m = Self::mask_of(sc);
        self.push_u256(m);
        self.code.push(OP_AND);
    }

    fn store_op(sc: Scalar) -> u8 {
        match sc {
            Scalar::U8 => OP_MSTORE8,
            Scalar::U32 => OP_MSTORE32,
            Scalar::U64 => OP_MSTORE64,
            Scalar::U256 => OP_MSTORE,
        }
    }

    fn load_op(sc: Scalar) -> u8 {
        match sc {
            Scalar::U8 => OP_MLOAD8,
            Scalar::U32 => OP_MLOAD32,
            Scalar::U64 => OP_MLOAD64,
            Scalar::U256 => OP_MLOAD,
        }
    }

    fn copy_mem(&mut self, sc: Scalar, len: usize, dest: u32, src: u32) {
        if dest == src {
            return;
        }
        if self.study.map(|c| c.bulk_memcopy).unwrap_or(false) {
            let bytes = sc.elem_size() * len;
            self.push_addr(dest);
            self.push_addr(src);
            self.push_u64(bytes as u64);
            self.code.push(OP_CAND_MEMCOPY);
            return;
        }
        match sc {
            Scalar::U8 => {
                let mut off = 0usize;
                while off + 8 <= len {
                    self.push_addr(src + off as u32);
                    self.code.push(OP_MLOAD64);
                    self.push_addr(dest + off as u32);
                    self.code.push(OP_MSTORE64);
                    off += 8;
                }
                while off < len {
                    self.push_addr(src + off as u32);
                    self.code.push(OP_MLOAD8);
                    self.push_addr(dest + off as u32);
                    self.code.push(OP_MSTORE8);
                    off += 1;
                }
            }
            Scalar::U32 => {
                for i in 0..len {
                    let o = (i * 4) as u32;
                    self.push_addr(src + o);
                    self.code.push(OP_MLOAD32);
                    self.push_addr(dest + o);
                    self.code.push(OP_MSTORE32);
                }
            }
            Scalar::U64 => {
                for i in 0..len {
                    let o = (i * 8) as u32;
                    self.push_addr(src + o);
                    self.code.push(OP_MLOAD64);
                    self.push_addr(dest + o);
                    self.code.push(OP_MSTORE64);
                }
            }
            Scalar::U256 => {
                for i in 0..len {
                    let o = (i * 32) as u32;
                    self.push_addr(src + o);
                    self.code.push(OP_MLOAD);
                    self.push_addr(dest + o);
                    self.code.push(OP_MSTORE);
                }
            }
        }
    }

    fn emit_precompile_body(&mut self, pk: PrecompileKind, f: &TFunc) -> Result<(), String> {
        match pk {
            PrecompileKind::KeccakF => {
                if f.params.len() != 1 || f.ret != Ty::Arr(Scalar::U64, 25) {
                    return Err("precompile keccak_f expects (u64[25]) -> u64[25]".into());
                }
                let param_addr = self.layout.slot_addr[f.params[0]];
                let ret_addr = self.layout.ret_addr.ok_or("keccak_f needs array return buffer")?;
                self.copy_mem(Scalar::U64, 25, ret_addr, param_addr);
                self.push_addr(ret_addr);
                self.code.push(OP_PRECOMPILE_KECCAK_F);
                self.code.push(OP_RET);
            }
            PrecompileKind::Secp256k1Mulmod => {
                if f.params.len() != 2 || f.ret != Ty::Arr(Scalar::U32, 8) {
                    return Err("precompile fp_mul expects (u32[8], u32[8]) -> u32[8]".into());
                }
                let a_addr = self.layout.slot_addr[f.params[0]];
                let b_addr = self.layout.slot_addr[f.params[1]];
                let ret_addr = self.layout.ret_addr.ok_or("fp_mul needs array return buffer")?;
                self.push_addr(a_addr);
                self.code.push(OP_MLOAD);
                self.push_addr(b_addr);
                self.code.push(OP_MLOAD);
                self.code.push(OP_PRECOMPILE_SECP256K1_MULMOD);
                self.push_addr(ret_addr);
                self.code.push(OP_MSTORE);
                self.code.push(OP_RET);
            }
        }
        Ok(())
    }

    fn emit_study_fp_mul(&mut self, f: &TFunc) -> Result<(), String> {
        if f.params.len() != 2 || f.ret != Ty::Arr(Scalar::U32, 8) {
            return Err("study fp_mul lowering expects (u32[8], u32[8]) -> u32[8]".into());
        }
        let a_addr = self.layout.slot_addr[f.params[0]];
        let b_addr = self.layout.slot_addr[f.params[1]];
        let ret_addr = self.layout.ret_addr.ok_or("fp_mul needs array return buffer")?;
        self.push_addr(a_addr);
        self.code.push(OP_MLOAD);
        self.push_addr(b_addr);
        self.code.push(OP_MLOAD);
        self.push_u256(SECP256K1_P);
        self.code.push(OP_MULMOD);
        self.push_addr(ret_addr);
        self.code.push(OP_MSTORE);
        self.code.push(OP_RET);
        Ok(())
    }

    fn compile_vec_intrinsic(&mut self, fid: usize, args: &[TExpr]) -> Result<bool, String> {
        let name = self.prog.funcs[fid].name.as_str();
        // Suffixed spellings (`px_vxor_5_25_5`) let a study program declare one
        // stub per array-shape combination while lowering to the same opcode.
        let op = if name.starts_with("px_vxor") {
            OP_CAND_VXOR
        } else if name.starts_with("px_vandn") {
            OP_CAND_VANDN
        } else if name.starts_with("px_vrotl") {
            OP_CAND_VROTL
        } else if name.starts_with("px_vperm") {
            OP_CAND_VPERM
        } else {
            return Ok(false);
        };
        if self.study.is_none() {
            return Err(format!("candidate intrinsic `{name}` used outside study mode"));
        }
        self.call_cursor += 1;
        for a in args {
            match &a.ty {
                Ty::Arr(_, _) => match &a.kind {
                    TExprKind::Var(slot) => self.push_addr(self.slot_addr(*slot)),
                    _ => return Err(format!("candidate intrinsic `{name}` requires array-variable arguments")),
                },
                _ => self.compile_scalar(a)?,
            }
        }
        self.code.push(op);
        Ok(true)
    }

    fn compile_scalar_intrinsic(&mut self, fid: usize, args: &[TExpr]) -> Result<bool, String> {
        let name = self.prog.funcs[fid].name.as_str();
        let op = match name {
            "px_rotl64" => OP_CAND_ROTL64,
            "px_rotr64" => OP_CAND_ROTR64,
            "px_xor64" => OP_CAND_XOR64,
            "px_andn64" => OP_CAND_ANDN64,
            "px_mul64_lo" => OP_CAND_MUL64_LO,
            "px_mul64_hi" => OP_CAND_MUL64_HI,
            "px_add32c" => OP_CAND_ADD32C,
            "px_sub32b" => OP_CAND_SUB32B,
            _ => return Ok(false),
        };
        if self.study.is_none() {
            return Err(format!("candidate intrinsic `{name}` used outside study mode"));
        }
        self.call_cursor += 1;
        for a in args {
            match &a.ty {
                Ty::Arr(_, _) => match &a.kind {
                    TExprKind::Var(slot) => self.push_addr(self.slot_addr(*slot)),
                    _ => return Err(format!("candidate intrinsic `{name}` requires array-variable arguments")),
                },
                _ => self.compile_scalar(a)?,
            }
        }
        self.code.push(op);
        Ok(true)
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
        match s {
            TStmt::Let { slot, init } | TStmt::Assign { slot, value: init } => {
                let addr = self.slot_addr(*slot);
                let arr = match self.slot_ty(*slot) {
                    Ty::Arr(sc, len) => Some((*sc, *len)),
                    _ => None,
                };
                if let Some((sc, len)) = arr {
                    self.compile_array_into(init, addr)?;
                    let _ = (sc, len);
                } else {
                    self.compile_scalar(init)?;
                    self.push_addr(addr);
                    self.code.push(OP_MSTORE);
                }
                Ok(false)
            }
            TStmt::AssignIndex { slot, idx, value } => {
                let sc = match self.slot_ty(*slot) {
                    Ty::Arr(sc, _) => *sc,
                    _ => return Err("AssignIndex on non-array".into()),
                };
                let sc = sc;
                self.compile_index_addr(*slot, idx)?;
                self.compile_scalar(value)?;
                self.code.push(OP_SWAP1); // [addr, val] -> [val, addr]
                self.code.push(Self::store_op(sc));
                Ok(false)
            }
            TStmt::Return(e) => {
                if matches!(self.func().ret, Ty::Arr(_, _)) {
                    let addr = self.layout.ret_addr.ok_or("missing ret buffer")?;
                    self.compile_array_into(e, addr)?;
                } else {
                    self.compile_scalar(e)?;
                }
                self.code.push(OP_RET);
                Ok(true)
            }
            TStmt::ExprStmt(e) => match &e.ty {
                Ty::Arr(_, _) => {
                    if let TExprKind::Call(fid, args) = &e.kind {
                        if self.compile_vec_intrinsic(*fid, args)? {
                            return Ok(false);
                        }
                        self.compile_call(*fid, args)?;
                        Ok(false)
                    } else {
                        Err("S2b compiler does not support discarded non-call array expression statements".into())
                    }
                }
                _ => {
                    self.compile_scalar(e)?;
                    self.code.push(OP_POP);
                    Ok(false)
                }
            },
            TStmt::If { cond, then, els } => {
                self.compile_scalar(cond)?;
                self.code.push(OP_ISZERO);
                let else_lbl = self.new_label();
                self.emit_jump(OP_JUMPI, else_lbl);
                let then_term = self.compile_block(then)?;
                if let Some(eb) = els {
                    let end_lbl = if !then_term { Some(self.new_label()) } else { None };
                    if let Some(el) = end_lbl {
                        self.emit_jump(OP_JUMP, el);
                    }
                    self.place_label(else_lbl);
                    let else_term = self.compile_block(eb)?;
                    if let Some(el) = end_lbl {
                        self.place_label(el);
                    }
                    Ok(then_term && else_term)
                } else {
                    if !then_term {
                        self.emit_jump(OP_JUMP, else_lbl);
                    }
                    self.place_label(else_lbl);
                    Ok(false)
                }
            }
            TStmt::While { cond, body } => {
                let head = self.new_label();
                let end = self.new_label();
                self.place_label(head);
                self.compile_scalar(cond)?;
                self.code.push(OP_ISZERO);
                self.emit_jump(OP_JUMPI, end);
                let body_term = self.compile_block(body)?;
                if !body_term {
                    self.emit_jump(OP_JUMP, head);
                }
                self.place_label(end);
                Ok(false)
            }
            TStmt::For { slot, start, end, body } => {
                let slot_addr = self.slot_addr(*slot);
                self.compile_scalar(start)?;
                self.push_addr(slot_addr);
                self.code.push(OP_MSTORE);
                self.compile_scalar(end)?;
                let end_addr = self.layout.for_end_addrs[self.for_cursor];
                self.for_cursor += 1;
                self.push_addr(end_addr);
                self.code.push(OP_MSTORE);
                let head = self.new_label();
                let done = self.new_label();
                self.place_label(head);
                self.push_addr(slot_addr);
                self.code.push(OP_MLOAD);
                self.push_addr(end_addr);
                self.code.push(OP_MLOAD);
                self.code.push(OP_LT);
                self.code.push(OP_ISZERO);
                self.emit_jump(OP_JUMPI, done);
                let body_term = self.compile_block(body)?;
                if !body_term {
                    self.push_addr(slot_addr);
                    self.code.push(OP_MLOAD);
                    self.code.push(OP_PUSH1);
                    self.code.push(1);
                    self.code.push(OP_ADD);
                    self.push_addr(slot_addr);
                    self.code.push(OP_MSTORE);
                    self.emit_jump(OP_JUMP, head);
                }
                self.place_label(done);
                Ok(false)
            }
        }
    }

    fn arr_info(&self, e: &TExpr) -> Result<(Scalar, usize), String> {
        match &e.ty {
            Ty::Arr(sc, n) => Ok((*sc, *n)),
            other => Err(format!("expected array type, got {}", other.name())),
        }
    }

    fn compile_array_into(&mut self, e: &TExpr, dest_addr: u32) -> Result<(), String> {
        let (sc, len) = self.arr_info(e)?;
        match &e.kind {
            TExprKind::Var(slot) => {
                let src = self.slot_addr(*slot);
                self.copy_mem(sc, len, dest_addr, src);
                Ok(())
            }
            TExprKind::ArrayRepeat(el, n) => {
                if *n != len {
                    return Err("array repeat length mismatch".into());
                }
                let es = sc.elem_size() as u32;
                self.compile_scalar(el)?;
                for i in 0..len {
                    self.code.push(OP_DUP1);
                    self.push_addr(dest_addr + i as u32 * es);
                    self.code.push(Self::store_op(sc));
                }
                self.code.push(OP_POP);
                Ok(())
            }
            TExprKind::ArrayList(els) => {
                if els.len() != len {
                    return Err("array literal length mismatch".into());
                }
                let es = sc.elem_size() as u32;
                for (i, el) in els.iter().enumerate() {
                    self.compile_scalar(el)?;
                    self.push_addr(dest_addr + i as u32 * es);
                    self.code.push(Self::store_op(sc));
                }
                Ok(())
            }
            TExprKind::Call(fid, args) => {
                let callee_ret = match &self.layouts[*fid].ret_meta {
                    RetMeta::Arr(s, n, off) => (*s, *n, *off),
                    RetMeta::Scalar(_) => return Err("scalar call used as array".into()),
                };
                if callee_ret.0 != sc || callee_ret.1 != len {
                    return Err("callee array return type mismatch".into());
                }
                self.compile_call(*fid, args)?;
                self.copy_mem(sc, len, dest_addr, callee_ret.2);
                Ok(())
            }
            _ => Err("unsupported array-valued expression in S2b compiler".into()),
        }
    }

    fn compile_call(&mut self, fid: usize, args: &[TExpr]) -> Result<(), String> {
        let nparams = self.prog.funcs[fid].params.len();
        let param_meta = self.layouts[fid].param_meta.clone();
        let stage = self.layout.call_stages.get(self.call_cursor).cloned();
        self.call_cursor += 1;
        if args.len() != nparams {
            return Err("call arity mismatch".into());
        }
        if let Some(Some(stage)) = stage {
            if stage.arg_temps.len() != args.len() {
                return Err("internal call staging layout mismatch".into());
            }
            // Evaluate all arguments into per-call-site staging memory, then
            // copy into the callee's parameter region. This prevents nested
            // calls to the same callee from clobbering earlier arguments.
            for (arg, tmp) in args.iter().zip(stage.arg_temps.iter()) {
                match &arg.ty {
                    Ty::Arr(sc, len) => {
                        let _ = (sc, len);
                        self.compile_array_into(arg, *tmp)?;
                    }
                    _ => {
                        self.compile_scalar(arg)?;
                        self.push_addr(*tmp);
                        self.code.push(OP_MSTORE);
                    }
                }
            }
            for ((arg, pm), tmp) in args.iter().zip(param_meta.iter()).zip(stage.arg_temps.iter()) {
                match &pm.kind {
                    ParamKind::Scalar(_) => {
                        self.push_addr(*tmp);
                        self.code.push(OP_MLOAD);
                        self.push_addr(pm.offset);
                        self.code.push(OP_MSTORE);
                    }
                    ParamKind::Arr(sc, len) => {
                        let (sc, len) = (*sc, *len);
                        let (asc, alen) = self.arr_info(arg)?;
                        if asc != sc || alen != len {
                            return Err("call array argument type mismatch".into());
                        }
                        self.copy_mem(sc, len, pm.offset, *tmp);
                    }
                }
            }
        } else {
            for (arg, pm) in args.iter().zip(param_meta.iter()) {
                match &pm.kind {
                    ParamKind::Scalar(_) => {
                        self.compile_scalar(arg)?;
                        self.push_addr(pm.offset);
                        self.code.push(OP_MSTORE);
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
        self.code.push(OP_CALL);
        self.code.extend_from_slice(&(fid as u16).to_be_bytes());
        Ok(())
    }

    fn compile_index_addr(&mut self, slot: usize, idx: &TExpr) -> Result<(), String> {
        let (sc, len) = match self.slot_ty(slot) {
            Ty::Arr(sc, len) => (*sc, *len),
            _ => return Err("index base is not an array".into()),
        };
        let base = self.slot_addr(slot);
        self.compile_scalar(idx)?;
        // bounds check: idx < len else trap
        self.code.push(OP_DUP1);
        self.push_u64(len as u64);
        self.code.push(OP_LT);
        let ok = self.new_label();
        self.emit_jump(OP_JUMPI, ok);
        self.code.push(OP_TRAP);
        self.place_label(ok);
        let es = sc.elem_size() as u64;
        if es > 1 {
            self.push_u64(es);
            self.code.push(OP_MUL);
        }
        self.push_addr(base);
        self.code.push(OP_ADD);
        Ok(())
    }

    fn compile_scalar(&mut self, e: &TExpr) -> Result<(), String> {
        match &e.kind {
            TExprKind::Int(v) => {
                self.push_u256(*v);
                Ok(())
            }
            TExprKind::Bool(b) => {
                self.push_u64(*b as u64);
                Ok(())
            }
            TExprKind::Var(slot) => {
                let addr = self.slot_addr(*slot);
                self.push_addr(addr);
                self.code.push(OP_MLOAD);
                Ok(())
            }
            TExprKind::Unary(op, inner) => {
                self.compile_scalar(inner)?;
                match op {
                    TUnOp::NotLog => self.code.push(OP_ISZERO),
                    TUnOp::BitNot => {
                        self.code.push(OP_NOT);
                        if let Some(sc) = inner.ty.scalar() {
                            if sc != Scalar::U256 {
                                self.emit_mask_and(sc);
                            }
                        }
                    }
                }
                Ok(())
            }
            TExprKind::Binary(op, l, r) => {
                if *op == TBinOp::And {
                    self.compile_scalar(l)?;
                    self.code.push(OP_DUP1);
                    self.code.push(OP_ISZERO);
                    let end = self.new_label();
                    self.emit_jump(OP_JUMPI, end);
                    self.code.push(OP_POP);
                    self.compile_scalar(r)?;
                    self.place_label(end);
                    return Ok(());
                }
                if *op == TBinOp::Or {
                    self.compile_scalar(l)?;
                    self.code.push(OP_DUP1);
                    let end = self.new_label();
                    self.emit_jump(OP_JUMPI, end);
                    self.code.push(OP_POP);
                    self.compile_scalar(r)?;
                    self.place_label(end);
                    return Ok(());
                }
                if self.study.map(|c| c.l64_alu).unwrap_or(false) && e.ty == Ty::U64 {
                    if *op == TBinOp::BitXor {
                        self.compile_scalar(l)?;
                        self.compile_scalar(r)?;
                        self.code.push(OP_CAND_XOR64);
                        return Ok(());
                    }
                    if *op == TBinOp::BitAnd && l.ty == Ty::U64 {
                        if let TExprKind::Unary(TUnOp::BitNot, inner) = &l.kind {
                            self.compile_scalar(inner)?;
                            self.compile_scalar(r)?;
                            self.code.push(OP_CAND_ANDN64);
                            return Ok(());
                        }
                    }
                }
                self.compile_scalar(l)?;
                self.compile_scalar(r)?;
                let oty = if matches!(op, TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge) {
                    l.ty.clone()
                } else {
                    e.ty.clone()
                };
                let sc = oty.scalar().unwrap();
                match op {
                    TBinOp::Add | TBinOp::Sub | TBinOp::Mul => {
                        let opc = match op {
                            TBinOp::Add => OP_ADD,
                            TBinOp::Sub => OP_SUB,
                            _ => OP_MUL,
                        };
                        self.code.push(opc);
                        if sc != Scalar::U256 {
                            self.emit_mask_and(sc);
                        }
                    }
                    TBinOp::Div | TBinOp::Rem => {
                        let opc = if *op == TBinOp::Div { OP_DIV } else { OP_MOD };
                        let rhs_const_nonzero = matches!(&r.kind, TExprKind::Int(v) if !v.is_zero());
                        if rhs_const_nonzero {
                            self.code.push(opc);
                        } else {
                            // trap on zero divisor
                            self.code.push(OP_DUP1);
                            self.code.push(OP_ISZERO);
                            let trap_lbl = self.new_label();
                            let end_lbl = self.new_label();
                            self.emit_jump(OP_JUMPI, trap_lbl);
                            self.code.push(opc);
                            self.emit_jump(OP_JUMP, end_lbl);
                            self.place_label(trap_lbl);
                            self.code.push(OP_TRAP);
                            self.place_label(end_lbl);
                        }
                    }
                    TBinOp::BitAnd => self.code.push(OP_AND),
                    TBinOp::BitOr => self.code.push(OP_OR),
                    TBinOp::BitXor => self.code.push(OP_XOR),
                    TBinOp::Shl | TBinOp::Shr => {
                        let mask_k: u64 = match sc {
                            Scalar::U8 => 7,
                            Scalar::U32 => 31,
                            Scalar::U64 => 63,
                            Scalar::U256 => 0xff,
                        };
                        self.push_u64(mask_k);
                        self.code.push(OP_AND);
                        if *op == TBinOp::Shl {
                            self.code.push(OP_SHL);
                            if sc != Scalar::U256 {
                                self.emit_mask_and(sc);
                            }
                        } else {
                            self.code.push(OP_SHR);
                        }
                    }
                    TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                        match op {
                            TBinOp::Eq => self.code.push(OP_EQ),
                            TBinOp::Ne => {
                                self.code.push(OP_EQ);
                                self.code.push(OP_ISZERO);
                            }
                            TBinOp::Lt => self.code.push(OP_LT),
                            TBinOp::Gt => self.code.push(OP_GT),
                            TBinOp::Le => {
                                self.code.push(OP_GT);
                                self.code.push(OP_ISZERO);
                            }
                            TBinOp::Ge => {
                                self.code.push(OP_LT);
                                self.code.push(OP_ISZERO);
                            }
                            _ => unreachable!(),
                        };
                    }
                    _ => return Err("unsupported binary op in S2b".into()),
                }
                Ok(())
            }
            TExprKind::Cast(inner) => {
                self.compile_scalar(inner)?;
                let from = inner.ty.scalar().ok_or("cast of non-scalar")?;
                let to = e.ty.scalar().ok_or("cast target non-scalar")?;
                if to != Scalar::U256 && (from == Scalar::U256 || from.bits() > to.bits()) {
                    self.emit_mask_and(to);
                }
                Ok(())
            }
            TExprKind::Call(fid, args) => {
                if self.compile_scalar_intrinsic(*fid, args)? {
                    return Ok(());
                }
                self.compile_call(*fid, args)?;
                if matches!(self.prog.funcs[*fid].ret, Ty::Arr(_, _)) {
                    return Err("array call in scalar context".into());
                }
                Ok(())
            }
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let left = matches!(e.kind, TExprKind::Rotl(_, _));
                if self.study.map(|c| c.l64_alu).unwrap_or(false) && e.ty == Ty::U64 {
                    self.compile_scalar(l)?;
                    self.compile_scalar(r)?;
                    self.code.push(if left { OP_CAND_ROTL64 } else { OP_CAND_ROTR64 });
                    return Ok(());
                }
                self.compile_scalar(l)?;
                self.compile_scalar(r)?;
                if e.ty == Ty::U256 {
                    self.code.push(if left { OP_ROTL } else { OP_ROTR });
                    return Ok(());
                }
                let sc = e.ty.scalar().ok_or("rotate on non-integer")?;
                let bits = sc.bits();
                // Mask the shift amount to width-1.
                self.push_u64((bits - 1) as u64);
                self.code.push(OP_AND); // [x, k']
                // stack: [x, k']
                self.code.push(OP_DUP1 + 1); // [x, k', x]
                self.code.push(OP_DUP1 + 1); // [x, k', x, k']
                self.code.push(if left { OP_SHL } else { OP_SHR }); // [x, k', r1]
                self.code.push(OP_SWAP1 + 1); // [r1, k', x]
                self.code.push(OP_SWAP1); // [r1, x, k']
                self.push_u64(bits as u64); // [r1, x, k', N]
                self.code.push(OP_SWAP1); // [r1, x, N, k']
                self.code.push(OP_SUB); // [r1, x, N - k']
                self.push_u64((bits - 1) as u64);
                self.code.push(OP_AND); // [r1, x, s]
                self.code.push(if left { OP_SHR } else { OP_SHL }); // [r1, r2]
                self.code.push(OP_OR);
                self.emit_mask_and(sc);
                Ok(())
            }
            TExprKind::Index { slot, idx } => {
                let (sc, _) = match self.slot_ty(*slot) {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("index base is not an array".into()),
                };
                self.compile_index_addr(*slot, idx)?;
                self.code.push(Self::load_op(sc));
                Ok(())
            }
            TExprKind::ArrayRepeat(_, _) | TExprKind::ArrayList(_) => {
                Err("array literal in scalar context".into())
            }
        }
    }
}
