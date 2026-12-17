//! S4 — optional Cranelift JIT prototype (comparison only; feature `s4`).
//!
//! Scope and limitations:
//! - toy-language subset: u8/u32/u64/bool scalars, arrays of u8/u32/u64,
//!   non-recursive functions, let/assign/index-assign/if/while/for/return,
//!   casts, shifts/rotates, checked division and array bounds (trap -> status 1);
//! - **u256 is rejected** by this prototype (the benchmarked workloads do not
//!   use u256; S1/S2/S2b/S3 cover the full toy language);
//! - no fuel/gas metering in the JIT (comparison of native code generation only);
//! - generated code runs in-process with host privileges; this is a measurement
//!   prototype, not a verdict-authoritative tier (production explicitly excludes
//!   ambient JIT per the design).
//!
//! ABI: every toy function is compiled to
//! `extern "C" fn(out_ptr: i64, args...: i64) -> i32` where each argument is an
//! i64 scalar word or a pointer to packed little-endian array bytes, `out_ptr`
//! receives the return scalar (8-byte i64) or array bytes, and the return status
//! is 0 for normal return or 1 for a trap. Array arguments are copied into the
//! callee's stack slot on entry (copy-by-value); array copies use a tiny host
//! `jit_memcpy` symbol (memmove semantics).

use std::time::{Duration, Instant};

use crate::lang::ast::*;
use crate::lang::Trap;
use cranelift_codegen::ir::condcodes::IntCC;
use cranelift_codegen::ir::{
    types, AbiParam, Function, InstBuilder, MemFlagsData, StackSlotData, StackSlotKind, UserFuncName, Value,
};
use cranelift_codegen::isa::CallConv;
use cranelift_codegen::Context;
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{default_libcall_names, FuncId, Linkage, Module};

extern "C" fn jit_memcpy(dst: i64, src: i64, len: i64) {
    if dst == src || len <= 0 {
        return;
    }
    unsafe {
        std::ptr::copy(src as *const u8, dst as *mut u8, len as usize);
    }
}

pub struct S4Jit {
    module: JITModule,
    ids: Vec<FuncId>,
    by_name: Vec<(String, usize)>,
    pub compile_time: Duration,
}

fn check_supported(prog: &TProgram) -> Result<(), String> {
    for f in &prog.funcs {
        if matches!(f.ret, Ty::U256 | Ty::Arr(Scalar::U256, _)) {
            return Err(format!("S4 JIT prototype does not support u256 return in `{}`", f.name));
        }
        for ty in &f.slots {
            if matches!(ty, Ty::U256 | Ty::Arr(Scalar::U256, _)) {
                return Err(format!("S4 JIT prototype does not support u256 slot in `{}`", f.name));
            }
        }
    }
    Ok(())
}

pub fn compile(prog: &TProgram) -> Result<S4Jit, String> {
    check_supported(prog)?;
    let t0 = Instant::now();
    let mut builder = JITBuilder::with_flags(&[("opt_level", "speed")], default_libcall_names())
        .map_err(|e| format!("JITBuilder: {e}"))?;
    builder.symbol("jit_memcpy", jit_memcpy as *const () as *const u8);
    let mut module = JITModule::new(builder);

    let mut memcpy_sig = module.make_signature();
    memcpy_sig.call_conv = CallConv::SystemV;
    for _ in 0..3 {
        memcpy_sig.params.push(AbiParam::new(types::I64));
    }
    let memcpy_id = module
        .declare_function("jit_memcpy", Linkage::Import, &memcpy_sig)
        .map_err(|e| format!("declare jit_memcpy: {e}"))?;

    let mut ids: Vec<FuncId> = Vec::new();
    let mut sigs = Vec::new();
    for f in &prog.funcs {
        let mut sig = module.make_signature();
        sig.call_conv = CallConv::SystemV;
        sig.params.push(AbiParam::new(types::I64)); // out_ptr
        for _ in &f.params {
            sig.params.push(AbiParam::new(types::I64));
        }
        sig.returns.push(AbiParam::new(types::I32)); // status
        let id = module
            .declare_function(&format!("toy_{}", f.name), Linkage::Local, &sig)
            .map_err(|e| format!("declare {}: {e}", f.name))?;
        ids.push(id);
        sigs.push(sig);
    }

    for fi in 0..prog.funcs.len() {
        let f = &prog.funcs[fi];
        let mut ctx = Context::new();
        ctx.func = Function::with_name_signature(UserFuncName::user(0, ids[fi].as_u32()), sigs[fi].clone());
        let mut fctx = FunctionBuilderContext::new();
        {
            let mut bcx = FunctionBuilder::new(&mut ctx.func, &mut fctx);
            emit_function(&mut bcx, &mut module, prog, fi, &ids, memcpy_id)
                .map_err(|e| format!("JIT compile `{}`: {e}", f.name))?;
            bcx.seal_all_blocks();
            bcx.finalize(module.target_config());
        }
        module
            .define_function(ids[fi], &mut ctx)
            .map_err(|e| format!("JIT define `{}`: {e}", f.name))?;
        module.clear_context(&mut ctx);
    }
    module.finalize_definitions().map_err(|e| format!("JIT finalize: {e}"))?;
    let compile_time = t0.elapsed();
    Ok(S4Jit { module, ids, by_name: prog.by_name.clone(), compile_time })
}

impl S4Jit {
    fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }

    fn raw_call(&self, name: &str, args: &[i64]) -> Result<(), Trap> {
        let fid = self
            .func_id(name)
            .ok_or_else(|| Trap::InvalidBytecode(format!("missing JIT function {name}")))?;
        let ptr = self.module.get_finalized_function(self.ids[fid]);
        if ptr.is_null() {
            return Err(Trap::InvalidBytecode(format!("null JIT code for {name}")));
        }
        let rc: i32 = unsafe {
            match args.len() {
                1 => {
                    let f: extern "C" fn(i64) -> i32 = std::mem::transmute(ptr);
                    f(args[0])
                }
                2 => {
                    let f: extern "C" fn(i64, i64) -> i32 = std::mem::transmute(ptr);
                    f(args[0], args[1])
                }
                3 => {
                    let f: extern "C" fn(i64, i64, i64) -> i32 = std::mem::transmute(ptr);
                    f(args[0], args[1], args[2])
                }
                4 => {
                    let f: extern "C" fn(i64, i64, i64, i64) -> i32 = std::mem::transmute(ptr);
                    f(args[0], args[1], args[2], args[3])
                }
                5 => {
                    let f: extern "C" fn(i64, i64, i64, i64, i64) -> i32 = std::mem::transmute(ptr);
                    f(args[0], args[1], args[2], args[3], args[4])
                }
                n => return Err(Trap::InvalidBytecode(format!("unsupported JIT arity {n}"))),
            }
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(Trap::TrapOpcode)
        }
    }

    pub fn call_w1_perm(&self, a: [u64; 25], n: u64) -> Result<[u64; 25], Trap> {
        let mut out = [0u64; 25];
        let args = [out.as_mut_ptr() as i64, a.as_ptr() as i64, n as i64];
        self.raw_call("w1_perm", &args)?;
        Ok(out)
    }

    pub fn call_sha3_256(&self, m: [u8; 136], len: u64) -> Result<[u8; 32], Trap> {
        let mut out = [0u8; 32];
        let args = [out.as_mut_ptr() as i64, m.as_ptr() as i64, len as i64];
        self.raw_call("sha3_256", &args)?;
        Ok(out)
    }

    pub fn call_sha3_256_32(&self, m: [u8; 32]) -> Result<[u8; 32], Trap> {
        let mut out = [0u8; 32];
        let args = [out.as_mut_ptr() as i64, m.as_ptr() as i64];
        self.raw_call("sha3_256_32", &args)?;
        Ok(out)
    }

    pub fn call_w2_modmul_chain(&self, a: [u32; 8], b: [u32; 8], n: u64) -> Result<[u32; 8], Trap> {
        let mut out = [0u32; 8];
        let args = [out.as_mut_ptr() as i64, a.as_ptr() as i64, b.as_ptr() as i64, n as i64];
        self.raw_call("w2_modmul_chain", &args)?;
        Ok(out)
    }

    pub fn call_w2_scalarmult(&self, k: [u32; 8], gx: [u32; 8], gy: [u32; 8]) -> Result<[u32; 16], Trap> {
        let mut out = [0u32; 16];
        let args = [
            out.as_mut_ptr() as i64,
            k.as_ptr() as i64,
            gx.as_ptr() as i64,
            gy.as_ptr() as i64,
        ];
        self.raw_call("w2_scalarmult", &args)?;
        Ok(out)
    }

    pub fn call_w3_chain(&self, seed: [u8; 32], n: u64) -> Result<[u8; 32], Trap> {
        let mut out = [0u8; 32];
        let args = [out.as_mut_ptr() as i64, seed.as_ptr() as i64, n as i64];
        self.raw_call("w3_chain", &args)?;
        Ok(out)
    }


}

// ---------------------------------------------------------------------------
// Frontend lowering
// ---------------------------------------------------------------------------

struct Emit<'f, 'a, 'b> {
    bcx: &'b mut FunctionBuilder<'f>,
    module: &'b mut JITModule,
    prog: &'a TProgram,
    func: &'a TFunc,
    func_ids: &'a [FuncId],
    memcpy_id: FuncId,
    memcpy_ref: Option<cranelift_codegen::ir::FuncRef>,
    out_ptr: Value,
    vars: Vec<Option<Variable>>,
    arr_ptrs: Vec<Option<Value>>,
    trap_block: cranelift_codegen::ir::Block,
    trap_used: bool,
}

fn mask_of_ty(ty: &Ty) -> Option<i64> {
    match ty {
        Ty::U8 => Some(0xff),
        Ty::U32 => Some(0xffff_ffff),
        Ty::U64 => None,
        _ => None,
    }
}

impl<'f, 'a, 'b> Emit<'f, 'a, 'b> {
    fn iconst64(&mut self, v: i64) -> Value {
        self.bcx.ins().iconst(types::I64, v)
    }

    fn mask_val(&mut self, v: Value, ty: &Ty) -> Value {
        match mask_of_ty(ty) {
            Some(m) => {
                let m = self.iconst64(m);
                self.bcx.ins().band(v, m)
            }
            None => v,
        }
    }

    fn coerce(&mut self, v: Value, ty: &Ty) -> Value {
        match ty {
            Ty::U8 | Ty::U32 => self.mask_val(v, ty),
            Ty::U64 => v,
            Ty::Bool => {
                let z = self.iconst64(0);
                let c = self.bcx.ins().icmp(IntCC::NotEqual, v, z);
                self.bcx.ins().uextend(types::I64, c)
            }
            _ => v,
        }
    }

    fn new_slot_ptr(&mut self, size: usize) -> Value {
        let slot = self.bcx.create_sized_stack_slot(StackSlotData::new(
            StackSlotKind::ExplicitSlot,
            size.max(1) as u32,
            0,
        ));
        self.bcx.ins().stack_addr(types::I64, slot, 0)
    }

    fn block_addr(&mut self, addr: Value, offset: i32) -> Value {
        if offset == 0 {
            addr
        } else {
            let c = self.iconst64(offset as i64);
            self.bcx.ins().iadd(addr, c)
        }
    }

    fn emit_memcpy(&mut self, dst: Value, src: Value, bytes: usize) {
        let mref = match self.memcpy_ref {
            Some(r) => r,
            None => {
                let r = self.module.declare_func_in_func(self.memcpy_id, &mut self.bcx.func);
                self.memcpy_ref = Some(r);
                r
            }
        };
        let len = self.iconst64(bytes as i64);
        self.bcx.ins().call(mref, &[dst, src, len]);
    }

    fn load_elem(&mut self, addr: Value, sc: Scalar) -> Value {
        match sc {
            Scalar::U8 => self.bcx.ins().uload8(types::I64, MemFlagsData::new(), addr, 0),
            Scalar::U32 => self.bcx.ins().uload32(MemFlagsData::new(), addr, 0),
            Scalar::U64 => self.bcx.ins().load(types::I64, MemFlagsData::new(), addr, 0),
            Scalar::U256 => unreachable!(),
        }
    }

    fn store_elem(&mut self, addr: Value, val: Value, sc: Scalar) {
        match sc {
            Scalar::U8 => {
                self.bcx.ins().istore8(MemFlagsData::new(), val, addr, 0);
            }
            Scalar::U32 => {
                self.bcx.ins().istore32(MemFlagsData::new(), val, addr, 0);
            }
            Scalar::U64 => {
                self.bcx.ins().store(MemFlagsData::new(), val, addr, 0);
            }
            Scalar::U256 => unreachable!(),
        }
    }
}

fn emit_function<'f, 'a, 'b>(
    bcx: &'b mut FunctionBuilder<'f>,
    module: &'b mut JITModule,
    prog: &'a TProgram,
    fi: usize,
    func_ids: &'a [FuncId],
    memcpy_id: FuncId,
) -> Result<(), String> {
    let f = &prog.funcs[fi];
    let entry = bcx.create_block();
    bcx.switch_to_block(entry);
    bcx.append_block_params_for_function_params(entry);
    let params: Vec<Value> = bcx.block_params(entry).to_vec();
    let out_ptr = params[0];
    let trap_block = bcx.create_block();

    let mut vars: Vec<Option<Variable>> = vec![None; f.slots.len()];
    let mut arr_ptrs: Vec<Option<Value>> = vec![None; f.slots.len()];
    for (slot, ty) in f.slots.iter().enumerate() {
        match ty {
            Ty::Arr(sc, n) => {
                if *sc == Scalar::U256 {
                    return Err("u256 arrays unsupported".into());
                }
                let ptr = {
                    let s = bcx.create_sized_stack_slot(StackSlotData::new(
                        StackSlotKind::ExplicitSlot,
                        (sc.elem_size() * n) as u32,
                        0,
                    ));
                    bcx.ins().stack_addr(types::I64, s, 0)
                };
                arr_ptrs[slot] = Some(ptr);
            }
            Ty::U256 => return Err("u256 unsupported".into()),
            _ => {
                vars[slot] = Some(bcx.declare_var(types::I64));
            }
        }
    }
    let mut em = Emit {
        bcx,
        module,
        prog,
        func: f,
        func_ids,
        memcpy_id,
        memcpy_ref: None,
        out_ptr,
        vars,
        arr_ptrs,
        trap_block,
        trap_used: false,
    };

    // Initialize scalar locals to zero, then bind parameters (by value).
    let zero = em.iconst64(0);
    for slot in 0..f.slots.len() {
        if let Some(var) = em.vars[slot] {
            em.bcx.def_var(var, zero);
        }
    }
    for (i, slot) in f.params.iter().enumerate() {
        let ty = &em.func.slots[*slot];
        let pval = params[1 + i];
        match ty {
            Ty::Arr(sc, n) => {
                let dst = em.arr_ptrs[*slot].unwrap();
                let bytes = sc.elem_size() * n;
                em.emit_memcpy(dst, pval, bytes);
            }
            _ => {
                let var = em.vars[*slot].unwrap();
                let v = em.coerce(pval, ty);
                em.bcx.def_var(var, v);
            }
        }
    }

    let mut terminated = false;
    em.compile_block(&f.body, &mut terminated)?;
    if !terminated {
        em.trap_used = true;
        em.bcx.ins().jump(em.trap_block, &[]);
    }
    // Trap block returns status 1.
    em.bcx.switch_to_block(em.trap_block);
    let one = em.bcx.ins().iconst(types::I32, 1);
    em.bcx.ins().return_(&[one]);
    Ok(())
}

impl<'f, 'a, 'b> Emit<'f, 'a, 'b> {
    fn compile_block(&mut self, b: &TBlock, terminated: &mut bool) -> Result<(), String> {
        for s in &b.stmts {
            if *terminated {
                break;
            }
            self.compile_stmt(s, terminated)?;
        }
        Ok(())
    }

    fn compile_stmt(&mut self, s: &TStmt, terminated: &mut bool) -> Result<(), String> {
        match s {
            TStmt::Let { slot, init } => {
                let ty = self.func.slots[*slot].clone();
                match ty {
                    Ty::Arr(sc, n) => {
                        if sc == Scalar::U256 {
                            return Err("u256 array unsupported".into());
                        }
                        let dst = self.arr_ptrs[*slot].ok_or("missing array slot")?;
                        let _ = n;
                        self.compile_array_into(init, dst)?;
                    }
                    Ty::U256 => return Err("u256 unsupported".into()),
                    _ => {
                        let v = self.compile_scalar(init)?;
                        let v = self.coerce(v, &ty);
                        let var = self.vars[*slot].ok_or("missing scalar slot")?;
                        self.bcx.def_var(var, v);
                    }
                }
                Ok(())
            }
            TStmt::Assign { slot, value } => {
                let ty = self.func.slots[*slot].clone();
                match ty {
                    Ty::Arr(sc, _) => {
                        if sc == Scalar::U256 {
                            return Err("u256 array unsupported".into());
                        }
                        let dst = self.arr_ptrs[*slot].ok_or("missing array slot")?;
                        self.compile_array_into(value, dst)
                    }
                    Ty::U256 => Err("u256 unsupported".into()),
                    _ => {
                        let v = self.compile_scalar(value)?;
                        let v = self.coerce(v, &ty);
                        let var = self.vars[*slot].ok_or("missing scalar slot")?;
                        self.bcx.def_var(var, v);
                        Ok(())
                    }
                }
            }
            TStmt::AssignIndex { slot, idx, value } => {
                let (sc, len) = match &self.func.slots[*slot] {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("index assign base not array".into()),
                };
                if sc == Scalar::U256 {
                    return Err("u256 array unsupported".into());
                }
                let base = self.arr_ptrs[*slot].ok_or("missing array slot")?;
                let idx_v = self.compile_scalar(idx)?;
                self.check_bounds(idx_v, len)?;
                let elem_ty = ty_of_scalar_jit(sc);
                let elem_addr = self.elem_addr(base, idx_v, sc);
                let val = self.compile_scalar(value)?;
                let val = self.coerce(val, &elem_ty);
                self.store_elem(elem_addr, val, sc);
                Ok(())
            }
            TStmt::Return(e) => {
                let ret = self.func.ret.clone();
                match ret {
                    Ty::Arr(sc, n) => {
                        if sc == Scalar::U256 {
                            return Err("u256 array return unsupported".into());
                        }
                        let _ = n;
                        let out = self.out_ptr;
                        self.compile_array_into(e, out)?;
                    }
                    Ty::U256 => return Err("u256 return unsupported".into()),
                    _ => {
                        let v = self.compile_scalar(e)?;
                        let v = self.coerce(v, &ret);
                        let out = self.out_ptr;
                        self.bcx.ins().store(MemFlagsData::new(), v, out, 0);
                    }
                }
                let z = self.bcx.ins().iconst(types::I32, 0);
                self.bcx.ins().return_(&[z]);
                *terminated = true;
                Ok(())
            }
            TStmt::ExprStmt(e) => {
                if let Ty::Arr(_, _) = e.ty {
                    let tmp = self.new_slot_ptr(elem_bytes(&e.ty));
                    self.compile_array_into(e, tmp)?;
                } else {
                    let _ = self.compile_scalar(e)?;
                }
                Ok(())
            }
            TStmt::If { cond, then, els } => {
                let c = self.compile_scalar(cond)?;
                match els {
                    None => {
                        let then_b = self.bcx.create_block();
                        let merge = self.bcx.create_block();
                        self.bcx.ins().brif(c, then_b, &[], merge, &[]);
                        self.bcx.switch_to_block(then_b);
                        let mut t1 = false;
                        self.compile_block(then, &mut t1)?;
                        if !t1 {
                            self.bcx.ins().jump(merge, &[]);
                        }
                        self.bcx.switch_to_block(merge);
                        // The false branch always reaches merge, even if the then branch returned.
                        let _ = t1;
                        *terminated = false;
                    }
                    Some(eb) => {
                        let then_b = self.bcx.create_block();
                        let else_b = self.bcx.create_block();
                        let merge = self.bcx.create_block();
                        self.bcx.ins().brif(c, then_b, &[], else_b, &[]);
                        self.bcx.switch_to_block(then_b);
                        let mut t1 = false;
                        self.compile_block(then, &mut t1)?;
                        if !t1 {
                            self.bcx.ins().jump(merge, &[]);
                        }
                        self.bcx.switch_to_block(else_b);
                        let mut t2 = false;
                        self.compile_block(eb, &mut t2)?;
                        if !t2 {
                            self.bcx.ins().jump(merge, &[]);
                        }
                        self.bcx.switch_to_block(merge);
                        if t1 && t2 {
                            self.bcx.ins().jump(self.trap_block, &[]);
                            *terminated = true;
                        } else {
                            *terminated = false;
                        }
                    }
                }
                Ok(())
            }
            TStmt::While { cond, body } => {
                let header = self.bcx.create_block();
                let body_b = self.bcx.create_block();
                let exit = self.bcx.create_block();
                self.bcx.ins().jump(header, &[]);
                self.bcx.switch_to_block(header);
                let c = self.compile_scalar(cond)?;
                self.bcx.ins().brif(c, body_b, &[], exit, &[]);
                self.bcx.switch_to_block(body_b);
                let mut bt = false;
                self.compile_block(body, &mut bt)?;
                if !bt {
                    self.bcx.ins().jump(header, &[]);
                }
                self.bcx.switch_to_block(exit);
                *terminated = false;
                Ok(())
            }
            TStmt::For { slot, start, end, body } => {
                let start_v = self.compile_scalar(start)?;
                let end_v = self.compile_scalar(end)?;
                let var = self.vars[*slot].ok_or("missing for-loop variable")?;
                self.bcx.def_var(var, start_v);
                let header = self.bcx.create_block();
                let body_b = self.bcx.create_block();
                let exit = self.bcx.create_block();
                self.bcx.ins().jump(header, &[]);
                self.bcx.switch_to_block(header);
                let ctr = self.bcx.use_var(var);
                let c = self.bcx.ins().icmp(IntCC::UnsignedLessThan, ctr, end_v);
                self.bcx.ins().brif(c, body_b, &[], exit, &[]);
                self.bcx.switch_to_block(body_b);
                let mut bt = false;
                self.compile_block(body, &mut bt)?;
                if !bt {
                    let cur = self.bcx.use_var(var);
                    let one = self.bcx.ins().iconst(types::I64, 1);
                    let next = self.bcx.ins().iadd(cur, one);
                    self.bcx.def_var(var, next);
                    self.bcx.ins().jump(header, &[]);
                }
                self.bcx.switch_to_block(exit);
                *terminated = false;
                Ok(())
            }
        }
    }

    fn check_bounds(&mut self, idx: Value, len: usize) -> Result<(), String> {
        let limit = self.bcx.ins().iconst(types::I64, len as i64);
        let oob = self.bcx.ins().icmp(IntCC::UnsignedGreaterThanOrEqual, idx, limit);
        let cont = self.bcx.create_block();
        self.trap_used = true;
        self.bcx.ins().brif(oob, self.trap_block, &[], cont, &[]);
        self.bcx.switch_to_block(cont);
        Ok(())
    }

    fn elem_addr(&mut self, base: Value, idx: Value, sc: Scalar) -> Value {
        let es = sc.elem_size();
        let off = if es == 1 {
            idx
        } else {
            let shift = self.bcx.ins().iconst(types::I64, if es == 4 { 2 } else { 3 });
            self.bcx.ins().ishl(idx, shift)
        };
        self.bcx.ins().iadd(base, off)
    }

    fn compile_scalar(&mut self, e: &TExpr) -> Result<Value, String> {
        match &e.kind {
            TExprKind::Int(v) => {
                if matches!(e.ty, Ty::U256) {
                    return Err("u256 integer unsupported".into());
                }
                Ok(self.iconst64(v.low_u64() as i64))
            }
            TExprKind::Bool(b) => Ok(self.iconst64(*b as i64)),
            TExprKind::Var(slot) => {
                if let Some(Some(var)) = self.vars.get(*slot) {
                    Ok(self.bcx.use_var(*var))
                } else {
                    Err("array variable in scalar context".into())
                }
            }
            TExprKind::Unary(op, inner) => match op {
                TUnOp::NotLog => {
                    let v = self.compile_scalar(inner)?;
                    let z = self.iconst64(0);
                    let c = self.bcx.ins().icmp(IntCC::Equal, v, z);
                    Ok(self.bcx.ins().uextend(types::I64, c))
                }
                TUnOp::BitNot => {
                    let v = self.compile_scalar(inner)?;
                    let r = self.bcx.ins().bnot(v);
                    let ty = e.ty.clone();
                    Ok(self.mask_val(r, &ty))
                }
            },
            TExprKind::Cast(inner) => {
                if matches!(e.ty, Ty::U256) || matches!(inner.ty, Ty::U256) {
                    // Only a direct u256 literal cast is representable via low_u64;
                    // reject any other u256 expression.
                    match &inner.kind {
                        TExprKind::Int(v) => {
                            let raw = self.iconst64(v.low_u64() as i64);
                            let ty = e.ty.clone();
                            return Ok(self.mask_val(raw, &ty));
                        }
                        _ => return Err("u256 cast unsupported".into()),
                    }
                }
                let v = self.compile_scalar(inner)?;
                let from_bits = inner.ty.scalar().map(|s| s.bits()).unwrap_or(64);
                let to_bits = e.ty.scalar().map(|s| s.bits()).unwrap_or(64);
                if to_bits < from_bits {
                    let ty = e.ty.clone();
                    Ok(self.mask_val(v, &ty))
                } else {
                    Ok(v)
                }
            }
            TExprKind::Binary(op, l, r) => self.compile_binary(*op, l, r, e),
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let left = matches!(e.kind, TExprKind::Rotl(_, _));
                let x = self.compile_scalar(l)?;
                let k = self.compile_scalar(r)?;
                let sc = e.ty.scalar().ok_or("rotate on non-scalar")?;
                if sc == Scalar::U256 {
                    return Err("u256 rotate unsupported".into());
                }
                let width = sc.bits() as i64;
                let mask = self.iconst64(width - 1);
                let s = self.bcx.ins().band(k, mask);
                let w = self.iconst64(width);
                let diff = self.bcx.ins().isub(w, s);
                let inv = self.bcx.ins().band(diff, mask);
                let (a_shift, b_shift) = if left {
                    (self.bcx.ins().ishl(x, s), self.bcx.ins().ushr(x, inv))
                } else {
                    (self.bcx.ins().ushr(x, s), self.bcx.ins().ishl(x, inv))
                };
                let r = self.bcx.ins().bor(a_shift, b_shift);
                Ok(self.mask_val(r, &e.ty))
            }
            TExprKind::Call(fid, args) => match self.emit_call(*fid, args)? {
                CallRet::Scalar(v) => Ok(v),
                CallRet::Array(_) => Err("array call in scalar context".into()),
            },
            TExprKind::Index { slot, idx } => {
                let (sc, len) = match &self.func.slots[*slot] {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("index base not array".into()),
                };
                if sc == Scalar::U256 {
                    return Err("u256 array unsupported".into());
                }
                let base = self.arr_ptrs[*slot].ok_or("missing array slot")?;
                let idx_v = self.compile_scalar(idx)?;
                self.check_bounds(idx_v, len)?;
                let addr = self.elem_addr(base, idx_v, sc);
                let v = self.load_elem(addr, sc);
                Ok(v)
            }
            TExprKind::ArrayRepeat(_, _) | TExprKind::ArrayList(_) => {
                Err("array literal in scalar context".into())
            }
        }
    }

    fn compile_binary(&mut self, op: TBinOp, l: &TExpr, r: &TExpr, e: &TExpr) -> Result<Value, String> {
        match op {
            TBinOp::And | TBinOp::Or => {
                let lhs = self.compile_scalar(l)?;
                let is_and = op == TBinOp::And;
                let res_ptr = self.new_slot_ptr(8);
                let z = self.iconst64(0);
                let cond = self.bcx.ins().icmp(IntCC::NotEqual, lhs, z);
                let rhs_b = self.bcx.create_block();
                let short_b = self.bcx.create_block();
                let merge = self.bcx.create_block();
                if is_and {
                    self.bcx.ins().brif(cond, rhs_b, &[], short_b, &[]);
                } else {
                    self.bcx.ins().brif(cond, short_b, &[], rhs_b, &[]);
                }
                self.bcx.switch_to_block(short_b);
                let sv = self.iconst64(if is_and { 0 } else { 1 });
                self.bcx.ins().store(MemFlagsData::new(), sv, res_ptr, 0);
                self.bcx.ins().jump(merge, &[]);
                self.bcx.switch_to_block(rhs_b);
                let rv = self.compile_scalar(r)?;
                self.bcx.ins().store(MemFlagsData::new(), rv, res_ptr, 0);
                self.bcx.ins().jump(merge, &[]);
                self.bcx.switch_to_block(merge);
                Ok(self.bcx.ins().load(types::I64, MemFlagsData::new(), res_ptr, 0))
            }
            _ => {
                let lv = self.compile_scalar(l)?;
                let rv = self.compile_scalar(r)?;
                let ty = if matches!(op, TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge) {
                    l.ty.clone()
                } else {
                    e.ty.clone()
                };
                if matches!(ty, Ty::U256) {
                    return Err("u256 binary op unsupported".into());
                }
                let sc = ty.scalar().ok_or("binary op on non-scalar")?;
                if sc == Scalar::U256 {
                    return Err("u256 binary op unsupported".into());
                }
                let out = match op {
                    TBinOp::Add => self.bcx.ins().iadd(lv, rv),
                    TBinOp::Sub => self.bcx.ins().isub(lv, rv),
                    TBinOp::Mul => self.bcx.ins().imul(lv, rv),
                    TBinOp::Div | TBinOp::Rem => {
                        let z = self.iconst64(0);
                        let zerodiv = self.bcx.ins().icmp(IntCC::Equal, rv, z);
                        let cont = self.bcx.create_block();
                        self.trap_used = true;
                        self.bcx.ins().brif(zerodiv, self.trap_block, &[], cont, &[]);
                        self.bcx.switch_to_block(cont);
                        if op == TBinOp::Div {
                            self.bcx.ins().udiv(lv, rv)
                        } else {
                            self.bcx.ins().urem(lv, rv)
                        }
                    }
                    TBinOp::BitAnd => self.bcx.ins().band(lv, rv),
                    TBinOp::BitOr => self.bcx.ins().bor(lv, rv),
                    TBinOp::BitXor => self.bcx.ins().bxor(lv, rv),
                    TBinOp::Shl | TBinOp::Shr => {
                        let width = sc.bits() as i64;
                        let mask = self.iconst64(width - 1);
                        let k = self.bcx.ins().band(rv, mask);
                        if op == TBinOp::Shl {
                            self.bcx.ins().ishl(lv, k)
                        } else {
                            self.bcx.ins().ushr(lv, k)
                        }
                    }
                    TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                        let cc = match op {
                            TBinOp::Eq => IntCC::Equal,
                            TBinOp::Ne => IntCC::NotEqual,
                            TBinOp::Lt => IntCC::UnsignedLessThan,
                            TBinOp::Le => IntCC::UnsignedLessThanOrEqual,
                            TBinOp::Gt => IntCC::UnsignedGreaterThan,
                            TBinOp::Ge => IntCC::UnsignedGreaterThanOrEqual,
                            _ => unreachable!(),
                        };
                        let c = self.bcx.ins().icmp(cc, lv, rv);
                        let v = self.bcx.ins().uextend(types::I64, c);
                        return Ok(v);
                    }
                    TBinOp::And | TBinOp::Or => unreachable!(),
                };
                if matches!(op, TBinOp::Add | TBinOp::Sub | TBinOp::Mul | TBinOp::Shl) {
                    Ok(self.mask_val(out, &ty))
                } else {
                    Ok(out)
                }
            }
        }
    }

    fn compile_array_into(&mut self, e: &TExpr, dest: Value) -> Result<(), String> {
        match &e.kind {
            TExprKind::Var(slot) => {
                let src = self.arr_ptrs[*slot].ok_or("missing source array")?;
                let bytes = elem_bytes(&e.ty);
                self.emit_memcpy(dest, src, bytes);
                Ok(())
            }
            TExprKind::ArrayRepeat(el, n) => {
                let (sc, len) = match &e.ty {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("ArrayRepeat non-array".into()),
                };
                if sc == Scalar::U256 {
                    return Err("u256 array unsupported".into());
                }
                if len != *n {
                    return Err("array length mismatch".into());
                }
                let elem_ty = ty_of_scalar_jit(sc);
                for i in 0..*n {
                    let v = self.compile_scalar(el)?;
                    let v = self.coerce(v, &elem_ty);
                    let addr = self.block_addr(dest, (i * sc.elem_size()) as i32);
                    self.store_elem(addr, v, sc);
                }
                Ok(())
            }
            TExprKind::ArrayList(xs) => {
                let (sc, len) = match &e.ty {
                    Ty::Arr(sc, len) => (*sc, *len),
                    _ => return Err("ArrayList non-array".into()),
                };
                if sc == Scalar::U256 {
                    return Err("u256 array unsupported".into());
                }
                if xs.len() != len {
                    return Err("array length mismatch".into());
                }
                let elem_ty = ty_of_scalar_jit(sc);
                for (i, x) in xs.iter().enumerate() {
                    let v = self.compile_scalar(x)?;
                    let v = self.coerce(v, &elem_ty);
                    let addr = self.block_addr(dest, (i * sc.elem_size()) as i32);
                    self.store_elem(addr, v, sc);
                }
                Ok(())
            }
            TExprKind::Call(fid, args) => match self.emit_call(*fid, args)? {
                CallRet::Array(src) => {
                    let bytes = elem_bytes(&e.ty);
                    self.emit_memcpy(dest, src, bytes);
                    Ok(())
                }
                CallRet::Scalar(_) => Err("scalar call in array context".into()),
            },
            _ => Err("unsupported array-valued expression in JIT".into()),
        }
    }

    fn emit_call(&mut self, fid: usize, args: &[TExpr]) -> Result<CallRet, String> {
        let callee = &self.prog.funcs[fid];
        let ret = callee.ret.clone();
        let out_size = match &ret {
            Ty::U256 => return Err("u256 callee return unsupported".into()),
            Ty::Arr(sc, n) => {
                if *sc == Scalar::U256 {
                    return Err("u256 callee return unsupported".into());
                }
                sc.elem_size() * n
            }
            _ => 8,
        };
        let out_ptr = self.new_slot_ptr(out_size);
        let mut call_args: Vec<Value> = vec![out_ptr];
        // Evaluate arguments left-to-right.
        for (a, pslot) in args.iter().zip(callee.params.iter()) {
            let pty = callee.slots[*pslot].clone();
            match pty {
                Ty::Arr(sc, n) => {
                    if sc == Scalar::U256 {
                        return Err("u256 array parameter unsupported".into());
                    }
                    let ptr = match &a.kind {
                        TExprKind::Var(s) if self.arr_ptrs.get(*s).and_then(|x| *x).is_some() => {
                            self.arr_ptrs[*s].unwrap()
                        }
                        _ => {
                            let tmp = self.new_slot_ptr(sc.elem_size() * n);
                            self.compile_array_into(a, tmp)?;
                            tmp
                        }
                    };
                    call_args.push(ptr);
                }
                Ty::U256 => return Err("u256 parameter unsupported".into()),
                _ => {
                    let v = self.compile_scalar(a)?;
                    let v = self.coerce(v, &pty);
                    call_args.push(v);
                }
            }
        }
        let fref = self.module.declare_func_in_func(self.func_ids[fid], &mut self.bcx.func);
        let call = self.bcx.ins().call(fref, &call_args);
        let st = self.bcx.inst_results(call)[0];
        let z = self.bcx.ins().iconst(types::I32, 0);
        let failed = self.bcx.ins().icmp(IntCC::NotEqual, st, z);
        let cont = self.bcx.create_block();
        self.trap_used = true;
        self.bcx.ins().brif(failed, self.trap_block, &[], cont, &[]);
        self.bcx.switch_to_block(cont);
        match &ret {
            Ty::U256 => Err("u256 return unsupported".into()),
            Ty::Arr(sc, _) => {
                if *sc == Scalar::U256 {
                    Err("u256 return unsupported".into())
                } else {
                    Ok(CallRet::Array(out_ptr))
                }
            }
            _ => {
                let raw = self.bcx.ins().load(types::I64, MemFlagsData::new(), out_ptr, 0);
                let v = self.coerce(raw, &ret);
                Ok(CallRet::Scalar(v))
            }
        }
    }
}

enum CallRet {
    Scalar(Value),
    Array(Value),
}

fn ty_of_scalar_jit(sc: Scalar) -> Ty {
    match sc {
        Scalar::U8 => Ty::U8,
        Scalar::U32 => Ty::U32,
        Scalar::U64 => Ty::U64,
        Scalar::U256 => Ty::U256,
    }
}

fn elem_bytes(ty: &Ty) -> usize {
    match ty {
        Ty::Arr(sc, n) => sc.elem_size() * n,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{load_program, native};

    #[test]
    fn s4_workload_vectors() {
        let w1 = load_program(include_str!("../programs/w1.mbt")).unwrap();
        let j1 = compile(&w1).expect("jit w1");
        let a = [0u64; 25];
        assert_eq!(j1.call_w1_perm(a, 5).unwrap(), native::w1::w1_perm(a, 5));
        let mut buf = [0u8; 136];
        buf[..3].copy_from_slice(b"abc");
        let h = j1.call_sha3_256(buf, 3).unwrap();
        assert_eq!(h, native::w1::sha3_256(&buf, 3));
        let h32 = j1.call_sha3_256_32([0u8; 32]).unwrap();
        assert_eq!(h32, native::w1::sha3_256_32(&[0u8; 32]));

        let w2 = load_program(include_str!("../programs/w2.mbt")).unwrap();
        let j2 = compile(&w2).expect("jit w2");
        let mut pm1 = [0xffff_ffffu32; 8];
        pm1[1] = 0xffff_fffe;
        pm1[0] = 0xffff_fc2e;
        assert_eq!(j2.call_w2_modmul_chain(pm1, pm1, 1).unwrap(), native::w2::w2_modmul_chain(pm1, pm1, 1));
        let gx = [
            0x16f81798, 0x59f2815b, 0x2dce28d9, 0x029bfcdb, 0xce870b07, 0x55a06295, 0xf9dcbbac, 0x79be667e,
        ];
        let gy = [
            0xfb10d4b8, 0x9c47d08f, 0xa6855419, 0xfd17b448, 0x0e1108a8, 0x5da4fbfc, 0x26a3c465, 0x483ada77,
        ];
        let k = [0xdeadbeef, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(j2.call_w2_scalarmult(k, gx, gy).unwrap(), native::w2::w2_scalarmult(k, gx, gy));

        let w3 = load_program(include_str!("../programs/w3.mbt")).unwrap();
        let j3 = compile(&w3).expect("jit w3");
        assert_eq!(j3.call_w3_chain([0u8; 32], 3).unwrap(), native::w3::w3_chain([0u8; 32], 3));
    }
}
