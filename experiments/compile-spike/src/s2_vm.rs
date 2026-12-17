//! S2 — register-based bytecode VM with typed instructions and a fuel counter.
//!
//! Every typecode (u8/u32/u64/u256/bool and arrays of fixed width) has its own
//! register space and its own instruction variants; the VM has no tagged value
//! enum and performs no dynamic type dispatch in its dispatch loop. Array
//! registers live in flat typed buffers inside each call frame.

use crate::lang::ast::*;
use crate::lang::u256::U256;
use crate::lang::Trap;
use crate::lang::Val;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegRef {
    I(u16),
    U(u16),
    A8(u16),
    A32(u16),
    A64(u16),
    A256(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, Debug)]
pub enum Instr {
    Const64 { dst: u16, val: u64 },
    Mov64 { dst: u16, src: u16 },
    Const256 { dst: u16, cid: u32 },
    Mov256 { dst: u16, src: u16 },

    Add8 { dst: u16, a: u16, b: u16 },
    Add32 { dst: u16, a: u16, b: u16 },
    Add64 { dst: u16, a: u16, b: u16 },
    Add256 { dst: u16, a: u16, b: u16 },
    Sub8 { dst: u16, a: u16, b: u16 },
    Sub32 { dst: u16, a: u16, b: u16 },
    Sub64 { dst: u16, a: u16, b: u16 },
    Sub256 { dst: u16, a: u16, b: u16 },
    Mul8 { dst: u16, a: u16, b: u16 },
    Mul32 { dst: u16, a: u16, b: u16 },
    Mul64 { dst: u16, a: u16, b: u16 },
    Mul256 { dst: u16, a: u16, b: u16 },
    Div8 { dst: u16, a: u16, b: u16 },
    Div32 { dst: u16, a: u16, b: u16 },
    Div64 { dst: u16, a: u16, b: u16 },
    Rem8 { dst: u16, a: u16, b: u16 },
    Rem32 { dst: u16, a: u16, b: u16 },
    Rem64 { dst: u16, a: u16, b: u16 },
    And8 { dst: u16, a: u16, b: u16 },
    And32 { dst: u16, a: u16, b: u16 },
    And64 { dst: u16, a: u16, b: u16 },
    And256 { dst: u16, a: u16, b: u16 },
    Or8 { dst: u16, a: u16, b: u16 },
    Or32 { dst: u16, a: u16, b: u16 },
    Or64 { dst: u16, a: u16, b: u16 },
    Or256 { dst: u16, a: u16, b: u16 },
    Xor8 { dst: u16, a: u16, b: u16 },
    Xor32 { dst: u16, a: u16, b: u16 },
    Xor64 { dst: u16, a: u16, b: u16 },
    Xor256 { dst: u16, a: u16, b: u16 },
    Not8 { dst: u16, a: u16 },
    Not32 { dst: u16, a: u16 },
    Not64 { dst: u16, a: u16 },
    Not256 { dst: u16, a: u16 },
    Shl8 { dst: u16, a: u16, b: u16 },
    Shl32 { dst: u16, a: u16, b: u16 },
    Shl64 { dst: u16, a: u16, b: u16 },
    Shl256 { dst: u16, a: u16, b: u16 },
    Shr8 { dst: u16, a: u16, b: u16 },
    Shr32 { dst: u16, a: u16, b: u16 },
    Shr64 { dst: u16, a: u16, b: u16 },
    Shr256 { dst: u16, a: u16, b: u16 },
    Rotl8 { dst: u16, a: u16, b: u16 },
    Rotl32 { dst: u16, a: u16, b: u16 },
    Rotl64 { dst: u16, a: u16, b: u16 },
    Rotl256 { dst: u16, a: u16, b: u16 },
    Rotr8 { dst: u16, a: u16, b: u16 },
    Rotr32 { dst: u16, a: u16, b: u16 },
    Rotr64 { dst: u16, a: u16, b: u16 },
    Rotr256 { dst: u16, a: u16, b: u16 },

    Cmp8 { dst: u16, a: u16, b: u16, op: CmpOp },
    Cmp32 { dst: u16, a: u16, b: u16, op: CmpOp },
    Cmp64 { dst: u16, a: u16, b: u16, op: CmpOp },
    Cmp256 { dst: u16, a: u16, b: u16, op: CmpOp },
    NotBool { dst: u16, a: u16 },

    Cast8 { dst: u16, a: u16 },
    Cast32 { dst: u16, a: u16 },
    Cast64 { dst: u16, a: u16 },
    IntTo256 { dst: u16, src: u16 },
    From256_8 { dst: u16, src: u16 },
    From256_32 { dst: u16, src: u16 },
    From256_64 { dst: u16, src: u16 },
    U256ToIndex { dst: u16, src: u16 },

    LoadArr8 { dst: u16, arr: u16, idx: u16 },
    LoadArr32 { dst: u16, arr: u16, idx: u16 },
    LoadArr64 { dst: u16, arr: u16, idx: u16 },
    LoadArr256 { dst: u16, arr: u16, idx: u16 },
    StoreArr8 { arr: u16, idx: u16, src: u16 },
    StoreArr32 { arr: u16, idx: u16, src: u16 },
    StoreArr64 { arr: u16, idx: u16, src: u16 },
    StoreArr256 { arr: u16, idx: u16, src: u16 },
    CopyArr8 { dst: u16, src: u16 },
    CopyArr32 { dst: u16, src: u16 },
    CopyArr64 { dst: u16, src: u16 },
    CopyArr256 { dst: u16, src: u16 },

    Jmp { target: u32 },
    Jz { cond: u16, target: u32 },
    Jnz { cond: u16, target: u32 },
    Call { call_id: u32 },
    Ret { ret: RegRef },
    NoReturn,
}

#[derive(Clone, Debug)]
pub struct CallInfo {
    pub func: usize,
    pub args: Vec<RegRef>,
    pub dst: RegRef,
}

#[derive(Clone, Debug, Default)]
pub struct Layout {
    pub int_count: usize,
    pub u256_count: usize,
    pub a8_off: Vec<u32>,
    pub a8_len: Vec<u32>,
    pub a8_total: usize,
    pub a32_off: Vec<u32>,
    pub a32_len: Vec<u32>,
    pub a32_total: usize,
    pub a64_off: Vec<u32>,
    pub a64_len: Vec<u32>,
    pub a64_total: usize,
    pub a256_off: Vec<u32>,
    pub a256_len: Vec<u32>,
    pub a256_total: usize,
}

#[derive(Clone, Debug)]
pub struct CompiledFunc {
    pub name: String,
    pub layout: Layout,
    pub param_regs: Vec<RegRef>,
    pub code: Vec<Instr>,
    pub calls: Vec<CallInfo>,
    pub consts256: Vec<U256>,
    pub ret_ty: Ty,
}

#[derive(Clone, Debug)]
pub struct CompiledProgram {
    pub funcs: Vec<CompiledFunc>,
    pub by_name: Vec<(String, usize)>,
}

impl CompiledProgram {
    pub fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }
}

// ---------------------------------------------------------------------------
// Compiler
// ---------------------------------------------------------------------------

pub fn compile(prog: &TProgram) -> Result<CompiledProgram, String> {
    let mut funcs = Vec::new();
    for (fid, f) in prog.funcs.iter().enumerate() {
        let mut c = FuncCompiler {
            layout: Layout::default(),
            slot_regs: Vec::new(),
            code: Vec::new(),
            calls: Vec::new(),
            consts256: Vec::new(),
        };
        for (slot, ty) in f.slots.iter().enumerate() {
            let r = c.alloc_reg(ty)?;
            c.slot_regs.push(r);
            let _ = slot;
        }
        let param_regs: Vec<RegRef> = f.params.iter().map(|s| c.slot_regs[*s]).collect();
        c.compile_block(&f.body)?;
        if !matches!(c.code.last(), Some(Instr::Ret { .. }) | Some(Instr::Jmp { .. })) {
            c.code.push(Instr::NoReturn);
        }
        funcs.push(CompiledFunc {
            name: f.name.clone(),
            layout: c.layout,
            param_regs,
            code: c.code,
            calls: c.calls,
            consts256: c.consts256,
            ret_ty: f.ret.clone(),
        });
        let _ = fid;
    }
    Ok(CompiledProgram { funcs, by_name: prog.by_name.clone() })
}

struct FuncCompiler {
    layout: Layout,
    slot_regs: Vec<RegRef>,
    code: Vec<Instr>,
    calls: Vec<CallInfo>,
    consts256: Vec<U256>,
}

impl FuncCompiler {
    fn alloc_int(&mut self) -> u16 {
        let r = self.layout.int_count as u16;
        self.layout.int_count += 1;
        r
    }
    fn alloc_u256(&mut self) -> u16 {
        let r = self.layout.u256_count as u16;
        self.layout.u256_count += 1;
        r
    }
    fn alloc_arr(&mut self, s: Scalar, len: usize) -> u16 {
        match s {
            Scalar::U8 => {
                let r = self.layout.a8_off.len() as u16;
                self.layout.a8_off.push(self.layout.a8_total as u32);
                self.layout.a8_len.push(len as u32);
                self.layout.a8_total += len;
                r
            }
            Scalar::U32 => {
                let r = self.layout.a32_off.len() as u16;
                self.layout.a32_off.push(self.layout.a32_total as u32);
                self.layout.a32_len.push(len as u32);
                self.layout.a32_total += len;
                r
            }
            Scalar::U64 => {
                let r = self.layout.a64_off.len() as u16;
                self.layout.a64_off.push(self.layout.a64_total as u32);
                self.layout.a64_len.push(len as u32);
                self.layout.a64_total += len;
                r
            }
            Scalar::U256 => {
                let r = self.layout.a256_off.len() as u16;
                self.layout.a256_off.push(self.layout.a256_total as u32);
                self.layout.a256_len.push(len as u32);
                self.layout.a256_total += len;
                r
            }
        }
    }

    fn alloc_reg(&mut self, ty: &Ty) -> Result<RegRef, String> {
        match ty {
            Ty::U8 | Ty::U32 | Ty::U64 | Ty::Bool => Ok(RegRef::I(self.alloc_int())),
            Ty::U256 => Ok(RegRef::U(self.alloc_u256())),
            Ty::Arr(s, n) => Ok(match s {
                Scalar::U8 => RegRef::A8(self.alloc_arr(*s, *n)),
                Scalar::U32 => RegRef::A32(self.alloc_arr(*s, *n)),
                Scalar::U64 => RegRef::A64(self.alloc_arr(*s, *n)),
                Scalar::U256 => RegRef::A256(self.alloc_arr(*s, *n)),
            }),
        }
    }

    fn emit(&mut self, i: Instr) -> usize {
        self.code.push(i);
        self.code.len() - 1
    }

    fn patch_jmp(&mut self, at: usize, target: usize) {
        match &mut self.code[at] {
            Instr::Jmp { target: t } | Instr::Jz { target: t, .. } | Instr::Jnz { target: t, .. } => {
                *t = target as u32;
            }
            _ => unreachable!(),
        }
    }

    fn copy_reg(&mut self, dst: RegRef, src: RegRef) {
        if dst == src {
            return;
        }
        match (dst, src) {
            (RegRef::I(d), RegRef::I(s)) => {
                self.emit(Instr::Mov64 { dst: d, src: s });
            }
            (RegRef::U(d), RegRef::U(s)) => {
                self.emit(Instr::Mov256 { dst: d, src: s });
            }
            (RegRef::A8(d), RegRef::A8(s)) => {
                self.emit(Instr::CopyArr8 { dst: d, src: s });
            }
            (RegRef::A32(d), RegRef::A32(s)) => {
                self.emit(Instr::CopyArr32 { dst: d, src: s });
            }
            (RegRef::A64(d), RegRef::A64(s)) => {
                self.emit(Instr::CopyArr64 { dst: d, src: s });
            }
            (RegRef::A256(d), RegRef::A256(s)) => {
                self.emit(Instr::CopyArr256 { dst: d, src: s });
            }
            _ => unreachable!("type mismatch in copy_reg"),
        }
    }

    fn slot_reg(&self, slot: usize) -> RegRef {
        self.slot_regs[slot]
    }

    fn compile_block(&mut self, b: &TBlock) -> Result<(), String> {
        for s in &b.stmts {
            self.compile_stmt(s)?;
        }
        Ok(())
    }

    fn compile_stmt(&mut self, s: &TStmt) -> Result<(), String> {
        match s {
            TStmt::Let { slot, init } => {
                let src = self.compile_expr(init)?;
                let dst = self.slot_reg(*slot);
                self.copy_reg(dst, src);
            }
            TStmt::Assign { slot, value } => {
                let src = self.compile_expr(value)?;
                let dst = self.slot_reg(*slot);
                self.copy_reg(dst, src);
            }
            TStmt::AssignIndex { slot, idx, value } => {
                let ix = self.compile_index(idx)?;
                let src = self.compile_expr(value)?;
                let arr = self.slot_reg(*slot);
                let idx_reg = match ix {
                    RegRef::I(i) => i,
                    _ => unreachable!(),
                };
                match (arr, src) {
                    (RegRef::A8(a), RegRef::I(s)) => {
                        self.emit(Instr::StoreArr8 { arr: a, idx: idx_reg, src: s });
                    }
                    (RegRef::A32(a), RegRef::I(s)) => {
                        self.emit(Instr::StoreArr32 { arr: a, idx: idx_reg, src: s });
                    }
                    (RegRef::A64(a), RegRef::I(s)) => {
                        self.emit(Instr::StoreArr64 { arr: a, idx: idx_reg, src: s });
                    }
                    (RegRef::A256(a), RegRef::U(s)) => {
                        self.emit(Instr::StoreArr256 { arr: a, idx: idx_reg, src: s });
                    }
                    _ => unreachable!(),
                }
            }
            TStmt::Return(e) => {
                let r = self.compile_expr(e)?;
                self.emit(Instr::Ret { ret: r });
            }
            TStmt::ExprStmt(e) => {
                let _ = self.compile_expr(e)?;
            }
            TStmt::If { cond, then, els } => {
                let c = self.compile_expr(cond)?;
                let ci = as_int(c);
                let jz = self.emit(Instr::Jz { cond: ci, target: 0 });
                self.compile_block(then)?;
                if let Some(eb) = els {
                    let jend = self.emit(Instr::Jmp { target: 0 });
                    let else_pos = self.code.len();
                    self.patch_jmp(jz, else_pos);
                    self.compile_block(eb)?;
                    let end_pos = self.code.len();
                    self.patch_jmp(jend, end_pos);
                } else {
                    let end_pos = self.code.len();
                    self.patch_jmp(jz, end_pos);
                }
            }
            TStmt::While { cond, body } => {
                let head = self.code.len();
                let c = self.compile_expr(cond)?;
                let ci = as_int(c);
                let jz = self.emit(Instr::Jz { cond: ci, target: 0 });
                self.compile_block(body)?;
                self.emit(Instr::Jmp { target: head as u32 });
                let end = self.code.len();
                self.patch_jmp(jz, end);
            }
            TStmt::For { slot, start, end, body } => {
                let s = self.compile_expr(start)?;
                let slot_reg = self.slot_reg(*slot);
                self.copy_reg(slot_reg, s);
                let e = self.compile_expr(end)?;
                let e_reg = as_int(e);
                let one = self.alloc_int();
                self.emit(Instr::Const64 { dst: one, val: 1 });
                let head = self.code.len();
                let cond = self.alloc_int();
                let li = as_int(slot_reg);
                self.emit(Instr::Cmp64 { dst: cond, a: li, b: e_reg, op: CmpOp::Lt });
                let jz = self.emit(Instr::Jz { cond, target: 0 });
                self.compile_block(body)?;
                self.emit(Instr::Add64 { dst: li, a: li, b: one });
                self.emit(Instr::Jmp { target: head as u32 });
                let end_pos = self.code.len();
                self.patch_jmp(jz, end_pos);
            }
        }
        Ok(())
    }

    /// Compile an array index expression to an int register (u64); u256 indices
    /// are range-checked by U256ToIndex.
    fn compile_index(&mut self, e: &TExpr) -> Result<RegRef, String> {
        let r = self.compile_expr(e)?;
        if e.ty == Ty::U256 {
            let src = as_u256(r);
            let dst = self.alloc_int();
            self.emit(Instr::U256ToIndex { dst, src });
            Ok(RegRef::I(dst))
        } else {
            let i = as_int(r);
            // Values are canonical for their width; ensure zero-extension to u64 is
            // guaranteed by typed instructions.
            Ok(RegRef::I(i))
        }
    }

    fn compile_expr(&mut self, e: &TExpr) -> Result<RegRef, String> {
        match &e.kind {
            TExprKind::Int(v) => match e.ty {
                Ty::U8 | Ty::U32 | Ty::U64 => {
                    let dst = self.alloc_int();
                    self.emit(Instr::Const64 { dst, val: v.low_u64() });
                    Ok(RegRef::I(dst))
                }
                Ty::U256 => {
                    let cid = self.consts256.len() as u32;
                    self.consts256.push(*v);
                    let dst = self.alloc_u256();
                    self.emit(Instr::Const256 { dst, cid });
                    Ok(RegRef::U(dst))
                }
                _ => unreachable!(),
            },
            TExprKind::Bool(b) => {
                let dst = self.alloc_int();
                self.emit(Instr::Const64 { dst, val: *b as u64 });
                Ok(RegRef::I(dst))
            }
            TExprKind::Var(slot) => Ok(self.slot_reg(*slot)),
            TExprKind::Unary(op, inner) => {
                let r = self.compile_expr(inner)?;
                match op {
                    TUnOp::NotLog => {
                        let a = as_int(r);
                        let dst = self.alloc_int();
                        self.emit(Instr::NotBool { dst, a });
                        Ok(RegRef::I(dst))
                    }
                    TUnOp::BitNot => {
                        let dst = self.alloc_reg(&inner.ty)?;
                        match (&inner.ty, r, dst) {
                            (Ty::U8, RegRef::I(a), RegRef::I(d)) => {
                                self.emit(Instr::Not8 { dst: d, a });
                            }
                            (Ty::U32, RegRef::I(a), RegRef::I(d)) => {
                                self.emit(Instr::Not32 { dst: d, a });
                            }
                            (Ty::U64, RegRef::I(a), RegRef::I(d)) => {
                                self.emit(Instr::Not64 { dst: d, a });
                            }
                            (Ty::U256, RegRef::U(a), RegRef::U(d)) => {
                                self.emit(Instr::Not256 { dst: d, a });
                            }
                            _ => unreachable!(),
                        }
                        Ok(dst)
                    }
                }
            }
            TExprKind::Binary(op, l, r) => {
                if *op == TBinOp::And || *op == TBinOp::Or {
                    let lr = self.compile_expr(l)?;
                    let li = as_int(lr);
                    let dst = self.alloc_int();
                    self.emit(Instr::Mov64 { dst, src: li });
                    let (branch, jmp_port) = if *op == TBinOp::And {
                        (self.emit(Instr::Jz { cond: li, target: 0 }), true)
                    } else {
                        (self.emit(Instr::Jnz { cond: li, target: 0 }), true)
                    };
                    let rr = self.compile_expr(r)?;
                    let ri = as_int(rr);
                    self.emit(Instr::Mov64 { dst, src: ri });
                    let end = self.code.len();
                    self.patch_jmp(branch, end);
                    let _ = jmp_port;
                    return Ok(RegRef::I(dst));
                }
                let lr = self.compile_expr(l)?;
                let rr = self.compile_expr(r)?;
                let oty = if matches!(op, TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge) {
                    &l.ty
                } else {
                    &e.ty
                };
                match oty {
                    Ty::U8 => {
                        let (a, b) = (as_int(lr), as_int(rr));
                        match op {
                            TBinOp::Add | TBinOp::Sub | TBinOp::Mul | TBinOp::Div | TBinOp::Rem
                            | TBinOp::BitAnd | TBinOp::BitOr | TBinOp::BitXor | TBinOp::Shl | TBinOp::Shr => {
                                let dst = self.alloc_int();
                                let ins = match op {
                                    TBinOp::Add => Instr::Add8 { dst, a, b },
                                    TBinOp::Sub => Instr::Sub8 { dst, a, b },
                                    TBinOp::Mul => Instr::Mul8 { dst, a, b },
                                    TBinOp::Div => Instr::Div8 { dst, a, b },
                                    TBinOp::Rem => Instr::Rem8 { dst, a, b },
                                    TBinOp::BitAnd => Instr::And8 { dst, a, b },
                                    TBinOp::BitOr => Instr::Or8 { dst, a, b },
                                    TBinOp::BitXor => Instr::Xor8 { dst, a, b },
                                    TBinOp::Shl => Instr::Shl8 { dst, a, b },
                                    TBinOp::Shr => Instr::Shr8 { dst, a, b },
                                    _ => unreachable!(),
                                };
                                self.emit(ins);
                                Ok(RegRef::I(dst))
                            }
                            TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                                let dst = self.alloc_int();
                                self.emit(Instr::Cmp8 { dst, a, b, op: cmp_of(*op) });
                                Ok(RegRef::I(dst))
                            }
                            _ => unreachable!(),
                        }
                    }
                    Ty::U32 => {
                        let (a, b) = (as_int(lr), as_int(rr));
                        match op {
                            TBinOp::Add | TBinOp::Sub | TBinOp::Mul | TBinOp::Div | TBinOp::Rem
                            | TBinOp::BitAnd | TBinOp::BitOr | TBinOp::BitXor | TBinOp::Shl | TBinOp::Shr => {
                                let dst = self.alloc_int();
                                let ins = match op {
                                    TBinOp::Add => Instr::Add32 { dst, a, b },
                                    TBinOp::Sub => Instr::Sub32 { dst, a, b },
                                    TBinOp::Mul => Instr::Mul32 { dst, a, b },
                                    TBinOp::Div => Instr::Div32 { dst, a, b },
                                    TBinOp::Rem => Instr::Rem32 { dst, a, b },
                                    TBinOp::BitAnd => Instr::And32 { dst, a, b },
                                    TBinOp::BitOr => Instr::Or32 { dst, a, b },
                                    TBinOp::BitXor => Instr::Xor32 { dst, a, b },
                                    TBinOp::Shl => Instr::Shl32 { dst, a, b },
                                    TBinOp::Shr => Instr::Shr32 { dst, a, b },
                                    _ => unreachable!(),
                                };
                                self.emit(ins);
                                Ok(RegRef::I(dst))
                            }
                            TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                                let dst = self.alloc_int();
                                self.emit(Instr::Cmp32 { dst, a, b, op: cmp_of(*op) });
                                Ok(RegRef::I(dst))
                            }
                            _ => unreachable!(),
                        }
                    }
                    Ty::U64 => {
                        let (a, b) = (as_int(lr), as_int(rr));
                        match op {
                            TBinOp::Add | TBinOp::Sub | TBinOp::Mul | TBinOp::Div | TBinOp::Rem
                            | TBinOp::BitAnd | TBinOp::BitOr | TBinOp::BitXor | TBinOp::Shl | TBinOp::Shr => {
                                let dst = self.alloc_int();
                                let ins = match op {
                                    TBinOp::Add => Instr::Add64 { dst, a, b },
                                    TBinOp::Sub => Instr::Sub64 { dst, a, b },
                                    TBinOp::Mul => Instr::Mul64 { dst, a, b },
                                    TBinOp::Div => Instr::Div64 { dst, a, b },
                                    TBinOp::Rem => Instr::Rem64 { dst, a, b },
                                    TBinOp::BitAnd => Instr::And64 { dst, a, b },
                                    TBinOp::BitOr => Instr::Or64 { dst, a, b },
                                    TBinOp::BitXor => Instr::Xor64 { dst, a, b },
                                    TBinOp::Shl => Instr::Shl64 { dst, a, b },
                                    TBinOp::Shr => Instr::Shr64 { dst, a, b },
                                    _ => unreachable!(),
                                };
                                self.emit(ins);
                                Ok(RegRef::I(dst))
                            }
                            TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                                let dst = self.alloc_int();
                                self.emit(Instr::Cmp64 { dst, a, b, op: cmp_of(*op) });
                                Ok(RegRef::I(dst))
                            }
                            _ => unreachable!(),
                        }
                    }
                    Ty::U256 => {
                        let (a, b) = (as_u256(lr), as_u256(rr));
                        match op {
                            TBinOp::Add | TBinOp::Sub | TBinOp::Mul | TBinOp::BitAnd | TBinOp::BitOr
                            | TBinOp::BitXor | TBinOp::Shl | TBinOp::Shr => {
                                let dst = self.alloc_u256();
                                let ins = match op {
                                    TBinOp::Add => Instr::Add256 { dst, a, b },
                                    TBinOp::Sub => Instr::Sub256 { dst, a, b },
                                    TBinOp::Mul => Instr::Mul256 { dst, a, b },
                                    TBinOp::BitAnd => Instr::And256 { dst, a, b },
                                    TBinOp::BitOr => Instr::Or256 { dst, a, b },
                                    TBinOp::BitXor => Instr::Xor256 { dst, a, b },
                                    TBinOp::Shl => Instr::Shl256 { dst, a, b },
                                    TBinOp::Shr => Instr::Shr256 { dst, a, b },
                                    _ => unreachable!(),
                                };
                                self.emit(ins);
                                Ok(RegRef::U(dst))
                            }
                            TBinOp::Eq | TBinOp::Ne | TBinOp::Lt | TBinOp::Le | TBinOp::Gt | TBinOp::Ge => {
                                let dst = self.alloc_int();
                                self.emit(Instr::Cmp256 { dst, a, b, op: cmp_of(*op) });
                                Ok(RegRef::I(dst))
                            }
                            _ => unreachable!(),
                        }
                    }
                    Ty::Bool => {
                        let (a, b) = (as_int(lr), as_int(rr));
                        let dst = self.alloc_int();
                        let op2 = match op {
                            TBinOp::Eq => CmpOp::Eq,
                            TBinOp::Ne => CmpOp::Ne,
                            _ => unreachable!(),
                        };
                        self.emit(Instr::Cmp64 { dst, a, b, op: op2 });
                        Ok(RegRef::I(dst))
                    }
                    _ => unreachable!(),
                }
            }
            TExprKind::Cast(inner) => {
                let r = self.compile_expr(inner)?;
                match (&inner.ty, &e.ty) {
                    (Ty::U256, Ty::U8) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::From256_8 { dst, src: as_u256(r) });
                        Ok(RegRef::I(dst))
                    }
                    (Ty::U256, Ty::U32) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::From256_32 { dst, src: as_u256(r) });
                        Ok(RegRef::I(dst))
                    }
                    (Ty::U256, Ty::U64) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::From256_64 { dst, src: as_u256(r) });
                        Ok(RegRef::I(dst))
                    }
                    (Ty::U256, Ty::U256) => Ok(r),
                    (_, Ty::U256) => {
                        let dst = self.alloc_u256();
                        self.emit(Instr::IntTo256 { dst, src: as_int(r) });
                        Ok(RegRef::U(dst))
                    }
                    (_, Ty::U8) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::Cast8 { dst, a: as_int(r) });
                        Ok(RegRef::I(dst))
                    }
                    (_, Ty::U32) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::Cast32 { dst, a: as_int(r) });
                        Ok(RegRef::I(dst))
                    }
                    (_, Ty::U64) => {
                        let dst = self.alloc_int();
                        self.emit(Instr::Cast64 { dst, a: as_int(r) });
                        Ok(RegRef::I(dst))
                    }
                    _ => unreachable!(),
                }
            }
            TExprKind::Call(fid, args) => {
                let mut arg_regs = Vec::new();
                for a in args {
                    arg_regs.push(self.compile_expr(a)?);
                }
                let dst = self.alloc_reg(&e.ty)?;
                let call_id = self.calls.len() as u32;
                self.calls.push(CallInfo { func: *fid, args: arg_regs, dst });
                self.emit(Instr::Call { call_id });
                Ok(dst)
            }
            TExprKind::Rotl(l, r) | TExprKind::Rotr(l, r) => {
                let left = matches!(e.kind, TExprKind::Rotl(_, _));
                let lr = self.compile_expr(l)?;
                let rr = self.compile_expr(r)?;
                let dst = self.alloc_reg(&e.ty)?;
                match (&e.ty, lr, rr, dst) {
                    (Ty::U8, RegRef::I(a), RegRef::I(b), RegRef::I(d)) => {
                        self.emit(if left { Instr::Rotl8 { dst: d, a, b } } else { Instr::Rotr8 { dst: d, a, b } });
                    }
                    (Ty::U32, RegRef::I(a), RegRef::I(b), RegRef::I(d)) => {
                        self.emit(if left { Instr::Rotl32 { dst: d, a, b } } else { Instr::Rotr32 { dst: d, a, b } });
                    }
                    (Ty::U64, RegRef::I(a), RegRef::I(b), RegRef::I(d)) => {
                        self.emit(if left { Instr::Rotl64 { dst: d, a, b } } else { Instr::Rotr64 { dst: d, a, b } });
                    }
                    (Ty::U256, RegRef::U(a), RegRef::U(b), RegRef::U(d)) => {
                        self.emit(if left { Instr::Rotl256 { dst: d, a, b } } else { Instr::Rotr256 { dst: d, a, b } });
                    }
                    _ => unreachable!(),
                }
                Ok(dst)
            }
            TExprKind::Index { slot, idx } => {
                let ix = self.compile_index(idx)?;
                let idx_reg = as_int(ix);
                let arr = self.slot_reg(*slot);
                let dst = self.alloc_reg(&e.ty)?;
                match (arr, dst) {
                    (RegRef::A8(a), RegRef::I(d)) => {
                        self.emit(Instr::LoadArr8 { dst: d, arr: a, idx: idx_reg });
                    }
                    (RegRef::A32(a), RegRef::I(d)) => {
                        self.emit(Instr::LoadArr32 { dst: d, arr: a, idx: idx_reg });
                    }
                    (RegRef::A64(a), RegRef::I(d)) => {
                        self.emit(Instr::LoadArr64 { dst: d, arr: a, idx: idx_reg });
                    }
                    (RegRef::A256(a), RegRef::U(d)) => {
                        self.emit(Instr::LoadArr256 { dst: d, arr: a, idx: idx_reg });
                    }
                    _ => unreachable!(),
                }
                Ok(dst)
            }
            TExprKind::ArrayRepeat(el, n) => {
                let Ty::Arr(sc, len) = e.ty.clone() else { unreachable!() };
                let dst_arr = self.alloc_reg(&e.ty)?;
                let elem = self.compile_expr(el)?;
                let idx = self.alloc_int();
                for i in 0..*n {
                    self.emit(Instr::Const64 { dst: idx, val: i as u64 });
                    self.store_elem(dst_arr, idx, elem, sc);
                }
                let _ = len;
                Ok(dst_arr)
            }
            TExprKind::ArrayList(els) => {
                let Ty::Arr(sc, _) = e.ty.clone() else { unreachable!() };
                let dst_arr = self.alloc_reg(&e.ty)?;
                let idx = self.alloc_int();
                for (i, el) in els.iter().enumerate() {
                    let v = self.compile_expr(el)?;
                    self.emit(Instr::Const64 { dst: idx, val: i as u64 });
                    self.store_elem(dst_arr, idx, v, sc);
                }
                Ok(dst_arr)
            }
        }
    }

    fn store_elem(&mut self, arr: RegRef, idx: u16, src: RegRef, sc: Scalar) {
        match (sc, arr, src) {
            (Scalar::U8, RegRef::A8(a), RegRef::I(s)) => {
                self.emit(Instr::StoreArr8 { arr: a, idx, src: s });
            }
            (Scalar::U32, RegRef::A32(a), RegRef::I(s)) => {
                self.emit(Instr::StoreArr32 { arr: a, idx, src: s });
            }
            (Scalar::U64, RegRef::A64(a), RegRef::I(s)) => {
                self.emit(Instr::StoreArr64 { arr: a, idx, src: s });
            }
            (Scalar::U256, RegRef::A256(a), RegRef::U(s)) => {
                self.emit(Instr::StoreArr256 { arr: a, idx, src: s });
            }
            _ => unreachable!(),
        }
    }
}

fn cmp_of(op: TBinOp) -> CmpOp {
    match op {
        TBinOp::Eq => CmpOp::Eq,
        TBinOp::Ne => CmpOp::Ne,
        TBinOp::Lt => CmpOp::Lt,
        TBinOp::Le => CmpOp::Le,
        TBinOp::Gt => CmpOp::Gt,
        TBinOp::Ge => CmpOp::Ge,
        _ => unreachable!(),
    }
}

fn as_int(r: RegRef) -> u16 {
    match r {
        RegRef::I(i) => i,
        _ => unreachable!("expected int register, got {:?}", r),
    }
}

fn as_u256(r: RegRef) -> u16 {
    match r {
        RegRef::U(i) => i,
        _ => unreachable!("expected u256 register"),
    }
}

// ---------------------------------------------------------------------------
// VM
// ---------------------------------------------------------------------------

struct Frame {
    func: usize,
    pc: usize,
    ints: Vec<u64>,
    u256s: Vec<U256>,
    a8: Vec<u8>,
    a32: Vec<u32>,
    a64: Vec<u64>,
    a256: Vec<U256>,
    ret_dst: Option<RegRef>,
}

impl Frame {
    fn new(prog: &CompiledProgram, func: usize, ret_dst: Option<RegRef>) -> Frame {
        let l = &prog.funcs[func].layout;
        Frame {
            func,
            pc: 0,
            ints: vec![0u64; l.int_count],
            u256s: vec![U256::ZERO; l.u256_count],
            a8: vec![0u8; l.a8_total],
            a32: vec![0u32; l.a32_total],
            a64: vec![0u64; l.a64_total],
            a256: vec![U256::ZERO; l.a256_total],
            ret_dst,
        }
    }

    fn read_reg(&self, r: RegRef, layout: &Layout) -> Val {
        match r {
            RegRef::I(i) => Val::U64(self.ints[i as usize]),
            RegRef::U(i) => Val::U256(self.u256s[i as usize]),
            RegRef::A8(i) => {
                let (o, l) = (layout.a8_off[i as usize] as usize, layout.a8_len[i as usize] as usize);
                Val::A8(self.a8[o..o + l].to_vec())
            }
            RegRef::A32(i) => {
                let (o, l) = (layout.a32_off[i as usize] as usize, layout.a32_len[i as usize] as usize);
                Val::A32(self.a32[o..o + l].to_vec())
            }
            RegRef::A64(i) => {
                let (o, l) = (layout.a64_off[i as usize] as usize, layout.a64_len[i as usize] as usize);
                Val::A64(self.a64[o..o + l].to_vec())
            }
            RegRef::A256(i) => {
                let (o, l) = (layout.a256_off[i as usize] as usize, layout.a256_len[i as usize] as usize);
                Val::A256(self.a256[o..o + l].to_vec())
            }
        }
    }

    fn write_val(&mut self, r: RegRef, v: &Val, layout: &Layout) {
        match (r, v) {
            (RegRef::I(i), Val::U8(x)) => self.ints[i as usize] = *x as u64,
            (RegRef::I(i), Val::U32(x)) => self.ints[i as usize] = *x as u64,
            (RegRef::I(i), Val::U64(x)) => self.ints[i as usize] = *x,
            (RegRef::I(i), Val::Bool(x)) => self.ints[i as usize] = *x as u64,
            (RegRef::U(i), Val::U256(x)) => self.u256s[i as usize] = *x,
            (RegRef::A8(i), Val::A8(v)) => {
                let (o, l) = (layout.a8_off[i as usize] as usize, layout.a8_len[i as usize] as usize);
                self.a8[o..o + l].copy_from_slice(&v[..l]);
            }
            (RegRef::A32(i), Val::A32(v)) => {
                let (o, l) = (layout.a32_off[i as usize] as usize, layout.a32_len[i as usize] as usize);
                self.a32[o..o + l].copy_from_slice(&v[..l]);
            }
            (RegRef::A64(i), Val::A64(v)) => {
                let (o, l) = (layout.a64_off[i as usize] as usize, layout.a64_len[i as usize] as usize);
                self.a64[o..o + l].copy_from_slice(&v[..l]);
            }
            (RegRef::A256(i), Val::A256(v)) => {
                let (o, l) = (layout.a256_off[i as usize] as usize, layout.a256_len[i as usize] as usize);
                self.a256[o..o + l].copy_from_slice(&v[..l]);
            }
            _ => unreachable!("write_val type mismatch"),
        }
    }

    /// Copy a value from `self` (source frame + source layout) into `dst_frame`
    /// destination register (destination frame layout).
    fn copy_from(
        dst_frame: &mut Frame,
        dst_layout: &Layout,
        dst: RegRef,
        src_frame: &Frame,
        src_layout: &Layout,
        src: RegRef,
    ) {
        match (dst, src) {
            (RegRef::I(d), RegRef::I(s)) => dst_frame.ints[d as usize] = src_frame.ints[s as usize],
            (RegRef::U(d), RegRef::U(s)) => dst_frame.u256s[d as usize] = src_frame.u256s[s as usize],
            (RegRef::A8(d), RegRef::A8(s)) => {
                let (doff, dlen) = (dst_layout.a8_off[d as usize] as usize, dst_layout.a8_len[d as usize] as usize);
                let (soff, slen) = (src_layout.a8_off[s as usize] as usize, src_layout.a8_len[s as usize] as usize);
                assert_eq!(dlen, slen);
                dst_frame.a8[doff..doff + dlen].copy_from_slice(&src_frame.a8[soff..soff + slen]);
            }
            (RegRef::A32(d), RegRef::A32(s)) => {
                let (doff, dlen) = (dst_layout.a32_off[d as usize] as usize, dst_layout.a32_len[d as usize] as usize);
                let (soff, slen) = (src_layout.a32_off[s as usize] as usize, src_layout.a32_len[s as usize] as usize);
                assert_eq!(dlen, slen);
                dst_frame.a32[doff..doff + dlen].copy_from_slice(&src_frame.a32[soff..soff + slen]);
            }
            (RegRef::A64(d), RegRef::A64(s)) => {
                let (doff, dlen) = (dst_layout.a64_off[d as usize] as usize, dst_layout.a64_len[d as usize] as usize);
                let (soff, slen) = (src_layout.a64_off[s as usize] as usize, src_layout.a64_len[s as usize] as usize);
                assert_eq!(dlen, slen);
                dst_frame.a64[doff..doff + dlen].copy_from_slice(&src_frame.a64[soff..soff + slen]);
            }
            (RegRef::A256(d), RegRef::A256(s)) => {
                let (doff, dlen) = (dst_layout.a256_off[d as usize] as usize, dst_layout.a256_len[d as usize] as usize);
                let (soff, slen) = (src_layout.a256_off[s as usize] as usize, src_layout.a256_len[s as usize] as usize);
                assert_eq!(dlen, slen);
                dst_frame.a256[doff..doff + dlen].copy_from_slice(&src_frame.a256[soff..soff + slen]);
            }
            _ => unreachable!("copy_from type mismatch"),
        }
    }
}

fn cmp_u64(op: CmpOp, a: u64, b: u64) -> u64 {
    let r = match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
    };
    r as u64
}

fn cmp_u256(op: CmpOp, a: U256, b: U256) -> u64 {
    let r = match op {
        CmpOp::Eq => a == b,
        CmpOp::Ne => a != b,
        CmpOp::Lt => a < b,
        CmpOp::Le => a <= b,
        CmpOp::Gt => a > b,
        CmpOp::Ge => a >= b,
    };
    r as u64
}

pub fn run<const FUEL: bool>(
    prog: &CompiledProgram,
    entry: usize,
    args: &[Val],
    fuel_limit: u64,
) -> Result<(Val, u64), Trap> {
    let mut frames: Vec<Frame> = Vec::new();
    let mut entry_frame = Frame::new(prog, entry, None);
    {
        let layout = &prog.funcs[entry].layout;
        let params = &prog.funcs[entry].param_regs;
        for (i, a) in args.iter().enumerate() {
            entry_frame.write_val(params[i], a, layout);
        }
    }
    frames.push(entry_frame);
    let mut fuel = fuel_limit;
    let mut steps: u64 = 0;

    loop {
        if FUEL {
            if fuel == 0 {
                return Err(Trap::OutOfFuel);
            }
            fuel -= 1;
            steps += 1;
        }
        let (fi, pc) = {
            let fr = frames.last().unwrap();
            (fr.func, fr.pc)
        };
        let code = &prog.funcs[fi].code;
        if pc >= code.len() {
            return Err(Trap::NoReturn);
        }
        let instr = code[pc];
        frames.last_mut().unwrap().pc = pc + 1;
        match instr {
            Instr::Const64 { dst, val } => {
                frames.last_mut().unwrap().ints[dst as usize] = val;
            }
            Instr::Mov64 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[src as usize];
            }
            Instr::Const256 { dst, cid } => {
                let v = prog.funcs[fi].consts256[cid as usize];
                frames.last_mut().unwrap().u256s[dst as usize] = v;
            }
            Instr::Mov256 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[src as usize];
            }
            Instr::Add8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).wrapping_add(f.ints[b as usize] as u8) as u64;
            }
            Instr::Add32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).wrapping_add(f.ints[b as usize] as u32) as u64;
            }
            Instr::Add64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].wrapping_add(f.ints[b as usize]);
            }
            Instr::Add256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].wrapping_add(f.u256s[b as usize]);
            }
            Instr::Sub8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).wrapping_sub(f.ints[b as usize] as u8) as u64;
            }
            Instr::Sub32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).wrapping_sub(f.ints[b as usize] as u32) as u64;
            }
            Instr::Sub64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].wrapping_sub(f.ints[b as usize]);
            }
            Instr::Sub256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].wrapping_sub(f.u256s[b as usize]);
            }
            Instr::Mul8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).wrapping_mul(f.ints[b as usize] as u8) as u64;
            }
            Instr::Mul32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).wrapping_mul(f.ints[b as usize] as u32) as u64;
            }
            Instr::Mul64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].wrapping_mul(f.ints[b as usize]);
            }
            Instr::Mul256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].wrapping_mul(f.u256s[b as usize]);
            }
            Instr::Div8 { dst, a, b } | Instr::Rem8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                let (x, y) = (f.ints[a as usize] as u8, f.ints[b as usize] as u8);
                if y == 0 {
                    return Err(Trap::DivideByZero);
                }
                f.ints[dst as usize] = if matches!(instr, Instr::Div8 { .. }) { (x / y) as u64 } else { (x % y) as u64 };
            }
            Instr::Div32 { dst, a, b } | Instr::Rem32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                let (x, y) = (f.ints[a as usize] as u32, f.ints[b as usize] as u32);
                if y == 0 {
                    return Err(Trap::DivideByZero);
                }
                f.ints[dst as usize] = if matches!(instr, Instr::Div32 { .. }) { (x / y) as u64 } else { (x % y) as u64 };
            }
            Instr::Div64 { dst, a, b } | Instr::Rem64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                let (x, y) = (f.ints[a as usize], f.ints[b as usize]);
                if y == 0 {
                    return Err(Trap::DivideByZero);
                }
                f.ints[dst as usize] = if matches!(instr, Instr::Div64 { .. }) { x / y } else { x % y };
            }
            Instr::And8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u8) & (f.ints[b as usize] as u8)) as u64;
            }
            Instr::And32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u32) & (f.ints[b as usize] as u32)) as u64;
            }
            Instr::And64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize] & f.ints[b as usize];
            }
            Instr::And256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].bitand(f.u256s[b as usize]);
            }
            Instr::Or8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u8) | (f.ints[b as usize] as u8)) as u64;
            }
            Instr::Or32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u32) | (f.ints[b as usize] as u32)) as u64;
            }
            Instr::Or64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize] | f.ints[b as usize];
            }
            Instr::Or256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].bitor(f.u256s[b as usize]);
            }
            Instr::Xor8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u8) ^ (f.ints[b as usize] as u8)) as u64;
            }
            Instr::Xor32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = ((f.ints[a as usize] as u32) ^ (f.ints[b as usize] as u32)) as u64;
            }
            Instr::Xor64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize] ^ f.ints[b as usize];
            }
            Instr::Xor256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].bitxor(f.u256s[b as usize]);
            }
            Instr::Not8 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (!(f.ints[a as usize] as u8)) as u64;
            }
            Instr::Not32 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (!(f.ints[a as usize] as u32)) as u64;
            }
            Instr::Not64 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = !f.ints[a as usize];
            }
            Instr::Not256 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].bitnot();
            }
            Instr::Shl8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).wrapping_shl(f.ints[b as usize] as u32) as u64;
            }
            Instr::Shl32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).wrapping_shl(f.ints[b as usize] as u32) as u64;
            }
            Instr::Shl64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].wrapping_shl(f.ints[b as usize] as u32);
            }
            Instr::Shl256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].wrapping_shl(f.u256s[b as usize]);
            }
            Instr::Shr8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).wrapping_shr(f.ints[b as usize] as u32) as u64;
            }
            Instr::Shr32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).wrapping_shr(f.ints[b as usize] as u32) as u64;
            }
            Instr::Shr64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].wrapping_shr(f.ints[b as usize] as u32);
            }
            Instr::Shr256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].wrapping_shr(f.u256s[b as usize]);
            }
            Instr::Rotl8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).rotate_left((f.ints[b as usize] & 7) as u32) as u64;
            }
            Instr::Rotl32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).rotate_left((f.ints[b as usize] & 31) as u32) as u64;
            }
            Instr::Rotl64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].rotate_left((f.ints[b as usize] & 63) as u32);
            }
            Instr::Rotl256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].rotl(f.u256s[b as usize]);
            }
            Instr::Rotr8 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u8).rotate_right((f.ints[b as usize] & 7) as u32) as u64;
            }
            Instr::Rotr32 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] as u32).rotate_right((f.ints[b as usize] & 31) as u32) as u64;
            }
            Instr::Rotr64 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize].rotate_right((f.ints[b as usize] & 63) as u32);
            }
            Instr::Rotr256 { dst, a, b } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = f.u256s[a as usize].rotr(f.u256s[b as usize]);
            }
            Instr::Cmp8 { dst, a, b, op } => {
                let f = frames.last_mut().unwrap();
                let x = (f.ints[a as usize] & 0xff) as u8 as u64;
                let y = (f.ints[b as usize] & 0xff) as u8 as u64;
                f.ints[dst as usize] = cmp_u64(op, x, y);
            }
            Instr::Cmp32 { dst, a, b, op } => {
                let f = frames.last_mut().unwrap();
                let x = (f.ints[a as usize] & 0xffff_ffff) as u32 as u64;
                let y = (f.ints[b as usize] & 0xffff_ffff) as u32 as u64;
                f.ints[dst as usize] = cmp_u64(op, x, y);
            }
            Instr::Cmp64 { dst, a, b, op } => {
                let f = frames.last_mut().unwrap();
                let x = f.ints[a as usize];
                let y = f.ints[b as usize];
                f.ints[dst as usize] = cmp_u64(op, x, y);
            }
            Instr::Cmp256 { dst, a, b, op } => {
                let f = frames.last_mut().unwrap();
                let x = f.u256s[a as usize];
                let y = f.u256s[b as usize];
                f.ints[dst as usize] = cmp_u256(op, x, y);
            }
            Instr::NotBool { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.ints[a as usize] == 0) as u64;
            }
            Instr::Cast8 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize] & 0xff;
            }
            Instr::Cast32 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize] & 0xffff_ffff;
            }
            Instr::Cast64 { dst, a } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.ints[a as usize];
            }
            Instr::IntTo256 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.u256s[dst as usize] = U256::from_u64(f.ints[src as usize]);
            }
            Instr::From256_8 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.u256s[src as usize].low_u64() & 0xff) as u64;
            }
            Instr::From256_32 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = (f.u256s[src as usize].low_u64() & 0xffff_ffff) as u64;
            }
            Instr::From256_64 { dst, src } => {
                let f = frames.last_mut().unwrap();
                f.ints[dst as usize] = f.u256s[src as usize].low_u64();
            }
            Instr::U256ToIndex { dst, src } => {
                let f = frames.last_mut().unwrap();
                let v = f.u256s[src as usize];
                if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 {
                    return Err(Trap::OutOfBounds);
                }
                f.ints[dst as usize] = v.0[0];
            }
            Instr::LoadArr8 { dst, arr, idx } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a8_off[arr as usize] as usize, layout.a8_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.ints[dst as usize] = f.a8[o + i] as u64;
            }
            Instr::LoadArr32 { dst, arr, idx } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a32_off[arr as usize] as usize, layout.a32_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.ints[dst as usize] = f.a32[o + i] as u64;
            }
            Instr::LoadArr64 { dst, arr, idx } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a64_off[arr as usize] as usize, layout.a64_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.ints[dst as usize] = f.a64[o + i];
            }
            Instr::LoadArr256 { dst, arr, idx } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a256_off[arr as usize] as usize, layout.a256_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.u256s[dst as usize] = f.a256[o + i];
            }
            Instr::StoreArr8 { arr, idx, src } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a8_off[arr as usize] as usize, layout.a8_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.a8[o + i] = f.ints[src as usize] as u8;
            }
            Instr::StoreArr32 { arr, idx, src } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a32_off[arr as usize] as usize, layout.a32_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.a32[o + i] = f.ints[src as usize] as u32;
            }
            Instr::StoreArr64 { arr, idx, src } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a64_off[arr as usize] as usize, layout.a64_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.a64[o + i] = f.ints[src as usize];
            }
            Instr::StoreArr256 { arr, idx, src } => {
                let f = frames.last_mut().unwrap();
                let layout = &prog.funcs[fi].layout;
                let (o, l) = (layout.a256_off[arr as usize] as usize, layout.a256_len[arr as usize] as usize);
                let i = f.ints[idx as usize] as usize;
                if i >= l {
                    return Err(Trap::OutOfBounds);
                }
                f.a256[o + i] = f.u256s[src as usize];
            }
            Instr::CopyArr8 { dst, src } => {
                let layout = &prog.funcs[fi].layout;
                let (doff, dlen) = (layout.a8_off[dst as usize] as usize, layout.a8_len[dst as usize] as usize);
                let (soff, slen) = (layout.a8_off[src as usize] as usize, layout.a8_len[src as usize] as usize);
                let f = frames.last_mut().unwrap();
                f.a8.copy_within(soff..soff + slen, doff);
                let _ = dlen;
            }
            Instr::CopyArr32 { dst, src } => {
                let layout = &prog.funcs[fi].layout;
                let (doff, _) = (layout.a32_off[dst as usize] as usize, layout.a32_len[dst as usize]);
                let (soff, slen) = (layout.a32_off[src as usize] as usize, layout.a32_len[src as usize] as usize);
                let f = frames.last_mut().unwrap();
                f.a32.copy_within(soff..soff + slen, doff);
            }
            Instr::CopyArr64 { dst, src } => {
                let layout = &prog.funcs[fi].layout;
                let (doff, _) = (layout.a64_off[dst as usize] as usize, layout.a64_len[dst as usize]);
                let (soff, slen) = (layout.a64_off[src as usize] as usize, layout.a64_len[src as usize] as usize);
                let f = frames.last_mut().unwrap();
                f.a64.copy_within(soff..soff + slen, doff);
            }
            Instr::CopyArr256 { dst, src } => {
                let layout = &prog.funcs[fi].layout;
                let (doff, _) = (layout.a256_off[dst as usize] as usize, layout.a256_len[dst as usize]);
                let (soff, slen) = (layout.a256_off[src as usize] as usize, layout.a256_len[src as usize] as usize);
                let f = frames.last_mut().unwrap();
                f.a256.copy_within(soff..soff + slen, doff);
            }
            Instr::Jmp { target } => {
                frames.last_mut().unwrap().pc = target as usize;
            }
            Instr::Jz { cond, target } => {
                let f = frames.last_mut().unwrap();
                if f.ints[cond as usize] == 0 {
                    f.pc = target as usize;
                }
            }
            Instr::Jnz { cond, target } => {
                let f = frames.last_mut().unwrap();
                if f.ints[cond as usize] != 0 {
                    f.pc = target as usize;
                }
            }
            Instr::Call { call_id } => {
                let ci = &prog.funcs[fi].calls[call_id as usize];
                let callee_func = ci.func;
                let callee_layout = &prog.funcs[callee_func].layout;
                let callee_params = &prog.funcs[callee_func].param_regs;
                let mut nf = Frame::new(prog, callee_func, Some(ci.dst));
                {
                    let caller = frames.last().unwrap();
                    let caller_layout = &prog.funcs[caller.func].layout;
                    for (arg, preg) in ci.args.iter().zip(callee_params.iter()) {
                        Frame::copy_from(&mut nf, callee_layout, *preg, caller, caller_layout, *arg);
                    }
                }
                frames.push(nf);
            }
            Instr::Ret { ret } => {
                let callee = frames.pop().unwrap();
                let callee_layout = &prog.funcs[callee.func].layout;
                if frames.is_empty() {
                    let v = match prog.funcs[callee.func].ret_ty {
                        Ty::U8 => Val::U8(callee.ints[match ret { RegRef::I(i) => i as usize, _ => 0 }] as u8),
                        Ty::U32 => Val::U32(callee.ints[match ret { RegRef::I(i) => i as usize, _ => 0 }] as u32),
                        Ty::U64 => Val::U64(callee.ints[match ret { RegRef::I(i) => i as usize, _ => 0 }]),
                        Ty::Bool => Val::Bool(callee.ints[match ret { RegRef::I(i) => i as usize, _ => 0 }] != 0),
                        _ => callee.read_reg(ret, callee_layout),
                    };
                    return Ok((v, steps));
                }
                let dst = callee.ret_dst.expect("internal call must have dst");
                let dst_fi = frames.last().unwrap().func;
                let mut dst_frame = frames.pop().unwrap();
                let dst_layout = &prog.funcs[dst_fi].layout;
                Frame::copy_from(&mut dst_frame, dst_layout, dst, &callee, callee_layout, ret);
                frames.push(dst_frame);
            }
            Instr::NoReturn => return Err(Trap::NoReturn),
        }
    }
}
