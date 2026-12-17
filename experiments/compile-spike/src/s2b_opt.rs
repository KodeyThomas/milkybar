//! Optimized EVM-style stack VM — same locked-down feature set as S2b:
//! 256-bit words, gas metering, sparse bounded memory, named resource
//! profiles, immediate jump validation and trap semantics, with no
//! precompiles.
//!
//! The compiler is a peephole pass over validated S2b bytecode. It fuses
//! adjacent operations into decoded superinstructions, preserving the exact
//! base-gas sum of every fused sequence, and retains JUMPDEST boundaries so
//! validated jump targets are remapped to the corresponding optimized
//! instruction index. Execution caches the top stack word, uses one shared
//! sparse-memory/profile core and prepays straight-line basic-block base gas
//! (falling back to per-op metering when dynamic memory expansion consumes
//! reserved gas, keeping OutOfGas/trap behavior equivalent).

use std::collections::HashMap;

use crate::lang::ast::{Scalar, TProgram, Ty};
use crate::lang::u256::{mulmod, secp256k1_mulmod, U256};
use crate::lang::{Trap, Val};
use crate::s2b_compiler::{compile_s2b, compile_s2b_study, StudyConfig};
use crate::s2b_vm::{
    addmod, addr_of, base_gas, decode_function, divmod_u256, shift_amount, shl_bits, shr_bits, validate_module,
    val_to_u256, ExecResult, Memory, ParamKind, ParamMeta, ResourceProfile, RetMeta, S2bModule, PAGE_MASK,
    OP_ADD, OP_ADDMOD, OP_AND, OP_CALL, OP_CAND_ADD32C, OP_CAND_ANDN64, OP_CAND_MEMCOPY, OP_CAND_MUL64_HI,
    OP_CAND_MUL64_LO, OP_CAND_ROTL64, OP_CAND_ROTR64, OP_CAND_SUB32B, OP_CAND_VANDN, OP_CAND_VPERM, OP_CAND_VROTL,
    OP_CAND_VXOR, OP_CAND_XOR64, OP_DIV, OP_DUP1, OP_DUP16, OP_EQ, OP_GT, OP_ISZERO, OP_JUMP, OP_JUMPDEST,
    OP_JUMPI, OP_LT, OP_MLOAD, OP_MLOAD32, OP_MLOAD64, OP_MLOAD8, OP_MOD, OP_MSTORE, OP_MSTORE32, OP_MSTORE64,
    OP_MSTORE8, OP_MUL, OP_MULMOD, OP_NOT, OP_OR, OP_POP, OP_PRECOMPILE_KECCAK_F, OP_PRECOMPILE_SECP256K1_MULMOD,
    OP_PUSH0, OP_PUSH1, OP_PUSH32, OP_RET, OP_ROTL, OP_ROTR, OP_SHL, OP_SHR, OP_SUB, OP_SWAP1, OP_SWAP16, OP_TRAP,
    OP_XOR, CAND_LIMB_BASE_GAS, CAND_LIMB_GAS, CAND_MEMCOPY_BASE_GAS, CAND_MEMCOPY_WORD_GAS, CAND_MUL64_BASE_GAS,
    CAND_SCALAR_BASE_GAS, CAND_VEC_BASE_GAS, CAND_VEC_LANE_GAS, CAND_VPERM_LANE_GAS, PRECOMPILE_KECCAK_F_GAS,
    PRECOMPILE_SECP256K1_MULMOD_GAS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bin {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Rotl,
    Rotr,
    Lt,
    Gt,
    Eq,
}

impl Bin {
    fn from_op(op: u8) -> Option<Bin> {
        Some(match op {
            OP_ADD => Bin::Add,
            OP_SUB => Bin::Sub,
            OP_MUL => Bin::Mul,
            OP_DIV => Bin::Div,
            OP_MOD => Bin::Mod,
            OP_AND => Bin::And,
            OP_OR => Bin::Or,
            OP_XOR => Bin::Xor,
            OP_SHL => Bin::Shl,
            OP_SHR => Bin::Shr,
            OP_ROTL => Bin::Rotl,
            OP_ROTR => Bin::Rotr,
            OP_LT => Bin::Lt,
            OP_GT => Bin::Gt,
            OP_EQ => Bin::Eq,
            _ => return None,
        })
    }

    #[inline]
    pub(crate) fn apply(self, a: U256, b: U256) -> U256 {
        match self {
            Bin::Add => a.wrapping_add(b),
            Bin::Sub => a.wrapping_sub(b),
            Bin::Mul => a.wrapping_mul(b),
            Bin::Div => {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    divmod_u256(a, b).0
                }
            }
            Bin::Mod => {
                if b.is_zero() {
                    U256::ZERO
                } else {
                    divmod_u256(a, b).1
                }
            }
            Bin::And => a.bitand(b),
            Bin::Or => a.bitor(b),
            Bin::Xor => a.bitxor(b),
            Bin::Shl => {
                let k = shift_amount(b);
                if k >= 256 {
                    U256::ZERO
                } else {
                    shl_bits(a, k as u32)
                }
            }
            Bin::Shr => {
                let k = shift_amount(b);
                if k >= 256 {
                    U256::ZERO
                } else {
                    shr_bits(a, k as u32)
                }
            }
            Bin::Rotl => a.rotl(b),
            Bin::Rotr => a.rotr(b),
            Bin::Lt => U256::from_u64((a < b) as u64),
            Bin::Gt => U256::from_u64((a > b) as u64),
            Bin::Eq => U256::from_u64((a == b) as u64),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Un {
    Not,
    IsZero,
}

impl Un {
    fn from_op(op: u8) -> Option<Un> {
        Some(match op {
            OP_NOT => Un::Not,
            OP_ISZERO => Un::IsZero,
            _ => return None,
        })
    }

    #[inline]
    pub(crate) fn apply(self, a: U256) -> U256 {
        match self {
            Un::Not => a.bitnot(),
            Un::IsZero => U256::from_u64(a.is_zero() as u64),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemSize {
    Word,
    B8,
    B32,
    B64,
}

impl MemSize {
    #[inline]
    pub(crate) fn bytes(self) -> usize {
        match self {
            MemSize::Word => 32,
            MemSize::B8 => 1,
            MemSize::B32 => 4,
            MemSize::B64 => 8,
        }
    }

    fn from_load(op: u8) -> Option<MemSize> {
        Some(match op {
            OP_MLOAD => MemSize::Word,
            OP_MLOAD8 => MemSize::B8,
            OP_MLOAD32 => MemSize::B32,
            OP_MLOAD64 => MemSize::B64,
            _ => return None,
        })
    }

    fn from_store(op: u8) -> Option<MemSize> {
        Some(match op {
            OP_MSTORE => MemSize::Word,
            OP_MSTORE8 => MemSize::B8,
            OP_MSTORE32 => MemSize::B32,
            OP_MSTORE64 => MemSize::B64,
            _ => return None,
        })
    }
}

/// Elementwise lane operations, shared by the stack-operand and fused-
/// immediate forms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VecKind {
    Xor,
    Andn,
    Rotl,
}

#[derive(Clone, Copy, Debug)]
pub enum OptOp {
    Const(U256),
    Dup(u16),
    Swap(u16),
    Pop,
    Bin(Bin),
    AddMod,
    MulMod,
    Un(Un),
    Load(MemSize),
    Store(MemSize),
    JumpDest,
    Jump(u32),
    JumpI(u32),
    Call(u16),
    Ret,
    Trap,
    PushBin { imm: U256, op: Bin },
    PushUn { imm: U256, op: Un },
    PushLoad { addr: u32, size: MemSize },
    PushStore { addr: u32, size: MemSize },
    PushLoadBin { addr: u32, size: MemSize, op: Bin },
    LoadBin { size: MemSize, op: Bin },
    DupUn { n: u16, op: Un },
    DupBin { n: u16, op: Bin },
    SwapStore { size: MemSize },
    Rotl64,
    Rotr64,
    Xor64,
    Andn64,
    Mul64Lo,
    Mul64Hi,
    VXor,
    VAndn,
    VRotl,
    VPerm,
    /// Lane elementwise op with its operand values fused as immediates
    /// (the operand pushes are decoded away; opcode semantics and gas are
    /// unchanged).
    VecImm { op: VecKind, dst: u32, a: u32, b: u32, n: u32 },
    /// Lane permutation with its operand values fused as immediates.
    PermImm { dst: u32, src: u32, slen: u32, idx: u32, n: u32 },
    Add32C,
    Sub32B,
    MemCopy,
    PrecompileKeccakF,
    PrecompileSecp256k1Mulmod,
}

fn push_imm_len(v: U256) -> usize {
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

impl OptOp {
    /// Encoded-size model: one opcode byte plus immediate bytes. Super-
    /// instruction opcodes encode the fused sub-operation/size/width in the
    /// opcode family (as PUSHn does in EVM), so there is no extra sub-op byte.
    pub fn encoded_size(&self) -> usize {
        match self {
            OptOp::Const(v) => 1 + push_imm_len(*v),
            OptOp::Dup(n) | OptOp::Swap(n) => {
                if *n <= 16 {
                    1
                } else {
                    2
                }
            }
            OptOp::Jump(_) | OptOp::JumpI(_) => 1 + 4,
            OptOp::Call(_) => 1 + 2,
            OptOp::PushBin { imm, .. } | OptOp::PushUn { imm, .. } => 1 + push_imm_len(*imm),
            OptOp::PushLoad { addr, .. } | OptOp::PushStore { addr, .. } | OptOp::PushLoadBin { addr, .. } => {
                1 + u32_imm_len(*addr)
            }
            OptOp::VecImm { dst, a, b, n, .. } => {
                1 + u32_imm_len(*dst) + u32_imm_len(*a) + u32_imm_len(*b) + u32_imm_len(*n)
            }
            OptOp::PermImm { dst, src, slen, idx, n } => {
                1 + u32_imm_len(*dst)
                    + u32_imm_len(*src)
                    + u32_imm_len(*slen)
                    + u32_imm_len(*idx)
                    + u32_imm_len(*n)
            }
            OptOp::Pop
            | OptOp::Bin(_)
            | OptOp::AddMod
            | OptOp::MulMod
            | OptOp::Un(_)
            | OptOp::Load(_)
            | OptOp::Store(_)
            | OptOp::JumpDest
            | OptOp::Ret
            | OptOp::Trap
            | OptOp::LoadBin { .. }
            | OptOp::DupUn { .. }
            | OptOp::DupBin { .. }
            | OptOp::SwapStore { .. }
            | OptOp::Rotl64
            | OptOp::Rotr64
            | OptOp::Xor64
            | OptOp::Andn64
            | OptOp::Mul64Lo
            | OptOp::Mul64Hi
            | OptOp::VXor
            | OptOp::VAndn
            | OptOp::VRotl
            | OptOp::VPerm
            | OptOp::Add32C
            | OptOp::Sub32B
            | OptOp::MemCopy
            | OptOp::PrecompileKeccakF
            | OptOp::PrecompileSecp256k1Mulmod => 1,
        }
    }
}

fn bin_gas(op: Bin) -> u64 {
    match op {
        Bin::Mul | Bin::Div | Bin::Mod => 5,
        _ => 3,
    }
}

/// Expected base-gas sum for an optimized instruction, independent of the
/// stored `gas` field so the validator can reject tampered gas metadata.
pub fn opt_gas(op: &OptOp) -> u64 {
    let push_val = |v: U256| if v.is_zero() { 2 } else { 3 };
    let push_addr = |a: u32| if a == 0 { 2 } else { 3 };
    match op {
        OptOp::Const(v) => push_val(*v),
        OptOp::Dup(_) | OptOp::Swap(_) => 3,
        OptOp::Pop => 2,
        OptOp::Bin(b) => bin_gas(*b),
        OptOp::AddMod | OptOp::MulMod => 8,
        OptOp::Un(_) => 3,
        OptOp::Load(_) | OptOp::Store(_) => 3,
        OptOp::JumpDest => 1,
        OptOp::Jump(_) => 8,
        OptOp::JumpI(_) => 10,
        OptOp::Call(_) => 10,
        OptOp::Ret => 5,
        OptOp::Trap => 0,
        OptOp::PushBin { imm, op } => push_val(*imm) + bin_gas(*op),
        OptOp::PushUn { imm, .. } => push_val(*imm) + 3,
        OptOp::PushLoad { addr, .. } => push_addr(*addr) + 3,
        OptOp::PushStore { addr, .. } => push_addr(*addr) + 3,
        OptOp::PushLoadBin { addr, size: _, op } => push_addr(*addr) + 3 + bin_gas(*op),
        OptOp::LoadBin { size: _, op } => 3 + bin_gas(*op),
        OptOp::DupUn { .. } => 3 + 3,
        OptOp::DupBin { op, .. } => 3 + bin_gas(*op),
        OptOp::SwapStore { .. } => 3 + 3,
        OptOp::Rotl64 | OptOp::Rotr64 | OptOp::Xor64 | OptOp::Andn64 => CAND_SCALAR_BASE_GAS,
        OptOp::Mul64Lo | OptOp::Mul64Hi => CAND_MUL64_BASE_GAS,
        OptOp::VXor | OptOp::VAndn | OptOp::VRotl | OptOp::VPerm => CAND_VEC_BASE_GAS,
        OptOp::VecImm { dst, a, b, n, .. } => {
            push_addr(*dst) + push_addr(*a) + push_addr(*b) + push_addr(*n) + CAND_VEC_BASE_GAS
        }
        OptOp::PermImm { dst, src, slen, idx, n } => {
            push_addr(*dst)
                + push_addr(*src)
                + push_addr(*slen)
                + push_addr(*idx)
                + push_addr(*n)
                + CAND_VEC_BASE_GAS
        }
        OptOp::Add32C | OptOp::Sub32B => CAND_LIMB_BASE_GAS,
        OptOp::MemCopy => CAND_MEMCOPY_BASE_GAS,
        OptOp::PrecompileKeccakF => PRECOMPILE_KECCAK_F_GAS,
        OptOp::PrecompileSecp256k1Mulmod => PRECOMPILE_SECP256K1_MULMOD_GAS,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OptInst {
    pub op: OptOp,
    pub gas: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    pub start: u32,
    pub end: u32,
    pub gas: u64,
}

#[derive(Clone, Debug)]
pub struct OptFunc {
    pub name: String,
    pub code: Vec<OptInst>,
    pub params: Vec<ParamMeta>,
    pub ret: RetMeta,
    pub blocks: Vec<Block>,
    pub head_block: Vec<u32>,
    pub orig_instructions: usize,
    pub orig_bytecode_size: usize,
}

#[derive(Clone, Debug)]
pub struct OptModule {
    pub funcs: Vec<OptFunc>,
    pub by_name: Vec<(String, usize)>,
    pub memory_size: u32,
    pub orig_bytecode_size: usize,
    pub orig_instructions: usize,
}

impl OptModule {
    pub fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }

    pub fn bytecode_size(&self) -> usize {
        self.funcs
            .iter()
            .flat_map(|f| f.code.iter())
            .map(|i| i.op.encoded_size())
            .sum()
    }

    pub fn instruction_count(&self) -> usize {
        self.funcs.iter().map(|f| f.code.len()).sum()
    }
}

fn is_push(op: u8) -> bool {
    op == OP_PUSH0 || (OP_PUSH1..=OP_PUSH32).contains(&op)
}

fn dup_n(op: u8) -> Option<u16> {
    if (OP_DUP1..=OP_DUP16).contains(&op) {
        Some((op - OP_DUP1 + 1) as u16)
    } else {
        None
    }
}

fn swap_n(op: u8) -> Option<u16> {
    if (OP_SWAP1..=OP_SWAP16).contains(&op) {
        Some((op - OP_SWAP1 + 1) as u16)
    } else {
        None
    }
}

fn u32_of(v: U256) -> Option<u32> {
    if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 || v.0[0] > u32::MAX as u64 {
        None
    } else {
        Some(v.0[0] as u32)
    }
}

struct BaseInst {
    op: u8,
    imm: U256,
    target_old: Option<u32>,
    fid: Option<u16>,
    gas: u64,
}

fn decode_base(module: &S2bModule, func_idx: usize) -> Result<Vec<BaseInst>, String> {
    let f = &module.funcs[func_idx];
    let decoded = decode_function(module, &f.code)?;
    let mut out = Vec::with_capacity(decoded.len());
    for d in decoded {
        let mut imm = U256::ZERO;
        if is_push(d.op) && d.size > 1 {
            let n = d.size - 1;
            let mut b = [0u8; 32];
            b[32 - n..].copy_from_slice(&f.code[d.off + 1..d.off + 1 + n]);
            imm = U256::from_be_bytes(&b);
        }
        out.push(BaseInst {
            op: d.op,
            imm,
            target_old: d.jump_target,
            fid: d.call_fid,
            gas: base_gas(d.op),
        });
    }
    Ok(out)
}

fn u32_push(base: &[BaseInst], i: usize) -> Option<u32> {
    if is_push(base[i].op) {
        u32_of(base[i].imm)
    } else {
        None
    }
}

/// Fuse the constant operand pushes that precede a lane-vector candidate op
/// into the op itself. The encoded program keeps every push and the opcode
/// (bytecode bytes are unchanged); only the decoded form and instruction
/// count change, and the fused instruction carries the exact summed gas of
/// the pushes plus the op, so `gas_used` and steps semantics are unchanged.
fn try_fuse_lane_imm(base: &[BaseInst], i: usize) -> Option<(OptOp, u64, usize)> {
    let n = base.len();
    if i + 4 < n {
        let kind = match base[i + 4].op {
            OP_CAND_VXOR => Some(VecKind::Xor),
            OP_CAND_VANDN => Some(VecKind::Andn),
            OP_CAND_VROTL => Some(VecKind::Rotl),
            _ => None,
        };
        if let Some(op) = kind {
            if let (Some(dst), Some(a), Some(b), Some(cnt)) = (
                u32_push(base, i),
                u32_push(base, i + 1),
                u32_push(base, i + 2),
                u32_push(base, i + 3),
            ) {
                let gas = base[i].gas + base[i + 1].gas + base[i + 2].gas + base[i + 3].gas + base[i + 4].gas;
                return Some((OptOp::VecImm { op, dst, a, b, n: cnt }, gas, 5));
            }
        }
    }
    if i + 5 < n && base[i + 5].op == OP_CAND_VPERM {
        if let (Some(dst), Some(src), Some(slen), Some(idx), Some(cnt)) = (
            u32_push(base, i),
            u32_push(base, i + 1),
            u32_push(base, i + 2),
            u32_push(base, i + 3),
            u32_push(base, i + 4),
        ) {
            let gas = base[i].gas
                + base[i + 1].gas
                + base[i + 2].gas
                + base[i + 3].gas
                + base[i + 4].gas
                + base[i + 5].gas;
            return Some((OptOp::PermImm { dst, src, slen, idx, n: cnt }, gas, 6));
        }
    }
    None
}

fn try_fuse(base: &[BaseInst], i: usize, lane_imm: bool) -> Option<(OptOp, u64, usize)> {
    if lane_imm {
        if let Some(f) = try_fuse_lane_imm(base, i) {
            return Some(f);
        }
    }
    let a = &base[i];
    let n = base.len();
    if is_push(a.op) {
        if let Some(addr) = u32_of(a.imm) {
            if i + 2 < n {
                if let (Some(size), Some(op)) = (
                    MemSize::from_load(base[i + 1].op),
                    Bin::from_op(base[i + 2].op),
                ) {
                    return Some((
                        OptOp::PushLoadBin { addr, size, op },
                        a.gas + base[i + 1].gas + base[i + 2].gas,
                        3,
                    ));
                }
            }
            if i + 1 < n {
                if let Some(size) = MemSize::from_load(base[i + 1].op) {
                    return Some((
                        OptOp::PushLoad { addr, size },
                        a.gas + base[i + 1].gas,
                        2,
                    ));
                }
                if let Some(size) = MemSize::from_store(base[i + 1].op) {
                    return Some((
                        OptOp::PushStore { addr, size },
                        a.gas + base[i + 1].gas,
                        2,
                    ));
                }
            }
        }
        if i + 1 < n {
            if let Some(op) = Bin::from_op(base[i + 1].op) {
                return Some((OptOp::PushBin { imm: a.imm, op }, a.gas + base[i + 1].gas, 2));
            }
            if let Some(op) = Un::from_op(base[i + 1].op) {
                return Some((OptOp::PushUn { imm: a.imm, op }, a.gas + base[i + 1].gas, 2));
            }
        }
    }
    if i + 1 < n {
        let b = &base[i + 1];
        if let Some(size) = MemSize::from_load(a.op) {
            if let Some(op) = Bin::from_op(b.op) {
                return Some((OptOp::LoadBin { size, op }, a.gas + b.gas, 2));
            }
        }
        if let Some(n) = dup_n(a.op) {
            if let Some(op) = Un::from_op(b.op) {
                return Some((OptOp::DupUn { n, op }, a.gas + b.gas, 2));
            }
            if let Some(op) = Bin::from_op(b.op) {
                return Some((OptOp::DupBin { n, op }, a.gas + b.gas, 2));
            }
        }
        if a.op == OP_SWAP1 {
            if let Some(size) = MemSize::from_store(b.op) {
                return Some((OptOp::SwapStore { size }, a.gas + b.gas, 2));
            }
        }
    }
    None
}

fn compute_blocks(code: &[OptInst]) -> (Vec<Block>, Vec<u32>) {
    let n = code.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let mut heads = vec![false; n];
    heads[0] = true;
    for i in 1..n {
        if matches!(code[i].op, OptOp::JumpDest)
            || matches!(
                code[i - 1].op,
                OptOp::Jump(_) | OptOp::JumpI(_) | OptOp::Call(_) | OptOp::Ret | OptOp::Trap
            )
        {
            heads[i] = true;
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

fn optimize_function(module: &S2bModule, fid: usize, lane_imm: bool) -> Result<OptFunc, String> {
    let f = &module.funcs[fid];
    let base = decode_base(module, fid)?;
    let n = base.len();
    let mut old_off_to_orig: HashMap<usize, usize> = HashMap::new();
    for (idx, d) in decode_function(module, &f.code)?.into_iter().enumerate() {
        old_off_to_orig.insert(d.off, idx);
    }

    let mut new_code: Vec<OptInst> = Vec::with_capacity(n);
    let mut orig_to_new = vec![0usize; n];
    let mut pending_jumps: Vec<(usize, u32)> = Vec::new();
    let mut i = 0usize;
    while i < n {
        if let Some((op, gas, consumed)) = try_fuse(&base, i, lane_imm) {
            let new_idx = new_code.len();
            for k in 0..consumed {
                orig_to_new[i + k] = new_idx;
            }
            new_code.push(OptInst { op, gas });
            i += consumed;
            continue;
        }
        let b = &base[i];
        let new_idx = new_code.len();
        let op = match b.op {
            OP_PUSH0 | OP_PUSH1..=OP_PUSH32 => OptOp::Const(b.imm),
            OP_POP => OptOp::Pop,
            OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD | OP_AND | OP_OR | OP_XOR | OP_SHL | OP_SHR | OP_ROTL
            | OP_ROTR | OP_LT | OP_GT | OP_EQ => {
                let bop = Bin::from_op(b.op).ok_or_else(|| format!("bad bin op 0x{:02x}", b.op))?;
                OptOp::Bin(bop)
            }
            OP_ADDMOD => OptOp::AddMod,
            OP_MULMOD => OptOp::MulMod,
            OP_NOT | OP_ISZERO => {
                let uop = Un::from_op(b.op).ok_or_else(|| format!("bad un op 0x{:02x}", b.op))?;
                OptOp::Un(uop)
            }
            OP_MLOAD | OP_MLOAD8 | OP_MLOAD32 | OP_MLOAD64 => {
                let size = MemSize::from_load(b.op).ok_or_else(|| format!("bad load op 0x{:02x}", b.op))?;
                OptOp::Load(size)
            }
            OP_MSTORE | OP_MSTORE8 | OP_MSTORE32 | OP_MSTORE64 => {
                let size = MemSize::from_store(b.op).ok_or_else(|| format!("bad store op 0x{:02x}", b.op))?;
                OptOp::Store(size)
            }
            OP_JUMPDEST => OptOp::JumpDest,
            OP_JUMP => {
                let t = b.target_old.ok_or_else(|| "JUMP missing target".to_string())?;
                pending_jumps.push((new_idx, t));
                OptOp::Jump(0)
            }
            OP_JUMPI => {
                let t = b.target_old.ok_or_else(|| "JUMPI missing target".to_string())?;
                pending_jumps.push((new_idx, t));
                OptOp::JumpI(0)
            }
            OP_CALL => OptOp::Call(b.fid.ok_or_else(|| "CALL missing fid".to_string())?),
            OP_RET => OptOp::Ret,
            OP_TRAP => OptOp::Trap,
            OP_DUP1..=OP_DUP16 => OptOp::Dup(dup_n(b.op).unwrap()),
            OP_SWAP1..=OP_SWAP16 => OptOp::Swap(swap_n(b.op).unwrap()),
            OP_PRECOMPILE_KECCAK_F => OptOp::PrecompileKeccakF,
            OP_PRECOMPILE_SECP256K1_MULMOD => OptOp::PrecompileSecp256k1Mulmod,
            OP_CAND_ROTL64 => OptOp::Rotl64,
            OP_CAND_ROTR64 => OptOp::Rotr64,
            OP_CAND_XOR64 => OptOp::Xor64,
            OP_CAND_ANDN64 => OptOp::Andn64,
            OP_CAND_MUL64_LO => OptOp::Mul64Lo,
            OP_CAND_MUL64_HI => OptOp::Mul64Hi,
            OP_CAND_VXOR => OptOp::VXor,
            OP_CAND_VANDN => OptOp::VAndn,
            OP_CAND_VROTL => OptOp::VRotl,
            OP_CAND_VPERM => OptOp::VPerm,
            OP_CAND_ADD32C => OptOp::Add32C,
            OP_CAND_SUB32B => OptOp::Sub32B,
            OP_CAND_MEMCOPY => OptOp::MemCopy,
            _ => {
                return Err(format!(
                    "opcode 0x{:02x} not supported in optimized stack VM",
                    b.op
                ))
            }
        };
        orig_to_new[i] = new_idx;
        let gas = match op {
            OptOp::PrecompileKeccakF => PRECOMPILE_KECCAK_F_GAS,
            OptOp::PrecompileSecp256k1Mulmod => PRECOMPILE_SECP256K1_MULMOD_GAS,
            _ => b.gas,
        };
        new_code.push(OptInst { op, gas });
        i += 1;
    }
    for (new_idx, old_t) in pending_jumps {
        let orig_idx = *old_off_to_orig
            .get(&(old_t as usize))
            .ok_or_else(|| format!("jump to non-instruction offset {old_t} in `{}`", f.name))?;
        let new_t = orig_to_new[orig_idx] as u32;
        match &mut new_code[new_idx].op {
            OptOp::Jump(t) | OptOp::JumpI(t) => *t = new_t,
            _ => return Err("internal jump remap error".into()),
        }
    }
    let orig_instructions = base.len();
    let (blocks, head_block) = compute_blocks(&new_code);
    Ok(OptFunc {
        name: f.name.clone(),
        code: new_code,
        params: f.params.clone(),
        ret: f.ret.clone(),
        blocks,
        head_block,
        orig_instructions,
        orig_bytecode_size: f.code.len(),
    })
}

pub fn optimize_s2b_module(module: &S2bModule) -> Result<OptModule, String> {
    if module.precompiles_allowed {
        return Err("precompiles are not permitted in the fair stack VM".into());
    }
    optimize_s2b_module_impl(module, false)
}

/// Study-only optimizer entry point: admits evidence precompiles and
/// candidate opcodes behind the module opt-in flag.
pub fn optimize_s2b_module_study(module: &S2bModule) -> Result<OptModule, String> {
    optimize_s2b_module_impl(module, false)
}

fn optimize_s2b_module_impl(module: &S2bModule, lane_imm: bool) -> Result<OptModule, String> {
    validate_module(module)?;
    let mut funcs = Vec::with_capacity(module.funcs.len());
    let mut orig_instructions = 0usize;
    let mut orig_bytecode_size = 0usize;
    for fid in 0..module.funcs.len() {
        let f = optimize_function(module, fid, lane_imm)?;
        orig_instructions += f.orig_instructions;
        orig_bytecode_size += f.orig_bytecode_size;
        funcs.push(f);
    }
    let out = OptModule {
        funcs,
        by_name: module.by_name.clone(),
        memory_size: module.memory_size,
        orig_bytecode_size,
        orig_instructions,
    };
    validate_opt_module_with_profile(&out, &ResourceProfile::default_conservative())?;
    Ok(out)
}

pub fn compile_s2b_opt(prog: &TProgram) -> Result<OptModule, String> {
    let base = compile_s2b(prog, false)?;
    optimize_s2b_module(&base)
}

/// Study-only entry point that additionally decodes lane-vector candidate ops
/// with fused immediate operands (no bytecode, opcode or gas change).
pub fn compile_s2b_opt_study_fused(prog: &TProgram, cfg: StudyConfig) -> Result<OptModule, String> {
    let base = compile_s2b_study(prog, cfg)?;
    optimize_s2b_module_impl(&base, true)
}

pub fn compile_s2b_opt_study(prog: &TProgram, cfg: StudyConfig) -> Result<OptModule, String> {
    let base = compile_s2b_study(prog, cfg)?;
    optimize_s2b_module_study(&base)
}

pub fn compile_s2b_opt_precompiles(prog: &TProgram) -> Result<OptModule, String> {
    let base = compile_s2b(prog, true)?;
    optimize_s2b_module_study(&base)
}

#[derive(Clone, Copy)]
struct Eff {
    need: i64,
    pops: i64,
    pushes: i64,
    term: u8,
    peak_extra: i64,
}

fn opt_effect(module: &OptModule, fid: usize, op: &OptOp) -> Result<Eff, String> {
    let e = match op {
        OptOp::Const(_) => Eff { need: 0, pops: 0, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::Dup(n) => {
            if *n == 0 {
                return Err("DUP0 invalid".into());
            }
            Eff { need: *n as i64, pops: 0, pushes: 1, term: 0, peak_extra: 0 }
        }
        OptOp::Swap(n) => {
            if *n == 0 {
                return Err("SWAP0 invalid".into());
            }
            Eff { need: *n as i64 + 1, pops: 0, pushes: 0, term: 0, peak_extra: 0 }
        }
        OptOp::Pop => Eff { need: 1, pops: 1, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::Bin(_) => Eff { need: 2, pops: 2, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::AddMod | OptOp::MulMod => Eff { need: 3, pops: 3, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::Un(_) => Eff { need: 1, pops: 1, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::Load(_) => Eff { need: 1, pops: 1, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::Store(_) => Eff { need: 2, pops: 2, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::JumpDest => Eff { need: 0, pops: 0, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::Jump(_) => Eff { need: 0, pops: 0, pushes: 0, term: 1, peak_extra: 0 },
        OptOp::JumpI(_) => Eff { need: 1, pops: 1, pushes: 0, term: 2, peak_extra: 0 },
        OptOp::Call(fid2) => {
            let fi = *fid2 as usize;
            if fi >= module.funcs.len() {
                return Err(format!("CALL to out-of-range function {fid2}"));
            }
            let pushes = match module.funcs[fi].ret {
                RetMeta::Scalar(_) => 1,
                RetMeta::Arr(_, _, _) => 0,
            };
            Eff { need: 0, pops: 0, pushes, term: 0, peak_extra: 0 }
        }
        OptOp::Ret => {
            let _ = (module, fid);
            Eff { need: 0, pops: 0, pushes: 0, term: 3, peak_extra: 0 }
        }
        OptOp::Trap => Eff { need: 0, pops: 0, pushes: 0, term: 3, peak_extra: 0 },
        OptOp::PushBin { .. } => Eff { need: 1, pops: 1, pushes: 1, term: 0, peak_extra: 1 },
        OptOp::PushUn { .. } => Eff { need: 0, pops: 0, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::PushLoad { .. } => Eff { need: 0, pops: 0, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::PushStore { .. } => Eff { need: 1, pops: 1, pushes: 0, term: 0, peak_extra: 1 },
        OptOp::PushLoadBin { .. } => Eff { need: 1, pops: 1, pushes: 1, term: 0, peak_extra: 1 },
        OptOp::LoadBin { .. } => Eff { need: 2, pops: 2, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::DupUn { n, .. } => {
            if *n == 0 {
                return Err("DUP0 invalid".into());
            }
            Eff { need: *n as i64, pops: 0, pushes: 1, term: 0, peak_extra: 0 }
        }
        OptOp::DupBin { n, .. } => {
            if *n == 0 {
                return Err("DUP0 invalid".into());
            }
            Eff { need: *n as i64, pops: 0, pushes: 0, term: 0, peak_extra: 1 }
        }
        OptOp::SwapStore { .. } => Eff { need: 2, pops: 2, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::Rotl64 | OptOp::Rotr64 | OptOp::Xor64 | OptOp::Andn64 | OptOp::Mul64Lo | OptOp::Mul64Hi => {
            Eff { need: 2, pops: 2, pushes: 1, term: 0, peak_extra: 0 }
        }
        OptOp::VXor | OptOp::VAndn | OptOp::VRotl => Eff { need: 4, pops: 4, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::VPerm => Eff { need: 5, pops: 5, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::VecImm { .. } | OptOp::PermImm { .. } => {
            Eff { need: 0, pops: 0, pushes: 0, term: 0, peak_extra: 0 }
        }
        OptOp::Add32C | OptOp::Sub32B => Eff { need: 5, pops: 5, pushes: 1, term: 0, peak_extra: 0 },
        OptOp::MemCopy => Eff { need: 3, pops: 3, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::PrecompileKeccakF => Eff { need: 1, pops: 1, pushes: 0, term: 0, peak_extra: 0 },
        OptOp::PrecompileSecp256k1Mulmod => Eff { need: 2, pops: 2, pushes: 1, term: 0, peak_extra: 0 },
    };
    Ok(e)
}

pub fn validate_opt_module(module: &OptModule) -> Result<(), String> {
    validate_opt_module_with_profile(module, &ResourceProfile::default_conservative())
}

pub fn validate_opt_module_with_profile(module: &OptModule, profile: &ResourceProfile) -> Result<(), String> {
    profile.validate()?;
    for (fid, f) in module.funcs.iter().enumerate() {
        validate_opt_function(module, fid, f, profile.max_stack_words)?;
    }
    Ok(())
}

fn validate_opt_function(
    module: &OptModule,
    fid: usize,
    f: &OptFunc,
    max_stack_words: usize,
) -> Result<(), String> {
    let n = f.code.len();
    if n == 0 {
        return Err(format!("function `{}` has empty optimized code", f.name));
    }
    for (i, inst) in f.code.iter().enumerate() {
        if inst.gas != opt_gas(&inst.op) {
            return Err(format!("gas metadata mismatch at optimized instruction {i} in `{}`", f.name));
        }
        if let OptOp::Jump(t) | OptOp::JumpI(t) = inst.op {
            let ti = t as usize;
            if ti >= n {
                return Err(format!("jump target {t} out of range in `{}` at {i}", f.name));
            }
            if !matches!(f.code[ti].op, OptOp::JumpDest) {
                return Err(format!("jump target {t} in `{}` is not JUMPDEST", f.name));
            }
        }
        if let OptOp::Call(fid2) = inst.op {
            if fid2 as usize >= module.funcs.len() {
                return Err(format!("CALL to out-of-range function {fid2} in `{}`", f.name));
            }
        }
    }
    let (blocks, head_block) = compute_blocks(&f.code);
    if blocks != f.blocks || head_block != f.head_block {
        return Err(format!("block metadata mismatch in `{}`", f.name));
    }
    let mut heights: Vec<Option<i64>> = vec![None; n];
    let mut work: Vec<(usize, i64)> = vec![(0, 0)];
    while let Some((idx, h)) = work.pop() {
        if let Some(prev) = heights[idx] {
            if prev != h {
                return Err(format!(
                    "inconsistent stack height at optimized instruction {idx} in `{}`: {prev} vs {h}",
                    f.name
                ));
            }
            continue;
        }
        heights[idx] = Some(h);
        let inst = f.code[idx];
        let mut ef = opt_effect(module, fid, &inst.op)?;
        if matches!(inst.op, OptOp::Ret) {
            match f.ret {
                RetMeta::Scalar(_) => {
                    ef.need = 1;
                    ef.pops = 1;
                }
                RetMeta::Arr(_, _, _) => {
                    ef.need = 0;
                    ef.pops = 0;
                }
            }
            let expect = match f.ret {
                RetMeta::Scalar(_) => 1,
                RetMeta::Arr(_, _, _) => 0,
            };
            if h < expect {
                return Err(format!("RET underflow in `{}`", f.name));
            }
            if h != expect {
                return Err(format!("RET in `{}` with stack height {h}, expected {expect}", f.name));
            }
        }
        if h < ef.need {
            return Err(format!("stack underflow at optimized instruction {idx} in `{}`", f.name));
        }
        if h + ef.peak_extra > max_stack_words as i64 {
            return Err(format!("stack overflow at optimized instruction {idx} in `{}`", f.name));
        }
        let nh = h - ef.pops + ef.pushes;
        if nh < 0 || nh > max_stack_words as i64 {
            return Err(format!("stack overflow at optimized instruction {idx} in `{}`", f.name));
        }
        match ef.term {
            0 => {
                if idx + 1 >= n {
                    return Err(format!("control falls off end of `{}` at {idx}", f.name));
                }
                work.push((idx + 1, nh));
            }
            1 => {
                let t = match inst.op {
                    OptOp::Jump(t) => t as usize,
                    _ => unreachable!(),
                };
                work.push((t, nh));
            }
            2 => {
                let t = match inst.op {
                    OptOp::JumpI(t) => t as usize,
                    _ => unreachable!(),
                };
                work.push((t, nh));
                if idx + 1 >= n {
                    return Err(format!("conditional jump falls off end of `{}`", f.name));
                }
                work.push((idx + 1, nh));
            }
            _ => {}
        }
    }
    for i in 0..n {
        if heights[i].is_none() {
            return Err(format!("unreachable optimized instruction {i} in `{}`", f.name));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

struct CachedStack {
    top: U256,
    under: Vec<U256>,
    len: usize,
    peak: usize,
}

impl CachedStack {
    #[inline]
    fn new(cap: usize) -> CachedStack {
        CachedStack { top: U256::ZERO, under: Vec::with_capacity(cap), len: 0, peak: 0 }
    }

    #[inline]
    fn peek(&self, n: usize) -> Result<U256, Trap> {
        if self.len < n || n == 0 {
            return Err(Trap::StackUnderflow);
        }
        if n == 1 {
            Ok(self.top)
        } else {
            Ok(self.under[self.len - n])
        }
    }

    #[inline]
    fn push(&mut self, v: U256, max: usize) -> Result<(), Trap> {
        if self.len >= max {
            return Err(Trap::StackOverflow);
        }
        if self.len != 0 {
            self.under.push(self.top);
        }
        self.top = v;
        self.len += 1;
        if self.len > self.peak {
            self.peak = self.len;
        }
        Ok(())
    }

    #[inline]
    fn pop(&mut self) -> Result<U256, Trap> {
        if self.len == 0 {
            return Err(Trap::StackUnderflow);
        }
        let v = self.top;
        self.len -= 1;
        if self.len != 0 {
            self.top = self.under.pop().unwrap();
        }
        Ok(v)
    }

    #[inline]
    fn swap_top(&mut self, n: u16) -> Result<(), Trap> {
        let n = n as usize;
        if self.len < n + 1 {
            return Err(Trap::StackUnderflow);
        }
        let idx = self.len - n - 1;
        std::mem::swap(&mut self.top, &mut self.under[idx]);
        Ok(())
    }
}

pub(crate) struct GState {
    gas: u64,
    slack: u64,
    base_after: u64,
    prepaid: bool,
}

impl GState {
    #[inline]
    pub(crate) fn for_block<const GAS: bool>(gas: u64, block_gas: u64) -> GState {
        let can_prepay = GAS && gas >= block_gas;
        GState {
            gas,
            slack: if can_prepay { gas - block_gas } else { 0 },
            base_after: if can_prepay { block_gas } else { 0 },
            prepaid: can_prepay,
        }
    }

    #[inline]
    pub(crate) fn begin_inst<const GAS: bool>(&mut self, cost: u64) -> Result<(), Trap> {
        if GAS {
            if self.prepaid {
                self.base_after -= cost;
            } else {
                if self.gas < cost {
                    return Err(Trap::OutOfGas);
                }
                self.gas -= cost;
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn ensure_mem<const GAS: bool>(&mut self, mem: &mut Memory, addr: usize, size: usize) -> Result<(), Trap> {
        if !GAS {
            let mut dummy = 0u64;
            mem.ensure::<false>(addr, size, &mut dummy)
        } else if !self.prepaid {
            mem.ensure::<true>(addr, size, &mut self.gas)
        } else {
            let cost = mem.expansion_cost(addr, size)?;
            if cost > 0 {
                if cost <= self.slack {
                    self.slack -= cost;
                } else {
                    let avail = self.slack + self.base_after;
                    if avail < cost {
                        return Err(Trap::OutOfGas);
                    }
                    self.gas = avail - cost;
                    self.prepaid = false;
                }
                mem.apply_expansion(addr, size);
            }
            Ok(())
        }
    }

    #[inline]
    pub(crate) fn charge<const GAS: bool>(&mut self, cost: u64) -> Result<(), Trap> {
        if !GAS || cost == 0 {
            return Ok(());
        }
        if self.prepaid {
            if cost <= self.slack {
                self.slack -= cost;
            } else {
                let avail = self.slack + self.base_after;
                if avail < cost {
                    return Err(Trap::OutOfGas);
                }
                self.gas = avail - cost;
                self.base_after = 0;
                self.prepaid = false;
            }
        } else {
            if self.gas < cost {
                return Err(Trap::OutOfGas);
            }
            self.gas -= cost;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn final_gas(&self) -> u64 {
        if self.prepaid {
            self.slack
        } else {
            self.gas
        }
    }
}

#[inline]
pub(crate) fn load_at(mem: &Memory, addr: usize, size: MemSize) -> U256 {
    match size {
        MemSize::Word => mem.load_word(addr),
        MemSize::B8 => U256::from_u64(mem.read_byte(addr) as u64),
        MemSize::B32 => U256::from_u64(mem.load_u32(addr) as u64),
        MemSize::B64 => U256::from_u64(mem.load_u64(addr)),
    }
}

#[inline]
pub(crate) fn store_at(mem: &mut Memory, addr: usize, size: MemSize, val: U256) -> Result<(), Trap> {
    match size {
        MemSize::Word => mem.store_word(addr, val),
        MemSize::B8 => mem.write_byte(addr, val.low_u64() as u8),
        MemSize::B32 => mem.store_u32(addr, val.low_u64() as u32),
        MemSize::B64 => mem.store_u64(addr, val.low_u64()),
    }
}

#[inline]
fn lane_count(v: U256) -> Result<usize, Trap> {
    if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 {
        return Err(Trap::MemoryOutOfBounds);
    }
    usize::try_from(v.0[0]).map_err(|_| Trap::MemoryOutOfBounds)
}

#[inline]
fn byte_count(v: U256) -> Result<usize, Trap> {
    if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 {
        return Err(Trap::MemoryOutOfBounds);
    }
    usize::try_from(v.0[0]).map_err(|_| Trap::MemoryOutOfBounds)
}

#[inline]
fn mem_load_dyn<const GAS: bool>(
    gs: &mut GState,
    mem: &mut Memory,
    addr_v: U256,
    size: MemSize,
) -> Result<U256, Trap> {
    let addr = addr_of(addr_v)?;
    gs.ensure_mem::<GAS>(mem, addr, size.bytes())?;
    Ok(load_at(mem, addr, size))
}

#[inline]
fn mem_store_dyn<const GAS: bool>(
    gs: &mut GState,
    mem: &mut Memory,
    addr_v: U256,
    size: MemSize,
    val: U256,
) -> Result<(), Trap> {
    let addr = addr_of(addr_v)?;
    gs.ensure_mem::<GAS>(mem, addr, size.bytes())?;
    store_at(mem, addr, size, val)
}


/// Runtime switch for the direct single-page lane kernels: `false` forces the
/// pre-optimisation chunked scratch path so both kernels can be measured in
/// one build.
#[doc(hidden)]
pub static LANE_DIRECT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

#[doc(hidden)]
pub static LANE_STATS: [std::sync::atomic::AtomicU64; 4] = [
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
    std::sync::atomic::AtomicU64::new(0),
];

/// Elementwise 64-bit lane kernel behind `VXOR`/`VANDN`/`VROTL`.
///
/// Gas, trap and alias rules are identical to the former inline kernel: the
/// per-lane gas is charged before any access, memory expansion is charged once
/// over the covering range (identical to charging the three ranges in
/// increasing order), partial overlap of `dst` with `a`/`b` traps, and an
/// out-of-range length traps in `lane_count`.
#[allow(clippy::too_many_arguments)]
fn lane_elementwise<const GAS: bool>(
    gs: &mut GState,
    mem: &mut Memory,
    kind: VecKind,
    dst_ptr: usize,
    a_ptr: usize,
    b_ptr: usize,
    n: usize,
    scratch_a: &mut [u8; 512],
    scratch_b: &mut [u8; 512],
    scratch_o: &mut [u8; 512],
) -> Result<(), Trap> {
    let bytes = n.checked_mul(8).ok_or(Trap::MemoryOutOfBounds)?;
    let extra = (n as u64).checked_mul(CAND_VEC_LANE_GAS).ok_or(Trap::OutOfGas)?;
    gs.charge::<GAS>(extra)?;
    let lo = dst_ptr.min(a_ptr).min(b_ptr);
    let hi = dst_ptr.max(a_ptr).max(b_ptr).checked_add(bytes).ok_or(Trap::MemoryOutOfBounds)?;
    gs.ensure_mem::<GAS>(mem, lo, hi - lo)?;
    let overlaps = |a: usize, alen: usize, b: usize, blen: usize| -> bool {
        alen > 0 && blen > 0 && a < b.saturating_add(blen) && b < a.saturating_add(alen)
    };
    if (overlaps(dst_ptr, bytes, a_ptr, bytes) && dst_ptr != a_ptr)
        || (overlaps(dst_ptr, bytes, b_ptr, bytes) && dst_ptr != b_ptr)
    {
        return Err(Trap::TrapOpcode);
    }
    let apply = |av: u64, bv: u64| match kind {
        VecKind::Xor => av ^ bv,
        VecKind::Andn => (!av) & bv,
        VecKind::Rotl => av.rotate_left((bv & 63) as u32),
    };
    let same_page = if n == 0 || !LANE_DIRECT.load(std::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        match mem.single_page(dst_ptr, bytes) {
            Some(p) if Some(p) == mem.single_page(a_ptr, bytes) && Some(p) == mem.single_page(b_ptr, bytes) => {
                Some(p)
            }
            _ => None,
        }
    };
    if let Some(p) = same_page {
        LANE_STATS[0].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let page = mem.ensure_page(p)?;
        let (doff, aoff, boff) = (dst_ptr & PAGE_MASK, a_ptr & PAGE_MASK, b_ptr & PAGE_MASK);
        for i in 0..n {
            let o = i * 8;
            let av = u64::from_le_bytes(page[aoff + o..aoff + o + 8].try_into().unwrap());
            let bv = u64::from_le_bytes(page[boff + o..boff + o + 8].try_into().unwrap());
            let out = apply(av, bv);
            page[doff + o..doff + o + 8].copy_from_slice(&out.to_le_bytes());
        }
        return Ok(());
    }
    LANE_STATS[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut done = 0usize;
    while done < n {
        let chunk = (n - done).min(64);
        let cbytes = chunk * 8;
        mem.read_bytes(a_ptr + done * 8, &mut scratch_a[..cbytes]);
        mem.read_bytes(b_ptr + done * 8, &mut scratch_b[..cbytes]);
        for i in 0..chunk {
            let av = u64::from_le_bytes(scratch_a[i * 8..i * 8 + 8].try_into().unwrap());
            let bv = u64::from_le_bytes(scratch_b[i * 8..i * 8 + 8].try_into().unwrap());
            let out = apply(av, bv);
            scratch_o[i * 8..i * 8 + 8].copy_from_slice(&out.to_le_bytes());
        }
        mem.write_bytes(dst_ptr + done * 8, &scratch_o[..cbytes])?;
        done += chunk;
    }
    Ok(())
}

/// Lane permutation kernel behind `VPERM` (`dst[i] = src[idx[i]]` for `i < n`).
///
/// Gas, trap and alias rules are identical to the former inline kernel: the
/// per-lane gas is charged before any access, `dst` must be disjoint from
/// `src` and `idx`, and an out-of-range index traps.
#[allow(clippy::too_many_arguments)]
fn lane_perm<const GAS: bool>(
    gs: &mut GState,
    mem: &mut Memory,
    dst_ptr: usize,
    src_ptr: usize,
    slen: usize,
    idx_ptr: usize,
    n: usize,
    scratch_a: &mut [u8; 512],
    scratch_b: &mut [u8; 512],
    scratch_o: &mut [u8; 512],
) -> Result<(), Trap> {
    let dbytes = n.checked_mul(8).ok_or(Trap::MemoryOutOfBounds)?;
    let sbytes = slen.checked_mul(8).ok_or(Trap::MemoryOutOfBounds)?;
    let extra = (n as u64).checked_mul(CAND_VPERM_LANE_GAS).ok_or(Trap::OutOfGas)?;
    gs.charge::<GAS>(extra)?;
    let lo = dst_ptr.min(src_ptr).min(idx_ptr);
    let hi = dst_ptr
        .max(src_ptr)
        .max(idx_ptr)
        .checked_add(dbytes.max(sbytes))
        .ok_or(Trap::MemoryOutOfBounds)?;
    gs.ensure_mem::<GAS>(mem, lo, hi - lo)?;
    let ranges_overlap = |a: usize, alen: usize, b: usize, blen: usize| -> bool {
        alen > 0 && blen > 0 && a < b.saturating_add(blen) && b < a.saturating_add(alen)
    };
    if ranges_overlap(dst_ptr, dbytes, src_ptr, sbytes) || ranges_overlap(dst_ptr, dbytes, idx_ptr, dbytes) {
        return Err(Trap::TrapOpcode);
    }
    let same_page = if n == 0 || sbytes == 0 || !LANE_DIRECT.load(std::sync::atomic::Ordering::Relaxed) {
        None
    } else {
        match mem.single_page(dst_ptr, dbytes) {
            Some(p) if Some(p) == mem.single_page(src_ptr, sbytes) && Some(p) == mem.single_page(idx_ptr, dbytes) => {
                Some(p)
            }
            _ => None,
        }
    };
    if let Some(p) = same_page {
        LANE_STATS[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let page = mem.ensure_page(p)?;
        let (doff, soff, ioff) = (dst_ptr & PAGE_MASK, src_ptr & PAGE_MASK, idx_ptr & PAGE_MASK);
        for i in 0..n {
            let o = i * 8;
            let iv = u64::from_le_bytes(page[ioff + o..ioff + o + 8].try_into().unwrap());
            if iv >= slen as u64 {
                return Err(Trap::TrapOpcode);
            }
            let so = soff + (iv as usize) * 8;
            let w = u64::from_le_bytes(page[so..so + 8].try_into().unwrap());
            page[doff + o..doff + o + 8].copy_from_slice(&w.to_le_bytes());
        }
        return Ok(());
    }
    LANE_STATS[3].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    if sbytes <= 512 {
        mem.read_bytes(src_ptr, &mut scratch_b[..sbytes]);
        let mut done = 0usize;
        while done < n {
            let chunk = (n - done).min(64);
            let cbytes = chunk * 8;
            mem.read_bytes(idx_ptr + done * 8, &mut scratch_a[..cbytes]);
            for i in 0..chunk {
                let iv = u64::from_le_bytes(scratch_a[i * 8..i * 8 + 8].try_into().unwrap());
                if iv >= slen as u64 {
                    return Err(Trap::TrapOpcode);
                }
                let so = (iv as usize) * 8;
                scratch_o[i * 8..i * 8 + 8].copy_from_slice(&scratch_b[so..so + 8]);
            }
            mem.write_bytes(dst_ptr + done * 8, &scratch_o[..cbytes])?;
            done += chunk;
        }
        return Ok(());
    }
    for i in 0..n {
        let iv = mem.load_u64(idx_ptr + i * 8);
        if iv >= slen as u64 {
            return Err(Trap::TrapOpcode);
        }
        let v = mem.load_u64(src_ptr + (iv as usize) * 8);
        mem.store_u64(dst_ptr + i * 8, v)?;
    }
    Ok(())
}

pub fn run_opt<const GAS: bool>(
    module: &OptModule,
    entry: usize,
    args: &[Val],
    gas_limit: u64,
) -> Result<ExecResult, Trap> {
    let profile = ResourceProfile::default_conservative().with_gas_limit(gas_limit);
    run_opt_inner::<GAS, false>(module, entry, args, &profile)
}

pub fn run_opt_with_profile<const GAS: bool>(
    module: &OptModule,
    entry: usize,
    args: &[Val],
    profile: &ResourceProfile,
) -> Result<ExecResult, Trap> {
    run_opt_inner::<GAS, true>(module, entry, args, profile)
}

enum Term {
    Fallthrough,
    Jump(u32),
    JumpI { taken: bool, target: u32 },
    Call(usize),
    Ret,
}

struct Frame {
    func: usize,
    pc: usize,
    stack: CachedStack,
}

fn run_opt_inner<const GAS: bool, const PEAKS: bool>(
    module: &OptModule,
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
    let max_stack_words = profile.max_stack_words;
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

    let mut frames: Vec<Frame> = vec![Frame { func: entry, pc: 0, stack: CachedStack::new(32) }];
    let mut gas = gas_limit;
    let mut steps: u64 = 0;
    let mut host_scalar: Option<U256> = None;
    let mut done = false;
    let mut peak_stack_words = 0usize;
    let mut peak_call_frames = if PEAKS { 1 } else { 0 };
    let mut scratch_a = [0u8; 512];
    let mut scratch_b = [0u8; 512];
    let mut scratch_o = [0u8; 512];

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
            let st = &mut frame.stack;
            for idx in block.start as usize..block.end as usize {
                let inst = code[idx];
                gs.begin_inst::<GAS>(inst.gas)?;
                steps += 1;
                match inst.op {
                    OptOp::Const(v) => {
                        st.push(v, max_stack_words)?;
                    }
                    OptOp::Dup(n) => {
                        let v = st.peek(n as usize)?;
                        st.push(v, max_stack_words)?;
                    }
                    OptOp::Swap(n) => {
                        st.swap_top(n)?;
                    }
                    OptOp::Pop => {
                        st.pop()?;
                    }
                    OptOp::Bin(op) => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let b = st.top;
                        st.pop()?;
                        st.top = op.apply(st.top, b);
                    }
                    OptOp::AddMod | OptOp::MulMod => {
                        if st.len < 3 {
                            return Err(Trap::StackUnderflow);
                        }
                        let n = st.top;
                        st.pop()?;
                        let b = st.top;
                        st.pop()?;
                        let a = st.top;
                        st.top = if matches!(inst.op, OptOp::AddMod) { addmod(a, b, n) } else { mulmod(a, b, n) };
                    }
                    OptOp::Un(op) => {
                        if st.len == 0 {
                            return Err(Trap::StackUnderflow);
                        }
                        st.top = op.apply(st.top);
                    }
                    OptOp::Load(size) => {
                        if st.len == 0 {
                            return Err(Trap::StackUnderflow);
                        }
                        let addr_v = st.top;
                        let v = mem_load_dyn::<GAS>(&mut gs, &mut mem, addr_v, size)?;
                        st.top = v;
                    }
                    OptOp::Store(size) => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let addr_v = st.pop()?;
                        let val = st.pop()?;
                        mem_store_dyn::<GAS>(&mut gs, &mut mem, addr_v, size, val)?;
                    }
                    OptOp::JumpDest => {}
                    OptOp::Jump(t) => {
                        let _ = gs.final_gas();
                        return Ok(Term::Jump(t));
                    }
                    OptOp::JumpI(t) => {
                        let cond = st.pop()?;
                        return Ok(Term::JumpI { taken: !cond.is_zero(), target: t });
                    }
                    OptOp::Call(fid) => {
                        return Ok(Term::Call(fid as usize));
                    }
                    OptOp::Ret => {
                        return Ok(Term::Ret);
                    }
                    OptOp::Trap => {
                        return Err(Trap::TrapOpcode);
                    }
                    OptOp::PushBin { imm, op } => {
                        if st.len < 1 {
                            return Err(Trap::StackUnderflow);
                        }
                        if st.len >= max_stack_words {
                            return Err(Trap::StackOverflow);
                        }
                        st.top = op.apply(st.top, imm);
                    }
                    OptOp::PushUn { imm, op } => {
                        st.push(op.apply(imm), max_stack_words)?;
                    }
                    OptOp::PushLoad { addr, size } => {
                        if st.len >= max_stack_words {
                            return Err(Trap::StackOverflow);
                        }
                        let addr = addr as usize;
                        gs.ensure_mem::<GAS>(&mut mem, addr, size.bytes())?;
                        let v = load_at(&mem, addr, size);
                        st.push(v, max_stack_words)?;
                    }
                    OptOp::PushStore { addr, size } => {
                        if st.len < 1 {
                            return Err(Trap::StackUnderflow);
                        }
                        if st.len >= max_stack_words {
                            return Err(Trap::StackOverflow);
                        }
                        let val = st.top;
                        let addr = addr as usize;
                        gs.ensure_mem::<GAS>(&mut mem, addr, size.bytes())?;
                        store_at(&mut mem, addr, size, val)?;
                        st.pop()?;
                    }
                    OptOp::PushLoadBin { addr, size, op } => {
                        if st.len < 1 {
                            return Err(Trap::StackUnderflow);
                        }
                        if st.len >= max_stack_words {
                            return Err(Trap::StackOverflow);
                        }
                        let addr = addr as usize;
                        gs.ensure_mem::<GAS>(&mut mem, addr, size.bytes())?;
                        let memv = load_at(&mem, addr, size);
                        st.top = op.apply(st.top, memv);
                    }
                    OptOp::LoadBin { size, op } => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let addr_v = st.pop()?;
                        let a = st.top;
                        let memv = mem_load_dyn::<GAS>(&mut gs, &mut mem, addr_v, size)?;
                        st.top = op.apply(a, memv);
                    }
                    OptOp::DupUn { n, op } => {
                        let v = st.peek(n as usize)?;
                        st.push(op.apply(v), max_stack_words)?;
                    }
                    OptOp::DupBin { n, op } => {
                        let b = st.peek(n as usize)?;
                        if st.len >= max_stack_words {
                            return Err(Trap::StackOverflow);
                        }
                        st.top = op.apply(st.top, b);
                    }
                    OptOp::SwapStore { size } => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let val = st.pop()?;
                        let addr_v = st.pop()?;
                        mem_store_dyn::<GAS>(&mut gs, &mut mem, addr_v, size, val)?;
                    }
                    OptOp::Rotl64 | OptOp::Rotr64 | OptOp::Xor64 | OptOp::Andn64 | OptOp::Mul64Lo
                    | OptOp::Mul64Hi => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let b = st.pop()?;
                        let a = st.pop()?;
                        let av = a.low_u64();
                        let bv = b.low_u64();
                        let out = match inst.op {
                            OptOp::Rotl64 => av.rotate_left((bv & 63) as u32),
                            OptOp::Rotr64 => av.rotate_right((bv & 63) as u32),
                            OptOp::Xor64 => av ^ bv,
                            OptOp::Andn64 => (!av) & bv,
                            OptOp::Mul64Lo => (av as u128).wrapping_mul(bv as u128) as u64,
                            OptOp::Mul64Hi => ((av as u128).wrapping_mul(bv as u128) >> 64) as u64,
                            _ => unreachable!(),
                        };
                        st.push(U256::from_u64(out), max_stack_words)?;
                    }
                    OptOp::VXor | OptOp::VAndn | OptOp::VRotl => {
                        if st.len < 4 {
                            return Err(Trap::StackUnderflow);
                        }
                        let n = lane_count(st.pop()?)?;
                        let b_ptr = addr_of(st.pop()?)?;
                        let a_ptr = addr_of(st.pop()?)?;
                        let dst_ptr = addr_of(st.pop()?)?;
                        let kind = match inst.op {
                            OptOp::VXor => VecKind::Xor,
                            OptOp::VAndn => VecKind::Andn,
                            _ => VecKind::Rotl,
                        };
                        lane_elementwise::<GAS>(
                            &mut gs,
                            &mut mem,
                            kind,
                            dst_ptr,
                            a_ptr,
                            b_ptr,
                            n,
                            &mut scratch_a,
                            &mut scratch_b,
                            &mut scratch_o,
                        )?;
                    }
                    OptOp::VecImm { op, dst, a, b, n } => {
                        lane_elementwise::<GAS>(
                            &mut gs,
                            &mut mem,
                            op,
                            dst as usize,
                            a as usize,
                            b as usize,
                            n as usize,
                            &mut scratch_a,
                            &mut scratch_b,
                            &mut scratch_o,
                        )?;
                    }
                    OptOp::VPerm => {
                        if st.len < 5 {
                            return Err(Trap::StackUnderflow);
                        }
                        let n = lane_count(st.pop()?)?;
                        let idx_ptr = addr_of(st.pop()?)?;
                        let slen = lane_count(st.pop()?)?;
                        let src_ptr = addr_of(st.pop()?)?;
                        let dst_ptr = addr_of(st.pop()?)?;
                        lane_perm::<GAS>(
                            &mut gs,
                            &mut mem,
                            dst_ptr,
                            src_ptr,
                            slen,
                            idx_ptr,
                            n,
                            &mut scratch_a,
                            &mut scratch_b,
                            &mut scratch_o,
                        )?;
                    }
                    OptOp::PermImm { dst, src, slen, idx, n } => {
                        lane_perm::<GAS>(
                            &mut gs,
                            &mut mem,
                            dst as usize,
                            src as usize,
                            slen as usize,
                            idx as usize,
                            n as usize,
                            &mut scratch_a,
                            &mut scratch_b,
                            &mut scratch_o,
                        )?;
                    }
                    OptOp::Add32C | OptOp::Sub32B => {
                        if st.len < 5 {
                            return Err(Trap::StackUnderflow);
                        }
                        let carry_in = st.pop()?;
                        if carry_in.0[1] != 0 || carry_in.0[2] != 0 || carry_in.0[3] != 0 || carry_in.0[0] > 1 {
                            return Err(Trap::TrapOpcode);
                        }
                        let mut c = carry_in.0[0];
                        let n = lane_count(st.pop()?)?;
                        let b_ptr = addr_of(st.pop()?)?;
                        let a_ptr = addr_of(st.pop()?)?;
                        let dst_ptr = addr_of(st.pop()?)?;
                        let bytes = n.checked_mul(4).ok_or(Trap::MemoryOutOfBounds)?;
                        let extra = (n as u64).checked_mul(CAND_LIMB_GAS).ok_or(Trap::OutOfGas)?;
                        gs.charge::<GAS>(extra)?;
                        gs.ensure_mem::<GAS>(&mut mem, dst_ptr, bytes)?;
                        gs.ensure_mem::<GAS>(&mut mem, a_ptr, bytes)?;
                        gs.ensure_mem::<GAS>(&mut mem, b_ptr, bytes)?;
                        let overlaps = |a: usize, alen: usize, b: usize, blen: usize| -> bool {
                            alen > 0 && blen > 0 && a < b.saturating_add(blen) && b < a.saturating_add(alen)
                        };
                        if (overlaps(dst_ptr, bytes, a_ptr, bytes) && dst_ptr != a_ptr)
                            || (overlaps(dst_ptr, bytes, b_ptr, bytes) && dst_ptr != b_ptr)
                        {
                            return Err(Trap::TrapOpcode);
                        }
                        let mut done = 0usize;
                        while done < n {
                            let chunk = (n - done).min(64);
                            let cbytes = chunk * 4;
                            mem.read_bytes(a_ptr + done * 4, &mut scratch_a[..cbytes]);
                            mem.read_bytes(b_ptr + done * 4, &mut scratch_b[..cbytes]);
                            for i in 0..chunk {
                                let av = u32::from_le_bytes(scratch_a[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
                                let bv = u32::from_le_bytes(scratch_b[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
                                let out = if matches!(inst.op, OptOp::Add32C) {
                                    let s = av + bv + c;
                                    c = s >> 32;
                                    s as u32
                                } else {
                                    let sub = bv + c;
                                    if av >= sub {
                                        c = 0;
                                        (av - sub) as u32
                                    } else {
                                        c = 1;
                                        (0x1_0000_0000u64 + av - sub) as u32
                                    }
                                };
                                scratch_o[i * 4..i * 4 + 4].copy_from_slice(&out.to_le_bytes());
                            }
                            mem.write_bytes(dst_ptr + done * 4, &scratch_o[..cbytes])?;
                            done += chunk;
                        }
                        st.push(U256::from_u64(c), max_stack_words)?;
                    }
                    OptOp::MemCopy => {
                        if st.len < 3 {
                            return Err(Trap::StackUnderflow);
                        }
                        let bytes = byte_count(st.pop()?)?;
                        let src_ptr = addr_of(st.pop()?)?;
                        let dst_ptr = addr_of(st.pop()?)?;
                        let words = (bytes + 7) / 8;
                        let extra = (words as u64).checked_mul(CAND_MEMCOPY_WORD_GAS).ok_or(Trap::OutOfGas)?;
                        gs.charge::<GAS>(extra)?;
                        gs.ensure_mem::<GAS>(&mut mem, dst_ptr, bytes)?;
                        gs.ensure_mem::<GAS>(&mut mem, src_ptr, bytes)?;
                        if bytes > 0 && dst_ptr != src_ptr {
                            let disjoint = dst_ptr.saturating_add(bytes) <= src_ptr
                                || src_ptr.saturating_add(bytes) <= dst_ptr;
                            if disjoint || dst_ptr < src_ptr {
                                let mut off = 0usize;
                                while off < bytes {
                                    let c = (bytes - off).min(512);
                                    mem.read_bytes(src_ptr + off, &mut scratch_a[..c]);
                                    mem.write_bytes(dst_ptr + off, &scratch_a[..c])?;
                                    off += c;
                                }
                            } else {
                                let mut end = bytes;
                                while end > 0 {
                                    let c = end.min(512);
                                    let start = end - c;
                                    mem.read_bytes(src_ptr + start, &mut scratch_a[..c]);
                                    mem.write_bytes(dst_ptr + start, &scratch_a[..c])?;
                                    end = start;
                                }
                            }
                        }
                    }
                    OptOp::PrecompileKeccakF => {
                        if st.len < 1 {
                            return Err(Trap::StackUnderflow);
                        }
                        let ptr = addr_of(st.pop()?)?;
                        gs.ensure_mem::<GAS>(&mut mem, ptr, 200)?;
                        let mut state = [0u64; 25];
                        for i in 0..25 {
                            state[i] = mem.load_u64(ptr + i * 8);
                        }
                        let out = crate::native::w1::keccak_f(state);
                        for i in 0..25 {
                            mem.store_u64(ptr + i * 8, out[i])?;
                        }
                    }
                    OptOp::PrecompileSecp256k1Mulmod => {
                        if st.len < 2 {
                            return Err(Trap::StackUnderflow);
                        }
                        let b = st.pop()?;
                        let a = st.pop()?;
                        st.push(secp256k1_mulmod(a, b), max_stack_words)?;
                    }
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
            Term::Jump(t) => {
                frames.last_mut().unwrap().pc = t as usize;
            }
            Term::JumpI { taken, target } => {
                frames.last_mut().unwrap().pc = if taken { target as usize } else { block.end as usize };
            }
            Term::Call(fid) => {
                frames.last_mut().unwrap().pc = block.end as usize;
                if frames.len() >= max_call_depth {
                    return Err(Trap::CallDepth);
                }
                frames.push(Frame { func: fid, pc: 0, stack: CachedStack::new(32) });
                if PEAKS && frames.len() > peak_call_frames {
                    peak_call_frames = frames.len();
                }
            }
            Term::Ret => {
                let mut callee = frames.pop().unwrap();
                if PEAKS && callee.stack.peak > peak_stack_words {
                    peak_stack_words = callee.stack.peak;
                }
                let ret_kind = &module.funcs[callee.func].ret;
                match ret_kind {
                    RetMeta::Scalar(_) => {
                        let v = callee.stack.pop()?;
                        if let Some(caller) = frames.last_mut() {
                            caller.stack.push(v, max_stack_words)?;
                        } else {
                            host_scalar = Some(v);
                            done = true;
                        }
                    }
                    RetMeta::Arr(_, _, _) => {
                        if frames.is_empty() {
                            done = true;
                        }
                    }
                }
                if done {
                    break;
                }
            }
        }
    }
    if PEAKS {
        for fr in &frames {
            if fr.stack.peak > peak_stack_words {
                peak_stack_words = fr.stack.peak;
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
