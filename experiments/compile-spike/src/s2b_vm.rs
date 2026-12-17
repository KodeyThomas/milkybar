//! S2b — locked-down EVM-style stack VM: 256-bit words, explicit GAS metering,
//! bounded byte-addressed memory, immediate-jump validation, bounded call
//! depth, and a small fixed base opcode set.
//!
//! The base opcode set contains no precompiles. Two optional precompile
//! opcodes (KECCAK_F and SECP256K1_MULMOD) exist only so the spike can measure
//! "evidence for a possible future proposal"; modules must opt in via
//! `precompiles_allowed` and the compiler emits them only in that mode.

use crate::lang::ast::{Scalar, Ty};
use crate::lang::u256::{add_with_carry, mulmod, secp256k1_mulmod, U256};
use crate::lang::{Trap, Val};

// ---------------------------------------------------------------------------
// Opcodes
// ---------------------------------------------------------------------------

pub const OP_ADD: u8 = 0x01;
pub const OP_SUB: u8 = 0x02;
pub const OP_MUL: u8 = 0x03;
pub const OP_DIV: u8 = 0x04;
pub const OP_MOD: u8 = 0x05;
pub const OP_ADDMOD: u8 = 0x06;
pub const OP_MULMOD: u8 = 0x07;

pub const OP_AND: u8 = 0x10;
pub const OP_OR: u8 = 0x11;
pub const OP_XOR: u8 = 0x12;
pub const OP_NOT: u8 = 0x13;
pub const OP_SHL: u8 = 0x14;
pub const OP_SHR: u8 = 0x15;
pub const OP_ROTL: u8 = 0x16;
pub const OP_ROTR: u8 = 0x17;

pub const OP_LT: u8 = 0x20;
pub const OP_GT: u8 = 0x21;
pub const OP_EQ: u8 = 0x22;
pub const OP_ISZERO: u8 = 0x23;

pub const OP_MLOAD: u8 = 0x30;
pub const OP_MSTORE: u8 = 0x31;
pub const OP_MLOAD8: u8 = 0x32;
pub const OP_MSTORE8: u8 = 0x33;
pub const OP_MLOAD32: u8 = 0x34;
pub const OP_MSTORE32: u8 = 0x35;
pub const OP_MLOAD64: u8 = 0x36;
pub const OP_MSTORE64: u8 = 0x37;

pub const OP_JUMPDEST: u8 = 0x40;
pub const OP_JUMP: u8 = 0x41;
pub const OP_JUMPI: u8 = 0x42;
pub const OP_CALL: u8 = 0x43;
pub const OP_RET: u8 = 0x44;

pub const OP_POP: u8 = 0x50;
pub const OP_PUSH0: u8 = 0x5F;
pub const OP_PUSH1: u8 = 0x60;
pub const OP_PUSH32: u8 = 0x7F;
pub const OP_DUP1: u8 = 0x80;
pub const OP_DUP16: u8 = 0x8F;
pub const OP_SWAP1: u8 = 0x90;
pub const OP_SWAP16: u8 = 0x9F;

pub const OP_TRAP: u8 = 0xFE;

pub const OP_PRECOMPILE_KECCAK_F: u8 = 0xF0;
pub const OP_PRECOMPILE_SECP256K1_MULMOD: u8 = 0xF1;

// Study-only low-level candidate opcodes (opt-in via `precompiles_allowed`).
// They are admitted by the validator for experiments but are not executable
// by the baseline S2b interpreter; the optimized-stack study runner executes
// them. None of these exist in the fair S2b/S2b_opt or base design.
pub const OP_CAND_ROTL64: u8 = 0xE0;
pub const OP_CAND_ROTR64: u8 = 0xE1;
pub const OP_CAND_XOR64: u8 = 0xE2;
pub const OP_CAND_ANDN64: u8 = 0xE3;
pub const OP_CAND_MUL64_LO: u8 = 0xE4;
pub const OP_CAND_MUL64_HI: u8 = 0xE5;
pub const OP_CAND_VXOR: u8 = 0xE8;
pub const OP_CAND_VANDN: u8 = 0xE9;
pub const OP_CAND_VROTL: u8 = 0xEA;
pub const OP_CAND_VPERM: u8 = 0xEB;
pub const OP_CAND_ADD32C: u8 = 0xEC;
pub const OP_CAND_SUB32B: u8 = 0xED;
pub const OP_CAND_MEMCOPY: u8 = 0xEE;

/// Provisional study gas: static base per candidate opcode (per-lane/limb
/// work is charged dynamically by the optimized study VM).
pub const CAND_SCALAR_BASE_GAS: u64 = 3;
pub const CAND_MUL64_BASE_GAS: u64 = 5;
pub const CAND_VEC_BASE_GAS: u64 = 8;
pub const CAND_VEC_LANE_GAS: u64 = 1;
pub const CAND_VPERM_LANE_GAS: u64 = 3;
pub const CAND_LIMB_BASE_GAS: u64 = 5;
pub const CAND_LIMB_GAS: u64 = 1;
pub const CAND_MEMCOPY_BASE_GAS: u64 = 5;
pub const CAND_MEMCOPY_WORD_GAS: u64 = 1;

/// Default conservative resource profile ("default"): 1024-word operand
/// stacks, 256 call frames, 64 MiB linear memory, 10^10 gas. The VM sizing
/// numbers in the analysis are the defaults of this profile.
pub const DEFAULT_MAX_STACK_WORDS: usize = 1024;
pub const DEFAULT_MAX_CALL_DEPTH: usize = 256;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_GAS_LIMIT: u64 = 1_000_000_000_000_000;

/// Absolute trusted-core ceilings on any resource profile. A profile above the
/// defaults is only accepted when explicitly selected/constructed; nothing can
/// exceed these hard bounds.
pub const HARD_MAX_STACK_WORDS: usize = 65_536; // 64K words = 2 MiB per frame
pub const HARD_MAX_CALL_DEPTH: usize = 1024;
pub const HARD_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024 * 1024; // 4 GiB

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceProfile {
    pub name: String,
    pub max_stack_words: usize,
    pub max_call_depth: usize,
    pub max_memory_bytes: usize,
    pub gas_limit: u64,
}

impl ResourceProfile {
    pub fn default_conservative() -> ResourceProfile {
        ResourceProfile {
            name: "default".to_string(),
            max_stack_words: DEFAULT_MAX_STACK_WORDS,
            max_call_depth: DEFAULT_MAX_CALL_DEPTH,
            max_memory_bytes: DEFAULT_MAX_MEMORY_BYTES,
            gas_limit: DEFAULT_GAS_LIMIT,
        }
    }

    /// Researcher-selectable larger profile (e.g. `--mem 4GiB --stack 64K`).
    /// Selecting this profile is an explicit flag; it stays inside the trusted
    /// core's hard ceilings.
    pub fn researcher_large() -> ResourceProfile {
        ResourceProfile {
            name: "researcher-large".to_string(),
            max_stack_words: HARD_MAX_STACK_WORDS,
            max_call_depth: HARD_MAX_CALL_DEPTH,
            max_memory_bytes: HARD_MAX_MEMORY_BYTES,
            gas_limit: 1_000_000_000_000_000,
        }
    }

    pub fn with_gas_limit(mut self, gas_limit: u64) -> ResourceProfile {
        self.gas_limit = gas_limit;
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.is_empty() {
            return Err("resource profile name must be non-empty".into());
        }
        if self.max_stack_words == 0 || self.max_stack_words > HARD_MAX_STACK_WORDS {
            return Err(format!(
                "profile `{}`: max_stack_words {} outside 1..={HARD_MAX_STACK_WORDS}",
                self.name, self.max_stack_words
            ));
        }
        if self.max_call_depth == 0 || self.max_call_depth > HARD_MAX_CALL_DEPTH {
            return Err(format!(
                "profile `{}`: max_call_depth {} outside 1..={HARD_MAX_CALL_DEPTH}",
                self.name, self.max_call_depth
            ));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > HARD_MAX_MEMORY_BYTES {
            return Err(format!(
                "profile `{}`: max_memory_bytes {} outside 1..={HARD_MAX_MEMORY_BYTES}",
                self.name, self.max_memory_bytes
            ));
        }
        Ok(())
    }
}

pub const PRECOMPILE_KECCAK_F_GAS: u64 = 200;
pub const PRECOMPILE_SECP256K1_MULMOD_GAS: u64 = 60;

pub fn base_gas(op: u8) -> u64 {
    if (OP_PUSH1..=OP_PUSH32).contains(&op) {
        return 3;
    }
    if (OP_DUP1..=OP_DUP16).contains(&op) || (OP_SWAP1..=OP_SWAP16).contains(&op) {
        return 3;
    }
    match op {
        OP_ADD | OP_SUB | OP_AND | OP_OR | OP_XOR | OP_NOT | OP_SHL | OP_SHR | OP_ROTL | OP_ROTR | OP_LT | OP_GT
        | OP_EQ | OP_ISZERO => 3,
        OP_MUL | OP_DIV | OP_MOD => 5,
        OP_ADDMOD | OP_MULMOD => 8,
        OP_MLOAD | OP_MSTORE | OP_MLOAD8 | OP_MSTORE8 | OP_MLOAD32 | OP_MSTORE32 | OP_MLOAD64 | OP_MSTORE64 => 3,
        OP_JUMPDEST => 1,
        OP_JUMP => 8,
        OP_JUMPI => 10,
        OP_CALL => 10,
        OP_RET => 5,
        OP_POP | OP_PUSH0 => 2,
        OP_TRAP => 0,
        OP_CAND_ROTL64 | OP_CAND_ROTR64 | OP_CAND_XOR64 | OP_CAND_ANDN64 => CAND_SCALAR_BASE_GAS,
        OP_CAND_MUL64_LO | OP_CAND_MUL64_HI => CAND_MUL64_BASE_GAS,
        OP_CAND_VXOR | OP_CAND_VANDN | OP_CAND_VROTL => CAND_VEC_BASE_GAS,
        OP_CAND_VPERM => CAND_VEC_BASE_GAS,
        OP_CAND_ADD32C | OP_CAND_SUB32B => CAND_LIMB_BASE_GAS,
        OP_CAND_MEMCOPY => CAND_MEMCOPY_BASE_GAS,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Module metadata
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum ParamKind {
    Scalar(Ty),
    Arr(Scalar, usize),
}

#[derive(Clone, Debug)]
pub struct ParamMeta {
    pub offset: u32,
    pub kind: ParamKind,
}

#[derive(Clone, Debug)]
pub enum RetMeta {
    Scalar(Ty),
    Arr(Scalar, usize, u32),
}

#[derive(Clone, Debug)]
pub struct S2bFunc {
    pub name: String,
    pub code: Vec<u8>,
    pub params: Vec<ParamMeta>,
    pub ret: RetMeta,
}

#[derive(Clone, Debug, Default)]
pub struct S2bModule {
    pub funcs: Vec<S2bFunc>,
    pub by_name: Vec<(String, usize)>,
    pub memory_size: u32,
    pub precompiles_allowed: bool,
}

impl S2bModule {
    pub fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }

    pub fn bytecode_size(&self) -> usize {
        self.funcs.iter().map(|f| f.code.len()).sum()
    }
}

// ---------------------------------------------------------------------------
// Bytecode validator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct Decoded {
    pub(crate) off: usize,
    pub(crate) op: u8,
    pub(crate) size: usize,
    pub(crate) jump_target: Option<u32>,
    pub(crate) call_fid: Option<u16>,
}

pub(crate) fn decode_function(module: &S2bModule, code: &[u8]) -> Result<Vec<Decoded>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < code.len() {
        let op = code[i];
        let (size, jump_target, call_fid) = if op == OP_PUSH0 {
            (1, None, None)
        } else if (OP_PUSH1..=OP_PUSH32).contains(&op) {
            let n = (op - OP_PUSH1 + 1) as usize;
            if i + 1 + n > code.len() {
                return Err(format!("truncated PUSH at byte {i}"));
            }
            (1 + n, None, None)
        } else if op == OP_JUMP || op == OP_JUMPI {
            if i + 5 > code.len() {
                return Err(format!("truncated jump at byte {i}"));
            }
            let t = u32::from_be_bytes(code[i + 1..i + 5].try_into().unwrap());
            (5, Some(t), None)
        } else if op == OP_CALL {
            if i + 3 > code.len() {
                return Err(format!("truncated CALL at byte {i}"));
            }
            let fid = u16::from_be_bytes(code[i + 1..i + 3].try_into().unwrap());
            if fid as usize >= module.funcs.len() {
                return Err(format!("CALL to out-of-range function {fid} at byte {i}"));
            }
            (3, None, Some(fid))
        } else if (OP_DUP1..=OP_DUP16).contains(&op)
            || (OP_SWAP1..=OP_SWAP16).contains(&op)
            || matches!(
                op,
                OP_ADD
                    | OP_SUB
                    | OP_MUL
                    | OP_DIV
                    | OP_MOD
                    | OP_ADDMOD
                    | OP_MULMOD
                    | OP_AND
                    | OP_OR
                    | OP_XOR
                    | OP_NOT
                    | OP_SHL
                    | OP_SHR
                    | OP_ROTL
                    | OP_ROTR
                    | OP_LT
                    | OP_GT
                    | OP_EQ
                    | OP_ISZERO
                    | OP_MLOAD
                    | OP_MSTORE
                    | OP_MLOAD8
                    | OP_MSTORE8
                    | OP_MLOAD32
                    | OP_MSTORE32
                    | OP_MLOAD64
                    | OP_MSTORE64
                    | OP_JUMPDEST
                    | OP_RET
                    | OP_POP
                    | OP_TRAP
            )
        {
            (1, None, None)
        } else if op == OP_PRECOMPILE_KECCAK_F || op == OP_PRECOMPILE_SECP256K1_MULMOD
            || (OP_CAND_ROTL64..=OP_CAND_MEMCOPY).contains(&op)
        {
            if !module.precompiles_allowed {
                return Err(format!("precompile/candidate opcode 0x{op:02x} at byte {i} not allowed by module"));
            }
            (1, None, None)
        } else {
            return Err(format!("unknown opcode 0x{op:02x} at byte {i}"));
        };
        out.push(Decoded { off: i, op, size, jump_target, call_fid });
        i += size;
    }
    Ok(out)
}

struct Effect {
    need: i64,
    pops: i64,
    pushes: i64,
    term: u8, // 0 none, 1 unconditional jump, 2 conditional jump, 3 ret/trap
}

fn effect(module: &S2bModule, d: &Decoded) -> Result<Effect, String> {
    let op = d.op;
    let e = if (OP_PUSH1..=OP_PUSH32).contains(&op) || op == OP_PUSH0 {
        Effect { need: 0, pops: 0, pushes: 1, term: 0 }
    } else if (OP_DUP1..=OP_DUP16).contains(&op) {
        let n = (op - OP_DUP1 + 1) as i64;
        Effect { need: n, pops: 0, pushes: 1, term: 0 }
    } else if (OP_SWAP1..=OP_SWAP16).contains(&op) {
        let n = (op - OP_SWAP1 + 1) as i64;
        Effect { need: n + 1, pops: 0, pushes: 0, term: 0 }
    } else {
        match op {
            OP_POP => Effect { need: 1, pops: 1, pushes: 0, term: 0 },
            OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD | OP_AND | OP_OR | OP_XOR | OP_SHL | OP_SHR | OP_ROTL
            | OP_ROTR | OP_LT | OP_GT | OP_EQ => Effect { need: 2, pops: 2, pushes: 1, term: 0 },
            OP_ADDMOD | OP_MULMOD => Effect { need: 3, pops: 3, pushes: 1, term: 0 },
            OP_NOT | OP_ISZERO | OP_MLOAD | OP_MLOAD8 | OP_MLOAD32 | OP_MLOAD64 => {
                Effect { need: 1, pops: 1, pushes: 1, term: 0 }
            }
            OP_MSTORE | OP_MSTORE8 | OP_MSTORE32 | OP_MSTORE64 => Effect { need: 2, pops: 2, pushes: 0, term: 0 },
            OP_JUMPDEST => Effect { need: 0, pops: 0, pushes: 0, term: 0 },
            OP_JUMP => Effect { need: 0, pops: 0, pushes: 0, term: 1 },
            OP_JUMPI => Effect { need: 1, pops: 1, pushes: 0, term: 2 },
            OP_CALL => {
                let fid = d.call_fid.ok_or_else(|| "CALL missing fid".to_string())? as usize;
                let pushes = match module.funcs[fid].ret {
                    RetMeta::Scalar(_) => 1,
                    RetMeta::Arr(_, _, _) => 0,
                };
                Effect { need: 0, pops: 0, pushes, term: 0 }
            }
            OP_RET => {
                // Checked against the function's return kind in the caller.
                Effect { need: 0, pops: 0, pushes: 0, term: 3 }
            }
            OP_TRAP => Effect { need: 0, pops: 0, pushes: 0, term: 3 },
            OP_PRECOMPILE_KECCAK_F => Effect { need: 1, pops: 1, pushes: 0, term: 0 },
            OP_PRECOMPILE_SECP256K1_MULMOD => Effect { need: 2, pops: 2, pushes: 1, term: 0 },
            OP_CAND_ROTL64 | OP_CAND_ROTR64 | OP_CAND_XOR64 | OP_CAND_ANDN64 | OP_CAND_MUL64_LO
            | OP_CAND_MUL64_HI => Effect { need: 2, pops: 2, pushes: 1, term: 0 },
            OP_CAND_VXOR | OP_CAND_VANDN | OP_CAND_VROTL => Effect { need: 4, pops: 4, pushes: 0, term: 0 },
            OP_CAND_VPERM => Effect { need: 5, pops: 5, pushes: 0, term: 0 },
            OP_CAND_ADD32C | OP_CAND_SUB32B => Effect { need: 5, pops: 5, pushes: 1, term: 0 },
            OP_CAND_MEMCOPY => Effect { need: 3, pops: 3, pushes: 0, term: 0 },
            _ => return Err(format!("invalid opcode 0x{op:02x}")),
        }
    };
    Ok(e)
}

pub fn validate_module(module: &S2bModule) -> Result<(), String> {
    validate_module_with_profile(module, &ResourceProfile::default_conservative())
}

/// Validate with static stack-height bound computed against `profile.max_stack_words`.
pub fn validate_module_with_profile(module: &S2bModule, profile: &ResourceProfile) -> Result<(), String> {
    profile.validate()?;
    for (fid, f) in module.funcs.iter().enumerate() {
        validate_function(module, fid, f, profile.max_stack_words)?;
    }
    Ok(())
}

fn validate_function(module: &S2bModule, fid: usize, f: &S2bFunc, max_stack_words: usize) -> Result<(), String> {
    if f.code.is_empty() {
        return Err(format!("function `{}` has empty bytecode", f.name));
    }
    let decoded = decode_function(module, &f.code)?;
    let mut index_of: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();
    for (i, d) in decoded.iter().enumerate() {
        index_of.insert(d.off, i);
    }
    for d in &decoded {
        if let Some(t) = d.jump_target {
            let ti = index_of.get(&(t as usize)).ok_or_else(|| format!("jump to non-instruction offset {t} in `{}`", f.name))?;
            if decoded[*ti].op != OP_JUMPDEST {
                return Err(format!("jump target {t} in `{}` is not JUMPDEST", f.name));
            }
        }
    }
    let code_len = f.code.len();
    let mut heights: Vec<Option<i64>> = vec![None; decoded.len()];
    let mut work: Vec<(usize, i64)> = vec![(0, 0)];
    let mut reachable = vec![false; decoded.len()];
    while let Some((idx, h)) = work.pop() {
        if let Some(prev) = heights[idx] {
            if prev != h {
                return Err(format!(
                    "inconsistent stack height at byte {} in `{}`: {prev} vs {h}",
                    decoded[idx].off, f.name
                ));
            }
            continue;
        }
        heights[idx] = Some(h);
        let d = &decoded[idx];
        let mut ef = effect(module, d)?;
        if d.op == OP_RET {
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
        }
        if h < ef.need {
            return Err(format!("stack underflow at byte {} in `{}`: need {}, have {h}", d.off, f.name, ef.need));
        }
        let nh = h - ef.pops + ef.pushes;
        if nh > max_stack_words as i64 {
            return Err(format!("stack overflow at byte {} in `{}`", d.off, f.name));
        }
        if d.op == OP_RET {
            let expect = match f.ret {
                RetMeta::Scalar(_) => 1,
                RetMeta::Arr(_, _, _) => 0,
            };
            if h != expect {
                return Err(format!("RET in `{}` with stack height {h}, expected {expect}", f.name));
            }
        }
        let mut succs: Vec<usize> = Vec::new();
        match ef.term {
            0 => {
                let next_off = d.off + d.size;
                if next_off >= code_len {
                    return Err(format!("control falls off end of `{}` at byte {}", f.name, d.off));
                }
                let ni = *index_of.get(&next_off).ok_or_else(|| format!("misaligned instruction in `{}`", f.name))?;
                succs.push(ni);
            }
            1 => {
                let t = d.jump_target.unwrap() as usize;
                succs.push(*index_of.get(&t).unwrap());
            }
            2 => {
                let t = d.jump_target.unwrap() as usize;
                succs.push(*index_of.get(&t).unwrap());
                let next_off = d.off + d.size;
                if next_off >= code_len {
                    return Err(format!("conditional jump falls off end of `{}`", f.name));
                }
                let ni = *index_of.get(&next_off).ok_or_else(|| format!("misaligned instruction in `{}`", f.name))?;
                succs.push(ni);
            }
            _ => {}
        }
        reachable[idx] = true;
        for s in succs {
            work.push((s, nh));
        }
    }
    for (i, d) in decoded.iter().enumerate() {
        if heights[i].is_none() {
            return Err(format!("unreachable instruction at byte {} in `{}`", d.off, f.name));
        }
    }
    let _ = fid;
    Ok(())
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

pub fn mem_cost(words: usize) -> u64 {
    let w = words as u64;
    3 * w + (w * w) / 512
}

// Page granularity of the sparse memory backend. Implementation detail: it
// changes only how much address space a touched page allocates, never gas,
// logical memory size or outcomes. This branch uses 16 KiB so a whole
// program's static frame stays in one page, which lets the lane kernels work
// directly on page bytes; the 4 KiB configuration is a rebuild of this
// constant alone (see design/keccak-lane-opt-ceiling.md).
pub(crate) const PAGE_BITS: usize = 14;
pub(crate) const PAGE_SIZE: usize = 1 << PAGE_BITS;
pub(crate) const PAGE_MASK: usize = PAGE_SIZE - 1;

/// Logically contiguous, byte-addressed linear memory backed by sparse
/// zero pages of `PAGE_SIZE` bytes. Expanding the logical size is charged by gas and never allocates
/// untouched address space; touching a page allocates it fallibly (allocation
/// failure is a resource trap, not a host abort). No paging/swapping is done:
/// physical memory demand is bounded by touched pages and the profile cap.
pub(crate) struct Memory {
    pages: Vec<Option<Vec<u8>>>,
    words: usize,
    max_bytes: usize,
    prewrite_end: usize,
}

impl Memory {
    pub(crate) fn new(max_bytes: usize) -> Memory {
        Memory { pages: Vec::new(), words: 0, max_bytes, prewrite_end: 0 }
    }

    pub(crate) fn ensure_page(&mut self, p: usize) -> Result<&mut Vec<u8>, Trap> {
        if self.pages.len() <= p {
            self.pages.resize_with(p + 1, || None);
        }
        if self.pages[p].is_none() {
            let mut v: Vec<u8> = Vec::new();
            v.try_reserve_exact(PAGE_SIZE).map_err(|_| Trap::MemoryOutOfBounds)?;
            v.resize(PAGE_SIZE, 0);
            self.pages[p] = Some(v);
        }
        Ok(self.pages[p].as_mut().unwrap())
    }

    /// Page index holding `addr..addr+len` when that range lies inside a single
    /// page; `None` when it spans a page boundary. Reads of an unallocated page
    /// return zeros, so callers must materialise the page before writing.
    #[inline]
    pub(crate) fn single_page(&self, addr: usize, len: usize) -> Option<usize> {
        let p = addr >> PAGE_BITS;
        if (addr & PAGE_MASK).checked_add(len)? > PAGE_SIZE {
            return None;
        }
        Some(p)
    }

    /// Write host-supplied parameter bytes without charging gas or declaring
    /// the memory size; the bytes are visible once expansion covers them.
    pub(crate) fn prewrite(&mut self, off: usize, bytes: &[u8]) -> Result<(), Trap> {
        let end = off.checked_add(bytes.len()).ok_or(Trap::MemoryOutOfBounds)?;
        if end > self.max_bytes {
            return Err(Trap::MemoryOutOfBounds);
        }
        if end > self.prewrite_end {
            self.prewrite_end = end;
        }
        self.write_bytes(off, bytes)
    }

    #[inline]
    pub(crate) fn ensure<const GAS: bool>(&mut self, addr: usize, size: usize, gas: &mut u64) -> Result<(), Trap> {
        let end = addr.checked_add(size).ok_or(Trap::MemoryOutOfBounds)?;
        if end > self.max_bytes {
            return Err(Trap::MemoryOutOfBounds);
        }
        let nw = (end + 31) / 32;
        if nw > self.words {
            if GAS {
                let cost = mem_cost(nw) - mem_cost(self.words);
                if *gas < cost {
                    return Err(Trap::OutOfGas);
                }
                *gas -= cost;
            }
            self.words = nw;
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn read_byte(&self, i: usize) -> u8 {
        let p = i >> PAGE_BITS;
        match self.pages.get(p) {
            Some(Some(page)) => page[i & PAGE_MASK],
            _ => 0,
        }
    }

    pub(crate) fn read_bytes(&self, addr: usize, out: &mut [u8]) {
        let n = out.len();
        if n == 0 {
            return;
        }
        let p = addr >> PAGE_BITS;
        let off = addr & PAGE_MASK;
        if off + n <= PAGE_SIZE {
            match self.pages.get(p) {
                Some(Some(page)) => out.copy_from_slice(&page[off..off + n]),
                _ => out.fill(0),
            }
        } else {
            for (i, b) in out.iter_mut().enumerate() {
                *b = self.read_byte(addr + i);
            }
        }
    }

    pub(crate) fn write_bytes(&mut self, addr: usize, bytes: &[u8]) -> Result<(), Trap> {
        let n = bytes.len();
        if n == 0 {
            return Ok(());
        }
        let p = addr >> PAGE_BITS;
        let off = addr & PAGE_MASK;
        if off + n <= PAGE_SIZE {
            let page = self.ensure_page(p)?;
            page[off..off + n].copy_from_slice(bytes);
        } else {
            for (i, b) in bytes.iter().enumerate() {
                let a = addr + i;
                let page = self.ensure_page(a >> PAGE_BITS)?;
                page[a & PAGE_MASK] = *b;
            }
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn write_byte(&mut self, addr: usize, b: u8) -> Result<(), Trap> {
        self.write_bytes(addr, &[b])
    }

    pub(crate) fn load_word(&self, addr: usize) -> U256 {
        let mut b = [0u8; 32];
        self.read_bytes(addr, &mut b);
        U256::from_le_bytes(&b)
    }

    pub(crate) fn store_word(&mut self, addr: usize, v: U256) -> Result<(), Trap> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    pub(crate) fn load_u64(&self, addr: usize) -> u64 {
        let mut b = [0u8; 8];
        self.read_bytes(addr, &mut b);
        u64::from_le_bytes(b)
    }

    pub(crate) fn load_u32(&self, addr: usize) -> u32 {
        let mut b = [0u8; 4];
        self.read_bytes(addr, &mut b);
        u32::from_le_bytes(b)
    }

    pub(crate) fn store_u64(&mut self, addr: usize, v: u64) -> Result<(), Trap> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    pub(crate) fn store_u32(&mut self, addr: usize, v: u32) -> Result<(), Trap> {
        self.write_bytes(addr, &v.to_le_bytes())
    }

    /// Gas cost of expanding logical memory to cover `addr..addr+size`,
    /// without changing memory. Bounds failures match `ensure`. Used by the
    /// optimized stack VM's basic-block gas prepayment path.
    #[inline]
    pub(crate) fn expansion_cost(&self, addr: usize, size: usize) -> Result<u64, Trap> {
        let end = addr.checked_add(size).ok_or(Trap::MemoryOutOfBounds)?;
        if end > self.max_bytes {
            return Err(Trap::MemoryOutOfBounds);
        }
        let nw = (end + 31) / 32;
        if nw > self.words {
            Ok(mem_cost(nw) - mem_cost(self.words))
        } else {
            Ok(0)
        }
    }

    /// Commit an expansion whose bounds were already checked by
    /// `expansion_cost`. No-op if the bytes were already covered.
    #[inline]
    pub(crate) fn apply_expansion(&mut self, addr: usize, size: usize) {
        let end = addr + size;
        let nw = (end + 31) / 32;
        if nw > self.words {
            self.words = nw;
        }
    }

    pub(crate) fn logical_words(&self) -> usize {
        self.words
    }

    pub(crate) fn prewrite_end(&self) -> usize {
        self.prewrite_end
    }
}

pub(crate) fn addr_of(v: U256) -> Result<usize, Trap> {
    if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 {
        return Err(Trap::MemoryOutOfBounds);
    }
    usize::try_from(v.0[0]).map_err(|_| Trap::MemoryOutOfBounds)
}

#[inline]
fn pop(stack: &mut Vec<U256>) -> Result<U256, Trap> {
    stack.pop().ok_or(Trap::StackUnderflow)
}

#[inline]
fn push(stack: &mut Vec<U256>, v: U256, max_stack_words: usize) -> Result<(), Trap> {
    if stack.len() >= max_stack_words {
        return Err(Trap::StackOverflow);
    }
    stack.push(v);
    Ok(())
}

// ---------------------------------------------------------------------------
// Host interface
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ExecResult {
    pub val: Val,
    pub gas_used: u64,
    pub steps: u64,
    pub peak_stack_words: usize,
    pub peak_call_frames: usize,
    pub peak_memory_bytes: usize,
}

pub(crate) fn val_to_u256(v: &Val) -> Result<U256, Trap> {
    match v {
        Val::U8(x) => Ok(U256::from_u64(*x as u64)),
        Val::U32(x) => Ok(U256::from_u64(*x as u64)),
        Val::U64(x) => Ok(U256::from_u64(*x)),
        Val::U256(x) => Ok(*x),
        Val::Bool(x) => Ok(U256::from_u64(*x as u64)),
        _ => Err(Trap::InvalidBytecode("expected scalar arg".into())),
    }
}

/// Execute with the default conservative resource profile and an explicit gas
/// limit. Peak high-water fields are left at zero (use `run_with_profile` for
/// high-water measurements so timing paths pay no extra tracking cost).
pub fn run<const GAS: bool>(
    module: &S2bModule,
    entry: usize,
    args: &[Val],
    gas_limit: u64,
) -> Result<ExecResult, Trap> {
    let profile = ResourceProfile::default_conservative().with_gas_limit(gas_limit);
    run_inner::<GAS, false>(module, entry, args, &profile)
}

/// Execute under a named/explicit resource profile; gas limit comes from the
/// profile. Tracks operand-stack, call-frame and logical-memory high-water
/// marks in the returned `ExecResult`.
pub fn run_with_profile<const GAS: bool>(
    module: &S2bModule,
    entry: usize,
    args: &[Val],
    profile: &ResourceProfile,
) -> Result<ExecResult, Trap> {
    run_inner::<GAS, true>(module, entry, args, profile)
}

fn run_inner<const GAS: bool, const PEAKS: bool>(
    module: &S2bModule,
    entry: usize,
    args: &[Val],
    profile: &ResourceProfile,
) -> Result<ExecResult, Trap> {
    profile.validate().map_err(Trap::InvalidBytecode)?;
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

    struct Frame {
        func: usize,
        pc: usize,
        stack: Vec<U256>,
    }
    let mut frames: Vec<Frame> = vec![Frame { func: entry, pc: 0, stack: Vec::with_capacity(32) }];
    let mut gas = gas_limit;
    let mut steps: u64 = 0;
    let mut host_scalar: Option<U256> = None;
    let mut done = false;
    let mut peak_stack_words = 0usize;
    let mut peak_call_frames = 1usize;

    while !done {
        if PEAKS {
            let cur_stack = frames.last().unwrap().stack.len();
            if cur_stack > peak_stack_words {
                peak_stack_words = cur_stack;
            }
            if frames.len() > peak_call_frames {
                peak_call_frames = frames.len();
            }
        }
        let (fi, pc) = {
            let fr = frames.last().unwrap();
            (fr.func, fr.pc)
        };
        let code = &module.funcs[fi].code;
        if pc >= code.len() {
            return Err(Trap::InvalidBytecode("pc out of range".into()));
        }
        let op = code[pc];
        if GAS {
            let cost = base_gas(op);
            if gas < cost {
                return Err(Trap::OutOfGas);
            }
            gas -= cost;
            steps += 1;
        }
        let mut next_pc = pc + 1;
        match op {
            OP_PUSH1..=OP_PUSH32 => {
                let n = (op - OP_PUSH1 + 1) as usize;
                let mut b = [0u8; 32];
                b[32 - n..].copy_from_slice(&code[pc + 1..pc + 1 + n]);
                let v = U256::from_be_bytes(&b);
                next_pc = pc + 1 + n;
                push(&mut frames.last_mut().unwrap().stack, v, max_stack_words)?;
            }
            OP_PUSH0 => {
                push(&mut frames.last_mut().unwrap().stack, U256::ZERO, max_stack_words)?;
            }
            OP_DUP1..=OP_DUP16 => {
                let n = (op - OP_DUP1 + 1) as usize;
                let st = &mut frames.last_mut().unwrap().stack;
                if st.len() < n {
                    return Err(Trap::StackUnderflow);
                }
                let v = st[st.len() - n];
                push(st, v, max_stack_words)?;
            }
            OP_SWAP1..=OP_SWAP16 => {
                let n = (op - OP_SWAP1 + 1) as usize;
                let st = &mut frames.last_mut().unwrap().stack;
                if st.len() < n + 1 {
                    return Err(Trap::StackUnderflow);
                }
                let len = st.len();
                st.swap(len - 1, len - 1 - n);
            }
            OP_POP => {
                pop(&mut frames.last_mut().unwrap().stack)?;
            }
            OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_MOD | OP_AND | OP_OR | OP_XOR | OP_SHL | OP_SHR | OP_ROTL
            | OP_ROTR | OP_LT | OP_GT | OP_EQ => {
                let st = &mut frames.last_mut().unwrap().stack;
                let b = pop(st)?;
                let a = pop(st)?;
                let r = match op {
                    OP_ADD => a.wrapping_add(b),
                    OP_SUB => a.wrapping_sub(b),
                    OP_MUL => a.wrapping_mul(b),
                    OP_DIV => {
                        if b.is_zero() {
                            U256::ZERO
                        } else {
                            divmod_u256(a, b).0
                        }
                    }
                    OP_MOD => {
                        if b.is_zero() {
                            U256::ZERO
                        } else {
                            divmod_u256(a, b).1
                        }
                    }
                    OP_AND => a.bitand(b),
                    OP_OR => a.bitor(b),
                    OP_XOR => a.bitxor(b),
                    OP_SHL => {
                        let k = shift_amount(b);
                        if k >= 256 {
                            U256::ZERO
                        } else {
                            shl_bits(a, k as u32)
                        }
                    }
                    OP_SHR => {
                        let k = shift_amount(b);
                        if k >= 256 {
                            U256::ZERO
                        } else {
                            shr_bits(a, k as u32)
                        }
                    }
                    OP_ROTL => a.rotl(b),
                    OP_ROTR => a.rotr(b),
                    OP_LT => U256::from_u64((a < b) as u64),
                    OP_GT => U256::from_u64((a > b) as u64),
                    OP_EQ => U256::from_u64((a == b) as u64),
                    _ => unreachable!(),
                };
                push(st, r, max_stack_words)?;
            }
            OP_ADDMOD | OP_MULMOD => {
                let st = &mut frames.last_mut().unwrap().stack;
                let n = pop(st)?;
                let b = pop(st)?;
                let a = pop(st)?;
                let r = if op == OP_ADDMOD {
                    addmod(a, b, n)
                } else {
                    mulmod(a, b, n)
                };
                push(st, r, max_stack_words)?;
            }
            OP_NOT => {
                let st = &mut frames.last_mut().unwrap().stack;
                let a = pop(st)?;
                push(st, a.bitnot(), max_stack_words)?;
            }
            OP_ISZERO => {
                let st = &mut frames.last_mut().unwrap().stack;
                let a = pop(st)?;
                push(st, U256::from_u64(a.is_zero() as u64), max_stack_words)?;
            }
            OP_MLOAD | OP_MLOAD8 | OP_MLOAD32 | OP_MLOAD64 => {
                let st = &mut frames.last_mut().unwrap().stack;
                let a = pop(st)?;
                let addr = addr_of(a)?;
                let size = match op {
                    OP_MLOAD => 32,
                    OP_MLOAD8 => 1,
                    OP_MLOAD32 => 4,
                    _ => 8,
                };
                mem.ensure::<GAS>(addr, size, &mut gas)?;
                let v = match op {
                    OP_MLOAD => mem.load_word(addr),
                    OP_MLOAD8 => U256::from_u64(mem.read_byte(addr) as u64),
                    OP_MLOAD32 => U256::from_u64(mem.load_u32(addr) as u64),
                    _ => U256::from_u64(mem.load_u64(addr)),
                };
                push(st, v, max_stack_words)?;
            }
            OP_MSTORE | OP_MSTORE8 | OP_MSTORE32 | OP_MSTORE64 => {
                let st = &mut frames.last_mut().unwrap().stack;
                let addr_v = pop(st)?;
                let val = pop(st)?;
                let addr = addr_of(addr_v)?;
                let size = match op {
                    OP_MSTORE => 32,
                    OP_MSTORE8 => 1,
                    OP_MSTORE32 => 4,
                    _ => 8,
                };
                mem.ensure::<GAS>(addr, size, &mut gas)?;
                match op {
                    OP_MSTORE => mem.store_word(addr, val)?,
                    OP_MSTORE8 => mem.write_byte(addr, val.low_u64() as u8)?,
                    OP_MSTORE32 => mem.store_u32(addr, val.low_u64() as u32)?,
                    _ => mem.store_u64(addr, val.low_u64())?,
                }
            }
            OP_JUMPDEST => {}
            OP_JUMP => {
                let t = u32::from_be_bytes(code[pc + 1..pc + 5].try_into().unwrap());
                next_pc = t as usize;
            }
            OP_JUMPI => {
                let t = u32::from_be_bytes(code[pc + 1..pc + 5].try_into().unwrap());
                let cond = pop(&mut frames.last_mut().unwrap().stack)?;
                if !cond.is_zero() {
                    next_pc = t as usize;
                } else {
                    next_pc = pc + 5;
                }
            }
            OP_CALL => {
                let fid = u16::from_be_bytes(code[pc + 1..pc + 3].try_into().unwrap()) as usize;
                if frames.len() >= max_call_depth {
                    return Err(Trap::CallDepth);
                }
                frames.last_mut().unwrap().pc = pc + 3;
                frames.push(Frame { func: fid, pc: 0, stack: Vec::with_capacity(32) });
                continue;
            }
            OP_RET => {
                let callee = frames.pop().unwrap();
                let ret_kind = &module.funcs[callee.func].ret;
                match ret_kind {
                    RetMeta::Scalar(_) => {
                        let mut st = callee.stack;
                        let v = pop(&mut st)?;
                        if let Some(caller) = frames.last_mut() {
                            if caller.stack.len() >= max_stack_words {
                                return Err(Trap::StackOverflow);
                            }
                            caller.stack.push(v);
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
                continue;
            }
            OP_TRAP => return Err(Trap::TrapOpcode),
            OP_PRECOMPILE_KECCAK_F => {
                let st = &mut frames.last_mut().unwrap().stack;
                let ptr_v = pop(st)?;
                let ptr = addr_of(ptr_v)?;
                if GAS {
                    if gas < PRECOMPILE_KECCAK_F_GAS {
                        return Err(Trap::OutOfGas);
                    }
                    gas -= PRECOMPILE_KECCAK_F_GAS;
                }
                mem.ensure::<GAS>(ptr, 200, &mut gas)?;
                let mut state = [0u64; 25];
                for i in 0..25 {
                    state[i] = mem.load_u64(ptr + i * 8);
                }
                let out = crate::native::w1::keccak_f(state);
                for i in 0..25 {
                    mem.store_u64(ptr + i * 8, out[i])?;
                }
            }
            OP_PRECOMPILE_SECP256K1_MULMOD => {
                let st = &mut frames.last_mut().unwrap().stack;
                let b = pop(st)?;
                let a = pop(st)?;
                if GAS {
                    if gas < PRECOMPILE_SECP256K1_MULMOD_GAS {
                        return Err(Trap::OutOfGas);
                    }
                    gas -= PRECOMPILE_SECP256K1_MULMOD_GAS;
                }
                push(st, secp256k1_mulmod(a, b), max_stack_words)?;
            }
            _ => return Err(Trap::InvalidBytecode(format!("unknown opcode 0x{op:02x}"))),
        }
        if !done {
            frames.last_mut().unwrap().pc = next_pc;
        }
    }
    let _ = host_scalar;

    // Extract result.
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
                Scalar::U32 => Val::A32(bytes.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()),
                Scalar::U64 => Val::A64(bytes.chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect()),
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
    let peak_memory_bytes = std::cmp::max(mem.words * 32, mem.prewrite_end);
    Ok(ExecResult {
        val,
        gas_used,
        steps,
        peak_stack_words: if PEAKS { peak_stack_words } else { 0 },
        peak_call_frames: if PEAKS { peak_call_frames } else { 0 },
        peak_memory_bytes: if PEAKS { peak_memory_bytes } else { 0 },
    })
}

pub(crate) fn shift_amount(b: U256) -> usize {
    if b.0[1] != 0 || b.0[2] != 0 || b.0[3] != 0 || b.0[0] >= 256 {
        256
    } else {
        b.0[0] as usize
    }
}

pub(crate) fn shl_bits(a: U256, k: u32) -> U256 {
    if k == 0 {
        return a;
    }
    if k >= 256 {
        return U256::ZERO;
    }
    let limb = (k >> 6) as usize;
    let bit = k & 63;
    let x = a.0;
    let mut r = [0u64; 4];
    if bit == 0 {
        match limb {
            1 => {
                r[1] = x[0];
                r[2] = x[1];
                r[3] = x[2];
            }
            2 => {
                r[2] = x[0];
                r[3] = x[1];
            }
            3 => {
                r[3] = x[0];
            }
            _ => {}
        }
        return U256(r);
    }
    let inv = 64 - bit;
    match limb {
        0 => {
            r[0] = x[0] << bit;
            r[1] = (x[1] << bit) | (x[0] >> inv);
            r[2] = (x[2] << bit) | (x[1] >> inv);
            r[3] = (x[3] << bit) | (x[2] >> inv);
        }
        1 => {
            r[1] = x[0] << bit;
            r[2] = (x[1] << bit) | (x[0] >> inv);
            r[3] = (x[2] << bit) | (x[1] >> inv);
        }
        2 => {
            r[2] = x[0] << bit;
            r[3] = (x[1] << bit) | (x[0] >> inv);
        }
        _ => {
            r[3] = x[0] << bit;
        }
    }
    U256(r)
}

pub(crate) fn shr_bits(a: U256, k: u32) -> U256 {
    if k == 0 {
        return a;
    }
    if k >= 256 {
        return U256::ZERO;
    }
    let limb = (k >> 6) as usize;
    let bit = k & 63;
    let x = a.0;
    let mut r = [0u64; 4];
    if bit == 0 {
        match limb {
            1 => {
                r[0] = x[1];
                r[1] = x[2];
                r[2] = x[3];
            }
            2 => {
                r[0] = x[2];
                r[1] = x[3];
            }
            3 => {
                r[0] = x[3];
            }
            _ => {}
        }
        return U256(r);
    }
    let inv = 64 - bit;
    match limb {
        0 => {
            r[0] = (x[0] >> bit) | (x[1] << inv);
            r[1] = (x[1] >> bit) | (x[2] << inv);
            r[2] = (x[2] >> bit) | (x[3] << inv);
            r[3] = x[3] >> bit;
        }
        1 => {
            r[0] = (x[1] >> bit) | (x[2] << inv);
            r[1] = (x[2] >> bit) | (x[3] << inv);
            r[2] = x[3] >> bit;
        }
        2 => {
            r[0] = (x[2] >> bit) | (x[3] << inv);
            r[1] = x[3] >> bit;
        }
        _ => {
            r[0] = x[3] >> bit;
        }
    }
    U256(r)
}

/// Unsigned 256-bit divmod via binary long division (simple, deterministic).
pub fn divmod_u256(a: U256, b: U256) -> (U256, U256) {
    if b.is_zero() {
        return (U256::ZERO, U256::ZERO);
    }
    if a.0[1] == 0 && a.0[2] == 0 && a.0[3] == 0 && b.0[1] == 0 && b.0[2] == 0 && b.0[3] == 0 {
        return (U256::from_u64(a.0[0] / b.0[0]), U256::from_u64(a.0[0] % b.0[0]));
    }
    if a < b {
        return (U256::ZERO, a);
    }
    let mut q = U256::ZERO;
    let mut r = U256::ZERO;
    for i in (0..256).rev() {
        let carry = r.0[3] >> 63 != 0;
        r = U256([
            r.0[0] << 1,
            (r.0[1] << 1) | (r.0[0] >> 63),
            (r.0[2] << 1) | (r.0[1] >> 63),
            (r.0[3] << 1) | (r.0[2] >> 63),
        ]);
        let bit = (a.0[i / 64] >> (i % 64)) & 1;
        r.0[0] |= bit;
        if carry || r >= b {
            r = r.wrapping_sub(b);
            q.0[i / 64] |= 1u64 << (i % 64);
        }
    }
    (q, r)
}

pub fn addmod(a: U256, b: U256, n: U256) -> U256 {
    if n.is_zero() {
        return U256::ZERO;
    }
    let mut wide = [0u64; 8];
    let mut carry = 0u128;
    for i in 0..4 {
        let s = a.0[i] as u128 + b.0[i] as u128 + carry;
        wide[i] = s as u64;
        carry = s >> 64;
    }
    wide[4] = carry as u64;
    mod_wide(wide, n)
}

fn mod_wide(r: [u64; 8], m: U256) -> U256 {
    if m.is_zero() {
        return U256::ZERO;
    }
    let mut rem = U256::ZERO;
    for i in (0..512).rev() {
        let carry = rem.0[3] >> 63 != 0;
        rem = U256([
            rem.0[0] << 1,
            (rem.0[1] << 1) | (rem.0[0] >> 63),
            (rem.0[2] << 1) | (rem.0[1] >> 63),
            (rem.0[3] << 1) | (rem.0[2] >> 63),
        ]);
        let bit = (r[i / 64] >> (i % 64)) & 1;
        rem.0[0] |= bit;
        if carry || rem >= m {
            rem = rem.wrapping_sub(m);
        }
    }
    let _ = add_with_carry;
    rem
}
