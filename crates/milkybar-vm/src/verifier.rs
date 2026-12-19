//! Container decoding and static verification: the only way to obtain an
//! executable artifact.

use crate::opcode::{self, Isa, is_terminal};
use crate::precompile;
use crate::profile::{MAX_ARTIFACT_BYTES, MAX_CODE_BYTES, MAX_FUNC_COUNT, Profile};

pub const MAGIC: [u8; 4] = *b"MBVM";
/// The version the assembler and lowering emit; the verifier also accepts 2.
pub const ISA_VERSION: u16 = 1;
pub const HEADER_BYTES: usize = 24;
pub const FUNC_ENTRY_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FuncMeta {
    pub entry_pc: u32,
    pub nargs: u16,
    pub nrets: u16,
    pub declared_max_stack: u32,
}

/// A verified, immutable artifact. Only the verifier constructs one.
#[derive(Clone, Debug)]
pub struct VerifiedArtifact {
    code: Vec<u8>,
    funcs: Vec<FuncMeta>,
    /// Exclusive end of each function region.
    region_end: Vec<u32>,
    isa: Isa,
    profile_stack_limit: u64,
    artifact_hash: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RejectReason {
    ArtifactTooShort,
    ArtifactTooLarge,
    BadMagic,
    BadIsaVersion(u16),
    BadFlags(u16),
    UnknownGasSchedule(u32),
    NonZeroReservedHeader,
    CodeLenOutOfRange(u32),
    FuncCountOutOfRange(u32),
    LengthMismatch {
        expected: usize,
        actual: usize,
    },
    NonZeroReservedEntry(usize),
    /// A `vm-isa-2` function-table `fflags` byte with a bit this verifier
    /// does not define.
    UnknownFuncFlags {
        func: usize,
        fflags: u8,
    },
    EntryPcOutOfRange {
        func: usize,
        entry_pc: u32,
    },
    FunctionZeroEntryNotZero,
    EntryPcNotIncreasing {
        func: usize,
    },
    EntryPcNotBoundary {
        func: usize,
        entry_pc: u32,
    },
    NargsTooLarge {
        func: usize,
        nargs: u32,
    },
    NretsTooLarge {
        func: usize,
        nrets: u32,
    },
    DeclaredMaxStackTooLarge {
        func: usize,
        value: u32,
    },
    TruncatedInstruction {
        pc: u32,
    },
    InvalidOpcode {
        pc: u32,
        op: u8,
    },
    /// A `vm-isa-2` `XOP` whose `(op, mode)` names no precompile.
    InvalidPrecompile {
        pc: u32,
        op: u8,
        mode: u8,
    },
    BadJumpTarget {
        pc: u32,
        target: u32,
    },
    JumpTargetNotJumpdest {
        pc: u32,
        target: u32,
    },
    JumpCrossesFunction {
        pc: u32,
        target: u32,
    },
    /// A `vm-isa-2` jump whose entry-relative offset is past its function.
    JumpOutOfFunction {
        pc: u32,
        offset: u32,
    },
    FallthroughPastRegion {
        pc: u32,
    },
    RegionEndNotTerminal {
        func: usize,
        pc: u32,
    },
    UnreachableInstruction {
        func: usize,
        pc: u32,
    },
    StackUnderflow {
        func: usize,
        pc: u32,
        height: u64,
        needed: u64,
    },
    StackOverflow {
        func: usize,
        pc: u32,
        height: u64,
        limit: u64,
    },
    HeightJoinMismatch {
        func: usize,
        pc: u32,
        first: u64,
        second: u64,
    },
    ReturnHeightMismatch {
        func: usize,
        pc: u32,
        height: u64,
        nrets: u16,
    },
    CallIndexOutOfRange {
        pc: u32,
        index: u32,
    },
    CallHeightUnderflow {
        func: usize,
        pc: u32,
    },
    CallResultStackOverflow {
        func: usize,
        pc: u32,
    },
    DeclaredMaxStackMismatch {
        func: usize,
        declared: u32,
        computed: u64,
    },
    TopLevelEntryOutOfRange(usize),
    TopLevelEntryReturnsValues {
        func: usize,
        nrets: u16,
    },
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use RejectReason::*;
        match self {
            ArtifactTooShort => write!(f, "artifact is shorter than its header"),
            ArtifactTooLarge => write!(f, "artifact exceeds the maximum size"),
            BadMagic => write!(f, "artifact does not start with `MBVM`"),
            BadIsaVersion(v) => write!(f, "unsupported ISA version {v}"),
            BadFlags(v) => write!(f, "unknown header flags {v:#06x}"),
            UnknownGasSchedule(v) => write!(f, "unknown gas schedule {v}"),
            NonZeroReservedHeader => write!(f, "reserved header bytes are not zero"),
            CodeLenOutOfRange(n) => write!(f, "code length {n} is out of range"),
            FuncCountOutOfRange(n) => write!(f, "function count {n} is out of range"),
            LengthMismatch { expected, actual } => {
                write!(
                    f,
                    "artifact is {actual} bytes; its header implies {expected}"
                )
            }
            NonZeroReservedEntry(func) => {
                write!(f, "function {func}: reserved table bytes are not zero")
            }
            UnknownFuncFlags { func, fflags } => {
                write!(f, "function {func}: unknown function flags {fflags:#04x}")
            }
            EntryPcOutOfRange { func, entry_pc } => {
                write!(f, "function {func}: entry pc {entry_pc} is past the code")
            }
            FunctionZeroEntryNotZero => write!(f, "function 0 does not start at pc 0"),
            EntryPcNotIncreasing { func } => {
                write!(f, "function {func}: entry pc does not increase")
            }
            EntryPcNotBoundary { func, entry_pc } => write!(
                f,
                "function {func}: entry pc {entry_pc} is not an instruction boundary"
            ),
            NargsTooLarge { func, nargs } => {
                write!(f, "function {func}: {nargs} arguments is too many")
            }
            NretsTooLarge { func, nrets } => {
                write!(f, "function {func}: {nrets} results is too many")
            }
            DeclaredMaxStackTooLarge { func, value } => {
                write!(
                    f,
                    "function {func}: declared max stack {value} is too large"
                )
            }
            TruncatedInstruction { pc } => write!(f, "pc {pc}: instruction is truncated"),
            InvalidOpcode { pc, op } => write!(f, "pc {pc}: invalid opcode {op:#04x}"),
            InvalidPrecompile { pc, op, mode } => write!(
                f,
                "pc {pc}: no precompile for op {op:#04x}, mode {mode:#04x}"
            ),
            BadJumpTarget { pc, target } => {
                write!(f, "pc {pc}: jump target {target} is not an instruction")
            }
            JumpTargetNotJumpdest { pc, target } => {
                write!(f, "pc {pc}: jump target {target} is not a JUMPDEST")
            }
            JumpCrossesFunction { pc, target } => {
                write!(f, "pc {pc}: jump to {target} leaves the function")
            }
            JumpOutOfFunction { pc, offset } => {
                write!(f, "pc {pc}: jump offset {offset} is past the function")
            }
            FallthroughPastRegion { pc } => write!(f, "pc {pc}: execution falls past the function"),
            RegionEndNotTerminal { func, pc } => write!(
                f,
                "function {func}, pc {pc}: function does not end in a terminal instruction or JUMP"
            ),
            UnreachableInstruction { func, pc } => {
                write!(f, "function {func}, pc {pc}: unreachable instruction")
            }
            StackUnderflow {
                func,
                pc,
                height,
                needed,
            } => write!(
                f,
                "function {func}, pc {pc}: stack underflow, height {height} but {needed} needed"
            ),
            StackOverflow {
                func,
                pc,
                height,
                limit,
            } => write!(
                f,
                "function {func}, pc {pc}: stack height {height} exceeds the limit {limit}"
            ),
            HeightJoinMismatch {
                func,
                pc,
                first,
                second,
            } => write!(
                f,
                "function {func}, pc {pc}: paths join with stack heights {first} and {second}"
            ),
            ReturnHeightMismatch {
                func,
                pc,
                height,
                nrets,
            } => write!(
                f,
                "function {func}, pc {pc}: returns with stack height {height}, not {nrets}"
            ),
            CallIndexOutOfRange { pc, index } => {
                write!(f, "pc {pc}: call to function {index}, which does not exist")
            }
            CallHeightUnderflow { func, pc } => {
                write!(
                    f,
                    "function {func}, pc {pc}: too few stack values for the call"
                )
            }
            CallResultStackOverflow { func, pc } => {
                write!(
                    f,
                    "function {func}, pc {pc}: call results overflow the stack"
                )
            }
            DeclaredMaxStackMismatch {
                func,
                declared,
                computed,
            } => write!(
                f,
                "function {func}: declared max stack {declared}, but the code needs {computed}"
            ),
            TopLevelEntryOutOfRange(func) => {
                write!(f, "top-level entry {func} is not a function")
            }
            TopLevelEntryReturnsValues { func, nrets } => write!(
                f,
                "top-level entry {func} returns {nrets} values; it must return none"
            ),
        }
    }
}

impl std::error::Error for RejectReason {}

fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// The pc a `JUMP`/`JUMPI` at `pc` names, counting its immediate from `base`.
fn jump_target(code: &[u8], pc: usize, base: u32) -> usize {
    base as usize + be_u32(&code[pc + 1..pc + 5]) as usize
}

/// Verifies `bytes` against `profile`. `top_entry`, when given, is the
/// manifest-selected top-level function and must declare `nrets == 0`.
pub fn verify(
    bytes: &[u8],
    profile: &Profile,
    top_entry: Option<usize>,
) -> Result<VerifiedArtifact, RejectReason> {
    if bytes.len() < HEADER_BYTES {
        return Err(RejectReason::ArtifactTooShort);
    }
    if bytes.len() > MAX_ARTIFACT_BYTES as usize {
        return Err(RejectReason::ArtifactTooLarge);
    }
    if bytes[0..4] != MAGIC {
        return Err(RejectReason::BadMagic);
    }
    let isa_version = be_u16(&bytes[4..6]);
    let isa = Isa::from_version(isa_version).ok_or(RejectReason::BadIsaVersion(isa_version))?;
    let flags = be_u16(&bytes[6..8]);
    if flags != isa.header_flags() {
        return Err(RejectReason::BadFlags(flags));
    }
    let gas_schedule_id = be_u32(&bytes[8..12]);
    if gas_schedule_id != isa.gas_schedule_id() {
        return Err(RejectReason::UnknownGasSchedule(gas_schedule_id));
    }
    let code_len = be_u32(&bytes[12..16]);
    if code_len == 0 || code_len > MAX_CODE_BYTES {
        return Err(RejectReason::CodeLenOutOfRange(code_len));
    }
    let func_count = be_u32(&bytes[16..20]);
    if func_count == 0 || func_count > MAX_FUNC_COUNT {
        return Err(RejectReason::FuncCountOutOfRange(func_count));
    }
    // Reserved in `vm-isa-1`; `vm-isa-2`'s `import_count`, which stays zero
    // until import tables land.
    if be_u32(&bytes[20..24]) != 0 {
        return Err(RejectReason::NonZeroReservedHeader);
    }
    let expected = HEADER_BYTES + FUNC_ENTRY_BYTES * func_count as usize + code_len as usize;
    if bytes.len() != expected {
        return Err(RejectReason::LengthMismatch {
            expected,
            actual: bytes.len(),
        });
    }

    let mut funcs: Vec<FuncMeta> = Vec::with_capacity(func_count as usize);
    for i in 0..func_count as usize {
        let off = HEADER_BYTES + i * FUNC_ENTRY_BYTES;
        let e = &bytes[off..off + FUNC_ENTRY_BYTES];
        let entry_pc = be_u32(&e[0..4]);
        let nargs = be_u16(&e[4..6]);
        let nrets = be_u16(&e[6..8]);
        let declared_max_stack = be_u32(&e[8..12]);
        // Reserved in `vm-isa-1`. In `vm-isa-2`: `imports` (zero until import
        // tables land), `fflags` (no bits defined yet) and a reserved byte.
        match isa {
            Isa::V2 if e[14] != 0 => {
                return Err(RejectReason::UnknownFuncFlags {
                    func: i,
                    fflags: e[14],
                });
            }
            _ if be_u32(&e[12..16]) != 0 => return Err(RejectReason::NonZeroReservedEntry(i)),
            _ => {}
        }
        if entry_pc >= code_len {
            return Err(RejectReason::EntryPcOutOfRange { func: i, entry_pc });
        }
        if i == 0 && entry_pc != 0 {
            return Err(RejectReason::FunctionZeroEntryNotZero);
        }
        if i > 0 && entry_pc <= funcs[i - 1].entry_pc {
            return Err(RejectReason::EntryPcNotIncreasing { func: i });
        }
        if nargs as u64 > profile.stack_words_per_frame {
            return Err(RejectReason::NargsTooLarge {
                func: i,
                nargs: nargs as u32,
            });
        }
        if nrets as u64 > profile.stack_words_per_frame {
            return Err(RejectReason::NretsTooLarge {
                func: i,
                nrets: nrets as u32,
            });
        }
        if declared_max_stack as u64 > profile.stack_words_per_frame {
            return Err(RejectReason::DeclaredMaxStackTooLarge {
                func: i,
                value: declared_max_stack,
            });
        }
        funcs.push(FuncMeta {
            entry_pc,
            nargs,
            nrets,
            declared_max_stack,
        });
    }

    let code = &bytes[HEADER_BYTES + FUNC_ENTRY_BYTES * func_count as usize..];
    let code_len = code_len as usize;

    // Linear decode: instruction boundaries, immediates, opcode validity.
    let mut len_at = vec![0u8; code_len];
    let mut pc = 0usize;
    while pc < code_len {
        let op = code[pc];
        let len = isa
            .info(op)
            .ok_or(RejectReason::InvalidOpcode { pc: pc as u32, op })?
            .len;
        if pc + len > code_len {
            return Err(RejectReason::TruncatedInstruction { pc: pc as u32 });
        }
        if op == opcode::XOP && precompile::info(code[pc + 1], code[pc + 2]).is_none() {
            return Err(RejectReason::InvalidPrecompile {
                pc: pc as u32,
                op: code[pc + 1],
                mode: code[pc + 2],
            });
        }
        len_at[pc] = len as u8;
        pc += len;
    }

    let region_end: Vec<u32> = (0..funcs.len())
        .map(|i| {
            if i + 1 < funcs.len() {
                funcs[i + 1].entry_pc
            } else {
                code_len as u32
            }
        })
        .collect();

    for (i, f) in funcs.iter().enumerate() {
        if len_at[f.entry_pc as usize] == 0 {
            return Err(RejectReason::EntryPcNotBoundary {
                func: i,
                entry_pc: f.entry_pc,
            });
        }
    }

    // Jump targets: same region, instruction boundary, JUMPDEST.
    for (i, f) in funcs.iter().enumerate() {
        let start = f.entry_pc as usize;
        let end = region_end[i] as usize;
        let mut pc = start;
        while pc < end {
            let op = code[pc];
            if op == opcode::JUMP || op == opcode::JUMPI {
                let imm = be_u32(&code[pc + 1..pc + 5]);
                if isa == Isa::V2 && imm as usize >= end - start {
                    return Err(RejectReason::JumpOutOfFunction {
                        pc: pc as u32,
                        offset: imm,
                    });
                }
                let t = jump_target(code, pc, isa.jump_base(f.entry_pc));
                let target = t as u32;
                if t >= code_len || len_at[t] == 0 {
                    return Err(RejectReason::BadJumpTarget {
                        pc: pc as u32,
                        target,
                    });
                }
                if t < start || t >= end {
                    return Err(RejectReason::JumpCrossesFunction {
                        pc: pc as u32,
                        target,
                    });
                }
                if code[t] != opcode::JUMPDEST {
                    return Err(RejectReason::JumpTargetNotJumpdest {
                        pc: pc as u32,
                        target,
                    });
                }
            }
            pc += len_at[pc] as usize;
        }
        // No fallthrough out of a region.
        let mut last = start;
        while last + (len_at[last] as usize) < end {
            last += len_at[last] as usize;
        }
        let last_op = code[last];
        if !is_terminal(last_op) && last_op != opcode::JUMP {
            return Err(RejectReason::RegionEndNotTerminal {
                func: i,
                pc: last as u32,
            });
        }
    }

    // Static stack-height dataflow per function.
    for (fi, f) in funcs.iter().enumerate() {
        let start = f.entry_pc as usize;
        let end = region_end[fi] as usize;
        let n_instr = (end - start).max(1);
        let mut height: Vec<Option<u64>> = vec![None; n_instr];
        let mut work: Vec<(usize, u64)> = vec![(start, f.nargs as u64)];
        let mut max_height = f.nargs as u64;
        while let Some((pc, h)) = work.pop() {
            let idx = pc - start;
            match height[idx] {
                Some(prev) => {
                    if prev != h {
                        return Err(RejectReason::HeightJoinMismatch {
                            func: fi,
                            pc: pc as u32,
                            first: prev,
                            second: h,
                        });
                    }
                    continue;
                }
                None => height[idx] = Some(h),
            }
            let op = code[pc];
            let len = len_at[pc] as usize;
            let after = if op == opcode::CALL {
                let index = be_u32(&code[pc + 1..pc + 5]) as usize;
                if index >= funcs.len() {
                    return Err(RejectReason::CallIndexOutOfRange {
                        pc: pc as u32,
                        index: index as u32,
                    });
                }
                let callee = &funcs[index];
                let nargs = callee.nargs as u64;
                let nrets = callee.nrets as u64;
                if h < nargs {
                    return Err(RejectReason::CallHeightUnderflow {
                        func: fi,
                        pc: pc as u32,
                    });
                }
                let after = h - nargs + nrets + 1;
                if after > profile.stack_words_per_frame {
                    return Err(RejectReason::CallResultStackOverflow {
                        func: fi,
                        pc: pc as u32,
                    });
                }
                after
            } else if op == opcode::RET {
                if h != f.nrets as u64 {
                    return Err(RejectReason::ReturnHeightMismatch {
                        func: fi,
                        pc: pc as u32,
                        height: h,
                        nrets: f.nrets,
                    });
                }
                0
            } else {
                let info = match op {
                    opcode::XOP => precompile::info(code[pc + 1], code[pc + 2]),
                    _ => isa.info(op),
                };
                let (needed, pushes) = info
                    .and_then(|i| i.stack)
                    .ok_or(RejectReason::InvalidOpcode { pc: pc as u32, op })?;
                if h < needed {
                    return Err(RejectReason::StackUnderflow {
                        func: fi,
                        pc: pc as u32,
                        height: h,
                        needed,
                    });
                }
                h - needed + pushes
            };
            max_height = max_height.max(after).max(h);
            let next = pc + len;
            let mut push = |p: usize| -> Result<(), RejectReason> {
                if p >= end {
                    return Err(RejectReason::FallthroughPastRegion { pc: pc as u32 });
                }
                if len_at[p] == 0 {
                    return Err(RejectReason::BadJumpTarget {
                        pc: pc as u32,
                        target: p as u32,
                    });
                }
                work.push((p, after));
                Ok(())
            };
            match op {
                _ if is_terminal(op) => {}
                opcode::JUMP => push(jump_target(code, pc, isa.jump_base(f.entry_pc)))?,
                opcode::JUMPI => {
                    push(jump_target(code, pc, isa.jump_base(f.entry_pc)))?;
                    push(next)?;
                }
                _ => push(next)?,
            }
        }
        // Every instruction in the region must be reachable.
        let mut pc = start;
        while pc < end {
            if height[pc - start].is_none() {
                return Err(RejectReason::UnreachableInstruction {
                    func: fi,
                    pc: pc as u32,
                });
            }
            pc += len_at[pc] as usize;
        }
        if f.declared_max_stack as u64 != max_height {
            return Err(RejectReason::DeclaredMaxStackMismatch {
                func: fi,
                declared: f.declared_max_stack,
                computed: max_height,
            });
        }
    }

    if let Some(entry) = top_entry {
        if entry >= funcs.len() {
            return Err(RejectReason::TopLevelEntryOutOfRange(entry));
        }
        if funcs[entry].nrets != 0 {
            return Err(RejectReason::TopLevelEntryReturnsValues {
                func: entry,
                nrets: funcs[entry].nrets,
            });
        }
    }

    Ok(VerifiedArtifact {
        code: code.to_vec(),
        funcs,
        region_end,
        isa,
        profile_stack_limit: profile.stack_words_per_frame,
        artifact_hash: crate::sha256::digest(bytes),
    })
}

impl VerifiedArtifact {
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    pub fn funcs(&self) -> &[FuncMeta] {
        &self.funcs
    }

    pub fn region_end(&self, func: usize) -> u32 {
        self.region_end[func]
    }

    pub(crate) fn region_ends(&self) -> &[u32] {
        &self.region_end
    }

    pub fn isa(&self) -> Isa {
        self.isa
    }

    pub fn isa_version(&self) -> u16 {
        self.isa.version()
    }

    pub fn gas_schedule_id(&self) -> u32 {
        self.isa.gas_schedule_id()
    }

    /// Stack limit the artifact was verified against; executing under a
    /// smaller stack limit requires re-verification.
    pub fn profile_stack_limit(&self) -> u64 {
        self.profile_stack_limit
    }

    pub fn artifact_hash(&self) -> [u8; 32] {
        self.artifact_hash
    }
}
