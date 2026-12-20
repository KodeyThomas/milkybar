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
    /// `vm-isa-2` function flags, [`FuncMeta::MARGS`] and [`FuncMeta::MRETS`];
    /// zero in `vm-isa-1`.
    pub fflags: u8,
}

impl FuncMeta {
    /// `fflags` bit 0: a `CALL` also pops `len` and `offset` and copies that
    /// range of the caller's memory into the callee's argument buffer.
    pub const MARGS: u8 = 1;
    /// `fflags` bit 1: `RET` also pops `len` and `offset` and copies that range
    /// of the callee's memory into the caller's return data.
    pub const MRETS: u8 = 2;

    pub fn margs(&self) -> bool {
        self.fflags & FuncMeta::MARGS != 0
    }

    pub fn mrets(&self) -> bool {
        self.fflags & FuncMeta::MRETS != 0
    }

    /// The words a `CALL` of this function pops: `nargs`, plus the buffer's
    /// `offset` and `len` under `MARGS`.
    pub fn call_pops(&self) -> u64 {
        u64::from(self.nargs) + 2 * u64::from(self.margs())
    }

    /// The exact stack height at this function's `RET`: `nrets`, plus the
    /// buffer's `offset` and `len` under `MRETS`.
    pub fn ret_height(&self) -> u64 {
        u64::from(self.nrets) + 2 * u64::from(self.mrets())
    }
}

/// A verified, immutable artifact. Only the verifier constructs one.
#[derive(Clone, Debug)]
pub struct VerifiedArtifact {
    code: Vec<u8>,
    funcs: Vec<FuncMeta>,
    /// Exclusive end of each function region.
    region_end: Vec<u32>,
    /// Each function's import list, as global function indices: empty in
    /// `vm-isa-1`, where a `CALL` immediate is the global index.
    imports: Vec<Vec<u32>>,
    /// `vm-isa-2`: [`VerifiedArtifact::function_hash`] of each function.
    hashes: Vec<[u8; 32]>,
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
    /// `vm-isa-2`: the header's `import_count` is not the sum of the table's
    /// `imports`.
    ImportCountMismatch {
        header: u32,
        table: u64,
    },
    /// `vm-isa-2`: an import entry names no function.
    ImportOutOfRange {
        func: usize,
        slot: u32,
        index: u32,
    },
    /// `vm-isa-2`: an import list that is not the canonical one: `slot`
    /// repeats an earlier entry, is never called, or is first called before
    /// a lower slot.
    ImportNotCanonical {
        func: usize,
        slot: u32,
    },
    /// `vm-isa-2`: the import graph has a cycle through two or more
    /// functions, one of which is `func`. A self-import is allowed.
    CallCycle {
        func: usize,
    },
    /// A `vm-isa-2` function-table `fflags` byte with a bit other than
    /// `MARGS` and `MRETS`.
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
        expected: u64,
    },
    /// A `CALL` immediate past the function table (`vm-isa-1`) or the
    /// caller's import list (`vm-isa-2`).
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
    /// `vm-isa-2`: `ARGDATASIZE` or `ARGDATACOPY` in a function without
    /// `MARGS`.
    ArgdataWithoutBuffer {
        func: usize,
        pc: u32,
    },
    /// `vm-isa-2`: the top-level entry declares `MARGS` or `MRETS`.
    TopLevelEntryUsesBuffer {
        func: usize,
        fflags: u8,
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
            ImportCountMismatch { header, table } => write!(
                f,
                "header import count {header}, but the function table lists {table}"
            ),
            ImportOutOfRange { func, slot, index } => write!(
                f,
                "function {func}: import {slot} names function {index}, which does not exist"
            ),
            ImportNotCanonical { func, slot } => write!(
                f,
                "function {func}: import {slot} is a duplicate, unused or out of first-use order"
            ),
            CallCycle { func } => write!(
                f,
                "function {func} is on a call cycle through two or more functions"
            ),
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
                expected,
            } => write!(
                f,
                "function {func}, pc {pc}: returns with stack height {height}, not {expected}"
            ),
            CallIndexOutOfRange { pc, index } => write!(
                f,
                "pc {pc}: call index {index} names no function (or, in vm-isa-2, no import)"
            ),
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
            ArgdataWithoutBuffer { func, pc } => write!(
                f,
                "function {func}, pc {pc}: reads an argument buffer it does not take"
            ),
            TopLevelEntryUsesBuffer { func, fflags } => write!(
                f,
                "top-level entry {func} has buffer flags {fflags:#04x}; it must have none"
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

/// Splits the import section into one list per function, in table order.
fn read_imports(
    section: &[u8],
    lens: &[u16],
    import_count: u32,
) -> Result<Vec<Vec<u32>>, RejectReason> {
    let table: u64 = lens.iter().map(|&n| u64::from(n)).sum();
    if table != u64::from(import_count) {
        return Err(RejectReason::ImportCountMismatch {
            header: import_count,
            table,
        });
    }
    // `seen[g]` is the last function that imported `g`, to find duplicates.
    let mut seen = vec![usize::MAX; lens.len()];
    let mut words = section
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| u32::from_be_bytes(*w));
    lens.iter()
        .enumerate()
        .map(|(func, &n)| {
            (0..u32::from(n))
                .map(|slot| {
                    let index = words.next().expect("the length check sized the section");
                    match seen.get_mut(index as usize) {
                        None => Err(RejectReason::ImportOutOfRange { func, slot, index }),
                        Some(last) if *last == func => {
                            Err(RejectReason::ImportNotCanonical { func, slot })
                        }
                        Some(last) => {
                            *last = func;
                            Ok(index)
                        }
                    }
                })
                .collect()
        })
        .collect()
}

/// Every function, each after all of its callees: the order the hashes are
/// computed in. Self-imports are ignored; any other cycle is `CallCycle`.
fn callees_first(imports: &[Vec<u32>]) -> Result<Vec<usize>, RejectReason> {
    #[derive(Clone, Copy, PartialEq)]
    enum Mark {
        New,
        Open,
        Done,
    }
    let mut mark = vec![Mark::New; imports.len()];
    let mut order = Vec::with_capacity(imports.len());
    // Iterative depth-first search: (function, next import slot to visit).
    let mut path: Vec<(usize, usize)> = Vec::new();
    for root in 0..imports.len() {
        if mark[root] != Mark::New {
            continue;
        }
        mark[root] = Mark::Open;
        path.push((root, 0));
        while let Some((f, slot)) = path.last_mut() {
            let f = *f;
            let Some(&callee) = imports[f].get(*slot) else {
                mark[f] = Mark::Done;
                order.push(f);
                path.pop();
                continue;
            };
            *slot += 1;
            let callee = callee as usize;
            match mark[callee] {
                _ if callee == f => {}
                Mark::Open => return Err(RejectReason::CallCycle { func: callee }),
                Mark::Done => {}
                Mark::New => {
                    mark[callee] = Mark::Open;
                    path.push((callee, 0));
                }
            }
        }
    }
    Ok(order)
}

/// Domain separator of the R7 function hash.
const FN_HASH_DOMAIN: &[u8] = b"milkybar.vm.fn/1\0";
/// R7 import-slot tags. `0x02`, a member of a recursive group, is reserved:
/// the verifier rejects every cycle that would need it, so nothing writes it.
const TAG_SELF: u8 = 0x00;
const TAG_CALLEE: u8 = 0x01;

/// R7's hash of every function, computed callees first. Only the function's
/// signature, its code region and its callees' hashes go in, so a body hashes
/// the same wherever it sits.
fn function_hashes(
    code: &[u8],
    funcs: &[FuncMeta],
    region_end: &[u32],
    imports: &[Vec<u32>],
    callees_first: &[usize],
) -> Vec<[u8; 32]> {
    let mut hashes = vec![[0u8; 32]; funcs.len()];
    for &i in callees_first {
        let f = &funcs[i];
        let body = &code[f.entry_pc as usize..region_end[i] as usize];
        let mut h = crate::sha256::Sha256::new();
        h.update(FN_HASH_DOMAIN);
        h.update(&Isa::V2.version().to_be_bytes());
        h.update(&Isa::V2.gas_schedule_id().to_be_bytes());
        h.update(&f.nargs.to_be_bytes());
        h.update(&f.nrets.to_be_bytes());
        h.update(&[f.fflags]);
        h.update(&f.declared_max_stack.to_be_bytes());
        h.update(&0u16.to_be_bytes()); // labels_len: reserved, no labels
        h.update(&(body.len() as u32).to_be_bytes());
        h.update(body);
        h.update(&(imports[i].len() as u16).to_be_bytes());
        for &callee in &imports[i] {
            match callee as usize {
                c if c == i => h.update(&[TAG_SELF]),
                c => {
                    h.update(&[TAG_CALLEE]);
                    h.update(&hashes[c]);
                }
            }
        }
        hashes[i] = h.finish();
    }
    hashes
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
    // Reserved in `vm-isa-1`; `vm-isa-2`'s `import_count`.
    let import_count = be_u32(&bytes[20..24]);
    if isa == Isa::V1 && import_count != 0 {
        return Err(RejectReason::NonZeroReservedHeader);
    }
    let imports_at = HEADER_BYTES + FUNC_ENTRY_BYTES * func_count as usize;
    let code_at = imports_at + 4 * import_count as usize;
    let expected = code_at + code_len as usize;
    if bytes.len() != expected {
        return Err(RejectReason::LengthMismatch {
            expected,
            actual: bytes.len(),
        });
    }

    let mut funcs: Vec<FuncMeta> = Vec::with_capacity(func_count as usize);
    let mut import_lens: Vec<u16> = Vec::with_capacity(func_count as usize);
    for i in 0..func_count as usize {
        let off = HEADER_BYTES + i * FUNC_ENTRY_BYTES;
        let e = &bytes[off..off + FUNC_ENTRY_BYTES];
        let entry_pc = be_u32(&e[0..4]);
        let nargs = be_u16(&e[4..6]);
        let nrets = be_u16(&e[6..8]);
        let declared_max_stack = be_u32(&e[8..12]);
        // Reserved in `vm-isa-1`. In `vm-isa-2`: `imports`, `fflags` and a
        // reserved byte.
        let fflags = e[14];
        match isa {
            Isa::V2 if fflags & !(FuncMeta::MARGS | FuncMeta::MRETS) != 0 => {
                return Err(RejectReason::UnknownFuncFlags { func: i, fflags });
            }
            Isa::V2 if e[15] != 0 => return Err(RejectReason::NonZeroReservedEntry(i)),
            Isa::V1 if be_u32(&e[12..16]) != 0 => {
                return Err(RejectReason::NonZeroReservedEntry(i));
            }
            _ => {}
        }
        import_lens.push(be_u16(&e[12..14]));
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
            fflags,
        });
    }

    let imports = read_imports(&bytes[imports_at..code_at], &import_lens, import_count)?;
    let code = &bytes[code_at..];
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

    // Jump targets: same region, instruction boundary, JUMPDEST. `vm-isa-2`
    // calls: in the import list, which is in first-use order and fully used.
    // `ARGDATA*` only where there is an argument buffer.
    for (i, f) in funcs.iter().enumerate() {
        let start = f.entry_pc as usize;
        let end = region_end[i] as usize;
        let mut pc = start;
        let mut next_slot = 0u32;
        while pc < end {
            let op = code[pc];
            if matches!(op, opcode::ARGDATASIZE | opcode::ARGDATACOPY) && !f.margs() {
                return Err(RejectReason::ArgdataWithoutBuffer {
                    func: i,
                    pc: pc as u32,
                });
            }
            if op == opcode::CALL && isa == Isa::V2 {
                let slot = be_u32(&code[pc + 1..pc + 5]);
                if slot as usize >= imports[i].len() {
                    return Err(RejectReason::CallIndexOutOfRange {
                        pc: pc as u32,
                        index: slot,
                    });
                }
                if slot > next_slot {
                    return Err(RejectReason::ImportNotCanonical { func: i, slot });
                }
                next_slot += u32::from(slot == next_slot);
            }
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
        if (next_slot as usize) < imports[i].len() {
            return Err(RejectReason::ImportNotCanonical {
                func: i,
                slot: next_slot,
            });
        }
    }
    let callees_first = callees_first(&imports)?;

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
                let imm = be_u32(&code[pc + 1..pc + 5]);
                let index = isa.call_target(&imports[fi], imm).unwrap_or(u32::MAX) as usize;
                if index >= funcs.len() {
                    return Err(RejectReason::CallIndexOutOfRange {
                        pc: pc as u32,
                        index: index as u32,
                    });
                }
                let callee = &funcs[index];
                let pops = callee.call_pops();
                if h < pops {
                    return Err(RejectReason::CallHeightUnderflow {
                        func: fi,
                        pc: pc as u32,
                    });
                }
                let after = h - pops + u64::from(callee.nrets) + isa.call_status_words();
                if after > profile.stack_words_per_frame {
                    return Err(RejectReason::CallResultStackOverflow {
                        func: fi,
                        pc: pc as u32,
                    });
                }
                after
            } else if op == opcode::RET {
                if h != f.ret_height() {
                    return Err(RejectReason::ReturnHeightMismatch {
                        func: fi,
                        pc: pc as u32,
                        height: h,
                        expected: f.ret_height(),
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
        if funcs[entry].fflags != 0 {
            return Err(RejectReason::TopLevelEntryUsesBuffer {
                func: entry,
                fflags: funcs[entry].fflags,
            });
        }
    }

    let hashes = match isa {
        Isa::V1 => Vec::new(),
        Isa::V2 => function_hashes(code, &funcs, &region_end, &imports, &callees_first),
    };
    Ok(VerifiedArtifact {
        code: code.to_vec(),
        funcs,
        region_end,
        imports,
        hashes,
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

    /// The global indices `func`'s `CALL k` names: empty in `vm-isa-1`.
    pub fn imports(&self, func: usize) -> &[u32] {
        &self.imports[func]
    }

    pub(crate) fn import_lists(&self) -> &[Vec<u32>] {
        &self.imports
    }

    /// The function hash of R7 (`vm-isa-2` only; `None` in `vm-isa-1`):
    /// SHA-256 over the function's signature, its code region and, for each
    /// import slot, `SELF` or the callee's hash. It never depends on
    /// `entry_pc`, global indices or anything outside the function's region
    /// and its callees, so a body hashes the same in every artifact.
    pub fn function_hash(&self, func: usize) -> Option<[u8; 32]> {
        self.hashes.get(func).copied()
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asm::{FuncAsm, Program};
    use crate::opcode::*;
    use crate::sha256::digest;

    fn profile() -> Profile {
        Profile {
            gas_schedule_id: 2,
            ..Profile::default_profile()
        }
    }

    /// `n -> n == 0 ? 0 : 1 + f(n - 1)`, calling itself through import slot 0.
    fn countdown(me: u32) -> FuncAsm {
        let mut f = FuncAsm::new(1, 1);
        f.op(DUP1).op(ISZERO).jumpi("base");
        f.push_u64(1).op(SWAP1).op(SUB).call(me);
        f.push_u64(1).op(ADD).op(RET);
        f.label("base").op(RET);
        f
    }

    /// Function 0 calls 1, which calls itself.
    fn two() -> VerifiedArtifact {
        let mut p = Program::with_isa(Isa::V2);
        p.func(0, 0).push_u64(3).call(1).op(POP).op(STOP);
        p.push_func(countdown(1));
        p.build(&profile(), Some(0)).unwrap()
    }

    /// R7's preimage, written out field by field from the artifact.
    fn preimage(art: &VerifiedArtifact, i: usize, slots: &[u8]) -> Vec<u8> {
        let f = art.funcs()[i];
        let body = &art.code()[f.entry_pc as usize..art.region_end(i) as usize];
        [
            &b"milkybar.vm.fn/1\0"[..],
            &[0, 2],
            &[0, 0, 0, 2],
            &f.nargs.to_be_bytes(),
            &f.nrets.to_be_bytes(),
            &[f.fflags],
            &f.declared_max_stack.to_be_bytes(),
            &[0, 0],
            &(body.len() as u32).to_be_bytes(),
            body,
            &(art.imports(i).len() as u16).to_be_bytes(),
            slots,
        ]
        .concat()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn function_hash_known_answer() {
        let art = two();
        assert_eq!(art.imports(0), &[1]);
        assert_eq!(art.imports(1), &[1]);
        // The self-import is the `SELF` tag; the ordinary callee is `0x01 || H`.
        let h1 = digest(&preimage(&art, 1, &[TAG_SELF]));
        let h0 = digest(&preimage(&art, 0, &[&[TAG_CALLEE][..], &h1].concat()));
        assert_eq!(art.function_hash(1), Some(h1));
        assert_eq!(art.function_hash(0), Some(h0));
        // Pinned with an independent SHA-256 (Python's `hashlib`) over the same preimages.
        assert_eq!(
            hex(&h1),
            "0f46604695210dfcaf09fde2e64dc04de26885d7caf1537260dc8f147cde4af0"
        );
        assert_eq!(
            hex(&h0),
            "46639554043ebe0ee4f83cd375fcdaf1d506bc6c520535b6ac1e110afa473abb"
        );
        // Version 1 has no function hash.
        let mut p = Program::new();
        p.func(0, 0).op(STOP);
        let v1 = p.build(&Profile::default_profile(), Some(0)).unwrap();
        assert_eq!(v1.function_hash(0), None);
    }

    /// `fflags` is hashed: the same body with and without a buffer flag hashes differently.
    #[test]
    fn function_hash_binds_fflags() {
        let hashes: Vec<[u8; 32]> = [0, FuncMeta::MARGS, FuncMeta::MRETS, 3]
            .into_iter()
            .map(|flags| {
                let mut p = Program::with_isa(Isa::V2);
                p.func(0, 0).flags(flags).op(STOP);
                let art = p.build(&profile(), None).unwrap();
                assert_eq!(art.funcs()[0].fflags, flags);
                let h = art.function_hash(0).unwrap();
                assert_eq!(h, digest(&preimage(&art, 0, &[])));
                h
            })
            .collect();
        for (i, h) in hashes.iter().enumerate() {
            assert!(!hashes[i + 1..].contains(h), "flags {i}");
        }
    }

    /// The tags are `SELF` and `0x01` only: the reserved recursive-group tag
    /// `0x02` has no producer, because every cycle that would need one is
    /// rejected before the hashes are computed.
    #[test]
    fn reserved_group_tag_is_never_written() {
        assert_eq!((TAG_SELF, TAG_CALLEE), (0x00, 0x01));
        // 0 calls 1 and 2; 1 calls 2, then itself; 2 is a leaf.
        let mut p = Program::with_isa(Isa::V2);
        p.func(0, 0).push_u64(2).call(1).call(2).op(POP).op(STOP);
        let f1 = p.func(1, 1);
        f1.call(2).op(DUP1).op(ISZERO).jumpi("out");
        f1.push_u64(1).op(SWAP1).op(SUB).call(1);
        f1.label("out").op(RET);
        p.func(1, 1).op(RET);
        let art = p.build(&profile(), Some(0)).unwrap();
        assert_eq!(art.imports(1), &[2, 1]);
        // Recompute each hash with the two produced tags only.
        let mut want = [[0u8; 32]; 3];
        for i in [2, 1, 0] {
            let slots: Vec<u8> = art
                .imports(i)
                .iter()
                .flat_map(|&g| match g as usize {
                    g if g == i => vec![0x00],
                    g => [&[0x01][..], &want[g]].concat(),
                })
                .collect();
            want[i] = digest(&preimage(&art, i, &slots));
            assert_eq!(art.function_hash(i), Some(want[i]), "function {i}");
        }
    }
}
