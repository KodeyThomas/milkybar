//! Typed-IR to `vm-isa-1` bytecode lowering: scalars, arrays, aggregate calls,
//! `bytes` values, and the entry aggregate ABI with a manifest.
//!
//! This crate connects the VM-independent front end (`milkybar-lang`) to the
//! reference VM (`milkybar-vm`). It adds no opcode and changes neither crate:
//! a source program is compiled to the typed structured IR, the reachable
//! function graph is lowered to a verified `vm-isa-1` artifact, and the
//! artifact is executed by the reference VM.
//!
//! # Supported slice
//!
//! - Function parameters and results of `u8..u256` or `bool` (a result may
//!   also be `()`), with direct calls between functions. Non-entry functions
//!   may also use flat scalar arrays `[T; N]` and `bytes`, passed as flat words
//!   on the stack with value-copy semantics. Entry functions use scalars plus
//!   the manifest ABI types `bytes` and fixed byte arrays `[u8; N]`; other
//!   array types such as `[u64; 4]` are not entry types. Structs and nested
//!   aggregates are rejected.
//! - Scalar and `bytes` locals (including `let mut` and shadowing), assignment
//!   to a local, `return`, `assert`, `if`/`else`, nested blocks, and bounded
//!   `for` loops.
//! - Integer `+ - * / % << >> & | ^ ~`, casts, unsigned comparisons,
//!   equality, and short-circuit `&&`/`||`.
//! - Fixed-size arrays of scalar elements (`[u8; 4]`, `[u256; 2]`,
//!   `[bool; 3]`, ...) as locals, parameters, results, call arguments and
//!   temporaries: array literals, `[e; N]` repeats, whole-array copies,
//!   indexed reads and writes, and `len`.
//! - `bytes` values from entry and internal parameters/results, locals and
//!   literals, with `len` and read-only indexing. Slices, concatenation,
//!   equality and mutation are rejected.
//! - Scalar constants and flat scalar-array constants folded by the front end.
//!
//! Arrays live in the frame's linear memory with one 32-byte word per scalar
//! element. Construction writes each element in source order, a repeat
//! evaluates its element exactly once, whole-array assignments copy their
//! words, and an index is checked against the static length before any memory
//! access. An out-of-bounds index is a sticky `TRAP`
//! ([`TRAP_INDEX_OUT_OF_BOUNDS`]) and never a `REVERT`, as in the
//! interpreter. [`Lowered::span_at`] resolves the trap pc back to the index span.
//!
//! `bytes` values are a length word followed by packed data with a static
//! capacity `K` derived from entry capacities and reachable bytes literals.
//! Locals, assignments and internal calls copy them, so no frame memory
//! aliases. Internal calls pass flat scalar-array elements and `bytes` data
//! plus a length word on the VM stack; the callee copies arguments into its
//! own frame and returns result words that the caller materializes.
//!
//! Every other construct is rejected with a [`LowerError`] carrying its span:
//! structs, nested aggregates, `bytes` slices, concatenation, equality and
//! mutation, non-scalar aggregate constants, and unit-valued expressions
//! outside a discarded statement or a unit function's `return`. Only the
//! transitive call graph of the selected entry function is lowered, so an
//! unused function or `test` block cannot block a supported entry.
//!
//! # Entry convention and ABI
//!
//! `vm-isa-1` requires the top-level function to return zero values, while a
//! source function returns its result. The compiler appends one wrapper:
//! it consumes the entry's ABI words from its initial stack, calls the source
//! entry, propagates a `REVERT` unchanged, and encodes the result via
//! `RETURN`. [`Lowered::entry`] is the wrapper's function index, and
//! [`Lowered::manifest`] records the entry binding, argument/result layouts,
//! rejection tags and artifact hash solely as data a harness can use.
//!
//! A `bytes` parameter's word count depends on its length while a VM
//! function's `nargs` is static, so lowering is specialized to the declared
//! message-word capacity in [`EntryShape`] via [`lower_program_with_shape`];
//! [`Manifest::encode_args`] checks `ceil(len / 32)` equals that declaration.
//! Each invocation still satisfies the contract's `nargs = ceil(len / 32) + 1`
//! formula. Out-of-range words passed straight to `Artifact::execute` are
//! outside this typed ABI.
//!
//! `assert` lowers to the only normal-rejection path, `REVERT` with a 32-byte
//! rejection tag. [`Lowered::rejection_tags`] maps each tag back to its
//! function and span. In `vm-isa-1` a tag is unique in the artifact, and a
//! `REVERT` from a callee is re-raised by the caller with its returndata
//! byte-for-byte intact. In `vm-isa-2` a tag is the assert's ordinal in its
//! function, and any `REVERT` ends the execution with its origin, which names
//! the function. Sticky traps are never converted.
//!
//! # Costs and props
//!
//! The lowering is verified against the caller's [`Profile`]; there is no
//! built-in default. Locals and array temporaries live in per-frame linear
//! memory at compiler-assigned 32-byte slots, so compiled memory use and gas
//! are deterministic but need not equal the reference interpreter's
//! accounting. The interpreter remains the semantic
//! oracle, not a gas oracle.
//!
//! `test` blocks are lowered by [`lower_test_drivers`] as independent
//! zero-argument drivers, and [`run_tests_differential`] compares them against
//! the reference interpreter's `run_tests`. The CLI surface is `milkybar lower compile`, `lower run` and
//! `lower run-tests` in `crates/milkybar-cli`.
//!
//! See `crates/milkybar-lower/README.md` for the remaining R2 lowering steps
//! and the interfaces this slice still misses.

mod abi;
mod contract;
mod driver;
mod emit;
mod error;
mod fold;
mod validate;

use milkybar_lang::ir;
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, StructDef, Type};
use milkybar_vm::precompile::{
    EC_ADD, EC_DBL, EC_EQ, EC_MSM, EC_MSM_VT, EC_NEG, EC_ON_CURVE, EC_SMUL, EC_SMUL_VT,
    EC_TO_AFFINE, F_ADD, F_INV, F_MUL, F_NEG, F_POW, F_SQR, F_SQRT, F_SUB, FIELD_256, KECCAK_F1600,
    SHA256_BLOCK, SHA512_BLOCK, SW_256, TE_256,
};
use milkybar_vm::{Isa, Profile, RevertOrigin, U256, VerifiedArtifact};

pub use abi::{
    ArgLayout, ArgSpec, DecodeError, EncodeError, EntryShape, Manifest, ResultLayout, ResultSpec,
};
pub use driver::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, LoweredTestDriver,
    TEST_DRIVER_PREFIX, TestDifferentialReport, TestDifferentialRun, lower_test_drivers,
    run_tests_differential,
};
pub use error::{LowerError, LowerErrorKind};

/// `TRAP` reason for a non-unit function that reaches the end of its body.
/// The checker makes this unreachable for accepted programs; it is a
/// defensive trap, never a normal rejection.
pub const TRAP_MISSING_RETURN: u8 = 0x01;

/// `TRAP` reason for an array index outside `0..N`. Sticky, never converted
/// to a rejection.
pub const TRAP_INDEX_OUT_OF_BOUNDS: u8 = 0x02;

/// `TRAP` reason for a `bytes` entry result longer than the capacity declared
/// in [`EntryShape`]. Sticky, never converted to a rejection or a truncation.
pub const TRAP_ENTRY_BYTES_OVERFLOW: u8 = 0x03;

/// `TRAP` reason for a `bytes` slice `b[lo..hi]` with `lo > hi` or
/// `hi > len(b)`. Sticky, never converted to a rejection.
pub const TRAP_SLICE_OUT_OF_BOUNDS: u8 = 0x04;

/// `TRAP` reason for `/` or `%` by zero. A divisor that is a nonzero
/// constant is not checked. Sticky, never converted to a rejection.
pub const TRAP_DIVISION_BY_ZERO: u8 = 0x05;

/// `TRAP` reason for a checked `+ - *` that overflows its type, or a narrowing
/// `as` whose operand does not fit (WS16). A check that the bit-length bounds
/// prove cannot fire is not emitted. Sticky, never converted to a rejection.
pub const TRAP_ARITHMETIC_OVERFLOW: u8 = 0x06;

/// The `lib/lang/prims.mb` functions that lower to one `XOP op mode` on
/// `vm-isa-2`, with their `op` and `mode`. Each takes the descriptor first
/// (the modulus, or a curve's `{ p, a, b }`), then the operands in the
/// precompile's order: `u256` elements, or points as structs of `u256`
/// coordinates; `EC_MSM*` takes a `[u256; N]` of scalars and a `[<point>; N]`
/// with the same `N`, which becomes its term count. A field op returns
/// `{ ok: bool, v: u256 }`, a curve op with an output `{ ok: bool, p: <point> }`,
/// and `EC_EQ` and `EC_ON_CURVE` their status as a `bool`. The hash prims live
/// in `sha256.mb`, `sha512.mb` and `keccak.mb`: they take the state and the
/// block as arrays of `u32` or `u64` words and return the new state. On
/// `vm-isa-1` they lower as ordinary functions, and so on `vm-isa-2` does any
/// `prim_*` that is not the `lib/lang` definition with everything it reaches,
/// such as a program's own `prim_fadd` (WS17 decision 14).
pub const PRIMS: [(&str, u8, u8); 31] = [
    ("prim_fadd", F_ADD, FIELD_256),
    ("prim_fsub", F_SUB, FIELD_256),
    ("prim_fneg", F_NEG, FIELD_256),
    ("prim_fmul", F_MUL, FIELD_256),
    ("prim_fsqr", F_SQR, FIELD_256),
    ("prim_finv", F_INV, FIELD_256),
    ("prim_fpow", F_POW, FIELD_256),
    ("prim_fsqrt", F_SQRT, FIELD_256),
    ("prim_sw_add", EC_ADD, SW_256),
    ("prim_sw_dbl", EC_DBL, SW_256),
    ("prim_sw_neg", EC_NEG, SW_256),
    ("prim_sw_eq", EC_EQ, SW_256),
    ("prim_sw_on_curve", EC_ON_CURVE, SW_256),
    ("prim_sw_to_affine", EC_TO_AFFINE, SW_256),
    ("prim_sw_smul", EC_SMUL, SW_256),
    ("prim_sw_smul_vt", EC_SMUL_VT, SW_256),
    ("prim_sw_msm2", EC_MSM, SW_256),
    ("prim_sw_msm_vt2", EC_MSM_VT, SW_256),
    ("prim_te_add", EC_ADD, TE_256),
    ("prim_te_dbl", EC_DBL, TE_256),
    ("prim_te_neg", EC_NEG, TE_256),
    ("prim_te_eq", EC_EQ, TE_256),
    ("prim_te_on_curve", EC_ON_CURVE, TE_256),
    ("prim_te_to_affine", EC_TO_AFFINE, TE_256),
    ("prim_te_smul", EC_SMUL, TE_256),
    ("prim_te_smul_vt", EC_SMUL_VT, TE_256),
    ("prim_te_msm2", EC_MSM, TE_256),
    ("prim_te_msm_vt2", EC_MSM_VT, TE_256),
    ("prim_sha256_block", SHA256_BLOCK, 0),
    ("prim_sha512_block", SHA512_BLOCK, 0),
    ("prim_keccak_f1600", KECCAK_F1600, 0),
];

/// The ISA lowering targets for `profile`: `vm-isa-2` on gas schedule 2,
/// `vm-isa-1` otherwise (schedule 1 is the only other one a profile admits).
pub fn target_isa(profile: &Profile) -> Isa {
    match profile.gas_schedule_id {
        2 => Isa::V2,
        _ => Isa::V1,
    }
}

/// Upper bound on the static per-frame word count. Every memory offset is a
/// `u64` byte address, so the layout must fit in `u64::MAX / 32` words. Any
/// admissible profile caps memory long before this; a program that exceeds
/// it is rejected before emission instead of overflowing the layout.
pub const MAX_LAYOUT_WORDS: u64 = u64::MAX / 32;

/// One function in the VM table: a lowered source function, or the synthetic
/// entry wrapper. `vm_index` is the function's position in that table.
#[derive(Clone, Debug)]
pub struct LoweredFunction {
    pub name: String,
    pub vm_index: usize,
    pub nargs: u16,
    pub nrets: u16,
    pub span: Span,
    pub is_wrapper: bool,
}

/// A compiler-assigned `assert` rejection tag: the `REVERT` word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectTag {
    pub tag: u64,
    pub function: String,
    /// `None` when `tag` is unique in the artifact (`vm-isa-1`); in `vm-isa-2`, the VM index
    /// of the function whose `assert` ordinal `tag` is, which must be the revert's origin.
    pub scope: Option<usize>,
    pub span: Span,
}

impl RejectTag {
    /// Whether a `REVERT` of the word `tag` at `origin` is this `assert`.
    pub fn matches(&self, origin: RevertOrigin, tag: u64) -> bool {
        self.tag == tag
            && self
                .scope
                .is_none_or(|f| u32::try_from(f) == Ok(origin.function))
    }
}

/// A source-map entry: the bytecode `pc` at which the source construct at
/// `span` begins. Entries are sorted by function and `pc`. Statement starts
/// are recorded, plus the exact `TRAP` pc of every bounds check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcePos {
    pub function: usize,
    pub pc: u32,
    pub span: Span,
}

/// A verified `vm-isa-1` artifact with several entries, each with its own
/// synthetic wrapper and manifest, sharing one function table and one
/// `bytes` capacity.
#[derive(Clone, Debug)]
pub struct LoweredSet {
    /// The exact artifact bytes that were verified.
    pub bytes: Vec<u8>,
    pub artifact: VerifiedArtifact,
    /// Lowered source functions in table order, then one wrapper per entry.
    pub functions: Vec<LoweredFunction>,
    /// `assert` tags of every function, shared by all entries.
    pub rejection_tags: Vec<RejectTag>,
    pub source_map: Vec<SourcePos>,
    /// One manifest per requested entry, in request order; each names its
    /// wrapper's function index and carries the shared artifact hash.
    pub entries: Vec<Manifest>,
    /// The program-wide `bytes` capacity `K` in words (`emit.rs`,
    /// `internal_bytes_capacity`), reported for measurement only; 0 at
    /// `vm-isa-2`, which has no `K`.
    pub bytes_capacity: u64,
}

impl From<LoweredSet> for Lowered {
    fn from(mut set: LoweredSet) -> Self {
        let manifest = set.entries.swap_remove(0);
        Lowered {
            bytes: set.bytes,
            artifact: set.artifact,
            entry: manifest.function_index,
            source_entry: manifest.source_function,
            functions: set.functions,
            rejection_tags: set.rejection_tags,
            source_map: set.source_map,
            manifest,
            bytes_capacity: set.bytes_capacity,
        }
    }
}

/// A verified `vm-isa-1` artifact plus the metadata a harness needs to invoke
/// it and map its results back to source.
#[derive(Clone, Debug)]
pub struct Lowered {
    /// The exact artifact bytes that were verified.
    pub bytes: Vec<u8>,
    /// The verified artifact; executing it requires a profile at least as
    /// permissive as the one used to lower it.
    pub artifact: VerifiedArtifact,
    /// VM function index of the synthetic entry wrapper.
    pub entry: usize,
    /// VM function index of the selected source function.
    pub source_entry: usize,
    /// Every function in the VM table, in table order: lowered source
    /// functions first, then the synthetic entry wrapper (`is_wrapper`).
    pub functions: Vec<LoweredFunction>,
    /// `assert` tags in deterministic assignment order.
    pub rejection_tags: Vec<RejectTag>,
    /// Bytecode-to-source map. `SourcePos::function` is a valid index into
    /// [`Lowered::functions`], including the synthetic wrapper's entry.
    pub source_map: Vec<SourcePos>,
    /// Entry selection, typed argument/result layout and rejection-tag
    /// reporting for this artifact.
    pub manifest: Manifest,
    /// The program-wide `bytes` capacity `K` in words, as in [`LoweredSet`].
    pub bytes_capacity: u64,
}

impl Lowered {
    pub fn function(&self, name: &str) -> Option<&LoweredFunction> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// Resolve a 32-byte `REVERT` word at `origin` to its `assert` site.
    pub fn rejection_tag(&self, origin: RevertOrigin, word: U256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.matches(origin, tag))
    }

    /// Resolve a trap `pc` to the source span recorded at that pc, or to the
    /// nearest preceding entry in the same function. Bounds traps are
    /// recorded at the `TRAP` instruction itself, so they resolve exactly.
    pub fn span_at(&self, pc: u32) -> Option<Span> {
        let function = self.functions.iter().find_map(|func| {
            let meta = &self.artifact.funcs()[func.vm_index];
            (pc >= meta.entry_pc && pc < self.artifact.region_end(func.vm_index))
                .then_some(func.vm_index)
        })?;
        self.source_map
            .iter()
            .filter(|pos| pos.function == function && pos.pc <= pc)
            .max_by_key(|pos| (pos.pc, pos.span.start))
            .map(|pos| pos.span)
    }
}

/// Lower `entry` and its transitive call graph to verified `vm-isa-1`
/// bytecode.
///
/// The whole reachable graph must be supported; unsupported constructs are
/// reported together, each with its source span. `profile` is used to verify
/// the generated artifact, so it must allow the stack height the generated
/// code needs. The same profile (or a more permissive one) must be used to
/// execute the returned artifact.
pub fn lower_program(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
) -> Result<Lowered, Vec<LowerError>> {
    lower_program_with_shape(program, entry, profile, &EntryShape::default())
}

/// Lower `entry` with an explicit entry ABI shape for `bytes` parameters and
/// results.
///
/// A `bytes` parameter requires a message-word capacity in `shape` (the VM
/// function table's `nargs` is static), and a `bytes` result requires a
/// packed-word capacity. Entries without `bytes` parameters or results lower
/// identically through [`lower_program`], whose default shape is empty.
pub fn lower_program_with_shape(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
    shape: &EntryShape,
) -> Result<Lowered, Vec<LowerError>> {
    lower_entries(program, &[(entry, shape.clone())], profile).map(Lowered::from)
}

/// Lower several entries into one artifact, as [`lower_program_with_shape`]
/// does for one. Entries are separate VM functions selected by their
/// manifest's `function_index`; an entry reachable from another entry, or
/// listed twice, is rejected.
pub fn lower_entries(
    program: &ir::Program,
    entries: &[(&str, EntryShape)],
    profile: &Profile,
) -> Result<LoweredSet, Vec<LowerError>> {
    let folded = fold::resolve(program, target_isa(profile));
    let program = folded.as_ref().unwrap_or(program);
    let isa = target_isa(profile);
    let prims = contract::Precompiles::of(program, isa);
    let at_start = |kind| LowerError {
        span: Span::new(0, 0),
        kind,
    };
    let mut reachable = std::collections::BTreeSet::new();
    let mut errors = Vec::new();
    for (k, &(entry, ref shape)) in entries.iter().enumerate() {
        if entries[..k].iter().any(|(e, _)| *e == entry) {
            errors.push(at_start(LowerErrorKind::DuplicateEntry(entry.to_string())));
            continue;
        }
        match validate::reachable_functions(program, entry, shape, prims, isa) {
            Ok(graph) => reachable.extend(graph),
            Err(mut e) => errors.append(&mut e),
        }
    }
    for &(entry, _) in entries {
        for &(other, ref shape) in entries {
            let calls = other != entry
                && validate::reachable_functions(program, other, shape, prims, isa)
                    .is_ok_and(|graph| graph.iter().any(|&i| program.funcs[i].name == entry));
            if calls {
                errors.push(at_start(LowerErrorKind::EntryCalled(entry.to_string())));
                break;
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let reachable: Vec<usize> = reachable.into_iter().collect();
    let shapes: Vec<(&str, &EntryShape)> = entries.iter().map(|(e, s)| (*e, s)).collect();
    emit::lower(program, &shapes, profile, &reachable, prims)
}

/// The typed argument and result layout lowering assigns to an entry with
/// this signature and shape. Function indices, rejection tags and the artifact
/// hash are left empty for the caller to fill in; used to run a stored
/// artifact without its source. Without struct definitions, a struct result is
/// given as its [`ResultSpec::wire_type`].
pub fn entry_manifest(
    symbol: &str,
    params: &[(String, Type)],
    ret: &Type,
    shape: &EntryShape,
) -> Result<Manifest, Vec<LowerError>> {
    let span = Span::new(0, 0);
    let signature = ir::FuncDef {
        name: symbol.to_string(),
        params: params.to_vec(),
        ret: ret.clone(),
        labels: ir::Labels::default(),
        body: ir::Block {
            stmts: Vec::new(),
            span,
        },
        span,
    };
    Ok(abi::entry_plan(&signature, &[], shape)?.manifest(symbol, 0, 0, Vec::new(), [0; 32]))
}

/// Whether `ty` is one of the scalar types the VM carries in a stack word: an
/// integer, a `bool`, or a field element (canonical, WS16 §4.4).
pub(crate) fn is_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::Bool | Type::Field(_))
}

/// Static length of a fixed byte array `[u8; N]`, the only aggregate parameter
/// type admitted by the entry ABI besides `bytes`; a result may also be a
/// struct of them.
pub(crate) fn fixed_byte_array_len(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if **elem == Type::U(Bits::B8) => Some(*len),
        _ => None,
    }
}

/// Words in the flat layout of `ty`: one per scalar, `N` element layouts for
/// `[T; N]`, and the concatenation of the fields for a struct. `None` for
/// `bytes`, unit, and any aggregate containing them.
fn flat_words(ty: &Type, structs: &[StructDef]) -> Option<u64> {
    match ty {
        Type::Struct(id) => (structs.get(*id)?.fields.iter()).try_fold(0u64, |sum, (_, field)| {
            sum.checked_add(flat_words(field, structs)?)
        }),
        Type::Array(elem, len) => flat_words(elem, structs)?.checked_mul(*len),
        _ if is_scalar(ty) => Some(1),
        _ => None,
    }
}

/// Words of a value-copied aggregate (an array or struct with a flat layout), which
/// an expression carries as the byte address of its words. `None` otherwise.
pub(crate) fn aggregate_words(ty: &Type, structs: &[StructDef]) -> Option<u64> {
    if is_scalar(ty) {
        None
    } else {
        flat_words(ty, structs)
    }
}

/// Word offset and type of field `field` of struct `id` in its flat layout.
pub(crate) fn field_layout(structs: &[StructDef], id: usize, field: usize) -> Option<(u64, &Type)> {
    let fields = &structs.get(id)?.fields;
    let offset = fields[..field].iter().try_fold(0u64, |sum, (_, ty)| {
        sum.checked_add(flat_words(ty, structs)?)
    })?;
    Some((offset, &fields.get(field)?.1))
}
