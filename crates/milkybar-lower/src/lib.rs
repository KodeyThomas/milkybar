//! Typed-IR to `vm-isa-1` bytecode lowering: the scalar and local-array slice.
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
//!   also be `()`), with direct calls between functions.
//! - Scalar locals (including `let mut` and shadowing), assignment to a local,
//!   `return`, `assert`, `if`/`else`, nested blocks, and bounded `for` loops.
//! - Integer `+ - * / % << >> & | ^ ~`, casts, unsigned comparisons,
//!   equality, and short-circuit `&&`/`||`.
//! - Fixed-size arrays of scalar elements (`[u8; 4]`, `[u256; 2]`,
//!   `[bool; 3]`, ...) as locals and temporaries: array literals, `[e; N]`
//!   repeats, whole-array copies, indexed reads and writes, and `len`.
//! - Scalar constants folded by the front end.
//!
//! Arrays live in the frame's linear memory with one 32-byte word per scalar
//! element. Construction writes each element in source order, a repeat
//! evaluates its element exactly once, whole-array assignments copy their
//! words, and an index is checked against the static length before any memory
//! access. An out-of-bounds index is a sticky `TRAP`
//! ([`TRAP_INDEX_OUT_OF_BOUNDS`]) and never a `REVERT`, matching language spec
//! §4.3. [`Lowered::span_at`] resolves the trap pc back to the index span.
//!
//! Every other construct is rejected with a [`LowerError`] carrying its span:
//! aggregate parameters and results (this crate has no aggregate ABI; entries
//! stay scalar), `bytes`, structs, slices, aggregate constants, arrays whose
//! elements are themselves aggregates, and unit-valued expressions outside a
//! discarded statement or a unit function's `return`. Only the transitive
//! call graph of the selected entry function is lowered, so an unused
//! function or `test` block cannot block a supported entry.
//!
//! # Entry convention
//!
//! `vm-isa-1` requires the top-level function to return zero values, while a
//! source function returns its result. The compiler therefore appends one
//! wrapper function: it takes the entry function's parameters, calls the
//! source entry, propagates a `REVERT` unchanged, and returns the single
//! scalar result as one 32-byte big-endian word (or empty output for `()`).
//! [`Lowered::entry`] is the wrapper's function index. This is a harness
//! convention, not part of the ISA.
//!
//! `assert` lowers to the only normal-rejection path, `REVERT` with a unique
//! 32-byte rejection tag assigned per source site. [`Lowered::rejection_tags`]
//! maps each tag back to its function and span. A `REVERT` from a callee is
//! re-raised by the caller with its returndata byte-for-byte intact; sticky
//! traps are never converted.
//!
//! # Costs and props
//!
//! The lowering is verified against the caller's [`Profile`]; there is no
//! built-in default. Locals and array temporaries live in per-frame linear
//! memory at compiler-assigned 32-byte slots, so compiled memory use and gas
//! are deterministic but need not equal the reference interpreter's
//! accounting (language spec §5.4). The interpreter remains the semantic
//! oracle, not a gas oracle.
//!
//! See `crates/milkybar-lower/README.md` for the remaining R2 lowering steps
//! and the interfaces this slice still misses.

mod emit;
mod error;
mod validate;

use milkybar_lang::ir;
use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_vm::{Profile, U256, VerifiedArtifact};

pub use error::{LowerError, LowerErrorKind};

/// `TRAP` reason for a non-unit function that reaches the end of its body.
/// The checker makes this unreachable for accepted programs; it is a
/// defensive trap, never a normal rejection.
pub const TRAP_MISSING_RETURN: u8 = 0x01;

/// `TRAP` reason for an array index outside `0..N`. Sticky, never converted
/// to a rejection (language spec §4.3 and §7.3).
pub const TRAP_INDEX_OUT_OF_BOUNDS: u8 = 0x02;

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

/// A compiler-assigned `assert` rejection tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectTag {
    pub tag: u64,
    pub function: String,
    pub span: Span,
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
}

impl Lowered {
    pub fn function(&self, name: &str) -> Option<&LoweredFunction> {
        self.functions.iter().find(|f| f.name == name)
    }

    /// Resolve a 32-byte `REVERT` word to its `assert` site.
    pub fn rejection_tag(&self, word: U256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.tag == tag)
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
    let reachable = validate::reachable_functions(program, entry)?;
    emit::lower(program, entry, profile, &reachable)
}

/// Whether `ty` is one of the scalar types the VM carries in a stack word.
pub(crate) fn is_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::Bool)
}

/// The word count of a fixed-size array whose elements are scalars. `None`
/// for every other type, including arrays of aggregates.
pub(crate) fn scalar_array_words(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if is_scalar(elem) => Some(*len),
        _ => None,
    }
}
