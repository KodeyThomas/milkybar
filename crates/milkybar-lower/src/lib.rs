//! Lowers the typed IR of `milkybar-lang` to verified `vm-isa-1` artifacts.
//!
//! Supported: scalars, flat scalar arrays, `bytes` (read-only), direct calls,
//! structured control flow and `assert` (a tagged `REVERT`). Anything else is
//! rejected with a spanned [`LowerError`]. The entry is wrapped by a synthetic
//! function that decodes its ABI words and `RETURN`s the encoded result.

mod abi;
mod driver;
mod emit;
mod error;
mod sig;
mod validate;

use milkybar_lang::ir;
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, Type};
use milkybar_vm::{Profile, U256, VerifiedArtifact};

pub use abi::{
    ArgLayout, ArgSpec, DecodeError, EncodeError, EntryShape, Manifest, ResultLayout, ResultSpec,
};
pub use driver::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, LoweredTestDriver,
    TEST_DRIVER_PREFIX, TestDifferentialReport, TestDifferentialRun, lower_test_drivers,
    run_tests_differential,
};
pub use error::{LowerError, LowerErrorKind};

/// `TRAP` reason for a non-unit function falling off its end (defensive).
pub const TRAP_MISSING_RETURN: u8 = 0x01;

/// `TRAP` reason for an array or `bytes` index out of bounds.
pub const TRAP_INDEX_OUT_OF_BOUNDS: u8 = 0x02;

/// `TRAP` reason for a `bytes` value longer than its static capacity.
pub const TRAP_ENTRY_BYTES_OVERFLOW: u8 = 0x03;

/// Upper bound on the static per-frame word count, so byte offsets fit `u64`.
pub const MAX_LAYOUT_WORDS: u64 = u64::MAX / 32;

/// One function in the VM table: a source function or the entry wrapper.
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

/// The bytecode `pc` at which the construct at `span` begins (statement starts
/// and every bounds-check `TRAP`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcePos {
    pub function: usize,
    pub pc: u32,
    pub span: Span,
}

/// A verified artifact plus what a harness needs to invoke it and map results
/// back to source.
#[derive(Clone, Debug)]
pub struct Lowered {
    /// The exact artifact bytes that were verified.
    pub bytes: Vec<u8>,
    pub artifact: VerifiedArtifact,
    /// VM function index of the synthetic entry wrapper.
    pub entry: usize,
    /// VM function index of the selected source function.
    pub source_entry: usize,
    /// VM table order: source functions, then the entry wrapper.
    pub functions: Vec<LoweredFunction>,
    /// `assert` tags in deterministic assignment order.
    pub rejection_tags: Vec<RejectTag>,
    /// Sorted by function and pc.
    pub source_map: Vec<SourcePos>,
    pub manifest: Manifest,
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

    /// The span recorded at `pc`, or the nearest preceding one in its function.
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

/// Lowers `entry` and its call graph, verifying against `profile`. Every
/// unsupported construct is reported.
pub fn lower_program(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
) -> Result<Lowered, Vec<LowerError>> {
    lower_program_with_shape(program, entry, profile, &EntryShape::default())
}

/// [`lower_program`] with word capacities for `bytes` entry parameters and
/// results, which a static `nargs` requires.
pub fn lower_program_with_shape(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
    shape: &EntryShape,
) -> Result<Lowered, Vec<LowerError>> {
    let reachable = validate::reachable_functions(program, entry, shape)?;
    emit::lower(program, entry, profile, &reachable, shape)
}

/// A type carried in one stack word.
pub(crate) fn is_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::Bool)
}

/// `N` for `[u8; N]`.
pub(crate) fn fixed_byte_array_len(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if **elem == Type::U(Bits::B8) => Some(*len),
        _ => None,
    }
}

/// `N` for `[T; N]` with scalar `T`.
pub(crate) fn scalar_array_words(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if is_scalar(elem) => Some(*len),
        _ => None,
    }
}
