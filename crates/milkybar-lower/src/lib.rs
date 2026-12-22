mod abi;
mod contract;
mod driver;
mod emit;
mod error;
mod flat;
mod fold;
mod layout;
mod runtime;
mod validate;

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashSet;
use std::sync::atomic::Ordering;

use milkybar_lang::span::Span;
use milkybar_lang::types::Type;
use milkybar_lang::{OpenCalls, TrapKind, ir};
use milkybar_vm::precompile::{
    EC_ADD, EC_DBL, EC_EQ, EC_MSM, EC_MSM_VT, EC_NEG, EC_ON_CURVE, EC_SMUL, EC_SMUL_VT,
    EC_TO_AFFINE, F_ADD, F_INV, F_MUL, F_NEG, F_POW, F_SQR, F_SQRT, F_SUB, FIELD_256, KECCAK_F1600,
    SHA256_BLOCK, SHA512_BLOCK, SW_256, TE_256,
};
use milkybar_vm::{Event, Isa, Observer, Profile, RevertOrigin, U256, VerifiedArtifact};

use contract::Precompiles;

pub use abi::{
    ArgLayout, ArgSpec, DecodeError, EncodeError, EntryShape, Manifest, ResultLayout, ResultSpec,
};
pub use driver::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, LoweredTestDriver,
    TEST_DRIVER_PREFIX, TestDifferentialReport, TestDifferentialRun, lower_test_drivers,
    run_tests_differential,
};
pub use error::{LowerError, LowerErrorKind};
pub use flat::{flat_args, flat_entry};
pub use layout::{MAX_LAYOUT_WORDS, WORD_BYTES, ceil_words};
pub use runtime::expr_children;

pub const TRAP_MISSING_RETURN: u8 = 0x01;

pub const TRAP_INDEX_OUT_OF_BOUNDS: u8 = 0x02;

pub const TRAP_ENTRY_BYTES_OVERFLOW: u8 = 0x03;

pub const TRAP_SLICE_OUT_OF_BOUNDS: u8 = 0x04;

pub const TRAP_DIVISION_BY_ZERO: u8 = 0x05;

pub const TRAP_ARITHMETIC_OVERFLOW: u8 = 0x06;

/// The interpreter's name for a lowered trap, if a source program can cause it.
pub fn source_trap(reason: u8) -> Option<TrapKind> {
    Some(match reason {
        TRAP_INDEX_OUT_OF_BOUNDS => TrapKind::IndexOutOfBounds,
        TRAP_SLICE_OUT_OF_BOUNDS => TrapKind::SliceOutOfBounds,
        TRAP_DIVISION_BY_ZERO => TrapKind::DivisionByZero,
        TRAP_ARITHMETIC_OVERFLOW => TrapKind::ArithmeticOverflow,
        _ => return None,
    })
}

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

#[derive(Clone, Debug)]
pub struct LoweredFunction {
    pub name: String,
    pub vm_index: usize,
    pub nargs: u16,
    pub nrets: u16,
    pub span: Span,
    pub is_wrapper: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectTag {
    pub tag: u64,
    pub function: String,
    pub scope: usize,
    pub span: Span,
    pub blame: Option<ir::Blame>,
}

impl RejectTag {
    pub fn matches(&self, origin: RevertOrigin, tag: u64) -> bool {
        self.tag == tag && u32::try_from(self.scope) == Ok(origin.function)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourcePos {
    pub function: usize,
    pub pc: u32,
    pub span: Span,
}

#[derive(Clone, Debug)]
pub struct LoweredSet {
    pub bytes: Vec<u8>,
    pub artifact: VerifiedArtifact,
    pub functions: Vec<LoweredFunction>,
    pub rejection_tags: Vec<RejectTag>,
    pub source_map: Vec<SourcePos>,
    pub operator_calls: HashSet<Span>,
    pub entries: Vec<Manifest>,
}

impl LoweredSet {
    pub fn span_at(&self, pc: u32) -> Option<Span> {
        span_at(&self.artifact, &self.functions, &self.source_map, pc)
    }

    /// The open calls of an execution that stopped, which this repeats with an observer.
    pub fn open_calls(&self, entry: usize, args: &[U256], profile: &Profile) -> OpenCalls {
        let calls = stopped_frames(&self.artifact, (entry, args), profile);
        let sites = call_sites(&self.functions, &calls, |pc| self.span_at(pc));
        OpenCalls::new(sites, &self.operator_calls)
    }
}

impl From<LoweredSet> for Lowered {
    fn from(mut set: LoweredSet) -> Self {
        let manifest = set.entries.swap_remove(0);
        Self {
            bytes: set.bytes,
            artifact: set.artifact,
            entry: manifest.function_index,
            source_entry: manifest.source_function,
            functions: set.functions,
            rejection_tags: set.rejection_tags,
            source_map: set.source_map,
            operator_calls: set.operator_calls,
            manifest,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Lowered {
    pub bytes: Vec<u8>,
    pub artifact: VerifiedArtifact,
    pub entry: usize,
    pub source_entry: usize,
    pub functions: Vec<LoweredFunction>,
    pub rejection_tags: Vec<RejectTag>,
    pub source_map: Vec<SourcePos>,
    pub operator_calls: HashSet<Span>,
    pub manifest: Manifest,
}

impl Lowered {
    pub fn function(&self, name: &str) -> Option<&LoweredFunction> {
        self.functions.iter().find(|f| f.name == name)
    }

    pub fn rejection_tag(&self, origin: RevertOrigin, word: U256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.matches(origin, tag))
    }

    pub fn span_at(&self, pc: u32) -> Option<Span> {
        span_at(&self.artifact, &self.functions, &self.source_map, pc)
    }

    /// The open calls of an execution that stopped, which this repeats with an observer.
    pub fn open_calls(&self, args: &[U256], profile: &Profile) -> OpenCalls {
        let calls = stopped_frames(&self.artifact, (self.entry, args), profile);
        let sites = call_sites(&self.functions, &calls, |pc| self.span_at(pc));
        OpenCalls::new(sites, &self.operator_calls)
    }
}

struct FrameCall {
    caller: usize,
    pc: u32,
    target: usize,
}

#[derive(Default)]
struct Frames {
    current: (usize, u32),
    calls: Vec<FrameCall>,
}

impl Observer for Frames {
    fn event(&mut self, event: Event) {
        match event {
            Event::Step { func, pc, .. } => self.current = (func, pc),
            Event::Call { target } => {
                let (caller, pc) = self.current;
                self.calls.push(FrameCall { caller, pc, target });
            }
            Event::Ret => {
                self.calls.pop();
            }
            _ => {}
        }
    }
}

fn stopped_frames(
    artifact: &VerifiedArtifact,
    (entry, args): (usize, &[U256]),
    profile: &Profile,
) -> Vec<FrameCall> {
    let mut frames = Frames::default();
    let repeated = artifact.execute_observed(entry, args, profile, &mut frames);
    repeated.map_or_else(|_| Vec::new(), |_| frames.calls)
}

/// The sites of the calls that the source makes, innermost first.
fn call_sites(
    functions: &[LoweredFunction],
    calls: &[FrameCall],
    span_at: impl Fn(u32) -> Option<Span>,
) -> Vec<Span> {
    let is_written = |call: &&FrameCall| {
        !functions[call.caller].is_wrapper && !runtime::is_runtime(&functions[call.target].name)
    };
    (calls.iter().rev().filter(is_written))
        .filter_map(|call| span_at(call.pc))
        .collect()
}

fn span_at(
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    source_map: &[SourcePos],
    pc: u32,
) -> Option<Span> {
    let function = functions.iter().find_map(|func| {
        let meta = &artifact.funcs()[func.vm_index];
        (pc >= meta.entry_pc && pc < artifact.region_end(func.vm_index)).then_some(func.vm_index)
    })?;
    source_map
        .iter()
        .filter(|pos| pos.function == function && pos.pc <= pc)
        .max_by_key(|pos| (pos.pc, pos.span.start))
        .map(|pos| pos.span)
}

pub fn lower_program(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
) -> Result<Lowered, Vec<LowerError>> {
    lower_program_with_shape(program, entry, profile, &EntryShape::default())
}

pub fn lower_program_with_shape(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
    shape: &EntryShape,
) -> Result<Lowered, Vec<LowerError>> {
    lower_entries(program, &[(entry, shape.clone())], profile).map(Lowered::from)
}

pub fn reachability_traversals() -> usize {
    validate::TRAVERSALS.load(Ordering::Relaxed)
}

pub fn primitive_scans() -> usize {
    contract::SCANS.load(Ordering::Relaxed)
}

pub fn lower_entries(
    program: &ir::Program,
    entries: &[(&str, EntryShape)],
    profile: &Profile,
) -> Result<LoweredSet, Vec<LowerError>> {
    Lowerer::new(program).entries(entries, profile)
}

/// Lowers entries of one program and does the work they share once.
pub struct Lowerer<'a> {
    program: Cow<'a, ir::Program>,
    prims: OnceCell<Precompiles>,
}

impl<'a> Lowerer<'a> {
    pub fn new(program: &'a ir::Program) -> Self {
        let program = fold::resolve(program, Isa::V2).map_or(Cow::Borrowed(program), Cow::Owned);
        let linked = runtime::link(&program);
        Self {
            program: linked.map_or(program, Cow::Owned),
            prims: OnceCell::new(),
        }
    }

    pub fn program(&self) -> &ir::Program {
        &self.program
    }

    fn prims(&self) -> Precompiles {
        *self.prims.get_or_init(|| Precompiles::of(&self.program))
    }

    pub fn entries(
        &self,
        entries: &[(&str, EntryShape)],
        profile: &Profile,
    ) -> Result<LoweredSet, Vec<LowerError>> {
        lower_resolved(&self.program, self.prims(), entries, profile)
    }

    pub fn function(&self, name: &str, profile: &Profile) -> Result<Lowered, Vec<LowerError>> {
        self.entries(&[(name, EntryShape::default())], profile)
            .map(Lowered::from)
    }
}

fn lower_resolved(
    program: &ir::Program,
    prims: Precompiles,
    entries: &[(&str, EntryShape)],
    profile: &Profile,
) -> Result<LoweredSet, Vec<LowerError>> {
    let at_start = |kind| LowerError {
        span: Span::new(0, 0),
        kind,
    };
    let mut graphs = Vec::with_capacity(entries.len());
    let mut errors = Vec::new();
    for (k, &(entry, ref shape)) in entries.iter().enumerate() {
        let mut found = Vec::new();
        let graph = validate::reachable_functions(program, entry, shape, prims);
        graphs.push(graph.unwrap_or_else(|e| {
            found = e;
            Vec::new()
        }));
        if entries[..k].iter().any(|(e, _)| *e == entry) {
            found = vec![at_start(LowerErrorKind::DuplicateEntry(entry.to_string()))];
        }
        errors.append(&mut found);
    }
    for &(entry, _) in entries {
        let index = program.funcs.iter().rposition(|f| f.name == entry);
        let called = index.is_some_and(|index| {
            (entries.iter().zip(&graphs))
                .any(|((other, _), graph)| *other != entry && graph.binary_search(&index).is_ok())
        });
        if called {
            errors.push(at_start(LowerErrorKind::EntryCalled(entry.to_string())));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let reachable: std::collections::BTreeSet<usize> = graphs.into_iter().flatten().collect();
    let reachable: Vec<usize> = reachable.into_iter().collect();
    let shapes: Vec<(&str, &EntryShape)> = entries.iter().map(|(e, s)| (*e, s)).collect();
    emit::lower(program, &shapes, profile, &reachable, prims)
}

pub fn entry_manifest(
    symbol: &str,
    params: &[(String, Type)],
    ret: &Type,
    shape: &EntryShape,
) -> Result<Manifest, Vec<LowerError>> {
    let span = Span::new(0, 0);
    let signature = ir::FuncDef {
        name: symbol.to_string(),
        args_at: None,
        params: params.to_vec(),
        ret: ret.clone(),
        labels: ir::Labels::default(),
        contract: ir::Contract::default(),
        body: ir::Block {
            stmts: Vec::new(),
            span,
        },
        span,
    };
    Ok(abi::entry_plan(&signature, &[], shape)?.manifest(symbol, 0, 0, Vec::new(), [0; 32]))
}
