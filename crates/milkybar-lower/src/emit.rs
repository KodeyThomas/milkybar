use std::collections::{BTreeMap, HashMap};

use milkybar_lang::TARGET_ISA;
use milkybar_lang::ir::{self, BinOp, Expr, Place, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, Type};
use milkybar_lang::visit::expr_children;
use milkybar_vm::opcode;
use milkybar_vm::precompile;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{FuncMeta, Isa, asm};

use crate::abi::{self, ArgLayout, EntryParamPlan, EntryPlan, EntryResultPlan, EntryShape};
use crate::contract::Precompiles;
use crate::error::{LowerError, LowerErrorKind, WITHOUT_PROTOCOL};
use crate::layout::{
    Layout, MAX_LAYOUT_WORDS, WORD_BITS, WORD_BYTES, ceil_words, encode_int, pack_bytes,
    struct_words,
};
use crate::runtime;
use crate::{
    LoweredFunction, LoweredSet, RejectTag, SourcePos, TRAP_ARITHMETIC_OVERFLOW,
    TRAP_DIVISION_BY_ZERO, TRAP_ENTRY_BYTES_OVERFLOW, TRAP_INDEX_OUT_OF_BOUNDS,
    TRAP_MISSING_RETURN, TRAP_SLICE_OUT_OF_BOUNDS,
};

mod field;
mod signed;
mod wide;

const DUP2: u8 = opcode::DUP1 + 1;
const DUP3: u8 = opcode::DUP1 + 2;
const SWAP2: u8 = opcode::SWAP1 + 1;
const DUP4: u8 = opcode::DUP1 + 3;

const HEAP_TOP: u64 = 0;

#[derive(Clone, Debug)]
pub(crate) enum RetConv {
    Unit,
    Scalar,
    Flat { words: u64 },
    EntryFixedBytes { len: u64, packed_words: u64 },
    EntryWide { words: u64 },
    Bytes { capacity: u64 },
    Buffer,
}

impl RetConv {
    fn entry_ret(result: &EntryResultPlan) -> Self {
        match result {
            EntryResultPlan::Unit => Self::Unit,
            EntryResultPlan::Scalar { .. } => Self::Scalar,
            EntryResultPlan::FixedBytes {
                len, packed_words, ..
            }
            | EntryResultPlan::ByteStruct {
                len, packed_words, ..
            } => Self::EntryFixedBytes {
                len: *len,
                packed_words: *packed_words,
            },
            EntryResultPlan::Wide { int } => Self::EntryWide { words: int.words() },
            EntryResultPlan::Bytes { capacity_words, .. } => Self::Bytes {
                capacity: *capacity_words,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum ParamConv {
    Scalar { name: String, ty: Type },
    Flat { name: String, ty: Type, words: u64 },
    Buffer { name: String, ty: Type },
}

impl ParamConv {
    fn words(&self) -> u64 {
        match self {
            Self::Buffer { .. } => 0,
            Self::Scalar { .. } => 1,
            Self::Flat { words, .. } => *words,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FunctionSig {
    pub params: Vec<ParamConv>,
    pub nargs: u16,
    pub ret: RetConv,
    pub nrets: u16,
    pub fflags: u8,
}

impl FunctionSig {
    fn internal(func: &ir::FuncDef, layout: Layout<'_>) -> Result<Self, LowerError> {
        let mut params = Vec::with_capacity(func.params.len());
        let mut nargs: u64 = 0;
        for (name, ty) in &func.params {
            let conv = if layout.is_scalar(ty) {
                ParamConv::Scalar {
                    name: name.clone(),
                    ty: ty.clone(),
                }
            } else if let Some(words) = layout.aggregate_words(ty) {
                ParamConv::Flat {
                    name: name.clone(),
                    ty: ty.clone(),
                    words,
                }
            } else if *ty == Type::Bytes {
                ParamConv::Buffer {
                    name: name.clone(),
                    ty: ty.clone(),
                }
            } else {
                return Err(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::Internal("unsupported parameter reached planning"),
                });
            };
            nargs = nargs.saturating_add(conv.words());
            if nargs > u64::from(u16::MAX) {
                return Err(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::FunctionWordsTooLarge {
                        what: "parameter list",
                        words: nargs,
                    },
                });
            }
            params.push(conv);
        }
        let (ret, nrets) = if func.ret.is_unit() {
            (RetConv::Unit, 0)
        } else if layout.is_scalar(&func.ret) {
            (RetConv::Scalar, 1)
        } else if let Some(words) = layout.aggregate_words(&func.ret) {
            (RetConv::Flat { words }, words)
        } else if func.ret == Type::Bytes {
            (RetConv::Buffer, 0)
        } else {
            return Err(LowerError {
                span: func.span,
                kind: LowerErrorKind::Internal("unsupported return type reached planning"),
            });
        };
        if nrets > u64::from(u16::MAX) {
            return Err(LowerError {
                span: func.span,
                kind: LowerErrorKind::FunctionWordsTooLarge {
                    what: "result",
                    words: nrets,
                },
            });
        }
        let margs = params
            .iter()
            .any(|param| matches!(param, ParamConv::Buffer { .. }));
        let mrets = matches!(ret, RetConv::Buffer);
        Ok(Self {
            params,
            nargs: nargs as u16,
            ret,
            nrets: nrets as u16,
            fflags: (u8::from(margs) * FuncMeta::MARGS) | (u8::from(mrets) * FuncMeta::MRETS),
        })
    }
}

struct LowerContext<'a> {
    program: &'a ir::Program,
    layout: Layout<'a>,
    functions: &'a HashMap<String, usize>,
    signatures: &'a [Option<FunctionSig>],
    prims: Precompiles,
}

pub(crate) fn lower(
    program: &ir::Program,
    entries: &[(&str, &EntryShape)],
    profile: &Profile,
    reachable: &[usize],
    prims: Precompiles,
) -> Result<LoweredSet, Vec<LowerError>> {
    let internal = |kind| {
        vec![LowerError {
            span: Span::new(0, 0),
            kind: LowerErrorKind::Internal(kind),
        }]
    };
    let name_to_vm: HashMap<String, usize> = reachable
        .iter()
        .enumerate()
        .map(|(vm_index, &source_index)| (program.funcs[source_index].name.clone(), vm_index))
        .collect();
    let mut targets = Vec::with_capacity(entries.len());
    for &(name, shape) in entries {
        let source = program.funcs.iter().position(|func| func.name == name);
        let (Some(source), Some(&vm)) = (source, name_to_vm.get(name)) else {
            return Err(internal("validated entry is missing from the VM table"));
        };
        targets.push((
            source,
            vm,
            abi::entry_plan(&program.funcs[source], &program.structs, shape)?,
        ));
    }
    let entry_plan = |source_index: usize| {
        targets
            .iter()
            .find(|(source, ..)| *source == source_index)
            .map(|(.., plan)| plan)
    };
    let words = struct_words(program);
    let layout = Layout::of(program, &words);
    let mut signatures: Vec<Option<FunctionSig>> = Vec::with_capacity(reachable.len());
    for &source_index in reachable {
        signatures.push(match entry_plan(source_index) {
            Some(_) => None,
            None => Some(
                FunctionSig::internal(&program.funcs[source_index], layout)
                    .map_err(|error| vec![error])?,
            ),
        });
    }

    let ctx = LowerContext {
        program,
        layout,
        functions: &name_to_vm,
        signatures: &signatures,
        prims,
    };
    let mut state = EmitState {
        tags: Vec::new(),
        map: Vec::new(),
    };
    let mut functions = Vec::with_capacity(reachable.len() + entries.len());
    let mut emitted: Vec<Vec<Item>> = Vec::with_capacity(reachable.len() + entries.len());
    for (vm_index, &source_index) in reachable.iter().enumerate() {
        let func = &program.funcs[source_index];
        let (nargs, nrets, items) = match (entry_plan(source_index), &signatures[vm_index]) {
            (Some(plan), _) => (
                plan.nargs,
                plan.result.stack_words() as u16,
                lower_entry_function(&ctx, func, vm_index, &mut state, plan),
            ),
            (None, Some(sig)) => (
                sig.nargs,
                sig.nrets,
                lower_function(&ctx, func, vm_index, &mut state),
            ),
            (None, None) => return Err(internal("non-entry function has no internal signature")),
        };
        emitted.push(items.map_err(|error| vec![error])?);
        functions.push(LoweredFunction {
            name: func.name.clone(),
            vm_index,
            nargs,
            nrets,
            span: func.span,
            is_wrapper: false,
        });
    }
    for (k, (source, vm, plan)) in targets.iter().enumerate() {
        let entry_func = &program.funcs[*source];
        let wrapper_index = reachable.len() + k;
        emitted.push(
            lower_wrapper(
                &ctx,
                entry_func,
                wrapper_index,
                *vm,
                &mut state,
                &plan.result,
            )
            .map_err(|error| vec![error])?,
        );
        functions.push(LoweredFunction {
            name: match entries.len() {
                1 => "<entry>".to_string(),
                _ => format!("<entry {}>", entry_func.name),
            },
            vm_index: wrapper_index,
            nargs: plan.nargs,
            nrets: 0,
            span: entry_func.span,
            is_wrapper: true,
        });
    }

    let mut assembler = asm::Program::new();
    for (items, func) in emitted.iter().zip(&functions) {
        let fflags = signatures
            .get(func.vm_index)
            .and_then(Option::as_ref)
            .map_or(0, |sig| sig.fflags);
        replay(items, assembler.func(func.nargs, func.nrets).flags(fflags));
    }
    let top_entry = (entries.len() == 1).then_some(reachable.len());
    let built = assembler.build_with_bytes(profile, top_entry);
    let (bytes, artifact) = built.map_err(|reason| {
        vec![LowerError {
            span: Span::new(0, 0),
            kind: LowerErrorKind::Verification(reason),
        }]
    })?;

    let mut source_map = Vec::with_capacity(state.map.len());
    for (function, local_pc, span) in state.map {
        let Some(pc) = artifact.funcs()[function].entry_pc.checked_add(local_pc) else {
            return Err(vec![LowerError {
                span,
                kind: LowerErrorKind::Internal("source-map pc overflow"),
            }]);
        };
        if pc >= artifact.region_end(function) {
            return Err(vec![LowerError {
                span,
                kind: LowerErrorKind::Internal("source-map pc outside its function region"),
            }]);
        }
        source_map.push(SourcePos { function, pc, span });
    }
    source_map.sort_by_key(|pos| (pos.function, pos.pc, pos.span.start));
    source_map.dedup_by(|a, b| a.function == b.function && a.pc == b.pc && a.span == b.span);

    let manifests = targets
        .iter()
        .zip(entries)
        .enumerate()
        .map(|(k, ((_, vm, plan), (name, _)))| {
            plan.manifest(
                name,
                reachable.len() + k,
                *vm,
                state.tags.clone(),
                artifact.artifact_hash(),
            )
        })
        .collect();
    Ok(LoweredSet {
        bytes,
        artifact,
        functions,
        rejection_tags: state.tags,
        source_map,
        operator_calls: program.operator_calls.clone(),
        entries: manifests,
    })
}

fn lower_function(
    ctx: &LowerContext<'_>,
    func: &ir::FuncDef,
    func_index: usize,
    state: &mut EmitState,
) -> Result<Vec<Item>, LowerError> {
    let sig = ctx.signatures[func_index]
        .as_ref()
        .expect("non-entry function has an internal signature")
        .clone();
    let mut emitter = FuncEmitter::new(
        ctx.program,
        ctx.functions,
        ctx.signatures,
        &func.name,
        func_index,
        state,
    );
    emitter.ret = sig.ret;
    emitter.prims = ctx.prims;
    emitter.layout = ctx.layout;
    if emitter.needs_heap(&sig.params, &func.body) {
        emitter.start_heap(sig.fflags & FuncMeta::MARGS != 0, func.span)?;
    }
    emitter.function_prologue(&sig.params, &func.body, func.span)?;
    emitter.mark_prologue_end();
    emitter.record(func.span);
    let flow = emitter.lower_block(&func.body)?;
    match flow {
        Flow::Falls if func.ret.is_unit() => {
            let epilogue = emitter.epilogue.clone();
            emitter.jump(&epilogue);
        }
        Flow::Falls => emitter.trap(TRAP_MISSING_RETURN),
        Flow::Diverges => {}
    }
    if !func.ret.is_unit() && emitter.returns == 0 {
        return Err(LowerError {
            span: func.span,
            kind: LowerErrorKind::Internal("non-unit function has no reachable return"),
        });
    }
    let epilogue = emitter.epilogue.clone();
    emitter.label(&epilogue);
    emitter.op(opcode::RET);
    emitter.emit_overflow_traps();
    emitter.finish_prologue()?;
    emitter.finish_heap();
    Ok(emitter.items)
}

fn lower_entry_function(
    ctx: &LowerContext<'_>,
    func: &ir::FuncDef,
    func_index: usize,
    state: &mut EmitState,
    plan: &EntryPlan,
) -> Result<Vec<Item>, LowerError> {
    let mut emitter = FuncEmitter::new(
        ctx.program,
        ctx.functions,
        ctx.signatures,
        &func.name,
        func_index,
        state,
    );
    emitter.ret = RetConv::entry_ret(&plan.result);
    emitter.prims = ctx.prims;
    emitter.layout = ctx.layout;
    if emitter.needs_heap(&[], &func.body) {
        emitter.start_heap(false, func.span)?;
    }
    emitter.entry_prologue(&plan.params, func.span)?;
    emitter.mark_prologue_end();
    emitter.record(func.span);
    let flow = emitter.lower_block(&func.body)?;
    match flow {
        Flow::Falls if func.ret.is_unit() => {
            let epilogue = emitter.epilogue.clone();
            emitter.jump(&epilogue);
        }
        Flow::Falls => emitter.trap(TRAP_MISSING_RETURN),
        Flow::Diverges => {}
    }
    if !func.ret.is_unit() && emitter.returns == 0 {
        return Err(LowerError {
            span: func.span,
            kind: LowerErrorKind::Internal("non-unit function has no reachable return"),
        });
    }
    let epilogue = emitter.epilogue.clone();
    emitter.label(&epilogue);
    emitter.op(opcode::RET);
    emitter.emit_overflow_traps();
    emitter.finish_prologue()?;
    emitter.finish_heap();
    Ok(emitter.items)
}

fn lower_wrapper(
    ctx: &LowerContext<'_>,
    entry: &ir::FuncDef,
    wrapper_index: usize,
    entry_index: usize,
    state: &mut EmitState,
    result: &EntryResultPlan,
) -> Result<Vec<Item>, LowerError> {
    let mut emitter = FuncEmitter::new_without_program(
        ctx.functions,
        ctx.signatures,
        "<entry>",
        wrapper_index,
        state,
    );
    let call_index = u32::try_from(entry_index).map_err(|_| LowerError {
        span: entry.span,
        kind: LowerErrorKind::Internal("function table index exceeds u32"),
    })?;
    emitter.record(entry.span);
    emitter.call(call_index);
    match result {
        EntryResultPlan::Unit => emitter.op(opcode::STOP),
        EntryResultPlan::Scalar { .. } => {
            emitter.push_u64(0);
            emitter.op(opcode::MSTORE);
            emitter.push_u64(32);
            emitter.push_u64(0);
            emitter.op(opcode::RETURN);
        }
        EntryResultPlan::FixedBytes {
            len, packed_words, ..
        }
        | EntryResultPlan::ByteStruct {
            len, packed_words, ..
        } => emitter.return_words(*packed_words, *len),
        EntryResultPlan::Wide { int } => {
            emitter.return_words(int.words(), int.words() * WORD_BYTES);
        }
        EntryResultPlan::Bytes { capacity_words, .. } => {
            let out_base = emitter.alloc_words(*capacity_words, entry.span)?;
            let len_slot = emitter.alloc_words(1, entry.span)?;
            emitter.push_u64(emitter.byte_offset(len_slot));
            emitter.op(opcode::MSTORE);
            for j in (0..*capacity_words).rev() {
                emitter.push_u64(emitter.byte_offset(out_base + j));
                emitter.op(opcode::MSTORE);
            }
            emitter.load_slot(len_slot);
            emitter.push_u64(emitter.byte_offset(out_base));
            emitter.op(opcode::RETURN);
        }
    }
    Ok(emitter.items)
}

fn replay(items: &[Item], func: &mut asm::FuncAsm) {
    for item in items {
        match item {
            Item::Op(op) => {
                func.op(*op);
            }
            Item::Push(bytes) => {
                func.push_bytes(bytes);
            }
            Item::Jump(label) => {
                func.jump(label);
            }
            Item::JumpI(label) => {
                func.jumpi(label);
            }
            Item::Call(index) => {
                func.call(*index);
            }
            Item::Trap(reason) => {
                func.trap(*reason);
            }
            Item::Label(name) => {
                func.label(name);
            }
            Item::Xop(op, mode) => {
                func.xop(*op, *mode);
            }
        }
    }
}

#[derive(Debug)]
enum Item {
    Op(u8),
    Push(Vec<u8>),
    Jump(String),
    JumpI(String),
    Call(u32),
    Trap(u8),
    Label(String),
    Xop(u8, u8),
}

impl Item {
    fn encoded_len(&self) -> u32 {
        match self {
            Self::Op(_) | Self::Label(_) => 1,
            Self::Push(bytes) => 1 + bytes.len() as u32,
            Self::Jump(_) | Self::JumpI(_) | Self::Call(_) => 5,
            Self::Trap(_) => 2,
            Self::Xop(..) => 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Falls,
    Diverges,
}

struct EmitState {
    tags: Vec<RejectTag>,
    map: Vec<(usize, u32, Span)>,
}

enum Slot {
    Value(Type),
    Byte,
}

#[derive(Clone)]
struct Binding {
    base: u64,
    ty: Type,
    at_heap_base: bool,
}

struct FuncEmitter<'a> {
    program: Option<&'a ir::Program>,
    functions: &'a HashMap<String, usize>,
    signatures: &'a [Option<FunctionSig>],
    func_name: String,
    func_index: usize,
    items: Vec<Item>,
    len: u32,
    next_label: u32,
    scopes: Vec<HashMap<String, Binding>>,
    next_slot: u64,
    epilogue: String,
    returns: u32,
    asserts: u64,
    ret: RetConv,
    prims: Precompiles,
    layout: Layout<'a>,
    overflow_traps: Vec<(String, Span)>,
    heap: bool,
    heap_base_pushes: Vec<(usize, u32)>,
    loops: u32,
    prologue_end: usize,
    prologue_len: u32,
    field_moduli: BTreeMap<usize, u64>,
    const_slots: BTreeMap<usize, u64>,
    state: &'a mut EmitState,
}

impl<'a> FuncEmitter<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        program: &'a ir::Program,
        functions: &'a HashMap<String, usize>,
        signatures: &'a [Option<FunctionSig>],
        func_name: &str,
        func_index: usize,
        state: &'a mut EmitState,
    ) -> Self {
        let mut emitter =
            Self::new_without_program(functions, signatures, func_name, func_index, state);
        emitter.program = Some(program);
        emitter
    }

    fn new_without_program(
        functions: &'a HashMap<String, usize>,
        signatures: &'a [Option<FunctionSig>],
        func_name: &str,
        func_index: usize,
        state: &'a mut EmitState,
    ) -> Self {
        Self {
            program: None,
            functions,
            signatures,
            func_name: func_name.to_string(),
            func_index,
            items: Vec::new(),
            len: 0,
            next_label: 0,
            scopes: Vec::new(),
            next_slot: 0,
            epilogue: format!(".L{func_index}_ret"),
            returns: 0,
            asserts: 0,
            ret: RetConv::Unit,
            prims: Precompiles::default(),
            layout: Layout::default(),
            overflow_traps: Vec::new(),
            heap: false,
            heap_base_pushes: Vec::new(),
            loops: 0,
            prologue_end: 0,
            prologue_len: 0,
            field_moduli: BTreeMap::new(),
            const_slots: BTreeMap::new(),
            state,
        }
    }

    fn program(&self) -> &'a ir::Program {
        self.program.expect("program is set for source functions")
    }

    fn function_prologue(
        &mut self,
        params: &[ParamConv],
        body: &ir::Block,
        span: Span,
    ) -> Result<(), LowerError> {
        enum Store {
            Scalar { base: u64 },
            Flat { base: u64, words: u64 },
        }
        self.push_scope();
        let mut stores = Vec::with_capacity(params.len());
        let mut buffers = Vec::new();
        for param in params {
            match param {
                ParamConv::Scalar { name, ty } => {
                    let base = self.alloc_words(1, span)?;
                    self.declare(name, base, ty.clone());
                    stores.push(Store::Scalar { base });
                }
                ParamConv::Flat { name, ty, words } => {
                    let base = self.alloc_words(*words, span)?;
                    self.declare(name, base, ty.clone());
                    stores.push(Store::Flat {
                        base,
                        words: *words,
                    });
                }
                ParamConv::Buffer { name, ty } => {
                    let desc = if buffers.is_empty() && !assigns_local(body, name) {
                        self.declare(name, 0, ty.clone());
                        if let Some(binding) =
                            self.scopes.last_mut().and_then(|scope| scope.get_mut(name))
                        {
                            binding.at_heap_base = true;
                        }
                        None
                    } else {
                        let desc = self.alloc_words(2, span)?;
                        self.declare(name, desc, ty.clone());
                        Some(desc)
                    };
                    buffers.push(desc);
                }
            }
        }
        for store in stores.iter().rev() {
            match store {
                Store::Scalar { base } => {
                    self.push_u64(self.byte_offset(*base));
                    self.op(opcode::MSTORE);
                }
                Store::Flat { base, words } => {
                    for j in (0..*words).rev() {
                        self.push_u64(self.byte_offset(*base + j));
                        self.op(opcode::MSTORE);
                    }
                }
            }
        }
        if !buffers.is_empty() {
            self.op(opcode::ARGDATASIZE);
            self.push_u64(0);
            self.push_heap_base();
            self.op(opcode::ARGDATACOPY);
            if buffers.iter().any(Option::is_some) {
                self.push_heap_base();
                for (i, desc) in buffers.iter().enumerate() {
                    if let Some(desc) = *desc {
                        self.op(opcode::DUP1);
                        self.store_slot(desc);
                    }
                    self.op(opcode::DUP1);
                    self.op(opcode::MLOAD);
                    if let Some(desc) = *desc {
                        self.op(opcode::DUP1);
                        self.store_slot(desc + 1);
                    }
                    if i + 1 < buffers.len() {
                        self.op(opcode::ADD);
                        self.push_u64(32);
                        self.op(opcode::ADD);
                    } else {
                        self.op(opcode::POP);
                        self.op(opcode::POP);
                    }
                }
            }
            let top = self.heap_top(span)?;
            self.op(opcode::ARGDATASIZE);
            self.push_heap_base();
            self.op(opcode::ADD);
            self.store_slot(top);
        }
        Ok(())
    }

    fn entry_prologue(&mut self, params: &[EntryParamPlan], span: Span) -> Result<(), LowerError> {
        enum Store {
            Scalar {
                base: u64,
            },
            Wide {
                base: u64,
                words: u64,
            },
            Fixed {
                packed_base: u64,
                elem_base: u64,
                len: u64,
                counter: u64,
            },
            Bytes {
                header: u64,
                capacity: u64,
                desc: u64,
            },
        }
        self.push_scope();
        let mut stores = Vec::with_capacity(params.len());
        for param in params {
            match &param.layout {
                ArgLayout::Scalar { .. } => {
                    let base = self.alloc_words(1, span)?;
                    self.declare(&param.name, base, param.ty.clone());
                    stores.push(Store::Scalar { base });
                }
                ArgLayout::Wide { int } => {
                    let words = int.words();
                    let base = self.alloc_words(words, span)?;
                    self.declare(&param.name, base, param.ty.clone());
                    stores.push(Store::Wide { base, words });
                }
                ArgLayout::FixedBytes { len, .. } => {
                    let elem_base = self.alloc_words(*len, span)?;
                    let packed_base = self.alloc_words(ceil_words(*len), span)?;
                    let counter = if *len > 0 {
                        self.alloc_words(1, span)?
                    } else {
                        0
                    };
                    self.declare(&param.name, elem_base, param.ty.clone());
                    stores.push(Store::Fixed {
                        packed_base,
                        elem_base,
                        len: *len,
                        counter,
                    });
                }
                ArgLayout::Bytes { message_words } => {
                    let capacity = *message_words;
                    let desc = self.alloc_words(2, span)?;
                    let header = self.alloc_words(capacity.saturating_add(1), span)?;
                    self.declare(&param.name, desc, param.ty.clone());
                    stores.push(Store::Bytes {
                        header,
                        capacity,
                        desc,
                    });
                }
            }
        }
        for store in stores.iter().rev() {
            match store {
                Store::Scalar { base } => {
                    self.push_u64(self.byte_offset(*base));
                    self.op(opcode::MSTORE);
                }
                Store::Wide { base, words } => {
                    for slot in *base..*base + *words {
                        self.store_slot(slot);
                    }
                }
                Store::Fixed {
                    packed_base,
                    elem_base,
                    len,
                    counter,
                } => {
                    let packed_words = ceil_words(*len);
                    for j in (0..packed_words).rev() {
                        self.push_u64(self.byte_offset(*packed_base + j));
                        self.op(opcode::MSTORE);
                    }
                    if *len > 0 {
                        self.unpack_packed_bytes(*packed_base, *elem_base, *len, *counter);
                    }
                }
                Store::Bytes {
                    header,
                    capacity,
                    desc,
                } => {
                    self.push_u64(self.byte_offset(*header));
                    self.op(opcode::MSTORE);
                    for j in (0..*capacity).rev() {
                        self.push_u64(self.byte_offset(*header + 1 + j));
                        self.op(opcode::MSTORE);
                    }
                    self.push_u64(self.byte_offset(*header));
                    self.store_slot(*desc);
                    self.push_u64(capacity.saturating_mul(32));
                    self.store_slot(*desc + 1);
                }
            }
        }
        Ok(())
    }

    fn unpack_packed_bytes(&mut self, packed_base: u64, elem_base: u64, len: u64, counter: u64) {
        self.push_u64(0);
        self.store_slot(counter);
        let head = self.fresh();
        let done = self.fresh();
        self.label(&head);
        self.load_slot(counter);
        self.push_u64(len);
        self.op(opcode::SWAP1);
        self.op(opcode::LT);
        self.op(opcode::ISZERO);
        self.jumpi(&done);
        self.load_slot(counter);
        self.push_u64(self.byte_offset(packed_base));
        self.op(opcode::ADD);
        self.op(opcode::MLOAD8);
        self.load_slot(counter);
        self.push_u64(32);
        self.op(opcode::MUL);
        self.push_u64(self.byte_offset(elem_base));
        self.op(opcode::ADD);
        self.op(opcode::MSTORE);
        self.load_slot(counter);
        self.push_u64(1);
        self.op(opcode::ADD);
        self.store_slot(counter);
        self.jump(&head);
        self.label(&done);
    }

    fn pack_elements_to_bytes(&mut self, ptr_slot: u64, packed_base: u64, len: u64, counter: u64) {
        self.push_u64(0);
        self.store_slot(counter);
        let head = self.fresh();
        let done = self.fresh();
        self.label(&head);
        self.load_slot(counter);
        self.push_u64(len);
        self.op(opcode::SWAP1);
        self.op(opcode::LT);
        self.op(opcode::ISZERO);
        self.jumpi(&done);
        self.load_slot(ptr_slot);
        self.load_slot(counter);
        self.push_u64(32);
        self.op(opcode::MUL);
        self.op(opcode::ADD);
        self.op(opcode::MLOAD);
        self.load_slot(counter);
        self.push_u64(self.byte_offset(packed_base));
        self.op(opcode::ADD);
        self.op(opcode::MSTORE8);
        self.load_slot(counter);
        self.push_u64(1);
        self.op(opcode::ADD);
        self.store_slot(counter);
        self.jump(&head);
        self.label(&done);
    }

    fn lower_block(&mut self, block: &ir::Block) -> Result<Flow, LowerError> {
        self.push_scope();
        let mut flow = Flow::Falls;
        for stmt in &block.stmts {
            if flow == Flow::Diverges {
                break;
            }
            flow = self.lower_stmt(stmt)?;
        }
        self.pop_scope();
        Ok(flow)
    }

    fn lower_stmt(&mut self, stmt: &Stmt) -> Result<Flow, LowerError> {
        self.record(stmt.span());
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
                ..
            } => {
                if *ty == Type::Bytes && self.loops == 0 && self.fresh_block(value) {
                    self.eval_expr(value)?;
                    let desc = self.alloc_words(2, *span)?;
                    self.declare(name, desc, ty.clone());
                    self.op(opcode::DUP1);
                    self.store_slot(desc);
                    self.op(opcode::MLOAD);
                    self.store_slot(desc + 1);
                    return Ok(Flow::Falls);
                }
                let mark = self.mark(self.heap_temps(value), *span)?;
                if *ty == Type::Bytes {
                    self.eval_expr(value)?;
                    let desc = self.alloc_words(2, *span)?;
                    self.declare(name, desc, ty.clone());
                    return self
                        .assign_bytes(desc, mark, true, *span)
                        .map(|()| Flow::Falls);
                }
                if let Some(words) = self.words(ty) {
                    self.eval_expr(value)?;
                    let base = self.alloc_words(words, *span)?;
                    self.declare(name, base, ty.clone());
                    self.copy_words(base, words);
                } else if self.is_scalar(ty) {
                    self.eval_expr(value)?;
                    let base = self.alloc_words(1, *span)?;
                    self.declare(name, base, ty.clone());
                    self.store_slot(base);
                } else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("unsupported local type reached emission"),
                    });
                }
                self.release(mark);
                Ok(Flow::Falls)
            }
            Stmt::Assign { place, value, span } => {
                let local_bytes = match place {
                    Place::Local { name } => self
                        .lookup(name)
                        .filter(|binding| binding.ty == Type::Bytes)
                        .map(|binding| (name, binding.base)),
                    _ => None,
                };
                if let Some((name, base)) = local_bytes
                    && let Some(rhs) = self.append_rhs(name, value)
                {
                    return self.append_bytes(base, rhs, *span).map(|()| Flow::Falls);
                }
                let temps = self.place_temps(place) || self.heap_temps(value);
                let mark = self.mark(temps, *span)?;
                if let Some((_, base)) = local_bytes {
                    self.eval_expr(value)?;
                    return self
                        .assign_bytes(base, mark, false, *span)
                        .map(|()| Flow::Falls);
                }
                self.eval_expr(value)?;
                let Slot::Value(ty) = self.place_address(place, *span)? else {
                    self.op(opcode::MSTORE8);
                    self.release(mark);
                    return Ok(Flow::Falls);
                };
                match self.words(&ty) {
                    Some(words) => {
                        self.push_u64(self.byte_offset(words));
                        self.op(SWAP2);
                        self.op(opcode::SWAP1);
                        self.op(opcode::MCOPY);
                    }
                    None => self.op(opcode::MSTORE),
                }
                self.release(mark);
                Ok(Flow::Falls)
            }
            Stmt::Call(expr) => {
                let mark = self.mark(self.heap_temps(expr), expr.span())?;
                self.eval_expr(expr)?;
                if !ir::expr_type(expr).is_unit() {
                    self.op(opcode::POP);
                }
                self.release(mark);
                Ok(Flow::Falls)
            }
            Stmt::Block(block) => self.lower_block(block),
            Stmt::If {
                cond, then, els, ..
            } => self.lower_if(cond, then, els),
            Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
            } => self.lower_for(var, ty, start, end, body, *span),
            Stmt::Return { value, span } => {
                if let Some(value) = value {
                    self.eval_expr(value)?;
                    let ret = self.ret.clone();
                    self.encode_return_value(&ret, *span)?;
                }
                let epilogue = self.epilogue.clone();
                self.jump(&epilogue);
                self.returns += 1;
                Ok(Flow::Diverges)
            }
            Stmt::Assert { cond, blame, span } => {
                let mark = self.mark(self.heap_temps(cond), *span)?;
                self.eval_expr(cond)?;
                self.release(mark);
                let after = self.fresh();
                self.jumpi(&after);
                self.asserts += 1;
                let tag = self.asserts;
                self.state.tags.push(RejectTag {
                    tag,
                    function: self.func_name.clone(),
                    scope: self.func_index,
                    span: *span,
                    blame: *blame,
                });
                self.push_u256(VmU256::from_u64(tag));
                self.push_u64(0);
                self.op(opcode::MSTORE);
                self.push_u64(32);
                self.push_u64(0);
                self.op(opcode::REVERT);
                self.label(&after);
                Ok(Flow::Falls)
            }
        }
    }

    fn lower_if(
        &mut self,
        cond: &Expr,
        then: &ir::Block,
        els: &Option<Box<Stmt>>,
    ) -> Result<Flow, LowerError> {
        let mark = self.mark(self.heap_temps(cond), cond.span())?;
        self.eval_expr(cond)?;
        self.release(mark);
        let then_label = self.fresh();
        let end_label = self.fresh();
        self.jumpi(&then_label);
        let else_flow = match els {
            Some(stmt) => self.lower_stmt(stmt)?,
            None => Flow::Falls,
        };
        let end_referenced = else_flow == Flow::Falls;
        if end_referenced {
            self.jump(&end_label);
        }
        self.label(&then_label);
        let then_flow = self.lower_block(then)?;
        if end_referenced {
            self.label(&end_label);
            Ok(Flow::Falls)
        } else {
            Ok(then_flow)
        }
    }

    fn lower_for(
        &mut self,
        var: &str,
        ty: &Type,
        start: &Expr,
        end: &Expr,
        body: &ir::Block,
        span: Span,
    ) -> Result<Flow, LowerError> {
        if let Type::Wide(int) = ty {
            return self.wide_for(var, *int, (start, end), body, span);
        }
        let head = self.fresh();
        let done = self.fresh();
        let mark = self.mark(self.heap_temps(start) || self.heap_temps(end), span)?;
        self.eval_expr(start)?;
        let counter = self.alloc_words(1, span)?;
        self.store_slot(counter);
        self.eval_expr(end)?;
        let bound = self.alloc_words(1, span)?;
        self.store_slot(bound);
        self.release(mark);

        self.label(&head);
        self.load_slot(bound);
        self.load_slot(counter);
        self.op(if ty.is_signed() {
            opcode::SLT
        } else {
            opcode::LT
        });
        self.op(opcode::ISZERO);
        self.jumpi(&done);

        self.push_scope();
        self.declare(var, counter, ty.clone());
        self.loops += 1;
        let flow = self.lower_block(body);
        self.loops -= 1;
        let flow = flow?;
        self.pop_scope();

        if flow == Flow::Falls {
            self.load_slot(counter);
            self.push_u64(1);
            self.op(opcode::ADD);
            if ty.is_unsigned() {
                self.mask(ty);
            }
            self.store_slot(counter);
            self.jump(&head);
        }
        self.label(&done);
        Ok(Flow::Falls)
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<(), LowerError> {
        if let Some(base) = self.wide_result(expr)? {
            self.push_u64(self.byte_offset(base));
            return Ok(());
        }
        match expr {
            Expr::Declassify { value, .. } => self.eval_expr(value),
            Expr::Match {
                subject,
                arms,
                span,
                ..
            } => self.lower_match(subject, arms, *span),
            Expr::Builtin {
                builtin: ir::Builtin::Int(f),
                args,
                ty,
                span,
            } => {
                for arg in args {
                    self.eval_expr(arg)?;
                }
                self.int_builtin(*f, ty, *span)
            }
            Expr::Builtin {
                builtin: ir::Builtin::Reinterpret,
                args,
                ty: Type::Bytes,
                span,
            } => {
                let len = self.stride(&ir::expr_type(&args[0]));
                self.eval_expr(&args[0])?;
                let elements = self.alloc_words(1, *span)?;
                self.store_slot(elements);
                let base = self.alloc_words(1 + ceil_words(len), *span)?;
                self.push_u64(len);
                self.store_slot(base);
                let counter = self.alloc_words(1, *span)?;
                self.pack_elements_to_bytes(elements, base + 1, len, counter);
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
            Expr::Builtin {
                builtin: ir::Builtin::Hash | ir::Builtin::Primitive(_),
                span,
                ..
            } => Err(unsupported(*span, WITHOUT_PROTOCOL)),
            Expr::Builtin {
                builtin: ir::Builtin::Reinterpret,
                args,
                ty,
                ..
            } => {
                for arg in args {
                    self.eval_expr(arg)?;
                }
                self.mask(ty);
                Ok(())
            }
            Expr::Builtin {
                builtin: ir::Builtin::Join,
                args,
                ty,
                span,
            } => {
                let base = self.alloc_words(self.stride(ty), *span)?;
                let mut end = base;
                for arg in args {
                    self.eval_expr(arg)?;
                    let words = self.stride(&ir::expr_type(arg));
                    self.copy_words(end, words);
                    end += words;
                }
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
            Expr::Builtin {
                builtin: ir::Builtin::Slice,
                args,
                span,
                ..
            } => {
                let [target, Expr::Int { value: start, .. }, _] = &args[..] else {
                    return Err(unsupported(*span, "slice of fixed bytes"));
                };
                self.eval_expr(target)?;
                let start = start.as_u64();
                if start > 0 {
                    self.push_u64(self.byte_offset(start));
                    self.op(opcode::ADD);
                }
                Ok(())
            }
            Expr::Builtin {
                builtin,
                args,
                span,
                ..
            } => self.lower_builtin(*builtin, args, *span),
            Expr::Int {
                value,
                ty: Type::Field(_),
                ..
            } => {
                self.push_u256(VmU256(value.limbs));
                Ok(())
            }
            Expr::Int { value, ty, span } => {
                let Some(int) = ty.int() else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("non-integer literal in the IR"),
                    });
                };
                self.push_u256(encode_int(int, *value));
                Ok(())
            }
            Expr::Wide { span, .. } => Err(LowerError {
                span: *span,
                kind: LowerErrorKind::Internal("wide literal of a one-word type in the IR"),
            }),
            Expr::Bool { value, .. } => {
                self.push_u64(u64::from(*value));
                Ok(())
            }
            Expr::Local { name, span, .. } => {
                let Some(binding) = self.lookup(name) else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("read of an undeclared local"),
                    });
                };
                if binding.at_heap_base {
                    self.push_heap_base();
                } else if binding.ty == Type::Bytes {
                    self.load_slot(binding.base);
                } else if self.words(&binding.ty).is_some() {
                    self.push_u64(self.byte_offset(binding.base));
                } else if self.is_scalar(&binding.ty) {
                    self.load_slot(binding.base);
                } else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("unsupported local type reached emission"),
                    });
                }
                Ok(())
            }
            Expr::Const { name, ty, span } => {
                let Some(const_id) = self.program().consts.iter().position(|c| c.name == *name)
                else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnknownConstant(name.clone()),
                    });
                };
                let def = &self.program().consts[const_id];
                if let ir::ConstValue::Bytes(value) = &def.value {
                    return self.push_bytes_value(value, *span);
                }
                match self.words(ty) {
                    None => self.push_const_scalar(&def.value, ty, *span),
                    Some(words) => {
                        let addr = self.const_aggregate_addr(const_id, words, *span)?;
                        self.push_u64(addr);
                        Ok(())
                    }
                }
            }
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ty: Type::Field(id),
                span,
            } => self.field_neg(*id, operand, *span),
            Expr::Unary {
                op, operand, ty, ..
            } => {
                self.eval_expr(operand)?;
                match op {
                    UnOp::Not => self.op(opcode::ISZERO),
                    UnOp::BitNot => {
                        self.op(opcode::NOT);
                        self.mask(ty);
                    }
                    UnOp::Neg => {
                        let Type::I(bits) = ty else {
                            return Err(LowerError {
                                span: expr.span(),
                                kind: LowerErrorKind::Internal("unsigned negation in the IR"),
                            });
                        };
                        self.signed_neg(*bits, expr.span());
                    }
                }
                Ok(())
            }
            Expr::Binary {
                op,
                lhs,
                rhs,
                ty,
                bound,
                span,
                ..
            } => match ty {
                Type::Field(id) => self.field_binary(*id, *op, lhs, rhs, *span),
                _ => self.eval_binary(*op, lhs, rhs, ty, *bound, *span),
            },
            Expr::Call {
                name, args, span, ..
            } => self.lower_call(name, args, *span),
            Expr::Cast {
                value,
                ty,
                bound,
                span,
            } => {
                let Some(to) = ty.int() else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("non-integer cast target in the IR"),
                    });
                };
                let from = ir::expr_type(value);
                if matches!(from, Type::Wide(_)) {
                    return self.narrowed(value, to, bound.fits, *span);
                }
                self.eval_expr(value)?;
                if !bound.fits {
                    self.checked_cast(from.int(), to, *span);
                }
                Ok(())
            }
            Expr::Bytes { value, span } => self.push_bytes_value(value, *span),
            Expr::Unit { span } => Err(unsupported(*span, "unit literal")),
            Expr::Field {
                base, field, span, ..
            } => {
                self.eval_expr(base)?;
                let ty = self.field_offset(&ir::expr_type(base), *field, *span)?;
                if self.is_scalar(&ty) {
                    self.op(opcode::MLOAD);
                }
                Ok(())
            }
            Expr::Index {
                base,
                index,
                ty,
                span,
            } => {
                let base_ty = ir::expr_type(base);
                if let Type::Array(elem, len) = &base_ty {
                    self.eval_expr(base)?;
                    self.eval_word(index)?;
                    self.bounds_check_read(*len, *span);
                    self.push_u64(self.byte_offset(self.stride(elem)));
                    self.op(opcode::MUL);
                    self.op(opcode::ADD);
                    if self.is_scalar(ty) {
                        self.op(opcode::MLOAD);
                    }
                    Ok(())
                } else if base_ty == Type::Bytes {
                    if !self.is_scalar(ty) {
                        return Err(LowerError {
                            span: *span,
                            kind: LowerErrorKind::Internal("index result is not a scalar"),
                        });
                    }
                    self.eval_expr(base)?;
                    self.eval_word(index)?;
                    self.bounds_check_bytes_read(*span);
                    self.push_u64(32);
                    self.op(opcode::ADD);
                    self.op(opcode::ADD);
                    self.op(opcode::MLOAD8);
                    Ok(())
                } else if let Some(stride) = self.vector_stride(&base_ty) {
                    self.eval_expr(base)?;
                    self.eval_word(index)?;
                    self.bounds_check_bytes_read(*span);
                    self.vector_offset(stride);
                    self.op(opcode::ADD);
                    if self.is_scalar(ty) {
                        self.op(opcode::MLOAD);
                    }
                    Ok(())
                } else {
                    Err(unsupported(*span, "array or bytes index"))
                }
            }
            Expr::Len { target, span } => {
                let target_ty = ir::expr_type(target);
                if let Type::Array(_, len) = target_ty {
                    self.eval_expr(target)?;
                    self.op(opcode::POP);
                    self.push_u64(len);
                    Ok(())
                } else if target_ty == Type::Bytes {
                    self.eval_expr(target)?;
                    self.op(opcode::MLOAD);
                    Ok(())
                } else {
                    Err(unsupported(*span, "len"))
                }
            }
            Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                self.eval_expr(target)?;
                self.eval_word(lo)?;
                self.eval_word(hi)?;
                self.slice_bytes(*span)
            }
            Expr::StructLit { span, .. }
            | Expr::ArrayLit { span, .. }
            | Expr::ArrayRepeat { span, .. } => {
                let words = (self.words(&ir::expr_type(expr)))
                    .ok_or_else(|| unsupported(*span, "literal"))?;
                let base = self.alloc_words(words, *span)?;
                self.write_literal(base, expr)?;
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
        }
    }

    fn write_part(&mut self, dst: u64, value: &Expr, ty: &Type) -> Result<(), LowerError> {
        if let Expr::StructLit { .. } | Expr::ArrayLit { .. } | Expr::ArrayRepeat { .. } = value {
            return self.write_literal(dst, value);
        }
        self.eval_expr(value)?;
        self.store_value(dst, ty);
        Ok(())
    }

    fn write_literal(&mut self, base: u64, literal: &Expr) -> Result<(), LowerError> {
        match literal {
            Expr::StructLit {
                id, fields, span, ..
            } => {
                for (field, _, value) in fields {
                    let Some((offset, ty)) = self.layout.field(*id, *field) else {
                        return Err(unsupported(*span, "struct literal"));
                    };
                    self.write_part(base + offset, value, ty)?;
                }
            }
            Expr::ArrayLit {
                elements,
                elem_ty,
                len,
                span,
            } => {
                if elements.len() as u64 != *len {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("array literal length mismatch"),
                    });
                }
                let stride = self.stride(elem_ty);
                for (i, element) in elements.iter().enumerate() {
                    self.write_part(base + i as u64 * stride, element, elem_ty)?;
                }
            }
            Expr::ArrayRepeat {
                element, count: 0, ..
            } => {
                self.eval_expr(element)?;
                self.op(opcode::POP);
            }
            Expr::ArrayRepeat {
                element,
                count,
                elem_ty,
                span,
            } => {
                let stride = self.stride(elem_ty);
                self.write_part(base, element, elem_ty)?;
                if *count > 1 {
                    let counter = self.alloc_words(1, *span)?;
                    self.push_u64(1);
                    self.store_slot(counter);
                    let head = self.fresh();
                    let done = self.fresh();
                    self.label(&head);
                    self.load_slot(counter);
                    self.push_u64(*count);
                    self.op(opcode::SWAP1);
                    self.op(opcode::LT);
                    self.op(opcode::ISZERO);
                    self.jumpi(&done);
                    self.push_u64(self.byte_offset(stride));
                    self.push_u64(self.byte_offset(base));
                    self.load_slot(counter);
                    self.push_u64(self.byte_offset(stride));
                    self.op(opcode::MUL);
                    self.push_u64(self.byte_offset(base));
                    self.op(opcode::ADD);
                    self.record(*span);
                    self.op(opcode::MCOPY);
                    self.load_slot(counter);
                    self.push_u64(1);
                    self.op(opcode::ADD);
                    self.store_slot(counter);
                    self.jump(&head);
                    self.label(&done);
                }
            }
            _ => {
                return Err(LowerError {
                    span: literal.span(),
                    kind: LowerErrorKind::Internal("a literal is written from its parts"),
                });
            }
        }
        Ok(())
    }

    fn lower_match(
        &mut self,
        subject: &Expr,
        arms: &[ir::Arm],
        span: Span,
    ) -> Result<(), LowerError> {
        let ty = ir::expr_type(subject);
        let (&Type::Struct(id), Some(words), Some((last, rest))) =
            (&ty, self.words(&ty), arms.split_last())
        else {
            return Err(unsupported(span, "match subject"));
        };
        self.eval_expr(subject)?;
        let base = self.alloc_words(words, subject.span())?;
        self.copy_words(base, words);
        self.record(subject.span());
        let end = self.fresh();
        let labels: Vec<String> = rest.iter().map(|_| self.fresh()).collect();
        for (arm, label) in rest.iter().zip(&labels) {
            self.load_slot(base);
            self.push_u64(arm.variant as u64);
            self.op(opcode::EQ);
            self.jumpi(label);
        }
        self.lower_arm(id, base, last)?;
        for (arm, label) in rest.iter().zip(&labels) {
            self.jump(&end);
            self.label(label);
            self.lower_arm(id, base, arm)?;
        }
        if !rest.is_empty() {
            self.record(span);
            self.label(&end);
        }
        Ok(())
    }

    fn lower_arm(&mut self, id: usize, base: u64, arm: &ir::Arm) -> Result<(), LowerError> {
        let layout = self.layout;
        self.record(arm.value.span());
        self.push_scope();
        let payload = layout.structs[id].variants[arm.variant].fields.clone();
        for (field, (name, ty)) in payload.zip(&arm.bindings) {
            let Some((offset, _)) = layout.field(id, field) else {
                return Err(unsupported(arm.span, "variant payload"));
            };
            self.declare(name, base + offset, ty.clone());
        }
        self.eval_expr(&arm.value)?;
        self.pop_scope();
        Ok(())
    }

    fn eval_binary(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        ty: &Type,
        bound: ir::Bound,
        span: Span,
    ) -> Result<(), LowerError> {
        match op {
            BinOp::And => {
                let rhs_label = self.fresh();
                let end_label = self.fresh();
                self.eval_expr(lhs)?;
                self.jumpi(&rhs_label);
                self.push_u64(0);
                self.jump(&end_label);
                self.label(&rhs_label);
                self.eval_expr(rhs)?;
                self.label(&end_label);
            }
            BinOp::Or => {
                let true_label = self.fresh();
                let end_label = self.fresh();
                self.eval_expr(lhs)?;
                self.jumpi(&true_label);
                self.eval_expr(rhs)?;
                self.jump(&end_label);
                self.label(&true_label);
                self.push_u64(1);
                self.label(&end_label);
            }
            BinOp::Add if *ty == Type::Bytes => {
                self.eval_expr(lhs)?;
                self.eval_expr(rhs)?;
                self.concat_bytes(span)?;
            }
            BinOp::Eq | BinOp::Ne if ir::expr_type(lhs) == Type::Bytes => {
                self.eval_expr(lhs)?;
                self.eval_expr(rhs)?;
                self.bytes_eq(span)?;
                if op == BinOp::Ne {
                    self.op(opcode::ISZERO);
                }
            }
            BinOp::Eq | BinOp::Ne if self.words(&ir::expr_type(lhs)).is_some() => {
                let words = self.words(&ir::expr_type(lhs)).unwrap_or(0);
                self.eval_expr(lhs)?;
                self.eval_expr(rhs)?;
                self.push_u64(1);
                for j in 0..words {
                    for _ in 0..2 {
                        self.op(DUP3);
                        self.push_u64(self.byte_offset(j));
                        self.op(opcode::ADD);
                        self.op(opcode::MLOAD);
                    }
                    self.op(opcode::EQ);
                    self.op(opcode::AND);
                }
                self.op(SWAP2);
                self.op(opcode::POP);
                self.op(opcode::POP);
                if op == BinOp::Ne {
                    self.op(opcode::ISZERO);
                }
            }
            _ => {
                if let Type::Wide(int) = ir::expr_type(lhs) {
                    return self.wide_order(op, (lhs, rhs), int, span);
                }
                self.eval_expr(lhs)?;
                self.eval_word(rhs)?;
                if matches!(op, BinOp::Div | BinOp::Rem)
                    && ir::const_int(&self.program().consts, rhs)
                        .is_none_or(milkybar_lang::U256::is_zero)
                {
                    self.trap_if_zero(span);
                }
                if let Type::I(bits) = ir::expr_type(lhs) {
                    return self.signed_binary(op, bits, rhs, span);
                }
                if let (BinOp::Add | BinOp::Sub | BinOp::Mul, Type::U(bits), false) =
                    (op, ty, bound.fits)
                {
                    self.checked_arith(op, bits.width(), span);
                    return Ok(());
                }
                match op {
                    BinOp::Add | BinOp::WrapAdd => self.op(opcode::ADD),
                    BinOp::Sub | BinOp::WrapSub => {
                        self.op(opcode::SWAP1);
                        self.op(opcode::SUB);
                    }
                    BinOp::Mul | BinOp::WrapMul => self.op(opcode::MUL),
                    BinOp::Div => {
                        self.op(opcode::SWAP1);
                        self.op(opcode::DIV);
                    }
                    BinOp::Rem => {
                        self.op(opcode::SWAP1);
                        self.op(opcode::MOD);
                    }
                    BinOp::Shl => self.op(opcode::SHL),
                    BinOp::Shr => self.op(opcode::SHR),
                    BinOp::BitAnd => self.op(opcode::AND),
                    BinOp::BitOr => self.op(opcode::OR),
                    BinOp::BitXor => self.op(opcode::XOR),
                    BinOp::Eq => self.op(opcode::EQ),
                    BinOp::Ne => {
                        self.op(opcode::EQ);
                        self.op(opcode::ISZERO);
                    }
                    BinOp::Lt => {
                        self.op(opcode::SWAP1);
                        self.op(opcode::LT);
                    }
                    BinOp::Le => {
                        self.op(opcode::LT);
                        self.op(opcode::ISZERO);
                    }
                    BinOp::Gt => {
                        self.op(opcode::SWAP1);
                        self.op(opcode::GT);
                    }
                    BinOp::Ge => {
                        self.op(opcode::GT);
                        self.op(opcode::ISZERO);
                    }
                    BinOp::And | BinOp::Or => {
                        return Err(LowerError {
                            span,
                            kind: LowerErrorKind::Internal(
                                "boolean operator reached numeric lowering",
                            ),
                        });
                    }
                }
                self.mask(ty);
            }
        }
        Ok(())
    }

    fn lower_call(&mut self, name: &str, args: &[Expr], span: Span) -> Result<(), LowerError> {
        if name == TARGET_ISA {
            self.push_u64(Isa::V2.version().into());
            return Ok(());
        }
        if let Some(prim) = self.prims.op(name) {
            return self.lower_prim(name, prim, args, span);
        }
        if name == runtime::MUL_HI {
            for arg in args {
                self.eval_expr(arg)?;
            }
            self.op(opcode::MULHI);
            return Ok(());
        }
        let Some(&index) = self.functions.get(name) else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::UnknownFunction(name.to_string()),
            });
        };
        let Some(sig) = self
            .signatures
            .get(index)
            .and_then(|sig| sig.as_ref())
            .cloned()
        else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("callee signature missing during emission"),
            });
        };
        if args.len() != sig.params.len() {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("call arity mismatch reached emission"),
            });
        }
        let is_buffer = |param: &ParamConv| matches!(param, ParamConv::Buffer { .. });
        let last_only = sig.params.last().is_some_and(is_buffer)
            && sig.params.iter().filter(|p| is_buffer(p)).count() == 1;
        let mut buffers = Vec::new();
        for (arg, param) in args.iter().zip(&sig.params) {
            match param {
                ParamConv::Scalar { .. } => self.eval_expr(arg)?,
                ParamConv::Flat { words, .. } => {
                    self.eval_expr(arg)?;
                    self.push_array_arg_words(*words, arg.span())?;
                }
                ParamConv::Buffer { .. } => {
                    self.eval_expr(arg)?;
                    if !last_only {
                        let slot = self.alloc_words(1, arg.span())?;
                        self.store_slot(slot);
                        buffers.push(slot);
                    }
                }
            }
        }
        if last_only {
            self.op(opcode::DUP1);
            self.op(opcode::MLOAD);
            self.push_u64(32);
            self.op(opcode::ADD);
        }
        self.push_argument_buffer(&buffers, span)?;
        self.call_index(index, span)?;
        match &sig.ret {
            RetConv::Unit | RetConv::Scalar => Ok(()),
            RetConv::Flat { words } => {
                let base = self.store_result(*words, span)?;
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
            RetConv::Buffer => {
                let top = self.heap_top(span)?;
                self.op(opcode::RETURNDATASIZE);
                self.push_u64(0);
                self.load_slot(top);
                self.op(opcode::RETURNDATACOPY);
                self.load_slot(top);
                self.op(opcode::DUP1);
                self.op(opcode::RETURNDATASIZE);
                self.op(opcode::ADD);
                self.store_slot(top);
                Ok(())
            }
            RetConv::EntryFixedBytes { .. } | RetConv::EntryWide { .. } | RetConv::Bytes { .. } => {
                Err(LowerError {
                    span,
                    kind: LowerErrorKind::Internal("entry ABI result reached an internal call"),
                })
            }
        }
    }

    fn call_index(&mut self, index: usize, span: Span) -> Result<(), LowerError> {
        let index = u32::try_from(index).map_err(|_| LowerError {
            span,
            kind: LowerErrorKind::Internal("function table index exceeds u32"),
        })?;
        self.record(span);
        self.call(index);
        Ok(())
    }

    fn store_result(&mut self, words: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.alloc_words(words, span)?;
        for j in (0..words).rev() {
            self.store_slot(base + j);
        }
        Ok(base)
    }

    fn return_words(&mut self, words: u64, len: u64) {
        for j in (0..words).rev() {
            self.store_slot(j);
        }
        self.push_u64(len);
        self.push_u64(0);
        self.op(opcode::RETURN);
    }

    fn push_argument_buffer(&mut self, slots: &[u64], span: Span) -> Result<(), LowerError> {
        let block_len = |e: &mut Self, slot| {
            e.load_slot(slot);
            e.op(opcode::MLOAD);
            e.push_u64(32);
            e.op(opcode::ADD);
        };
        match slots {
            [] => {}
            [slot] => {
                self.load_slot(*slot);
                block_len(self, *slot);
            }
            slots => {
                let top = self.heap_top(span)?;
                self.load_slot(top);
                self.op(opcode::DUP1);
                for &slot in slots {
                    block_len(self, slot);
                    self.op(opcode::DUP1);
                    self.load_slot(slot);
                    self.op(DUP4);
                    self.op(opcode::MCOPY);
                    self.op(opcode::ADD);
                }
                self.op(opcode::DUP1);
                self.store_slot(top);
                self.op(DUP2);
                self.op(opcode::SWAP1);
                self.op(opcode::SUB);
            }
        }
        Ok(())
    }

    fn lower_prim(
        &mut self,
        name: &str,
        (op, mode): (u8, u8),
        args: &[Expr],
        span: Span,
    ) -> Result<(), LowerError> {
        let program = self.program();
        let u256 = Type::U(Bits::B256);
        let slots = |ty: &Type| match ty {
            Type::Struct(id) => program
                .structs
                .get(*id)
                .filter(|s| s.fields.iter().all(|(_, field)| *field == u256))
                .map(|s| s.fields.len()),
            _ => (*ty == u256).then_some(1),
        };
        let shape = |ty: &Type| match ty {
            Type::Array(elem, n) => slots(elem).map(|s| (*n, s)),
            _ => slots(ty).map(|s| (1, s)),
        };
        let layout = precompile::operands(op, mode);
        if let Some(layout) = layout.filter(|l| l.in_place) {
            return self.lower_hash_prim(name, (op, mode), layout, args, span);
        }
        let func = program.function(name);
        let mut terms = None;
        let valid = func.zip(layout).is_some_and(|(f, layout)| {
            let ret = match (&f.ret, layout.output) {
                (Type::Bool, 0) => true,
                (Type::Struct(id), n) => program.structs.get(*id).is_some_and(|s| {
                    matches!(s.fields.as_slice(), [(ok, Type::Bool), (_, out)]
                        if ok == "ok" && n > 0 && slots(out) == Some(n))
                }),
                _ => false,
            };
            let pops: Vec<_> = f.params[1.min(f.params.len())..]
                .iter()
                .chain(&f.params[..1])
                .map(|(_, ty)| shape(ty))
                .collect();
            let n = match pops.first() {
                Some(Some((n, _))) if layout.terms => *n,
                _ => 1,
            };
            terms = Some(n);
            let arrays = |i| layout.terms && i < 2;
            ret && f.params.len() == args.len()
                && (1..=precompile::MAX_TERMS).contains(&n)
                && pops.len() == layout.inputs.len()
                && pops
                    .iter()
                    .zip(layout.inputs)
                    .enumerate()
                    .all(|(i, (p, &s))| {
                        let is_array =
                            matches!(f.params[(i + 1) % f.params.len()].1, Type::Array(..));
                        *p == Some((if arrays(i) { n } else { 1 }, s)) && is_array == arrays(i)
                    })
        });
        let (Some(f), Some(layout), true, Some(terms)) = (func, layout, valid, terms) else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::PrimSignature(name.to_string()),
            });
        };
        let mut operands = Vec::with_capacity(args.len());
        for (arg, (_, ty)) in args.iter().zip(&f.params) {
            self.eval_expr(arg)?;
            let (n, s) = shape(ty).unwrap_or((1, 1));
            let slot = self.alloc_words(n * s as u64, span)?;
            self.store_value(slot, ty);
            operands.push(slot);
        }
        let output = layout.output as u64;
        let result = match output {
            0 => None,
            n => Some(self.alloc_words(1 + n, span)?),
        };
        let (descriptor, rest) = operands.split_first().expect("a descriptor");
        self.push_u64(self.byte_offset(*descriptor));
        if layout.terms {
            self.push_u64(terms);
        }
        for &slot in rest.iter().rev() {
            self.push_u64(self.byte_offset(slot));
        }
        if let Some(result) = result {
            self.push_u64(self.byte_offset(result + 1));
        }
        self.record(span);
        self.emit(Item::Xop(op, mode));
        if let Some(result) = result {
            self.store_slot(result);
            self.push_u64(self.byte_offset(result));
        }
        Ok(())
    }

    fn lower_hash_prim(
        &mut self,
        name: &str,
        (op, mode): (u8, u8),
        layout: precompile::Layout,
        args: &[Expr],
        span: Span,
    ) -> Result<(), LowerError> {
        let bits = if op == precompile::SHA256_BLOCK {
            Bits::B32
        } else {
            Bits::B64
        };
        let array = |n: usize| Type::array(Type::U(bits), n as u64);
        let valid = self.program().function(name).is_some_and(|f| {
            f.ret == array(layout.output)
                && f.params.len() == args.len()
                && args.len() == layout.inputs.len()
                && f.params
                    .iter()
                    .zip(layout.inputs)
                    .all(|((_, ty), &n)| *ty == array(n))
        });
        if !valid {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::PrimSignature(name.to_string()),
            });
        }
        let mut slots = Vec::with_capacity(args.len());
        for (arg, &n) in args.iter().zip(layout.inputs) {
            self.eval_expr(arg)?;
            let slot = self.alloc_words(n as u64, span)?;
            self.store_value(slot, &array(n));
            slots.push(slot);
        }
        for &slot in slots.iter().rev() {
            self.push_u64(self.byte_offset(slot));
        }
        self.record(span);
        self.emit(Item::Xop(op, mode));
        self.push_u64(self.byte_offset(slots[0]));
        Ok(())
    }

    fn push_array_arg_words(&mut self, len: u64, span: Span) -> Result<(), LowerError> {
        let ptr_slot = self.alloc_words(1, span)?;
        self.push_u64(self.byte_offset(ptr_slot));
        self.op(opcode::MSTORE);
        for j in 0..len {
            self.load_slot(ptr_slot);
            self.push_u64(self.byte_offset(j));
            self.op(opcode::ADD);
            self.op(opcode::MLOAD);
        }
        Ok(())
    }

    fn encode_return_value(&mut self, ret: &RetConv, span: Span) -> Result<(), LowerError> {
        match ret {
            RetConv::Unit | RetConv::Scalar => Ok(()),
            RetConv::Buffer => {
                self.op(opcode::DUP1);
                self.op(opcode::MLOAD);
                self.push_u64(32);
                self.op(opcode::ADD);
                Ok(())
            }
            RetConv::Flat { words } => {
                let ptr_slot = self.alloc_words(1, span)?;
                self.push_u64(self.byte_offset(ptr_slot));
                self.op(opcode::MSTORE);
                for j in 0..*words {
                    self.load_slot(ptr_slot);
                    self.push_u64(self.byte_offset(j));
                    self.op(opcode::ADD);
                    self.op(opcode::MLOAD);
                }
                Ok(())
            }
            RetConv::EntryWide { words } => {
                let ptr_slot = self.alloc_words(1, span)?;
                self.store_slot(ptr_slot);
                for j in (0..*words).rev() {
                    self.load_slot(ptr_slot);
                    self.push_u64(self.byte_offset(j));
                    self.op(opcode::ADD);
                    self.op(opcode::MLOAD);
                }
                Ok(())
            }
            RetConv::EntryFixedBytes { len, packed_words } => {
                let ptr_slot = self.alloc_words(1, span)?;
                self.push_u64(self.byte_offset(ptr_slot));
                self.op(opcode::MSTORE);
                let packed_base = self.alloc_words(*packed_words, span)?;
                if *len > 0 {
                    let counter = self.alloc_words(1, span)?;
                    self.pack_elements_to_bytes(ptr_slot, packed_base, *len, counter);
                }
                for j in 0..*packed_words {
                    self.push_u64(self.byte_offset(packed_base + j));
                    self.op(opcode::MLOAD);
                }
                Ok(())
            }
            RetConv::Bytes { capacity } => {
                let ptr_slot = self.alloc_words(1, span)?;
                self.push_u64(self.byte_offset(ptr_slot));
                self.op(opcode::MSTORE);
                let len_slot = self.alloc_words(1, span)?;
                self.load_slot(ptr_slot);
                self.op(opcode::MLOAD);
                self.store_slot(len_slot);
                let cap_bytes = capacity.saturating_mul(32);
                self.push_u64(cap_bytes);
                self.load_slot(len_slot);
                self.op(opcode::GT);
                let ok = self.fresh();
                self.op(opcode::ISZERO);
                self.jumpi(&ok);
                self.record(span);
                self.trap(TRAP_ENTRY_BYTES_OVERFLOW);
                self.label(&ok);
                let out_base = self.alloc_words(*capacity, span)?;
                self.load_slot(len_slot);
                self.load_slot(ptr_slot);
                self.push_u64(32);
                self.op(opcode::ADD);
                self.push_u64(self.byte_offset(out_base));
                self.op(opcode::MCOPY);
                for j in 0..*capacity {
                    self.push_u64(self.byte_offset(out_base + j));
                    self.op(opcode::MLOAD);
                }
                self.load_slot(len_slot);
                Ok(())
            }
        }
    }

    fn bounds_check_bytes_read(&mut self, span: Span) {
        self.op(opcode::DUP1);
        self.op(DUP3);
        self.op(opcode::MLOAD);
        self.op(opcode::SWAP1);
        self.op(opcode::LT);
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_INDEX_OUT_OF_BOUNDS);
        self.label(&ok);
    }

    fn push_const_scalar(
        &mut self,
        value: &ir::ConstValue,
        ty: &Type,
        span: Span,
    ) -> Result<(), LowerError> {
        match (value, ty) {
            (ir::ConstValue::Int(value, int), Type::U(_) | Type::I(_)) => {
                self.push_u256(encode_int(*int, *value));
                Ok(())
            }
            (ir::ConstValue::Bool(value), Type::Bool) => {
                self.push_u64(u64::from(*value));
                Ok(())
            }
            (ir::ConstValue::Field(value, a), Type::Field(b)) if a == b => {
                self.push_u256(VmU256(value.limbs));
                Ok(())
            }
            _ => Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("constant element does not match its type"),
            }),
        }
    }

    fn mask(&mut self, ty: &Type) {
        match ty {
            Type::U(bits) => self.mask_int(*bits),
            Type::I(bits) => self.sign_extend(*bits),
            _ => {}
        }
    }

    fn mask_int(&mut self, bits: Bits) {
        let width = bits.width();
        if width < WORD_BITS {
            self.push_u256(VmU256::MAX.shift_right(WORD_BITS - width));
            self.op(opcode::AND);
        }
    }

    fn is_scalar(&self, ty: &Type) -> bool {
        self.layout.is_scalar(ty)
    }

    fn words(&self, ty: &Type) -> Option<u64> {
        self.layout.aggregate_words(ty)
    }

    fn stride(&self, ty: &Type) -> u64 {
        self.words(ty).unwrap_or(1)
    }

    fn vector_stride(&self, ty: &Type) -> Option<u64> {
        let Type::Struct(id) = ty else {
            return None;
        };
        let (elem, _) = self.program().structs[*id].vector()?;
        Some(self.stride(elem))
    }

    fn vector_offset(&mut self, stride: u64) {
        self.push_u64(self.byte_offset(stride));
        self.op(opcode::MUL);
        self.push_u64(WORD_BYTES);
        self.op(opcode::ADD);
    }

    fn store_value(&mut self, dst: u64, ty: &Type) {
        match self.words(ty) {
            Some(words) => self.copy_words(dst, words),
            None => self.store_slot(dst),
        }
    }

    fn store_const(
        &mut self,
        value: &ir::ConstValue,
        ty: &Type,
        dst: u64,
        span: Span,
    ) -> Result<(), LowerError> {
        match (value, ty) {
            (ir::ConstValue::Array(items), Type::Array(elem, _)) => {
                let stride = self.stride(elem);
                for (i, item) in items.iter().enumerate() {
                    self.store_const(item, elem, dst + i as u64 * stride, span)?;
                }
            }
            (ir::ConstValue::Struct(_, items), Type::Struct(id)) => {
                for (field, item) in items.iter().enumerate() {
                    let Some((offset, ty)) = self.layout.field(*id, field) else {
                        return Err(unsupported(span, "constant struct"));
                    };
                    self.store_const(item, ty, dst + offset, span)?;
                }
            }
            (ir::ConstValue::Wide(wide, _) | ir::ConstValue::WideField(wide, _), _) => {
                self.store_words(&wide.value, wide.words, dst);
            }
            _ => {
                self.push_const_scalar(value, ty, span)?;
                self.store_slot(dst);
            }
        }
        Ok(())
    }

    fn field_offset(
        &mut self,
        base_ty: &Type,
        field: usize,
        span: Span,
    ) -> Result<Type, LowerError> {
        let layout = match base_ty {
            Type::Struct(id) => self.layout.field(*id, field),
            _ => None,
        };
        let Some((offset, ty)) = layout else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("field of a non-struct reached emission"),
            });
        };
        let ty = ty.clone();
        if offset > 0 {
            self.push_u64(self.byte_offset(offset));
            self.op(opcode::ADD);
        }
        Ok(ty)
    }

    fn place_address(&mut self, place: &Place, span: Span) -> Result<Slot, LowerError> {
        let internal = |what| LowerError {
            span,
            kind: LowerErrorKind::Internal(what),
        };
        match place {
            Place::Local { name } => {
                let binding = self
                    .lookup(name)
                    .ok_or_else(|| internal("assignment to an undeclared local"))?;
                if binding.at_heap_base {
                    self.push_heap_base();
                } else if binding.ty == Type::Bytes {
                    self.load_slot(binding.base);
                } else {
                    self.push_u64(self.byte_offset(binding.base));
                }
                Ok(Slot::Value(binding.ty))
            }
            Place::Field { base, field, .. } => match self.place_address(base, span)? {
                Slot::Value(base_ty) => self.field_offset(&base_ty, *field, span).map(Slot::Value),
                Slot::Byte => Err(internal("field of a byte reached emission")),
            },
            Place::Index { base, index } => {
                self.eval_word(index)?;
                let base_ty = self.place_address(base, span)?;
                self.op(opcode::SWAP1);
                match base_ty {
                    Slot::Value(Type::Array(elem, len)) => {
                        self.bounds_check_write(len, index.span());
                        self.push_u64(self.byte_offset(self.stride(&elem)));
                        self.op(opcode::MUL);
                        self.op(opcode::ADD);
                        Ok(Slot::Value((*elem).clone()))
                    }
                    Slot::Value(Type::Bytes) => {
                        self.bounds_check_bytes_read(index.span());
                        self.op(opcode::ADD);
                        self.push_u64(32);
                        self.op(opcode::ADD);
                        Ok(Slot::Byte)
                    }
                    Slot::Value(Type::Struct(id)) => {
                        let Some((elem, _)) = self.program().structs[id].vector() else {
                            return Err(internal("index of a structure reached emission"));
                        };
                        self.bounds_check_bytes_read(index.span());
                        self.vector_offset(self.stride(elem));
                        self.op(opcode::ADD);
                        Ok(Slot::Value(elem.clone()))
                    }
                    _ => Err(internal("index of a non-array place reached emission")),
                }
            }
        }
    }

    fn push_bytes_value(&mut self, value: &[u8], span: Span) -> Result<(), LowerError> {
        let len = value.len() as u64;
        let base = self.alloc_words(1 + ceil_words(len), span)?;
        self.push_u256(VmU256::from_u64(len));
        self.store_slot(base);
        for (j, word) in pack_bytes(value).enumerate() {
            self.push_u256(word);
            self.store_slot(base + 1 + j as u64);
        }
        self.push_u64(self.byte_offset(base));
        Ok(())
    }

    fn concat_bytes(&mut self, span: Span) -> Result<(), LowerError> {
        let [a, b] = [self.alloc_words(1, span)?, self.alloc_words(1, span)?];
        self.store_slot(b);
        self.store_slot(a);
        let len = |e: &mut Self, slot| {
            e.load_slot(slot);
            e.op(opcode::MLOAD);
        };
        len(self, a);
        len(self, b);
        self.op(opcode::ADD);
        self.heap_alloc(span)?;
        let out = self.alloc_words(1, span)?;
        self.store_slot(out);
        let push_out = |e: &mut Self, data: bool| {
            e.load_slot(out);
            if data {
                e.push_u64(32);
                e.op(opcode::ADD);
            }
        };
        for (slot, dst_after_a) in [(a, false), (b, true)] {
            len(self, slot);
            self.load_slot(slot);
            self.push_u64(32);
            self.op(opcode::ADD);
            push_out(self, true);
            if dst_after_a {
                len(self, a);
                self.op(opcode::ADD);
            }
            self.op(opcode::MCOPY);
        }
        push_out(self, false);
        Ok(())
    }

    fn bytes_eq(&mut self, span: Span) -> Result<(), LowerError> {
        let [a, b, i] = [
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
        ];
        self.store_slot(b);
        self.store_slot(a);
        let (head, equal, differ, end) = (self.fresh(), self.fresh(), self.fresh(), self.fresh());
        for slot in [a, b] {
            self.load_slot(slot);
            self.op(opcode::MLOAD);
        }
        self.op(opcode::EQ);
        self.op(opcode::ISZERO);
        self.jumpi(&differ);
        self.push_u64(0);
        self.store_slot(i);
        self.label(&head);
        self.load_slot(a);
        self.op(opcode::MLOAD);
        self.load_slot(i);
        self.op(opcode::LT);
        self.op(opcode::ISZERO);
        self.jumpi(&equal);
        for slot in [a, b] {
            self.load_slot(slot);
            self.load_slot(i);
            self.op(opcode::ADD);
            self.push_u64(32);
            self.op(opcode::ADD);
            self.op(opcode::MLOAD8);
        }
        self.op(opcode::EQ);
        self.op(opcode::ISZERO);
        self.jumpi(&differ);
        self.load_slot(i);
        self.push_u64(1);
        self.op(opcode::ADD);
        self.store_slot(i);
        self.jump(&head);
        self.label(&equal);
        self.push_u64(1);
        self.jump(&end);
        self.label(&differ);
        self.push_u64(0);
        self.label(&end);
        Ok(())
    }

    fn slice_bytes(&mut self, span: Span) -> Result<(), LowerError> {
        let [b, lo, hi] = [
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
        ];
        let out = self.alloc_words(1, span)?;
        self.store_slot(hi);
        self.store_slot(lo);
        self.store_slot(b);
        self.load_slot(lo);
        self.load_slot(hi);
        self.op(opcode::LT);
        self.load_slot(hi);
        self.load_slot(b);
        self.op(opcode::MLOAD);
        self.op(opcode::LT);
        self.op(opcode::OR);
        let ok = self.fresh();
        self.op(opcode::ISZERO);
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_SLICE_OUT_OF_BOUNDS);
        self.label(&ok);
        self.load_slot(lo);
        self.load_slot(hi);
        self.op(opcode::SUB);
        self.op(opcode::DUP1);
        self.heap_alloc(span)?;
        self.store_slot(out);
        self.load_slot(b);
        self.load_slot(lo);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.load_slot(out);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.op(opcode::MCOPY);
        self.load_slot(out);
        Ok(())
    }

    fn needs_heap(&self, params: &[ParamConv], body: &ir::Block) -> bool {
        params
            .iter()
            .any(|param| matches!(param, ParamConv::Buffer { .. }))
            || self.block_needs_heap(body)
    }

    fn block_needs_heap(&self, block: &ir::Block) -> bool {
        block.stmts.iter().any(|stmt| self.stmt_needs_heap(stmt))
    }

    fn stmt_needs_heap(&self, stmt: &Stmt) -> bool {
        match stmt {
            Stmt::Let { ty, value, .. } => *ty == Type::Bytes || self.heap_temps(value),
            Stmt::Assign { place, value, .. } => {
                ir::expr_type(value) == Type::Bytes
                    || self.place_temps(place)
                    || self.heap_temps(value)
            }
            Stmt::Call(value) | Stmt::Assert { cond: value, .. } => self.heap_temps(value),
            Stmt::Return { value, .. } => value.as_ref().is_some_and(|v| self.heap_temps(v)),
            Stmt::Block(block) => self.block_needs_heap(block),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.heap_temps(cond)
                    || self.block_needs_heap(then)
                    || els.as_ref().is_some_and(|els| self.stmt_needs_heap(els))
            }
            Stmt::For {
                start, end, body, ..
            } => self.heap_temps(start) || self.heap_temps(end) || self.block_needs_heap(body),
        }
    }

    fn heap_temps(&self, expr: &Expr) -> bool {
        let own = match expr {
            Expr::Binary {
                op: BinOp::Add,
                ty: Type::Bytes,
                ..
            }
            | Expr::Slice { .. } => true,
            Expr::Call { name, .. } => self
                .functions
                .get(&**name)
                .and_then(|&index| self.signatures.get(index)?.as_ref())
                .is_some_and(|sig| {
                    let buffers = sig
                        .params
                        .iter()
                        .filter(|param| matches!(param, ParamConv::Buffer { .. }))
                        .count();
                    matches!(sig.ret, RetConv::Buffer) || buffers > 1
                }),
            _ => false,
        };
        own || expr_children(expr)
            .into_iter()
            .any(|sub| self.heap_temps(sub))
    }

    fn place_temps(&self, place: &Place) -> bool {
        match place {
            Place::Local { .. } => false,
            Place::Index { base, index } => self.place_temps(base) || self.heap_temps(index),
            Place::Field { base, .. } => self.place_temps(base),
        }
    }

    fn start_heap(&mut self, margs: bool, span: Span) -> Result<(), LowerError> {
        if self.alloc_words(1, span)? != HEAP_TOP {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("heap top is not the first static slot"),
            });
        }
        self.heap = true;
        if !margs {
            self.push_heap_base();
            self.store_slot(HEAP_TOP);
        }
        Ok(())
    }

    fn push_heap_base(&mut self) {
        self.heap_base_pushes.push((self.items.len(), self.len));
        self.push_bytes(&[0]);
    }

    fn const_aggregate_addr(
        &mut self,
        const_id: usize,
        words: u64,
        span: Span,
    ) -> Result<u64, LowerError> {
        if let Some(&slot) = self.const_slots.get(&const_id) {
            return Ok(self.byte_offset(slot));
        }
        let slot = self.alloc_words(words, span)?;
        self.const_slots.insert(const_id, slot);
        Ok(self.byte_offset(slot))
    }

    fn mark_prologue_end(&mut self) {
        self.prologue_end = self.items.len();
        self.prologue_len = self.len;
    }

    fn finish_prologue(&mut self) -> Result<(), LowerError> {
        if self.field_moduli.is_empty() && self.const_slots.is_empty() {
            return Ok(());
        }
        let saved_items = std::mem::take(&mut self.items);
        let saved_len = self.len;
        self.len = 0;

        let moduli: Vec<(usize, u64)> = self
            .field_moduli
            .iter()
            .map(|(&id, &slot)| (id, slot))
            .collect();
        for (id, slot) in moduli {
            let modulus = self.program().fields[id].modulus();
            self.store_words(&modulus, 1, slot);
        }
        let consts: Vec<(usize, u64)> = self
            .const_slots
            .iter()
            .map(|(&id, &slot)| (id, slot))
            .collect();
        for (id, slot) in consts {
            let def = &self.program().consts[id];
            self.store_const(&def.value, &def.ty, slot, def.span)?;
        }

        let init_len = self.len;
        let init_items = std::mem::replace(&mut self.items, saved_items);
        let init_count = init_items.len();
        self.len = saved_len;
        if init_len == 0 {
            return Ok(());
        }

        self.items
            .splice(self.prologue_end..self.prologue_end, init_items);
        self.len += init_len;
        for (idx, pc) in &mut self.heap_base_pushes {
            if *idx >= self.prologue_end {
                *idx += init_count;
                *pc += init_len;
            }
        }
        let func = self.func_index;
        let split = self.prologue_len;
        for entry in self.state.map.iter_mut().filter(|(f, ..)| *f == func) {
            if entry.1 >= split {
                entry.1 += init_len;
            }
        }
        Ok(())
    }

    fn finish_heap(&mut self) {
        if self.heap_base_pushes.is_empty() {
            return;
        }
        let bytes = VmU256::from_u64(self.byte_offset(self.next_slot)).to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(31);
        let push = Item::Push(bytes[first..].to_vec());
        let delta = push.encoded_len() - Item::Push(vec![0]).encoded_len();
        let pushes = std::mem::take(&mut self.heap_base_pushes);
        for &(at, _) in &pushes {
            self.items[at] = Item::Push(bytes[first..].to_vec());
        }
        self.len += delta * pushes.len() as u32;
        let func = self.func_index;
        for entry in self.state.map.iter_mut().filter(|(f, ..)| *f == func) {
            let before = pushes.iter().filter(|&&(_, pc)| pc < entry.1).count();
            entry.1 += delta * before as u32;
        }
    }

    fn heap_top(&self, span: Span) -> Result<u64, LowerError> {
        match self.heap {
            true => Ok(HEAP_TOP),
            false => Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("heap use in a function without a heap"),
            }),
        }
    }

    fn mark(&mut self, temps: bool, span: Span) -> Result<Option<u64>, LowerError> {
        if !temps {
            return Ok(None);
        }
        let top = self.heap_top(span)?;
        let mark = self.alloc_words(1, span)?;
        self.load_slot(top);
        self.store_slot(mark);
        Ok(Some(mark))
    }

    fn release(&mut self, mark: Option<u64>) {
        if let Some(mark) = mark {
            self.load_slot(mark);
            self.store_slot(HEAP_TOP);
        }
    }

    fn heap_alloc(&mut self, span: Span) -> Result<(), LowerError> {
        let top = self.heap_top(span)?;
        self.load_slot(top);
        self.op(DUP2);
        self.op(DUP2);
        self.op(opcode::MSTORE);
        self.op(opcode::DUP1);
        self.op(SWAP2);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.store_slot(top);
        Ok(())
    }

    fn assign_bytes(
        &mut self,
        desc: u64,
        mark: Option<u64>,
        fresh: bool,
        span: Span,
    ) -> Result<(), LowerError> {
        let top = self.heap_top(span)?;
        let [value, len] = [self.alloc_words(1, span)?, self.alloc_words(1, span)?];
        self.op(opcode::DUP1);
        self.store_slot(value);
        self.op(opcode::MLOAD);
        self.store_slot(len);
        self.release(mark);
        let copy = self.fresh();
        self.load_slot(desc + 1);
        self.load_slot(len);
        self.op(opcode::GT);
        if fresh {
            self.load_slot(desc);
            self.op(opcode::ISZERO);
            self.op(opcode::OR);
        }
        self.op(opcode::ISZERO);
        self.jumpi(&copy);
        self.load_slot(desc + 1);
        self.load_slot(len);
        self.op(opcode::ADD);
        self.op(opcode::DUP1);
        self.store_slot(desc + 1);
        self.load_slot(top);
        self.op(opcode::DUP1);
        self.store_slot(desc);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.store_slot(top);
        self.label(&copy);
        self.load_slot(len);
        self.load_slot(value);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.load_slot(desc);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.op(opcode::MCOPY);
        self.load_slot(len);
        self.load_slot(desc);
        self.op(opcode::MSTORE);
        Ok(())
    }

    fn fresh_block(&self, value: &Expr) -> bool {
        match value {
            Expr::Declassify { value, .. } => self.fresh_block(value),
            Expr::Binary {
                op: BinOp::Add,
                ty: Type::Bytes,
                ..
            }
            | Expr::Slice { .. } => true,
            Expr::Call { name, .. } => self
                .functions
                .get(&**name)
                .and_then(|&index| self.signatures.get(index)?.as_ref())
                .is_some_and(|sig| matches!(sig.ret, RetConv::Buffer)),
            _ => false,
        }
    }

    fn append_rhs<'e>(&self, name: &str, value: &'e Expr) -> Option<&'e Expr> {
        match value {
            Expr::Binary {
                op: BinOp::Add,
                ty: Type::Bytes,
                lhs,
                rhs,
                ..
            } if matches!(&**lhs, Expr::Local { name: local, .. } if local == name)
                && !self.heap_temps(rhs) =>
            {
                Some(rhs)
            }
            _ => None,
        }
    }

    fn append_bytes(&mut self, desc: u64, rhs: &Expr, span: Span) -> Result<(), LowerError> {
        let top = self.heap_top(span)?;
        self.eval_expr(rhs)?;
        let [r, x_len, total] = [
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
        ];
        self.store_slot(r);
        self.load_slot(desc);
        self.op(opcode::MLOAD);
        self.op(opcode::DUP1);
        self.store_slot(x_len);
        self.load_slot(r);
        self.op(opcode::MLOAD);
        self.op(opcode::ADD);
        self.store_slot(total);
        let keep = self.fresh();
        self.load_slot(desc + 1);
        self.load_slot(total);
        self.op(opcode::GT);
        self.op(opcode::ISZERO);
        self.jumpi(&keep);
        self.load_slot(desc + 1);
        self.load_slot(total);
        self.op(opcode::ADD);
        self.op(opcode::DUP1);
        self.store_slot(desc + 1);
        self.load_slot(x_len);
        self.load_slot(desc);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.load_slot(top);
        self.op(opcode::DUP1);
        self.store_slot(desc);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.op(opcode::MCOPY);
        self.load_slot(top);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.store_slot(top);
        self.label(&keep);
        self.load_slot(r);
        self.op(opcode::MLOAD);
        self.load_slot(r);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.load_slot(desc);
        self.load_slot(x_len);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.op(opcode::MCOPY);
        self.load_slot(total);
        self.load_slot(desc);
        self.op(opcode::MSTORE);
        Ok(())
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn declare(&mut self, name: &str, base: u64, ty: Type) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(
                name.to_string(),
                Binding {
                    base,
                    ty,
                    at_heap_base: false,
                },
            );
        }
    }

    fn lookup(&self, name: &str) -> Option<Binding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).cloned())
    }

    fn alloc_words(&mut self, words: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.next_slot;
        let Some(next) = base.checked_add(words) else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::LayoutTooLarge { words: u64::MAX },
            });
        };
        if next > MAX_LAYOUT_WORDS {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::LayoutTooLarge { words: next },
            });
        }
        self.next_slot = next;
        Ok(base)
    }

    fn byte_offset(&self, word: u64) -> u64 {
        word * WORD_BYTES
    }

    fn copy_words(&mut self, dst_base: u64, words: u64) {
        self.push_u64(self.byte_offset(words));
        self.op(opcode::SWAP1);
        self.push_u64(self.byte_offset(dst_base));
        self.op(opcode::MCOPY);
    }

    fn trap_if_zero(&mut self, span: Span) {
        self.op(opcode::DUP1);
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_DIVISION_BY_ZERO);
        self.label(&ok);
    }

    fn trap_if_overflow(&mut self, span: Span) {
        let trap = self.fresh();
        self.jumpi(&trap);
        self.overflow_traps.push((trap, span));
    }

    fn trap_if_high(&mut self, width: u32, span: Span) {
        self.op(opcode::DUP1);
        self.push_u64(width.into());
        self.op(opcode::SHR);
        self.trap_if_overflow(span);
    }

    fn checked_arith(&mut self, op: BinOp, width: u32, span: Span) {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        match (op, width) {
            (BinOp::Add, WORD_BITS) => {
                ops(self, &[DUP2, opcode::ADD, opcode::SWAP1, DUP2, opcode::LT]);
                self.trap_if_overflow(span);
            }
            (BinOp::Sub, WORD_BITS) => {
                ops(self, &[DUP2, DUP2, opcode::GT]);
                self.trap_if_overflow(span);
                ops(self, &[opcode::SWAP1, opcode::SUB]);
            }
            (BinOp::Mul, WORD_BITS) => {
                ops(self, &[DUP2, DUP2, opcode::MUL]);
                self.push_u256(VmU256::MAX);
                self.push_u64(0);
                ops(self, &[DUP3, opcode::ADDMOD]);
                self.push_u256(VmU256::MAX);
                ops(self, &[opcode::DUP1 + 3, opcode::DUP1 + 5, opcode::MULMOD]);
                ops(self, &[opcode::EQ, opcode::ISZERO]);
                self.trap_if_overflow(span);
                ops(self, &[SWAP2, opcode::POP, opcode::POP]);
            }
            (BinOp::Sub, _) => {
                ops(self, &[opcode::SWAP1, opcode::SUB]);
                self.trap_if_high(width, span);
            }
            _ => {
                self.op(if op == BinOp::Add {
                    opcode::ADD
                } else {
                    opcode::MUL
                });
                self.trap_if_high(width, span);
            }
        }
    }

    fn int_builtin(&mut self, f: ir::IntFn, ty: &Type, span: Span) -> Result<(), LowerError> {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        let id = match ty {
            Type::Struct(id) => Some(*id),
            _ => None,
        };
        let v_ty = match id {
            Some(id) => self.layout.field(id, 1).map(|(_, t)| t.clone()),
            None => Some(ty.clone()),
        };
        let Some(Type::U(bits)) = v_ty else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("integer built-in on a non-integer type"),
            });
        };
        self.overflowing_arith(f.op, bits);
        match (id, f.op) {
            (Some(id), _) => {
                let base = self.alloc_words(self.words(ty).unwrap_or(0), span)?;
                let slots = [0, 1].map(|i| self.layout.field(id, i).map(|(o, _)| o));
                let [Some(ok), Some(v)] = slots else {
                    return Err(unsupported(span, "`Checked` struct"));
                };
                self.store_value(base + ok, &Type::Bool);
                self.store_value(base + v, &Type::U(bits));
                self.push_u64(self.byte_offset(base));
            }
            (None, BinOp::Sub) => {
                self.push_u64(0);
                ops(self, &[opcode::SUB, opcode::AND]);
            }
            (None, _) => {
                self.push_u64(1);
                ops(self, &[opcode::SWAP1, opcode::SUB, opcode::OR]);
                self.mask_int(bits);
            }
        }
        Ok(())
    }

    fn overflowing_arith(&mut self, op: BinOp, bits: Bits) {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        let width = bits.width();
        match (op, width) {
            (BinOp::Add, WORD_BITS) => {
                ops(self, &[DUP2, opcode::ADD, opcode::SWAP1, DUP2, opcode::LT]);
                self.op(opcode::ISZERO);
            }
            (BinOp::Sub, WORD_BITS) => {
                ops(self, &[DUP2, DUP2, opcode::GT, opcode::ISZERO]);
                ops(self, &[SWAP2, opcode::SUB, opcode::SWAP1]);
            }
            (BinOp::Mul, WORD_BITS) => {
                ops(self, &[DUP2, DUP2, opcode::MUL]);
                self.push_u256(VmU256::MAX);
                self.push_u64(0);
                ops(self, &[DUP3, opcode::ADDMOD]);
                self.push_u256(VmU256::MAX);
                ops(self, &[opcode::DUP1 + 3, opcode::DUP1 + 5, opcode::MULMOD]);
                ops(self, &[opcode::EQ, SWAP2, opcode::POP, SWAP2, opcode::POP]);
            }
            _ => {
                match op {
                    BinOp::Add => self.op(opcode::ADD),
                    BinOp::Sub => ops(self, &[opcode::SWAP1, opcode::SUB]),
                    _ => self.op(opcode::MUL),
                }
                self.op(opcode::DUP1);
                self.push_u64(width.into());
                ops(self, &[opcode::SHR, opcode::ISZERO, opcode::SWAP1]);
                self.mask_int(bits);
                self.op(opcode::SWAP1);
            }
        }
    }

    fn emit_overflow_traps(&mut self) {
        for (label, span) in std::mem::take(&mut self.overflow_traps) {
            self.label(&label);
            self.record(span);
            self.trap(TRAP_ARITHMETIC_OVERFLOW);
        }
    }

    fn bounds_check_read(&mut self, len: u64, span: Span) {
        self.op(opcode::SWAP1);
        self.op(DUP2);
        self.push_u64(len);
        self.op(opcode::SWAP1);
        self.op(opcode::LT);
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_INDEX_OUT_OF_BOUNDS);
        self.label(&ok);
        self.op(opcode::SWAP1);
    }

    fn bounds_check_write(&mut self, len: u64, span: Span) {
        self.op(opcode::DUP1);
        self.push_u64(len);
        self.op(opcode::SWAP1);
        self.op(opcode::LT);
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_INDEX_OUT_OF_BOUNDS);
        self.label(&ok);
    }

    fn load_slot(&mut self, base: u64) {
        self.push_u64(self.byte_offset(base));
        self.op(opcode::MLOAD);
    }

    fn store_slot(&mut self, base: u64) {
        self.push_u64(self.byte_offset(base));
        self.op(opcode::MSTORE);
    }

    fn record(&mut self, span: Span) {
        if !runtime::is_runtime(&self.func_name) {
            self.state.map.push((self.func_index, self.len, span));
        }
    }

    fn fresh(&mut self) -> String {
        let label = format!(".L{}_{}", self.func_index, self.next_label);
        self.next_label += 1;
        label
    }

    fn op(&mut self, op: u8) {
        self.emit(Item::Op(op));
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        assert!(!bytes.is_empty() && bytes.len() <= 32);
        self.emit(Item::Push(bytes.to_vec()));
    }

    fn push_u256(&mut self, value: VmU256) {
        if value.is_zero() {
            self.op(opcode::PUSH0);
            return;
        }
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap();
        self.push_bytes(&bytes[first..]);
    }

    fn push_u64(&mut self, value: u64) {
        self.push_u256(VmU256::from_u64(value));
    }

    fn label(&mut self, name: &str) {
        self.emit(Item::Label(name.to_string()));
    }

    fn jump(&mut self, label: &str) {
        self.emit(Item::Jump(label.to_string()));
    }

    fn jumpi(&mut self, label: &str) {
        self.emit(Item::JumpI(label.to_string()));
    }

    fn call(&mut self, index: u32) {
        self.emit(Item::Call(index));
    }

    fn trap(&mut self, reason: u8) {
        self.emit(Item::Trap(reason));
    }

    fn emit(&mut self, item: Item) {
        self.len += item.encoded_len();
        self.items.push(item);
    }
}

fn assigns_local(block: &ir::Block, name: &str) -> bool {
    fn stmt(s: &Stmt, name: &str) -> bool {
        match s {
            Stmt::Assign {
                place: Place::Local { name: local },
                ..
            } => local == name,
            Stmt::Block(block) | Stmt::For { body: block, .. } => assigns_local(block, name),
            Stmt::If { then, els, .. } => {
                assigns_local(then, name) || els.as_ref().is_some_and(|els| stmt(els, name))
            }
            _ => false,
        }
    }
    block.stmts.iter().any(|s| stmt(s, name))
}

fn unsupported(span: Span, what: &'static str) -> LowerError {
    LowerError {
        span,
        kind: LowerErrorKind::UnsupportedExpression(what),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_lang::preview;

    #[test]
    fn internal_signature_word_limit_boundary() {
        let source = r"
fn max_ok(a: [u8; 65535]) -> [u8; 65535] { return a; }
fn over_param(a: [u8; 65536]) -> u8 { return 0u8; }
fn over_ret(a: u8) -> [u8; 65536] { return [0u8; 65536]; }
fn entry() -> u8 { return 0u8; }
";
        let loaded = preview::check("main.mb", |_| Some(source.to_string()));
        let program = loaded.checked.expect("the source checks").program;
        let words = struct_words(&program);
        let layout = Layout::of(&program, &words);
        let func = |name: &str| {
            program
                .funcs
                .iter()
                .find(|func| func.name == name)
                .expect("test function")
        };
        let ok = FunctionSig::internal(func("max_ok"), layout).expect("u16::MAX words fit");
        assert_eq!(ok.nargs, u16::MAX);
        assert_eq!(ok.nrets, u16::MAX);

        let param_error = FunctionSig::internal(func("over_param"), layout)
            .expect_err("65536 parameter words fail");
        assert!(matches!(
            param_error.kind,
            LowerErrorKind::FunctionWordsTooLarge {
                what: "parameter list",
                words: 65536
            }
        ));

        let ret_error =
            FunctionSig::internal(func("over_ret"), layout).expect_err("65536 result words fail");
        assert!(matches!(
            ret_error.kind,
            LowerErrorKind::FunctionWordsTooLarge {
                what: "result",
                words: 65536
            }
        ));
    }
}
