//! Bytecode emission for the supported scalar and local-array slice.
//!
//! Locals live in per-frame linear memory at compiler-assigned 32-byte slots;
//! the operand stack carries one word per expression result. A scalar local
//! occupies one slot; an array local occupies `N` consecutive slots with one
//! word per element, and an array-valued expression leaves its base byte
//! address (a compiler-assigned offset) on the stack. Structured control flow
//! is lowered with `JUMPI` and static `JUMPDEST` labels inside the function
//! region, and every path is height-balanced so the VM verifier can prove it.
//! At `vm-isa-2`, `bytes` values live in a per-frame heap after the static
//! layout and cross calls through the `MARGS`/`MRETS` buffers (README,
//! "`bytes` at `vm-isa-2`").

use std::collections::HashMap;

use milkybar_lang::TARGET_ISA;
use milkybar_lang::ir::{self, BinOp, Expr, Place, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, StructDef, Type};
use milkybar_vm::opcode;
use milkybar_vm::precompile;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{FuncMeta, Isa, asm};

use crate::abi::{
    self, ArgLayout, EntryParamPlan, EntryPlan, EntryResultPlan, EntryShape, ceil_words,
};
use crate::contract::Precompiles;
use crate::error::{LowerError, LowerErrorKind};
use crate::{
    LoweredFunction, LoweredSet, RejectTag, SourcePos, TRAP_ARITHMETIC_OVERFLOW,
    TRAP_DIVISION_BY_ZERO, TRAP_ENTRY_BYTES_OVERFLOW, TRAP_INDEX_OUT_OF_BOUNDS,
    TRAP_MISSING_RETURN, TRAP_SLICE_OUT_OF_BOUNDS,
};
use crate::{aggregate_words, field_layout, is_scalar};

mod field;

/// The opcode module names only the endpoints of the `DUP` and `SWAP` ranges.
const DUP2: u8 = opcode::DUP1 + 1;
const DUP3: u8 = opcode::DUP1 + 2;
const SWAP2: u8 = opcode::SWAP1 + 1;
const DUP4: u8 = opcode::DUP1 + 3;

/// `vm-isa-2`: the static slot holding a function's heap top, when it has a heap.
const HEAP_TOP: u64 = 0;

#[derive(Clone, Debug)]
pub(crate) enum RetConv {
    Unit,
    Scalar,
    /// A scalar array or flat struct, as its words.
    Flat {
        words: u64,
    },
    EntryFixedBytes {
        len: u64,
        packed_words: u64,
    },
    Bytes {
        capacity: u64,
    },
    /// `vm-isa-2`: a `bytes` result in the `MRETS` buffer, as its length word
    /// and data.
    Buffer,
}

impl RetConv {
    fn nrets(&self) -> u64 {
        match self {
            RetConv::Unit | RetConv::Buffer => 0,
            RetConv::Scalar => 1,
            RetConv::Flat { words } => *words,
            RetConv::EntryFixedBytes { packed_words, .. } => *packed_words,
            RetConv::Bytes { capacity } => capacity.saturating_add(1),
        }
    }

    fn entry_ret(result: &EntryResultPlan) -> RetConv {
        match result {
            EntryResultPlan::Unit => RetConv::Unit,
            EntryResultPlan::Scalar { .. } => RetConv::Scalar,
            EntryResultPlan::FixedBytes {
                len, packed_words, ..
            }
            | EntryResultPlan::ByteStruct {
                len, packed_words, ..
            } => RetConv::EntryFixedBytes {
                len: *len,
                packed_words: *packed_words,
            },
            EntryResultPlan::Bytes { capacity_words, .. } => RetConv::Bytes {
                capacity: *capacity_words,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum ParamConv {
    Scalar {
        name: String,
        ty: Type,
    },
    Flat {
        name: String,
        ty: Type,
        words: u64,
    },
    Bytes {
        name: String,
        ty: Type,
        capacity: u64,
    },
    /// `vm-isa-2`: a `bytes` argument in the `MARGS` buffer, which holds each
    /// such argument as its length word and data, in parameter order.
    Buffer {
        name: String,
        ty: Type,
    },
}

impl ParamConv {
    fn words(&self) -> u64 {
        match self {
            ParamConv::Buffer { .. } => 0,
            ParamConv::Scalar { .. } => 1,
            ParamConv::Flat { words, .. } => *words,
            ParamConv::Bytes { capacity, .. } => capacity.saturating_add(1),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct FunctionSig {
    pub params: Vec<ParamConv>,
    pub nargs: u16,
    pub ret: RetConv,
    pub nrets: u16,
    /// `FuncMeta::MARGS` and `FuncMeta::MRETS`, set for `bytes` parameters and results at isa 2.
    pub fflags: u8,
}

impl FunctionSig {
    fn internal(
        func: &ir::FuncDef,
        structs: &[StructDef],
        bytes_capacity: u64,
        isa: Isa,
    ) -> Result<FunctionSig, LowerError> {
        let mut params = Vec::with_capacity(func.params.len());
        let mut nargs: u64 = 0;
        for (name, ty) in &func.params {
            let conv = if is_scalar(ty) {
                ParamConv::Scalar {
                    name: name.clone(),
                    ty: ty.clone(),
                }
            } else if let Some(words) = aggregate_words(ty, structs) {
                ParamConv::Flat {
                    name: name.clone(),
                    ty: ty.clone(),
                    words,
                }
            } else if *ty == Type::Bytes && isa == Isa::V2 {
                ParamConv::Buffer {
                    name: name.clone(),
                    ty: ty.clone(),
                }
            } else if *ty == Type::Bytes {
                ParamConv::Bytes {
                    name: name.clone(),
                    ty: ty.clone(),
                    capacity: bytes_capacity,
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
        let ret = if func.ret.is_unit() {
            RetConv::Unit
        } else if is_scalar(&func.ret) {
            RetConv::Scalar
        } else if let Some(words) = aggregate_words(&func.ret, structs) {
            RetConv::Flat { words }
        } else if func.ret == Type::Bytes && isa == Isa::V2 {
            RetConv::Buffer
        } else if func.ret == Type::Bytes {
            RetConv::Bytes {
                capacity: bytes_capacity,
            }
        } else {
            return Err(LowerError {
                span: func.span,
                kind: LowerErrorKind::Internal("unsupported return type reached planning"),
            });
        };
        let nrets = ret.nrets();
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
        Ok(FunctionSig {
            params,
            nargs: nargs as u16,
            ret,
            nrets: nrets as u16,
            fflags: (u8::from(margs) * FuncMeta::MARGS) | (u8::from(mrets) * FuncMeta::MRETS),
        })
    }
}

/// The program-wide `bytes` capacity `K` in words: the largest entry capacity,
/// literal, or declared floor, and, when the reachable code concatenates,
/// every literal byte weighted by its enclosing constant loop trip counts, so
/// values built from literals (`m = m + b"a"` in a loop) fit. Anything longer
/// traps at the concatenation.
fn internal_bytes_capacity(
    program: &ir::Program,
    entry_index: usize,
    plan: &EntryPlan,
    shape: &EntryShape,
) -> u64 {
    let entry = plan.params.iter().filter_map(|param| match param.layout {
        ArgLayout::Bytes { message_words } => Some(message_words),
        _ => None,
    });
    let result = match plan.result {
        EntryResultPlan::Bytes { capacity_words, .. } => Some(capacity_words),
        _ => None,
    };
    let literals = LiteralScan {
        program,
        memo: HashMap::new(),
    }
    .function(&program.funcs[entry_index].name);
    let grown = if literals.concat { literals.total } else { 0 };
    entry
        .chain(result)
        .chain([
            shape.bytes_capacity_words(),
            ceil_words(literals.longest),
            ceil_words(grown),
        ])
        .max()
        .unwrap_or(0)
}

/// `bytes` literal and constant sizes reachable from a function.
#[derive(Clone, Copy, Default)]
struct Literals {
    longest: u64,
    /// Literal bytes, each weighted by the trip counts of the constant-bound
    /// loops around it and around every call site on the way to it.
    total: u64,
    /// Whether any `bytes` concatenation is reachable.
    concat: bool,
}

/// Summarizes each function once; the front end rejects recursion, so the
/// call graph is a DAG and a callee's total is scaled at each call site.
struct LiteralScan<'p> {
    program: &'p ir::Program,
    memo: HashMap<&'p str, Literals>,
}

impl<'p> LiteralScan<'p> {
    fn function(&mut self, name: &'p str) -> Literals {
        if let Some(summary) = self.memo.get(name) {
            return *summary;
        }
        let mut acc = Literals::default();
        if let Some(func) = self.program.function(name) {
            self.block(&func.body, 1, &mut acc);
        }
        self.memo.insert(name, acc);
        acc
    }

    fn add(acc: &mut Literals, found: Literals, scale: u64) {
        acc.longest = acc.longest.max(found.longest);
        acc.total = acc.total.saturating_add(found.total.saturating_mul(scale));
        acc.concat |= found.concat;
    }

    fn literal(acc: &mut Literals, len: usize, scale: u64) {
        let len = len as u64;
        Self::add(
            acc,
            Literals {
                longest: len,
                total: len,
                concat: false,
            },
            scale,
        );
    }

    fn block(&mut self, block: &'p ir::Block, scale: u64, acc: &mut Literals) {
        for stmt in &block.stmts {
            self.stmt(stmt, scale, acc);
        }
    }

    fn stmt(&mut self, stmt: &'p Stmt, scale: u64, acc: &mut Literals) {
        match stmt {
            Stmt::Let { value, .. } | Stmt::Call(value) | Stmt::Assert { cond: value, .. } => {
                self.expr(value, scale, acc)
            }
            Stmt::Return { value, .. } => {
                if let Some(value) = value {
                    self.expr(value, scale, acc);
                }
            }
            Stmt::Assign { place, value, .. } => {
                self.place(place, scale, acc);
                self.expr(value, scale, acc);
            }
            Stmt::Block(block) => self.block(block, scale, acc),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.expr(cond, scale, acc);
                self.block(then, scale, acc);
                if let Some(els) = els {
                    self.stmt(els, scale, acc);
                }
            }
            Stmt::For {
                start, end, body, ..
            } => {
                self.expr(start, scale, acc);
                self.expr(end, scale, acc);
                let trips = match (start, end) {
                    (Expr::Int { value: a, .. }, Expr::Int { value: b, .. }) => b
                        .to_u64()
                        .zip(a.to_u64())
                        .map_or(1, |(b, a)| b.saturating_sub(a)),
                    _ => 1,
                };
                self.block(body, scale.saturating_mul(trips.max(1)), acc);
            }
        }
    }

    fn place(&mut self, place: &'p Place, scale: u64, acc: &mut Literals) {
        match place {
            Place::Local { .. } => {}
            Place::Index { base, index } => {
                self.place(base, scale, acc);
                self.expr(index, scale, acc);
            }
            Place::Field { base, .. } => self.place(base, scale, acc),
        }
    }

    fn expr(&mut self, expr: &'p Expr, scale: u64, acc: &mut Literals) {
        let subs: Vec<&'p Expr> = match expr {
            Expr::Bytes { value, .. } => return Self::literal(acc, value.len(), scale),
            Expr::Const { name, .. } => {
                if let Some(ir::ConstValue::Bytes(value)) =
                    self.program.const_by_name(name).map(|def| &def.value)
                {
                    Self::literal(acc, value.len(), scale);
                }
                return;
            }
            Expr::Int { .. } | Expr::Bool { .. } | Expr::Unit { .. } | Expr::Local { .. } => return,
            Expr::Unary { operand: e, .. }
            | Expr::Field { base: e, .. }
            | Expr::Len { target: e, .. }
            | Expr::Cast { value: e, .. }
            | Expr::Declassify { value: e, .. }
            | Expr::ArrayRepeat { element: e, .. } => vec![e],
            Expr::Binary {
                op, lhs, rhs, ty, ..
            } => {
                acc.concat |= *op == BinOp::Add && *ty == Type::Bytes;
                vec![lhs, rhs]
            }
            Expr::Call { name, args, .. } => {
                let callee = self.function(name);
                Self::add(acc, callee, scale);
                args.iter().collect()
            }
            Expr::Builtin { args, .. } => args.iter().collect(),
            Expr::ArrayLit { elements, .. } => elements.iter().collect(),
            Expr::Index { base, index, .. } => vec![base, index],
            Expr::StructLit { fields, .. } => fields.iter().map(|(_, _, e)| e).collect(),
            Expr::Slice { target, lo, hi, .. } => vec![target, lo, hi],
        };
        for sub in subs {
            self.expr(sub, scale, acc);
        }
    }
}

struct LowerContext<'a> {
    program: &'a ir::Program,
    functions: &'a HashMap<String, usize>,
    signatures: &'a [Option<FunctionSig>],
    bytes_capacity: u64,
    isa: Isa,
    prims: Precompiles,
}

/// Lowers `entries`, each with its entry ABI shape, into one artifact: the
/// union of their call graphs followed by one synthetic wrapper per entry, in
/// order. `reachable` is that union, sorted.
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
    // Per entry: source index, VM index of the source function, and ABI plan.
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
    // `vm-isa-2` passes `bytes` through buffers and a per-frame heap, so it has no `K`.
    let isa = crate::target_isa(profile);
    let bytes_capacity = match isa {
        Isa::V1 => targets
            .iter()
            .zip(entries)
            .map(|((source, _, plan), (_, shape))| {
                internal_bytes_capacity(program, *source, plan, shape)
            })
            .max()
            .unwrap_or(0),
        Isa::V2 => 0,
    };
    let entry_plan = |source_index: usize| {
        targets
            .iter()
            .find(|(source, ..)| *source == source_index)
            .map(|(.., plan)| plan)
    };
    let mut signatures: Vec<Option<FunctionSig>> = Vec::with_capacity(reachable.len());
    for &source_index in reachable {
        signatures.push(match entry_plan(source_index) {
            Some(_) => None,
            None => Some(
                FunctionSig::internal(
                    &program.funcs[source_index],
                    &program.structs,
                    bytes_capacity,
                    isa,
                )
                .map_err(|error| vec![error])?,
            ),
        });
    }

    let ctx = LowerContext {
        program,
        functions: &name_to_vm,
        signatures: &signatures,
        bytes_capacity,
        isa,
        prims,
    };
    let mut state = EmitState {
        next_tag: 1,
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
                RetConv::entry_ret(&plan.result).nrets() as u16,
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

    let mut assembler = asm::Program::with_isa(ctx.isa);
    for (items, func) in emitted.iter().zip(&functions) {
        let fflags = signatures
            .get(func.vm_index)
            .and_then(Option::as_ref)
            .map_or(0, |sig| sig.fflags);
        replay(items, assembler.func(func.nargs, func.nrets).flags(fflags));
    }
    let top_entry = (entries.len() == 1).then_some(reachable.len());
    let artifact = assembler.build(profile, top_entry).map_err(|reason| {
        vec![LowerError {
            span: Span::new(0, 0),
            kind: LowerErrorKind::Verification(reason),
        }]
    })?;
    let declared: Vec<u32> = artifact
        .funcs()
        .iter()
        .map(|func| func.declared_max_stack)
        .collect();
    let bytes = assembler.assemble_with_declared(&declared);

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
        entries: manifests,
        bytes_capacity,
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
        ctx.bytes_capacity,
        &func.name,
        func_index,
        state,
    );
    emitter.ret = sig.ret;
    emitter.isa = ctx.isa;
    emitter.prims = ctx.prims;
    if emitter.needs_heap(&sig.params, &func.body) {
        emitter.start_heap(sig.fflags & FuncMeta::MARGS != 0, func.span)?;
    }
    emitter.function_prologue(&sig.params, &func.body, func.span)?;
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
        ctx.bytes_capacity,
        &func.name,
        func_index,
        state,
    );
    emitter.ret = RetConv::entry_ret(&plan.result);
    emitter.isa = ctx.isa;
    emitter.prims = ctx.prims;
    if emitter.needs_heap(&[], &func.body) {
        emitter.start_heap(false, func.span)?;
    }
    emitter.entry_prologue(&plan.params, func.span)?;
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
        ctx.bytes_capacity,
        "<entry>",
        wrapper_index,
        state,
    );
    let call_index = u32::try_from(entry_index).map_err(|_| LowerError {
        span: entry.span,
        kind: LowerErrorKind::Internal("function table index exceeds u32"),
    })?;
    emitter.isa = ctx.isa;
    emitter.record(entry.span);
    emitter.call_reraising(call_index);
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
        } => {
            for j in (0..*packed_words).rev() {
                emitter.push_u64(j * 32);
                emitter.op(opcode::MSTORE);
            }
            emitter.push_u64(*len);
            emitter.push_u64(0);
            emitter.op(opcode::RETURN);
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
            Item::Op(_) | Item::Label(_) => 1,
            Item::Push(bytes) => 1 + bytes.len() as u32,
            Item::Jump(_) | Item::JumpI(_) | Item::Call(_) => 5,
            Item::Trap(_) => 2,
            Item::Xop(..) => 3,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Falls,
    Diverges,
}

struct EmitState {
    next_tag: u64,
    tags: Vec<RejectTag>,
    map: Vec<(usize, u32, Span)>,
}

/// What an assignment writes at an address left by `place_address`.
enum Slot {
    /// A value of this type: one word, or an aggregate's words.
    Value(Type),
    /// One byte of a `bytes` value.
    Byte,
}

#[derive(Clone)]
struct Binding {
    base: u64,
    ty: Type,
    /// `vm-isa-2`: a `bytes` parameter that is never reassigned and whose
    /// block is the first in the heap, at the heap base. It has no
    /// descriptor; a read pushes the heap base.
    at_heap_base: bool,
}

struct FuncEmitter<'a> {
    program: Option<&'a ir::Program>,
    functions: &'a HashMap<String, usize>,
    signatures: &'a [Option<FunctionSig>],
    bytes_capacity: u64,
    func_name: String,
    func_index: usize,
    items: Vec<Item>,
    len: u32,
    next_label: u32,
    scopes: Vec<HashMap<String, Binding>>,
    next_slot: u64,
    epilogue: String,
    returns: u32,
    /// `assert`s lowered so far: the last `vm-isa-2` rejection tag.
    asserts: u64,
    ret: RetConv,
    isa: Isa,
    prims: Precompiles,
    /// The out-of-line `TRAP_ARITHMETIC_OVERFLOW` blocks, emitted after the body.
    overflow_traps: Vec<(String, Span)>,
    /// `vm-isa-2`: whether the function has a heap, whose top lives in
    /// static slot [`HEAP_TOP`].
    heap: bool,
    /// The item index and pc of each `PUSH` of the heap base `32 * S`,
    /// patched once the static layout `S` is final.
    heap_base_pushes: Vec<(usize, u32)>,
    /// `for` bodies around the statement being lowered.
    loops: u32,
    state: &'a mut EmitState,
}

impl<'a> FuncEmitter<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        program: &'a ir::Program,
        functions: &'a HashMap<String, usize>,
        signatures: &'a [Option<FunctionSig>],
        bytes_capacity: u64,
        func_name: &str,
        func_index: usize,
        state: &'a mut EmitState,
    ) -> Self {
        let mut emitter = Self::new_without_program(
            functions,
            signatures,
            bytes_capacity,
            func_name,
            func_index,
            state,
        );
        emitter.program = Some(program);
        emitter
    }

    fn new_without_program(
        functions: &'a HashMap<String, usize>,
        signatures: &'a [Option<FunctionSig>],
        bytes_capacity: u64,
        func_name: &str,
        func_index: usize,
        state: &'a mut EmitState,
    ) -> Self {
        Self {
            program: None,
            functions,
            signatures,
            bytes_capacity,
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
            isa: Isa::V1,
            prims: Precompiles::default(),
            overflow_traps: Vec::new(),
            heap: false,
            heap_base_pushes: Vec::new(),
            loops: 0,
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
            Bytes { header: u64, capacity: u64 },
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
                ParamConv::Bytes { name, ty, capacity } => {
                    let header = self.alloc_words(capacity.saturating_add(1), span)?;
                    self.declare(name, header, ty.clone());
                    stores.push(Store::Bytes {
                        header,
                        capacity: *capacity,
                    });
                }
                ParamConv::Buffer { name, ty } => {
                    // The first block sits at the heap base; unless the
                    // parameter is reassigned, it needs no descriptor.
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
                Store::Bytes { header, capacity } => {
                    self.push_u64(self.byte_offset(*header));
                    self.op(opcode::MSTORE);
                    for j in (0..*capacity).rev() {
                        self.push_u64(self.byte_offset(*header + 1 + j));
                        self.op(opcode::MSTORE);
                    }
                }
            }
        }
        if !buffers.is_empty() {
            // The argument buffer holds each `bytes` argument as a block, its
            // length word then its data. Copy it to the heap base and point
            // each descriptor at its block, with the block's length as `cap`.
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
            Fixed {
                packed_base: u64,
                elem_base: u64,
                len: u64,
                counter: u64,
            },
            Bytes {
                header: u64,
                capacity: u64,
                /// `vm-isa-2`: the local's descriptor, pointing at `header`.
                desc: Option<u64>,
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
                    let desc = match self.isa {
                        Isa::V1 => None,
                        Isa::V2 => Some(self.alloc_words(2, span)?),
                    };
                    let header = self.alloc_words(capacity.saturating_add(1), span)?;
                    self.declare(&param.name, desc.unwrap_or(header), param.ty.clone());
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
                    if let Some(desc) = *desc {
                        self.push_u64(self.byte_offset(*header));
                        self.store_slot(desc);
                        self.push_u64(capacity.saturating_mul(32));
                        self.store_slot(desc + 1);
                    }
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
                if *ty == Type::Bytes
                    && self.isa == Isa::V2
                    && self.loops == 0
                    && self.fresh_block(value)
                {
                    // Outside a loop a `let` runs at most once per frame, so it
                    // keeps the fresh heap block its value was built in.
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
                if *ty == Type::Bytes && self.isa == Isa::V2 {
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
                } else if is_scalar(ty) {
                    self.eval_expr(value)?;
                    let base = self.alloc_words(1, *span)?;
                    self.declare(name, base, ty.clone());
                    self.store_slot(base);
                } else if *ty == Type::Bytes {
                    self.eval_expr(value)?;
                    let base = self.alloc_words(1 + self.bytes_capacity, *span)?;
                    self.declare(name, base, ty.clone());
                    self.copy_bytes_value_into(base, *span)?;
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
                    if self.isa == Isa::V2 {
                        return self
                            .assign_bytes(base, mark, false, *span)
                            .map(|()| Flow::Falls);
                    }
                    self.copy_bytes_value_into(base, *span)?;
                    return Ok(Flow::Falls);
                }
                self.eval_expr(value)?;
                let Slot::Value(ty) = self.place_address(place, *span)? else {
                    self.op(opcode::MSTORE8);
                    self.release(mark);
                    return Ok(Flow::Falls);
                };
                match self.words(&ty) {
                    // `[src, dst]` → `MCOPY(dst, src, len)`.
                    Some(words) => {
                        self.push_u64(words * 32);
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
            Stmt::Assert { cond, span } => {
                let mark = self.mark(self.heap_temps(cond), *span)?;
                self.eval_expr(cond)?;
                self.release(mark);
                let after = self.fresh();
                self.jumpi(&after);
                // The only normal-rejection path: REVERT with a tag, never
                // TRAP. In `vm-isa-1` the tag is unique in the artifact; in
                // `vm-isa-2` it is the assert's ordinal in this function, and
                // the VM reports the function as the revert's origin. The tag
                // is written to memory offset 0; REVERT terminates the frame
                // before anything reads it.
                let (tag, scope) = match self.isa {
                    Isa::V1 => {
                        let tag = self.state.next_tag;
                        self.state.next_tag += 1;
                        (tag, None)
                    }
                    Isa::V2 => {
                        self.asserts += 1;
                        (self.asserts, Some(self.func_index))
                    }
                };
                self.state.tags.push(RejectTag {
                    tag,
                    function: self.func_name.clone(),
                    scope,
                    span: *span,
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
        // Exit when `counter >= bound`: `LT` computes `counter < bound`.
        self.load_slot(bound);
        self.load_slot(counter);
        self.op(opcode::LT);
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
            self.mask(ty);
            self.store_slot(counter);
            self.jump(&head);
        }
        self.label(&done);
        Ok(Flow::Falls)
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<(), LowerError> {
        match expr {
            // The identity: no bytecode, so annotated and unannotated programs lower alike.
            Expr::Declassify { value, .. } => self.eval_expr(value),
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
                builtin,
                args,
                span,
                ..
            } => self.lower_builtin(*builtin, args, *span),
            // A field literal is canonical (L0425).
            Expr::Int {
                value,
                ty: Type::Field(_),
                ..
            } => {
                self.push_u256(VmU256(value.limbs));
                Ok(())
            }
            Expr::Int { value, ty, span } => {
                let Type::U(bits) = ty else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("non-integer literal in the IR"),
                    });
                };
                self.push_u256(VmU256(value.truncate(bits.width()).limbs));
                Ok(())
            }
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
                } else if binding.ty == Type::Bytes && self.isa == Isa::V2 {
                    self.load_slot(binding.base);
                } else if binding.ty == Type::Bytes || self.words(&binding.ty).is_some() {
                    self.push_u64(self.byte_offset(binding.base));
                } else if is_scalar(&binding.ty) {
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
                let Some(def) = self.program().const_by_name(name) else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::UnknownConstant(name.clone()),
                    });
                };
                // A constant aggregate or `bytes` value is materialized on read,
                // so a mutable copy never aliases the constant.
                if let ir::ConstValue::Bytes(value) = &def.value {
                    return self.push_bytes_value(value, *span);
                }
                match self.words(ty) {
                    None => self.push_const_scalar(&def.value, ty, *span),
                    Some(words) => {
                        let base = self.alloc_words(words, *span)?;
                        self.store_const(&def.value, ty, base, *span)?;
                        self.push_u64(self.byte_offset(base));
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
                        return Err(LowerError {
                            span: expr.span(),
                            kind: LowerErrorKind::Internal("field negation in the IR"),
                        });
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
                self.eval_expr(value)?;
                let Type::U(to) = ty else {
                    return Err(LowerError {
                        span: *span,
                        kind: LowerErrorKind::Internal("non-integer cast target in the IR"),
                    });
                };
                let from = ir::expr_type(value).int_bits().unwrap_or(256);
                // A `bool` is already the word 0 or 1, which every width holds. A narrowing cast
                // traps unless the bounds prove the value fits; then it is free.
                if ir::expr_type(value) == Type::Bool {
                } else if from <= to.width() {
                    self.mask(ty);
                } else if !bound.fits {
                    self.trap_if_high(to.width(), *span);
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
                if is_scalar(&ty) {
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
                    self.eval_expr(index)?;
                    self.bounds_check_read(*len, *span);
                    self.push_u64(32 * self.stride(elem));
                    self.op(opcode::MUL);
                    self.op(opcode::ADD);
                    if is_scalar(ty) {
                        self.op(opcode::MLOAD);
                    }
                    Ok(())
                } else if base_ty == Type::Bytes {
                    if !is_scalar(ty) {
                        return Err(LowerError {
                            span: *span,
                            kind: LowerErrorKind::Internal("index result is not a scalar"),
                        });
                    }
                    self.eval_expr(base)?;
                    self.eval_expr(index)?;
                    self.bounds_check_bytes_read(*span);
                    self.push_u64(32);
                    self.op(opcode::ADD);
                    self.op(opcode::ADD);
                    self.op(opcode::MLOAD8);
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
                for e in [target, lo, hi] {
                    self.eval_expr(e)?;
                }
                self.slice_bytes(*span)
            }
            Expr::StructLit {
                id, fields, span, ..
            } => {
                let words = self.words(&Type::Struct(*id));
                let base = self.alloc_words(words.unwrap_or(0), *span)?;
                // Fields are evaluated in source order into their declared slots.
                for (field, _, value) in fields {
                    let structs = &self.program().structs;
                    let Some((offset, ty)) = field_layout(structs, *id, *field) else {
                        return Err(unsupported(*span, "struct literal"));
                    };
                    self.eval_expr(value)?;
                    self.store_value(base + offset, ty);
                }
                self.push_u64(self.byte_offset(base));
                Ok(())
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
                let base = self.alloc_words(len * stride, *span)?;
                for (i, element) in elements.iter().enumerate() {
                    self.eval_expr(element)?;
                    self.store_value(base + i as u64 * stride, elem_ty);
                }
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
            Expr::ArrayRepeat {
                element,
                count,
                elem_ty,
                span,
            } => {
                let stride = self.stride(elem_ty);
                let base = self.alloc_words(count * stride, *span)?;
                self.eval_expr(element)?;
                if *count == 0 {
                    self.op(opcode::POP);
                } else {
                    self.store_value(base, elem_ty);
                }
                if *count > 1 {
                    // `[e; N]` evaluates `e` once; copy element 0 into 1..N with a
                    // runtime loop so the emitted code does not grow with N.
                    let counter = self.alloc_words(1, *span)?;
                    self.push_u64(1);
                    self.store_slot(counter);
                    let head = self.fresh();
                    let done = self.fresh();
                    self.label(&head);
                    // Exit when `counter >= count`.
                    self.load_slot(counter);
                    self.push_u64(*count);
                    self.op(opcode::SWAP1);
                    self.op(opcode::LT);
                    self.op(opcode::ISZERO);
                    self.jumpi(&done);
                    self.push_u64(32 * stride);
                    self.push_u64(self.byte_offset(base));
                    self.load_slot(counter);
                    self.push_u64(32 * stride);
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
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
        }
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
                // `[a, b, acc]`: AND the equality of each word pair into `acc`.
                self.push_u64(1);
                for j in 0..words {
                    for _ in 0..2 {
                        self.op(DUP3);
                        self.push_u64(32 * j);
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
                // The VM pops the top word as its first operand for arithmetic
                // and comparisons, so the non-commutative cases swap the
                // evaluated stack; shifts take the amount on top.
                self.eval_expr(lhs)?;
                self.eval_expr(rhs)?;
                if matches!(op, BinOp::Div | BinOp::Rem)
                    && ir::const_int(&self.program().consts, rhs).is_none_or(|k| k.is_zero())
                {
                    self.trap_if_zero(span);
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
            self.push_u64(self.isa.version().into());
            return Ok(());
        }
        if let Some(prim) = self.prims.op(name) {
            return self.lower_prim(name, prim, args, span);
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
        // A lone `bytes` argument that comes last stays on the stack.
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
                ParamConv::Bytes { capacity, .. } => {
                    self.eval_expr(arg)?;
                    self.push_bytes_arg_words(*capacity, arg.span())?;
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
        let index = u32::try_from(index).map_err(|_| LowerError {
            span,
            kind: LowerErrorKind::Internal("function table index exceeds u32"),
        })?;
        self.record(span);
        self.call_reraising(index);
        match &sig.ret {
            RetConv::Unit | RetConv::Scalar => Ok(()),
            RetConv::Flat { words } => {
                let base = self.alloc_words(*words, span)?;
                for j in (0..*words).rev() {
                    self.push_u64(self.byte_offset(base + j));
                    self.op(opcode::MSTORE);
                }
                self.push_u64(self.byte_offset(base));
                Ok(())
            }
            RetConv::Bytes { capacity } => {
                let header = self.alloc_words(capacity.saturating_add(1), span)?;
                self.push_u64(self.byte_offset(header));
                self.op(opcode::MSTORE);
                for j in (0..*capacity).rev() {
                    self.push_u64(self.byte_offset(header + 1 + j));
                    self.op(opcode::MSTORE);
                }
                self.push_u64(self.byte_offset(header));
                Ok(())
            }
            RetConv::Buffer => {
                // Copy the result block to the heap top: a temporary.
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
            RetConv::EntryFixedBytes { .. } => Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("entry ABI result reached an internal call"),
            }),
        }
    }

    /// `vm-isa-2`: pushes a `MARGS` call's `(offset, len)` for the `bytes`
    /// arguments whose addresses are in `slots`. One argument is passed as
    /// its own block, its length word then its data. Several are packed, in
    /// order, into a heap temporary of such blocks.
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
                // `[start, cur]`, with `MCOPY(dst = cur, src, len)` per block.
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

    /// A `prim_*` call on `vm-isa-2`: each operand copied to its own slots in
    /// source order, then `XOP` on their addresses with the output written
    /// after the result's `ok` word, which takes the status. `EC_EQ` and
    /// `EC_ON_CURVE` have no output: the status is the `bool` they return.
    fn lower_prim(
        &mut self,
        name: &str,
        (op, mode): (u8, u8),
        args: &[Expr],
        span: Span,
    ) -> Result<(), LowerError> {
        let program = self.program();
        let u256 = Type::U(Bits::B256);
        // Slots of a `u256` or of a struct of `u256` fields.
        let slots = |ty: &Type| match ty {
            Type::Struct(id) => program
                .structs
                .get(*id)
                .filter(|s| s.fields.iter().all(|(_, field)| *field == u256))
                .map(|s| s.fields.len()),
            _ => (*ty == u256).then_some(1),
        };
        // (elements, slots per element): one element, or an array of them.
        let shape = |ty: &Type| match ty {
            Type::Array(elem, n) => slots(elem).map(|s| (*n, s)),
            _ => slots(ty).map(|s| (1, s)),
        };
        let layout = precompile::operands(op, mode);
        if let Some(layout) = layout.filter(|l| l.in_place) {
            return self.lower_hash_prim(name, (op, mode), layout, args, span);
        }
        let func = program.function(name);
        // A multi-term op's term count: its arrays' common length, 1 to 256.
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
            // The VM pops the operands, then the descriptor.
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
        // `XOP` pops `dst`, the operands in order (a multi-term op's count
        // after its arrays), then the descriptor.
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

    /// A hash prim on `vm-isa-2`: `XOP` on copies of its state and block, then
    /// the state's copy, which the op updates in place, is the result. The
    /// prim takes and returns arrays of `u32` (`SHA256_BLOCK`) or `u64`
    /// words, one slot each.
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
        let array = |n: usize| Type::Array(Box::new(Type::U(bits)), n as u64);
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
        // `XOP` pops the state, then the block.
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
            self.push_u64(32 * j);
            self.op(opcode::ADD);
            self.op(opcode::MLOAD);
        }
        Ok(())
    }

    /// `vm-isa-1`: a `bytes` argument as `K` data words and its length.
    fn push_bytes_arg_words(&mut self, capacity: u64, span: Span) -> Result<(), LowerError> {
        let ptr_slot = self.alloc_words(1, span)?;
        self.push_u64(self.byte_offset(ptr_slot));
        self.op(opcode::MSTORE);
        let temp_base = self.alloc_words(capacity, span)?;
        let cap_bytes = capacity.saturating_mul(32);
        self.push_u64(cap_bytes);
        self.load_slot(ptr_slot);
        self.op(opcode::MLOAD);
        self.op(opcode::GT);
        let ok = self.fresh();
        self.op(opcode::ISZERO);
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_ENTRY_BYTES_OVERFLOW);
        self.label(&ok);
        if capacity > 0 {
            self.load_slot(ptr_slot);
            self.op(opcode::MLOAD);
            self.load_slot(ptr_slot);
            self.push_u64(32);
            self.op(opcode::ADD);
            self.push_u64(self.byte_offset(temp_base));
            self.op(opcode::MCOPY);
        }
        for j in 0..capacity {
            self.push_u64(self.byte_offset(temp_base + j));
            self.op(opcode::MLOAD);
        }
        self.load_slot(ptr_slot);
        self.op(opcode::MLOAD);
        Ok(())
    }

    /// `vm-isa-1`: copies a `bytes` value into the `1 + K`-word slot at `dst_base`.
    fn copy_bytes_value_into(&mut self, dst_base: u64, span: Span) -> Result<(), LowerError> {
        let ptr_slot = self.alloc_words(1, span)?;
        let len_slot = self.alloc_words(1, span)?;
        self.push_u64(self.byte_offset(ptr_slot));
        self.op(opcode::MSTORE);
        self.load_slot(ptr_slot);
        self.op(opcode::MLOAD);
        self.store_slot(len_slot);
        let cap_bytes = self.bytes_capacity.saturating_mul(32);
        self.push_u64(cap_bytes);
        self.load_slot(len_slot);
        self.op(opcode::GT);
        let ok = self.fresh();
        self.op(opcode::ISZERO);
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_ENTRY_BYTES_OVERFLOW);
        self.label(&ok);
        self.load_slot(len_slot);
        self.load_slot(ptr_slot);
        self.push_u64(32);
        self.op(opcode::ADD);
        self.push_u64(self.byte_offset(dst_base + 1));
        self.op(opcode::MCOPY);
        self.load_slot(len_slot);
        self.store_slot(dst_base);
        Ok(())
    }

    /// `CALL index`. In `vm-isa-1` a callee's `REVERT` returns status 0, so
    /// the caller re-raises its rejection bytes unchanged; in `vm-isa-2` the
    /// `REVERT` already ended the execution and there is no status word.
    fn call_reraising(&mut self, index: u32) {
        self.call(index);
        if self.isa == Isa::V1 {
            let ok = self.fresh();
            self.jumpi(&ok);
            self.revert_with_returndata();
            self.label(&ok);
        }
    }

    fn revert_with_returndata(&mut self) {
        // Re-raise the callee's rejection bytes unchanged; a sticky trap never
        // reaches this path.
        self.op(opcode::RETURNDATASIZE);
        self.push_u64(0);
        self.push_u64(0);
        self.op(opcode::RETURNDATACOPY);
        self.op(opcode::RETURNDATASIZE);
        self.push_u64(0);
        self.op(opcode::REVERT);
    }

    fn encode_return_value(&mut self, ret: &RetConv, span: Span) -> Result<(), LowerError> {
        match ret {
            RetConv::Unit | RetConv::Scalar => Ok(()),
            // `RET` copies `mem[ptr, ptr + 32 + len)`: the length word and the data.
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
                    self.push_u64(32 * j);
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
            (ir::ConstValue::Int(value, _), Type::U(bits)) => {
                self.push_u256(VmU256(value.truncate(bits.width()).limbs));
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
        if let Type::U(bits) = ty {
            let width = bits.width();
            if width < 256 {
                self.push_u256(VmU256::MAX.shift_right(256 - width));
                self.op(opcode::AND);
            }
        }
    }

    fn words(&self, ty: &Type) -> Option<u64> {
        aggregate_words(ty, &self.program().structs)
    }

    /// Words of one array element of type `ty`.
    fn stride(&self, ty: &Type) -> u64 {
        self.words(ty).unwrap_or(1)
    }

    /// Stores the value on top of the stack, a scalar or an aggregate's
    /// address, into the slot at word `dst`.
    fn store_value(&mut self, dst: u64, ty: &Type) {
        match self.words(ty) {
            Some(words) => self.copy_words(dst, words),
            None => self.store_slot(dst),
        }
    }

    /// Writes a folded constant of flat-layout type `ty` into the slot at word `dst`.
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
            (ir::ConstValue::Struct(items), Type::Struct(id)) => {
                for (field, item) in items.iter().enumerate() {
                    let Some((offset, ty)) = field_layout(&self.program().structs, *id, field)
                    else {
                        return Err(unsupported(span, "constant struct"));
                    };
                    self.store_const(item, ty, dst + offset, span)?;
                }
            }
            _ => {
                self.push_const_scalar(value, ty, span)?;
                self.store_slot(dst);
            }
        }
        Ok(())
    }

    /// Adds field `field`'s byte offset to the struct address on top of the
    /// stack and returns the field's type.
    fn field_offset(
        &mut self,
        base_ty: &Type,
        field: usize,
        span: Span,
    ) -> Result<Type, LowerError> {
        let layout = match base_ty {
            Type::Struct(id) => field_layout(&self.program().structs, *id, field),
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

    /// Leaves the byte address of `place` on the stack and returns what lives
    /// there. Index expressions are evaluated outermost first and
    /// bounds-checked innermost first, like the interpreter's `assign_place`.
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
                } else if binding.ty == Type::Bytes && self.isa == Isa::V2 {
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
                self.eval_expr(index)?;
                let base_ty = self.place_address(base, span)?;
                self.op(opcode::SWAP1);
                match base_ty {
                    Slot::Value(Type::Array(elem, len)) => {
                        self.bounds_check_write(len, index.span());
                        self.push_u64(32 * self.stride(&elem));
                        self.op(opcode::MUL);
                        self.op(opcode::ADD);
                        Ok(Slot::Value(*elem))
                    }
                    Slot::Value(Type::Bytes) => {
                        self.bounds_check_bytes_read(index.span());
                        self.op(opcode::ADD);
                        self.push_u64(32);
                        self.op(opcode::ADD);
                        Ok(Slot::Byte)
                    }
                    _ => Err(internal("index of a non-array place reached emission")),
                }
            }
        }
    }

    /// Writes `value` into a fresh `bytes` slot of its own length and leaves
    /// the slot's address.
    fn push_bytes_value(&mut self, value: &[u8], span: Span) -> Result<(), LowerError> {
        let len = value.len() as u64;
        let base = self.alloc_words(1 + ceil_words(len), span)?;
        self.push_u256(VmU256::from_u64(len));
        self.store_slot(base);
        for (j, chunk) in value.chunks(32).enumerate() {
            let mut buf = [0u8; 32];
            buf[..chunk.len()].copy_from_slice(chunk);
            self.push_u256(VmU256::from_be_slice(&buf));
            self.store_slot(base + 1 + j as u64);
        }
        self.push_u64(self.byte_offset(base));
        Ok(())
    }

    /// `[a, b]` → the address of a fresh `bytes` slot holding `a ‖ b`. In
    /// `vm-isa-1` it traps at `span` when the result exceeds the capacity `K`.
    /// In `vm-isa-2` the result is a heap temporary and has no capacity:
    /// it grows until the profile's memory limit.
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
        // `Err`: the static block of `vm-isa-1`; `Ok`: the slot holding the heap block's address.
        let out = match self.isa {
            Isa::V1 => {
                let out = self.alloc_words(1 + self.bytes_capacity, span)?;
                self.trap_unless_fits_capacity(span);
                self.store_slot(out);
                Err(out)
            }
            Isa::V2 => {
                self.heap_alloc(span)?;
                let out = self.alloc_words(1, span)?;
                self.store_slot(out);
                Ok(out)
            }
        };
        let push_out = |e: &mut Self, data: bool| match out {
            Err(out) => e.push_u64(e.byte_offset(out + u64::from(data))),
            Ok(slot) => {
                e.load_slot(slot);
                if data {
                    e.push_u64(32);
                    e.op(opcode::ADD);
                }
            }
        };
        // `MCOPY` takes `dst` on top, `src` next and `len` third.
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

    /// `vm-isa-1`: keeps the length on top of the stack, trapping at `span`
    /// when it exceeds `32 * K` bytes.
    fn trap_unless_fits_capacity(&mut self, span: Span) {
        self.op(opcode::DUP1);
        self.push_u64(self.bytes_capacity.saturating_mul(32));
        self.op(opcode::SWAP1);
        self.op(opcode::GT);
        let ok = self.fresh();
        self.op(opcode::ISZERO);
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_ENTRY_BYTES_OVERFLOW);
        self.label(&ok);
    }

    /// `[a, b]` → `a == b` for two `bytes` values: equal lengths, then equal
    /// bytes, compared one at a time.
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
        // Done when `i >= len(a)`.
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

    /// `[b, lo, hi]` → the address of a fresh `bytes` slot holding `b[lo..hi]`,
    /// trapping at `span` unless `lo <= hi <= len(b)`.
    fn slice_bytes(&mut self, span: Span) -> Result<(), LowerError> {
        let [b, lo, hi] = [
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
            self.alloc_words(1, span)?,
        ];
        // `Err`: the static block of `vm-isa-1`; `Ok`: the slot holding the heap block's address.
        let out = match self.isa {
            Isa::V1 => Err(self.alloc_words(1 + self.bytes_capacity, span)?),
            Isa::V2 => Ok(self.alloc_words(1, span)?),
        };
        self.store_slot(hi);
        self.store_slot(lo);
        self.store_slot(b);
        // Out of bounds when `hi < lo` or `len(b) < hi`.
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
        // `MCOPY(dst = out + 32, src = b + 32 + lo, len = hi - lo)`.
        self.load_slot(lo);
        self.load_slot(hi);
        self.op(opcode::SUB);
        self.op(opcode::DUP1);
        match out {
            Err(out) => self.store_slot(out),
            Ok(slot) => {
                self.heap_alloc(span)?;
                self.store_slot(slot);
            }
        }
        self.load_slot(b);
        self.load_slot(lo);
        self.op(opcode::ADD);
        self.push_u64(32);
        self.op(opcode::ADD);
        match out {
            Err(out) => self.push_u64(self.byte_offset(out + 1)),
            Ok(slot) => {
                self.load_slot(slot);
                self.push_u64(32);
                self.op(opcode::ADD);
            }
        }
        self.op(opcode::MCOPY);
        match out {
            Err(out) => self.push_u64(self.byte_offset(out)),
            Ok(slot) => self.load_slot(slot),
        }
        Ok(())
    }

    /// `vm-isa-2`: whether the function needs a heap: it takes a `bytes`
    /// buffer, stores a `bytes` local or evaluates an expression that
    /// allocates heap temporaries.
    fn needs_heap(&self, params: &[ParamConv], body: &ir::Block) -> bool {
        self.isa == Isa::V2
            && (params
                .iter()
                .any(|param| matches!(param, ParamConv::Buffer { .. }))
                || self.block_needs_heap(body))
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

    /// `vm-isa-2`: whether evaluating `expr` allocates heap temporaries: a
    /// concatenation, a slice, a `bytes` call result or a packed argument
    /// buffer.
    fn heap_temps(&self, expr: &Expr) -> bool {
        if self.isa != Isa::V2 {
            return false;
        }
        let own = match expr {
            Expr::Binary {
                op: BinOp::Add,
                ty: Type::Bytes,
                ..
            }
            | Expr::Slice { .. } => true,
            Expr::Call { name, .. } => self
                .functions
                .get(name.as_str())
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

    /// `vm-isa-2`: reserves the heap-top slot, word 0. Unless the prologue
    /// sets it from the argument buffer (`margs`), it starts at the heap base.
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

    /// Pushes the heap base `32 * S`, the end of the static layout, which
    /// [`Self::finish_heap`] writes once `S` is final.
    fn push_heap_base(&mut self) {
        self.heap_base_pushes.push((self.items.len(), self.len));
        self.push_bytes(&[0]);
    }

    /// Writes the final heap base into each of its `PUSH`es and moves every
    /// later source-map entry of this function by the change in length.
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

    /// The heap-top slot, or an internal error when the function has no heap.
    fn heap_top(&self, span: Span) -> Result<u64, LowerError> {
        match self.heap {
            true => Ok(HEAP_TOP),
            false => Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("heap use in a function without a heap"),
            }),
        }
    }

    /// `vm-isa-2`: saves the heap top before a statement whose expressions
    /// (`temps`) allocate heap temporaries; [`Self::release`] frees them.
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

    /// `vm-isa-2`: `[len]` → `[ptr]`, a fresh heap block with `len` in its
    /// first word and room for `len` bytes after it.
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

    /// `vm-isa-2`: stores the `bytes` value whose address is on top of the
    /// stack into the local whose descriptor `(ptr, cap)` is at word `desc`.
    /// The heap top first drops back to `mark`, which frees the statement's
    /// temporaries. The value is copied into the local's block when it fits,
    /// else into a new block at the heap top of capacity `len + cap`, more
    /// than double the old, so a value grown in a loop uses linear memory.
    /// A `let` (`fresh`) also allocates while the descriptor has no block.
    /// The copy is a `MCOPY`, which allows the new block to overlap the
    /// temporary it copies from.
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
        // Copy in place unless `len > cap` (or, for a `let`, `ptr == 0`).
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
        // `MCOPY(dst = ptr + 32, src = value + 32, len)`, then the length word.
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

    /// `vm-isa-2`: whether `value` leaves a heap block of its own, which no
    /// other value refers to: a concatenation, a slice or a `bytes` call result.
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
                .get(name.as_str())
                .and_then(|&index| self.signatures.get(index)?.as_ref())
                .is_some_and(|sig| matches!(sig.ret, RetConv::Buffer)),
            _ => false,
        }
    }

    /// `vm-isa-2`: `rhs` when `value` is `name + rhs`, an append to the
    /// `bytes` local `name` itself, and `rhs` allocates no heap temporary.
    fn append_rhs<'e>(&self, name: &str, value: &'e Expr) -> Option<&'e Expr> {
        match value {
            Expr::Binary {
                op: BinOp::Add,
                ty: Type::Bytes,
                lhs,
                rhs,
                ..
            } if self.isa == Isa::V2
                && matches!(&**lhs, Expr::Local { name: local, .. } if local == name)
                && !self.heap_temps(rhs) =>
            {
                Some(rhs)
            }
            _ => None,
        }
    }

    /// `vm-isa-2`: `x = x + rhs` for the local with descriptor `desc`. The
    /// data of `rhs` is appended in place when `len(x) + len(rhs) <= cap`.
    /// Otherwise `x` first moves to a new block at the heap top of capacity
    /// `len + cap`, more than double the old, so a value grown in a loop uses
    /// linear memory. `rhs` allocates nothing, so it never lies above the
    /// heap top.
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
        // `cap = total + cap`; `MCOPY(dst = top + 32, src = ptr + 32, len(x))`.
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
        // `MCOPY(dst = ptr + 32 + len(x), src = rhs + 32, len(rhs))`, then the length word.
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

    /// Reserve `words` consecutive words of the frame layout and return the
    /// base word index. Array literals, repeats and locals all reserve their
    /// own region, so a whole-array copy never aliases its source.
    fn alloc_words(&mut self, words: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.next_slot;
        let Some(next) = base.checked_add(words) else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::LayoutTooLarge { words: u64::MAX },
            });
        };
        if next > crate::MAX_LAYOUT_WORDS {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::LayoutTooLarge { words: next },
            });
        }
        self.next_slot = next;
        Ok(base)
    }

    /// Byte address of a reserved word. `alloc_words` keeps every index
    /// inside `MAX_LAYOUT_WORDS`, so the multiply cannot overflow.
    fn byte_offset(&self, word: u64) -> u64 {
        word * 32
    }

    /// Copy `words` words into `dst_base` from the address on top of the
    /// stack, consuming that address. `MCOPY` takes `dst` on top, `src`
    /// next and `len` third, so the length is pushed first.
    fn copy_words(&mut self, dst_base: u64, words: u64) {
        self.push_u64(words * 32);
        self.op(opcode::SWAP1);
        self.push_u64(self.byte_offset(dst_base));
        self.op(opcode::MCOPY);
    }

    /// Trap `TRAP_DIVISION_BY_ZERO` at `span` when the top word is zero.
    fn trap_if_zero(&mut self, span: Span) {
        self.op(opcode::DUP1);
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_DIVISION_BY_ZERO);
        self.label(&ok);
    }

    /// Jump to an out-of-line `TRAP_ARITHMETIC_OVERFLOW` at `span` when the top word is nonzero.
    fn trap_if_overflow(&mut self, span: Span) {
        let trap = self.fresh();
        self.jumpi(&trap);
        self.overflow_traps.push((trap, span));
    }

    /// Trap at `span` unless the top word, which stays, fits `width` bits.
    fn trap_if_high(&mut self, width: u32, span: Span) {
        self.op(opcode::DUP1);
        self.push_u64(width.into());
        self.op(opcode::SHR);
        self.trap_if_overflow(span);
    }

    /// `[a, b]` to `[a op b]` for a checked `+ - *` on `width`-bit operands, trapping at `span`
    /// on overflow (WS16 §1 lists the sequences and their gas).
    fn checked_arith(&mut self, op: BinOp, width: u32, span: Span) {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        match (op, width) {
            (BinOp::Add, 256) => {
                ops(self, &[DUP2, opcode::ADD, opcode::SWAP1, DUP2, opcode::LT]);
                self.trap_if_overflow(span);
            }
            (BinOp::Sub, 256) => {
                ops(self, &[DUP2, DUP2, opcode::GT]);
                self.trap_if_overflow(span);
                ops(self, &[opcode::SWAP1, opcode::SUB]);
            }
            (BinOp::Mul, 256) => {
                // `[a, b, lo]`: the product overflows iff `a * b mod (2^256 - 1)` differs from
                // `lo mod (2^256 - 1)`, which is exact since the high word is below `2^256 - 1`.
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

    /// `[a, b]` to `checked_*` or `saturating_*` of them, with no branch: `ty` is `Checked<uN>`,
    /// whose address is left, or `uN`.
    fn int_builtin(&mut self, f: ir::IntFn, ty: &Type, span: Span) -> Result<(), LowerError> {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        let id = match ty {
            Type::Struct(id) => Some(*id),
            _ => None,
        };
        let structs = &self.program().structs;
        let v_ty = match id {
            Some(id) => field_layout(structs, id, 1).map(|(_, t)| t.clone()),
            None => Some(ty.clone()),
        };
        let Some(v_ty @ Type::U(_)) = v_ty else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::Internal("integer built-in on a non-integer type"),
            });
        };
        self.overflowing_arith(f.op, &v_ty);
        // `[v, ok]`, with `v` masked to `N` bits and `ok` 0 or 1.
        match (id, f.op) {
            (Some(id), _) => {
                let base = self.alloc_words(self.words(ty).unwrap_or(0), span)?;
                let structs = &self.program().structs;
                let slots = [0, 1].map(|i| field_layout(structs, id, i).map(|(o, _)| o));
                let [Some(ok), Some(v)] = slots else {
                    return Err(unsupported(span, "`Checked` struct"));
                };
                self.store_value(base + ok, &Type::Bool);
                self.store_value(base + v, &v_ty);
                self.push_u64(self.byte_offset(base));
            }
            // `v & (0 - ok)`: 0 on underflow.
            (None, BinOp::Sub) => {
                self.push_u64(0);
                ops(self, &[opcode::SUB, opcode::AND]);
            }
            // `v | (ok - 1)`, masked: `2^N - 1` on overflow.
            (None, _) => {
                self.push_u64(1);
                ops(self, &[opcode::SWAP1, opcode::SUB, opcode::OR]);
                self.mask(&v_ty);
            }
        }
        Ok(())
    }

    /// `[a, b]` to `[v, ok]` for `+ - *` on operands of integer type `ty`, without a branch: `v`
    /// is the result mod `2^N` and `ok` is 1 iff it is exact. The flags are those of
    /// [`Self::checked_arith`].
    fn overflowing_arith(&mut self, op: BinOp, ty: &Type) {
        let ops = |e: &mut Self, ops: &[u8]| ops.iter().for_each(|&o| e.op(o));
        let width = ty.int_bits().unwrap_or(256);
        match (op, width) {
            // `[s, s < a]`.
            (BinOp::Add, 256) => {
                ops(self, &[DUP2, opcode::ADD, opcode::SWAP1, DUP2, opcode::LT]);
                self.op(opcode::ISZERO);
            }
            // `[a, b, !(b > a)]`, then `a - b` under the flag.
            (BinOp::Sub, 256) => {
                ops(self, &[DUP2, DUP2, opcode::GT, opcode::ISZERO]);
                ops(self, &[SWAP2, opcode::SUB, opcode::SWAP1]);
            }
            // `[a, b, lo, lo mod (2^256 - 1) == a * b mod (2^256 - 1)]`.
            (BinOp::Mul, 256) => {
                ops(self, &[DUP2, DUP2, opcode::MUL]);
                self.push_u256(VmU256::MAX);
                self.push_u64(0);
                ops(self, &[DUP3, opcode::ADDMOD]);
                self.push_u256(VmU256::MAX);
                ops(self, &[opcode::DUP1 + 3, opcode::DUP1 + 5, opcode::MULMOD]);
                ops(self, &[opcode::EQ, SWAP2, opcode::POP, SWAP2, opcode::POP]);
            }
            // Below 256 bits the word holds the exact sum or product, and a borrow sets its top
            // bits, so the result is exact iff no bit at `width` or above is set.
            _ => {
                match op {
                    BinOp::Add => self.op(opcode::ADD),
                    BinOp::Sub => ops(self, &[opcode::SWAP1, opcode::SUB]),
                    _ => self.op(opcode::MUL),
                }
                self.op(opcode::DUP1);
                self.push_u64(width.into());
                ops(self, &[opcode::SHR, opcode::ISZERO, opcode::SWAP1]);
                self.mask(ty);
                self.op(opcode::SWAP1);
            }
        }
    }

    /// The blocks [`Self::trap_if_overflow`] jumps to, each recorded against its operator.
    fn emit_overflow_traps(&mut self) {
        for (label, span) in std::mem::take(&mut self.overflow_traps) {
            self.label(&label);
            self.record(span);
            self.trap(TRAP_ARITHMETIC_OVERFLOW);
        }
    }

    /// Check `index < len` for a read. The stack holds `[base, index]` and
    /// keeps both on the success path; out of bounds jumps to a sticky
    /// `TRAP` recorded against `span`.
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

    /// Check `index < len` for a write. The stack holds `[value, index]` and
    /// keeps both on the success path.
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
        self.state.map.push((self.func_index, self.len, span));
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

/// Whether `block` assigns to a local named `name`, in any scope.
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

/// The direct subexpressions of `expr`.
fn expr_children(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Int { .. }
        | Expr::Bool { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Bytes { .. }
        | Expr::Const { .. } => Vec::new(),
        Expr::Unary { operand: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Declassify { value: e, .. }
        | Expr::ArrayRepeat { element: e, .. } => vec![e],
        Expr::Binary { lhs, rhs, .. } => vec![lhs, rhs],
        Expr::Index { base, index, .. } => vec![base, index],
        Expr::Slice { target, lo, hi, .. } => vec![target, lo, hi],
        Expr::Call { args, .. } | Expr::Builtin { args, .. } => args.iter().collect(),
        Expr::ArrayLit { elements, .. } => elements.iter().collect(),
        Expr::StructLit { fields, .. } => fields.iter().map(|(_, _, e)| e).collect(),
    }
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
    use milkybar_lang::compile;

    #[test]
    fn internal_signature_word_limit_boundary() {
        let source = r#"
fn max_ok(a: [u8; 65535]) -> [u8; 65535] { return a; }
fn over_param(a: [u8; 65536]) -> u8 { return 0u8; }
fn over_ret(a: u8) -> [u8; 65536] { return [0u8; 65536]; }
fn entry() -> u8 { return 0u8; }
"#;
        let program = compile(source).expect("boundary functions compile");
        let func = |name: &str| {
            program
                .funcs
                .iter()
                .find(|func| func.name == name)
                .expect("test function")
        };
        let ok =
            FunctionSig::internal(func("max_ok"), &[], 0, Isa::V1).expect("u16::MAX words fit");
        assert_eq!(ok.nargs, u16::MAX);
        assert_eq!(ok.nrets, u16::MAX);

        let param_error = FunctionSig::internal(func("over_param"), &[], 0, Isa::V1)
            .expect_err("65536 parameter words fail");
        assert!(matches!(
            param_error.kind,
            LowerErrorKind::FunctionWordsTooLarge {
                what: "parameter list",
                words: 65536
            }
        ));

        let ret_error = FunctionSig::internal(func("over_ret"), &[], 0, Isa::V1)
            .expect_err("65536 result words fail");
        assert!(matches!(
            ret_error.kind,
            LowerErrorKind::FunctionWordsTooLarge {
                what: "result",
                words: 65536
            }
        ));
    }
}
