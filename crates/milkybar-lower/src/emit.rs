//! Bytecode emission. Locals live in compiler-assigned 32-byte frame slots;
//! an array or `bytes` value on the stack is its base byte address. Every
//! control-flow path is height-balanced so the verifier can prove it.

use std::collections::HashMap;

use milkybar_lang::ir::{self, BinOp, ConstValue, Expr, Place, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, Type};
use milkybar_lang::u256::U256 as LangU256;
use milkybar_vm::asm::{self, FuncAsm};
use milkybar_vm::opcode::*;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256 as VmU256;

use crate::abi::{self, EntryPlan, EntryShape, ResultLayout, ceil_words};
use crate::error::{LowerError, LowerErrorKind};
use crate::sig::{Conv, FunctionSig, Param, bytes_capacity};
use crate::{
    Lowered, LoweredFunction, MAX_LAYOUT_WORDS, RejectTag, SourcePos, TRAP_ENTRY_BYTES_OVERFLOW,
    TRAP_INDEX_OUT_OF_BOUNDS, TRAP_MISSING_RETURN, is_scalar, scalar_array_words,
};

const DUP2: u8 = DUP1 + 1;
const DUP3: u8 = DUP1 + 2;

struct Ctx<'a> {
    program: &'a ir::Program,
    functions: HashMap<String, usize>,
    sigs: Vec<FunctionSig>,
    /// VM index of the source entry, which no source function may call.
    entry: usize,
    bytes_capacity: u64,
}

#[derive(Default)]
struct EmitState {
    tags: Vec<RejectTag>,
    map: Vec<(usize, u32, Span)>,
}

pub(crate) fn lower(
    program: &ir::Program,
    entry: &str,
    profile: &Profile,
    reachable: &[usize],
    shape: &EntryShape,
) -> Result<Lowered, Vec<LowerError>> {
    let internal = |message| vec![LowerError::internal(Span::new(0, 0), message)];
    let functions: HashMap<String, usize> = reachable
        .iter()
        .enumerate()
        .map(|(vm, &src)| (program.funcs[src].name.clone(), vm))
        .collect();
    let Some(&source_entry) = functions.get(entry) else {
        return Err(internal("validated entry is missing from the VM table"));
    };
    let Some(entry_src) = program.funcs.iter().position(|f| f.name == entry) else {
        return Err(internal("validated entry is missing from the IR program"));
    };
    let entry_func = &program.funcs[entry_src];
    let plan = abi::entry_plan(entry_func, shape)?;
    let bytes_capacity = bytes_capacity(program, reachable, &plan);
    let mut sigs = Vec::with_capacity(reachable.len());
    for &src in reachable {
        sigs.push(if src == entry_src {
            FunctionSig::entry(&plan)
        } else {
            FunctionSig::internal(&program.funcs[src], bytes_capacity).map_err(|e| vec![e])?
        });
    }
    let ctx = Ctx {
        program,
        functions,
        sigs,
        entry: source_entry,
        bytes_capacity,
    };

    let mut state = EmitState::default();
    let mut assembler = asm::Program::new();
    for (vm, &src) in reachable.iter().enumerate() {
        let func = lower_function(&ctx, &program.funcs[src], vm, &mut state);
        assembler.push_func(func.map_err(|e| vec![e])?);
    }
    let wrapper = reachable.len();
    let func = lower_wrapper(&ctx, entry_func, wrapper, &plan, &mut state);
    assembler.push_func(func.map_err(|e| vec![e])?);
    let (bytes, artifact) =
        assembler
            .build_with_bytes(profile, Some(wrapper))
            .map_err(|reason| {
                vec![LowerError::new(
                    Span::new(0, 0),
                    LowerErrorKind::Verification(reason),
                )]
            })?;

    let mut source_map = Vec::with_capacity(state.map.len());
    for (function, local_pc, span) in state.map {
        let Some(pc) = artifact.funcs()[function].entry_pc.checked_add(local_pc) else {
            return Err(vec![LowerError::internal(span, "source-map pc overflow")]);
        };
        if pc >= artifact.region_end(function) {
            return Err(vec![LowerError::internal(
                span,
                "source-map pc outside its function region",
            )]);
        }
        source_map.push(SourcePos { function, pc, span });
    }
    source_map.sort_by_key(|pos| (pos.function, pos.pc, pos.span.start));
    source_map.dedup_by(|a, b| a.function == b.function && a.pc == b.pc && a.span == b.span);

    let mut functions: Vec<LoweredFunction> = reachable
        .iter()
        .enumerate()
        .map(|(vm_index, &src)| LoweredFunction {
            name: program.funcs[src].name.clone(),
            vm_index,
            nargs: ctx.sigs[vm_index].nargs,
            nrets: ctx.sigs[vm_index].nrets,
            span: program.funcs[src].span,
            is_wrapper: false,
        })
        .collect();
    functions.push(LoweredFunction {
        name: "<entry>".to_string(),
        vm_index: wrapper,
        nargs: plan.nargs,
        nrets: 0,
        span: entry_func.span,
        is_wrapper: true,
    });
    let manifest = plan.manifest(
        entry,
        wrapper,
        source_entry,
        state.tags.clone(),
        artifact.artifact_hash(),
    );
    Ok(Lowered {
        bytes,
        artifact,
        entry: wrapper,
        source_entry,
        functions,
        rejection_tags: state.tags,
        source_map,
        manifest,
    })
}

fn lower_function(
    ctx: &Ctx<'_>,
    func: &ir::FuncDef,
    index: usize,
    state: &mut EmitState,
) -> Result<FuncAsm, LowerError> {
    let sig = &ctx.sigs[index];
    let mut e = FuncEmitter::new(ctx, &func.name, index, sig.nargs, sig.nrets, state);
    e.ret = sig.ret;
    e.prologue(&sig.params, func.span)?;
    e.record(func.span);
    match e.lower_block(&func.body)? {
        Flow::Falls if func.ret.is_unit() => {
            e.asm.jump(&e.epilogue);
        }
        Flow::Falls => {
            e.asm.trap(TRAP_MISSING_RETURN);
        }
        Flow::Diverges => {}
    }
    if !func.ret.is_unit() && e.returns == 0 {
        return Err(LowerError::internal(
            func.span,
            "non-unit function has no reachable return",
        ));
    }
    e.asm.label(&e.epilogue).op(RET);
    Ok(e.asm)
}

/// The top-level entry: calls the source entry and `RETURN`s its encoded
/// result, re-raising a rejection unchanged.
fn lower_wrapper(
    ctx: &Ctx<'_>,
    entry: &ir::FuncDef,
    index: usize,
    plan: &EntryPlan,
    state: &mut EmitState,
) -> Result<FuncAsm, LowerError> {
    let mut e = FuncEmitter::new(ctx, "<entry>", index, plan.nargs, 0, state);
    let callee = u32::try_from(ctx.entry)
        .map_err(|_| LowerError::internal(entry.span, "function table index exceeds u32"))?;
    e.call_checked(callee, entry.span);
    match plan.result.layout {
        ResultLayout::Unit => {
            e.asm.op(STOP);
        }
        ResultLayout::Scalar { .. } => {
            e.asm.store_rev(0, 1).push_u64(32).push_u64(0).op(RETURN);
        }
        ResultLayout::FixedBytes { len, packed_words } => {
            e.asm
                .store_rev(0, packed_words)
                .push_u64(len)
                .push_u64(0)
                .op(RETURN);
        }
        ResultLayout::Bytes { capacity_words } => {
            let out = e.alloc(capacity_words, entry.span)?;
            let len = e.alloc(1, entry.span)?;
            e.asm
                .store(len)
                .store_rev(out, capacity_words)
                .load(len)
                .push_u64(off(out))
                .op(RETURN);
        }
    }
    Ok(e.asm)
}

/// Byte address of frame word `word`; `alloc` bounds every word by
/// [`MAX_LAYOUT_WORDS`], so this cannot overflow.
fn off(word: u64) -> u64 {
    word * 32
}

trait FrameOps {
    fn load(&mut self, slot: u64) -> &mut Self;
    fn store(&mut self, slot: u64) -> &mut Self;
    /// Pops `n` words into slots `base..base + n`, the top into the last.
    fn store_rev(&mut self, base: u64, n: u64) -> &mut Self;
    /// Pushes slots `base..base + n` in order.
    fn load_all(&mut self, base: u64, n: u64) -> &mut Self;
}

impl FrameOps for FuncAsm {
    fn load(&mut self, slot: u64) -> &mut Self {
        self.push_u64(off(slot)).op(MLOAD)
    }

    fn store(&mut self, slot: u64) -> &mut Self {
        self.push_u64(off(slot)).op(MSTORE)
    }

    fn store_rev(&mut self, base: u64, n: u64) -> &mut Self {
        for j in (0..n).rev() {
            self.store(base + j);
        }
        self
    }

    fn load_all(&mut self, base: u64, n: u64) -> &mut Self {
        for j in 0..n {
            self.load(base + j);
        }
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    Falls,
    Diverges,
}

#[derive(Clone)]
struct Binding {
    base: u64,
    ty: Type,
}

struct FuncEmitter<'a> {
    ctx: &'a Ctx<'a>,
    state: &'a mut EmitState,
    asm: FuncAsm,
    name: &'a str,
    index: usize,
    next_label: u32,
    scopes: Vec<HashMap<String, Binding>>,
    next_slot: u64,
    epilogue: String,
    returns: u32,
    ret: Conv,
}

fn unsupported(span: Span, what: &'static str) -> LowerError {
    LowerError::new(span, LowerErrorKind::UnsupportedExpression(what))
}

fn int_word(value: &LangU256, bits: &Bits) -> VmU256 {
    VmU256(value.truncate(bits.width()).limbs)
}

impl<'a> FuncEmitter<'a> {
    fn new(
        ctx: &'a Ctx<'a>,
        name: &'a str,
        index: usize,
        nargs: u16,
        nrets: u16,
        state: &'a mut EmitState,
    ) -> Self {
        FuncEmitter {
            ctx,
            state,
            asm: FuncAsm::new(nargs, nrets),
            name,
            index,
            next_label: 0,
            scopes: Vec::new(),
            next_slot: 0,
            epilogue: format!(".L{index}_ret"),
            returns: 0,
            ret: Conv::Unit,
        }
    }

    /// Spills the arguments the caller pushed into fresh frame slots.
    fn prologue(&mut self, params: &[Param], span: Span) -> Result<(), LowerError> {
        self.scopes.push(HashMap::new());
        let mut slots = Vec::with_capacity(params.len());
        for p in params {
            let base = self.alloc(
                match p.conv {
                    Conv::Unit => 0,
                    Conv::Scalar => 1,
                    Conv::FlatArray(len) | Conv::PackedBytes(len) => len,
                    Conv::Bytes(capacity) => capacity.saturating_add(1),
                },
                span,
            )?;
            // `[u8; N]` entry arguments arrive packed and are unpacked into
            // one word per element.
            let mut packed = (0, 0);
            if let Conv::PackedBytes(len) = p.conv {
                packed.0 = self.alloc(ceil_words(len), span)?;
                if len > 0 {
                    packed.1 = self.alloc(1, span)?;
                }
            }
            self.declare(&p.name, base, p.ty.clone());
            slots.push((p.conv, base, packed));
        }
        for (conv, base, (packed, counter)) in slots.into_iter().rev() {
            match conv {
                Conv::Unit => {}
                Conv::Scalar => {
                    self.asm.store(base);
                }
                Conv::FlatArray(len) => {
                    self.asm.store_rev(base, len);
                }
                Conv::Bytes(capacity) => {
                    self.asm.store(base).store_rev(base + 1, capacity);
                }
                Conv::PackedBytes(len) => {
                    self.asm.store_rev(packed, ceil_words(len));
                    if len > 0 {
                        self.counted_loop(counter, 0, len, |e| {
                            e.asm
                                .load(counter)
                                .push_u64(off(packed))
                                .op(ADD)
                                .op(MLOAD8)
                                .load(counter)
                                .push_u64(32)
                                .op(MUL)
                                .push_u64(off(base))
                                .op(ADD)
                                .op(MSTORE);
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// `for counter in start..n { body }`, with `counter` in a frame slot.
    fn counted_loop(&mut self, counter: u64, start: u64, n: u64, body: impl FnOnce(&mut Self)) {
        self.asm.push_u64(start).store(counter);
        let (head, done) = (self.fresh(), self.fresh());
        self.asm
            .label(&head)
            .load(counter)
            .push_u64(n)
            .op(SWAP1)
            .op(LT)
            .op(ISZERO)
            .jumpi(&done);
        body(self);
        self.asm
            .load(counter)
            .push_u64(1)
            .op(ADD)
            .store(counter)
            .jump(&head)
            .label(&done);
    }

    fn lower_block(&mut self, block: &ir::Block) -> Result<Flow, LowerError> {
        self.scopes.push(HashMap::new());
        let mut flow = Flow::Falls;
        for stmt in &block.stmts {
            if flow == Flow::Diverges {
                break;
            }
            flow = self.lower_stmt(stmt)?;
        }
        self.scopes.pop();
        Ok(flow)
    }

    /// Frame words for a local of type `ty`.
    fn local_words(&self, ty: &Type) -> Option<u64> {
        if let Some(words) = scalar_array_words(ty) {
            Some(words)
        } else if is_scalar(ty) {
            Some(1)
        } else {
            (*ty == Type::Bytes).then(|| 1 + self.ctx.bytes_capacity)
        }
    }

    /// Stores the value on top of the stack into the local at `base`.
    fn store_local(&mut self, base: u64, ty: &Type, span: Span) -> Result<(), LowerError> {
        if let Some(words) = scalar_array_words(ty) {
            self.copy_words(base, words);
        } else if is_scalar(ty) {
            self.asm.store(base);
        } else if *ty == Type::Bytes {
            self.copy_bytes_into(base, span)?;
        } else {
            return Err(LowerError::internal(
                span,
                "unsupported local type reached emission",
            ));
        }
        Ok(())
    }

    fn lookup_local(
        &self,
        name: &str,
        span: Span,
        what: &'static str,
    ) -> Result<Binding, LowerError> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).cloned())
            .ok_or_else(|| LowerError::internal(span, what))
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
                let Some(words) = self.local_words(ty) else {
                    return Err(LowerError::internal(
                        *span,
                        "unsupported local type reached emission",
                    ));
                };
                self.eval(value)?;
                let base = self.alloc(words, *span)?;
                self.declare(name, base, ty.clone());
                self.store_local(base, ty, *span)?;
            }
            Stmt::Assign { place, value, span } => {
                let undeclared = "assignment to an undeclared local";
                match place {
                    Place::Local { name } => {
                        let binding = self.lookup_local(name, *span, undeclared)?;
                        self.eval(value)?;
                        self.store_local(binding.base, &binding.ty, *span)?;
                    }
                    Place::Index { base, index } => {
                        let indexed = LowerErrorKind::UnsupportedPlace("indexed base");
                        let Place::Local { name } = &**base else {
                            return Err(LowerError::new(*span, indexed));
                        };
                        let binding = self.lookup_local(name, *span, undeclared)?;
                        let Some(len) = scalar_array_words(&binding.ty) else {
                            return Err(LowerError::new(*span, indexed));
                        };
                        self.eval(value)?;
                        self.eval(index)?;
                        // Check `index < len`, keeping `[value, index]`.
                        self.asm.op(DUP1).push_u64(len).op(SWAP1).op(LT);
                        self.guard(TRAP_INDEX_OUT_OF_BOUNDS, index.span());
                        self.asm
                            .push_u64(32)
                            .op(MUL)
                            .push_u64(off(binding.base))
                            .op(ADD)
                            .op(MSTORE);
                    }
                    Place::Field { .. } => {
                        return Err(LowerError::new(
                            *span,
                            LowerErrorKind::UnsupportedPlace("field place"),
                        ));
                    }
                }
            }
            Stmt::Call(expr) => {
                self.eval(expr)?;
                if !ir::expr_type(expr).is_unit() {
                    self.asm.op(POP);
                }
            }
            Stmt::Block(block) => return self.lower_block(block),
            Stmt::If {
                cond, then, els, ..
            } => return self.lower_if(cond, then, els),
            Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
            } => return self.lower_for(var, ty, start, end, body, *span),
            Stmt::Return { value, span } => {
                if let Some(value) = value {
                    self.eval(value)?;
                    self.encode_return(self.ret, *span)?;
                }
                self.asm.jump(&self.epilogue);
                self.returns += 1;
                return Ok(Flow::Diverges);
            }
            Stmt::Assert { cond, span } => {
                // The only normal rejection: `REVERT` with a unique tag word.
                self.eval(cond)?;
                let after = self.fresh();
                self.asm.jumpi(&after);
                let tag = self.state.tags.len() as u64 + 1;
                self.state.tags.push(RejectTag {
                    tag,
                    function: self.name.to_string(),
                    span: *span,
                });
                self.asm
                    .push_u64(tag)
                    .push_u64(0)
                    .op(MSTORE)
                    .push_u64(32)
                    .push_u64(0)
                    .op(REVERT)
                    .label(&after);
            }
        }
        Ok(Flow::Falls)
    }

    fn lower_if(
        &mut self,
        cond: &Expr,
        then: &ir::Block,
        els: &Option<Box<Stmt>>,
    ) -> Result<Flow, LowerError> {
        self.eval(cond)?;
        let then_label = self.fresh();
        let end_label = self.fresh();
        self.asm.jumpi(&then_label);
        let else_flow = match els {
            Some(stmt) => self.lower_stmt(stmt)?,
            None => Flow::Falls,
        };
        let joins = else_flow == Flow::Falls;
        if joins {
            self.asm.jump(&end_label);
        }
        self.asm.label(&then_label);
        let then_flow = self.lower_block(then)?;
        if joins {
            self.asm.label(&end_label);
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
        self.eval(start)?;
        let counter = self.alloc(1, span)?;
        self.asm.store(counter);
        self.eval(end)?;
        let bound = self.alloc(1, span)?;
        self.asm.store(bound);
        // Exit when `counter >= bound`.
        self.asm
            .label(&head)
            .load(bound)
            .load(counter)
            .op(LT)
            .op(ISZERO)
            .jumpi(&done);
        self.scopes.push(HashMap::new());
        self.declare(var, counter, ty.clone());
        let flow = self.lower_block(body)?;
        self.scopes.pop();
        if flow == Flow::Falls {
            self.asm.load(counter).push_u64(1).op(ADD);
            self.mask(ty);
            self.asm.store(counter).jump(&head);
        }
        self.asm.label(&done);
        Ok(Flow::Falls)
    }

    fn eval(&mut self, expr: &Expr) -> Result<(), LowerError> {
        match expr {
            Expr::Int { value, ty, span } => {
                let Type::U(bits) = ty else {
                    return Err(LowerError::internal(*span, "non-integer literal in the IR"));
                };
                self.asm.push_u256(int_word(value, bits));
            }
            Expr::Bool { value, .. } => {
                self.asm.push_u64(u64::from(*value));
            }
            Expr::Local { name, span, .. } => {
                let binding = self.lookup_local(name, *span, "read of an undeclared local")?;
                if binding.ty == Type::Bytes || scalar_array_words(&binding.ty).is_some() {
                    self.asm.push_u64(off(binding.base));
                } else if is_scalar(&binding.ty) {
                    self.asm.load(binding.base);
                } else {
                    return Err(LowerError::internal(
                        *span,
                        "unsupported local type reached emission",
                    ));
                }
            }
            Expr::Const { name, ty, span } => {
                let Some(def) = self.ctx.program.const_by_name(name) else {
                    return Err(LowerError::new(
                        *span,
                        LowerErrorKind::UnknownConstant(name.clone()),
                    ));
                };
                match (&def.value, ty) {
                    (ConstValue::Array(items), Type::Array(elem, len)) if is_scalar(elem) => {
                        if items.len() as u64 != *len {
                            return Err(LowerError::internal(
                                *span,
                                "constant array length mismatch",
                            ));
                        }
                        let base = self.alloc(*len, *span)?;
                        for (i, item) in items.iter().enumerate() {
                            if !self.push_const_scalar(item, elem) {
                                return Err(LowerError::internal(
                                    *span,
                                    "constant element does not match its type",
                                ));
                            }
                            self.asm.store(base + i as u64);
                        }
                        self.asm.push_u64(off(base));
                    }
                    (value, ty) => {
                        if !self.push_const_scalar(value, ty) {
                            return Err(LowerError::internal(
                                *span,
                                "constant value does not match its resolved type",
                            ));
                        }
                    }
                }
            }
            Expr::Unary {
                op, operand, ty, ..
            } => {
                self.eval(operand)?;
                match op {
                    UnOp::Not => {
                        self.asm.op(ISZERO);
                    }
                    UnOp::BitNot => {
                        self.asm.op(NOT);
                        self.mask(ty);
                    }
                }
            }
            Expr::Binary {
                op, lhs, rhs, ty, ..
            } => self.eval_binary(*op, lhs, rhs, ty)?,
            Expr::Call {
                name, args, span, ..
            } => self.lower_call(name, args, *span)?,
            Expr::Cast {
                value, ty, span, ..
            } => {
                self.eval(value)?;
                if !matches!(ty, Type::U(_)) {
                    return Err(LowerError::internal(
                        *span,
                        "non-integer cast target in the IR",
                    ));
                }
                self.mask(ty);
            }
            Expr::Bytes { value, span } => {
                let len = value.len() as u64;
                let base = self.alloc(1 + ceil_words(len), *span)?;
                self.asm.push_u64(len).store(base);
                for (j, chunk) in value.chunks(32).enumerate() {
                    let mut buf = [0u8; 32];
                    buf[..chunk.len()].copy_from_slice(chunk);
                    self.asm
                        .push_u256(VmU256::from_be_slice(&buf))
                        .store(base + 1 + j as u64);
                }
                self.asm.push_u64(off(base));
            }
            Expr::Unit { span } => return Err(unsupported(*span, "unit literal")),
            Expr::Field { span, .. } => return Err(unsupported(*span, "field access")),
            Expr::Index {
                base,
                index,
                ty,
                span,
            } => {
                let base_ty = ir::expr_type(base);
                let array_len = scalar_array_words(&base_ty);
                if array_len.is_none() && base_ty != Type::Bytes {
                    return Err(unsupported(*span, "array or bytes index"));
                }
                if !is_scalar(ty) {
                    return Err(LowerError::internal(*span, "index result is not a scalar"));
                }
                self.eval(base)?;
                self.eval(index)?;
                match array_len {
                    Some(len) => {
                        // Check `index < len`, keeping `[base, index]`.
                        self.asm.op(SWAP1).op(DUP2).push_u64(len).op(SWAP1).op(LT);
                        self.guard(TRAP_INDEX_OUT_OF_BOUNDS, *span);
                        self.asm.op(SWAP1).push_u64(32).op(MUL).op(ADD).op(MLOAD);
                    }
                    None => {
                        // Check `index < mem[base]`, the `bytes` length word.
                        self.asm.op(DUP1).op(DUP3).op(MLOAD).op(SWAP1).op(LT);
                        self.guard(TRAP_INDEX_OUT_OF_BOUNDS, *span);
                        self.asm.push_u64(32).op(ADD).op(ADD).op(MLOAD8);
                    }
                }
            }
            Expr::Len { target, span } => {
                let target_ty = ir::expr_type(target);
                if let Some(len) = scalar_array_words(&target_ty) {
                    self.eval(target)?;
                    self.asm.op(POP).push_u64(len);
                } else if target_ty == Type::Bytes {
                    self.eval(target)?;
                    self.asm.op(MLOAD);
                } else {
                    return Err(unsupported(*span, "len"));
                }
            }
            Expr::Slice { span, .. } => return Err(unsupported(*span, "bytes slice")),
            Expr::StructLit { span, .. } => return Err(unsupported(*span, "struct literal")),
            Expr::ArrayLit {
                elements,
                elem_ty,
                len,
                span,
            } => {
                if !is_scalar(elem_ty) {
                    return Err(unsupported(*span, "array element type"));
                }
                if elements.len() as u64 != *len {
                    return Err(LowerError::internal(*span, "array literal length mismatch"));
                }
                let base = self.alloc(*len, *span)?;
                for (i, element) in elements.iter().enumerate() {
                    self.eval(element)?;
                    self.asm.store(base + i as u64);
                }
                self.asm.push_u64(off(base));
            }
            Expr::ArrayRepeat {
                element,
                count,
                elem_ty,
                span,
            } => {
                if !is_scalar(elem_ty) {
                    return Err(unsupported(*span, "array element type"));
                }
                let base = self.alloc(*count, *span)?;
                self.eval(element)?;
                if *count == 0 {
                    self.asm.op(POP);
                } else {
                    // `e` is evaluated once into word 0, then copied by a loop
                    // so code size does not grow with `count`.
                    self.asm.store(base);
                    if *count > 1 {
                        let counter = self.alloc(1, *span)?;
                        self.counted_loop(counter, 1, *count, |e| {
                            e.asm
                                .load(base)
                                .load(counter)
                                .push_u64(32)
                                .op(MUL)
                                .push_u64(off(base))
                                .op(ADD);
                            e.record(*span);
                            e.asm.op(MSTORE);
                        });
                    }
                }
                self.asm.push_u64(off(base));
            }
        }
        Ok(())
    }

    fn eval_binary(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        ty: &Type,
    ) -> Result<(), LowerError> {
        // The VM's first operand is the top word, so non-commutative
        // operators swap first; shifts take the amount on top.
        let ops: &[u8] = match op {
            BinOp::And | BinOp::Or => {
                let (short, end) = (self.fresh(), self.fresh());
                self.eval(lhs)?;
                self.asm.jumpi(&short);
                if matches!(op, BinOp::And) {
                    self.asm.push_u64(0).jump(&end).label(&short);
                    self.eval(rhs)?;
                } else {
                    self.eval(rhs)?;
                    self.asm.jump(&end).label(&short).push_u64(1);
                }
                self.asm.label(&end);
                return Ok(());
            }
            BinOp::Add => &[ADD],
            BinOp::Sub => &[SWAP1, SUB],
            BinOp::Mul => &[MUL],
            BinOp::Div => &[SWAP1, DIV],
            BinOp::Rem => &[SWAP1, MOD],
            BinOp::Shl => &[SHL],
            BinOp::Shr => &[SHR],
            BinOp::BitAnd => &[AND],
            BinOp::BitOr => &[OR],
            BinOp::BitXor => &[XOR],
            BinOp::Eq => &[EQ],
            BinOp::Ne => &[EQ, ISZERO],
            BinOp::Lt => &[SWAP1, LT],
            BinOp::Le => &[LT, ISZERO],
            BinOp::Gt => &[SWAP1, GT],
            BinOp::Ge => &[GT, ISZERO],
        };
        self.eval(lhs)?;
        self.eval(rhs)?;
        for op in ops {
            self.asm.op(*op);
        }
        self.mask(ty);
        Ok(())
    }

    fn lower_call(&mut self, name: &str, args: &[Expr], span: Span) -> Result<(), LowerError> {
        let Some(&index) = self.ctx.functions.get(name) else {
            return Err(LowerError::new(
                span,
                LowerErrorKind::UnknownFunction(name.to_string()),
            ));
        };
        let ctx = self.ctx;
        let Some(sig) = ctx.sigs.get(index).filter(|_| index != ctx.entry) else {
            return Err(LowerError::internal(
                span,
                "callee signature missing during emission",
            ));
        };
        if args.len() != sig.params.len() {
            return Err(LowerError::internal(
                span,
                "call arity mismatch reached emission",
            ));
        }
        for (arg, param) in args.iter().zip(&sig.params) {
            self.eval(arg)?;
            match param.conv {
                Conv::FlatArray(len) => self.push_array_words(len, arg.span())?,
                Conv::Bytes(capacity) => self.push_bytes_words(capacity, arg.span())?,
                _ => {}
            }
        }
        let index = u32::try_from(index)
            .map_err(|_| LowerError::internal(span, "function table index exceeds u32"))?;
        self.call_checked(index, span);
        match sig.ret {
            Conv::Unit | Conv::Scalar => {}
            Conv::FlatArray(len) => {
                let base = self.alloc(len, span)?;
                self.asm.store_rev(base, len).push_u64(off(base));
            }
            Conv::Bytes(capacity) => {
                let header = self.alloc(capacity.saturating_add(1), span)?;
                self.asm
                    .store(header)
                    .store_rev(header + 1, capacity)
                    .push_u64(off(header));
            }
            Conv::PackedBytes(_) => {
                return Err(LowerError::internal(
                    span,
                    "entry ABI result reached an internal call",
                ));
            }
        }
        Ok(())
    }

    /// `CALL` that re-raises a callee rejection with its bytes unchanged.
    fn call_checked(&mut self, index: u32, span: Span) {
        self.record(span);
        let ok = self.fresh();
        self.asm
            .call(index)
            .jumpi(&ok)
            .op(RETURNDATASIZE)
            .push_u64(0)
            .push_u64(0)
            .op(RETURNDATACOPY)
            .op(RETURNDATASIZE)
            .push_u64(0)
            .op(REVERT)
            .label(&ok);
    }

    /// Replaces the array address on top with its `len` element words.
    fn push_array_words(&mut self, len: u64, span: Span) -> Result<(), LowerError> {
        let ptr = self.spill(span)?;
        for j in 0..len {
            self.asm.load(ptr).push_u64(32 * j).op(ADD).op(MLOAD);
        }
        Ok(())
    }

    /// Replaces the `bytes` address on top with `capacity` message words and
    /// the length word.
    fn push_bytes_words(&mut self, capacity: u64, span: Span) -> Result<(), LowerError> {
        let ptr = self.spill(span)?;
        let temp = self.alloc(capacity, span)?;
        self.check_bytes_len(capacity, ptr, true, span);
        if capacity > 0 {
            self.asm
                .load(ptr)
                .op(MLOAD)
                .load(ptr)
                .push_u64(32)
                .op(ADD)
                .push_u64(off(temp))
                .op(MCOPY);
        }
        self.asm.load_all(temp, capacity).load(ptr).op(MLOAD);
        Ok(())
    }

    /// Copies the `bytes` value addressed by the top word into `dst`.
    fn copy_bytes_into(&mut self, dst: u64, span: Span) -> Result<(), LowerError> {
        let ptr = self.alloc(1, span)?;
        let len = self.alloc(1, span)?;
        self.asm.store(ptr).load(ptr).op(MLOAD).store(len);
        self.check_bytes_len(self.ctx.bytes_capacity, len, false, span);
        self.asm
            .load(len)
            .load(ptr)
            .push_u64(32)
            .op(ADD)
            .push_u64(off(dst + 1))
            .op(MCOPY)
            .load(len)
            .store(dst);
        Ok(())
    }

    /// Converts the value on top into the stack words of `ret`.
    fn encode_return(&mut self, ret: Conv, span: Span) -> Result<(), LowerError> {
        match ret {
            Conv::Unit | Conv::Scalar => {}
            Conv::FlatArray(len) => self.push_array_words(len, span)?,
            Conv::PackedBytes(len) => {
                let ptr = self.spill(span)?;
                let packed = self.alloc(ceil_words(len), span)?;
                if len > 0 {
                    let counter = self.alloc(1, span)?;
                    self.counted_loop(counter, 0, len, |e| {
                        e.asm
                            .load(ptr)
                            .load(counter)
                            .push_u64(32)
                            .op(MUL)
                            .op(ADD)
                            .op(MLOAD)
                            .load(counter)
                            .push_u64(off(packed))
                            .op(ADD)
                            .op(MSTORE8);
                    });
                }
                self.asm.load_all(packed, ceil_words(len));
            }
            Conv::Bytes(capacity) => {
                let ptr = self.spill(span)?;
                let len = self.alloc(1, span)?;
                self.asm.load(ptr).op(MLOAD).store(len);
                self.check_bytes_len(capacity, len, false, span);
                let out = self.alloc(capacity, span)?;
                self.asm
                    .load(len)
                    .load(ptr)
                    .push_u64(32)
                    .op(ADD)
                    .push_u64(off(out))
                    .op(MCOPY)
                    .load_all(out, capacity)
                    .load(len);
            }
        }
        Ok(())
    }

    /// Traps unless the length in `slot` (or at the address in `slot`, when
    /// `deref`) is at most `32 * capacity`.
    fn check_bytes_len(&mut self, capacity: u64, slot: u64, deref: bool, span: Span) {
        self.asm.push_u64(capacity.saturating_mul(32)).load(slot);
        if deref {
            self.asm.op(MLOAD);
        }
        self.asm.op(GT).op(ISZERO);
        self.guard(TRAP_ENTRY_BYTES_OVERFLOW, span);
    }

    /// Pops a condition and traps with `reason` when it is zero.
    fn guard(&mut self, reason: u8, span: Span) {
        let ok = self.fresh();
        self.asm.jumpi(&ok);
        self.record(span);
        self.asm.trap(reason).label(&ok);
    }

    fn push_const_scalar(&mut self, value: &ConstValue, ty: &Type) -> bool {
        match (value, ty) {
            (ConstValue::Int(value, _), Type::U(bits)) => self.asm.push_u256(int_word(value, bits)),
            (ConstValue::Bool(value), Type::Bool) => self.asm.push_u64(u64::from(*value)),
            _ => return false,
        };
        true
    }

    fn mask(&mut self, ty: &Type) {
        if let Type::U(bits) = ty
            && bits.width() < 256
        {
            self.asm
                .push_u256(VmU256::MAX.shift_right(256 - bits.width()))
                .op(AND);
        }
    }

    fn declare(&mut self, name: &str, base: u64, ty: Type) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_string(), Binding { base, ty });
        }
    }

    /// Reserves `words` fresh frame words. Every value gets its own region,
    /// so a whole-array copy never aliases its source.
    fn alloc(&mut self, words: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.next_slot;
        let next = base.saturating_add(words);
        if next > MAX_LAYOUT_WORDS {
            return Err(LowerError::new(
                span,
                LowerErrorKind::LayoutTooLarge { words: next },
            ));
        }
        self.next_slot = next;
        Ok(base)
    }

    /// Pops the top word into a fresh slot.
    fn spill(&mut self, span: Span) -> Result<u64, LowerError> {
        let slot = self.alloc(1, span)?;
        self.asm.store(slot);
        Ok(slot)
    }

    /// Copies `words` words into `dst` from the address on top, consuming it.
    fn copy_words(&mut self, dst: u64, words: u64) {
        self.asm
            .push_u64(words * 32)
            .op(SWAP1)
            .push_u64(off(dst))
            .op(MCOPY);
    }

    fn record(&mut self, span: Span) {
        self.state.map.push((self.index, self.asm.len(), span));
    }

    fn fresh(&mut self) -> String {
        self.next_label += 1;
        format!(".L{}_{}", self.index, self.next_label - 1)
    }
}
