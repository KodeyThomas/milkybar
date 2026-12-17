//! Reference interpreter over the typed IR.
//!
//! Deliberately slow, deterministic, and simple: every node walks the
//! structured IR, arithmetic is 256-bit wrapped then masked to the declared
//! width, aggregates are value types with deep-copy semantics (no aliasing),
//! and every step is charged against a fuel budget. Outcomes follow the North
//! Star two-class taxonomy: an `assert` failure is a normal, deterministic
//! `Reject` (decidable non-accept); `OutOfGas` and every `Trap` are sticky
//! execution-wide failures.

use std::collections::HashMap;

use crate::ir::{self, BinOp, UnOp};
use crate::span::Span;
use crate::types::Type;
use crate::u256::U256;
use crate::value::{Value, const_to_value};

/// Reference fuel / resource profile (pre-M5; not the VM gas schedule).
#[derive(Debug, Clone, Copy)]
pub struct InterpOptions {
    /// Total step fuel.
    pub fuel: u64,
    /// Total bytes of aggregate memory the invocation may allocate.
    pub mem_bytes: u64,
    /// Maximum call depth (top-level test is depth 1).
    pub call_depth: u32,
}

impl Default for InterpOptions {
    fn default() -> Self {
        Self {
            fuel: 10_000_000,
            mem_bytes: 64 * 1024 * 1024,
            call_depth: 256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    IndexOutOfBounds,
    SliceOutOfBounds,
    CallDepth,
    MemoryLimit,
}

impl TrapKind {
    pub fn name(self) -> &'static str {
        match self {
            TrapKind::IndexOutOfBounds => "IndexOutOfBounds",
            TrapKind::SliceOutOfBounds => "SliceOutOfBounds",
            TrapKind::CallDepth => "CallDepth",
            TrapKind::MemoryLimit => "MemoryLimit",
        }
    }
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Ok {
        fuel_used: u64,
        mem_used: u64,
    },
    /// A failed `assert`: normal deterministic rejection (decidable non-accept).
    Reject {
        span: Span,
        fuel_used: u64,
        mem_used: u64,
    },
    /// Sticky execution-wide failure.
    Trap {
        kind: TrapKind,
        span: Span,
        fuel_used: u64,
        mem_used: u64,
    },
    /// Sticky execution-wide failure.
    OutOfGas {
        fuel_used: u64,
        mem_used: u64,
    },
}

impl Outcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Outcome::Ok { .. })
    }

    /// The source span that produced this outcome, when the outcome names one
    /// (a failed `assert` or a trap site).
    pub fn span(&self) -> Option<Span> {
        match self {
            Outcome::Ok { .. } | Outcome::OutOfGas { .. } => None,
            Outcome::Reject { span, .. } | Outcome::Trap { span, .. } => Some(*span),
        }
    }
}

/// Why a direct call from a harness could not produce a value. These are API
/// errors, not execution outcomes: an unknown function or a wrong argument
/// count never entered the machine, and a value-returning function that fell
/// off its end is a checker invariant violation. Only [`CallFailure::Exit`]
/// carries a real `Outcome` (`Reject`, sticky `Trap`, sticky `OutOfGas`).
#[derive(Debug, Clone)]
pub enum CallFailure {
    UnknownFunction,
    ArityMismatch { expected: usize, found: usize },
    MissingReturn,
    Exit(Outcome),
}

#[derive(Debug, Clone)]
pub struct TestOutcome {
    pub name: String,
    pub outcome: Outcome,
}

/// Call one program function with already-evaluated arguments. Used by tests
/// and harnesses that need a concrete result, not just pass/fail.
pub fn call_function(
    program: &ir::Program,
    name: &str,
    args: Vec<Value>,
    opts: &InterpOptions,
) -> Result<Value, CallFailure> {
    let Some(f) = program.function(name) else {
        return Err(CallFailure::UnknownFunction);
    };
    if f.params.len() != args.len() {
        return Err(CallFailure::ArityMismatch {
            expected: f.params.len(),
            found: args.len(),
        });
    }
    let mut machine = Machine::new(program, opts);
    machine.env.push();
    for ((pname, _), v) in f.params.iter().zip(args) {
        if v.is_aggregate()
            && let Err(c) = machine.alloc(v.words(), f.span)
        {
            return Err(CallFailure::Exit(machine.finish(Err(c))));
        }
        machine.env.declare(pname, v, false);
    }
    let flow = machine.exec_block(&f.body);
    machine.env.pop();
    match flow {
        Ok(Flow::Returned(v)) => Ok(v),
        Ok(Flow::Next) => {
            if f.ret.is_unit() {
                Ok(Value::Unit)
            } else {
                Err(CallFailure::MissingReturn)
            }
        }
        Err(c) => Err(CallFailure::Exit(machine.finish(Err(c)))),
    }
}

/// Run every `test` block in the program, in source order.
pub fn run_tests(program: &ir::Program, opts: &InterpOptions) -> Vec<TestOutcome> {
    let mut out = Vec::new();
    for t in &program.tests {
        let mut machine = Machine::new(program, opts);
        let outcome = machine.run_test(t);
        out.push(TestOutcome {
            name: t.name.clone(),
            outcome,
        });
    }
    out
}

// ---- fuel schedule (reference) -------------------------------------------

const FUEL_NODE: u64 = 1;
const FUEL_CALL: u64 = 10;
const FUEL_SLICE: u64 = 3;
/// Allocation fuel per 32-byte word, mirroring the VM's word-granular memory
/// growth shape (not its exact constant).
const FUEL_ALLOC_PER_WORD: u64 = 3;

// ---- environment ---------------------------------------------------------

#[derive(Debug, Clone)]
struct Local {
    value: Value,
    mutable: bool,
}

#[derive(Debug, Default)]
struct Env {
    scopes: Vec<HashMap<String, Local>>,
}

impl Env {
    fn push(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop(&mut self) {
        self.scopes.pop();
    }

    fn declare(&mut self, name: &str, value: Value, mutable: bool) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.to_string(), Local { value, mutable });
        }
    }

    fn lookup(&self, name: &str) -> Option<&Local> {
        self.scopes.iter().rev().find_map(|s| s.get(name))
    }

    fn assign(&mut self, name: &str, value: Value) -> Result<(), ()> {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(local) = scope.get_mut(name) {
                if !local.mutable {
                    return Err(());
                }
                local.value = value;
                return Ok(());
            }
        }
        Err(())
    }
}

// ---- control flow --------------------------------------------------------

#[derive(Debug)]
enum Control {
    Reject(Span),
    Trap(TrapKind, Span),
    OutOfGas,
}

enum Flow {
    Next,
    Returned(Value),
}

// ---- machine -------------------------------------------------------------

struct Machine<'p> {
    program: &'p ir::Program,
    env: Env,
    consts: HashMap<String, Value>,
    limit_fuel: u64,
    used_fuel: u64,
    limit_mem: u64,
    used_mem: u64,
    /// Current frame depth; the entry frame (a `test` body or a direct
    /// `call_function` body) is depth 1, matching the resource profile in the
    /// spec (§6.3).
    call_depth: u32,
    max_call_depth: u32,
}

impl<'p> Machine<'p> {
    fn new(program: &'p ir::Program, opts: &InterpOptions) -> Self {
        let consts = program
            .consts
            .iter()
            .map(|c| {
                (
                    c.name.clone(),
                    const_to_value(&c.value, &c.ty, &program.structs),
                )
            })
            .collect();
        Self {
            program,
            env: Env::default(),
            consts,
            limit_fuel: opts.fuel,
            used_fuel: 0,
            limit_mem: opts.mem_bytes,
            used_mem: 0,
            call_depth: 1,
            max_call_depth: opts.call_depth,
        }
    }

    fn run_test(&mut self, t: &ir::TestDef) -> Outcome {
        self.env.push();
        let result = self.exec_block(&t.body);
        self.env.pop();
        self.finish(result)
    }

    fn finish(&self, result: Result<Flow, Control>) -> Outcome {
        match result {
            Ok(_) => Outcome::Ok {
                fuel_used: self.used_fuel,
                mem_used: self.used_mem,
            },
            Err(Control::Reject(span)) => Outcome::Reject {
                span,
                fuel_used: self.used_fuel,
                mem_used: self.used_mem,
            },
            Err(Control::Trap(kind, span)) => Outcome::Trap {
                kind,
                span,
                fuel_used: self.used_fuel,
                mem_used: self.used_mem,
            },
            Err(Control::OutOfGas) => Outcome::OutOfGas {
                fuel_used: self.limit_fuel,
                mem_used: self.used_mem,
            },
        }
    }

    fn charge(&mut self, n: u64) -> Result<(), Control> {
        if n > self.limit_fuel.saturating_sub(self.used_fuel) {
            self.used_fuel = self.limit_fuel;
            return Err(Control::OutOfGas);
        }
        self.used_fuel += n;
        Ok(())
    }

    /// Charge a copy of `v` when it allocates aggregate storage. Callers pass
    /// an already-owned value and move it out, so each materialised copy is
    /// both allocated once and charged once.
    fn charge_copy(&mut self, v: &Value, span: Span) -> Result<(), Control> {
        if v.is_aggregate() {
            self.alloc(v.words(), span)?;
        }
        Ok(())
    }

    /// Read a local binding: charge the copy, then clone exactly once.
    fn read_local(&mut self, name: &str, span: Span) -> Result<Value, Control> {
        let Some(words) = self.env.lookup(name).map(|l| {
            if l.value.is_aggregate() {
                l.value.words()
            } else {
                0
            }
        }) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        };
        if words > 0 {
            self.alloc(words, span)?;
        }
        Ok(self.env.lookup(name).expect("checked above").value.clone())
    }

    /// Charge allocation of `words` 32-byte words of aggregate memory.
    fn alloc(&mut self, words: u64, span: Span) -> Result<(), Control> {
        // Checked, not saturating: a footprint that cannot be represented must
        // trap `MemoryLimit` rather than overflow the accounting in a debug
        // build or wrap it in a release build.
        let bytes = words
            .checked_mul(32)
            .ok_or(Control::Trap(TrapKind::MemoryLimit, span))?;
        let used = self
            .used_mem
            .checked_add(bytes)
            .ok_or(Control::Trap(TrapKind::MemoryLimit, span))?;
        if used > self.limit_mem {
            return Err(Control::Trap(TrapKind::MemoryLimit, span));
        }
        self.used_mem = used;
        self.charge(FUEL_ALLOC_PER_WORD.saturating_mul(words))
    }

    fn mask(&self, x: U256, bits: u32) -> U256 {
        x.truncate(bits)
    }

    fn index_of(&self, ix: U256, len: usize, span: Span) -> Result<usize, Control> {
        // Convert before comparing: on a 32-bit host a `u64` index must be out
        // of bounds, not truncated into a small in-bounds one.
        let Ok(index) = usize::try_from(ix.as_u64()) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        };
        if !ix.fits_u64() || index >= len {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        }
        Ok(index)
    }

    // ---- blocks and statements ------------------------------------------

    fn exec_block(&mut self, b: &ir::Block) -> Result<Flow, Control> {
        self.env.push();
        let mut flow = Flow::Next;
        for stmt in &b.stmts {
            flow = self.exec_stmt(stmt)?;
            if matches!(flow, Flow::Returned(_)) {
                break;
            }
        }
        self.env.pop();
        Ok(flow)
    }

    fn exec_stmt(&mut self, s: &ir::Stmt) -> Result<Flow, Control> {
        self.charge(FUEL_NODE)?;
        match s {
            ir::Stmt::Let {
                name,
                mutable,
                value,
                ..
            } => {
                let v = self.eval_expr(value)?;
                self.env.declare(name, v, *mutable);
                Ok(Flow::Next)
            }
            ir::Stmt::Assign { place, value, .. } => {
                let v = self.eval_expr(value)?;
                self.assign_place(place, v)?;
                Ok(Flow::Next)
            }
            ir::Stmt::Call(e) => {
                let _ = self.eval_expr(e)?;
                Ok(Flow::Next)
            }
            ir::Stmt::Block(b) => self.exec_block(b),
            ir::Stmt::If {
                cond, then, els, ..
            } => {
                let c = self.eval_expr(cond)?;
                let Value::Bool(c) = c else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, cond.span()));
                };
                if c {
                    self.exec_block(then)
                } else if let Some(els) = els {
                    self.exec_stmt(els)
                } else {
                    Ok(Flow::Next)
                }
            }
            ir::Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
            } => {
                let start_v = self.eval_expr(start)?;
                let end_v = self.eval_expr(end)?;
                let (Value::Int(mut i), Value::Int(end)) = (start_v, end_v) else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, *span));
                };
                let bits = ty.int_bits().unwrap_or(64);
                loop {
                    if i >= end {
                        break;
                    }
                    self.charge(FUEL_NODE)?;
                    self.env.push();
                    self.env.declare(var, Value::Int(i), false);
                    let flow = self.exec_block(body)?;
                    self.env.pop();
                    if let Flow::Returned(v) = flow {
                        return Ok(Flow::Returned(v));
                    }
                    i = self.mask(i.wrapping_add(U256::ONE), bits);
                }
                Ok(Flow::Next)
            }
            ir::Stmt::Return { value, .. } => {
                let v = match value {
                    Some(e) => self.eval_expr(e)?,
                    None => Value::Unit,
                };
                Ok(Flow::Returned(v))
            }
            ir::Stmt::Assert { cond, span } => {
                let c = self.eval_expr(cond)?;
                match c {
                    Value::Bool(true) => Ok(Flow::Next),
                    Value::Bool(false) => Err(Control::Reject(*span)),
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, *span)),
                }
            }
        }
    }

    // ---- places ----------------------------------------------------------

    fn read_place(&mut self, p: &ir::Place) -> Result<Value, Control> {
        match p {
            ir::Place::Local { name } => {
                let here = Span::new(0, 0);
                self.read_local(name, here)
            }
            ir::Place::Index { base, index } => {
                let ix = self.eval_expr(index)?;
                let Value::Int(ix) = ix else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span()));
                };
                let base_v = self.read_place(base)?;
                match base_v {
                    Value::Array(items) => {
                        let i = self.index_of(ix, items.len(), index.span())?;
                        let v = items.into_iter().nth(i).expect("index checked");
                        self.charge_copy(&v, index.span())?;
                        Ok(v)
                    }
                    Value::Bytes(b) => {
                        let i = self.index_of(ix, b.len(), index.span())?;
                        Ok(Value::Int(U256::from_u64(b[i] as u64)))
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span())),
                }
            }
            ir::Place::Field { base, field, .. } => {
                let base_v = self.read_place(base)?;
                match base_v {
                    Value::Struct(fields) => {
                        let v = fields
                            .into_iter()
                            .nth(*field)
                            .expect("field index resolved by the checker");
                        let here = Span::new(0, 0);
                        self.charge_copy(&v, here)?;
                        Ok(v)
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
                }
            }
        }
    }

    fn assign_place(&mut self, p: &ir::Place, v: Value) -> Result<(), Control> {
        match p {
            ir::Place::Local { name } => self
                .env
                .assign(name, v)
                .map_err(|()| Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
            ir::Place::Index { base, index } => {
                let ix = self.eval_expr(index)?;
                let Value::Int(ix) = ix else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span()));
                };
                let mut base_v = self.read_place(base)?;
                match &mut base_v {
                    Value::Array(items) => {
                        let i = self.index_of(ix, items.len(), index.span())?;
                        items[i] = v;
                    }
                    Value::Bytes(b) => {
                        let i = self.index_of(ix, b.len(), index.span())?;
                        let Value::Int(x) = v else {
                            return Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span()));
                        };
                        b[i] = x.as_u64() as u8;
                    }
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span())),
                }
                self.assign_place(base, base_v)
            }
            ir::Place::Field { base, field, .. } => {
                let mut base_v = self.read_place(base)?;
                match &mut base_v {
                    Value::Struct(fields) => fields[*field] = v,
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
                }
                self.assign_place(base, base_v)
            }
        }
    }

    // ---- expressions -----------------------------------------------------

    fn eval_expr(&mut self, e: &ir::Expr) -> Result<Value, Control> {
        self.charge(FUEL_NODE)?;
        match e {
            ir::Expr::Int { value, ty, .. } => {
                Ok(Value::Int(value.truncate(ty.int_bits().unwrap_or(256))))
            }
            ir::Expr::Bool { value, .. } => Ok(Value::Bool(*value)),
            ir::Expr::Bytes { value, span, .. } => {
                let words = 1 + value.len().div_ceil(32) as u64;
                self.alloc(words, *span)?;
                Ok(Value::Bytes(value.clone()))
            }
            ir::Expr::Unit { .. } => Ok(Value::Unit),
            ir::Expr::Local { name, span, .. } => self.read_local(name, *span),
            ir::Expr::Const { name, span, .. } => {
                let v = self
                    .consts
                    .get(name)
                    .cloned()
                    .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, *span))?;
                // Charge allocation for the copy (value semantics).
                self.alloc(v.words(), *span)?;
                Ok(v)
            }
            ir::Expr::Unary {
                op, operand, ty, ..
            } => {
                let v = self.eval_expr(operand)?;
                self.eval_unary(*op, v, ty)
            }
            ir::Expr::Binary {
                op, lhs, rhs, ty, ..
            } => {
                let l = self.eval_expr(lhs)?;
                // Short-circuit boolean operators.
                if *op == BinOp::And {
                    let Value::Bool(a) = l else {
                        return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                    };
                    if !a {
                        return Ok(Value::Bool(false));
                    }
                    let r = self.eval_expr(rhs)?;
                    let Value::Bool(b) = r else {
                        return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                    };
                    return Ok(Value::Bool(b));
                }
                if *op == BinOp::Or {
                    let Value::Bool(a) = l else {
                        return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                    };
                    if a {
                        return Ok(Value::Bool(true));
                    }
                    let r = self.eval_expr(rhs)?;
                    let Value::Bool(b) = r else {
                        return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                    };
                    return Ok(Value::Bool(b));
                }
                let r = self.eval_expr(rhs)?;
                self.eval_binary(*op, l, r, ty)
            }
            ir::Expr::Call {
                name,
                args,
                ret,
                span,
            } => self.eval_call(name, args, ret, *span),
            ir::Expr::Field { base, field, .. } => {
                let b = self.eval_expr(base)?;
                match b {
                    Value::Struct(fields) => {
                        let v = fields
                            .into_iter()
                            .nth(*field)
                            .expect("field index resolved by the checker");
                        self.charge_copy(&v, e.span())?;
                        Ok(v)
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
                }
            }
            ir::Expr::Index { base, index, .. } => {
                let b = self.eval_expr(base)?;
                let ix = self.eval_expr(index)?;
                let Value::Int(ix) = ix else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                };
                match b {
                    Value::Array(items) => {
                        let i = self.index_of(ix, items.len(), e.span())?;
                        let v = items.into_iter().nth(i).expect("index checked");
                        self.charge_copy(&v, e.span())?;
                        Ok(v)
                    }
                    Value::Bytes(b) => {
                        let i = self.index_of(ix, b.len(), e.span())?;
                        Ok(Value::Int(U256::from_u64(b[i] as u64)))
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
                }
            }
            ir::Expr::Len { target, .. } => {
                let t = self.eval_expr(target)?;
                let n = match t {
                    Value::Array(items) => items.len(),
                    Value::Bytes(b) => b.len(),
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
                };
                Ok(Value::Int(U256::from_u64(n as u64)))
            }
            ir::Expr::Cast { value, ty, .. } => {
                let v = self.eval_expr(value)?;
                let Value::Int(x) = v else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                };
                let bits = ty.int_bits().unwrap_or(256);
                Ok(Value::Int(x.truncate(bits)))
            }
            ir::Expr::StructLit { fields, span, .. } => {
                // Field expressions evaluate in source order (§7.3) and then
                // assemble into declaration order.
                let mut evaluated: Vec<(usize, Value)> = Vec::with_capacity(fields.len());
                for (slot, _, f) in fields {
                    evaluated.push((*slot, self.eval_expr(f)?));
                }
                evaluated.sort_by_key(|(slot, _)| *slot);
                let values: Vec<Value> = evaluated.into_iter().map(|(_, v)| v).collect();
                let words = 1 + values.iter().map(Value::words).sum::<u64>();
                self.alloc(words, *span)?;
                Ok(Value::Struct(values))
            }
            ir::Expr::ArrayLit { elements, span, .. } => {
                let mut values = Vec::with_capacity(elements.len());
                for el in elements {
                    values.push(self.eval_expr(el)?);
                }
                let words = 1 + values.iter().map(Value::words).sum::<u64>();
                self.alloc(words, *span)?;
                Ok(Value::Array(values))
            }
            ir::Expr::ArrayRepeat {
                element,
                count,
                span,
                ..
            } => {
                let one = self.eval_expr(element)?;
                // Checked, not saturating: a repeat whose footprint or element
                // count does not fit must trap before it is allocated, not
                // wrap past the memory cap into a `capacity overflow` panic.
                let words = one
                    .words()
                    .checked_mul(*count)
                    .and_then(|w| w.checked_add(1))
                    .ok_or(Control::Trap(TrapKind::MemoryLimit, *span))?;
                let count = usize::try_from(*count)
                    .map_err(|_| Control::Trap(TrapKind::MemoryLimit, *span))?;
                self.alloc(words, *span)?;
                // Even with a profile that allows the logical footprint, a
                // host vector cannot exceed `isize::MAX` bytes. Trap before
                // asking for it, so the check is deterministic and costs no
                // allocation; `try_reserve_exact` then covers an allocator
                // that refuses a representable but unavailable request.
                let max_count = (isize::MAX as usize) / std::mem::size_of::<Value>();
                if count > max_count {
                    return Err(Control::Trap(TrapKind::MemoryLimit, *span));
                }
                let mut out: Vec<Value> = Vec::new();
                if out.try_reserve_exact(count).is_err() {
                    return Err(Control::Trap(TrapKind::MemoryLimit, *span));
                }
                out.resize(count, one);
                Ok(Value::Array(out))
            }
            ir::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                self.charge(FUEL_SLICE)?;
                let t = self.eval_expr(target)?;
                let Value::Bytes(b) = t else {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                };
                let l = self.eval_expr(lo)?;
                let h = self.eval_expr(hi)?;
                let (Value::Int(l), Value::Int(h)) = (l, h) else {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                };
                if !l.fits_u64() || !h.fits_u64() {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                }
                // Compare in `u64` before converting: a host `usize` narrowing
                // must never turn an out-of-range bound into an in-range one.
                let (l, h) = (l.as_u64(), h.as_u64());
                if l > h || h > b.len() as u64 {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                }
                let (l, h) = (l as usize, h as usize);
                let out = b[l..h].to_vec();
                self.alloc(1 + out.len().div_ceil(32) as u64, *span)?;
                Ok(Value::Bytes(out))
            }
        }
    }

    fn eval_unary(&mut self, op: UnOp, v: Value, ty: &Type) -> Result<Value, Control> {
        match (op, v) {
            (UnOp::Not, Value::Bool(b)) => Ok(Value::Bool(!b)),
            (UnOp::BitNot, Value::Int(x)) => {
                let bits = ty.int_bits().unwrap_or(256);
                Ok(Value::Int(self.mask(x.complement(), bits)))
            }
            _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
        }
    }

    fn eval_binary(&mut self, op: BinOp, l: Value, r: Value, ty: &Type) -> Result<Value, Control> {
        match op {
            BinOp::Add => match (l, r) {
                (Value::Int(a), Value::Int(b)) => Ok(Value::Int(
                    self.mask(a.wrapping_add(b), ty.int_bits().unwrap_or(256)),
                )),
                (Value::Bytes(mut a), Value::Bytes(b)) => {
                    a.extend(b);
                    self.alloc(1 + a.len().div_ceil(32) as u64, Span::new(0, 0))?;
                    Ok(Value::Bytes(a))
                }
                _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
            },
            BinOp::Sub => self.int_bin(l, r, ty, |a, b| a.wrapping_sub(b)),
            BinOp::Mul => self.int_bin(l, r, ty, |a, b| a.wrapping_mul(b)),
            BinOp::Div => self.int_bin(l, r, ty, |a, b| a.div_rem(b).0),
            BinOp::Rem => self.int_bin(l, r, ty, |a, b| a.div_rem(b).1),
            BinOp::Shl => {
                let (Value::Int(a), Value::Int(b)) = (l, r) else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0)));
                };
                let bits = ty.int_bits().unwrap_or(256);
                let sh = b.shift_amount();
                Ok(Value::Int(self.mask(a.wrapping_shl(sh), bits)))
            }
            BinOp::Shr => {
                let (Value::Int(a), Value::Int(b)) = (l, r) else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0)));
                };
                let bits = ty.int_bits().unwrap_or(256);
                let sh = b.shift_amount();
                Ok(Value::Int(self.mask(a.wrapping_shr(sh), bits)))
            }
            BinOp::BitAnd => self.int_bin(l, r, ty, |a, b| a.and_bits(b)),
            BinOp::BitOr => self.int_bin(l, r, ty, |a, b| a.or_bits(b)),
            BinOp::BitXor => self.int_bin(l, r, ty, |a, b| a.xor_bits(b)),
            BinOp::And | BinOp::Or => {
                // Handled by short-circuit before eval_binary; defensive.
                let (Value::Bool(a), Value::Bool(b)) = (l, r) else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0)));
                };
                Ok(Value::Bool(if op == BinOp::And { a && b } else { a || b }))
            }
            BinOp::Eq => Ok(Value::Bool(l == r)),
            BinOp::Ne => Ok(Value::Bool(l != r)),
            BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                let (Value::Int(a), Value::Int(b)) = (l, r) else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0)));
                };
                let c = match op {
                    BinOp::Lt => a < b,
                    BinOp::Le => a <= b,
                    BinOp::Gt => a > b,
                    BinOp::Ge => a >= b,
                    _ => unreachable!(),
                };
                Ok(Value::Bool(c))
            }
        }
    }

    fn int_bin(
        &mut self,
        l: Value,
        r: Value,
        ty: &Type,
        f: impl FnOnce(U256, U256) -> U256,
    ) -> Result<Value, Control> {
        let (Value::Int(a), Value::Int(b)) = (l, r) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0)));
        };
        let bits = ty.int_bits().unwrap_or(256);
        Ok(Value::Int(self.mask(f(a, b), bits)))
    }

    fn eval_call(
        &mut self,
        name: &str,
        args: &[ir::Expr],
        ret: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        self.charge(FUEL_CALL)?;
        // A call creates frame `call_depth + 1`; exceeding the profile limit is
        // sticky and happens before the callee runs.
        if self.call_depth >= self.max_call_depth {
            return Err(Control::Trap(TrapKind::CallDepth, span));
        }
        let Some(f) = self.program.function(name).cloned() else {
            return Err(Control::Trap(TrapKind::CallDepth, span));
        };
        let mut values = Vec::with_capacity(args.len());
        for a in args {
            values.push(self.eval_expr(a)?);
        }
        self.call_depth += 1;
        self.env.push();
        for ((pname, _), v) in f.params.iter().zip(values) {
            if v.is_aggregate() {
                self.alloc(v.words(), span)?;
            }
            self.env.declare(pname, v, false);
        }
        let flow = self.exec_block(&f.body);
        self.env.pop();
        self.call_depth -= 1;
        match flow {
            Ok(Flow::Returned(v)) => Ok(v),
            Ok(Flow::Next) => {
                if ret.is_unit() {
                    Ok(Value::Unit)
                } else {
                    // The checker guarantees a return on all paths; a fall-off
                    // here is a defensive sticky trap.
                    Err(Control::Trap(TrapKind::CallDepth, span))
                }
            }
            Err(c) => Err(c),
        }
    }
}
