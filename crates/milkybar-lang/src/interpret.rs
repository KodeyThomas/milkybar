//! Reference tree-walking interpreter: width-masked 256-bit arithmetic, value-semantics aggregates and
//! fuel accounting. `assert` failure is `Reject`; `OutOfGas` and traps are sticky.

use std::collections::HashMap;

use crate::field;
use crate::ir::{self, BinOp, Builtin, FieldFn, IntFn, UnOp};
use crate::span::Span;
use crate::types::Type;
use crate::u256::U256;
use crate::value::{Value, const_to_value};

/// Reference fuel and resource profile (not the VM gas schedule).
#[derive(Debug, Clone, Copy)]
pub struct InterpOptions {
    /// Total step fuel.
    pub fuel: u64,
    /// Total bytes of aggregate memory the invocation may allocate.
    pub mem_bytes: u64,
    /// Maximum call depth (top-level test is depth 1).
    pub call_depth: u32,
    /// The value of `target_isa()`.
    pub isa: u16,
}

impl Default for InterpOptions {
    fn default() -> Self {
        Self {
            fuel: 10_000_000,
            mem_bytes: 64 * 1024 * 1024,
            call_depth: 256,
            isa: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapKind {
    IndexOutOfBounds,
    SliceOutOfBounds,
    CallDepth,
    MemoryLimit,
    DivisionByZero,
    ArithmeticOverflow,
}

impl TrapKind {
    pub fn name(self) -> &'static str {
        match self {
            TrapKind::IndexOutOfBounds => "IndexOutOfBounds",
            TrapKind::SliceOutOfBounds => "SliceOutOfBounds",
            TrapKind::CallDepth => "CallDepth",
            TrapKind::MemoryLimit => "MemoryLimit",
            TrapKind::DivisionByZero => "DivisionByZero",
            TrapKind::ArithmeticOverflow => "ArithmeticOverflow",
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

/// Why a direct call produced no value. Only [`CallFailure::Exit`] carries an execution `Outcome`.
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

/// Call one program function with already-evaluated arguments.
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

const FUEL_NODE: u64 = 1;
const FUEL_CALL: u64 = 10;
const FUEL_SLICE: u64 = 3;
/// Allocation fuel per 32-byte word.
const FUEL_ALLOC_PER_WORD: u64 = 3;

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

struct Machine<'p> {
    program: &'p ir::Program,
    env: Env,
    consts: HashMap<String, Value>,
    limit_fuel: u64,
    used_fuel: u64,
    limit_mem: u64,
    used_mem: u64,
    /// Current frame depth; the entry frame is depth 1.
    call_depth: u32,
    max_call_depth: u32,
    isa: u16,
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
            isa: opts.isa,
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

    /// Charge a copy of `v` once when it allocates aggregate storage.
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
        // Checked: an unrepresentable footprint traps `MemoryLimit`.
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
        // Convert before comparing so a `u64` index is never truncated in bounds.
        let Ok(index) = usize::try_from(ix.as_u64()) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        };
        if !ix.fits_u64() || index >= len {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        }
        Ok(index)
    }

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

    fn eval_expr(&mut self, mut e: &ir::Expr) -> Result<Value, Control> {
        // `declassify` is the identity and, like its zero bytecode, costs no fuel.
        while let ir::Expr::Declassify { value, .. } = e {
            e = value;
        }
        self.charge(FUEL_NODE)?;
        match e {
            ir::Expr::Declassify { value, .. } => self.eval_expr(value),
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
                if matches!(op, BinOp::Div | BinOp::Rem) && r == Value::Int(U256::ZERO) {
                    return Err(Control::Trap(TrapKind::DivisionByZero, e.span()));
                }
                if let (Value::Int(a), Value::Int(b), Some(bits)) = (&l, &r, ty.int_bits())
                    && op.overflows(*a, *b, bits)
                {
                    return Err(Control::Trap(TrapKind::ArithmeticOverflow, e.span()));
                }
                self.eval_binary(*op, l, r, ty)
            }
            ir::Expr::Call {
                name,
                args,
                ret,
                span,
            } => self.eval_call(name, args, ret, *span),
            ir::Expr::Builtin {
                builtin,
                args,
                ty,
                span,
            } => {
                let mut values = Vec::with_capacity(args.len());
                for a in args {
                    values.push(self.eval_expr(a)?);
                }
                self.eval_builtin(*builtin, values, ty, *span)
            }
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
                let x = match self.eval_expr(value)? {
                    Value::Int(x) => x,
                    Value::Bool(b) => U256::from_u64(b.into()),
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
                };
                let bits = ty.int_bits().unwrap_or(256);
                if x > U256::mask(bits) {
                    return Err(Control::Trap(TrapKind::ArithmeticOverflow, e.span()));
                }
                Ok(Value::Int(x))
            }
            ir::Expr::StructLit { fields, span, .. } => {
                // Evaluate in source order, assemble in declaration order.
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
                // Checked: an oversized repeat traps before allocation.
                let words = one
                    .words()
                    .checked_mul(*count)
                    .and_then(|w| w.checked_add(1))
                    .ok_or(Control::Trap(TrapKind::MemoryLimit, *span))?;
                let count = usize::try_from(*count)
                    .map_err(|_| Control::Trap(TrapKind::MemoryLimit, *span))?;
                self.alloc(words, *span)?;
                // A host vector cannot exceed `isize::MAX` bytes; trap deterministically before asking.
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
                // Compare in `u64` before narrowing to `usize`.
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
        match (op, v, ty) {
            (UnOp::Not, Value::Bool(b), _) => Ok(Value::Bool(!b)),
            (UnOp::Neg, Value::Int(x), Type::Field(id)) => {
                Ok(Value::Int(field::neg(x, self.program.fields[*id].modulus)))
            }
            (UnOp::BitNot, Value::Int(x), _) => {
                let bits = ty.int_bits().unwrap_or(256);
                Ok(Value::Int(self.mask(x.complement(), bits)))
            }
            _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
        }
    }

    fn eval_binary(&mut self, op: BinOp, l: Value, r: Value, ty: &Type) -> Result<Value, Control> {
        if let (Type::Field(id), Value::Int(a), Value::Int(b)) = (ty, &l, &r) {
            let m = self.program.fields[*id].modulus;
            let v = match op {
                BinOp::Add => field::add(*a, *b, m),
                BinOp::Sub => field::sub(*a, *b, m),
                BinOp::Mul => field::mul(*a, *b, m),
                // `eval_expr` traps on a zero divisor first.
                BinOp::Div => field::mul(*a, field::inv(*b, m).unwrap_or_default(), m),
                _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
            };
            return Ok(Value::Int(v));
        }
        match (op, l, r) {
            (BinOp::Eq, l, r) => Ok(Value::Bool(l == r)),
            (BinOp::Ne, l, r) => Ok(Value::Bool(l != r)),
            (BinOp::Add, Value::Bytes(mut a), Value::Bytes(b)) => {
                a.extend(b);
                self.alloc(1 + a.len().div_ceil(32) as u64, Span::new(0, 0))?;
                Ok(Value::Bytes(a))
            }
            // `&&`/`||` short-circuit before reaching here; defensive.
            (BinOp::And, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a && b)),
            (BinOp::Or, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a || b)),
            (op, Value::Int(a), Value::Int(b)) => match op.wrapping(a, b) {
                Some(x) => Ok(Value::Int(self.mask(x, ty.int_bits().unwrap_or(256)))),
                None => op
                    .compare(&a, &b)
                    .map(Value::Bool)
                    .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
            },
            _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
        }
    }

    /// `checked_*` and `saturating_*` on `bits`-bit operands, where `ty` is the result type.
    fn eval_int_builtin(
        &mut self,
        f: IntFn,
        a: U256,
        b: U256,
        ty: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        let bits = match ty {
            Type::Struct(id) => self.program.structs[*id].fields[1].1.int_bits(),
            _ => ty.int_bits(),
        }
        .unwrap_or(256);
        let (v, ok) = f.eval(a, b, bits);
        Ok(match (f.saturating, ok) {
            (false, _) => {
                // Charged as the struct literal `Checked { ok, v }`.
                self.alloc(3, span)?;
                Value::Struct(vec![Value::Bool(ok), Value::Int(v)])
            }
            (true, true) => Value::Int(v),
            (true, false) if f.op == BinOp::Sub => Value::Int(U256::default()),
            (true, false) => Value::Int(U256::mask(bits)),
        })
    }

    /// A built-in on evaluated arguments: the field built-ins run on the native arithmetic of
    /// `field`, and `Checked` results are `{ ok, v }` with `v = 0` when `ok` is false.
    fn eval_builtin(
        &mut self,
        builtin: Builtin,
        args: Vec<Value>,
        ty: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, span);
        let (id, f) = match builtin {
            Builtin::Field(id, f) => (id, f),
            Builtin::Select => {
                let [Value::Bool(c), a, b] = <[Value; 3]>::try_from(args).map_err(|_| bad())?
                else {
                    return Err(bad());
                };
                return Ok(if c { a } else { b });
            }
            Builtin::Int(f) => {
                let [Value::Int(a), Value::Int(b)] =
                    <[Value; 2]>::try_from(args).map_err(|_| bad())?
                else {
                    return Err(bad());
                };
                return self.eval_int_builtin(f, a, b, ty, span);
            }
        };
        let def = &self.program.fields[id];
        let (m, z) = (def.modulus, def.z);
        let k = field::byte_len(m) as usize;
        let int = |v: &Value| match v {
            Value::Int(x) => Some(*x),
            _ => None,
        };
        // An array of `u8` as a big-endian integer of up to 64 bytes: `(lo, hi)`.
        let wide = |v: &Value, le: bool| {
            let Value::Array(items) = v else { return None };
            let mut bytes: Vec<u8> = items
                .iter()
                .map(|b| int(b).map(|x| x.as_u64() as u8))
                .collect::<Option<_>>()?;
            if le {
                bytes.reverse();
            }
            let (mut lo, mut hi) = (U256::ZERO, U256::ZERO);
            for b in bytes {
                hi = hi.wrapping_shl(8).or_bits(lo.wrapping_shr(248));
                lo = lo.wrapping_shl(8).or_bits(U256::from_u64(b.into()));
            }
            Some((lo, hi))
        };
        let checked = |v: Option<U256>| {
            Value::Struct(vec![
                Value::Bool(v.is_some()),
                Value::Int(v.unwrap_or_default()),
            ])
        };
        let canonical = |x: U256| (x < m).then_some(x);
        let x = args.first().and_then(int);
        let v = match (f, x) {
            (FieldFn::Inv, Some(a)) => match field::inv(a, m) {
                Some(i) => Value::Int(i),
                None => return Err(Control::Trap(TrapKind::DivisionByZero, span)),
            },
            (FieldFn::TryInv, Some(a)) => checked(field::inv(a, m)),
            (FieldFn::Sqrt, Some(a)) => checked(field::sqrt(a, m, z)),
            (FieldFn::Pow, Some(a)) => {
                let e = args.get(1).and_then(int).ok_or_else(bad)?;
                Value::Int(field::pow(a, e, m))
            }
            (FieldFn::ToU256, Some(a)) => Value::Int(a),
            (FieldFn::ToLeBytes | FieldFn::ToBeBytes, Some(a)) => {
                let mut bytes: Vec<Value> = (0..k)
                    .map(|i| Value::Int(a.wrapping_shr(8 * i as u32).truncate(8)))
                    .collect();
                if f == FieldFn::ToBeBytes {
                    bytes.reverse();
                }
                Value::Array(bytes)
            }
            (FieldFn::FromU256, Some(a)) => checked(canonical(a)),
            (FieldFn::Reduce, Some(a)) => Value::Int(field::reduce_wide(a, U256::ZERO, m)),
            (FieldFn::ReduceWide, Some(lo)) => {
                let hi = args.get(1).and_then(int).ok_or_else(bad)?;
                Value::Int(field::reduce_wide(lo, hi, m))
            }
            (FieldFn::FromLeBytes | FieldFn::FromBeBytes, None) => {
                let (lo, _) = wide(&args[0], f == FieldFn::FromLeBytes).ok_or_else(bad)?;
                checked(canonical(lo))
            }
            (FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes, None) => {
                let (lo, hi) = wide(&args[0], f == FieldFn::ReduceLeBytes).ok_or_else(bad)?;
                Value::Int(field::reduce_wide(lo, hi, m))
            }
            _ => return Err(bad()),
        };
        if v.is_aggregate() {
            self.alloc(v.words(), span)?;
        }
        Ok(v)
    }

    fn eval_call(
        &mut self,
        name: &str,
        args: &[ir::Expr],
        ret: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        self.charge(FUEL_CALL)?;
        if name == crate::TARGET_ISA {
            return Ok(Value::Int(U256::from_u64(self.isa.into())));
        }
        // Exceeding the depth limit is sticky and precedes the callee.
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
                    // Unreachable after checking; defensive sticky trap.
                    Err(Control::Trap(TrapKind::CallDepth, span))
                }
            }
            Err(c) => Err(c),
        }
    }
}
