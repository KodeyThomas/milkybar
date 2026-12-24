mod watch;
mod wide;

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use crate::field;
use crate::int::IntType;
use crate::ir::{self, BinOp, Blame, Builtin, FieldFn, IntFn, Modulus, UnOp};
use crate::span::Span;
use crate::types::{Type, WordModulus};
use crate::u256::U256;
use crate::value::{Value, bytes_words, const_to_value};
use watch::{Unwatched, Watch, Watching};
use wide::clamped;

pub use watch::{Evaluated, Evaluation, Part, PartKind, PartResult, Side, condition_sides};

#[derive(Debug, Clone, Copy)]
pub struct InterpOptions {
    pub fuel: u64,
    pub mem_bytes: u64,
    pub call_depth: u32,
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
            Self::IndexOutOfBounds => "IndexOutOfBounds",
            Self::SliceOutOfBounds => "SliceOutOfBounds",
            Self::CallDepth => "CallDepth",
            Self::MemoryLimit => "MemoryLimit",
            Self::DivisionByZero => "DivisionByZero",
            Self::ArithmeticOverflow => "ArithmeticOverflow",
        }
    }
}

/// The calls in the source that were open when a run stopped.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OpenCalls {
    /// Innermost first.
    pub sites: Vec<Span>,
    /// The outermost operator among them, which answers for its implementation.
    pub operator: Option<Span>,
}

impl OpenCalls {
    pub fn new(mut sites: Vec<Span>, operators: &HashSet<Span>) -> Self {
        sites.retain(|site| site.start < site.end);
        let operator = sites.iter().rfind(|site| operators.contains(site)).copied();
        Self { sites, operator }
    }
}

#[derive(Debug, Clone)]
pub enum Outcome {
    Ok {
        fuel_used: u64,
        mem_used: u64,
    },
    Reject {
        span: Span,
        blame: Option<Blame>,
        open: OpenCalls,
        fuel_used: u64,
        mem_used: u64,
    },
    Trap {
        kind: TrapKind,
        span: Span,
        open: OpenCalls,
        fuel_used: u64,
        mem_used: u64,
    },
    OutOfGas {
        fuel_used: u64,
        mem_used: u64,
    },
}

impl Outcome {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }

    pub fn span(&self) -> Option<Span> {
        match self {
            Self::Ok { .. } | Self::OutOfGas { .. } => None,
            Self::Reject { span, .. } | Self::Trap { span, .. } => Some(*span),
        }
    }
}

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

pub fn call_function(
    program: &ir::Program,
    name: &str,
    args: Vec<Value>,
    opts: &InterpOptions,
) -> Result<Value, CallFailure> {
    call(program, name, args, opts, &mut Unwatched)
}

/// As `call_function`, and tells what the assertions at these spans of the function evaluated. It
/// keeps the first `limit - 1` evaluations of each and the last one.
pub fn call_function_watched(
    program: &ir::Program,
    name: &str,
    args: Vec<Value>,
    opts: &InterpOptions,
    assertions: &[Span],
    limit: usize,
) -> (Result<Value, CallFailure>, Vec<Evaluated>) {
    let mut watch = Watching::new(assertions, limit);
    let result = call(program, name, args, opts, &mut watch);
    (result, watch.evaluated)
}

fn call<'p, W: Watch<'p>>(
    program: &'p ir::Program,
    name: &str,
    args: Vec<Value>,
    opts: &InterpOptions,
    watch: &mut W,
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
    let mut machine = Machine::new(program, opts, watch);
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

pub fn run_tests(program: &ir::Program, opts: &InterpOptions) -> Vec<TestOutcome> {
    let mut out = Vec::new();
    for t in &program.tests {
        let mut watch = Unwatched;
        let mut machine = Machine::new(program, opts, &mut watch);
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
const FUEL_ALLOC_PER_WORD: u64 = 3;

#[derive(Debug)]
struct Local<'p> {
    name: &'p str,
    value: Value,
    mutable: bool,
}

#[derive(Debug, Default)]
struct Env<'p> {
    locals: Vec<Local<'p>>,
    scopes: Vec<usize>,
}

impl<'p> Env<'p> {
    fn push(&mut self) {
        self.scopes.push(self.locals.len());
    }

    fn pop(&mut self) {
        if let Some(start) = self.scopes.pop() {
            self.locals.truncate(start);
        }
    }

    fn declare(&mut self, name: &'p str, value: Value, mutable: bool) {
        self.locals.push(Local {
            name,
            value,
            mutable,
        });
    }

    fn slot(&self, name: &str) -> Option<usize> {
        self.locals
            .iter()
            .rposition(|l| l.name.len() == name.len() && l.name.bytes().eq(name.bytes()))
    }
}

enum Root {
    Local(usize),
    Const(usize),
}

struct Path {
    root: Root,
    steps: Vec<usize>,
    last: Option<usize>,
}

impl Path {
    fn new(root: Root) -> Self {
        Self {
            root,
            steps: Vec::new(),
            last: None,
        }
    }

    fn step(mut self, i: usize) -> Self {
        self.steps.extend(self.last.replace(i));
        self
    }
}

enum Read {
    Path(Path),
    Byte(u8),
}

fn is_path(mut e: &ir::Expr) -> bool {
    loop {
        match e {
            ir::Expr::Local { .. } | ir::Expr::Const { .. } => return true,
            ir::Expr::Index { base, .. } | ir::Expr::Field { base, .. } => e = base,
            ir::Expr::Declassify { value, .. } => e = value,
            _ => return false,
        }
    }
}

fn optional(is_some: bool, value: Value) -> Value {
    let index = Value::Int(U256::from_u64(is_some.into()));
    Value::Struct(vec![index, value].into())
}

#[inline]
fn checked(int: IntType, op: BinOp, a: U256, b: U256, e: &ir::Expr) -> Result<Value, Control> {
    match int.overflowing(op, a, b) {
        Some((word, false)) => Ok(Value::Int(word)),
        Some((_, true)) => Err(Control::Trap(TrapKind::ArithmeticOverflow, e.span())),
        None => Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
    }
}

const ITEMS: usize = 1;

fn elements(fields: &[Value]) -> Option<&[Value]> {
    let [Value::Int(length), Value::Array(items)] = fields else {
        return None;
    };
    items.get(..usize::try_from(length.to_u64()?).ok()?)
}

fn content(fixed_bytes: Value) -> Option<Vec<Value>> {
    let Value::Struct(mut fields) = fixed_bytes else {
        return None;
    };
    match fields.pop() {
        Some(Value::Array(items)) => Some(items.into_vec()),
        _ => None,
    }
}

fn copied_words(v: &Value) -> Option<u64> {
    v.is_aggregate().then(|| v.words())
}

#[derive(Debug)]
enum Control {
    Reject(Span, Option<Blame>),
    Trap(TrapKind, Span),
    OutOfGas,
}

enum Flow {
    Next,
    Returned(Value),
}

struct Machine<'p, 'w, W> {
    program: &'p ir::Program,
    watch: &'w mut W,
    env: Env<'p>,
    funcs: HashMap<&'p str, &'p ir::FuncDef>,
    const_slots: HashMap<&'p str, usize>,
    consts: Vec<Value>,
    limit_fuel: u64,
    used_fuel: u64,
    limit_mem: u64,
    used_mem: u64,
    call_depth: u32,
    max_call_depth: u32,
    isa: u16,
    open_calls: Vec<Span>,
}

impl<'p, 'w, W: Watch<'p>> Machine<'p, 'w, W> {
    fn new(program: &'p ir::Program, opts: &InterpOptions, watch: &'w mut W) -> Self {
        let mut funcs = HashMap::with_capacity(program.funcs.len());
        for f in &program.funcs {
            funcs.entry(f.name.as_str()).or_insert(f);
        }
        Self {
            program,
            watch,
            env: Env::default(),
            funcs,
            const_slots: (program.consts.iter().enumerate())
                .map(|(i, c)| (c.name.as_str(), i))
                .collect(),
            consts: (program.consts.iter())
                .map(|c| const_to_value(&c.value, &c.ty, &program.structs))
                .collect(),
            limit_fuel: opts.fuel,
            used_fuel: 0,
            limit_mem: opts.mem_bytes,
            used_mem: 0,
            call_depth: 1,
            max_call_depth: opts.call_depth,
            isa: opts.isa,
            open_calls: Vec::new(),
        }
    }

    fn run_test(&mut self, t: &'p ir::TestDef) -> Outcome {
        self.env.push();
        let result = self.exec_block(&t.body);
        self.env.pop();
        self.finish(result)
    }

    fn finish(&mut self, result: Result<Flow, Control>) -> Outcome {
        let open_calls = std::mem::take(&mut self.open_calls);
        let open = || OpenCalls::new(open_calls, &self.program.operator_calls);
        match result {
            Ok(_) => Outcome::Ok {
                fuel_used: self.used_fuel,
                mem_used: self.used_mem,
            },
            Err(Control::Reject(span, blame)) => Outcome::Reject {
                span,
                blame,
                open: open(),
                fuel_used: self.used_fuel,
                mem_used: self.used_mem,
            },
            Err(Control::Trap(kind, span)) => Outcome::Trap {
                kind,
                span,
                open: open(),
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

    fn charge_copy(&mut self, words: Option<u64>, span: Span) -> Result<(), Control> {
        words.map_or(Ok(()), |words| self.alloc(words, span))
    }

    fn local_slot(&mut self, name: &str, span: Span) -> Result<usize, Control> {
        let slot = self
            .env
            .slot(name)
            .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, span))?;
        self.charge_copy(copied_words(&self.env.locals[slot].value), span)?;
        Ok(slot)
    }

    fn local_path(&mut self, name: &str, span: Span) -> Result<Path, Control> {
        Ok(Path::new(Root::Local(self.local_slot(name, span)?)))
    }

    fn at(&self, path: &Path) -> &Value {
        fn item(v: &Value, i: usize) -> &Value {
            match v {
                Value::Array(items) | Value::Struct(items) => &items[i],
                _ => unreachable!("each step was checked when it was added"),
            }
        }
        let root = match path.root {
            Root::Local(slot) => &self.env.locals[slot].value,
            Root::Const(slot) => &self.consts[slot],
        };
        let base = path.steps.iter().fold(root, |v, &i| item(v, i));
        path.last.map_or(base, |i| item(base, i))
    }

    fn index_path(&mut self, base: Path, ix: Value, span: Span) -> Result<Read, Control> {
        let trap = || Control::Trap(TrapKind::IndexOutOfBounds, span);
        let ix = clamped(&ix).ok_or_else(trap)?;
        let (i, words) = match self.at(&base) {
            Value::Array(items) => {
                let i = self.index_of(ix, items.len(), span)?;
                (i, copied_words(&items[i]))
            }
            Value::Struct(fields) => {
                let items = elements(fields).ok_or_else(trap)?;
                let i = self.index_of(ix, items.len(), span)?;
                self.charge_copy(copied_words(&items[i]), span)?;
                return Ok(Read::Path(base.step(ITEMS).step(i)));
            }
            Value::Bytes(b) => return Ok(Read::Byte(b[self.index_of(ix, b.len(), span)?])),
            _ => return Err(trap()),
        };
        self.charge_copy(words, span)?;
        Ok(Read::Path(base.step(i)))
    }

    fn field_path(&mut self, base: Path, field: usize, span: Span) -> Result<Path, Control> {
        let Value::Struct(fields) = self.at(&base) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        };
        self.charge_copy(copied_words(&fields[field]), span)?;
        Ok(base.step(field))
    }

    fn eval_path(&mut self, e: &'p ir::Expr) -> Result<Path, Control> {
        match self.eval_read(e)? {
            Read::Path(path) => Ok(path),
            Read::Byte(_) => Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
        }
    }

    fn eval_read(&mut self, mut e: &'p ir::Expr) -> Result<Read, Control> {
        while let ir::Expr::Declassify { value, .. } = e {
            e = value;
        }
        self.charge(FUEL_NODE)?;
        Ok(Read::Path(match e {
            ir::Expr::Local { name, span, .. } => self.local_path(name, *span)?,
            ir::Expr::Const { name, span, .. } => {
                let slot = *self
                    .const_slots
                    .get(name.as_str())
                    .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, *span))?;
                self.alloc(self.consts[slot].words(), *span)?;
                Path::new(Root::Const(slot))
            }
            ir::Expr::Index { base, index, .. } => {
                let base = self.eval_path(base)?;
                let ix = self.eval_expr(index)?;
                return self.index_path(base, ix, e.span());
            }
            ir::Expr::Field { base, field, .. } => {
                let base = self.eval_path(base)?;
                self.field_path(base, *field, e.span())?
            }
            _ => unreachable!("callers check `is_path`"),
        }))
    }

    fn alloc(&mut self, words: u64, span: Span) -> Result<(), Control> {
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

    fn index_of(&self, ix: U256, len: usize, span: Span) -> Result<usize, Control> {
        let Ok(index) = usize::try_from(ix.as_u64()) else {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        };
        if !ix.fits_u64() || index >= len {
            return Err(Control::Trap(TrapKind::IndexOutOfBounds, span));
        }
        Ok(index)
    }

    fn exec_block(&mut self, b: &'p ir::Block) -> Result<Flow, Control> {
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

    fn exec_stmt(&mut self, s: &'p ir::Stmt) -> Result<Flow, Control> {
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
                let (mut i, end, int) = match (start_v, end_v, ty.int()) {
                    (Value::Int(start), Value::Int(end), Some(int)) => (start, end, int),
                    (Value::Wide(start), Value::Wide(end), _) => {
                        return self.wide_for(var, (start, end), body, *span);
                    }
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, *span)),
                };
                while int.compare(i, end).is_lt() {
                    self.charge(FUEL_NODE)?;
                    self.env.push();
                    self.env.declare(var, Value::Int(i), false);
                    let flow = self.exec_block(body)?;
                    self.env.pop();
                    if let Flow::Returned(v) = flow {
                        return Ok(Flow::Returned(v));
                    }
                    i = i.wrapping_add(U256::ONE);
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
            ir::Stmt::Assert { cond, blame, span } => {
                if W::ON {
                    let depth = self.call_depth;
                    self.watch.begin(self.program, cond, *span, depth);
                }
                let c = self.eval_expr(cond);
                if W::ON && self.call_depth == watch::ENTRY_DEPTH {
                    self.watch.end();
                }
                match c? {
                    Value::Bool(true) => Ok(Flow::Next),
                    Value::Bool(false) => Err(Control::Reject(*span, *blame)),
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, *span)),
                }
            }
        }
    }

    fn place_path(&mut self, p: &'p ir::Place) -> Result<Path, Control> {
        let here = Span::new(0, 0);
        match p {
            ir::Place::Local { name } => self.local_path(name, here),
            ir::Place::Index { base, index } => {
                let ix = self.eval_expr(index)?;
                let base = self.place_path(base)?;
                match self.index_path(base, ix, index.span())? {
                    Read::Path(path) => Ok(path),
                    Read::Byte(_) => Err(Control::Trap(TrapKind::IndexOutOfBounds, index.span())),
                }
            }
            ir::Place::Field { base, field, .. } => {
                let base = self.place_path(base)?;
                self.field_path(base, *field, here)
            }
        }
    }

    fn take_place(&mut self, p: &'p ir::Place) -> Result<Value, Control> {
        let path = self.place_path(p)?;
        Ok(match (p, &path.root) {
            (ir::Place::Local { .. }, &Root::Local(slot)) => {
                std::mem::replace(&mut self.env.locals[slot].value, Value::Unit)
            }
            _ => self.at(&path).clone(),
        })
    }

    fn assign_place(&mut self, p: &'p ir::Place, v: Value) -> Result<(), Control> {
        match p {
            ir::Place::Local { name } => {
                match (self.env.slot(name)).map(|slot| &mut self.env.locals[slot]) {
                    Some(local) if local.mutable => {
                        local.value = v;
                        Ok(())
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
                }
            }
            ir::Place::Index { base, index } => {
                let ix = clamped(&self.eval_expr(index)?)
                    .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, index.span()))?;
                let mut base_v = self.take_place(base)?;
                match &mut base_v {
                    Value::Array(items) => {
                        let i = self.index_of(ix, items.len(), index.span())?;
                        items[i] = v;
                    }
                    Value::Struct(fields) => {
                        let len = elements(fields).map_or(0, <[_]>::len);
                        let i = self.index_of(ix, len, index.span())?;
                        if let Value::Array(items) = &mut fields[ITEMS] {
                            items[i] = v;
                        }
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
                let mut base_v = self.take_place(base)?;
                match &mut base_v {
                    Value::Struct(fields) => fields[*field] = v,
                    _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
                }
                self.assign_place(base, base_v)
            }
        }
    }

    fn eval_watched(&mut self, e: &'p ir::Expr) -> Result<Value, Control> {
        let at = self.watch.start(e);
        let value = self.eval_expr(e)?;
        self.watch.done(at, &value);
        Ok(value)
    }

    fn eval_expr(&mut self, mut e: &'p ir::Expr) -> Result<Value, Control> {
        if W::ON && self.watch.wants(e, self.call_depth) {
            return self.eval_watched(e);
        }
        while let ir::Expr::Declassify { value, .. } = e {
            e = value;
        }
        if let ir::Expr::Local { name, span, .. } = e {
            self.charge(FUEL_NODE)?;
            let slot = self.local_slot(name, *span)?;
            return Ok(self.env.locals[slot].value.clone());
        }
        if is_path(e) {
            return Ok(match self.eval_read(e)? {
                Read::Path(path) => self.at(&path).clone(),
                Read::Byte(b) => Value::Int(U256::from_u64(b.into())),
            });
        }
        self.charge(FUEL_NODE)?;
        match e {
            ir::Expr::Declassify { value, .. } => self.eval_expr(value),
            ir::Expr::Match {
                subject,
                arms,
                span,
                ..
            } => self.eval_match(subject, arms, *span),
            ir::Expr::Int { value, .. } => Ok(Value::Int(*value)),
            ir::Expr::Wide { value, ty, span } => self.wide_literal(value, ty, *span),
            ir::Expr::Bool { value, .. } => Ok(Value::Bool(*value)),
            ir::Expr::Bytes { value, span, .. } => {
                self.alloc(bytes_words(value.len()), *span)?;
                Ok(Value::Bytes(value.clone()))
            }
            ir::Expr::Unit { .. } => Ok(Value::Unit),
            ir::Expr::Local { .. } | ir::Expr::Const { .. } => {
                unreachable!("read as a path above")
            }
            ir::Expr::Unary {
                op, operand, ty, ..
            } => {
                let v = self.eval_expr(operand)?;
                self.eval_unary(*op, v, ty, e)
            }
            ir::Expr::Binary {
                op, lhs, rhs, ty, ..
            } => {
                let l = self.eval_expr(lhs)?;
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
                let (a, b) = match (l, r) {
                    (Value::Int(a), Value::Int(b)) => (a, b),
                    (l, r) if matches!(l, Value::Wide(_)) || matches!(r, Value::Wide(_)) => {
                        return self.wide_binary(*op, l, &r, ty, e);
                    }
                    (l, r) => return self.eval_binary(*op, l, r, ty, e.span()),
                };
                if let Some(int) = ty.int() {
                    return checked(int, *op, a, b, e);
                }
                let order = if a.top_bit() == b.top_bit() {
                    a.cmp(&b)
                } else {
                    let int = ir::expr_type(lhs).int();
                    int.map_or_else(|| a.cmp(&b), |int| int.compare(a, b))
                };
                match op.compare(&order, &Ordering::Equal) {
                    Some(holds) => Ok(Value::Bool(holds)),
                    None => self.eval_binary(*op, Value::Int(a), Value::Int(b), ty, e.span()),
                }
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
                        self.charge_copy(copied_words(&v), e.span())?;
                        Ok(v)
                    }
                    _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span())),
                }
            }
            ir::Expr::Index { base, index, .. } => {
                let b = self.eval_expr(base)?;
                let ix = clamped(&self.eval_expr(index)?)
                    .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, e.span()))?;
                match b {
                    Value::Array(items) => {
                        let i = self.index_of(ix, items.len(), e.span())?;
                        let v = items.into_iter().nth(i).expect("index checked");
                        self.charge_copy(copied_words(&v), e.span())?;
                        Ok(v)
                    }
                    Value::Struct(fields) => {
                        let items = elements(&fields).unwrap_or_default();
                        let v = items[self.index_of(ix, items.len(), e.span())?].clone();
                        self.charge_copy(copied_words(&v), e.span())?;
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
                let len = |t: &Value| match t {
                    Value::Array(items) => Some(items.len()),
                    Value::Bytes(b) => Some(b.len()),
                    _ => None,
                };
                let n = if is_path(target) {
                    let path = self.eval_path(target)?;
                    len(self.at(&path))
                } else {
                    len(&self.eval_expr(target)?)
                }
                .ok_or(Control::Trap(TrapKind::IndexOutOfBounds, e.span()))?;
                Ok(Value::Int(U256::from_u64(n as u64)))
            }
            ir::Expr::Cast { value, ty, .. } => {
                let from = ir::expr_type(value);
                match (self.eval_expr(value)?, from.int(), ty.int()) {
                    (Value::Int(x), Some(from), Some(to)) => (from.cast(x, to))
                        .map(Value::Int)
                        .ok_or(Control::Trap(TrapKind::ArithmeticOverflow, e.span())),
                    (Value::Bool(b), _, Some(_)) => Ok(Value::Int(U256::from_u64(b.into()))),
                    (x, _, _) => self.wide_cast(x, &from, ty, e.span()),
                }
            }
            ir::Expr::StructLit { fields, span, .. } => {
                let mut evaluated: Vec<(usize, Value)> = Vec::with_capacity(fields.len());
                for (slot, _, f) in fields {
                    evaluated.push((*slot, self.eval_expr(f)?));
                }
                evaluated.sort_by_key(|(slot, _)| *slot);
                let values: Vec<Value> = evaluated.into_iter().map(|(_, v)| v).collect();
                let words = 1 + values.iter().map(Value::words).sum::<u64>();
                self.alloc(words, *span)?;
                Ok(Value::Struct(values.into()))
            }
            ir::Expr::ArrayLit { elements, span, .. } => {
                let mut values = Vec::with_capacity(elements.len());
                for el in elements {
                    values.push(self.eval_expr(el)?);
                }
                let words = 1 + values.iter().map(Value::words).sum::<u64>();
                self.alloc(words, *span)?;
                Ok(Value::Array(values.into()))
            }
            ir::Expr::ArrayRepeat {
                element,
                count,
                span,
                ..
            } => {
                let one = self.eval_expr(element)?;
                let words = one
                    .words()
                    .checked_mul(*count)
                    .and_then(|w| w.checked_add(1))
                    .ok_or(Control::Trap(TrapKind::MemoryLimit, *span))?;
                let count = usize::try_from(*count)
                    .map_err(|_| Control::Trap(TrapKind::MemoryLimit, *span))?;
                self.alloc(words, *span)?;
                let max_count = (isize::MAX as usize) / std::mem::size_of::<Value>();
                if count > max_count {
                    return Err(Control::Trap(TrapKind::MemoryLimit, *span));
                }
                let mut out: Vec<Value> = Vec::new();
                if out.try_reserve_exact(count).is_err() {
                    return Err(Control::Trap(TrapKind::MemoryLimit, *span));
                }
                out.resize(count, one);
                Ok(Value::Array(out.into()))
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
                let Some((l, h)) = clamped(&l).zip(clamped(&h)) else {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                };
                if !l.fits_u64() || !h.fits_u64() {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                }
                let (l, h) = (l.as_u64(), h.as_u64());
                if l > h || h > b.len() as u64 {
                    return Err(Control::Trap(TrapKind::SliceOutOfBounds, *span));
                }
                let (l, h) = (l as usize, h as usize);
                let out = b[l..h].to_vec();
                self.alloc(bytes_words(out.len()), *span)?;
                Ok(Value::Bytes(out))
            }
        }
    }

    fn eval_match(
        &mut self,
        subject: &'p ir::Expr,
        arms: &'p [ir::Arm],
        span: Span,
    ) -> Result<Value, Control> {
        let bad = || Control::Trap(TrapKind::IndexOutOfBounds, span);
        let (Type::Struct(id), Value::Struct(mut fields)) =
            (ir::expr_type(subject), self.eval_expr(subject)?)
        else {
            return Err(bad());
        };
        let Some(Value::Int(tag)) = fields.first() else {
            return Err(bad());
        };
        let tag = tag.to_u64();
        let arm = (arms.iter())
            .find(|arm| tag == Some(arm.variant as u64))
            .ok_or_else(bad)?;
        let payload = self.program.structs[id].variants[arm.variant]
            .fields
            .clone();
        self.env.push();
        for ((name, _), value) in arm.bindings.iter().zip(fields.drain(payload)) {
            self.charge_copy(copied_words(&value), arm.span)?;
            self.env.declare(name, value, false);
        }
        let value = self.eval_expr(&arm.value)?;
        self.env.pop();
        Ok(value)
    }

    fn eval_unary(
        &mut self,
        op: UnOp,
        v: Value,
        ty: &Type,
        e: &ir::Expr,
    ) -> Result<Value, Control> {
        match (op, v, ty) {
            (UnOp::Not, Value::Bool(b), _) => Ok(Value::Bool(!b)),
            (op, Value::Wide(x), ty) => self.wide_unary(op, x, ty, e.span()),
            (UnOp::Neg, Value::Int(x), Type::Field(id)) => {
                let Modulus::Word(WordModulus { m, .. }) = self.program.fields[*id].modulus else {
                    return Err(Control::Trap(TrapKind::IndexOutOfBounds, e.span()));
                };
                Ok(Value::Int(field::neg(x, m)))
            }
            (UnOp::Neg, Value::Int(x), Type::I(bits)) => {
                checked(IntType::signed(*bits), BinOp::Sub, U256::ZERO, x, e)
            }
            (UnOp::BitNot, Value::Int(x), Type::U(bits)) => {
                Ok(Value::Int(x.complement().truncate(bits.width())))
            }
            _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
        }
    }

    fn eval_binary(
        &mut self,
        op: BinOp,
        l: Value,
        r: Value,
        ty: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        if let (Type::Field(id), Value::Int(a), Value::Int(b)) = (ty, &l, &r)
            && let Modulus::Word(WordModulus { m, .. }) = self.program.fields[*id].modulus
        {
            let v = match op {
                BinOp::Add => field::add(*a, *b, m),
                BinOp::Sub => field::sub(*a, *b, m),
                BinOp::Mul => field::mul(*a, *b, m),
                BinOp::Div => field::mul(*a, field::inv(b, &m).unwrap_or_default(), m),
                _ => return Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
            };
            return Ok(Value::Int(v));
        }
        match (op, l, r) {
            (BinOp::Eq, l, r) => Ok(Value::Bool(l == r)),
            (BinOp::Ne, l, r) => Ok(Value::Bool(l != r)),
            (BinOp::Add, Value::Bytes(mut a), Value::Bytes(b)) => {
                a.extend(b);
                self.alloc(bytes_words(a.len()), span)?;
                Ok(Value::Bytes(a))
            }
            (BinOp::And, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a && b)),
            (BinOp::Or, Value::Bool(a), Value::Bool(b)) => Ok(Value::Bool(a || b)),
            _ => Err(Control::Trap(TrapKind::IndexOutOfBounds, Span::new(0, 0))),
        }
    }

    fn eval_int_builtin(
        &mut self,
        f: IntFn,
        a: U256,
        b: U256,
        ty: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        let bits = match ty {
            Type::Struct(id) => self.program.structs[*id].fields[1].1.int(),
            _ => ty.int(),
        }
        .map_or(256, IntType::width);
        let (v, ok) = f.eval(a, b, bits);
        Ok(match (f.saturating, ok) {
            (false, _) => {
                let checked = Value::Struct(vec![Value::Bool(ok), Value::Int(v)].into());
                self.alloc(checked.words(), span)?;
                checked
            }
            (true, true) => Value::Int(v),
            (true, false) if f.op == BinOp::Sub => Value::Int(U256::default()),
            (true, false) => Value::Int(U256::mask(bits)),
        })
    }

    fn fixed_bytes(&mut self, content: Vec<Value>, span: Span) -> Result<Value, Control> {
        let value = Value::Struct(vec![Value::Array(content.into())].into());
        self.alloc(value.words(), span)?;
        Ok(value)
    }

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
            Builtin::Reinterpret => {
                if *ty == Type::Bytes {
                    let [bytes] = <[Value; 1]>::try_from(args).map_err(|_| bad())?;
                    let byte = |item: &Value| match item {
                        Value::Int(value) => Some(value.as_u64() as u8),
                        _ => None,
                    };
                    let content = content(bytes).ok_or_else(bad)?;
                    let bytes = content.iter().map(byte).collect::<Option<Vec<_>>>();
                    let value = Value::Bytes(bytes.ok_or_else(bad)?);
                    self.alloc(value.words(), span)?;
                    return Ok(value);
                }
                return match (args.as_slice(), ty.int()) {
                    ([Value::Int(x)], Some(int)) => Ok(Value::Int(int.wrap(*x))),
                    ([x], _) => self.wide_reinterpret(x, ty, span),
                    _ => Err(bad()),
                };
            }
            Builtin::Int(f) => {
                return match args.as_slice() {
                    [Value::Int(a), Value::Int(b)] => self.eval_int_builtin(f, *a, *b, ty, span),
                    [Value::Wide(a), Value::Wide(b)] => self.wide_int_builtin(f, a, b, span),
                    _ => Err(bad()),
                };
            }
            Builtin::Join => {
                let mut args = args.into_iter().map(content);
                let (Some(Some(mut joined)), Some(Some(more))) = (args.next(), args.next()) else {
                    return Err(bad());
                };
                joined.extend(more);
                return self.fixed_bytes(joined, span);
            }
            Builtin::Slice => {
                let [target, Value::Int(lo), Value::Int(hi)] =
                    <[Value; 3]>::try_from(args).map_err(|_| bad())?
                else {
                    return Err(bad());
                };
                let mut taken = content(target).ok_or_else(bad)?;
                taken.truncate(hi.as_u64() as usize);
                taken.drain(..lo.as_u64() as usize);
                return self.fixed_bytes(taken, span);
            }
            Builtin::Hash | Builtin::Primitive(_) => return Err(bad()),
        };
        let def = &self.program.fields[id];
        let Modulus::Word(WordModulus { m, z, .. }) = def.modulus else {
            return self.wide_field_builtin(f, &args, def, span);
        };
        let k = def.byte_len() as usize;
        let int = |v: &Value| match v {
            Value::Int(x) => Some(*x),
            _ => None,
        };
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
            let parts = vec![Value::Bool(v.is_some()), Value::Int(v.unwrap_or_default())];
            Value::Struct(parts.into())
        };
        let option = |v: Option<U256>| optional(v.is_some(), Value::Int(v.unwrap_or_default()));
        let canonical = |x: U256| (x < m).then_some(x);
        let x = args.first().and_then(int);
        let v = match (f, x) {
            (FieldFn::Inv, Some(a)) => match field::inv(&a, &m) {
                Some(i) => Value::Int(i),
                None => return Err(Control::Trap(TrapKind::DivisionByZero, span)),
            },
            (FieldFn::TryInv, Some(a)) => checked(field::inv(&a, &m)),
            (FieldFn::Sqrt, Some(a)) => checked(field::sqrt(&a, &m, &z)),
            (FieldFn::Pow, Some(a)) => match args.get(1) {
                Some(Value::Int(e)) => Value::Int(field::pow(&a, e, &m)),
                Some(Value::Wide(e)) => {
                    self.charge(e.value.bit_len())?;
                    Value::Int(field::pow(&a, &e.value, &m))
                }
                _ => return Err(bad()),
            },
            (FieldFn::ToU256 | FieldFn::Value, Some(a)) => Value::Int(a),
            (FieldFn::ToLeBytes | FieldFn::ToBeBytes, Some(a)) => {
                let mut bytes: Vec<Value> = (0..k)
                    .map(|i| Value::Int(a.wrapping_shr(8 * i as u32).truncate(8)))
                    .collect();
                if f == FieldFn::ToBeBytes {
                    bytes.reverse();
                }
                Value::Array(bytes.into())
            }
            (FieldFn::FromU256, Some(a)) => checked(canonical(a)),
            (FieldFn::New, Some(a)) => option(canonical(a)),
            (FieldFn::New, None) => {
                let Some(Value::Wide(x)) = args.first() else {
                    return Err(bad());
                };
                self.charge(x.words)?;
                option(x.value.to_u256().and_then(canonical))
            }
            (FieldFn::Reduce, Some(a)) => Value::Int(field::reduce_wide(a, U256::ZERO, m)),
            (FieldFn::Reduce, None) => {
                let Some(Value::Wide(x)) = args.first() else {
                    return Err(bad());
                };
                self.charge(x.words)?;
                let rest = field::reduce(&x.value, &m.into());
                Value::Int(rest.to_u256().ok_or_else(bad)?)
            }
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
        args: &'p [ir::Expr],
        ret: &Type,
        span: Span,
    ) -> Result<Value, Control> {
        self.charge(FUEL_CALL)?;
        if name == crate::TARGET_ISA {
            return Ok(Value::Int(U256::from_u64(self.isa.into())));
        }
        if self.call_depth >= self.max_call_depth {
            return Err(Control::Trap(TrapKind::CallDepth, span));
        }
        let Some(&f) = self.funcs.get(name) else {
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
                    Err(Control::Trap(TrapKind::CallDepth, span))
                }
            }
            Err(c) => {
                self.open_calls.push(span);
                Err(c)
            }
        }
    }
}
