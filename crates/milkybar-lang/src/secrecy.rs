//! Secrecy checking over the typed IR (WS14 M2, enforced since M5; README, "Secrets (WS14 design)").
//!
//! Each function gets a secrecy-polymorphic summary: for every parameter leaf, the sinks (§3) it
//! reaches, directly or through callees, and the result leaves it flows into. Values carry one
//! bit per parameter leaf plus a `SECRET` bit for a definite secret: a `secret` annotation, a
//! `secret` field or a callee result that is secret on its own. A sink reached by `SECRET` is
//! reported once per statement, as an error, at the sink or, when the sink is in a callee, at the
//! call (L0402). A `declassify` of a public value is only a warning (L0412). Struct fields are
//! tracked separately; an array has one label for all elements.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codes;
use crate::ir::{
    BinOp, Block, Builtin, Expr, FieldFn, Label, Labels, Place, Program, Stmt, Type, expr_type,
};
use crate::span::{Diagnostic, Span};

type Mask = u128;
const SECRET: Mask = 1;
/// Parameter leaves use bits 1..=127; further leaves share bit 127, which only over-reports.
const BITS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Branch,
    Loop,
    ShortCircuit,
    Assert,
    Index,
    Slice,
    Dividend,
    Divisor,
    FieldZero,
    Shift,
    Order,
    BytesEq,
    PrimOperand,
    PrimVt,
    Checked,
    Public,
}

impl Kind {
    fn code(self) -> &'static str {
        match self {
            Kind::Branch | Kind::Loop | Kind::ShortCircuit => codes::SECRET_BRANCH,
            Kind::Index | Kind::Slice => codes::SECRET_INDEX,
            Kind::Dividend | Kind::Divisor => codes::SECRET_DIVISION,
            Kind::FieldZero => codes::SECRET_FIELD_ZERO,
            Kind::Shift | Kind::Order => codes::SECRET_SHIFT_OR_ORDER,
            Kind::BytesEq => codes::SECRET_BYTES_EQ,
            Kind::PrimOperand | Kind::PrimVt => codes::SECRET_PRECOMPILE,
            Kind::Assert => codes::SECRET_ASSERT,
            Kind::Checked => codes::SECRET_CHECKED,
            Kind::Public => codes::SECRET_TO_PUBLIC,
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Kind::Branch => "`if` condition",
            Kind::Loop => "loop bound",
            Kind::ShortCircuit => "left operand of `&&`/`||`",
            Kind::Assert => "`assert` condition",
            Kind::Index => "array or `bytes` index",
            Kind::Slice => "slice bound",
            Kind::Dividend => "dividend of `/` or `%`",
            Kind::Divisor => "divisor of `/` or `%`",
            Kind::FieldZero => "divisor of a field `/`, or argument of `inv`",
            Kind::Shift => "shift amount",
            Kind::Order => "operand of `<`, `<=`, `>` or `>=`",
            Kind::BytesEq => "operand of `==` on `bytes`",
            Kind::PrimOperand => "modulus or descriptor of a precompile",
            Kind::PrimVt => "scalar of a variable-time precompile",
            Kind::Checked => "operand of an overflow check the bounds do not prove",
            Kind::Public => "`public` value",
        }
    }

    fn why(self) -> &'static str {
        match self {
            Kind::Branch | Kind::Loop | Kind::ShortCircuit => {
                "the branch makes control flow and gas depend on the secret"
            }
            Kind::Assert => "whether the assert fails is visible",
            Kind::Index | Kind::Slice => {
                "the bounds check and the memory address depend on the secret"
            }
            Kind::Dividend => "the host's DIV and MOD take time that depends on the dividend",
            Kind::Divisor => "the zero-divisor check is a branch on the secret",
            Kind::FieldZero => "the trap on zero is a branch on the secret",
            Kind::Shift | Kind::Order => {
                "the host's shifts and comparisons take time that depends on the operands"
            }
            Kind::BytesEq => "the comparison stops at the first differing byte",
            Kind::PrimOperand => "the precompile's gas depends on its modulus or descriptor",
            Kind::PrimVt => "the precompile is variable-time by contract",
            Kind::Checked => {
                "the overflow check is a branch on the secret, and a trap is a secret-dependent exit"
            }
            Kind::Public => "a `public` result, field, binding or parameter must not hold a secret",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Kind::Branch | Kind::Loop | Kind::ShortCircuit | Kind::Assert => {
                "select with masks, or `declassify(cond, \"reason\")` if this bit may be public"
            }
            Kind::Index | Kind::Slice => {
                "index with a public value, or select every element under masks"
            }
            Kind::Dividend | Kind::Divisor => "reduce with masked conditional subtractions instead",
            Kind::FieldZero => {
                "use `try_inv`, and `declassify` its `ok` flag if zero has negligible probability"
            }
            Kind::Shift => "shift by a public amount",
            Kind::Order => {
                "compute a branch-free borrow mask in your code or curve library, and choose with `select(...)` or a bitmask"
            }
            Kind::BytesEq => {
                "XOR-accumulate each byte pair in a loop and compare the accumulated byte with zero"
            }
            Kind::PrimOperand => "pass a public modulus or descriptor",
            Kind::PrimVt => "use the constant-time precompile",
            Kind::Checked => {
                "use `+% -% *%`, a field type, `checked_*`, or a mask that makes the bound provable"
            }
            Kind::Public => "`declassify(value, \"reason\")` if the value may be public",
        }
    }
}

type Pos = (usize, usize);

fn pos(span: Span) -> Pos {
    (span.start, span.end)
}

/// A sink: its statement (one report each), kind, expression and enclosing function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    stmt: Pos,
    kind: Kind,
    at: Pos,
    func: usize,
}

/// A label per leaf: one mask, or one per struct field.
#[derive(Clone, Debug, PartialEq)]
enum Tree {
    Leaf(Mask),
    Fields(Vec<Tree>),
}

impl Tree {
    fn flat(&self) -> Mask {
        match self {
            Tree::Leaf(m) => *m,
            Tree::Fields(v) => v.iter().fold(0, |a, t| a | t.flat()),
        }
    }

    fn join(&self, other: &Tree) -> Tree {
        match (self, other) {
            (Tree::Leaf(a), Tree::Leaf(b)) => Tree::Leaf(a | b),
            (Tree::Fields(a), Tree::Fields(b)) if a.len() == b.len() => {
                Tree::Fields(a.iter().zip(b).map(|(x, y)| x.join(y)).collect())
            }
            (Tree::Leaf(m), Tree::Fields(v)) | (Tree::Fields(v), Tree::Leaf(m)) => {
                Tree::Fields(v.iter().map(|t| t.join(&Tree::Leaf(*m))).collect())
            }
            _ => Tree::Leaf(self.flat() | other.flat()),
        }
    }

    fn field(&self, i: usize) -> Tree {
        match self {
            Tree::Fields(v) => v.get(i).cloned().unwrap_or(Tree::Leaf(self.flat())),
            leaf => leaf.clone(),
        }
    }

    fn map(&self, f: &impl Fn(Mask) -> Mask) -> Tree {
        match self {
            Tree::Leaf(m) => Tree::Leaf(f(*m)),
            Tree::Fields(v) => Tree::Fields(v.iter().map(|t| t.map(f)).collect()),
        }
    }

    /// Join `v` into the leaf at `path`.
    fn update(&self, path: &[usize], v: &Tree) -> Tree {
        match (path.split_first(), self) {
            (None, _) => self.join(v),
            (Some((&i, rest)), Tree::Fields(fs)) if i < fs.len() => {
                let mut fs = fs.clone();
                fs[i] = fs[i].update(rest, v);
                Tree::Fields(fs)
            }
            _ => Tree::Leaf(self.flat() | v.flat()),
        }
    }
}

fn bits(m: Mask) -> impl Iterator<Item = usize> {
    (1..BITS).filter(move |b| m >> b & 1 == 1)
}

/// Spread `t` over the fields of `ty`, adding `SECRET` to `secret` fields.
fn shape(prog: &Program, ty: &Type, t: Tree) -> Tree {
    match (ty, t) {
        (Type::Struct(id), t) => {
            let s = &prog.structs[*id];
            Tree::Fields(
                s.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (_, fty))| {
                        let secret = s.labels.get(i) == Some(&Some(Label::Secret));
                        let f = shape(prog, fty, t.field(i));
                        if secret { f.map(&|m| m | SECRET) } else { f }
                    })
                    .collect(),
            )
        }
        (Type::Array(elem, _), t) => shape(prog, elem, t),
        (_, t) => Tree::Leaf(t.flat()),
    }
}

fn has_bytes(prog: &Program, ty: &Type) -> bool {
    match ty {
        Type::Bytes => true,
        Type::Array(elem, _) => has_bytes(prog, elem),
        Type::Struct(id) => prog.structs[*id]
            .fields
            .iter()
            .any(|(_, f)| has_bytes(prog, f)),
        _ => false,
    }
}

/// The operands a precompile's contract requires public, or `None` if `name` is no precompile.
fn prim_public(name: &str) -> Option<&'static [usize]> {
    if !name.starts_with("prim_") {
        None
    } else if name.starts_with("prim_sha") || name.starts_with("prim_keccak") {
        Some(&[])
    } else if name.contains("_vt") {
        Some(&[0, 1])
    } else {
        Some(&[0])
    }
}

/// A parameter leaf: its bit, parameter, field path and display name.
#[derive(Clone, PartialEq)]
struct Leaf {
    bit: usize,
    param: usize,
    path: Vec<usize>,
    name: String,
}

#[derive(Clone, PartialEq)]
struct Summary {
    leaves: Vec<Leaf>,
    /// Per bit, every sink it reaches, with the call path to it (`callee(leaf)` hops).
    sinks: Vec<BTreeMap<Site, Vec<String>>>,
    ret: Tree,
}

/// Lay out the leaves of a parameter of type `ty`.
fn leaves_of(prog: &Program, ty: &Type, leaf: Leaf, out: &mut Vec<Leaf>) -> Tree {
    match ty {
        Type::Struct(id) => Tree::Fields(
            prog.structs[*id]
                .fields
                .iter()
                .enumerate()
                .map(|(i, (f, fty))| {
                    let mut path = leaf.path.clone();
                    path.push(i);
                    let name = format!("{}.{f}", leaf.name);
                    leaves_of(prog, fty, Leaf { path, name, ..leaf }, out)
                })
                .collect(),
        ),
        Type::Array(elem, _) => leaves_of(prog, elem, leaf, out),
        _ => {
            let bit = (out.len() + 1).min(BITS - 1);
            out.push(Leaf { bit, ..leaf });
            Tree::Leaf(1 << bit)
        }
    }
}

struct Report {
    site: Site,
    display: Span,
    /// Empty for a sink in this function; else the calls from `display` to the sink.
    path: Vec<String>,
}

struct Cx<'a> {
    prog: &'a Program,
    sums: &'a [Summary],
    index: &'a HashMap<&'a str, usize>,
    func: usize,
    /// `SECRET` plus the bits of this function's `secret` parameters: reported here, while
    /// callers see those parameters as ordinary polymorphic leaves.
    hot: Mask,
    env: HashMap<String, Tree>,
    types: HashMap<String, Type>,
    /// Locals declared `public`: every write to them is a sink.
    public: HashSet<String>,
    sum: Summary,
    stmt: Pos,
    reports: Vec<Report>,
    warnings: Vec<Diagnostic>,
    declassified: Vec<Declassified>,
}

impl Cx<'_> {
    fn sink(&mut self, m: Mask, kind: Kind, at: Span) {
        let site = Site {
            stmt: self.stmt,
            kind,
            at: pos(at),
            func: self.func,
        };
        if m & self.hot != 0 {
            self.reports.push(Report {
                site,
                display: at,
                path: Vec::new(),
            });
        }
        for b in bits(m) {
            self.sum.sinks[b].entry(site).or_default();
        }
    }

    fn call(&mut self, name: &str, args: &[Tree], span: Span) -> Tree {
        let sums = self.sums;
        let all = args.iter().fold(0, |a, t| a | t.flat());
        if name == crate::TARGET_ISA {
            return Tree::Leaf(0);
        }
        if let Some(public) = prim_public(name) {
            for &i in public {
                let kind = if i == 0 {
                    Kind::PrimOperand
                } else {
                    Kind::PrimVt
                };
                self.sink(args.get(i).map_or(0, Tree::flat), kind, span);
            }
            return Tree::Leaf(all);
        }
        let Some(&g) = self.index.get(name) else {
            return Tree::Leaf(all);
        };
        let callee = &sums[g];
        let mut map = [0 as Mask; BITS];
        for leaf in &callee.leaves {
            let arg = leaf
                .path
                .iter()
                .fold(args[leaf.param].clone(), |t, &i| t.field(i));
            map[leaf.bit] |= arg.flat();
        }
        for leaf in &callee.leaves {
            let m = map[leaf.bit];
            for (site, path) in &callee.sinks[leaf.bit] {
                let path: Vec<String> = std::iter::once(format!("{name}({})", leaf.name))
                    .chain(path.iter().cloned())
                    .collect();
                if m & self.hot != 0 {
                    self.reports.push(Report {
                        site: *site,
                        display: span,
                        path: path.clone(),
                    });
                }
                for b in bits(m) {
                    self.sum.sinks[b]
                        .entry(*site)
                        .or_insert_with(|| path.clone());
                }
            }
        }
        callee
            .ret
            .map(&|m| (m & SECRET) | bits(m).fold(0, |a, b| a | map[b]))
    }

    fn expr(&mut self, e: &Expr) -> Tree {
        match e {
            Expr::Int { .. } | Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => {
                Tree::Leaf(0)
            }
            Expr::Const { ty, .. } => shape(self.prog, ty, Tree::Leaf(0)),
            Expr::Local { name, .. } => self.env.get(name).cloned().unwrap_or(Tree::Leaf(0)),
            Expr::Unary { operand: v, .. } => Tree::Leaf(self.expr(v).flat()),
            Expr::Cast {
                value,
                ty,
                bound,
                span,
            } => {
                let v = self.expr(value).flat();
                let from = expr_type(value).int_bits().unwrap_or(256);
                // A narrowing cast that the bounds do not prove checks, and may trap on, its value.
                if ty.int_bits().is_some_and(|to| to < from) && !bound.fits {
                    self.sink(v, Kind::Checked, *span);
                }
                Tree::Leaf(v)
            }
            Expr::Binary {
                op,
                lhs,
                rhs,
                ty,
                bound,
                span,
            } => {
                let l = self.expr(lhs).flat();
                if matches!(op, BinOp::And | BinOp::Or) {
                    self.sink(l, Kind::ShortCircuit, lhs.span());
                }
                let r = self.expr(rhs).flat();
                match op {
                    // Field arithmetic is constant-time; only `/` tests its divisor for zero.
                    BinOp::Div if expr_type(lhs).is_field() => {
                        self.sink(r, Kind::FieldZero, rhs.span())
                    }
                    BinOp::Div | BinOp::Rem => {
                        self.sink(l, Kind::Dividend, lhs.span());
                        self.sink(r, Kind::Divisor, rhs.span());
                    }
                    BinOp::Shl | BinOp::Shr => self.sink(r, Kind::Shift, rhs.span()),
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        self.sink(l | r, Kind::Order, *span)
                    }
                    BinOp::Eq | BinOp::Ne if has_bytes(self.prog, &expr_type(lhs)) => {
                        self.sink(l | r, Kind::BytesEq, *span)
                    }
                    // The lowering's checked `+ - *` (WS16 §3): a sink unless the bounds prove it.
                    BinOp::Add | BinOp::Sub | BinOp::Mul if ty.is_int() && !bound.fits => {
                        self.sink(l | r, Kind::Checked, *span)
                    }
                    _ => {}
                }
                Tree::Leaf(l | r)
            }
            Expr::Call {
                name, args, span, ..
            } => {
                let args: Vec<Tree> = args.iter().map(|a| self.expr(a)).collect();
                self.call(name, &args, *span)
            }
            Expr::Field { base, field, .. } => {
                let ty = expr_type(base);
                shape(self.prog, &ty, self.expr(base)).field(*field)
            }
            Expr::Index { base, index, .. } => {
                let b = self.expr(base);
                let i = self.expr(index).flat();
                self.sink(i, Kind::Index, index.span());
                b
            }
            Expr::Len { target, .. } => {
                self.expr(target);
                Tree::Leaf(0)
            }
            Expr::StructLit { fields, id, .. } => {
                let prog = self.prog;
                let s = &prog.structs[*id];
                let mut v = vec![Tree::Leaf(0); s.fields.len()];
                for (slot, _, fe) in fields {
                    let t = self.expr(fe);
                    if s.labels.get(*slot) == Some(&Some(Label::Public)) {
                        self.sink(t.flat(), Kind::Public, fe.span());
                    }
                    v[*slot] = t;
                }
                shape(self.prog, &Type::Struct(*id), Tree::Fields(v))
            }
            Expr::ArrayLit { elements, .. } => elements
                .iter()
                .map(|x| self.expr(x))
                .reduce(|a, t| a.join(&t))
                .unwrap_or(Tree::Leaf(0)),
            Expr::ArrayRepeat { element, .. } => self.expr(element),
            Expr::Slice { target, lo, hi, .. } => {
                let t = self.expr(target).flat();
                for bound in [lo, hi] {
                    let b = self.expr(bound).flat();
                    self.sink(b, Kind::Slice, bound.span());
                }
                Tree::Leaf(t)
            }
            Expr::Builtin {
                builtin, args, ty, ..
            } => {
                let all = args.iter().fold(0, |a, x| a | self.expr(x).flat());
                if let Builtin::Field(_, FieldFn::Inv) = builtin {
                    self.sink(all, Kind::FieldZero, args[0].span());
                }
                shape(self.prog, ty, Tree::Leaf(all))
            }
            Expr::Declassify {
                value,
                reason,
                span,
            } => {
                self.declassified.push(Declassified {
                    span: *span,
                    reason: reason.clone(),
                });
                let t = self.expr(value);
                if t.flat() == 0 {
                    self.warnings.push(Diagnostic::warning(
                        codes::DECLASSIFY_PUBLIC,
                        "`declassify` of a value that is already public",
                        *span,
                    ));
                }
                t.map(&|_| 0)
            }
        }
    }

    /// The local a place writes, the field path within it, and whether the path crosses a
    /// `public` local or field.
    fn place(&mut self, p: &Place) -> (String, Vec<usize>, Type, bool) {
        match p {
            Place::Local { name } => {
                let ty = self.types.get(name).cloned().unwrap_or(Type::Unit);
                (name.clone(), Vec::new(), ty, self.public.contains(name))
            }
            Place::Index { base, index } => {
                let (name, path, ty, public) = self.place(base);
                let i = self.expr(index).flat();
                self.sink(i, Kind::Index, index.span());
                let elem = match ty {
                    Type::Array(elem, _) => *elem,
                    _ => Type::U(crate::Bits::B8),
                };
                (name, path, elem, public)
            }
            Place::Field { base, field, .. } => {
                let (name, mut path, ty, public) = self.place(base);
                path.push(*field);
                let Type::Struct(id) = ty else {
                    return (name, path, Type::Unit, public);
                };
                let prog = self.prog;
                let s = &prog.structs[id];
                let fty = s.fields.get(*field).map_or(Type::Unit, |f| f.1.clone());
                let public = public || s.labels.get(*field) == Some(&Some(Label::Public));
                (name, path, fty, public)
            }
        }
    }

    fn bind(&mut self, name: &str, ty: &Type, t: Tree) {
        let t = match self.env.get(name) {
            Some(old) => old.join(&t),
            None => t,
        };
        self.types.insert(name.to_string(), ty.clone());
        self.env.insert(name.to_string(), t);
    }

    fn block(&mut self, b: &Block) {
        b.stmts.iter().for_each(|s| self.stmt(s));
    }

    fn stmt(&mut self, s: &Stmt) {
        self.stmt = pos(s.span());
        match s {
            Stmt::Let {
                name,
                ty,
                label,
                value,
                ..
            } => {
                let mut v = shape(self.prog, ty, self.expr(value));
                match label {
                    Some(Label::Secret) => v = v.map(&|m| m | SECRET),
                    Some(Label::Public) => self.sink(v.flat(), Kind::Public, value.span()),
                    None => {}
                }
                if *label == Some(Label::Public) {
                    self.public.insert(name.clone());
                } else {
                    self.public.remove(name);
                }
                self.bind(name, ty, v);
            }
            Stmt::Assign { place, value, .. } => {
                let v = self.expr(value);
                let (name, path, _, public) = self.place(place);
                if public {
                    self.sink(v.flat(), Kind::Public, value.span());
                }
                let old = self.env.get(&name).cloned().unwrap_or(Tree::Leaf(0));
                self.env.insert(name, old.update(&path, &v));
            }
            Stmt::Call(e) => {
                self.expr(e);
            }
            Stmt::Block(b) => self.block(b),
            Stmt::If {
                cond, then, els, ..
            } => {
                let c = self.expr(cond).flat();
                self.sink(c, Kind::Branch, cond.span());
                self.block(then);
                if let Some(e) = els {
                    self.stmt(e);
                }
            }
            Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                ..
            } => {
                for bound in [start, end] {
                    let b = self.expr(bound).flat();
                    self.sink(b, Kind::Loop, bound.span());
                }
                self.bind(var, ty, Tree::Leaf(0));
                self.block(body);
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    let t = self.expr(v);
                    let label = self.prog.funcs.get(self.func).and_then(|f| f.labels.ret);
                    if label == Some(Label::Public) {
                        self.sink(t.flat(), Kind::Public, v.span());
                    }
                    self.sum.ret = self.sum.ret.join(&t);
                }
            }
            Stmt::Assert { cond, .. } => {
                let c = self.expr(cond).flat();
                self.sink(c, Kind::Assert, cond.span());
            }
        }
    }
}

static UNLABELED: Labels = Labels {
    params: Vec::new(),
    ret: None,
};

struct Analysis<'a> {
    prog: &'a Program,
    sums: Vec<Summary>,
    index: HashMap<&'a str, usize>,
}

impl<'a> Analysis<'a> {
    /// Analyse function `func` (or test `func - funcs.len()`) to a fixpoint over its locals.
    fn run(&self, func: usize) -> Cx<'_> {
        let prog = self.prog;
        let (params, body, labels, ret, span) = match prog.funcs.get(func) {
            Some(f) => (&f.params[..], &f.body, &f.labels, f.ret.clone(), f.span),
            None => {
                let t = &prog.tests[func - prog.funcs.len()];
                (&[][..], &t.body, &UNLABELED, Type::Unit, t.span)
            }
        };
        let mut leaves = Vec::new();
        let mut env = HashMap::new();
        let mut types = HashMap::new();
        let mut public = Vec::new();
        let mut hot = SECRET;
        for (i, (name, ty)) in params.iter().enumerate() {
            let leaf = Leaf {
                bit: 0,
                param: i,
                path: Vec::new(),
                name: name.clone(),
            };
            let first = leaves.len();
            let t = leaves_of(prog, ty, leaf, &mut leaves);
            match labels.params.get(i).copied().flatten() {
                Some(Label::Secret) => hot |= t.flat(),
                Some(Label::Public) => public.extend(leaves[first..].iter().map(|l| l.bit)),
                None => {}
            }
            env.insert(name.clone(), shape(prog, ty, t));
            types.insert(name.clone(), ty.clone());
        }
        let ret_secret = if labels.ret == Some(Label::Secret) {
            SECRET
        } else {
            0
        };
        let blank = Summary {
            leaves,
            sinks: vec![BTreeMap::new(); BITS],
            ret: shape(prog, &ret, Tree::Leaf(ret_secret)),
        };
        loop {
            let mut cx = Cx {
                prog,
                sums: &self.sums,
                index: &self.index,
                func,
                hot,
                env: env.clone(),
                types: types.clone(),
                public: HashSet::new(),
                sum: blank.clone(),
                stmt: pos(span),
                reports: Vec::new(),
                warnings: Vec::new(),
                declassified: Vec::new(),
            };
            for &b in &public {
                cx.sink(1 << b, Kind::Public, span);
            }
            cx.block(body);
            if cx.env == env {
                return cx;
            }
            env = cx.env;
        }
    }
}

/// A `declassify(value, "reason")` site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declassified {
    pub span: Span,
    pub reason: String,
}

/// What `milkybar lang audit` lists: every secrecy diagnostic and every `declassify`, each in
/// source order.
#[derive(Clone, Debug)]
pub struct Audit {
    pub diagnostics: Vec<Diagnostic>,
    pub declassified: Vec<Declassified>,
}

/// Report every sink a secret reaches as an error, and every `declassify` of a public value as a
/// warning, in source order.
pub fn check(prog: &Program) -> Vec<Diagnostic> {
    audit(prog).diagnostics
}

/// The secrecy diagnostics of [`check`], plus every `declassify` in the program.
pub fn audit(prog: &Program) -> Audit {
    let index: HashMap<&str, usize> = prog
        .funcs
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();
    let mut a = Analysis {
        prog,
        sums: Vec::new(),
        index,
    };
    let empty = Summary {
        leaves: Vec::new(),
        sinks: vec![BTreeMap::new(); BITS],
        ret: Tree::Leaf(0),
    };
    a.sums = vec![empty; prog.funcs.len()];
    // Summaries only grow, and recursion is rejected, so this terminates.
    loop {
        let next: Vec<Summary> = (0..prog.funcs.len()).map(|f| a.run(f).sum).collect();
        if next == a.sums {
            break;
        }
        a.sums = next;
    }
    let mut reports: BTreeMap<Pos, Report> = BTreeMap::new();
    let mut warnings = Vec::new();
    let mut declassified = Vec::new();
    for func in 0..prog.funcs.len() + prog.tests.len() {
        let cx = a.run(func);
        let mut found = cx.reports;
        // A precompile's reference body must accept every operand its contract lets be secret.
        if let Some(public) = prog.funcs.get(func).and_then(|f| prim_public(&f.name)) {
            let sum = &a.sums[func];
            for leaf in sum.leaves.iter().filter(|l| !public.contains(&l.param)) {
                for (site, path) in &sum.sinks[leaf.bit] {
                    let name = &prog.funcs[func].name;
                    let mut hops = vec![format!(
                        "{name}({}), which the precompile contract lets be secret,",
                        leaf.name
                    )];
                    hops.extend(path.iter().cloned());
                    let display = Span::new(site.at.0, site.at.1);
                    found.push(Report {
                        site: *site,
                        display,
                        path: hops,
                    });
                }
            }
        }
        for r in found {
            let rank = |r: &Report| (r.path.len(), r.site.kind, pos(r.display));
            match reports.get(&r.site.stmt) {
                Some(old) if rank(old) <= rank(&r) => {}
                _ => {
                    reports.insert(r.site.stmt, r);
                }
            }
        }
        warnings.extend(cx.warnings);
        declassified.extend(cx.declassified);
    }
    let fn_name = |f: usize| match prog.funcs.get(f) {
        Some(f) => format!("`{}`", f.name),
        None => format!("test {:?}", prog.tests[f - prog.funcs.len()].name),
    };
    let mut out: Vec<Diagnostic> = reports
        .into_values()
        .map(|r| {
            let kind = r.site.kind;
            let sink = Span::new(r.site.at.0, r.site.at.1);
            let d = if r.path.is_empty() {
                Diagnostic::error(
                    kind.code(),
                    format!("the {} depends on a secret", kind.noun()),
                    sink,
                )
            } else {
                let func = fn_name(r.site.func);
                Diagnostic::error(
                    codes::SECRET_IN_CALLEE,
                    format!("a secret argument reaches the {} in {func}", kind.noun()),
                    r.display,
                )
                .with_note(
                    format!("{} -> the {} in {func}", r.path.join(" -> "), kind.noun()),
                    Some(sink),
                )
            };
            d.with_note(kind.why(), None).with_help(kind.help())
        })
        .collect();
    out.extend(warnings);
    out.sort_by_key(|d| (d.span.start, d.span.end));
    declassified.sort_by_key(|d| (d.span.start, d.span.end));
    Audit {
        diagnostics: out,
        declassified,
    }
}
