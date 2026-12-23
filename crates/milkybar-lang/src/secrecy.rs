use std::collections::{BTreeMap, HashMap, HashSet};

use crate::codes;
use crate::ir::{
    Arm, BinOp, Block, Builtin, Clause, Contract, Expr, FieldFn, FuncDef, Label, Labels, Place,
    Program, Stmt, Type, expr_type,
};
use crate::span::{Diagnostic, Span};

type Mask = u128;
const SECRET: Mask = 1;
const BITS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Branch,
    Match,
    Loop,
    ShortCircuit,
    Assert,
    Contract,
    Index,
    Length,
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
            Self::Branch | Self::Match | Self::Loop | Self::ShortCircuit => codes::SECRET_BRANCH,
            Self::Index | Self::Length | Self::Slice => codes::SECRET_INDEX,
            Self::Dividend | Self::Divisor => codes::SECRET_DIVISION,
            Self::FieldZero => codes::SECRET_FIELD_ZERO,
            Self::Shift | Self::Order => codes::SECRET_SHIFT_OR_ORDER,
            Self::BytesEq => codes::SECRET_BYTES_EQ,
            Self::PrimOperand | Self::PrimVt => codes::SECRET_PRECOMPILE,
            Self::Assert | Self::Contract => codes::SECRET_ASSERT,
            Self::Checked => codes::SECRET_CHECKED,
            Self::Public => codes::SECRET_TO_PUBLIC,
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Branch => "`if` condition",
            Self::Match => "subject of `match`",
            Self::Loop => "loop bound",
            Self::ShortCircuit => "left operand of `&&`/`||`",
            Self::Assert => "`assert` condition",
            Self::Contract => "condition of a contract",
            Self::Index => "array or `bytes` index",
            Self::Length => "length of an indexed `Vec`",
            Self::Slice => "slice bound",
            Self::Dividend => "dividend of `/` or `%`",
            Self::Divisor => "divisor of `/` or `%`",
            Self::FieldZero => "divisor of a field `/`, or argument of `inv`",
            Self::Shift => "shift amount",
            Self::Order => "operand of `<`, `<=`, `>` or `>=`",
            Self::BytesEq => "operand of `==` on `bytes`",
            Self::PrimOperand => "modulus or descriptor of a precompile",
            Self::PrimVt => "scalar of a variable-time precompile",
            Self::Checked => "operand of an overflow check the bounds do not prove",
            Self::Public => "`public` value",
        }
    }

    fn why(self) -> &'static str {
        match self {
            Self::Branch | Self::Match | Self::Loop | Self::ShortCircuit => {
                "the branch makes control flow and gas depend on the secret"
            }
            Self::Assert => "whether the assert fails is visible",
            Self::Contract => "whether the contract holds is visible when contracts are evaluated",
            Self::Index | Self::Slice => {
                "the bounds check and the memory address depend on the secret"
            }
            Self::Length => {
                "the bounds check depends on the length, which has the label of the `Vec`"
            }
            Self::Dividend => "the host's DIV and MOD take time that depends on the dividend",
            Self::Divisor => "the zero-divisor check is a branch on the secret",
            Self::FieldZero => "the trap on zero is a branch on the secret",
            Self::Shift | Self::Order => {
                "the host's shifts and comparisons take time that depends on the operands"
            }
            Self::BytesEq => "the comparison stops at the first differing byte",
            Self::PrimOperand => "the precompile's gas depends on its modulus or descriptor",
            Self::PrimVt => "the precompile is variable-time by contract",
            Self::Checked => {
                "the overflow check is a branch on the secret, and a trap is a secret-dependent exit"
            }
            Self::Public => "a `public` result, field, binding or parameter must not hold a secret",
        }
    }

    fn help(self) -> &'static str {
        match self {
            Self::Branch | Self::Loop | Self::ShortCircuit | Self::Assert | Self::Contract => {
                "select with masks, or `declassify(cond, \"reason\")` if this bit may be public"
            }
            Self::Match => {
                "`declassify(value, \"reason\")` if the variant and its payload may be public"
            }
            Self::Index | Self::Slice => {
                "index with a public value, or select every element under masks"
            }
            Self::Length => {
                "keep the values in an array, whose length is public, or `declassify` the `Vec`"
            }
            Self::Dividend | Self::Divisor => "reduce with masked conditional subtractions instead",
            Self::FieldZero => {
                "use `try_inv`, and `declassify` its `ok` flag if zero has negligible probability"
            }
            Self::Shift => "shift by a public amount",
            Self::Order => {
                "compute a branch-free borrow mask in your code or curve library, and choose with `select(...)` or a bitmask"
            }
            Self::BytesEq => {
                "XOR-accumulate each byte pair in a loop and compare the accumulated byte with zero"
            }
            Self::PrimOperand => "pass a public modulus or descriptor",
            Self::PrimVt => "use the constant-time precompile",
            Self::Checked => {
                "use `+% -% *%`, a field type, `checked_*`, or a mask that makes the bound provable"
            }
            Self::Public => "`declassify(value, \"reason\")` if the value may be public",
        }
    }
}

type Pos = (usize, usize);

const NOWHERE: Pos = (0, 0);

fn pos(span: Span) -> Pos {
    (span.start, span.end)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    stmt: Pos,
    kind: Kind,
    at: Pos,
    func: usize,
}

#[derive(Clone, Debug, PartialEq)]
enum Tree {
    Leaf(Mask),
    Fields(Vec<Self>),
    /// Values of different structures under one name.
    Mixed(Mask),
}

impl Tree {
    fn flat(&self) -> Mask {
        match self {
            Self::Leaf(m) | Self::Mixed(m) => *m,
            Self::Fields(v) => v.iter().fold(0, |a, t| a | t.flat()),
        }
    }

    fn join(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Leaf(a), Self::Leaf(b)) => Self::Leaf(a | b),
            (Self::Fields(a), Self::Fields(b)) if a.len() == b.len() => {
                Self::Fields(a.iter().zip(b).map(|(x, y)| x.join(y)).collect())
            }
            (Self::Leaf(m), Self::Fields(v)) | (Self::Fields(v), Self::Leaf(m))
                if *m == 0 || !v.is_empty() =>
            {
                Self::Fields(v.iter().map(|t| t.join(&Self::Leaf(*m))).collect())
            }
            _ => Self::Mixed(self.flat() | other.flat()),
        }
    }

    fn field(&self, i: usize) -> Self {
        match self {
            Self::Fields(v) => v.get(i).cloned().unwrap_or(Self::Leaf(self.flat())),
            leaf => leaf.clone(),
        }
    }

    fn map(&self, f: &impl Fn(Mask) -> Mask) -> Self {
        match self {
            Self::Leaf(m) => Self::Leaf(f(*m)),
            Self::Fields(v) => Self::Fields(v.iter().map(|t| t.map(f)).collect()),
            Self::Mixed(m) => Self::Mixed(f(*m)),
        }
    }

    fn expand(&self, f: &impl Fn(Mask) -> Self) -> Self {
        match self {
            Self::Leaf(m) => f(*m),
            Self::Fields(v) => Self::Fields(v.iter().map(|t| t.expand(f)).collect()),
            Self::Mixed(m) => Self::Mixed(f(*m).flat()),
        }
    }

    fn update(&self, path: &[usize], v: &Self) -> Self {
        match (path.split_first(), self) {
            (None, _) => self.join(v),
            (Some((&i, rest)), Self::Fields(fs)) if i < fs.len() => {
                let mut fs = fs.clone();
                fs[i] = fs[i].update(rest, v);
                Self::Fields(fs)
            }
            _ => self.join(&Self::Leaf(v.flat())),
        }
    }
}

fn bits(m: Mask) -> impl Iterator<Item = usize> {
    (1..BITS).filter(move |b| m >> b & 1 == 1)
}

fn shape<N>(prog: &Program<N>, ty: &Type<N>, t: Tree) -> Tree {
    match (ty, t) {
        (Type::Struct(id), t) => {
            let s = &prog.structs[*id];
            let fields = Tree::Fields(
                s.fields
                    .iter()
                    .enumerate()
                    .map(|(i, (_, fty))| {
                        let secret = s.labels.get(i) == Some(&Some(Label::Secret));
                        let f = shape(prog, fty, t.field(i));
                        if secret { f.map(&|m| m | SECRET) } else { f }
                    })
                    .collect(),
            );
            if s.has_one_label() {
                Tree::Leaf(fields.flat())
            } else {
                fields
            }
        }
        (Type::Array(elem, _), t) => shape(prog, elem, t),
        (_, t) => Tree::Leaf(t.flat()),
    }
}

fn prim_public(name: &str) -> Option<&'static [usize]> {
    let name = name.rsplit_once("::").map_or(name, |(_, item)| item);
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
    sinks: Vec<BTreeMap<Site, Vec<String>>>,
    ret: Tree,
    steered: bool,
}

impl Summary {
    fn new(leaves: Vec<Leaf>, ret: Tree) -> Self {
        Self {
            leaves,
            sinks: vec![BTreeMap::new(); BITS],
            ret,
            steered: false,
        }
    }
}

fn leaves_of<N>(prog: &Program<N>, ty: &Type<N>, leaf: Leaf, out: &mut Vec<Leaf>) -> Tree {
    match ty {
        Type::Struct(id) if !prog.structs[*id].has_one_label() => Tree::Fields(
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
    path: Vec<String>,
}

type Env = HashMap<String, Tree>;

struct Cx<'a, N> {
    prog: &'a Program<N>,
    sums: &'a [Summary],
    index: &'a HashMap<&'a str, usize>,
    keep_released: bool,
    func: usize,
    hot: Mask,
    env: Env,
    types: HashMap<String, Type<N>>,
    public: HashSet<String>,
    sum: Summary,
    stmt: Pos,
    reports: Vec<Report>,
    warnings: Vec<Diagnostic>,
    declassified: Vec<Declassified>,
}

impl<N: Clone> Cx<'_, N> {
    fn sink(&mut self, m: Mask, kind: Kind, at: Span) {
        self.sum.steered |= m & SECRET != 0 && kind != Kind::Public;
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
        self.sum.steered |= self.index.get(name).is_some_and(|&f| sums[f].steered);
        let all = args.iter().fold(0, |a, t| a | t.flat());
        if name == crate::TARGET_ISA {
            return Tree::Leaf(0);
        }
        let function = self.index.get(name).map(|&f| &self.prog.funcs[f]);
        if let Some(public) = prim_public(function.map_or(name, FuncDef::declared_name)) {
            for &i in public {
                let kind = if i == 0 {
                    Kind::PrimOperand
                } else {
                    Kind::PrimVt
                };
                self.sink(args.get(i).map_or(0, Tree::flat), kind, span);
            }
            let declared = (self.index.get(name)).map_or(0, |&f| sums[f].ret.flat() & SECRET);
            return Tree::Leaf(all | declared);
        }
        let Some(&g) = self.index.get(name) else {
            return Tree::Leaf(all);
        };
        let callee = &sums[g];
        let mut map = [0 as Mask; BITS];
        let mut structures = Vec::new();
        for leaf in &callee.leaves {
            let arg = leaf
                .path
                .iter()
                .fold(args[leaf.param].clone(), |t, &i| t.field(i));
            map[leaf.bit] |= arg.flat();
            if leaf.bit < BITS - 1 && matches!(arg, Tree::Fields(_)) {
                structures.push((leaf.bit, arg));
            }
        }
        for leaf in &callee.leaves {
            let m = map[leaf.bit];
            for (site, path) in &callee.sinks[leaf.bit] {
                self.sum.steered |= m & SECRET != 0 && site.kind != Kind::Public;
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
        let flat = |m| (m & SECRET) | bits(m).fold(0, |a, b| a | map[b]);
        if structures.is_empty() {
            return callee.ret.map(&flat);
        }
        let structured = structures.iter().fold(0, |m, (bit, _)| m | 1 << bit);
        callee.ret.expand(&|m| {
            (structures.iter())
                .filter(|(bit, _)| m >> bit & 1 == 1)
                .fold(Tree::Leaf(flat(m & !structured)), |t, (_, arg)| t.join(arg))
        })
    }

    fn expr(&mut self, e: &Expr<N>) -> Tree {
        match e {
            Expr::Int { .. }
            | Expr::Wide { .. }
            | Expr::Bool { .. }
            | Expr::Bytes { .. }
            | Expr::Unit { .. } => Tree::Leaf(0),
            Expr::Const { ty, .. } => shape(self.prog, ty, Tree::Leaf(0)),
            Expr::Local { name, ty, .. } => {
                (self.env.get(name).cloned()).unwrap_or_else(|| shape(self.prog, ty, Tree::Leaf(0)))
            }
            Expr::Unary {
                operand, ty, span, ..
            } => {
                let v = self.expr(operand).flat();
                if ty.is_signed() {
                    self.sink(v, Kind::Checked, *span);
                }
                Tree::Leaf(v)
            }
            Expr::Cast {
                value, bound, span, ..
            } => {
                let v = self.expr(value).flat();
                if !bound.fits {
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
                    BinOp::Div if expr_type(lhs).is_field() => {
                        self.sink(r, Kind::FieldZero, rhs.span());
                    }
                    BinOp::Div | BinOp::Rem => {
                        self.sink(l, Kind::Dividend, lhs.span());
                        self.sink(r, Kind::Divisor, rhs.span());
                    }
                    BinOp::Shl | BinOp::Shr => self.sink(r, Kind::Shift, rhs.span()),
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        self.sink(l | r, Kind::Order, *span);
                    }
                    BinOp::Eq | BinOp::Ne if expr_type(lhs).has_bytes(&self.prog.structs) => {
                        self.sink(l | r, Kind::BytesEq, *span);
                    }
                    BinOp::Add | BinOp::Sub | BinOp::Mul if ty.is_int() && !bound.fits => {
                        self.sink(l | r, Kind::Checked, *span);
                    }
                    _ => {}
                }
                Tree::Leaf(l | r)
            }
            Expr::Call {
                name,
                args,
                ret,
                span,
            } => {
                let args: Vec<Tree> = args.iter().map(|a| self.expr(a)).collect();
                shape(self.prog, ret, self.call(name, &args, *span))
            }
            Expr::Field { base, field, .. } => {
                let ty = expr_type(base);
                shape(self.prog, &ty, self.expr(base)).field(*field)
            }
            Expr::Index { base, index, .. } => {
                let b = self.expr(base);
                let i = self.expr(index).flat();
                self.sink(i, Kind::Index, index.span());
                if self.elem_of_vector(&expr_type(base)).is_some() {
                    self.sink(b.flat(), Kind::Length, base.span());
                }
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
                let all = match builtin {
                    Builtin::Primitive(primitive) if primitive.operation.is_public() => 0,
                    _ => all,
                };
                shape(self.prog, ty, Tree::Leaf(all))
            }
            Expr::Match {
                subject, arms, ty, ..
            } => {
                let label = self.expr(subject).flat();
                self.sink(label, Kind::Match, subject.span());
                let result = shape(self.prog, ty, Tree::Leaf(label));
                (arms.iter()).fold(result, |result, arm| result.join(&self.arm(arm, label)))
            }
            Expr::Declassify {
                value,
                reason,
                span,
            } => {
                self.declassified.push(Declassified {
                    span: *span,
                    reason: reason.clone(),
                    function: (self.prog.funcs.get(self.func)).map(|f| f.declared_name().into()),
                });
                let t = self.expr(value);
                if t.flat() == 0 {
                    self.warnings.push(Diagnostic::warning(
                        codes::DECLASSIFY_PUBLIC,
                        "`declassify` of a value that is already public",
                        *span,
                    ));
                }
                let released = if self.keep_released { t } else { t.map(&|_| 0) };
                shape(self.prog, &expr_type(value), released)
            }
        }
    }

    fn arm(&mut self, arm: &Arm<N>, label: Mask) -> Tree {
        let mut hidden = Vec::with_capacity(arm.bindings.len());
        for (name, ty) in &arm.bindings {
            let t = shape(self.prog, ty, Tree::Leaf(label));
            hidden.push((name, self.env.insert(name.clone(), t)));
        }
        let value = self.expr(&arm.value);
        for (name, outer) in hidden.into_iter().rev() {
            if let Some(t) = outer {
                self.env.insert(name.clone(), t);
            } else {
                self.env.remove(name);
            }
        }
        value
    }

    fn elem_of_vector(&self, ty: &Type<N>) -> Option<Type<N>> {
        let Type::Struct(id) = ty else {
            return None;
        };
        (self.prog.structs[*id].vector()).map(|(elem, _)| elem.clone())
    }

    fn place(&mut self, p: &Place<N>) -> (String, Vec<usize>, Type<N>, bool) {
        match p {
            Place::Local { name } => {
                let ty = self.types.get(name).cloned().unwrap_or(Type::Unit);
                (name.clone(), Vec::new(), ty, self.public.contains(name))
            }
            Place::Index { base, index } => {
                let (name, path, ty, public) = self.place(base);
                let i = self.expr(index).flat();
                self.sink(i, Kind::Index, index.span());
                let elem = if let Some(elem) = self.elem_of_vector(&ty) {
                    let held = self.env.get(&name).map_or(0, |t| {
                        (path.iter()).fold(t.clone(), |t, &i| t.field(i)).flat()
                    });
                    self.sink(held, Kind::Length, index.span());
                    elem
                } else if let Type::Array(elem, _) = ty {
                    *elem
                } else {
                    Type::U(crate::Bits::B8)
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

    fn bind(&mut self, name: &str, ty: &Type<N>, t: Tree) {
        let t = match self.env.get(name) {
            Some(old) => old.join(&t),
            None => t,
        };
        self.types.insert(name.to_string(), ty.clone());
        self.env.insert(name.to_string(), t);
    }

    fn block(&mut self, b: &Block<N>) {
        let outer = (self.types.clone(), self.public.clone());
        b.stmts.iter().for_each(|s| self.stmt(s));
        (self.types, self.public) = outer;
    }

    fn stmt(&mut self, s: &Stmt<N>) {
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
                let outer = self.types.clone();
                self.bind(var, ty, Tree::Leaf(0));
                self.block(body);
                self.types = outer;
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

    fn contract(&mut self, contract: &Contract<N>, arguments: Env) {
        self.env = arguments;
        self.clauses(&contract.requires);
        let result = self.sum.ret.clone();
        self.env.insert(crate::RESULT.to_string(), result);
        self.clauses(&contract.ensures);
    }

    fn clauses(&mut self, clauses: &[Clause<N>]) {
        for Clause { cond, span } in clauses {
            self.stmt = pos(*span);
            let c = self.expr(cond).flat();
            self.sink(c, Kind::Contract, cond.span());
        }
    }
}

static UNLABELED: Labels = Labels {
    params: Vec::new(),
    ret: None,
};

struct Analysis<'a, N = u64> {
    prog: &'a Program<N>,
    sums: Vec<Summary>,
    index: HashMap<&'a str, usize>,
    keep_released: bool,
}

impl<'a, N: Clone> Analysis<'a, N> {
    fn new(prog: &'a Program<N>, keep_released: bool) -> Self {
        let empty = Summary::new(Vec::new(), Tree::Leaf(0));
        let functions = prog.funcs.iter().enumerate();
        let mut analysis = Self {
            prog,
            sums: vec![empty; prog.funcs.len()],
            index: functions.map(|(i, f)| (f.name.as_str(), i)).collect(),
            keep_released,
        };
        loop {
            let next: Vec<Summary> = (0..prog.funcs.len()).map(|f| analysis.run(f).sum).collect();
            if next == analysis.sums {
                return analysis;
            }
            analysis.sums = next;
        }
    }

    fn cx(&self, func: usize, stmt: Pos, hot: Mask, env: Env, sum: Summary) -> Cx<'_, N> {
        Cx {
            prog: self.prog,
            sums: &self.sums,
            index: &self.index,
            keep_released: self.keep_released,
            func,
            hot,
            env,
            types: HashMap::new(),
            public: HashSet::new(),
            sum,
            stmt,
            reports: Vec::new(),
            warnings: Vec::new(),
            declassified: Vec::new(),
        }
    }

    fn run(&self, func: usize) -> Cx<'_, N> {
        let prog = self.prog;
        let (params, body, labels, ret, span) = if let Some(f) = prog.funcs.get(func) {
            (&f.params[..], &f.body, &f.labels, f.ret.clone(), f.span)
        } else {
            let t = &prog.tests[func - prog.funcs.len()];
            (&[][..], &t.body, &UNLABELED, Type::Unit, t.span)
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
        let blank = Summary::new(leaves, shape(prog, &ret, Tree::Leaf(ret_secret)));
        let contract = (prog.funcs.get(func))
            .map(|f| &f.contract)
            .filter(|contract| !contract.is_empty())
            .map(|contract| (contract, env.clone()));
        loop {
            let mut cx = self.cx(func, pos(span), hot, env.clone(), blank.clone());
            cx.types.clone_from(&types);
            for &b in &public {
                cx.sink(1 << b, Kind::Public, span);
            }
            cx.block(body);
            if cx.env == env {
                if let Some((contract, arguments)) = contract {
                    cx.contract(contract, arguments);
                }
                return cx;
            }
            env = cx.env;
        }
    }
}

/// Follows secrets through the expressions of a role as if no function released any.
pub struct Unreleased<'a>(Analysis<'a>);

/// What a secret reaches in an expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    pub value: bool,
    /// Whether it reaches a branch, a trap or another sink, also inside a called function.
    pub control: bool,
}

impl<'a> Unreleased<'a> {
    pub fn new(prog: &'a Program) -> Self {
        Self(Analysis::new(prog, true))
    }

    /// The reach of every secret that a label in a type declares. A plain copy of a variable reads
    /// none of its fields.
    pub fn reach(&self, e: &Expr) -> Reached {
        let sum = Summary::new(Vec::new(), Tree::Leaf(0));
        let mut cx = (self.0).cx(usize::MAX, pos(e.span()), SECRET, Env::new(), sum);
        let copy = matches!(e, Expr::Local { .. });
        let value = !copy && cx.expr(e).flat() & SECRET != 0;
        Reached {
            value,
            control: cx.sum.steered,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declassified {
    pub span: Span,
    pub reason: String,
    /// The function that it is in, by the name of its declaration.
    pub function: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Audit {
    pub diagnostics: Vec<Diagnostic>,
    pub declassified: Vec<Declassified>,
}

/// Whether the result of `func` may be secret in a call whose unlabelled arguments are public.
pub fn returns_secret(prog: &Program, func: &str) -> bool {
    let analysis = Analysis::new(prog, false);
    (analysis.index.get(func)).is_some_and(|&func| {
        let cx = analysis.run(func);
        cx.sum.ret.flat() & cx.hot != 0
    })
}

pub fn check<N: Clone>(prog: &Program<N>) -> Vec<Diagnostic> {
    audit(prog).diagnostics
}

pub fn audit<N: Clone>(prog: &Program<N>) -> Audit {
    let mut audit = audit_only(prog, |_| true);
    (audit.diagnostics).extend_from_slice(&prog.generic.diagnostics);
    (audit.declassified).extend_from_slice(&prog.generic.declassified);
    (audit.diagnostics).sort_by_key(|d| (d.span.start, d.span.end));
    (audit.declassified).sort_by_key(|d| (d.span.start, d.span.end));
    audit
}

/// Audits the functions that `wanted` accepts, and the tests if it accepts `None`.
pub(crate) fn audit_only<N: Clone>(
    prog: &Program<N>,
    wanted: impl Fn(Option<&FuncDef<N>>) -> bool,
) -> Audit {
    let a = Analysis::new(prog, false);
    let mut reports: BTreeMap<Pos, Report> = BTreeMap::new();
    let mut unplaced = Vec::new();
    let mut reached_by_call = HashSet::new();
    let mut warnings = Vec::new();
    let mut declassified = Vec::new();
    let all = 0..prog.funcs.len() + prog.tests.len();
    for func in all.filter(|&func| wanted(prog.funcs.get(func))) {
        let cx = a.run(func);
        let mut found = cx.reports;
        if let Some(public) = prog
            .funcs
            .get(func)
            .and_then(|f| prim_public(f.declared_name()))
        {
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
            if pos(r.display) == NOWHERE {
                unplaced.push(r);
                continue;
            }
            if r.site.at == NOWHERE {
                reached_by_call.insert(r.site.func);
            }
            let rank = |r: &Report| (r.path.len(), r.site.kind, pos(r.display));
            let stmt = if r.site.stmt == NOWHERE {
                pos(r.display)
            } else {
                r.site.stmt
            };
            match reports.get(&stmt) {
                Some(old) if rank(old) <= rank(&r) => {}
                _ => {
                    reports.insert(stmt, r);
                }
            }
        }
        if !prog.funcs.get(func).is_some_and(FuncDef::is_instance) {
            warnings.extend(cx.warnings);
            declassified.extend(cx.declassified);
        }
    }
    let fn_name = |f: usize| match prog.funcs.get(f) {
        Some(f) => format!("`{}`", f.name),
        None => format!("test {:?}", prog.tests[f - prog.funcs.len()].name),
    };
    let mut out: Vec<Diagnostic> = reports
        .into_values()
        .chain((unplaced.into_iter()).filter(|r| !reached_by_call.contains(&r.site.func)))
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
                    (r.site.at != NOWHERE).then_some(sink),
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
