use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::ops::Deref;
use std::rc::Rc;

use crate::codes;
use crate::ir::{
    Arm, BinOp, Block, Builtin, Clause, Contract, Expr, FieldFn, FuncDef, Label, Labels, Place,
    Program, Stmt, Type, expr_type,
};
use crate::nested::{Nested, fold_once};
use crate::span::{Diagnostic, Span};
use crate::types::inside_out;

type Mask = u128;
const SECRET: Mask = 1;
const BITS: usize = 128;
/// The bit of all parts of the arguments that are left after those with one of their own.
const SHARED: usize = BITS - 1;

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

#[derive(Clone)]
enum Tree {
    Leaf(Mask),
    Fields(Fields),
    /// Values of different structures under one name.
    Mixed(Mask),
}

/// Copies share the trees, and nothing here calls itself for each level, since structures can nest
/// more levels than the stack holds calls. One tree can stand in more places than can be visited, so
/// nothing looks at it twice.
#[derive(Clone)]
struct Fields {
    trees: Option<Rc<Vec<Tree>>>,
    flat: Mask,
    /// The structure that `shape` has made these for. It would make the same again.
    shaped: Option<usize>,
}

impl Fields {
    fn new(trees: Vec<Tree>, shaped: Option<usize>) -> Self {
        Self {
            flat: trees.iter().fold(0, |m, t| m | t.flat()),
            trees: Some(Rc::new(trees)),
            shaped,
        }
    }

    /// Where the trees are, which no others share while these are there.
    fn address(&self) -> usize {
        self.trees
            .as_ref()
            .map_or(0, |trees| Rc::as_ptr(trees).addr())
    }
}

impl Deref for Fields {
    type Target = [Tree];

    fn deref(&self) -> &[Tree] {
        self.trees.as_deref().map_or(&[], Vec::as_slice)
    }
}

impl Drop for Fields {
    fn drop(&mut self) {
        let mut open = Vec::new();
        let mut next = self.trees.take();
        while let Some(trees) = next {
            for tree in Rc::into_inner(trees).into_iter().flatten() {
                if let Tree::Fields(mut fields) = tree {
                    open.extend(fields.trees.take());
                }
            }
            next = open.pop();
        }
    }
}

impl PartialEq for Tree {
    fn eq(&self, other: &Self) -> bool {
        let mut seen = HashSet::new();
        let mut open = vec![(self, other)];
        while let Some(pair) = open.pop() {
            match pair {
                (Self::Leaf(a), Self::Leaf(b)) | (Self::Mixed(a), Self::Mixed(b)) if a == b => {}
                (Self::Fields(a), Self::Fields(b)) if a.address() == b.address() => {}
                (Self::Fields(a), Self::Fields(b)) if a.len() == b.len() && a.flat == b.flat => {
                    if seen.insert((a.address(), b.address())) {
                        open.extend(a.iter().zip(b.iter()));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

enum Whole {
    /// The fields of a structure, and which one if they are shaped for it.
    Fields(Option<usize>),
    /// One label for all fields, which also has this.
    Label(Mask),
}

impl Whole {
    fn of(self, trees: Vec<Tree>) -> Tree {
        match self {
            Self::Fields(shaped) => Tree::Fields(Fields::new(trees, shaped)),
            Self::Label(m) => Tree::Leaf(trees.iter().fold(m, |m, t| m | t.flat())),
        }
    }
}

fn grow<S, I: Hash + Eq>(
    seed: S,
    id: impl Fn(&S) -> Option<I>,
    open: impl FnMut(S) -> Nested<S, Whole, Tree>,
) -> Tree {
    fold_once(seed, &RefCell::default(), id, open, Whole::of)
}

/// What a value holds: the same in all of its parts, or what each of its fields does.
#[derive(Clone, Copy)]
enum Content<'t> {
    Flat(Mask),
    Fields(&'t Fields),
}

impl<'t> Content<'t> {
    fn of(tree: &'t Tree) -> Self {
        match tree {
            Tree::Fields(fields) => Self::Fields(fields),
            Tree::Leaf(m) | Tree::Mixed(m) => Self::Flat(*m),
        }
    }

    fn flat(self) -> Mask {
        match self {
            Self::Flat(m) => m,
            Self::Fields(fields) => fields.flat,
        }
    }

    fn field(self, i: usize) -> Self {
        match self {
            Self::Flat(_) => self,
            Self::Fields(fields) => fields.get(i).map_or(Self::Flat(fields.flat), Self::of),
        }
    }

    fn id(self) -> (usize, Mask) {
        match self {
            Self::Flat(m) => (0, m),
            Self::Fields(fields) => (fields.address(), 0),
        }
    }
}

impl Tree {
    /// Tells this tree from the others that exist, if it has fields.
    fn id(&self) -> Option<usize> {
        match self {
            Self::Fields(fields) => Some(fields.address()),
            _ => None,
        }
    }

    fn flat(&self) -> Mask {
        match self {
            Self::Leaf(m) | Self::Mixed(m) => *m,
            Self::Fields(fields) => fields.flat,
        }
    }

    fn join(&self, other: &Self) -> Self {
        let id = |(a, b): &(&Self, &Self)| match (a, b) {
            (Self::Fields(a), Self::Fields(b)) => Some((a.address(), b.address(), 0)),
            (Self::Fields(fields), Self::Leaf(m)) | (Self::Leaf(m), Self::Fields(fields)) => {
                Some((fields.address(), 0, *m))
            }
            _ => None,
        };
        grow((self, other), id, |(a, b)| match (a, b) {
            (Self::Leaf(x), Self::Leaf(y)) => Nested::Leaf(Self::Leaf(x | y)),
            (Self::Fields(x), Self::Fields(y)) if x.address() == y.address() => {
                Nested::Leaf(a.clone())
            }
            (Self::Fields(x), Self::Fields(y)) if x.len() == y.len() => {
                let shaped = x.shaped.filter(|_| x.shaped == y.shaped);
                Nested::Node(Whole::Fields(shaped), x.iter().zip(y.iter()).collect())
            }
            (Self::Leaf(0), tree) | (tree, Self::Leaf(0)) => Nested::Leaf(tree.clone()),
            (leaf @ Self::Leaf(_), Self::Fields(fields))
            | (Self::Fields(fields), leaf @ Self::Leaf(_))
                if !fields.is_empty() =>
            {
                let parts = fields.iter().map(|tree| (tree, leaf));
                Nested::Node(Whole::Fields(fields.shaped), parts.collect())
            }
            _ => Nested::Leaf(Self::Mixed(a.flat() | b.flat())),
        })
    }

    fn field(&self, i: usize) -> Self {
        match self {
            Self::Fields(v) => v.get(i).cloned().unwrap_or(Self::Leaf(self.flat())),
            leaf => leaf.clone(),
        }
    }

    /// Changes each leaf with `f`, which has to keep `SECRET`: a tree that is shaped stays so.
    fn map(&self, f: &impl Fn(Mask) -> Mask) -> Self {
        let id = |tree: &&Self| tree.id();
        grow(self, id, |tree| match tree {
            Self::Leaf(m) => Nested::Leaf(Self::Leaf(f(*m))),
            Self::Fields(v) => Nested::Node(Whole::Fields(v.shaped), v.iter().collect()),
            Self::Mixed(m) => Nested::Leaf(Self::Mixed(f(*m))),
        })
    }

    fn expand(&self, f: &impl Fn(Mask) -> Self) -> Self {
        let id = |tree: &&Self| tree.id();
        grow(self, id, |tree| match tree {
            Self::Leaf(m) => Nested::Leaf(f(*m)),
            Self::Fields(v) => Nested::Node(Whole::Fields(None), v.iter().collect()),
            Self::Mixed(m) => Nested::Leaf(Self::Mixed(f(*m).flat())),
        })
    }

    fn update(&self, path: &[usize], v: &Self) -> Self {
        match (path.split_first(), self) {
            (None, _) => self.join(v),
            (Some((&i, rest)), Self::Fields(fields)) if i < fields.len() => {
                let mut trees = fields.to_vec();
                trees[i] = trees[i].update(rest, v);
                Self::Fields(Fields::new(trees, None))
            }
            _ => self.join(&Self::Leaf(v.flat())),
        }
    }
}

fn bits(m: Mask) -> impl Iterator<Item = usize> {
    (1..BITS).filter(move |b| m >> b & 1 == 1)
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

/// What the parts of a value hold, each with the number of parts that do, if that fits.
type Groups = Rc<Vec<(Mask, Option<u64>)>>;
/// The groups of the values met so far, by their structure and `Content::id`.
type KnownGroups = RefCell<HashMap<(usize, (usize, Mask)), Groups>>;

fn sum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    a?.checked_add(b?)
}

/// The bit of the last of `parts` parts, which count from 1 on.
fn bit_of(parts: u64) -> usize {
    parts.min(SHARED as u64) as usize
}

struct Part<'p, 's, N> {
    bit: usize,
    param: usize,
    path: &'p [&'s str],
    ty: &'s Type<N>,
    content: Content<'s>,
}

/// What an argument brings to the sinks of a bit of its parameter.
#[derive(Clone)]
struct Flow {
    held: Mask,
    bit: usize,
    /// The parts that bring it, if they share the bit. Otherwise the bit says which part does.
    from: Option<Rc<str>>,
    /// Whether another part that shares the bit may be the one that a sink reads.
    is_possible: bool,
}

struct Shapes<'a, N> {
    prog: &'a Program<N>,
    /// How many parts with a label of their own a value of each structure has.
    parts: Vec<Option<u64>>,
    /// The tree of each structure whose parts all hold the same.
    uniform: RefCell<HashMap<(usize, Mask), Tree>>,
    /// What `param` gives for each structure.
    params: RefCell<HashMap<(usize, u64, Mask), Tree>>,
}

impl<'a, N> Shapes<'a, N> {
    fn new(prog: &'a Program<N>) -> Self {
        let mut shapes = Self {
            prog,
            parts: vec![Some(1); prog.structs.len()],
            uniform: RefCell::default(),
            params: RefCell::default(),
        };
        for id in inside_out(&prog.structs) {
            if !prog.structs[id].has_one_label() {
                let fields = prog.structs[id].fields.iter();
                let parts = fields.map(|(_, ty)| shapes.parts(ty));
                shapes.parts[id] = parts.fold(Some(0), sum);
            }
        }
        shapes
    }

    fn parts(&self, ty: &Type<N>) -> Option<u64> {
        match ty.innermost() {
            Type::Struct(id) => self.parts[*id],
            _ => Some(1),
        }
    }

    fn labelled(&self, ty: &Type<N>) -> Option<&'a [(String, Type<N>)]> {
        match ty.innermost() {
            Type::Struct(id) if !self.prog.structs[*id].has_one_label() => {
                Some(&self.prog.structs[*id].fields)
            }
            _ => None,
        }
    }

    /// The fields of a structure, each with the label that it has or gets from around it.
    fn fields(&self, id: usize, label: Mask) -> impl Iterator<Item = (&'a Type<N>, Mask)> {
        let def = &self.prog.structs[id];
        def.fields.iter().enumerate().map(move |(i, (_, ty))| {
            let is_secret = def.labels.get(i) == Some(&Some(Label::Secret));
            (ty, if is_secret { label | SECRET } else { label })
        })
    }

    fn whole(&self, id: usize, label: Mask) -> Whole {
        if self.prog.structs[id].has_one_label() {
            Whole::Label(label)
        } else {
            Whole::Fields(Some(id))
        }
    }

    /// The tree of a value of type `ty` whose parts all hold `m`.
    fn uniform(&self, ty: &Type<N>, m: Mask) -> Tree {
        let id = |(ty, m): &(&Type<N>, Mask)| match ty.innermost() {
            Type::Struct(id) => Some((*id, *m)),
            _ => None,
        };
        let open = |(ty, m): (&Type<N>, Mask)| match ty.innermost() {
            Type::Struct(id) => Nested::Node(self.whole(*id, m), self.fields(*id, m).collect()),
            _ => Nested::Leaf(Tree::Leaf(m)),
        };
        fold_once((ty, m), &self.uniform, id, open, Whole::of)
    }

    /// The tree of a value of type `ty` that holds what `t` does.
    fn shape(&self, ty: &Type<N>, t: &Tree) -> Tree {
        let id = |(ty, content, label): &(&Type<N>, Content<'_>, Mask)| match ty.innermost() {
            Type::Struct(id) => Some((*id, content.id(), *label)),
            _ => None,
        };
        grow((ty, Content::of(t), 0), id, |(ty, content, label)| {
            let (Type::Struct(id), Content::Fields(fields)) = (ty.innermost(), content) else {
                return Nested::Leaf(self.uniform(ty, content.flat() | label));
            };
            if label == 0 && fields.shaped == Some(*id) {
                return Nested::Leaf(Tree::Fields(fields.clone()));
            }
            let parts = self.fields(*id, label).enumerate();
            let parts = parts.map(|(i, (ty, label))| (ty, content.field(i), label));
            Nested::Node(self.whole(*id, label), parts.collect())
        })
    }

    /// The fields of a value to be taken apart, since its first part, after `before` others, does not
    /// share its bit.
    fn split(&self, ty: &Type<N>, before: u64) -> Option<&'a [(String, Type<N>)]> {
        self.labelled(ty).filter(|_| before < SHARED as u64 - 1)
    }

    /// The number of parts up to the end of a value of type `ty` that has `before` parts before it.
    fn after(&self, ty: &Type<N>, before: u64) -> u64 {
        before.saturating_add(self.parts(ty).unwrap_or(u64::MAX))
    }

    /// The tree of a parameter with `before` parts before it, each of whose parts holds its bit.
    fn param(&self, ty: &Type<N>, before: u64) -> Tree {
        let id = |(ty, before, label): &(&Type<N>, u64, Mask)| match ty.innermost() {
            Type::Struct(id) => Some((*id, *before, *label)),
            _ => None,
        };
        let open = |(ty, before, label): (&Type<N>, u64, Mask)| {
            if self.parts(ty) == Some(0) {
                return Nested::Leaf(self.uniform(ty, label));
            }
            let (Type::Struct(id), Some(_)) = (ty.innermost(), self.split(ty, before)) else {
                let bit = bit_of(self.after(ty, before));
                return Nested::Leaf(self.uniform(ty, 1 << bit | label));
            };
            let mut before = before;
            let parts = self.fields(*id, label).map(|(ty, label)| {
                let start = before;
                before = self.after(ty, start);
                (ty, start, label)
            });
            Nested::Node(self.whole(*id, label), parts.collect())
        };
        fold_once((ty, before, 0), &self.params, id, open, Whole::of)
    }

    /// Visits the parts of `args` in the order of their bits. Those that share a bit come together
    /// as far as they are in one value.
    fn each_part<'s>(
        &'s self,
        func: &'s FuncDef<N>,
        args: &'s [Tree],
        mut visit: impl FnMut(Part<'_, 's, N>),
    ) {
        let mut parts = 0;
        let mut path = Vec::new();
        for (param, ((name, ty), arg)) in func.params.iter().zip(args).enumerate() {
            let mut open = vec![(0, name, ty, Content::of(arg))];
            while let Some((depth, name, ty, content)) = open.pop() {
                path.truncate(depth);
                path.push(name.as_str());
                if self.parts(ty) == Some(0) {
                    continue;
                }
                if let Some(fields) = self.split(ty, parts) {
                    let fields = fields.iter().enumerate().rev();
                    open.extend(
                        fields.map(|(i, (name, ty))| (depth + 1, name, ty, content.field(i))),
                    );
                    continue;
                }
                parts = self.after(ty, parts);
                visit(Part {
                    bit: bit_of(parts),
                    param,
                    path: &path,
                    ty,
                    content,
                });
            }
        }
    }

    /// The name of the part of the parameters of `func` that alone has `bit`.
    fn part_name(&self, func: &FuncDef<N>, bit: usize) -> String {
        let args = vec![Tree::Leaf(0); func.params.len()];
        let mut name = String::new();
        self.each_part(func, &args, |part| {
            if part.bit == bit {
                name = part.path.join(".");
            }
        });
        name
    }

    /// What `args` bring to the sinks of the bits in `wanted`. The parts of a parameter that share
    /// a bit are together if they hold the same: which of them a sink reads is unknown.
    fn flows(&self, func: &FuncDef<N>, args: &[Tree], wanted: Mask) -> Vec<Flow> {
        let parts = func.params.iter().map(|(_, ty)| self.parts(ty));
        let is_shared = parts
            .fold(Some(0), sum)
            .is_none_or(|parts| parts > SHARED as u64);
        let mut flows = Vec::new();
        let mut shared: Vec<((usize, Mask), Option<u64>, String)> = Vec::new();
        let known = KnownGroups::default();
        self.each_part(func, args, |part| {
            let held = part.content.flat();
            if held == 0 || wanted >> part.bit & 1 == 0 {
                return;
            }
            if part.bit < SHARED {
                flows.push(Flow {
                    held,
                    bit: part.bit,
                    from: None,
                    is_possible: false,
                });
                return;
            }
            for &(held, parts) in self.groups(part.ty, part.content, &known).iter() {
                let key = (part.param, held);
                if let Some((_, all, _)) = shared.iter_mut().find(|(old, ..)| *old == key) {
                    *all = sum(*all, parts);
                } else {
                    shared.push((key, parts, self.first_holder(&part, held, &known)));
                }
            }
        });
        // The first one names the way from here on, so a part that is secret itself goes first.
        shared.sort_by_key(|((_, held), ..)| held & SECRET == 0);
        flows.extend(shared.into_iter().map(|((_, held), parts, path)| Flow {
            held,
            bit: SHARED,
            from: Some(match parts {
                Some(1) => path.into(),
                Some(2) => format!("{path} and 1 other part").into(),
                Some(parts) => format!("{path} and {} other parts", parts - 1).into(),
                None => format!("{path} and other parts").into(),
            }),
            is_possible: is_shared,
        }));
        flows
    }

    /// The name of the first part in `part` that holds `held`, as some part does.
    fn first_holder(&self, part: &Part<'_, '_, N>, held: Mask, known: &KnownGroups) -> String {
        let mut path = part.path.to_vec();
        let (mut ty, mut content) = (part.ty, part.content);
        while let Some(fields) = self.labelled(ty) {
            let mut fields = fields.iter().enumerate();
            let holder = fields.find_map(|(i, (name, ty))| {
                let content = content.field(i);
                let groups = self.groups(ty, content, known);
                (groups.iter().any(|(m, _)| *m == held)).then_some((name, ty, content))
            });
            let Some((name, next, inner)) = holder else {
                break;
            };
            path.push(name);
            (ty, content) = (next, inner);
        }
        path.join(".")
    }

    /// What the parts of a value hold, from the first part that holds anything on.
    fn groups(&self, ty: &Type<N>, content: Content<'_>, known: &KnownGroups) -> Groups {
        let id = |(ty, content): &(&Type<N>, Content<'_>)| match ty.innermost() {
            Type::Struct(id) => Some((*id, content.id())),
            _ => None,
        };
        fold_once(
            (ty, content),
            known,
            id,
            |(ty, content)| {
                let (held, parts) = (content.flat(), self.parts(ty));
                if held == 0 || parts == Some(0) {
                    return Nested::Leaf(Groups::default());
                }
                match (self.labelled(ty), content) {
                    (Some(fields), Content::Fields(_)) => {
                        let parts = fields.iter().enumerate();
                        let parts = parts.map(|(i, (_, ty))| (ty, content.field(i)));
                        Nested::Node(fields, parts.collect())
                    }
                    _ => Nested::Leaf(Rc::new(vec![(held, parts)])),
                }
            },
            |_, groups| {
                let mut all: Vec<(Mask, Option<u64>)> = Vec::new();
                for &(held, parts) in groups.iter().flat_map(|groups| groups.iter()) {
                    if let Some((_, known)) = all.iter_mut().find(|(old, _)| *old == held) {
                        *known = sum(*known, parts);
                    } else {
                        all.push((held, parts));
                    }
                }
                Rc::new(all)
            },
        )
    }
}

struct Call {
    callee: usize,
    flows: Vec<Flow>,
}

impl Call {
    fn hop(&self, flow: usize) -> Hop {
        Hop {
            callee: self.callee,
            flow: self.flows[flow].clone(),
            note: "",
        }
    }
}

/// The place in `Summary::calls` of the call that a bit reaches a sink through, if it does not do so
/// in the function itself.
type Through = Option<usize>;

struct Summary {
    /// By sink, the bits that reach it.
    sinks: BTreeMap<Site, Vec<(Mask, Through)>>,
    /// The calls that some bit reaches a sink through.
    calls: Vec<Call>,
    /// The bits that reach any sink.
    read: Mask,
    ret: Tree,
    steered: bool,
}

impl Summary {
    fn new(ret: Tree) -> Self {
        Self {
            sinks: BTreeMap::new(),
            calls: Vec::new(),
            read: 0,
            ret,
            steered: false,
        }
    }

    /// The sinks, each with all bits that reach it.
    fn sites(&self) -> impl Iterator<Item = (&Site, Mask)> {
        (self.sinks.iter()).map(|(site, ways)| (site, all_bits(ways)))
    }

    /// Adds a way to `site` for those of `bits` that have none, and tells whether any had none.
    fn reach(&mut self, site: Site, bits: Mask, through: Through) -> bool {
        let known = self.sinks.get(&site).map_or(0, |ways| all_bits(ways));
        let new = bits & !SECRET & !known;
        if new != 0 {
            self.sinks.entry(site).or_default().push((new, through));
            self.read |= new;
        }
        new != 0
    }
}

fn all_bits(ways: &[(Mask, Through)]) -> Mask {
    ways.iter().fold(0, |all, (bits, _)| all | bits)
}

/// A finding in a function, whose summary has the rest of the way.
struct Report {
    site: Site,
    display: Span,
    /// The place of the call in `Summary::calls` and that of the flow in its `flows`.
    through: Option<(usize, usize)>,
}

/// A call on the way to a sink, and what comes in there.
struct Hop {
    callee: usize,
    flow: Flow,
    note: &'static str,
}

struct Finding {
    site: Site,
    display: Span,
    way: Vec<Hop>,
}

type Env = HashMap<String, Tree>;

struct Cx<'a, N> {
    prog: &'a Program<N>,
    shapes: &'a Shapes<'a, N>,
    sums: &'a [Summary],
    index: &'a HashMap<&'a str, usize>,
    keep_released: bool,
    func: usize,
    hot: Mask,
    env: Env,
    types: HashMap<String, Type<N>>,
    public: HashSet<String>,
    sum: Summary,
    /// The functions that this one calls.
    callees: Vec<usize>,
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
                through: None,
            });
        }
        self.sum.reach(site, m, None);
    }

    fn call(&mut self, name: &str, args: &[Tree], span: Span) -> Tree {
        let sums = self.sums;
        self.callees.extend(self.index.get(name));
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
        let (shapes, callee) = (self.shapes, &sums[g]);
        let func = &self.prog.funcs[g];
        let mut map = [0 as Mask; BITS];
        let mut structures = Vec::new();
        shapes.each_part(func, args, |part| {
            map[part.bit] |= part.content.flat();
            if let Content::Fields(fields) = part.content
                && part.bit < SHARED
            {
                structures.push((part.bit, Tree::Fields(fields.clone())));
            }
        });
        if bits(callee.read).any(|bit| map[bit] != 0) {
            let flows = shapes.flows(func, args, callee.read);
            let call = self.sum.calls.len();
            let mut is_new = false;
            for (site, reaching) in callee.sites() {
                let into = flows.iter().filter(|flow| reaching >> flow.bit & 1 == 1);
                let held = into.fold(0, |all, flow| all | flow.held);
                self.sum.steered |= held & SECRET != 0 && site.kind != Kind::Public;
                is_new |= self.sum.reach(*site, held, Some(call));
            }
            let reports = self.reports.len();
            let hot = self.hot;
            for (at, flow) in flows.iter().enumerate().filter(|(_, f)| f.held & hot != 0) {
                let sites = callee.sites().filter(|(_, m)| m >> flow.bit & 1 == 1);
                self.reports.extend(sites.map(|(&site, _)| Report {
                    site,
                    display: span,
                    through: Some((call, at)),
                }));
            }
            if is_new || self.reports.len() > reports {
                self.sum.calls.push(Call { callee: g, flows });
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
            Expr::Const { ty, .. } => self.shapes.uniform(ty, 0),
            Expr::Local { name, ty, .. } => {
                (self.env.get(name).cloned()).unwrap_or_else(|| self.shapes.uniform(ty, 0))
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
                self.shapes.shape(ret, &self.call(name, &args, *span))
            }
            Expr::Field { base, field, .. } => {
                let ty = expr_type(base);
                self.shapes.shape(&ty, &self.expr(base)).field(*field)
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
                let fields = Tree::Fields(Fields::new(v, None));
                self.shapes.shape(&Type::Struct(*id), &fields)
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
                self.shapes.uniform(ty, all)
            }
            Expr::Match {
                subject, arms, ty, ..
            } => {
                let label = self.expr(subject).flat();
                self.sink(label, Kind::Match, subject.span());
                let result = self.shapes.uniform(ty, label);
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
                let released = if self.keep_released { t } else { Tree::Leaf(0) };
                self.shapes.shape(&expr_type(value), &released)
            }
        }
    }

    fn arm(&mut self, arm: &Arm<N>, label: Mask) -> Tree {
        let mut hidden = Vec::with_capacity(arm.bindings.len());
        for (name, ty) in &arm.bindings {
            let t = self.shapes.uniform(ty, label);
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
                    (*elem).clone()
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
                let mut v = self.shapes.shape(ty, &self.expr(value));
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
    shapes: Shapes<'a, N>,
    sums: Vec<Summary>,
    index: HashMap<&'a str, usize>,
    keep_released: bool,
}

impl<'a, N: Clone> Analysis<'a, N> {
    fn new(prog: &'a Program<N>, keep_released: bool) -> Self {
        #[derive(Clone, Copy, PartialEq)]
        enum State {
            Unseen,
            Open,
            Settled,
        }
        let functions = prog.funcs.iter().enumerate();
        let mut analysis = Self {
            prog,
            shapes: Shapes::new(prog),
            sums: (0..prog.funcs.len())
                .map(|_| Summary::new(Tree::Leaf(0)))
                .collect(),
            index: functions.map(|(i, f)| (f.name.as_str(), i)).collect(),
            keep_released,
        };
        // A summary needs those of the functions that this one calls. Calls can nest more levels
        // than the stack holds calls.
        let mut states = vec![State::Unseen; prog.funcs.len()];
        for func in 0..prog.funcs.len() {
            let mut open = vec![func];
            while let Some(&func) = open.last() {
                if states[func] == State::Settled {
                    open.pop();
                    continue;
                }
                let Cx { sum, callees, .. } = analysis.run(func);
                let waiting = open.len();
                if states[func] == State::Unseen {
                    states[func] = State::Open;
                    for callee in callees {
                        assert!(states[callee] != State::Open, "recursion is an error");
                        if states[callee] == State::Unseen {
                            open.push(callee);
                        }
                    }
                }
                if open.len() == waiting {
                    analysis.sums[func] = sum;
                    states[func] = State::Settled;
                }
            }
        }
        analysis
    }

    /// The calls on the way to `site` that starts with `first`.
    fn way(&self, first: Hop, site: &Site) -> Vec<Hop> {
        let mut way = vec![first];
        while let Some(next) = way.last().and_then(|hop| self.next_hop(hop, site)) {
            way.push(next);
        }
        way
    }

    fn next_hop(&self, Hop { callee, flow, .. }: &Hop, site: &Site) -> Option<Hop> {
        let (sum, bit) = (&self.sums[*callee], flow.bit);
        let mut ways = sum.sinks[site].iter();
        let (_, through) = ways.find(|(bits, _)| bits >> bit & 1 == 1)?;
        let call = &sum.calls[(*through)?];
        let reaching = all_bits(&self.sums[call.callee].sinks[site]);
        let brings = |flow: &Flow| flow.held >> bit & 1 == 1 && reaching >> flow.bit & 1 == 1;
        // The control: takes the last flow instead of the first.
        if std::env::var_os("SECRECY_FAULT").is_some() {
            return Some(call.hop(call.flows.iter().rposition(brings)?));
        }
        Some(call.hop(call.flows.iter().position(brings)?))
    }

    fn hop_name(&self, hop: &Hop) -> String {
        let func = &self.prog.funcs[hop.callee];
        let part = match &hop.flow.from {
            Some(parts) => parts.to_string(),
            None => self.shapes.part_name(func, hop.flow.bit),
        };
        format!("{}({part}){} -> ", func.name, hop.note)
    }

    fn cx(&self, func: usize, stmt: Pos, hot: Mask, env: Env, sum: Summary) -> Cx<'_, N> {
        Cx {
            prog: self.prog,
            shapes: &self.shapes,
            sums: &self.sums,
            index: &self.index,
            keep_released: self.keep_released,
            func,
            hot,
            env,
            types: HashMap::new(),
            public: HashSet::new(),
            sum,
            callees: Vec::new(),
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
        let mut parts = 0;
        let mut env = HashMap::new();
        let mut types = HashMap::new();
        let mut public = Vec::new();
        let mut hot = SECRET;
        for (i, (name, ty)) in params.iter().enumerate() {
            let t = self.shapes.param(ty, parts);
            parts = self.shapes.after(ty, parts);
            match labels.params.get(i).copied().flatten() {
                Some(Label::Secret) => hot |= t.flat(),
                Some(Label::Public) => public.extend(bits(t.flat())),
                None => {}
            }
            env.insert(name.clone(), t);
            types.insert(name.clone(), ty.clone());
        }
        let ret_secret = if labels.ret == Some(Label::Secret) {
            SECRET
        } else {
            0
        };
        let result = self.shapes.uniform(&ret, ret_secret);
        let contract = (prog.funcs.get(func))
            .map(|f| &f.contract)
            .filter(|contract| !contract.is_empty())
            .map(|contract| (contract, env.clone()));
        loop {
            let blank = Summary::new(result.clone());
            let mut cx = self.cx(func, pos(span), hot, env.clone(), blank);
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
pub struct Unreleased<'a>(Analysis<'a>, Option<crate::secrecy_old::Unreleased<'a>>);

/// Whether the old analysis is fast enough to run beside the new one.
fn is_small<N>(prog: &Program<N>) -> bool {
    let is_flat = |ty: &Type<N>| {
        let mut levels = 0;
        let mut ty = ty;
        while let Type::Array(elem, _) = ty {
            levels += 1;
            ty = elem;
        }
        levels < 300
    };
    std::env::var_os("SECRECY_LOG").is_some()
        && prog.structs.len() < 500
        && (prog.funcs.iter())
            .all(|f| f.params.iter().all(|(_, ty)| is_flat(ty)) && is_flat(&f.ret))
}

pub(crate) fn log(what: &str, found: usize, more: usize) {
    use std::io::Write;
    if let Ok(path) = std::env::var("SECRECY_LOG") {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path);
        let line = format!("{what} {found} {more}\n");
        file.unwrap().write_all(line.as_bytes()).unwrap();
    }
}

/// What a secret reaches in an expression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    pub value: bool,
    /// Whether it reaches a branch, a trap or another sink, also inside a called function.
    pub control: bool,
}

impl<'a> Unreleased<'a> {
    pub fn new(prog: &'a Program) -> Self {
        let old = is_small(prog).then(|| crate::secrecy_old::Unreleased::new(prog));
        if old.is_some() {
            same_summaries(prog, true);
        }
        Self(Analysis::new(prog, true), old)
    }

    /// The reach of every secret that a label in a type declares. A plain copy of a variable reads
    /// none of its fields.
    pub fn reach(&self, e: &Expr) -> Reached {
        let sum = Summary::new(Tree::Leaf(0));
        let mut cx = (self.0).cx(usize::MAX, pos(e.span()), SECRET, Env::new(), sum);
        let copy = matches!(e, Expr::Local { .. });
        let value = !copy && cx.expr(e).flat() & SECRET != 0;
        let new = Reached {
            value,
            control: cx.sum.steered,
        };
        if let Some(old) = &self.1 {
            assert_eq!(format!("{new:?}"), format!("{:?}", old.reach(e)));
            log("reach", new.value.into(), new.control.into());
        }
        new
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
    let new = (analysis.index.get(func)).is_some_and(|&func| {
        let cx = analysis.run(func);
        cx.sum.ret.flat() & cx.hot != 0
    });
    if is_small(prog) {
        assert_eq!(new, crate::secrecy_old::returns_secret(prog, func));
        log("returns", new.into(), 0);
    }
    new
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
    let new = audit_new(prog, &wanted);
    if is_small(prog) {
        same_summaries(prog, false);
        let old = crate::secrecy_old::audit_only(prog, &wanted);
        let shown = |d: &Vec<Diagnostic>| format!("{d:#?}");
        assert_eq!(shown(&new.diagnostics), shown(&old.diagnostics));
        assert_eq!(
            format!("{:?}", new.declassified),
            format!("{:?}", old.declassified)
        );
        log("audit", new.diagnostics.len(), new.declassified.len());
    }
    new
}

fn audit_new<N: Clone>(prog: &Program<N>, wanted: impl Fn(Option<&FuncDef<N>>) -> bool) -> Audit {
    let a = Analysis::new(prog, false);
    let mut reports: BTreeMap<Pos, Finding> = BTreeMap::new();
    let mut unplaced = Vec::new();
    let mut reached_by_call = HashSet::new();
    let mut warnings = Vec::new();
    let mut declassified = Vec::new();
    let all = 0..prog.funcs.len() + prog.tests.len();
    for func in all.filter(|&func| wanted(prog.funcs.get(func))) {
        let cx = a.run(func);
        let way = |report: &Report| {
            let first = report.through.map(|(call, at)| cx.sum.calls[call].hop(at));
            first.map_or(Vec::new(), |first| a.way(first, &report.site))
        };
        let mut found: Vec<Finding> = (cx.reports.iter())
            .map(|report| Finding {
                site: report.site,
                display: report.display,
                way: way(report),
            })
            .collect();
        if let Some(def) = prog.funcs.get(func)
            && let Some(public) = prim_public(def.declared_name())
        {
            let sum = &a.sums[func];
            let held = |param| if public.contains(&param) { 0 } else { SECRET };
            let args: Vec<_> = (0..def.params.len()).map(|i| Tree::Leaf(held(i))).collect();
            for flow in a.shapes.flows(def, &args, sum.read) {
                let sites = sum.sites().filter(|(_, m)| m >> flow.bit & 1 == 1);
                found.extend(sites.map(|(site, _)| {
                    let first = Hop {
                        callee: func,
                        flow: flow.clone(),
                        note: ", which the precompile contract lets be secret,",
                    };
                    Finding {
                        site: *site,
                        display: Span::new(site.at.0, site.at.1),
                        way: a.way(first, site),
                    }
                }));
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
            let rank = |r: &Finding| (r.way.len(), r.site.kind, pos(r.display));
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
            let d = if r.way.is_empty() {
                Diagnostic::error(
                    kind.code(),
                    format!("the {} depends on a secret", kind.noun()),
                    sink,
                )
            } else {
                let func = fn_name(r.site.func);
                let mut way = String::new();
                if r.way.iter().any(|hop| hop.flow.is_possible) {
                    way = format!(
                        "possible flow, as the parts of the arguments from the {SHARED}th on share \
                         a label: "
                    );
                }
                way.extend(r.way.iter().map(|hop| a.hop_name(hop)));
                Diagnostic::error(
                    codes::SECRET_IN_CALLEE,
                    format!("a secret argument reaches the {} in {func}", kind.noun()),
                    r.display,
                )
                .with_note(
                    format!("{way}the {} in {func}", kind.noun()),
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

/// The parts of `tree` from the first one on, up to 500 of them.
fn text(tree: &Tree) -> String {
    let mut text = String::new();
    let mut open = vec![tree];
    for _ in 0..500 {
        match open.pop() {
            Some(Tree::Leaf(m)) => text += &format!("{m:x} "),
            Some(Tree::Mixed(m)) => text += &format!("mixed {m:x} "),
            Some(Tree::Fields(fields)) => {
                text += &format!("({} {:x} ", fields.len(), fields.flat);
                open.extend(fields.iter().rev());
            }
            None => break,
        }
    }
    text
}

/// Every way to a sink in the summaries.
fn summaries<N: Clone>(prog: &Program<N>, keep_released: bool) -> Vec<String> {
    let analysis = Analysis::new(prog, keep_released);
    let mut all = Vec::new();
    for (func, sum) in analysis.sums.iter().enumerate() {
        for bit in 1..BITS {
            for (site, _) in sum.sites().filter(|(_, m)| m >> bit & 1 == 1) {
                let start = Hop {
                    callee: func,
                    flow: Flow {
                        held: 0,
                        bit,
                        from: None,
                        is_possible: false,
                    },
                    note: "",
                };
                let way = &analysis.way(start, site)[1..];
                let is_possible = way.iter().any(|hop| hop.flow.is_possible);
                let way: String = way.iter().map(|hop| analysis.hop_name(hop)).collect();
                all.push(format!("{func} {bit} {site:?} {is_possible} {way}"));
            }
        }
        all.push(format!("{func} {} {}", sum.steered, text(&sum.ret)));
    }
    all
}

fn same_summaries<N: Clone>(prog: &Program<N>, keep_released: bool) {
    let Some(old) = crate::secrecy_old::summaries(prog, keep_released) else {
        log("summaries too large", 0, 0);
        return;
    };
    let new = summaries(prog, keep_released);
    for (new, old) in new.iter().zip(&old) {
        assert_eq!(new, old);
    }
    assert_eq!(new.len(), old.len());
    let possible = new.iter().filter(|way| way.contains(" true ")).count();
    log("summaries", new.len(), possible);
}
