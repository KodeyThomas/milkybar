#!/usr/bin/env bash
# Measurements for the WS14 design (crates/milkybar-lang/README.md, "Secrets (WS14 design)").
# Builds a throwaway crate against the workspace crates. CI runs only `timing`, in the advisory
# Tier H workflow (.github/workflows/tier-h.yml).
#   taint:  a prototype of the proposed taint rules over lib/lang. Per function it infers which
#           parameter leaves must be public and which flow to the result, seeds the secret
#           parameters of each bundle's entry points, and lists every sink a secret reaches.
#           SKIP=file:line,... ignores sinks at those lines (to try a fix); VERBOSE=1 lists more.
#   timing: a dudect-style probe of host time (Tier H): the VM running `<`, the shifts, ADDMOD
#           and MULMOD on a secret, plus controls, a fixed against a random secret class, Welch's
#           t-test over several percentile crops, and the gas of each class. Exits 1 when an op
#           expected constant-time shows max |t| > 4.5 or a gas difference, or when the `key / m`
#           harness check does not leak; `%` and `==` are reported only. Each op also runs a
#           random-vs-random null case, reported only, as the run's own false-positive baseline.
# Usage: scripts/measure-secret-taint.sh [taint | timing [samples-per-class]]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
mode=${1:-taint}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/bin"
cp "$root/Cargo.lock" "$work/"
cp "$root/scripts/measured_source.rs" "$work/src/"
cat >"$work/Cargo.toml" <<TOML
[package]
name = "measure-secret-taint"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
milkybar-lang = { path = "$root/crates/milkybar-lang" }
milkybar-lower = { path = "$root/crates/milkybar-lower" }
milkybar-vm = { path = "$root/crates/milkybar-vm" }
TOML
cat >"$work/src/main.rs" <<'RUST'
//! Throwaway prototype of the WS14 taint rules over `lib/lang`: secrecy-polymorphic summaries
//! (which parameter leaves must be public, which flow to the result), then the secrets of each
//! bundle's entry points pushed top-down.

mod measured_source;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use milkybar_lang::ir::{
    BinOp, Block, Builtin, Expr, FieldFn, Place, Program, Stmt, Type, expr_type,
};
use milkybar_lang::span::Span;

type Mask = u128;

#[derive(Clone, PartialEq, Debug)]
enum T {
    Leaf(Mask),
    Fields(Vec<T>),
}

impl T {
    fn flat(&self) -> Mask {
        match self {
            T::Leaf(m) => *m,
            T::Fields(v) => v.iter().fold(0, |a, t| a | t.flat()),
        }
    }
    fn join(&self, o: &T) -> T {
        match (self, o) {
            (T::Leaf(a), T::Leaf(b)) => T::Leaf(a | b),
            (T::Fields(a), T::Fields(b)) if a.len() == b.len() => {
                T::Fields(a.iter().zip(b).map(|(x, y)| x.join(y)).collect())
            }
            (T::Leaf(m), T::Fields(v)) | (T::Fields(v), T::Leaf(m)) => {
                T::Fields(v.iter().map(|t| t.join(&T::Leaf(*m))).collect())
            }
            _ => T::Leaf(self.flat() | o.flat()),
        }
    }
    fn field(&self, i: usize) -> T {
        match self {
            T::Leaf(m) => T::Leaf(*m),
            T::Fields(v) => v.get(i).cloned().unwrap_or(T::Leaf(self.flat())),
        }
    }
    fn map(&self, f: &impl Fn(Mask) -> Mask) -> T {
        match self {
            T::Leaf(m) => T::Leaf(f(*m)),
            T::Fields(v) => T::Fields(v.iter().map(|t| t.map(f)).collect()),
        }
    }
    fn update(&self, path: &[usize], v: &T) -> T {
        match (path.split_first(), self) {
            (None, _) => self.join(v),
            (Some((&i, rest)), T::Fields(fs)) if i < fs.len() => {
                let mut fs = fs.clone();
                fs[i] = fs[i].update(rest, v);
                T::Fields(fs)
            }
            _ => T::Leaf(self.flat() | v.flat()),
        }
    }
}

/// Whether `ty` is `bytes` or an aggregate holding one: its `==` is not a fixed-word fold.
fn has_bytes(prog: &Program, ty: &Type) -> bool {
    match ty {
        Type::Bytes => true,
        Type::Array(elem, _) => has_bytes(prog, elem),
        Type::Struct(id) => prog.structs[*id].fields.iter().any(|(_, f)| has_bytes(prog, f)),
        _ => false,
    }
}

fn shape(prog: &Program, ty: &Type, t: T) -> T {
    match (ty, t) {
        (Type::Struct(id), T::Leaf(m)) => T::Fields(
            prog.structs[*id]
                .fields
                .iter()
                .map(|(_, fty)| shape(prog, fty, T::Leaf(m)))
                .collect(),
        ),
        (Type::Array(elem, _), t) => shape(prog, elem, t),
        (_, t) => t,
    }
}

#[derive(Clone, PartialEq, Debug)]
enum Why {
    Local(&'static str, Span),
    Call(usize, usize, Span),
}

#[derive(Clone, PartialEq)]
struct Summary {
    all: Vec<BTreeSet<(&'static str, usize)>>,
    sinks: Vec<Option<Why>>,
    ret: T,
}

struct Atom {
    param: usize,
    path: Vec<usize>,
    name: String,
}

fn atoms_of(
    prog: &Program,
    ty: &Type,
    param: usize,
    path: Vec<usize>,
    name: String,
    out: &mut Vec<Atom>,
) -> T {
    match ty {
        Type::Struct(id) => T::Fields(
            prog.structs[*id]
                .fields
                .iter()
                .enumerate()
                .map(|(i, (f, fty))| {
                    let mut p = path.clone();
                    p.push(i);
                    atoms_of(prog, fty, param, p, format!("{name}.{f}"), out)
                })
                .collect(),
        ),
        Type::Array(elem, _) => atoms_of(prog, elem, param, path, format!("{name}[]"), out),
        _ => {
            out.push(Atom { param, path, name });
            assert!(out.len() <= 128, "too many atoms");
            T::Leaf(1 << (out.len() - 1))
        }
    }
}

const SHIFT_IS_SINK: bool = true;

fn is_prim(name: &str) -> bool {
    name.starts_with("prim_") && std::env::var("PRIM_BODIES").is_err()
}

struct Cx<'a> {
    prog: &'a Program,
    sums: &'a [Summary],
    idx: &'a HashMap<String, usize>,
    atoms: &'a [Vec<Atom>],
    env: HashMap<String, T>,
    sinks: Vec<Option<Why>>,
    all: Vec<BTreeSet<(&'static str, usize)>>,
    ret: T,
    calls: Vec<(usize, Vec<Mask>)>,
    files: &'a Files,
    skip: &'a HashSet<String>,
}

impl Cx<'_> {
    fn sink(&mut self, m: Mask, why: Why) {
        if let Why::Local(_, span) = &why {
            if self.skip.contains(&self.files.at(*span)) {
                return;
            }
        }
        if let Why::Local(kind, span) = &why {
            (0..self.sinks.len())
                .filter(|b| m >> b & 1 == 1)
                .for_each(|b| {
                    self.all[b].insert((kind, span.start));
                });
        }
        (0..self.sinks.len())
            .filter(|b| m >> b & 1 == 1)
            .for_each(|b| {
                self.sinks[b].get_or_insert_with(|| why.clone());
            });
    }

    fn expr(&mut self, e: &Expr) -> T {
        match e {
            Expr::Int { .. }
            | Expr::Wide { .. }
            | Expr::Bool { .. }
            | Expr::Bytes { .. }
            | Expr::Unit { .. } => T::Leaf(0),
            Expr::Const { ty, .. } => shape(self.prog, ty, T::Leaf(0)),
            Expr::Local { name, .. } => self.env.get(name).cloned().unwrap_or(T::Leaf(0)),
            Expr::Unary { operand, .. } | Expr::Cast { value: operand, .. } => {
                T::Leaf(self.expr(operand).flat())
            }
            Expr::Binary {
                op, lhs, rhs, span, ..
            } => {
                let l = self.expr(lhs).flat();
                if matches!(op, BinOp::And | BinOp::Or) {
                    self.sink(
                        l,
                        Why::Local("`&&`/`||` operand (short-circuit branch)", *span),
                    );
                }
                let r = self.expr(rhs).flat();
                match op {
                    BinOp::Div | BinOp::Rem => {
                        self.sink(r, Why::Local("divisor (zero-check branch)", *span));
                        self.sink(
                            l,
                            Why::Local("dividend (host-variable-time DIV/MOD)", *span),
                        );
                    }
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => self.sink(
                        l | r,
                        Why::Local("ordering comparison (host early exit)", *span),
                    ),
                    BinOp::Shl | BinOp::Shr if SHIFT_IS_SINK => {
                        self.sink(r, Why::Local("shift amount", *span))
                    }
                    BinOp::Eq | BinOp::Ne if has_bytes(self.prog, &expr_type(lhs)) => {
                        self.sink(l | r, Why::Local("`==` on bytes (early exit)", *span))
                    }
                    _ => {}
                }
                T::Leaf(l | r)
            }
            Expr::Call {
                name, args, span, ..
            } => {
                let name: &str = name;
                let args: Vec<T> = args.iter().map(|a| self.expr(a)).collect();
                if name == "target_isa" {
                    return T::Leaf(0);
                }
                if is_prim(name)
                    && !name.starts_with("prim_sha")
                    && !name.starts_with("prim_keccak")
                {
                    let all = args.iter().fold(0, |a, t| a | t.flat());
                    self.sink(
                        args[0].flat(),
                        Why::Local("precompile modulus or descriptor", *span),
                    );
                    if name.contains("_vt") {
                        self.sink(
                            args[1].flat(),
                            Why::Local("scalar of a `_VT` precompile", *span),
                        );
                    }
                    return T::Leaf(all);
                }
                if is_prim(name) {
                    return T::Leaf(args.iter().fold(0, |a, t| a | t.flat()));
                }
                let g = self.idx[name];
                let map: Vec<Mask> = self.atoms[g]
                    .iter()
                    .map(|a| {
                        a.path
                            .iter()
                            .fold(args[a.param].clone(), |t, &i| t.field(i))
                            .flat()
                    })
                    .collect();
                for (a, s) in self.sums[g].sinks.iter().enumerate() {
                    if s.is_some() {
                        self.sink(map[a], Why::Call(g, a, *span));
                    }
                }
                self.calls.push((g, map.clone()));
                self.sums[g].ret.map(&|m| {
                    (0..map.len())
                        .filter(|b| m >> b & 1 == 1)
                        .fold(0, |a, b| a | map[b])
                })
            }
            Expr::Field { base, field, .. } => self.expr(base).field(*field),
            Expr::Index {
                base, index, span, ..
            } => {
                let b = self.expr(base);
                let i = self.expr(index).flat();
                self.sink(i, Why::Local("array or bytes index", *span));
                if expr_type(base) == Type::Bytes {
                    T::Leaf(b.flat())
                } else {
                    b
                }
            }
            Expr::Len { target, .. } => {
                self.expr(target);
                T::Leaf(0)
            }
            Expr::StructLit { fields, id, .. } => {
                let mut v = vec![T::Leaf(0); self.prog.structs[*id].fields.len()];
                for (slot, _, fe) in fields {
                    v[*slot] = self.expr(fe);
                }
                T::Fields(v)
            }
            Expr::ArrayLit { elements, .. } => elements.iter().fold(T::Leaf(0), |a, x| {
                let t = self.expr(x);
                if a == T::Leaf(0) { t } else { a.join(&t) }
            }),
            Expr::ArrayRepeat { element, .. } => self.expr(element),
            Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => {
                let t = self.expr(target).flat();
                let b = self.expr(lo).flat() | self.expr(hi).flat();
                self.sink(b, Why::Local("slice bound", *span));
                T::Leaf(t)
            }
            Expr::Declassify { value, .. } => {
                self.expr(value);
                shape(self.prog, &expr_type(value), T::Leaf(0))
            }
            Expr::Match { span, .. }
            | Expr::Builtin {
                builtin: Builtin::Field(_, FieldFn::Inv),
                span,
                ..
            } => panic!("no rule for the expression at {}", self.files.at(*span)),
            Expr::Builtin { args, .. } => {
                T::Leaf(args.iter().fold(0, |a, x| a | self.expr(x).flat()))
            }
        }
    }

    fn place(&mut self, p: &Place, path: &mut Vec<usize>) -> String {
        match p {
            Place::Local { name } => name.clone(),
            Place::Field { base, field, .. } => {
                let n = self.place(base, path);
                path.push(*field);
                n
            }
            Place::Index { base, index } => {
                let n = self.place(base, path);
                let i = self.expr(index).flat();
                self.sink(i, Why::Local("array or bytes index (store)", index.span()));
                n
            }
        }
    }

    fn block(&mut self, b: &Block) {
        b.stmts.iter().for_each(|s| self.stmt(s));
    }

    fn bind(&mut self, name: &str, t: T) {
        let t = match self.env.get(name) {
            Some(old) => old.join(&t),
            None => t,
        };
        self.env.insert(name.to_string(), t);
    }

    fn stmt(&mut self, s: &Stmt) {
        match s {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let v = self.expr(value);
                let v = shape(self.prog, ty, v);
                self.bind(name, v);
            }
            Stmt::Assign { place, value, .. } => {
                let v = self.expr(value);
                let mut path = vec![];
                let name = self.place(place, &mut path);
                let old = self.env.get(&name).cloned().unwrap_or(T::Leaf(0));
                self.env.insert(name, old.update(&path, &v));
            }
            Stmt::Call(e) => {
                self.expr(e);
            }
            Stmt::Block(b) => self.block(b),
            Stmt::If {
                cond,
                then,
                els,
                span,
            } => {
                let c = self.expr(cond).flat();
                self.sink(c, Why::Local("`if` condition", *span));
                self.block(then);
                if let Some(e) = els {
                    self.stmt(e);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                span,
                ..
            } => {
                let b = self.expr(start).flat() | self.expr(end).flat();
                self.sink(b, Why::Local("loop bound", *span));
                self.bind(var, T::Leaf(0));
                self.block(body);
            }
            Stmt::Return { value, .. } => {
                if let Some(v) = value {
                    let t = self.expr(v);
                    self.ret = self.ret.join(&t);
                }
            }
            Stmt::Assert { cond, span, .. } => {
                let c = self.expr(cond).flat();
                self.sink(c, Why::Local("`assert` condition (trap)", *span));
            }
        }
    }
}

struct Analysis {
    prog: Program,
    atoms: Vec<Vec<Atom>>,
    sums: Vec<Summary>,
    calls: Vec<Vec<(usize, Vec<Mask>)>>,
}

fn analyse(prog: Program, files: &Files, skip: &HashSet<String>) -> Analysis {
    let idx: HashMap<String, usize> = prog
        .funcs
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.clone(), i))
        .collect();
    let mut params = vec![];
    let atoms: Vec<Vec<Atom>> = prog
        .funcs
        .iter()
        .map(|f| {
            let mut out = vec![];
            let trees = f
                .params
                .iter()
                .enumerate()
                .map(|(i, (n, ty))| {
                    (
                        n.clone(),
                        atoms_of(&prog, ty, i, vec![], n.clone(), &mut out),
                    )
                })
                .collect::<Vec<_>>();
            params.push(trees);
            out
        })
        .collect();
    let mut sums: Vec<Summary> = atoms
        .iter()
        .map(|a| Summary {
            all: vec![BTreeSet::new(); a.len()],
            sinks: vec![None; a.len()],
            ret: T::Leaf(0),
        })
        .collect();
    let mut calls = vec![vec![]; prog.funcs.len()];
    loop {
        let mut changed = false;
        for (fi, f) in prog.funcs.iter().enumerate() {
            let mut env: HashMap<String, T> = params[fi].iter().cloned().collect();
            let (sinks, all, ret, fcalls) = loop {
                let mut cx = Cx {
                    prog: &prog,
                    sums: &sums,
                    idx: &idx,
                    atoms: &atoms,
                    env: env.clone(),
                    sinks: vec![None; atoms[fi].len()],
                    all: vec![BTreeSet::new(); atoms[fi].len()],
                    ret: T::Leaf(0),
                    calls: vec![],
                    files,
                    skip,
                };
                cx.block(&f.body);
                if cx.env == env {
                    break (cx.sinks, cx.all, shape(&prog, &f.ret, cx.ret), cx.calls);
                }
                env = cx.env;
            };
            let s = Summary { all, sinks, ret };
            if s != sums[fi] {
                sums[fi] = s;
                changed = true;
            }
            calls[fi] = fcalls;
        }
        if !changed {
            break;
        }
    }
    Analysis {
        prog,
        atoms,
        sums,
        calls,
    }
}

struct Files {
    parts: Vec<(usize, String)>,
    source: String,
}

impl Files {
    fn at(&self, span: Span) -> String {
        let (start, name) = self
            .parts
            .iter()
            .rev()
            .find(|(o, _)| *o <= span.start)
            .unwrap();
        let line = self.source[*start..span.start]
            .bytes()
            .filter(|&b| b == b'\n')
            .count()
            + 1;
        format!("{name}:{line}")
    }
    fn file_of(&self, span: Span) -> String {
        self.parts
            .iter()
            .rev()
            .find(|(o, _)| *o <= span.start)
            .unwrap()
            .1
            .clone()
    }
}

fn chain(a: &Analysis, files: &Files, mut f: usize, mut atom: usize) -> String {
    let mut out = vec![];
    loop {
        match &a.sums[f].sinks[atom] {
            Some(Why::Local(kind, span)) => {
                out.push(format!("{kind} at {}", files.at(*span)));
                return out.join(" -> ");
            }
            Some(Why::Call(g, b, span)) => {
                out.push(format!(
                    "{}({}) at {}",
                    a.prog.funcs[*g].name,
                    a.atoms[*g][*b].name,
                    files.at(*span)
                ));
                (f, atom) = (*g, *b);
            }
            None => return out.join(" -> "),
        }
    }
}

/// Stops unless a secret in any argument of `select` reaches the branch on its result, and one in
/// the argument of `saturating_add`, whose result no branch reads, reaches no sink.
fn check_builtin_rule() {
    let source = "fn f(a: bool, b: u8, c: u8, d: u8) -> u8 {
    if select(a, b, c) > 3u8 { return 0u8; }
    return saturating_add(d, 1u8);
}
";
    let files = Files {
        parts: vec![(0, "control".to_string())],
        source: source.to_string(),
    };
    let prog = measured_source::compile(source).unwrap_or_else(|d| panic!("control: {d:?}"));
    let a = analyse(prog, &files, &HashSet::new());
    let f = a.prog.funcs.iter().position(|f| f.name == "f").unwrap();
    let reach_a_sink: Vec<bool> = a.sums[f].sinks.iter().map(Option::is_some).collect();
    assert_eq!(reach_a_sink, [true, true, true, false], "sinks of a, b, c, d");
    assert_eq!(a.sums[f].ret.flat(), 0b1000, "only d is in the result");
    println!("control: built-ins pass on the secret of each argument, and no other");
}

fn main() {
    let root = std::env::args()
        .nth(1)
        .expect("usage: measure-secret-taint ROOT");
    check_builtin_rule();
    // (lib/lang root file, [(entry, secret params)])
    let roots: Vec<(&str, Vec<(&str, Vec<&str>)>)> = vec![
        (
            "ed25519.mb",
            vec![
                ("emul", vec!["k"]),
                ("emul_base", vec!["k"]),
                ("encode", vec!["p"]),
            ],
        ),
        (
            "secp256k1.mb",
            vec![
                ("pmul", vec!["k"]),
                ("pmul_base", vec!["k"]),
                ("encode", vec!["p"]),
            ],
        ),
        (
            "ristretto255.mb",
            vec![("rist_encode", vec!["p"]), ("rist_eq", vec!["a"])],
        ),
        (
            "ed25519_sig.mb",
            vec![
                ("ed25519_sign", vec!["seed"]),
                ("ed25519_public_key", vec!["seed"]),
            ],
        ),
        (
            "ecdsa_secp256k1.mb",
            vec![("ecdsa_sign", vec!["sk"]), ("ecdsa_public_key", vec!["sk"])],
        ),
        (
            "bip340.mb",
            vec![
                ("bip340_sign", vec!["sk", "aux"]),
                ("bip340_key", vec!["sk"]),
            ],
        ),
        (
            "ecdh_secp256k1.mb",
            vec![("ecdh_shared", vec!["scalar"])],
        ),
        (
            "mb_ristretto255.mb",
            vec![
                ("mbg_mul", vec!["k"]),
                ("mbg_encode", vec!["p"]),
                ("mb_hash_scalar", vec!["payload"]),
                ("mbg_scalar_encode", vec!["k"]),
                ("mb_item_scalar", vec!["k"]),
            ],
        ),
        (
            "mb_secp256k1.mb",
            vec![
                ("mbg_mul", vec!["k"]),
                ("mbg_encode", vec!["p"]),
                ("mb_hash_scalar", vec!["payload"]),
                ("mbg_scalar_encode", vec!["k"]),
                ("mb_item_scalar", vec!["k"]),
            ],
        ),
    ];
    let skip: HashSet<String> = std::env::var("SKIP")
        .unwrap_or_default()
        .split(',')
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect();
    let mut constrained: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_fns: BTreeSet<String> = BTreeSet::new();
    let mut secret_fns: BTreeSet<String> = BTreeSet::new();
    let mut secret_params: BTreeSet<String> = BTreeSet::new();
    let mut secret_rets: BTreeSet<String> = BTreeSet::new();
    let mut mixed: BTreeSet<String> = BTreeSet::new();
    let mut sites: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (bundle, seeds) in &roots {
        let mut files = Files {
            parts: vec![],
            source: String::new(),
        };
        // A library that imports (WS17 M7) comes after its imports, with them blanked.
        for n in milkybar_lang::stdlib::import_closure(&[*bundle]) {
            let path = format!("lib/lang/{n}");
            files.parts.push((files.source.len(), path.clone()));
            let text = std::fs::read_to_string(format!("{root}/{path}")).unwrap();
            files.source += &milkybar_lang::stdlib::unimported(&text);
            files.source.push('\n');
        }
        let prog =
            measured_source::compile(&files.source).unwrap_or_else(|d| panic!("{bundle}: {d:?}"));
        let a = analyse(prog, &files, &skip);
        let key = |f: usize| {
            format!(
                "{}::{}",
                files.file_of(a.prog.funcs[f].span),
                a.prog.funcs[f].name
            )
        };
        for (f, s) in a.sums.iter().enumerate() {
            all_fns.insert(key(f));
            for (i, w) in s.sinks.iter().enumerate() {
                if w.is_some() {
                    constrained
                        .entry(key(f))
                        .or_default()
                        .insert(a.atoms[f][i].name.clone());
                }
            }
        }
        // Top-down: which atoms are secret given the seeds.
        let n = a.prog.funcs.len();
        let mut secret: Vec<Mask> = vec![0; n];
        let mut roots = vec![];
        for (entry, ps) in seeds {
            let f = a
                .prog
                .funcs
                .iter()
                .position(|g| g.name == *entry)
                .unwrap_or_else(|| panic!("{entry}"));
            roots.push(f);
            for (i, at) in a.atoms[f].iter().enumerate() {
                if ps.contains(&a.prog.funcs[f].params[at.param].0.as_str()) {
                    secret[f] |= 1 << i;
                }
            }
        }
        let mut reach = vec![false; n];
        roots.iter().for_each(|&r| reach[r] = true);
        loop {
            let before = (secret.clone(), reach.clone());
            for f in 0..n {
                if !reach[f] {
                    continue;
                }
                for (g, map) in &a.calls[f] {
                    reach[*g] = true;
                    for (b, m) in map.iter().enumerate() {
                        if m & secret[f] != 0 {
                            secret[*g] |= 1 << b;
                        }
                    }
                }
            }
            if (secret.clone(), reach.clone()) == before {
                break;
            }
        }
        println!("== {bundle} ({} functions)", n);
        for (entry, ps) in seeds {
            let f = a.prog.funcs.iter().position(|g| g.name == *entry).unwrap();
            let bad: Vec<String> = (0..a.atoms[f].len())
                .filter(|&i| secret[f] >> i & 1 == 1 && a.sums[f].sinks[i].is_some())
                .map(|i| format!("    {}: {}", a.atoms[f][i].name, chain(&a, &files, f, i)))
                .collect();
            let ret_secret = a.sums[f].ret.flat() & secret[f] != 0;
            println!(
                "  {entry}({}): {} rejected leaves; result secret: {ret_secret}",
                ps.join(", "),
                bad.len()
            );
            bad.iter().for_each(|b| println!("{b}"));
        }
        for f in 0..n {
            if !reach[f] {
                continue;
            }
            for i in (0..a.atoms[f].len()).filter(|&i| secret[f] >> i & 1 == 1) {
                for (kind, start) in &a.sums[f].all[i] {
                    let span = Span::new(*start, *start);
                    sites.entry(kind.to_string()).or_default().insert(format!(
                        "{} {}",
                        a.prog.funcs[f].name,
                        files.at(span)
                    ));
                }
            }
            if secret[f] != 0 {
                secret_fns.insert(key(f));
                for at in a.atoms[f]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| secret[f] >> i & 1 == 1)
                {
                    secret_params.insert(format!(
                        "{}::{}",
                        key(f),
                        a.prog.funcs[f].params[at.1.param].0
                    ));
                }
                if a.sums[f].ret.flat() & secret[f] != 0 {
                    secret_rets.insert(key(f));
                }
            }
        }
        // Call sites of reached functions with and without secret arguments.
        let mut with: Vec<bool> = vec![false; n];
        let mut without: Vec<bool> = vec![false; n];
        for f in (0..n).filter(|&f| reach[f]) {
            for (g, map) in &a.calls[f] {
                if map.iter().any(|m| m & secret[f] != 0) {
                    with[*g] = true;
                } else {
                    without[*g] = true;
                }
            }
        }
        for g in 0..n {
            if with[g] && without[g] {
                mixed.insert(key(g));
            }
        }
    }
    let per_file = |s: &BTreeSet<String>| {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        s.iter().for_each(|k| {
            *m.entry(k.split("::").next().unwrap().to_string())
                .or_default() += 1
        });
        m
    };
    let cset: BTreeSet<String> = constrained.keys().cloned().collect();
    let pub_params: usize = constrained.values().map(|v| v.len()).sum();
    println!("\n== Summary over all bundles");
    println!("functions: {}", all_fns.len());
    println!(
        "functions with an inferred public-only parameter leaf: {} ({} leaves)",
        cset.len(),
        pub_params
    );
    println!(
        "functions reached by a seeded secret (need `secret` if annotation were mandatory): {}",
        secret_fns.len()
    );
    println!(
        "  secret parameters: {}, secret results: {}",
        secret_params.len(),
        secret_rets.len()
    );
    println!(
        "functions called with secret and with public arguments (need secrecy generics or a copy): {}",
        mixed.len()
    );
    println!("\nper file: total / inferred public-only / reached by secrets / mixed");
    let (t, c, s, m) = (
        per_file(&all_fns),
        per_file(&cset),
        per_file(&secret_fns),
        per_file(&mixed),
    );
    for (file, total) in &t {
        let g = |x: &BTreeMap<String, usize>| x.get(file).copied().unwrap_or(0);
        println!("  {file}: {total} / {} / {} / {}", g(&c), g(&s), g(&m));
    }
    println!("\nall sink sites reached by seeded secrets:");
    for (k, v) in &sites {
        println!("  {k}: {}", v.len());
        v.iter().for_each(|x| println!("    {x}"));
    }
    if std::env::var("VERBOSE").is_ok() {
        println!("\nmixed:");
        mixed.iter().for_each(|x| println!("  {x}"));
        println!("\nsecret params:");
        secret_params.iter().for_each(|x| println!("  {x}"));
    }
}
RUST
cat >"$work/src/bin/timing.rs" <<'RUST'
//! Throwaway dudect-style probe: host wall time of the VM running one lowered function, fixed
//! versus random secret class, Welch t-test. Also checks the VM-level channel (gas) per class.
#[path = "../measured_source.rs"]
mod measured_source;

use std::time::Instant;

use milkybar_vm::{Outcome, Profile, U256, VerifiedArtifact};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn word(&mut self) -> U256 {
        let b: Vec<u8> = (0..4).flat_map(|_| self.next().to_be_bytes()).collect();
        U256::from_be_slice(&b)
    }
}

fn welch(a: &[f64], b: &[f64]) -> f64 {
    let stats = |x: &[f64]| {
        let n = x.len() as f64;
        let m = x.iter().sum::<f64>() / n;
        let v = x.iter().map(|y| (y - m).powi(2)).sum::<f64>() / (n - 1.0);
        (n, m, v)
    };
    let ((n1, m1, v1), (n2, m2, v2)) = (stats(a), stats(b));
    (m1 - m2) / (v1 / n1 + v2 / n2).sqrt()
}

/// What a case must show: a constant-time op (or control) must pass, `key / m` must leak so a
/// broken harness is noticed, and the rest is reported only.
#[derive(Clone, Copy, PartialEq)]
enum Expect {
    Pass,
    Leak,
    Info,
}

/// `key op key mod m` (or `m sar (key & 255)`) as hand-written bytecode: milkybar-lang does not
/// emit `ADDMOD`, `MULMOD` or `SAR`.
fn bytecode(op: u8, profile: &Profile) -> (VerifiedArtifact, usize) {
    use milkybar_vm::opcode::{AND, DUP1, MSTORE, RETURN, SAR};
    let mut p = milkybar_vm::asm::Program::new();
    let f = p.func(2, 0);
    if op == SAR {
        f.op(DUP1 + 1).push_u64(255).op(AND).op(SAR);
    } else {
        f.op(DUP1 + 1).op(DUP1).op(op);
    }
    f.push_u64(0).op(MSTORE).push_u64(32).push_u64(0).op(RETURN);
    (p.build(profile, Some(0)).unwrap(), 0)
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map_or(100_000, |s| s.parse().unwrap());
    let profile = Profile::researcher(1_000_000);
    let lang = |src: &str| {
        let prog = measured_source::compile(src).unwrap();
        let l = milkybar_lower::lower_program(&prog, "f", &profile).unwrap();
        (l.artifact, l.entry)
    };
    let m = U256::from_be_slice(&[0x7f; 32]);
    let one = U256::from_u64(1);
    use Expect::*;
    use milkybar_vm::opcode::{ADDMOD, MULMOD, SAR};
    // (name, expectation, function of (key, m), fixed class: the key, or the public `m` itself)
    let cases = [
        ("key / m", Leak, lang("fn f(key: u256, m: u256) -> u256 { return key / m; }"), one),
        ("key % m", Info, lang("fn f(key: u256, m: u256) -> u256 { return key % m; }"), one),
        ("key < m", Pass, lang("fn f(key: u256, m: u256) -> bool { return key < m; }"), m),
        ("key == m", Info, lang("fn f(key: u256, m: u256) -> bool { return key == m; }"), m),
        ("m >> (key & 255)", Pass, lang("fn f(key: u256, m: u256) -> u256 { return m >> (key & 255u256); }"), U256::ZERO),
        ("m << (key & 255)", Pass, lang("fn f(key: u256, m: u256) -> u256 { return m << (key & 255u256); }"), U256::ZERO),
        ("SAR m (key & 255)", Pass, bytecode(SAR, &profile), U256::ZERO),
        ("ADDMOD key key m", Pass, bytecode(ADDMOD, &profile), one),
        ("MULMOD key key m", Pass, bytecode(MULMOD, &profile), one),
        ("key * m (control)", Pass, lang("fn f(key: u256, m: u256) -> u256 { return key *% m; }"), one),
        ("key ^ m (control)", Pass, lang("fn f(key: u256, m: u256) -> u256 { return key ^ m; }"), one),
    ];
    // One run of the probe: class 0 is the fixed input, or with `fixed` None a second random
    // class, the null case whose |t| is this report's own false-positive baseline.
    let probe = |artifact: &VerifiedArtifact, entry: usize, fixed: Option<U256>| {
        let mut rng = Rng(7);
        let (mut t0, mut t1, mut gas) = (vec![], vec![], [0u64; 2]);
        let inputs: Vec<(usize, U256)> = (0..2 * n)
            .map(|_| {
                let class = (rng.next() & 1) as usize;
                (class, fixed.filter(|_| class == 0).unwrap_or_else(|| rng.word()))
            })
            .collect();
        for &(class, key) in &inputs {
            let start = Instant::now();
            let mut out = None;
            for _ in 0..8 {
                out = Some(artifact.execute(entry, &[key, m], &profile).unwrap());
            }
            let ns = start.elapsed().as_nanos() as f64 / 8.0;
            if let Some(Outcome::Success { gas_used, .. }) = out {
                gas[class] = gas_used;
            }
            [&mut t0, &mut t1][class].push(ns);
        }
        let mut all: Vec<f64> = t0.iter().chain(&t1).copied().collect();
        all.sort_by(|a, b| a.partial_cmp(b).unwrap());
        // dudect's crops: the test runs on each percentile cut and the largest |t| counts.
        let ts: Vec<f64> = [50, 75, 90, 95, 99]
            .iter()
            .map(|p| {
                let cut = all[all.len() * p / 100];
                let crop = |x: &[f64]| x.iter().copied().filter(|&y| y <= cut).collect::<Vec<_>>();
                welch(&crop(&t0), &crop(&t1))
            })
            .collect();
        let t = ts.iter().copied().fold(0.0, |a: f64, b| if b.abs() > a.abs() { b } else { a });
        let mean = |x: &[f64]| x.iter().sum::<f64>() / x.len() as f64;
        (t, ts, gas, mean(&t0), mean(&t1))
    };
    let mut failed = vec![];
    for (name, expect, (artifact, entry), fixed) in cases {
        let (t, ts, gas, mean0, mean1) = probe(&artifact, entry, Some(fixed));
        let (null, ..) = probe(&artifact, entry, None);
        let leaks = t.abs() > 4.5 || gas[0] != gas[1];
        let verdict = match (expect, leaks) {
            (Pass, false) | (Leak, true) => "ok",
            (Info, _) => "info",
            _ => {
                failed.push(name);
                "FAIL"
            }
        };
        println!(
            "{verdict:4} {name:18} gas {}/{}  mean ns fixed {mean0:.1} random {mean1:.1}  max |t| {t:.1} over crops {:?}  null (random vs random, reported only) max |t| {null:.1}",
            gas[0],
            gas[1],
            ts.iter().map(|t| (t * 10.0).round() / 10.0).collect::<Vec<_>>()
        );
    }
    if !failed.is_empty() {
        println!("Tier H: unexpected result for {}", failed.join(", "));
        std::process::exit(1);
    }
}
RUST
case "$mode" in
    taint) bin=measure-secret-taint args=("$root") ;;
    timing) bin=timing args=("${2:-100000}") ;;
    *)
        echo "usage: $0 [taint | timing [samples-per-class]]" >&2
        exit 2
        ;;
esac
CARGO_TARGET_DIR="$root/target/measure-secret-taint" \
    cargo run --release --quiet --manifest-path "$work/Cargo.toml" --bin "$bin" -- "${args[@]}"
