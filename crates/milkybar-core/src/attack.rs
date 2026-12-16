use std::collections::{BTreeMap, BTreeSet, HashMap};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};

use crate::ast::*;
use crate::runtime::{apply_binary, hash_values, Value};
use crate::span::{Diagnostic, Span};

// ---------------------------------------------------------------------------
// Symbolic values: scalars are polynomials over random atoms, points are
// polynomials times the generator, hashes/inverses are opaque atoms.
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
struct Mono(Vec<(usize, u32)>);

impl Mono {
    fn one() -> Mono {
        Mono(Vec::new())
    }

    fn mul(&self, o: &Mono) -> Mono {
        let mut m: BTreeMap<usize, u32> = BTreeMap::new();
        for (a, e) in self.0.iter().chain(o.0.iter()) {
            *m.entry(*a).or_default() += e;
        }
        Mono(m.into_iter().collect())
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct Poly(BTreeMap<Mono, Scalar>);

impl Poly {
    fn constant(s: Scalar) -> Poly {
        let mut p = Poly::default();
        p.add_term(Mono::one(), s);
        p
    }

    fn atom(id: usize) -> Poly {
        let mut p = Poly::default();
        p.add_term(Mono(vec![(id, 1)]), Scalar::ONE);
        p
    }

    fn add_term(&mut self, m: Mono, c: Scalar) {
        let e = self.0.entry(m.clone()).or_insert(Scalar::ZERO);
        *e += c;
        if *e == Scalar::ZERO {
            self.0.remove(&m);
        }
    }

    fn add(&self, o: &Poly) -> Poly {
        let mut r = self.clone();
        for (m, c) in &o.0 {
            r.add_term(m.clone(), *c);
        }
        r
    }

    fn neg(&self) -> Poly {
        Poly(self.0.iter().map(|(m, c)| (m.clone(), -*c)).collect())
    }

    fn sub(&self, o: &Poly) -> Poly {
        self.add(&o.neg())
    }

    fn mul(&self, o: &Poly) -> Poly {
        let mut r = Poly::default();
        for (m1, c1) in &self.0 {
            for (m2, c2) in &o.0 {
                r.add_term(m1.mul(m2), c1 * c2);
            }
        }
        r
    }

    fn scale(&self, k: &Scalar) -> Poly {
        Poly(self.0.iter().map(|(m, c)| (m.clone(), c * k)).collect())
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum Sym {
    Scalar(Poly),
    Point(Poly),
    Bytes(usize),
    Bool,
    Str(String),
}

#[derive(Clone, Debug)]
struct Dual {
    sym: Sym,
    val: Value,
}

struct Atom {
    label: String,
    val: Value,
    deps: Option<Vec<Sym>>,
    attacker: bool,
    key: Option<(bool, String, Vec<Sym>)>,
}

enum Ev {
    Unbound,
    Fatal(String),
}

type Env = HashMap<String, Dual>;

struct Ctx<'a, R: RngCore + CryptoRng> {
    rng: &'a mut R,
    atoms: Vec<Atom>,
    generators: BTreeSet<String>,
    label: String,
    program_oracle: bool,
    /// Atoms standing for a delivered value the derivation search is solving
    /// for. They mark the unknowns in the verifier's acceptance condition.
    markers: BTreeSet<usize>,
    /// Opaque atoms (hashes, inverses) whose inputs involve a marker. An
    /// acceptance condition that mixes these with markers is not linear in the
    /// attacker's choices, so the search refuses to treat it as solvable.
    marker_deps: BTreeSet<usize>,
}

impl<R: RngCore + CryptoRng> Ctx<'_, R> {
    fn new_atom(&mut self, label: String, val: Value, attacker: bool) -> usize {
        self.atoms.push(Atom { label, val, deps: None, attacker, key: None });
        self.atoms.len() - 1
    }

    fn fresh_scalar(&mut self, label: String, attacker: bool) -> Dual {
        let s = Scalar::random(self.rng);
        let id = self.new_atom(label, Value::Scalar(s), attacker);
        Dual { sym: Sym::Scalar(Poly::atom(id)), val: Value::Scalar(s) }
    }

    fn fresh_bytes(&mut self, label: String, attacker: bool, val: Vec<u8>) -> Dual {
        let id = self.new_atom(label, Value::Bytes(val.clone()), attacker);
        Dual { sym: Sym::Bytes(id), val: Value::Bytes(val) }
    }

    fn eval(&mut self, env: &Env, e: &Expr) -> Result<Dual, Ev> {
        match &e.kind {
            ExprKind::Ident(n) => {
                if let Some(d) = env.get(n) {
                    Ok(d.clone())
                } else if self.generators.contains(n) {
                    Ok(Dual {
                        sym: Sym::Point(Poly::constant(Scalar::ONE)),
                        val: Value::Point(RISTRETTO_BASEPOINT_POINT),
                    })
                } else {
                    Err(Ev::Unbound)
                }
            }
            ExprKind::Qualified { .. } => Err(Ev::Fatal("qualified reference in local scope".into())),
            ExprKind::Int(n) => Ok(Dual {
                sym: Sym::Scalar(Poly::constant(Scalar::from(*n))),
                val: Value::Scalar(Scalar::from(*n)),
            }),
            ExprKind::String(s) => Ok(Dual { sym: Sym::Str(s.clone()), val: Value::Str(s.clone()) }),
            ExprKind::Bool(b) => Ok(Dual { sym: Sym::Bool, val: Value::Bool(*b) }),
            ExprKind::Unary { expr, .. } => {
                let d = self.eval(env, expr)?;
                match (d.sym, d.val) {
                    (Sym::Scalar(p), Value::Scalar(s)) => {
                        Ok(Dual { sym: Sym::Scalar(p.neg()), val: Value::Scalar(-s) })
                    }
                    (Sym::Point(p), Value::Point(q)) => {
                        Ok(Dual { sym: Sym::Point(p.neg()), val: Value::Point(-q) })
                    }
                    _ => Err(Ev::Fatal("cannot negate".into())),
                }
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.eval(env, left)?;
                let r = self.eval(env, right)?;
                let val = apply_binary(*op, l.val.clone(), r.val.clone(), e.span)
                    .map_err(|d| Ev::Fatal(d.message))?;
                let sym = match (op, &l.sym, &r.sym) {
                    (BinaryOp::Add, Sym::Scalar(a), Sym::Scalar(b)) => Sym::Scalar(a.add(b)),
                    (BinaryOp::Add, Sym::Point(a), Sym::Point(b)) => Sym::Point(a.add(b)),
                    (BinaryOp::Sub, Sym::Scalar(a), Sym::Scalar(b)) => Sym::Scalar(a.sub(b)),
                    (BinaryOp::Sub, Sym::Point(a), Sym::Point(b)) => Sym::Point(a.sub(b)),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => Sym::Scalar(a.mul(b)),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => Sym::Point(a.mul(b)),
                    (BinaryOp::Eq | BinaryOp::Neq, _, _) => Sym::Bool,
                    _ => return Err(Ev::Fatal("ill-typed expression".into())),
                };
                Ok(Dual { sym, val })
            }
            ExprKind::Call { callee, args } => self.call(env, callee, args),
        }
    }

    fn intern(&mut self, to_scalar: bool, tag: &str, syms: Vec<Sym>, val: Value) -> usize {
        let key = (to_scalar, tag.to_string(), syms.clone());
        if let Some(i) = self.atoms.iter().position(|a| a.key.as_ref() == Some(&key)) {
            return i;
        }
        self.atoms.push(Atom {
            label: format!("{tag}(..)"),
            val,
            deps: Some(syms),
            attacker: false,
            key: Some(key),
        });
        self.atoms.len() - 1
    }

    fn call(&mut self, env: &Env, callee: &Ident, args: &[Expr]) -> Result<Dual, Ev> {
        match callee.name.as_str() {
            "random" => match args {
                [Expr { kind: ExprKind::Ident(t), .. }] if t == "Scalar" => {
                    let label = self.label.clone();
                    Ok(self.fresh_scalar(label, false))
                }
                [Expr { kind: ExprKind::Ident(t), .. }] if t == "Bytes" => {
                    let mut b = vec![0u8; 32];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    Ok(self.fresh_bytes(label, false, b))
                }
                _ => Err(Ev::Fatal("random expects Scalar or Bytes".into())),
            },
            "inv" => {
                let a = self.eval(env, &args[0])?;
                match a.val {
                    Value::Scalar(s) if s != Scalar::ZERO => {
                        let val = Value::Scalar(s.invert());
                        let id = self.intern(true, "\0inv", vec![a.sym], val.clone());
                        Ok(Dual { sym: Sym::Scalar(Poly::atom(id)), val })
                    }
                    _ => Err(Ev::Fatal("inv of zero or non-scalar".into())),
                }
            }
            name @ ("hash" | "hash_scalar") => {
                let mut duals = Vec::new();
                for a in args {
                    duals.push(self.eval(env, a)?);
                }
                let Some((Dual { val: Value::Str(tag), .. }, payload)) = duals.split_first() else {
                    return Err(Ev::Fatal("hash expects a string tag".into()));
                };
                let to_scalar = name == "hash_scalar";
                let vals: Vec<Value> = payload.iter().map(|d| d.val.clone()).collect();
                let val = hash_values(to_scalar, tag, &vals);
                if to_scalar && self.program_oracle {
                    return Ok(self.fresh_scalar(format!("programmed-oracle:{tag}"), true));
                }
                let syms: Vec<Sym> = payload.iter().map(|d| d.sym.clone()).collect();
                let id = self.intern(to_scalar, tag, syms, val.clone());
                let sym = if to_scalar { Sym::Scalar(Poly::atom(id)) } else { Sym::Bytes(id) };
                Ok(Dual { sym, val })
            }
            other => Err(Ev::Fatal(format!("unknown function `{other}`"))),
        }
    }

    /// A delivered value the derivation search is free to choose.
    fn marker(&mut self, point: bool, slot: usize) -> (Dual, usize) {
        let s = Scalar::random(self.rng);
        let id = self.new_atom(format!("derived#{slot}"), Value::Scalar(s), false);
        self.markers.insert(id);
        let dual = if point {
            Dual { sym: Sym::Point(Poly::atom(id)), val: Value::Point(s * RISTRETTO_BASEPOINT_POINT) }
        } else {
            Dual { sym: Sym::Scalar(Poly::atom(id)), val: Value::Scalar(s) }
        };
        (dual, id)
    }

    fn sym_has_marker(&self, s: &Sym) -> bool {
        match s {
            Sym::Scalar(p) | Sym::Point(p) => p.0.keys().any(|m| {
                m.0.iter().any(|(a, _)| self.markers.contains(a) || self.marker_deps.contains(a))
            }),
            _ => false,
        }
    }

    fn intern_sym(&mut self, to_scalar: bool, tag: &str, syms: Vec<Sym>) -> usize {
        let dependent = syms.iter().any(|s| self.sym_has_marker(s));
        let placeholder = if to_scalar { Value::Scalar(Scalar::ZERO) } else { Value::Bytes(Vec::new()) };
        let id = self.intern(to_scalar, tag, syms, placeholder);
        if dependent {
            self.marker_deps.insert(id);
        }
        id
    }

    /// Symbolic-only evaluation: the same algebra as `eval`, but it never needs
    /// concrete values, so unknown delivered values can flow through it.
    fn eval_sym(&mut self, env: &Env, e: &Expr) -> Result<Sym, Ev> {
        match &e.kind {
            ExprKind::Ident(n) => {
                if let Some(d) = env.get(n) {
                    Ok(d.sym.clone())
                } else if self.generators.contains(n) {
                    Ok(Sym::Point(Poly::constant(Scalar::ONE)))
                } else {
                    Err(Ev::Unbound)
                }
            }
            ExprKind::Qualified { .. } => Err(Ev::Fatal("qualified reference in local scope".into())),
            ExprKind::Int(n) => Ok(Sym::Scalar(Poly::constant(Scalar::from(*n)))),
            ExprKind::String(s) => Ok(Sym::Str(s.clone())),
            ExprKind::Bool(_) => Ok(Sym::Bool),
            ExprKind::Unary { expr, .. } => match self.eval_sym(env, expr)? {
                Sym::Scalar(p) => Ok(Sym::Scalar(p.neg())),
                Sym::Point(p) => Ok(Sym::Point(p.neg())),
                _ => Err(Ev::Fatal("cannot negate".into())),
            },
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_sym(env, left)?;
                let r = self.eval_sym(env, right)?;
                match (op, &l, &r) {
                    (BinaryOp::Add, Sym::Scalar(a), Sym::Scalar(b)) => Ok(Sym::Scalar(a.add(b))),
                    (BinaryOp::Add, Sym::Point(a), Sym::Point(b)) => Ok(Sym::Point(a.add(b))),
                    (BinaryOp::Sub, Sym::Scalar(a), Sym::Scalar(b)) => Ok(Sym::Scalar(a.sub(b))),
                    (BinaryOp::Sub, Sym::Point(a), Sym::Point(b)) => Ok(Sym::Point(a.sub(b))),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => Ok(Sym::Scalar(a.mul(b))),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => Ok(Sym::Point(a.mul(b))),
                    (BinaryOp::Eq | BinaryOp::Neq, _, _) => Ok(Sym::Bool),
                    _ => Err(Ev::Fatal("ill-typed expression".into())),
                }
            }
            ExprKind::Call { callee, args } => self.call_sym(env, callee, args),
        }
    }

    fn call_sym(&mut self, env: &Env, callee: &Ident, args: &[Expr]) -> Result<Sym, Ev> {
        match callee.name.as_str() {
            "random" => match args {
                [Expr { kind: ExprKind::Ident(t), .. }] if t == "Scalar" => {
                    let label = self.label.clone();
                    Ok(self.fresh_scalar(label, false).sym)
                }
                [Expr { kind: ExprKind::Ident(t), .. }] if t == "Bytes" => {
                    let mut b = vec![0u8; 32];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    Ok(self.fresh_bytes(label, false, b).sym)
                }
                _ => Err(Ev::Fatal("random expects Scalar or Bytes".into())),
            },
            "inv" => match self.eval_sym(env, &args[0])? {
                Sym::Scalar(p) => {
                    let id = self.intern_sym(true, "\0inv", vec![Sym::Scalar(p)]);
                    Ok(Sym::Scalar(Poly::atom(id)))
                }
                _ => Err(Ev::Fatal("inv of a non-scalar".into())),
            },
            name @ ("hash" | "hash_scalar") => {
                let Some(first) = args.first() else {
                    return Err(Ev::Fatal("hash expects a string tag".into()));
                };
                let Sym::Str(tag) = self.eval_sym(env, first)? else {
                    return Err(Ev::Fatal("hash expects a string tag".into()));
                };
                let mut syms = Vec::new();
                for a in &args[1..] {
                    syms.push(self.eval_sym(env, a)?);
                }
                let to_scalar = name == "hash_scalar";
                let id = self.intern_sym(to_scalar, &tag, syms);
                Ok(if to_scalar { Sym::Scalar(Poly::atom(id)) } else { Sym::Bytes(id) })
            }
            other => Err(Ev::Fatal(format!("unknown function `{other}`"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Linear algebra over the scalar field (attacker knowledge = a span)
// ---------------------------------------------------------------------------

struct Echelon {
    rows: Vec<(usize, Vec<Scalar>, Vec<Scalar>)>,
    nb: usize,
    track: bool,
}

impl Echelon {
    fn new(nb: usize, track: bool) -> Self {
        Echelon { rows: Vec::new(), nb, track }
    }

    fn insert(&mut self, mut v: Vec<Scalar>, b: usize) {
        let mut combo = if self.track {
            let mut c = vec![Scalar::ZERO; self.nb];
            c[b] = Scalar::ONE;
            c
        } else {
            Vec::new()
        };
        for (pivot, rv, rc) in &self.rows {
            let f = v[*pivot];
            if f != Scalar::ZERO {
                for i in 0..v.len() {
                    v[i] -= f * rv[i];
                }
                for i in 0..combo.len() {
                    combo[i] -= f * rc[i];
                }
            }
        }
        if let Some(p) = v.iter().position(|x| *x != Scalar::ZERO) {
            let inv = v[p].invert();
            for x in v.iter_mut() {
                *x *= inv;
            }
            for x in combo.iter_mut() {
                *x *= inv;
            }
            self.rows.push((p, v, combo));
        }
    }

    fn solve(&self, mut t: Vec<Scalar>) -> Option<Vec<Scalar>> {
        let mut coef = vec![Scalar::ZERO; if self.track { self.nb } else { 0 }];
        for (pivot, rv, rc) in &self.rows {
            let f = t[*pivot];
            if f != Scalar::ZERO {
                for i in 0..t.len() {
                    t[i] -= f * rv[i];
                }
                for i in 0..coef.len() {
                    coef[i] += f * rc[i];
                }
            }
        }
        t.iter().all(|x| *x == Scalar::ZERO).then_some(coef)
    }
}

struct Space {
    echelon: Echelon,
    monos: HashMap<Mono, usize>,
}

impl Space {
    fn build(polys: &[Poly], track: bool) -> Space {
        let mut monos: HashMap<Mono, usize> = HashMap::new();
        for p in polys {
            for m in p.0.keys() {
                let n = monos.len();
                monos.entry(m.clone()).or_insert(n);
            }
        }
        let mut echelon = Echelon::new(polys.len(), track);
        for (i, p) in polys.iter().enumerate() {
            let mut v = vec![Scalar::ZERO; monos.len()];
            for (m, c) in &p.0 {
                v[monos[m]] = *c;
            }
            echelon.insert(v, i);
        }
        Space { echelon, monos }
    }

    fn query(&self, p: &Poly) -> Option<Vec<Scalar>> {
        let mut v = vec![Scalar::ZERO; self.monos.len()];
        for (m, c) in &p.0 {
            match self.monos.get(m) {
                Some(i) => v[*i] = *c,
                None => return None,
            }
        }
        self.echelon.solve(v)
    }
}

struct Know<'a> {
    atoms: &'a [Atom],
    scalars: Vec<(String, Poly, Scalar)>,
    points: Vec<(String, Poly, RistrettoPoint)>,
    bytes: BTreeSet<usize>,
    known: BTreeSet<usize>,
    sc_space: Option<Space>,
    pt_space: std::cell::OnceCell<Space>,
    pt_vals: std::cell::OnceCell<Vec<RistrettoPoint>>,
    pt_names: std::cell::OnceCell<Vec<String>>,
    pt_inputs: (Vec<(String, Poly, Scalar)>, usize, Vec<(String, Poly, RistrettoPoint)>, bool),
    sc_vals: Vec<Scalar>,
    names: Vec<String>,
    /// The pairwise-product closure was cut by a budget, so `derivable` can
    /// answer "no" for a target that really is derivable.
    truncated: bool,
}

/// Bounds on the pairwise-product closure of the attacker's scalar knowledge.
/// Reaching either one means the span is incomplete, so the caller must not
/// report `HOLDS` on the strength of a failed derivation check.
const MAX_PRODUCT_SINGLES: usize = 96;
const MAX_PRODUCT_TERMS: usize = 400_000;

/// Form the products `b_i * b_j` of the scalar basis until they get too
/// expensive. Returns true when the closure was cut short.
fn push_products(sc: &mut Vec<(String, Poly, Scalar)>, singles: usize, track: bool) -> bool {
    let mut budget = MAX_PRODUCT_TERMS;
    if singles > MAX_PRODUCT_SINGLES {
        return true;
    }
    for i in 1..singles {
        for j in i..singles {
            let cost = sc[i].1.0.len().max(1) * sc[j].1.0.len().max(1);
            if cost > budget {
                return true;
            }
            budget -= cost;
            let p = sc[i].1.mul(&sc[j].1);
            let v = sc[i].2 * sc[j].2;
            let n = if track { format!("({})*({})", sc[i].0, sc[j].0) } else { String::new() };
            sc.push((n, p, v));
        }
    }
    false
}

impl<'a> Know<'a> {
    fn new(atoms: &'a [Atom]) -> Self {
        let known = atoms.iter().enumerate().filter(|(_, a)| a.attacker).map(|(i, _)| i).collect();
        Know {
            atoms,
            scalars: Vec::new(),
            points: Vec::new(),
            bytes: BTreeSet::new(),
            known,
            sc_space: None,
            pt_space: Default::default(),
            pt_vals: Default::default(),
            pt_names: Default::default(),
            pt_inputs: (Vec::new(), 0, Vec::new(), false),
            sc_vals: Vec::new(),
            names: Vec::new(),
            truncated: false,
        }
    }

    fn add(&mut self, name: &str, d: &Dual) {
        match (&d.sym, &d.val) {
            (Sym::Scalar(p), Value::Scalar(s)) => {
                if !self.scalars.iter().any(|x| &x.1 == p) {
                    self.scalars.push((name.to_string(), p.clone(), *s));
                }
            }
            (Sym::Point(p), Value::Point(q)) => {
                if !self.points.iter().any(|x| &x.1 == p) {
                    self.points.push((name.to_string(), p.clone(), *q));
                }
            }
            (Sym::Bytes(id), _) => {
                self.bytes.insert(*id);
            }
            _ => {}
        }
    }

    fn reduce(&self, p: &Poly) -> Poly {
        let mut out = Poly::default();
        for (m, c) in &p.0 {
            let mut coef = *c;
            let mut rest = Vec::new();
            for (a, e) in &m.0 {
                if self.known.contains(a) {
                    let Value::Scalar(v) = self.atoms[*a].val else { continue };
                    for _ in 0..*e {
                        coef *= v;
                    }
                } else {
                    rest.push((*a, *e));
                }
            }
            out.add_term(Mono(rest), coef);
        }
        out
    }

    fn rebuild(&mut self, track: bool) {
        let mut sc: Vec<(String, Poly, Scalar)> = vec![("1".into(), Poly::constant(Scalar::ONE), Scalar::ONE)];
        for (n, p, v) in &self.scalars {
            let r = self.reduce(p);
            if !r.0.is_empty() {
                sc.push((n.clone(), r, *v));
            }
        }
        let singles = sc.len();
        self.truncated = push_products(&mut sc, singles, track);
        let mut reduced_pts = Vec::new();
        for (n, p, v) in &self.points {
            let r = self.reduce(p);
            if !r.0.is_empty() {
                reduced_pts.push((n.clone(), r, *v));
            }
        }
        self.sc_space = Some(Space::build(&sc.iter().map(|x| x.1.clone()).collect::<Vec<_>>(), track));
        self.sc_vals = sc.iter().map(|x| x.2).collect();
        self.pt_space = Default::default();
        self.pt_vals = Default::default();
        self.pt_names = Default::default();
        self.names = sc.iter().map(|x| x.0.clone()).collect();
        self.pt_inputs = (sc, singles, reduced_pts, track);
    }

    fn ensure_points(&self) -> &Space {
        self.pt_space.get_or_init(|| {
            let (sc, singles, reduced_pts, track) = &self.pt_inputs;
            let mut pt: Vec<(String, Poly, RistrettoPoint)> =
                vec![("G".into(), Poly::constant(Scalar::ONE), RISTRETTO_BASEPOINT_POINT)];
            for (n, p, v) in sc {
                pt.push((if *track { format!("{n}*G") } else { String::new() }, p.clone(), v * RISTRETTO_BASEPOINT_POINT));
            }
            for (pn, pp, pv) in reduced_pts {
                pt.push((pn.clone(), pp.clone(), *pv));
                for (sn, sp, sv) in sc.iter().take(*singles).skip(1) {
                    let n = if *track { format!("({sn})*({pn})") } else { String::new() };
                    pt.push((n, sp.mul(pp), sv * pv));
                }
            }
            let _ = self.pt_vals.set(pt.iter().map(|x| x.2).collect());
            let _ = self.pt_names.set(pt.iter().map(|x| x.0.clone()).collect());
            Space::build(&pt.iter().map(|x| x.1.clone()).collect::<Vec<_>>(), *track)
        })
    }

    fn derivable(&self, s: &Sym) -> bool {
        match s {
            Sym::Scalar(p) => self.sc_space.as_ref().unwrap().query(&self.reduce(p)).is_some(),
            Sym::Point(p) => self.ensure_points().query(&self.reduce(p)).is_some(),
            Sym::Bytes(id) => self.known.contains(id),
            Sym::Bool | Sym::Str(_) => true,
        }
    }

    fn close(&mut self) {
        self.close_until(None);
    }

    fn close_until(&mut self, stop: Option<&Sym>) {
        for id in self.bytes.clone() {
            self.known.insert(id);
        }
        loop {
            self.rebuild(false);
            if stop.is_some_and(|t| self.derivable(t)) {
                return;
            }
            let mut changed = false;
            let mut candidates: BTreeSet<usize> = BTreeSet::new();
            for (_, p, _) in &self.scalars {
                for m in self.reduce(p).0.keys() {
                    if m.0.len() == 1 && m.0[0].1 == 1 {
                        candidates.insert(m.0[0].0);
                    }
                }
            }
            for a in candidates {
                if self.known.contains(&a) {
                    continue;
                }
                let target = Poly::atom(a);
                if self.sc_space.as_ref().unwrap().query(&target).is_some() {
                    self.known.insert(a);
                    changed = true;
                }
            }
            for (i, atom) in self.atoms.iter().enumerate() {
                if self.known.contains(&i) {
                    continue;
                }
                if let Some(deps) = &atom.deps {
                    if deps.iter().all(|d| self.derivable(d)) {
                        self.known.insert(i);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        self.rebuild(false);
    }

    fn explain(&mut self, target: &Dual) -> Option<(String, bool)> {
        let saved = self.known.clone();
        self.known = self.atoms.iter().enumerate().filter(|(_, a)| a.attacker).map(|(i, _)| i).collect();
        self.close_until(Some(&target.sym));
        self.rebuild(true);
        let r = self.explain_inner(target);
        self.known = saved;
        r
    }

    fn explain_inner(&mut self, target: &Dual) -> Option<(String, bool)> {
        match (&target.sym, &target.val) {
            (Sym::Scalar(p), Value::Scalar(tv)) => {
                let coef = self.sc_space.as_ref().unwrap().query(&self.reduce(p))?;
                let mut sum = Scalar::ZERO;
                let mut terms = Vec::new();
                for (i, c) in coef.iter().enumerate() {
                    if *c != Scalar::ZERO {
                        sum += c * self.sc_vals[i];
                        terms.push(self.names[i].clone());
                    }
                }
                Some((format!("linear combination of {{{}}}", terms.join(", ")), sum == *tv))
            }
            (Sym::Point(p), Value::Point(tv)) => {
                let coef = self.ensure_points().query(&self.reduce(p))?;
                let (pvals, pnames) = (self.pt_vals.get().unwrap(), self.pt_names.get().unwrap());
                let mut sum = RistrettoPoint::identity();
                let mut terms = Vec::new();
                for (i, c) in coef.iter().enumerate() {
                    if *c != Scalar::ZERO {
                        sum += c * pvals[i];
                        terms.push(pnames[i].clone());
                    }
                }
                Some((format!("group combination of {{{}}}", terms.join(", ")), sum == *tv))
            }
            (Sym::Bytes(id), _) => {
                let a = &self.atoms[*id];
                if self.bytes.contains(id) {
                    Some(("observed on the wire".into(), true))
                } else {
                    Some((format!("recomputable: every input of {} is derivable", a.label), true))
                }
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-session simulation with an active attacker on the network
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// The attacker's derivations: a delivered value is described as a combination
// of things it has already seen, so it can be replayed in a later run and
// printed for a human reader.
// ---------------------------------------------------------------------------

/// Where a term of a derivation comes from. Both variants resolve to a value
/// that exists in any run of the same protocol at the same point.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ItemPath {
    Wire { session: usize, step: String, from: String, var: String, sent: bool },
    Public { role: String, var: String },
}

#[derive(Clone, Debug)]
enum DAtom {
    /// The scalar or point constant 1 / G.
    One,
    Gen,
    /// The honest value of the message being rewritten (what the sender put on
    /// the wire before the attacker touched it).
    Base,
    Item(ItemPath),
    /// Product of two seen scalars, or a seen scalar times a seen point.
    Prod(ItemPath, ItemPath),
}

#[derive(Clone, Debug)]
struct DerivTerm {
    atom: DAtom,
    coef: Scalar,
}

#[derive(Clone, Debug)]
struct Deriv {
    point: bool,
    terms: Vec<DerivTerm>,
    /// The derivation rendered as `R' = R + 1*G` when it was found.
    text: String,
}

fn small_coef(s: &Scalar) -> Option<i64> {
    for i in 0..=32u64 {
        let v = Scalar::from(i);
        if v == *s {
            return Some(i as i64);
        }
        if -v == *s {
            return Some(-(i as i64));
        }
    }
    None
}

impl DAtom {
    fn name(&self, items: &[(ItemPath, String)], base: &str) -> String {
        match self {
            DAtom::One => "1".into(),
            DAtom::Gen => "G".into(),
            DAtom::Base => base.to_string(),
            DAtom::Item(p) => items.iter().find(|(q, _)| q == p).map(|(_, n)| n.clone()).unwrap_or_else(|| "?".into()),
            DAtom::Prod(a, b) => {
                let na = items.iter().find(|(q, _)| q == a).map(|(_, n)| n.clone()).unwrap_or_else(|| "?".into());
                let nb = items.iter().find(|(q, _)| q == b).map(|(_, n)| n.clone()).unwrap_or_else(|| "?".into());
                format!("{na}*{nb}")
            }
        }
    }
}

/// `R' = R + 1*G`, `s' = s + 1`, ... — the attacker's receipt. Coefficients the
/// search produced are printed as small integers where they are ones, and as a
/// raw scalar otherwise.
fn render_deriv(var: &str, terms: &[DerivTerm], items: &[(ItemPath, String)]) -> String {
    let base = var;
    let mut out = String::new();
    for (i, t) in terms.iter().enumerate() {
        let base = t.atom.name(items, base);
        let small = small_coef(&t.coef);
        let (sign, body) = match (small, &t.atom) {
            (Some(n), _) if n < 0 => ("-", match -n {
                1 => base,
                m => format!("{m}*{base}"),
            }),
            (Some(m), DAtom::One) => ("+", m.to_string()),
            (Some(1), _) => ("+", base),
            (Some(m), _) => ("+", format!("{m}*{base}")),
            (None, _) => ("+", format!("({:?})*{base}", t.coef)),
        };
        if i == 0 {
            if sign == "-" {
                out.push('-');
            }
            out.push_str(&body);
        } else {
            out.push_str(if sign == "-" { " - " } else { " + " });
            out.push_str(&body);
        }
    }
    format!("{var}' = {out}")
}

impl Deriv {
    fn describe(&self) -> String {
        self.text.clone()
    }
}

#[derive(Clone, Debug)]
enum Opt {
    Honest,
    Replay(usize),
    Chosen,
    Offset,
    Identity,
    Derived(Deriv),
}

impl Opt {
    fn label(&self) -> String {
        match self {
            Opt::Honest => "honest".into(),
            Opt::Replay(j) => format!("REPLAYED from session {j}"),
            Opt::Chosen => "ATTACKER-CHOSEN value".into(),
            Opt::Offset => "TAMPERED (+1 / +G)".into(),
            Opt::Identity => "ATTACKER-CHOSEN zero/identity".into(),
            Opt::Derived(d) => format!("DERIVED {}", d.describe()),
        }
    }
}

struct Wire {
    session: usize,
    slot_index: usize,
    step: String,
    from: String,
    to: String,
    var: String,
    reveal: bool,
    sent: Dual,
    delivered: Dual,
    opt: Opt,
}

struct Settings {
    sessions: usize,
    passive: bool,
    corrupt: BTreeSet<String>,
    leaks: Vec<(String, String)>,
}

struct RunData<'a, R: RngCore + CryptoRng> {
    ctx: Ctx<'a, R>,
    longterm: BTreeMap<String, Env>,
    envs: Vec<BTreeMap<String, Env>>,
    wires: Vec<Wire>,
    accepted: Vec<BTreeSet<String>>,
    solve: Option<SolveTrace>,
}

fn is_random_call(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == "random")
}

fn send_slots(proto: &Protocol) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::Send(s) = it {
                for _ in &s.vars {
                    v.push((s.from.name.clone(), s.to.name.clone()));
                }
            }
        }
    }
    v
}

fn options_for(session: usize, passive: bool) -> Vec<Opt> {
    if passive {
        return vec![Opt::Honest];
    }
    let mut o = vec![Opt::Honest];
    for j in 0..session {
        o.push(Opt::Replay(j));
    }
    o.extend([Opt::Chosen, Opt::Offset, Opt::Identity]);
    o
}

/// Requests that the deliveries into one role's session be replaced by unknowns,
/// so the verifier's acceptance condition can be solved for them.
struct MarkerPlan {
    session: usize,
    to: String,
}

/// What a marker run leaves behind: the acceptance condition as polynomials in
/// the unknowns (`asserts`), typed per delivery slot.
struct SolveTrace {
    asserts: Vec<Poly>,
    algebraic: bool,
    /// (global slot index, is-point) for each unknown, in delivery order.
    slots: Vec<(usize, bool)>,
    /// Marker atom standing for each unknown, in the same order.
    markers: Vec<usize>,
}

fn simulate<'a, R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt],
    rewind: Option<&str>,
    markers: Option<&MarkerPlan>,
) -> Result<RunData<'a, R>, String> {
    let mut ctx = Ctx {
        rng,
        atoms: Vec::new(),
        generators: proto.groups.iter().map(|g| g.generator.name.clone()).collect(),
        label: String::new(),
        program_oracle: false,
        markers: BTreeSet::new(),
        marker_deps: BTreeSet::new(),
    };
    let mut longterm: BTreeMap<String, Env> =
        proto.roles.iter().map(|r| (r.name.name.clone(), Env::new())).collect();

    let mut pending: Vec<(&str, &RoleItem)> = proto
        .roles
        .iter()
        .flat_map(|r| r.items.iter().map(move |i| (r.name.name.as_str(), i)))
        .collect();
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        let mut blocked: BTreeSet<&str> = BTreeSet::new();
        for (role, item) in pending {
            if blocked.contains(role) {
                next.push((role, item));
                continue;
            }
            let res: Result<(), Ev> = match item {
                RoleItem::Knows(k) => longterm
                    .get(&k.owner.name)
                    .and_then(|e| e.get(&k.var.name))
                    .cloned()
                    .map(|d| {
                        longterm.get_mut(role).unwrap().insert(k.var.name.clone(), d);
                    })
                    .ok_or(Ev::Unbound),
                RoleItem::Binding(b) => {
                    ctx.label = format!("{role}.{}", b.name.name);
                    let env = longterm.get(role).unwrap().clone();
                    ctx.eval(&env, &b.value).map(|d| {
                        longterm.get_mut(role).unwrap().insert(b.name.name.clone(), d);
                    })
                }
            };
            match res {
                Ok(()) => {}
                Err(Ev::Unbound) => {
                    blocked.insert(role);
                    next.push((role, item));
                }
                Err(Ev::Fatal(m)) => return Err(m),
            }
        }
        if next.len() == before {
            return Err("unresolved role-level dependency".into());
        }
        pending = next;
    }

    let nslots = send_slots(proto).len();
    let mut envs: Vec<BTreeMap<String, Env>> = Vec::new();
    let mut wires: Vec<Wire> = Vec::new();
    let mut accepted: Vec<BTreeSet<String>> = Vec::new();
    let mut random_cache: HashMap<(String, String), Dual> = HashMap::new();
    let mut marked_slots: Vec<(usize, bool)> = Vec::new();
    let mut marked_atoms: Vec<usize> = Vec::new();
    let mut solve: Option<SolveTrace> = None;

    for s in 0..sessions {
        let mut senv = longterm.clone();
        let mut aborted: BTreeSet<String> = BTreeSet::new();
        let mut slot = 0usize;
        for step in &proto.steps {
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(rb) => {
                        let role = rb.role.name.clone();
                        if aborted.contains(&role) {
                            continue;
                        }
                        for stmt in &rb.stmts {
                            match stmt {
                                LocalStmt::Binding(b) => {
                                    let cache_key = (role.clone(), b.name.name.clone());
                                    let rewinding = rewind == Some(role.as_str());
                                    if rewinding && s > 0 && is_random_call(&b.value) {
                                        if let Some(d) = random_cache.get(&cache_key) {
                                            senv.get_mut(&role).unwrap().insert(b.name.name.clone(), d.clone());
                                            continue;
                                        }
                                    }
                                    ctx.label = format!("{role}.{}#{s}", b.name.name);
                                    ctx.program_oracle = rewinding && s > 0;
                                    let r = ctx.eval(&senv[&role], &b.value);
                                    ctx.program_oracle = false;
                                    match r {
                                        Ok(d) => {
                                            if rewinding && s == 0 && is_random_call(&b.value) {
                                                random_cache.insert(cache_key, d.clone());
                                            }
                                            senv.get_mut(&role).unwrap().insert(b.name.name.clone(), d);
                                        }
                                        Err(Ev::Unbound) => {
                                            aborted.insert(role.clone());
                                            break;
                                        }
                                        Err(Ev::Fatal(m)) => return Err(m),
                                    }
                                }
                                LocalStmt::Assert(a) => {
                                    ctx.program_oracle = false;
                                    match ctx.eval(&senv[&role], &a.expr) {
                                        Ok(Dual { val: Value::Bool(true), .. }) => {}
                                        Ok(_) | Err(Ev::Unbound) => {
                                            aborted.insert(role.clone());
                                            break;
                                        }
                                        Err(Ev::Fatal(m)) => return Err(m),
                                    }
                                }
                            }
                        }
                    }
                    StepItem::Send(sd) => {
                        for var in &sd.vars {
                            let k = s * nslots + slot;
                            slot += 1;
                            if aborted.contains(&sd.from.name) {
                                continue;
                            }
                            let Some(sent) = senv.get(&sd.from.name).and_then(|e| e.get(&var.name)).cloned()
                            else {
                                continue;
                            };
                            let opt = config.get(k).cloned().unwrap_or(Opt::Honest);
                            let marked = markers.is_some_and(|m| m.session == s && m.to == sd.to.name);
                            let delivered = if marked {
                                let point = matches!(sent.val, Value::Point(_));
                                let (d, atom) = ctx.marker(point, k);
                                marked_slots.push((k, point));
                                marked_atoms.push(atom);
                                d
                            } else {
                                apply_opt(
                                    &mut ctx, &opt, &sent, &wires, s, &step.name.name, &sd.from.name, &sd.to.name,
                                    &var.name, &longterm, &senv,
                                )
                            };
                            if !aborted.contains(&sd.to.name) {
                                senv.get_mut(&sd.to.name).unwrap().insert(var.name.clone(), delivered.clone());
                            }
                            wires.push(Wire {
                                session: s,
                                slot_index: k,
                                step: step.name.name.clone(),
                                from: sd.from.name.clone(),
                                to: sd.to.name.clone(),
                                var: var.name.clone(),
                                reveal: sd.is_reveal,
                                sent,
                                delivered,
                                opt,
                            });
                        }
                    }
                }
            }
        }

        let mut acc: BTreeSet<String> = BTreeSet::new();
        let mut roles_with_verify: BTreeSet<&str> = BTreeSet::new();
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        for v in &proto.verifies {
            let Some(role) = &v.role else { continue };
            roles_with_verify.insert(role.name.as_str());
            if aborted.contains(&role.name) {
                failed.insert(role.name.as_str());
                continue;
            }
            for a in &v.asserts {
                match ctx.eval(&senv[&role.name], &a.expr) {
                    Ok(Dual { val: Value::Bool(true), .. }) => {}
                    Ok(_) | Err(Ev::Unbound) => {
                        failed.insert(role.name.as_str());
                    }
                    Err(Ev::Fatal(m)) => return Err(m),
                }
            }
        }
        for r in roles_with_verify {
            if !failed.contains(r) {
                acc.insert(r.to_string());
            }
        }

        if let Some(plan) = markers.filter(|p| p.session == s) {
            let mut asserts = Vec::new();
            let mut algebraic = true;
            for v in &proto.verifies {
                if v.role.as_ref().map(|r| r.name.as_str()) != Some(plan.to.as_str()) {
                    continue;
                }
                for a in &v.asserts {
                    let ExprKind::Binary { op: BinaryOp::Eq, left, right } = &a.expr.kind else {
                        algebraic = false;
                        continue;
                    };
                    match (ctx.eval_sym(&senv[&plan.to], left), ctx.eval_sym(&senv[&plan.to], right)) {
                        (Ok(Sym::Scalar(l)), Ok(Sym::Scalar(r))) => asserts.push(l.sub(&r)),
                        (Ok(Sym::Point(l)), Ok(Sym::Point(r))) => asserts.push(l.sub(&r)),
                        _ => algebraic = false,
                    }
                }
            }
            solve = Some(SolveTrace {
                asserts,
                algebraic,
                slots: marked_slots.clone(),
                markers: marked_atoms.clone(),
            });
        }

        accepted.push(acc);
        envs.push(senv);
    }

    Ok(RunData { ctx, longterm, envs, wires, accepted, solve })
}

#[allow(clippy::too_many_arguments)]
fn apply_opt<R: RngCore + CryptoRng>(
    ctx: &mut Ctx<'_, R>,
    opt: &Opt,
    honest: &Dual,
    wires: &[Wire],
    session: usize,
    step: &str,
    from: &str,
    to: &str,
    var: &str,
    longterm: &BTreeMap<String, Env>,
    senv: &BTreeMap<String, Env>,
) -> Dual {
    let label = format!("attacker@{step}.{var}#{session}");
    match opt {
        Opt::Honest => honest.clone(),
        Opt::Replay(j) => wires
            .iter()
            .find(|w| w.session == *j && w.step == step && w.from == from && w.to == to && w.var == var)
            .map(|w| w.sent.clone())
            .unwrap_or_else(|| honest.clone()),
        Opt::Derived(d) => {
            resolve_deriv(d, honest, wires, longterm, senv).unwrap_or_else(|| honest.clone())
        }
        Opt::Chosen => match &honest.val {
            Value::Scalar(_) => ctx.fresh_scalar(label, true),
            Value::Point(_) => {
                let z = ctx.fresh_scalar(label, true);
                let (Sym::Scalar(p), Value::Scalar(s)) = (z.sym, z.val) else { unreachable!() };
                Dual { sym: Sym::Point(p), val: Value::Point(s * RISTRETTO_BASEPOINT_POINT) }
            }
            Value::Bytes(_) => {
                let mut b = vec![0u8; 32];
                ctx.rng.fill_bytes(&mut b);
                ctx.fresh_bytes(label, true, b)
            }
            _ => honest.clone(),
        },
        Opt::Offset => match (&honest.sym, &honest.val) {
            (Sym::Scalar(p), Value::Scalar(s)) => Dual {
                sym: Sym::Scalar(p.add(&Poly::constant(Scalar::ONE))),
                val: Value::Scalar(s + Scalar::ONE),
            },
            (Sym::Point(p), Value::Point(q)) => Dual {
                sym: Sym::Point(p.add(&Poly::constant(Scalar::ONE))),
                val: Value::Point(q + RISTRETTO_BASEPOINT_POINT),
            },
            (_, Value::Bytes(b)) => {
                let mut b = b.clone();
                if b.is_empty() {
                    b.push(1);
                } else {
                    b[0] ^= 1;
                }
                ctx.fresh_bytes(label, true, b)
            }
            _ => honest.clone(),
        },
        Opt::Identity => match &honest.val {
            Value::Scalar(_) => Dual { sym: Sym::Scalar(Poly::default()), val: Value::Scalar(Scalar::ZERO) },
            Value::Point(_) => Dual { sym: Sym::Point(Poly::default()), val: Value::Point(RistrettoPoint::identity()) },
            Value::Bytes(_) => ctx.fresh_bytes(label, true, Vec::new()),
            _ => honest.clone(),
        },
    }
}

// ---------------------------------------------------------------------------
// Derivation-based attacker
//
// The menu above offers an honest value, a replay, a fresh value, a +1 offset
// or an identity. This stage instead solves the verifier's acceptance condition
// for the delivered values. For every message into the verifier, the delivery
// may be any element of the span of what the attacker knows at that moment:
// scalars from linear combinations of seen scalars, 1 and pairwise products;
// points from group combinations of G, seen points and seen-scalar multiples of
// seen points. A candidate is only reported after it is replayed against the
// concrete Ristretto255 values and the verifier accepts.
// ---------------------------------------------------------------------------

fn resolve_path(
    path: &ItemPath,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    senv: &BTreeMap<String, Env>,
) -> Option<Dual> {
    match path {
        ItemPath::Wire { session, step, from, var, sent } => wires
            .iter()
            .rev()
            .find(|w| w.session == *session && w.step == *step && w.from == *from && w.var == *var)
            .map(|w| if *sent { w.sent.clone() } else { w.delivered.clone() }),
        ItemPath::Public { role, var } => senv
            .get(role)
            .and_then(|e| e.get(var))
            .or_else(|| longterm.get(role).and_then(|e| e.get(var)))
            .cloned(),
    }
}

fn scale_dual(d: &Dual, coef: &Scalar) -> Option<Dual> {
    match (&d.sym, &d.val) {
        (Sym::Scalar(p), Value::Scalar(s)) => {
            Some(Dual { sym: Sym::Scalar(p.scale(coef)), val: Value::Scalar(coef * s) })
        }
        (Sym::Point(p), Value::Point(q)) => {
            Some(Dual { sym: Sym::Point(p.scale(coef)), val: Value::Point(coef * q) })
        }
        _ => None,
    }
}

fn add_duals(a: Dual, b: Dual) -> Option<Dual> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => {
            Some(Dual { sym: Sym::Scalar(x.add(y)), val: Value::Scalar(p + q) })
        }
        (Sym::Point(x), Sym::Point(y), Value::Point(p), Value::Point(q)) => {
            Some(Dual { sym: Sym::Point(x.add(y)), val: Value::Point(p + q) })
        }
        _ => None,
    }
}

fn atom_dual(
    atom: &DAtom,
    base: &Dual,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    senv: &BTreeMap<String, Env>,
) -> Option<Dual> {
    match atom {
        DAtom::Base => Some(base.clone()),
        DAtom::One => Some(Dual {
            sym: Sym::Scalar(Poly::constant(Scalar::ONE)),
            val: Value::Scalar(Scalar::ONE),
        }),
        DAtom::Gen => Some(Dual {
            sym: Sym::Point(Poly::constant(Scalar::ONE)),
            val: Value::Point(RISTRETTO_BASEPOINT_POINT),
        }),
        DAtom::Item(p) => resolve_path(p, wires, longterm, senv),
        DAtom::Prod(a, b) => {
            let x = resolve_path(a, wires, longterm, senv)?;
            let y = resolve_path(b, wires, longterm, senv)?;
            match (&x.sym, &y.sym, &x.val, &y.val) {
                (Sym::Scalar(p), Sym::Scalar(q), Value::Scalar(u), Value::Scalar(v)) => {
                    Some(Dual { sym: Sym::Scalar(p.mul(q)), val: Value::Scalar(u * v) })
                }
                (Sym::Scalar(p), Sym::Point(q), Value::Scalar(u), Value::Point(v)) => {
                    Some(Dual { sym: Sym::Point(p.mul(q)), val: Value::Point(u * v) })
                }
                (Sym::Point(p), Sym::Scalar(q), Value::Point(v), Value::Scalar(u)) => {
                    Some(Dual { sym: Sym::Point(p.mul(q)), val: Value::Point(u * v) })
                }
                _ => None,
            }
        }
    }
}

/// Rebuild a derived delivery from the values a run has produced so far.
fn resolve_deriv(
    d: &Deriv,
    base: &Dual,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    senv: &BTreeMap<String, Env>,
) -> Option<Dual> {
    let mut acc: Option<Dual> = None;
    for t in &d.terms {
        let scaled = scale_dual(&atom_dual(&t.atom, base, wires, longterm, senv)?, &t.coef)?;
        acc = Some(match acc {
            None => scaled,
            Some(a) => add_duals(a, scaled)?,
        });
    }
    let acc = acc?;
    let typed = matches!((&acc.sym, d.point), (Sym::Scalar(_), false) | (Sym::Point(_), true));
    typed.then_some(acc)
}

/// One value the attacker could quote by name in a derivation.
struct SolverItem {
    path: ItemPath,
    name: String,
    is_point: bool,
    poly: Poly,
    /// Slot index at which the attacker learns this value.
    avail: usize,
}

/// One element of a span the attacker can use as a basis vector.
struct Bench {
    atom: DAtom,
    poly: Poly,
}

const MAX_DERIV_BASIS: usize = 96;
const MAX_DERIV_VARS: usize = 512;
const MAX_DERIV_ROWS: usize = 4096;
const MAX_DERIV_SEEDS: usize = 12;

fn product_bounds() -> String {
    format!("{MAX_PRODUCT_SINGLES} basis rows, {MAX_PRODUCT_TERMS} product terms")
}

fn poly_has_marker(p: &Poly, markers: &BTreeSet<usize>) -> bool {
    p.0.keys().any(|m| m.0.iter().any(|(a, _)| markers.contains(a)))
}

fn item_label(var: &str, session: usize, target: usize) -> String {
    if session == target {
        var.to_string()
    } else {
        format!("{var}#{session}")
    }
}

/// The span available to one unknown, subject to the same product budget as the
/// knowledge closure. Returns the basis and whether it was cut short.
fn build_basis(items: &[SolverItem], limit: usize, point: bool) -> (Vec<Bench>, bool) {
    let scalars: Vec<usize> =
        (0..items.len()).filter(|i| !items[*i].is_point && items[*i].avail <= limit).collect();
    let points: Vec<usize> = (0..items.len()).filter(|i| items[*i].is_point && items[*i].avail <= limit).collect();
    let mut b = Vec::new();
    if point {
        b.push(Bench { atom: DAtom::Gen, poly: Poly::constant(Scalar::ONE) });
        for &p in &points {
            b.push(Bench { atom: DAtom::Item(items[p].path.clone()), poly: items[p].poly.clone() });
        }
        let mut budget = MAX_PRODUCT_TERMS;
        for &s in &scalars {
            for &p in &points {
                let cost = items[s].poly.0.len().max(1) * items[p].poly.0.len().max(1);
                if cost > budget {
                    return (b, true);
                }
                budget -= cost;
                b.push(Bench {
                    atom: DAtom::Prod(items[s].path.clone(), items[p].path.clone()),
                    poly: items[s].poly.mul(&items[p].poly),
                });
            }
        }
    } else {
        b.push(Bench { atom: DAtom::One, poly: Poly::constant(Scalar::ONE) });
        for &s in &scalars {
            b.push(Bench { atom: DAtom::Item(items[s].path.clone()), poly: items[s].poly.clone() });
        }
        if scalars.len() > MAX_PRODUCT_SINGLES {
            return (b, true);
        }
        let mut budget = MAX_PRODUCT_TERMS;
        for x in 0..scalars.len() {
            for y in x..scalars.len() {
                let (s, t) = (scalars[x], scalars[y]);
                let cost = items[s].poly.0.len().max(1) * items[t].poly.0.len().max(1);
                if cost > budget {
                    return (b, true);
                }
                budget -= cost;
                b.push(Bench {
                    atom: DAtom::Prod(items[s].path.clone(), items[t].path.clone()),
                    poly: items[s].poly.mul(&items[t].poly),
                });
            }
        }
    }
    (b, false)
}

/// Search for a choice of the messages into `verifier` that makes every assert
/// in its `verify` block hold identically, drawing each delivery from the span
/// of what the attacker knows when it sends that message.
///
/// Returns the deliveries to substitute (slot index -> option) and a
/// human-readable derivation per delivered value. Every returned derivation is
/// purely symbolic; the caller must replay it concretely and is responsible for
/// confirming it before reporting anything.
/// Outcome of one attempt at solving a verifier's acceptance condition.
enum DerivAttempt {
    /// A span-valued choice of deliveries that makes the asserts hold.
    Found(Vec<(usize, Opt)>, Vec<String>),
    /// The span was searched and holds no such choice.
    Nothing,
    /// Out of scope: the acceptance condition is not linear in the delivered
    /// values (a hash of one, a product of two), or the run offers nothing to
    /// rewrite.
    Inapplicable,
    /// A budget stopped the search before it finished.
    Truncated,
}

fn find_derivation<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    sessions: usize,
    publics: &BTreeSet<(String, String)>,
    verifier: &str,
    target: usize,
) -> DerivAttempt {
    let (mut cut, mut out_of_scope) = (false, false);
    match derive_inner(proto, rng, sessions, publics, verifier, target, &mut cut, &mut out_of_scope) {
        Some((deliveries, text)) => DerivAttempt::Found(deliveries, text),
        None if cut => DerivAttempt::Truncated,
        None if out_of_scope => DerivAttempt::Inapplicable,
        None => DerivAttempt::Nothing,
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_inner<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    sessions: usize,
    publics: &BTreeSet<(String, String)>,
    verifier: &str,
    target: usize,
    truncated: &mut bool,
    out_of_scope: &mut bool,
) -> Option<(Vec<(usize, Opt)>, Vec<String>)> {
    let plan = MarkerPlan { session: target, to: verifier.to_string() };
    let honest_config: Vec<Opt> = (0..sessions * send_slots(proto).len()).map(|_| Opt::Honest).collect();
    let probe = match simulate(proto, rng, sessions, &honest_config, None, Some(&plan)) {
        Ok(r) => r,
        Err(_) => {
            *out_of_scope = true;
            return None;
        }
    };
    let Some(trace) = probe.solve.as_ref() else {
        *out_of_scope = true;
        return None;
    };
    if !trace.algebraic || trace.asserts.is_empty() || trace.slots.is_empty() {
        *out_of_scope = true;
        return None;
    }
    let marker_of: BTreeMap<usize, usize> =
        trace.markers.iter().enumerate().map(|(u, a)| (*a, u)).collect();

    // The search is linear in the unknowns. Anything else (a product of two
    // unknowns, or a hash of one) is outside it, and we say so instead of
    // guessing.
    for p in &trace.asserts {
        for m in p.0.keys() {
            let marks: Vec<&(usize, u32)> = m.0.iter().filter(|(a, _)| marker_of.contains_key(a)).collect();
            if marks.len() > 1 || marks.first().is_some_and(|(_, e)| *e > 1) {
                *out_of_scope = true;
                return None;
            }
            // An atom computed from a delivered value (a hash of it, its
            // inverse) is a function of the unknown, not a constant.
            if m.0.iter().any(|(a, _)| probe.ctx.marker_deps.contains(a)) {
                *out_of_scope = true;
                return None;
            }
        }
    }

    let mut items: Vec<SolverItem> = Vec::new();
    for w in &probe.wires {
        let (poly, is_point) = match &w.sent.sym {
            Sym::Scalar(p) => (p.clone(), false),
            Sym::Point(p) => (p.clone(), true),
            _ => continue,
        };
        if poly_has_marker(&poly, &probe.ctx.markers) {
            continue;
        }
        items.push(SolverItem {
            path: ItemPath::Wire {
                session: w.session,
                step: w.step.clone(),
                from: w.from.clone(),
                var: w.var.clone(),
                sent: true,
            },
            name: item_label(&w.var, w.session, target),
            is_point,
            poly,
            avail: w.slot_index,
        });
    }
    for (role, env) in &probe.longterm {
        for (n, d) in env {
            if !publics.contains(&(role.clone(), n.clone())) {
                continue;
            }
            let (poly, is_point) = match &d.sym {
                Sym::Scalar(p) => (p.clone(), false),
                Sym::Point(p) => (p.clone(), true),
                _ => continue,
            };
            if poly_has_marker(&poly, &probe.ctx.markers) || items.iter().any(|i| i.name == *n) {
                continue;
            }
            items.push(SolverItem {
                path: ItemPath::Public { role: role.clone(), var: n.clone() },
                name: n.clone(),
                is_point,
                poly,
                avail: 0,
            });
        }
    }

    // Split every assert into the part that does not involve a delivered value
    // and the coefficient of each delivered value.
    let ucount = trace.slots.len();
    let mut coef: Vec<Vec<Poly>> = vec![vec![Poly::default(); ucount]; trace.asserts.len()];
    for (ai, p) in trace.asserts.iter().enumerate() {
        for (m, c) in &p.0 {
            let mut marker = None;
            let mut rest: Vec<(usize, u32)> = Vec::new();
            for (a, e) in &m.0 {
                match marker_of.get(a) {
                    Some(u) => marker = Some((*u, *e)),
                    None => rest.push((*a, *e)),
                }
            }
            if let Some((u, e)) = marker {
                coef[ai][u].add_term(Mono(rest), *c * Scalar::from(e));
            }
        }
    }
    // Constant part of each assert, with the honest deliveries substituted.
    let mut constant: Vec<Poly> = vec![Poly::default(); trace.asserts.len()];
    for (ai, p) in trace.asserts.iter().enumerate() {
        for (m, c) in &p.0 {
            if !m.0.iter().any(|(a, _)| marker_of.contains_key(a)) {
                constant[ai].add_term(Mono(m.0.clone()), *c);
            }
        }
    }
    for u in 0..ucount {
        let (k, _) = trace.slots[u];
        let sent = probe.wires.iter().find(|w| w.session == target && w.slot_index == k)?.sent.clone();
        let (Sym::Scalar(sp) | Sym::Point(sp)) = &sent.sym else {
            *out_of_scope = true;
            return None;
        };
        for ai in 0..trace.asserts.len() {
            if !coef[ai][u].0.is_empty() {
                constant[ai] = constant[ai].add(&sp.mul(&coef[ai][u]));
            }
        }
    }

    let mut basis: Vec<Vec<Bench>> = Vec::new();
    for &(k, is_point) in &trace.slots {
        let (b, cut) = build_basis(&items, k, is_point);
        if cut {
            *truncated = true;
        }
        if b.len() > MAX_DERIV_BASIS {
            *truncated = true;
            return None;
        }
        basis.push(b);
    }

    let mut var_ids: Vec<Vec<usize>> = Vec::new();
    let mut nvars = 0usize;
    for b in &basis {
        let mut row = Vec::new();
        for _ in b {
            row.push(nvars);
            nvars += 1;
        }
        var_ids.push(row);
    }
    if nvars > MAX_DERIV_VARS {
        *truncated = true;
        return None;
    }

    let mut mono_ids: HashMap<(usize, Mono), usize> = HashMap::new();
    let register = |key: (usize, Mono), map: &mut HashMap<(usize, Mono), usize>| {
        let n = map.len();
        map.entry(key).or_insert(n);
    };
    for ai in 0..trace.asserts.len() {
        for m in constant[ai].0.keys() {
            register((ai, m.clone()), &mut mono_ids);
        }
        for u in 0..ucount {
            if coef[ai][u].0.is_empty() {
                continue;
            }
            for b in &basis[u] {
                for m in b.poly.mul(&coef[ai][u]).0.keys() {
                    register((ai, m.clone()), &mut mono_ids);
                }
            }
        }
    }
    let dim = mono_ids.len();
    if dim > MAX_DERIV_ROWS {
        *truncated = true;
        return None;
    }

    let mut columns: Vec<Vec<Scalar>> = vec![vec![Scalar::ZERO; dim]; nvars];
    for ai in 0..trace.asserts.len() {
        for u in 0..ucount {
            if coef[ai][u].0.is_empty() {
                continue;
            }
            for (j, b) in basis[u].iter().enumerate() {
                let prod = b.poly.mul(&coef[ai][u]);
                let col = &mut columns[var_ids[u][j]];
                for (m, c) in &prod.0 {
                    col[mono_ids[&(ai, m.clone())]] += c;
                }
            }
        }
    }
    let mut target_vec = vec![Scalar::ZERO; dim];
    for ai in 0..trace.asserts.len() {
        for (m, c) in &constant[ai].0 {
            target_vec[mono_ids[&(ai, m.clone())]] -= c;
        }
    }

    let mut solutions: Vec<Vec<Scalar>> = Vec::new();
    if target_vec.iter().any(|x| *x != Scalar::ZERO) {
        // The honest deliveries do not satisfy the asserts: solve outright.
        let mut ech = Echelon::new(nvars, true);
        for (v, col) in columns.iter().enumerate() {
            ech.insert(col.clone(), v);
        }
        if let Some(sol) = ech.solve(target_vec.clone()) {
            solutions.push(sol);
        }
    } else {
        // Honest deliveries already satisfy the asserts: look for a non-zero
        // perturbation of them by pinning one span element to 1 at a time.
        let mut seeds: Vec<usize> = (0..nvars).collect();
        seeds.sort_by_key(|v| columns[*v].iter().filter(|x| **x != Scalar::ZERO).count());
        for seed in seeds.into_iter().take(MAX_DERIV_SEEDS) {
            let mut ech = Echelon::new(nvars, true);
            for (v, col) in columns.iter().enumerate() {
                if v != seed {
                    ech.insert(col.clone(), v);
                }
            }
            let t: Vec<Scalar> = columns[seed].iter().map(|x| -*x).collect();
            if let Some(mut sol) = ech.solve(t) {
                sol[seed] = Scalar::ONE;
                if !sol.iter().all(|x| *x == Scalar::ZERO) {
                    solutions.push(sol);
                }
            }
        }
    }

    let name_table: Vec<(ItemPath, String)> = items.iter().map(|i| (i.path.clone(), i.name.clone())).collect();
    for sol in solutions {
        let mut deliveries: Vec<(usize, Opt)> = Vec::new();
        let mut text: Vec<String> = Vec::new();
        for u in 0..ucount {
            let mut terms = Vec::new();
            for (j, b) in basis[u].iter().enumerate() {
                let a = sol[var_ids[u][j]];
                if a != Scalar::ZERO {
                    terms.push(DerivTerm { atom: b.atom.clone(), coef: a });
                }
            }
            if terms.is_empty() {
                continue;
            }
            let (k, is_point) = trace.slots[u];
            let Some(w) = probe.wires.iter().find(|w| w.session == target && w.slot_index == k) else {
                *out_of_scope = true;
                return None;
            };
            let mut all = vec![DerivTerm { atom: DAtom::Base, coef: Scalar::ONE }];
            all.extend(terms);
            let names = name_table.clone();
            let rendered = render_deriv(&w.var, &all, &names);
            text.push(rendered.clone());
            deliveries.push((
                k,
                Opt::Derived(Deriv { point: is_point, terms: all, text: rendered }),
            ));
        }
        if !deliveries.is_empty() {
            return Some((deliveries, text));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Goals
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Attack { summary: String, trace: Vec<String>, derivation: Vec<String> },
    Unknown(String),
    Unsupported(String),
    Vacuous(String),
}

#[derive(Debug, Clone)]
pub struct GoalResult {
    pub goal: String,
    pub span: Span,
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub struct AttackReport {
    pub results: Vec<GoalResult>,
    pub configs: usize,
    pub exhaustive: bool,
    pub sessions: usize,
    pub notes: Vec<String>,
}

impl AttackReport {
    pub fn has_attack(&self) -> bool {
        self.results.iter().any(|r| matches!(r.verdict, Verdict::Attack { .. }))
    }
}

#[derive(Debug, Clone)]
pub struct AttackOptions {
    pub budget: usize,
}

impl Default for AttackOptions {
    fn default() -> Self {
        AttackOptions { budget: 20000 }
    }
}

fn describe(g: &GoalDecl) -> String {
    match &g.kind {
        GoalKind::Secrecy { owner, var, forward } => {
            format!("secrecy {}.{}{}", owner.name, var.name, if *forward { " forward" } else { "" })
        }
        GoalKind::Agreement { verifier, peer, vars, injective } => format!(
            "agreement {} accepts with {} on {{{}}}{}",
            verifier.name,
            peer.name,
            vars.iter().map(|v| v.name.clone()).collect::<Vec<_>>().join(", "),
            if *injective { "" } else { " non_injective" }
        ),
        GoalKind::Soundness { verifier, owner, var } => {
            format!("soundness {} accepts => knows {}.{}", verifier.name, owner.name, var.name)
        }
        GoalKind::ZeroKnowledge { owner, var } => format!("zero_knowledge {}.{}", owner.name, var.name),
        GoalKind::Never { .. } => "never { .. }".to_string(),
    }
}

fn public_names(proto: &Protocol) -> BTreeSet<(String, String)> {
    let mut s = BTreeSet::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                if b.kind == BindingKind::Public {
                    s.insert((r.name.name.clone(), b.name.name.clone()));
                }
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for stmt in &rb.stmts {
                    if let LocalStmt::Binding(b) = stmt {
                        if b.kind == BindingKind::Public {
                            s.insert((rb.role.name.clone(), b.name.name.clone()));
                        }
                    }
                }
            }
        }
    }
    s
}

struct KnowledgeSpec<'p> {
    corrupt: &'p BTreeSet<String>,
    leaks: &'p [(String, String)],
    forward: bool,
}

fn build_knowledge<'a, R: RngCore + CryptoRng>(
    run: &'a RunData<'_, R>,
    publics: &BTreeSet<(String, String)>,
    spec: &KnowledgeSpec<'_>,
) -> Know<'a> {
    let mut k = Know::new(&run.ctx.atoms);
    for w in &run.wires {
        k.add(&w.var, &w.sent);
        k.add(&w.var, &w.delivered);
    }
    for (role, env) in &run.longterm {
        for (n, d) in env {
            if publics.contains(&(role.clone(), n.clone()))
                || spec.corrupt.contains(role)
                || spec.forward
                || spec.leaks.iter().any(|(r, v)| r == role && v == n)
            {
                k.add(&format!("{role}.{n}"), d);
            }
        }
    }
    for (s, senv) in run.envs.iter().enumerate() {
        for (role, env) in senv {
            for (n, d) in env {
                if publics.contains(&(role.clone(), n.clone()))
                    || spec.corrupt.contains(role)
                    || spec.leaks.iter().any(|(r, v)| r == role && v == n)
                {
                    k.add(&format!("{role}.{n}#{s}"), d);
                }
            }
        }
    }
    k.close();
    k
}

fn trace_of<R: RngCore + CryptoRng>(run: &RunData<'_, R>) -> Vec<String> {
    run.wires
        .iter()
        .map(|w| {
            format!(
                "session {} [{}] {} -> {}: {}{}  <{}>",
                w.session,
                w.step,
                w.from,
                w.to,
                w.var,
                if w.reveal { " (reveal)" } else { "" },
                w.opt.label()
            )
        })
        .collect()
}

fn targets<R: RngCore + CryptoRng>(run: &RunData<'_, R>, owner: &str, var: &str) -> Vec<(String, Dual)> {
    let mut out: Vec<(String, Dual)> = Vec::new();
    if let Some(d) = run.longterm.get(owner).and_then(|e| e.get(var)) {
        out.push((format!("{owner}.{var}"), d.clone()));
    }
    for (s, senv) in run.envs.iter().enumerate() {
        if let Some(d) = senv.get(owner).and_then(|e| e.get(var)) {
            if !out.iter().any(|(_, t)| t.sym == d.sym) {
                out.push((format!("{owner}.{var} (session {s})"), d.clone()));
            }
        }
    }
    out
}

fn check_secrecy<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    publics: &BTreeSet<(String, String)>,
    spec: &KnowledgeSpec<'_>,
    owner: &str,
    var: &str,
) -> (Option<Verdict>, bool) {
    let mut know = build_knowledge(run, publics, spec);
    for (name, t) in targets(run, owner, var) {
        if know.derivable(&t.sym) {
            let (how, confirmed) = know.explain(&t).unwrap_or(("derivable".into(), true));
            return (
                Some(Verdict::Attack {
                    summary: format!(
                        "adversary derives {name}: {how}{}",
                        if confirmed { " (confirmed against concrete values)" } else { " (CONCRETE CHECK FAILED)" }
                    ),
                    trace: trace_of(run),
                    derivation: Vec::new(),
                }),
                know.truncated,
            );
        }
    }
    (None, know.truncated)
}

fn check_agreement<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
) -> Option<Verdict> {
    let sess = run.envs.len();
    let accepting: Vec<usize> = (0..sess).filter(|s| run.accepted[*s].contains(verifier)).collect();
    let matches = |v: usize, p: usize| -> bool {
        vars.iter().all(|n| {
            match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            }
        })
    };
    let adj: Vec<Vec<usize>> = accepting.iter().map(|v| (0..sess).filter(|p| matches(*v, *p)).collect()).collect();
    let ok = if injective {
        let mut owner_of: Vec<Option<usize>> = vec![None; sess];
        fn aug(a: usize, adj: &[Vec<usize>], seen: &mut Vec<bool>, owner_of: &mut Vec<Option<usize>>) -> bool {
            for &p in &adj[a] {
                if seen[p] {
                    continue;
                }
                seen[p] = true;
                if owner_of[p].is_none() || aug(owner_of[p].unwrap(), adj, seen, owner_of) {
                    owner_of[p] = Some(a);
                    return true;
                }
            }
            false
        }
        (0..accepting.len()).all(|a| aug(a, &adj, &mut vec![false; sess], &mut owner_of))
    } else {
        adj.iter().all(|a| !a.is_empty())
    };
    if ok {
        return None;
    }
    let bad = (0..accepting.len()).find(|a| adj[*a].is_empty()).unwrap_or(0);
    let vs = accepting[bad];
    let detail: Vec<String> = vars
        .iter()
        .map(|n| {
            let d = run.envs[vs][verifier].get(n).map(|d| d.val.display()).unwrap_or_default();
            format!("{n} = {d}")
        })
        .collect();
    Some(Verdict::Attack {
        summary: format!(
            "{verifier} (session {vs}) accepted with {{{}}} but {}{peer} session ran with those values",
            detail.join(", "),
            if injective && !adj[bad].is_empty() { "no distinct " } else { "no " }
        ),
        trace: trace_of(run),
        derivation: Vec::new(),
    })
}

fn role_exists(proto: &Protocol, id: &Ident) -> Result<(), Diagnostic> {
    if proto.roles.iter().any(|r| r.name.name == id.name) {
        Ok(())
    } else {
        Err(Diagnostic::error(format!("unknown role `{}`", id.name), id.span))
    }
}

pub fn attack<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let mut settings = Settings { sessions: 1, passive: false, corrupt: BTreeSet::new(), leaks: Vec::new() };
    if let Some(t) = &proto.threat {
        for (r, n) in &t.sessions {
            role_exists(proto, r)?;
            settings.sessions = settings.sessions.max(*n as usize);
        }
        settings.passive = t.passive;
        for c in &t.corrupt {
            role_exists(proto, c)?;
            settings.corrupt.insert(c.name.clone());
        }
        for l in &t.leaks {
            role_exists(proto, &l.owner)?;
            settings.leaks.push((l.owner.name.clone(), l.var.name.clone()));
        }
    }
    for g in &proto.goals {
        match &g.kind {
            GoalKind::Secrecy { owner, .. } | GoalKind::ZeroKnowledge { owner, .. } => role_exists(proto, owner)?,
            GoalKind::Agreement { verifier, peer, .. } => {
                role_exists(proto, verifier)?;
                role_exists(proto, peer)?;
            }
            GoalKind::Soundness { verifier, owner, .. } => {
                role_exists(proto, verifier)?;
                role_exists(proto, owner)?;
            }
            GoalKind::Never { .. } => {}
        }
        let needs_verify = match &g.kind {
            GoalKind::Agreement { verifier, .. } | GoalKind::Soundness { verifier, .. } => Some(verifier),
            _ => None,
        };
        if let Some(v) = needs_verify {
            if !proto.verifies.iter().any(|d| d.role.as_ref().is_some_and(|r| r.name == v.name)) {
                return Err(Diagnostic::error(
                    format!("`{}` has no `verify {}` block, so it has no acceptance condition", v.name, v.name),
                    v.span,
                )
                .with_help("a role accepts when every assert in its `verify` block holds"));
            }
        }
    }

    let publics = public_names(proto);
    let slots = send_slots(proto);
    let nslots = slots.len();
    let total_slots = nslots * settings.sessions;
    let radices: Vec<usize> = (0..total_slots)
        .map(|k| options_for(k / nslots.max(1), settings.passive).len())
        .collect();
    let mut total: u128 = 1;
    for r in &radices {
        total = total.saturating_mul(*r as u128);
        if total > u64::MAX as u128 {
            break;
        }
    }
    let exhaustive = total <= options.budget as u128;
    let configs = if exhaustive { total as usize } else { options.budget };

    let mut results: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
    let mut notes: Vec<String> = Vec::new();
    let no_corrupt = BTreeSet::new();

    // validate goal variables against an honest baseline run
    {
        let base = simulate(proto, rng, settings.sessions, &[], None, None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        for g in &proto.goals {
            match &g.kind {
                GoalKind::Secrecy { owner, var, .. } | GoalKind::ZeroKnowledge { owner, var } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            format!("role `{}` never holds a value named `{}`", owner.name, var.name),
                            var.span,
                        ));
                    }
                }
                GoalKind::Soundness { owner, var, .. } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            format!("role `{}` never holds a value named `{}`", owner.name, var.name),
                            var.span,
                        ));
                    }
                }
                GoalKind::Agreement { verifier, peer, vars, .. } => {
                    for v in vars {
                        for r in [verifier, peer] {
                            if base.envs[0].get(&r.name).and_then(|e| e.get(&v.name)).is_none() {
                                return Err(Diagnostic::error(
                                    format!("role `{}` never holds a value named `{}`", r.name, v.name),
                                    v.span,
                                ));
                            }
                        }
                    }
                }
                GoalKind::Never { .. } => {}
            }
        }
    }

    for (i, g) in proto.goals.iter().enumerate() {
        match &g.kind {
            GoalKind::ZeroKnowledge { .. } => {
                results[i] = Some(Verdict::Unsupported(
                    "simulator construction is not implemented yet; the goal parses but is not checked".into(),
                ))
            }
            GoalKind::Never { .. } => {
                results[i] = Some(Verdict::Unsupported(
                    "trace predicates are not implemented yet; the goal parses but is not checked".into(),
                ))
            }
            GoalKind::Secrecy { owner, .. } if settings.corrupt.contains(&owner.name) => {
                results[i] = Some(Verdict::Vacuous(format!("{} is corrupted by the threat model", owner.name)))
            }
            GoalKind::Agreement { peer, verifier, .. }
                if settings.corrupt.contains(&peer.name) || settings.corrupt.contains(&verifier.name) =>
            {
                results[i] = Some(Verdict::Vacuous("a corrupted role takes part in the goal".into()))
            }
            _ => {}
        }
    }

    let mut explored = 0usize;
    let mut product_cut = false;
    for idx in 0..configs {
        if results.iter().zip(&proto.goals).all(|(r, g)| {
            r.is_some() || matches!(g.kind, GoalKind::Soundness { .. })
        }) {
            break;
        }
        let mut config = vec![Opt::Honest; total_slots];
        if idx > 0 {
            if exhaustive {
                let mut n = idx;
                for k in 0..total_slots {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    config[k] = opts[n % opts.len()].clone();
                    n /= opts.len();
                }
            } else {
                for k in 0..total_slots {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    config[k] = opts[(rng.next_u64() as usize) % opts.len()].clone();
                }
            }
        }
        let run = simulate(proto, rng, settings.sessions, &config, None, None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        explored += 1;
        for (i, g) in proto.goals.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            let found = match &g.kind {
                GoalKind::Secrecy { owner, var, forward } => {
                    let spec = KnowledgeSpec { corrupt: &settings.corrupt, leaks: &settings.leaks, forward: *forward };
                    let (found, cut) = check_secrecy(&run, &publics, &spec, &owner.name, &var.name);
                    if cut {
                        product_cut = true;
                    }
                    found
                }
                GoalKind::Agreement { verifier, peer, vars, injective } => {
                    let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
                    check_agreement(&run, &verifier.name, &peer.name, &names, *injective)
                }
                _ => None,
            };
            if found.is_some() {
                results[i] = found;
            }
        }
    }

    // Derivation-based attacker: for each agreement goal, solve the verifier's
    // acceptance condition for messages drawn from the span of what the attacker
    // knows, then replay the solution concretely. A derivation is only reported
    // once the replayed run actually accepts and disagrees.
    let mut cut_by_budget: Vec<String> = Vec::new();
    let mut out_of_scope: Vec<String> = Vec::new();
    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Agreement { verifier, peer, vars, injective } = &g.kind else { continue };
        if matches!(results[i], Some(Verdict::Vacuous(_)) | Some(Verdict::Unsupported(_))) {
            continue;
        }
        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        for target in 0..settings.sessions {
            let (deliveries, text) =
                match find_derivation(proto, rng, settings.sessions, &publics, &verifier.name, target) {
                    DerivAttempt::Found(d, t) => (d, t),
                    DerivAttempt::Truncated => {
                        cut_by_budget
                            .push(format!("the derivation search for `{}` was cut by a budget", describe(g)));
                        continue;
                    }
                    DerivAttempt::Inapplicable => {
                        let note = format!(
                            "the derivation search for `{}` does not apply: its acceptance condition is not linear in the delivered values",
                            describe(g)
                        );
                        if !out_of_scope.contains(&note) {
                            out_of_scope.push(note);
                        }
                        continue;
                    }
                    DerivAttempt::Nothing => continue,
                };
            let mut config = vec![Opt::Honest; total_slots];
            for (k, opt) in deliveries {
                if k < config.len() {
                    config[k] = opt;
                }
            }
            let Ok(run) = simulate(proto, rng, settings.sessions, &config, None, None) else { continue };
            explored += 1;
            let Some(Verdict::Attack { summary, trace, .. }) =
                check_agreement(&run, &verifier.name, &peer.name, &names, *injective)
            else {
                continue;
            };
            results[i] = Some(match results[i].take() {
                Some(Verdict::Attack { summary: old, trace: old_trace, .. }) => Verdict::Attack {
                    summary: format!(
                        "{old}; a derivation search independently confirmed a forgery for the same goal: {}",
                        text.join(", ")
                    ),
                    trace: old_trace,
                    derivation: text,
                },
                _ => Verdict::Attack { summary, trace, derivation: text },
            });
            break;
        }
    }

    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Soundness { verifier, owner, var } = &g.kind else { continue };
        if settings.corrupt.contains(&verifier.name) {
            results[i] = Some(Verdict::Vacuous(format!("{} is corrupted by the threat model", verifier.name)));
            continue;
        }
        let config: Vec<Opt> = (0..2 * nslots)
            .map(|k| if k >= nslots && slots[k - nslots].1 == owner.name { Opt::Chosen } else { Opt::Honest })
            .collect();
        let run = simulate(proto, rng, 2, &config, Some(&owner.name), None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        if !run.accepted[0].contains(&verifier.name) {
            results[i] = Some(Verdict::Unknown(format!(
                "the honest run is not accepted by {}; nothing to extract from",
                verifier.name
            )));
            continue;
        }
        let spec = KnowledgeSpec { corrupt: &no_corrupt, leaks: &[], forward: false };
        let mut know = build_knowledge(&run, &publics, &spec);
        let target = run.longterm.get(&owner.name).and_then(|e| e.get(&var.name)).cloned()
            .or_else(|| run.envs[0].get(&owner.name).and_then(|e| e.get(&var.name)).cloned());
        let Some(target) = target else { continue };
        if know.truncated {
            product_cut = true;
        }
        results[i] = Some(if know.derivable(&target.sym) {
            let (how, ok) = know.explain(&target).unwrap_or(("derivable".into(), true));
            Verdict::Holds(format!(
                "rewinding extractor recovers {}.{}: {how}{}",
                owner.name,
                var.name,
                if ok { " (confirmed against concrete values)" } else { " (CONCRETE CHECK FAILED)" }
            ))
        } else if know.truncated {
            Verdict::Unknown(format!(
                "undecided: the extractor's check needs the scalar product closure, which hit its budget ({})",
                product_bounds()
            ))
        } else {
            Verdict::Attack {
                summary: format!(
                    "no extractor: two accepting transcripts that share {}'s nonces but differ in its challenge do not determine {}.{}",
                    owner.name, owner.name, var.name
                ),
                trace: trace_of(&run),
                derivation: Vec::new(),
            }
        });
    }

    if product_cut {
        notes.push(format!(
            "the attacker's scalar product closure hit its budget ({}); a goal that needed a product beyond it is reported UNKNOWN rather than HOLDS",
            product_bounds()
        ));
    }
    let bounds = format!(
        "{} session(s), {} network, {} input strategies/slot, {} configuration(s) {}, plus a derivation search over linear acceptance conditions for messages in the span of attacker knowledge{}",
        settings.sessions,
        if settings.passive { "passive" } else { "active" },
        if settings.passive { 1 } else { 4 + settings.sessions.saturating_sub(1) },
        explored,
        if exhaustive { "(exhaustive)" } else { "(random sample)" },
        if cut_by_budget.is_empty() { "" } else { " (cut short by a budget)" }
    );
    for n in &cut_by_budget {
        notes.push(n.clone());
    }
    for n in &out_of_scope {
        notes.push(n.clone());
    }
    let results = proto
        .goals
        .iter()
        .zip(results)
        .map(|(g, r)| GoalResult {
            goal: describe(g),
            span: g.span,
            verdict: r.unwrap_or_else(|| {
                if product_cut {
                    Verdict::Unknown(format!(
                        "no attack found, but the scalar product closure hit its budget ({}): {bounds}",
                        product_bounds()
                    ))
                } else if !cut_by_budget.is_empty() {
                    Verdict::Unknown(format!(
                        "no attack found, but the search was cut short by a budget: {bounds}"
                    ))
                } else if exhaustive {
                    Verdict::Holds(format!("no attack found within bounds: {bounds}"))
                } else {
                    Verdict::Unknown(format!("no attack found, but the search was sampled: {bounds}"))
                }
            }),
        })
        .collect();
    if proto.goals.is_empty() {
        notes.push("no goals declared; add `goal ...;` lines to check something".into());
    }
    Ok(AttackReport { results, configs: explored, exhaustive, sessions: settings.sessions, notes })
}


#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn run_example(name: &str) -> AttackReport {
        let path = format!("{}/../../examples/goals/{name}.mb", env!("CARGO_MANIFEST_DIR"));
        let src = std::fs::read_to_string(path).unwrap();
        let proto = crate::parser::parse_str(&src).expect("parse");
        attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
    }

    fn verdict<'a>(r: &'a AttackReport, prefix: &str) -> &'a Verdict {
        &r.results.iter().find(|g| g.goal.starts_with(prefix)).unwrap_or_else(|| panic!("no goal {prefix}")).verdict
    }

    fn is_attack(v: &Verdict) -> bool {
        matches!(v, Verdict::Attack { .. })
    }

    fn is_holds(v: &Verdict) -> bool {
        matches!(v, Verdict::Holds(_))
    }

    #[test]
    fn schnorr_secrecy_and_soundness_hold() {
        let r = run_example("schnorr");
        assert!(r.exhaustive);
        assert!(is_holds(verdict(&r, "secrecy")));
        assert!(is_holds(verdict(&r, "soundness")));
    }

    #[test]
    fn schnorr_transcript_is_malleable() {
        let r = run_example("schnorr");
        let Verdict::Attack { trace, .. } = verdict(&r, "agreement") else { panic!("expected attack") };
        assert!(trace.iter().any(|l| l.contains("TAMPERED")));
    }

    #[test]
    fn nonce_reuse_leaks_key() {
        let r = run_example("bad_nonce_reuse");
        let Verdict::Attack { summary, .. } = verdict(&r, "secrecy") else { panic!("expected attack") };
        assert!(summary.contains("confirmed against concrete values"), "{summary}");
        assert!(summary.contains("s1") && summary.contains("s2"), "{summary}");
    }

    #[test]
    fn mask_cancellation_leaks_key() {
        assert!(is_attack(verdict(&run_example("bad_mask_cancel"), "secrecy")));
    }

    #[test]
    fn dh_shared_point_leak_found_but_key_is_safe() {
        let r = run_example("bad_ecdh_leak");
        assert!(is_holds(verdict(&r, "secrecy Alice.a")));
        assert!(is_attack(verdict(&r, "secrecy Alice.shared")));
    }

    #[test]
    fn unauthenticated_dh_is_broken_by_active_attacker() {
        let r = run_example("diffie_hellman");
        let v = verdict(&r, "secrecy Alice.shared_a");
        let Verdict::Attack { trace, .. } = v else { panic!("expected attack") };
        assert!(trace.iter().any(|l| l.contains("ATTACKER-CHOSEN")));
    }

    #[test]
    fn revealed_values_are_not_secret() {
        assert!(is_attack(verdict(&run_example("commit_reveal"), "secrecy")));
    }

    #[test]
    fn fiat_shamir_extractor_needs_programmed_oracle() {
        let r = run_example("schnorr_fiat_shamir");
        assert!(is_holds(verdict(&r, "secrecy")));
        assert!(is_holds(verdict(&r, "soundness")));
    }

    #[test]
    fn proof_without_challenge_is_not_sound() {
        assert!(is_attack(verdict(&run_example("unsound_no_challenge"), "soundness")));
    }

    #[test]
    fn unbound_acceptance_breaks_agreement() {
        assert!(is_attack(verdict(&run_example("unbound_echo"), "agreement")));
    }

    #[test]
    fn corrupted_owner_makes_secrecy_vacuous() {
        let src = "protocol T { group G = Ristretto255; threat { corrupt A; } role A { secret x = random(Scalar); } role B {} goal secrecy A.x; }";
        let proto = crate::parser::parse_str(src).unwrap();
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).unwrap();
        assert!(matches!(r.results[0].verdict, Verdict::Vacuous(_)));
    }

    #[test]
    fn goal_on_unknown_variable_is_an_error() {
        let src = "protocol T { role A { secret x = random(Scalar); } goal secrecy A.nope; }";
        let proto = crate::parser::parse_str(src).unwrap();
        assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
    }

    #[test]
    fn agreement_needs_a_verify_block() {
        let src = "protocol T { role A { let m = random(Scalar); } role B {} step s { A -> B: m; } goal agreement B accepts with A on { m }; }";
        let proto = crate::parser::parse_str(src).unwrap();
        assert!(attack(&proto, &AttackOptions::default(), &mut OsRng).is_err());
    }

    #[test]
    fn schnorr_agreement_attack_names_a_derivation() {
        let r = run_example("schnorr");
        let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else { panic!("expected attack") };
        let joined = derivation.join(", ");
        assert!(joined.contains("R' = R"), "the report must name how R was built: {joined}");
        assert!(joined.contains("s' = s"), "the report must name how s was built: {joined}");
    }

    /// The verifier checks `s * G == R + 5 * X` while the prover answers with
    /// `s = k + 3 * x`, so no menu option (honest, replay, fresh, offset,
    /// identity) makes it accept. The only way in is a commitment of the
    /// attacker's own making: `R' = R - 2 * X`.
    #[test]
    fn a_commitment_outside_the_menu_is_derived() {
        let src = r#"protocol Forge {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + 3 * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + 5 * X; }
            goal agreement Verifier accepts with Prover on { R, s };
        }"#;
        let proto = crate::parser::parse_str(src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        let Verdict::Attack { derivation, trace, .. } = verdict(&r, "agreement") else {
            panic!("expected the derivation search to forge an acceptance")
        };
        let joined = derivation.join(", ");
        assert!(joined.contains("X"), "the forgery must use the public key: {joined}");
        assert!(joined.contains("R' = R"), "the forged commitment must be named: {joined}");
        assert!(
            trace.iter().any(|l| l.contains("DERIVED")),
            "the trace must show the derived delivery: {trace:?}"
        );
    }

    /// Several asserts at once: the derivation has to satisfy them jointly, not
    /// one at a time.
    #[test]
    fn derivations_satisfy_several_asserts_together() {
        let src = r#"protocol TwoRounds {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step round {
                Prover { nonce k = random(Scalar); let R = k * G; }
                Verifier { let c1 = random(Scalar); let c2 = random(Scalar); }
                Prover -> Verifier: R;
                Verifier -> Prover: c1, c2;
            }
            step respond {
                Prover { let s1 = k + c1 * x; let s2 = k + c2 * x; }
                Prover -> Verifier: s1, s2;
            }
            verify Verifier {
                assert s1 * G == R + c1 * X;
                assert s2 * G == R + c2 * X;
            }
            goal agreement Verifier accepts with Prover on { R, s1, s2 };
        }"#;
        let proto = crate::parser::parse_str(src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else { panic!("expected attack") };
        let joined = derivation.join(", ");
        for v in ["R'", "s1'", "s2'"] {
            assert!(joined.contains(v), "the derivation must cover {v}: {joined}");
        }
    }

    /// A hash of a delivered value is outside the linear model, so the search
    /// must decline rather than guess: no attack is invented for Fiat-Shamir.
    #[test]
    fn nonlinear_acceptance_gets_no_invented_derivation() {
        let src = r#"protocol FSHash {
            group G = Ristretto255;
            role Prover { secret x = random(Scalar); public X = x * G; }
            role Verifier { knows Prover.X; }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let c = hash_scalar("fs", X, R);
                    let s = k + c * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier { assert s * G == R + hash_scalar("fs", X, R) * X; }
            goal agreement Verifier accepts with Prover on { X, R, s };
        }"#;
        let proto = crate::parser::parse_str(src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert!(!r.has_attack(), "a hashed transcript must not yield a forged acceptance");
        assert!(
            r.notes.iter().any(|n| n.contains("not linear in the delivered values")),
            "the report must say the derivation search did not apply: {:?}",
            r.notes
        );
    }

    /// A product closure that was cut short must never leave a goal at HOLDS.
    #[test]
    fn a_cut_product_closure_downgrades_holds_to_unknown() {
        let mut src = String::from(
            "protocol Wide { group G = Ristretto255;\
             role A { secret x = random(Scalar); nonce k = random(Scalar); }\
             role B {} step send { A {",
        );
        let n = MAX_PRODUCT_SINGLES + 1;
        for i in 0..n {
            src.push_str(&format!("let m{i} = k + {}; ", i + 1));
        }
        src.push_str("} A -> B: ");
        let names: Vec<String> = (0..n).map(|i| format!("m{i}")).collect();
        src.push_str(&names.join(", "));
        src.push_str("; } threat { network passive; } goal secrecy A.x; }");
        let proto = crate::parser::parse_str(&src).expect("parse");
        let r = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert!(r.exhaustive);
        assert!(
            matches!(r.results[0].verdict, Verdict::Unknown(_)),
            "a cut product closure must not report HOLDS"
        );
        assert!(
            r.notes.iter().any(|n| n.contains("product closure hit its budget")),
            "the report must name the cap: {:?}",
            r.notes
        );
    }

    #[test]
    fn the_product_closure_reports_when_it_is_cut() {
        let mut sc = vec![("1".to_string(), Poly::constant(Scalar::ONE), Scalar::ONE)];
        for i in 0..MAX_PRODUCT_SINGLES - 1 {
            sc.push((format!("s{i}"), Poly::atom(i + 1), Scalar::ONE));
        }
        let singles = sc.len();
        assert!(!push_products(&mut sc, singles, false), "a small closure is complete");
        assert!(sc.len() > singles, "and it does add products");

        let mut sc = vec![("1".to_string(), Poly::constant(Scalar::ONE), Scalar::ONE)];
        for i in 0..=MAX_PRODUCT_SINGLES {
            sc.push((format!("s{i}"), Poly::atom(i + 1), Scalar::ONE));
        }
        let singles = sc.len();
        assert!(push_products(&mut sc, singles, false), "an oversized closure must say so");
    }

    #[test]
    fn goals_syntax_roundtrips_through_parser() {
        let src = r#"protocol T { role A { secret x = random(Scalar); } role B {}
            threat { sessions A = 2, B = 3; network passive; corrupt B; leak A.x after step s; }
            goal secrecy A.x forward;
            goal zero_knowledge A.x;
            goal never { true };
        }"#;
        let p = crate::parser::parse_str(src).unwrap();
        let t = p.threat.unwrap();
        assert_eq!(t.sessions.len(), 2);
        assert!(t.passive);
        assert_eq!(t.leaks[0].after_step.as_ref().unwrap().name, "s");
        assert_eq!(p.goals.len(), 3);
    }
}
#[cfg(test)] #[path = "attack_linalg_tests.rs"] mod linalg_tests;
