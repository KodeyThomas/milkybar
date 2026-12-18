use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};

use crate::ast::*;
use crate::runtime::{Value, apply_binary, hash_values};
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
            let slot = m.entry(*a).or_insert(0);
            *slot = slot.saturating_add(*e);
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
        let mut out = Poly::default();
        for (m, c) in &self.0 {
            let v = *c * k;
            if v != Scalar::ZERO {
                out.0.insert(m.clone(), v);
            }
        }
        out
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

/// Work budget for one goal's knowledge closures and derivation search.
/// `attack` gives every active goal a fresh slice of `MAX_ATTACK_WORK`, so one
/// goal cannot starve another while the total work stays bounded. Work is
/// charged for allocations, pivot scans, eliminations and row normalisation.
#[derive(Clone)]
struct WorkBudget {
    remaining: Rc<Cell<usize>>,
    unlimited: bool,
}

impl WorkBudget {
    fn new(limit: usize) -> Self {
        WorkBudget {
            remaining: Rc::new(Cell::new(limit)),
            unlimited: false,
        }
    }

    #[cfg(test)]
    fn unlimited() -> Self {
        WorkBudget {
            remaining: Rc::new(Cell::new(0)),
            unlimited: true,
        }
    }

    fn charge(&self, work: usize) -> bool {
        if self.unlimited {
            return true;
        }
        let left = self.remaining.get();
        if work > left {
            self.remaining.set(0);
            false
        } else {
            self.remaining.set(left - work);
            true
        }
    }

    fn exhausted(&self) -> bool {
        !self.unlimited && self.remaining.get() == 0
    }
}

struct Ctx<'a, R: RngCore + CryptoRng> {
    rng: &'a mut R,
    atoms: Vec<Atom>,
    /// Declared generators, each a distinct symbolic atom holding its concrete
    /// point. Aliasing them to one basepoint would silently turn `G - H` into the
    /// identity and make distinct generators indistinguishable.
    generators: BTreeMap<String, usize>,
    /// The first declared generator: the canonical base for an attacker-chosen or
    /// unconstrained point, exactly as concrete `z * G` uses the basepoint.
    gen0: Option<usize>,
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
        self.atoms.push(Atom {
            label,
            val,
            deps: None,
            attacker,
            key: None,
        });
        self.atoms.len() - 1
    }

    fn fresh_scalar(&mut self, label: String, attacker: bool) -> Dual {
        let s = Scalar::random(self.rng);
        let id = self.new_atom(label, Value::Scalar(s), attacker);
        Dual {
            sym: Sym::Scalar(Poly::atom(id)),
            val: Value::Scalar(s),
        }
    }

    fn fresh_bytes(&mut self, label: String, attacker: bool, val: Vec<u8>) -> Dual {
        let id = self.new_atom(label, Value::Bytes(val.clone()), attacker);
        Dual {
            sym: Sym::Bytes(id),
            val: Value::Bytes(val),
        }
    }

    fn generator(&self, name: &str) -> Option<Dual> {
        let id = *self.generators.get(name)?;
        Some(Dual {
            sym: Sym::Point(Poly::atom(id)),
            val: self.atoms[id].val.clone(),
        })
    }

    /// Turn a scalar polynomial into the point it denotes relative to the first
    /// declared generator: `z * G0`. Attacker-chosen and unconstrained points are
    /// `z * G` concretely, so their symbolic form is `z` times the basepoint.
    fn point_of_scalar(&self, p: &Poly) -> Poly {
        match self.gen0 {
            Some(g) => p.mul(&Poly::atom(g)),
            None => p.clone(),
        }
    }

    /// The generator a point value is expressed over: the only generator atom in
    /// its monomials, or the basepoint when it mixes generators or is the identity.
    /// Returns the atom id and its concrete point.
    fn offset_generator(&self, p: &Poly) -> (usize, RistrettoPoint) {
        let mut seen: Option<usize> = None;
        let mut mixed = false;
        for m in p.0.keys() {
            for (a, _) in &m.0 {
                if self.generators.values().any(|g| g == a) {
                    match seen {
                        None => seen = Some(*a),
                        Some(s) if s == *a => {}
                        Some(_) => mixed = true,
                    }
                }
            }
        }
        let id = if mixed { self.gen0 } else { seen.or(self.gen0) };
        match id {
            Some(id) => (id, self.generator_point_of(id)),
            None => (0, RISTRETTO_BASEPOINT_POINT),
        }
    }

    fn generator_point_of(&self, id: usize) -> RistrettoPoint {
        match self.atoms.get(id).map(|a| a.val.clone()) {
            Some(Value::Point(p)) => p,
            _ => RISTRETTO_BASEPOINT_POINT,
        }
    }

    fn eval(&mut self, env: &Env, e: &Expr) -> Result<Dual, Ev> {
        match &e.kind {
            ExprKind::Ident(n) => {
                if let Some(d) = env.get(n) {
                    Ok(d.clone())
                } else if let Some(d) = self.generator(n) {
                    Ok(d)
                } else {
                    Err(Ev::Unbound)
                }
            }
            ExprKind::Qualified { .. } => {
                Err(Ev::Fatal("qualified reference in local scope".into()))
            }
            ExprKind::Int(n) => Ok(Dual {
                sym: Sym::Scalar(Poly::constant(Scalar::from(*n))),
                val: Value::Scalar(Scalar::from(*n)),
            }),
            ExprKind::String(s) => Ok(Dual {
                sym: Sym::Str(s.clone()),
                val: Value::Str(s.clone()),
            }),
            ExprKind::Bool(b) => Ok(Dual {
                sym: Sym::Bool,
                val: Value::Bool(*b),
            }),
            ExprKind::Unary { expr, .. } => {
                let d = self.eval(env, expr)?;
                match (d.sym, d.val) {
                    (Sym::Scalar(p), Value::Scalar(s)) => Ok(Dual {
                        sym: Sym::Scalar(p.neg()),
                        val: Value::Scalar(-s),
                    }),
                    (Sym::Point(p), Value::Point(q)) => Ok(Dual {
                        sym: Sym::Point(p.neg()),
                        val: Value::Point(-q),
                    }),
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
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => {
                        Sym::Scalar(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::Fatal("symbolic expression exceeded the product budget".into())
                        })?)
                    }
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => {
                        Sym::Point(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::Fatal("symbolic expression exceeded the product budget".into())
                        })?)
                    }
                    (BinaryOp::Eq | BinaryOp::Neq, _, _) => Sym::Bool,
                    _ => return Err(Ev::Fatal("ill-typed expression".into())),
                };
                Ok(Dual { sym, val })
            }
            ExprKind::Call { callee, args } => self.call(env, callee, args),
        }
    }

    fn intern(&mut self, to_scalar: bool, tag: &str, syms: Vec<Sym>, val: Value) -> usize {
        // An atom computed from a delivered value is a function of the unknown,
        // not a constant: remember that wherever it is built, in `verify` or in
        // a step.
        let dependent = syms.iter().any(|s| self.sym_has_marker(s));
        let key = (to_scalar, tag.to_string(), syms.clone());
        let id = match self.atoms.iter().position(|a| a.key.as_ref() == Some(&key)) {
            Some(i) => i,
            None => {
                self.atoms.push(Atom {
                    label: format!("{tag}(..)"),
                    val,
                    deps: Some(syms),
                    attacker: false,
                    key: Some(key),
                });
                self.atoms.len() - 1
            }
        };
        if dependent {
            self.marker_deps.insert(id);
        }
        id
    }

    fn call(&mut self, env: &Env, callee: &Ident, args: &[Expr]) -> Result<Dual, Ev> {
        match callee.name.as_str() {
            "random" => match args {
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t == "Scalar" => {
                    let label = self.label.clone();
                    Ok(self.fresh_scalar(label, false))
                }
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t == "Bytes" => {
                    let mut b = vec![0u8; 32];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    Ok(self.fresh_bytes(label, false, b))
                }
                _ => Err(Ev::Fatal("random expects Scalar or Bytes".into())),
            },
            "inv" => {
                if args.len() != 1 {
                    return Err(Ev::Fatal("inv expects exactly one argument".into()));
                }
                let a = self.eval(env, &args[0])?;
                match a.val {
                    Value::Scalar(s) if s != Scalar::ZERO => {
                        let val = Value::Scalar(s.invert());
                        let id = self.intern(true, "\0inv", vec![a.sym], val.clone());
                        Ok(Dual {
                            sym: Sym::Scalar(Poly::atom(id)),
                            val,
                        })
                    }
                    // A participant receiving zero cannot invert it: abort the
                    // participant (Unbound) rather than aborting the whole
                    // attack run with a fatal engine error.
                    Value::Scalar(_) => Err(Ev::Unbound),
                    _ => Err(Ev::Fatal("inv of non-scalar".into())),
                }
            }
            name @ ("hash" | "hash_scalar") => {
                let mut duals = Vec::new();
                for a in args {
                    duals.push(self.eval(env, a)?);
                }
                let Some((
                    Dual {
                        val: Value::Str(tag),
                        ..
                    },
                    payload,
                )) = duals.split_first()
                else {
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
                let sym = if to_scalar {
                    Sym::Scalar(Poly::atom(id))
                } else {
                    Sym::Bytes(id)
                };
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
            Dual {
                sym: Sym::Point(self.point_of_scalar(&Poly::atom(id))),
                val: Value::Point(s * RISTRETTO_BASEPOINT_POINT),
            }
        } else {
            Dual {
                sym: Sym::Scalar(Poly::atom(id)),
                val: Value::Scalar(s),
            }
        };
        (dual, id)
    }

    fn sym_has_marker(&self, s: &Sym) -> bool {
        match s {
            Sym::Scalar(p) | Sym::Point(p) => p.0.keys().any(|m| {
                m.0.iter()
                    .any(|(a, _)| self.markers.contains(a) || self.marker_deps.contains(a))
            }),
            Sym::Bytes(id) => self.markers.contains(id) || self.marker_deps.contains(id),
            _ => false,
        }
    }

    fn intern_sym(&mut self, to_scalar: bool, tag: &str, syms: Vec<Sym>) -> usize {
        let dependent = syms.iter().any(|s| self.sym_has_marker(s));
        let placeholder = if to_scalar {
            Value::Scalar(Scalar::ZERO)
        } else {
            Value::Bytes(Vec::new())
        };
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
                } else if let Some(d) = self.generator(n) {
                    Ok(d.sym)
                } else {
                    Err(Ev::Unbound)
                }
            }
            ExprKind::Qualified { .. } => {
                Err(Ev::Fatal("qualified reference in local scope".into()))
            }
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
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => {
                        Ok(Sym::Scalar(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::Fatal("symbolic expression exceeded the product budget".into())
                        })?))
                    }
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => {
                        Ok(Sym::Point(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::Fatal("symbolic expression exceeded the product budget".into())
                        })?))
                    }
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
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t == "Scalar" => {
                    let label = self.label.clone();
                    Ok(self.fresh_scalar(label, false).sym)
                }
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t == "Bytes" => {
                    let mut b = vec![0u8; 32];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    Ok(self.fresh_bytes(label, false, b).sym)
                }
                _ => Err(Ev::Fatal("random expects Scalar or Bytes".into())),
            },
            "inv" if args.len() != 1 => Err(Ev::Fatal("inv expects exactly one argument".into())),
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
                Ok(if to_scalar {
                    Sym::Scalar(Poly::atom(id))
                } else {
                    Sym::Bytes(id)
                })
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
    budget: WorkBudget,
    truncated: bool,
}

impl Echelon {
    #[cfg(test)]
    fn new(nb: usize, track: bool) -> Self {
        Echelon {
            rows: Vec::new(),
            nb,
            track,
            budget: WorkBudget::unlimited(),
            truncated: false,
        }
    }

    fn new_with_budget(nb: usize, track: bool, budget: WorkBudget) -> Self {
        Echelon {
            rows: Vec::new(),
            nb,
            track,
            budget,
            truncated: false,
        }
    }

    fn insert(&mut self, mut v: Vec<Scalar>, b: usize) -> Option<Vec<Scalar>> {
        if self.truncated {
            return None;
        }
        if self.track && !self.budget.charge(self.nb) {
            self.truncated = true;
            return None;
        }
        let mut combo = if self.track {
            let mut c = vec![Scalar::ZERO; self.nb];
            c[b] = Scalar::ONE;
            c
        } else {
            Vec::new()
        };
        if !self.budget.charge(self.rows.len()) {
            self.truncated = true;
            return None;
        }
        let mut budget_ok = true;
        for (pivot, rv, rc) in &self.rows {
            let f = v[*pivot];
            if f != Scalar::ZERO {
                let cost = v.len().saturating_add(combo.len());
                if !self.budget.charge(cost) {
                    budget_ok = false;
                    break;
                }
                for i in 0..v.len() {
                    v[i] -= f * rv[i];
                }
                for i in 0..combo.len() {
                    combo[i] -= f * rc[i];
                }
            }
        }
        if !budget_ok {
            self.truncated = true;
            return None;
        }
        match v.iter().position(|x| *x != Scalar::ZERO) {
            Some(p) => {
                let norm_cost = v.len().saturating_add(combo.len()).saturating_add(1);
                if !self.budget.charge(norm_cost) {
                    self.truncated = true;
                    return None;
                }
                let inv = v[p].invert();
                for x in v.iter_mut() {
                    *x *= inv;
                }
                for x in combo.iter_mut() {
                    *x *= inv;
                }
                self.rows.push((p, v, combo));
                None
            }
            // The vector is a linear combination of the earlier ones: its
            // tracked coefficients are a null-space certificate.
            None if self.track => Some(combo),
            None => None,
        }
    }

    fn solve(&self, mut t: Vec<Scalar>) -> Option<Vec<Scalar>> {
        let coef_len = if self.track { self.nb } else { 0 };
        if !self.budget.charge(self.rows.len().saturating_add(coef_len)) {
            return None;
        }
        let mut coef = vec![Scalar::ZERO; coef_len];
        for (pivot, rv, rc) in &self.rows {
            let f = t[*pivot];
            if f != Scalar::ZERO {
                if !self.budget.charge(t.len().saturating_add(coef.len())) {
                    return None;
                }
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
    #[cfg(test)]
    fn build(polys: &[Poly], track: bool) -> Space {
        Space::build_bounded(polys, track, WorkBudget::unlimited()).0
    }

    fn build_bounded(polys: &[Poly], track: bool, budget: WorkBudget) -> (Space, bool) {
        let empty = |truncated| {
            (
                Space {
                    echelon: Echelon::new_with_budget(polys.len(), track, budget.clone()),
                    monos: HashMap::new(),
                },
                truncated,
            )
        };
        if polys.is_empty() {
            return (
                Space {
                    echelon: Echelon::new_with_budget(0, track, budget),
                    monos: HashMap::new(),
                },
                false,
            );
        }
        let rows = polys.len();
        let mut monos: HashMap<Mono, usize> = HashMap::new();
        let mut keep = 0usize;
        let mut truncated_rows = false;
        for p in polys {
            let new_monos = p.0.keys().filter(|m| !monos.contains_key(*m)).count();
            let projected_cols = monos.len().saturating_add(new_monos);
            if keep.saturating_add(1).saturating_mul(projected_cols) > MAX_KNOW_CELLS {
                truncated_rows = true;
                break;
            }
            if !budget.charge(p.0.len().saturating_add(new_monos)) {
                return empty(true);
            }
            for m in p.0.keys() {
                let n = monos.len();
                monos.entry(m.clone()).or_insert(n);
            }
            keep += 1;
        }
        let kept = &polys[..keep];
        let cells = keep.saturating_mul(monos.len());
        if cells > MAX_KNOW_CELLS || !budget.charge(cells) {
            return empty(true);
        }
        let mut echelon = Echelon::new_with_budget(keep, track, budget);
        for (i, p) in kept.iter().enumerate() {
            if echelon.truncated {
                break;
            }
            let mut v = vec![Scalar::ZERO; monos.len()];
            for (m, c) in &p.0 {
                v[monos[m]] = *c;
            }
            echelon.insert(v, i);
        }
        let truncated = truncated_rows || echelon.truncated || keep < rows;
        (Space { echelon, monos }, truncated)
    }

    fn query(&self, p: &Poly) -> Option<Vec<Scalar>> {
        if !self.echelon.budget.charge(self.monos.len()) {
            return None;
        }
        let mut v = vec![Scalar::ZERO; self.monos.len()];
        for (m, c) in &p.0 {
            let i = self.monos.get(m)?;
            v[*i] = *c;
        }
        self.echelon.solve(v)
    }
}

type PtInputs = (
    Vec<(String, Poly, Scalar)>,
    usize,
    Vec<(String, Poly, RistrettoPoint)>,
    bool,
);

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
    pt_inputs: PtInputs,
    /// First declared generator atom, the base for `z * G` point rows.
    gen0: Option<usize>,
    /// Every declared generator atom. Each one has its own concrete point, so the
    /// point span must carry a row per generator: otherwise `X + H` looks
    /// underivable even though the attacker knows both `X` and `H`.
    generators: Vec<usize>,
    sc_vals: Vec<Scalar>,
    names: Vec<String>,
    /// The pairwise-product closure was cut by a budget, so `derivable` can
    /// answer "no" for a target that really is derivable.
    truncated: bool,
    /// Point-span construction hit its row/term budget.
    pt_truncated: std::cell::Cell<bool>,
    budget: WorkBudget,
    /// `inv` atoms whose argument has already been added as a scalar row because
    /// the atom's value became derivable (`p = 1 / inv(p)`).
    inverted: BTreeSet<usize>,
}

/// Name prefix of a scalar row recovered by inverting a derivable `inv` value,
/// so an explanation that uses one can say an inversion step was taken.
const INVERSION_ROW: &str = "1/inv(..)";

/// The explanation suffix for a derivation that used an inversion row.
fn inversion_note(terms: &[String]) -> &'static str {
    if terms.iter().any(|t| t.contains(INVERSION_ROW)) {
        ", where `1/inv(..)` is an inversion step: the attacker derives the value of an inv(p) from its observations and inverts it to recover p"
    } else {
        ""
    }
}

/// Whether an atom is an interned `inv(p)` result.
fn is_inv_atom(a: &Atom) -> bool {
    matches!(&a.key, Some((true, tag, _)) if tag == "\0inv")
}

/// Bounds on the pairwise-product closure of the attacker's scalar knowledge.
/// Reaching any one means the span is incomplete, so the caller must not
/// report `HOLDS` on the strength of a failed derivation check.
const MAX_PRODUCT_SINGLES: usize = 14;
const MAX_PRODUCT_TERMS: usize = 400_000;
const MAX_KNOW_CELLS: usize = 500_000;
const MAX_ATTACK_WORK: usize = 100_000_000;
const MAX_SECRECY_EXTRA: usize = 512;

/// Form the products `b_i * b_j` of the scalar basis until they get too
/// expensive. Returns true when the closure was cut short.
fn push_products(
    sc: &mut Vec<(String, Poly, Scalar)>,
    singles: usize,
    track: bool,
    work: &WorkBudget,
) -> bool {
    let mut term_budget = MAX_PRODUCT_TERMS;
    if singles.saturating_sub(1) > MAX_PRODUCT_SINGLES {
        return true;
    }
    for i in 1..singles {
        for j in i..singles {
            let cost = sc[i]
                .1
                .0
                .len()
                .max(1)
                .saturating_mul(sc[j].1.0.len().max(1));
            if cost > term_budget || !work.charge(cost) {
                return true;
            }
            term_budget -= cost;
            let p = sc[i].1.mul(&sc[j].1);
            let v = sc[i].2 * sc[j].2;
            let n = if track {
                format!("({})*({})", sc[i].0, sc[j].0)
            } else {
                String::new()
            };
            sc.push((n, p, v));
        }
    }
    false
}

impl<'a> Know<'a> {
    #[cfg(test)]
    fn new(atoms: &'a [Atom]) -> Self {
        Self::new_with_budget(atoms, WorkBudget::unlimited())
    }

    fn new_with_budget(atoms: &'a [Atom], budget: WorkBudget) -> Self {
        let known = atoms
            .iter()
            .enumerate()
            .filter(|(_, a)| a.attacker)
            .map(|(i, _)| i)
            .collect();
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
            pt_truncated: std::cell::Cell::new(false),
            gen0: None,
            generators: Vec::new(),
            budget,
            inverted: BTreeSet::new(),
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
                    // Only a scalar can be folded into the coefficient; a known
                    // atom of another type (a generator, say) stays a factor.
                    let Value::Scalar(v) = self.atoms[*a].val else {
                        rest.push((*a, *e));
                        continue;
                    };
                    let mut base = v;
                    let mut exp = *e;
                    while exp > 0 {
                        if exp & 1 == 1 {
                            coef *= base;
                        }
                        exp >>= 1;
                        if exp > 0 {
                            base *= base;
                        }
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
        if self.budget.exhausted() {
            self.truncated = true;
            self.sc_space = Some(Space::build_bounded(&[], track, self.budget.clone()).0);
            self.sc_vals.clear();
            self.names.clear();
            self.pt_space = Default::default();
            self.pt_vals = Default::default();
            self.pt_names = Default::default();
            self.pt_inputs = (Vec::new(), 0, Vec::new(), track);
            return;
        }
        let mut sc: Vec<(String, Poly, Scalar)> =
            vec![("1".into(), Poly::constant(Scalar::ONE), Scalar::ONE)];
        for (n, p, v) in &self.scalars {
            let r = self.reduce(p);
            if !r.0.is_empty() {
                sc.push((n.clone(), r, *v));
            }
        }
        let singles = sc.len();
        self.truncated |= push_products(&mut sc, singles, track, &self.budget);
        let mut reduced_pts = Vec::new();
        for (n, p, v) in &self.points {
            let r = self.reduce(p);
            if !r.0.is_empty() {
                reduced_pts.push((n.clone(), r, *v));
            }
        }
        let polys: Vec<Poly> = sc.iter().map(|x| x.1.clone()).collect();
        let (sc_space, space_cut) = Space::build_bounded(&polys, track, self.budget.clone());
        self.truncated |= space_cut;
        self.sc_space = Some(sc_space);
        self.sc_vals = sc.iter().map(|x| x.2).collect();
        self.pt_space = Default::default();
        self.pt_vals = Default::default();
        self.pt_names = Default::default();
        self.names = sc.iter().map(|x| x.0.clone()).collect();
        self.pt_inputs = (sc, singles, reduced_pts, track);
    }

    fn ensure_points(&self) -> &Space {
        const MAX_POINT_ROWS: usize = 20_000;
        self.pt_space.get_or_init(|| {
            if self.budget.exhausted() {
                self.pt_truncated.set(true);
                return Space::build_bounded(&[], self.pt_inputs.3, self.budget.clone()).0;
            }
            let (sc, singles, reduced_pts, track) = &self.pt_inputs;
            // The first declared generator is the anchor row; every scalar row
            // becomes `p * G0`. For a single-generator protocol this is the same
            // span as before, shifted by the basepoint monomial.
            let gen0_poly = match self.gen0 {
                Some(g) => Poly::atom(g),
                None => Poly::constant(Scalar::ONE),
            };
            let mut pt: Vec<(String, Poly, RistrettoPoint)> =
                vec![("G".into(), gen0_poly.clone(), RISTRETTO_BASEPOINT_POINT)];
            for g in &self.generators {
                if Some(*g) == self.gen0 {
                    continue;
                }
                let Value::Point(q) = self.atoms[*g].val else {
                    continue;
                };
                let name = if *track {
                    self.atoms[*g].label.clone()
                } else {
                    String::new()
                };
                pt.push((name, Poly::atom(*g), q));
            }
            let mut point_terms = pt.len();
            let mut term_budget = MAX_PRODUCT_TERMS;
            let mut cut = false;
            for (n, p, v) in sc {
                let t = p.0.len().max(1);
                if pt.len() >= MAX_POINT_ROWS
                    || point_terms.saturating_add(t) > MAX_KNOW_CELLS
                    || !self.budget.charge(t)
                {
                    cut = true;
                    break;
                }
                point_terms = point_terms.saturating_add(t);
                pt.push((
                    if *track {
                        format!("{n}*G")
                    } else {
                        String::new()
                    },
                    p.mul(&gen0_poly),
                    v * RISTRETTO_BASEPOINT_POINT,
                ));
            }
            if !cut {
                'outer: for (pn, pp, pv) in reduced_pts {
                    let t = pp.0.len().max(1);
                    if pt.len() >= MAX_POINT_ROWS
                        || point_terms.saturating_add(t) > MAX_KNOW_CELLS
                        || !self.budget.charge(t)
                    {
                        cut = true;
                        break;
                    }
                    point_terms = point_terms.saturating_add(t);
                    pt.push((pn.clone(), pp.clone(), *pv));
                    for (sn, sp, sv) in sc.iter().take(*singles).skip(1) {
                        let cost = sp.0.len().max(1).saturating_mul(pp.0.len().max(1));
                        if cost > term_budget
                            || pt.len() >= MAX_POINT_ROWS
                            || point_terms.saturating_add(cost) > MAX_KNOW_CELLS
                            || !self.budget.charge(cost)
                        {
                            cut = true;
                            break 'outer;
                        }
                        term_budget -= cost;
                        let n = if *track {
                            format!("({sn})*({pn})")
                        } else {
                            String::new()
                        };
                        let poly = sp.mul(pp);
                        point_terms = point_terms.saturating_add(poly.0.len().max(1));
                        pt.push((n, poly, sv * pv));
                    }
                }
            }
            if cut {
                self.pt_truncated.set(true);
            }
            let pt_vals: Vec<RistrettoPoint> = pt.iter().map(|x| x.2).collect();
            let pt_names: Vec<String> = pt.iter().map(|x| x.0.clone()).collect();
            let _ = self.pt_vals.set(pt_vals);
            let _ = self.pt_names.set(pt_names);
            let polys: Vec<Poly> = pt.into_iter().map(|(_, p, _)| p).collect();
            let (space, space_cut) = Space::build_bounded(&polys, *track, self.budget.clone());
            if space_cut {
                self.pt_truncated.set(true);
            }
            space
        })
    }

    fn is_truncated(&self) -> bool {
        self.truncated || self.pt_truncated.get() || self.budget.exhausted()
    }

    fn derivable(&self, s: &Sym) -> bool {
        match s {
            Sym::Scalar(p) => self
                .sc_space
                .as_ref()
                .unwrap()
                .query(&self.reduce(p))
                .is_some(),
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
                if let Some(deps) = &atom.deps
                    && deps.iter().all(|d| self.derivable(d))
                {
                    self.known.insert(i);
                    changed = true;
                }
            }
            if self.invert_known_inv_atoms() {
                changed = true;
            }
            if !changed {
                break;
            }
        }
    }

    /// The inversion deduction: once the value of an `inv(p)` atom is derivable,
    /// the attacker can invert it, so `p` itself becomes a known scalar row whose
    /// concrete value is the inverse of the atom's concrete value. Returns true
    /// when a row was added. `inv(0)` never produces an atom (the participant
    /// aborts), and an atom with a zero or non-scalar value (a symbolic-only
    /// placeholder) is skipped rather than inverted. Each row is charged to the
    /// goal's work budget; a refused charge marks the closure truncated.
    fn invert_known_inv_atoms(&mut self) -> bool {
        let mut added = false;
        for (i, atom) in self.atoms.iter().enumerate() {
            if !self.known.contains(&i) || self.inverted.contains(&i) || !is_inv_atom(atom) {
                continue;
            }
            let Some(deps) = &atom.deps else {
                continue;
            };
            let [Sym::Scalar(arg)] = deps.as_slice() else {
                continue;
            };
            let Value::Scalar(v) = atom.val else {
                continue;
            };
            if v == Scalar::ZERO {
                continue;
            }
            if !self.budget.charge(arg.0.len().max(1)) {
                self.truncated = true;
                return added;
            }
            self.inverted.insert(i);
            if self.scalars.iter().any(|x| &x.1 == arg) {
                continue;
            }
            // Name the row after an observation the inverted value came from, so
            // the printed derivation points at something on the wire.
            let source = self
                .scalars
                .iter()
                .find(|(_, p, _)| p.0.keys().any(|m| m.0.iter().any(|(a, _)| *a == i)))
                .map(|(n, _, _)| n.clone());
            let name = match source {
                Some(n) => format!("{INVERSION_ROW} in {n}"),
                None => INVERSION_ROW.to_string(),
            };
            self.scalars.push((name, arg.clone(), v.invert()));
            added = true;
        }
        added
    }

    fn explain(&mut self, target: &Dual) -> Option<(String, bool)> {
        let saved = self.known.clone();
        self.known = self
            .atoms
            .iter()
            .enumerate()
            .filter(|(_, a)| a.attacker)
            .map(|(i, _)| i)
            .collect();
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
                Some((
                    format!(
                        "linear combination of {{{}}}{}",
                        terms.join(", "),
                        inversion_note(&terms)
                    ),
                    sum == *tv,
                ))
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
                Some((
                    format!(
                        "group combination of {{{}}}{}",
                        terms.join(", "),
                        inversion_note(&terms)
                    ),
                    sum == *tv,
                ))
            }
            (Sym::Bytes(id), _) => {
                let a = &self.atoms[*id];
                if self.bytes.contains(id) {
                    Some(("observed on the wire".into(), true))
                } else {
                    Some((
                        format!("recomputable: every input of {} is derivable", a.label),
                        true,
                    ))
                }
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Multi-session simulation with an active attacker on the network
// ---------------------------------------------------------------------------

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
    aborted_delivery: bool,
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
    /// Role-level bindings whose final declaration is `public` (by identity:
    /// role, variable). A later `secret`/`let` binding with the same name
    /// removes the earlier public declaration.
    role_publics: BTreeMap<String, BTreeSet<String>>,
    /// Public bindings visible in each session's environment, tracking
    /// shadowing by step-level bindings and later deliveries.
    session_publics: Vec<BTreeMap<String, BTreeSet<String>>>,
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

/// Requests that every delivery in one session be replaced by an unknown, so the
/// verifier's acceptance condition can be solved for the delivered values.
struct MarkerPlan {
    session: usize,
    /// Whose `verify` block is the acceptance condition (asserts are collected
    /// for this role only).
    role: String,
}

/// One delivered value the marker run left as an unknown.
#[derive(Clone, Debug)]
struct MarkedSlot {
    /// Global slot index (`session * slots_per_session + slot`).
    slot: usize,
    is_point: bool,
    var: String,
    /// Atom standing for the unknown in the assert polynomials.
    marker: usize,
    /// The value the sender put on the wire, as a polynomial.
    sent: Poly,
}

/// What a marker run leaves behind.
struct SolveTrace {
    /// Marked deliveries in delivery order.
    slots: Vec<MarkedSlot>,
    /// The verifier's acceptance condition, as polynomials.
    asserts: Vec<Poly>,
    algebraic: bool,
    /// The session's roles assert inside a step, so acceptance is not only
    /// `verify { .. }`.
    step_asserts: bool,
    /// Atoms carrying `Bytes` deliveries, which the search cannot rewrite.
    bytes_atoms: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueType {
    Scalar,
    Point,
    Bytes,
    Bool,
    Str,
}

fn dual_value_type(d: &Dual) -> Option<ValueType> {
    match &d.sym {
        Sym::Scalar(_) => Some(ValueType::Scalar),
        Sym::Point(_) => Some(ValueType::Point),
        Sym::Bytes(_) => Some(ValueType::Bytes),
        Sym::Bool => Some(ValueType::Bool),
        Sym::Str(_) => Some(ValueType::Str),
    }
}

fn expr_value_type(
    env: &Env,
    gens: &BTreeSet<String>,
    locals: &HashMap<String, ValueType>,
    e: &Expr,
) -> Option<ValueType> {
    match &e.kind {
        ExprKind::Int(_) => Some(ValueType::Scalar),
        ExprKind::String(_) => Some(ValueType::Str),
        ExprKind::Bool(_) => Some(ValueType::Bool),
        ExprKind::Ident(n) => locals
            .get(n)
            .copied()
            .or_else(|| env.get(n).and_then(dual_value_type))
            .or_else(|| gens.contains(n).then_some(ValueType::Point)),
        ExprKind::Qualified { .. } => None,
        ExprKind::Unary { expr, .. } => expr_value_type(env, gens, locals, expr),
        ExprKind::Binary { op, left, right } => {
            let l = expr_value_type(env, gens, locals, left)?;
            let r = expr_value_type(env, gens, locals, right)?;
            match op {
                BinaryOp::Add | BinaryOp::Sub => (l == r).then_some(l),
                BinaryOp::Mul => match (l, r) {
                    (ValueType::Scalar, ValueType::Scalar) => Some(ValueType::Scalar),
                    (ValueType::Scalar, ValueType::Point)
                    | (ValueType::Point, ValueType::Scalar) => Some(ValueType::Point),
                    _ => None,
                },
                BinaryOp::Eq | BinaryOp::Neq => Some(ValueType::Bool),
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => match args.first().map(|a| &a.kind) {
                Some(ExprKind::Ident(t)) if t == "Scalar" => Some(ValueType::Scalar),
                Some(ExprKind::Ident(t)) if t == "Bytes" => Some(ValueType::Bytes),
                _ => None,
            },
            "hash" => Some(ValueType::Bytes),
            "hash_scalar" | "inv" => Some(ValueType::Scalar),
            _ => None,
        },
    }
}

fn placeholder_for_type<R: RngCore + CryptoRng>(
    ctx: &mut Ctx<'_, R>,
    label: &str,
    t: ValueType,
) -> Dual {
    match t {
        ValueType::Scalar => Dual {
            sym: Sym::Scalar(Poly::default()),
            val: Value::Scalar(Scalar::ZERO),
        },
        ValueType::Point => Dual {
            sym: Sym::Point(Poly::default()),
            val: Value::Point(RistrettoPoint::identity()),
        },
        ValueType::Bytes => ctx.fresh_bytes(label.to_string(), true, Vec::new()),
        ValueType::Bool => Dual {
            sym: Sym::Bool,
            val: Value::Bool(false),
        },
        ValueType::Str => Dual {
            sym: Sym::Str(String::new()),
            val: Value::Str(String::new()),
        },
    }
}

/// A type-only template for a delivery whose nominal sender aborted before
/// producing the value. The attacker can still choose a value of the wire's
/// type; never use another role's private state as that value.
#[allow(clippy::too_many_arguments)]
fn aborted_sender_template<R: RngCore + CryptoRng>(
    ctx: &mut Ctx<'_, R>,
    proto: &Protocol,
    step: &str,
    from: &str,
    to: &str,
    var: &str,
    env: &Env,
    wires: &[Wire],
) -> Option<Dual> {
    let label = format!("attacker.aborted.{var}");
    if let Some(t) = wires
        .iter()
        .rev()
        .find(|w| w.step == step && w.from == from && w.to == to && w.var == var)
        .and_then(|w| dual_value_type(&w.sent))
    {
        return Some(placeholder_for_type(ctx, &label, t));
    }
    let gens: BTreeSet<String> = ctx.generators.keys().cloned().collect();
    // Prefer the current step's binding before the send; an earlier value of
    // the same name in `env` may have a different (stale) type.
    for st in &proto.steps {
        if st.name.name != step {
            continue;
        }
        let mut ty: Option<ValueType> = None;
        let mut locals: HashMap<String, ValueType> = HashMap::new();
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) if rb.role.name == from => {
                    for stmt in &rb.stmts {
                        if let LocalStmt::Binding(b) = stmt {
                            let t = expr_value_type(env, &gens, &locals, &b.value);
                            if let Some(t) = t {
                                locals.insert(b.name.name.clone(), t);
                            } else {
                                locals.remove(&b.name.name);
                            }
                            if b.name.name == var {
                                ty = t;
                            }
                        }
                    }
                }
                StepItem::Send(sd)
                    if sd.from.name == from
                        && sd.to.name == to
                        && sd.vars.iter().any(|v| v.name == var) =>
                {
                    if let Some(t) = ty {
                        return Some(placeholder_for_type(ctx, &label, t));
                    }
                    break;
                }
                _ => {}
            }
        }
        if let Some(t) = ty {
            return Some(placeholder_for_type(ctx, &label, t));
        }
    }
    if let Some(t) = env.get(var).and_then(dual_value_type) {
        return Some(placeholder_for_type(ctx, &label, t));
    }
    for r in &proto.roles {
        if r.name.name != from {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == var
                && let Some(t) = expr_value_type(env, &gens, &HashMap::new(), &b.value)
            {
                return Some(placeholder_for_type(ctx, &label, t));
            }
        }
    }
    None
}

/// Derived attacker terms (symbolic derivations and constant deliveries) are
/// only sound when the symbolic model can distinguish every declared generator.
fn derived_terms_allowed(proto: &Protocol) -> bool {
    proto.groups.len() <= 1
}

fn simulate<'a, R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt],
    rewind: Option<&str>,
    markers: Option<&MarkerPlan>,
) -> Result<RunData<'a, R>, String> {
    let mut atoms_seed: Vec<Atom> = Vec::new();
    // One atom per declared generator, each holding its concrete point. The
    // first declared group is the Ristretto255 basepoint, matching `run`.
    let mut generator_atoms: BTreeMap<String, usize> = BTreeMap::new();
    let mut gen0 = None;
    for (index, g) in proto.groups.iter().enumerate() {
        let id = atoms_seed.len();
        atoms_seed.push(Atom {
            label: format!("generator:{}", g.generator.name),
            val: Value::Point(crate::runtime::generator_point(index, g)),
            deps: None,
            attacker: false,
            key: None,
        });
        generator_atoms.insert(g.generator.name.clone(), id);
        gen0.get_or_insert(id);
    }
    let mut ctx = Ctx {
        rng,
        atoms: atoms_seed,
        generators: generator_atoms,
        gen0,
        label: String::new(),
        program_oracle: false,
        markers: BTreeSet::new(),
        marker_deps: BTreeSet::new(),
    };
    let mut longterm: BTreeMap<String, Env> = proto
        .roles
        .iter()
        .map(|r| (r.name.name.clone(), Env::new()))
        .collect();
    let mut role_publics: BTreeMap<String, BTreeSet<String>> = proto
        .roles
        .iter()
        .map(|r| (r.name.name.clone(), BTreeSet::new()))
        .collect();
    for r in &proto.roles {
        let Some(set) = role_publics.get_mut(&r.name.name) else {
            continue;
        };
        for it in &r.items {
            match it {
                RoleItem::Binding(b) => {
                    if b.kind == BindingKind::Public {
                        set.insert(b.name.name.clone());
                    } else {
                        set.remove(&b.name.name);
                    }
                }
                RoleItem::Knows(k) => {
                    set.remove(&k.var.name);
                }
            }
        }
    }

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
                        longterm
                            .get_mut(role)
                            .unwrap()
                            .insert(k.var.name.clone(), d);
                    })
                    .ok_or(Ev::Unbound),
                RoleItem::Binding(b) => {
                    ctx.label = format!("{role}.{}", b.name.name);
                    let env = longterm.get(role).unwrap().clone();
                    ctx.eval(&env, &b.value).map(|d| {
                        longterm
                            .get_mut(role)
                            .unwrap()
                            .insert(b.name.name.clone(), d);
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
    let mut session_publics: Vec<BTreeMap<String, BTreeSet<String>>> = Vec::new();
    let mut wires: Vec<Wire> = Vec::new();
    let mut accepted: Vec<BTreeSet<String>> = Vec::new();
    let mut random_cache: HashMap<(String, String), Dual> = HashMap::new();
    let mut marked_slots: Vec<MarkedSlot> = Vec::new();
    let mut bytes_atoms: Vec<usize> = Vec::new();
    let mut step_asserts = false;
    let mut solve: Option<SolveTrace> = None;

    for s in 0..sessions {
        let mut senv = longterm.clone();
        let mut spub = role_publics.clone();
        let mut aborted: BTreeSet<String> = BTreeSet::new();
        let mut slot = 0usize;
        for step in &proto.steps {
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(rb) => {
                        let role = rb.role.name.clone();
                        if !senv.contains_key(&role) {
                            return Err(format!(
                                "unknown role `{role}` in step `{}`",
                                step.name.name
                            ));
                        }
                        if aborted.contains(&role) {
                            continue;
                        }
                        for stmt in &rb.stmts {
                            match stmt {
                                LocalStmt::Binding(b) => {
                                    let cache_key = (role.clone(), b.name.name.clone());
                                    let rewinding = rewind == Some(role.as_str());
                                    if rewinding
                                        && s > 0
                                        && is_random_call(&b.value)
                                        && let Some(d) = random_cache.get(&cache_key)
                                    {
                                        senv.get_mut(&role)
                                            .unwrap()
                                            .insert(b.name.name.clone(), d.clone());
                                        if let Some(set) = spub.get_mut(&role) {
                                            if b.kind == BindingKind::Public {
                                                set.insert(b.name.name.clone());
                                            } else {
                                                set.remove(&b.name.name);
                                            }
                                        }
                                        continue;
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
                                            senv.get_mut(&role)
                                                .unwrap()
                                                .insert(b.name.name.clone(), d);
                                            if let Some(set) = spub.get_mut(&role) {
                                                if b.kind == BindingKind::Public {
                                                    set.insert(b.name.name.clone());
                                                } else {
                                                    set.remove(&b.name.name);
                                                }
                                            }
                                        }
                                        Err(Ev::Unbound) => {
                                            aborted.insert(role.clone());
                                            break;
                                        }
                                        Err(Ev::Fatal(m)) => return Err(m),
                                    }
                                }
                                LocalStmt::Assert(a) => {
                                    if markers.is_some_and(|m| m.session == s) {
                                        step_asserts = true;
                                    }
                                    ctx.program_oracle = false;
                                    match ctx.eval(&senv[&role], &a.expr) {
                                        Ok(Dual {
                                            val: Value::Bool(true),
                                            ..
                                        }) => {}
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
                        if !senv.contains_key(&sd.from.name) {
                            return Err(format!(
                                "unknown role `{}` in step `{}`",
                                sd.from.name, step.name.name
                            ));
                        }
                        if !senv.contains_key(&sd.to.name) {
                            return Err(format!(
                                "unknown role `{}` in step `{}`",
                                sd.to.name, step.name.name
                            ));
                        }
                        for var in &sd.vars {
                            let k = s * nslots + slot;
                            slot += 1;
                            let opt = config.get(k).cloned().unwrap_or(Opt::Honest);
                            if matches!(&opt, Opt::Derived(_)) && !derived_terms_allowed(proto) {
                                return Err(
                                    "derived attacker terms are disabled for protocols with multiple generators".into(),
                                );
                            }
                            let sender_aborted = aborted.contains(&sd.from.name);
                            let bound_sent = senv
                                .get(&sd.from.name)
                                .and_then(|e| e.get(&var.name))
                                .cloned();
                            let sender_missing = sender_aborted || bound_sent.is_none();
                            if sender_missing && matches!(opt, Opt::Honest) {
                                continue;
                            }
                            let (sent, aborted_delivery) = if sender_missing {
                                if let Opt::Replay(j) = &opt {
                                    let replayed = wires.iter().any(|w| {
                                        w.session == *j
                                            && w.step == step.name.name
                                            && w.from == sd.from.name
                                            && w.to == sd.to.name
                                            && w.var == var.name
                                    });
                                    if !replayed {
                                        continue;
                                    }
                                }
                                let Some(template) = aborted_sender_template(
                                    &mut ctx,
                                    proto,
                                    &step.name.name,
                                    &sd.from.name,
                                    &sd.to.name,
                                    &var.name,
                                    &senv[&sd.from.name],
                                    &wires,
                                ) else {
                                    continue;
                                };
                                (template, true)
                            } else {
                                (bound_sent.expect("bound sender value"), false)
                            };
                            let marked =
                                markers.is_some_and(|m| m.session == s) && !aborted_delivery;
                            let algebraic = matches!(sent.sym, Sym::Scalar(_) | Sym::Point(_));
                            let delivered = if marked && algebraic {
                                let point = matches!(sent.val, Value::Point(_));
                                let (d, atom) = ctx.marker(point, k);
                                let (Sym::Scalar(p) | Sym::Point(p)) = &sent.sym else {
                                    unreachable!()
                                };
                                marked_slots.push(MarkedSlot {
                                    slot: k,
                                    is_point: point,
                                    var: var.name.clone(),
                                    marker: atom,
                                    sent: p.clone(),
                                });
                                d
                            } else {
                                if marked && let Sym::Bytes(id) = &sent.sym {
                                    bytes_atoms.push(*id);
                                }
                                match &opt {
                                    // A derived delivery that cannot be rebuilt is a
                                    // defect, never a quiet fall back to honest.
                                    Opt::Derived(d) => {
                                        let g0 = ctx.gen0;
                                        resolve_deriv(d, &sent, k, &wires, &longterm, g0)
                                            .ok_or("a derived delivery could not be replayed")?
                                    }
                                    other => apply_opt(
                                        &mut ctx,
                                        other,
                                        &sent,
                                        &wires,
                                        s,
                                        &step.name.name,
                                        &sd.from.name,
                                        &sd.to.name,
                                        &var.name,
                                    ),
                                }
                            };
                            if !aborted.contains(&sd.to.name) {
                                senv.get_mut(&sd.to.name)
                                    .unwrap()
                                    .insert(var.name.clone(), delivered.clone());
                                if let Some(set) = spub.get_mut(&sd.to.name) {
                                    set.remove(&var.name);
                                }
                            }
                            wires.push(Wire {
                                session: s,
                                slot_index: k,
                                step: step.name.name.clone(),
                                from: sd.from.name.clone(),
                                to: sd.to.name.clone(),
                                var: var.name.clone(),
                                reveal: sd.is_reveal,
                                sent: if aborted_delivery {
                                    delivered.clone()
                                } else {
                                    sent
                                },
                                delivered,
                                opt,
                                aborted_delivery,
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
            if !senv.contains_key(&role.name) {
                return Err(format!("unknown role `{}` in `verify` block", role.name));
            }
            roles_with_verify.insert(role.name.as_str());
            if aborted.contains(&role.name) {
                failed.insert(role.name.as_str());
                continue;
            }
            for a in &v.asserts {
                match ctx.eval(&senv[&role.name], &a.expr) {
                    Ok(Dual {
                        val: Value::Bool(true),
                        ..
                    }) => {}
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
            if !senv.contains_key(&plan.role) {
                return Err(format!("unknown role `{}` in marker plan", plan.role));
            }
            let mut asserts = Vec::new();
            let mut algebraic = true;
            for v in &proto.verifies {
                if v.role.as_ref().map(|r| r.name.as_str()) != Some(plan.role.as_str()) {
                    continue;
                }
                for a in &v.asserts {
                    let ExprKind::Binary {
                        op: BinaryOp::Eq,
                        left,
                        right,
                    } = &a.expr.kind
                    else {
                        algebraic = false;
                        continue;
                    };
                    match (
                        ctx.eval_sym(&senv[&plan.role], left),
                        ctx.eval_sym(&senv[&plan.role], right),
                    ) {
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
                step_asserts,
                bytes_atoms: bytes_atoms.clone(),
            });
        }

        accepted.push(acc);
        envs.push(senv);
        session_publics.push(spub);
    }

    Ok(RunData {
        ctx,
        longterm,
        envs,
        role_publics,
        session_publics,
        wires,
        accepted,
        solve,
    })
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
) -> Dual {
    let label = format!("attacker@{step}.{var}#{session}");
    match opt {
        Opt::Honest => honest.clone(),
        Opt::Replay(j) => wires
            .iter()
            .find(|w| {
                w.session == *j && w.step == step && w.from == from && w.to == to && w.var == var
            })
            .map(|w| w.sent.clone())
            .unwrap_or_else(|| honest.clone()),
        Opt::Chosen => match &honest.val {
            Value::Scalar(_) => ctx.fresh_scalar(label, true),
            Value::Point(_) => {
                let z = ctx.fresh_scalar(label, true);
                let (Sym::Scalar(p), Value::Scalar(s)) = (z.sym, z.val) else {
                    unreachable!()
                };
                Dual {
                    sym: Sym::Point(ctx.point_of_scalar(&p)),
                    val: Value::Point(s * RISTRETTO_BASEPOINT_POINT),
                }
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
            (Sym::Point(p), Value::Point(q)) => {
                // Add the generator the value is expressed over, so `R + H` stays
                // the matching offset for an `H`-commitment. A value mixing
                // generators falls back to the basepoint, as before.
                let (g, at) = ctx.offset_generator(p);
                Dual {
                    sym: Sym::Point(p.add(&Poly::atom(g))),
                    val: Value::Point(q + at),
                }
            }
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
            Value::Scalar(_) => Dual {
                sym: Sym::Scalar(Poly::default()),
                val: Value::Scalar(Scalar::ZERO),
            },
            Value::Point(_) => Dual {
                sym: Sym::Point(Poly::default()),
                val: Value::Point(RistrettoPoint::identity()),
            },
            Value::Bytes(_) => ctx.fresh_bytes(label, true, Vec::new()),
            _ => honest.clone(),
        },
        // Derivations are rebuilt by `resolve_deriv` in `simulate`; reaching
        // here would mean a silent fallback to the honest value.
        Opt::Derived(_) => unreachable!("derived deliveries are resolved in simulate"),
    }
}

// ---------------------------------------------------------------------------
// Derivation-based attacker
//
// The menu above offers an honest value, a replay, a fresh value, a +1 offset
// or an identity. This stage instead solves the verifier's acceptance condition
// for the delivered values.
//
// The syntactic whitelist below only decides whether the solver is applicable:
//
//   * every scalar or point message in one session may be replaced by any
//     element of the span of what the attacker has seen when it sends that
//     message — scalars: linear combinations of seen scalars, `1` and pairwise
//     products; points: group combinations of `G`, seen points, seen scalars
//     times `G` and seen scalars times seen points;
//   * the verifier's acceptance condition is a conjunction of equalities that is
//     linear in those delivered values — no product of two delivered values, no
//     hash or inverse of one, no step-level assert on the way;
//   * messages in other sessions, `Bytes` messages and anything the span budget
//     cuts off are outside it.
//
// The search is a best-effort ATTACK FINDER, never evidence of absence: a
// `Found` outcome carries a derivation replayed against the concrete
// Ristretto255 values and confirmed on the target session. When nothing is
// found the menu's verdict stands (apart from a per-goal product-cap
// downgrade); the search never contributes to a `HOLDS` and its bounds
// phrase is explicitly `plus a best-effort (non-exhaustive) derivation search
// for linear acceptance conditions`.
// ---------------------------------------------------------------------------

/// Where a term of a derivation comes from: a value that exists in any run of
/// the same protocol at the same point.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ItemPath {
    /// The value `session`'s wire at global slot `slot` sent on the wire.
    Wire { slot: usize },
    /// A role-level `public` binding.
    Public { role: String, var: String },
}

#[derive(Clone, Debug)]
enum DAtom {
    /// The constants 1 and G.
    One,
    Gen,
    /// The value of the message being rewritten, before the attacker touched it.
    Base,
    Item(ItemPath),
    /// Product of two seen values (scalar × scalar, or scalar × point).
    Mul(Box<DAtom>, Box<DAtom>),
    /// A literal scalar (used by the soundness forger for hash payloads).
    Const(Scalar),
    /// `hash_scalar(tag, args...)` recomputed concretely when the delivery is
    /// resolved. Only the soundness forger builds this, so it never enters the
    /// agreement derivation search.
    HashScalar {
        tag: String,
        args: Vec<DAtom>,
    },
}

impl DAtom {
    fn name(&self, names: &[(ItemPath, String)], base: &str, gen_name: &str) -> String {
        match self {
            DAtom::One => "1".into(),
            DAtom::Gen => gen_name.to_string(),
            DAtom::Base => base.to_string(),
            DAtom::Item(p) => lookup_name(names, p),
            DAtom::Mul(a, b) => {
                let inner = format!(
                    "{}*{}",
                    a.name(names, base, gen_name),
                    b.name(names, base, gen_name)
                );
                if matches!(**a, DAtom::Mul(..)) || matches!(**b, DAtom::Mul(..)) {
                    format!("({inner})")
                } else {
                    inner
                }
            }
            DAtom::Const(s) => scalar_literal(s),
            DAtom::HashScalar { tag, .. } => format!("hash_scalar({tag}, ..)"),
        }
    }
}

fn lookup_name(names: &[(ItemPath, String)], path: &ItemPath) -> String {
    names
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, n)| n.clone())
        .unwrap_or_else(|| "?".into())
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
    /// The derivation rendered as `R' = R + 1*G`.
    text: String,
}

impl Deriv {
    fn describe(&self) -> String {
        self.text.clone()
    }
}

fn positive_small_int(s: &Scalar) -> Option<u128> {
    let b = s.as_bytes();
    if b[16..].iter().any(|x| *x != 0) {
        return None;
    }
    let mut mag: u128 = 0;
    for i in (0..16).rev() {
        mag = (mag << 8) | u128::from(b[i]);
    }
    Some(mag)
}

/// The scalar as a signed integer when it is exactly one that fits in i128.
/// Field elements are residues; anything larger falls back to an exact decimal
/// rendering rather than being approximated.
fn scalar_small_int(s: &Scalar) -> Option<i128> {
    if *s == Scalar::ZERO {
        return Some(0);
    }
    if let Some(mag) = positive_small_int(s)
        && mag <= i128::MAX as u128
    {
        return Some(mag as i128);
    }
    let neg = -*s;
    if let Some(mag) = positive_small_int(&neg)
        && mag <= i128::MAX as u128
    {
        return Some(-(mag as i128));
    }
    None
}

/// Write a coefficient as an exact rational `p/q` when it is one with a
/// denominator up to 1024; otherwise the caller renders the exact decimal
/// field element. Never lossy.
fn ratio_coef(c: &Scalar) -> Option<(i128, i128)> {
    if *c == Scalar::ZERO {
        return Some((0, 1));
    }
    for q in 1..=1024u64 {
        if let Some(p) = scalar_small_int(&(*c * Scalar::from(q)))
            && p != 0
        {
            return Some((p, q as i128));
        }
    }
    None
}

/// Canonical decimal integer of a scalar (its residue in 0..p), exact for any
/// size. Used when no small rational representation exists, so a receipt never
/// loses a coefficient.
fn scalar_decimal(c: &Scalar) -> String {
    let mut bytes = *c.as_bytes();
    let mut digits: Vec<u8> = Vec::new();
    loop {
        if bytes.iter().all(|b| *b == 0) {
            break;
        }
        let mut rem: u16 = 0;
        for b in bytes.iter_mut().rev() {
            let cur = (rem << 8) | u16::from(*b);
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_else(|_| "0".into())
}

/// Exact scalar literal, used when no small rational representation exists.
fn scalar_literal(c: &Scalar) -> String {
    match ratio_coef(c) {
        Some((p, 1)) => p.to_string(),
        Some((p, q)) => format!("{p}/{q}"),
        None => scalar_decimal(c),
    }
}

/// `R' = R + 1*G`, `s' = s + 1`, ... — the attacker's receipt. Every
/// coefficient is exact: small rationals print as `p/q`, everything else as
/// the exact decimal field element.
fn render_deriv(
    var: &str,
    terms: &[DerivTerm],
    names: &[(ItemPath, String)],
    gen_name: &str,
) -> String {
    let mut out = String::new();
    for (i, t) in terms.iter().enumerate() {
        let base = t.atom.name(names, var, gen_name);
        let (sign, body) = match ratio_coef(&t.coef) {
            Some((p, q)) => {
                let a = p.unsigned_abs();
                let body = if p == 0 {
                    "0".to_string()
                } else {
                    match &t.atom {
                        DAtom::One if q == 1 => a.to_string(),
                        DAtom::One => format!("{a}/{q}"),
                        _ if a == 1 && q == 1 => base.clone(),
                        _ if a == 1 => format!("{base}/{q}"),
                        _ if q == 1 => format!("{a}*{base}"),
                        _ => format!("{a}*{base}/{q}"),
                    }
                };
                (if p < 0 { "-" } else { "+" }, body)
            }
            None => {
                let lit = scalar_literal(&t.coef);
                let body = match &t.atom {
                    DAtom::One => lit,
                    _ => format!("{lit}*{base}"),
                };
                ("+", body)
            }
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

fn resolve_path(path: &ItemPath, wires: &[Wire], longterm: &BTreeMap<String, Env>) -> Option<Dual> {
    match path {
        ItemPath::Wire { slot } => wires
            .iter()
            .find(|w| w.slot_index == *slot)
            .map(|w| w.sent.clone()),
        ItemPath::Public { role, var } => longterm.get(role).and_then(|e| e.get(var)).cloned(),
    }
}

fn scale_dual(d: &Dual, coef: &Scalar) -> Option<Dual> {
    match (&d.sym, &d.val) {
        (Sym::Scalar(p), Value::Scalar(s)) => Some(Dual {
            sym: Sym::Scalar(p.scale(coef)),
            val: Value::Scalar(coef * s),
        }),
        (Sym::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(p.scale(coef)),
            val: Value::Point(coef * q),
        }),
        _ => None,
    }
}

fn add_duals(a: &Dual, b: &Dual) -> Option<Dual> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.add(y)),
            val: Value::Scalar(p + q),
        }),
        (Sym::Point(x), Sym::Point(y), Value::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.add(y)),
            val: Value::Point(p + q),
        }),
        _ => None,
    }
}

fn mul_duals(a: &Dual, b: &Dual) -> Option<Dual> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.mul(y)),
            val: Value::Scalar(p * q),
        }),
        (Sym::Scalar(x), Sym::Point(y), Value::Scalar(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*p * q),
        }),
        (Sym::Point(x), Sym::Scalar(y), Value::Point(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*q * p),
        }),
        _ => None,
    }
}

fn atom_dual(
    atom: &DAtom,
    base: &Dual,
    cur_slot: usize,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    gen0: Option<usize>,
) -> Option<Dual> {
    match atom {
        DAtom::One => Some(Dual {
            sym: Sym::Scalar(Poly::constant(Scalar::ONE)),
            val: Value::Scalar(Scalar::ONE),
        }),
        DAtom::Gen => Some(Dual {
            sym: Sym::Point(match gen0 {
                Some(g) => Poly::atom(g),
                None => Poly::constant(Scalar::ONE),
            }),
            val: Value::Point(RISTRETTO_BASEPOINT_POINT),
        }),
        DAtom::Base => Some(base.clone()),
        DAtom::Item(ItemPath::Wire { slot }) if *slot == cur_slot => Some(base.clone()),
        DAtom::Item(p) => resolve_path(p, wires, longterm),
        DAtom::Mul(a, b) => {
            let x = atom_dual(a, base, cur_slot, wires, longterm, gen0)?;
            let y = atom_dual(b, base, cur_slot, wires, longterm, gen0)?;
            mul_duals(&x, &y)
        }
        DAtom::Const(s) => Some(Dual {
            sym: Sym::Scalar(Poly::constant(*s)),
            val: Value::Scalar(*s),
        }),
        DAtom::HashScalar { tag, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(atom_dual(a, base, cur_slot, wires, longterm, gen0)?.val);
            }
            match hash_values(true, tag, &vals) {
                Value::Scalar(s) => Some(Dual {
                    sym: Sym::Scalar(Poly::constant(s)),
                    val: Value::Scalar(s),
                }),
                _ => None,
            }
        }
    }
}

/// Rebuild a derived delivery from the values a run has produced so far. A
/// failure here is a bug in the search, never a quiet fallback: the caller turns
/// it into an error.
fn resolve_deriv(
    d: &Deriv,
    base: &Dual,
    cur_slot: usize,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    gen0: Option<usize>,
) -> Option<Dual> {
    let mut acc: Option<Dual> = None;
    for t in &d.terms {
        let scaled = scale_dual(
            &atom_dual(&t.atom, base, cur_slot, wires, longterm, gen0)?,
            &t.coef,
        )?;
        acc = Some(match acc {
            None => scaled,
            Some(a) => add_duals(&a, &scaled)?,
        });
    }
    let acc = acc?;
    let typed = matches!(
        (&acc.sym, d.point),
        (Sym::Scalar(_), false) | (Sym::Point(_), true)
    );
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

const MAX_DERIV_BASIS: usize = 128;
const MAX_DERIV_VARS: usize = 512;
const MAX_DERIV_ROWS: usize = 4096;
const MAX_DERIV_REPLAYS: usize = 8;
const MAX_DERIV_ELIM_OPS: usize = 50_000_000;
const MAX_DERIV_WIRES: usize = 4096;

/// How far the best-effort derivation attack finder got for one goal.
#[derive(Clone, Debug)]
enum DerivState {
    NotRun,
    /// The syntactic whitelist refused the protocol, with the reason. The
    /// search did not run; this is an applicability note, never a HOLDS claim.
    NotApplicable(String),
    Found,
    /// The search ran over its candidate span and found no confirmed attack.
    /// Not evidence that none exists.
    Tried,
    /// A search budget stopped the best-effort solver early; recorded as a
    /// note, leaving the menu verdict unchanged.
    BudgetCut(String),
    /// The solver stopped for a non-budget reason (for example a message that
    /// would need bilinear scaling); recorded as a note only.
    Stopped(String),
}

/// What the best-effort derivation search found for one goal.
#[derive(Clone, Debug)]
enum DerivOutcome {
    /// A concretely replayed and confirmed attack on the target session.
    Found(Vec<(usize, Opt)>, Vec<String>),
    /// The candidate space was tried and nothing was confirmed. This is never
    /// treated as proof that no attack exists.
    NoAttack,
    /// A budget cut the attacker's span, the system, or the replay list.
    BudgetCut(String),
    /// The search could not model something; note only, never a HOLDS claim.
    Stopped(String),
}

fn no_attack_outcome(restricted: Option<(String, bool)>) -> DerivOutcome {
    match restricted {
        Some((why, true)) => DerivOutcome::BudgetCut(why),
        Some((why, false)) => DerivOutcome::Stopped(why),
        None => DerivOutcome::NoAttack,
    }
}

/// Field coefficients come out of elimination arbitrarily; rescale a solution so
/// that the derivation reads in small integers where it can.
fn prettify(sol: &[Scalar]) -> Vec<Scalar> {
    let Some(first) = sol.iter().find(|x| **x != Scalar::ZERO) else {
        return sol.to_vec();
    };
    let mut best = sol.to_vec();
    let mut best_score = solution_score(&best);
    for k in [1u64, 2, 3, 4, 6, 8] {
        let lambda = Scalar::from(k) * first.invert();
        let scaled: Vec<Scalar> = sol.iter().map(|x| *x * lambda).collect();
        let score = solution_score(&scaled);
        if score > best_score {
            best = scaled;
            best_score = score;
        }
    }
    best
}

fn solution_score(sol: &[Scalar]) -> usize {
    let mut score = 0usize;
    for x in sol {
        if *x == Scalar::ZERO {
            continue;
        }
        if let Some((p, q)) = ratio_coef(x) {
            let mag = p.unsigned_abs().max(q as u128).max(1);
            let bits = 128usize.saturating_sub(mag.leading_zeros() as usize);
            score = score.saturating_add(1000usize.saturating_sub(bits.min(1000)));
        }
    }
    score
}

fn collect_literals(e: &Expr, out: &mut BTreeSet<u64>) {
    match &e.kind {
        ExprKind::Int(n) => {
            out.insert(*n);
        }
        ExprKind::Unary { expr, .. } => collect_literals(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_literals(left, out);
            collect_literals(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_literals(a, out);
            }
        }
        _ => {}
    }
}

fn protocol_literals(proto: &Protocol) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                collect_literals(&b.value, &mut out);
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) => {
                    for s in &rb.stmts {
                        match s {
                            LocalStmt::Binding(b) => collect_literals(&b.value, &mut out),
                            LocalStmt::Assert(a) => collect_literals(&a.expr, &mut out),
                        }
                    }
                }
                StepItem::Send(_) => {}
            }
        }
    }
    for v in &proto.verifies {
        for a in &v.asserts {
            collect_literals(&a.expr, &mut out);
        }
    }
    out
}

/// Constants tried as attacker deliveries for secrecy: small integers, a few
/// reciprocals, and integer literals the protocol mentions (up to a fixed cap).
fn secrecy_constants(proto: &Protocol) -> Vec<Scalar> {
    let mut out: Vec<Scalar> = Vec::new();
    let mut push = |s: Scalar| {
        if out.len() < 64 && !out.contains(&s) {
            out.push(s);
        }
    };
    for i in 0..=8u64 {
        push(Scalar::from(i));
        if i > 0 {
            push(-Scalar::from(i));
        }
    }
    for (p, q) in [(1u64, 2u64), (1, 3), (2, 3), (1, 4), (3, 4), (1, 5), (1, 8)] {
        let v = Scalar::from(p) * Scalar::from(q).invert();
        push(v);
        push(-v);
    }
    for n in protocol_literals(proto).into_iter().take(16) {
        push(Scalar::from(n));
        push(-Scalar::from(n));
    }
    out
}

fn constant_deriv(var: &str, point: bool, c: Scalar, gen_name: &str) -> Deriv {
    let atom = if point { DAtom::Gen } else { DAtom::One };
    let terms = vec![DerivTerm { atom, coef: c }];
    let text = render_deriv(var, &terms, &[], gen_name);
    Deriv { point, terms, text }
}

fn product_bounds() -> String {
    format!(
        "{MAX_PRODUCT_SINGLES} observed scalar rows, {MAX_PRODUCT_TERMS} product terms, {MAX_KNOW_CELLS} matrix cells, {MAX_ATTACK_WORK} work units per attack call shared across active goals"
    )
}

/// Strip the anchor generator from a polynomial, turning a point into the scalar
/// polynomial that names it relative to that generator. Returns `None` when the
/// polynomial is not uniformly one generator deep (an identity point or a value
/// mixing generators), where the linear attacker model does not apply.
fn strip_gen0(p: &Poly, gen0: Option<usize>) -> Option<Poly> {
    let Some(g) = gen0 else {
        return Some(p.clone());
    };
    let hits =
        p.0.keys()
            .filter(|m| m.0.iter().any(|(a, _)| *a == g))
            .count();
    if hits == 0 {
        return Some(p.clone());
    }
    if hits != p.0.len() {
        return None;
    }
    let mut out = Poly::default();
    for (m, c) in &p.0 {
        let mut rest = Vec::with_capacity(m.0.len());
        for (a, e) in &m.0 {
            if *a == g {
                if *e != 1 {
                    return None;
                }
            } else {
                rest.push((*a, *e));
            }
        }
        out.add_term(Mono(rest), *c);
    }
    Some(out)
}

fn poly_has(p: &Poly, atoms: &BTreeSet<usize>) -> bool {
    p.0.keys()
        .any(|m| m.0.iter().any(|(a, _)| atoms.contains(a)))
}

/// Replace the given atoms by polynomials, expanding monomials. Substitutions are
/// applied in delivery order, so one pass is enough.
const MAX_POLY_PAIRS: usize = 200_000;
const MAX_SUBST_TERMS: usize = MAX_DERIV_ROWS;

fn poly_mul_bounded(a: &Poly, b: &Poly) -> Option<Poly> {
    if a.0.is_empty() || b.0.is_empty() {
        return Some(Poly::default());
    }
    if a.0.len() > MAX_SUBST_TERMS || b.0.len() > MAX_SUBST_TERMS {
        return None;
    }
    if a.0.len().saturating_mul(b.0.len()) > MAX_POLY_PAIRS {
        return None;
    }
    let r = a.mul(b);
    (r.0.len() <= MAX_SUBST_TERMS).then_some(r)
}

/// Replace the given atoms by polynomials, expanding monomials. Substitutions are
/// applied in delivery order, so one pass is enough. Returns `None` if the
/// expansion exceeds the term budget.
fn subst_poly(p: &Poly, map: &HashMap<usize, Poly>) -> Option<Poly> {
    if map.is_empty() {
        return Some(p.clone());
    }
    let mut out = Poly::default();
    for (m, c) in &p.0 {
        let mut acc = Poly::constant(*c);
        for (a, e) in &m.0 {
            for _ in 0..*e {
                let f = match map.get(a) {
                    Some(q) => q.clone(),
                    None => Poly::atom(*a),
                };
                acc = poly_mul_bounded(&acc, &f)?;
            }
        }
        out = out.add(&acc);
        if out.0.len() > MAX_SUBST_TERMS {
            return None;
        }
    }
    Some(out)
}

fn marker_linear_poly(p: &Poly, markers: &BTreeSet<usize>) -> bool {
    for m in p.0.keys() {
        let mut count = 0u32;
        for (a, e) in &m.0 {
            if markers.contains(a) {
                count = count.saturating_add(*e);
            }
        }
        if count > 1 {
            return false;
        }
    }
    true
}

/// Every atom the given polynomials depend on, including atoms reached through
/// the inputs of hashes and inverses.
fn atom_closure(atoms: &[Atom], roots: Vec<usize>) -> BTreeSet<usize> {
    let mut seen: BTreeSet<usize> = BTreeSet::new();
    let mut todo = roots;
    while let Some(a) = todo.pop() {
        if !seen.insert(a) || a >= atoms.len() {
            continue;
        }
        if let Some(deps) = &atoms[a].deps {
            for d in deps {
                match d {
                    Sym::Scalar(p) | Sym::Point(p) => {
                        todo.extend(p.0.keys().flat_map(|m| m.0.iter().map(|(i, _)| *i)));
                    }
                    Sym::Bytes(id) => todo.push(*id),
                    _ => {}
                }
            }
        }
    }
    seen
}

/// The span available to one delivered value, subject to the product and size
/// budgets. Returns the basis, whether some known item was skipped because it
/// depends on a delivered value, whether a budget cut the span, and whether it
/// exceeded the size the solver can carry.
fn build_basis(
    items: &[SolverItem],
    limit: usize,
    point: bool,
    base_poly: Option<Poly>,
    free_atoms: &BTreeSet<usize>,
    budget: &WorkBudget,
    _gen0: Option<usize>,
) -> (Vec<Bench>, bool, bool, bool) {
    // The search runs in the stripped ring where the anchor generator is `1`.
    let gen0_poly = Poly::constant(Scalar::ONE);
    let mut total_items = 0usize;
    let mut usable: Vec<usize> = Vec::new();
    for (i, it) in items.iter().enumerate() {
        if it.avail <= limit {
            total_items = total_items.saturating_add(1);
            if !poly_has(&it.poly, free_atoms) {
                usable.push(i);
            }
        }
    }
    if !budget.charge(usable.len()) {
        return (Vec::new(), usable.len() != total_items, true, false);
    }
    let dependency_cut = usable.len() != total_items;
    let scalars: Vec<usize> = usable
        .iter()
        .copied()
        .filter(|i| !items[*i].is_point)
        .collect();
    let points: Vec<usize> = usable
        .iter()
        .copied()
        .filter(|i| items[*i].is_point)
        .collect();
    let pair_count = scalars
        .len()
        .saturating_mul(scalars.len().saturating_add(1))
        / 2;

    let mut b: Vec<Bench> = Vec::new();
    let mut product_cost = 0usize;

    if scalars.len() > MAX_DERIV_BASIS
        || points.len() > MAX_DERIV_BASIS
        || pair_count > MAX_DERIV_BASIS
    {
        return (b, dependency_cut, true, true);
    }

    if point {
        if 1usize
            .saturating_add(points.len())
            .saturating_add(scalars.len().saturating_mul(points.len()))
            .saturating_add(scalars.len())
            .saturating_add(pair_count.saturating_mul(points.len().saturating_add(1)))
            > MAX_DERIV_BASIS
        {
            return (b, dependency_cut, true, true);
        }
        b.push(Bench {
            atom: DAtom::Gen,
            poly: gen0_poly,
        });
        for &p in &points {
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(items[p].poly.0.len().max(1)) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Item(items[p].path.clone()),
                poly: items[p].poly.clone(),
            });
        }
        for &s in &scalars {
            for &p in &points {
                let cost = items[s]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[p].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(poly) = poly_mul_bounded(&items[s].poly, &items[p].poly) else {
                    return (b, dependency_cut, true, true);
                };
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(poly.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Item(items[s].path.clone())),
                        Box::new(DAtom::Item(items[p].path.clone())),
                    ),
                    poly,
                });
            }
            let cost = items[s].poly.0.len().max(1);
            product_cost = product_cost.saturating_add(cost);
            if product_cost > MAX_PRODUCT_TERMS {
                return (b, dependency_cut, true, false);
            }
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(cost) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Mul(
                    Box::new(DAtom::Item(items[s].path.clone())),
                    Box::new(DAtom::Gen),
                ),
                poly: items[s].poly.clone(),
            });
        }
        for x in 0..scalars.len() {
            for y in x..scalars.len() {
                let (ix, iy) = (scalars[x], scalars[y]);
                let cost = items[ix]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[iy].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(prod) = poly_mul_bounded(&items[ix].poly, &items[iy].poly) else {
                    return (b, dependency_cut, true, true);
                };
                for &p in &points {
                    let triple_cost = prod
                        .0
                        .len()
                        .max(1)
                        .saturating_mul(items[p].poly.0.len().max(1));
                    if !budget.charge(triple_cost) {
                        return (b, dependency_cut, true, false);
                    }
                    let Some(poly) = poly_mul_bounded(&prod, &items[p].poly) else {
                        return (b, dependency_cut, true, true);
                    };
                    if b.len() >= MAX_DERIV_BASIS {
                        return (b, dependency_cut, true, true);
                    }
                    if !budget.charge(poly.0.len().max(1)) {
                        return (b, dependency_cut, true, false);
                    }
                    b.push(Bench {
                        atom: DAtom::Mul(
                            Box::new(DAtom::Mul(
                                Box::new(DAtom::Item(items[ix].path.clone())),
                                Box::new(DAtom::Item(items[iy].path.clone())),
                            )),
                            Box::new(DAtom::Item(items[p].path.clone())),
                        ),
                        poly,
                    });
                }
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(prod.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Mul(
                            Box::new(DAtom::Item(items[ix].path.clone())),
                            Box::new(DAtom::Item(items[iy].path.clone())),
                        )),
                        Box::new(DAtom::Gen),
                    ),
                    poly: prod,
                });
            }
        }
    } else {
        if 1usize
            .saturating_add(scalars.len())
            .saturating_add(pair_count)
            > MAX_DERIV_BASIS
        {
            return (b, dependency_cut, true, true);
        }
        b.push(Bench {
            atom: DAtom::One,
            poly: Poly::constant(Scalar::ONE),
        });
        for &s in &scalars {
            if b.len() >= MAX_DERIV_BASIS {
                return (b, dependency_cut, true, true);
            }
            if !budget.charge(items[s].poly.0.len().max(1)) {
                return (b, dependency_cut, true, false);
            }
            b.push(Bench {
                atom: DAtom::Item(items[s].path.clone()),
                poly: items[s].poly.clone(),
            });
        }
        for x in 0..scalars.len() {
            for y in x..scalars.len() {
                let (ix, iy) = (scalars[x], scalars[y]);
                let cost = items[ix]
                    .poly
                    .0
                    .len()
                    .max(1)
                    .saturating_mul(items[iy].poly.0.len().max(1));
                product_cost = product_cost.saturating_add(cost);
                if product_cost > MAX_PRODUCT_TERMS {
                    return (b, dependency_cut, true, false);
                }
                if !budget.charge(cost) {
                    return (b, dependency_cut, true, false);
                }
                let Some(poly) = poly_mul_bounded(&items[ix].poly, &items[iy].poly) else {
                    return (b, dependency_cut, true, true);
                };
                if b.len() >= MAX_DERIV_BASIS {
                    return (b, dependency_cut, true, true);
                }
                if !budget.charge(poly.0.len().max(1)) {
                    return (b, dependency_cut, true, false);
                }
                b.push(Bench {
                    atom: DAtom::Mul(
                        Box::new(DAtom::Item(items[ix].path.clone())),
                        Box::new(DAtom::Item(items[iy].path.clone())),
                    ),
                    poly,
                });
            }
        }
    }
    if let Some(h) = base_poly {
        if b.len() >= MAX_DERIV_BASIS {
            return (b, dependency_cut, true, true);
        }
        if !budget.charge(h.0.len().max(1)) {
            return (b, dependency_cut, true, false);
        }
        b.push(Bench {
            atom: DAtom::Base,
            poly: h,
        });
    }
    (b, dependency_cut, product_cost > MAX_PRODUCT_TERMS, false)
}

/// Whitelist pass for expression constructs, independent of degree.
fn check_construct(e: &Expr) -> Result<(), String> {
    match &e.kind {
        ExprKind::Int(_) | ExprKind::Ident(_) => Ok(()),
        ExprKind::Qualified { .. } => Err("a qualified reference appears".into()),
        ExprKind::String(_) => Err("a Str value appears".into()),
        ExprKind::Bool(_) => Err("a Bool value appears".into()),
        ExprKind::Unary { expr, .. } => check_construct(expr),
        ExprKind::Binary { op, left, right } => {
            if matches!(op, BinaryOp::Eq | BinaryOp::Neq) {
                return Err("a comparison (Bool) appears".into());
            }
            check_construct(left)?;
            check_construct(right)
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => {
                if args.len() != 1 {
                    return Err("random expects one type argument".into());
                }
                match &args[0].kind {
                    ExprKind::Ident(t) if t == "Scalar" => Ok(()),
                    ExprKind::Ident(t) if t == "Bytes" => Err("a Bytes value appears".into()),
                    _ => Err("unsupported random argument".into()),
                }
            }
            "hash" => Err("hash appears in a protocol expression".into()),
            "hash_scalar" => Err("hash_scalar appears in a protocol expression".into()),
            "inv" => Err("inv appears in a protocol expression".into()),
            other => Err(format!("unsupported function `{other}` appears")),
        },
    }
}

/// Conservative syntactic degree: identifiers unknown to the map count as
/// degree 1, generators and literals as 0. Anything unsupported is clamped to 3
/// so it is caught by the whitelist check, not by this pass.
fn expr_degree_raw(e: &Expr, gens: &BTreeSet<String>, degs: &BTreeMap<String, u32>) -> u32 {
    match &e.kind {
        ExprKind::Int(_) => 0,
        ExprKind::Ident(n) => {
            if let Some(d) = degs.get(n) {
                (*d).min(3)
            } else if gens.contains(n) {
                0
            } else {
                1
            }
        }
        ExprKind::Unary { expr, .. } => expr_degree_raw(expr, gens, degs),
        ExprKind::Binary { op, left, right } => {
            let dl = expr_degree_raw(left, gens, degs);
            let dr = expr_degree_raw(right, gens, degs);
            match op {
                BinaryOp::Add | BinaryOp::Sub => dl.max(dr),
                BinaryOp::Mul => dl.saturating_add(dr).min(3),
                BinaryOp::Eq | BinaryOp::Neq => 3,
            }
        }
        ExprKind::Call { callee, args }
            if callee.name == "random"
                && args.len() == 1
                && matches!(&args[0].kind, ExprKind::Ident(t) if t == "Scalar") =>
        {
            1
        }
        _ => 3,
    }
}

fn check_expr(
    e: &Expr,
    gens: &BTreeSet<String>,
    degs: &BTreeMap<String, u32>,
) -> Result<u32, String> {
    match &e.kind {
        ExprKind::Int(_) => Ok(0),
        ExprKind::Ident(n) => {
            let d = if let Some(d) = degs.get(n) {
                *d
            } else if gens.contains(n) {
                0
            } else {
                1
            };
            if d > 2 {
                Err("a term has degree above 2".into())
            } else {
                Ok(d)
            }
        }
        ExprKind::Qualified { .. } => Err("a qualified reference appears".into()),
        ExprKind::String(_) => Err("a Str value appears".into()),
        ExprKind::Bool(_) => Err("a Bool value appears".into()),
        ExprKind::Unary { expr, .. } => check_expr(expr, gens, degs),
        ExprKind::Binary { op, left, right } => {
            let dl = check_expr(left, gens, degs)?;
            let dr = check_expr(right, gens, degs)?;
            match op {
                BinaryOp::Add | BinaryOp::Sub => {
                    let d = dl.max(dr);
                    if d > 2 {
                        Err("a term has degree above 2".into())
                    } else {
                        Ok(d)
                    }
                }
                BinaryOp::Mul => {
                    let d = dl.saturating_add(dr);
                    if d > 2 {
                        Err("a term has degree above 2".into())
                    } else {
                        Ok(d)
                    }
                }
                BinaryOp::Eq | BinaryOp::Neq => Err("a comparison (Bool) appears".into()),
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => {
                if args.len() != 1 {
                    return Err("random expects one type argument".into());
                }
                match &args[0].kind {
                    ExprKind::Ident(t) if t == "Scalar" => Ok(1),
                    ExprKind::Ident(t) if t == "Bytes" => Err("a Bytes value appears".into()),
                    _ => Err("unsupported random argument".into()),
                }
            }
            "hash" => Err("hash appears in a protocol expression".into()),
            "hash_scalar" => Err("hash_scalar appears in a protocol expression".into()),
            "inv" => Err("inv appears in a protocol expression".into()),
            other => Err(format!("unsupported function `{other}` appears")),
        },
    }
}

/// Default-deny syntactic whitelist for the derivation search.
///
/// The search is only allowed to run when the entire protocol lies in this
/// fragment:
///   * one declared group (multiple generators are refused: the symbolic model
///     has a single basepoint and cannot distinguish them);
///   * a single verifier role, no global `verify`, every verify assert an
///     equality `l == r`;
///   * every expression in roles, steps and verify is built from `+ - *`,
///     constants, variables, `G` and `random(Scalar)`, with polynomial degree at
///     most 2; no `hash`, `hash_scalar`, `inv`, `Str`, `Bool`, `Bytes`, or
///     comparison anywhere;
///   * no step-level assert, no step-level `public` binding;
///   * no `passive`, `corrupt` or `leak` in the threat model.
fn in_fragment(proto: &Protocol, verifier: &str) -> Result<(), String> {
    if let Some(t) = &proto.threat {
        if t.passive {
            return Err("the network is passive".into());
        }
        if !t.corrupt.is_empty() {
            return Err("the threat model corrupts a role".into());
        }
        if !t.leaks.is_empty() {
            return Err("the threat model leaks a value".into());
        }
    }
    let gens: BTreeSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .collect();
    let mut saw_verifier = false;
    for v in &proto.verifies {
        match &v.role {
            None => return Err("a global verify block is present".into()),
            Some(r) => {
                if r.name != verifier {
                    return Err(format!("another role `{}` has a verify block", r.name));
                }
                saw_verifier = true;
            }
        }
        for a in &v.asserts {
            let ExprKind::Binary {
                op: BinaryOp::Eq, ..
            } = &a.expr.kind
            else {
                return Err("a verify assert is not an equality".into());
            };
        }
    }
    if !saw_verifier {
        return Err("the verifier has no verify block".into());
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    match s {
                        LocalStmt::Assert(_) => return Err("a role asserts inside a step".into()),
                        LocalStmt::Binding(b) if b.kind == BindingKind::Public => {
                            return Err("a step-level public binding is present".into());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Generator names are resolved by identity: a binding named like a group
    // generator would shadow it during concrete evaluation but not in the
    // syntactic degree pass, so the whole protocol is out of fragment.
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && gens.contains(&b.name.name)
            {
                return Err(format!(
                    "a binding named `{}` in role `{}` shadows the generator",
                    b.name.name, r.name.name
                ));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && gens.contains(&b.name.name)
                    {
                        return Err(format!(
                            "a binding named `{}` in step `{}` shadows the generator",
                            b.name.name, st.name.name
                        ));
                    }
                }
            }
        }
    }
    if !derived_terms_allowed(proto) {
        return Err(format!(
            "the protocol declares multiple generators ({}); they are not distinguished by the single-basepoint symbolic model",
            proto.groups.len()
        ));
    }

    // Constructs first, so the reason names the offending construct rather
    // than a knock-on degree effect.
    for v in &proto.verifies {
        for a in &v.asserts {
            if let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &a.expr.kind
            {
                check_construct(left).map_err(|e| format!("in verify: {e}"))?;
                check_construct(right).map_err(|e| format!("in verify: {e}"))?;
            }
        }
    }
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                check_construct(&b.value).map_err(|e| format!("in role `{}`: {e}", r.name.name))?;
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        check_construct(&b.value)
                            .map_err(|e| format!("in step `{}`: {e}", st.name.name))?;
                    }
                }
            }
        }
    }

    // Propagate a conservative degree for every bound variable across roles and
    // steps (globally, and taking the maximum when a name is reused), so that
    // chains of squarings like a2 = a1 * a1 cannot hide unbounded degree behind
    // an identifier.
    let mut bindings: Vec<(String, &Expr)> = Vec::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                bindings.push((b.name.name.clone(), &b.value));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        bindings.push((b.name.name.clone(), &b.value));
                    }
                }
            }
        }
    }
    let mut degs: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..=bindings.len() {
        let mut changed = false;
        for (name, expr) in &bindings {
            let d = expr_degree_raw(expr, &gens, &degs);
            let entry = degs.entry(name.clone()).or_insert(0);
            if d > *entry {
                *entry = d;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for v in &proto.verifies {
        for a in &v.asserts {
            let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &a.expr.kind
            else {
                return Err("a verify assert is not an equality".into());
            };
            check_expr(left, &gens, &degs).map_err(|e| format!("in verify: {e}"))?;
            check_expr(right, &gens, &degs).map_err(|e| format!("in verify: {e}"))?;
        }
    }
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                check_expr(&b.value, &gens, &degs)
                    .map_err(|e| format!("in role `{}`: {e}", r.name.name))?;
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        check_expr(&b.value, &gens, &degs)
                            .map_err(|e| format!("in step `{}`: {e}", st.name.name))?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Solve the verifier's acceptance condition for one session.
///
/// Each delivered value is written as the honest message plus a perturbation
/// drawn from the span of what the attacker has seen. Later messages are
/// substituted in delivery order so that a message computed from an earlier
/// delivered value stays a value of the perturbations, not of the unknowns.
#[allow(clippy::too_many_arguments)]
fn derive_for_session<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    sessions: usize,
    spec: &KnowledgeSpec<'_>,
    verifier: &str,
    peer: &str,
    on: &[String],
    injective: bool,
    target: usize,
    budget: WorkBudget,
) -> DerivOutcome {
    if budget.exhausted() {
        return DerivOutcome::BudgetCut("the goal's work budget was exhausted".into());
    }
    if !derived_terms_allowed(proto) {
        return DerivOutcome::Stopped(
            "derived terms are disabled for protocols with multiple generators".into(),
        );
    }
    let plan = MarkerPlan {
        session: target,
        role: verifier.to_string(),
    };
    let honest_config: Vec<Opt> = (0..sessions * send_slots(proto).len())
        .map(|_| Opt::Honest)
        .collect();
    let probe = match simulate(proto, rng, sessions, &honest_config, None, Some(&plan)) {
        Ok(r) => r,
        Err(_) => return DerivOutcome::Stopped("the session could not be replayed".into()),
    };
    let probe_gen0 = probe.ctx.gen0;
    let Some(trace) = probe.solve.as_ref() else {
        return DerivOutcome::Stopped("the acceptance condition could not be read".into());
    };
    // The derivation search treats a point as the scalar naming it relative to
    // the anchor generator. Every point polynomial here carries that generator
    // exactly once, so strip it and solve the scalar problem unchanged; a value
    // that mixes generators or is the identity is outside the search.
    let mut stripped_asserts: Vec<Poly> = Vec::with_capacity(trace.asserts.len());
    for p in &trace.asserts {
        match strip_gen0(p, probe_gen0) {
            Some(q) => stripped_asserts.push(q),
            None => {
                return DerivOutcome::Stopped(
                    "an assert compares values over different generators".into(),
                );
            }
        }
    }
    let mut stripped_sent: Vec<Poly> = Vec::with_capacity(trace.slots.len());
    for slot in &trace.slots {
        match strip_gen0(&slot.sent, probe_gen0) {
            Some(q) => stripped_sent.push(q),
            None => {
                return DerivOutcome::Stopped(
                    "a delivered point is not over a single generator".into(),
                );
            }
        }
        if probe.wires.len() > MAX_DERIV_WIRES || stripped_asserts.len() > MAX_DERIV_WIRES {
            return DerivOutcome::BudgetCut(
                "the session has more wires or asserts than the search budget".into(),
            );
        }
        if !trace.algebraic {
            return DerivOutcome::Stopped(
                "an assert in `verify { .. }` is not an equality of scalars or points".into(),
            );
        }
        if stripped_asserts.is_empty() {
            return DerivOutcome::Stopped("the verifier has no `verify` assert to solve".into());
        }
        if trace.slots.is_empty() {
            return DerivOutcome::Stopped("the verifier has no message to rewrite".into());
        }
        if trace.step_asserts {
            return DerivOutcome::Stopped(
                "a role asserts inside a step, so acceptance is not only `verify { .. }`".into(),
            );
        }
    }

    // Values the attacker has from the threat model and from the wire.
    // (reason, is_budget_cut)
    let mut restricted: Option<(String, bool)> = None;
    let set_non_budget = |slot: &mut Option<(String, bool)>, why: &str| {
        if slot.is_none() {
            *slot = Some((why.to_string(), false));
        }
    };
    let set_budget = |slot: &mut Option<(String, bool)>, why: &str| match slot {
        Some((_, true)) => {}
        _ => *slot = Some((why.to_string(), true)),
    };
    let mut items: Vec<SolverItem> = Vec::new();
    for w in &probe.wires {
        let (poly, is_point) = match &w.sent.sym {
            Sym::Scalar(p) => (p.clone(), false),
            Sym::Point(p) => match strip_gen0(p, probe_gen0) {
                Some(q) => (q, true),
                None => continue,
            },
            _ => continue,
        };
        items.push(SolverItem {
            path: ItemPath::Wire { slot: w.slot_index },
            name: format!(
                "{}{}",
                w.var,
                if w.session == target {
                    String::new()
                } else {
                    format!("#{}", w.session)
                }
            ),
            is_point,
            poly,
            avail: w.slot_index,
        });
    }
    for (role, env) in &probe.longterm {
        for (n, d) in env {
            let corrupt = spec.corrupt.contains(role);
            let leaked = spec.leaks.iter().any(|(r, v)| r == role && v == n);
            let public = probe.role_publics.get(role).is_some_and(|s| s.contains(n));
            if !(public || corrupt || leaked || spec.forward) {
                continue;
            }
            let (poly, is_point) = match &d.sym {
                Sym::Scalar(p) => (p.clone(), false),
                Sym::Point(p) => match strip_gen0(p, probe_gen0) {
                    Some(q) => (q, true),
                    None => continue,
                },
                _ => continue,
            };
            items.push(SolverItem {
                path: ItemPath::Public {
                    role: role.clone(),
                    var: n.clone(),
                },
                name: format!("{role}.{n}"),
                is_point,
                poly,
                avail: 0,
            });
        }
    }
    for (role, var) in spec.leaks.iter() {
        let known = probe
            .longterm
            .get(role)
            .is_some_and(|e| e.contains_key(var));
        let in_session = probe
            .envs
            .iter()
            .any(|e| e.get(role).is_some_and(|env| env.contains_key(var)));
        if !known && in_session {
            let why = format!(
                "the leak of `{role}.{var}` is bound inside a session, which the search does not model"
            );
            set_non_budget(&mut restricted, &why);
        }
    }
    if proto
        .threat
        .as_ref()
        .is_some_and(|t| t.leaks.iter().any(|l| l.after_step.is_some()))
    {
        set_non_budget(
            &mut restricted,
            "a leak happens after a named step, which the search does not model in time",
        );
    }
    for (role, env) in &probe.longterm {
        if spec.corrupt.contains(role) {
            let extra = probe.envs.iter().any(|se| {
                se.get(role).is_some_and(|senv| {
                    senv.iter()
                        .any(|(n, d)| env.get(n).map(|e| &e.sym) != Some(&d.sym))
                })
            });
            if extra {
                let why = format!(
                    "the corrupted role `{role}` holds a session-local value, which the search does not model"
                );
                set_non_budget(&mut restricted, &why);
            }
        }
    }
    if proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::RoleBlock(rb) => rb
                .stmts
                .iter()
                .any(|s| matches!(s, LocalStmt::Binding(b) if b.kind == BindingKind::Public)),
            _ => false,
        })
    }) {
        set_non_budget(
            &mut restricted,
            "a step-level `public` binding is not in the attacker's basis",
        );
    }

    // `Bytes` messages cannot be rewritten algebraically. They only matter if the
    // acceptance condition can reach them.
    let assert_atoms: Vec<usize> = trace
        .asserts
        .iter()
        .flat_map(|p| p.0.keys().flat_map(|m| m.0.iter().map(|(a, _)| *a)))
        .collect();
    let closure = atom_closure(&probe.ctx.atoms, assert_atoms);
    if trace.bytes_atoms.iter().any(|a| closure.contains(a)) {
        return DerivOutcome::Stopped("a Bytes message reaches the acceptance condition".into());
    }
    if stripped_asserts
        .iter()
        .any(|p| poly_has(p, &probe.ctx.marker_deps))
        || stripped_sent
            .iter()
            .any(|p| poly_has(p, &probe.ctx.marker_deps))
    {
        return DerivOutcome::Stopped(
            "the acceptance condition hashes or inverts a delivered value".into(),
        );
    }
    if stripped_asserts
        .iter()
        .any(|p| !marker_linear_poly(p, &probe.ctx.markers))
        || stripped_sent
            .iter()
            .any(|p| !marker_linear_poly(p, &probe.ctx.markers))
    {
        return DerivOutcome::Stopped("the protocol multiplies delivered values".into());
    }

    // Substitute each delivered value by the honest message plus a perturbation,
    // in delivery order, so that downstream messages follow along.
    let delta_base = probe.ctx.atoms.len();
    let mut subst: HashMap<usize, Poly> = HashMap::new();
    let mut honest: Vec<Poly> = Vec::new();
    let mut deltas: Vec<usize> = Vec::new();
    for (u, slot) in trace.slots.iter().enumerate() {
        let h = match subst_poly(&stripped_sent[u], &subst) {
            Some(h) => h,
            None => {
                return DerivOutcome::BudgetCut(
                    "expanding delivered values exceeded a budget".into(),
                );
            }
        };
        let d = delta_base + u;
        subst.insert(slot.marker, h.add(&Poly::atom(d)));
        honest.push(h);
        deltas.push(d);
    }
    let free_atoms: BTreeSet<usize> = deltas.iter().copied().collect();
    let mut asserts: Vec<Poly> = Vec::new();
    for p in &stripped_asserts {
        match subst_poly(p, &subst) {
            Some(q) => asserts.push(q),
            None => {
                return DerivOutcome::BudgetCut(
                    "expanding delivered values exceeded a budget".into(),
                );
            }
        }
    }
    for item in items.iter_mut() {
        match subst_poly(&item.poly, &subst) {
            Some(q) => item.poly = q,
            None => {
                return DerivOutcome::BudgetCut(
                    "expanding delivered values exceeded a budget".into(),
                );
            }
        }
    }

    if asserts.iter().any(|p| poly_has(p, &probe.ctx.marker_deps)) {
        return DerivOutcome::Stopped(
            "the acceptance condition hashes or inverts a delivered value".into(),
        );
    }
    for p in &asserts {
        for m in p.0.keys() {
            let ms: Vec<u32> =
                m.0.iter()
                    .filter(|(a, _)| free_atoms.contains(a))
                    .map(|(_, e)| *e)
                    .collect();
            if ms.len() > 1 || ms.first().is_some_and(|e| *e > 1) {
                return DerivOutcome::Stopped(
                    "the acceptance condition multiplies two delivered values".into(),
                );
            }
            if m.0
                .iter()
                .any(|(a, _)| subst.contains_key(a) || probe.ctx.markers.contains(a))
            {
                return DerivOutcome::Stopped(
                    "the acceptance condition hashes or inverts a delivered value".into(),
                );
            }
        }
    }

    // Split every assert into the part that does not involve a delivered value
    // and the coefficient of each one.
    let ucount = deltas.len();
    let mut coef: Vec<Vec<Poly>> = vec![vec![Poly::default(); ucount]; asserts.len()];
    let mut constant: Vec<Poly> = vec![Poly::default(); asserts.len()];
    for (ai, p) in asserts.iter().enumerate() {
        for (m, c) in &p.0 {
            let mut marker = None;
            let mut rest = Vec::new();
            for (a, e) in &m.0 {
                if free_atoms.contains(a) {
                    marker = Some(*a);
                } else {
                    rest.push((*a, *e));
                }
            }
            match marker {
                Some(a) => {
                    let u = deltas.iter().position(|x| *x == a).unwrap_or(0);
                    coef[ai][u].add_term(Mono(rest), *c);
                }
                None => constant[ai].add_term(Mono(m.0.clone()), *c),
            }
        }
    }

    // The span of each unknown. `Base` is the intercepted message itself, which
    // the attacker holds, so it may be scaled — but only when it does not already
    // depend on an earlier delivered value, or the system would go quadratic.
    let mut basis: Vec<Vec<Bench>> = Vec::new();
    for (u, slot) in trace.slots.iter().enumerate() {
        let base_poly = if poly_has(&honest[u], &free_atoms) {
            set_non_budget(
                &mut restricted,
                "a message in this session is computed from an earlier delivered value, so it cannot be scaled freely",
            );
            None
        } else {
            Some(honest[u].clone())
        };
        let (b, dependency_cut, budget_cut, too_big) = build_basis(
            &items,
            slot.slot,
            slot.is_point,
            base_poly,
            &free_atoms,
            &budget,
            probe_gen0,
        );
        if budget.exhausted() {
            return DerivOutcome::BudgetCut(
                "the goal's work budget was exhausted while building the attacker's span".into(),
            );
        }
        if dependency_cut {
            set_non_budget(
                &mut restricted,
                "an attacker-known item depends on an earlier delivered value, so the span is restricted",
            );
        }
        if budget_cut {
            set_budget(
                &mut restricted,
                "the attacker's span for a message was cut by a budget",
            );
        }
        if too_big || b.len() > MAX_DERIV_BASIS {
            return DerivOutcome::BudgetCut(
                "the attacker's span for a message is too large".into(),
            );
        }
        basis.push(b);
    }

    let mut var_ids: Vec<Vec<usize>> = Vec::new();
    let mut nvars = 0usize;
    for b in &basis {
        let mut ids = Vec::with_capacity(b.len());
        for _ in b {
            ids.push(nvars);
            nvars = nvars.saturating_add(1);
        }
        var_ids.push(ids);
    }
    if nvars > MAX_DERIV_VARS {
        return DerivOutcome::BudgetCut("the attacker's span for this session is too large".into());
    }

    let mut mono_ids: HashMap<(usize, Mono), usize> = HashMap::new();
    let mut dim = 0usize;
    for ai in 0..asserts.len() {
        for m in constant[ai].0.keys() {
            if let std::collections::hash_map::Entry::Vacant(e) = mono_ids.entry((ai, m.clone())) {
                e.insert(dim);
                dim = dim.saturating_add(1);
            }
        }
        for u in 0..ucount {
            if coef[ai][u].0.is_empty() {
                continue;
            }
            for b in &basis[u] {
                let Some(prod) = poly_mul_bounded(&b.poly, &coef[ai][u]) else {
                    return DerivOutcome::BudgetCut(
                        "the acceptance condition is too large to solve".into(),
                    );
                };
                for m in prod.0.keys() {
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        mono_ids.entry((ai, m.clone()))
                    {
                        e.insert(dim);
                        dim = dim.saturating_add(1);
                    }
                }
                if dim > MAX_DERIV_ROWS {
                    return DerivOutcome::BudgetCut(
                        "the acceptance condition is too large to solve".into(),
                    );
                }
            }
        }
    }

    let est_ops = nvars.saturating_mul(nvars).saturating_mul(dim);
    if est_ops > MAX_DERIV_ELIM_OPS || nvars.saturating_mul(dim) > 2_000_000 {
        return DerivOutcome::BudgetCut("the linear system exceeds the elimination budget".into());
    }
    if !budget.charge(nvars.saturating_mul(dim)) {
        return DerivOutcome::BudgetCut(
            "the goal's work budget was exhausted solving the system".into(),
        );
    }
    let mut columns: Vec<Vec<Scalar>> = vec![vec![Scalar::ZERO; dim]; nvars];
    for (ai, coef_ai) in coef.iter().enumerate() {
        for (u, coef_aiu) in coef_ai.iter().enumerate() {
            if coef_aiu.0.is_empty() {
                continue;
            }
            for (j, b) in basis[u].iter().enumerate() {
                let Some(prod) = poly_mul_bounded(&b.poly, coef_aiu) else {
                    return DerivOutcome::BudgetCut(
                        "the acceptance condition is too large to solve".into(),
                    );
                };
                let col = &mut columns[var_ids[u][j]];
                for (m, c) in &prod.0 {
                    if let Some(i) = mono_ids.get(&(ai, m.clone())) {
                        col[*i] += c;
                    }
                }
            }
        }
    }
    let mut target_vec = vec![Scalar::ZERO; dim];
    for (ai, constant_ai) in constant.iter().enumerate() {
        for (m, c) in &constant_ai.0 {
            if let Some(i) = mono_ids.get(&(ai, m.clone())) {
                target_vec[*i] -= c;
            }
        }
    }

    // The full solution set is one particular point plus the null space, which
    // elimination hands back as a certificate whenever a column is dependent.
    let mut ech = Echelon::new_with_budget(nvars, true, budget.clone());
    let mut null: Vec<Vec<Scalar>> = Vec::new();
    for (v, col) in columns.iter().enumerate() {
        if let Some(cert) = ech.insert(col.clone(), v) {
            null.push(cert);
        }
    }
    if ech.truncated {
        return DerivOutcome::BudgetCut("the linear system exceeds the goal's work budget".into());
    }
    let inhomogeneous = target_vec.iter().any(|x| *x != Scalar::ZERO);
    let particular = if inhomogeneous {
        ech.solve(target_vec)
    } else {
        Some(vec![Scalar::ZERO; nvars])
    };
    if particular.is_none() && budget.exhausted() {
        return DerivOutcome::BudgetCut(
            "the goal's work budget was exhausted solving the system".into(),
        );
    }
    let Some(particular) = particular else {
        // No choice in the candidate space makes the asserts hold.
        return no_attack_outcome(restricted);
    };

    // Which delivered slots move a value in the goal's `on { .. }` set on
    // either side? Used only to rank candidates (never to discard a valid
    // inhomogeneous solution).
    let mut on_markers: BTreeSet<usize> = BTreeSet::new();
    for role in [verifier, peer] {
        let Some(env) = probe.envs.get(target).and_then(|e| e.get(role)) else {
            continue;
        };
        for n in on {
            let Some(d) = env.get(n) else { continue };
            let (Sym::Scalar(p) | Sym::Point(p)) = &d.sym else {
                continue;
            };
            for m in p.0.keys() {
                for (a, _) in &m.0 {
                    if probe.ctx.markers.contains(a) {
                        on_markers.insert(*a);
                    }
                }
            }
        }
    }
    let on_unknowns: Vec<usize> = (0..ucount)
        .filter(|u| on_markers.contains(&trace.slots[*u].marker))
        .collect();
    let delta_poly = |sol: &[Scalar], u: usize| -> Poly {
        let mut p = Poly::default();
        for (j, b) in basis[u].iter().enumerate() {
            let a = sol[var_ids[u][j]];
            if a != Scalar::ZERO {
                p = p.add(&b.poly.scale(&a));
            }
        }
        p
    };

    let mut raw_candidates: Vec<Vec<Scalar>> = Vec::new();
    let max_raw_candidates = MAX_DERIV_VARS.saturating_mul(8);
    fn add_candidate(raw: &mut Vec<Vec<Scalar>>, max: usize, c: Vec<Scalar>) -> bool {
        if raw.len() >= max {
            return false;
        }
        if raw.iter().any(|x| x == &c) {
            return true;
        }
        raw.push(c);
        true
    }
    fn add_scaled(
        raw: &mut Vec<Vec<Scalar>>,
        max: usize,
        base: &[Scalar],
        dir: &[Scalar],
        k: Scalar,
    ) -> bool {
        let mut c = base.to_vec();
        for (i, x) in dir.iter().enumerate() {
            if *x != Scalar::ZERO {
                c[i] += *x * k;
            }
        }
        add_candidate(raw, max, c)
    }
    let mut particular_idx: Option<usize> = None;
    if inhomogeneous {
        particular_idx = Some(raw_candidates.len());
        add_candidate(&mut raw_candidates, max_raw_candidates, particular.clone());
        'outer: for n in &null {
            for k in [
                Scalar::ONE,
                Scalar::from(2u64),
                -Scalar::ONE,
                Scalar::from(3u64),
            ] {
                if !add_scaled(&mut raw_candidates, max_raw_candidates, &particular, n, k) {
                    break 'outer;
                }
            }
        }
        if null.len() <= 8 {
            'outer: for i in 0..null.len() {
                for j in (i + 1)..null.len() {
                    let mut c = particular.clone();
                    for (t, x) in null[i].iter().enumerate() {
                        c[t] += *x;
                    }
                    for (t, x) in null[j].iter().enumerate() {
                        c[t] += *x;
                    }
                    if !add_candidate(&mut raw_candidates, max_raw_candidates, c) {
                        break 'outer;
                    }
                }
            }
        }
    } else {
        let zero = vec![Scalar::ZERO; nvars];
        'outer: for n in &null {
            for k in [
                Scalar::ONE,
                Scalar::from(2u64),
                -Scalar::ONE,
                Scalar::from(3u64),
            ] {
                if !add_scaled(&mut raw_candidates, max_raw_candidates, &zero, n, k) {
                    break 'outer;
                }
            }
            if !add_candidate(&mut raw_candidates, max_raw_candidates, prettify(n)) {
                break 'outer;
            }
        }
        if null.len() <= 8 {
            'outer: for i in 0..null.len() {
                for j in (i + 1)..null.len() {
                    let mut c = vec![Scalar::ZERO; nvars];
                    for (t, x) in null[i].iter().enumerate() {
                        c[t] += *x;
                    }
                    for (t, x) in null[j].iter().enumerate() {
                        c[t] += *x;
                    }
                    if !add_candidate(&mut raw_candidates, max_raw_candidates, c) {
                        break 'outer;
                    }
                }
            }
        }
    }
    let mut viable: Vec<(u8, usize, Vec<Scalar>)> = raw_candidates
        .into_iter()
        .enumerate()
        .map(|(idx, c)| {
            let cost = c.iter().filter(|x| **x != Scalar::ZERO).count();
            let priority = if Some(idx) == particular_idx {
                0
            } else if on_unknowns.iter().any(|u| !delta_poly(&c, *u).0.is_empty()) {
                1
            } else {
                2
            };
            (priority, cost, c)
        })
        .collect();
    viable.sort_by_key(|(priority, cost, _)| (*priority, *cost));
    if viable.len() > MAX_DERIV_REPLAYS {
        set_budget(
            &mut restricted,
            "more candidate derivations than the replay budget",
        );
        viable.truncate(MAX_DERIV_REPLAYS);
    }
    if viable.is_empty() {
        return no_attack_outcome(restricted);
    }

    let names: Vec<(ItemPath, String)> = items
        .iter()
        .map(|i| (i.path.clone(), i.name.clone()))
        .collect();
    let mut concrete_failures = 0usize;
    for (_, _, sol) in viable {
        let mut config = honest_config.clone();
        let mut changed: Vec<(usize, Opt)> = Vec::new();
        let mut text = Vec::new();
        for (u, slot) in trace.slots.iter().enumerate() {
            let mut base_coef = Scalar::ONE;
            let mut rest: Vec<DerivTerm> = Vec::new();
            for (j, b) in basis[u].iter().enumerate() {
                let a = sol[var_ids[u][j]];
                if a == Scalar::ZERO {
                    continue;
                }
                match &b.atom {
                    // The message itself, reached through `Base` or the wire
                    // list, is the same value: fold them together.
                    DAtom::Base => base_coef += a,
                    DAtom::Item(ItemPath::Wire { slot: s }) if *s == slot.slot => base_coef += a,
                    atom => rest.push(DerivTerm {
                        atom: atom.clone(),
                        coef: a,
                    }),
                }
            }
            if base_coef == Scalar::ONE && rest.is_empty() {
                continue; // nothing changes on this message
            }
            let mut terms = Vec::new();
            if base_coef == Scalar::ZERO && rest.is_empty() {
                // The attacker sends zero here.
                let atom = if slot.is_point {
                    DAtom::Gen
                } else {
                    DAtom::One
                };
                terms.push(DerivTerm {
                    atom,
                    coef: Scalar::ZERO,
                });
            } else {
                if base_coef != Scalar::ZERO {
                    terms.push(DerivTerm {
                        atom: DAtom::Base,
                        coef: base_coef,
                    });
                }
                terms.extend(rest);
            }
            let gen_name = proto
                .groups
                .first()
                .map(|g| g.generator.name.as_str())
                .unwrap_or("G");
            let rendered = render_deriv(&slot.var, &terms, &names, gen_name);
            text.push(rendered.clone());
            let opt = Opt::Derived(Deriv {
                point: slot.is_point,
                terms,
                text: rendered,
            });
            config[slot.slot] = opt.clone();
            changed.push((slot.slot, opt));
        }
        if changed.is_empty() {
            continue;
        }
        let run = match simulate(proto, rng, sessions, &config, None, None) {
            Ok(r) => r,
            Err(_) => {
                concrete_failures += 1;
                continue;
            }
        };
        // Confirm on the TARGET session only: the derived run must accept and
        // the target session itself must violate agreement.
        if agreement_violated_target(&run, verifier, peer, on, injective, target) {
            return DerivOutcome::Found(changed, text);
        }
        concrete_failures += 1;
    }
    if restricted.is_some() {
        return no_attack_outcome(restricted);
    }
    if concrete_failures > 0 {
        DerivOutcome::Stopped("no derived candidate passed the concrete target check".into())
    } else {
        DerivOutcome::NoAttack
    }
}

fn max_matching(adj: &[Vec<usize>], sess: usize) -> usize {
    fn aug(
        a: usize,
        adj: &[Vec<usize>],
        seen: &mut Vec<bool>,
        owner_of: &mut Vec<Option<usize>>,
    ) -> bool {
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
    let mut owner_of: Vec<Option<usize>> = vec![None; sess];
    let mut matched = 0usize;
    for a in 0..adj.len() {
        if aug(a, adj, &mut vec![false; sess], &mut owner_of) {
            matched += 1;
        }
    }
    matched
}

/// Does accepting session `target` itself violate agreement? For non-injective
/// agreement it must have no matching peer session. For injective agreement it
/// must either have no match or be part of an injectivity conflict: the
/// maximum matching over all matchable accepting sessions is smaller than the
/// number of matchable accepting sessions, and removing `target` leaves that
/// maximum matching size unchanged (so `target` participates in the conflict).
fn agreement_violated_target<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
    target: usize,
) -> bool {
    let sess = run.envs.len();
    if target >= sess || !run.accepted[target].contains(verifier) {
        return false;
    }
    let accepting: Vec<usize> = (0..sess)
        .filter(|s| run.accepted[*s].contains(verifier))
        .collect();
    let matches = |v: usize, p: usize| -> bool {
        vars.iter().all(
            |n| match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            },
        )
    };
    let adj: Vec<Vec<usize>> = accepting
        .iter()
        .map(|v| (0..sess).filter(|p| matches(*v, *p)).collect())
        .collect();
    let Some(pos) = accepting.iter().position(|v| *v == target) else {
        return false;
    };
    if !injective {
        return adj[pos].is_empty();
    }
    if adj[pos].is_empty() {
        return true;
    }
    // Sessions with no matching peer are violated on their own; do not let
    // them taint a repaired target session. Check injectivity among the
    // matchable accepting sessions only.
    let matchable: Vec<usize> = (0..adj.len()).filter(|i| !adj[*i].is_empty()).collect();
    let Some(mpos) = matchable.iter().position(|i| *i == pos) else {
        return false;
    };
    let sub: Vec<Vec<usize>> = matchable.iter().map(|i| adj[*i].clone()).collect();
    let full_max = max_matching(&sub, sess);
    if full_max == sub.len() {
        return false;
    }
    let remaining: Vec<Vec<usize>> = sub
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != mpos)
        .map(|(_, a)| a.clone())
        .collect();
    // Target is part of the injectivity conflict exactly when removing it
    // does not reduce the maximum matching size.
    max_matching(&remaining, sess) == full_max
}

// ---------------------------------------------------------------------------
// Goals
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Attack {
        summary: String,
        trace: Vec<String>,
        derivation: Vec<String>,
    },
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
        self.results
            .iter()
            .any(|r| matches!(r.verdict, Verdict::Attack { .. }))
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
        GoalKind::Secrecy {
            owner,
            var,
            forward,
        } => {
            format!(
                "secrecy {}.{}{}",
                owner.name,
                var.name,
                if *forward { " forward" } else { "" }
            )
        }
        GoalKind::Agreement {
            verifier,
            peer,
            vars,
            injective,
        } => format!(
            "agreement {} accepts with {} on {{{}}}{}",
            verifier.name,
            peer.name,
            vars.iter()
                .map(|v| v.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            if *injective { "" } else { " non_injective" }
        ),
        GoalKind::Soundness {
            verifier,
            owner,
            var,
        } => {
            format!(
                "soundness {} accepts => knows {}.{}",
                verifier.name, owner.name, var.name
            )
        }
        GoalKind::ZeroKnowledge { owner, var } => {
            format!("zero_knowledge {}.{}", owner.name, var.name)
        }
        GoalKind::Never { .. } => "never { .. }".to_string(),
    }
}

struct KnowledgeSpec<'p> {
    corrupt: &'p BTreeSet<String>,
    leaks: &'p [(String, String)],
    forward: bool,
}

#[cfg(test)]
fn build_knowledge<'a, R: RngCore + CryptoRng>(
    run: &'a RunData<'_, R>,
    spec: &KnowledgeSpec<'_>,
) -> Know<'a> {
    build_knowledge_with_budget(run, spec, WorkBudget::unlimited())
}

fn build_knowledge_with_budget<'a, R: RngCore + CryptoRng>(
    run: &'a RunData<'_, R>,
    spec: &KnowledgeSpec<'_>,
    budget: WorkBudget,
) -> Know<'a> {
    let mut k = Know::new_with_budget(&run.ctx.atoms, budget);
    k.gen0 = run.ctx.gen0;
    k.generators = run.ctx.generators.values().copied().collect();
    for w in &run.wires {
        k.add(&w.var, &w.sent);
        k.add(&w.var, &w.delivered);
    }
    for (role, env) in &run.longterm {
        for (n, d) in env {
            let public = run.role_publics.get(role).is_some_and(|s| s.contains(n));
            if public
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
                let public = run
                    .session_publics
                    .get(s)
                    .and_then(|m| m.get(role))
                    .is_some_and(|set| set.contains(n));
                if public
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
            let label = if w.aborted_delivery && matches!(w.opt, Opt::Offset) {
                match &w.delivered.val {
                    Value::Scalar(_) => "ATTACKER-CHOSEN +1".to_string(),
                    Value::Point(_) => "ATTACKER-CHOSEN +G".to_string(),
                    Value::Bytes(_) => "ATTACKER-CHOSEN tampered Bytes".to_string(),
                    _ => "ATTACKER-CHOSEN value".to_string(),
                }
            } else {
                w.opt.label()
            };
            format!(
                "session {} [{}] {} -> {}: {}{}  <{}>",
                w.session,
                w.step,
                w.from,
                w.to,
                w.var,
                if w.reveal { " (reveal)" } else { "" },
                label
            )
        })
        .collect()
}

fn targets<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    owner: &str,
    var: &str,
) -> Vec<(String, Dual)> {
    let mut out: Vec<(String, Dual)> = Vec::new();
    if let Some(d) = run.longterm.get(owner).and_then(|e| e.get(var)) {
        out.push((format!("{owner}.{var}"), d.clone()));
    }
    for (s, senv) in run.envs.iter().enumerate() {
        if let Some(d) = senv.get(owner).and_then(|e| e.get(var))
            && !out.iter().any(|(_, t)| t.sym == d.sym)
        {
            out.push((format!("{owner}.{var} (session {s})"), d.clone()));
        }
    }
    out
}

/// The hash label and payload arguments of a `hash` or `hash_scalar` call whose
/// first argument is a string literal.
fn hash_call_parts(e: &Expr) -> Option<(&str, &[Expr])> {
    let ExprKind::Call { callee, args } = &e.kind else {
        return None;
    };
    if callee.name != "hash" && callee.name != "hash_scalar" {
        return None;
    }
    let ExprKind::String(label) = &args.first()?.kind else {
        return None;
    };
    Some((label.as_str(), &args[1..]))
}

fn is_hash_tag_call(e: &Expr) -> bool {
    hash_call_parts(e).is_some()
}

fn is_inv_call(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == "inv")
}

/// Follow identifier aliases in `role` and arithmetic structure to the first
/// call `is_target` accepts. The flag says whether the call was reached through
/// arithmetic or a non-alias call rather than directly through aliases.
fn resolve_call<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
    is_target: fn(&Expr) -> bool,
) -> Option<(&'a Expr, bool)> {
    if is_target(expr) {
        return Some((expr, false));
    }
    match &expr.kind {
        ExprKind::Ident(name) => {
            if !visited.insert(name.clone()) {
                return None;
            }
            let b = role_binding(proto, role, name)?;
            resolve_call(proto, role, &b.value, visited, is_target)
        }
        ExprKind::Qualified { role: r, var } => {
            if !visited.insert(format!("{}.{}", r.name, var.name)) {
                return None;
            }
            let b = role_binding(proto, &r.name, &var.name)?;
            resolve_call(proto, &r.name, &b.value, visited, is_target)
        }
        ExprKind::Unary { expr, .. } => {
            resolve_call(proto, role, expr, visited, is_target).map(|(found, _)| (found, true))
        }
        ExprKind::Binary { left, right, .. } => resolve_call(proto, role, left, visited, is_target)
            .or_else(|| resolve_call(proto, role, right, visited, is_target))
            .map(|(found, _)| (found, true)),
        ExprKind::Call { args, .. } => args
            .iter()
            .find_map(|a| resolve_call(proto, role, a, visited, is_target))
            .map(|(found, _)| (found, true)),
        _ => None,
    }
}

/// Follow identifier aliases in `role` to the first `hash` tag call reached.
fn resolve_hash_tag<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
) -> Option<(&'a Expr, bool)> {
    resolve_call(proto, role, expr, visited, is_hash_tag_call)
}

/// Follow identifier aliases in `role` to the first `inv` call reached.
fn resolve_inv_call<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
) -> Option<(&'a Expr, bool)> {
    resolve_call(proto, role, expr, visited, is_inv_call)
}

/// Whether the payloads of two same-label tags have no distinguishing literal
/// or role qualifier at the same argument position. A differing literal such as
/// a direction string separates the tags even though their label matches.
fn tag_payloads_lack_direction_separation(a: &Expr, b: &Expr) -> bool {
    let (Some((_, a_args)), Some((_, b_args))) = (hash_call_parts(a), hash_call_parts(b)) else {
        return false;
    };
    if a_args.len() != b_args.len() {
        return false;
    }
    !a_args
        .iter()
        .zip(b_args)
        .any(|(x, y)| match (&x.kind, &y.kind) {
            (ExprKind::String(l), ExprKind::String(r)) => l != r,
            (ExprKind::Int(l), ExprKind::Int(r)) => l != r,
            (ExprKind::Bool(l), ExprKind::Bool(r)) => l != r,
            (
                ExprKind::Qualified { role: lr, var: lv },
                ExprKind::Qualified { role: rr, var: rv },
            ) => lr.name != rr.name || lv.name != rv.name,
            _ => false,
        })
}

/// Every variable name that is sent on a wire, plainly or with `reveal`.
fn wire_sent_names(proto: &Protocol) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    for step in &proto.steps {
        for item in &step.items {
            if let StepItem::Send(send) = item {
                for v in &send.vars {
                    out.insert(v.name.as_str());
                }
            }
        }
    }
    out
}

/// The role that declares `name` as a role-level `public` binding, if any.
fn public_decl<'a>(proto: &'a Protocol, name: &str) -> Option<(&'a str, &'a BindingStmt)> {
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.kind == BindingKind::Public
                && b.name.name == name
            {
                return Some((r.name.name.as_str(), b));
            }
        }
    }
    None
}

fn role_binding<'a>(proto: &'a Protocol, role: &str, name: &str) -> Option<&'a BindingStmt> {
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it
                && rb.role.name == role
            {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && b.name.name == name
                    {
                        return Some(b);
                    }
                }
            }
        }
    }
    for r in &proto.roles {
        if r.name.name != role {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == name
            {
                return Some(b);
            }
        }
    }
    None
}

fn wire_delivered_to(proto: &Protocol, role: &str, name: &str) -> bool {
    proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::Send(send) => {
                send.to.name == role
                    && send.from.name != role
                    && send.vars.iter().any(|v| v.name == name)
            }
            _ => false,
        })
    })
}

fn bindings_with_owner(proto: &Protocol) -> Vec<(&str, &BindingStmt)> {
    let mut out = Vec::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                out.push((r.name.name.as_str(), b));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        out.push((rb.role.name.as_str(), b));
                    }
                }
            }
        }
    }
    out
}

fn expr_attacker_computable(
    proto: &Protocol,
    role: &str,
    e: &Expr,
    wire_sent: &BTreeSet<&str>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    match &e.kind {
        ExprKind::Ident(name) => name_attacker_computable(proto, role, name, wire_sent, visiting),
        ExprKind::Qualified { role: r, var } => {
            name_attacker_computable(proto, &r.name, &var.name, wire_sent, visiting)
        }
        ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::String(_) => true,
        ExprKind::Unary { expr, .. } => {
            expr_attacker_computable(proto, role, expr, wire_sent, visiting)
        }
        ExprKind::Binary { left, right, .. } => {
            expr_attacker_computable(proto, role, left, wire_sent, visiting)
                && expr_attacker_computable(proto, role, right, wire_sent, visiting)
        }
        ExprKind::Call { callee, args } => {
            callee.name != "random"
                && args
                    .iter()
                    .all(|a| expr_attacker_computable(proto, role, a, wire_sent, visiting))
        }
    }
}

fn name_attacker_computable(
    proto: &Protocol,
    role: &str,
    name: &str,
    wire_sent: &BTreeSet<&str>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    if wire_sent.contains(name) {
        return true;
    }
    if proto.groups.iter().any(|g| g.generator.name == name) {
        return true;
    }
    if !visiting.insert(name.to_string()) {
        return false;
    }
    let computed = match role_binding(proto, role, name) {
        Some(b) => match b.kind {
            BindingKind::Public => true,
            BindingKind::Secret | BindingKind::Nonce => false,
            BindingKind::Let => {
                expr_attacker_computable(proto, role, &b.value, wire_sent, visiting)
            }
        },
        None => public_decl(proto, name).is_some(),
    };
    visiting.remove(name);
    computed
}

fn expand_binding_refs(proto: &Protocol, role: &str, names: &mut BTreeSet<String>) {
    loop {
        let before = names.len();
        let snapshot: Vec<String> = names.iter().cloned().collect();
        for name in snapshot {
            if let Some(b) = role_binding(proto, role, &name) {
                expr_refs(&b.value, names);
            }
        }
        if names.len() == before {
            break;
        }
    }
}

/// The delivery menu copies a value only on its own slot (`Replay`) or replaces
/// it outright (`Chosen`, `Offset`, `Identity`), so several agreement tuples sit
/// outside what the search covers. This is a verdict-boundary predicate: it
/// names missing coverage, it does not search for anything.
///
/// * a tuple variable is a plain copy of a received wire value, so the attacker
///   would have to move that value onto a different wire;
/// * a wire-delivered tuple hash whose binding expression is computable from wire
///   values (directly or nested in arithmetic), so the menu cannot synthesise an
///   attacker-chosen hash on that wire;
/// * a wire-delivered tuple inverse whose binding expression is computable from
///   wire values (directly or nested in arithmetic), so the menu cannot
///   synthesise an attacker-chosen inverse on that wire;
/// * two wire tags from distinct roles share a hash label and a payload with no
///   distinguishing literal or role qualifier, so the menu cannot copy a tag
///   from one role's wire onto another (reflection);
/// * the verifier's acceptance depends on a public value delivered on the wire
///   without `knows`, so the menu cannot substitute that value and synthesise the
///   matching tag (unknown key share).
fn agreement_coverage_gap(proto: &Protocol, goal: &GoalKind) -> Option<String> {
    let GoalKind::Agreement { verifier, vars, .. } = goal else {
        return None;
    };
    let tuple: BTreeSet<&str> = vars.iter().map(|v| v.name.as_str()).collect();
    let wire_sent = wire_sent_names(proto);
    for step in &proto.steps {
        for item in &step.items {
            let StepItem::RoleBlock(rb) = item else {
                continue;
            };
            for stmt in &rb.stmts {
                let LocalStmt::Binding(b) = stmt else {
                    continue;
                };
                let ExprKind::Ident(src) = &b.value.kind else {
                    continue;
                };
                if !tuple.contains(b.name.name.as_str()) {
                    continue;
                }
                let received_from_peer = proto.steps.iter().any(|st| {
                    st.items.iter().any(|it| match it {
                        StepItem::Send(send) => {
                            send.to.name == rb.role.name
                                && send.from.name != rb.role.name
                                && send.vars.iter().any(|v| v.name == *src)
                        }
                        _ => false,
                    })
                });
                if received_from_peer {
                    return Some(format!(
                        "`{}` is a plain copy of the received wire value `{}`, and delivering a captured value on a different wire is not part of the modelled menu",
                        b.name.name, src
                    ));
                }
            }
        }
    }
    let bindings = bindings_with_owner(proto);
    let mut visiting = BTreeSet::new();
    for (owner, b) in &bindings {
        if !tuple.contains(b.name.name.as_str()) || !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((hash, nested)) = resolve_hash_tag(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        let Some((label, _)) = hash_call_parts(hash) else {
            continue;
        };
        if expr_attacker_computable(proto, owner, hash, &wire_sent, &mut visiting)
            && expr_attacker_computable(proto, owner, &b.value, &wire_sent, &mut visiting)
        {
            return Some(if nested {
                format!(
                    "`{}` is a wire-delivered expression containing a `{label}` hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu",
                    b.name.name
                )
            } else {
                format!(
                    "`{}` is a wire-delivered `{label}` hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu",
                    b.name.name
                )
            });
        }
    }
    for (owner, b) in &bindings {
        if !tuple.contains(b.name.name.as_str()) || !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((inv, nested)) = resolve_inv_call(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        if expr_attacker_computable(proto, owner, inv, &wire_sent, &mut visiting)
            && expr_attacker_computable(proto, owner, &b.value, &wire_sent, &mut visiting)
        {
            return Some(if nested {
                format!(
                    "`{}` is a wire-delivered expression containing `inv` over values computable from the wire; synthesising an attacker-chosen inverse on that wire is not part of the modelled menu",
                    b.name.name
                )
            } else {
                format!(
                    "`{}` is a wire-delivered `inv` over values computable from the wire; synthesising an attacker-chosen inverse on that wire is not part of the modelled menu",
                    b.name.name
                )
            });
        }
    }
    let mut tags_by_label: BTreeMap<&str, Vec<(&str, &str, &Expr)>> = BTreeMap::new();
    for (owner, b) in &bindings {
        if !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((hash, _)) = resolve_hash_tag(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        if let Some((label, _)) = hash_call_parts(hash) {
            tags_by_label
                .entry(label)
                .or_default()
                .push((*owner, b.name.name.as_str(), hash));
        }
    }
    for (label, tags) in &tags_by_label {
        let mut sorted = tags.clone();
        sorted.sort_unstable_by_key(|(owner, name, _)| (*owner, *name));
        for i in 0..sorted.len() {
            let (role_a, name_a, expr_a) = sorted[i];
            for (role_b, name_b, expr_b) in sorted.iter().skip(i + 1) {
                if role_a == *role_b {
                    continue;
                }
                if !tuple.contains(name_a) && !tuple.contains(*name_b) {
                    continue;
                }
                if !tag_payloads_lack_direction_separation(expr_a, expr_b) {
                    continue;
                }
                return Some(format!(
                    "wire tags `{name_a}` ({role_a}) and `{name_b}` ({role_b}) share the hash label `{label}`; without direction separation the modelled menu cannot copy a tag from one wire onto another (reflection)"
                ));
            }
        }
    }
    let tuple_has_tag = bindings.iter().any(|(owner, b)| {
        if !tuple.contains(b.name.name.as_str()) {
            return false;
        }
        let mut visited = BTreeSet::new();
        resolve_hash_tag(proto, owner, &b.value, &mut visited).is_some()
    });
    if tuple_has_tag {
        let mut operands: BTreeSet<String> = BTreeSet::new();
        for v in &proto.verifies {
            if !v.role.as_ref().is_some_and(|r| r.name == verifier.name) {
                continue;
            }
            for a in &v.asserts {
                expr_refs(&a.expr, &mut operands);
            }
        }
        expand_binding_refs(proto, &verifier.name, &mut operands);
        for name in &operands {
            let Some((owner, _)) = public_decl(proto, name) else {
                continue;
            };
            if owner != verifier.name
                && wire_delivered_to(proto, &verifier.name, name)
                && !verifier_trusts(proto, &verifier.name, owner, name)
            {
                return Some(format!(
                    "`{}`'s acceptance depends on `{name}`, a public value received from `{owner}` on the wire without `knows`; substituting that wire value and synthesising the matching tag is not part of the modelled menu",
                    verifier.name
                ));
            }
        }
    }
    None
}

/// Ask whether the affine closure can be trusted for this target. `HOLDS` is a
/// claim that the attacker's span is complete, and the span is only complete for
/// affine rows (`design/false-holds-root-causes.md` §3.1). Two shapes fall outside
/// it, and both are reported rather than guessed at:
///
/// * the target is a product of three or more unknown factors, which one round of
///   pairwise products cannot reach (`prod3_leak`);
/// * a row is a product of the target and another row, so the attacker would
///   recover the target by dividing two observed rows (`ratio_composite_divisor`).
fn fragment_gap(know: &Know, target: &Poly) -> Option<String> {
    let t = know.reduce(target);
    let degree =
        t.0.keys()
            .map(|m| m.0.iter().map(|(_, e)| *e).sum::<u32>())
            .max()
            .unwrap_or(0);
    if degree >= 3 {
        return Some(format!(
            "the target is degree {degree} in attacker-unknown values, and the closure forms only one round of pairwise products"
        ));
    }
    // §3.1's row condition: every observed scalar row must reduce to degree <= 1.
    // A product row that is not the target-times-a-row shape still leaves the span
    // unable to reach products the attacker can actually form.
    for (name, row, _) in &know.scalars {
        let row = know.reduce(row);
        let row_degree = row
            .0
            .keys()
            .map(|m| m.0.iter().map(|(_, e)| *e).sum::<u32>())
            .max()
            .unwrap_or(0);
        if row_degree > 1 {
            return Some(format!(
                "the observed scalar row `{name}` is degree {row_degree} in attacker-unknown values, and the span is complete only for affine rows"
            ));
        }
    }
    let target_atoms: Vec<usize> =
        t.0.keys()
            .flat_map(|m| m.0.iter().map(|(a, _)| *a))
            .collect();
    if target_atoms.is_empty() {
        return None;
    }
    for (_, row, _) in &know.scalars {
        let p = know.reduce(row);
        for atom in &target_atoms {
            let Some(quotient) = divide_by_atom(&p, *atom) else {
                continue;
            };
            let quotient = know.reduce(&quotient);
            if quotient.0.is_empty() {
                continue;
            }
            if know.scalars.iter().any(|(_, other, _)| {
                let other = know.reduce(other);
                !other.0.is_empty() && other == quotient
            }) {
                return Some(
                    "a row is this target times another observed row, so recovering it needs a quotient of two observed rows, which the closure never forms"
                        .into(),
                );
            }
        }
    }
    None
}

/// Ask whether an `inv` atom leaves the closure possibly incomplete for this
/// target. The closure treats `inv(p)` as an opaque value and, once that value is
/// derivable, inverts it to learn `p`. Every other algebraic relation between
/// `inv(p)` and `p` (`p * inv(p) = 1`, or `inv(p) + r` next to `p + r`, which
/// gives a quadratic in `p`) is invisible to the span. So when an `inv` atom
/// whose value the attacker has not derived still occurs in an observed scalar
/// or point row, or in the target itself, the span is not shown complete and a
/// failed derivation is not evidence of secrecy. An `inv` atom the attacker has
/// derived is folded into the coefficients by `reduce` and does not count, and a
/// protocol without `inv` never reaches this gate.
fn inv_gap(know: &Know, target: &Sym) -> Option<String> {
    let unknown_inv = |p: &Poly| {
        know.reduce(p).0.keys().any(|m| {
            m.0.iter()
                .any(|(a, _)| is_inv_atom(&know.atoms[*a]) && !know.known.contains(a))
        })
    };
    if let Sym::Scalar(t) | Sym::Point(t) = target
        && unknown_inv(t)
    {
        return Some(
            "the target contains an inv(..) of values the attacker does not know, and the closure does not model identities such as p * inv(p) = 1".into(),
        );
    }
    let rows = know
        .scalars
        .iter()
        .map(|(n, p, _)| (n, p))
        .chain(know.points.iter().map(|(n, p, _)| (n, p)));
    for (name, row) in rows {
        if unknown_inv(row) {
            return Some(format!(
                "the observed row `{name}` contains an inv(..) of values the attacker does not know; the closure inverts a derivable inv value but does not model other algebraic relations between inv(p) and p"
            ));
        }
    }
    None
}

/// `p / atom` when the atom divides every term with exponent one, which is what a
/// product row such as `r2 = a*(b + c)` looks like after expansion.
fn divide_by_atom(p: &Poly, atom: usize) -> Option<Poly> {
    let mut out = Poly::default();
    for (m, c) in &p.0 {
        let mut rest = Mono(Vec::new());
        let mut seen = false;
        for (a, e) in &m.0 {
            if *a == atom {
                if *e != 1 {
                    return None;
                }
                seen = true;
            } else {
                rest = rest.mul(&Mono(vec![(*a, *e)]));
            }
        }
        if !seen {
            return None;
        }
        out.add_term(rest, *c);
    }
    (!out.0.is_empty()).then_some(out)
}

fn check_secrecy<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    spec: &KnowledgeSpec<'_>,
    owner: &str,
    var: &str,
    budget: WorkBudget,
) -> (Option<Verdict>, bool, Option<String>) {
    if budget.exhausted() {
        return (None, true, None);
    }
    let mut know = build_knowledge_with_budget(run, spec, budget);
    let gap = targets(run, owner, var).iter().find_map(|(_, t)| {
        let affine = match &t.sym {
            Sym::Scalar(p) => fragment_gap(&know, p),
            _ => None,
        };
        affine.or_else(|| inv_gap(&know, &t.sym))
    });
    for (name, t) in targets(run, owner, var) {
        if know.derivable(&t.sym) {
            match know.explain(&t) {
                Some((how, true)) => {
                    return (
                        Some(Verdict::Attack {
                            summary: format!(
                                "adversary derives {name}: {how} (confirmed against concrete values)"
                            ),
                            trace: trace_of(run),
                            derivation: Vec::new(),
                        }),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
                Some((how, false)) => {
                    return (
                        Some(Verdict::Unknown(format!(
                            "{name} looked derivable ({how}) but failed the concrete check"
                        ))),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
                None => {
                    return (
                        Some(Verdict::Unknown(format!(
                            "{name} looked derivable but has no derivation to confirm"
                        ))),
                        know.is_truncated(),
                        gap.clone(),
                    );
                }
            }
        }
    }
    (None, know.is_truncated(), gap)
}

fn check_agreement<R: RngCore + CryptoRng>(
    run: &RunData<'_, R>,
    verifier: &str,
    peer: &str,
    vars: &[String],
    injective: bool,
) -> Option<Verdict> {
    let sess = run.envs.len();
    let accepting: Vec<usize> = (0..sess)
        .filter(|s| run.accepted[*s].contains(verifier))
        .collect();
    let matches = |v: usize, p: usize| -> bool {
        vars.iter().all(
            |n| match (run.envs[v][verifier].get(n), run.envs[p][peer].get(n)) {
                (Some(a), Some(b)) => a.val == b.val,
                _ => false,
            },
        )
    };
    let adj: Vec<Vec<usize>> = accepting
        .iter()
        .map(|v| (0..sess).filter(|p| matches(*v, *p)).collect())
        .collect();
    let ok = if injective {
        let mut owner_of: Vec<Option<usize>> = vec![None; sess];
        fn aug(
            a: usize,
            adj: &[Vec<usize>],
            seen: &mut Vec<bool>,
            owner_of: &mut Vec<Option<usize>>,
        ) -> bool {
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
    let bad = (0..accepting.len())
        .find(|a| adj[*a].is_empty())
        .unwrap_or(0);
    let vs = accepting[bad];
    let detail: Vec<String> = vars
        .iter()
        .map(|n| {
            let d = run.envs[vs][verifier]
                .get(n)
                .map(|d| d.val.display())
                .unwrap_or_default();
            format!("{n} = {d}")
        })
        .collect();
    Some(Verdict::Attack {
        summary: format!(
            "{verifier} (session {vs}) accepted with {{{}}} but {}{peer} session ran with those values",
            detail.join(", "),
            if injective && !adj[bad].is_empty() {
                "no distinct "
            } else {
                "no "
            }
        ),
        trace: trace_of(run),
        derivation: Vec::new(),
    })
}

fn role_exists(proto: &Protocol, id: &Ident) -> Result<(), Diagnostic> {
    if proto.roles.iter().any(|r| r.name.name == id.name) {
        Ok(())
    } else {
        Err(Diagnostic::error(
            format!("unknown role `{}`", id.name),
            id.span,
        ))
    }
}

fn shadowed_generator_binding(proto: &Protocol) -> Option<&BindingStmt> {
    let gens: BTreeSet<&str> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.as_str())
        .collect();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && gens.contains(b.name.name.as_str())
            {
                return Some(b);
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && gens.contains(b.name.name.as_str())
                    {
                        return Some(b);
                    }
                }
            }
        }
    }
    None
}

/// Why a soundness goal's proof structure fails the rewind extractor's
/// preconditions. `Pass` means the extractor's `HOLDS` is meaningful.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SoundnessGate {
    Pass,
    /// The verifier's `verify` block accepts without constraining the proof.
    VacuousVerify,
    /// The Fiat-Shamir challenge does not bind the commitment (a constant,
    /// computed only from the statement, or computed from an unrelated wire).
    ChallengeNotBoundToCommitment,
    /// The owner's commitment could not be identified, so there is nothing to
    /// show the challenge binds. Default-deny: never `HOLDS`.
    CommitmentUnknown,
    /// The Fiat-Shamir challenge does not bind the statement, and the verifier
    /// does not hold a trusted copy of it.
    StatementNotBound,
    /// The challenge is a hash expression this gate cannot read as one linear
    /// Fiat-Shamir form. Classifying it as sound would be a guess, so it declines
    /// to `UNKNOWN` instead.
    ChallengeUnreadable,
    /// The challenge is a constant, so it is known before the commitment and a
    /// forger can satisfy the verification equation.
    ConstantChallenge(Scalar),
}

impl SoundnessGate {
    fn reason(&self) -> &'static str {
        match self {
            SoundnessGate::Pass => "soundness preconditions pass",
            SoundnessGate::VacuousVerify => {
                "the verifier's verify block does not constrain the proof"
            }
            SoundnessGate::ChallengeNotBoundToCommitment => {
                "the Fiat-Shamir challenge does not bind the commitment"
            }
            SoundnessGate::CommitmentUnknown => "the owner's commitment could not be identified",
            SoundnessGate::StatementNotBound => {
                "the Fiat-Shamir challenge does not bind the statement and the verifier does not hold it"
            }
            SoundnessGate::ChallengeUnreadable => {
                "the challenge is not a single readable Fiat-Shamir hash form"
            }
            SoundnessGate::ConstantChallenge(_) => {
                "the challenge is a constant, so it is known before the commitment"
            }
        }
    }
}

/// The pieces of a Schnorr-style soundness goal needed to detect a weak
/// challenge and to forge a transcript when one exists.
struct SoundnessShape {
    gate: SoundnessGate,
    /// Owner's public statement bound to the witness (`X` in `public X = x*G`).
    statement: Option<String>,
    /// The response the owner sends (`s` in `s = k + c*x`).
    response: Option<String>,
    /// The commitment the owner sends before responding (`R` in `R = k*G`).
    commitment: Option<String>,
    /// The `let` name holding the challenge, when it is bound by name.
    challenge: Option<String>,
    /// The challenge as a linear form over one Fiat-Shamir hash plus a constant.
    /// Used by the forger to rebuild the challenge exactly.
    challenge_form: Option<ChallengeForm>,
}

/// `c = hash_coef * hash_scalar(tag, payload) + constant`. A bare hash call is
/// `hash_coef = 1, constant = 0`; a constant challenge has no hash term.
#[derive(Debug, Clone)]
struct ChallengeForm {
    hash: Option<(String, Vec<Expr>)>,
    hash_coef: Scalar,
    constant: Scalar,
}

fn expr_references(e: &Expr, name: &str) -> bool {
    match &e.kind {
        ExprKind::Ident(n) => n == name,
        ExprKind::Qualified { var, .. } => var.name == name,
        ExprKind::Unary { expr, .. } => expr_references(expr, name),
        ExprKind::Binary { left, right, .. } => {
            expr_references(left, name) || expr_references(right, name)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| expr_references(a, name)),
        _ => false,
    }
}

fn expr_refs(e: &Expr, out: &mut BTreeSet<String>) {
    match &e.kind {
        ExprKind::Ident(n) => {
            out.insert(n.clone());
        }
        ExprKind::Qualified { var, .. } => {
            out.insert(var.name.clone());
        }
        ExprKind::Unary { expr, .. } => expr_refs(expr, out),
        ExprKind::Binary { left, right, .. } => {
            expr_refs(left, out);
            expr_refs(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                expr_refs(a, out);
            }
        }
        _ => {}
    }
}

fn ident_name(e: &Expr) -> Option<String> {
    match &e.kind {
        ExprKind::Ident(n) => Some(n.clone()),
        _ => None,
    }
}

/// The non-witness operand of `witness * x` (or `x * witness`), i.e. the
/// challenge coefficient in a response `s = k + c*x`.
fn mul_cofactor<'a>(e: &'a Expr, witness: &str) -> Option<&'a Expr> {
    if let ExprKind::Binary {
        op: BinaryOp::Mul,
        left,
        right,
    } = &e.kind
    {
        if let ExprKind::Ident(n) = &left.kind
            && n == witness
        {
            return Some(right);
        }
        if let ExprKind::Ident(n) = &right.kind
            && n == witness
        {
            return Some(left);
        }
    }
    None
}

/// Split a response expression into its nonce name and challenge coefficient.
fn response_parts<'a>(e: &'a Expr, witness: &str) -> (Option<String>, Option<&'a Expr>) {
    if let Some(c) = mul_cofactor(e, witness) {
        return (None, Some(c));
    }
    if let ExprKind::Binary {
        op: BinaryOp::Add,
        left,
        right,
    } = &e.kind
    {
        if let Some(c) = mul_cofactor(left, witness) {
            return (ident_name(right), Some(c));
        }
        if let Some(c) = mul_cofactor(right, witness) {
            return (ident_name(left), Some(c));
        }
    }
    (None, None)
}

/// A polynomial normal form with integer coefficients, used only to recognise an
/// assertion whose two sides are identically equal (`R + s*G == s*G + R`). `None`
/// means the expression is outside this small normal form, not that it is unequal.
fn poly_nf(e: &Expr) -> Option<BTreeMap<String, i64>> {
    fn atom_key(e: &Expr) -> String {
        format!("{:?}", e.kind)
    }
    fn add(
        a: &BTreeMap<String, i64>,
        b: &BTreeMap<String, i64>,
        sign: i64,
    ) -> BTreeMap<String, i64> {
        let mut out = a.clone();
        for (k, v) in b {
            let entry = out.entry(k.clone()).or_insert(0);
            *entry += sign * v;
            if *entry == 0 {
                out.remove(k);
            }
        }
        out
    }
    match &e.kind {
        ExprKind::Int(n) => {
            let mut m = BTreeMap::new();
            if *n != 0 {
                m.insert(String::new(), *n as i64);
            }
            Some(m)
        }
        ExprKind::Ident(_) | ExprKind::Qualified { .. } => {
            let mut m = BTreeMap::new();
            m.insert(atom_key(e), 1);
            Some(m)
        }
        ExprKind::Call { .. } => {
            let mut m = BTreeMap::new();
            m.insert(atom_key(e), 1);
            Some(m)
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let inner = poly_nf(expr)?;
            Some(inner.into_iter().map(|(k, v)| (k, -v)).collect())
        }
        ExprKind::Binary { op, left, right } => match op {
            BinaryOp::Add | BinaryOp::Sub => {
                let l = poly_nf(left)?;
                let r = poly_nf(right)?;
                Some(add(&l, &r, if *op == BinaryOp::Add { 1 } else { -1 }))
            }
            BinaryOp::Mul => {
                let l = poly_nf(left)?;
                let r = poly_nf(right)?;
                let mut out: BTreeMap<String, i64> = BTreeMap::new();
                for (kl, vl) in &l {
                    for (kr, vr) in &r {
                        let key = match (kl.is_empty(), kr.is_empty()) {
                            (true, true) => String::new(),
                            (true, false) => kr.clone(),
                            (false, true) => kl.clone(),
                            (false, false) => format!("{kl}*{kr}"),
                        };
                        let entry = out.entry(key).or_insert(0);
                        *entry += vl * vr;
                    }
                }
                out.retain(|_, v| *v != 0);
                Some(out)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `assert a == a` in any arrangement: the verifier imposes no constraint, so the
/// rewind extractor's `HOLDS` would be meaningless.
fn assert_is_tautology(e: &Expr) -> bool {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &e.kind
    else {
        return false;
    };
    if same_expr(left, right) {
        return true;
    }
    match (poly_nf(left), poly_nf(right)) {
        (Some(l), Some(r)) => l == r,
        _ => false,
    }
}

fn verifier_verify_is_vacuous(proto: &Protocol, verifier: &str) -> bool {
    for v in &proto.verifies {
        if v.role.as_ref().map(|r| r.name.as_str()) != Some(verifier) {
            continue;
        }
        if v.asserts.is_empty() {
            return true;
        }
        if v.asserts
            .iter()
            .all(|a| matches!(&a.expr.kind, ExprKind::Bool(true)))
        {
            return true;
        }
        if v.asserts.iter().any(|a| assert_is_tautology(&a.expr)) {
            return true;
        }
        return false;
    }
    false
}

fn owner_statement_vars(proto: &Protocol, owner: &str, witness: &str) -> Vec<String> {
    let mut out = Vec::new();
    for r in &proto.roles {
        if r.name.name != owner {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.kind == BindingKind::Public
                && expr_references(&b.value, witness)
            {
                out.push(b.name.name.clone());
            }
        }
    }
    out
}

fn verifier_trusts(proto: &Protocol, verifier: &str, owner: &str, statement: &str) -> bool {
    for r in &proto.roles {
        if r.name.name != verifier {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Knows(k) = it
                && k.owner.name == owner
                && k.var.name == statement
            {
                return true;
            }
        }
    }
    false
}

/// True when the (alias-resolved) challenge is a value the owner receives on a
/// wire, which is what an interactive challenge looks like. Everything else — a
/// constant, an expression over public points, or a hash wrapped in arithmetic —
/// is not an interactive challenge and must not reach the extractor unclassified.
fn owner_receives(proto: &Protocol, owner: &str, expr: &Expr) -> bool {
    let ExprKind::Ident(n) = &expr.kind else {
        return false;
    };
    proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::Send(send) => {
                send.to.name == owner
                    && send.from.name != owner
                    && send.vars.iter().any(|v| v.name == *n)
            }
            _ => false,
        })
    })
}

/// The one `hash_scalar` call inside an expression, with its tag and payload,
/// after resolving the owner's bindings. Two different hash calls mean the
/// challenge mixes hashes, which this check cannot classify.
fn single_hash_call(
    proto: &Protocol,
    owner: &str,
    e: &Expr,
    depth: usize,
) -> Option<(String, Vec<Expr>)> {
    if depth > 16 {
        return None;
    }
    match &e.kind {
        ExprKind::Ident(n) => {
            let value = find_binding_value(proto, owner, n)?;
            single_hash_call(proto, owner, value, depth + 1)
        }
        ExprKind::Call { callee, args } if callee.name == "hash_scalar" && !args.is_empty() => {
            let ExprKind::String(tag) = &args[0].kind else {
                return None;
            };
            Some((tag.clone(), args[1..].to_vec()))
        }
        ExprKind::Unary { expr, .. } => single_hash_call(proto, owner, expr, depth + 1),
        ExprKind::Binary { left, right, .. } => {
            match (
                single_hash_call(proto, owner, left, depth + 1),
                single_hash_call(proto, owner, right, depth + 1),
            ) {
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Structural equality of two expressions, ignoring source spans: expansion
/// copies a macro argument and gives each copy its own span.
fn same_expr(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Ident(x), ExprKind::Ident(y)) => x == y,
        (ExprKind::Qualified { role: r1, var: v1 }, ExprKind::Qualified { role: r2, var: v2 }) => {
            r1.name == r2.name && v1.name == v2.name
        }
        (ExprKind::Int(x), ExprKind::Int(y)) => x == y,
        (ExprKind::String(x), ExprKind::String(y)) => x == y,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Unary { op: o1, expr: e1 }, ExprKind::Unary { op: o2, expr: e2 }) => {
            o1 == o2 && same_expr(e1, e2)
        }
        (
            ExprKind::Binary {
                op: o1,
                left: l1,
                right: r1,
            },
            ExprKind::Binary {
                op: o2,
                left: l2,
                right: r2,
            },
        ) => o1 == o2 && same_expr(l1, l2) && same_expr(r1, r2),
        (
            ExprKind::Call {
                callee: c1,
                args: a1,
            },
            ExprKind::Call {
                callee: c2,
                args: a2,
            },
        ) => {
            c1.name == c2.name
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(x, y)| same_expr(x, y))
        }
        _ => false,
    }
}

/// Read a challenge as `k * hash_scalar(tag, ...) + n` for constants `k`, `n`.
/// Anything else — two different hashes, a point, an unbound variable — is not
/// readable, and the caller declines to `UNKNOWN` rather than assume it sound.
fn linear_challenge(
    proto: &Protocol,
    owner: &str,
    e: &Expr,
    depth: usize,
) -> Option<ChallengeForm> {
    if depth > 16 {
        return None;
    }
    let const_form = |c: Scalar| ChallengeForm {
        hash: None,
        hash_coef: Scalar::ZERO,
        constant: c,
    };
    match &e.kind {
        ExprKind::Ident(n) => {
            let value = find_binding_value(proto, owner, n)?;
            linear_challenge(proto, owner, value, depth + 1)
        }
        ExprKind::Int(n) => Some(const_form(Scalar::from(*n))),
        ExprKind::Call { callee, args } if callee.name == "hash_scalar" && !args.is_empty() => {
            let ExprKind::String(tag) = &args[0].kind else {
                return None;
            };
            Some(ChallengeForm {
                hash: Some((tag.clone(), args[1..].to_vec())),
                hash_coef: Scalar::ONE,
                constant: Scalar::ZERO,
            })
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => {
            let inner = linear_challenge(proto, owner, expr, depth + 1)?;
            Some(ChallengeForm {
                hash: inner.hash,
                hash_coef: -inner.hash_coef,
                constant: -inner.constant,
            })
        }
        ExprKind::Binary { op, left, right } => {
            // `e - e` is zero even when `e` is not constant: that is what a
            // call-by-value macro such as `fn zero(c) { c - c }` leaves behind.
            if *op == BinaryOp::Sub && same_expr(left, right) {
                return Some(const_form(Scalar::ZERO));
            }
            let l = linear_challenge(proto, owner, left, depth + 1)?;
            let r = linear_challenge(proto, owner, right, depth + 1)?;
            let scale = |f: &ChallengeForm, k: Scalar| ChallengeForm {
                hash: f.hash.clone(),
                hash_coef: f.hash_coef * k,
                constant: f.constant * k,
            };
            match op {
                BinaryOp::Add if l.hash.is_none() || r.hash.is_none() => {
                    let (hash, hash_coef) = if r.hash.is_some() {
                        (r.hash, r.hash_coef)
                    } else {
                        (l.hash, l.hash_coef)
                    };
                    Some(ChallengeForm {
                        hash,
                        hash_coef,
                        constant: l.constant + r.constant,
                    })
                }
                BinaryOp::Sub if l.hash.is_none() || r.hash.is_none() => {
                    let (hash, hash_coef) = if r.hash.is_some() {
                        (r.hash, -r.hash_coef)
                    } else {
                        (l.hash, l.hash_coef)
                    };
                    Some(ChallengeForm {
                        hash,
                        hash_coef,
                        constant: l.constant - r.constant,
                    })
                }
                BinaryOp::Mul if l.hash.is_none() => Some(scale(&r, l.constant)),
                BinaryOp::Mul if r.hash.is_none() => Some(scale(&l, r.constant)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The names the verifier's `verify` block reads, expanded through the
/// verifier's own `let` bindings. A tautology such as `assert R + G == R + G`
/// never mentions the response, so it constrains nothing and must count as
/// vacuous.
fn verifier_assert_refs(proto: &Protocol, verifier: &str) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    for v in &proto.verifies {
        if v.role.as_ref().map(|r| r.name.as_str()) != Some(verifier) {
            continue;
        }
        for a in &v.asserts {
            expr_refs(&a.expr, &mut refs);
        }
    }
    for _ in 0..16 {
        let mut added = false;
        let known: Vec<String> = refs.iter().cloned().collect();
        for name in known {
            let Some(value) = find_binding_value(proto, verifier, &name) else {
                continue;
            };
            let mut more = BTreeSet::new();
            expr_refs(value, &mut more);
            for m in more {
                if refs.insert(m) {
                    added = true;
                }
            }
        }
        if !added {
            break;
        }
    }
    refs
}

fn find_binding_value<'a>(proto: &'a Protocol, owner: &str, name: &str) -> Option<&'a Expr> {
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                if rb.role.name != owner {
                    continue;
                }
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && b.name.name == name
                    {
                        return Some(&b.value);
                    }
                }
            }
        }
    }
    for r in &proto.roles {
        if r.name.name != owner {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == name
            {
                return Some(&b.value);
            }
        }
    }
    None
}

/// (slot index, wire variable, sender) in delivery order.
fn owner_wire_slots(proto: &Protocol) -> Vec<(usize, String, String)> {
    let mut v = Vec::new();
    let mut k = 0usize;
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::Send(sd) = it {
                for var in &sd.vars {
                    v.push((k, var.name.clone(), sd.from.name.clone()));
                    k += 1;
                }
            }
        }
    }
    v
}

fn slot_index(slots: &[(usize, String, String)], owner: &str, var: &str) -> Option<usize> {
    slots
        .iter()
        .find(|(_, v, from)| from == owner && v == var)
        .map(|(k, _, _)| *k)
}

fn find_commitment(proto: &Protocol, owner: &str, nonce: &str) -> Option<String> {
    let gens: BTreeSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .collect();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                if rb.role.name != owner {
                    continue;
                }
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && expr_references(&b.value, nonce)
                        && gens.iter().any(|g| expr_references(&b.value, g))
                    {
                        return Some(b.name.name.clone());
                    }
                }
            }
        }
    }
    None
}

/// Map one payload argument of the challenge hash to an atom the forger can
/// resolve. Only the statement and integer literals are supported; anything
/// else (wire values, hashes) is outside the forger's fragment and yields
/// `None`, which degrades the soundness goal to `UNKNOWN`.
fn hash_arg_atom(
    e: &Expr,
    owner: &str,
    statement: &str,
    slots: &[(usize, String, String)],
) -> Option<DAtom> {
    match &e.kind {
        ExprKind::Int(n) => Some(DAtom::Const(Scalar::from(*n))),
        ExprKind::Ident(n) if n == statement => Some(DAtom::Item(ItemPath::Public {
            role: owner.to_string(),
            var: n.clone(),
        })),
        // A wire value the forger leaves untouched: the payload is then exactly
        // what the verifier will hash. Anything else (a value the forger also
        // rewrites) would make the challenge unknown, and the confirmed-transcript
        // check below rejects the result rather than guessing.
        ExprKind::Ident(n) => {
            slot_index(slots, owner, n).map(|slot| DAtom::Item(ItemPath::Wire { slot }))
        }
        _ => None,
    }
}

/// Classify a response's challenge: a `hash_scalar` call must bind both the
/// commitment and (when the verifier does not hold it) the statement, or the
/// rewind extractor would report a false `HOLDS`. Also returns the challenge's
/// tag and payload when it is a `hash_scalar` call, so the forger can recompute
/// it concretely.
#[allow(clippy::too_many_arguments)]
fn classify_challenge(
    proto: &Protocol,
    owner: &str,
    challenge: &Expr,
    statement_vars: &[String],
    trusted: bool,
    _response: &str,
    commitment: Option<&str>,
) -> (SoundnessGate, Option<ChallengeForm>) {
    // Resolve the challenge through its binding chain first: `let c = c0` must not
    // hide what `c0` hashes, or a weak challenge reaches the extractor through an
    // alias.
    let mut resolved: &Expr = challenge;
    for _ in 0..16 {
        let ExprKind::Ident(n) = &resolved.kind else {
            break;
        };
        let Some(value) = find_binding_value(proto, owner, n) else {
            break;
        };
        resolved = value;
    }
    // An interactive challenge is the verifier's own random value, and the rewind
    // extractor already separates interactive from no-challenge proofs.
    if owner_receives(proto, owner, resolved) {
        return (SoundnessGate::Pass, None);
    }
    let Some(form) = linear_challenge(proto, owner, challenge, 0) else {
        // Not a form this check can read linearly. If it still contains exactly one
        // hash call, classify that hash by name: a payload that binds the commitment
        // stays with the rewind extractor (an OR-proof branch simulation, say), and
        // one that does not is immediately reported as not binding. Guessing `Pass`
        // for the rest is how a forgeable challenge reaches the extractor.
        let Some((tag, payload)) = single_hash_call(proto, owner, challenge, 0) else {
            return (SoundnessGate::ChallengeUnreadable, None);
        };
        let mut refs = BTreeSet::new();
        for a in &payload {
            expr_refs(a, &mut refs);
        }
        let binds_commitment = commitment.is_some_and(|c| refs.contains(c));
        let binds_statement = refs.iter().any(|n| statement_vars.contains(n));
        let form = ChallengeForm {
            hash: Some((tag, payload)),
            hash_coef: Scalar::ONE,
            constant: Scalar::ZERO,
        };
        return if !binds_commitment {
            (SoundnessGate::ChallengeNotBoundToCommitment, Some(form))
        } else if !binds_statement && !trusted {
            // The same statement test as the linear branch: a challenge that binds
            // the commitment but not the statement lets a forger choose both wires.
            (SoundnessGate::StatementNotBound, Some(form))
        } else {
            (SoundnessGate::Pass, Some(form))
        };
    };
    let Some((_tag, payload)) = form.hash.clone() else {
        return (SoundnessGate::ConstantChallenge(form.constant), Some(form));
    };

    let mut refs = BTreeSet::new();
    for a in &payload {
        expr_refs(a, &mut refs);
    }
    if refs.is_empty() {
        return (SoundnessGate::ChallengeNotBoundToCommitment, Some(form));
    }
    // The challenge must hash the commitment the owner actually built from its
    // nonce. Any other owner wire (a decoy scalar, say) binds nothing the
    // verifier's equation depends on, so it cannot discharge this precondition.
    let Some(commitment) = commitment else {
        return (SoundnessGate::CommitmentUnknown, Some(form));
    };
    let commitment_ref = refs.contains(commitment);
    let statement_ref = refs.iter().any(|n| statement_vars.contains(n));
    if !commitment_ref {
        return (SoundnessGate::ChallengeNotBoundToCommitment, Some(form));
    }
    if !statement_ref && !trusted {
        return (SoundnessGate::StatementNotBound, Some(form));
    }
    (SoundnessGate::Pass, Some(form))
}

fn analyze_soundness(
    proto: &Protocol,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> SoundnessShape {
    let mut shape = SoundnessShape {
        gate: SoundnessGate::Pass,
        statement: None,
        response: None,
        commitment: None,
        challenge: None,
        challenge_form: None,
    };

    if verifier_verify_is_vacuous(proto, verifier) {
        shape.gate = SoundnessGate::VacuousVerify;
    }

    let statement_vars = owner_statement_vars(proto, owner, witness);
    shape.statement = statement_vars.first().cloned();
    let trusted = statement_vars
        .iter()
        .any(|s| verifier_trusts(proto, verifier, owner, s));

    let mut response: Option<(String, Option<String>, Option<&Expr>)> = None;
    'steps: for st in &proto.steps {
        for it in &st.items {
            let StepItem::RoleBlock(rb) = it else {
                continue;
            };
            if rb.role.name != owner {
                continue;
            }
            for s in &rb.stmts {
                let LocalStmt::Binding(b) = s else { continue };
                if expr_references(&b.value, witness) {
                    let (nonce, challenge) = response_parts(&b.value, witness);
                    response = Some((b.name.name.clone(), nonce, challenge));
                    break 'steps;
                }
            }
        }
    }

    let Some((response_var, nonce, challenge_expr)) = response else {
        return shape;
    };
    shape.response = Some(response_var.clone());
    if let Some(n) = &nonce {
        shape.commitment = find_commitment(proto, owner, n);
    }
    let Some(challenge_expr) = challenge_expr else {
        return shape;
    };
    if let ExprKind::Ident(n) = &challenge_expr.kind {
        shape.challenge = Some(n.clone());
    }

    // A verify block that does not read both the commitment and the response
    // accepts a transcript the sender's constraint cannot tie together, which is
    // exactly the vacuity this gate exists to catch.
    if shape.gate != SoundnessGate::VacuousVerify {
        let refs = verifier_assert_refs(proto, verifier);
        let reads_both = shape.response.as_ref().is_some_and(|r| refs.contains(r))
            && shape.commitment.as_ref().is_some_and(|c| refs.contains(c));
        if !reads_both {
            shape.gate = SoundnessGate::VacuousVerify;
        }
    }

    if shape.gate != SoundnessGate::VacuousVerify {
        let (gate, hash) = classify_challenge(
            proto,
            owner,
            challenge_expr,
            &statement_vars,
            trusted,
            &response_var,
            shape.commitment.as_deref(),
        );
        shape.gate = gate;
        shape.challenge_form = hash;
    }
    shape
}

/// The facts the rewind `Attack` summary claims, checked against the run that was
/// already produced: both sessions accept, the challenge differs, and the nonce the
/// response uses is the one session 1 replayed. `Err` names the missing fact; the
/// caller reports `UNKNOWN` rather than claiming an extractor that is not there.
fn two_session_facts(
    proto: &Protocol,
    run: &RunData<'_, impl RngCore + CryptoRng>,
    verifier: &str,
    owner: &str,
    witness: &str,
) -> Result<(), String> {
    if !run.accepted[1].contains(verifier) {
        return Err(format!(
            "the attacker-programmed session is not accepted by {verifier}, so there is no second accepting transcript"
        ));
    }
    // The response names its nonce and its challenge; `analyze_soundness` uses the
    // same split, and only a direct `random(...)` binding is replayed by the cache.
    let mut response: Option<(String, Option<String>, Option<String>)> = None;
    'steps: for st in &proto.steps {
        for it in &st.items {
            let StepItem::RoleBlock(rb) = it else {
                continue;
            };
            if rb.role.name != owner {
                continue;
            }
            for s in &rb.stmts {
                let LocalStmt::Binding(b) = s else { continue };
                if expr_references(&b.value, witness) {
                    let (nonce, challenge) = response_parts(&b.value, witness);
                    response = Some((b.name.name.clone(), nonce, challenge.and_then(ident_name)));
                    break 'steps;
                }
            }
        }
    }
    let Some((_, nonce, challenge)) = response else {
        return Err("the response names no nonce or challenge to compare".into());
    };
    let value = |session: usize, name: &str| {
        run.envs
            .get(session)
            .and_then(|e| e.get(owner))
            .and_then(|e| e.get(name))
            .map(|d| d.val.clone())
    };
    if let Some(nonce) = nonce {
        let Some(_) = value(0, &nonce) else {
            return Err(format!("{owner}.{nonce} is missing from session 0"));
        };
        match (value(0, &nonce), value(1, &nonce)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => {
                return Err(format!(
                    "the two sessions do not share the nonce {owner}.{nonce}, so they are not a rewind pair"
                ));
            }
            _ => {
                return Err(format!(
                    "{owner}.{nonce} is missing from one of the two sessions"
                ));
            }
        }
    }
    match challenge {
        Some(name) => match (value(0, &name), value(1, &name)) {
            (Some(a), Some(b)) if a != b => Ok(()),
            (Some(_), Some(_)) => Err(format!(
                "the attacker-programmed session repeats the challenge {owner}.{name}, so the pair does not differ"
            )),
            _ => Err(format!(
                "{owner}.{name} is missing from one of the two sessions"
            )),
        },
        // A challenge that is not a binding cannot be shown to differ between the
        // two runs, so the summary's claim is not established.
        None => {
            Err("the challenge is not bound by a name the two sessions can be compared on".into())
        }
    }
}

/// Construct and concretely confirm a transcript the verifier accepts without
/// the witness, for a weak soundness shape. Returns the confirmed `ATTACK`, or
/// `None` when no forger could be built (the caller then degrades to `UNKNOWN`).
fn forge_soundness<R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &mut R,
    verifier: &str,
    owner: &str,
    witness: &str,
    shape: &SoundnessShape,
) -> Option<Verdict> {
    if !derived_terms_allowed(proto) {
        return None;
    }
    let slots = owner_wire_slots(proto);
    let nslots = send_slots(proto).len();
    let mut config: Vec<Opt> = vec![Opt::Honest; nslots];
    let mut derivation: Vec<String> = Vec::new();
    let summary: String;
    match shape.gate {
        SoundnessGate::VacuousVerify | SoundnessGate::StatementNotBound => {
            for (k, _var, from) in &slots {
                if from == owner {
                    config[*k] = Opt::Identity;
                }
            }
            summary = if shape.gate == SoundnessGate::VacuousVerify {
                format!(
                    "{verifier}'s verify block does not constrain the proof, so it accepts a transcript no {owner} session produced (confirmed against concrete values)"
                )
            } else {
                format!(
                    "the Fiat-Shamir challenge does not bind the statement and {verifier} does not hold it, so a forger substitutes its own statement and is accepted without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            };
        }
        SoundnessGate::ChallengeNotBoundToCommitment | SoundnessGate::ConstantChallenge(_) => {
            let statement = shape.statement.as_ref()?;
            let commitment = shape.commitment.as_ref()?;
            let response = shape.response.as_ref()?;
            let form = shape.challenge_form.as_ref()?;
            let statement_atom = DAtom::Item(ItemPath::Public {
                role: owner.to_string(),
                var: statement.clone(),
            });
            let mut terms = Vec::new();
            if let Some((tag, payload)) = &form.hash
                && form.hash_coef != Scalar::ZERO
            {
                let mut arg_atoms = Vec::with_capacity(payload.len());
                for a in payload {
                    arg_atoms.push(hash_arg_atom(a, owner, statement, &slots)?);
                }
                terms.push(DerivTerm {
                    atom: DAtom::Mul(
                        Box::new(DAtom::HashScalar {
                            tag: tag.clone(),
                            args: arg_atoms,
                        }),
                        Box::new(statement_atom.clone()),
                    ),
                    coef: -form.hash_coef,
                });
            }
            if form.constant != Scalar::ZERO || terms.is_empty() {
                terms.push(DerivTerm {
                    atom: statement_atom,
                    coef: -form.constant,
                });
            }
            let mut shown = Vec::new();
            if form.hash.is_some() && form.hash_coef != Scalar::ZERO {
                shown.push("c".to_string());
            }
            if form.constant != Scalar::ZERO || shown.is_empty() {
                shown.push(
                    scalar_small_int(&form.constant)
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "<constant>".into()),
                );
            }
            let coefficient = if shown.len() == 1 {
                format!("-{}", shown[0])
            } else {
                format!("-({})", shown.join(" + "))
            };
            let text = format!("{commitment}' = {coefficient}*{statement}");
            let deriv = Deriv {
                point: true,
                terms,
                text: text.clone(),
            };
            config[slot_index(&slots, owner, commitment)?] = Opt::Derived(deriv);
            config[slot_index(&slots, owner, response)?] = Opt::Identity;
            derivation = vec![format!("{response}' = 0"), text];
            summary = if form.hash.is_some() && form.hash_coef != Scalar::ZERO {
                format!(
                    "the Fiat-Shamir challenge does not bind the commitment, so a forger makes {verifier} accept without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            } else {
                format!(
                    "the challenge is known before the commitment, so a forger makes {verifier} accept without knowing {owner}.{witness} (confirmed against concrete values)"
                )
            };
        }
        SoundnessGate::Pass
        | SoundnessGate::CommitmentUnknown
        | SoundnessGate::ChallengeUnreadable => return None,
    }
    let run = simulate(proto, rng, 1, &config, None, None).ok()?;
    if !run.accepted[0].contains(verifier) {
        return None;
    }
    Some(Verdict::Attack {
        summary,
        trace: trace_of(&run),
        derivation,
    })
}

pub fn attack<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let mut settings = Settings {
        sessions: 1,
        passive: false,
        corrupt: BTreeSet::new(),
        leaks: Vec::new(),
    };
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
            settings
                .leaks
                .push((l.owner.name.clone(), l.var.name.clone()));
        }
    }
    for g in &proto.goals {
        match &g.kind {
            GoalKind::Secrecy { owner, .. } | GoalKind::ZeroKnowledge { owner, .. } => {
                role_exists(proto, owner)?
            }
            GoalKind::Agreement { verifier, peer, .. } => {
                role_exists(proto, verifier)?;
                role_exists(proto, peer)?;
            }
            GoalKind::Soundness {
                verifier, owner, ..
            } => {
                role_exists(proto, verifier)?;
                role_exists(proto, owner)?;
            }
            GoalKind::Never { .. } => {}
        }
        let needs_verify = match &g.kind {
            GoalKind::Agreement { verifier, .. } | GoalKind::Soundness { verifier, .. } => {
                Some(verifier)
            }
            _ => None,
        };
        if let Some(v) = needs_verify
            && !proto
                .verifies
                .iter()
                .any(|d| d.role.as_ref().is_some_and(|r| r.name == v.name))
        {
            return Err(Diagnostic::error(
                format!(
                    "`{}` has no `verify {}` block, so it has no acceptance condition",
                    v.name, v.name
                ),
                v.span,
            )
            .with_help("a role accepts when every assert in its `verify` block holds"));
        }
    }

    // Resolve every role reference and reject generator shadowing before any
    // symbolic simulation can index a missing role or expand a shadowed
    // generator into an unbounded polynomial.
    for r in &proto.roles {
        for it in &r.items {
            match it {
                RoleItem::Knows(k) => role_exists(proto, &k.owner)?,
                RoleItem::Binding(_) => {}
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) => role_exists(proto, &rb.role)?,
                StepItem::Send(sd) => {
                    role_exists(proto, &sd.from)?;
                    role_exists(proto, &sd.to)?;
                }
            }
        }
    }
    for v in &proto.verifies {
        if let Some(r) = &v.role {
            role_exists(proto, r)?;
        }
    }
    let slots = send_slots(proto);
    let gen_name = proto
        .groups
        .first()
        .map(|g| g.generator.name.clone())
        .unwrap_or_else(|| "G".into());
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
    let configs = if exhaustive {
        total as usize
    } else {
        options.budget
    };

    let mut results: Vec<Option<Verdict>> = vec![None; proto.goals.len()];
    let mut notes: Vec<String> = Vec::new();
    let no_corrupt = BTreeSet::new();

    // validate goal variables against an honest baseline run
    {
        let base = match simulate(proto, rng, settings.sessions, &[], None, None) {
            Ok(run) => run,
            Err(m) => {
                let msg = if let Some(b) = shadowed_generator_binding(proto) {
                    format!(
                        "binding `{}` shadows the generator `{}` ({m})",
                        b.name.name, b.name.name
                    )
                } else {
                    m
                };
                return Err(Diagnostic::error(msg, proto.span));
            }
        };
        for g in &proto.goals {
            match &g.kind {
                GoalKind::Secrecy { owner, var, .. } | GoalKind::ZeroKnowledge { owner, var } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            format!(
                                "role `{}` never holds a value named `{}`",
                                owner.name, var.name
                            ),
                            var.span,
                        ));
                    }
                }
                GoalKind::Soundness { owner, var, .. } => {
                    if targets(&base, &owner.name, &var.name).is_empty() {
                        return Err(Diagnostic::error(
                            format!(
                                "role `{}` never holds a value named `{}`",
                                owner.name, var.name
                            ),
                            var.span,
                        ));
                    }
                }
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    ..
                } => {
                    for v in vars {
                        for r in [verifier, peer] {
                            if base.envs[0]
                                .get(&r.name)
                                .and_then(|e| e.get(&v.name))
                                .is_none()
                            {
                                return Err(Diagnostic::error(
                                    format!(
                                        "role `{}` never holds a value named `{}`",
                                        r.name, v.name
                                    ),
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
            GoalKind::ZeroKnowledge { .. } => results[i] = Some(Verdict::Unsupported(
                "simulator construction is not implemented yet; the goal parses but is not checked"
                    .into(),
            )),
            GoalKind::Never { .. } => {
                results[i] = Some(Verdict::Unsupported(
                    "trace predicates are not implemented yet; the goal parses but is not checked"
                        .into(),
                ))
            }
            GoalKind::Secrecy { owner, .. } if settings.corrupt.contains(&owner.name) => {
                results[i] = Some(Verdict::Vacuous(format!(
                    "{} is corrupted by the threat model",
                    owner.name
                )))
            }
            GoalKind::Agreement { peer, verifier, .. }
                if settings.corrupt.contains(&peer.name)
                    || settings.corrupt.contains(&verifier.name) =>
            {
                results[i] = Some(Verdict::Vacuous(
                    "a corrupted role takes part in the goal".into(),
                ))
            }
            _ => {}
        }
    }

    let active_goal_count = results.iter().filter(|r| r.is_none()).count().max(1);
    let per_goal_work = MAX_ATTACK_WORK / active_goal_count;
    let goal_work: Vec<WorkBudget> = (0..proto.goals.len())
        .map(|_| WorkBudget::new(per_goal_work))
        .collect();

    let mut menu_explored = 0usize;
    let mut product_cut = vec![false; proto.goals.len()];
    let mut fragment_cut: Vec<Option<String>> = vec![None; proto.goals.len()];
    let coverage_gap: Vec<Option<String>> = proto
        .goals
        .iter()
        .map(|g| agreement_coverage_gap(proto, &g.kind))
        .collect();
    for idx in 0..configs {
        if results
            .iter()
            .enumerate()
            .zip(&proto.goals)
            .all(|((i, r), g)| {
                r.is_some()
                    || matches!(g.kind, GoalKind::Soundness { .. })
                    || (matches!(g.kind, GoalKind::Secrecy { .. })
                        && product_cut[i]
                        && goal_work[i].exhausted())
            })
        {
            break;
        }
        let mut config = vec![Opt::Honest; total_slots];
        if idx > 0 {
            if exhaustive {
                let mut n = idx;
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    *slot = opts[n % opts.len()].clone();
                    n /= opts.len();
                }
            } else {
                for (k, slot) in config.iter_mut().enumerate() {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    *slot = opts[(rng.next_u64() as usize) % opts.len()].clone();
                }
            }
        }
        let run = simulate(proto, rng, settings.sessions, &config, None, None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        menu_explored += 1;
        for (i, g) in proto.goals.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            let found = match &g.kind {
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                } => {
                    if goal_work[i].exhausted() {
                        product_cut[i] = true;
                        continue;
                    }
                    let spec = KnowledgeSpec {
                        corrupt: &settings.corrupt,
                        leaks: &settings.leaks,
                        forward: *forward,
                    };
                    let (found, cut, gap) =
                        check_secrecy(&run, &spec, &owner.name, &var.name, goal_work[i].clone());
                    if cut {
                        product_cut[i] = true;
                    }
                    if found.is_none() && gap.is_some() {
                        fragment_cut[i] = gap;
                    }
                    found
                }
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                } => {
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

    // Secrecy is a span question rather than an acceptance condition, so it is
    // not solved for attacker terms the way forgeries are. Instead the search
    // tries delivering constants drawn from the protocol's own literals and a
    // small fixed set, one slot at a time; the bounds print how many such
    // strategies were tried.
    let mut secrecy_extra = 0usize;
    let mut secrecy_extra_cap_hit = false;
    let secrecy_cap = options.budget.min(MAX_SECRECY_EXTRA);
    let pending_secrecy = |results: &[Option<Verdict>]| {
        proto.goals.iter().enumerate().any(|(i, g)| {
            results[i].is_none()
                && matches!(g.kind, GoalKind::Secrecy { .. })
                && !goal_work[i].exhausted()
        })
    };
    if !settings.passive && derived_terms_allowed(proto) && pending_secrecy(&results) {
        let constants = secrecy_constants(proto);
        let honest_config = vec![Opt::Honest; total_slots];
        if let Ok(honest) = simulate(proto, rng, settings.sessions, &honest_config, None, None) {
            let slot_info: Vec<(usize, String, bool)> = honest
                .wires
                .iter()
                .filter(|w| matches!(w.sent.val, Value::Scalar(_) | Value::Point(_)))
                .map(|w| {
                    (
                        w.slot_index,
                        w.var.clone(),
                        matches!(w.sent.val, Value::Point(_)),
                    )
                })
                .collect();
            let mut attempts = 0usize;
            'slots: for (k, var, is_point) in slot_info {
                if k >= total_slots {
                    continue;
                }
                for c in &constants {
                    if !pending_secrecy(&results) {
                        break 'slots;
                    }
                    if attempts >= secrecy_cap {
                        secrecy_extra_cap_hit = true;
                        break 'slots;
                    }
                    attempts += 1;
                    let d = constant_deriv(&var, is_point, *c, &gen_name);
                    let mut config = vec![Opt::Honest; total_slots];
                    config[k] = Opt::Derived(d.clone());
                    let Ok(run) = simulate(proto, rng, settings.sessions, &config, None, None)
                    else {
                        continue;
                    };
                    secrecy_extra += 1;
                    for (i, g) in proto.goals.iter().enumerate() {
                        if results[i].is_some() {
                            continue;
                        }
                        let GoalKind::Secrecy {
                            owner,
                            var,
                            forward,
                        } = &g.kind
                        else {
                            continue;
                        };
                        if goal_work[i].exhausted() {
                            product_cut[i] = true;
                            continue;
                        }
                        let spec = KnowledgeSpec {
                            corrupt: &settings.corrupt,
                            leaks: &settings.leaks,
                            forward: *forward,
                        };
                        let (found, cut, gap) = check_secrecy(
                            &run,
                            &spec,
                            &owner.name,
                            &var.name,
                            goal_work[i].clone(),
                        );
                        if cut {
                            product_cut[i] = true;
                        }
                        if found.is_none() && gap.is_some() {
                            fragment_cut[i] = gap;
                        }
                        if let Some(found) = found {
                            match found {
                                Verdict::Attack { summary, trace, .. } => {
                                    let how = d.describe();
                                    results[i] = Some(Verdict::Attack {
                                        summary: format!("{summary}; attacker delivered {how}"),
                                        trace,
                                        derivation: vec![how],
                                    });
                                }
                                other => results[i] = Some(other),
                            }
                        }
                    }
                }
            }
        }
    }

    // Best-effort derivation-based attack finder: for each agreement goal, try
    // to solve the verifier's acceptance condition for messages drawn from the
    // span of what the attacker knows, then replay each candidate concretely.
    // A derivation is only ever reported once the replayed TARGET session
    // accepts and violates agreement; a miss is never evidence of absence and
    // never turns the menu's search into a completeness claim.
    let mut deriv_state: Vec<DerivState> = vec![DerivState::NotRun; proto.goals.len()];
    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Agreement {
            verifier,
            peer,
            vars,
            injective,
        } = &g.kind
        else {
            continue;
        };
        if matches!(
            results[i],
            Some(Verdict::Vacuous(_)) | Some(Verdict::Unsupported(_))
        ) {
            continue;
        }
        if let Err(reason) = in_fragment(proto, &verifier.name) {
            deriv_state[i] = DerivState::NotApplicable(reason);
            continue;
        }
        let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
        let spec = KnowledgeSpec {
            corrupt: &settings.corrupt,
            leaks: &settings.leaks,
            forward: false,
        };
        let mut state = DerivState::Tried;
        for target in 0..settings.sessions {
            match derive_for_session(
                proto,
                rng,
                settings.sessions,
                &spec,
                &verifier.name,
                &peer.name,
                &names,
                *injective,
                target,
                goal_work[i].clone(),
            ) {
                DerivOutcome::Found(deliveries, text) => {
                    let mut config = vec![Opt::Honest; total_slots];
                    for (k, opt) in deliveries {
                        if k < config.len() {
                            config[k] = opt;
                        }
                    }
                    let Ok(run) = simulate(proto, rng, settings.sessions, &config, None, None)
                    else {
                        if matches!(state, DerivState::Tried) {
                            state = DerivState::Stopped(
                                "a derived delivery could not be replayed on the final run".into(),
                            );
                        }
                        continue;
                    };
                    // Confirm on the TARGET session itself: it must accept and
                    // the target session must violate agreement.
                    if !agreement_violated_target(
                        &run,
                        &verifier.name,
                        &peer.name,
                        &names,
                        *injective,
                        target,
                    ) {
                        if matches!(state, DerivState::Tried) {
                            state = DerivState::Stopped(
                                "a derived delivery accepted but no longer violated agreement on the target session".into(),
                            );
                        }
                        continue;
                    }
                    let detail: Vec<String> = names
                        .iter()
                        .map(|n| {
                            let d = run.envs[target][&verifier.name]
                                .get(n)
                                .map(|d| d.val.display())
                                .unwrap_or_default();
                            format!("{n} = {d}")
                        })
                        .collect();
                    let peer_matches = (0..settings.sessions).any(|p| {
                        names.iter().all(|n| {
                            match (
                                run.envs[target][&verifier.name].get(n),
                                run.envs[p][&peer.name].get(n),
                            ) {
                                (Some(a), Some(b)) => a.val == b.val,
                                _ => false,
                            }
                        })
                    });
                    let summary = format!(
                        "{} (session {}) accepted with {{{}}} but {}{} session ran with those values",
                        verifier.name,
                        target,
                        detail.join(", "),
                        if *injective && peer_matches {
                            "no distinct "
                        } else {
                            "no "
                        },
                        peer.name
                    );
                    let trace = trace_of(&run);
                    results[i] = Some(match results[i].take() {
                        Some(Verdict::Attack {
                            summary: old,
                            trace: old_trace,
                            ..
                        }) => Verdict::Attack {
                            summary: format!(
                                "{old}; a derivation search independently confirmed a forgery for the same goal: {}",
                                text.join(", ")
                            ),
                            trace: old_trace,
                            derivation: text,
                        },
                        _ => Verdict::Attack {
                            summary,
                            trace,
                            derivation: text,
                        },
                    });
                    state = DerivState::Found;
                    break;
                }
                DerivOutcome::NoAttack => {}
                DerivOutcome::BudgetCut(why) => {
                    if !matches!(state, DerivState::Found | DerivState::BudgetCut(_)) {
                        state = DerivState::BudgetCut(why);
                    }
                }
                DerivOutcome::Stopped(why) => {
                    if matches!(state, DerivState::Tried) {
                        state = DerivState::Stopped(why);
                    }
                }
            }
        }
        deriv_state[i] = state;
    }

    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Soundness {
            verifier,
            owner,
            var,
        } = &g.kind
        else {
            continue;
        };
        if settings.corrupt.contains(&verifier.name) {
            results[i] = Some(Verdict::Vacuous(format!(
                "{} is corrupted by the threat model",
                verifier.name
            )));
            continue;
        }
        // The rewind extractor is only meaningful when the proof structure is
        // sound: the verify block must constrain the proof and the challenge
        // must bind commitment and statement. Otherwise try to forge a
        // transcript the verifier accepts without the witness, and never let
        // the extractor report HOLDS on a weak challenge.
        let shape = analyze_soundness(proto, &verifier.name, &owner.name, &var.name);
        if shape.gate != SoundnessGate::Pass {
            match forge_soundness(proto, rng, &verifier.name, &owner.name, &var.name, &shape) {
                Some(attack) => {
                    results[i] = Some(attack);
                }
                None => {
                    results[i] = Some(Verdict::Unknown(format!(
                        "soundness declined: {}; no forger could construct a confirming transcript",
                        shape.gate.reason()
                    )));
                }
            }
            continue;
        }
        let config: Vec<Opt> = (0..2 * nslots)
            .map(|k| {
                if k >= nslots && slots[k - nslots].1 == owner.name {
                    Opt::Chosen
                } else {
                    Opt::Honest
                }
            })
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
        let spec = KnowledgeSpec {
            corrupt: &no_corrupt,
            leaks: &[],
            forward: false,
        };
        let mut know = build_knowledge_with_budget(&run, &spec, goal_work[i].clone());
        if let Err(why) = two_session_facts(proto, &run, &verifier.name, &owner.name, &var.name) {
            results[i] = Some(Verdict::Unknown(format!("soundness declined: {why}")));
            continue;
        }
        let target = run
            .longterm
            .get(&owner.name)
            .and_then(|e| e.get(&var.name))
            .cloned()
            .or_else(|| {
                run.envs[0]
                    .get(&owner.name)
                    .and_then(|e| e.get(&var.name))
                    .cloned()
            });
        let Some(target) = target else {
            results[i] = Some(Verdict::Unknown(format!(
                "{} never holds a value named `{}` in the extractor run",
                owner.name, var.name
            )));
            continue;
        };
        results[i] = Some(if know.derivable(&target.sym) {
            match know.explain(&target) {
                Some((how, true)) => Verdict::Holds(format!(
                    "rewinding extractor recovers {}.{}: {how} (confirmed against concrete values)",
                    owner.name, var.name
                )),
                Some((how, false)) => Verdict::Unknown(format!(
                    "the extractor derives {}.{} ({how}) but the concrete check failed",
                    owner.name, var.name
                )),
                None => Verdict::Unknown(format!(
                    "the extractor derives {}.{} but has no derivation to confirm",
                    owner.name, var.name
                )),
            }
        } else if know.is_truncated() {
            product_cut[i] = true;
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

    for (i, cut) in product_cut.iter().enumerate() {
        if *cut {
            notes.push(format!(
                "the attacker's scalar product closure hit its budget ({}); `{}` is reported UNKNOWN rather than deciding the goal while its product closure is incomplete",
                product_bounds(),
                describe(&proto.goals[i])
            ));
        }
    }
    if secrecy_extra_cap_hit {
        notes.push(format!(
            "the secrecy constant-delivery search hit its budget ({secrecy_cap} deliveries); unresolved secrecy goals are reported UNKNOWN rather than HOLDS"
        ));
    }
    let menu_bounds = format!(
        "{} session(s), {} network, {} input strategies/slot, {} configuration(s) {}",
        settings.sessions,
        if settings.passive {
            "passive"
        } else {
            "active"
        },
        if settings.passive {
            1
        } else {
            4 + settings.sessions.saturating_sub(1)
        },
        menu_explored,
        if exhaustive {
            "(exhaustive)"
        } else {
            "(random sample)"
        }
    );
    for (g, st) in proto.goals.iter().zip(&deriv_state) {
        match st {
            DerivState::BudgetCut(why) => notes.push(format!(
                "the best-effort derivation search for `{}` hit a budget: {why}",
                describe(g)
            )),
            DerivState::Stopped(why) => notes.push(format!(
                "the best-effort derivation search for `{}` stopped early: {why}",
                describe(g)
            )),
            DerivState::NotApplicable(why) => notes.push(format!(
                "derivation search not applied for `{}`: {why}",
                describe(g)
            )),
            _ => {}
        }
    }
    let results = proto
        .goals
        .iter()
        .zip(results)
        .zip(&deriv_state)
        .zip(&product_cut)
        .zip(&fragment_cut)
        .zip(&coverage_gap)
        .map(|(((((g, r), st), cut), fragment), coverage)| GoalResult {
            goal: describe(g),
            span: g.span,
            verdict: r.unwrap_or_else(|| {
                let methods_secrecy = matches!(g.kind, GoalKind::Secrecy { .. }) && secrecy_extra > 0;
                if *cut {
                    return Verdict::Unknown(format!(
                        "no attack found, but the scalar product closure hit its budget ({}): {menu_bounds}",
                        product_bounds()
                    ));
                }
                if let Some(why) = fragment {
                    return Verdict::Unknown(format!(
                        "no attack found, but the affine closure cannot be shown complete for this goal: {why}: {menu_bounds}"
                    ));
                }
                if let Some(why) = &coverage {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search does not cover this goal: {why}: {menu_bounds}"
                    ));
                }
                // The per-slot menu only replays, replaces or offsets one wire value
                // at a time; it never computes a delivery from other values. Inside
                // the derivation-search fragment that synthesis is attempted; outside
                // it (a hash, hash_scalar or inv the verifier's acceptance may depend
                // on, a step assert, several verify roles, a corrupt role or a leak,
                // several generators, ...) nothing synthesises an attacker-computed
                // delivery, so a menu miss is not evidence of agreement. A passive
                // network is the exception: every delivery is honest, so the menu's
                // single honest strategy per slot is the whole attacker.
                if matches!(g.kind, GoalKind::Agreement { .. })
                    && !settings.passive
                    && let DerivState::NotApplicable(why) = st
                {
                    return Verdict::Unknown(format!(
                        "no attack found, but the derivation search does not cover this protocol ({why}) and the per-slot menu cannot synthesise an attacker-computed delivery: {menu_bounds}"
                    ));
                }
                if secrecy_extra_cap_hit && matches!(g.kind, GoalKind::Secrecy { .. }) {
                    return Verdict::Unknown(format!(
                        "no attack found, but the secrecy constant-delivery search hit its budget ({secrecy_cap} deliveries): {menu_bounds}"
                    ));
                }
                if !exhaustive {
                    return Verdict::Unknown(format!(
                        "no attack found, but the search was sampled: {menu_bounds}"
                    ));
                }
                let mut bounds = menu_bounds.clone();
                if methods_secrecy {
                    bounds.push_str(
                        ", plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)",
                    );
                }
                if matches!(
                    st,
                    DerivState::Tried
                        | DerivState::Stopped(_)
                        | DerivState::BudgetCut(_)
                        | DerivState::Found
                ) {
                    bounds.push_str(
                        ", plus a best-effort (non-exhaustive) derivation search for linear acceptance conditions",
                    );
                }
                Verdict::Holds(format!("no attack found within bounds: {bounds}"))
            }),
        })
        .collect();
    if proto.goals.is_empty() {
        notes.push("no goals declared; add `goal ...;` lines to check something".into());
    }
    Ok(AttackReport {
        results,
        configs: menu_explored,
        exhaustive,
        sessions: settings.sessions,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn run_example(name: &str) -> AttackReport {
        let path = format!(
            "{}/../../examples/goals/{name}.mb",
            env!("CARGO_MANIFEST_DIR")
        );
        let src = std::fs::read_to_string(path).unwrap();
        let proto = crate::parser::parse_str(&src).expect("parse");
        attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
    }

    fn verdict<'a>(r: &'a AttackReport, prefix: &str) -> &'a Verdict {
        &r.results
            .iter()
            .find(|g| g.goal.starts_with(prefix))
            .unwrap_or_else(|| panic!("no goal {prefix}"))
            .verdict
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
        // Soundness fails closed: the rewind pair's second transcript is not
        // accepted, so the goal is UNKNOWN rather than an unjustified HOLDS.
        assert!(!is_attack(verdict(&r, "soundness")));
        assert!(matches!(verdict(&r, "soundness"), Verdict::Unknown(_)));
    }

    #[test]
    fn schnorr_transcript_is_malleable() {
        let r = run_example("schnorr");
        let Verdict::Attack { trace, .. } = verdict(&r, "agreement") else {
            panic!("expected attack")
        };
        assert!(trace.iter().any(|l| l.contains("TAMPERED")));
    }

    #[test]
    fn nonce_reuse_leaks_key() {
        let r = run_example("bad_nonce_reuse");
        let Verdict::Attack { summary, .. } = verdict(&r, "secrecy") else {
            panic!("expected attack")
        };
        assert!(
            summary.contains("confirmed against concrete values"),
            "{summary}"
        );
        assert!(
            summary.contains("s1") && summary.contains("s2"),
            "{summary}"
        );
    }

    #[test]
    fn mask_cancellation_leaks_key() {
        assert!(is_attack(verdict(
            &run_example("bad_mask_cancel"),
            "secrecy"
        )));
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
        let Verdict::Attack { trace, .. } = v else {
            panic!("expected attack")
        };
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
        // The programmed session is not accepted by the verifier, so no second
        // accepting transcript is established: fail closed, never HOLDS.
        assert!(!is_attack(verdict(&r, "soundness")));
        assert!(matches!(verdict(&r, "soundness"), Verdict::Unknown(_)));
    }

    #[test]
    fn proof_without_challenge_is_not_sound() {
        assert!(is_attack(verdict(
            &run_example("unsound_no_challenge"),
            "soundness"
        )));
    }

    #[test]
    fn unbound_acceptance_breaks_agreement() {
        assert!(is_attack(verdict(
            &run_example("unbound_echo"),
            "agreement"
        )));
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
        let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else {
            panic!("expected attack")
        };
        let joined = derivation.join(", ");
        assert!(
            joined.contains("R' = "),
            "the report must name how R was built: {joined}"
        );
        assert!(
            derivation.iter().all(|d| d.contains("' = ")),
            "every derivation must be of the form x' = ..: {joined}"
        );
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
        let Verdict::Attack {
            derivation, trace, ..
        } = verdict(&r, "agreement")
        else {
            panic!("expected the derivation search to forge an acceptance")
        };
        let joined = derivation.join(", ");
        assert!(
            joined.contains("X"),
            "the forgery must use the public key: {joined}"
        );
        assert!(
            joined.contains("R' = R"),
            "the forged commitment must be named: {joined}"
        );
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
        let Verdict::Attack { derivation, .. } = verdict(&r, "agreement") else {
            panic!("expected attack")
        };
        assert!(
            !derivation.is_empty() && derivation.iter().all(|d| d.contains("' = ")),
            "one derivation must satisfy both asserts: {derivation:?}"
        );
        assert!(is_attack(verdict(&r, "agreement")));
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
        assert!(
            !r.has_attack(),
            "a hashed transcript must not yield a forged acceptance"
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("derivation search not applied")),
            "the report must say the derivation search did not apply: {:?}",
            r.notes
        );
        // Fiat-Shamir Schnorr really holds, but nothing synthesised a hashed
        // delivery, so the menu's miss is not a HOLDS.
        match verdict(&r, "agreement") {
            Verdict::Unknown(msg) => {
                assert!(
                    msg.contains("derivation search does not cover this protocol"),
                    "{msg}"
                );
                assert!(
                    !msg.contains("plus a best-effort"),
                    "the search did not run: {msg}"
                );
            }
            other => panic!("an out-of-fragment agreement miss must be UNKNOWN: {other:?}"),
        }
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
            r.notes
                .iter()
                .any(|n| n.contains("product closure hit its budget")),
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
        assert!(
            !push_products(&mut sc, singles, false, &WorkBudget::unlimited()),
            "a small closure is complete"
        );
        assert!(sc.len() > singles, "and it does add products");

        let mut sc = vec![("1".to_string(), Poly::constant(Scalar::ONE), Scalar::ONE)];
        for i in 0..=MAX_PRODUCT_SINGLES {
            sc.push((format!("s{i}"), Poly::atom(i + 1), Scalar::ONE));
        }
        let singles = sc.len();
        assert!(
            push_products(&mut sc, singles, false, &WorkBudget::unlimited()),
            "an oversized closure must say so"
        );
    }

    fn report_of(src: &str) -> AttackReport {
        let proto = crate::parser::parse_str(src).expect("parse");
        attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack")
    }

    /// `s = inv(x)` on the wire: the attacker inverts it. Formerly a false HOLDS.
    #[test]
    fn an_observed_inverse_is_inverted() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let s = inv(x); } A -> B: s; }
              threat { network active; } goal secrecy A.x; }",
        );
        let Verdict::Attack { summary, .. } = verdict(&r, "secrecy A.x") else {
            panic!("expected attack: {:?}", r.results)
        };
        assert!(
            summary.contains("confirmed against concrete values"),
            "{summary}"
        );
        assert!(
            summary.contains("inversion step"),
            "the explanation must say an inversion was used: {summary}"
        );
    }

    /// `s = inv(x) + c` with `c` on the wire: `inv(x) = s - c`, then invert.
    #[test]
    fn an_inverse_behind_a_public_offset_is_inverted() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let c = random(Scalar); let s = inv(x) + c; } A -> B: c; A -> B: s; }
              threat { network active; } goal secrecy A.x; }",
        );
        assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
    }

    /// `s = inv(x + k)` with `k` on the wire: `x = inv(s) - k`.
    #[test]
    fn an_inverse_of_a_sum_is_inverted() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let k = random(Scalar); let s = inv(x + k); } A -> B: k; A -> B: s; }
              threat { network active; } goal secrecy A.x; }",
        );
        assert!(is_attack(verdict(&r, "secrecy A.x")), "{:?}", r.results);
    }

    /// `inv(x) + r` next to `x + r` gives a quadratic in `x` the span cannot
    /// see. The closure is not complete there, so the goal is UNKNOWN.
    #[test]
    fn an_underived_inverse_in_an_observed_row_is_not_holds() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let r = random(Scalar); let s = inv(x) + r; let t = x + r; } A -> B: s; A -> B: t; }
              threat { network active; } goal secrecy A.x; }",
        );
        match verdict(&r, "secrecy A.x") {
            Verdict::Unknown(why) => assert!(why.contains("inv(..)"), "{why}"),
            other => panic!("expected UNKNOWN: {other:?}"),
        }
        // `inv(x) * (x * G)` is `G`: the target itself hides the identity.
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let T = inv(x) * (x * G); } }
              threat { network active; } goal secrecy A.T; }",
        );
        assert!(
            matches!(verdict(&r, "secrecy A.T"), Verdict::Unknown(_)),
            "{:?}",
            r.results
        );
    }

    /// The verifier checks `t == inv(m)` on wire values; any `m'` with `inv(m')`
    /// forges it. The menu cannot compute `inv(m')`, so the goal is not HOLDS.
    #[test]
    fn an_inverse_tag_agreement_is_not_holds() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step s { A { let m = random(Scalar); let t = inv(m); } A -> B: m; A -> B: t; }
              verify B { assert t == inv(m); }
              threat { network active; } goal agreement B accepts with A on { m }; }",
        );
        let v = verdict(&r, "agreement");
        assert!(!is_holds(v), "{v:?}");
        if let Verdict::Unknown(why) = v {
            assert!(why.contains("derivation search does not cover"), "{why}");
        }
    }

    /// Unauthenticated DH then a keyed hash tag: the attacker delivers
    /// `Ap' = z*G` and computes the tag under `z*Bp`. Both the step-assert
    /// variant and the plain one must not be HOLDS.
    #[test]
    fn a_hash_tag_under_an_unauthenticated_dh_key_is_not_holds() {
        for src in [
            "protocol P { group G = Ristretto255; role A { secret a = random(Scalar); } role B { secret b = random(Scalar); }
              step ex { A { let Ap = a * G; } B { let Bp = b * G; } A -> B: Ap; B -> A: Bp; }
              step msg { A { let m = random(Scalar); let t = hash(\"mac\", a * Bp, m); } A -> B: m; reveal A -> B: t; }
              step chk { B { assert Ap != 0 * G; } }
              verify B { assert t == hash(\"mac\", b * Ap, m); }
              threat { network active; } goal agreement B accepts with A on { m }; }",
            "protocol P { group G = Ristretto255; role A { secret a = random(Scalar); } role B { secret b = random(Scalar); }
              step ex { A { let Ap = a * G; } B { let Bp = b * G; } A -> B: Ap; B -> A: Bp; }
              step msg { A { let m = random(Scalar); let t = hash(\"mac\", a * Bp, Ap, Bp, m); } A -> B: m; reveal A -> B: t; }
              verify B { assert t == hash(\"mac\", b * Ap, Ap, Bp, m); }
              threat { network active; } goal agreement B accepts with A on { m }; }",
        ] {
            let r = report_of(src);
            let v = verdict(&r, "agreement");
            assert!(!is_holds(v), "{v:?}");
        }
    }

    /// Protocols with no `inv` and no hash keep their HOLDS: the secrecy gate
    /// never fires without an `inv` atom, and a passive network's menu is the
    /// whole attacker even outside the derivation search's fragment.
    #[test]
    fn inv_free_and_passive_holds_are_unchanged() {
        let r = report_of(
            "protocol P { group G = Ristretto255; role A { secret x = random(Scalar); } role B { }
              step one { A { let X = x * G; } A -> B: X; }
              threat { network active; } goal secrecy A.x; }",
        );
        assert!(is_holds(verdict(&r, "secrecy A.x")), "{:?}", r.results);
        let r = report_of(
            "protocol P { group G = Ristretto255;
              role Prover { secret x = random(Scalar); public X = x * G; } role Verifier { knows Prover.X; }
              step prove { Prover { nonce k = random(Scalar); let R = k * G; let c = hash_scalar(\"fs\", X, R); let s = k + c * x; }
                Prover -> Verifier: R, s; }
              verify Verifier { assert s * G == R + hash_scalar(\"fs\", X, R) * X; }
              threat { network passive; } goal agreement Verifier accepts with Prover on { R, s }; }",
        );
        assert!(is_holds(verdict(&r, "agreement")), "{:?}", r.results);
        assert!(is_holds(verdict(&run_example("schnorr"), "secrecy")));
    }

    /// The inversion deduction and the `inv` gate only act on `inv` atoms, so no
    /// secrecy verdict of an `inv`-free corpus protocol may move. Every such
    /// verdict must equal the hand-derived ground truth, except the recorded
    /// pre-existing UNKNOWN in `replay_fs_verifier_nonce_ok.mb`.
    #[test]
    fn inv_free_corpus_secrecy_verdicts_are_unchanged() {
        let dir = format!("{}/../../examples/corpus", env!("CARGO_MANIFEST_DIR"));
        let truth = std::fs::read_to_string(format!("{dir}/expected-ground-truth.txt")).unwrap();
        let mut by_file: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for line in truth.lines() {
            let f: Vec<&str> = line.split('|').map(str::trim).collect();
            if line.trim_start().starts_with('#') || f.len() != 4 || f[1] != "attack" {
                continue;
            }
            if f[2].starts_with("secrecy ") {
                by_file
                    .entry(f[0].to_string())
                    .or_default()
                    .push((f[2].to_string(), f[3].to_string()));
            }
        }
        let known_open = [("replay_fs_verifier_nonce_ok.mb", "secrecy Prover.x")];
        let mut checked = 0;
        for (file, goals) in by_file {
            let src = std::fs::read_to_string(format!("{dir}/{file}")).unwrap();
            if src.contains("inv(") {
                continue;
            }
            let r = report_of(&src);
            for (goal, want) in goals {
                let got = &r
                    .results
                    .iter()
                    .find(|g| g.goal == goal)
                    .unwrap_or_else(|| panic!("{file}: no goal {goal}"))
                    .verdict;
                let got = match got {
                    Verdict::Holds(_) => "HOLDS",
                    Verdict::Attack { .. } => "ATTACK",
                    Verdict::Unknown(_) => "UNKNOWN",
                    Verdict::Unsupported(_) => "UNSUPPORTED",
                    Verdict::Vacuous(_) => "VACUOUS",
                };
                let want = if known_open.contains(&(file.as_str(), goal.as_str())) {
                    "UNKNOWN"
                } else {
                    want.as_str()
                };
                assert_eq!(got, want, "{file}: {goal}");
                checked += 1;
            }
        }
        assert!(checked > 20, "only {checked} secrecy goals checked");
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
#[cfg(test)]
#[path = "attack_deriv_tests.rs"]
mod deriv_tests;
#[cfg(test)]
#[path = "attack_linalg_tests.rs"]
mod linalg_tests;
