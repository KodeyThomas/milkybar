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
}

const MAX_SINGLES_FOR_PRODUCTS: usize = 14;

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
        if singles <= MAX_SINGLES_FOR_PRODUCTS {
            for i in 1..singles {
                for j in i..singles {
                    let p = sc[i].1.mul(&sc[j].1);
                    let v = sc[i].2 * sc[j].2;
                    let n = if track { format!("({})*({})", sc[i].0, sc[j].0) } else { String::new() };
                    sc.push((n, p, v));
                }
            }
        }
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Opt {
    Honest,
    Replay(usize),
    Chosen,
    Offset,
    Identity,
}

impl Opt {
    fn label(&self) -> String {
        match self {
            Opt::Honest => "honest".into(),
            Opt::Replay(j) => format!("REPLAYED from session {j}"),
            Opt::Chosen => "ATTACKER-CHOSEN value".into(),
            Opt::Offset => "TAMPERED (+1 / +G)".into(),
            Opt::Identity => "ATTACKER-CHOSEN zero/identity".into(),
        }
    }
}

struct Wire {
    session: usize,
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

fn simulate<'a, R: RngCore + CryptoRng>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt],
    rewind: Option<&str>,
) -> Result<RunData<'a, R>, String> {
    let mut ctx = Ctx {
        rng,
        atoms: Vec::new(),
        generators: proto.groups.iter().map(|g| g.generator.name.clone()).collect(),
        label: String::new(),
        program_oracle: false,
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
                            let opt = config.get(k).copied().unwrap_or(Opt::Honest);
                            let delivered = apply_opt(
                                &mut ctx, opt, &sent, &wires, s, &step.name.name, &sd.from.name, &sd.to.name, &var.name,
                            );
                            if !aborted.contains(&sd.to.name) {
                                senv.get_mut(&sd.to.name).unwrap().insert(var.name.clone(), delivered.clone());
                            }
                            wires.push(Wire {
                                session: s,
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
        accepted.push(acc);
        envs.push(senv);
    }

    Ok(RunData { ctx, longterm, envs, wires, accepted })
}

#[allow(clippy::too_many_arguments)]
fn apply_opt<R: RngCore + CryptoRng>(
    ctx: &mut Ctx<'_, R>,
    opt: Opt,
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
            .find(|w| w.session == j && w.step == step && w.from == from && w.to == to && w.var == var)
            .map(|w| w.sent.clone())
            .unwrap_or_else(|| honest.clone()),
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
// Goals
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Attack { summary: String, trace: Vec<String> },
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
) -> Option<Verdict> {
    let mut know = build_knowledge(run, publics, spec);
    for (name, t) in targets(run, owner, var) {
        if know.derivable(&t.sym) {
            let (how, confirmed) = know.explain(&t).unwrap_or(("derivable".into(), true));
            return Some(Verdict::Attack {
                summary: format!(
                    "adversary derives {name}: {how}{}",
                    if confirmed { " (confirmed against concrete values)" } else { " (CONCRETE CHECK FAILED)" }
                ),
                trace: trace_of(run),
            });
        }
    }
    None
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
        let base = simulate(proto, rng, settings.sessions, &[], None).map_err(|m| Diagnostic::error(m, proto.span))?;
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
                    config[k] = opts[n % opts.len()];
                    n /= opts.len();
                }
            } else {
                for k in 0..total_slots {
                    let opts = options_for(k / nslots.max(1), settings.passive);
                    config[k] = opts[(rng.next_u64() as usize) % opts.len()];
                }
            }
        }
        let run = simulate(proto, rng, settings.sessions, &config, None)
            .map_err(|m| Diagnostic::error(m, proto.span))?;
        explored += 1;
        for (i, g) in proto.goals.iter().enumerate() {
            if results[i].is_some() {
                continue;
            }
            let found = match &g.kind {
                GoalKind::Secrecy { owner, var, forward } => {
                    let spec = KnowledgeSpec { corrupt: &settings.corrupt, leaks: &settings.leaks, forward: *forward };
                    check_secrecy(&run, &publics, &spec, &owner.name, &var.name)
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

    for (i, g) in proto.goals.iter().enumerate() {
        let GoalKind::Soundness { verifier, owner, var } = &g.kind else { continue };
        if settings.corrupt.contains(&verifier.name) {
            results[i] = Some(Verdict::Vacuous(format!("{} is corrupted by the threat model", verifier.name)));
            continue;
        }
        let config: Vec<Opt> = (0..2 * nslots)
            .map(|k| if k >= nslots && slots[k - nslots].1 == owner.name { Opt::Chosen } else { Opt::Honest })
            .collect();
        let run = simulate(proto, rng, 2, &config, Some(&owner.name))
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
        results[i] = Some(if know.derivable(&target.sym) {
            let (how, ok) = know.explain(&target).unwrap_or(("derivable".into(), true));
            Verdict::Holds(format!(
                "rewinding extractor recovers {}.{}: {how}{}",
                owner.name,
                var.name,
                if ok { " (confirmed against concrete values)" } else { " (CONCRETE CHECK FAILED)" }
            ))
        } else {
            Verdict::Attack {
                summary: format!(
                    "no extractor: two accepting transcripts that share {}'s nonces but differ in its challenge do not determine {}.{}",
                    owner.name, owner.name, var.name
                ),
                trace: trace_of(&run),
            }
        });
    }

    let bounds = format!(
        "{} session(s), {} network, {} input strategies/slot, {} configuration(s) {}",
        settings.sessions,
        if settings.passive { "passive" } else { "active" },
        if settings.passive { 1 } else { 4 + settings.sessions.saturating_sub(1) },
        explored,
        if exhaustive { "(exhaustive)" } else { "(random sample)" }
    );
    let results = proto
        .goals
        .iter()
        .zip(results)
        .map(|(g, r)| GoalResult {
            goal: describe(g),
            span: g.span,
            verdict: r.unwrap_or_else(|| {
                if exhaustive {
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
