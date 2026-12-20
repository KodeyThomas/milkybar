use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Env, Ev, Poly, Sym, poly_mul_bounded};
use super::bytes::{self, Part};
use crate::ast::{BinaryOp, BindingStmt, Expr, ExprKind, Ident};
use crate::group::{Elem, Field, Fq, Profile};
use crate::term::{Value, apply_binary, hash};

/// Byte-string operations in a symbolic-only run, which needs atom widths it
/// does not have; the marker run then treats the assert as not algebraic.
const BYTES: &str = "byte-string operations are evaluated on concrete values only";

pub(super) struct Ctx<'a, R: RngCore + CryptoRng, F: Field> {
    pub(super) rng: &'a mut R,
    /// The protocol's group profile: its hash domain and generators.
    pub(super) profile: Profile,
    pub(super) atoms: Vec<Atom<F>>,
    /// Declared generators, each a distinct symbolic atom holding its concrete
    /// point. Aliasing them to one basepoint would silently turn `G - H` into the
    /// identity and make distinct generators indistinguishable.
    pub(super) generators: BTreeMap<String, usize>,
    /// The first declared generator: the canonical base for an attacker-chosen or
    /// unconstrained point, exactly as concrete `z * G` uses the basepoint.
    pub(super) gen0: Option<usize>,
    pub(super) label: String,
    pub(super) program_oracle: bool,
    /// Atoms standing for a delivered value the derivation search is solving
    /// for. They mark the unknowns in the verifier's acceptance condition.
    pub(super) markers: BTreeSet<usize>,
    /// Opaque atoms (hashes, inverses) whose inputs involve a marker. An
    /// acceptance condition that mixes these with markers is not linear in the
    /// attacker's choices, so the search refuses to treat it as solvable.
    pub(super) marker_deps: BTreeSet<usize>,
    /// Every honest `random(...)` value, labelled as `label` was when drawn.
    pub(super) draws: Vec<(String, Value)>,
    /// The symmetric primitives' declarations and what the run did with them.
    pub(super) sym: super::symmetric::State<F>,
    /// Each role's last `now()` (WS20 part b).
    pub(super) clock: BTreeMap<String, u64>,
}

impl<R: RngCore + CryptoRng, F: Field> Ctx<'_, R, F> {
    fn new_atom(&mut self, label: String, val: Value, attacker: bool) -> usize {
        self.atoms.push(Atom {
            label,
            val,
            deps: None,
            attacker,
            key: None,
            plain: Vec::new(),
        });
        self.atoms.len() - 1
    }

    pub(super) fn fresh_scalar(&mut self, label: String, attacker: bool) -> Dual<F> {
        let s: Fq = F::random(self.rng).into();
        let id = self.new_atom(label, Value::Scalar(s), attacker);
        Dual {
            sym: Sym::Scalar(Poly::atom(id)),
            val: Value::Scalar(s),
        }
    }

    /// An opaque value the attacker delivers. It is not marked attacker-known:
    /// the attacker learns it only from the wire it is delivered on.
    pub(super) fn opaque(&mut self, label: String, val: Value) -> Dual<F> {
        let id = self.new_atom(label, val.clone(), false);
        let sym = match val {
            Value::Scalar(_) => Sym::Scalar(Poly::atom(id)),
            Value::Point(_) => Sym::Point(Poly::atom(id)),
            _ => Sym::Bytes(id),
        };
        Dual { sym, val }
    }

    pub(super) fn fresh_bytes(&mut self, label: String, attacker: bool, val: Vec<u8>) -> Dual<F> {
        let id = self.new_atom(label, Value::Bytes(val.clone()), attacker);
        Dual {
            sym: Sym::Bytes(id),
            val: Value::Bytes(val),
        }
    }

    fn generator(&self, name: &str) -> Option<Dual<F>> {
        let id = *self.generators.get(name)?;
        Some(Dual {
            sym: Sym::Point(Poly::atom(id)),
            val: self.atoms[id].val.clone(),
        })
    }

    /// Turn a scalar polynomial into the point it denotes relative to the first
    /// declared generator: `z * G0`. Attacker-chosen and unconstrained points are
    /// `z * G` concretely, so their symbolic form is `z` times the basepoint.
    pub(super) fn point_of_scalar(&self, p: &Poly<F>) -> Poly<F> {
        match self.gen0 {
            Some(g) => p.mul(&Poly::atom(g)),
            None => p.clone(),
        }
    }

    /// The generator a point value is expressed over: the only generator atom in
    /// its monomials, or the basepoint when it mixes generators or is the identity.
    /// Returns the atom id and its concrete point.
    pub(super) fn offset_generator(&self, p: &Poly<F>) -> (usize, Elem) {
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
            None => (0, F::generator().into()),
        }
    }

    fn generator_point_of(&self, id: usize) -> Elem {
        match self.atoms.get(id).map(|a| a.val.clone()) {
            Some(Value::Point(p)) => p,
            _ => F::generator().into(),
        }
    }

    pub(super) fn eval(&mut self, env: &Env<F>, e: &Expr) -> Result<Dual<F>, Ev> {
        self.eval_at(env, e).map_err(|err| err.at(e.span))
    }

    /// A binding's value: an integer literal bound as `: Counter` is a `Counter`.
    pub(super) fn eval_binding(&mut self, env: &Env<F>, b: &BindingStmt) -> Result<Dual<F>, Ev> {
        match (&b.value.kind, &b.ty) {
            (ExprKind::Int(n), Some(t)) if t.name == "Counter" => Ok(counter(*n)),
            _ => self.eval(env, &b.value),
        }
    }

    fn eval_at(&mut self, env: &Env<F>, e: &Expr) -> Result<Dual<F>, Ev> {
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
            ExprKind::Qualified { .. } => Err(Ev::fatal("qualified reference in local scope")),
            ExprKind::Int(n) => Ok(Dual {
                sym: Sym::Scalar(Poly::constant(F::from(*n))),
                val: Value::Scalar(F::from(*n).into()),
            }),
            ExprKind::String(s) => Ok(Dual {
                sym: Sym::Str(s.clone()),
                val: Value::Str(s.clone()),
            }),
            ExprKind::Bool(b) => Ok(Dual {
                sym: Sym::Bool,
                val: Value::Bool(*b),
            }),
            ExprKind::Bytes(b) => Ok(Dual {
                sym: Sym::Cat(vec![Part::Lit(b.clone())]),
                val: Value::Bytes(b.clone()),
            }),
            ExprKind::Slice { expr, start, end } => {
                let d = self.eval(env, expr)?;
                let (i, j) = (*start as usize, *end as usize);
                let sliced = match &d.val {
                    Value::Bytes(b) => bytes::parts(&d.sym, b.len())
                        .and_then(|p| bytes::slice(&p, i, j))
                        .zip(b.get(i..j)),
                    _ => None,
                };
                let (p, b) = sliced.ok_or_else(|| Ev::fatal("a slice out of its byte string"))?;
                Ok(Dual {
                    val: Value::Bytes(b.to_vec()),
                    sym: bytes::sym(&self.atoms, p),
                })
            }
            ExprKind::Binary {
                op: BinaryOp::Concat,
                left,
                right,
            } => {
                let (l, r) = (self.eval(env, left)?, self.eval(env, right)?);
                let (Value::Bytes(a), Value::Bytes(b)) = (&l.val, &r.val) else {
                    return Err(Ev::fatal("`++` of a value that is not a byte string"));
                };
                let p = bytes::parts(&l.sym, a.len())
                    .zip(bytes::parts(&r.sym, b.len()))
                    .map(|(x, y)| bytes::concat(x, y))
                    .ok_or_else(|| Ev::fatal("`++` of a value that is not a byte string"))?;
                Ok(Dual {
                    val: Value::Bytes([&a[..], b].concat()),
                    sym: bytes::sym(&self.atoms, p),
                })
            }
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
                    _ => Err(Ev::fatal("cannot negate")),
                }
            }
            ExprKind::Binary { op, left, right } => {
                let (l, r) = (self.eval(env, left)?, self.eval(env, right)?);
                // An integer literal next to a `Counter` is a `Counter`.
                let (l, r) = match (&left.kind, &l.sym, &right.kind, &r.sym) {
                    (_, Sym::Counter(_), ExprKind::Int(n), _) => (l, counter(*n)),
                    (ExprKind::Int(n), _, _, Sym::Counter(_)) => (counter(*n), r),
                    _ => (l, r),
                };
                if let (Sym::Counter(a), Sym::Counter(b)) = (&l.sym, &r.sym) {
                    return match op {
                        // Overflow aborts the role, as in a replay.
                        BinaryOp::Add => a.checked_add(*b).map(counter).ok_or(Ev::Unbound),
                        _ => {
                            let val = apply_binary(*op, l.val.clone(), r.val.clone(), e.span)
                                .map_err(|d| Ev::Fatal(d.message, Some(d.span)))?;
                            Ok(Dual {
                                sym: Sym::Bool,
                                val,
                            })
                        }
                    };
                }
                let val = apply_binary(*op, l.val.clone(), r.val.clone(), e.span)
                    .map_err(|d| Ev::Fatal(d.message, Some(d.span)))?;
                let sym = match (op, &l.sym, &r.sym) {
                    (BinaryOp::Add, Sym::Scalar(a), Sym::Scalar(b)) => Sym::Scalar(a.add(b)),
                    (BinaryOp::Add, Sym::Point(a), Sym::Point(b)) => Sym::Point(a.add(b)),
                    (BinaryOp::Sub, Sym::Scalar(a), Sym::Scalar(b)) => Sym::Scalar(a.sub(b)),
                    (BinaryOp::Sub, Sym::Point(a), Sym::Point(b)) => Sym::Point(a.sub(b)),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => {
                        Sym::Scalar(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::fatal("symbolic expression exceeded the product budget")
                        })?)
                    }
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => {
                        Sym::Point(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::fatal("symbolic expression exceeded the product budget")
                        })?)
                    }
                    (BinaryOp::Eq | BinaryOp::Neq, _, _) => Sym::Bool,
                    _ => return Err(Ev::fatal("ill-typed expression")),
                };
                Ok(Dual { sym, val })
            }
            ExprKind::Call { callee, args } => self.call(env, callee, args),
        }
    }

    pub(super) fn intern(
        &mut self,
        to_scalar: bool,
        tag: &str,
        syms: Vec<Sym<F>>,
        val: Value,
    ) -> usize {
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
                    plain: Vec::new(),
                });
                self.atoms.len() - 1
            }
        };
        if dependent {
            self.marker_deps.insert(id);
        }
        id
    }

    fn call(&mut self, env: &Env<F>, callee: &Ident, args: &[Expr]) -> Result<Dual<F>, Ev> {
        match callee.name.as_str() {
            // The attacker's clock: one tick past the role's last reading. A
            // replay forces the same values.
            "now" => {
                let label = self.label.clone();
                let role = label.split('.').next().unwrap_or_default().to_string();
                let t = self.clock.get(&role).map_or(1, |t| t.saturating_add(1));
                self.clock.insert(role, t);
                self.draws.push((label, Value::Counter(t)));
                Ok(counter(t))
            }
            "be_bytes" => match args {
                [a] => match self.eval(env, a)?.sym {
                    Sym::Counter(c) => {
                        let b = c.to_be_bytes().to_vec();
                        Ok(Dual {
                            sym: Sym::Cat(vec![Part::Lit(b.clone())]),
                            val: Value::Bytes(b),
                        })
                    }
                    _ => Err(Ev::fatal("be_bytes of a value that is not a Counter")),
                },
                _ => Err(Ev::fatal("be_bytes expects one argument")),
            },
            "random" => match args {
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t == "Scalar" => {
                    let label = self.label.clone();
                    let d = self.fresh_scalar(label.clone(), false);
                    self.draws.push((label, d.val.clone()));
                    Ok(d)
                }
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t.starts_with("Bytes") => {
                    let n = crate::ast::bytes_width(t).unwrap_or(32) as usize;
                    let mut b = vec![0u8; n];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    self.draws.push((label.clone(), Value::Bytes(b.clone())));
                    Ok(self.fresh_bytes(label, false, b))
                }
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t.contains('.') => Ok(self.draw_declared(t)),
                _ => Err(Ev::fatal("random expects Scalar or Bytes")),
            },
            "inv" => {
                if args.len() != 1 {
                    return Err(Ev::fatal("inv expects exactly one argument"));
                }
                let a = self.eval(env, &args[0])?;
                match a.val {
                    Value::Scalar(s) if !s.is_zero() => {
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
                    _ => Err(Ev::fatal("inv of non-scalar")),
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
                    return Err(Ev::fatal("hash expects a string tag"));
                };
                let to_scalar = name == "hash_scalar";
                let vals: Vec<Value> = payload.iter().map(|d| d.val.clone()).collect();
                // An input the group's encoding cannot represent (the
                // secp256k1 identity) aborts the role, as in a replay.
                let val = hash(self.profile, to_scalar, tag, &vals).ok_or(Ev::Unbound)?;
                if to_scalar && self.program_oracle {
                    return Ok(self.fresh_scalar(format!("programmed-oracle:{tag}"), true));
                }
                let syms: Vec<Sym<F>> = payload.iter().map(|d| d.sym.clone()).collect();
                let id = self.intern(to_scalar, tag, syms, val.clone());
                let sym = if to_scalar {
                    Sym::Scalar(Poly::atom(id))
                } else {
                    Sym::Bytes(id)
                };
                Ok(Dual { sym, val })
            }
            name if name.contains('.') => self.call_prim(env, callee, args),
            other => Err(Ev::fatal(format!("unknown function `{other}`"))),
        }
    }

    /// A delivered value the derivation search is free to choose.
    pub(super) fn marker(&mut self, point: bool, slot: usize) -> (Dual<F>, usize) {
        let s = F::random(self.rng);
        let id = self.new_atom(format!("derived#{slot}"), Value::Scalar(s.into()), false);
        self.markers.insert(id);
        let dual = if point {
            Dual {
                sym: Sym::Point(self.point_of_scalar(&Poly::atom(id))),
                val: Value::Point((F::generator() * s).into()),
            }
        } else {
            Dual {
                sym: Sym::Scalar(Poly::atom(id)),
                val: Value::Scalar(s.into()),
            }
        };
        (dual, id)
    }

    /// A delivered value left fully unknown, standing concretely for the honest
    /// value `sent` so every assert passes as in the honest run: a scalar or
    /// bytes is one marker, a point `d1*G1 + .. + dn*Gn` has a marker per
    /// generator. Returns the first marker.
    pub(super) fn generic_marker(&mut self, sent: &Dual<F>, slot: usize) -> (Dual<F>, usize) {
        let first = self.atoms.len();
        let marker = |ctx: &mut Self| {
            let id = ctx.new_atom(format!("derived#{slot}"), sent.val.clone(), false);
            ctx.markers.insert(id);
            id
        };
        let sym = match &sent.sym {
            Sym::Point(_) if !self.generators.is_empty() => {
                let gens: Vec<usize> = self.generators.values().copied().collect();
                Sym::Point(gens.iter().fold(Poly::default(), |acc, g| {
                    acc.add(&Poly::atom(marker(self)).mul(&Poly::atom(*g)))
                }))
            }
            Sym::Point(_) => Sym::Point(Poly::atom(marker(self))),
            Sym::Bytes(_) | Sym::Cat(_) => Sym::Bytes(marker(self)),
            Sym::Scalar(_) => Sym::Scalar(Poly::atom(marker(self))),
            other => other.clone(),
        };
        let val = sent.val.clone();
        (Dual { sym, val }, first)
    }

    fn sym_has_marker(&self, s: &Sym<F>) -> bool {
        match s {
            Sym::Scalar(p) | Sym::Point(p) => p.0.keys().any(|m| {
                m.0.iter()
                    .any(|(a, _)| self.markers.contains(a) || self.marker_deps.contains(a))
            }),
            Sym::Bytes(id) => self.markers.contains(id) || self.marker_deps.contains(id),
            Sym::Cat(p) => super::bytes::atoms_of(p)
                .any(|id| self.markers.contains(&id) || self.marker_deps.contains(&id)),
            _ => false,
        }
    }

    pub(super) fn intern_sym(&mut self, to_scalar: bool, tag: &str, syms: Vec<Sym<F>>) -> usize {
        let dependent = syms.iter().any(|s| self.sym_has_marker(s));
        let placeholder = if to_scalar {
            Value::Scalar(F::ZERO.into())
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
    pub(super) fn eval_sym(&mut self, env: &Env<F>, e: &Expr) -> Result<Sym<F>, Ev> {
        self.eval_sym_at(env, e).map_err(|err| err.at(e.span))
    }

    fn eval_sym_at(&mut self, env: &Env<F>, e: &Expr) -> Result<Sym<F>, Ev> {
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
            ExprKind::Qualified { .. } => Err(Ev::fatal("qualified reference in local scope")),
            ExprKind::Int(n) => Ok(Sym::Scalar(Poly::constant(F::from(*n)))),
            ExprKind::String(s) => Ok(Sym::Str(s.clone())),
            ExprKind::Bool(_) => Ok(Sym::Bool),
            ExprKind::Bytes(_) | ExprKind::Slice { .. } => Err(Ev::fatal(BYTES)),
            ExprKind::Unary { expr, .. } => match self.eval_sym(env, expr)? {
                Sym::Scalar(p) => Ok(Sym::Scalar(p.neg())),
                Sym::Point(p) => Ok(Sym::Point(p.neg())),
                _ => Err(Ev::fatal("cannot negate")),
            },
            ExprKind::Binary { op, left, right } => {
                let l = self.eval_sym(env, left)?;
                let r = self.eval_sym(env, right)?;
                if matches!(l, Sym::Counter(_)) || matches!(r, Sym::Counter(_)) {
                    return match (op, &l, &right.kind) {
                        (BinaryOp::Add, Sym::Counter(c), ExprKind::Int(n)) => {
                            c.checked_add(*n).map(Sym::Counter).ok_or(Ev::Unbound)
                        }
                        (BinaryOp::Add, ..) => Err(Ev::fatal("ill-typed expression")),
                        _ => Ok(Sym::Bool),
                    };
                }
                match (op, &l, &r) {
                    (BinaryOp::Add, Sym::Scalar(a), Sym::Scalar(b)) => Ok(Sym::Scalar(a.add(b))),
                    (BinaryOp::Add, Sym::Point(a), Sym::Point(b)) => Ok(Sym::Point(a.add(b))),
                    (BinaryOp::Sub, Sym::Scalar(a), Sym::Scalar(b)) => Ok(Sym::Scalar(a.sub(b))),
                    (BinaryOp::Sub, Sym::Point(a), Sym::Point(b)) => Ok(Sym::Point(a.sub(b))),
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Scalar(b)) => {
                        Ok(Sym::Scalar(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::fatal("symbolic expression exceeded the product budget")
                        })?))
                    }
                    (BinaryOp::Mul, Sym::Scalar(a), Sym::Point(b))
                    | (BinaryOp::Mul, Sym::Point(b), Sym::Scalar(a)) => {
                        Ok(Sym::Point(poly_mul_bounded(a, b).ok_or_else(|| {
                            Ev::fatal("symbolic expression exceeded the product budget")
                        })?))
                    }
                    (BinaryOp::Eq | BinaryOp::Neq, _, _) => Ok(Sym::Bool),
                    _ => Err(Ev::fatal("ill-typed expression")),
                }
            }
            ExprKind::Call { callee, args } => self.call_sym(env, callee, args),
        }
    }

    fn call_sym(&mut self, env: &Env<F>, callee: &Ident, args: &[Expr]) -> Result<Sym<F>, Ev> {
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
                ] if t.starts_with("Bytes") => {
                    let n = crate::ast::bytes_width(t).unwrap_or(32) as usize;
                    let mut b = vec![0u8; n];
                    self.rng.fill_bytes(&mut b);
                    let label = self.label.clone();
                    Ok(self.fresh_bytes(label, false, b).sym)
                }
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] if t.contains('.') => Ok(self.draw_declared(t).sym),
                _ => Err(Ev::fatal("random expects Scalar or Bytes")),
            },
            "inv" if args.len() != 1 => Err(Ev::fatal("inv expects exactly one argument")),
            "inv" => match self.eval_sym(env, &args[0])? {
                Sym::Scalar(p) => {
                    let id = self.intern_sym(true, "\0inv", vec![Sym::Scalar(p)]);
                    Ok(Sym::Scalar(Poly::atom(id)))
                }
                _ => Err(Ev::fatal("inv of a non-scalar")),
            },
            name @ ("hash" | "hash_scalar") => {
                let Some(first) = args.first() else {
                    return Err(Ev::fatal("hash expects a string tag"));
                };
                let Sym::Str(tag) = self.eval_sym(env, first)? else {
                    return Err(Ev::fatal("hash expects a string tag"));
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
            name if name.contains('.') => self.call_prim_sym(env, callee, args),
            other => Err(Ev::fatal(format!("unknown function `{other}`"))),
        }
    }
}

/// The `Counter` `n`.
pub(super) fn counter<F: Field>(n: u64) -> Dual<F> {
    Dual {
        sym: Sym::Counter(n),
        val: Value::Counter(n),
    }
}
