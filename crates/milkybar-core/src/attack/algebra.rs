use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::budget::{MAX_POLY_PAIRS, MAX_SUBST_TERMS};
use super::bytes::{Part, atoms_of};
use crate::group::{Coeff, Field};
use crate::span::Span;
use crate::term::Value;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub(super) struct Mono(pub(super) Vec<(usize, u32)>);

impl Mono {
    fn one() -> Self {
        Self(Vec::new())
    }

    pub(super) fn mul(&self, o: &Self) -> Self {
        let mut m: BTreeMap<usize, u32> = BTreeMap::new();
        for (a, e) in self.0.iter().chain(o.0.iter()) {
            let slot = m.entry(*a).or_insert(0);
            *slot = slot.saturating_add(*e);
        }
        Self(m.into_iter().collect())
    }

    fn degree(&self) -> u64 {
        self.0.iter().map(|(_, e)| u64::from(*e)).sum()
    }

    fn div(&self, o: &Self) -> Option<Self> {
        let mut m: BTreeMap<usize, u32> = self.0.iter().copied().collect();
        for (a, e) in &o.0 {
            let slot = m.get_mut(a).filter(|x| **x >= *e)?;
            *slot -= e;
        }
        Some(Self(m.into_iter().filter(|(_, e)| *e > 0).collect()))
    }

    fn grlex(&self, o: &Self) -> Ordering {
        let exp = |m: &Self| -> BTreeMap<usize, u32> { m.0.iter().copied().collect() };
        let (a, b) = (exp(self), exp(o));
        let atoms: BTreeSet<usize> = a.keys().chain(b.keys()).copied().collect();
        self.degree().cmp(&o.degree()).then_with(|| {
            atoms
                .iter()
                .map(|x| a.get(x).unwrap_or(&0).cmp(b.get(x).unwrap_or(&0)))
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal)
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Poly<F: Coeff>(pub(super) BTreeMap<Mono, F>);

impl<F: Coeff> Default for Poly<F> {
    fn default() -> Self {
        Self(BTreeMap::new())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct StepsCut;

impl<F: Coeff> Poly<F> {
    pub(super) fn constant(s: F) -> Self {
        let mut p = Self::default();
        p.add_term(Mono::one(), s);
        p
    }

    pub(super) fn atom(id: usize) -> Self {
        let mut p = Self::default();
        p.add_term(Mono(vec![(id, 1)]), F::ONE);
        p
    }

    pub(super) fn add_term(&mut self, m: Mono, c: F) {
        let e = self.0.entry(m.clone()).or_insert(F::ZERO);
        *e += c;
        if *e == F::ZERO {
            self.0.remove(&m);
        }
    }

    pub(super) fn add(&self, o: &Self) -> Self {
        let mut r = self.clone();
        for (m, c) in &o.0 {
            r.add_term(m.clone(), *c);
        }
        r
    }

    pub(super) fn neg(&self) -> Self {
        Self(self.0.iter().map(|(m, c)| (m.clone(), -*c)).collect())
    }

    pub(super) fn sub(&self, o: &Self) -> Self {
        self.add(&o.neg())
    }

    pub(super) fn mul(&self, o: &Self) -> Self {
        let mut r = Self::default();
        for (m1, c1) in &self.0 {
            for (m2, c2) in &o.0 {
                r.add_term(m1.mul(m2), *c1 * *c2);
            }
        }
        r
    }

    pub(super) fn degree(&self) -> u64 {
        self.0.keys().map(Mono::degree).max().unwrap_or(0)
    }

    pub(super) fn exact_div(&self, o: &Self, steps: usize) -> Result<Option<Self>, StepsCut> {
        let lead = |p: &Self| {
            p.0.iter()
                .max_by(|x, y| x.0.grlex(y.0))
                .map(|(m, c)| (m.clone(), *c))
        };
        let Some((om, oc)) = lead(o) else {
            return Ok(None);
        };
        let (mut rest, mut q) = (self.clone(), Self::default());
        for _ in 0..steps {
            let Some((m, c)) = lead(&rest) else {
                return Ok((q.mul(o) == *self).then_some(q));
            };
            let Some(d) = m.div(&om) else {
                return Ok(None);
            };
            let mut t = Self::default();
            t.add_term(d, c * oc.invert());
            rest = rest.sub(&t.mul(o));
            q = q.add(&t);
        }
        match lead(&rest) {
            None => Ok((q.mul(o) == *self).then_some(q)),
            Some((m, _)) if m.div(&om).is_none() => Ok(None),
            Some(_) => Err(StepsCut),
        }
    }

    pub(super) fn scale(&self, k: &F) -> Self {
        let mut out = Self::default();
        for (m, c) in &self.0 {
            let v = *c * *k;
            if v != F::ZERO {
                out.0.insert(m.clone(), v);
            }
        }
        out
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Sym<F: Field> {
    Scalar(Poly<F>),
    Point(Poly<F>),
    Bytes(usize),
    Cat(Vec<Part>),
    Bool,
    Str(String),
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Dual<F: Field> {
    pub(super) sym: Sym<F>,
    pub(super) val: Value,
}

pub(super) struct Atom<F: Field> {
    pub(super) label: String,
    pub(super) val: Value,
    pub(super) deps: Option<Vec<Sym<F>>>,
    pub(super) attacker: bool,
    pub(super) key: Option<(bool, String, Vec<Sym<F>>)>,
    pub(super) plain: Vec<Value>,
}

pub(super) enum Ev {
    Unbound,
    Fatal(String, Option<Span>),
}

impl Ev {
    pub(super) fn fatal(message: impl Into<String>) -> Self {
        Self::Fatal(message.into(), None)
    }

    pub(super) fn at(self, span: Span) -> Self {
        match self {
            Self::Fatal(message, None) => Self::Fatal(message, Some(span)),
            other => other,
        }
    }
}

pub(super) type Env<F> = HashMap<String, Dual<F>>;

pub(super) fn split_generators<F: Coeff>(p: &Poly<F>, gens: &[usize]) -> Option<Vec<Poly<F>>> {
    let mut parts: BTreeMap<Option<usize>, Poly<F>> = BTreeMap::new();
    for (m, c) in &p.0 {
        let mut on = m.0.iter().filter(|(a, _)| gens.contains(a));
        let g = match (on.next(), on.next()) {
            (None, _) => None,
            (Some((g, 1)), None) => Some(*g),
            _ => return None,
        };
        let rest = m.0.iter().filter(|(a, _)| Some(*a) != g).copied().collect();
        parts.entry(g).or_default().add_term(Mono(rest), *c);
    }
    if parts.len() > 1 && parts.contains_key(&None) {
        return None;
    }
    Some(parts.into_values().filter(|q| !q.0.is_empty()).collect())
}

pub(super) fn strip_gen0<F: Coeff>(p: &Poly<F>, gen0: Option<usize>) -> Option<Poly<F>> {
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

pub(super) fn poly_has<F: Coeff>(p: &Poly<F>, atoms: &BTreeSet<usize>) -> bool {
    p.0.keys()
        .any(|m| m.0.iter().any(|(a, _)| atoms.contains(a)))
}

pub(super) fn poly_mul_bounded<F: Coeff>(a: &Poly<F>, b: &Poly<F>) -> Option<Poly<F>> {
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

pub(super) fn subst_poly<F: Coeff>(p: &Poly<F>, map: &HashMap<usize, Poly<F>>) -> Option<Poly<F>> {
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

pub(super) fn marker_linear_poly<F: Coeff>(p: &Poly<F>, markers: &BTreeSet<usize>) -> bool {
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

pub(super) fn atom_closure<F: Field>(atoms: &[Atom<F>], roots: Vec<usize>) -> BTreeSet<usize> {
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
                    Sym::Cat(p) => todo.extend(atoms_of(p)),
                    _ => {}
                }
            }
        }
    }
    seen
}
