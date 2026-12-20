use std::collections::{BTreeMap, BTreeSet};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Mono, Poly, Sym};
use super::asym::opening;
use super::budget::{
    MAX_KNOW_CELLS, MAX_PRODUCT_SINGLES, MAX_PRODUCT_TERMS, MAX_QUOTIENT_ROWS, MAX_QUOTIENT_STEPS,
    WorkBudget,
};
use super::bytes::{Part, Ranges};
use super::linalg::Space;
use super::sim::RunData;
use super::timed::Grant;
use crate::group::Field;
use crate::term::Value;

/// A named row of the attacker's knowledge: its polynomial and concrete value.
type Row<F, V> = (String, Poly<F>, V);
type PtInputs<F> = (
    Vec<Row<F, F>>,
    usize,
    Vec<Row<F, <F as Field>::Point>>,
    bool,
);

pub(super) struct Know<'a, F: Field> {
    pub(super) atoms: &'a [Atom<F>],
    pub(super) scalars: Vec<Row<F, F>>,
    pub(super) points: Vec<Row<F, F::Point>>,
    bytes: BTreeSet<usize>,
    /// Byte ranges of atoms the attacker holds (`bytes/1`).
    ranges: Ranges,
    pub(super) known: BTreeSet<usize>,
    pub(super) sc_space: Option<Space<F>>,
    pub(super) pt_space: std::cell::OnceCell<Space<F>>,
    pub(super) pt_vals: std::cell::OnceCell<Vec<F::Point>>,
    pt_names: std::cell::OnceCell<Vec<String>>,
    pt_inputs: PtInputs<F>,
    /// First declared generator atom, the base for `z * G` point rows.
    pub(super) gen0: Option<usize>,
    /// Every declared generator atom. Each one has its own concrete point, so the
    /// point span must carry a row per generator: otherwise `X + H` looks
    /// underivable even though the attacker knows both `X` and `H`.
    generators: Vec<usize>,
    pub(super) sc_vals: Vec<F>,
    pub(super) names: Vec<String>,
    /// The pairwise-product closure was cut by a budget, so `derivable` can
    /// answer "no" for a target that really is derivable.
    truncated: bool,
    /// Point-span construction hit its row/term budget.
    pub(super) pt_truncated: std::cell::Cell<bool>,
    budget: WorkBudget,
    /// `inv` atoms whose argument has already been added as a scalar row because
    /// the atom's value became derivable (`p = 1 / inv(p)`).
    inverted: BTreeSet<usize>,
    /// Quotient rows added by `divide_rows`.
    quotients: usize,
    /// Constructor atoms (`E.enc`, `S.sign`, `Q.encaps`) a destructor rule
    /// has opened.
    opened: BTreeSet<usize>,
    /// Byte atoms learnt by a destructor rule, with the atom each came from
    /// and the rule's explanation.
    decrypted: BTreeMap<usize, (usize, (&'static str, &'static str))>,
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
pub(super) fn is_inv_atom<F: Field>(a: &Atom<F>) -> bool {
    matches!(&a.key, Some((true, tag, _)) if tag == "\0inv")
}

/// Form the products `b_i * b_j` of the scalar basis until they get too
/// expensive. Returns true when the closure was cut short.
pub(super) fn push_products<F: Field>(
    sc: &mut Vec<Row<F, F>>,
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

impl<'a, F: Field> Know<'a, F> {
    #[cfg(test)]
    pub(super) fn new(atoms: &'a [Atom<F>]) -> Self {
        Self::new_with_budget(atoms, WorkBudget::unlimited())
    }

    pub(super) fn new_with_budget(atoms: &'a [Atom<F>], budget: WorkBudget) -> Self {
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
            ranges: Ranges::default(),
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
            quotients: 0,
            opened: BTreeSet::new(),
            decrypted: BTreeMap::new(),
        }
    }

    pub(super) fn add(&mut self, name: &str, d: &Dual<F>) {
        match (&d.sym, &d.val) {
            (Sym::Scalar(p), Value::Scalar(s)) => {
                if !self.scalars.iter().any(|x| &x.1 == p) {
                    self.scalars
                        .push((name.to_string(), p.clone(), F::from_fq(*s)));
                }
            }
            (Sym::Point(p), Value::Point(q)) => {
                if !self.points.iter().any(|x| &x.1 == p) {
                    self.points
                        .push((name.to_string(), p.clone(), F::from_elem(*q)));
                }
            }
            (Sym::Bytes(id), _) => {
                self.bytes.insert(*id);
            }
            (Sym::Cat(p), _) => self.ranges.add(p),
            _ => {}
        }
    }

    /// Whether the attacker holds every part of a byte string: a literal, or
    /// a range of an atom it knows or of which it holds a covering range.
    fn holds(&self, parts: &[Part]) -> bool {
        parts.iter().all(|p| match *p {
            Part::Atom { id, lo, hi } => self.known.contains(&id) || self.ranges.covers(id, lo, hi),
            Part::Lit(_) => true,
        })
    }

    /// Atoms every byte of which the attacker holds, now known whole.
    /// Returns true when something was added.
    fn assemble(&mut self) -> bool {
        let whole: Vec<usize> = self.ranges.whole(self.atoms).collect();
        whole
            .into_iter()
            .fold(false, |added, id| self.known.insert(id) | added)
    }

    pub(super) fn reduce(&self, p: &Poly<F>) -> Poly<F> {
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
                    let mut base = F::from_fq(v);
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

    pub(super) fn rebuild(&mut self, track: bool) {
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
        let mut sc: Vec<Row<F, F>> = vec![("1".into(), Poly::constant(F::ONE), F::ONE)];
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
        let polys: Vec<Poly<F>> = sc.iter().map(|x| x.1.clone()).collect();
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

    pub(super) fn ensure_points(&self) -> &Space<F> {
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
                None => Poly::constant(F::ONE),
            };
            let mut pt: Vec<Row<F, F::Point>> =
                vec![("G".into(), gen0_poly.clone(), F::generator())];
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
                pt.push((name, Poly::atom(*g), F::from_elem(q)));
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
                    F::generator() * *v,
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
                        pt.push((n, poly, *pv * *sv));
                    }
                }
            }
            if cut {
                self.pt_truncated.set(true);
            }
            let pt_vals: Vec<F::Point> = pt.iter().map(|x| x.2).collect();
            let pt_names: Vec<String> = pt.iter().map(|x| x.0.clone()).collect();
            let _ = self.pt_vals.set(pt_vals);
            let _ = self.pt_names.set(pt_names);
            let polys: Vec<Poly<F>> = pt.into_iter().map(|(_, p, _)| p).collect();
            let (space, space_cut) = Space::build_bounded(&polys, *track, self.budget.clone());
            if space_cut {
                self.pt_truncated.set(true);
            }
            space
        })
    }

    pub(super) fn is_truncated(&self) -> bool {
        self.truncated || self.pt_truncated.get() || self.budget.exhausted()
    }

    pub(super) fn derivable(&self, s: &Sym<F>) -> bool {
        match s {
            Sym::Scalar(p) => self
                .sc_space
                .as_ref()
                .unwrap()
                .query(&self.reduce(p))
                .is_some(),
            Sym::Point(p) => self.ensure_points().query(&self.reduce(p)).is_some(),
            Sym::Bytes(id) => self.known.contains(id),
            Sym::Cat(p) => self.holds(p),
            Sym::Bool | Sym::Str(_) | Sym::Counter(_) => true,
        }
    }

    pub(super) fn close(&mut self) {
        self.close_until(None);
    }

    pub(super) fn close_until(&mut self, stop: Option<&Sym<F>>) {
        for id in self.bytes.clone() {
            self.known.insert(id);
        }
        self.assemble();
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
            if self.open_known_constructors()
                || self.assemble()
                || self.invert_known_inv_atoms()
                || self.divide_rows()
            {
                changed = true;
            }
            if !changed {
                break;
            }
        }
    }

    /// The destructor rules (`asym::opening`): from a known `E.enc(k, n, ad,
    /// m)` whose key, nonce and associated data are derivable, the attacker
    /// learns `m`; from a known `S.sign(sk, items..)`, the items; from a known
    /// `Q.encaps(pk(sk), r)` whose `sk` is derivable, the key. Returns true
    /// when something was added.
    fn open_known_constructors(&mut self) -> bool {
        let mut added = false;
        for (i, atom) in self.atoms.iter().enumerate() {
            if !self.known.contains(&i) || self.opened.contains(&i) {
                continue;
            }
            let Some(o) = opening(self.atoms, atom) else {
                continue;
            };
            if !o.needs.iter().all(|d| self.derivable(d)) {
                continue;
            }
            self.opened.insert(i);
            added = true;
            let name = format!("{}({})", o.row, atom.label);
            for (m, plain) in o.yields {
                match (&m, plain) {
                    (Sym::Bytes(id), _) => {
                        self.decrypted.entry(*id).or_insert((i, o.how));
                        self.known.insert(*id);
                    }
                    (Sym::Cat(p), _) => self.ranges.add(p),
                    (Sym::Scalar(p), Some(Value::Scalar(s)))
                        if !self.scalars.iter().any(|x| &x.1 == p) =>
                    {
                        self.scalars.push((name.clone(), p.clone(), F::from_fq(s)))
                    }
                    (Sym::Point(p), Some(Value::Point(q)))
                        if !self.points.iter().any(|x| &x.1 == p) =>
                    {
                        self.points.push((name.clone(), p.clone(), F::from_elem(q)))
                    }
                    // A value with no concrete value (a symbolic-only run)
                    // cannot become a row: the closure is incomplete.
                    (Sym::Scalar(_) | Sym::Point(_), None) => self.truncated = true,
                    _ => {}
                }
            }
        }
        added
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
            if v.is_zero() {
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
            self.scalars
                .push((name, arg.clone(), F::from_fq(v).invert()));
            added = true;
        }
        added
    }

    /// The quotient deduction: the attacker can divide one observed scalar by
    /// another with a nonzero value, but the span only forms sums and products.
    /// When the divisor's polynomial divides the dividend's exactly (`x^3 / x^2`,
    /// `a*(b + c) / (b + c)`), the quotient is a polynomial row with value
    /// `va / vb`. At most `MAX_QUOTIENT_ROWS` rows are added; a new row past that
    /// cap, a division cut short or a refused budget charge marks the closure
    /// truncated. Adding rows only grows the attacker, and every derivation is
    /// still confirmed on concrete values.
    fn divide_rows(&mut self) -> bool {
        let rows: Vec<Row<F, F>> = self
            .scalars
            .iter()
            .map(|(n, p, v)| (n.clone(), self.reduce(p), *v))
            .collect();
        let mut added = false;
        for (na, a, va) in &rows {
            for (nb, b, vb) in &rows {
                if *vb == F::ZERO || b.degree() == 0 || a.degree() <= b.degree() {
                    continue;
                }
                if !self
                    .budget
                    .charge(a.0.len() * b.0.len() * MAX_QUOTIENT_STEPS)
                {
                    self.truncated = true;
                    return added;
                }
                let q = match a.exact_div(b, MAX_QUOTIENT_STEPS) {
                    Ok(Some(q)) => q,
                    Ok(None) => continue,
                    Err(_) => {
                        self.truncated = true;
                        return added;
                    }
                };
                if rows
                    .iter()
                    .chain(&self.scalars)
                    .any(|x| self.reduce(&x.1) == q)
                {
                    continue;
                }
                // A new quotient past the cap is knowledge the attacker has and
                // the closure would drop, so the closure is truncated.
                if self.quotients >= MAX_QUOTIENT_ROWS {
                    self.truncated = true;
                    return added;
                }
                self.scalars
                    .push((format!("({na})/({nb})"), q, *va * vb.invert()));
                self.quotients += 1;
                added = true;
            }
        }
        added
    }

    pub(super) fn explain(&mut self, target: &Dual<F>) -> Option<(String, bool)> {
        let saved = self.known.clone();
        let opened = std::mem::take(&mut self.opened);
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
        self.opened = opened;
        r
    }

    fn explain_inner(&mut self, target: &Dual<F>) -> Option<(String, bool)> {
        match (&target.sym, &target.val) {
            (Sym::Scalar(p), Value::Scalar(tv)) => {
                let coef = self.sc_space.as_ref().unwrap().query(&self.reduce(p))?;
                let mut sum = F::ZERO;
                let mut terms = Vec::new();
                for (i, c) in coef.iter().enumerate() {
                    if *c != F::ZERO {
                        sum += *c * self.sc_vals[i];
                        terms.push(self.names[i].clone());
                    }
                }
                Some((
                    format!(
                        "linear combination of {{{}}}{}",
                        terms.join(", "),
                        inversion_note(&terms)
                    ),
                    sum == F::from_fq(*tv),
                ))
            }
            (Sym::Point(p), Value::Point(tv)) => {
                let coef = self.ensure_points().query(&self.reduce(p))?;
                let (pvals, pnames) = (self.pt_vals.get().unwrap(), self.pt_names.get().unwrap());
                let mut sum = F::identity();
                let mut terms = Vec::new();
                for (i, c) in coef.iter().enumerate() {
                    if *c != F::ZERO {
                        sum += pvals[i] * *c;
                        terms.push(pnames[i].clone());
                    }
                }
                Some((
                    format!(
                        "group combination of {{{}}}{}",
                        terms.join(", "),
                        inversion_note(&terms)
                    ),
                    sum == F::from_elem(*tv),
                ))
            }
            (Sym::Bytes(id), _) => {
                let a = &self.atoms[*id];
                if self.bytes.contains(id) {
                    Some(("observed on the wire".into(), true))
                } else if let Some((c, (pre, post))) = self.decrypted.get(id) {
                    Some((format!("{pre} {}{post}", self.atoms[*c].label), true))
                } else if let Some(&(0, hi)) = self.ranges.of(*id).first()
                    && hi == super::bytes::width(self.atoms, *id)
                {
                    Some((
                        format!(
                            "assembled from byte ranges of {} the attacker observes",
                            a.label
                        ),
                        true,
                    ))
                } else {
                    Some((
                        format!("recomputable: every input of {} is derivable", a.label),
                        true,
                    ))
                }
            }
            (Sym::Cat(p), Value::Bytes(tv)) => {
                let shown: Vec<String> = p
                    .iter()
                    .map(|part| match part {
                        Part::Atom { id, lo: 0, hi }
                            if *hi == super::bytes::width(self.atoms, *id) =>
                        {
                            self.atoms[*id].label.clone()
                        }
                        Part::Atom { id, lo, hi } => {
                            format!("{}[{lo}..{hi}]", self.atoms[*id].label)
                        }
                        Part::Lit(b) => format!("a {}-byte literal", b.len()),
                    })
                    .collect();
                Some((
                    format!(
                        "concatenation of byte ranges the attacker holds: {}",
                        shown.join(" ++ ")
                    ),
                    super::bytes::value(self.atoms, p).as_ref() == Some(tv),
                ))
            }
            _ => None,
        }
    }
}

pub(super) struct KnowledgeSpec<'p> {
    pub(super) corrupt: &'p BTreeSet<String>,
    pub(super) leaks: &'p [(String, String)],
    pub(super) forward: bool,
    /// Compromise placed in time (`timed.rs`): in the timed view from its
    /// slot on, in the untimed one always.
    pub(super) timed: &'p [Grant],
}

#[cfg(test)]
pub(super) fn build_knowledge<'a, R: RngCore + CryptoRng, F: Field>(
    run: &'a RunData<'_, R, F>,
    spec: &KnowledgeSpec<'_>,
) -> Know<'a, F> {
    build_knowledge_with_budget(run, spec, WorkBudget::unlimited())
}

pub(super) fn build_knowledge_with_budget<'a, R: RngCore + CryptoRng, F: Field>(
    run: &'a RunData<'_, R, F>,
    spec: &KnowledgeSpec<'_>,
    budget: WorkBudget,
) -> Know<'a, F> {
    build_knowledge_until(run, spec, None, budget)
}

/// The attacker's knowledge, or with `before`, only what it holds before that
/// global slot: earlier wires, role-level public and corrupted values, the
/// long-term values of a timed grant that precedes the slot, and its own
/// choices. Untimed leaks, forward compromise and session-level values are left
/// out of the timed view, which under-approximates it.
pub(super) fn build_knowledge_until<'a, R: RngCore + CryptoRng, F: Field>(
    run: &'a RunData<'_, R, F>,
    spec: &KnowledgeSpec<'_>,
    before: Option<usize>,
    budget: WorkBudget,
) -> Know<'a, F> {
    let mut k = Know::new_with_budget(&run.ctx.atoms, budget);
    k.gen0 = run.ctx.gen0;
    k.generators = run.ctx.generators.values().copied().collect();
    let untimed = before.is_none();
    for w in &run.wires {
        if before.is_none_or(|slot| w.slot_index < slot) {
            k.add(&w.var, &w.sent);
            k.add(&w.var, &w.delivered);
        }
    }
    for (role, env) in &run.longterm {
        for (n, d) in env {
            let public = run.role_publics.get(role).is_some_and(|s| s.contains(n));
            if public
                || spec.corrupt.contains(role)
                || (untimed
                    && (spec.forward || spec.leaks.iter().any(|(r, v)| r == role && v == n)))
                || spec
                    .timed
                    .iter()
                    .any(|g| g.longterm(role, n) && before.is_none_or(|slot| g.at < slot))
            {
                k.add(&format!("{role}.{n}"), d);
            }
        }
    }
    for (s, senv) in run.envs.iter().enumerate().filter(|_| untimed) {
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
                    || spec.timed.iter().any(|g| g.session(s, role, n))
                {
                    k.add(&format!("{role}.{n}#{s}"), d);
                }
            }
        }
    }
    k.close();
    k
}
