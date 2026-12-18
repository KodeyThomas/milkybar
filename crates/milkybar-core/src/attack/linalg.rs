use std::collections::HashMap;

use super::Scalar;
use super::algebra::{Mono, Poly};
use super::budget::{MAX_KNOW_CELLS, WorkBudget};
use crate::group::Field;

pub(super) struct Echelon<F: Field = Scalar> {
    pub(super) rows: Vec<(usize, Vec<F>, Vec<F>)>,
    nb: usize,
    track: bool,
    budget: WorkBudget,
    pub(super) truncated: bool,
}

impl<F: Field> Echelon<F> {
    #[cfg(test)]
    pub(super) fn new(nb: usize, track: bool) -> Self {
        Echelon {
            rows: Vec::new(),
            nb,
            track,
            budget: WorkBudget::unlimited(),
            truncated: false,
        }
    }

    pub(super) fn new_with_budget(nb: usize, track: bool, budget: WorkBudget) -> Self {
        Echelon {
            rows: Vec::new(),
            nb,
            track,
            budget,
            truncated: false,
        }
    }

    pub(super) fn insert(&mut self, mut v: Vec<F>, b: usize) -> Option<Vec<F>> {
        if self.truncated {
            return None;
        }
        if self.track && !self.budget.charge(self.nb) {
            self.truncated = true;
            return None;
        }
        let mut combo = if self.track {
            let mut c = vec![F::ZERO; self.nb];
            c[b] = F::ONE;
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
            if f != F::ZERO {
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
        match v.iter().position(|x| *x != F::ZERO) {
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

    pub(super) fn solve(&self, mut t: Vec<F>) -> Option<Vec<F>> {
        let coef_len = if self.track { self.nb } else { 0 };
        if !self.budget.charge(self.rows.len().saturating_add(coef_len)) {
            return None;
        }
        let mut coef = vec![F::ZERO; coef_len];
        for (pivot, rv, rc) in &self.rows {
            let f = t[*pivot];
            if f != F::ZERO {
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
        t.iter().all(|x| *x == F::ZERO).then_some(coef)
    }
}

pub(super) struct Space<F: Field = Scalar> {
    pub(super) echelon: Echelon<F>,
    pub(super) monos: HashMap<Mono, usize>,
}

impl<F: Field> Space<F> {
    #[cfg(test)]
    pub(super) fn build(polys: &[Poly<F>], track: bool) -> Self {
        Space::build_bounded(polys, track, WorkBudget::unlimited()).0
    }

    pub(super) fn build_bounded(
        polys: &[Poly<F>],
        track: bool,
        budget: WorkBudget,
    ) -> (Self, bool) {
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
            let mut v = vec![F::ZERO; monos.len()];
            for (m, c) in &p.0 {
                v[monos[m]] = *c;
            }
            echelon.insert(v, i);
        }
        let truncated = truncated_rows || echelon.truncated || keep < rows;
        (Space { echelon, monos }, truncated)
    }

    pub(super) fn query(&self, p: &Poly<F>) -> Option<Vec<F>> {
        if !self.echelon.budget.charge(self.monos.len()) {
            return None;
        }
        let mut v = vec![F::ZERO; self.monos.len()];
        for (m, c) in &p.0 {
            let i = self.monos.get(m)?;
            v[*i] = *c;
        }
        self.echelon.solve(v)
    }
}
