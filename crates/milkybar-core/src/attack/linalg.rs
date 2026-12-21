use std::collections::HashMap;

use super::algebra::{Mono, Poly};
use super::budget::{MAX_KNOW_CELLS, WorkBudget};
use crate::group::Coeff;

type Sparse<F> = Vec<(usize, F)>;

fn sparse<F: Coeff>(v: &[F]) -> Sparse<F> {
    (v.iter().copied().enumerate())
        .filter(|(_, x)| !x.is_zero_vartime())
        .collect()
}

pub(super) struct Echelon<F: Coeff> {
    pub(super) rows: Vec<(usize, Sparse<F>, Sparse<F>)>,
    nb: usize,
    track: bool,
    budget: WorkBudget,
    pub(super) truncated: bool,
}

impl<F: Coeff> Echelon<F> {
    #[cfg(test)]
    pub(super) fn new(nb: usize, track: bool) -> Self {
        Self {
            rows: Vec::new(),
            nb,
            track,
            budget: WorkBudget::unlimited(),
            truncated: false,
        }
    }

    pub(super) fn new_with_budget(nb: usize, track: bool, budget: WorkBudget) -> Self {
        Self {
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
            if !f.is_zero_vartime() {
                let cost = v.len().saturating_add(combo.len());
                if !self.budget.charge(cost) {
                    budget_ok = false;
                    break;
                }
                for (i, x) in rv {
                    v[*i] -= f * *x;
                }
                for (i, x) in rc {
                    combo[*i] -= f * *x;
                }
            }
        }
        if !budget_ok {
            self.truncated = true;
            return None;
        }
        match v.iter().position(|x| !x.is_zero_vartime()) {
            Some(p) => {
                let norm_cost = v.len().saturating_add(combo.len()).saturating_add(1);
                if !self.budget.charge(norm_cost) {
                    self.truncated = true;
                    return None;
                }
                if v[p] != F::ONE {
                    let inv = v[p].invert();
                    for x in v.iter_mut().chain(&mut combo) {
                        *x *= inv;
                    }
                }
                self.rows.push((p, sparse(&v), sparse(&combo)));
                None
            }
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
            if !f.is_zero_vartime() {
                if !self.budget.charge(t.len().saturating_add(coef.len())) {
                    return None;
                }
                for (i, x) in rv {
                    t[*i] -= f * *x;
                }
                for (i, x) in rc {
                    coef[*i] += f * *x;
                }
            }
        }
        t.iter().all(F::is_zero_vartime).then_some(coef)
    }
}

pub(super) struct Space<F: Coeff> {
    pub(super) echelon: Echelon<F>,
    pub(super) monos: HashMap<Mono, usize>,
}

impl<F: Coeff> Space<F> {
    #[cfg(test)]
    pub(super) fn build(polys: &[Poly<F>], track: bool) -> Self {
        Self::build_bounded(polys, track, WorkBudget::unlimited()).0
    }

    pub(super) fn build_bounded(
        polys: &[Poly<F>],
        track: bool,
        budget: WorkBudget,
    ) -> (Self, bool) {
        let empty = |truncated| {
            (
                Self {
                    echelon: Echelon::new_with_budget(polys.len(), track, budget.clone()),
                    monos: HashMap::new(),
                },
                truncated,
            )
        };
        if polys.is_empty() {
            return (
                Self {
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
        (Self { echelon, monos }, truncated)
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
