//! Work and size bounds; hitting one makes a miss `UNKNOWN`, never `HOLDS`.

use std::cell::Cell;
use std::rc::Rc;

/// Per-goal work allowance, shared by clones; every active goal gets an equal slice of `MAX_ATTACK_WORK`.
#[derive(Clone)]
pub(super) struct WorkBudget {
    remaining: Rc<Cell<usize>>,
    unlimited: bool,
}

impl WorkBudget {
    pub(super) fn new(limit: usize) -> Self {
        WorkBudget {
            remaining: Rc::new(Cell::new(limit)),
            unlimited: false,
        }
    }

    #[cfg(test)]
    pub(super) fn unlimited() -> Self {
        WorkBudget {
            remaining: Rc::new(Cell::new(0)),
            unlimited: true,
        }
    }

    pub(super) fn charge(&self, work: usize) -> bool {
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

    pub(super) fn exhausted(&self) -> bool {
        !self.unlimited && self.remaining.get() == 0
    }
}

/// Reaching a product-closure bound makes the span incomplete, so a miss must not become `HOLDS`.
pub(super) const MAX_PRODUCT_SINGLES: usize = 14;
pub(super) const MAX_PRODUCT_TERMS: usize = 400_000;
pub(super) const MAX_KNOW_CELLS: usize = 500_000;
pub(super) const MAX_ATTACK_WORK: usize = 100_000_000;
pub(super) const MAX_SECRECY_EXTRA: usize = 512;

pub(super) const MAX_DERIV_BASIS: usize = 128;
pub(super) const MAX_DERIV_VARS: usize = 512;
pub(super) const MAX_DERIV_ROWS: usize = 4096;
pub(super) const MAX_DERIV_REPLAYS: usize = 8;
pub(super) const MAX_DERIV_ELIM_OPS: usize = 50_000_000;
pub(super) const MAX_DERIV_WIRES: usize = 4096;

pub(super) const MAX_POLY_PAIRS: usize = 200_000;
pub(super) const MAX_SUBST_TERMS: usize = MAX_DERIV_ROWS;

pub(super) fn product_bounds() -> String {
    format!(
        "{MAX_PRODUCT_SINGLES} observed scalar rows, {MAX_PRODUCT_TERMS} product terms, {MAX_KNOW_CELLS} matrix cells, {MAX_ATTACK_WORK} work units per attack call shared across active goals"
    )
}
