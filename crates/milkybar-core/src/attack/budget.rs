use std::cell::Cell;
use std::rc::Rc;

/// Work budget for one goal's knowledge closures and derivation search.
/// `attack` gives every active goal a fresh slice of `MAX_ATTACK_WORK`, so one
/// goal cannot starve another while the total work stays bounded. Work is
/// charged for allocations, pivot scans, eliminations and row normalisation.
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

/// Bounds on the pairwise-product closure of the attacker's scalar knowledge.
/// Reaching any one means the span is incomplete, so the caller must not
/// report `HOLDS` on the strength of a failed derivation check.
pub(super) const MAX_PRODUCT_SINGLES: usize = 14;
pub(super) const MAX_PRODUCT_TERMS: usize = 400_000;
pub(super) const MAX_KNOW_CELLS: usize = 500_000;
/// Work units per `attack` call, split evenly across the active goals.
/// `milkybar-record` writes this into certificates as `attack_work_total`.
pub const MAX_ATTACK_WORK: usize = 100_000_000;
/// Constant deliveries the secrecy search tries per `attack` call.
pub const MAX_SECRECY_EXTRA: usize = 512;
/// Quotient rows `a / b` of observed scalar rows the closure adds per goal, and
/// the reduction steps each exact division may take.
pub(super) const MAX_QUOTIENT_ROWS: usize = 16;
pub(super) const MAX_QUOTIENT_STEPS: usize = 64;

pub(super) const MAX_DERIV_BASIS: usize = 128;
pub(super) const MAX_DERIV_VARS: usize = 512;
pub(super) const MAX_DERIV_ROWS: usize = 4096;
pub(super) const MAX_DERIV_REPLAYS: usize = 8;
pub(super) const MAX_DERIV_ELIM_OPS: usize = 50_000_000;
pub(super) const MAX_DERIV_WIRES: usize = 4096;
/// Resolutions of the acceptance condition's hashes of delivered values the
/// derivation search solves, one per combination of collisions (`freehash.rs`).
pub(super) const MAX_FREE_HASH_CASES: usize = 64;
/// Menu configurations the oracle search tries per agreement goal.
pub(super) const MAX_ORACLE_CONFIGS: usize = 4096;

pub(super) const MAX_POLY_PAIRS: usize = 200_000;
pub(super) const MAX_SUBST_TERMS: usize = MAX_DERIV_ROWS;

pub(super) fn product_bounds() -> String {
    format!(
        "{MAX_PRODUCT_SINGLES} observed scalar rows, {MAX_PRODUCT_TERMS} product terms, {MAX_KNOW_CELLS} matrix cells, {MAX_ATTACK_WORK} work units per attack call shared across active goals"
    )
}

/// The most sessions an interleaved search may decide (README §4.3); above it
/// an undecided goal is `UNKNOWN`.
pub(super) const MAX_INTERLEAVED_SESSIONS: usize = 3;
