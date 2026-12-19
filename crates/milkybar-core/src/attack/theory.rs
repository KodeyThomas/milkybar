//! The equational-theory seam (WS15 M15.2, design in this directory's README).
//!
//! An attacker's reasoning splits by theory: the group algebra is one, free
//! hashes are another, and WS20's primitives (AEAD, signatures, KEMs, XOR) are
//! more. Each one answers the same questions about the attacker's knowledge —
//! what reduces, what can be derived — and declares the fragment in which a
//! *negative* answer is a proof rather than a failure to find something.
//!
//! The group theory is the only implementation. It wraps rules the engine
//! already has, so this milestone changes no verdict: `GroupTheory`'s methods
//! are the existing `Know` closure and the existing completeness tests, reached
//! through one interface instead of three call sites.
//!
//! `RunData` is untouched, so the symbolic VM can adopt the same trait when it
//! lands (WS18 M9, decision 11 of #175).
//!
//! **The trait carries no method without a caller.** The design's §2.1 lists
//! six; three are here, because those are the three the engine routes today.
//! The others arrive with the milestone that routes them:
//!
//! * `solve`, the marker-run constraint solver, with `search.rs` (M15.5);
//! * `equal`, equality modulo the theory, with the free-hash theory, which is
//!   the first theory whose equality is not polynomial identity (M15.3);
//! * `sorts` and a per-theory `id` in reports, with the first protocol that
//!   mixes two theories (M15.3).

use super::algebra::{Dual, Poly, Sym};
use super::know::Know;
use crate::group::Field;

/// What a theory can conclude. `No` is the only answer that may license a
/// `HOLDS`, and only for a target inside the fragment
/// [`Theory::complete_for_target`] accepts; everything else fails closed to
/// `Unknown`, which the driver reports as a bound rather than a verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer<T> {
    Yes(T),
    No(String),
    Unknown(String),
}

/// Why a target sits outside the theory's complete fragment. The driver turns
/// this into the note that keeps a goal at `UNKNOWN`.
pub(super) type Gap = Option<String>;

/// A derivation the report can print: how the attacker computes the target, and
/// whether the concrete values confirmed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Recipe {
    pub(super) how: String,
    pub(super) confirmed: bool,
}

/// One equational theory over the attacker's knowledge.
pub(super) trait Theory<F: Field> {
    /// Whether `target` lies inside the fragment where this theory's `No` is a
    /// proof; `Some(reason)` when it does not, so a failed derivation is not
    /// evidence and the goal must not reach `HOLDS` on the strength of it.
    fn complete_for_target(&self, know: &Know<'_, F>, target: &Sym<F>) -> Gap;

    /// The theory's normal form for a polynomial: for the group theory, the
    /// coefficients of everything the attacker already knows folded in.
    fn normalise(&self, know: &Know<'_, F>, p: &Poly<F>) -> Poly<F>;

    /// Can the attacker compute `target` from `know`?
    fn deduce(&self, know: &mut Know<'_, F>, target: &Dual<F>) -> Answer<Recipe>;
}

/// The group algebra: polynomials over the atoms, with the attacker's knowledge
/// as a linear span closed under one round of pairwise products, inversion of a
/// derivable `inv` atom, and bounded exact division.
pub(super) struct GroupTheory;

impl GroupTheory {
    /// The fragment in which a failed derivation is a proof: the affine-closure
    /// and `inv` conditions of `goals.rs::affine_gap`, and the design's §3.1.
    pub(super) const FRAGMENT: &'static str = "affine-deg2";
}

impl<F: Field> Theory<F> for GroupTheory {
    fn complete_for_target(&self, know: &Know<'_, F>, target: &Sym<F>) -> Gap {
        super::goals::affine_gap(know, target)
    }

    fn normalise(&self, know: &Know<'_, F>, p: &Poly<F>) -> Poly<F> {
        know.reduce(p)
    }

    fn deduce(&self, know: &mut Know<'_, F>, target: &Dual<F>) -> Answer<Recipe> {
        if !know.derivable(&target.sym) {
            return Answer::No(format!(
                "the target is outside the attacker's span, which is complete for the `{}` fragment",
                GroupTheory::FRAGMENT
            ));
        }
        match know.explain(target) {
            Some((how, confirmed)) => Answer::Yes(Recipe { how, confirmed }),
            // In the span, with no derivation to print: the engine cannot show
            // the attack, so it must not claim one.
            None => Answer::Unknown("the target looked derivable but has no derivation".into()),
        }
    }
}
