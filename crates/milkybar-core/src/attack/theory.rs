use super::algebra::{Dual, Poly, Sym};
use super::know::Know;
use crate::group::Field;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Answer<T> {
    Yes(T),
    No(String),
    Unknown(String),
}

pub(super) type Gap = Option<String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Recipe {
    pub(super) how: String,
    pub(super) confirmed: bool,
}

pub(super) trait Theory<F: Field> {
    fn complete_for_target(&self, know: &Know<'_, F>, target: &Sym<F>) -> Gap;

    fn normalise(&self, know: &Know<'_, F>, p: &Poly<F>) -> Poly<F>;

    fn deduce(&self, know: &mut Know<'_, F>, target: &Dual<F>) -> Answer<Recipe>;
}

pub(super) struct GroupTheory;

impl GroupTheory {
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
                Self::FRAGMENT
            ));
        }
        match know.explain(target) {
            Some((how, confirmed)) => Answer::Yes(Recipe { how, confirmed }),
            None => Answer::Unknown("the target looked derivable but has no derivation".into()),
        }
    }
}
