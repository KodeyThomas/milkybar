use curve25519_dalek::scalar::Scalar;

use super::algebra::{Atom, Dual, Poly, Sym};
use super::know::Know;
use super::theory::{Answer, GroupTheory, Recipe, Theory};
use crate::group::Field;
use crate::term::Value;

/// One attacker-unknown scalar atom, plus the generator atom the point rows
/// need, as `simulate` lays them out.
fn atoms<F: Field>(labels: &[&str]) -> Vec<Atom<F>> {
    labels
        .iter()
        .map(|l| Atom {
            label: (*l).to_string(),
            val: Value::Scalar(F::from(7).into()),
            deps: None,
            attacker: false,
            key: None,
            plain: Vec::new(),
        })
        .collect()
}

fn scalar<F: Field>(p: Poly<F>, v: F) -> Dual<F> {
    Dual {
        sym: Sym::Scalar(p),
        val: Value::Scalar(v.into()),
    }
}

#[test]
fn deduce_says_yes_with_a_confirmed_recipe() {
    let atoms = atoms::<Scalar>(&["A.x"]);
    let mut know = Know::new(&atoms);
    let (x, v) = (Poly::atom(0), Scalar::from(7u64));
    // The attacker observes `x + 1`, so it derives `x` by subtracting one.
    know.add(
        "m",
        &scalar(x.add(&Poly::constant(Scalar::ONE)), v + Scalar::ONE),
    );
    know.close();
    match GroupTheory.deduce(&mut know, &scalar(x, v)) {
        Answer::Yes(Recipe { how, confirmed }) => {
            assert!(confirmed, "the concrete values confirm it: {how}");
            assert!(!how.is_empty());
        }
        other => panic!("expected Yes, got {other:?}"),
    }
}

#[test]
fn deduce_says_no_outside_the_span() {
    let atoms = atoms::<Scalar>(&["A.x", "A.y"]);
    let mut know = Know::new(&atoms);
    // The attacker observes only `y`, which says nothing about `x`.
    know.add("m", &scalar(Poly::atom(1), Scalar::from(7u64)));
    know.close();
    let target = scalar(Poly::<Scalar>::atom(0), Scalar::from(7u64));
    match GroupTheory.deduce(&mut know, &target) {
        Answer::No(why) => assert!(
            why.contains(GroupTheory::FRAGMENT),
            "a No names the fragment that licenses it: {why}"
        ),
        other => panic!("expected No, got {other:?}"),
    }
}

#[test]
fn a_no_is_only_a_proof_inside_the_fragment() {
    let atoms = atoms::<Scalar>(&["A.x", "A.y", "A.z", "A.w"]);
    let mut know = Know::new(&atoms);
    let (x, y, z, w) = (
        Poly::<Scalar>::atom(0),
        Poly::<Scalar>::atom(1),
        Poly::<Scalar>::atom(2),
        Poly::<Scalar>::atom(3),
    );
    let seven = Scalar::from(7u64);
    // A degree-three target in atoms the attacker does not know: one round of
    // pairwise products cannot reach it, so the theory must not let a failed
    // derivation stand as evidence. The observed row is an unrelated value —
    // observing one of the factors would let `normalise` fold it into a
    // coefficient and drop the degree to two.
    let cube = x.mul(&y).mul(&z);
    know.add("m", &scalar(w, seven));
    know.close();
    let target = Sym::Scalar(cube);
    assert!(
        !know.derivable(&target),
        "the product is outside the span, so this is the interesting case"
    );
    let gap = GroupTheory
        .complete_for_target(&know, &target)
        .expect("degree three is outside the affine fragment");
    assert!(gap.contains("degree 3"), "{gap}");
    // A degree-one target in the same knowledge is inside the fragment.
    assert_eq!(
        GroupTheory.complete_for_target(&know, &Sym::Scalar(y)),
        None
    );
}

#[test]
fn normalise_folds_in_what_the_attacker_knows() {
    let atoms = atoms::<Scalar>(&["A.x", "A.y"]);
    let mut know = Know::new(&atoms);
    let (x, y) = (Poly::<Scalar>::atom(0), Poly::<Scalar>::atom(1));
    know.add("m", &scalar(x.clone(), Scalar::from(7u64)));
    know.close();
    // `x` is known, so it reduces to a coefficient and leaves `y` behind; an
    // unknown atom is its own normal form.
    assert_eq!(GroupTheory.normalise(&know, &y), y);
    assert!(
        GroupTheory.normalise(&know, &x).0.len() <= 1,
        "a known atom folds into the constant term"
    );
}
