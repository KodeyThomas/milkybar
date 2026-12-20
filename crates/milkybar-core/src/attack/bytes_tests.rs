//! The `bytes/1` theory (`bytes.rs`): one test per equation, and partial,
//! full and nested cover of an atom's bytes.

use curve25519_dalek::scalar::Scalar;

use super::algebra::{Atom, Dual, Poly, Sym};
use super::bytes::{Part, Ranges, concat, parts, slice, sym, value};
use super::know::Know;
use super::theory::{Answer, GroupTheory, Theory};
use crate::term::Value;

/// Byte atoms `x`, `y`, `z` of 32, 16 and 8 bytes, then `h = hash(x)`.
fn atoms() -> Vec<Atom<Scalar>> {
    let byte = |label: &str, n: u8| Atom {
        label: label.into(),
        val: Value::Bytes((0..n).map(|i| i.wrapping_mul(7).wrapping_add(n)).collect()),
        deps: None,
        attacker: false,
        key: None,
        plain: Vec::new(),
    };
    let mut atoms = vec![byte("x", 32), byte("y", 16), byte("z", 8)];
    atoms.push(Atom {
        deps: Some(vec![Sym::Bytes(X)]),
        key: Some((false, "h".into(), vec![Sym::Bytes(X)])),
        ..byte("h", 32)
    });
    atoms
}

const X: usize = 0;
const Y: usize = 1;
const Z: usize = 2;
const H: usize = 3;

fn range(id: usize, lo: usize, hi: usize) -> Part {
    Part::Atom { id, lo, hi }
}

fn whole(id: usize, atoms: &[Atom<Scalar>]) -> Vec<Part> {
    parts(&Sym::<Scalar>::Bytes(id), super::bytes::width(atoms, id)).unwrap()
}

/// The value of a normal form, as a `Dual` the attacker can hold.
fn dual(atoms: &[Atom<Scalar>], p: Vec<Part>) -> Dual<Scalar> {
    Dual {
        val: Value::Bytes(value(atoms, &p).unwrap()),
        sym: sym(atoms, p),
    }
}

#[test]
fn slicing_a_concatenation_at_its_seam_gives_its_left_side() {
    let atoms = atoms();
    let (a, b) = (whole(X, &atoms), whole(Y, &atoms));
    assert_eq!(slice(&concat(a.clone(), b), 0, 32), Some(a));
}

#[test]
fn slicing_a_concatenation_after_its_seam_gives_its_right_side() {
    let atoms = atoms();
    let (a, b) = (whole(X, &atoms), whole(Y, &atoms));
    assert_eq!(slice(&concat(a, b.clone()), 32, 48), Some(b));
}

#[test]
fn a_slice_of_a_slice_is_one_slice() {
    let atoms = atoms();
    let x = whole(X, &atoms);
    let inner = slice(&x, 4, 28).unwrap();
    assert_eq!(slice(&inner, 2, 10), slice(&x, 6, 14));
    assert_eq!(slice(&inner, 2, 10), Some(vec![range(X, 6, 14)]));
}

#[test]
fn adjacent_slices_of_one_atom_concatenate_to_one_slice() {
    let atoms = atoms();
    let x = whole(X, &atoms);
    let (l, r) = (slice(&x, 3, 11).unwrap(), slice(&x, 11, 20).unwrap());
    assert_eq!(concat(l, r), vec![range(X, 3, 20)]);
    // The two halves of an atom are the atom itself.
    let (l, r) = (slice(&x, 0, 16).unwrap(), slice(&x, 16, 32).unwrap());
    assert_eq!(sym::<Scalar>(&atoms, concat(l, r)), Sym::Bytes(X));
}

#[test]
fn literals_merge_and_slice_as_bytes() {
    let p = concat(
        vec![Part::Lit(b"MB".to_vec())],
        vec![Part::Lit(b"01".to_vec())],
    );
    assert_eq!(p, vec![Part::Lit(b"MB01".to_vec())]);
    assert_eq!(slice(&p, 1, 3), Some(vec![Part::Lit(b"B0".to_vec())]));
}

#[test]
fn non_adjacent_ranges_and_other_atoms_stay_apart() {
    let atoms = atoms();
    let x = whole(X, &atoms);
    let gap = concat(slice(&x, 0, 4).unwrap(), slice(&x, 5, 9).unwrap());
    assert_eq!(gap, vec![range(X, 0, 4), range(X, 5, 9)]);
    let two = concat(whole(Y, &atoms), whole(Z, &atoms));
    assert_eq!(
        slice(&two, 12, 20),
        Some(vec![range(Y, 12, 16), range(Z, 0, 4)])
    );
}

#[test]
fn slices_out_of_range_or_empty_are_refused() {
    let atoms = atoms();
    let y = whole(Y, &atoms);
    assert_eq!(slice(&y, 0, 17), None);
    assert_eq!(slice(&y, 5, 5), None);
    assert_eq!(slice(&y, 6, 5), None);
}

#[test]
fn the_concrete_value_follows_the_normal_form() {
    let atoms = atoms();
    let Value::Bytes(y) = &atoms[Y].val else {
        unreachable!()
    };
    let p = concat(
        vec![Part::Lit(vec![9])],
        slice(&whole(Y, &atoms), 2, 5).unwrap(),
    );
    assert_eq!(value(&atoms, &p), Some([&[9][..], &y[2..5]].concat()));
}

#[test]
fn ranges_merge_touching_and_overlapping_intervals() {
    let mut r = Ranges::default();
    r.add(&[range(X, 0, 8), range(X, 20, 24)]);
    r.add(&[range(X, 8, 12)]);
    assert!(r.covers(X, 4, 12), "touching ranges merge");
    assert!(!r.covers(X, 10, 21), "a gap stays a gap");
    r.add(&[range(X, 10, 22)]);
    assert!(r.covers(X, 0, 24));
    assert_eq!(r.of(X), &[(0, 24)]);
}

#[test]
fn partial_cover_reveals_only_the_covered_bytes() {
    let atoms = atoms();
    let mut know = Know::new(&atoms);
    // The attacker observes the first half of `x`.
    know.add("m", &dual(&atoms, slice(&whole(X, &atoms), 0, 16).unwrap()));
    know.close();
    let x = whole(X, &atoms);
    let held = |p: Vec<Part>| know.derivable(&sym(&atoms, p));
    assert!(held(slice(&x, 2, 9).unwrap()), "a sub-range is held");
    assert!(
        !held(slice(&x, 8, 24).unwrap()),
        "a range past the cover is not"
    );
    assert!(!held(slice(&x, 16, 32).unwrap()), "the other half is not");
    assert!(!know.derivable(&Sym::Bytes(X)), "nor is the whole atom");
    assert!(!know.derivable(&Sym::Bytes(H)), "nor a hash of it");
    let target = dual(&atoms, x);
    assert!(matches!(
        GroupTheory.deduce(&mut know, &target),
        Answer::No(_)
    ));
}

#[test]
fn full_cover_from_parts_reveals_the_atom_and_what_it_opens() {
    let atoms = atoms();
    let mut know = Know::new(&atoms);
    let x = whole(X, &atoms);
    // Two messages, each a part of `x` behind a literal or another atom.
    let first = concat(vec![Part::Lit(b"hd".to_vec())], slice(&x, 0, 20).unwrap());
    let second = concat(slice(&x, 12, 32).unwrap(), whole(Y, &atoms));
    know.add("m1", &dual(&atoms, first));
    know.add("m2", &dual(&atoms, second));
    know.close();
    assert!(know.derivable(&Sym::Bytes(X)), "the parts cover `x`");
    assert!(
        know.derivable(&Sym::Bytes(H)),
        "so `hash(x)` is recomputable"
    );
    assert!(know.derivable(&Sym::Bytes(Y)), "`y` was observed whole");
    assert!(!know.derivable(&Sym::Bytes(Z)));
    let target = Dual {
        sym: Sym::Bytes(X),
        val: atoms[X].val.clone(),
    };
    match GroupTheory.deduce(&mut know, &target) {
        Answer::Yes(r) => assert!(r.confirmed && r.how.contains("assembled"), "{}", r.how),
        other => panic!("expected Yes, got {other:?}"),
    }
}

#[test]
fn nested_slices_and_concatenations_are_deduced_part_by_part() {
    let atoms = atoms();
    let mut know = Know::new(&atoms);
    let (x, y) = (whole(X, &atoms), whole(Y, &atoms));
    // Observed: `(x ++ y)[24..40]`, which is `x[24..32] ++ y[0..8]`.
    let seen = slice(&concat(x.clone(), y.clone()), 24, 40).unwrap();
    assert_eq!(seen, vec![range(X, 24, 32), range(Y, 0, 8)]);
    know.add("m", &dual(&atoms, seen));
    know.close();
    // `(y[2..6] ++ 0x00 ++ x[26..30])` is built from held parts.
    let built = concat(
        concat(slice(&y, 2, 6).unwrap(), vec![Part::Lit(vec![0])]),
        slice(&x, 26, 30).unwrap(),
    );
    let target = dual(&atoms, built);
    match GroupTheory.deduce(&mut know, &target) {
        Answer::Yes(r) => assert!(r.confirmed, "{}", r.how),
        other => panic!("expected Yes, got {other:?}"),
    }
    // One byte outside the cover is enough to refuse it.
    let past = dual(&atoms, slice(&concat(x, y), 23, 30).unwrap());
    assert!(matches!(
        GroupTheory.deduce(&mut know, &past),
        Answer::No(_)
    ));
}

#[test]
fn a_known_atom_gives_every_slice_of_it() {
    let atoms = atoms();
    let mut know = Know::new(&atoms);
    know.add(
        "z",
        &Dual {
            sym: Sym::Bytes(Z),
            val: atoms[Z].val.clone(),
        },
    );
    know.close();
    let z = whole(Z, &atoms);
    assert!(know.derivable(&sym(&atoms, slice(&z, 3, 7).unwrap())));
    // A literal alone is public.
    assert!(know.derivable(&Sym::<Scalar>::Cat(vec![Part::Lit(vec![1, 2])])));
    // And a scalar row says nothing about bytes.
    know.add(
        "s",
        &Dual {
            sym: Sym::Scalar(Poly::constant(Scalar::ONE)),
            val: Value::Scalar(Scalar::ONE.into()),
        },
    );
    know.close();
    assert!(!know.derivable(&Sym::Bytes(X)));
}
