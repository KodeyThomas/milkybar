use std::collections::{BTreeMap, BTreeSet, HashMap};

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Env, Ev, Mono, Poly, Sym};
use super::budget::{MAX_KNOW_CELLS, WorkBudget};
use super::eval::Ctx;
use super::know::Know;
use super::linalg::{Echelon, Space};
use crate::ast::{Expr, ExprKind, Ident};
use crate::group::Profile;
use crate::group::{Coeff, Field};
use crate::span::Span;
use crate::term::{Value, hash};

// ---------------------------------------------------------------------------
// Deterministic RNG (SplitMix64) standing in for `OsRng`
// ---------------------------------------------------------------------------

struct SeededRng(u64);

impl SeededRng {
    fn new(seed: u64) -> Self {
        SeededRng(seed)
    }

    fn next_word(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next_word() % n as u64) as usize
    }

    fn scalar(&mut self) -> Scalar {
        Scalar::random(self)
    }
}

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        self.next_word() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next_word()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let word = self.next_word().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeededRng {}

// ---------------------------------------------------------------------------
// Polynomial helpers
// ---------------------------------------------------------------------------

/// A random polynomial in atoms `0..atoms` with `terms` monomials of one or two
/// factors, so that squares and mixed terms both appear.
fn rand_poly(rng: &mut SeededRng, atoms: usize, terms: usize) -> Poly<Scalar> {
    let mut p = Poly::default();
    for _ in 0..terms {
        let factors = 1 + rng.below(2);
        let mut m: Vec<(usize, u32)> = Vec::new();
        for _ in 0..factors {
            let a = rng.below(atoms);
            match m.last_mut() {
                Some((last, e)) if *last == a => *e += 1,
                _ => m.push((a, 1)),
            }
        }
        m.sort_by_key(|x| x.0);
        p.add_term(Mono(m), rng.scalar());
    }
    p
}

fn scaled(p: &Poly<Scalar>, c: Scalar) -> Poly<Scalar> {
    p.mul(&Poly::constant(c))
}

fn linear_combination(basis: &[Poly<Scalar>], coefs: &[Scalar]) -> Poly<Scalar> {
    let mut out = Poly::default();
    for (c, p) in coefs.iter().zip(basis) {
        out = out.add(&scaled(p, *c));
    }
    out
}

fn random_coefs(rng: &mut SeededRng, n: usize) -> Vec<Scalar> {
    (0..n).map(|_| rng.scalar()).collect()
}

/// Canonical form: no zero coefficients, monomials sorted with positive exponents.
fn canonical(p: &Poly<Scalar>) -> bool {
    p.0.iter().all(|(m, c)| {
        *c != Scalar::ZERO
            && m.0.iter().all(|(_, e)| *e > 0)
            && m.0.windows(2).all(|w| w[0].0 < w[1].0)
    })
}

// ---------------------------------------------------------------------------
// Concrete evaluation, used to confirm symbolic results against real scalars
// ---------------------------------------------------------------------------

fn scalar_value(atoms: &[Atom<Scalar>], id: usize) -> Scalar {
    match atoms[id].val {
        Value::Scalar(s) => Scalar::from_fq(s),
        _ => panic!("atom {id} ({}) is not a scalar", atoms[id].label),
    }
}

fn eval(p: &Poly<Scalar>, atoms: &[Atom<Scalar>]) -> Scalar {
    let mut sum = Scalar::ZERO;
    for (m, c) in &p.0 {
        let mut term = *c;
        for (a, e) in &m.0 {
            let v = scalar_value(atoms, *a);
            for _ in 0..*e {
                term *= v;
            }
        }
        sum += term;
    }
    sum
}

fn eval_point(p: &Poly<Scalar>, atoms: &[Atom<Scalar>]) -> RistrettoPoint {
    eval(p, atoms) * RISTRETTO_BASEPOINT_POINT
}

// ---------------------------------------------------------------------------
// An independent Gaussian elimination, used to cross-check `Space`
// ---------------------------------------------------------------------------

fn monomials(polys: &[&Poly<Scalar>]) -> Vec<Mono> {
    let mut set = BTreeSet::new();
    for p in polys {
        for m in p.0.keys() {
            set.insert(m.clone());
        }
    }
    set.into_iter().collect()
}

fn coordinates(p: &Poly<Scalar>, monos: &[Mono]) -> Vec<Scalar> {
    monos
        .iter()
        .map(|m| p.0.get(m).copied().unwrap_or(Scalar::ZERO))
        .collect()
}

fn rank(mut rows: Vec<Vec<Scalar>>, cols: usize) -> usize {
    let mut r = 0;
    for c in 0..cols {
        let Some(p) = (r..rows.len()).find(|i| rows[*i][c] != Scalar::ZERO) else {
            continue;
        };
        rows.swap(r, p);
        let inv = rows[r][c].invert();
        for x in rows[r].iter_mut() {
            *x *= inv;
        }
        for i in 0..rows.len() {
            if i != r && rows[i][c] != Scalar::ZERO {
                let f = rows[i][c];
                for j in 0..cols {
                    let pivot = rows[r][j];
                    rows[i][j] -= f * pivot;
                }
            }
        }
        r += 1;
    }
    r
}

/// Reference membership test: `t` is in the span of `basis` iff it adds no rank.
fn in_span(basis: &[Poly<Scalar>], t: &Poly<Scalar>) -> bool {
    let mut all: Vec<&Poly<Scalar>> = basis.iter().collect();
    all.push(t);
    let monos = monomials(&all);
    let rows: Vec<Vec<Scalar>> = basis.iter().map(|p| coordinates(p, &monos)).collect();
    let base_rank = rank(rows.clone(), monos.len());
    let mut with_target = rows;
    with_target.push(coordinates(t, &monos));
    rank(with_target, monos.len()) == base_rank
}

fn recombine(basis: &[Poly<Scalar>], coefs: &[Scalar]) -> Poly<Scalar> {
    linear_combination(basis, coefs)
}

// ---------------------------------------------------------------------------
// Atom / Know scaffolding
// ---------------------------------------------------------------------------

fn scalar_atom(atoms: &mut Vec<Atom<Scalar>>, label: &str, v: Scalar, attacker: bool) -> usize {
    atoms.push(Atom {
        label: label.to_string(),
        val: Value::Scalar(v.into()),
        deps: None,
        attacker,
        key: None,
        plain: Vec::new(),
    });
    atoms.len() - 1
}

/// Mirrors `Ctx::intern` for `hash_scalar(...)`: an opaque atom depending on its args.
fn hash_scalar_atom(
    atoms: &mut Vec<Atom<Scalar>>,
    tag: &str,
    deps: Vec<Sym<Scalar>>,
    args: &[Value],
) -> usize {
    let val = hash(Profile::LEGACY, true, tag, args).unwrap();
    atoms.push(Atom {
        label: format!("{tag}(..)"),
        val,
        deps: Some(deps.clone()),
        attacker: false,
        key: Some((true, tag.to_string(), deps)),
        plain: Vec::new(),
    });
    atoms.len() - 1
}

fn hash_bytes_atom(
    atoms: &mut Vec<Atom<Scalar>>,
    tag: &str,
    deps: Vec<Sym<Scalar>>,
    args: &[Value],
) -> usize {
    let val = hash(Profile::LEGACY, false, tag, args).unwrap();
    atoms.push(Atom {
        label: format!("{tag}(..)"),
        val,
        deps: Some(deps.clone()),
        attacker: false,
        key: Some((false, tag.to_string(), deps)),
        plain: Vec::new(),
    });
    atoms.len() - 1
}

fn scalar_dual(atoms: &[Atom<Scalar>], p: Poly<Scalar>) -> Dual<Scalar> {
    let val = Value::Scalar(eval(&p, atoms).into());
    Dual {
        sym: Sym::Scalar(p),
        val,
    }
}

fn point_dual(atoms: &[Atom<Scalar>], p: Poly<Scalar>) -> Dual<Scalar> {
    let val = Value::Point(eval_point(&p, atoms).into());
    Dual {
        sym: Sym::Point(p),
        val,
    }
}

fn scalar_sym(id: usize) -> Sym<Scalar> {
    Sym::Scalar(Poly::atom(id))
}

fn know_with<'a>(atoms: &'a [Atom<Scalar>], values: &[(&str, Dual<Scalar>)]) -> Know<'a, Scalar> {
    let mut k = Know::new(atoms);
    for (name, d) in values {
        k.add(name, d);
    }
    k.close();
    k
}

/// Reproduces `Know::explain`'s coefficient computation and hands back the
/// coefficients, the concrete row values, and the row names they index.
fn tracked_scalar_coefficients(
    k: &mut Know<'_, Scalar>,
    target: &Poly<Scalar>,
) -> (Vec<Scalar>, Vec<Scalar>, Vec<String>) {
    k.known = k
        .atoms
        .iter()
        .enumerate()
        .filter(|(_, a)| a.attacker)
        .map(|(i, _)| i)
        .collect();
    k.close_until(Some(&Sym::Scalar(target.clone())));
    k.rebuild(true);
    let coef = k
        .sc_space
        .as_ref()
        .expect("closure builds the scalar space")
        .query(&k.reduce(target))
        .expect("target is in the span");
    (coef, k.sc_vals.clone(), k.names.clone())
}

// ---------------------------------------------------------------------------
// (a) Poly algebra laws
// ---------------------------------------------------------------------------

#[test]
fn poly_addition_laws_hold() {
    let mut rng = SeededRng::new(0xD3_A1);
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 4, 4);
        let b = rand_poly(&mut rng, 4, 4);
        let c = rand_poly(&mut rng, 4, 4);
        assert_eq!(a.add(&b), b.add(&a), "add is commutative");
        assert_eq!(a.add(&b).add(&c), a.add(&b.add(&c)), "add is associative");
        assert_eq!(a.add(&Poly::default()), a, "zero is neutral");
        assert!(canonical(&a.add(&b)));
        assert!(canonical(&a.add(&b).add(&c)));
    }
}

#[test]
fn poly_multiplication_laws_hold() {
    let mut rng = SeededRng::new(0xD3_A2);
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 4, 3);
        let b = rand_poly(&mut rng, 4, 3);
        let c = rand_poly(&mut rng, 4, 3);
        assert_eq!(a.mul(&b), b.mul(&a), "mul is commutative");
        assert_eq!(a.mul(&b).mul(&c), a.mul(&b.mul(&c)), "mul is associative");
        assert_eq!(a.mul(&Poly::constant(Scalar::ONE)), a, "one is neutral");
        assert_eq!(a.mul(&Poly::default()), Poly::default(), "zero annihilates");
        assert_eq!(a.mul(&Poly::constant(Scalar::ZERO)), Poly::default());
        assert!(canonical(&a.mul(&b)));
    }
}

#[test]
fn poly_multiplication_distributes_over_addition() {
    let mut rng = SeededRng::new(0xD3_A3);
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 3, 3);
        let b = rand_poly(&mut rng, 3, 3);
        let c = rand_poly(&mut rng, 3, 3);
        assert_eq!(a.mul(&b.add(&c)), a.mul(&b).add(&a.mul(&c)));
        assert_eq!(a.add(&b).mul(&c), a.mul(&c).add(&b.mul(&c)));
        assert_eq!(a.mul(&b.sub(&c)), a.mul(&b).sub(&a.mul(&c)));
    }
}

#[test]
fn poly_negation_and_subtraction_are_consistent() {
    let mut rng = SeededRng::new(0xD3_A4);
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 4, 4);
        let b = rand_poly(&mut rng, 4, 4);
        assert_eq!(a.sub(&b), a.add(&b.neg()));
        assert_eq!(a.sub(&a), Poly::default());
        assert_eq!(a.add(&a.neg()), Poly::default());
        assert_eq!(a.neg().neg(), a);
        assert_eq!(a.sub(&b).add(&b), a);
        assert_eq!(a.neg(), scaled(&a, -Scalar::ONE));
        assert!(canonical(&a.neg()));
    }
}

#[test]
fn poly_symbolic_laws_agree_with_concrete_field_arithmetic() {
    let mut rng = SeededRng::new(0xD3_A5);
    let mut atoms = Vec::new();
    for i in 0..4 {
        scalar_atom(&mut atoms, &format!("a{i}"), rng.scalar(), false);
    }
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 4, 4);
        let b = rand_poly(&mut rng, 4, 4);
        let c = rand_poly(&mut rng, 4, 4);
        let (av, bv, cv) = (eval(&a, &atoms), eval(&b, &atoms), eval(&c, &atoms));
        assert_eq!(eval(&a.add(&b), &atoms), av + bv);
        assert_eq!(eval(&a.sub(&b), &atoms), av - bv);
        assert_eq!(eval(&a.mul(&b), &atoms), av * bv);
        assert_eq!(eval(&a.neg(), &atoms), -av);
        assert_eq!(eval(&a.mul(&b.add(&c)), &atoms), av * (bv + cv));
        assert_eq!(
            eval(
                &linear_combination(&[a.clone(), b.clone()], &[av, bv]),
                &atoms
            ),
            av * av + bv * bv
        );
    }
}

#[test]
fn poly_zero_terms_are_dropped() {
    let mut p = Poly::default();
    p.add_term(Mono(vec![(1, 1)]), Scalar::ONE);
    p.add_term(Mono(vec![(1, 1)]), -Scalar::ONE);
    assert!(p.0.is_empty(), "a cancelled monomial must not be stored");

    p.add_term(Mono(vec![(2, 1)]), Scalar::ZERO);
    assert!(p.0.is_empty(), "a zero coefficient must not be stored");

    let mut rng = SeededRng::new(0xD3_A6);
    for _ in 0..32 {
        let a = rand_poly(&mut rng, 4, 4);
        let b = rand_poly(&mut rng, 4, 4);
        assert!(canonical(&a));
        assert_eq!(a.add(&a.neg()).0.len(), 0);
        assert!(canonical(&a.sub(&b)));
        assert!(canonical(&a.mul(&b)));
        assert_eq!(a.sub(&b).add(&b), a);
    }
}

// ---------------------------------------------------------------------------
// (b) Space::query soundness and completeness
// ---------------------------------------------------------------------------

#[test]
fn space_query_recombines_exactly_for_span_targets() {
    let mut rng = SeededRng::new(0xD3_B1);
    for trial in 0..40 {
        let n = 1 + rng.below(5);
        let basis: Vec<Poly<Scalar>> = (0..n).map(|_| rand_poly(&mut rng, 4, 3)).collect();
        let space = Space::build(&basis, true);

        let coefs = random_coefs(&mut rng, n);
        let target = linear_combination(&basis, &coefs);
        let got = space
            .query(&target)
            .unwrap_or_else(|| panic!("trial {trial}: span member rejected"));
        assert_eq!(
            got.len(),
            basis.len(),
            "one coefficient per input polynomial"
        );
        assert_eq!(
            recombine(&basis, &got),
            target,
            "trial {trial}: coefficients must recombine exactly"
        );
    }
}

#[test]
fn space_query_agrees_with_independent_rank() {
    let mut rng = SeededRng::new(0xD3_B2);
    let mut hits = 0;
    let mut misses = 0;
    for trial in 0..120 {
        let n = 1 + rng.below(6);
        let mut basis: Vec<Poly<Scalar>> = (0..n).map(|_| rand_poly(&mut rng, 4, 3)).collect();
        // Mix in dependent rows, duplicates and a zero row the way `Know` does.
        let extra = match rng.below(3) {
            0 => {
                let coefs = random_coefs(&mut rng, n);
                linear_combination(&basis[..n], &coefs)
            }
            1 => basis[rng.below(n)].clone(),
            _ => Poly::default(),
        };
        basis.push(extra);
        let space = Space::build(&basis, true);

        let target = if rng.below(2) == 0 {
            let coefs = random_coefs(&mut rng, basis.len());
            linear_combination(&basis, &coefs)
        } else {
            rand_poly(&mut rng, 4, 3)
        };
        let got = space.query(&target);
        assert_eq!(
            got.is_some(),
            in_span(&basis, &target),
            "trial {trial}: membership disagrees with rank"
        );
        match got {
            Some(coefs) => {
                hits += 1;
                assert_eq!(
                    recombine(&basis, &coefs),
                    target,
                    "trial {trial}: coefficients must recombine exactly"
                );
            }
            None => misses += 1,
        }
    }
    assert!(
        hits > 10 && misses > 10,
        "the cross-check must exercise both answers (hits={hits}, misses={misses})"
    );
}

#[test]
fn space_query_without_tracking_still_decides_membership() {
    let mut rng = SeededRng::new(0xD3_B3);
    for trial in 0..40 {
        let n = 1 + rng.below(4);
        let basis: Vec<Poly<Scalar>> = (0..n).map(|_| rand_poly(&mut rng, 4, 3)).collect();
        let space = Space::build(&basis, false);
        let target = if rng.below(2) == 0 {
            let coefs = random_coefs(&mut rng, n);
            linear_combination(&basis, &coefs)
        } else {
            rand_poly(&mut rng, 4, 3)
        };
        match space.query(&target) {
            Some(coefs) => {
                assert!(
                    coefs.is_empty(),
                    "trial {trial}: no coefficient vector when tracking is off"
                );
                assert!(in_span(&basis, &target));
            }
            None => assert!(
                !in_span(&basis, &target),
                "trial {trial}: rejected a span member"
            ),
        }
    }
}

#[test]
fn space_rejects_foreign_monomials_and_handles_degenerate_bases() {
    let space = Space::<Scalar>::build(&[Poly::atom(1)], true);
    assert!(space.query(&Poly::atom(1)).is_some());
    assert!(
        space.query(&Poly::atom(2)).is_none(),
        "unknown atom is not in the span"
    );
    assert!(
        space.query(&Poly::atom(1).mul(&Poly::atom(2))).is_none(),
        "unknown monomial"
    );
    assert!(
        space.query(&Poly::default()).is_some(),
        "zero is always in the span"
    );

    let only_zero = Space::build(&[Poly::default()], true);
    assert_eq!(only_zero.query(&Poly::default()), Some(vec![Scalar::ZERO]));
    assert!(only_zero.query(&Poly::atom(0)).is_none());

    let empty = Space::<Scalar>::build(&[], true);
    assert_eq!(empty.query(&Poly::default()), Some(Vec::new()));
    assert!(empty.query(&Poly::atom(0)).is_none());

    let constant_only = Space::build(&[Poly::constant(Scalar::from(5u64))], true);
    let any_constant = constant_only
        .query(&Poly::constant(Scalar::from(7u64)))
        .expect("every constant is a multiple of 1");
    assert_eq!(any_constant.len(), 1);
    assert_eq!(any_constant[0] * Scalar::from(5u64), Scalar::from(7u64));
}

// ---------------------------------------------------------------------------
// (c) Rank and closure
// ---------------------------------------------------------------------------

#[test]
fn echelon_keeps_only_independent_rows() {
    let e1 = vec![Scalar::ONE, Scalar::ZERO, Scalar::ZERO];
    let e2 = vec![Scalar::ZERO, Scalar::ONE, Scalar::ZERO];
    let mut e = Echelon::new(3, true);
    e.insert(e1.clone(), 0);
    e.insert(e2, 1);
    e.insert(vec![Scalar::ONE, Scalar::ONE, Scalar::ZERO], 2);
    e.insert(e1.clone(), 2);
    e.insert(vec![Scalar::ZERO; 3], 2);
    assert_eq!(
        e.rows.len(),
        2,
        "dependent, duplicate and zero rows must be dropped"
    );

    let coef = e
        .solve(vec![Scalar::ONE, Scalar::ONE, Scalar::ZERO])
        .expect("span member");
    assert_eq!(coef, vec![Scalar::ONE, Scalar::ONE, Scalar::ZERO]);
    assert!(
        e.solve(vec![Scalar::ZERO, Scalar::ZERO, Scalar::ONE])
            .is_none()
    );

    let mut plain = Echelon::new(3, false);
    plain.insert(e1, 0);
    assert_eq!(
        plain.solve(vec![Scalar::from(4u64), Scalar::ZERO, Scalar::ZERO]),
        Some(Vec::new())
    );
}

#[test]
fn dependent_rows_never_change_the_span() {
    let mut rng = SeededRng::new(0xD3_C1);
    for trial in 0..40 {
        let n = 1 + rng.below(4);
        let base: Vec<Poly<Scalar>> = (0..n).map(|_| rand_poly(&mut rng, 4, 3)).collect();
        let mut extended = base.clone();
        for _ in 0..1 + rng.below(3) {
            let coefs = random_coefs(&mut rng, n);
            let mut dependent = linear_combination(&base, &coefs);
            if rng.below(2) == 0 {
                dependent = dependent.add(&base[rng.below(n)]);
            }
            extended.push(dependent);
        }
        let before = Space::build(&base, true);
        let after = Space::build(&extended, true);

        for _ in 0..4 {
            let target = if rng.below(2) == 0 {
                let coefs = random_coefs(&mut rng, base.len());
                linear_combination(&base, &coefs)
            } else {
                rand_poly(&mut rng, 4, 3)
            };
            assert_eq!(
                before.query(&target).is_some(),
                after.query(&target).is_some(),
                "trial {trial}: adding dependent rows changed membership"
            );
            if let Some(coefs) = after.query(&target) {
                assert_eq!(
                    recombine(&extended, &coefs),
                    target,
                    "trial {trial}: coefficients must recombine exactly"
                );
            }
        }
    }
}

#[test]
fn duplicate_rows_leave_their_coefficient_slot_empty() {
    let mut rng = SeededRng::new(0xD3_C2);
    let a = rand_poly(&mut rng, 3, 3);
    let b = rand_poly(&mut rng, 3, 3);
    let basis = vec![a.clone(), b.clone(), a.clone()];
    let space = Space::build(&basis, true);
    let target = linear_combination(&basis[..2], &random_coefs(&mut rng, 2));
    let coefs = space.query(&target).expect("target is in the span");
    assert_eq!(coefs.len(), 3);
    assert_eq!(
        coefs[2],
        Scalar::ZERO,
        "a duplicate row carries no independent weight"
    );
    assert_eq!(recombine(&basis, &coefs), target);
}

// ---------------------------------------------------------------------------
// (d) Know::derivable on hand-built cases
// ---------------------------------------------------------------------------

/// s1 = k + c1*x, s2 = k + c2*x, with x and k unknown to the attacker.
fn nonce_reuse_scene(
    seed: u64,
    c1: Scalar,
    c2: Scalar,
) -> (Vec<Atom<Scalar>>, usize, usize, Poly<Scalar>, Poly<Scalar>) {
    let mut rng = SeededRng::new(seed);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let k = scalar_atom(&mut atoms, "k", rng.scalar(), false);
    let a1 = scalar_atom(&mut atoms, "c1", c1, true);
    let a2 = scalar_atom(&mut atoms, "c2", c2, true);
    let s1 = Poly::atom(k).add(&Poly::atom(a1).mul(&Poly::atom(x)));
    let s2 = Poly::atom(k).add(&Poly::atom(a2).mul(&Poly::atom(x)));
    (atoms, x, k, s1, s2)
}

#[test]
fn nonce_reuse_with_distinct_challenges_reveals_the_secret() {
    let (atoms, x, k, s1, s2) =
        nonce_reuse_scene(0xD3_D1, Scalar::from(11u64), Scalar::from(29u64));
    let know = know_with(
        &atoms,
        &[
            ("s1", scalar_dual(&atoms, s1.clone())),
            ("s2", scalar_dual(&atoms, s2.clone())),
        ],
    );
    assert!(
        know.derivable(&scalar_sym(x)),
        "two signatures under one nonce must expose x"
    );
    assert!(know.derivable(&scalar_sym(k)), "and the nonce with it");
    assert!(know.derivable(&Sym::Scalar(s1)));
    assert!(know.derivable(&Sym::Scalar(s2)));
}

#[test]
fn nonce_reuse_with_equal_challenges_reveals_nothing() {
    let (atoms, x, k, s1, s2) =
        nonce_reuse_scene(0xD3_D2, Scalar::from(11u64), Scalar::from(11u64));
    let know = know_with(
        &atoms,
        &[
            ("s1", scalar_dual(&atoms, s1)),
            ("s2", scalar_dual(&atoms, s2)),
        ],
    );
    assert!(
        !know.derivable(&scalar_sym(x)),
        "c1 == c2 gives the attacker no second equation"
    );
    assert!(
        !know.derivable(&scalar_sym(k)),
        "the nonce stays hidden too"
    );
}

#[test]
fn a_zero_challenge_exposes_the_nonce_and_then_the_secret() {
    let (atoms, x, k, s1, s2) = nonce_reuse_scene(0xD3_D3, Scalar::from(11u64), Scalar::ZERO);
    let know = know_with(
        &atoms,
        &[
            ("s1", scalar_dual(&atoms, s1)),
            ("s2", scalar_dual(&atoms, s2)),
        ],
    );
    assert!(
        know.derivable(&scalar_sym(k)),
        "s2 = k + 0*x is the nonce itself"
    );
    assert!(know.derivable(&scalar_sym(x)));
}

#[test]
fn cancelling_masks_reveal_the_secret() {
    let mut rng = SeededRng::new(0xD3_D4);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let n = scalar_atom(&mut atoms, "n", rng.scalar(), false);
    let masked = Poly::atom(x).add(&Poly::atom(n));
    let know = know_with(
        &atoms,
        &[
            ("masked", scalar_dual(&atoms, masked.clone())),
            ("mask", scalar_dual(&atoms, Poly::atom(n))),
        ],
    );
    assert!(
        know.derivable(&scalar_sym(x)),
        "a mask the attacker also sees cancels"
    );
    assert!(know.derivable(&scalar_sym(n)));

    let only_masked = know_with(&atoms, &[("masked", scalar_dual(&atoms, masked))]);
    assert!(
        !only_masked.derivable(&scalar_sym(x)),
        "without the mask, nothing leaks"
    );
}

#[test]
fn a_single_masked_value_is_not_derivable() {
    let mut rng = SeededRng::new(0xD3_D5);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let k = scalar_atom(&mut atoms, "k", rng.scalar(), false);
    let c = scalar_atom(&mut atoms, "c", Scalar::from(7u64), true);
    let u = Poly::atom(k).add(&Poly::atom(c).mul(&Poly::atom(x)));
    let know = know_with(&atoms, &[("u", scalar_dual(&atoms, u.clone()))]);
    assert!(!know.derivable(&scalar_sym(x)), "u = k + c*x must hide x");
    assert!(!know.derivable(&scalar_sym(k)), "and k");
    assert!(know.derivable(&Sym::Scalar(u)), "but u itself is known");
}

#[test]
fn a_known_coefficient_times_a_secret_is_derivable() {
    let mut rng = SeededRng::new(0xD3_D6);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let c = scalar_atom(&mut atoms, "c", Scalar::from(5u64), true);
    let u = Poly::atom(c).mul(&Poly::atom(x));
    let know = know_with(&atoms, &[("u", scalar_dual(&atoms, u))]);
    assert!(
        know.derivable(&scalar_sym(x)),
        "x = u / c and c is invertible"
    );

    let mut zero_atoms = Vec::new();
    let xz = scalar_atom(&mut zero_atoms, "x", rng.scalar(), false);
    let cz = scalar_atom(&mut zero_atoms, "c", Scalar::ZERO, true);
    let uz = Poly::atom(cz).mul(&Poly::atom(xz));
    let zero_coef = know_with(&zero_atoms, &[("u", scalar_dual(&zero_atoms, uz))]);
    assert!(
        !zero_coef.derivable(&scalar_sym(xz)),
        "a zero coefficient carries no information"
    );
}

#[test]
fn products_of_unknowns_do_not_reveal_their_factors() {
    let mut rng = SeededRng::new(0xD3_D7);
    let mut atoms = Vec::new();
    let a = scalar_atom(&mut atoms, "a", rng.scalar(), false);
    let b = scalar_atom(&mut atoms, "b", rng.scalar(), false);
    let ab = Poly::atom(a).mul(&Poly::atom(b));
    let know = know_with(&atoms, &[("ab", scalar_dual(&atoms, ab.clone()))]);
    assert!(know.derivable(&Sym::Scalar(ab)));
    assert!(
        !know.derivable(&scalar_sym(a)),
        "a product hides its factors"
    );
    assert!(!know.derivable(&scalar_sym(b)));

    let ab_again = Poly::atom(a).mul(&Poly::atom(b));
    let with_b = know_with(
        &atoms,
        &[
            ("ab", scalar_dual(&atoms, ab_again)),
            ("b", scalar_dual(&atoms, Poly::atom(b))),
        ],
    );
    assert!(
        with_b.derivable(&scalar_sym(a)),
        "a known factor exposes the other"
    );
}

#[test]
fn quadratic_products_of_observed_forms_are_derivable() {
    let mut rng = SeededRng::new(0xD3_D8);
    let mut atoms = Vec::new();
    let a = scalar_atom(&mut atoms, "a", rng.scalar(), false);
    let b = scalar_atom(&mut atoms, "b", rng.scalar(), false);
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let sum = Poly::atom(a).add(&Poly::atom(b));
    let diff = Poly::atom(a).sub(&Poly::atom(b));
    let four_ab = scaled(&Poly::atom(a).mul(&Poly::atom(b)), Scalar::from(4u64));
    assert_eq!(
        sum.mul(&sum).sub(&diff.mul(&diff)),
        four_ab,
        "(a+b)^2 - (a-b)^2 = 4ab"
    );

    // u = a*x and v = b*x are observed; a*b*x^2 needs the product closure.
    let u = Poly::atom(a).mul(&Poly::atom(x));
    let v = Poly::atom(b).mul(&Poly::atom(x));
    let target = u.clone().mul(&v);
    let know = know_with(
        &atoms,
        &[("u", scalar_dual(&atoms, u)), ("v", scalar_dual(&atoms, v))],
    );
    assert!(
        know.derivable(&Sym::Scalar(target)),
        "a product of two observed forms is only reachable through the product closure"
    );
    assert!(!know.derivable(&scalar_sym(a)), "neither factor alone");
    assert!(!know.derivable(&scalar_sym(x)), "nor the mask");
}

#[test]
fn knowledge_closure_is_monotone_and_idempotent() {
    let (atoms, x, k, s1, s2) = nonce_reuse_scene(0xD3_D9, Scalar::from(3u64), Scalar::from(17u64));
    let mut know = Know::new(&atoms);
    know.close();
    let targets = [scalar_sym(x), scalar_sym(k)];
    let mut previous: Vec<bool> = targets.iter().map(|t| know.derivable(t)).collect();
    assert_eq!(
        previous,
        vec![false, false],
        "an empty transcript reveals nothing"
    );

    for (name, dual) in [
        ("s1", scalar_dual(&atoms, s1)),
        ("s2", scalar_dual(&atoms, s2)),
    ] {
        know.add(name, &dual);
        know.close();
        let now: Vec<bool> = targets.iter().map(|t| know.derivable(t)).collect();
        for i in 0..targets.len() {
            assert!(now[i] || !previous[i], "derivability must never regress");
        }
        previous = now;
    }
    assert!(previous[0] && previous[1]);

    let once: Vec<bool> = targets.iter().map(|t| know.derivable(t)).collect();
    let rows = know.sc_space.as_ref().expect("space").echelon.rows.len();
    know.close();
    let twice: Vec<bool> = targets.iter().map(|t| know.derivable(t)).collect();
    assert_eq!(once, twice, "close is idempotent");
    assert_eq!(
        rows,
        know.sc_space.as_ref().expect("space").echelon.rows.len(),
        "close adds nothing the second time"
    );
}

// ---------------------------------------------------------------------------
// (e) Hash atoms stay opaque
// ---------------------------------------------------------------------------

#[test]
fn a_hash_atom_hides_its_argument() {
    let mut rng = SeededRng::new(0xD3_E1);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let xv = scalar_value(&atoms, x);
    let h = hash_scalar_atom(
        &mut atoms,
        "H",
        vec![scalar_sym(x)],
        &[Value::Scalar(xv.into())],
    );
    let know = know_with(&atoms, &[("h", scalar_dual(&atoms, Poly::atom(h)))]);
    assert!(
        know.derivable(&Sym::Scalar(Poly::atom(h))),
        "the hash is on the wire"
    );
    assert!(
        !know.derivable(&scalar_sym(x)),
        "hash(x) must never reveal x"
    );

    let hb = hash_bytes_atom(
        &mut atoms,
        "H",
        vec![scalar_sym(x)],
        &[Value::Scalar(xv.into())],
    );
    let hb_dual = Dual {
        sym: Sym::Bytes(hb),
        val: atoms[hb].val.clone(),
    };
    let know_bytes = know_with(&atoms, &[("hb", hb_dual)]);
    assert!(know_bytes.derivable(&Sym::Bytes(hb)));
    assert!(!know_bytes.derivable(&scalar_sym(x)));

    let unseen = hash_bytes_atom(
        &mut atoms,
        "H2",
        vec![scalar_sym(x)],
        &[Value::Scalar(xv.into())],
    );
    let nothing = know_with(&atoms, &[]);
    assert!(
        !nothing.derivable(&Sym::Bytes(unseen)),
        "an unobserved hash is not derivable"
    );
}

#[test]
fn a_hash_becomes_derivable_once_its_inputs_are_known() {
    let mut rng = SeededRng::new(0xD3_E2);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let xv = scalar_value(&atoms, x);
    let h = hash_scalar_atom(
        &mut atoms,
        "H",
        vec![scalar_sym(x)],
        &[Value::Scalar(xv.into())],
    );
    let hv = scalar_value(&atoms, h);
    let h2 = hash_scalar_atom(
        &mut atoms,
        "H2",
        vec![scalar_sym(h)],
        &[Value::Scalar(hv.into())],
    );

    let without_x = know_with(&atoms, &[("h2", scalar_dual(&atoms, Poly::atom(h2)))]);
    assert!(
        !without_x.derivable(&scalar_sym(h)),
        "an unseen hash is not derivable either"
    );
    assert!(!without_x.derivable(&scalar_sym(x)));

    let with_x = know_with(&atoms, &[("x", scalar_dual(&atoms, Poly::atom(x)))]);
    assert!(with_x.derivable(&scalar_sym(x)));
    assert!(
        with_x.derivable(&scalar_sym(h)),
        "knowing the input makes the hash recomputable"
    );
    assert!(
        with_x.derivable(&scalar_sym(h2)),
        "and the cascade continues to hash-of-hash"
    );
}

#[test]
fn hashing_same_inputs_interns_to_the_same_atom() {
    let mut rng = SeededRng::new(0xD3_E3);
    let mut ctx: Ctx<'_, SeededRng, Scalar> = Ctx {
        rng: &mut rng,
        profile: Profile::LEGACY,
        atoms: Vec::new(),
        generators: BTreeMap::new(),
        gen0: None,
        label: "probe".to_string(),
        program_oracle: false,
        markers: BTreeSet::new(),
        marker_deps: BTreeSet::new(),
        draws: Vec::new(),
        sym: Default::default(),
        clock: BTreeMap::new(),
    };
    let xval = Scalar::from(9u64);
    let x = scalar_atom(&mut ctx.atoms, "x", xval, false);
    let mut env: Env<Scalar> = HashMap::new();
    env.insert(
        "x".to_string(),
        Dual {
            sym: Sym::Scalar(Poly::atom(x)),
            val: Value::Scalar(xval.into()),
        },
    );

    let call_scalar = call_expr("hash_scalar", vec![str_expr("H"), ident_expr("x")]);
    let call_bytes = call_expr("hash", vec![str_expr("H"), ident_expr("x")]);
    let call_other_tag = call_expr("hash_scalar", vec![str_expr("H2"), ident_expr("x")]);

    let first = eval_expr(&mut ctx, &env, &call_scalar);
    let second = eval_expr(&mut ctx, &env, &call_scalar);
    assert_eq!(
        first.sym, second.sym,
        "the same call must intern to the same atom"
    );
    assert_eq!(ctx.atoms.len(), 2, "x plus exactly one hash atom");

    let dep = ctx
        .atoms
        .iter()
        .position(|a| a.deps.as_ref() == Some(&vec![scalar_sym(x)]));
    let dep = dep.expect("the hash atom records its inputs");
    assert_eq!(first.sym, Sym::Scalar(Poly::atom(dep)));

    let bytes = eval_expr(&mut ctx, &env, &call_bytes);
    let other = eval_expr(&mut ctx, &env, &call_other_tag);
    assert_ne!(
        first.sym, bytes.sym,
        "hash and hash_scalar are different atoms"
    );
    assert_ne!(first.sym, other.sym, "the tag is part of the interning key");
}

fn eval_expr(ctx: &mut Ctx<'_, SeededRng, Scalar>, env: &Env<Scalar>, e: &Expr) -> Dual<Scalar> {
    match ctx.eval(env, e) {
        Ok(d) => d,
        Err(Ev::Fatal(m, _)) => panic!("eval failed: {m}"),
        Err(Ev::Unbound) => panic!("eval produced an unbound value"),
    }
}

fn ident_expr(name: &str) -> Expr {
    Expr {
        kind: ExprKind::Ident(name.to_string()),
        span: Span::new(0, 0),
    }
}

fn str_expr(s: &str) -> Expr {
    Expr {
        kind: ExprKind::String(s.to_string()),
        span: Span::new(0, 0),
    }
}

fn call_expr(name: &str, args: Vec<Expr>) -> Expr {
    Expr {
        kind: ExprKind::Call {
            callee: Ident {
                name: name.to_string(),
                span: Span::new(0, 0),
            },
            args,
        },
        span: Span::new(0, 0),
    }
}

// ---------------------------------------------------------------------------
// (f) `explain` coefficients reproduce the concrete target
// ---------------------------------------------------------------------------

#[test]
fn explain_coefficients_reproduce_the_concrete_scalar() {
    let mut rng = SeededRng::new(0xD3_F1);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let n = scalar_atom(&mut atoms, "n", rng.scalar(), false);
    let masked = Poly::atom(x).add(&Poly::atom(n));
    let mut know = know_with(
        &atoms,
        &[
            ("u", scalar_dual(&atoms, masked.clone())),
            ("n", scalar_dual(&atoms, Poly::atom(n))),
        ],
    );

    let target = scalar_dual(&atoms, Poly::atom(x));
    let (how, confirmed) = know.explain(&target).expect("x = u - n is derivable");
    assert!(confirmed, "the concrete check must agree: {how}");

    let (coef, vals, names) = tracked_scalar_coefficients(&mut know, &Poly::atom(x));
    let mut sum = Scalar::ZERO;
    let mut used = Vec::new();
    for ((c, v), name) in coef.iter().zip(&vals).zip(&names) {
        if *c != Scalar::ZERO {
            sum += c * v;
            used.push(name.clone());
        }
    }
    assert_eq!(
        sum,
        scalar_value(&atoms, x),
        "coefficients must reproduce the concrete secret"
    );
    assert!(
        used.iter().any(|n| n == "u") && used.iter().any(|n| n == "n"),
        "the explanation uses the observed rows: {used:?}"
    );
    for name in &used {
        assert!(
            how.contains(name.as_str()),
            "explain mentions {name}: {how}"
        );
    }
}

#[test]
fn explain_coefficients_reproduce_the_concrete_point() {
    let mut rng = SeededRng::new(0xD3_F2);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let xg = Poly::atom(x);
    let mut know = know_with(&atoms, &[("X", point_dual(&atoms, xg.clone()))]);

    let target_poly = scaled(&xg, Scalar::from(3u64));
    let target = point_dual(&atoms, target_poly.clone());
    assert!(know.derivable(&target.sym), "3X follows from X");
    let (how, confirmed) = know.explain(&target).expect("3X is derivable");
    assert!(confirmed, "the concrete point check must agree: {how}");
    assert!(how.contains('X'), "explain names the point it used: {how}");

    know.rebuild(true);
    let _ = know.ensure_points();
    let coef = know
        .pt_space
        .get()
        .expect("point space")
        .query(&know.reduce(&target_poly))
        .expect("3X is in the point span");
    let vals = know.pt_vals.get().expect("point values");
    let mut sum = RistrettoPoint::identity();
    for (c, v) in coef.iter().zip(vals) {
        sum += *c * *v;
    }
    assert_eq!(
        sum,
        eval_point(&target_poly, &atoms),
        "coefficients must reproduce the concrete point"
    );
}

#[test]
fn explain_reports_none_without_disturbing_knowledge() {
    let mut rng = SeededRng::new(0xD3_F3);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let n = scalar_atom(&mut atoms, "n", rng.scalar(), false);
    let u = Poly::atom(x).add(&Poly::atom(n));
    let mut know = know_with(&atoms, &[("u", scalar_dual(&atoms, u))]);

    assert!(!know.derivable(&scalar_sym(x)));
    let target = scalar_dual(&atoms, Poly::atom(x));
    assert!(
        know.explain(&target).is_none(),
        "an underivable target has no explanation"
    );
    assert!(
        !know.derivable(&scalar_sym(x)),
        "a failed explain must not leak knowledge"
    );
    assert!(!know.derivable(&scalar_sym(n)));
}

#[test]
fn point_knowledge_follows_group_combinations_only() {
    let mut rng = SeededRng::new(0xD3_F4);
    let mut atoms = Vec::new();
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let y = scalar_atom(&mut atoms, "y", rng.scalar(), false);
    let xg = Poly::atom(x);
    let yg = Poly::atom(y);
    let know = know_with(
        &atoms,
        &[
            ("X", point_dual(&atoms, xg.clone())),
            ("Y", point_dual(&atoms, yg.clone())),
        ],
    );
    assert!(
        know.derivable(&Sym::Point(xg.clone().add(&yg))),
        "X + Y is a group combination"
    );
    assert!(know.derivable(&Sym::Point(scaled(&xg, Scalar::from(5u64)))));
    assert!(
        !know.derivable(&Sym::Point(xg.mul(&yg))),
        "a monomial X*Y is not something the attacker can form"
    );
    assert!(
        !know.derivable(&scalar_sym(x)),
        "point knowledge does not reveal the scalar"
    );
}

#[test]
fn every_derivation_confirms_against_the_concrete_values() {
    let mut rng = SeededRng::new(0xD3_F5);
    let mut derivations = 0;
    for trial in 0..30 {
        let mut atoms = Vec::new();
        let mut ids = Vec::new();
        for i in 0..5 {
            ids.push(scalar_atom(
                &mut atoms,
                &format!("s{i}"),
                rng.scalar(),
                i % 3 == 0,
            ));
        }
        let random_form = |rng: &mut SeededRng, ids: &[usize]| {
            let mut p = Poly::default();
            for _ in 0..2 {
                let id = ids[rng.below(ids.len())];
                let c = if rng.below(2) == 0 {
                    Scalar::ONE
                } else {
                    rng.scalar()
                };
                p = p.add(&scaled(&Poly::atom(id), c));
            }
            p
        };

        let rows: Vec<Poly<Scalar>> = (0..4).map(|_| random_form(&mut rng, &ids)).collect();
        let mut know = Know::new(&atoms);
        for (i, p) in rows.iter().enumerate() {
            know.add(&format!("r{i}"), &scalar_dual(&atoms, p.clone()));
        }
        know.close();

        let mut targets = rows.clone();
        targets.extend((0..6).map(|_| random_form(&mut rng, &ids)));
        for target in targets {
            know.close();
            let dual = scalar_dual(&atoms, target);
            if know.derivable(&dual.sym) {
                derivations += 1;
                let (how, confirmed) = know
                    .explain(&dual)
                    .expect("a derivable target always explains");
                assert!(
                    confirmed,
                    "trial {trial}: the reported derivation failed its concrete check: {how}"
                );
            }
        }
    }
    assert!(
        derivations > 20,
        "the generator must produce derivations to confirm (got {derivations})"
    );
}

/// The product closure is bounded by a row cap (14 observed scalar rows) and a
/// product term budget, so a target that is only reachable as a product of two
/// observed values stays derivable in a long transcript with fourteen
/// observations.
///
/// Two observed masked products u = a*x and v = b*x, plus twelve unrelated
/// observations: `a*b*x^2` must be derivable.
#[test]
fn quadratic_derivations_survive_a_long_transcript() {
    let mut rng = SeededRng::new(0xD3_D10);
    let mut atoms = Vec::new();
    let a = scalar_atom(&mut atoms, "a", rng.scalar(), false);
    let b = scalar_atom(&mut atoms, "b", rng.scalar(), false);
    let x = scalar_atom(&mut atoms, "x", rng.scalar(), false);
    let fillers: Vec<(usize, usize)> = (0..12)
        .map(|_| {
            let f = scalar_atom(&mut atoms, "f", rng.scalar(), false);
            let g = scalar_atom(&mut atoms, "g", rng.scalar(), false);
            (f, g)
        })
        .collect();

    let u = Poly::atom(a).mul(&Poly::atom(x));
    let v = Poly::atom(b).mul(&Poly::atom(x));
    let target = u.clone().mul(&v);

    let mut know = Know::new(&atoms);
    know.add("u", &scalar_dual(&atoms, u));
    know.add("v", &scalar_dual(&atoms, v));
    for (i, (f, g)) in fillers.iter().enumerate() {
        let p = Poly::atom(*f).add(&Poly::atom(*g));
        know.add(&format!("f{i}"), &scalar_dual(&atoms, p));
    }
    know.close();

    assert!(
        know.derivable(&Sym::Scalar(target)),
        "a*b*x^2 is a product of two observed values"
    );
}

/// R8-B1/R8-B2: a point closure with many points and the full fourteen-row
/// product closure must cap its matrix dimensions before allocating, and mark
/// the knowledge truncated rather than building a dense point matrix.
#[test]
fn r8_b1_point_span_is_cell_capped_before_dense_allocation() {
    let mut rng = SeededRng::new(0xD3_D80);
    let mut atoms = Vec::new();
    let scalars: Vec<(usize, usize)> = (0..14)
        .map(|i| {
            (
                scalar_atom(&mut atoms, &format!("s{i}a"), rng.scalar(), false),
                scalar_atom(&mut atoms, &format!("s{i}b"), rng.scalar(), false),
            )
        })
        .collect();
    let points: Vec<usize> = (0..80)
        .map(|i| scalar_atom(&mut atoms, &format!("p{i}"), rng.scalar(), false))
        .collect();
    let hidden = scalar_atom(&mut atoms, "hidden", rng.scalar(), false);
    let mut know = Know::new_with_budget(&atoms, WorkBudget::unlimited());
    for (i, (a, b)) in scalars.iter().enumerate() {
        let p = Poly::atom(*a).add(&Poly::atom(*b));
        know.add(&format!("m{i}"), &scalar_dual(&atoms, p));
    }
    for (i, id) in points.iter().enumerate() {
        know.add(&format!("P{i}"), &point_dual(&atoms, Poly::atom(*id)));
    }
    know.close();
    assert!(
        !know.derivable(&Sym::Point(Poly::atom(hidden))),
        "the hidden point is not in the observed point span"
    );
    assert!(
        know.is_truncated(),
        "the point matrix cap must mark the closure truncated"
    );
    assert!(know.pt_truncated.get(), "the point closure itself was cut");
    let space = know.pt_space.get().expect("point space was built");
    assert!(
        space.echelon.rows.len().saturating_mul(space.monos.len()) <= MAX_KNOW_CELLS,
        "the point matrix must not exceed MAX_KNOW_CELLS"
    );
}

/// The hot core is generic over the group's field: over secp256k1's scalars it
/// finds the same combinations, certificates, quotients and derivations as over
/// Ristretto255's.
#[test]
fn the_core_runs_over_either_field() {
    fn check<F: Field>() {
        let (one, two) = (F::ONE, F::ONE + F::ONE);
        let (x, y) = (Poly::<F>::atom(0), Poly::atom(1));
        let basis = [x.clone(), y.clone(), x.mul(&y).add(&Poly::constant(two))];
        let space = Space::build(&basis, true);
        let target = x.add(&x).sub(&y);
        let coef = space.query(&target).expect("2x - y is in the span");
        let sum = basis
            .iter()
            .zip(&coef)
            .fold(Poly::default(), |acc, (b, c)| acc.add(&b.scale(c)));
        assert_eq!(sum, target);
        assert!(space.query(&x.mul(&x)).is_none(), "x^2 is not");

        let mut ech = Echelon::new(2, true);
        assert_eq!(ech.insert(vec![one, two], 0), None);
        let cert = ech.insert(vec![two, two + two], 1);
        assert_eq!(cert, Some(vec![-two, one]), "row 1 is twice row 0");

        let (sum, diff) = (x.add(&y), x.sub(&y));
        assert_eq!(sum.mul(&diff).exact_div(&diff, 8), Ok(Some(sum)));
        assert_eq!(F::ZERO.invert(), F::ZERO, "invert(0) == 0");

        let v = two + one;
        let atoms = [Atom::<F> {
            label: "x".into(),
            val: Value::Scalar(v.into()),
            deps: None,
            attacker: false,
            key: None,
            plain: Vec::new(),
        }];
        let mut know = Know::new(&atoms);
        know.add(
            "X",
            &Dual {
                sym: Sym::Point(x.clone()),
                val: Value::Point((F::generator() * v).into()),
            },
        );
        know.add(
            "m",
            &Dual {
                sym: Sym::Scalar(x.add(&Poly::constant(one))),
                val: Value::Scalar((v + one).into()),
            },
        );
        know.close();
        assert!(know.derivable(&Sym::Scalar(x.clone())), "x = m - 1");
        assert!(know.derivable(&Sym::Point(x.add(&Poly::constant(one)))));
        let target = Dual {
            sym: Sym::Point(x.add(&x)),
            val: Value::Point((F::generator() * (v + v)).into()),
        };
        assert!(matches!(know.explain(&target), Some((_, true))));
    }
    check::<Scalar>();
    check::<k256::Scalar>();
}

// ---------------------------------------------------------------------------
// GF(2): the echelon form and the polynomial algebra over coefficients that are
// not a group's scalar field. These tests are the regression gate for the
// `Coeff`/`Field` split (WS15 M15.1): if `Poly`, `Echelon` or `Space` regrow a
// dependency on a group — a generator, a point, a curve order — they stop
// instantiating here and the crate fails to compile.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct F2(bool);

// In GF(2) addition really is XOR and multiplication really is AND, which is
// exactly the shape `suspicious_arithmetic_impl` flags in these bodies.

#[allow(clippy::suspicious_arithmetic_impl)]
impl std::ops::Add for F2 {
    type Output = F2;

    fn add(self, o: F2) -> F2 {
        F2(self.0 ^ o.0)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl std::ops::Sub for F2 {
    type Output = F2;

    fn sub(self, o: F2) -> F2 {
        F2(self.0 ^ o.0)
    }
}

#[allow(clippy::suspicious_arithmetic_impl)]
impl std::ops::Mul for F2 {
    type Output = F2;

    fn mul(self, o: F2) -> F2 {
        F2(self.0 & o.0)
    }
}

impl std::ops::Neg for F2 {
    type Output = F2;

    fn neg(self) -> F2 {
        self
    }
}

impl std::ops::AddAssign for F2 {
    fn add_assign(&mut self, o: F2) {
        *self = *self + o;
    }
}

impl std::ops::SubAssign for F2 {
    fn sub_assign(&mut self, o: F2) {
        *self = *self - o;
    }
}

impl std::ops::MulAssign for F2 {
    fn mul_assign(&mut self, o: F2) {
        *self = *self * o;
    }
}

impl From<u64> for F2 {
    fn from(x: u64) -> F2 {
        F2(x & 1 == 1)
    }
}

impl std::iter::Sum for F2 {
    fn sum<I: Iterator<Item = F2>>(it: I) -> F2 {
        it.fold(F2::ZERO, |a, b| a + b)
    }
}

impl Coeff for F2 {
    const ZERO: F2 = F2(false);
    const ONE: F2 = F2(true);

    fn invert(&self) -> F2 {
        *self
    }
}

#[test]
fn f2_echelon_solves_a_linear_system() {
    let (o, z) = (F2::ONE, F2::ZERO);
    let mut e: Echelon<F2> = Echelon::new(3, true);
    // Rows over three atoms: a + b, b + c, a + c. The third is their sum, so
    // the echelon reports it as dependent and returns the combination.
    assert_eq!(e.insert(vec![o, o, z], 0), None);
    assert_eq!(e.insert(vec![z, o, o], 1), None);
    // The tracked vector is a null-space certificate over all three rows, and
    // in characteristic two the new row's own coefficient has the same sign as
    // the others: (a + b) + (b + c) + (a + c) = 0.
    let combo = e
        .insert(vec![o, z, o], 2)
        .expect("a + c = (a + b) + (b + c)");
    assert_eq!(combo, vec![o, o, o]);
    // `a` alone is not in the span: every row has even weight.
    assert_eq!(e.solve(vec![o, z, z]), None);
    assert_eq!(e.solve(vec![o, z, o]), Some(vec![o, o, z]));
}

#[test]
fn f2_poly_is_a_ring_with_no_group_attached() {
    let one: Poly<F2> = Poly::constant(F2::ONE);
    let (x, y) = (Poly::<F2>::atom(0), Poly::<F2>::atom(1));
    // Characteristic two: x + x = 0, so negation is the identity.
    assert_eq!(x.add(&x), Poly::default());
    assert_eq!(x.neg(), x);
    assert_eq!(x.sub(&y), x.add(&y));
    // (x + 1)(y + 1) = xy + x + y + 1, and dividing it back is exact.
    let product = x.add(&one).mul(&y.add(&one));
    assert_eq!(product.degree(), 2);
    assert_eq!(
        product.exact_div(&x.add(&one), 16),
        Ok(Some(y.add(&one))),
        "exact division needs only the coefficient field"
    );
    assert_eq!(product.exact_div(&x.add(&y), 16), Ok(None));
}

#[test]
fn f2_space_queries_the_span_of_polynomials() {
    let (x, y) = (Poly::<F2>::atom(0), Poly::<F2>::atom(1));
    let rows = [x.clone(), y.clone(), x.mul(&y)];
    let space: Space<F2> = Space::build(&rows, true);
    assert!(space.query(&x.add(&y)).is_some(), "x + y spans");
    assert!(space.query(&x.mul(&y)).is_some(), "xy is a row");
    assert!(
        space.query(&x.add(&Poly::constant(F2::ONE))).is_none(),
        "the constant 1 is outside the span"
    );
}
