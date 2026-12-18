use curve25519_dalek::scalar::Scalar;

use super::Verdict;
use super::algebra::{Poly, StepsCut};
use super::budget::MAX_QUOTIENT_STEPS;
use super::tests::{is_attack, is_holds, run_src, verdict};

fn poly(terms: &[(&[(usize, u32)], u64)]) -> Poly<Scalar> {
    let mut p = Poly::default();
    for (m, c) in terms {
        let mut t = Poly::constant(Scalar::from(*c));
        for (a, e) in *m {
            (0..*e).for_each(|_| t = t.mul(&Poly::atom(*a)));
        }
        p = p.add(&t);
    }
    p
}

/// Exact division recovers the quotient whenever there is one, in any atom
/// order, and refuses a divisor that leaves a remainder.
#[test]
fn exact_division() {
    let div = |a: &Poly<Scalar>, b: &Poly<Scalar>| a.exact_div(b, MAX_QUOTIENT_STEPS).unwrap();
    // (x0 + 2*x1*x2 + 3) * (x2^2 + x0*x1) for both atom orders of the factors.
    let f = poly(&[(&[(0, 1)], 1), (&[(1, 1), (2, 1)], 2), (&[], 3)]);
    let g = poly(&[(&[(2, 2)], 1), (&[(0, 1), (1, 1)], 1)]);
    assert_eq!(div(&f.mul(&g), &g), Some(f.clone()));
    assert_eq!(div(&f.mul(&g), &f), Some(g.clone()));
    let x = Poly::atom(0);
    assert_eq!(div(&x.mul(&x).mul(&x), &x.mul(&x)), Some(x.clone()));
    assert_eq!(div(&f.mul(&g).add(&x), &g), None);
    assert_eq!(div(&x, &Poly::atom(1)), None);
    // (x + 1)^2 / (x + 1) takes exactly two reductions; two steps suffice.
    let x1 = x.add(&Poly::constant(Scalar::ONE));
    assert_eq!(x1.mul(&x1).exact_div(&x1, 2), Ok(Some(x1.clone())));
    assert_eq!(x1.mul(&x1).exact_div(&x1, 1), Err(StepsCut));
    // x^2 + 1 = x * x + 1: one step leaves 1, which x cannot divide, so the
    // division is settled as inexact even with no steps left.
    let sq1 = x.mul(&x).add(&Poly::constant(Scalar::ONE));
    assert_eq!(sq1.exact_div(&x, 1), Ok(None));
}

fn secrecy(rows: &str, target: &str) -> Verdict {
    let src = format!(
        "protocol Q {{ group G = Ristretto255;
          role A {{ secret x = random(Scalar); secret y = random(Scalar); secret z = random(Scalar); }}
          role B {{}}
          step s {{ A {{ {rows} }} reveal A -> B: r1, r2; }}
          goal secrecy A.{target}; }}"
    );
    verdict(&run_src(&src), "secrecy").clone()
}

/// Revealing `x*x` and `x*x*x` gives `x = r2 / r1`; a quotient of a row by a
/// product row gives the cofactor.
#[test]
fn quotients_of_observed_rows_are_derived() {
    for (rows, target) in [
        ("let r1 = x * x; let r2 = x * x * x;", "x"),
        ("let r1 = x * y + z; let r2 = (x * y + z) * (y + 3);", "y"),
        ("let r1 = x * x * y; let r2 = x * x * y * z;", "z"),
    ] {
        let v = secrecy(rows, target);
        assert!(
            matches!(&v, Verdict::Attack { summary, .. } if summary.contains("(r2)/(r1)")),
            "{rows}: {v:?}"
        );
    }
}

/// No quotient exists: the goal stays undecided rather than becoming HOLDS or
/// an unconfirmed ATTACK.
#[test]
fn rows_without_a_quotient_are_not_decided() {
    for rows in [
        "let r1 = x * x; let r2 = x * x * x + y;",
        "let r1 = x * y; let r2 = x * z;",
    ] {
        let v = secrecy(rows, "x");
        assert!(!is_attack(&v) && !is_holds(&v), "{rows}: {v:?}");
    }
}
