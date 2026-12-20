//! `hash.free/1`: an acceptance condition that hashes a delivered value.
//!
//! A free hash has no equations, so `H(a..)` with a delivered argument is one
//! of two things. Either its arguments equal those of another hash of the run,
//! and it *is* that hash; or they equal none of them, and it is a fresh
//! random-oracle answer independent of every other value. Taking each hash of
//! a delivered value in turn and letting it equal any earlier one or any hash
//! of the run, or be fresh, enumerates every partition of them, so solving the
//! acceptance condition once per case covers every delivery. A case that
//! equates two hashes adds the equality of their arguments to the condition;
//! a fresh answer joins the attacker's span (it can query the oracle) for every
//! delivery except the ones it is a hash of.

use std::collections::{BTreeSet, HashMap};

use super::algebra::{Atom, Poly, Sym, poly_has, strip_gen0};
use super::budget::MAX_FREE_HASH_CASES;
use super::know::is_inv_atom;
use crate::group::Field;

/// A fresh oracle answer standing for one hash of a delivered value.
#[derive(Clone)]
pub(super) struct FreshHash<F: Field> {
    pub(super) atom: usize,
    pub(super) label: String,
    /// The hash's scalar and point arguments, stripped of the anchor generator.
    pub(super) args: Vec<Poly<F>>,
}

/// One way the hashes of delivered values can resolve.
#[derive(Clone)]
pub(super) struct FreeHashCase<F: Field> {
    /// Each hash of a delivered value, mapped to the atom it equals.
    pub(super) map: HashMap<usize, Poly<F>>,
    /// Polynomials that must vanish for the equalities this case assumes.
    pub(super) eqs: Vec<Poly<F>>,
    pub(super) fresh: Vec<FreshHash<F>>,
}

/// Why the split could not be made; `true` marks a budget cut.
pub(super) type Refusal = (String, bool);

/// Split over every resolution of the hashes of delivered values that occur in
/// `polys`. Atoms outside the free theory (an inverse, a hash of a hash of a
/// delivered value, a hash of delivered bytes) are left in place for the
/// caller's checks to refuse. Fresh answers take ids from `fresh_base` up.
pub(super) fn free_hash_cases<'p, F: Field>(
    atoms: &[Atom<F>],
    markers: &BTreeSet<usize>,
    marker_deps: &BTreeSet<usize>,
    polys: impl IntoIterator<Item = &'p Poly<F>>,
    gen0: Option<usize>,
    fresh_base: usize,
) -> Result<Vec<FreeHashCase<F>>, Refusal> {
    let handled: Vec<(usize, Vec<Poly<F>>)> = polys
        .into_iter()
        .flat_map(|p| p.0.keys().flat_map(|m| m.0.iter().map(|(a, _)| *a)))
        .filter(|a| marker_deps.contains(a))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|a| Some((a, free_args(&atoms[a], marker_deps, gen0)?)))
        .collect();
    // A hash of a delivered value this split does not handle could still take
    // the arguments of one it does, a case it would not enumerate.
    for (h, _) in &handled {
        let unhandled_twin = marker_deps
            .iter()
            .any(|j| handled.iter().all(|(k, _)| k != j) && shape(&atoms[*j]) == shape(&atoms[*h]));
        if unhandled_twin {
            return Err((
                "a hash of a delivered value could equal one the search cannot rewrite".into(),
                false,
            ));
        }
    }
    let mut cases = vec![FreeHashCase {
        map: HashMap::new(),
        eqs: Vec::new(),
        fresh: Vec::new(),
    }];
    for (i, (h, args)) in handled.iter().enumerate() {
        let sh = shape(&atoms[*h]);
        // Hashes of the run it may equal, whatever the case.
        let mut fixed: Vec<(usize, Vec<Poly<F>>)> = Vec::new();
        for (c, atom) in atoms.iter().enumerate() {
            if marker_deps.contains(&c) || shape(atom) != sh {
                continue;
            }
            if let Some(eqs) = collision(&atoms[*h], atom, markers, gen0)? {
                fixed.push((c, eqs));
            }
        }
        // Earlier hashes of delivered values it may equal.
        let mut earlier: Vec<(usize, Vec<Poly<F>>)> = Vec::new();
        for (j, _) in handled.iter().take(i) {
            if shape(&atoms[*j]) != sh {
                continue;
            }
            if let Some(eqs) = collision(&atoms[*h], &atoms[*j], markers, gen0)? {
                earlier.push((*j, eqs));
            }
        }
        let width = fixed.len() + earlier.len() + 1;
        if cases.len().saturating_mul(width) > MAX_FREE_HASH_CASES {
            return Err((
                "the hashes of delivered values have too many possible collisions".into(),
                true,
            ));
        }
        let fresh = FreshHash {
            atom: fresh_base + i,
            label: format!("{}'", atoms[*h].label),
            args: args.clone(),
        };
        let mut next = Vec::with_capacity(cases.len() * width);
        for case in &cases {
            let equal = |to: Poly<F>, eqs: &[Poly<F>]| {
                let mut c = case.clone();
                c.map.insert(*h, to);
                c.eqs.extend(eqs.iter().cloned());
                c
            };
            next.extend(fixed.iter().map(|(c, eqs)| equal(Poly::atom(*c), eqs)));
            next.extend(
                earlier
                    .iter()
                    .map(|(j, eqs)| equal(case.map[j].clone(), eqs)),
            );
            let mut c = equal(Poly::atom(fresh.atom), &[]);
            c.fresh.push(fresh.clone());
            next.push(c);
        }
        cases = next;
    }
    Ok(cases)
}

/// `(to_scalar, tag, arity)` of a hash atom; `None` for other atoms and inverses.
fn shape<F: Field>(a: &Atom<F>) -> Option<(bool, &str, usize)> {
    match &a.key {
        Some((s, tag, args)) if !is_inv_atom(a) => Some((*s, tag.as_str(), args.len())),
        _ => None,
    }
}

/// A scalar hash's scalar and point arguments (points stripped of the anchor
/// generator), when every argument is a scalar or a point over that generator,
/// a string, or bytes no delivered value reaches, and none is itself a function
/// of a delivered value.
fn free_args<F: Field>(
    a: &Atom<F>,
    marker_deps: &BTreeSet<usize>,
    gen0: Option<usize>,
) -> Option<Vec<Poly<F>>> {
    let Some((true, _, args)) = &a.key else {
        return None;
    };
    if is_inv_atom(a) {
        return None;
    }
    let mut out = Vec::new();
    for s in args {
        match s {
            Sym::Scalar(p) if !poly_has(p, marker_deps) => out.push(p.clone()),
            Sym::Point(p) if !poly_has(p, marker_deps) => out.push(strip_gen0(p, gen0)?),
            Sym::Bytes(id) if !marker_deps.contains(id) => {}
            Sym::Cat(p) if !super::bytes::atoms_of(p).any(|id| marker_deps.contains(&id)) => {}
            Sym::Str(_) | Sym::Counter(_) => {}
            _ => return None,
        }
    }
    Some(out)
}

/// The equalities under which hash atoms `h` and `c`, of one shape, take equal
/// arguments: `Ok(None)` when they never do, `Err` when that cannot be decided.
/// The encoding is type-tagged and length-prefixed, so arguments of different
/// types never collide.
fn collision<F: Field>(
    h: &Atom<F>,
    c: &Atom<F>,
    markers: &BTreeSet<usize>,
    gen0: Option<usize>,
) -> Result<Option<Vec<Poly<F>>>, Refusal> {
    let (Some((_, _, ha)), Some((_, _, ca))) = (&h.key, &c.key) else {
        return Ok(None);
    };
    let undecided = || {
        (
            "a hash of a delivered value has an argument whose equality cannot be decided".into(),
            false,
        )
    };
    let mut eqs = Vec::new();
    for (x, y) in ha.iter().zip(ca) {
        let diff = match (x, y) {
            (Sym::Scalar(p), Sym::Scalar(q)) => p.sub(q),
            (Sym::Point(p), Sym::Point(q)) => {
                let (Some(p), Some(q)) = (strip_gen0(p, gen0), strip_gen0(q, gen0)) else {
                    return Err(undecided());
                };
                p.sub(&q)
            }
            (Sym::Str(s), Sym::Str(t)) if s == t => continue,
            (Sym::Str(_), Sym::Str(_)) => return Ok(None),
            (Sym::Counter(a), Sym::Counter(b)) if a == b => continue,
            (Sym::Bytes(i), Sym::Bytes(j)) if i == j => continue,
            (Sym::Cat(p), Sym::Cat(q)) if p == q => continue,
            (Sym::Bytes(_) | Sym::Cat(_), Sym::Bytes(_) | Sym::Cat(_)) | (Sym::Bool, Sym::Bool) => {
                return Err(undecided());
            }
            _ => return Ok(None),
        };
        // Distinct values of the run are distinct polynomials; only a
        // difference that involves a delivered value can vanish.
        if diff != Poly::default() {
            if !poly_has(&diff, markers) {
                return Ok(None);
            }
            eqs.push(diff);
        }
    }
    Ok(Some(eqs))
}
