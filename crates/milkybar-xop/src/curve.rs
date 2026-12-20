//! Curve ops at 256 bits over a public descriptor `[p, a, b]` (short Weierstrass
//! `y^2 = x^3 + ax + b`, projective `[X, Y, Z]`) or `[p, a, d]` (twisted Edwards
//! `ax^2 + y^2 = 1 + dx^2y^2`, extended `[X, Y, Z, T]`). Constant time in the
//! coordinates: every formula, check and selection runs on all inputs, and only
//! the descriptor's modulus steers control flow (`README.md`, sections 3 to 5).

use super::field::{Field, Limbs, Mont, eq, mask, select};
use super::{
    EC_ADD, EC_DBL, EC_EQ, EC_MSM, EC_MSM_VT, EC_NEG, EC_ON_CURVE, EC_SMUL, EC_SMUL_VT,
    EC_TO_AFFINE,
};
use crate::u256::U256;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shape {
    Weierstrass,
    Edwards,
}

impl Shape {
    /// Coordinates per point.
    pub fn coords(self) -> usize {
        match self {
            Shape::Weierstrass => 3,
            Shape::Edwards => 4,
        }
    }
}

type Point = [Limbs; 4];

fn pick(mask: u64, a: Point, b: Point) -> Point {
    std::array::from_fn(|i| select(mask, a[i], b[i]))
}

/// Width-5 NAF of `k`, least significant digit first: odd digits in
/// `-15..=15` or zero. Variable time in `k`.
fn wnaf(k: Limbs) -> [i8; 257] {
    let mut d = [k[0], k[1], k[2], k[3], 0];
    let mut out = [0i8; 257];
    for digit in out.iter_mut() {
        if d[0] & 1 == 1 {
            let z = (d[0] & 31) as i8;
            *digit = if z >= 16 { z - 32 } else { z };
            // d -= digit: a borrow or a carry, propagated up the limbs.
            let (mut v, neg) = (u64::from(digit.unsigned_abs()), *digit < 0);
            for limb in d.iter_mut() {
                let (r, over) = if neg {
                    limb.overflowing_add(v)
                } else {
                    limb.overflowing_sub(v)
                };
                (*limb, v) = (r, u64::from(over));
            }
        }
        for i in 0..5 {
            d[i] = (d[i] >> 1) | d.get(i + 1).map_or(0, |n| n << 63);
        }
    }
    out
}

/// The descriptor's constants and arithmetic in Montgomery form.
struct Curve<'a> {
    m: Mont<'a>,
    shape: Shape,
    a: Limbs,
    b: Limbs,
    one: Limbs,
}

impl Curve<'_> {
    fn f(&self) -> &Field {
        self.m.field()
    }
    fn mul(&self, x: Limbs, y: Limbs) -> Limbs {
        self.m.mul(x, y)
    }
    fn add(&self, x: Limbs, y: Limbs) -> Limbs {
        self.f().add(x, y)
    }
    fn sub(&self, x: Limbs, y: Limbs) -> Limbs {
        self.f().sub(x, y)
    }
    fn zero_mask(&self, x: Limbs) -> u64 {
        eq(x, [0; 4])
    }

    /// Renes-Costello-Batina 2016 algorithm 1 (Weierstrass, any `a`), or
    /// `add-2008-hwcd` with general `a` (Edwards).
    fn add_points(&self, p: Point, q: Point) -> Point {
        let (m, a, s) = (|x, y| self.mul(x, y), self.a, |x, y| self.add(x, y));
        let d = |x, y| self.sub(x, y);
        match self.shape {
            Shape::Weierstrass => {
                let [x1, y1, z1, _] = p;
                let [x2, y2, z2, _] = q;
                let b3 = s(s(self.b, self.b), self.b);
                let mut t0 = m(x1, x2);
                let mut t1 = m(y1, y2);
                let mut t2 = m(z1, z2);
                let mut t3 = m(s(x1, y1), s(x2, y2));
                let mut t4 = s(t0, t1);
                t3 = d(t3, t4);
                t4 = m(s(x1, z1), s(x2, z2));
                let mut t5 = s(t0, t2);
                t4 = d(t4, t5);
                t5 = m(s(y1, z1), s(y2, z2));
                let mut x3 = s(t1, t2);
                t5 = d(t5, x3);
                let mut z3 = m(a, t4);
                x3 = m(b3, t2);
                z3 = s(x3, z3);
                x3 = d(t1, z3);
                z3 = s(t1, z3);
                let mut y3 = m(x3, z3);
                t1 = s(s(t0, t0), t0);
                t2 = m(a, t2);
                t4 = m(b3, t4);
                t1 = s(t1, t2);
                t2 = m(a, d(t0, t2));
                t4 = s(t4, t2);
                t0 = m(t1, t4);
                y3 = s(y3, t0);
                t0 = m(t5, t4);
                x3 = d(m(t3, x3), t0);
                t0 = m(t3, t1);
                z3 = s(m(t5, z3), t0);
                [x3, y3, z3, [0; 4]]
            }
            Shape::Edwards => {
                let [x1, y1, z1, t1] = p;
                let [x2, y2, z2, t2] = q;
                let aa = m(x1, x2);
                let bb = m(y1, y2);
                let cc = m(m(t1, self.b), t2);
                let dd = m(z1, z2);
                let e = d(d(m(s(x1, y1), s(x2, y2)), aa), bb);
                let (f, g, h) = (d(dd, cc), s(dd, cc), d(bb, m(a, aa)));
                [m(e, f), m(g, h), m(f, g), m(e, h)]
            }
        }
    }

    /// Renes-Costello-Batina 2016 algorithm 3 (Weierstrass, any `a`), or
    /// `dbl-2008-hwcd` with general `a` (Edwards).
    fn dbl_point(&self, p: Point) -> Point {
        let (m, a, s) = (|x, y| self.mul(x, y), self.a, |x, y| self.add(x, y));
        let d = |x, y| self.sub(x, y);
        match self.shape {
            Shape::Weierstrass => {
                let [x, y, z, _] = p;
                let b3 = s(s(self.b, self.b), self.b);
                let mut t0 = m(x, x);
                let t1 = m(y, y);
                let mut t2 = m(z, z);
                let mut t3 = m(x, y);
                t3 = s(t3, t3);
                let mut z3 = m(x, z);
                z3 = s(z3, z3);
                let mut x3 = m(a, z3);
                let mut y3 = m(b3, t2);
                y3 = s(x3, y3);
                x3 = d(t1, y3);
                y3 = s(t1, y3);
                y3 = m(x3, y3);
                x3 = m(t3, x3);
                z3 = m(b3, z3);
                t2 = m(a, t2);
                t3 = m(a, d(t0, t2));
                t3 = s(t3, z3);
                z3 = s(t0, t0);
                t0 = s(s(z3, t0), t2);
                t0 = m(t0, t3);
                y3 = s(y3, t0);
                t2 = m(y, z);
                t2 = s(t2, t2);
                t0 = m(t2, t3);
                x3 = d(x3, t0);
                z3 = m(t2, t1);
                z3 = s(z3, z3);
                z3 = s(z3, z3);
                [x3, y3, z3, [0; 4]]
            }
            Shape::Edwards => {
                let [x, y, z, _] = p;
                let aa = m(x, x);
                let bb = m(y, y);
                let zz = m(z, z);
                let cc = s(zz, zz);
                let dd = m(a, aa);
                let e = d(d(m(s(x, y), s(x, y)), aa), bb);
                let g = s(dd, bb);
                let (f, h) = (d(g, cc), d(dd, bb));
                [m(e, f), m(g, h), m(f, g), m(e, h)]
            }
        }
    }

    /// The identity in Montgomery form.
    fn identity(&self) -> Point {
        let (zero, one) = ([0; 4], self.one);
        match self.shape {
            Shape::Weierstrass => [zero, one, zero, zero],
            Shape::Edwards => [zero, one, one, zero],
        }
    }

    fn neg(&self, p: Point) -> Point {
        let f = self.f();
        match self.shape {
            Shape::Weierstrass => [p[0], f.neg(p[1]), p[2], p[3]],
            Shape::Edwards => [f.neg(p[0]), p[1], p[2], f.neg(p[3])],
        }
    }

    /// `p + q` for every pair of points on a valid curve. The Edwards formula
    /// is complete. Weierstrass algorithm 1 fails only when `p - q` has order
    /// 2 (an even-order curve), and then gives `(0 : 0 : 0)`; the chord sum
    /// (`add-1998-cmo-2`) replaces it, with an identity operand selected by
    /// mask. There `p != q`, so for `p = -q` the chord gives `(0 : -u^3 Z1 Z2 : 0)`,
    /// the identity.
    fn sum(&self, p: Point, q: Point) -> Point {
        let r = self.add_points(p, q);
        if self.shape == Shape::Edwards {
            return r;
        }
        let (m, z) = (|x, y| self.mul(x, y), |x| self.zero_mask(x));
        let (d, s) = (|x, y| self.sub(x, y), |x, y| self.add(x, y));
        let [x1, y1, z1, _] = p;
        let [x2, y2, z2, _] = q;
        let (y1z2, x1z2, zz) = (m(y1, z2), m(x1, z2), m(z1, z2));
        let (u, v) = (d(m(y2, z1), y1z2), d(m(x2, z1), x1z2));
        let vv = m(v, v);
        let (vvv, r2) = (m(v, vv), m(vv, x1z2));
        let a = d(d(m(m(u, u), zz), vvv), s(r2, r2));
        let chord = [m(v, a), d(m(u, d(r2, a)), m(vvv, y1z2)), m(vvv, zz), [0; 4]];
        let fallback = pick(z(z1), q, pick(z(z2), p, chord));
        pick(z(r[0]) & z(r[1]) & z(r[2]), fallback, r)
    }

    /// `sum k_i p_i` in constant time (Straus): a 4-bit fixed window over all
    /// 256 bits of every `k_i`, sharing the doublings, each multiple chosen by
    /// a masked scan of its term's 16. One term is `EC_SMUL`.
    fn msm(&self, ks: &[Limbs], ps: &[Point]) -> Point {
        let tables: Vec<[Point; 16]> = ps
            .iter()
            .map(|&p| {
                let mut t = [self.identity(); 16];
                for i in 1..16 {
                    t[i] = self.sum(t[i - 1], p);
                }
                t
            })
            .collect();
        let mut acc = self.identity();
        for w in (0..64).rev() {
            for _ in 0..4 {
                acc = self.dbl_point(acc);
            }
            for (k, table) in ks.iter().zip(&tables) {
                let digit = (k[w / 16] >> (4 * (w % 16))) & 15;
                // `i ^ digit` is below 16, so `- 1` borrows into bit 63 iff it is 0.
                let t = (0..16).fold([[0; 4]; 4], |t, i| {
                    pick(
                        mask((i ^ digit).wrapping_sub(1) >> 63),
                        table[i as usize],
                        t,
                    )
                });
                acc = self.sum(acc, t);
            }
        }
        acc
    }

    /// `sum k_i p_i` in variable time, for public `k_i` (Straus): width-5 NAF
    /// over each term's odd multiples `p, 3p, ..., 15p`, sharing the doublings
    /// and skipping zero digits. One term is `EC_SMUL_VT`.
    fn msm_vt(&self, ks: &[Limbs], ps: &[Point]) -> Point {
        let odd: Vec<[Point; 8]> = ps
            .iter()
            .map(|&p| {
                let p2 = self.dbl_point(p);
                let mut odd = [p; 8];
                for i in 1..8 {
                    odd[i] = self.sum(odd[i - 1], p2);
                }
                odd
            })
            .collect();
        let nafs: Vec<[i8; 257]> = ks.iter().map(|&k| wnaf(k)).collect();
        let mut acc: Option<Point> = None;
        for i in (0..257).rev() {
            acc = acc.map(|a| self.dbl_point(a));
            for (naf, odd) in nafs.iter().zip(&odd) {
                let digit = naf[i];
                if digit != 0 {
                    let e = odd[usize::from(digit.unsigned_abs() / 2)];
                    let e = if digit < 0 { self.neg(e) } else { e };
                    acc = Some(acc.map_or(e, |a| self.sum(a, e)));
                }
            }
        }
        acc.unwrap_or_else(|| self.identity())
    }

    /// All ones when the descriptor describes a curve the group ops accept:
    /// Weierstrass `4a^3 + 27b^2 != 0`; Edwards `a != 0`, `d != 0`, `a != d`,
    /// `a` a square and `d` a non-square (Euler's criterion).
    fn valid(&self) -> u64 {
        let (a, b) = (self.a, self.b);
        match self.shape {
            Shape::Weierstrass => {
                let four = self.m.to([4, 0, 0, 0]);
                let t27 = self.m.to([27, 0, 0, 0]);
                let disc = self.add(
                    self.mul(four, self.mul(self.mul(a, a), a)),
                    self.mul(t27, self.mul(b, b)),
                );
                !self.zero_mask(disc)
            }
            Shape::Edwards => {
                // `(p - 1) / 2` is `p >> 1` for an odd `p`.
                let half = U256(self.f().modulus()).shift_right(1).0;
                let one = self.m.to([1, 0, 0, 0]);
                let minus_one = self.f().neg(one);
                !self.zero_mask(a)
                    & !self.zero_mask(b)
                    & !eq(a, b)
                    & eq(self.m.pow(a, half), one)
                    & eq(self.m.pow(b, half), minus_one)
            }
        }
    }

    /// All ones when `p` is on the curve: Weierstrass `Y^2 Z = X^3 + aXZ^2 + bZ^3`
    /// and not all zero; Edwards `Z != 0`, `XY = ZT` and
    /// `(aX^2 + Y^2) Z^2 = Z^4 + dX^2Y^2`.
    fn on_curve(&self, p: Point) -> u64 {
        let m = |x, y| self.mul(x, y);
        let [x, y, z, t] = p;
        match self.shape {
            Shape::Weierstrass => {
                let zz = m(z, z);
                let rhs = self.add(
                    self.add(m(m(x, x), x), m(m(self.a, x), zz)),
                    m(self.b, m(zz, z)),
                );
                let zero = self.zero_mask(x) & self.zero_mask(y) & self.zero_mask(z);
                eq(m(m(y, y), z), rhs) & !zero
            }
            Shape::Edwards => {
                let (xx, yy, zz) = (m(x, x), m(y, y), m(z, z));
                let lhs = m(self.add(m(self.a, xx), yy), zz);
                let rhs = self.add(m(zz, zz), m(self.b, m(xx, yy)));
                !self.zero_mask(z) & eq(m(x, y), m(z, t)) & eq(lhs, rhs)
            }
        }
    }

    /// `p == q` as group elements, by cross-multiplying with the `Z`s.
    fn equal(&self, p: Point, q: Point) -> u64 {
        let m = |x, y| self.mul(x, y);
        eq(m(p[0], q[2]), m(q[0], p[2])) & eq(m(p[1], q[2]), m(q[1], p[2]))
    }

    /// `Z = 1` (and `T = XY`): the Weierstrass identity stays `(0, 1, 0)`. The
    /// mask is all ones unless `Z` is a non-zero non-unit (only for composite `p`).
    fn to_affine(&self, p: Point) -> (Point, u64) {
        let [x, y, z, _] = p;
        let one = self.one;
        let (zi, unit) = self.m.inv(z);
        let (ax, ay) = (self.mul(x, zi), self.mul(y, zi));
        match self.shape {
            Shape::Weierstrass => {
                let id = self.zero_mask(z);
                let pick = |a, b| select(id, a, b);
                (
                    [pick([0; 4], ax), pick(one, ay), pick([0; 4], one), [0; 4]],
                    unit | id,
                )
            }
            Shape::Edwards => ([ax, ay, one, self.mul(ax, ay)], unit),
        }
    }
}

/// Runs a curve op on its input words (each point's coordinates, then the
/// descriptor `[p, a, b|d]`). Returns the output coordinates and the status;
/// any invalid operand gives zeros and `false`. `EC_EQ` and `EC_ON_CURVE`
/// have no output; their answer is the status.
///
/// The descriptor's constants go into Montgomery form, the coordinates do not:
/// a raw coordinate `x` is the Montgomery form of `x R^-1`, and every formula
/// and check is homogeneous in the coordinates, so the equalities hold as they
/// are and a degree-4 formula's raw output is `R^-3` times the true one, which
/// one multiplication by `R^4` restores.
pub fn run(op: u8, shape: Shape, words: &[U256]) -> ([U256; 4], bool) {
    let (coords, desc) = words.split_at(words.len() - 3);
    let n = shape.coords();
    // Scalars come first, one per term, and may be any 256-bit value.
    let terms = match op {
        EC_SMUL | EC_SMUL_VT => 1,
        EC_MSM | EC_MSM_VT => coords.len() / (1 + n),
        _ => 0,
    };
    let (scalars, coords) = coords.split_at(terms);
    let Some(f) = Field::new(desc[0]) else {
        return ([U256::ZERO; 4], false);
    };
    if coords.is_empty() {
        // An `EC_MSM*` with an out-of-range term count.
        return ([U256::ZERO; 4], false);
    }
    let ok = coords
        .iter()
        .chain(&desc[1..])
        .fold(u64::MAX, |ok, w| ok & f.canonical(w.0));
    let point = |i: usize| -> Point {
        std::array::from_fn(|j| if j < n { coords[i * n + j].0 } else { [0; 4] })
    };
    let p = point(0);
    let done = |out: Point, ok: u64| (out.map(|x| U256(x.map(|l| l & ok))), ok & 1 == 1);
    if op == EC_NEG {
        // Negation needs no multiplication, so no Montgomery constants.
        let neg = |x| f.neg(x);
        return done(
            match shape {
                Shape::Weierstrass => [p[0], neg(p[1]), p[2], p[3]],
                Shape::Edwards => [neg(p[0]), p[1], p[2], neg(p[3])],
            },
            ok,
        );
    }
    let mont = Mont::new(&f);
    let c = Curve {
        a: mont.to(desc[1].0),
        b: mont.to(desc[2].0),
        one: mont.to([1, 0, 0, 0]),
        m: mont,
        shape,
    };
    let r4 = || {
        let r2 = c.m.r2();
        c.m.mul(c.m.mul(r2, r2), r2)
    };
    match op {
        EC_ADD | EC_DBL => {
            let raw = if op == EC_ADD {
                c.add_points(p, point(1))
            } else {
                c.dbl_point(p)
            };
            let r4 = r4();
            done(raw.map(|x| c.mul(x, r4)), ok)
        }
        EC_EQ => {
            let q = point(1);
            done(
                [[0; 4]; 4],
                ok & c.valid() & c.on_curve(p) & c.on_curve(q) & c.equal(p, q),
            )
        }
        EC_ON_CURVE => done([[0; 4]; 4], ok & c.valid() & c.on_curve(p)),
        EC_TO_AFFINE => {
            // The inversion needs true values: into Montgomery form and back.
            let p = p.map(|x| c.m.to(x));
            let (r, unit) = c.to_affine(p);
            done(
                r.map(|x| c.m.from(x)),
                ok & c.valid() & c.on_curve(p) & unit,
            )
        }
        EC_SMUL | EC_SMUL_VT | EC_MSM | EC_MSM_VT => {
            // Into Montgomery form, multiply, then normalise as EC_TO_AFFINE.
            let ps: Vec<Point> = (0..terms).map(|i| point(i).map(|x| c.m.to(x))).collect();
            let ok = ps.iter().fold(ok & c.valid(), |ok, &p| ok & c.on_curve(p));
            let ks: Vec<Limbs> = scalars.iter().map(|k| k.0).collect();
            let q = if matches!(op, EC_SMUL | EC_MSM) {
                c.msm(&ks, &ps)
            } else {
                c.msm_vt(&ks, &ps)
            };
            let (r, unit) = c.to_affine(q);
            done(r.map(|x| c.m.from(x)), ok & unit)
        }
        _ => unreachable!("unassigned curve op {op:#04x}"),
    }
}
