//! The constant-time `ADDMOD`/`MULMOD` division, comparisons and shifts of `U256` against the
//! variable-time implementations they replaced (Knuth's algorithm D, a limb-by-limb early-exit
//! `cmp`, and shifts over `4 - s / 64` limbs), kept here verbatim as the oracle; `DIV`, `SDIV`,
//! `MOD` and `SMOD` still use that Knuth division (`divrem_public`) and are checked too. Edge
//! words, every shift amount and seeded random words must give bit-identical results. The masked
//! `CSELECT` (`U256::cselect`) is checked against a branching select the same way.

use std::cmp::Ordering;

use milkybar_vm::u256::U256;

mod old {
    use std::cmp::Ordering;

    use milkybar_vm::u256::U256;

    pub fn cmp(a: &U256, o: &U256) -> Ordering {
        for i in (0..4).rev() {
            match a.0[i].cmp(&o.0[i]) {
                Ordering::Equal => {}
                x => return x,
            }
        }
        Ordering::Equal
    }

    pub fn is_neg(a: &U256) -> bool {
        a.0[3] >> 63 == 1
    }

    pub fn shift_left(a: U256, s: u32) -> U256 {
        let (limb, bit) = ((s / 64) as usize, s % 64);
        let mut r = [0u64; 4];
        for i in limb..4 {
            r[i] = a.0[i - limb] << bit;
            if bit != 0 && i > limb {
                r[i] |= a.0[i - limb - 1] >> (64 - bit);
            }
        }
        U256(r)
    }

    pub fn shift_right(a: U256, s: u32) -> U256 {
        let (limb, bit) = ((s / 64) as usize, s % 64);
        let mut r = [0u64; 4];
        for i in 0..4 - limb {
            r[i] = a.0[i + limb] >> bit;
            if bit != 0 && i + limb + 1 < 4 {
                r[i] |= a.0[i + limb + 1] << (64 - bit);
            }
        }
        U256(r)
    }

    pub fn sar(a: U256, s: u32) -> U256 {
        if !is_neg(&a) {
            return shift_right(a, s);
        }
        if s == 0 {
            return a;
        }
        shift_right(a, s) | shift_left(U256::MAX, 256 - s)
    }

    pub fn rotl(a: U256, s: u32) -> U256 {
        let r = s % 256;
        if r == 0 {
            a
        } else {
            shift_left(a, r) | shift_right(a, 256 - r)
        }
    }

    pub fn rotr(a: U256, s: u32) -> U256 {
        let r = s % 256;
        if r == 0 {
            a
        } else {
            shift_right(a, r) | shift_left(a, 256 - r)
        }
    }

    pub fn slt(a: U256, o: U256) -> bool {
        match (is_neg(&a), is_neg(&o)) {
            (true, false) => true,
            (false, true) => false,
            _ => cmp(&a, &o) == Ordering::Less,
        }
    }

    pub fn div_rem(a: U256, d: U256) -> (U256, U256) {
        let mut u = [0u64; 8];
        u[..4].copy_from_slice(&a.0);
        let (q, r) = divrem(&u, &d.0);
        (
            U256([q[0], q[1], q[2], q[3]]),
            U256([r[0], r[1], r[2], r[3]]),
        )
    }

    pub fn addmod(a: U256, o: U256, n: U256) -> U256 {
        if n.is_zero() {
            return U256::ZERO;
        }
        let mut s = [0u64; 8];
        let mut c = 0u64;
        for i in 0..4 {
            let (s1, c1) = a.0[i].overflowing_add(o.0[i]);
            let (s2, c2) = s1.overflowing_add(c);
            s[i] = s2;
            c = (c1 | c2) as u64;
        }
        s[4] = c;
        let (_, r) = divrem(&s, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    pub fn mulmod(a: U256, o: U256, n: U256) -> U256 {
        if n.is_zero() {
            return U256::ZERO;
        }
        let (lo, hi) = a.mul_wide(o);
        let w = [
            lo.0[0], lo.0[1], lo.0[2], lo.0[3], hi.0[0], hi.0[1], hi.0[2], hi.0[3],
        ];
        let (_, r) = divrem(&w, &n.0);
        U256([r[0], r[1], r[2], r[3]])
    }

    pub fn sdiv(a: U256, o: U256) -> U256 {
        if o.is_zero() {
            return U256::ZERO;
        }
        let (na, nb) = (is_neg(&a), is_neg(&o));
        let a = if na { a.wrapping_neg() } else { a };
        let b = if nb { o.wrapping_neg() } else { o };
        let (q, _) = div_rem(a, b);
        if na != nb { q.wrapping_neg() } else { q }
    }

    pub fn smod(a: U256, o: U256) -> U256 {
        if o.is_zero() {
            return U256::ZERO;
        }
        let na = is_neg(&a);
        let a = if na { a.wrapping_neg() } else { a };
        let b = if is_neg(&o) { o.wrapping_neg() } else { o };
        let (_, r) = div_rem(a, b);
        if na { r.wrapping_neg() } else { r }
    }

    /// Knuth algorithm D, as it was.
    fn divrem(u: &[u64; 8], v: &[u64; 4]) -> ([u64; 8], [u64; 8]) {
        let mut n = 4;
        while n > 0 && v[n - 1] == 0 {
            n -= 1;
        }
        assert!(n > 0, "division by zero");
        let mut m = 8;
        while m > 0 && u[m - 1] == 0 {
            m -= 1;
        }
        let mut q = [0u64; 8];
        let mut r = [0u64; 8];
        if m < n {
            r[..m].copy_from_slice(&u[..m]);
            return (q, r);
        }
        if n == 1 {
            let d = v[0] as u128;
            let mut rem = 0u128;
            for i in (0..m).rev() {
                let cur = (rem << 64) | u[i] as u128;
                q[i] = (cur / d) as u64;
                rem = cur % d;
            }
            r[0] = rem as u64;
            return (q, r);
        }
        let s = v[n - 1].leading_zeros();
        let mut vn = [0u64; 4];
        let mut un = [0u64; 9];
        if s == 0 {
            vn[..n].copy_from_slice(&v[..n]);
            un[..m].copy_from_slice(&u[..m]);
        } else {
            for i in (1..n).rev() {
                vn[i] = (v[i] << s) | (v[i - 1] >> (64 - s));
            }
            vn[0] = v[0] << s;
            un[m] = u[m - 1] >> (64 - s);
            for i in (1..m).rev() {
                un[i] = (u[i] << s) | (u[i - 1] >> (64 - s));
            }
            un[0] = u[0] << s;
        }
        let base: u128 = 1 << 64;
        for j in (0..=(m - n)).rev() {
            let num = ((un[j + n] as u128) << 64) | un[j + n - 1] as u128;
            let mut qhat = num / vn[n - 1] as u128;
            let mut rhat = num % vn[n - 1] as u128;
            while qhat >= base || qhat * vn[n - 2] as u128 > ((rhat << 64) | un[j + n - 2] as u128)
            {
                qhat -= 1;
                rhat += vn[n - 1] as u128;
                if rhat >= base {
                    break;
                }
            }
            let mut borrow = 0i128;
            let mut carry = 0u128;
            for i in 0..n {
                let p = qhat * vn[i] as u128 + carry;
                carry = p >> 64;
                let t = un[i + j] as i128 - borrow - (p as u64) as i128;
                un[i + j] = t as u64;
                borrow = if t < 0 { 1 } else { 0 };
            }
            let t = un[j + n] as i128 - borrow - carry as i128;
            un[j + n] = t as u64;
            if t < 0 {
                qhat -= 1;
                let mut c = 0u128;
                for i in 0..n {
                    let s2 = un[i + j] as u128 + vn[i] as u128 + c;
                    un[i + j] = s2 as u64;
                    c = s2 >> 64;
                }
                un[j + n] = un[j + n].wrapping_add(c as u64);
            }
            q[j] = qhat as u64;
        }
        if s == 0 {
            r[..n].copy_from_slice(&un[..n]);
        } else {
            for i in 0..n {
                r[i] = (un[i] >> s) | (un[i + 1] << (64 - s));
            }
        }
        (q, r)
    }
}

struct SplitMix(u64);

impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A random word, with a random number of top limbs cleared and the occasional limb set
    /// to all ones, so short operands and Knuth's `qhat` corrections are both exercised.
    fn word(&mut self) -> U256 {
        let mut w = U256([self.next(), self.next(), self.next(), self.next()]);
        let top = (self.next() % 5) as usize;
        w.0[top.min(4)..].iter_mut().for_each(|l| *l = 0);
        if self.next().is_multiple_of(4) {
            w.0[(self.next() % 4) as usize] = u64::MAX;
        }
        w
    }
}

/// 0, 1, 2, all ones, every power of two, its neighbours, single-limb and sign-bit words.
fn edges() -> Vec<U256> {
    let mut v = vec![U256::ZERO, U256::ONE, U256::from_u64(2), U256::MAX];
    for b in 0..256 {
        let p = U256::ONE.shift_left(b);
        v.extend([p, p.wrapping_sub(U256::ONE), p.wrapping_add(U256::ONE)]);
    }
    for l in 0..4 {
        let mut w = U256::ZERO;
        w.0[l] = u64::MAX;
        v.push(w);
    }
    v.push(U256([0, 0, 0, 1 << 63]));
    v.push(U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX >> 1]));
    v
}

fn words() -> Vec<U256> {
    let mut rng = SplitMix(0x5EED);
    let mut v = edges();
    v.extend((0..600).map(|_| rng.word()));
    v
}

#[test]
fn comparisons_match() {
    let w = words();
    for a in &w {
        for b in w.iter().step_by(3) {
            let want = old::cmp(a, b);
            assert_eq!(a.cmp(b), want, "cmp {a:?} {b:?}");
            assert_eq!(a < b, want == Ordering::Less);
            assert_eq!(a <= b, want != Ordering::Greater);
            assert_eq!(a > b, want == Ordering::Greater);
            assert_eq!(a >= b, want != Ordering::Less);
            assert_eq!(a.slt(*b), old::slt(*a, *b), "slt {a:?} {b:?}");
        }
    }
}

#[test]
fn shifts_match_for_every_amount() {
    for a in words() {
        for s in 0..256 {
            assert_eq!(a.shift_left(s), old::shift_left(a, s), "shl {a:?} {s}");
            assert_eq!(a.shift_right(s), old::shift_right(a, s), "shr {a:?} {s}");
            assert_eq!(a.sar(s), old::sar(a, s), "sar {a:?} {s}");
        }
        // Rotations take any amount mod 256.
        for s in [0, 1, 63, 64, 65, 128, 255, 256, 257, 511, 512, u32::MAX] {
            assert_eq!(a.rotl(s), old::rotl(a, s), "rotl {a:?} {s}");
            assert_eq!(a.rotr(s), old::rotr(a, s), "rotr {a:?} {s}");
        }
    }
}

#[test]
fn division_matches() {
    let w = words();
    for a in &w {
        for d in w.iter().step_by(2).filter(|d| !d.is_zero()) {
            assert_eq!(a.div_rem(*d), old::div_rem(*a, *d), "div_rem {a:?} {d:?}");
            assert_eq!(a.sdiv(*d), old::sdiv(*a, *d), "sdiv {a:?} {d:?}");
            assert_eq!(a.smod(*d), old::smod(*a, *d), "smod {a:?} {d:?}");
        }
        assert_eq!(a.sdiv(U256::ZERO), U256::ZERO);
        assert_eq!(a.smod(U256::ZERO), U256::ZERO);
    }
}

#[test]
fn modular_ops_match() {
    let w = words();
    let mut rng = SplitMix(0xADD);
    for a in w.iter().step_by(2) {
        for n in w.iter().step_by(7) {
            let b = w[(rng.next() % w.len() as u64) as usize];
            assert_eq!(
                a.addmod(b, *n),
                old::addmod(*a, b, *n),
                "addmod {a:?} {b:?} {n:?}"
            );
            assert_eq!(
                a.mulmod(b, *n),
                old::mulmod(*a, b, *n),
                "mulmod {a:?} {b:?} {n:?}"
            );
        }
    }
}

#[test]
fn cselect_matches_the_branching_oracle() {
    let w = words();
    let mut rng = SplitMix(0xC5E1);
    for c in &w {
        let a = w[(rng.next() % w.len() as u64) as usize];
        let b = w[(rng.next() % w.len() as u64) as usize];
        let want = if *c != U256::ZERO { a.0 } else { b.0 };
        assert_eq!(U256::cselect(*c, a, b).0, want, "cselect {c:?}");
        assert_eq!(U256::cselect(*c, a, a), a);
    }
}
