//! The 256-bit field precompiles against `crypto-bigint`, over pinned and
//! seeded random moduli and operands, canonical and not.

use crypto_bigint::{NonZero, U256 as Big};
use milkybar_vm::U256;
use milkybar_vm::precompile::{
    F_ADD, F_INV, F_MUL, F_NEG, F_POW, F_SQR, F_SUB, FIELD_256, inputs, run,
};

const OPS: [u8; 7] = [F_ADD, F_SUB, F_NEG, F_MUL, F_SQR, F_INV, F_POW];

fn big(x: U256) -> Big {
    Big::from_words(x.0)
}

/// The oracle: `None` when the status must be 0.
fn oracle(op: u8, args: &[U256]) -> Option<U256> {
    let (&m, xs) = args.split_last().unwrap();
    let elements = if op == F_POW { &xs[..1] } else { xs };
    if m.0[0] & 1 == 0 || m < U256::from_u64(3) || elements.iter().any(|&x| x >= m) {
        return None;
    }
    let (m, a, b) = (big(m), big(xs[0]), xs.get(1).map_or(Big::ZERO, |&x| big(x)));
    let mul = |a: Big, b: Big| {
        let (lo, hi) = a.mul_wide(&b);
        let r = hi.concat(&lo).rem(&NonZero::new(m.resize()).unwrap());
        r.resize::<4>()
    };
    let r = match op {
        F_ADD => a.add_mod(&b, &m),
        F_SUB => a.sub_mod(&b, &m),
        F_NEG => a.neg_mod(&m),
        F_MUL => mul(a, b),
        F_SQR => mul(a, a),
        F_INV => {
            let (r, exists) = a.inv_odd_mod(&m);
            bool::from(exists).then_some(r)?
        }
        // Square and multiply from the top bit of the exponent.
        F_POW => (0..256).rev().fold(Big::ONE, |x, i| {
            let x = mul(x, x);
            if b.bit_vartime(i) { mul(x, a) } else { x }
        }),
        _ => unreachable!(),
    };
    Some(U256(r.to_words()))
}

fn check(op: u8, args: &[U256]) {
    let want = oracle(op, args).map_or((U256::ZERO, false), |r| (r, true));
    assert_eq!(run(op, args), want, "op {op:#04x} on {args:x?}");
}

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

/// Moduli `lib/lang` uses, extremes, small and composite ones, and invalid ones.
fn pinned_moduli() -> Vec<U256> {
    let mut ms: Vec<U256> = [
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed",
        "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
        "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "8000000000000000000000000000000000000000000000000000000000000001",
        "00000000000000000000000000000001ffffffffffffffffffffffffffffffff",
    ]
    .iter()
    .map(|h| hex(h))
    .collect();
    ms.extend([0, 1, 2, 3, 5, 13, 15, 14, 0xFFFF_FFFF_FFFF_FFC5].map(U256::from_u64));
    ms
}

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A word of `bits` random bits.
    fn word(&mut self, bits: u32) -> U256 {
        let w = U256([self.next(), self.next(), self.next(), self.next()]);
        w.shift_right(256 - bits)
    }

    /// Mostly canonical modulo `m`, sometimes not.
    fn element(&mut self, m: U256) -> U256 {
        match self.next() % 16 {
            0 => U256::ZERO,
            1 => m.wrapping_sub(U256::ONE),
            2 => m,
            3 => self.word(256),
            _ if m.is_zero() => self.word(256),
            _ => self.word(256).div_rem(m).1,
        }
    }
}

#[test]
fn pinned_moduli_and_edge_operands_match_the_oracle() {
    for m in pinned_moduli() {
        let edges = [U256::ZERO, U256::ONE, U256::from_u64(2)]
            .into_iter()
            .chain([1, 2].map(|d| m.wrapping_sub(U256::from_u64(d))))
            .chain([m, U256::MAX]);
        let edges: Vec<U256> = edges.collect();
        for op in OPS {
            for &a in &edges {
                for &b in &edges {
                    let args = if inputs(op, FIELD_256) == Some(2) {
                        vec![a, m]
                    } else {
                        vec![a, b, m]
                    };
                    check(op, &args);
                }
            }
        }
    }
}

#[test]
fn random_moduli_and_operands_match_the_oracle() {
    let mut rng = Rng(0x5EED);
    let pinned = pinned_moduli();
    for i in 0..10_000 {
        let bits = 2 + (rng.next() % 255) as u32;
        let m = match i % 4 {
            0 => pinned[i / 4 % pinned.len()],
            _ => rng.word(bits) | U256::ONE,
        };
        for op in OPS {
            let k = inputs(op, FIELD_256).unwrap() - 1;
            let mut args: Vec<U256> = (0..k).map(|_| rng.element(m)).collect();
            if op == F_POW {
                args[1] = rng.word(256);
            }
            args.push(m);
            check(op, &args);
        }
    }
}
