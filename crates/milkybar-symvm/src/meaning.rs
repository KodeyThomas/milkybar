//! Reference meanings of the intrinsics (README, section 4.4) that `group.rs` does not give:
//! SHA-256 and Ristretto255's encoding. None of it shares code with the library bodies or the
//! precompiles they are checked against.

use curve25519_dalek::edwards::EdwardsPoint;
use milkybar_vm::U256;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    msg.resize((msg.len() + 8).next_multiple_of(64), 0);
    let n = msg.len();
    msg[n - 8..].copy_from_slice(&(8 * data.len() as u64).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes(c.try_into().expect("4 bytes"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = (w[i - 16].wrapping_add(s0))
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = [s1, ch, K[i], w[i]]
                .iter()
                .fold(hh, |acc, x| acc.wrapping_add(*x));
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0; 32];
    for (c, x) in out.chunks_mut(4).zip(h) {
        c.copy_from_slice(&x.to_be_bytes());
    }
    out
}

/// Arithmetic mod `p = 2^255 - 19`.
struct Fe;

impl Fe {
    fn p() -> U256 {
        U256::from_be_slice(&[0xff; 32])
            .shift_right(1)
            .wrapping_sub(U256::from_u64(18))
    }

    fn mul(a: U256, b: U256) -> U256 {
        a.mulmod(b, Fe::p())
    }

    fn add(a: U256, b: U256) -> U256 {
        a.addmod(b, Fe::p())
    }

    fn neg(a: U256) -> U256 {
        Fe::p().wrapping_sub(a).div_rem(Fe::p()).1
    }

    fn sub(a: U256, b: U256) -> U256 {
        Fe::add(a, Fe::neg(b))
    }

    fn pow(x: U256, e: U256) -> U256 {
        (0..e.bit_len()).rev().fold(U256::ONE, |acc, i| {
            let acc = Fe::mul(acc, acc);
            match e.shift_right(i).0[0] & 1 {
                1 => Fe::mul(acc, x),
                _ => acc,
            }
        })
    }

    fn is_negative(a: U256) -> bool {
        a.0[0] & 1 == 1
    }

    fn abs(a: U256) -> U256 {
        match Fe::is_negative(a) {
            true => Fe::neg(a),
            false => a,
        }
    }

    /// `sqrt(-1)`, `2^((p - 1) / 4)`.
    fn sqrt_m1() -> U256 {
        Fe::pow(U256::from_u64(2), Fe::p().shift_right(2))
    }

    /// RFC 9496 section 4.2 `SQRT_RATIO_M1`: whether `u / v` is square, and the non-negative
    /// root of `u / v` or of `sqrt(-1) · u / v`.
    fn sqrt_ratio(u: U256, v: U256) -> (bool, U256) {
        let v3 = Fe::mul(Fe::mul(v, v), v);
        let v7 = Fe::mul(Fe::mul(v3, v3), v);
        let e = Fe::p().wrapping_sub(U256::from_u64(5)).shift_right(3);
        let r = Fe::mul(Fe::mul(u, v3), Fe::pow(Fe::mul(u, v7), e));
        let check = Fe::mul(v, Fe::mul(r, r));
        let (correct, flipped) = (check == u, check == Fe::neg(u));
        let flipped_i = check == Fe::neg(Fe::mul(u, Fe::sqrt_m1()));
        let r = match flipped || flipped_i {
            true => Fe::mul(r, Fe::sqrt_m1()),
            false => r,
        };
        (correct || flipped, Fe::abs(r))
    }
}

/// `1 / sqrt(a - d)` for Ristretto255's `a = -1`, non-negative.
const INVSQRT_A_MINUS_D: &str = "786c8905cfaffca216c27b91fe01d8409d2f16175a4172be99c8fdaa805d40ea";
const D: &str = "52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3";

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect();
    U256::from_be_slice(&b)
}

/// The affine coordinates of an Edwards point.
fn affine(p: &EdwardsPoint) -> (U256, U256) {
    let mut b = p.compress().0;
    let negative = b[31] >> 7 == 1;
    b[31] &= 0x7f;
    b.reverse();
    let y = U256::from_be_slice(&b);
    let yy = Fe::mul(y, y);
    let (_, x) = Fe::sqrt_ratio(
        Fe::sub(yy, U256::ONE),
        Fe::add(Fe::mul(hex(D), yy), U256::ONE),
    );
    (if negative { Fe::neg(x) } else { x }, y)
}

/// RFC 9496 section 4.3.2: the Ristretto255 encoding of the element `p` stands for.
pub(crate) fn ristretto_encode(p: &EdwardsPoint) -> [u8; 32] {
    let (x0, y0) = affine(p);
    let t0 = Fe::mul(x0, y0);
    let u1 = Fe::mul(Fe::add(U256::ONE, y0), Fe::sub(U256::ONE, y0));
    let u2 = t0;
    let (_, invsqrt) = Fe::sqrt_ratio(U256::ONE, Fe::mul(u1, Fe::mul(u2, u2)));
    let (den1, den2) = (Fe::mul(invsqrt, u1), Fe::mul(invsqrt, u2));
    let z_inv = Fe::mul(Fe::mul(den1, den2), t0);
    let (ix0, iy0) = (Fe::mul(x0, Fe::sqrt_m1()), Fe::mul(y0, Fe::sqrt_m1()));
    let rotate = Fe::is_negative(Fe::mul(t0, z_inv));
    let (x, y, den_inv) = match rotate {
        true => (iy0, ix0, Fe::mul(den1, hex(INVSQRT_A_MINUS_D))),
        false => (x0, y0, den2),
    };
    let y = match Fe::is_negative(Fe::mul(x, z_inv)) {
        true => Fe::neg(y),
        false => y,
    };
    let s = Fe::abs(Fe::mul(den_inv, Fe::sub(U256::ONE, y)));
    let mut out = s.to_be_bytes();
    out.reverse();
    out
}

#[cfg(test)]
mod tests {
    use curve25519_dalek::Scalar;
    use curve25519_dalek::constants::{
        ED25519_BASEPOINT_POINT, EIGHT_TORSION, RISTRETTO_BASEPOINT_POINT,
    };

    use super::*;

    #[test]
    fn sha256_vectors() {
        let hexs = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hexs(sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hexs(sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // 56 bytes: the length no longer fits the first block.
        let m = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            hexs(sha256(m)),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn constants() {
        let i = Fe::sqrt_m1();
        assert_eq!(Fe::mul(i, i), Fe::neg(U256::ONE));
        let a_minus_d = Fe::sub(Fe::neg(U256::ONE), hex(D));
        let r = hex(INVSQRT_A_MINUS_D);
        assert_eq!(Fe::mul(Fe::mul(r, r), a_minus_d), U256::ONE);
    }

    /// The encoding agrees with dalek's on multiples of the base point, also off by 4-torsion.
    #[test]
    fn ristretto_encoding_is_dalek_s() {
        for k in [0u64, 1, 2, 3, 7, 1 << 40, u64::MAX] {
            let k = Scalar::from(k);
            let want = (RISTRETTO_BASEPOINT_POINT * k).compress().0;
            let p = ED25519_BASEPOINT_POINT * k;
            assert_eq!(ristretto_encode(&p), want);
            assert_eq!(ristretto_encode(&(p + EIGHT_TORSION[2])), want);
        }
    }
}
