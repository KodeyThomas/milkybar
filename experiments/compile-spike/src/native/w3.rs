//! Native Rust baseline for W3: chain of SHA3-256(32-byte) calls.

use super::w1;

pub fn w3_chain(seed: [u8; 32], n: u64) -> [u8; 32] {
    let mut x = seed;
    for _ in 0..n {
        x = w1::sha3_256_32(&x);
    }
    x
}
