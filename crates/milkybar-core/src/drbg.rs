//! Deterministic SHA-256 counter-mode DRBG (`sha256-ctr-drbg-v1`) and canonical seed parsing.

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

pub const SEED_ALGORITHM: &str = "sha256-ctr-drbg-v1";

/// `sha256-ctr-drbg-v1`: block `i` is `SHA-256(master || i as u64 BE)`, consumed sequentially.
pub struct Sha256CtrDrbg {
    master: [u8; 32],
    counter: u64,
    block: [u8; 32],
    offset: usize,
}

impl Sha256CtrDrbg {
    pub fn new(master: [u8; 32]) -> Self {
        let mut drbg = Self {
            master,
            counter: 0,
            block: [0u8; 32],
            offset: 32,
        };
        drbg.refill();
        drbg
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.master);
        hasher.update(self.counter.to_be_bytes());
        let out = hasher.finalize();
        self.block.copy_from_slice(&out);
        self.counter = self.counter.wrapping_add(1);
        self.offset = 0;
    }

    pub fn master(&self) -> [u8; 32] {
        self.master
    }
}

impl RngCore for Sha256CtrDrbg {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_be_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_be_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut written = 0usize;
        while written < dest.len() {
            if self.offset == self.block.len() {
                self.refill();
            }
            let take = (self.block.len() - self.offset).min(dest.len() - written);
            dest[written..written + take]
                .copy_from_slice(&self.block[self.offset..self.offset + take]);
            self.offset += take;
            written += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Sha256CtrDrbg {}

/// Parse a canonical 256-bit seed (`0x` plus 64 lowercase hex digits).
pub fn parse_seed_arg(text: &str) -> Result<[u8; 32], &'static str> {
    parse_hex32(text).ok_or("seed must be 0x plus 64 lowercase hex digits")
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 66 || bytes[0] != b'0' || bytes[1] != b'x' {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 + i * 2])?;
        let lo = hex_nibble(bytes[2 + i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}
