//! Gas schedule `mb-vm-gas-v1` (`gas_schedule_id = 1`), spec §5.1.
//!
//! Every constant here is an unmeasured default carried verbatim from the
//! specification; changing any value requires a new schedule id.

use crate::u256::U256;

pub const GAS_SCHEDULE_ID: u32 = 1;

pub const G_ZERO: u64 = 0;
pub const G_JUMPDEST: u64 = 1;
pub const G_BASE: u64 = 2;
pub const G_VERYLOW: u64 = 3;
pub const G_LOW: u64 = 5;
pub const G_MID: u64 = 8;
pub const G_JUMPI: u64 = 10;
pub const G_EXP_BASE: u64 = 10;
pub const G_EXP_BYTE: u64 = 50;
pub const G_MEM_WORD: u64 = 3;
pub const G_MEM_QUAD_DIV: u64 = 512;
pub const G_COPY_WORD: u64 = 3;
pub const G_CALL: u64 = 40;
pub const G_RETURN_BASE: u64 = 5;

/// `C_mem(w) = 3*w + floor(w*w/512)`.
pub fn c_mem(words: u64) -> u64 {
    let w = words as u128;
    let total = G_MEM_WORD as u128 * w + (w * w) / G_MEM_QUAD_DIV as u128;
    u64::try_from(total).unwrap_or(u64::MAX)
}

/// `words(bytes) = ceil(bytes/32)` with `words(0) = 0`.
pub fn words(bytes: u64) -> u64 {
    bytes.div_ceil(32)
}

/// Incremental expansion cost from `old_bytes` to `new_bytes` (word-granular).
pub fn memexp(old_bytes: u64, new_bytes: u64) -> u64 {
    let old = words(old_bytes);
    let new = words(new_bytes);
    if new <= old {
        return 0;
    }
    c_mem(new) - c_mem(old)
}

/// `G_copy_word * ceil(len/32)`.
pub fn copy_gas(len: u64) -> u64 {
    G_COPY_WORD.saturating_mul(words(len))
}

/// `ceil(bit_length(exp)/8)`, zero for `exp = 0`.
pub fn exp_byte_len(exp: U256) -> u64 {
    let bits = exp.bit_len() as u64;
    bits.div_ceil(8)
}

/// `10 + 50 * byte_len(exp)`.
pub fn exp_gas(exp: U256) -> u64 {
    G_EXP_BASE + G_EXP_BYTE * exp_byte_len(exp)
}
