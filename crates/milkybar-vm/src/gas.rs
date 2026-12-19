//! Gas schedules `mb-vm-gas-v1` (`gas_schedule_id = 1`, for `vm-isa-1`) and
//! `mb-vm-gas-v2` (`2`, for `vm-isa-2`), which reprices `MULMOD`
//! ([`G_MULMOD_V2`]) and adds the precompiles (`G_F_*`, `G_EC_*`). Changing any value
//! requires a new schedule id.

use crate::u256::U256;

/// The schedule of `vm-isa-1`, which the assembler and lowering emit.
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

/// `MULMOD` under `mb-vm-gas-v2`: `ceil(1.5 * 0.32 gas/ns * 108 ns)`, its
/// measured time at the bytecode throughput (`crates/milkybar-vm/README.md`,
/// sections 1 and 6). `mb-vm-gas-v1` keeps `G_MID`.
pub const G_MULMOD_V2: u64 = 52;

/// `F_ADD`, `F_SUB`, `F_NEG` at 256 bits (`README.md`, section 6). Like
/// every precompile price, recalibrated at M8.
pub const G_F_ADD: u64 = 8;
/// `F_MUL`, `F_SQR` at 256 bits: `ceil(1.5 * 0.32 gas/ns * 80 ns)`, most of
/// it computing `2^512 mod m` for an arbitrary modulus.
pub const G_F_MUL: u64 = 39;
/// `F_INV`, `F_POW` at 256 bits: `F_POW` measured 5.9 µs; `F_INV` is faster.
pub const G_F_EXP: u64 = 2_900;
/// `F_SQRT` at 256 bits: two exponentiations (Euler's criterion on the
/// non-residue and the Tonelli-Shanks start) and the loop, 12 µs for
/// `2^255 - 19`, plus `G_F_SQRT_STEP * s^2` charged dynamically for the
/// public 2-adicity `s` of `m - 1`.
pub const G_F_SQRT: u64 = 6_000;
pub const G_F_SQRT_STEP: u64 = 16;

/// `EC_ADD` and `EC_DBL` at 256 bits, Weierstrass (Renes-Costello-Batina 2016
/// algorithms 1 and 3) and Edwards (`add-2008-hwcd`, `dbl-2008-hwcd`); formula
/// semantics, so no descriptor validation. Measured at M4 (410, 400, 293 and
/// 270 ns, most of it `R^2 mod m` and about 13 ns per Montgomery product),
/// `ceil(1.5 * 0.32 gas/ns * t)` rounded up to a multiple of 8.
pub const G_EC_ADD_SW: u64 = 200;
pub const G_EC_DBL_SW: u64 = 200;
pub const G_EC_ADD_TE: u64 = 144;
pub const G_EC_DBL_TE: u64 = 136;
/// `EC_NEG` at 256 bits.
pub const G_EC_NEG: u64 = 16;
/// The group ops' own work at 256 bits: `EC_EQ`, `EC_ON_CURVE` and
/// `EC_TO_AFFINE` (one inversion) before validation. `EC_EQ` checks both
/// points on the curve: Weierstrass `EC_EQ` measured 458 ns in all.
pub const G_EC_EQ: u64 = 128;
pub const G_EC_ON_CURVE: u64 = 128;
pub const G_EC_TO_AFFINE: u64 = 2_900;
/// `EC_SMUL` and `EC_SMUL_VT` at 256 bits, before the validation `V` their
/// price adds (`README.md`, section 6), and the first term of `EC_MSM` and
/// `EC_MSM_VT`, which share their code. Measured at M6 with `V` included:
/// `EC_SMUL` 53.5 µs (Edwards) and 93.9 µs (Weierstrass), `EC_SMUL_VT` on its
/// worst-case scalar 49.9 and 84.9 µs; each price is the rest of
/// `ceil(1.5 * 0.32 gas/ns * t)` rounded up to a multiple of 100, and never
/// lower than M5's.
pub const G_EC_SMUL_SW: u64 = 45_200;
pub const G_EC_SMUL_TE: u64 = 20_100;
pub const G_EC_SMUL_VT_SW: u64 = 40_800;
pub const G_EC_SMUL_VT_TE: u64 = 18_400;
/// Each `EC_MSM` / `EC_MSM_VT` term after the first: the largest
/// `(ceil(1.5 * 0.32 gas/ns * t(n)) - base) / (n - 1)` over n = 2 to 256 at M6,
/// rounded up to a multiple of 100 (`README.md`, section 6).
pub const G_EC_MSM_SW: u64 = 16_600;
pub const G_EC_MSM_TE: u64 = 5_600;
pub const G_EC_MSM_VT_SW: u64 = 12_200;
pub const G_EC_MSM_VT_TE: u64 = 4_200;
/// The hash compressions, per block or permutation: 145, 287 and 143 ns at M7.
pub const G_SHA256_BLOCK: u64 = 120;
pub const G_SHA512_BLOCK: u64 = 150;
pub const G_KECCAK_F1600: u64 = 150;
/// `V`, the worst-case descriptor validation every group op pays on every
/// call: the Weierstrass discriminant, or the Edwards checks with two
/// Euler-criterion exponentiations (`README.md`, section 6).
pub const G_EC_V_SW: u64 = 100;
pub const G_EC_V_TE: u64 = 5_650;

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
