use crate::u256::U256;

pub const GAS_SCHEDULE_ID: u32 = 2;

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

pub const G_MULMOD: u64 = 52;

pub const G_F_ADD: u64 = 8;
pub const G_F_MUL: u64 = 56;
pub const G_F_EXP: u64 = 3_300;
pub const G_F_SQRT: u64 = 6_600;
pub const G_F_SQRT_STEP: u64 = 16;
pub const G_EC_ADD_SW: u64 = 256;
pub const G_EC_DBL_SW: u64 = 240;
pub const G_EC_ADD_TE: u64 = 184;
pub const G_EC_DBL_TE: u64 = 168;
pub const G_EC_NEG: u64 = 8;
pub const G_EC_EQ: u64 = 216;
pub const G_EC_ON_CURVE: u64 = 88;
pub const G_EC_TO_AFFINE: u64 = 2_200;
pub const G_EC_SMUL_SW: u64 = 57_700;
pub const G_EC_SMUL_TE: u64 = 26_800;
pub const G_EC_SMUL_VT_SW: u64 = 52_000;
pub const G_EC_SMUL_VT_TE: u64 = 24_700;
pub const G_EC_MSM_SW: u64 = 20_700;
pub const G_EC_MSM_TE: u64 = 7_200;
pub const G_EC_MSM_VT_SW: u64 = 15_500;
pub const G_EC_MSM_VT_TE: u64 = 5_400;
pub const G_SHA256_BLOCK: u64 = 96;
pub const G_SHA512_BLOCK: u64 = 216;
pub const G_KECCAK_F1600: u64 = 112;
pub const G_EC_V_SW: u64 = 100;
pub const G_EC_V_TE: u64 = 6_600;

pub fn c_mem(words: u64) -> u64 {
    let w = words as u128;
    let total = G_MEM_WORD as u128 * w + (w * w) / G_MEM_QUAD_DIV as u128;
    u64::try_from(total).unwrap_or(u64::MAX)
}

pub fn words(bytes: u64) -> u64 {
    bytes.div_ceil(32)
}

pub fn memexp(old_bytes: u64, new_bytes: u64) -> u64 {
    let old = words(old_bytes);
    let new = words(new_bytes);
    if new <= old {
        return 0;
    }
    c_mem(new) - c_mem(old)
}

pub fn copy_gas(len: u64) -> u64 {
    G_COPY_WORD.saturating_mul(words(len))
}

pub fn exp_byte_len(exp: U256) -> u64 {
    let bits = exp.bit_len() as u64;
    bits.div_ceil(8)
}
