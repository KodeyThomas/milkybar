//! Native Rust baseline for W1. Mirrors programs/w1.mbt.

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const RHO: [u64; 25] = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
];

#[inline]
pub fn keccak_f(a: [u64; 25]) -> [u64; 25] {
    let mut st = a;
    let mut c = [0u64; 5];
    let mut d = [0u64; 5];
    let mut b = [0u64; 25];
    for round in 0..24 {
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] ^= d[x];
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = st[x + 5 * y].rotate_left(RHO[x + 5 * y] as u32);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = b[x + 5 * y] ^ ((!b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        st[0] ^= RC[round];
    }
    st
}

#[inline]
fn load64_136(m: &[u8; 136], o: usize) -> u64 {
    (m[o] as u64)
        | ((m[o + 1] as u64) << 8)
        | ((m[o + 2] as u64) << 16)
        | ((m[o + 3] as u64) << 24)
        | ((m[o + 4] as u64) << 32)
        | ((m[o + 5] as u64) << 40)
        | ((m[o + 6] as u64) << 48)
        | ((m[o + 7] as u64) << 56)
}

#[inline]
fn squeeze32(st: &[u64; 25]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let w = st[i];
        for j in 0..8 {
            out[i * 8 + j] = (w >> (j * 8)) as u8;
        }
    }
    out
}

pub fn sha3_256(m: &[u8; 136], len: usize) -> [u8; 32] {
    let mut st = [0u64; 25];
    for i in 0..17 {
        st[i] = load64_136(m, i * 8);
    }
    if len < 136 {
        let q = len >> 3;
        let r = (len & 7) << 3;
        st[q] ^= 0x06u64 << r;
        st[16] ^= 0x80u64 << 56;
        st = keccak_f(st);
    } else {
        st = keccak_f(st);
        st[0] ^= 0x06;
        st[16] ^= 0x8000000000000000;
        st = keccak_f(st);
    }
    squeeze32(&st)
}

#[inline]
fn load64_32(m: &[u8; 32], o: usize) -> u64 {
    (m[o] as u64)
        | ((m[o + 1] as u64) << 8)
        | ((m[o + 2] as u64) << 16)
        | ((m[o + 3] as u64) << 24)
        | ((m[o + 4] as u64) << 32)
        | ((m[o + 5] as u64) << 40)
        | ((m[o + 6] as u64) << 48)
        | ((m[o + 7] as u64) << 56)
}

#[inline]
pub fn sha3_256_32(m: &[u8; 32]) -> [u8; 32] {
    let mut st = [0u64; 25];
    for i in 0..4 {
        st[i] = load64_32(m, i * 8);
    }
    st[4] ^= 0x06;
    st[16] ^= 0x80u64 << 56;
    st = keccak_f(st);
    squeeze32(&st)
}

pub fn w1_perm(mut a: [u64; 25], n: u64) -> [u64; 25] {
    for _ in 0..n {
        a = keccak_f(a);
    }
    a
}

pub fn w1_sha3_64(m: [u8; 136], n: u64) -> [u8; 32] {
    let mut cur = m;
    let mut d = sha3_256(&cur, 64);
    for _ in 1..n {
        cur[0] ^= d[0];
        d = sha3_256(&cur, 64);
    }
    d
}

#[inline]
fn load64_slice(m: &[u8], o: usize) -> u64 {
    (m[o] as u64)
        | ((m[o + 1] as u64) << 8)
        | ((m[o + 2] as u64) << 16)
        | ((m[o + 3] as u64) << 24)
        | ((m[o + 4] as u64) << 32)
        | ((m[o + 5] as u64) << 40)
        | ((m[o + 6] as u64) << 48)
        | ((m[o + 7] as u64) << 56)
}

/// Streaming SHA3-256 over arbitrary-length input (used for content hashing).
pub fn sha3_256_stream(data: &[u8]) -> [u8; 32] {
    let mut st = [0u64; 25];
    let full = data.len() / 136;
    for b in 0..full {
        let base = b * 136;
        for i in 0..17 {
            st[i] ^= load64_slice(&data[base..], i * 8);
        }
        st = keccak_f(st);
    }
    let rem = data.len() % 136;
    let mut block = [0u8; 136];
    block[..rem].copy_from_slice(&data[full * 136..]);
    block[rem] ^= 0x06;
    block[135] ^= 0x80;
    for i in 0..17 {
        st[i] ^= load64_136(&block, i * 8);
    }
    st = keccak_f(st);
    squeeze32(&st)
}
