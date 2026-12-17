// W1: Keccak-f[1600] (24 rounds) and SHA3-256 for messages of 0..=136 bytes.
//
// The message buffer `m` passed to sha3_256 must be zero-filled beyond `len`.
// All operations use the toy language's wrapping u64 semantics.

fn px_vxor(dst: u64[25], a: u64[25], b: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vandn(dst: u64[25], a: u64[25], b: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vrotl(dst: u64[25], src: u64[25], shifts: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vperm(dst: u64[25], src: u64[25], slen: u64, idx: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn keccak_f(a: u64[25]) -> u64[25] {
    let st: u64[25] = a;
    let rc: u64[24] = [
        0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
        0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
        0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
        0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
        0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
        0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
    ];
    let idx_r1: u64[25] = [5, 6, 7, 8, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_r2: u64[25] = [10, 11, 12, 13, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_r3: u64[25] = [15, 16, 17, 18, 19, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_r4: u64[25] = [20, 21, 22, 23, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_cl: u64[25] = [4, 0, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_cr: u64[25] = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let idx_rep: u64[25] = [0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4];
    let pi_idx: u64[25] = [0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15, 21];
    let next1_idx: u64[25] = [1, 2, 3, 4, 0, 6, 7, 8, 9, 5, 11, 12, 13, 14, 10, 16, 17, 18, 19, 15, 21, 22, 23, 24, 20];
    let next2_idx: u64[25] = [2, 3, 4, 0, 1, 7, 8, 9, 5, 6, 12, 13, 14, 10, 11, 17, 18, 19, 15, 16, 22, 23, 24, 20, 21];
    let rho_pi: u64[25] = [0, 44, 43, 21, 14, 28, 20, 3, 45, 61, 1, 6, 25, 8, 18, 27, 36, 10, 15, 56, 62, 55, 39, 41, 2];
    let ones: u64[25] = [1; 25];
    let c: u64[25] = [0; 25];
    let d: u64[25] = [0; 25];
    let b: u64[25] = [0; 25];
    let tmp: u64[25] = [0; 25];
    let cl: u64[25] = [0; 25];
    let cr: u64[25] = [0; 25];
    let dexp: u64[25] = [0; 25];
    let b1: u64[25] = [0; 25];
    let b2: u64[25] = [0; 25];
    let t: u64[25] = [0; 25];
    for round in 0..24 {
        px_vperm(tmp, st, 25, idx_r1, 5);
        px_vxor(c, st, tmp, 5);
        px_vperm(tmp, st, 25, idx_r2, 5);
        px_vxor(c, c, tmp, 5);
        px_vperm(tmp, st, 25, idx_r3, 5);
        px_vxor(c, c, tmp, 5);
        px_vperm(tmp, st, 25, idx_r4, 5);
        px_vxor(c, c, tmp, 5);
        px_vperm(cl, c, 25, idx_cl, 5);
        px_vperm(cr, c, 25, idx_cr, 5);
        px_vrotl(cr, cr, ones, 5);
        px_vxor(d, cl, cr, 5);
        px_vperm(dexp, d, 25, idx_rep, 25);
        px_vxor(st, st, dexp, 25);
        px_vperm(b, st, 25, pi_idx, 25);
        px_vrotl(b, b, rho_pi, 25);
        px_vperm(b1, b, 25, next1_idx, 25);
        px_vperm(b2, b, 25, next2_idx, 25);
        px_vandn(t, b1, b2, 25);
        px_vxor(st, b, t, 25);
        st[0] = st[0] ^ rc[round];
    }
    return st;
}

fn load64_136(m: u8[136], o: u64) -> u64 {
    return (m[o] as u64)
        | ((m[o + 1] as u64) << 8)
        | ((m[o + 2] as u64) << 16)
        | ((m[o + 3] as u64) << 24)
        | ((m[o + 4] as u64) << 32)
        | ((m[o + 5] as u64) << 40)
        | ((m[o + 6] as u64) << 48)
        | ((m[o + 7] as u64) << 56);
}

fn squeeze32(st: u64[25]) -> u8[32] {
    let out: u8[32] = [0; 32];
    for i in 0..4 {
        let w = st[i];
        for j in 0..8 {
            out[i * 8 + j] = (w >> (j * 8)) as u8;
        }
    }
    return out;
}

fn sha3_256(m: u8[136], len: u64) -> u8[32] {
    let st: u64[25] = [0; 25];
    for i in 0..17 {
        st[i] = load64_136(m, i * 8);
    }
    if len < 136 {
        let q = len >> 3;
        let r = (len & 7) << 3;
        st[q] = st[q] ^ (0x06 << r);
        st[16] = st[16] ^ (0x80 << 56);
        st = keccak_f(st);
    } else {
        st = keccak_f(st);
        st[0] = st[0] ^ 0x06;
        st[16] = st[16] ^ 0x8000000000000000;
        st = keccak_f(st);
    }
    return squeeze32(st);
}

fn load64_32(m: u8[32], o: u64) -> u64 {
    return (m[o] as u64)
        | ((m[o + 1] as u64) << 8)
        | ((m[o + 2] as u64) << 16)
        | ((m[o + 3] as u64) << 24)
        | ((m[o + 4] as u64) << 32)
        | ((m[o + 5] as u64) << 40)
        | ((m[o + 6] as u64) << 48)
        | ((m[o + 7] as u64) << 56);
}

fn sha3_256_32(m: u8[32]) -> u8[32] {
    let st: u64[25] = [0; 25];
    for i in 0..4 {
        st[i] = load64_32(m, i * 8);
    }
    st[4] = st[4] ^ 0x06;
    st[16] = st[16] ^ (0x80 << 56);
    st = keccak_f(st);
    return squeeze32(st);
}

fn w1_perm(a: u64[25], n: u64) -> u64[25] {
    let s: u64[25] = a;
    for i in 0..n {
        s = keccak_f(s);
    }
    return s;
}

fn w1_sha3_64(m: u8[136], n: u64) -> u8[32] {
    let cur: u8[136] = m;
    let d: u8[32] = sha3_256(cur, 64);
    for i in 1..n {
        cur[0] = cur[0] ^ d[0];
        d = sha3_256(cur, 64);
    }
    return d;
}
