// W1: Keccak-f[1600] (24 rounds) and SHA3-256 for messages of 0..=136 bytes.
//
// The message buffer `m` passed to sha3_256 must be zero-filled beyond `len`.
// All operations use the toy language's wrapping u64 semantics.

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
    let rho: u64[25] = [
        0, 1, 62, 28, 27,
        36, 44, 6, 55, 20,
        3, 10, 43, 25, 39,
        41, 45, 15, 21, 8,
        18, 2, 61, 56, 14
    ];
    let c: u64[5] = [0; 5];
    let d: u64[5] = [0; 5];
    let b: u64[25] = [0; 25];
    for round in 0..24 {
        // theta
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = st[x + 5 * y] ^ d[x];
            }
        }
        // rho + pi
        for y in 0..5 {
            for x in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[x + 5 * y], rho[x + 5 * y]);
            }
        }
        // chi
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        // iota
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
