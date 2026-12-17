// W3: WOTS+-like chain of hash calls. Each call is a full SHA3-256 of a
// 32-byte input (one Keccak-f[1600] permutation plus byte packing).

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
        for y in 0..5 {
            for x in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(st[x + 5 * y], rho[x + 5 * y]);
            }
        }
        for y in 0..5 {
            for x in 0..5 {
                st[x + 5 * y] = b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y]) & b[((x + 2) % 5) + 5 * y]);
            }
        }
        st[0] = st[0] ^ rc[round];
    }
    return st;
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
    let out: u8[32] = [0; 32];
    for i in 0..4 {
        let w = st[i];
        for j in 0..8 {
            out[i * 8 + j] = (w >> (j * 8)) as u8;
        }
    }
    return out;
}

fn w3_chain(seed: u8[32], n: u64) -> u8[32] {
    let x: u8[32] = seed;
    for i in 0..n {
        x = sha3_256_32(x);
    }
    return x;
}
