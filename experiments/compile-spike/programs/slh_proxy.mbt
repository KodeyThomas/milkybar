// SLH-DSA-128s-scale static-buffer footprint proxy (NOT a signature implementation).
// Arrays approximate FIPS 205 SLH-DSA-128s quantities: n=16, len=35,
// FORS-scale signature array 2912 B (k=14, a=12), two HT-scale arrays of
// 1974 B each (<=4096-byte toy arrays), plus pk/sk/WOTS/working/tree buffers.
// The program touches every byte so the S2b VM expands and measures its
// memory/stack high-water marks. This is a resource-sizing proxy only; it
// computes no hashes/signature and is not a full FIPS 205 encoding.

fn mix32(x: u8[32], k: u64) -> u8[32] {
    let y: u8[32] = x;
    for i in 0..32 {
        y[i] = (y[i] ^ ((k + (i as u64)) as u8));
    }
    return y;
}

fn slh_proxy(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let sig_fors: u8[2912] = [0; 2912];
    let sig_ht0: u8[1974] = [0; 1974];
    let sig_ht1: u8[1974] = [0; 1974];
    let pk: u8[32] = [0; 32];
    let sk: u8[64] = [0; 64];
    let wots_sig: u8[560] = [0; 560];
    let wots_tmp: u8[32] = [0; 32];
    let hash_buf: u8[64] = [0; 64];
    let tree_stack: u8[2048] = [0; 2048];

    for i in 0..2912 {
        sig_fors[i] = ((seed as u8) ^ (i as u8));
    }
    for i in 0..1974 {
        sig_ht0[i] = ((seed as u8) ^ (i as u8)) ^ (17 as u8);
        sig_ht1[i] = ((seed as u8) + (i as u8)) ^ (34 as u8);
    }
    for i in 0..560 {
        wots_sig[i] = ((seed as u8) ^ (i as u8)) ^ (51 as u8);
    }
    for i in 0..64 {
        sk[i] = ((seed as u8) + (i as u8)) ^ (68 as u8);
        hash_buf[i] = ((seed as u8) ^ (i as u8)) ^ (85 as u8);
    }
    for i in 0..2048 {
        tree_stack[i] = ((seed as u8) + (i as u8)) ^ (102 as u8);
    }

    wots_tmp = mix32(pk, seed);
    pk = mix32(wots_tmp, seed + 1);
    wots_tmp = mix32(pk, seed + 2);

    let s: u64 = 0;
    for i in 0..2912 {
        s = s ^ (sig_fors[i] as u64);
    }
    for i in 0..1974 {
        s = s ^ (sig_ht0[i] as u64);
        s = s ^ (sig_ht1[i] as u64);
    }
    for i in 0..560 {
        s = s ^ (wots_sig[i] as u64);
    }
    for i in 0..64 {
        s = s ^ (sk[i] as u64);
        s = s ^ (hash_buf[i] as u64);
    }
    for i in 0..2048 {
        s = s ^ (tree_stack[i] as u64);
    }
    for i in 0..32 {
        s = s ^ (pk[i] as u64);
        s = s ^ (wots_tmp[i] as u64);
    }
    acc[0] = s;
    acc[1] = 7856;
    acc[2] = 2912;
    acc[3] = 3948;
    acc[4] = 560;
    acc[5] = 32;
    acc[6] = 64;
    acc[7] = 0;
    return acc;
}
