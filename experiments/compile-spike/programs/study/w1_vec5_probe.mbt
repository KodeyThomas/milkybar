// Probe variant: the w1_vec5 round body with the round-constant injection
// removed, used to bound per-round lane-op cost. Not a Keccak permutation;
// outputs are not compared against native.
// Messages are zero-filled beyond `len`; all operations wrap as u64.

fn px_vxor_25(dst: u64[25], a: u64[25], b: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vandn_25(dst: u64[25], a: u64[25], b: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vrotl_25(dst: u64[25], src: u64[25], shifts: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vperm_25(dst: u64[25], src: u64[25], slen: u64, idx: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vperm_25_5(dst: u64[25], src: u64[5], slen: u64, idx: u64[25], n: u64) -> u64[25] {
    return dst;
}

fn px_vxor_5_5_5(dst: u64[5], a: u64[5], b: u64[5], n: u64) -> u64[5] {
    return dst;
}

fn px_vxor_5_25_5(dst: u64[5], a: u64[25], b: u64[5], n: u64) -> u64[5] {
    return dst;
}

fn px_vrotl_5(dst: u64[5], src: u64[5], shifts: u64[5], n: u64) -> u64[5] {
    return dst;
}

fn px_vperm_5_5_5(dst: u64[5], src: u64[5], slen: u64, idx: u64[5], n: u64) -> u64[5] {
    return dst;
}

fn px_vperm_5_25_5(dst: u64[5], src: u64[25], slen: u64, idx: u64[5], n: u64) -> u64[5] {
    return dst;
}

fn keccak_ops(a: u64[25]) -> u64[25] {
    let st: u64[25] = a;
    let idx_r1: u64[5] = [5, 6, 7, 8, 9];
    let idx_r2: u64[5] = [10, 11, 12, 13, 14];
    let idx_r3: u64[5] = [15, 16, 17, 18, 19];
    let idx_r4: u64[5] = [20, 21, 22, 23, 24];
    let idx_cl: u64[5] = [4, 0, 1, 2, 3];
    let idx_cr: u64[5] = [1, 2, 3, 4, 0];
    let idx_rep: u64[25] = [0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4, 0, 1, 2, 3, 4];
    let pi_idx: u64[25] = [0, 6, 12, 18, 24, 3, 9, 10, 16, 22, 1, 7, 13, 19, 20, 4, 5, 11, 17, 23, 2, 8, 14, 15, 21];
    let next1_idx: u64[25] = [1, 2, 3, 4, 0, 6, 7, 8, 9, 5, 11, 12, 13, 14, 10, 16, 17, 18, 19, 15, 21, 22, 23, 24, 20];
    let next2_idx: u64[25] = [2, 3, 4, 0, 1, 7, 8, 9, 5, 6, 12, 13, 14, 10, 11, 17, 18, 19, 15, 16, 22, 23, 24, 20, 21];
    let rho_pi: u64[25] = [0, 44, 43, 21, 14, 28, 20, 3, 45, 61, 1, 6, 25, 8, 18, 27, 36, 10, 15, 56, 62, 55, 39, 41, 2];
    let ones: u64[5] = [1; 5];
    let c: u64[5] = [0; 5];
    let d: u64[5] = [0; 5];
    let b: u64[25] = [0; 25];
    let tmp: u64[5] = [0; 5];
    let cl: u64[5] = [0; 5];
    let cr: u64[5] = [0; 5];
    let dexp: u64[25] = [0; 25];
    let b1: u64[25] = [0; 25];
    let b2: u64[25] = [0; 25];
    let t: u64[25] = [0; 25];
    for round in 0..24 {
        px_vperm_5_25_5(tmp, st, 25, idx_r1, 5);
        px_vxor_5_25_5(c, st, tmp, 5);
        px_vperm_5_25_5(tmp, st, 25, idx_r2, 5);
        px_vxor_5_5_5(c, c, tmp, 5);
        px_vperm_5_25_5(tmp, st, 25, idx_r3, 5);
        px_vxor_5_5_5(c, c, tmp, 5);
        px_vperm_5_25_5(tmp, st, 25, idx_r4, 5);
        px_vxor_5_5_5(c, c, tmp, 5);
        px_vperm_5_5_5(cl, c, 5, idx_cl, 5);
        px_vperm_5_5_5(cr, c, 5, idx_cr, 5);
        px_vrotl_5(cr, cr, ones, 5);
        px_vxor_5_5_5(d, cl, cr, 5);
        px_vperm_25_5(dexp, d, 5, idx_rep, 25);
        px_vxor_25(st, st, dexp, 25);
        px_vperm_25(b, st, 25, pi_idx, 25);
        px_vrotl_25(b, b, rho_pi, 25);
        px_vperm_25(b1, b, 25, next1_idx, 25);
        px_vperm_25(b2, b, 25, next2_idx, 25);
        px_vandn_25(t, b1, b2, 25);
        px_vxor_25(st, b, t, 25);
    }
    return st;
}

fn w1_perm(a: u64[25], n: u64) -> u64[25] {
    let s: u64[25] = a;
    for i in 0..n {
        s = keccak_ops(s);
    }
    return s;
}
