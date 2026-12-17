// W2: secp256k1 field arithmetic and Jacobian double-and-add scalar
// multiplication, written entirely in the toy language.
//
// Field elements are u32[8] arrays in little-endian limb order.
// p = 2^256 - 2^32 - 977.

fn px_mul64_lo(a: u64, b: u64) -> u64 {
    return 0;
}

fn px_mul64_hi(a: u64, b: u64) -> u64 {
    return 0;
}

fn ge_p(r: u32[8]) -> bool {
    let p: u32[8] = [0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF];
    if r[7] != p[7] { return r[7] > p[7]; }
    if r[6] != p[6] { return r[6] > p[6]; }
    if r[5] != p[5] { return r[5] > p[5]; }
    if r[4] != p[4] { return r[4] > p[4]; }
    if r[3] != p[3] { return r[3] > p[3]; }
    if r[2] != p[2] { return r[2] > p[2]; }
    if r[1] != p[1] { return r[1] > p[1]; }
    if r[0] != p[0] { return r[0] > p[0]; }
    return true;
}

fn sub_p(r: u32[8]) -> u32[8] {
    let p: u32[8] = [0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF];
    let out: u32[8] = [0; 8];
    let borrow: u64 = 0;
    for i in 0..8 {
        let ai = r[i] as u64;
        let bi = (p[i] as u64) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u32;
            borrow = 0;
        } else {
            out[i] = (0x100000000 + ai - bi) as u32;
            borrow = 1;
        }
    }
    return out;
}

fn add_p(r: u32[8]) -> u32[8] {
    let p: u32[8] = [0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF];
    let out: u32[8] = [0; 8];
    let carry: u64 = 0;
    for i in 0..8 {
        let s = (r[i] as u64) + (p[i] as u64) + carry;
        out[i] = s as u32;
        carry = s >> 32;
    }
    return out;
}

fn fp_is_zero(a: u32[8]) -> bool {
    return a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0 && a[4] == 0 && a[5] == 0 && a[6] == 0 && a[7] == 0;
}

fn fp_add(a: u32[8], b: u32[8]) -> u32[8] {
    let r: u32[8] = [0; 8];
    let carry: u64 = 0;
    for i in 0..8 {
        let s = (a[i] as u64) + (b[i] as u64) + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
    if carry > 0 {
        return sub_p(r);
    }
    if ge_p(r) {
        return sub_p(r);
    }
    return r;
}

fn fp_sub(a: u32[8], b: u32[8]) -> u32[8] {
    let r: u32[8] = [0; 8];
    let borrow: u64 = 0;
    for i in 0..8 {
        let ai = a[i] as u64;
        let bi = (b[i] as u64) + borrow;
        if ai >= bi {
            r[i] = (ai - bi) as u32;
            borrow = 0;
        } else {
            r[i] = (0x100000000 + ai - bi) as u32;
            borrow = 1;
        }
    }
    if borrow > 0 {
        return add_p(r);
    }
    return r;
}

fn fold_carry(r: u32[8], carry_in: u64) -> u32[8] {
    let out: u32[8] = r;
    let carry: u64 = carry_in;
    while carry > 0 {
        let v: u64 = (out[0] as u64) + px_mul64_lo(carry, 977);
        out[0] = v as u32;
        let c2: u64 = v >> 32;
        let v1: u64 = (out[1] as u64) + carry + c2;
        out[1] = v1 as u32;
        let c3: u64 = v1 >> 32;
        let i = 2;
        while i < 8 {
            let vi: u64 = (out[i] as u64) + c3;
            out[i] = vi as u32;
            c3 = vi >> 32;
            i = i + 1;
        }
        carry = c3;
    }
    return out;
}

fn fp_mul(a: u32[8], b: u32[8]) -> u32[8] {
    let t: u32[16] = [0; 16];
    for i in 0..8 {
        let carry: u64 = 0;
        let ai = a[i] as u64;
        for j in 0..8 {
            let prod = px_mul64_lo(ai, b[j] as u64) + (t[i + j] as u64) + carry;
            t[i + j] = prod as u32;
            carry = prod >> 32;
        }
        t[i + 8] = carry as u32;
    }
    // w = hi * 977 + (hi << 32) + lo, where hi = t[8..16], lo = t[0..8]
    let w: u32[10] = [0; 10];
    let carry: u64 = 0;
    for i in 0..8 {
        let x = px_mul64_lo(t[8 + i] as u64, 977) + carry;
        w[i] = x as u32;
        carry = x >> 32;
    }
    w[8] = carry as u32;
    let carry2: u64 = 0;
    for i in 0..8 {
        let x = (w[i + 1] as u64) + (t[8 + i] as u64) + carry2;
        w[i + 1] = x as u32;
        carry2 = x >> 32;
    }
    w[9] = carry2 as u32;
    let carry3: u64 = 0;
    for i in 0..8 {
        let x = (w[i] as u64) + (t[i] as u64) + carry3;
        w[i] = x as u32;
        carry3 = x >> 32;
    }
    let x8 = (w[8] as u64) + carry3;
    w[8] = x8 as u32;
    w[9] = ((w[9] as u64) + (x8 >> 32)) as u32;

    // Fold w_hi = w[8] + w[9]*2^32: result = w_lo + w_hi * (2^32 + 977)
    let h: u64 = (w[8] as u64) + ((w[9] as u64) << 32);
    let hc: u64 = px_mul64_lo(h, 977);
    let out: u32[8] = [0; 8];
    let a0: u64 = (w[0] as u64) + (hc & 0xFFFFFFFF);
    out[0] = a0 as u32;
    let c0: u64 = a0 >> 32;
    let a1: u64 = (w[1] as u64) + (hc >> 32) + (h & 0xFFFFFFFF) + c0;
    out[1] = a1 as u32;
    let c1: u64 = a1 >> 32;
    let a2: u64 = (w[2] as u64) + (h >> 32) + c1;
    out[2] = a2 as u32;
    let c2: u64 = a2 >> 32;
    let carry4: u64 = c2;
    for i in 3..8 {
        let ai = (w[i] as u64) + carry4;
        out[i] = ai as u32;
        carry4 = ai >> 32;
    }
    let r = fold_carry(out, carry4);
    if ge_p(r) {
        return sub_p(r);
    }
    return r;
}

fn fp_inv(a: u32[8]) -> u32[8] {
    let e: u32[8] = [0xFFFFFC2D, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF];
    let result: u32[8] = [1, 0, 0, 0, 0, 0, 0, 0];
    for i in 0..256 {
        let bitpos = 255 - i;
        let limb = bitpos >> 5;
        let b = (e[limb] >> ((bitpos & 31) as u32)) & 1;
        result = fp_mul(result, result);
        if b == 1 {
            result = fp_mul(result, a);
        }
    }
    return result;
}

fn w2_modmul_chain(a: u32[8], b: u32[8], n: u64) -> u32[8] {
    let r: u32[8] = a;
    for i in 0..n {
        r = fp_mul(r, b);
    }
    return r;
}

fn w2_scalarmult(k: u32[8], gx: u32[8], gy: u32[8]) -> u32[16] {
    let one: u32[8] = [1, 0, 0, 0, 0, 0, 0, 0];
    let X: u32[8] = [0; 8];
    let Y: u32[8] = [0; 8];
    let Z: u32[8] = [0; 8];
    for bi in 0..256 {
        let bitpos = 255 - bi;
        let limb = bitpos >> 5;
        let b = (k[limb] >> ((bitpos & 31) as u32)) & 1;
        // Jacobian doubling (a = 0)
        let A = fp_mul(X, X);
        let B = fp_mul(Y, Y);
        let C = fp_mul(B, B);
        let XB = fp_add(X, B);
        let t1 = fp_mul(XB, XB);
        let t2 = fp_sub(fp_sub(t1, A), C);
        let D = fp_add(t2, t2);
        let E = fp_add(fp_add(A, A), A);
        let F = fp_mul(E, E);
        let X3 = fp_sub(F, fp_add(D, D));
        let t3 = fp_sub(D, X3);
        let t4 = fp_mul(E, t3);
        let C2 = fp_add(C, C);
        let C4 = fp_add(C2, C2);
        let C8 = fp_add(C4, C4);
        let Y3 = fp_sub(t4, C8);
        let Z3 = fp_mul(fp_add(Y, Y), Z);
        X = X3;
        Y = Y3;
        Z = Z3;
        if b == 1 {
            if fp_is_zero(Z) {
                X = gx;
                Y = gy;
                Z = one;
            } else {
                let Z1Z1 = fp_mul(Z, Z);
                let U2 = fp_mul(gx, Z1Z1);
                let S2 = fp_mul(gy, fp_mul(Z, Z1Z1));
                let H = fp_sub(U2, X);
                let HH = fp_mul(H, H);
                let I = fp_add(fp_add(HH, HH), fp_add(HH, HH));
                let J = fp_mul(H, I);
                let r = fp_add(fp_sub(S2, Y), fp_sub(S2, Y));
                let V = fp_mul(X, I);
                let X3b = fp_sub(fp_sub(fp_mul(r, r), J), fp_add(V, V));
                let YJ = fp_mul(Y, J);
                let Y3b = fp_sub(fp_mul(r, fp_sub(V, X3b)), fp_add(YJ, YJ));
                let ZH = fp_add(Z, H);
                let Z3b = fp_sub(fp_sub(fp_mul(ZH, ZH), Z1Z1), HH);
                X = X3b;
                Y = Y3b;
                Z = Z3b;
            }
        }
    }
    let Zinv = fp_inv(Z);
    let Zinv2 = fp_mul(Zinv, Zinv);
    let Zinv3 = fp_mul(Zinv2, Zinv);
    let ax = fp_mul(X, Zinv2);
    let ay = fp_mul(Y, Zinv3);
    let out: u32[16] = [0; 16];
    for i in 0..8 {
        out[i] = ax[i];
        out[8 + i] = ay[i];
    }
    return out;
}
