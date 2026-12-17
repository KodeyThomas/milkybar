//! Native Rust baseline for W2. Mirrors programs/w2.mbt: u32[8] little-endian
//! secp256k1 field arithmetic and Jacobian double-and-add.

const P: [u32; 8] = [
    0xFFFFFC2F, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF,
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
];

#[inline]
fn ge_p(r: &[u32; 8]) -> bool {
    for i in (0..8).rev() {
        if r[i] != P[i] {
            return r[i] > P[i];
        }
    }
    true
}

#[inline]
fn sub_p(r: &[u32; 8]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut borrow: u64 = 0;
    for i in 0..8 {
        let ai = r[i] as u64;
        let bi = (P[i] as u64) + borrow;
        if ai >= bi {
            out[i] = (ai - bi) as u32;
            borrow = 0;
        } else {
            out[i] = (0x1_0000_0000u64 + ai - bi) as u32;
            borrow = 1;
        }
    }
    out
}

#[inline]
fn add_p(r: &[u32; 8]) -> [u32; 8] {
    let mut out = [0u32; 8];
    let mut carry: u64 = 0;
    for i in 0..8 {
        let s = (r[i] as u64) + (P[i] as u64) + carry;
        out[i] = s as u32;
        carry = s >> 32;
    }
    out
}

#[inline]
pub fn fp_is_zero(a: &[u32; 8]) -> bool {
    a.iter().all(|&x| x == 0)
}

#[inline]
pub fn fp_add(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut r = [0u32; 8];
    let mut carry: u64 = 0;
    for i in 0..8 {
        let s = (a[i] as u64) + (b[i] as u64) + carry;
        r[i] = s as u32;
        carry = s >> 32;
    }
    if carry > 0 || ge_p(&r) {
        return sub_p(&r);
    }
    r
}

#[inline]
pub fn fp_sub(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut r = [0u32; 8];
    let mut borrow: u64 = 0;
    for i in 0..8 {
        let ai = a[i] as u64;
        let bi = (b[i] as u64) + borrow;
        if ai >= bi {
            r[i] = (ai - bi) as u32;
            borrow = 0;
        } else {
            r[i] = (0x1_0000_0000u64 + ai - bi) as u32;
            borrow = 1;
        }
    }
    if borrow > 0 {
        return add_p(&r);
    }
    r
}

fn fold_carry(r: &[u32; 8], carry_in: u64) -> [u32; 8] {
    let mut out = *r;
    let mut carry = carry_in;
    while carry > 0 {
        let v = (out[0] as u64) + carry * 977;
        out[0] = v as u32;
        let c2 = v >> 32;
        let v1 = (out[1] as u64) + carry + c2;
        out[1] = v1 as u32;
        let mut c3 = v1 >> 32;
        for i in 2..8 {
            let vi = (out[i] as u64) + c3;
            out[i] = vi as u32;
            c3 = vi >> 32;
        }
        carry = c3;
    }
    out
}

#[inline]
pub fn fp_mul(a: &[u32; 8], b: &[u32; 8]) -> [u32; 8] {
    let mut t = [0u32; 16];
    for i in 0..8 {
        let mut carry: u64 = 0;
        let ai = a[i] as u64;
        for j in 0..8 {
            let prod = ai * (b[j] as u64) + (t[i + j] as u64) + carry;
            t[i + j] = prod as u32;
            carry = prod >> 32;
        }
        t[i + 8] = carry as u32;
    }
    let mut w = [0u32; 10];
    let mut carry: u64 = 0;
    for i in 0..8 {
        let x = (t[8 + i] as u64) * 977 + carry;
        w[i] = x as u32;
        carry = x >> 32;
    }
    w[8] = carry as u32;
    let mut carry2: u64 = 0;
    for i in 0..8 {
        let x = (w[i + 1] as u64) + (t[8 + i] as u64) + carry2;
        w[i + 1] = x as u32;
        carry2 = x >> 32;
    }
    w[9] = carry2 as u32;
    let mut carry3: u64 = 0;
    for i in 0..8 {
        let x = (w[i] as u64) + (t[i] as u64) + carry3;
        w[i] = x as u32;
        carry3 = x >> 32;
    }
    let x8 = (w[8] as u64) + carry3;
    w[8] = x8 as u32;
    w[9] = ((w[9] as u64) + (x8 >> 32)) as u32;

    let h: u64 = (w[8] as u64) + ((w[9] as u64) << 32);
    let hc: u64 = h * 977;
    let mut out = [0u32; 8];
    let a0 = (w[0] as u64) + (hc & 0xFFFF_FFFF);
    out[0] = a0 as u32;
    let c0 = a0 >> 32;
    let a1 = (w[1] as u64) + (hc >> 32) + (h & 0xFFFF_FFFF) + c0;
    out[1] = a1 as u32;
    let c1 = a1 >> 32;
    let a2 = (w[2] as u64) + (h >> 32) + c1;
    out[2] = a2 as u32;
    let mut carry4 = a2 >> 32;
    for i in 3..8 {
        let ai = (w[i] as u64) + carry4;
        out[i] = ai as u32;
        carry4 = ai >> 32;
    }
    let r = fold_carry(&out, carry4);
    if ge_p(&r) {
        return sub_p(&r);
    }
    r
}

fn fp_inv(a: &[u32; 8]) -> [u32; 8] {
    let e: [u32; 8] = [
        0xFFFFFC2D, 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFF,
        0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF,
    ];
    let mut result = [1, 0, 0, 0, 0, 0, 0, 0];
    for i in 0..256 {
        let bitpos = 255 - i;
        let limb = bitpos >> 5;
        let b = (e[limb] >> ((bitpos & 31) as u32)) & 1;
        result = fp_mul(&result, &result);
        if b == 1 {
            result = fp_mul(&result, a);
        }
    }
    result
}

pub fn w2_modmul_chain(a: [u32; 8], b: [u32; 8], n: u64) -> [u32; 8] {
    let mut r = a;
    for _ in 0..n {
        r = fp_mul(&r, &b);
    }
    r
}

pub fn w2_scalarmult(k: [u32; 8], gx: [u32; 8], gy: [u32; 8]) -> [u32; 16] {
    let one = [1u32, 0, 0, 0, 0, 0, 0, 0];
    let mut x = [0u32; 8];
    let mut y = [0u32; 8];
    let mut z = [0u32; 8];
    for bi in 0..256 {
        let bitpos = 255 - bi;
        let limb = bitpos >> 5;
        let b = (k[limb] >> ((bitpos & 31) as u32)) & 1;
        let a = fp_mul(&x, &x);
        let bb = fp_mul(&y, &y);
        let c = fp_mul(&bb, &bb);
        let xb = fp_add(&x, &bb);
        let t1 = fp_mul(&xb, &xb);
        let t2 = fp_sub(&fp_sub(&t1, &a), &c);
        let d = fp_add(&t2, &t2);
        let e = fp_add(&fp_add(&a, &a), &a);
        let f = fp_mul(&e, &e);
        let x3 = fp_sub(&f, &fp_add(&d, &d));
        let t3 = fp_sub(&d, &x3);
        let t4 = fp_mul(&e, &t3);
        let c2 = fp_add(&c, &c);
        let c4 = fp_add(&c2, &c2);
        let c8 = fp_add(&c4, &c4);
        let y3 = fp_sub(&t4, &c8);
        let z3 = fp_mul(&fp_add(&y, &y), &z);
        x = x3;
        y = y3;
        z = z3;
        if b == 1 {
            if fp_is_zero(&z) {
                x = gx;
                y = gy;
                z = one;
            } else {
                let z1z1 = fp_mul(&z, &z);
                let u2 = fp_mul(&gx, &z1z1);
                let s2 = fp_mul(&gy, &fp_mul(&z, &z1z1));
                let h = fp_sub(&u2, &x);
                let hh = fp_mul(&h, &h);
                let i = fp_add(&fp_add(&hh, &hh), &fp_add(&hh, &hh));
                let j = fp_mul(&h, &i);
                let r = fp_add(&fp_sub(&s2, &y), &fp_sub(&s2, &y));
                let v = fp_mul(&x, &i);
                let x3b = fp_sub(&fp_sub(&fp_mul(&r, &r), &j), &fp_add(&v, &v));
                let yj = fp_mul(&y, &j);
                let y3b = fp_sub(&fp_mul(&r, &fp_sub(&v, &x3b)), &fp_add(&yj, &yj));
                let zh = fp_add(&z, &h);
                let z3b = fp_sub(&fp_sub(&fp_mul(&zh, &zh), &z1z1), &hh);
                x = x3b;
                y = y3b;
                z = z3b;
            }
        }
    }
    let zinv = fp_inv(&z);
    let zinv2 = fp_mul(&zinv, &zinv);
    let zinv3 = fp_mul(&zinv2, &zinv);
    let ax = fp_mul(&x, &zinv2);
    let ay = fp_mul(&y, &zinv3);
    let mut out = [0u32; 16];
    out[..8].copy_from_slice(&ax);
    out[8..].copy_from_slice(&ay);
    out
}
