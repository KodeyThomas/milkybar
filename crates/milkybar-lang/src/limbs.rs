#[inline]
pub(crate) fn add(a: &mut [u64], b: &[u64]) -> bool {
    let mut carry = false;
    let (low, high) = a.split_at_mut(b.len());
    for (a, b) in low.iter_mut().zip(b) {
        let (sum, c1) = a.overflowing_add(*b);
        let (sum, c2) = sum.overflowing_add(u64::from(carry));
        *a = sum;
        carry = c1 | c2;
    }
    for a in high {
        (*a, carry) = a.overflowing_add(u64::from(carry));
    }
    carry
}

#[inline]
pub(crate) fn sub(a: &mut [u64], b: &[u64]) -> bool {
    let mut borrow = false;
    let (low, high) = a.split_at_mut(b.len());
    for (a, b) in low.iter_mut().zip(b) {
        let (diff, b1) = a.overflowing_sub(*b);
        let (diff, b2) = diff.overflowing_sub(u64::from(borrow));
        *a = diff;
        borrow = b1 | b2;
    }
    for a in high {
        (*a, borrow) = a.overflowing_sub(u64::from(borrow));
    }
    borrow
}

#[inline]
pub(crate) fn mul(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    for (i, a) in a.iter().enumerate() {
        let mut carry = 0u128;
        for (j, b) in b.iter().enumerate() {
            let cur = u128::from(out[i + j]) + u128::from(*a) * u128::from(*b) + carry;
            out[i + j] = cur as u64;
            carry = cur >> 64;
        }
        out[i + b.len()] = carry as u64;
    }
}

#[inline]
pub(crate) fn shl(a: &[u64], shift: u32, out: &mut [u64]) {
    let mut carry = 0;
    for (a, out) in a.iter().zip(out.iter_mut()) {
        let wide = u128::from(*a) << shift;
        *out = wide as u64 | carry;
        carry = (wide >> 64) as u64;
    }
    if let Some(top) = out.get_mut(a.len()) {
        *top = carry;
    }
}

#[inline]
pub(crate) fn shr(a: &mut [u64], shift: u32) {
    let mut carry = 0;
    for a in a.iter_mut().rev() {
        let wide = u128::from(*a) << 64 >> shift;
        *a = (wide >> 64) as u64 | carry;
        carry = wide as u64;
    }
}

/// Divides `u` by `v`, leaving the remainder in the low limbs of `u`. The top bit of `v` must be
/// set, and the top `v.len()` limbs of `u` must be below `v`.
#[inline]
pub(crate) fn div_rem(u: &mut [u64], v: &[u64], q: &mut [u64]) {
    let n = v.len();
    for j in (0..u.len() - n).rev() {
        let (top, lead) = (
            u128::from(u[j + n]) << 64 | u128::from(u[j + n - 1]),
            u128::from(v[n - 1]),
        );
        let mut digit = top / lead;
        let mut rest = top - digit * lead;
        while digit >> 64 != 0
            || n > 1 && digit * u128::from(v[n - 2]) > (rest << 64 | u128::from(u[j + n - 2]))
        {
            digit -= 1;
            rest += lead;
            if rest >> 64 != 0 {
                break;
            }
        }
        let mut borrow = 0u128;
        for (u, v) in u[j..].iter_mut().zip(v) {
            let p = digit * u128::from(*v) + borrow;
            let (diff, under) = u.overflowing_sub(p as u64);
            *u = diff;
            borrow = (p >> 64) + u128::from(under);
        }
        let (diff, negative) = u[j + n].overflowing_sub(borrow as u64);
        u[j + n] = diff;
        if negative {
            digit -= 1;
            add(&mut u[j..=j + n], v);
        }
        q[j] = digit as u64;
    }
}
