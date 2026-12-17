//! Independent reference interpreter for `vm-isa-1`, spec §10.1.
//!
//! Test-only code: a second, deliberately simple implementation of the same
//! specification, written without any of the production crate's arithmetic,
//! memory or gas helpers. Words are big-endian byte arrays; division is
//! bitwise long division; memory is a plain byte vector; gas is an explicit
//! counter. It is not verdict-authoritative and is never shipped as a user
//! execution path.
//!
//! The differential runner compares its outcome kind, output bytes and
//! `gas_used` against the production VM.

pub const W: usize = 32;

pub type Word = [u8; W];

pub fn zero() -> Word {
    [0u8; W]
}

pub fn one() -> Word {
    from_u64(1)
}

pub fn from_u64(v: u64) -> Word {
    let mut w = zero();
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn from_slice(b: &[u8]) -> Word {
    let mut w = zero();
    if b.len() >= W {
        w.copy_from_slice(&b[b.len() - W..]);
    } else {
        w[W - b.len()..].copy_from_slice(b);
    }
    w
}

pub fn is_zero(a: &Word) -> bool {
    a.iter().all(|x| *x == 0)
}

pub fn cmp(a: &Word, b: &Word) -> std::cmp::Ordering {
    a.cmp(b)
}

pub fn add(a: &Word, b: &Word) -> (Word, bool) {
    let mut r = zero();
    let mut carry = 0u16;
    for i in (0..W).rev() {
        let s = a[i] as u16 + b[i] as u16 + carry;
        r[i] = s as u8;
        carry = s >> 8;
    }
    (r, carry != 0)
}

pub fn sub(a: &Word, b: &Word) -> (Word, bool) {
    let mut r = zero();
    let mut borrow = 0i16;
    for i in (0..W).rev() {
        let s = a[i] as i16 - b[i] as i16 - borrow;
        r[i] = s as u8;
        borrow = if s < 0 { 1 } else { 0 };
    }
    (r, borrow != 0)
}

pub fn neg(a: &Word) -> Word {
    sub(&zero(), a).0
}

/// Schoolbook 32x32-byte product, byte accumulator.
pub fn mul(a: &Word, b: &Word) -> [u8; 2 * W] {
    let mut acc = [0u32; 2 * W];
    for i in (0..W).rev() {
        let mut carry = 0u32;
        for j in (0..W).rev() {
            let idx = i + j + 1;
            let t = acc[idx] + a[i] as u32 * b[j] as u32 + carry;
            acc[idx] = t & 0xFF;
            carry = t >> 8;
        }
        acc[i] = carry;
    }
    let mut out = [0u8; 2 * W];
    for i in 0..2 * W {
        out[i] = acc[i] as u8;
    }
    out
}

fn shl1(v: &mut [u8]) -> u8 {
    let mut carry = 0u8;
    for i in (0..v.len()).rev() {
        let c = v[i] >> 7;
        v[i] = (v[i] << 1) | carry;
        carry = c;
    }
    carry
}

fn bit_at(v: &[u8], bit: usize) -> u8 {
    (v[bit / 8] >> (7 - bit % 8)) & 1
}

/// Bitwise long division of big-endian byte strings; `v` must be non-zero.
pub fn divmod(u: &[u8], v: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let n = u.len();
    let mut vv = vec![0u8; n];
    vv[n - v.len()..].copy_from_slice(v);
    let v = vv.as_slice();
    let mut q = vec![0u8; n];
    let mut r = vec![0u8; n];
    for bit in 0..n * 8 {
        shl1(&mut r);
        r[n - 1] |= bit_at(u, bit);
        if r.as_slice() >= v {
            let (d, _) = sub_bytes(&r, v);
            r = d;
            q[bit / 8] |= 1 << (7 - bit % 8);
        }
    }
    (q, r)
}

fn sub_bytes(a: &[u8], b: &[u8]) -> (Vec<u8>, bool) {
    let n = a.len();
    let mut r = vec![0u8; n];
    let mut borrow = 0i16;
    for i in (0..n).rev() {
        let bi = if i >= n - b.len() {
            b[i - (n - b.len())]
        } else {
            0
        };
        let s = a[i] as i16 - bi as i16 - borrow;
        r[i] = s as u8;
        borrow = if s < 0 { 1 } else { 0 };
    }
    (r, borrow != 0)
}

pub fn wrapping_mul(a: &Word, b: &Word) -> Word {
    let p = mul(a, b);
    let mut r = zero();
    r.copy_from_slice(&p[W..]);
    r
}

pub fn mul_hi(a: &Word, b: &Word) -> Word {
    let p = mul(a, b);
    let mut r = zero();
    r.copy_from_slice(&p[..W]);
    r
}

pub fn div_rem(a: &Word, b: &Word) -> (Word, Word) {
    let (q, r) = divmod(a, b);
    (from_slice(&q), from_slice(&r))
}

pub fn addmod(a: &Word, b: &Word, n: &Word) -> Word {
    if is_zero(n) {
        return zero();
    }
    let (s, carry) = add(a, b);
    let mut wide = [0u8; W + 1];
    wide[1..].copy_from_slice(&s);
    wide[0] = carry as u8;
    let (_, r) = divmod(&wide, n);
    from_slice(&r)
}

pub fn mulmod(a: &Word, b: &Word, n: &Word) -> Word {
    if is_zero(n) {
        return zero();
    }
    let p = mul(a, b);
    let (_, r) = divmod(&p, n);
    from_slice(&r)
}

pub fn pow_mod_2_256(base: &Word, exp: &Word) -> Word {
    let mut result = one();
    let mut b = *base;
    let bits = (exp_bytes(exp) * 8) as usize;
    let skip = 256 - bits;
    // Square-and-multiply from the most significant exponent bit: at bit
    // position `i` the running power is base^(2^(255-i)).
    for i in (skip..256).rev() {
        if bit_at(exp, i) == 1 {
            result = wrapping_mul(&result, &b);
        }
        b = wrapping_mul(&b, &b);
    }
    result
}

/// Big-endian left shift: `out[i]` gathers bytes `a[i+k]` and `a[i+k+1]`.
pub fn shl(a: &Word, s: usize) -> Word {
    let k = s / 8;
    let b = s % 8;
    let mut out = zero();
    for (i, byte) in out.iter_mut().enumerate() {
        let j = i + k;
        let hi = if j < W { a[j] as u16 } else { 0 };
        let lo = if j + 1 < W { a[j + 1] as u16 } else { 0 };
        *byte = if b == 0 {
            hi as u8
        } else {
            ((hi << b) | (lo >> (8 - b))) as u8
        };
    }
    out
}

/// Big-endian logical right shift: `out[i]` gathers bytes `a[i-k]` and
/// `a[i-k-1]`.
pub fn shr(a: &Word, s: usize) -> Word {
    let k = s / 8;
    let b = s % 8;
    let mut out = zero();
    for (i, byte) in out.iter_mut().enumerate() {
        let j = i as isize - k as isize;
        let hi = if j >= 0 { a[j as usize] as u16 } else { 0 };
        let lo = if j >= 1 {
            a[(j - 1) as usize] as u16
        } else {
            0
        };
        *byte = if b == 0 {
            hi as u8
        } else {
            ((hi >> b) | (lo << (8 - b))) as u8
        };
    }
    out
}

pub fn is_neg(a: &Word) -> bool {
    a[0] & 0x80 != 0
}

pub fn signed_lt(a: &Word, b: &Word) -> bool {
    match (is_neg(a), is_neg(b)) {
        (true, false) => true,
        (false, true) => false,
        _ => cmp(a, b) == std::cmp::Ordering::Less,
    }
}

pub fn sdiv(a: &Word, b: &Word) -> Word {
    if is_zero(b) {
        return zero();
    }
    let (na, nb) = (is_neg(a), is_neg(b));
    let ua = if na { neg(a) } else { *a };
    let ub = if nb { neg(b) } else { *b };
    let (q, _) = div_rem(&ua, &ub);
    if na != nb { neg(&q) } else { q }
}

pub fn smod(a: &Word, b: &Word) -> Word {
    if is_zero(b) {
        return zero();
    }
    let na = is_neg(a);
    let ua = if na { neg(a) } else { *a };
    let ub = if is_neg(b) { neg(b) } else { *b };
    let (_, r) = div_rem(&ua, &ub);
    if na { neg(&r) } else { r }
}

pub fn rotl(a: &Word, s: usize) -> Word {
    let s = s % 256;
    if s == 0 {
        return *a;
    }
    let mut r = shl(a, s);
    let hi = shr(a, 256 - s);
    for i in 0..W {
        r[i] |= hi[i];
    }
    r
}

pub fn rotr(a: &Word, s: usize) -> Word {
    let s = s % 256;
    if s == 0 {
        return *a;
    }
    let mut r = shr(a, s);
    let lo = shl(a, 256 - s);
    for i in 0..W {
        r[i] |= lo[i];
    }
    r
}

// ---------------------------------------------------------------------------
// Interpreter

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RefOutcome {
    Success(Vec<u8>, u64),
    Revert(Vec<u8>, u64),
    Trap(&'static str, u32, u64),
    OutOfGas(u64),
}

#[derive(Clone, Copy)]
pub struct RefProfile {
    pub stack: u64,
    pub depth: u64,
    pub mem: u64,
    pub gas: u64,
}

impl RefProfile {
    pub fn default_profile() -> RefProfile {
        RefProfile {
            stack: 1024,
            depth: 256,
            mem: 64 * (1 << 20),
            gas: 10_000_000_000,
        }
    }
}

struct RefFrame {
    func: usize,
    pc: u32,
    stack: Vec<Word>,
    mem: Vec<u8>,
    returndata: Vec<u8>,
}

const FRAME_OVERHEAD: u64 = 64;

fn live(frames: &[RefFrame]) -> u64 {
    frames
        .iter()
        .map(|f| {
            FRAME_OVERHEAD
                + 32 * f.stack.len() as u64
                + f.mem.len() as u64
                + f.returndata.len() as u64
        })
        .sum()
}

fn words_of(bytes: u64) -> u64 {
    bytes.div_ceil(32)
}

fn c_mem(w: u64) -> u64 {
    3 * w + (w * w) / 512
}

fn memexp(old: u64, new: u64) -> u64 {
    let (a, b) = (words_of(old), words_of(new));
    if b <= a { 0 } else { c_mem(b) - c_mem(a) }
}

fn copy_gas(len: u64) -> u64 {
    3 * words_of(len)
}

fn exp_bytes(e: &Word) -> u64 {
    let first = match e.iter().position(|b| *b != 0) {
        Some(i) => i,
        None => return 0,
    };
    let bit_len = (W - first) as u64 * 8 - e[first].leading_zeros() as u64;
    bit_len.div_ceil(8)
}

fn read_u32(code: &[u8], pc: usize) -> u32 {
    u32::from_be_bytes([code[pc], code[pc + 1], code[pc + 2], code[pc + 3]])
}

fn len_of(op: u8) -> Option<usize> {
    Some(match op {
        0x00..=0x0B => 1,
        0x10..=0x19 | 0x1B..=0x1F => 1,
        0x3D | 0x3E => 1,
        0x50..=0x55 | 0x5B | 0x5E | 0x5F => 1,
        0x56 | 0x57 | 0xF0 => 5,
        0x60..=0x7F => 1 + (op - 0x60) as usize + 1,
        0x80..=0x9F => 1,
        0xF1 | 0xF3 | 0xFD => 1,
        0xFE => 2,
        _ => return None,
    })
}

fn need(op: u8) -> Option<u64> {
    Some(match op {
        0x08 | 0x09 | 0x3E | 0x5E => 3,
        0x50 | 0x51 | 0x54 | 0x55 | 0x57 | 0x15 | 0x19 => 1,
        0x80..=0x8F => (op - 0x80) as u64 + 1,
        0x90..=0x9F => (op - 0x90) as u64 + 2,
        0x01..=0x0B | 0x10..=0x14 | 0x16..=0x18 | 0x1B..=0x1F | 0x52 | 0x53 | 0xF3 | 0xFD => 2,
        _ => 0,
    })
}

struct RefVm<'a> {
    code: &'a [u8],
    funcs: Vec<(u32, u16, u16)>,
    region_end: Vec<u32>,
    p: RefProfile,
    frames: Vec<RefFrame>,
    gas_left: u64,
}

pub fn run(artifact: &[u8], entry: usize, args: &[Word], profile: RefProfile) -> RefOutcome {
    let func_count =
        u32::from_be_bytes([artifact[16], artifact[17], artifact[18], artifact[19]]) as usize;
    let code_len = u32::from_be_bytes([artifact[12], artifact[13], artifact[14], artifact[15]]);
    let mut funcs = Vec::new();
    for i in 0..func_count {
        let o = 24 + 16 * i;
        funcs.push((
            u32::from_be_bytes([
                artifact[o],
                artifact[o + 1],
                artifact[o + 2],
                artifact[o + 3],
            ]),
            u16::from_be_bytes([artifact[o + 4], artifact[o + 5]]),
            u16::from_be_bytes([artifact[o + 6], artifact[o + 7]]),
        ));
    }
    let code = &artifact[24 + 16 * func_count..];
    assert_eq!(code.len(), code_len as usize);
    let region_end = (0..funcs.len())
        .map(|i| {
            if i + 1 < funcs.len() {
                funcs[i + 1].0
            } else {
                code_len
            }
        })
        .collect();

    let entry_pc = funcs[entry].0;
    let mut vm = RefVm {
        code,
        funcs,
        region_end,
        p: profile,
        frames: vec![RefFrame {
            func: entry,
            pc: entry_pc,
            stack: args.to_vec(),
            mem: Vec::new(),
            returndata: Vec::new(),
        }],
        gas_left: profile.gas,
    };
    vm.run()
}

impl<'a> RefVm<'a> {
    fn used(&self) -> u64 {
        self.p.gas - self.gas_left
    }

    fn trap(&self, kind: &'static str, pc: u32) -> RefOutcome {
        RefOutcome::Trap(kind, pc, self.used())
    }

    fn charge(&mut self, cost: u64) -> Result<(), RefOutcome> {
        if self.gas_left < cost {
            return Err(RefOutcome::OutOfGas(self.p.gas));
        }
        self.gas_left -= cost;
        Ok(())
    }

    fn fi(&self) -> usize {
        self.frames.len() - 1
    }

    fn set_pc(&mut self, pc: u32) {
        let fi = self.frames.len() - 1;
        self.frames[fi].pc = pc;
    }

    fn live(&self) -> u64 {
        live(&self.frames)
    }

    fn push(&mut self, w: Word) {
        let fi = self.fi();
        self.frames[fi].stack.push(w);
    }

    fn pop(&mut self) -> Word {
        let fi = self.fi();
        self.frames[fi].stack.pop().unwrap()
    }

    fn end_of(&self, offset: &Word, len: u64, pc: u32) -> Result<u64, RefOutcome> {
        if cmp(offset, &from_u64(self.p.mem)) == std::cmp::Ordering::Greater {
            return Err(self.trap("MemoryLimit", pc));
        }
        let o = u64::from_be_bytes(offset[24..].try_into().unwrap());
        match o.checked_add(len) {
            Some(e) if e <= self.p.mem => Ok(e),
            _ => Err(self.trap("MemoryLimit", pc)),
        }
    }

    fn run(&mut self) -> RefOutcome {
        loop {
            match self.step() {
                Ok(()) => {}
                Err(o) => return o,
            }
        }
    }

    fn step(&mut self) -> Result<(), RefOutcome> {
        let pc = self.frames[self.fi()].pc;
        let op = *self
            .code
            .get(pc as usize)
            .ok_or_else(|| self.trap("InvalidOpcode", pc))?;
        let len = match len_of(op) {
            Some(l) => l,
            None => return Err(self.trap("InvalidOpcode", pc)),
        };
        if let Some(n) = need(op)
            && (self.frames[self.fi()].stack.len() as u64) < n
        {
            return Err(self.trap("StackUnderflow", pc));
        }
        let base = match op {
            0x00 | 0xFE => 0,
            0x5B => 1,
            0x50 | 0x5F | 0x3D => 2,
            0x56 => 8,
            0x57 => 10,
            0xF0 => 40,
            0xF1 => 5,
            0xF3 | 0xFD => 5,
            0x0A => 10,
            0x08 | 0x09 => 8,
            0x02 | 0x04 | 0x05 | 0x06 | 0x07 | 0x0B => 5,
            _ => 3,
        };
        self.charge(base)?;

        let next = pc + len as u32;
        match op {
            0x00 => return Err(RefOutcome::Success(Vec::new(), self.used())),
            0x50 => {
                self.pop();
                self.set_pc(next);
            }
            0x5B => self.set_pc(next),
            0x5F => {
                self.grow_check(1, pc)?;
                self.push(zero());
                self.set_pc(next);
            }
            0x60..=0x7F => {
                let n = op as usize - 0x60 + 1;
                self.grow_check(1, pc)?;
                let w = from_slice(&self.code[pc as usize + 1..pc as usize + 1 + n]);
                self.push(w);
                self.set_pc(next);
            }
            0x80..=0x8F => {
                let d = (op - 0x80) as usize;
                self.grow_check(1, pc)?;
                let fi = self.fi();
                let w = self.frames[fi].stack[self.frames[fi].stack.len() - 1 - d];
                self.push(w);
                self.set_pc(next);
            }
            0x90..=0x9F => {
                let d = (op - 0x90) as usize + 1;
                let fi = self.fi();
                let l = self.frames[fi].stack.len();
                self.frames[fi].stack.swap(l - 1, l - 1 - d);
                self.set_pc(next);
            }
            0x56 => {
                let t = read_u32(self.code, pc as usize + 1);
                if !self.jump_ok(t) {
                    return Err(self.trap("InvalidJump", pc));
                }
                self.set_pc(t);
            }
            0x57 => {
                let c = self.pop();
                let t = read_u32(self.code, pc as usize + 1);
                if is_zero(&c) {
                    self.set_pc(next);
                } else {
                    if !self.jump_ok(t) {
                        return Err(self.trap("InvalidJump", pc));
                    }
                    self.set_pc(t);
                }
            }
            0xF0 => {
                let idx = read_u32(self.code, pc as usize + 1) as usize;
                if idx >= self.funcs.len() {
                    return Err(self.trap("InvalidCallTarget", pc));
                }
                let (entry_pc, nargs, nrets) = self.funcs[idx];
                if self.frames.len() as u64 + 1 > self.p.depth {
                    return Err(self.trap("CallDepth", pc));
                }
                let h = self.frames[self.fi()].stack.len() as u64;
                if h < nargs as u64 {
                    return Err(self.trap("StackUnderflow", pc));
                }
                let h_after = h - nargs as u64 + nrets as u64 + 1;
                if h_after > self.p.stack {
                    return Err(self.trap("StackOverflow", pc));
                }
                let fi = self.fi();
                let caller_rd = self.frames[fi].returndata.len() as i64;
                let live_now = self.live() as i64;
                if live_now - caller_rd + FRAME_OVERHEAD as i64 > self.p.mem as i64 {
                    return Err(self.trap("MemoryLimit", pc));
                }
                if live_now - caller_rd + 32 * (h_after as i64 - h as i64) > self.p.mem as i64 {
                    return Err(self.trap("MemoryLimit", pc));
                }
                let split = self.frames[fi].stack.len() - nargs as usize;
                let args = self.frames[fi].stack.split_off(split);
                self.frames[fi].returndata.clear();
                self.frames[fi].pc = next;
                self.frames.push(RefFrame {
                    func: idx,
                    pc: entry_pc,
                    stack: args,
                    mem: Vec::new(),
                    returndata: Vec::new(),
                });
            }
            0xF1 => {
                let fi = self.fi();
                let nrets = self.funcs[self.frames[fi].func].2 as u64;
                if self.frames[fi].stack.len() as u64 != nrets {
                    return Err(self.trap("InvalidReturn", pc));
                }
                if fi == 0 {
                    return Err(RefOutcome::Success(Vec::new(), self.used()));
                }
                let rets = self.frames[fi].stack.clone();
                let total = FRAME_OVERHEAD
                    + 32 * self.frames[fi].stack.len() as u64
                    + self.frames[fi].mem.len() as u64
                    + self.frames[fi].returndata.len() as u64;
                let caller = fi - 1;
                if self.frames[caller].stack.len() as u64 + nrets + 1 > self.p.stack {
                    return Err(self.trap("StackOverflow", pc));
                }
                if self.live() - total + 32 * (nrets + 1) > self.p.mem {
                    return Err(self.trap("MemoryLimit", pc));
                }
                self.frames.pop();
                for w in rets {
                    self.push(w);
                }
                self.push(one());
                self.frames[caller].returndata.clear();
            }
            0xF3 | 0xFD => {
                let offset = self.pop();
                let size = self.pop();
                let fi = self.fi();
                let nested = fi > 0;
                let nrets_decl = self.funcs[self.frames[fi].func].2 as u64;
                let mut growth_plan: Option<(u64, u64, u64)> = None;
                let len_out = if is_zero(&size) {
                    0
                } else {
                    if cmp(&size, &from_u64(self.p.mem)) == std::cmp::Ordering::Greater {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                    let l = u64::from_be_bytes(size[24..].try_into().unwrap());
                    let end = self.end_of(&offset, l, pc)?;
                    let old = self.frames[fi].mem.len() as u64;
                    let new = words_of(end) * 32;
                    growth_plan = Some((old, new, memexp(old, new)));
                    l
                };
                // Step 2: stack and total-live-memory checks before any
                // dynamic gas is charged.
                if nested {
                    let caller = fi - 1;
                    if self.frames[caller].stack.len() as u64 + nrets_decl + 1 > self.p.stack {
                        return Err(self.trap("StackOverflow", pc));
                    }
                    let total = FRAME_OVERHEAD
                        + 32 * self.frames[fi].stack.len() as u64
                        + self.frames[fi].mem.len() as u64
                        + self.frames[fi].returndata.len() as u64;
                    if self.live() as i64 - total as i64
                        + len_out as i64
                        + 32 * (nrets_decl as i64 + 1)
                        > self.p.mem as i64
                    {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                } else {
                    let old = self.frames[fi].mem.len() as u64;
                    let new = growth_plan.map(|(_, n, _)| n).unwrap_or(old);
                    if self.live() - old + new + len_out > self.p.mem {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                }
                let out = match growth_plan {
                    None => Vec::new(),
                    Some((old, new, growth)) => {
                        self.charge(growth + copy_gas(len_out))?;
                        if new > old {
                            self.frames[fi].mem.resize(new as usize, 0);
                        }
                        let o = u64::from_be_bytes(offset[24..].try_into().unwrap()) as usize;
                        self.frames[fi].mem[o..o + len_out as usize].to_vec()
                    }
                };
                if op == 0xF3 {
                    return Err(RefOutcome::Success(out, self.used()));
                }
                if !nested {
                    return Err(RefOutcome::Revert(out, self.used()));
                }
                let caller = fi - 1;
                self.frames.pop();
                for _ in 0..nrets_decl {
                    self.push(zero());
                }
                self.push(zero());
                self.frames[caller].returndata = out;
            }
            0x3D => {
                self.grow_check(1, pc)?;
                let n = self.frames[self.fi()].returndata.len() as u64;
                self.push(from_u64(n));
                self.set_pc(next);
            }
            0x3E => {
                let dest = self.pop();
                let src = self.pop();
                let len = self.pop();
                if is_zero(&len) {
                    self.set_pc(next);
                    return Ok(());
                }
                let fi = self.fi();
                let rd = self.frames[fi].returndata.len() as u64;
                // Exact 256-bit src+len against the returndata size, before any
                // destination size or memory-cap decision.
                let (s_end_word, overflow) = add(&src, &len);
                if overflow || cmp(&s_end_word, &from_u64(rd)) == std::cmp::Ordering::Greater {
                    return Err(self.trap("ReturndataOutOfBounds", pc));
                }
                let s_end = u64::from_be_bytes(s_end_word[24..].try_into().unwrap());
                let s = u64::from_be_bytes(src[24..].try_into().unwrap());
                if cmp(&len, &from_u64(self.p.mem)) == std::cmp::Ordering::Greater {
                    return Err(self.trap("MemoryLimit", pc));
                }
                let l = u64::from_be_bytes(len[24..].try_into().unwrap());
                let end = self.end_of(&dest, l, pc)?;
                let old = self.frames[fi].mem.len() as u64;
                let new = words_of(end) * 32;
                self.charge(copy_gas(l) + memexp(old, new))?;
                if new > old {
                    self.frames[fi].mem.resize(new as usize, 0);
                }
                let d = u64::from_be_bytes(dest[24..].try_into().unwrap()) as usize;
                let bytes = self.frames[fi].returndata[s as usize..s_end as usize].to_vec();
                self.frames[fi].mem[d..d + l as usize].copy_from_slice(&bytes);
                self.set_pc(next);
            }
            0xFE => {
                let _reason = self.code[pc as usize + 1];
                return Err(self.trap("User", pc));
            }
            0x01
            | 0x02
            | 0x03
            | 0x04
            | 0x05
            | 0x06
            | 0x07
            | 0x0B
            | 0x10..=0x14
            | 0x16..=0x18
            | 0x1B..=0x1F => {
                let a = self.pop();
                let b = self.pop();
                let r = match op {
                    0x01 => add(&a, &b).0,
                    0x02 => wrapping_mul(&a, &b),
                    0x03 => sub(&a, &b).0,
                    0x04 => {
                        if is_zero(&b) {
                            zero()
                        } else {
                            div_rem(&a, &b).0
                        }
                    }
                    0x05 => sdiv(&a, &b),
                    0x06 => {
                        if is_zero(&b) {
                            zero()
                        } else {
                            div_rem(&a, &b).1
                        }
                    }
                    0x07 => smod(&a, &b),
                    0x0B => mul_hi(&a, &b),
                    0x10 => from_u64((cmp(&a, &b) == std::cmp::Ordering::Less) as u64),
                    0x11 => from_u64((cmp(&a, &b) == std::cmp::Ordering::Greater) as u64),
                    0x12 => from_u64(signed_lt(&a, &b) as u64),
                    0x13 => from_u64(signed_lt(&b, &a) as u64),
                    0x14 => from_u64((a == b) as u64),
                    0x16 => std::array::from_fn(|i| a[i] & b[i]),
                    0x17 => std::array::from_fn(|i| a[i] | b[i]),
                    0x18 => std::array::from_fn(|i| a[i] ^ b[i]),
                    0x1B => {
                        let sh = u64::from_be_bytes(a[24..].try_into().unwrap());
                        if cmp(&a, &from_u64(256)) == std::cmp::Ordering::Less {
                            shl(&b, sh as usize)
                        } else {
                            zero()
                        }
                    }
                    0x1C => {
                        let sh = u64::from_be_bytes(a[24..].try_into().unwrap());
                        if cmp(&a, &from_u64(256)) == std::cmp::Ordering::Less {
                            shr(&b, sh as usize)
                        } else {
                            zero()
                        }
                    }
                    0x1D => {
                        let sh = u64::from_be_bytes(a[24..].try_into().unwrap());
                        if cmp(&a, &from_u64(256)) == std::cmp::Ordering::Less {
                            if is_neg(&b) {
                                let mut r = shr(&b, sh as usize);
                                let fill = shl(&[0xFFu8; W], 256 - sh as usize);
                                for i in 0..W {
                                    r[i] |= fill[i];
                                }
                                r
                            } else {
                                shr(&b, sh as usize)
                            }
                        } else if is_neg(&b) {
                            [0xFFu8; W]
                        } else {
                            zero()
                        }
                    }
                    0x1E => {
                        let sh = u64::from_be_bytes(a[24..].try_into().unwrap());
                        rotl(&b, sh as usize)
                    }
                    0x1F => {
                        let sh = u64::from_be_bytes(a[24..].try_into().unwrap());
                        rotr(&b, sh as usize)
                    }
                    _ => unreachable!(),
                };
                self.push(r);
                self.set_pc(next);
            }
            0x15 => {
                let a = self.pop();
                self.push(from_u64(is_zero(&a) as u64));
                self.set_pc(next);
            }
            0x19 => {
                let a = self.pop();
                self.push(std::array::from_fn(|i| !a[i]));
                self.set_pc(next);
            }
            0x08 | 0x09 => {
                let a = self.pop();
                let b = self.pop();
                let n = self.pop();
                let r = if op == 0x08 {
                    addmod(&a, &b, &n)
                } else {
                    mulmod(&a, &b, &n)
                };
                self.push(r);
                self.set_pc(next);
            }
            0x0A => {
                let base_ = self.pop();
                let e = self.pop();
                self.charge(50 * exp_bytes(&e))?;
                self.push(pow_mod_2_256(&base_, &e));
                self.set_pc(next);
            }
            0x51 | 0x52 | 0x53 | 0x54 | 0x55 | 0x5E => {
                self.mem_op(op, pc, next)?;
            }
            _ => return Err(self.trap("InvalidOpcode", pc)),
        }
        Ok(())
    }

    fn grow_check(&self, count: u64, pc: u32) -> Result<(), RefOutcome> {
        if self.frames[self.fi()].stack.len() as u64 + count > self.p.stack {
            return Err(self.trap("StackOverflow", pc));
        }
        if self.live() + 32 * count > self.p.mem {
            return Err(self.trap("MemoryLimit", pc));
        }
        Ok(())
    }

    fn mem_op(&mut self, op: u8, pc: u32, next: u32) -> Result<(), RefOutcome> {
        let fi = self.fi();
        match op {
            0x51 => {
                let offset = self.pop();
                let end = self.end_of(&offset, 32, pc)?;
                let old = self.frames[fi].mem.len() as u64;
                let new = words_of(end) * 32;
                self.charge(memexp(old, new))?;
                if new > old {
                    self.frames[fi].mem.resize(new as usize, 0);
                }
                let o = u64::from_be_bytes(offset[24..].try_into().unwrap()) as usize;
                let w: Word = self.frames[fi].mem[o..o + 32].try_into().unwrap();
                self.push(w);
            }
            0x52 => {
                let offset = self.pop();
                let value = self.pop();
                let end = self.end_of(&offset, 32, pc)?;
                let old = self.frames[fi].mem.len() as u64;
                let new = words_of(end) * 32;
                self.charge(memexp(old, new))?;
                if new > old {
                    self.frames[fi].mem.resize(new as usize, 0);
                }
                let o = u64::from_be_bytes(offset[24..].try_into().unwrap()) as usize;
                self.frames[fi].mem[o..o + 32].copy_from_slice(&value);
            }
            0x53 => {
                let offset = self.pop();
                let value = self.pop();
                let end = self.end_of(&offset, 1, pc)?;
                let old = self.frames[fi].mem.len() as u64;
                let new = words_of(end) * 32;
                self.charge(memexp(old, new))?;
                if new > old {
                    self.frames[fi].mem.resize(new as usize, 0);
                }
                let o = u64::from_be_bytes(offset[24..].try_into().unwrap()) as usize;
                self.frames[fi].mem[o] = value[31];
            }
            0x54 => {
                let offset = self.pop();
                let end = self.end_of(&offset, 1, pc)?;
                let old = self.frames[fi].mem.len() as u64;
                let new = words_of(end) * 32;
                self.charge(memexp(old, new))?;
                if new > old {
                    self.frames[fi].mem.resize(new as usize, 0);
                }
                let o = u64::from_be_bytes(offset[24..].try_into().unwrap()) as usize;
                let b = self.frames[fi].mem[o];
                self.push(from_u64(b as u64));
            }
            0x55 => {
                let size = self.pop();
                if !is_zero(&size) {
                    if cmp(&size, &from_u64(self.p.mem)) == std::cmp::Ordering::Greater {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                    let l = u64::from_be_bytes(size[24..].try_into().unwrap());
                    let old = self.frames[fi].mem.len() as u64;
                    let new = words_of(l) * 32;
                    if self.live() - old + new > self.p.mem {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                    self.charge(memexp(old, new))?;
                    if new > old {
                        self.frames[fi].mem.resize(new as usize, 0);
                    }
                }
            }
            0x5E => {
                let dst = self.pop();
                let src = self.pop();
                let len = self.pop();
                if !is_zero(&len) {
                    if cmp(&len, &from_u64(self.p.mem)) == std::cmp::Ordering::Greater {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                    let l = u64::from_be_bytes(len[24..].try_into().unwrap());
                    let se = self.end_of(&src, l, pc)?;
                    let de = self.end_of(&dst, l, pc)?;
                    let old = self.frames[fi].mem.len() as u64;
                    let new = words_of(se.max(de)) * 32;
                    if self.live() - old + new > self.p.mem {
                        return Err(self.trap("MemoryLimit", pc));
                    }
                    self.charge(copy_gas(l) + memexp(old, new))?;
                    if new > old {
                        self.frames[fi].mem.resize(new as usize, 0);
                    }
                    let s = u64::from_be_bytes(src[24..].try_into().unwrap()) as usize;
                    let d = u64::from_be_bytes(dst[24..].try_into().unwrap()) as usize;
                    let bytes: Vec<u8> = self.frames[fi].mem[s..s + l as usize].to_vec();
                    self.frames[fi].mem[d..d + l as usize].copy_from_slice(&bytes);
                }
            }
            _ => unreachable!(),
        }
        self.set_pc(next);
        Ok(())
    }

    fn jump_ok(&self, target: u32) -> bool {
        let f = self.frames[self.fi()].func;
        target >= self.funcs[f].0
            && target < self.region_end[f]
            && (target as usize) < self.code.len()
            && self.code[target as usize] == 0x5B
    }
}
