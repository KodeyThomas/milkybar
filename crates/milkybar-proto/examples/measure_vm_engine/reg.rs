//! A register engine for verified `vm-isa-2` code, as a measurement prototype
//! (`crates/milkybar-vm/README.md`, "Execution engine (design)").
//!
//! [`translate`] turns each function's stack code into register code once per artifact. The
//! verifier gives every instruction one exact stack height, so stack slot `i` is register `i`;
//! `PUSH`, `DUP`, `SWAP` and `POP` become operands, a compare feeding `JUMPI` becomes one
//! branch, and a basic block's static gas is charged on entry. [`Exec::run`] must return the
//! `Outcome` of `VerifiedArtifact::execute`, `gas_used` included; `main.rs` checks that on
//! every call it times.
//!
//! Not implemented, by design of a prototype: it panics on a trap, on out-of-gas and at the
//! profile's memory and call-depth limits, and it reports no `Event`s. The design leaves those
//! to the reference loop, entered at a block boundary, where slot `i` is register `i` again.
use std::collections::HashMap;

use milkybar_vm::gas::{self, memexp};
use milkybar_vm::{Outcome, Profile, RevertOrigin, U256, VerifiedArtifact, opcode, precompile};

const K: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Op {
    Enter,
    Mov,
    Add,
    Sub,
    Mul,
    Lt,
    Gt,
    Eq,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    BinSlow,
    IsZero,
    Not,
    Load,
    Store,
    Load8,
    Store8,
    Jmp,
    Jnz,
    Jz,
    JLt,
    JGe,
    Call,
    Ret,
    Stk,
}

/// `d`, `a`, `b`: a register, or with bit 31 a constant. `c`: an opcode, a height or a target.
#[derive(Clone, Copy, Debug)]
struct Ins {
    op: Op,
    d: u32,
    a: u32,
    b: u32,
    c: u32,
}

struct Func {
    code: Vec<Ins>,
    /// Original pc and stack height before each instruction, for the slow paths.
    meta: Vec<(u32, u32)>,
    nregs: usize,
    nargs: usize,
    margs: bool,
    mrets: bool,
    entry_pc: u32,
}

pub struct Module {
    funcs: Vec<Func>,
    consts: Vec<U256>,
    pub stack_ins: usize,
    pub reg_ins: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Opnd {
    Const(u32),
    Reg(u32),
}

impl Opnd {
    fn enc(self) -> u32 {
        match self {
            Opnd::Const(i) => K | i,
            Opnd::Reg(r) => r,
        }
    }
}

struct Tr<'a> {
    consts: &'a mut Vec<U256>,
    cmap: &'a mut HashMap<U256, u32>,
    out: Vec<Ins>,
    meta: Vec<(u32, u32)>,
    stack: Vec<Opnd>,
    max_stack: u32,
    ntemps: u32,
    next_temp: u32,
    /// Index of the open block's `Enter`, with its gas and highest stack so far.
    enter: usize,
    gas: u64,
    maxh: u32,
    pc: u32,
    h: u32,
}

impl Tr<'_> {
    fn konst(&mut self, v: U256) -> Opnd {
        let n = self.consts.len() as u32;
        let i = *self.cmap.entry(v).or_insert_with(|| {
            self.consts.push(v);
            n
        });
        Opnd::Const(i)
    }

    fn emit(&mut self, op: Op, d: u32, a: u32, b: u32, c: u32) {
        self.out.push(Ins { op, d, a, b, c });
        self.meta.push((self.pc, self.h));
    }

    fn temp(&mut self) -> u32 {
        let t = self.max_stack + self.next_temp;
        self.next_temp += 1;
        self.ntemps = self.ntemps.max(self.next_temp);
        t
    }

    /// Before register `r` is overwritten: any stack entry (or `extra` operand) that still
    /// reads it moves to a temporary.
    fn free(&mut self, r: u32, extra: &mut [Opnd]) {
        let used = self
            .stack
            .iter()
            .chain(extra.iter())
            .any(|o| *o == Opnd::Reg(r));
        if used {
            let t = self.temp();
            self.emit(Op::Mov, t, r, 0, 0);
            for o in self.stack.iter_mut().chain(extra.iter_mut()) {
                if *o == Opnd::Reg(r) {
                    *o = Opnd::Reg(t);
                }
            }
        }
    }

    /// The register for a result pushed now: its own stack slot.
    fn result(&mut self) -> u32 {
        let r = self.stack.len() as u32;
        self.free(r, &mut []);
        self.stack.push(Opnd::Reg(r));
        self.maxh = self.maxh.max(self.stack.len() as u32);
        r
    }

    /// Make slot `i` hold register `i` for every `i`; `extra` operands stay readable.
    fn flush(&mut self, extra: &mut [Opnd]) {
        for i in 0..self.stack.len() {
            if self.stack[i] != Opnd::Reg(i as u32) {
                self.free(i as u32, extra);
            }
        }
        for i in 0..self.stack.len() {
            if self.stack[i] != Opnd::Reg(i as u32) {
                // `free` moved every reader of register `i` away, so this write is safe; a
                // later slot that read the same source still reads it.
                let src = self.stack[i];
                self.emit(Op::Mov, i as u32, src.enc(), 0, 0);
                self.stack[i] = Opnd::Reg(i as u32);
            }
        }
        self.next_temp = 0;
    }

    fn open(&mut self) {
        self.enter = self.out.len();
        self.emit(Op::Enter, 0, 0, 0, 0);
        self.gas = 0;
        self.maxh = self.stack.len() as u32;
    }

    fn close(&mut self) {
        let e = &mut self.out[self.enter];
        e.a = self.gas as u32;
        e.b = (self.gas >> 32) as u32;
        e.c = self.maxh;
    }
}

fn heights(art: &VerifiedArtifact, f: usize) -> HashMap<u32, u32> {
    let code = art.code();
    let meta = art.funcs()[f];
    let mut hs = HashMap::new();
    let mut work = vec![(meta.entry_pc, meta.nargs as u32)];
    while let Some((mut pc, mut h)) = work.pop() {
        loop {
            if hs.insert(pc, h).is_some() {
                break;
            }
            let op = code[pc as usize];
            let (len, needs, pushes) = effect(art, f, pc);
            h = h - needs + pushes;
            let imm = || {
                meta.entry_pc
                    + u32::from_be_bytes(code[pc as usize + 1..pc as usize + 5].try_into().unwrap())
            };
            match op {
                opcode::JUMP => {
                    pc = imm();
                    continue;
                }
                opcode::JUMPI => work.push((imm(), h)),
                _ if opcode::is_terminal(op) => break,
                _ => {}
            }
            pc += len;
        }
    }
    hs
}

fn effect(art: &VerifiedArtifact, f: usize, pc: u32) -> (u32, u32, u32) {
    let code = art.code();
    let op = code[pc as usize];
    match op {
        opcode::XOP => {
            let i = precompile::info(code[pc as usize + 1], code[pc as usize + 2]).unwrap();
            let (n, p) = i.stack.unwrap();
            (3, n as u32, p as u32)
        }
        opcode::CALL => {
            let k = u32::from_be_bytes(code[pc as usize + 1..pc as usize + 5].try_into().unwrap());
            let callee = art.funcs()[art.imports(f)[k as usize] as usize];
            (5, callee.call_pops() as u32, callee.nrets as u32)
        }
        opcode::RET => (1, 0, 0),
        _ => {
            let i = opcode::info(op).unwrap();
            let (n, p) = i.stack.unwrap();
            (i.len as u32, n as u32, p as u32)
        }
    }
}

pub fn translate(art: &VerifiedArtifact) -> Module {
    let mut consts = Vec::new();
    let mut cmap = HashMap::new();
    let (mut stack_ins, mut reg_ins) = (0, 0);
    let funcs = (0..art.funcs().len())
        .map(|f| {
            let func = translate_func(art, f, &mut consts, &mut cmap, &mut stack_ins);
            reg_ins += func.code.len();
            func
        })
        .collect();
    Module {
        funcs,
        consts,
        stack_ins,
        reg_ins,
    }
}

fn translate_func(
    art: &VerifiedArtifact,
    f: usize,
    consts: &mut Vec<U256>,
    cmap: &mut HashMap<U256, u32>,
    stack_ins: &mut usize,
) -> Func {
    let code = art.code();
    let meta = art.funcs()[f];
    let hs = heights(art, f);
    let end = art.region_end(f);
    let mut t = Tr {
        consts,
        cmap,
        out: Vec::new(),
        meta: Vec::new(),
        stack: Vec::new(),
        max_stack: meta.declared_max_stack.max(meta.nargs as u32 + 2) + 2,
        ntemps: 0,
        next_temp: 0,
        enter: 0,
        gas: 0,
        maxh: 0,
        pc: meta.entry_pc,
        h: 0,
    };
    let mut at: HashMap<u32, u32> = HashMap::new();
    let mut fixups: Vec<(usize, u32)> = Vec::new();
    let mut pc = meta.entry_pc;
    let mut open = false;
    while pc < end {
        let op = code[pc as usize];
        let h = hs[&pc];
        let (len, _, _) = effect(art, f, pc);
        *stack_ins += 1;
        t.pc = pc;
        t.h = h;
        if op == opcode::JUMPDEST {
            if open {
                t.flush(&mut []);
                t.close();
            }
            open = false;
        }
        if !open {
            t.stack = (0..h).map(Opnd::Reg).collect();
            t.next_temp = 0;
            if op == opcode::JUMPDEST {
                at.insert(pc, t.out.len() as u32);
            }
            t.open();
            open = true;
        }
        debug_assert_eq!(t.stack.len() as u32, h);
        let info_gas = match op {
            opcode::XOP => {
                precompile::info(code[pc as usize + 1], code[pc as usize + 2])
                    .unwrap()
                    .gas
            }
            _ => opcode::info(op).unwrap().gas,
        };
        t.gas += info_gas;
        let imm = meta.entry_pc.wrapping_add(match op {
            opcode::JUMP | opcode::JUMPI => {
                u32::from_be_bytes(code[pc as usize + 1..pc as usize + 5].try_into().unwrap())
            }
            _ => 0,
        });
        let bin = |op: u8| match op {
            opcode::ADD => Some(Op::Add),
            opcode::SUB => Some(Op::Sub),
            opcode::MUL => Some(Op::Mul),
            opcode::LT => Some(Op::Lt),
            opcode::GT => Some(Op::Gt),
            opcode::EQ => Some(Op::Eq),
            opcode::AND => Some(Op::And),
            opcode::OR => Some(Op::Or),
            opcode::XOR => Some(Op::Xor),
            opcode::SHL => Some(Op::Shl),
            opcode::SHR => Some(Op::Shr),
            opcode::DIV
            | opcode::MOD
            | opcode::SDIV
            | opcode::SMOD
            | opcode::MULHI
            | opcode::SLT
            | opcode::SGT
            | opcode::SAR
            | opcode::ROL
            | opcode::ROR => Some(Op::BinSlow),
            _ => None,
        };
        match op {
            opcode::JUMPDEST => {}
            opcode::PUSH0 => {
                let k = t.konst(U256::ZERO);
                t.stack.push(k);
                t.maxh = t.maxh.max(t.stack.len() as u32);
            }
            opcode::PUSH1..=opcode::PUSH32 => {
                let n = (op - opcode::PUSH1) as usize + 1;
                let k = t.konst(U256::from_be_slice(
                    &code[pc as usize + 1..pc as usize + 1 + n],
                ));
                t.stack.push(k);
                t.maxh = t.maxh.max(t.stack.len() as u32);
            }
            opcode::DUP1..=opcode::DUP16 => {
                let n = (op - opcode::DUP1) as usize;
                let v = t.stack[t.stack.len() - 1 - n];
                t.stack.push(v);
                t.maxh = t.maxh.max(t.stack.len() as u32);
            }
            opcode::SWAP1..=opcode::SWAP16 => {
                let n = (op - opcode::SWAP1) as usize + 1;
                let l = t.stack.len();
                t.stack.swap(l - 1, l - 1 - n);
            }
            opcode::POP => {
                t.stack.pop();
            }
            _ if bin(op).is_some() => {
                let a = t.stack.pop().unwrap();
                let b = t.stack.pop().unwrap();
                let d = t.result();
                t.emit(bin(op).unwrap(), d, a.enc(), b.enc(), op as u32);
            }
            opcode::ISZERO | opcode::NOT | opcode::MLOAD | opcode::MLOAD8 => {
                let a = t.stack.pop().unwrap();
                let d = t.result();
                let o = match op {
                    opcode::ISZERO => Op::IsZero,
                    opcode::NOT => Op::Not,
                    opcode::MLOAD => Op::Load,
                    _ => Op::Load8,
                };
                t.emit(o, d, a.enc(), 0, 0);
            }
            opcode::MSTORE | opcode::MSTORE8 => {
                let a = t.stack.pop().unwrap();
                let b = t.stack.pop().unwrap();
                t.emit(
                    if op == opcode::MSTORE {
                        Op::Store
                    } else {
                        Op::Store8
                    },
                    0,
                    a.enc(),
                    b.enc(),
                    0,
                );
            }
            opcode::JUMP => {
                t.flush(&mut []);
                fixups.push((t.out.len(), imm));
                t.emit(Op::Jmp, 0, 0, 0, 0);
                t.close();
                open = false;
            }
            opcode::JUMPI => {
                let mut cond = [t.stack.pop().unwrap()];
                // Fuse `LT; JUMPI`, `LT; ISZERO; JUMPI` and `ISZERO; JUMPI` when the flag is
                // read by nothing else.
                let n = t.out.len();
                let sole = |t: &Tr, r: Opnd| !t.stack.contains(&r) && matches!(r, Opnd::Reg(_));
                let mut fused = None;
                if n > 0 && sole(&t, cond[0]) && Opnd::Reg(t.out[n - 1].d) == cond[0] {
                    let last = t.out[n - 1];
                    match last.op {
                        Op::Lt => fused = Some((Op::JLt, last.a, last.b, 1)),
                        Op::IsZero => {
                            let prev = (n > 1).then(|| t.out[n - 2]);
                            match prev {
                                Some(p)
                                    if p.op == Op::Lt
                                        && p.d == last.a
                                        && last.a & K == 0
                                        && !t.stack.contains(&Opnd::Reg(p.d)) =>
                                {
                                    fused = Some((Op::JGe, p.a, p.b, 2))
                                }
                                _ => fused = Some((Op::Jz, last.a, 0, 1)),
                            }
                        }
                        _ => {}
                    }
                }
                match fused {
                    Some((jop, a, b, drop)) => {
                        for _ in 0..drop {
                            t.out.pop();
                            t.meta.pop();
                        }
                        let dec = |x: u32| {
                            if x & K != 0 {
                                Opnd::Const(x & !K)
                            } else {
                                Opnd::Reg(x)
                            }
                        };
                        let mut ops = [dec(a), dec(b)];
                        t.flush(&mut ops);
                        fixups.push((t.out.len(), imm));
                        t.emit(jop, 0, ops[0].enc(), ops[1].enc(), 0);
                    }
                    None => {
                        t.flush(&mut cond);
                        fixups.push((t.out.len(), imm));
                        t.emit(Op::Jnz, 0, cond[0].enc(), 0, 0);
                    }
                }
                t.close();
                open = false;
            }
            opcode::CALL => {
                t.flush(&mut []);
                let k =
                    u32::from_be_bytes(code[pc as usize + 1..pc as usize + 5].try_into().unwrap());
                let target = art.imports(f)[k as usize];
                t.emit(Op::Call, 0, target, 0, h);
                t.close();
                open = false;
            }
            opcode::RET => {
                t.flush(&mut []);
                t.emit(Op::Ret, 0, 0, 0, h);
                t.close();
                open = false;
            }
            _ => {
                t.flush(&mut []);
                t.emit(Op::Stk, 0, 0, 0, op as u32);
                let (_, needs, pushes) = effect(art, f, pc);
                let nh = h - needs + pushes;
                t.stack = (0..nh).map(Opnd::Reg).collect();
                t.maxh = t.maxh.max(nh);
                if opcode::is_terminal(op) {
                    t.close();
                    open = false;
                }
            }
        }
        pc += len;
    }
    if open {
        t.close();
    }
    for (i, target) in fixups {
        t.out[i].c = at[&target];
    }
    Func {
        nregs: (t.max_stack + t.ntemps) as usize,
        code: t.out,
        meta: t.meta,
        nargs: meta.nargs as usize,
        margs: meta.margs(),
        mrets: meta.mrets(),
        entry_pc: meta.entry_pc,
    }
}

#[derive(Default)]
struct Frame {
    func: usize,
    ip: usize,
    base: usize,
    mem: Vec<u8>,
    returndata: Vec<u8>,
    argdata: Vec<u8>,
}

#[inline(always)]
fn narrow(a: &U256, b: &U256) -> bool {
    (a.0[1] | a.0[2] | a.0[3] | b.0[1] | b.0[2] | b.0[3]) == 0
}

fn bool_word(b: bool) -> U256 {
    U256::from_u64(b as u64)
}

fn bin_slow(op: u8, a: U256, b: U256) -> U256 {
    let sh = |f: fn(U256, u32) -> U256, zero: U256| match a.as_u64() {
        Some(s) if s < 256 => f(b, s as u32),
        _ => zero,
    };
    match op {
        opcode::DIV => {
            if b.is_zero() {
                U256::ZERO
            } else {
                a.div_rem(b).0
            }
        }
        opcode::MOD => {
            if b.is_zero() {
                U256::ZERO
            } else {
                a.div_rem(b).1
            }
        }
        opcode::SDIV => a.sdiv(b),
        opcode::SMOD => a.smod(b),
        opcode::MULHI => a.mul_hi(b),
        opcode::SLT => bool_word(a.slt(b)),
        opcode::SGT => bool_word(b.slt(a)),
        opcode::SAR => sh(U256::sar, if b.is_neg() { U256::MAX } else { U256::ZERO }),
        opcode::ROL => b.rotl((a.0[0] & 0xFF) as u32),
        opcode::ROR => b.rotr((a.0[0] & 0xFF) as u32),
        _ => unreachable!(),
    }
}

/// Indices into [`Exec::counts`]: the number of [`Op`]s, and two of them.
pub const OPS: usize = Op::Stk as usize + 1;
pub const ENTER: usize = Op::Enter as usize;
pub const MOV: usize = Op::Mov as usize;

pub struct Exec<'a> {
    m: &'a Module,
    art: &'a VerifiedArtifact,
    profile: &'a Profile,
    regs: Vec<U256>,
    frames: Vec<Frame>,
    remaining: u64,
    /// Live memory of every frame except the current frame's stack words.
    live: u64,
    /// 64-bit shortcuts for `ADD`, `SUB`, `MUL` and `SHR`. Off: they branch on operand values,
    /// which the host-level constant-time rule forbids; kept to measure what they would gain.
    pub narrow_ops: bool,
    /// With `Some`: executed instructions per [`Op`], then constant-offset `Load`s (32),
    /// constant-offset `Store`s (33) and `Mov`s of a constant (34).
    pub counts: Option<Vec<u64>>,
}

const OVERHEAD: u64 = 64;

impl<'a> Exec<'a> {
    pub fn new(m: &'a Module, art: &'a VerifiedArtifact, profile: &'a Profile) -> Exec<'a> {
        Exec {
            m,
            art,
            profile,
            regs: Vec::new(),
            frames: Vec::new(),
            remaining: 0,
            live: 0,
            narrow_ops: false,
            counts: None,
        }
    }

    fn charge(&mut self, g: u64) {
        assert!(self.remaining >= g, "prototype: out of gas");
        self.remaining -= g;
    }

    /// Grows `mem` to cover `end` bytes, charging as the reference loop does.
    #[cold]
    fn grow(&mut self, mem: &mut Vec<u8>, end: u64, h: u32) {
        let old = mem.len() as u64;
        let new = gas::words(end) * 32;
        if new <= old {
            return;
        }
        assert!(
            self.live - old + new + 32 * h as u64 <= self.profile.memory_bytes,
            "prototype: memory limit"
        );
        self.charge(memexp(old, new));
        mem.resize(new as usize, 0);
        self.live += new - old;
    }

    fn range(&mut self, mem: &mut Vec<u8>, off: U256, len: u64, h: u32) -> usize {
        let o = off.as_u64().expect("prototype: offset past memory limit");
        if o + len > mem.len() as u64 {
            self.grow(mem, o + len, h);
        }
        o as usize
    }

    pub fn run(&mut self, entry: usize, args: &[U256]) -> Outcome {
        let m = self.m;
        let limit = self.profile.gas_limit;
        self.remaining = limit;
        self.regs.clear();
        self.regs.extend_from_slice(args);
        self.frames.clear();
        self.live = OVERHEAD;
        let mut fi = entry;
        let mut f = &m.funcs[fi];
        let mut code = &f.code[..];
        let mut base = 0usize;
        let mut ip = 0usize;
        let mut mem: Vec<u8> = Vec::new();
        let mut returndata: Vec<u8> = Vec::new();
        let mut argdata: Vec<u8> = Vec::new();
        let mut pool: Vec<Vec<u8>> = Vec::new();
        self.regs.resize(f.nregs + 8, U256::ZERO);
        let consts = &m.consts[..];
        macro_rules! rd {
            ($r:expr, $x:expr) => {{
                let x = $x;
                if x & K != 0 {
                    consts[(x & !K) as usize]
                } else {
                    $r[x as usize]
                }
            }};
        }
        loop {
            let ins = code[ip];
            ip += 1;
            if let Some(c) = self.counts.as_mut() {
                c[ins.op as usize] += 1;
                if matches!(ins.op, Op::Load | Op::Store) && ins.a & K != 0 {
                    c[32 + (ins.op == Op::Store) as usize] += 1;
                }
                if ins.op == Op::Mov && ins.a & K != 0 {
                    c[34] += 1;
                }
            }
            let r = &mut self.regs[base..];
            match ins.op {
                Op::Enter => {
                    let g = ins.a as u64 | (ins.b as u64) << 32;
                    assert!(self.remaining >= g, "prototype: out of gas");
                    self.remaining -= g;
                    assert!(
                        self.live + 32 * ins.c as u64 <= self.profile.memory_bytes,
                        "prototype: memory limit"
                    );
                }
                Op::Mov => r[ins.d as usize] = rd!(r, ins.a),
                Op::Add => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = if self.narrow_ops && narrow(&a, &b) {
                        let (s, c) = a.0[0].overflowing_add(b.0[0]);
                        U256([s, c as u64, 0, 0])
                    } else {
                        a.wrapping_add(b)
                    };
                }
                Op::Sub => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = if self.narrow_ops && narrow(&a, &b) && a.0[0] >= b.0[0] {
                        U256::from_u64(a.0[0] - b.0[0])
                    } else {
                        a.wrapping_sub(b)
                    };
                }
                Op::Mul => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = if self.narrow_ops && narrow(&a, &b) {
                        U256::from_u128(a.0[0] as u128 * b.0[0] as u128)
                    } else {
                        a.wrapping_mul(b)
                    };
                }
                Op::Lt => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = bool_word(a < b);
                }
                Op::Gt => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = bool_word(a > b);
                }
                Op::Eq => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = bool_word(a == b);
                }
                Op::And => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = a & b;
                }
                Op::Or => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = a | b;
                }
                Op::Xor => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = a ^ b;
                }
                Op::Shl => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = match a.as_u64() {
                        Some(s) if s < 256 => b.shift_left(s as u32),
                        _ => U256::ZERO,
                    };
                }
                Op::Shr => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = match a.as_u64() {
                        Some(s) if s < 256 => {
                            if self.narrow_ops && s < 64 && (b.0[1] | b.0[2] | b.0[3]) == 0 {
                                U256::from_u64(b.0[0] >> s)
                            } else {
                                b.shift_right(s as u32)
                            }
                        }
                        _ => U256::ZERO,
                    };
                }
                Op::BinSlow => {
                    let (a, b) = (rd!(r, ins.a), rd!(r, ins.b));
                    r[ins.d as usize] = bin_slow(ins.c as u8, a, b);
                }
                Op::IsZero => {
                    let a = rd!(r, ins.a);
                    r[ins.d as usize] = bool_word(a.is_zero());
                }
                Op::Not => {
                    let a = rd!(r, ins.a);
                    r[ins.d as usize] = !a;
                }
                Op::Load => {
                    let a = rd!(r, ins.a);
                    let o = match a.as_u64() {
                        Some(o) if o + 32 <= mem.len() as u64 => o as usize,
                        _ => self.range(&mut mem, a, 32, f.meta[ip - 1].1),
                    };
                    let b: &[u8; 32] = mem[o..o + 32].try_into().unwrap();
                    self.regs[base + ins.d as usize] = U256::from_be_bytes(b);
                }
                Op::Store => {
                    let (a, v) = (rd!(r, ins.a), rd!(r, ins.b));
                    let o = match a.as_u64() {
                        Some(o) if o + 32 <= mem.len() as u64 => o as usize,
                        _ => self.range(&mut mem, a, 32, f.meta[ip - 1].1),
                    };
                    mem[o..o + 32].copy_from_slice(&v.to_be_bytes());
                }
                Op::Load8 => {
                    let a = rd!(r, ins.a);
                    let o = self.range(&mut mem, a, 1, f.meta[ip - 1].1);
                    self.regs[base + ins.d as usize] = U256::from_u64(mem[o] as u64);
                }
                Op::Store8 => {
                    let (a, v) = (rd!(r, ins.a), rd!(r, ins.b));
                    let o = self.range(&mut mem, a, 1, f.meta[ip - 1].1);
                    mem[o] = v.0[0] as u8;
                }
                Op::Jmp => ip = ins.c as usize,
                Op::Jnz => {
                    if !rd!(r, ins.a).is_zero() {
                        ip = ins.c as usize;
                    }
                }
                Op::Jz => {
                    if rd!(r, ins.a).is_zero() {
                        ip = ins.c as usize;
                    }
                }
                Op::JLt => {
                    if rd!(r, ins.a) < rd!(r, ins.b) {
                        ip = ins.c as usize;
                    }
                }
                Op::JGe => {
                    if rd!(r, ins.a) >= rd!(r, ins.b) {
                        ip = ins.c as usize;
                    }
                }
                Op::Call => {
                    let callee = &m.funcs[ins.a as usize];
                    let h = ins.c as usize;
                    let pops = callee.nargs + 2 * callee.margs as usize;
                    assert!(
                        (self.frames.len() as u64) + 2 <= self.profile.call_depth,
                        "prototype: call depth"
                    );
                    let mut ad = pool.pop().unwrap_or_default();
                    ad.clear();
                    if callee.margs {
                        let len = r[h - 1].as_u64().unwrap();
                        if len > 0 {
                            let off = r[h - 2];
                            let o = self.range(&mut mem, off, len, h as u32);
                            self.charge(gas::copy_gas(len));
                            ad.extend_from_slice(&mem[o..o + len as usize]);
                        }
                    }
                    // The caller's stack words stay live under the callee.
                    self.live += 32 * (h - pops) as u64 - returndata.len() as u64
                        + OVERHEAD
                        + ad.len() as u64;
                    returndata.clear();
                    let nbase = base + h - pops;
                    self.frames.push(Frame {
                        func: fi,
                        ip,
                        base,
                        mem: std::mem::replace(&mut mem, pool.pop().unwrap_or_default()),
                        returndata: std::mem::take(&mut returndata),
                        argdata: std::mem::replace(&mut argdata, ad),
                    });
                    mem.clear();
                    fi = ins.a as usize;
                    f = callee;
                    code = &f.code[..];
                    base = nbase;
                    ip = 0;
                    if self.regs.len() < base + f.nregs + 8 {
                        self.regs.resize(base + f.nregs + 8, U256::ZERO);
                    }
                }
                Op::Ret => {
                    let h = ins.c as usize;
                    let Some(caller) = self.frames.pop() else {
                        return Outcome::Success {
                            output: Vec::new(),
                            gas_used: limit - self.remaining,
                        };
                    };
                    let mut rd_out = caller.returndata;
                    rd_out.clear();
                    if f.mrets {
                        let len = r[h - 1].as_u64().unwrap();
                        if len > 0 {
                            let off = r[h - 2];
                            let o = self.range(&mut mem, off, len, h as u32);
                            self.charge(gas::copy_gas(len));
                            rd_out.extend_from_slice(&mem[o..o + len as usize]);
                        }
                    }
                    self.live -= OVERHEAD + mem.len() as u64 + argdata.len() as u64;
                    self.live -= 32 * (base - caller.base) as u64;
                    self.live += rd_out.len() as u64;
                    pool.push(std::mem::replace(&mut mem, caller.mem));
                    pool.push(std::mem::replace(&mut argdata, caller.argdata));
                    returndata = rd_out;
                    fi = caller.func;
                    f = &m.funcs[fi];
                    code = &f.code[..];
                    base = caller.base;
                    ip = caller.ip;
                }
                Op::Stk => {
                    let (pc, h) = f.meta[ip - 1];
                    let h = h as usize;
                    let gas_used = |s: &Self| limit - s.remaining;
                    match ins.c as u8 {
                        opcode::STOP => {
                            return Outcome::Success {
                                output: Vec::new(),
                                gas_used: gas_used(self),
                            };
                        }
                        opcode::RETURN | opcode::REVERT => {
                            let (off, size) = (r[h - 1], r[h - 2]);
                            let len = size.as_u64().unwrap();
                            let mut output = Vec::new();
                            if len > 0 {
                                let old = mem.len() as u64;
                                let o = off.as_u64().unwrap();
                                let new = (gas::words(o + len) * 32).max(old);
                                self.charge(memexp(old, new) + gas::copy_gas(len));
                                mem.resize(new as usize, 0);
                                output = mem[o as usize..(o + len) as usize].to_vec();
                            }
                            return if ins.c as u8 == opcode::RETURN {
                                Outcome::Success {
                                    output,
                                    gas_used: gas_used(self),
                                }
                            } else {
                                Outcome::Revert {
                                    output,
                                    gas_used: gas_used(self),
                                    origin: RevertOrigin {
                                        function: fi as u32,
                                        offset: pc - f.entry_pc,
                                    },
                                }
                            };
                        }
                        opcode::ADDMOD => r[h - 3] = r[h - 1].addmod(r[h - 2], r[h - 3]),
                        opcode::MULMOD => r[h - 3] = r[h - 1].mulmod(r[h - 2], r[h - 3]),
                        opcode::CSELECT => r[h - 3] = U256::cselect(r[h - 1], r[h - 2], r[h - 3]),
                        opcode::EXP => {
                            let (b, e) = (r[h - 1], r[h - 2]);
                            self.charge(gas::G_EXP_BYTE * gas::exp_byte_len(e));
                            self.regs[base + h - 2] = b.wrapping_pow(e);
                        }
                        opcode::RETURNDATASIZE => r[h] = U256::from_u64(returndata.len() as u64),
                        opcode::ARGDATASIZE => r[h] = U256::from_u64(argdata.len() as u64),
                        opcode::RETURNDATACOPY | opcode::ARGDATACOPY => {
                            let (dest, src, len) = (r[h - 1], r[h - 2], r[h - 3]);
                            let len = len.as_u64().unwrap();
                            if len > 0 {
                                let s = src.as_u64().unwrap() as usize;
                                let d = dest.as_u64().unwrap();
                                if d + len > mem.len() as u64 {
                                    self.grow(&mut mem, d + len, h as u32);
                                }
                                self.charge(gas::copy_gas(len));
                                let data = if ins.c as u8 == opcode::ARGDATACOPY {
                                    &argdata
                                } else {
                                    &returndata
                                };
                                mem[d as usize..(d + len) as usize]
                                    .copy_from_slice(&data[s..s + len as usize]);
                            }
                        }
                        opcode::MCOPY => {
                            let (dst, src, len) = (r[h - 1], r[h - 2], r[h - 3]);
                            let len = len.as_u64().unwrap();
                            if len > 0 {
                                let (s, d) = (src.as_u64().unwrap(), dst.as_u64().unwrap());
                                let end = (s + len).max(d + len);
                                if end > mem.len() as u64 {
                                    self.grow(&mut mem, end, h as u32);
                                }
                                self.charge(gas::copy_gas(len));
                                mem.copy_within(s as usize..(s + len) as usize, d as usize);
                            }
                        }
                        opcode::MEXPAND => {
                            let size = r[h - 1].as_u64().unwrap();
                            if size > mem.len() as u64 {
                                self.grow(&mut mem, size, h as u32);
                            }
                        }
                        opcode::XOP => {
                            let code = self.art.code();
                            let (op, mode) = (code[pc as usize + 1], code[pc as usize + 2]);
                            let layout = precompile::operands(op, mode).unwrap();
                            let mut sp = h;
                            let mut pop = |r: &[U256]| {
                                sp -= 1;
                                r[sp]
                            };
                            let dst = (layout.output > 0 && !layout.in_place).then(|| pop(r));
                            let mut offsets = [U256::ZERO; precompile::MAX_OPERANDS];
                            let k = layout.inputs.len();
                            let mut n = 1;
                            for (i, o) in offsets[..k].iter_mut().enumerate() {
                                if layout.terms && i == k - 1 {
                                    n = precompile::terms(pop(r));
                                }
                                *o = pop(r);
                            }
                            let slots = layout.slots(n);
                            let mut end =
                                dst.map_or(0, |d| d.as_u64().unwrap() + 32 * layout.output as u64);
                            for i in 0..k {
                                if slots[i] > 0 {
                                    end = end
                                        .max(offsets[i].as_u64().unwrap() + 32 * slots[i] as u64);
                                }
                            }
                            if end > mem.len() as u64 {
                                self.grow(&mut mem, end, h as u32);
                            }
                            let mut inputs = Vec::with_capacity(slots.iter().sum());
                            for i in 0..k {
                                let off = offsets[i].as_u64().unwrap() as usize;
                                for j in 0..slots[i] {
                                    let b: &[u8; 32] =
                                        mem[off + 32 * j..off + 32 * j + 32].try_into().unwrap();
                                    inputs.push(U256::from_be_bytes(b));
                                }
                            }
                            self.charge(precompile::dynamic_gas(op, mode, n, &inputs));
                            if layout.in_place {
                                let state = precompile::run_hash(op, &inputs);
                                let d = offsets[0].as_u64().unwrap() as usize;
                                for (i, w) in state.iter().enumerate() {
                                    mem[d + 32 * i..d + 32 * i + 32]
                                        .copy_from_slice(&w.to_be_bytes());
                                }
                            } else {
                                let (result, ok) = precompile::run_op(op, mode, &inputs);
                                if let Some(dst) = dst {
                                    let d = dst.as_u64().unwrap() as usize;
                                    for (i, w) in result.iter().take(layout.output).enumerate() {
                                        mem[d + 32 * i..d + 32 * i + 32]
                                            .copy_from_slice(&w.to_be_bytes());
                                    }
                                }
                                self.regs[base + sp] = U256::from_u64(ok.into());
                            }
                        }
                        other => panic!("prototype: opcode {other:#x} (trap or unsupported)"),
                    }
                }
            }
        }
    }
}
