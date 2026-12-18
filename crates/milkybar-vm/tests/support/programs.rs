//! Hand-assembled workloads: Keccak-f[1600] and a 256-bit modmul chain.

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::{
    ADD, AND, DUP1, ISZERO, LT, MLOAD, MSTORE, MUL, MULMOD, NOT, OR, POP, RET, RETURN, SHL, SHR,
    SUB, SWAP1, XOR,
};
use milkybar_vm::u256::U256;

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

/// Rho offsets, indexed `[x][y]`.
const KECCAK_RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

// Frame memory layout: one big-endian word per 64-bit lane.
const A: u64 = 0;
const C: u64 = 800;
const B: u64 = 960;
const ROUND_CNT: u64 = 1760;
const OUTER_CNT: u64 = 1792;
const RC_TABLE: u64 = 1824;
const STATE_WORDS: u64 = 25;

fn off(base: u64, index: u64) -> u64 {
    base + 32 * index
}

fn lane(x: usize, y: usize) -> u64 {
    x as u64 + 5 * y as u64
}

/// Rotates the 64-bit lane on top of the stack left by `r` (masked, not `ROL`).
fn rotl64(f: &mut FuncAsm, r: u32) {
    if r == 0 {
        return;
    }
    f.op(DUP1);
    f.push_u64(r as u64);
    f.op(SHL);
    f.op(SWAP1);
    f.push_u64(64 - r as u64);
    f.op(SHR);
    f.op(OR);
    f.push_u256(U256::from_u64(u64::MAX));
    f.op(AND);
}

fn mload(f: &mut FuncAsm, offset: u64) {
    f.push_u64(offset);
    f.op(MLOAD);
}

fn mstore(f: &mut FuncAsm, offset: u64) {
    f.push_u64(offset);
    f.op(MSTORE);
}

fn emit_round(f: &mut FuncAsm) {
    // theta: C[x] = A[x][0] ^ A[x][1] ^ ... ^ A[x][4]
    for x in 0..5 {
        mload(f, off(A, lane(x, 0)));
        for y in 1..5 {
            mload(f, off(A, lane(x, y)));
            f.op(XOR);
        }
        mstore(f, off(C, x as u64));
    }

    // theta: D[x] = C[x-1] ^ ROTL(C[x+1], 1); A[x][y] ^= D[x]
    for x in 0..5 {
        mload(f, off(C, ((x + 4) % 5) as u64));
        mload(f, off(C, ((x + 1) % 5) as u64));
        rotl64(f, 1);
        f.op(XOR);
        for y in 0..5 {
            f.op(DUP1);
            mload(f, off(A, lane(x, y)));
            f.op(XOR);
            mstore(f, off(A, lane(x, y)));
        }
        f.op(POP);
    }

    // rho + pi: B[y][2x+3y] = ROTL(A[x][y], rho[x][y])
    for (x, column) in KECCAK_RHO.iter().enumerate() {
        for (y, rho) in column.iter().enumerate() {
            let dst = (y as u64) + 5 * (((2 * x + 3 * y) % 5) as u64);
            mload(f, off(A, lane(x, y)));
            rotl64(f, *rho);
            mstore(f, off(B, dst));
        }
    }

    // chi: A[x][y] = B[x][y] ^ (~B[x+1][y] & B[x+2][y])
    for x in 0..5 {
        for y in 0..5 {
            mload(f, off(B, lane(x, y)));
            mload(f, off(B, lane((x + 1) % 5, y)));
            f.op(NOT);
            mload(f, off(B, lane((x + 2) % 5, y)));
            f.op(AND);
            f.op(XOR);
            mstore(f, off(A, lane(x, y)));
        }
    }

    // iota: A[0][0] ^= RC[round]
    f.push_u64(RC_TABLE);
    f.push_u64(32);
    mload(f, ROUND_CNT);
    f.op(MUL);
    f.op(ADD);
    f.op(MLOAD);
    mload(f, off(A, 0));
    f.op(XOR);
    mstore(f, off(A, 0));
}

/// `permute(state[25], n) -> state[25]`: Keccak-f[1600] applied `n` times.
fn keccak_permute(f: &mut FuncAsm) {
    // Store the iteration count, then the 25 input lanes (top of stack first).
    mstore(f, OUTER_CNT);
    for i in (0..STATE_WORDS).rev() {
        mstore(f, off(A, i));
    }
    // Round-constant table and round counter.
    for (i, rc) in KECCAK_RC.iter().enumerate() {
        f.push_u256(U256::from_u64(*rc));
        mstore(f, off(RC_TABLE, i as u64));
    }
    f.push_u64(0);
    mstore(f, ROUND_CNT);

    f.label("outer");
    f.push_u64(0);
    mstore(f, ROUND_CNT);
    f.label("round");
    emit_round(f);
    // round += 1
    mload(f, ROUND_CNT);
    f.push_u64(1);
    f.op(ADD);
    mstore(f, ROUND_CNT);
    // if round < 24 goto round
    f.push_u64(24);
    mload(f, ROUND_CNT);
    f.op(LT);
    f.jumpi("round");
    // outer -= 1
    f.push_u64(1);
    mload(f, OUTER_CNT);
    f.op(SUB);
    mstore(f, OUTER_CNT);
    // if outer != 0 goto outer
    mload(f, OUTER_CNT);
    f.jumpi("outer");

    for i in 0..STATE_WORDS {
        mload(f, off(A, i));
    }
    f.op(RET);
}

/// Entry: permutes and returns the state as 25 big-endian words.
fn keccak_main(f: &mut FuncAsm) {
    f.call(0);
    f.op(POP); // status word
    for i in (0..STATE_WORDS).rev() {
        mstore(f, off(0, i));
    }
    f.push_u64(STATE_WORDS * 32);
    f.push_u64(0);
    f.op(RETURN);
}

/// Returns the program and its entry index.
pub fn keccak_f_program() -> (Program, usize) {
    let mut p = Program::new();
    let f0 = p.func(26, 25);
    keccak_permute(f0);
    let f1 = p.func(26, 0);
    keccak_main(f1);
    (p, 1)
}

pub fn secp256k1_prime() -> U256 {
    U256::MAX
        .wrapping_sub(U256::from_u64(0x1_0000_0000))
        .wrapping_add(U256::from_u64(0x1000_0000 - 0x3D1))
}

/// `modmul_chain(a, b, n)`: `r = a`, then `r = r * b mod p` `n` times.
fn modmul_chain_body(f: &mut FuncAsm) {
    mstore(f, 0); // n
    mstore(f, 32); // b
    mstore(f, 64); // a
    f.label("loop");
    mload(f, 0);
    f.op(ISZERO);
    f.jumpi("done");
    f.push_u256(secp256k1_prime());
    mload(f, 32);
    mload(f, 64);
    f.op(MULMOD);
    mstore(f, 64);
    f.push_u64(1);
    mload(f, 0);
    f.op(SUB);
    mstore(f, 0);
    f.jump("loop");
    f.label("done");
    mload(f, 64);
    f.op(RET);
}

pub fn modmul_chain_program() -> (Program, usize) {
    let mut p = Program::new();
    let f0 = p.func(3, 1);
    modmul_chain_body(f0);
    let f1 = p.func(3, 0);
    f1.call(0);
    f1.op(POP);
    f1.push_u64(0);
    f1.op(MSTORE);
    f1.push_u64(32);
    f1.push_u64(0);
    f1.op(RETURN);
    (p, 1)
}
