//! Opcode unit vectors, spec §10.2 layer 1.
//!
//! Expected values were produced by an exact arbitrary-precision oracle
//! (Python big integers), not by the crate's own arithmetic.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, VerifiedArtifact};

fn hex(s: &str) -> U256 {
    let bytes: Vec<u8> = (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&bytes)
}

fn profile() -> Profile {
    Profile::researcher(10_000_000_000)
}

/// Builds `return (a OP b)` as 32 big-endian bytes; `a` is the top operand.
fn binop_artifact(op: u8) -> VerifiedArtifact {
    let mut p = Program::new();
    let f = p.func(3, 0);
    // arg_0 (b) is deeper, arg_1 (a) on top: pass them through to the op.
    f.op(op);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    p.build(&profile(), Some(0))
        .expect("binop program verifies")
}

fn run_binop(op: u8, a: U256, b: U256) -> U256 {
    run_ternop(op, a, b, U256::ZERO)
}

fn run_ternop(op: u8, a: U256, b: U256, n: U256) -> U256 {
    let artifact = binop_artifact(op);
    let outcome = artifact
        .execute(0, &[n, b, a], &profile())
        .expect("executes");
    match outcome {
        Outcome::Success { output, .. } => {
            assert_eq!(output.len(), 32);
            U256::from_be_slice(&output)
        }
        other => panic!("expected success, got {other}"),
    }
}

#[test]
fn arithmetic_bit_and_comparison_vectors() {
    // (name, opcode, a, b, expected) with `a` on top of the stack.
    let cases: &[(&str, u8, &str, &str, &str)] = &[
        (
            "add_wrap",
            0x01,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "add_half",
            0x01,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "add_small",
            0x01,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "000000000000000000000000000000000000000000000000000000000000000c",
        ),
        (
            "sub_borrow",
            0x03,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "sub_small",
            0x03,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "mul_wrap",
            0x02,
            "0000000000000000000000000000000100000000000000000000000000000000",
            "0000000000000000000000000000000100000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "mul_edge",
            0x02,
            "00000000000000000000000000000000ffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000100000000000000000000000000000001",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "mulhi_max",
            0x0B,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
        (
            "mulhi_2_255",
            0x0B,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "mulhi_2_128",
            0x0B,
            "0000000000000000000000000000000100000000000000000000000000000000",
            "0000000000000000000000000000000100000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "div_max_2",
            0x04,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "div_by_zero",
            0x04,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "div_zero_num",
            0x04,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "mod_max_7",
            0x06,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "mod_by_zero",
            0x06,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "sdiv_min_neg1",
            0x05,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "sdiv_7_2",
            0x05,
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000003",
        ),
        (
            "sdiv_neg7_2",
            0x05,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
        ),
        (
            "sdiv_7_neg2",
            0x05,
            "0000000000000000000000000000000000000000000000000000000000000007",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
        ),
        (
            "sdiv_by_zero",
            0x05,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "smod_neg7_2",
            0x07,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "smod_7_neg2",
            0x07,
            "0000000000000000000000000000000000000000000000000000000000000007",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "smod_min_neg1",
            0x07,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "exp_0_0",
            0x0A,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "exp_2_255",
            0x0A,
            "0000000000000000000000000000000000000000000000000000000000000002",
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "exp_2_256",
            0x0A,
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "exp_3_max",
            0x0A,
            "0000000000000000000000000000000000000000000000000000000000000003",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
        ),
        (
            "exp_0_5",
            0x0A,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "shl_1",
            0x1B,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000001234",
            "0000000000000000000000000000000000000000000000000000000000002468",
        ),
        (
            "shl_255",
            0x1B,
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "shl_256",
            0x1B,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "shl_huge",
            0x1B,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "shl_0",
            0x1B,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "shr_1",
            0x1C,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000001234",
            "000000000000000000000000000000000000000000000000000000000000091a",
        ),
        (
            "shr_255",
            0x1C,
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "shr_256",
            0x1C,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "sar_neg_1",
            0x1D,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "sar_neg_255",
            0x1D,
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "sar_neg_256",
            0x1D,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "sar_pos_256",
            0x1D,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "sar_neg_0",
            0x1D,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
        (
            "sar_neg_4",
            0x1D,
            "0000000000000000000000000000000000000000000000000000000000000004",
            "80000000000000000000000000000000000000000000000000000000000000ff",
            "f80000000000000000000000000000000000000000000000000000000000000f",
        ),
        (
            "rol_0",
            0x1E,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000000000000000000000000000000000000000dead",
            "000000000000000000000000000000000000000000000000000000000000dead",
        ),
        (
            "rol_1",
            0x1E,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "rol_255",
            0x1E,
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "rol_256",
            0x1E,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "000000000000000000000000000000000000000000000000000000000000abcd",
            "000000000000000000000000000000000000000000000000000000000000abcd",
        ),
        (
            "rol_257",
            0x1E,
            "0000000000000000000000000000000000000000000000000000000000000101",
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "ror_1",
            0x1F,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "8000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "ror_256",
            0x1F,
            "0000000000000000000000000000000000000000000000000000000000000100",
            "000000000000000000000000000000000000000000000000000000000000abcd",
            "000000000000000000000000000000000000000000000000000000000000abcd",
        ),
        (
            "ror_huge",
            0x1F,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "lt",
            0x10,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "lt_eq",
            0x10,
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "gt",
            0x11,
            "0000000000000000000000000000000000000000000000000000000000000003",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "slt_neg",
            0x12,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "sgt_pos",
            0x13,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "eq",
            0x14,
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "and",
            0x16,
            "000000000000000000000000000000000000000000000000000000000000ff00",
            "0000000000000000000000000000000000000000000000000000000000000ff0",
            "0000000000000000000000000000000000000000000000000000000000000f00",
        ),
        (
            "or",
            0x17,
            "000000000000000000000000000000000000000000000000000000000000ff00",
            "00000000000000000000000000000000000000000000000000000000000000ff",
            "000000000000000000000000000000000000000000000000000000000000ffff",
        ),
        (
            "xor",
            0x18,
            "000000000000000000000000000000000000000000000000000000000000ffff",
            "0000000000000000000000000000000000000000000000000000000000000f0f",
            "000000000000000000000000000000000000000000000000000000000000f0f0",
        ),
        (
            "not",
            0x19,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        (
            "iszero_0",
            0x15,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "iszero_1",
            0x15,
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
    ];
    for (name, op, a, b, expected) in cases {
        let got = run_binop(*op, hex(a), hex(b));
        assert_eq!(got, hex(expected), "vector {name} failed");
    }
}

#[test]
fn addmod_and_mulmod_use_exact_wide_intermediates() {
    // (name, opcode, a, b, n, expected); n is the deepest operand.
    let cases: &[(&str, u8, &str, &str, &str, &str)] = &[
        (
            "addmod_max",
            0x08,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "0000000000000000000000000000000000000000000000000000000000000002",
        ),
        (
            "addmod_one",
            0x08,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "addmod_zero_mod",
            0x08,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "addmod_carry",
            0x08,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000002",
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "mulmod_max",
            0x09,
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "0000000000000000000000000000000000000000000000000000000000000001",
        ),
        (
            "mulmod_zero",
            0x09,
            "0000000000000000000000000000000000000000000000000000000000000005",
            "0000000000000000000000000000000000000000000000000000000000000007",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            "mulmod_big",
            0x09,
            "8000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000003",
            "8000000000000000000000000000000000000000000000000000000000000001",
            "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
    ];
    for (name, op, a, b, n, expected) in cases {
        let got = run_ternop(*op, hex(a), hex(b), hex(n));
        assert_eq!(got, hex(expected), "vector {name} failed");
    }
}

#[test]
fn mulhi_and_mul_split_the_exact_product() {
    // (a*b) == (MULHI << 256) + MUL, checked against the independent
    // byte-level schoolbook product in the reference interpreter.
    let values = [
        U256::MAX,
        U256::ZERO,
        U256::ONE,
        U256::from_u64(u64::MAX),
        U256::from_u128(1 << 127),
        U256::from_be_slice(&[0xAB; 32]),
        U256::from_be_slice(&[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4,
            0xc3, 0xd2, 0xe1, 0xf0,
        ]),
    ];
    let lo = binop_artifact(opcode::MUL);
    let hi = binop_artifact(opcode::MULHI);
    let p = profile();
    for a in values {
        for b in values {
            let l = match lo.execute(0, &[U256::ZERO, b, a], &p).unwrap() {
                Outcome::Success { output, .. } => U256::from_be_slice(&output),
                other => panic!("{other}"),
            };
            let h = match hi.execute(0, &[U256::ZERO, b, a], &p).unwrap() {
                Outcome::Success { output, .. } => U256::from_be_slice(&output),
                other => panic!("{other}"),
            };
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(&h.to_be_bytes());
            wide[32..].copy_from_slice(&l.to_be_bytes());
            let expected = support::reference::mul(&a.to_be_bytes(), &b.to_be_bytes());
            assert_eq!(wide, expected, "wide product mismatch for {a:?} * {b:?}");
        }
    }
}

#[test]
fn dup_and_swap_boundaries() {
    let p = profile();
    // DUP16 with 16 words: 1..=16 pushed, DUP16 duplicates the deepest.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    for i in 1..=16u64 {
        f.push_u64(i);
    }
    f.op(opcode::DUP16);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(U256::from_be_slice(&output), U256::from_u64(1))
        }
        other => panic!("{other}"),
    }

    // SWAP16 exchanges the top with the 17th word.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    for i in 1..=17u64 {
        f.push_u64(i);
    }
    f.op(opcode::SWAP16);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(U256::from_be_slice(&output), U256::from_u64(1))
        }
        other => panic!("{other}"),
    }
}

#[test]
fn push_boundaries() {
    let p = profile();
    for n in 1..=32usize {
        let mut prog = Program::new();
        let f = prog.func(0, 0);
        let bytes: Vec<u8> = (0..n)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
            .collect();
        f.push_bytes(&bytes);
        f.push_u64(0);
        f.op(opcode::MSTORE);
        f.push_u64(32);
        f.push_u64(0);
        f.op(opcode::RETURN);
        let art = prog.build(&p, Some(0)).unwrap();
        match art.execute(0, &[], &p).unwrap() {
            Outcome::Success { output, .. } => {
                assert_eq!(
                    U256::from_be_slice(&output),
                    U256::from_be_slice(&bytes),
                    "PUSH{n} mismatch"
                );
            }
            other => panic!("PUSH{n}: {other}"),
        }
    }

    // PUSH0 pushes zero.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.op(opcode::PUSH0);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    let art = prog.build(&p, Some(0)).unwrap();
    match art.execute(0, &[], &p).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(U256::from_be_slice(&output), U256::ZERO)
        }
        other => panic!("{other}"),
    }
}

#[test]
fn push_immediate_encoding_is_big_endian() {
    // PUSH2 0x0102 must produce 0x0102, not 0x0201.
    let mut prog = Program::new();
    let f = prog.func(0, 0);
    f.push_bytes(&[0x01, 0x02]);
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    let art = prog.build(&profile(), Some(0)).unwrap();
    match art.execute(0, &[], &profile()).unwrap() {
        Outcome::Success { output, .. } => {
            assert_eq!(U256::from_be_slice(&output), U256::from_u64(0x0102))
        }
        other => panic!("{other}"),
    }
}
