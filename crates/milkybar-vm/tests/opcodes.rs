mod support;

use milkybar_vm::opcode::*;
use milkybar_vm::precompile::{EC_SMUL, KECCAK_F1600, XopOp};
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, VerifiedArtifact};
use support::{hex_word, return_top, run, single};

const MAX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const MSB: &str = "8000000000000000000000000000000000000000000000000000000000000000";

fn profile() -> Profile {
    Profile::researcher(10_000_000_000)
}

fn op_artifact(op: u8) -> VerifiedArtifact {
    single(3, |f| {
        f.op(op);
        return_top(f);
    })
    .build(&profile(), Some(0))
    .unwrap()
}

fn eval(art: &VerifiedArtifact, a: U256, b: U256, n: U256) -> U256 {
    match support::execute(art, 0, &[n, b, a], &profile()).unwrap() {
        Outcome::Success { output, .. } if output.len() == 32 => U256::from_be_slice(&output),
        other => panic!("expected one word, got {other}"),
    }
}

fn returned_word(outcome: Outcome) -> U256 {
    match outcome {
        Outcome::Success { output, .. } => U256::from_be_slice(&output),
        other => panic!("{other}"),
    }
}

#[test]
fn opcodes_display_as_their_assembly_names() {
    for (byte, name) in [
        (MSTORE8, "MSTORE8"),
        (CSELECT, "CSELECT"),
        (PUSH0, "PUSH0"),
        (PUSH1, "PUSH1"),
        (PUSH32, "PUSH32"),
        (DUP1, "DUP1"),
        (DUP16, "DUP16"),
        (SWAP1, "SWAP1"),
        (SWAP16, "SWAP16"),
        (XOP, "XOP"),
    ] {
        assert_eq!(Op::decode(byte).unwrap().to_string(), name);
    }
    for (byte, name) in [(EC_SMUL, "EC_SMUL"), (KECCAK_F1600, "KECCAK_F1600")] {
        assert_eq!(XopOp::decode(byte).unwrap().to_string(), name);
    }
}

#[test]
fn binary_and_unary_vectors() {
    let cases: &[(&str, u8, &str, &str, &str)] = &[
        ("add_wrap", ADD, MAX, "1", "0"),
        ("add_half", ADD, MSB, MSB, "0"),
        ("add_small", ADD, "5", "7", "c"),
        ("sub_borrow", SUB, "0", "1", MAX),
        (
            "sub_small",
            SUB,
            MSB,
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "1",
        ),
        (
            "mul_wrap",
            MUL,
            "100000000000000000000000000000000",
            "100000000000000000000000000000000",
            "0",
        ),
        (
            "mul_edge",
            MUL,
            "ffffffffffffffffffffffffffffffff",
            "100000000000000000000000000000001",
            MAX,
        ),
        (
            "mulhi_max",
            MULHI,
            MAX,
            MAX,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
        ("mulhi_2_255", MULHI, MSB, "2", "1"),
        (
            "mulhi_2_128",
            MULHI,
            "100000000000000000000000000000000",
            "100000000000000000000000000000000",
            "1",
        ),
        (
            "div_max_2",
            DIV,
            MAX,
            "2",
            "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        ),
        ("div_by_zero", DIV, "5", "0", "0"),
        ("div_zero_num", DIV, "0", "5", "0"),
        ("mod_max_7", MOD, MAX, "7", "1"),
        ("mod_by_zero", MOD, "5", "0", "0"),
        ("sdiv_min_neg1", SDIV, MSB, MAX, MSB),
        ("sdiv_7_2", SDIV, "7", "2", "3"),
        (
            "sdiv_neg7_2",
            SDIV,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9",
            "2",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
        ),
        (
            "sdiv_7_neg2",
            SDIV,
            "7",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd",
        ),
        ("sdiv_by_zero", SDIV, "5", "0", "0"),
        (
            "smod_neg7_2",
            SMOD,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9",
            "2",
            MAX,
        ),
        (
            "smod_7_neg2",
            SMOD,
            "7",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "1",
        ),
        ("smod_min_neg1", SMOD, MSB, MAX, "0"),
        ("exp_0_0", EXP, "0", "0", "1"),
        ("exp_2_255", EXP, "2", "ff", MSB),
        ("exp_2_256", EXP, "2", "100", "0"),
        (
            "exp_3_max",
            EXP,
            "3",
            MAX,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab",
        ),
        ("exp_0_5", EXP, "0", "5", "0"),
        ("shl_1", SHL, "1", "1234", "2468"),
        ("shl_255", SHL, "ff", "1", MSB),
        ("shl_256", SHL, "100", "1", "0"),
        ("shl_huge", SHL, MAX, "1", "0"),
        ("shl_0", SHL, "0", MAX, MAX),
        ("shr_1", SHR, "1", "1234", "91a"),
        ("shr_255", SHR, "ff", MAX, "1"),
        ("shr_256", SHR, "100", MAX, "0"),
        (
            "sar_neg_1",
            SAR,
            "1",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            MAX,
        ),
        (
            "sar_neg_255",
            SAR,
            "ff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            MAX,
        ),
        (
            "sar_neg_256",
            SAR,
            "100",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            MAX,
        ),
        ("sar_pos_256", SAR, "100", "5", "0"),
        (
            "sar_neg_0",
            SAR,
            "0",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
        (
            "sar_neg_4",
            SAR,
            "4",
            "80000000000000000000000000000000000000000000000000000000000000ff",
            "f80000000000000000000000000000000000000000000000000000000000000f",
        ),
        ("rol_0", ROL, "0", "dead", "dead"),
        ("rol_1", ROL, "1", MSB, "1"),
        ("rol_255", ROL, "ff", "1", MSB),
        ("rol_256", ROL, "100", "abcd", "abcd"),
        ("rol_257", ROL, "101", MSB, "1"),
        ("ror_1", ROR, "1", "1", MSB),
        ("ror_256", ROR, "100", "abcd", "abcd"),
        ("ror_huge", ROR, MAX, "1", "2"),
        ("lt", LT, "1", "2", "1"),
        ("lt_eq", LT, "2", "2", "0"),
        ("gt", GT, "3", "2", "1"),
        ("slt_neg", SLT, MAX, "0", "1"),
        ("sgt_pos", SGT, "0", MAX, "1"),
        ("eq", EQ, "7", "7", "1"),
        ("and", AND, "ff00", "ff0", "f00"),
        ("or", OR, "ff00", "ff", "ffff"),
        ("xor", XOR, "ffff", "f0f", "f0f0"),
        ("not", NOT, "0", "0", MAX),
        ("iszero_0", ISZERO, "0", "0", "1"),
        ("iszero_1", ISZERO, "1", "0", "0"),
    ];
    for (name, op, a, b, expected) in cases {
        let got = eval(&op_artifact(*op), hex_word(a), hex_word(b), U256::ZERO);
        assert_eq!(got, hex_word(expected), "vector {name}");
    }
}

#[test]
fn addmod_and_mulmod_use_exact_wide_intermediates() {
    let cases: &[(&str, u8, &str, &str, &str, &str)] = &[
        (
            "addmod_max",
            ADDMOD,
            MAX,
            MAX,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "2",
        ),
        ("addmod_one", ADDMOD, "5", "7", "1", "0"),
        ("addmod_zero_mod", ADDMOD, "5", "7", "0", "0"),
        ("addmod_carry", ADDMOD, MAX, "2", MSB, "1"),
        (
            "mulmod_max",
            MULMOD,
            MAX,
            MAX,
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
            "1",
        ),
        ("mulmod_zero", MULMOD, "5", "7", "0", "0"),
        (
            "mulmod_big",
            MULMOD,
            MSB,
            "3",
            "8000000000000000000000000000000000000000000000000000000000000001",
            "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe",
        ),
    ];
    for (name, op, a, b, n, expected) in cases {
        let got = eval(&op_artifact(*op), hex_word(a), hex_word(b), hex_word(n));
        assert_eq!(got, hex_word(expected), "vector {name}");
    }
}

#[test]
fn mulhi_and_mul_split_the_exact_product() {
    let values = [
        U256::MAX,
        U256::ZERO,
        U256::ONE,
        U256::from_u64(u64::MAX),
        U256::from_u128(1 << 127),
        U256::from_be_slice(&[0xAB; 32]),
        hex_word("0123456789abcdeffedcba98765432100f1e2d3c4b5a69788796a5b4c3d2e1f0"),
    ];
    let (lo, hi) = (op_artifact(MUL), op_artifact(MULHI));
    for a in values {
        for b in values {
            let mut wide = [0u8; 64];
            wide[..32].copy_from_slice(&eval(&hi, a, b, U256::ZERO).to_be_bytes());
            wide[32..].copy_from_slice(&eval(&lo, a, b, U256::ZERO).to_be_bytes());
            let expected = support::reference::mul(&a.to_be_bytes(), &b.to_be_bytes());
            assert_eq!(wide, expected, "{a:?} * {b:?}");
        }
    }
}

#[test]
fn dup16_and_swap16_reach_the_deepest_word() {
    for (pushes, op) in [(16u64, DUP16), (17, SWAP16)] {
        let got = run(&profile(), |f| {
            for i in 1..=pushes {
                f.push_u64(i);
            }
            f.op(op);
            return_top(f);
        });
        assert_eq!(returned_word(got), U256::ONE, "{op:#04x}");
    }
}

#[test]
fn push_immediates_are_big_endian() {
    for n in 0..=32usize {
        let bytes: Vec<u8> = (0..n)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
            .collect();
        let got = run(&profile(), |f| {
            if n == 0 {
                f.op(PUSH0);
            } else {
                f.push_bytes(&bytes);
            }
            return_top(f);
        });
        assert_eq!(returned_word(got), U256::from_be_slice(&bytes), "PUSH{n}");
    }
    let got = run(&profile(), |f| {
        f.push_bytes(&[0x01, 0x02]);
        return_top(f);
    });
    assert_eq!(returned_word(got), U256::from_u64(0x0102));
}

#[test]
fn cselect_vectors() {
    let profile = Profile {
        gas_schedule_id: 2,
        ..profile()
    };
    let mut p = milkybar_vm::asm::Program::new();
    return_top(p.func(3, 0).op(CSELECT));
    let art = p.build(&profile, Some(0)).unwrap();
    let select = |c: U256, a: U256, b: U256| match support::execute(&art, 0, &[b, a, c], &profile) {
        Ok(Outcome::Success { output, .. }) => U256::from_be_slice(&output),
        other => panic!("{other:?}"),
    };
    let mut state = 0x5E1E_C7E5_u64;
    let mut random = || {
        U256(std::array::from_fn(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        }))
    };
    let mut conditions = vec![U256::ZERO, U256::ONE, hex_word(MSB), hex_word(MAX)];
    conditions.extend((0..16).map(|_| random()));
    for c in conditions {
        let (a, b) = (random(), random());
        let want = if c.is_zero() { b } else { a };
        assert_eq!(select(c, a, b), want, "c = {c:?}");
        assert_eq!(U256::cselect(c, a, b), want, "c = {c:?}");
    }
}
