//! Differential tests: the VM and the independent reference interpreter must
//! agree on outcome, output, gas and trap pc.

mod support;

use milkybar_vm::asm::Program;
use milkybar_vm::opcode::{self, *};
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use support::{return_top, run_both, single};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn value(&mut self) -> U256 {
        match self.below(8) {
            0 => U256::ZERO,
            1 => U256::ONE,
            2 => U256::MAX,
            3 => U256::from_u64(u64::MAX),
            4 => U256::from_u128(1 << 127),
            5 => U256::from_u64(self.below(1_000)),
            6 => U256::from_u64(1u64 << 63),
            _ => U256::from_u64(self.below(u64::MAX)),
        }
    }
}

/// Random straight-line program over two arguments, returning 32 bytes.
fn random_program(rng: &mut Rng, steps: usize) -> Program {
    let mut p = Program::new();
    let f = p.func(2, 0);
    let mut height: usize = 2;

    let binary = [
        ADD, SUB, MUL, MULHI, DIV, MOD, SDIV, SMOD, EXP, LT, GT, SLT, SGT, EQ, AND, OR, XOR, SHL,
        SHR, SAR, ROL, ROR,
    ];
    let ternary = [ADDMOD, MULMOD];

    for _ in 0..steps {
        match rng.below(12) {
            0..=2 => {
                f.push_u256(rng.value());
                height += 1;
            }
            3 => {
                if height >= 1 {
                    f.op(opcode::DUP1);
                    height += 1;
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            4 => {
                if height >= 2 {
                    f.op(opcode::SWAP1);
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            5 => {
                if height >= 1 {
                    f.op(opcode::ISZERO);
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            6 => {
                if height >= 1 {
                    f.op(opcode::NOT);
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            7 => {
                // Memory op with a small offset.
                if height >= 1 {
                    f.push_u64(rng.below(96));
                    height += 1;
                    match rng.below(5) {
                        0 => {
                            f.op(opcode::MLOAD);
                        }
                        1 => {
                            f.op(opcode::MSTORE);
                            height -= 2;
                        }
                        2 => {
                            f.op(opcode::MSTORE8);
                            height -= 2;
                        }
                        3 => {
                            f.op(opcode::MLOAD8);
                        }
                        _ => {
                            f.op(opcode::MEXPAND);
                            height -= 1;
                        }
                    }
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            8 => {
                // MCOPY with small ranges, sometimes zero length.
                if height >= 3 {
                    let len = if rng.below(4) == 0 { 0 } else { rng.below(40) };
                    f.push_u64(len);
                    f.push_u64(rng.below(64));
                    f.push_u64(rng.below(64));
                    f.op(opcode::MCOPY);
                    height -= 3;
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            9 => {
                if height >= 3 {
                    let n = if rng.below(8) == 0 {
                        U256::ZERO
                    } else {
                        rng.value()
                    };
                    f.push_u256(n);
                    height += 1;
                    f.op(ternary[rng.below(2) as usize]);
                    height -= 2;
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            10 => {
                if height >= 1 && rng.below(4) == 0 {
                    f.op(opcode::POP);
                    height -= 1;
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
            _ => {
                if height >= 1 && rng.below(60) == 0 {
                    // A large offset exercises the memory cap.
                    f.push_u256(U256::MAX);
                    height += 1;
                    f.op(opcode::MEXPAND);
                    height -= 1;
                } else if height >= 2 {
                    f.op(binary[rng.below(binary.len() as u64) as usize]);
                    height -= 1;
                } else {
                    f.push_u256(rng.value());
                    height += 1;
                }
            }
        }
        if height > 60 {
            while height > 30 {
                f.op(opcode::POP);
                height -= 1;
            }
        }
    }
    if height == 0 {
        f.push_u64(0);
    }
    return_top(f);
    p
}

fn profile() -> Profile {
    Profile::researcher(1_000_000_000)
}

#[test]
fn randomized_programs_agree_with_the_reference_interpreter() {
    let profile = profile();
    let (mut successes, mut failures) = (0, 0);
    for seed in 0..40u64 {
        let mut rng = Rng::new(seed + 1);
        let program = random_program(&mut rng, 120);
        let args = [rng.value(), rng.value()];
        match run_both(&program, 0, &args, &profile) {
            milkybar_vm::Outcome::Success { .. } => successes += 1,
            _ => failures += 1,
        }
    }
    // The corpus must exercise both outcomes.
    assert!(successes >= 15, "only {successes} successes");
    assert!(failures >= 1, "no failure outcomes exercised");
}

#[test]
fn reference_interpreter_matches_hand_written_edges() {
    let cases: [(u8, U256, U256); 6] = [
        (EXP, U256::from_u64(3), U256::MAX),
        (MULHI, U256::MAX, U256::MAX),
        (
            SDIV,
            U256::MAX.shift_right(1).wrapping_add(U256::ONE),
            U256::MAX,
        ),
        (SMOD, U256::MAX, U256::from_u64(3)),
        (ROL, U256::from_u64(255), U256::from_u128(1 << 127)),
        (SAR, U256::from_u64(7), U256::MAX),
    ];
    for (op, a, b) in cases {
        let p = single(3, |f| {
            f.op(op);
            return_top(f);
        });
        let got = run_both(&p, 0, &[U256::ZERO, b, a], &profile());
        assert!(
            matches!(got, milkybar_vm::Outcome::Success { .. }),
            "{op:#04x}: {got}"
        );
    }
}

/// One snippet per opcode, so a schedule divergence isolates to one row.
#[test]
fn per_opcode_gas_matches_the_reference_interpreter() {
    let z = U256::ZERO;
    let w = U256::from_u64;
    let mut cases: Vec<(u8, [U256; 3])> = [
        ADD,
        SUB,
        MUL,
        MULHI,
        DIV,
        MOD,
        SDIV,
        SMOD,
        EXP,
        LT,
        GT,
        SLT,
        SGT,
        EQ,
        AND,
        OR,
        XOR,
        SHL,
        SHR,
        SAR,
        ROL,
        ROR,
        ADDMOD,
        MULMOD,
        ISZERO,
        NOT,
        POP,
        DUP1,
        SWAP1,
        RETURNDATASIZE,
        PUSH0,
        JUMPDEST,
    ]
    .into_iter()
    .map(|op| (op, [z, w(5), w(7)]))
    .collect();
    cases.extend([
        (MLOAD, [z, z, z]),
        (MLOAD, [z, z, w(33)]),
        (MSTORE, [z, w(7), w(31)]),
        (MSTORE8, [z, w(7), w(31)]),
        (MLOAD8, [z, z, w(7)]),
        (MEXPAND, [z, z, w(100)]),
        (MEXPAND, [z, z, z]),
        (MCOPY, [w(1), z, z]),
        (MCOPY, [z, z, z]),
        (MCOPY, [w(40), w(1), w(2)]),
        (RETURNDATACOPY, [z, z, z]),
    ]);
    for (op, args) in cases {
        let p = single(4, |f| {
            f.op(op);
            return_top(f);
        });
        run_both(&p, 0, &[z, args[0], args[1], args[2]], &profile());
    }
}
