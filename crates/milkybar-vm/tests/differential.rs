//! Differential testing against the independent reference interpreter,
//! spec §10.1 and §10.2 layer 4.
//!
//! Randomized straight-line programs exercise every arithmetic, bit, stack
//! and memory opcode; the two implementations must agree on outcome kind,
//! output bytes, `gas_used` and trap `pc`.

mod support;

use milkybar_vm::Outcome;
use milkybar_vm::asm::Program;
use milkybar_vm::opcode;
use milkybar_vm::profile::Profile;
use milkybar_vm::u256::U256;
use support::reference::{RefOutcome, RefProfile, Word};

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

/// Straight-line program over two arguments, returning 32 bytes.
fn random_program(rng: &mut Rng, steps: usize) -> Program {
    let mut p = Program::new();
    let f = p.func(2, 0);
    let mut height: usize = 2;

    let binary = [
        opcode::ADD,
        opcode::SUB,
        opcode::MUL,
        opcode::MULHI,
        opcode::DIV,
        opcode::MOD,
        opcode::SDIV,
        opcode::SMOD,
        opcode::EXP,
        opcode::LT,
        opcode::GT,
        opcode::SLT,
        opcode::SGT,
        opcode::EQ,
        opcode::AND,
        opcode::OR,
        opcode::XOR,
        opcode::SHL,
        opcode::SHR,
        opcode::SAR,
        opcode::ROL,
        opcode::ROR,
    ];
    let ternary = [opcode::ADDMOD, opcode::MULMOD];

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
    f.push_u64(0);
    f.op(opcode::MSTORE);
    f.push_u64(32);
    f.push_u64(0);
    f.op(opcode::RETURN);
    p
}

fn to_words(args: &[U256]) -> Vec<Word> {
    args.iter().map(|a| a.to_be_bytes()).collect()
}

#[test]
fn randomized_programs_agree_with_the_reference_interpreter() {
    let profile = Profile::researcher(1_000_000_000);
    let ref_profile = RefProfile {
        stack: profile.stack_words_per_frame,
        depth: profile.call_depth,
        mem: profile.memory_bytes,
        gas: profile.gas_limit,
    };
    let mut checked = 0usize;
    let mut successes = 0usize;
    let mut traps = 0usize;
    let mut reversions = 0usize;
    for seed in 0..40u64 {
        let mut rng = Rng::new(seed + 1);
        let program = random_program(&mut rng, 120);
        let artifact = match program.build(&profile, Some(0)) {
            Ok(a) => a,
            Err(e) => panic!("generated program failed verification for seed {seed}: {e}"),
        };
        let args = [rng.value(), rng.value()];
        let got = artifact.execute(0, &args, &profile).expect("executes");
        // Rebuild the exact bytes to hand to the reference interpreter.
        let raw = raw_bytes(&artifact);
        let want = support::reference::run(&raw, 0, &to_words(&args), ref_profile);

        let got_kind = match &got {
            Outcome::Success { output, gas_used } => RefOutcome::Success(output.clone(), *gas_used),
            Outcome::Revert { output, gas_used } => RefOutcome::Revert(output.clone(), *gas_used),
            Outcome::Trap { kind, pc, gas_used } => RefOutcome::Trap(kind.as_str(), *pc, *gas_used),
            Outcome::OutOfGas { gas_used } => RefOutcome::OutOfGas(*gas_used),
        };
        assert_eq!(got_kind, want, "divergence for seed {seed}");
        match &got_kind {
            RefOutcome::Success(..) => successes += 1,
            RefOutcome::Trap(..) | RefOutcome::OutOfGas(..) => traps += 1,
            RefOutcome::Revert(..) => reversions += 1,
        }
        checked += 1;
    }
    assert_eq!(checked, 40);
    // The corpus must actually exercise both outcomes, not one branch.
    assert!(successes >= 15, "only {successes} successes");
    assert!(traps + reversions >= 1, "no failure outcomes exercised");
}

/// The verified artifact's exact container bytes, rebuilt from its parts.
fn raw_bytes(art: &milkybar_vm::VerifiedArtifact) -> Vec<u8> {
    let code = art.code();
    let funcs = art.funcs();
    let mut out = Vec::new();
    out.extend_from_slice(&milkybar_vm::verifier::MAGIC);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&(code.len() as u32).to_be_bytes());
    out.extend_from_slice(&(funcs.len() as u32).to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    for f in funcs {
        out.extend_from_slice(&f.entry_pc.to_be_bytes());
        out.extend_from_slice(&f.nargs.to_be_bytes());
        out.extend_from_slice(&f.nrets.to_be_bytes());
        out.extend_from_slice(&f.declared_max_stack.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
    }
    out.extend_from_slice(code);
    out
}

#[test]
fn reference_interpreter_matches_hand_written_edges() {
    // A handful of directed cases, including exhaustive 256-bit edges, that
    // the random generator is unlikely to hit together.
    let p = Profile::researcher(1_000_000_000);
    let refp = RefProfile {
        stack: p.stack_words_per_frame,
        depth: p.call_depth,
        mem: p.memory_bytes,
        gas: p.gas_limit,
    };
    let cases: [(u8, U256, U256); 6] = [
        (opcode::EXP, U256::from_u64(3), U256::MAX),
        (opcode::MULHI, U256::MAX, U256::MAX),
        (
            opcode::SDIV,
            U256::MAX.shift_right(1).wrapping_add(U256::ONE),
            U256::MAX,
        ),
        (opcode::SMOD, U256::MAX, U256::from_u64(3)),
        (opcode::ROL, U256::from_u64(255), U256::from_u128(1 << 127)),
        (opcode::SAR, U256::from_u64(7), U256::MAX),
    ];
    for (op, a, b) in cases {
        let mut prog = Program::new();
        let f = prog.func(3, 0);
        f.op(op);
        f.push_u64(0);
        f.op(opcode::MSTORE);
        f.push_u64(32);
        f.push_u64(0);
        f.op(opcode::RETURN);
        let art = prog.build(&p, Some(0)).unwrap();
        let args = [U256::ZERO, b, a];
        let got = art.execute(0, &args, &p).unwrap();
        let want = support::reference::run(&raw_bytes(&art), 0, &to_words(&args), refp);
        let got_kind = match &got {
            Outcome::Success { output, gas_used } => RefOutcome::Success(output.clone(), *gas_used),
            other => panic!("{other}"),
        };
        assert_eq!(got_kind, want, "opcode {op:#04x}");
    }
}

#[test]
fn per_opcode_gas_matches_the_reference_interpreter() {
    // One canonical snippet per opcode, compared on outcome and gas. This is
    // the check that isolates a schedule divergence to a single row.
    let profile = Profile::researcher(1_000_000_000);
    let refp = RefProfile {
        stack: profile.stack_words_per_frame,
        depth: profile.call_depth,
        mem: profile.memory_bytes,
        gas: profile.gas_limit,
    };
    let z = U256::ZERO;
    let five = U256::from_u64(5);
    let seven = U256::from_u64(7);
    let mut cases: Vec<(&str, u8, [U256; 3])> = Vec::new();
    for op in [
        opcode::ADD,
        opcode::SUB,
        opcode::MUL,
        opcode::MULHI,
        opcode::DIV,
        opcode::MOD,
        opcode::SDIV,
        opcode::SMOD,
        opcode::EXP,
        opcode::LT,
        opcode::GT,
        opcode::SLT,
        opcode::SGT,
        opcode::EQ,
        opcode::AND,
        opcode::OR,
        opcode::XOR,
        opcode::SHL,
        opcode::SHR,
        opcode::SAR,
        opcode::ROL,
        opcode::ROR,
        opcode::ADDMOD,
        opcode::MULMOD,
        opcode::ISZERO,
        opcode::NOT,
        opcode::POP,
        opcode::DUP1,
        opcode::SWAP1,
        opcode::RETURNDATASIZE,
        opcode::PUSH0,
        opcode::JUMPDEST,
    ] {
        cases.push(("op", op, [z, five, seven]));
    }
    cases.push(("mload0", opcode::MLOAD, [z, z, z]));
    cases.push(("mload31", opcode::MLOAD, [z, z, U256::from_u64(33)]));
    cases.push(("mstore", opcode::MSTORE, [z, seven, U256::from_u64(31)]));
    cases.push(("mstore8", opcode::MSTORE8, [z, seven, U256::from_u64(31)]));
    cases.push(("mload8", opcode::MLOAD8, [z, z, U256::from_u64(7)]));
    cases.push(("mexpand", opcode::MEXPAND, [z, z, U256::from_u64(100)]));
    cases.push(("mexpand0", opcode::MEXPAND, [z, z, z]));
    cases.push(("mcopy", opcode::MCOPY, [U256::from_u64(1), z, z]));
    cases.push(("mcopy0", opcode::MCOPY, [z, z, z]));
    cases.push((
        "mcopy_unaligned",
        opcode::MCOPY,
        [U256::from_u64(40), U256::from_u64(1), U256::from_u64(2)],
    ));
    cases.push(("rdcopy0", opcode::RETURNDATACOPY, [z, z, z]));

    for (name, op, args) in cases {
        let mut p = Program::new();
        let f = p.func(4, 0);
        f.op(op);
        f.push_u64(0);
        f.op(opcode::MSTORE);
        f.push_u64(32);
        f.push_u64(0);
        f.op(opcode::RETURN);
        let art = p.build(&profile, Some(0)).expect("snippet verifies");
        let mut full = vec![U256::ZERO];
        full.extend_from_slice(&args);
        let got = art.execute(0, &full, &profile).unwrap();
        let want = support::reference::run(&raw_bytes(&art), 0, &to_words(&full), refp);
        let got_kind = match &got {
            Outcome::Success { output, gas_used } => RefOutcome::Success(output.clone(), *gas_used),
            Outcome::Revert { output, gas_used } => RefOutcome::Revert(output.clone(), *gas_used),
            Outcome::Trap { kind, pc, gas_used } => RefOutcome::Trap(kind.as_str(), *pc, *gas_used),
            Outcome::OutOfGas { gas_used } => RefOutcome::OutOfGas(*gas_used),
        };
        assert_eq!(got_kind, want, "{name} opcode {op:#04x}");
    }
}
