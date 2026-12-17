//! Keccak-f[1600] as ordinary `vm-isa-1` bytecode, checked against the
//! repository's conformance vectors.

mod support;

use milkybar_vm::Outcome;
use milkybar_vm::profile::Profile;
use milkybar_vm::programs::{keccak_f_program, secp256k1_prime};
use milkybar_vm::u256::U256;

fn vector_states() -> Vec<(Vec<u8>, Vec<u8>)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/generated/keccak_f.vec"
    );
    let text = std::fs::read_to_string(path).expect("keccak_f vectors present");
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let a = hex(parts.next().unwrap());
        let b = hex(parts.next().unwrap());
        out.push((a, b));
    }
    out
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The vectors store each 64-bit lane little-endian; the VM program keeps one
/// lane per 32-byte big-endian word.
fn lanes_from_le(bytes: &[u8]) -> Vec<U256> {
    (0..25)
        .map(|i| {
            let mut le = [0u8; 8];
            le.copy_from_slice(&bytes[8 * i..8 * i + 8]);
            U256::from_u64(u64::from_le_bytes(le))
        })
        .collect()
}

fn words_to_le_bytes(words: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(200);
    for i in 0..25 {
        let w = &words[32 * i..32 * i + 32];
        let mut lane = [0u8; 8];
        lane.copy_from_slice(&w[24..32]);
        out.extend_from_slice(&u64::from_be_bytes(lane).to_le_bytes());
    }
    out
}

#[test]
fn keccak_f_matches_conformance_vectors() {
    let profile = Profile::researcher(1_000_000_000_000);
    let (program, entry) = keccak_f_program();
    let artifact = program
        .build(&profile, None)
        .expect("keccak program verifies");

    let vectors = vector_states();
    assert!(vectors.len() >= 3, "expected keccak-f vectors in repo");
    for (state, expected) in vectors {
        let mut args: Vec<U256> = lanes_from_le(&state);
        args.push(U256::from_u64(1));
        let outcome = artifact.execute(entry, &args, &profile).expect("executes");
        match outcome {
            Outcome::Success { output, gas_used } => {
                assert_eq!(output.len(), 800);
                let got = words_to_le_bytes(&output);
                assert_eq!(
                    hex_of(&got),
                    hex_of(&expected),
                    "keccak-f permutation mismatch for state {}",
                    hex_of(&state)
                );
                assert!(gas_used > 0);
            }
            other => panic!("expected success, got {other}"),
        }
    }
}

#[test]
fn keccak_f_is_deterministic_and_repeatable() {
    let profile = Profile::researcher(1_000_000_000_000);
    let (program, entry) = keccak_f_program();
    let artifact = program.build(&profile, None).unwrap();
    let mut args: Vec<U256> = vec![U256::ZERO; 25];
    args.push(U256::from_u64(3));
    let a = artifact.execute(entry, &args, &profile).unwrap();
    let b = artifact.execute(entry, &args, &profile).unwrap();
    assert_eq!(a, b);

    // Three permutations must differ from one.
    let mut one = args.clone();
    one[25] = U256::from_u64(1);
    let single = artifact.execute(entry, &one, &profile).unwrap();
    assert_ne!(a, single);
}

#[test]
fn modmul_chain_matches_exact_arithmetic() {
    let profile = Profile::default_profile();
    let (program, entry) = milkybar_vm::programs::modmul_chain_program();
    let artifact = program.build(&profile, Some(entry)).unwrap();
    let p = secp256k1_prime();
    let a = U256::from_u64(0x1234_5678_9abc_def0);
    let b = U256::from_u64(0x0fed_cba9_8765_4321);
    for n in [0u64, 1, 2, 5] {
        let mut expected = a;
        for _ in 0..n {
            expected = expected.mulmod(b, p);
        }
        let outcome = artifact
            .execute(entry, &[a, b, U256::from_u64(n)], &profile)
            .unwrap();
        match outcome {
            Outcome::Success { output, .. } => {
                assert_eq!(output, expected.to_be_bytes().to_vec());
            }
            other => panic!("expected success, got {other}"),
        }
    }
}
