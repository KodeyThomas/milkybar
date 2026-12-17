//! Throughput measurements for the `vm-isa-1` reference VM.
//!
//! Timing methodology is the one used by the MILK-15 study harness
//! (`experiments/compile-spike/src/fair.rs`): calibrate the call count from a
//! single timed run, run warmups, take the median of seven repeated samples,
//! and report ns/unit and units/s. The workloads are hand-assembled
//! `vm-isa-1` bytecode from `milkybar_vm::programs`, not compiler output:
//! no codegen from the language exists yet.
//!
//! Numbers from this binary are empirical measurements of this crate on this
//! machine. They are not conformance evidence and not a performance claim
//! about compiler output.
//!
//! Usage: `cargo run --release -p milkybar-vm --bin vm-bench [-- --csv PATH]`

use std::time::Instant;

use milkybar_vm::profile::{Profile, RESEARCHER_STACK_WORDS_PER_FRAME};
use milkybar_vm::programs::{keccak_f_program, modmul_chain_program, secp256k1_prime};
use milkybar_vm::u256::U256;
use milkybar_vm::{Outcome, verify};

struct Row {
    workload: &'static str,
    variant: &'static str,
    units_per_call: u64,
    calls_per_sample: u64,
    repeats: usize,
    median_ms: f64,
    ns_per_unit: f64,
    units_per_s: f64,
    gas_per_unit: f64,
    bytecode_bytes: usize,
    instructions: usize,
}

fn measure<F: FnMut()>(
    workload: &'static str,
    variant: &'static str,
    units_per_call: u64,
    gas_per_call: u64,
    bytecode_bytes: usize,
    instructions: usize,
    mut f: F,
) -> Row {
    // Calibrate: how long does one call take?
    let t0 = Instant::now();
    f();
    let one_ns = t0.elapsed().as_nanos().max(1);
    let target_ns: u128 = 300 * 1_000_000;
    let calls = (target_ns / one_ns).clamp(1, 20_000) as u64;
    let (warmups, repeats) = if one_ns > 1_000_000_000 {
        (1usize, 2usize)
    } else if one_ns > 100_000_000 {
        (1usize, 3usize)
    } else {
        (2usize, 7usize)
    };
    for _ in 0..warmups {
        for _ in 0..calls {
            f();
        }
    }
    let mut samples = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let t = Instant::now();
        for _ in 0..calls {
            f();
        }
        samples.push(t.elapsed().as_nanos());
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    let ns_per_unit = median as f64 / (calls as f64 * units_per_call as f64);
    Row {
        workload,
        variant,
        units_per_call,
        calls_per_sample: calls,
        repeats,
        median_ms: median as f64 / 1_000_000.0,
        ns_per_unit,
        units_per_s: 1_000_000_000.0 / ns_per_unit,
        gas_per_unit: gas_per_call as f64 / units_per_call as f64,
        bytecode_bytes,
        instructions,
    }
}

fn instruction_count(code: &[u8]) -> usize {
    let mut pc = 0;
    let mut n = 0;
    while pc < code.len() {
        match milkybar_vm::opcode::insn_len(code[pc]) {
            Some(len) => {
                pc += len;
                n += 1;
            }
            None => break,
        }
    }
    n
}

fn main() {
    let csv_path = std::env::args()
        .skip_while(|a| a != "--csv")
        .nth(1)
        .unwrap_or_default();

    let profile = Profile {
        stack_words_per_frame: RESEARCHER_STACK_WORDS_PER_FRAME,
        ..Profile::researcher(100_000_000_000)
    };

    let mut rows = Vec::new();

    // Keccak-f[1600]: n = 10 permutations per invocation.
    let (p, entry) = keccak_f_program();
    let artifact = p.build(&profile, None).expect("keccak program verifies");
    let code_len = artifact.code().len();
    let ninstr = instruction_count(artifact.code());
    let mut args: Vec<U256> = vec![U256::ZERO; 25];
    args.push(U256::from_u64(10));
    let gas_per_call = match artifact.execute(entry, &args, &profile).unwrap() {
        Outcome::Success { gas_used, output } => {
            // Zero-state permutation must not stay zero: a cheap sanity check
            // that the timed workload really runs.
            assert!(
                output.iter().any(|b| *b != 0),
                "keccak workload produced zeros"
            );
            gas_used
        }
        other => panic!("keccak workload failed: {other}"),
    };
    rows.push(measure(
        "keccak_f1600",
        "execute",
        10,
        gas_per_call,
        code_len,
        ninstr,
        || {
            let out = artifact.execute(entry, &args, &profile).unwrap();
            debug_assert!(matches!(out, Outcome::Success { .. }));
        },
    ));

    // 256-bit modular multiply chain: n = 10 multiplies per invocation.
    let (p, entry) = modmul_chain_program();
    let artifact = p
        .build(&profile, Some(entry))
        .expect("modmul program verifies");
    let code_len = artifact.code().len();
    let ninstr = instruction_count(artifact.code());
    let a = U256::from_be_slice(&[0x37; 32]);
    let b = U256::from_be_slice(&[0x11; 32]);
    let n = U256::from_u64(10);
    let mut expected = a;
    for _ in 0..10 {
        expected = expected.mulmod(b, secp256k1_prime());
    }
    let gas_per_call = match artifact.execute(entry, &[a, b, n], &profile).unwrap() {
        Outcome::Success { gas_used, output } => {
            assert_eq!(
                output,
                expected.to_be_bytes().to_vec(),
                "modmul workload result is wrong"
            );
            gas_used
        }
        other => panic!("modmul workload failed: {other}"),
    };
    rows.push(measure(
        "modmul256",
        "execute",
        10,
        gas_per_call,
        code_len,
        ninstr,
        || {
            let out = artifact.execute(entry, &[a, b, n], &profile).unwrap();
            debug_assert!(matches!(out, Outcome::Success { .. }));
        },
    ));

    // Verifier cost for the same artifact, for the report's sizing.
    let (p, _) = keccak_f_program();
    let verified = p.build(&profile, None).unwrap();
    let declared: Vec<u32> = verified
        .funcs()
        .iter()
        .map(|f| f.declared_max_stack)
        .collect();
    let bytes = p.assemble_with_declared(&declared);
    assert!(verify(&bytes, &profile, None).is_ok());
    let code_start = 24 + 16 * declared.len();
    rows.push(measure(
        "keccak_f1600",
        "verify",
        1,
        0,
        bytes.len(),
        instruction_count(&bytes[code_start..]),
        || {
            let v = verify(&bytes, &profile, None).unwrap();
            debug_assert_eq!(v.funcs().len(), 2);
        },
    ));

    println!(
        "workload,variant,units_per_call,calls_per_sample,repeats,median_ms,ns_per_unit,units_per_s,gas_per_unit,bytecode_bytes,instructions"
    );
    for r in &rows {
        println!(
            "{},{},{},{},{},{:.3},{:.2},{:.1},{:.1},{},{}",
            r.workload,
            r.variant,
            r.units_per_call,
            r.calls_per_sample,
            r.repeats,
            r.median_ms,
            r.ns_per_unit,
            r.units_per_s,
            r.gas_per_unit,
            r.bytecode_bytes,
            r.instructions
        );
    }
    if !csv_path.is_empty() {
        let mut out = String::from(
            "workload,variant,units_per_call,calls_per_sample,repeats,median_ms,ns_per_unit,units_per_s,gas_per_unit,bytecode_bytes,instructions\n",
        );
        for r in &rows {
            out.push_str(&format!(
                "{},{},{},{},{},{:.3},{:.2},{:.1},{:.1},{},{}\n",
                r.workload,
                r.variant,
                r.units_per_call,
                r.calls_per_sample,
                r.repeats,
                r.median_ms,
                r.ns_per_unit,
                r.units_per_s,
                r.gas_per_unit,
                r.bytecode_bytes,
                r.instructions
            ));
        }
        std::fs::write(&csv_path, out).expect("write csv");
        println!("# wrote {csv_path}");
    }
}
