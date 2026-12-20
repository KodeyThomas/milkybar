//! `vm-isa-2` leaves version 1 behaviour alone: every `lib/lang` and `examples/lang` test block
//! and every entry of an honest session of each runnable example, run as lowered (`vm-isa-1`,
//! schedule 1) and re-declared as `vm-isa-2` (schedule 2, jumps made entry-relative, calls through
//! import tables), gives the same outcome, output and
//! `TraceDigest`, and gas that differs only by the `MULMOD` repricing. The default test runs
//! `SAMPLE` (hashing, field arithmetic, a Ristretto scalar multiplication); the whole set takes
//! about two minutes in release, so it runs with `cargo test --release -- --ignored`.

mod common;

use std::collections::HashMap;
use std::path::Path;
use std::thread;

use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_vm::gas::{G_MID, G_MULMOD_V2};
use milkybar_vm::opcode::{CALL, JUMP, JUMPI, MULMOD};
use milkybar_vm::{
    Event, Isa, Observer, Outcome, Profile, TraceDigest, U256 as Word, VerifiedArtifact, verify,
};

/// The programs and examples the default test runs.
const SAMPLE: &[&str] = &[
    "lib/lang/sha256.mb",
    "lib/lang/keccak.mb",
    "examples/lang/modmul256.mb",
    "examples/commit_reveal.mb",
    "examples/heldout/r06_inv_tag.mb",
    "examples/fn_macro_hash_dlog_gen.mb",
];

fn profile(gas_schedule_id: u32) -> Profile {
    Profile {
        gas_schedule_id,
        ..Profile::researcher(1_000_000_000_000)
    }
}

/// The full trace, the trace with `Step` gas zeroed, and the `MULMOD` count.
#[derive(Default)]
struct Trace {
    full: TraceDigest,
    gasless: TraceDigest,
    mulmods: u64,
}

impl Observer for Trace {
    fn event(&mut self, event: Event) {
        self.full.event(event);
        let event = match event {
            Event::Step {
                func, pc, opcode, ..
            } => {
                self.mulmods += u64::from(opcode == MULMOD);
                Event::Step {
                    func,
                    pc,
                    opcode,
                    gas_before: 0,
                }
            }
            other => other,
        };
        self.gasless.event(event);
    }
}

fn run(
    artifact: &VerifiedArtifact,
    schedule: u32,
    entry: usize,
    args: &[Word],
) -> (Outcome, Trace) {
    let mut trace = Trace::default();
    let outcome = artifact
        .execute_observed(entry, args, &profile(schedule), &mut trace)
        .expect("the VM host refused the run");
    (outcome, trace)
}

/// Version 1 `bytes` re-declared as `vm-isa-2`: version, flags and schedule, with every jump
/// immediate made relative to its function's `entry_pc` and every `CALL` immediate made a slot of
/// the caller's import list, which lists its callees in first-use order.
fn as_v2(bytes: &[u8], v1: &VerifiedArtifact) -> Vec<u8> {
    let mut code = v1.code().to_vec();
    let mut imports: Vec<Vec<u32>> = Vec::new();
    for (i, f) in v1.funcs().iter().enumerate() {
        let mut list = Vec::new();
        let mut pc = f.entry_pc as usize;
        while pc < v1.region_end(i) as usize {
            let op = code[pc];
            let imm = u32::from_be_bytes(code[pc + 1..].first_chunk().copied().unwrap_or_default());
            let new = match op {
                JUMP | JUMPI => Some(imm - f.entry_pc),
                CALL => Some(list.iter().position(|&g| g == imm).unwrap_or_else(|| {
                    list.push(imm);
                    list.len() - 1
                }) as u32),
                _ => None,
            };
            if let Some(new) = new {
                code[pc + 1..pc + 5].copy_from_slice(&new.to_be_bytes());
            }
            pc += Isa::V1.info(op).unwrap().len;
        }
        imports.push(list);
    }
    let table = bytes.len() - code.len();
    let mut v2 = bytes[..table].to_vec();
    v2[4..12].copy_from_slice(&[0, 2, 0, 1, 0, 0, 0, 2]);
    let count = imports.iter().map(Vec::len).sum::<usize>() as u32;
    v2[20..24].copy_from_slice(&count.to_be_bytes());
    for (i, list) in imports.iter().enumerate() {
        let at = 24 + 16 * i + 12;
        v2[at..at + 2].copy_from_slice(&(list.len() as u16).to_be_bytes());
    }
    v2.extend(imports.iter().flatten().flat_map(|g| g.to_be_bytes()));
    v2.extend(code);
    v2
}

/// Runs `entry` under both ISAs, asserts they agree, and returns the version 1 outcome.
fn both(label: &str, bytes: &[u8], v1: &VerifiedArtifact, entry: usize, args: &[Word]) -> Outcome {
    let v2 = verify(&as_v2(bytes, v1), &profile(2), None).expect("verifies as vm-isa-2");
    let (a, ta) = run(v1, 1, entry, args);
    let (b, tb) = run(&v2, 2, entry, args);
    let output = |o: &Outcome| match o {
        Outcome::Success { output, .. } | Outcome::Revert { output, .. } => Some(output.clone()),
        _ => None,
    };
    let class = |o: &Outcome| std::mem::discriminant(o);
    assert_eq!(class(&a), class(&b), "{label}: outcome {a} vs {b}");
    assert_eq!(output(&a), output(&b), "{label}: output");
    let delta = ta.mulmods * (G_MULMOD_V2 - G_MID);
    assert_eq!(a.gas_used() + delta, b.gas_used(), "{label}: gas");
    assert_eq!(ta.gasless.finish(), tb.gasless.finish(), "{label}: trace");
    if ta.mulmods == 0 {
        assert_eq!(ta.full.finish(), tb.full.finish(), "{label}: trace digest");
    }
    a
}

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

/// The program of `files`, the last the root after the rest as a transitional bundle (WS17 M5):
/// only the root's `test` blocks are kept.
fn bundle(files: &[String]) -> milkybar_lang::ir::Program {
    let (last, line) = files.split_last().unwrap();
    let line: Vec<&str> = line.iter().map(String::as_str).collect();
    milkybar_lang::compile_bundle(&line, last, |p| match p.starts_with("std/") {
        true => milkybar_lang::module::std_file(p),
        false => std::fs::read_to_string(root().join(p)).ok(),
    })
    .program
    .expect("compiles")
}

/// The programs `scripts/check-lower-libs.sh` runs: each library that is not the tail of a
/// bundle, each `examples/lang` program, and each bundle in `lib/lang/bundles.txt`.
fn programs() -> Vec<(String, Vec<String>)> {
    let bundles: Vec<(&str, Vec<String>)> = milkybar_lang::stdlib::bundles()
        .map(|(name, files)| {
            (
                name,
                files.iter().map(|f| format!("lib/lang/{f}")).collect(),
            )
        })
        .collect();
    let mut out = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files: Vec<String> = std::fs::read_dir(root().join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .map(|f| format!("{dir}/{f}"))
            .collect();
        files.sort();
        let tail = |f: &String| bundles.iter().any(|(_, b)| b.last() == Some(f));
        out.extend(
            files
                .into_iter()
                .filter(|f| !tail(f))
                .map(|f| (f.clone(), vec![f])),
        );
    }
    out.extend(
        bundles
            .into_iter()
            .map(|(n, files)| (format!("bundle {n}"), files)),
    );
    out
}

/// Runs every test block of a program; returns how many ran.
fn test_blocks(label: &str, files: &[String]) -> usize {
    let program = bundle(files);
    let drivers = milkybar_lower::lower_test_drivers(&program, &profile(1));
    for test in &drivers {
        let l = test.driver.as_ref().expect("lowers");
        both(
            &format!("{label} {:?}", test.name),
            &l.bytes,
            &l.artifact,
            l.entry,
            &[],
        );
    }
    drivers.len()
}

/// The VM as an executor, checking each entry it runs under both ISAs.
struct Both<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    runs: usize,
}

impl Executor for Both<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let (set, manifest) = self.entries[symbol];
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest.encode_args(&values).expect("entry arguments");
        self.runs += 1;
        match both(
            symbol,
            &set.bytes,
            &set.artifact,
            manifest.function_index,
            &words,
        ) {
            Outcome::Success { output, .. } => Ok(output),
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

/// Drives one honest session with fixed draws; returns how many entries ran.
fn session(name: &str, proto: &milkybar_core::ast::Protocol) -> usize {
    let g = milkybar_proto::generate(proto).expect("generates");
    let artifacts = milkybar_proto::artifact::lower(&g, &profile(1)).expect("lowers");
    let entries = artifacts
        .all()
        .flat_map(|set| {
            set.entries
                .iter()
                .map(move |m| (m.symbol.as_str(), (set, m)))
        })
        .collect();
    let mut exec = Both { entries, runs: 0 };
    let mut state = name.bytes().fold(7u64, |h, b| h.rotate_left(5) ^ b as u64);
    let draws: Vec<[u8; 64]> = g
        .draws
        .iter()
        .map(|_| {
            std::array::from_fn(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1);
                (state >> 56) as u8
            })
        })
        .collect();
    let _ = drive::run(&g, &mut exec, &draws, &mut |_, b| Some(b.to_vec()));
    exec.runs
}

/// Checks every program and example `keep` selects; returns how many it checked.
fn check(keep: fn(&str) -> bool) -> usize {
    let programs = programs();
    let examples = common::runnable();
    let counts: Vec<usize> = thread::scope(|s| {
        let tests = programs
            .iter()
            .filter(|(l, _)| keep(l))
            .map(|(l, f)| s.spawn(move || test_blocks(l, f)));
        let sessions = examples
            .iter()
            .filter(|(n, _, _)| keep(n))
            .map(|(n, _, p)| s.spawn(move || session(n, p)));
        let handles: Vec<_> = tests.chain(sessions).collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let runs: usize = counts.iter().sum();
    assert!(runs > 0, "nothing ran");
    eprintln!("compared {runs} runs of {} programs", counts.len());
    counts.len()
}

#[test]
fn a_sample_behaves_identically_under_both_isas() {
    assert_eq!(
        check(|l| SAMPLE.contains(&l)),
        SAMPLE.len(),
        "a sample file moved"
    );
}

#[test]
#[ignore = "about two minutes in release; run with --ignored"]
fn everything_behaves_identically_under_both_isas() {
    check(|_| true);
}
