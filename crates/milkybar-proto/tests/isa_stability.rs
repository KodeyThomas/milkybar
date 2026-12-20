//! `vm-isa-2` keeps the meaning of every program, lowered from source for `vm-isa-1`
//! (schedule 1) and for `vm-isa-2` (schedule 2): each `lib/lang` and `examples/lang` test block
//! gives the same outcome class and output, and a rejection resolves to the same `assert`; an
//! honest session of each runnable example sends the same messages and ends the same way. Gas
//! and traces are not compared: at isa 2 the lowering calls the precompiles, a `REVERT` ends the
//! execution without a re-raise (rework M3), and `assert` tags are per-function ordinals
//! (`crates/milkybar-vm/README.md`, R12). The default test runs `SAMPLE` (hashing, field arithmetic, a Ristretto scalar
//! multiplication); the whole set runs with `cargo test --release -- --ignored`.

mod common;

use std::path::Path;
use std::thread;

use milkybar_lang::span::Span;
use milkybar_lower::Lowered;
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive;
use milkybar_vm::{Outcome, Profile, TrapKind};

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

/// What both ISAs must agree on: a success's output, a rejection's `assert` (its raw output
/// when no tag resolves at its origin), a trap's kind, or running out of gas.
#[derive(Debug, PartialEq)]
enum Seen {
    Success(Vec<u8>),
    Assert(Span),
    Revert(Vec<u8>),
    Trap(TrapKind),
    OutOfGas,
}

/// Runs a test driver lowered for `isa`.
fn run(l: &Lowered, isa: u32) -> (Outcome, Seen) {
    let outcome = l
        .artifact
        .execute(l.entry, &[], &profile(isa))
        .expect("the VM host refused the run");
    let seen = match &outcome {
        Outcome::Success { output, .. } => Seen::Success(output.clone()),
        Outcome::Revert { output, origin, .. } => {
            match l.manifest.rejection_tag_from_output(*origin, output) {
                Some(tag) => Seen::Assert(tag.span),
                None => Seen::Revert(output.clone()),
            }
        }
        Outcome::Trap { kind, .. } => Seen::Trap(*kind),
        Outcome::OutOfGas { .. } => Seen::OutOfGas,
    };
    (outcome, seen)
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
    let v1 = milkybar_lower::lower_test_drivers(&program, &profile(1));
    let v2 = milkybar_lower::lower_test_drivers(&program, &profile(2));
    assert_eq!(v1.len(), v2.len(), "{label}: test blocks");
    for (t1, t2) in v1.iter().zip(&v2) {
        assert_eq!(t1.name, t2.name, "{label}");
        let label = format!("{label} {:?}", t1.name);
        let (l1, l2) = (t1.driver.as_ref(), t2.driver.as_ref());
        let (l1, l2) = (l1.expect("lowers at isa 1"), l2.expect("lowers at isa 2"));
        let ((a, seen1), (b, seen2)) = (run(l1, 1), run(l2, 2));
        assert_eq!(seen1, seen2, "{label}: {a} vs {b}");
    }
    v1.len()
}

/// Drives one honest session with fixed draws under each ISA, and compares what the session
/// shows: every message sent and delivered, each role's abort and acceptance, and the global
/// `verify`. Role states are not compared: they hold internal representations (a point's
/// projective coordinates, say) that the isa 2 precompile paths compute differently. Returns
/// how many entries ran.
fn session(name: &str, proto: &milkybar_core::ast::Protocol) -> usize {
    let g = milkybar_proto::generate(proto).expect("generates");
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
    let [(a, runs), (b, _)] = [1, 2].map(|isa| {
        let artifacts = milkybar_proto::artifact::lower(&g, &profile(isa)).expect("lowers");
        let mut vm = Vm::new(&artifacts, profile(isa));
        let session = drive::run(&g, &mut vm, &draws, &mut |_, b| Some(b.to_vec()));
        // A fault names the entry first; the rest of its text carries isa-specific gas.
        let seen = session
            .map(|s| (s.sent, s.delivered, s.aborted, s.accepted, s.global))
            .map_err(|e| e.split(':').next().map(String::from));
        (seen, vm.gas.len())
    });
    assert_eq!(a, b, "{name}: session");
    runs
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
