//! Where execution time goes on `vm-isa-2`, and what a register engine behind the ISA gains:
//! `crates/milkybar-vm/README.md`, "Execution engine (design)". Run it through
//! `scripts/measure-vm-engine.sh`. It measures and changes nothing.
//!
//! Workloads: one honest session of every protocol under `examples/` that generates
//! (`examples/lang` excluded), and chosen `test` blocks of `lib/lang` and `examples/lang`. For
//! each it prints the dynamic instruction mix of the reference loop
//! (`VerifiedArtifact::execute`), the wall time of the precompiles, and the wall time of the
//! reference loop against the register prototype of `reg.rs`, whose `Outcome` must equal the
//! reference loop's on every call. It also prints where compile time goes.
//!
//! Usage: measure_vm_engine ROOT [REPS]

mod reg;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

use milkybar_lang::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_vm::{Event, Observer, Outcome, Profile, U256, VerifiedArtifact, opcode};

/// One VM invocation: the artifact, its entry and the argument words.
type Call = (VerifiedArtifact, usize, Vec<U256>);

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

/// Runs each entry on the reference loop and keeps the call.
struct Capture<'a> {
    artifacts: &'a Artifacts,
    profile: Profile,
    calls: Vec<Call>,
}

impl Executor for Capture<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let fault = |m: String| Stop::Fault(format!("{symbol}: {m}"));
        let (set, manifest) = self
            .artifacts
            .get(symbol)
            .ok_or_else(|| fault("no artifact".into()))?;
        let byte = |b: &u8| Value::Int(LangU256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest
            .encode_args(&values)
            .map_err(|e| fault(format!("{e:?}")))?;
        let outcome = set
            .artifact
            .execute(manifest.function_index, &words, &self.profile)
            .map_err(|e| fault(format!("{e:?}")))?;
        self.calls
            .push((set.artifact.clone(), manifest.function_index, words));
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(milkybar_proto::program_line(
                        &self.artifacts.source,
                        tag.span,
                    ))),
                    None => Err(fault("REVERT without a rejection tag".into())),
                }
            }
            other => Err(fault(format!("{other:?}"))),
        }
    }
}

/// Compile-stage seconds and artifact counts over the protocols.
#[derive(Default)]
struct Compile {
    protocols: usize,
    generate: f64,
    check: f64,
    lower: f64,
    verify: f64,
    artifacts: usize,
    bytes: usize,
    functions: usize,
    distinct: HashSet<[u8; 32]>,
}

/// One honest session of every protocol under `path` that generates and lowers.
fn protocol_calls(path: &Path, compile: &mut Compile) -> Vec<Call> {
    let mut files = Vec::new();
    match path.is_dir() {
        true => walk(path, &mut files),
        false => files.push(path.to_path_buf()),
    }
    files.sort();
    let profile = Profile::default_profile();
    let mut calls = Vec::new();
    // A fixed generator for the draws: any bytes do, the session only has to run.
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    };
    for f in files {
        let source = std::fs::read_to_string(&f).unwrap();
        let Ok(proto) = milkybar_core::parser::parse_str(&source) else {
            continue;
        };
        let t = Instant::now();
        let Ok(g) = milkybar_proto::generate(&proto) else {
            continue;
        };
        compile.generate += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let Ok(prepared) = milkybar_proto::artifact::prepare(&g) else {
            continue;
        };
        compile.check += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let Ok(artifacts) = prepared.lower(&profile) else {
            continue;
        };
        compile.lower += t.elapsed().as_secs_f64();
        compile.protocols += 1;
        for set in artifacts.all() {
            compile.artifacts += 1;
            compile.bytes += set.bytes.len();
            let t = Instant::now();
            milkybar_vm::verify(&set.bytes, &profile, None).unwrap();
            compile.verify += t.elapsed().as_secs_f64();
            for i in 0..set.artifact.funcs().len() {
                compile.functions += 1;
                compile.distinct.insert(set.artifact.function_hash(i));
            }
        }
        let draws: Vec<[u8; 64]> = (0..g.draws.len())
            .map(|_| std::array::from_fn(|_| next()))
            .collect();
        let mut exec = Capture {
            artifacts: &artifacts,
            profile: profile.clone(),
            calls: Vec::new(),
        };
        let mut network = |_: usize, bytes: &[u8]| Some(bytes.to_vec());
        if drive::run(&g, &mut exec, &draws, &mut network).is_ok() {
            calls.extend(exec.calls);
        }
    }
    calls
}

/// The `test` blocks of a `lib/lang` or `examples/lang` root whose name contains `filter`.
fn lang_calls(root: &Path, file: &str, filter: &str) -> Vec<Call> {
    let path = root.join(file);
    let text = std::fs::read_to_string(&path).unwrap();
    let loaded = milkybar_lang::compile_root(file, |p| match p {
        _ if p == file => Some(text.clone()),
        _ if p.starts_with("std/") => milkybar_lang::module::std_file(p),
        _ => std::fs::read_to_string(root.join(p)).ok(),
    });
    let program = loaded
        .program
        .unwrap_or_else(|d| panic!("{file}: {}", d[0].message));
    let profile = Profile::researcher(10_000_000_000);
    milkybar_lower::lower_test_drivers(&program, &profile)
        .into_iter()
        .filter(|d| d.name.contains(filter))
        .filter_map(|d| d.driver.ok())
        .map(|l| (l.artifact.clone(), l.entry, Vec::new()))
        .collect()
}

/// The reference loop's dynamic profile.
#[derive(Default)]
struct Prof {
    ops: BTreeMap<u8, u64>,
    pairs: BTreeMap<(u8, u8), u64>,
    steps: u64,
    calls: u64,
    xops: u64,
    xop_gas: u64,
    xop_ns: u128,
    prev: Option<u8>,
    xop_start: Option<Instant>,
}

impl Observer for Prof {
    fn event(&mut self, e: Event) {
        match e {
            Event::Step { opcode, .. } => {
                if let Some(t) = self.xop_start.take() {
                    self.xop_ns += t.elapsed().as_nanos();
                }
                let k = kind(opcode);
                if let Some(p) = self.prev.replace(k) {
                    *self.pairs.entry((p, k)).or_default() += 1;
                }
                *self.ops.entry(k).or_default() += 1;
                self.steps += 1;
            }
            Event::Precompile { gas, .. } => {
                self.xops += 1;
                self.xop_gas += gas;
                self.xop_start = Some(Instant::now());
            }
            Event::Call { .. } => self.calls += 1,
            _ => {}
        }
    }
}

/// Collapses the `PUSH`, `DUP` and `SWAP` ranges to one byte each.
fn kind(op: u8) -> u8 {
    match op {
        opcode::PUSH0 | opcode::PUSH1..=opcode::PUSH32 => opcode::PUSH1,
        opcode::DUP1..=opcode::DUP16 => opcode::DUP1,
        opcode::SWAP1..=opcode::SWAP16 => opcode::SWAP1,
        _ => op,
    }
}

fn profile_of(calls: &[Call], profile: &Profile) -> Prof {
    let mut p = Prof::default();
    for (a, e, args) in calls {
        p.prev = None;
        a.execute_observed(*e, args, profile, &mut p).unwrap();
        if let Some(t) = p.xop_start.take() {
            p.xop_ns += t.elapsed().as_nanos();
        }
    }
    p
}

struct Row {
    label: String,
    calls: usize,
    prof: Prof,
    gas: u64,
    reference: f64,
    register: f64,
    /// The register prototype with its 64-bit shortcuts, which are not constant time.
    narrow: f64,
    translate: f64,
    stack_ins: usize,
    reg_ins: usize,
    counts: Vec<u64>,
}

/// Best-of-`reps` wall time of both engines, interleaved, on `calls`.
fn measure(label: &str, calls: &[Call], reps: usize) -> Row {
    let profile = Profile::researcher(10_000_000_000);
    let t = Instant::now();
    let mut modules: HashMap<[u8; 32], reg::Module> = HashMap::new();
    for (a, ..) in calls {
        modules
            .entry(a.artifact_hash())
            .or_insert_with(|| reg::translate(a));
    }
    let translate = t.elapsed().as_secs_f64();
    let (mut reference, mut register, mut narrow, mut gas) = (f64::MAX, f64::MAX, f64::MAX, 0);
    for rep in 0..reps {
        let t = Instant::now();
        let want: Vec<Outcome> = calls
            .iter()
            .map(|(a, e, args)| a.execute(*e, args, &profile).unwrap())
            .collect();
        reference = reference.min(t.elapsed().as_secs_f64());
        let t = Instant::now();
        let got: Vec<Outcome> = calls
            .iter()
            .map(|(a, e, args)| {
                reg::Exec::new(&modules[&a.artifact_hash()], a, &profile).run(*e, args)
            })
            .collect();
        register = register.min(t.elapsed().as_secs_f64());
        let t = Instant::now();
        for (a, e, args) in calls {
            let mut x = reg::Exec::new(&modules[&a.artifact_hash()], a, &profile);
            x.narrow_ops = true;
            std::hint::black_box(x.run(*e, args));
        }
        narrow = narrow.min(t.elapsed().as_secs_f64());
        if rep == 0 {
            assert_eq!(got, want, "{label}: the register prototype differs");
            gas = want.iter().map(Outcome::gas_used).sum();
        }
    }
    let mut counts = vec![0; 40];
    for (a, e, args) in calls {
        let mut x = reg::Exec::new(&modules[&a.artifact_hash()], a, &profile);
        x.counts = Some(counts);
        x.run(*e, args);
        counts = x.counts.take().unwrap();
    }
    Row {
        label: label.to_string(),
        calls: calls.len(),
        prof: profile_of(calls, &profile),
        gas,
        reference,
        register,
        narrow,
        translate,
        stack_ins: modules.values().map(|m| m.stack_ins).sum(),
        reg_ins: modules.values().map(|m| m.reg_ins).sum(),
        counts,
    }
}

fn pct(n: u64, of: u64) -> String {
    format!("{:.1}%", 100.0 * n as f64 / of as f64)
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(args.next().expect("usage: measure_vm_engine ROOT [REPS]"));
    let reps: usize = args.next().map_or(5, |n| n.parse().unwrap());

    let mut compile = Compile::default();
    let sessions = protocol_calls(&root.join("examples"), &mut compile);
    let mut rows = vec![measure(
        "protocols, one honest session each",
        &sessions,
        reps,
    )];
    let schnorr = protocol_calls(&root.join("examples/schnorr.mb"), &mut Compile::default());
    rows.push(measure("`examples/schnorr.mb` session", &schnorr, reps * 3));
    for (label, file, filter) in [
        (
            "ChaCha20-Poly1305, lengths test",
            "lib/lang/chacha20_poly1305.mb",
            "lengths across block",
        ),
        (
            "Keccak-f[1600] in bytecode",
            "examples/lang/keccak_f.mb",
            "",
        ),
        (
            "secp256k1 `fmul_mont` against `fmul_ref`",
            "lib/lang/secp256k1.mb",
            "fmul_mont agrees",
        ),
        (
            "Ed25519 key, sign and verify",
            "lib/lang/ed25519_sig.mb",
            "TEST 1 key, sign and verify",
        ),
        ("HKDF-SHA-256 vectors", "lib/lang/hkdf_sha256.mb", ""),
        ("SHA-512 streaming", "lib/lang/sha512.mb", "streaming"),
    ] {
        rows.push(measure(label, &lang_calls(&root, file, filter), reps * 3));
    }

    println!("## Compile ({} protocols)\n", compile.protocols);
    println!(
        "generate {:.2} s, parse and type-check {:.2} s, lower {:.2} s (verify alone {:.2} s)",
        compile.generate, compile.check, compile.lower, compile.verify
    );
    println!(
        "{} artifacts, {} bytes, {} functions, {} distinct function hashes\n",
        compile.artifacts,
        compile.bytes,
        compile.functions,
        compile.distinct.len()
    );

    println!("## Engines (best of N, interleaved)\n");
    println!(
        "| Workload | VM calls | Stack instructions | Gas | Reference loop (ms) | Register prototype (ms) | Speedup | ns/instr, reference | ns/instr, register | Precompile share of reference time | With 64-bit shortcuts (ms) |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in &rows {
        let xop = r.prof.xop_ns as f64 / 1e9;
        println!(
            "| {} | {} | {} | {} | {:.1} | {:.1} | {:.2}x | {:.1} | {:.1} | {:.1}% | {:.1} |",
            r.label,
            r.calls,
            r.prof.steps,
            r.gas,
            r.reference * 1e3,
            r.register * 1e3,
            r.reference / r.register,
            (r.reference - xop).max(0.0) * 1e9 / r.prof.steps as f64,
            (r.register - xop).max(0.0) * 1e9 / r.prof.steps as f64,
            100.0 * xop / r.reference,
            r.narrow * 1e3,
        );
    }

    println!("\n## Instruction mix of the reference loop (share of executed instructions)\n");
    println!(
        "| Workload | PUSH/DUP/SWAP/POP | MLOAD/MSTORE/MLOAD8/MSTORE8/MCOPY | Jumps, JUMPDEST | CALL | XOP | PUSH then MLOAD | PUSH then MSTORE | Precompile share of gas |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
    for r in &rows {
        let p = &r.prof;
        let class = |ops: &[u8]| -> u64 { ops.iter().filter_map(|o| p.ops.get(o)).sum() };
        let pair = |a, b| p.pairs.get(&(a, b)).copied().unwrap_or(0);
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.label,
            pct(
                class(&[opcode::PUSH1, opcode::DUP1, opcode::SWAP1, opcode::POP]),
                p.steps
            ),
            pct(
                class(&[
                    opcode::MLOAD,
                    opcode::MSTORE,
                    opcode::MLOAD8,
                    opcode::MSTORE8,
                    opcode::MCOPY
                ]),
                p.steps
            ),
            pct(
                class(&[opcode::JUMP, opcode::JUMPI, opcode::JUMPDEST]),
                p.steps
            ),
            pct(p.calls, p.steps),
            pct(p.xops, p.steps),
            pct(pair(opcode::PUSH1, opcode::MLOAD), p.steps),
            pct(pair(opcode::PUSH1, opcode::MSTORE), p.steps),
            pct(p.xop_gas, r.gas),
        );
    }

    println!("\n## Register code\n");
    println!(
        "| Workload | Translation (ms) | Static size against stack code | Executed against stack instructions | Constant-offset Load | Constant-offset Store | Mov | Block entry |"
    );
    println!("|---|---:|---:|---:|---:|---:|---:|---:|");
    for r in &rows {
        let total: u64 = r.counts[..reg::OPS].iter().sum();
        println!(
            "| {} | {:.1} | {} | {} | {} | {} | {} | {} |",
            r.label,
            r.translate * 1e3,
            pct(r.reg_ins as u64, r.stack_ins as u64),
            pct(total, r.prof.steps),
            pct(r.counts[32], total),
            pct(r.counts[33], total),
            pct(r.counts[reg::MOV], total),
            pct(r.counts[reg::ENTER], total),
        );
    }
}
