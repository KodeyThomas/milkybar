//! WS18 M7: the symvm step loop equals `VerifiedArtifact::execute` (outcome, output, trap, gas
//! and the full event trace) on every artifact these suites build, at `vm-isa-1` and
//! `vm-isa-2`:
//! - every `test` block of each `lib/lang` library, `examples/lang` program and bundle of
//!   `lib/lang/bundles.txt` (the programs `scripts/check-lower-libs.sh` runs), each also under
//!   a gas limit of half its use (at most `OOG_GAS`), a 4 KiB memory bound and a call depth of
//!   2, so the exhaustion traps are compared too;
//! - every entry of a session of each protocol under `examples/` (outside `examples/lang`) that
//!   generates, and of the secp256k1 twin of each Ristretto255 one, delivered honestly and with
//!   the first bit of every message flipped (the rejection paths);
//! - hand-assembled `vm-isa-2` programs using the rework M4a buffers and `CSELECT`, which the
//!   lowering does not emit yet, under every gas limit and small memory bound.
//!
//! The trace is compared as an event count and a fold of every event's fields. About 25 s in
//! release on ten cores; CI runs it in sweep shard A.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::thread;

use milkybar_core::group::{self, twin};
use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_vm::{Event, HostError, Observer, Outcome, Profile, U256 as Word, VerifiedArtifact};

/// The gas limit of the out-of-gas comparison, at most: it stops early, so a long test stays
/// cheap.
const OOG_GAS: u64 = 1_000_000;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn profile(isa: u32) -> Profile {
    Profile {
        gas_schedule_id: isa,
        ..Profile::researcher(1_000_000_000_000)
    }
}

/// Runs one call on both loops under `p`, asserts the outcome and trace are equal, and returns
/// the outcome.
fn compare(
    label: &str,
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[Word],
    p: &Profile,
) -> Result<Outcome, HostError> {
    let (mut vm_trace, mut sym_trace) = (Trace::default(), Trace::default());
    let vm = artifact.execute_observed(entry, args, p, &mut vm_trace);
    let sym = milkybar_symvm::execute_observed(artifact, entry, args, p, &mut sym_trace);
    assert_eq!(vm, sym, "{label}: outcome");
    assert_eq!(vm_trace, sym_trace, "{label}: trace");
    vm
}

/// The event count and a fold of every event's fields. A fast stand-in for `TraceDigest`
/// (SHA-256 per event, several times the cost of the VM): spotting drift needs no collision
/// resistance.
#[derive(Debug, Default, PartialEq, Eq)]
struct Trace {
    events: u64,
    fold: u64,
}

impl Observer for Trace {
    fn event(&mut self, event: Event) {
        self.events += 1;
        event.hash(self);
    }
}

impl Hasher for Trace {
    fn finish(&self) -> u64 {
        self.fold
    }

    fn write(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.write_u64(b.into()));
    }

    fn write_u64(&mut self, v: u64) {
        self.fold = (self.fold.rotate_left(5) ^ v).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    fn write_u8(&mut self, v: u8) {
        self.write_u64(v.into());
    }

    fn write_u32(&mut self, v: u32) {
        self.write_u64(v.into());
    }

    fn write_usize(&mut self, v: usize) {
        self.write_u64(v as u64);
    }

    fn write_isize(&mut self, v: isize) {
        self.write_u64(v as u64);
    }
}

/// [`compare`] under `p`, and under limits that make the run exhaust or trap: half its gas (at
/// most `OOG_GAS`), a 4 KiB memory bound and a call depth of 2. Returns the calls compared.
fn compare_limits(
    label: &str,
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[Word],
    p: &Profile,
) -> usize {
    let gas = compare(label, artifact, entry, args, p).map_or(0, |o| o.gas_used());
    let tight = [
        Profile {
            gas_limit: (gas / 2).clamp(1, OOG_GAS),
            ..p.clone()
        },
        Profile {
            memory_bytes: 4096,
            ..p.clone()
        },
        Profile {
            call_depth: 2,
            ..p.clone()
        },
    ];
    for (i, p) in tight.iter().enumerate() {
        compare(&format!("{label} (limit {i})"), artifact, entry, args, p).ok();
    }
    1 + tight.len()
}

/// Concatenated program files, all but the last without their `test` blocks.
fn text(f: &str) -> String {
    std::fs::read_to_string(root().join(f)).unwrap()
}

fn bundle(files: &[String]) -> String {
    let last = files.len() - 1;
    files
        .iter()
        .enumerate()
        .map(|(i, f)| match i < last {
            true => milkybar_lang::stdlib::strip_tests(&text(f)),
            false => text(f).lines().map(|l| format!("{l}\n")).collect(),
        })
        .collect()
}

fn mb_files(dir: &Path, recurse: bool, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && recurse && !path.ends_with("lang") {
            mb_files(&path, recurse, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

fn relative(paths: Vec<PathBuf>) -> Vec<String> {
    let mut names: Vec<String> = paths
        .iter()
        .map(|p| p.strip_prefix(root()).unwrap().display().to_string())
        .collect();
    names.sort();
    names
}

/// The programs `scripts/check-lower-libs.sh` runs: each library that is not the tail of a
/// bundle, each `examples/lang` program, and each bundle.
fn programs() -> Vec<(String, Vec<String>)> {
    let bundles: Vec<(String, Vec<String>)> = milkybar_lang::stdlib::bundles()
        .map(|(name, files)| {
            let files = files.iter().map(|f| format!("lib/lang/{f}")).collect();
            (format!("bundle {name}"), files)
        })
        .collect();
    let tail = |f: &String| bundles.iter().any(|(_, b)| b.last() == Some(f));
    let mut out = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files = Vec::new();
        mb_files(&root().join(dir), false, &mut files);
        out.extend(
            relative(files)
                .into_iter()
                .filter(|f| !tail(f))
                .map(|f| (f.clone(), vec![f])),
        );
    }
    out.extend(bundles);
    out
}

/// Every test block of a program at `isa`; returns how many calls it compared.
fn test_blocks(label: &str, files: &[String], isa: u32) -> usize {
    let program = match files {
        // A module root resolves its imports as `milkybar lower` does: `std/` names `lib/lang`,
        // any other path is relative to the root's directory.
        [f] if text(f).contains("import ") => {
            let loaded = milkybar_lang::compile_root(f, |p| match p.strip_prefix("std/") {
                Some(lib) => Some(text(&format!("lib/lang/{lib}"))),
                None => std::fs::read_to_string(root().join(p)).ok(),
            });
            loaded.program.expect("compiles")
        }
        _ => milkybar_lang::compile(&bundle(files)).expect("compiles"),
    };
    let drivers = milkybar_lower::lower_test_drivers(&program, &profile(isa));
    let calls = drivers.iter().map(|test| {
        let l = test.driver.as_ref().expect("lowers");
        let label = format!("{label} isa {isa} {:?}", test.name);
        compare_limits(&label, &l.artifact, l.entry, &[], &profile(isa))
    });
    calls.sum()
}

/// Each protocol under `examples/`, and the secp256k1 twin of each Ristretto255 one:
/// `(name, source)`.
fn protocols() -> Vec<(String, String)> {
    let mut files = Vec::new();
    mb_files(&root().join("examples"), true, &mut files);
    relative(files)
        .into_iter()
        .flat_map(|name| {
            let source = std::fs::read_to_string(root().join(&name)).unwrap();
            let legacy = milkybar_core::parser::parse_str(&source)
                .is_ok_and(|p| p.group_profile().ok() == Some(group::Profile::LEGACY));
            let twin = (legacy
                .then(|| twin(&source, group::Profile::SECP256K1))
                .flatten())
            .map(|t| (format!("{name}@secp256k1"), t));
            [(name, source)].into_iter().chain(twin)
        })
        .collect()
}

/// The VM as an executor, comparing both loops on every call it runs.
struct Both<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    source: &'a str,
    profile: Profile,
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
        let (entry, p) = (manifest.function_index, &self.profile);
        match compare(symbol, &set.artifact, entry, &words, p).expect("runs") {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(tag.span.line_col(self.source).0)),
                    None => Err(Stop::Fault("REVERT without a tag".into())),
                }
            }
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

/// An honest and a bit-flipped session of `source` at `isa`; returns how many calls it
/// compared, or 0 when the protocol does not generate.
fn sessions(name: &str, source: &str, isa: u32) -> usize {
    let Ok(proto) = milkybar_core::parser::parse_str(source) else {
        return 0;
    };
    let Ok(g) = milkybar_proto::generate(&proto) else {
        return 0;
    };
    let artifacts = milkybar_proto::artifact::lower(&g, &profile(isa)).expect("lowers");
    let mut exec = Both {
        entries: artifacts
            .all()
            .flat_map(|set| {
                set.entries
                    .iter()
                    .map(move |m| (m.symbol.as_str(), (set, m)))
            })
            .collect(),
        source: &artifacts.source,
        profile: profile(isa),
        runs: 0,
    };
    let mut state = name.bytes().fold(7u64, |h, b| h.rotate_left(5) ^ b as u64);
    let draws: Vec<[u8; 64]> = (g.draws.iter())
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
    let flip = |_: usize, b: &[u8]| {
        let mut b = b.to_vec();
        b[0] ^= 1;
        Some(b)
    };
    let _ = drive::run(&g, &mut exec, &draws, &mut { flip });
    exec.runs
}

#[test]
fn every_artifact_runs_identically_on_both_loops() {
    let (programs, protocols) = (programs(), protocols());
    let (tests, runs): (Vec<usize>, Vec<usize>) = thread::scope(|s| {
        let tests: Vec<_> = (programs.iter())
            .flat_map(|(l, f)| [1, 2].map(|isa| s.spawn(move || test_blocks(l, f, isa))))
            .collect();
        let runs: Vec<_> = (protocols.iter())
            .flat_map(|(n, src)| [1, 2].map(|isa| s.spawn(move || sessions(n, src, isa))))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<usize>>| {
            h.into_iter().map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(runs))
    });
    let generated = runs.iter().filter(|&&n| n > 0).count();
    eprintln!(
        "compared {} test-block calls of {} programs and {} entry calls of {generated} protocol \
         artifacts, at isa 1 and 2",
        tests.iter().sum::<usize>(),
        programs.len(),
        runs.iter().sum::<usize>(),
    );
    assert!(
        tests.iter().all(|&n| n > 0),
        "a program without test blocks"
    );
    assert!(generated > 0, "no protocol generated");
}

/// The host refusals match too.
#[test]
fn host_errors_match() {
    let program = milkybar_lang::compile("fn f(x: u256) -> u256 { return x; }").expect("compiles");
    let l = milkybar_lower::lower_program(&program, "f", &profile(1)).expect("lowers");
    let args = vec![Word::ONE; l.artifact.funcs()[l.entry].nargs.into()];
    let extra = vec![Word::ONE; args.len() + 1];
    let cases: [(usize, &[Word], Profile); 4] = [
        (l.artifact.funcs().len(), &args, profile(1)),
        (l.entry, &extra, profile(1)),
        (l.entry, &args, profile(2)),
        (
            l.entry,
            &args,
            Profile {
                stack_words_per_frame: 1,
                ..profile(1)
            },
        ),
    ];
    for (entry, args, p) in &cases {
        let vm = l.artifact.execute(*entry, args, p);
        assert!(vm.is_err());
        assert_eq!(vm, milkybar_symvm::execute(&l.artifact, *entry, args, p));
    }
    assert!(milkybar_symvm::lockstep(&l.artifact, l.entry, &args, &profile(1)).is_ok());
}

/// Rework M4a: `MARGS`/`MRETS` buffers, `ARGDATA*` and `CSELECT`, which no lowered artifact
/// uses yet, on hand-assembled programs, under every gas limit up to the run's use (every
/// out-of-gas point) and every memory bound up to 2 KiB (every `MemoryLimit` check).
#[test]
fn buffers_and_cselect_run_identically_on_both_loops() {
    use milkybar_vm::asm::Program;
    use milkybar_vm::opcode::*;
    use milkybar_vm::{FuncMeta, Isa};
    let both = FuncMeta::MARGS | FuncMeta::MRETS;
    // 0: copies its buffer to memory at `ARGDATASIZE` bytes past 0, returns `x + 1` and
    // `mem[0, 2 * size)`. 1: the entry, `(x, offset, len)`, stores two words, calls 0, copies
    // the result to 64 and returns it. 2: reads its buffer from `src = 1`. 3: returns a result
    // buffer of the length it is given. 4: `CSELECT` of its three arguments. 5: `n -> 3(n)`,
    // then 2 with an `n`-byte buffer.
    let mut p = Program::with_isa(Isa::V2);
    p.func(1, 1)
        .flags(both)
        .op(ARGDATASIZE)
        .op(PUSH0)
        .op(ARGDATASIZE)
        .op(ARGDATACOPY)
        .push_u64(1)
        .op(ADD)
        .op(PUSH0)
        .op(ARGDATASIZE)
        .op(DUP1)
        .op(ADD)
        .op(RET);
    let entry = p.func(3, 0);
    entry.push_u64(0xAB).op(PUSH0).op(MSTORE);
    entry.push_u64(0xCD).push_u64(32).op(MSTORE);
    entry.call(0).op(POP);
    entry
        .op(RETURNDATASIZE)
        .op(PUSH0)
        .push_u64(64)
        .op(RETURNDATACOPY);
    entry.op(RETURNDATASIZE).push_u64(64).op(RETURN);
    p.func(0, 0)
        .flags(FuncMeta::MARGS)
        .op(ARGDATASIZE)
        .push_u64(1)
        .op(PUSH0)
        .op(ARGDATACOPY)
        .op(RET);
    p.func(1, 0)
        .flags(FuncMeta::MRETS)
        .op(PUSH0)
        .op(SWAP1)
        .op(RET);
    return_top(p.func(3, 0).op(CSELECT));
    let entries = p.func(1, 0);
    entries.op(DUP1).call(3);
    entries.push_u64(0).op(SWAP1).call(2).op(STOP);
    let p2 = profile(2);
    let art = p.build(&p2, None).expect("verifies");
    let w = Word::from_u64;
    let cases: Vec<(usize, Vec<Word>)> = vec![
        (1, vec![w(41), w(3), w(37)]),
        (1, vec![w(41), w(60), w(100)]),
        (1, vec![w(41), Word::MAX, w(0)]),
        (1, vec![w(41), w(0), w(p2.memory_bytes + 1)]),
        (1, vec![w(41), Word::MAX, w(1)]),
        (4, vec![w(7), w(9), w(0)]),
        (4, vec![w(7), w(9), Word::MAX]),
        (5, vec![w(0)]),
        (5, vec![w(5)]),
        (5, vec![w(40)]),
    ];
    for (entry, args) in &cases {
        let label = format!("entry {entry} {args:?}");
        let full = compare(&label, &art, *entry, args, &p2).expect("runs");
        for gas_limit in 1..=full.gas_used() {
            let p = Profile {
                gas_limit,
                ..p2.clone()
            };
            compare(&label, &art, *entry, args, &p).expect("runs");
        }
        for memory_bytes in 1..=2048 {
            let p = Profile {
                memory_bytes,
                ..p2.clone()
            };
            compare(&label, &art, *entry, args, &p).expect("runs");
        }
    }
    // A buffer function is refused as an entry by both.
    for entry in [0, 2, 3] {
        let args = vec![Word::ONE; art.funcs()[entry].nargs.into()];
        let vm = art.execute(entry, &args, &p2);
        assert!(
            matches!(vm, Err(HostError::EntryUsesBuffer { .. })),
            "{vm:?}"
        );
        assert_eq!(vm, milkybar_symvm::execute(&art, entry, &args, &p2));
    }
}

/// Stores the top word at 0 and returns it.
fn return_top(f: &mut milkybar_vm::asm::FuncAsm) {
    use milkybar_vm::opcode::{MSTORE, PUSH0, RETURN};
    f.op(PUSH0).op(MSTORE).push_u64(32).op(PUSH0).op(RETURN);
}
