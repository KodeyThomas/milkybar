#[path = "common/adapter.rs"]
mod adapter;
#[path = "common/kept.rs"]
mod kept;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::{BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::thread;

use milkybar_lang::value::Value;
use milkybar_lang::{U256, ir, module, preview};
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Rejection, Stop};
use milkybar_vm::{
    Event, HostError, Observer, Outcome, Profile, TrapKind, U256 as Word, VerifiedArtifact,
};
use replay::Frontend;

const OOG_GAS: u64 = 1_000_000;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn profile() -> Profile {
    Profile::researcher(1_000_000_000_000)
}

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

fn programs() -> Vec<String> {
    let mut names = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        for entry in std::fs::read_dir(root().join(dir)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name.ends_with(".mb") {
                names.push(format!("{dir}/{name}"));
            }
        }
    }
    names
}

/// The module `file` of the library or the examples with its tests, as the unified frontend reads it.
fn unified_program(file: &str) -> ir::Program {
    let path = (file.strip_prefix("lib/lang/"))
        .map_or_else(|| file.to_string(), |name| format!("std/{name}"));
    let loaded = preview::check(&path, |wanted| {
        module::std_file(wanted).or_else(|| std::fs::read_to_string(root().join(wanted)).ok())
    });
    let checked = loaded.checked;
    checked
        .unwrap_or_else(|errors| panic!("{file}: {errors:?}"))
        .program
}

fn test_blocks(file: &str) -> usize {
    let drivers = milkybar_lower::lower_test_drivers(&unified_program(file), &profile());
    let calls = drivers.iter().map(|test| {
        let l = test.driver.as_ref().expect("lowers");
        let label = format!("{file} {:?}", test.name);
        compare_limits(&label, &l.artifact, l.entry, &[], &profile())
    });
    calls.sum()
}

struct Both<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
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
                    Some(tag) => Err(Stop::Reject(Rejection::Tag(tag.clone()))),
                    None => Err(Stop::Fault("REVERT without a tag".into())),
                }
            }
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

fn sessions(name: &str, source: &str) -> usize {
    let Ok(root) = Frontend::Unified.read(source) else {
        return 0;
    };
    let Some((g, artifacts)) = root.lowered(&profile()) else {
        return 0;
    };
    let mut exec = Both {
        entries: artifacts
            .all()
            .flat_map(|set| {
                set.entries
                    .iter()
                    .map(move |m| (m.symbol.as_str(), (set, m)))
            })
            .collect(),
        profile: profile(),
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
    let protocols = [replay::examples(), replay::twins()].concat();
    let programs = programs();
    let (tests, runs): (Vec<usize>, Vec<usize>) = thread::scope(|s| {
        let tests: Vec<_> = (programs.iter())
            .map(|file| s.spawn(move || test_blocks(file)))
            .collect();
        let runs: Vec<_> = (protocols.iter())
            .map(|(n, src)| s.spawn(move || sessions(n, src)))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<usize>>| {
            h.into_iter().map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(runs))
    });
    let ran: BTreeSet<&str> = (protocols.iter().zip(&runs))
        .filter(|(_, runs)| **runs > 0)
        .map(|((name, _), _)| name.as_str())
        .collect();
    eprintln!(
        "compared {} test-block calls of {} programs and {} entry calls of {} protocol artifacts",
        tests.iter().sum::<usize>(),
        programs.len(),
        runs.iter().sum::<usize>(),
        ran.len(),
    );
    assert!(
        tests.iter().all(|&n| n > 0),
        "a program without test blocks"
    );
    kept::expect_examples_and_twins(&ran);
}

#[test]
fn the_adapter_functions_that_no_role_calls_run_identically_on_both_loops() {
    for group in adapter::GROUPS {
        let set = adapter::lowered(group, &profile());
        for (function, args) in adapter::CALLS {
            let (manifest, words) = adapter::call(&set, function, args);
            let (label, entry) = (format!("{group:?} {function}"), manifest.function_index);
            compare_limits(&label, &set.artifact, entry, &words, &profile());
            let outcome = compare(&label, &set.artifact, entry, &words, &profile());
            let traps = matches!(
                outcome,
                Ok(Outcome::Trap {
                    kind: TrapKind::User(_),
                    ..
                })
            );
            assert_eq!(traps, args[0][0] == 0, "{label}: {outcome:?}");
        }
    }
}

#[test]
fn host_errors_match() {
    let source = "fn f(x: u256) -> u256 { return x; }";
    let loaded = preview::check("main.mb", |_| Some(source.to_string()));
    let program = loaded.checked.expect("compiles").program;
    let l = milkybar_lower::lower_program(&program, "f", &profile()).expect("lowers");
    let args = vec![Word::ONE; l.artifact.funcs()[l.entry].nargs.into()];
    let extra = vec![Word::ONE; args.len() + 1];
    let cases: [(usize, &[Word], Profile); 4] = [
        (l.artifact.funcs().len(), &args, profile()),
        (l.entry, &extra, profile()),
        (
            l.entry,
            &args,
            Profile {
                gas_schedule_id: 1,
                ..profile()
            },
        ),
        (
            l.entry,
            &args,
            Profile {
                stack_words_per_frame: 1,
                ..profile()
            },
        ),
    ];
    for (entry, args, p) in &cases {
        let vm = l.artifact.execute(*entry, args, p);
        assert!(vm.is_err());
        assert_eq!(vm, milkybar_symvm::execute(&l.artifact, *entry, args, p));
    }
    assert!(milkybar_symvm::lockstep(&l.artifact, l.entry, &args, &profile()).is_ok());
}

#[test]
fn buffers_and_cselect_run_identically_on_both_loops() {
    use milkybar_vm::FuncMeta;
    use milkybar_vm::asm::Program;
    use milkybar_vm::opcode::*;
    let both = FuncMeta::MARGS | FuncMeta::MRETS;
    let mut p = Program::new();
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
    let p2 = profile();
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

fn return_top(f: &mut milkybar_vm::asm::FuncAsm) {
    use milkybar_vm::opcode::{MSTORE, PUSH0, RETURN};
    f.op(PUSH0).op(MSTORE).push_u64(32).op(PUSH0).op(RETURN);
}
