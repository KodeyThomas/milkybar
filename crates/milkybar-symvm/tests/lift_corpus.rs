//! WS18 M8 on the corpus: every entry call of an honest session of each protocol under
//! `examples/` (outside `examples/lang`) that generates, at `vm-isa-2`, lifts with its state,
//! message and draw arguments as byte inputs and the pinned rows of `PINS` as its intrinsics.
//! No lift may mismatch its concrete check, lose its shadow state, drift from
//! `VerifiedArtifact::execute` or meet a body that is not the pinned one (re-pin after a
//! library change; `src/pin.rs`), and at least 85% lift whole. The test prints the `UNKNOWN`
//! reasons, by the function they stop in, and the lift's cost against plain runs (README,
//! section 8, M8).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use milkybar_lang::value::Value;
use milkybar_lower::{ArgLayout, LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_symvm::pin::PINS;
use milkybar_symvm::{Group, Input, Intrinsic, Reason, lift};
use milkybar_vm::{Outcome, Profile, U256};

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn mb_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            mb_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

fn word(x: milkybar_lang::U256) -> U256 {
    U256(x.limbs)
}

#[derive(Default)]
struct Tally {
    calls: usize,
    lifted: usize,
    reasons: BTreeMap<String, usize>,
    lift: Duration,
    plain: Duration,
    /// Over the calls that lifted whole.
    lift_whole: Duration,
    plain_whole: Duration,
}

struct Lifts<'a> {
    entries: std::collections::HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    source: &'a str,
    group: Option<Group>,
    tally: Tally,
}

impl Executor for Lifts<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let (set, manifest) = self.entries[symbol];
        let byte = |b: &u8| Value::Int(milkybar_lang::U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest.encode_args(&values).expect("entry arguments");
        let (entry, p) = (manifest.function_index, profile());
        let start = Instant::now();
        let outcome = set.artifact.execute(entry, &words, &p).expect("runs");
        let plain = start.elapsed();
        self.tally.plain += plain;
        assert!(
            manifest
                .args
                .iter()
                .all(|a| matches!(a.layout, ArgLayout::FixedBytes { .. }))
        );
        let inputs: Vec<Input> = args.iter().map(|a| Input::Bytes(a.to_vec())).collect();
        self.tally.calls += 1;
        if let Some(g) = &self.group {
            let start = Instant::now();
            let lifted =
                lift(&set.artifact, entry, &inputs, g, &intrinsics(set, g), &p).expect("runs");
            let took = start.elapsed();
            self.tally.lift += took;
            match lifted {
                Ok(l) => {
                    assert_eq!(l.outcome, outcome, "{symbol}");
                    self.tally.lifted += 1;
                    self.tally.lift_whole += took;
                    self.tally.plain_whole += plain;
                }
                Err(u) => {
                    assert!(
                        !matches!(
                            u.reason,
                            Reason::Mismatch | Reason::Shadow | Reason::Drift | Reason::Unbound
                        ),
                        "{symbol}: {u:?}"
                    );
                    let a = &set.artifact;
                    let at = (0..a.funcs().len())
                        .find(|&i| (a.funcs()[i].entry_pc..a.region_end(i)).contains(&u.pc))
                        .and_then(|i| set.functions.iter().find(|f| f.vm_index == i))
                        .map_or("?", |f| f.name.as_str());
                    *self
                        .tally
                        .reasons
                        .entry(format!("{:?} in {at}", u.reason))
                        .or_default() += 1;
                }
            }
        }
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { origin, output, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(tag.span.line_col(self.source).0)),
                    None => Err(Stop::Fault("REVERT without a tag".into())),
                }
            }
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

/// The manifest's intrinsics: each pinned row's function, by name, with its `body_sha256`.
fn intrinsics(set: &LoweredSet, group: &Group) -> Vec<Intrinsic> {
    PINS.iter()
        .filter(|p| p.group == group.pin_group())
        .filter_map(|p| {
            let f = set
                .functions
                .iter()
                .find(|f| !f.is_wrapper && f.name == p.lowered_name())?;
            Some(Intrinsic {
                function: f.vm_index,
                meaning: p.meaning,
                body_sha256: Some(set.artifact.function_hash(f.vm_index)),
            })
        })
        .collect()
}

/// Lifts every call of an honest session of `name`; `None` when it does not generate.
fn session(name: &Path) -> Option<Tally> {
    let source = std::fs::read_to_string(name).unwrap();
    let proto = milkybar_core::parser::parse_str(&source).ok()?;
    let g = milkybar_proto::generate(&proto).ok()?;
    let artifacts = milkybar_proto::artifact::lower(&g, &profile()).expect("lowers");
    let c = &g.curve;
    let generators: Vec<[U256; 2]> = c.generators.iter().map(|g| g.affine.map(word)).collect();
    let group = Group::new(word(c.order), c.descriptor.map(word), &generators);
    let mut exec = Lifts {
        entries: artifacts
            .all()
            .flat_map(|set| {
                set.entries
                    .iter()
                    .map(move |m| (m.symbol.as_str(), (set, m)))
            })
            .collect(),
        source: &artifacts.source,
        group,
        tally: Tally::default(),
    };
    assert!(
        exec.group.is_some(),
        "{}: no reference group",
        name.display()
    );
    let draws: Vec<[u8; 64]> = (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (i * 64 + j) as u8 ^ 0x5a))
        .collect();
    let _ = drive::run(&g, &mut exec, &draws, &mut |_, b| Some(b.to_vec()));
    Some(exec.tally)
}

#[test]
fn corpus_entries_lift_or_fail_closed() {
    let mut files = Vec::new();
    mb_files(&root().join("examples"), &mut files);
    files.sort();
    let wall = Instant::now();
    let workers = thread::available_parallelism().map_or(4, |n| n.get());
    let chunk = files.len().div_ceil(workers);
    let tallies: Vec<Tally> = thread::scope(|s| {
        let handles: Vec<_> = (files.chunks(chunk))
            .map(|c| s.spawn(move || c.iter().filter_map(|f| session(f)).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    let mut all = Tally::default();
    for t in &tallies {
        all.calls += t.calls;
        all.lifted += t.lifted;
        all.lift += t.lift;
        all.plain += t.plain;
        all.lift_whole += t.lift_whole;
        all.plain_whole += t.plain_whole;
        for (r, n) in &t.reasons {
            *all.reasons.entry(r.clone()).or_default() += n;
        }
    }
    eprintln!(
        "lifted {} of {} entry calls of {} protocols; UNKNOWN by reason {:?}; lift {:.2} s \
         (tagged run and lockstep execute), plain runs {:.2} s, summed over threads; whole \
         lifts {:.3} s against {:.3} s plain; wall {:.1} s",
        all.lifted,
        all.calls,
        tallies.len(),
        all.reasons,
        all.lift.as_secs_f64(),
        all.plain.as_secs_f64(),
        all.lift_whole.as_secs_f64(),
        all.plain_whole.as_secs_f64(),
        wall.elapsed().as_secs_f64(),
    );
    assert!(all.calls > 0);
    assert!(
        100 * all.lifted >= 85 * all.calls,
        "only {} of {} entry calls lift whole",
        all.lifted,
        all.calls
    );
}
