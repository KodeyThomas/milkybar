#[path = "../../../scripts/measured_program.rs"]
mod measured_program;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_lang::ir::Program;
use milkybar_lang::stdlib::strip_tests;
use milkybar_lang::value::Value;
use milkybar_lang::{SourceMap, Span, Type, U256};
use milkybar_lower::{LoweredFunction, LoweredSet, Manifest, TEST_DRIVER_PREFIX};
use milkybar_proto::drive::{self, Executor, Rejection, Stop};
use milkybar_vm::opcode::{
    CALL, JUMP, JUMPI, MSTORE, PUSH0, PUSH1, PUSH32, REVERT, info as raw_info,
};
use milkybar_vm::{Event, FuncMeta, Observer, Outcome, Profile, VerifiedArtifact};

const LEVELS: usize = 6;
const LEVEL_NAMES: [&str; LEVELS] = ["raw", "a", "ab", "abe", "b_only", "e_only"];
const FLAGS: [(bool, bool, bool); LEVELS] = [
    (false, false, false),
    (true, false, false),
    (true, true, false),
    (true, true, true),
    (false, true, false),
    (false, false, true),
];

struct Body {
    name: String,
    file: Option<String>,
    source: u64,
    context: u64,
    levels: [u64; LEVELS],
}

struct Art {
    label: String,
    protocol: bool,
    k: u64,
    bodies: Vec<Body>,
}

#[derive(Default)]
struct Row {
    label: String,
    protocol: bool,
    status: String,
    k: u64,
    gas: u64,
    calls: u64,
    bytes_args: u64,
    bytes_rets: u64,
    peak_frame: u64,
    peak_mem: u64,
}

impl Row {
    fn projected(&self) -> i128 {
        let (k, gas) = (self.k as i128, self.gas as i128);
        gas - 11 * self.calls as i128
            + self.bytes_args as i128 * (-10 - 6 * k)
            + self.bytes_rets as i128 * (25 - 3 * k)
    }

    fn tsv(&self) -> String {
        let projected = self.projected();
        let delta = match self.gas {
            0 => 0.0,
            gas => 100.0 * (projected - gas as i128) as f64 / gas as f64,
        };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{projected}\t{delta:.2}",
            self.label,
            if self.protocol { "protocol" } else { "test" },
            self.status,
            self.k,
            self.gas,
            self.calls,
            self.bytes_args,
            self.bytes_rets,
            self.peak_frame,
            self.peak_mem,
        )
    }

    fn add(&mut self, probe: &Probe, gas: u64) {
        self.gas += gas;
        self.calls += probe.calls;
        self.bytes_args += probe.bytes_args;
        self.bytes_rets += probe.bytes_rets;
        self.peak_frame = self.peak_frame.max(probe.peak_frame);
        self.peak_mem = self.peak_mem.max(probe.peak_mem);
    }
}

struct Probe<'a> {
    io: &'a [(u64, u64)],
    calls: u64,
    bytes_args: u64,
    bytes_rets: u64,
    frames: Vec<u64>,
    live: u64,
    peak_frame: u64,
    peak_mem: u64,
}

impl<'a> Probe<'a> {
    fn new(io: &'a [(u64, u64)]) -> Self {
        Probe {
            io,
            calls: 0,
            bytes_args: 0,
            bytes_rets: 0,
            frames: vec![0],
            live: 0,
            peak_frame: 0,
            peak_mem: 0,
        }
    }
}

impl Observer for Probe<'_> {
    fn event(&mut self, event: Event) {
        match event {
            Event::Call { target } => {
                let (args, rets) = self.io.get(target).copied().unwrap_or_default();
                self.calls += 1;
                self.bytes_args += args;
                self.bytes_rets += rets;
                self.frames.push(0);
            }
            Event::Ret => self.live -= self.frames.pop().unwrap_or(0),
            Event::MemRead {
                frame_depth,
                offset,
                len,
            }
            | Event::MemWrite {
                frame_depth,
                offset,
                len,
            } if len > 0 => {
                let end = offset.saturating_add(len).div_ceil(32) * 32;
                if let Some(size) = self.frames.get_mut(frame_depth)
                    && end > *size
                {
                    self.live += end - *size;
                    *size = end;
                    self.peak_frame = self.peak_frame.max(end);
                    self.peak_mem = self.peak_mem.max(self.live);
                }
            }
            _ => {}
        }
    }
}

fn bytes_io(
    program: &Program,
    functions: &[LoweredFunction],
    entries: &[usize],
) -> Vec<(u64, u64)> {
    let mut io = vec![(0, 0); functions.len()];
    for f in functions.iter().filter(|f| !entries.contains(&f.vm_index)) {
        if let Some(def) = program.function(&f.name) {
            let args = def.params.iter().filter(|(_, t)| *t == Type::Bytes).count();
            io[f.vm_index] = (args as u64, u64::from(def.ret == Type::Bytes));
        }
    }
    io
}

fn hash(value: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

struct Lib {
    files: Vec<(String, String, String)>,
}

impl Lib {
    fn included(&self, source: &str) -> Vec<&(String, String, String)> {
        self.files
            .iter()
            .filter(|(_, full, bare)| {
                source.contains(bare.as_str()) || source.contains(full.as_str())
            })
            .collect()
    }
}

/// Where the functions of an artifact are declared.
struct Origins<'a> {
    /// The hash of the names of the library files that the program includes.
    context: u64,
    /// The library file of a function, if it is in one, and the text of the function.
    find: Box<dyn Fn(Span) -> (Option<String>, &'a str) + 'a>,
}

impl<'a> Origins<'a> {
    fn in_text(source: &'a str, lib: &'a Lib) -> Self {
        let included = lib.included(source);
        let names: BTreeSet<_> = included.iter().map(|(name, ..)| name).collect();
        Self {
            context: hash(names),
            find: Box::new(move |span| {
                let text = source.get(span.start..span.end).unwrap_or_default();
                let file = (!text.is_empty())
                    .then(|| included.iter().find(|(_, full, _)| full.contains(text)))
                    .flatten();
                (file.map(|(name, ..)| name.clone()), text)
            }),
        }
    }

    fn in_modules(sources: &'a SourceMap) -> Self {
        let library = |path: &str| path.strip_prefix("std/").map(str::to_string);
        let names: BTreeSet<_> = sources.paths().filter_map(library).collect();
        Self {
            context: hash(names),
            find: Box::new(move |span| {
                let (start, path, text) = sources.file(span.start);
                let text = text.get(span.start - start..span.end - start);
                (library(path), text.unwrap_or_default())
            }),
        }
    }
}

const TAG_TAIL: [&[u8]; 5] = [&[PUSH0], &[MSTORE], &[PUSH1, 32], &[PUSH0], &[REVERT]];

fn normalise(
    meta: &FuncMeta,
    ins: &[(usize, &[u8])],
    index: &HashMap<usize, usize>,
    names: &[String],
    (a, b, e): (bool, bool, bool),
) -> u64 {
    let mut h = DefaultHasher::new();
    (meta.nargs, meta.nrets, meta.declared_max_stack).hash(&mut h);
    let mut tags = 0usize;
    for (i, &(_, bytes)) in ins.iter().enumerate() {
        let op = bytes[0];
        let tag = (PUSH1..=PUSH32).contains(&op)
            && ins
                .get(i + 1..i + 6)
                .is_some_and(|tail| tail.iter().map(|t| t.1).eq(TAG_TAIL));
        let target = bytes
            .get(1..5)
            .map(|i| u32::from_be_bytes(i.try_into().unwrap()) as usize);
        match (op, target) {
            (JUMP | JUMPI, Some(t)) if a && index.contains_key(&t) => {
                (0u8, op, index[&t]).hash(&mut h);
            }
            (CALL, Some(t)) if b && t < names.len() => (1u8, &names[t]).hash(&mut h),
            _ if e && tag => {
                (2u8, tags).hash(&mut h);
                tags += 1;
            }
            _ => (3u8, bytes).hash(&mut h),
        }
    }
    h.finish()
}

fn bodies(
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    origins: &Origins,
) -> Vec<Body> {
    let mut names = vec![String::new(); artifact.funcs().len()];
    for f in functions {
        names[f.vm_index] = f.name.clone();
    }
    let code = artifact.code();
    let isa = artifact.isa();
    functions
        .iter()
        .filter(|f| !f.is_wrapper && !f.name.starts_with(TEST_DRIVER_PREFIX))
        .map(|f| {
            let meta = &artifact.funcs()[f.vm_index];
            let (mut pc, end) = (
                meta.entry_pc as usize,
                artifact.region_end(f.vm_index) as usize,
            );
            let mut ins = Vec::new();
            while pc < end {
                let len = isa
                    .info(code[pc])
                    .or_else(|| raw_info(code[pc]))
                    .map_or(1, |i| i.len);
                ins.push((pc, &code[pc..(pc + len).min(end)]));
                pc += len;
            }
            let index = ins
                .iter()
                .enumerate()
                .map(|(i, &(pc, _))| (pc - isa.jump_base(meta.entry_pc) as usize, i))
                .collect();
            let callees: Vec<String> = match artifact.imports(f.vm_index) {
                [] => names.clone(),
                imports => imports.iter().map(|&g| names[g as usize].clone()).collect(),
            };
            let (file, text) = (origins.find)(f.span);
            Body {
                name: f.name.clone(),
                file,
                source: hash(text),
                context: origins.context,
                levels: FLAGS.map(|flags| normalise(meta, &ins, &index, &callees, flags)),
            }
        })
        .collect()
}

fn research_profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn measure_tests(label: &str, source: &str, lib: &Lib) -> (Vec<Row>, Vec<Art>) {
    let fail = |status: String| {
        let row = Row {
            label: label.to_string(),
            status,
            ..Row::default()
        };
        (vec![row], Vec::new())
    };
    let program = match milkybar_lang::compile(source) {
        Ok(p) => p,
        Err(d) => return fail(format!("compile error: {}", d[0].message)),
    };
    let profile = research_profile();
    let origins = Origins::in_text(source, lib);
    let (mut rows, mut arts) = (Vec::new(), Vec::new());
    for driver in milkybar_lower::lower_test_drivers(&program, &profile) {
        let mut row = Row {
            label: format!("{label}: {}", driver.name),
            ..Row::default()
        };
        let lowered = match driver.driver {
            Ok(lowered) => lowered,
            Err(e) => {
                row.status = format!("lowering error: {}", e[0].kind);
                rows.push(row);
                continue;
            }
        };
        let io = bytes_io(&program, &lowered.functions, &[lowered.source_entry]);
        let mut probe = Probe::new(&io);
        row.status =
            match lowered
                .artifact
                .execute_observed(lowered.entry, &[], &profile, &mut probe)
            {
                Ok(outcome) => {
                    row.add(&probe, outcome.gas_used());
                    status(&outcome)
                }
                Err(e) => format!("host error: {e}"),
            };
        arts.push(Art {
            label: row.label.clone(),
            protocol: false,
            k: 0,
            bodies: bodies(&lowered.artifact, &lowered.functions, &origins),
        });
        rows.push(row);
    }
    (rows, arts)
}

fn status(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Success { .. } => "ok".into(),
        Outcome::Revert { .. } => "revert".into(),
        Outcome::Trap { kind, .. } => format!("trap {kind:?}"),
        Outcome::OutOfGas { .. } => "out of gas".into(),
    }
}

struct Exec<'a> {
    entries: HashMap<&'a str, (usize, &'a LoweredSet, &'a Manifest)>,
    io: Vec<Vec<(u64, u64)>>,
    rows: Vec<Row>,
    profile: Profile,
}

impl Executor for Exec<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let fault = |m: String| Stop::Fault(format!("{symbol}: {m}"));
        let &(at, set, manifest) = self
            .entries
            .get(symbol)
            .ok_or_else(|| fault("no artifact".into()))?;
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest
            .encode_args(&values)
            .map_err(|e| fault(format!("{e:?}")))?;
        let mut probe = Probe::new(&self.io[at]);
        let outcome = set
            .artifact
            .execute_observed(manifest.function_index, &words, &self.profile, &mut probe)
            .map_err(|e| fault(format!("{e:?}")))?;
        self.rows[at].add(&probe, outcome.gas_used());
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            Outcome::Revert { output, origin, .. } => {
                match manifest.rejection_tag_from_output(origin, &output) {
                    Some(tag) => Err(Stop::Reject(Rejection::Tag(tag.clone()))),
                    None => Err(fault("REVERT without a rejection tag".into())),
                }
            }
            other => Err(fault(status(&other))),
        }
    }
}

fn measure_protocol(root: &Path, name: &str) -> Option<(Vec<Row>, Vec<Art>)> {
    let source = measured_program::load(root, name).ok()?;
    let program = source.replay_code().ok()?;
    let profile = Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    };
    let fail = |status: String| {
        let row = Row {
            label: name.to_string(),
            protocol: true,
            status,
            ..Row::default()
        };
        Some((vec![row], Vec::new()))
    };
    let (g, artifacts) = match source.for_replay(&profile) {
        Ok(lowered) => lowered,
        Err(e) => return fail(format!("lowering error: {e}")),
    };
    let origins = Origins::in_modules(&artifacts.sources);
    let verify = artifacts.global_verify.as_ref();
    let labelled: Vec<(String, &LoweredSet)> = g
        .roles
        .iter()
        .zip(&artifacts.roles)
        .filter_map(|(role, set)| Some((format!("{name}: {}", role.name), set.as_ref()?)))
        .chain(verify.map(|set| (format!("{name}: verify"), set)))
        .collect();
    let mut exec = Exec {
        entries: HashMap::new(),
        io: Vec::new(),
        rows: Vec::new(),
        profile,
    };
    for (at, (label, set)) in labelled.iter().enumerate() {
        for m in &set.entries {
            exec.entries.insert(m.symbol.as_str(), (at, set, m));
        }
        let entries: Vec<usize> = set.entries.iter().map(|m| m.source_function).collect();
        exec.io.push(bytes_io(&program, &set.functions, &entries));
        exec.rows.push(Row {
            label: label.clone(),
            protocol: true,
            k: 0,
            ..Row::default()
        });
    }
    let draws: Vec<[u8; 64]> = (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| hash((i, j)) as u8))
        .collect();
    let session = drive::run(&g, &mut exec, &draws, &mut |_, b| Some(b.to_vec()));
    let status = match &session {
        Ok(s) if s.all_accepted(&g) => "ok".to_string(),
        Ok(_) => "honest session not accepted".to_string(),
        Err(e) => format!("fault: {e}"),
    };
    let mut rows = exec.rows;
    rows.iter_mut().for_each(|r| r.status = status.clone());
    let arts = labelled
        .iter()
        .map(|(label, set)| Art {
            label: label.clone(),
            protocol: true,
            k: 0,
            bodies: bodies(&set.artifact, &set.functions, &origins),
        })
        .collect();
    Some((rows, arts))
}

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

enum Job {
    Tests(String, String),
    Protocol(String),
}

fn test_jobs(root: &Path) -> Vec<Job> {
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();
    let mut jobs = Vec::new();
    for dir in ["lib/lang", "examples/lang"] {
        let mut files: Vec<PathBuf> = std::fs::read_dir(root.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "mb"))
            .collect();
        files.sort();
        for path in files {
            let base = path.file_name().unwrap().to_string_lossy().to_string();
            jobs.push(Job::Tests(format!("{dir}/{base}"), read(&path)));
        }
    }
    jobs
}

type Key = (String, String, u64);

struct Census {
    key: Key,
    lib: bool,
    artifacts: usize,
    counts: [usize; LEVELS],
    after_k: usize,
    after_kf: usize,
    ks: BTreeSet<u64>,
}

fn census<'a>(arts: impl IntoIterator<Item = &'a Art>) -> Vec<Census> {
    let mut by_key: BTreeMap<Key, Vec<(&Body, u64)>> = BTreeMap::new();
    for art in arts {
        for body in &art.bodies {
            let file = body.file.clone().unwrap_or_default();
            let key = (body.name.clone(), file, body.source);
            by_key.entry(key).or_default().push((body, art.k));
        }
    }
    by_key
        .into_iter()
        .map(|(key, seen)| {
            let counts = std::array::from_fn(|l| {
                let set: BTreeSet<u64> = seen.iter().map(|(b, _)| b.levels[l]).collect();
                set.len()
            });
            let mut per_k: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
            let mut per_kf: BTreeMap<(u64, u64), BTreeSet<u64>> = BTreeMap::new();
            for (b, k) in &seen {
                per_k.entry(*k).or_default().insert(b.levels[3]);
                per_kf
                    .entry((*k, b.context))
                    .or_default()
                    .insert(b.levels[3]);
            }
            Census {
                lib: seen[0].0.file.is_some(),
                artifacts: seen.len(),
                counts,
                after_k: per_k.values().map(BTreeSet::len).max().unwrap_or(1),
                after_kf: per_kf.values().map(BTreeSet::len).max().unwrap_or(1),
                ks: per_k.into_keys().collect(),
                key,
            }
        })
        .collect()
}

fn pct(part: usize, whole: usize) -> f64 {
    match whole {
        0 => 0.0,
        _ => 100.0 * part as f64 / whole as f64,
    }
}

fn summary(root: &Path, rows: &[Row], arts: &[Art], protocols: (usize, usize)) -> String {
    let mut s = String::new();
    let (tests, roles) = (
        rows.iter().filter(|r| !r.protocol),
        rows.iter().filter(|r| r.protocol),
    );
    let _ = writeln!(
        s,
        "# {} test blocks, {} protocol artifacts from {} protocols ({} skipped: no plan or role code)",
        tests.clone().count(),
        roles.clone().count(),
        protocols.0,
        protocols.1,
    );
    let bad: Vec<&Row> = rows.iter().filter(|r| r.status != "ok").collect();
    let _ = writeln!(s, "# rows not ok: {}", bad.len());
    for r in &bad {
        let _ = writeln!(s, "#   {}: {}", r.label, r.status);
    }

    let golden =
        std::fs::read_to_string(root.join("lib/lang/test-gas-isa2.txt")).unwrap_or_default();
    let measured: BTreeSet<String> = tests
        .clone()
        .map(|r| format!("{}: {}", r.label, r.gas))
        .collect();
    let pinned: BTreeSet<String> = golden.lines().map(String::from).collect();
    let _ = writeln!(
        s,
        "# test gas against lib/lang/test-gas-isa2.txt: {} pinned, {} measured, {} differ",
        pinned.len(),
        measured.len(),
        pinned.symmetric_difference(&measured).count(),
    );

    for (group, protocol) in [("tests", false), ("protocols", true)] {
        let sel: Vec<&Row> = rows
            .iter()
            .filter(|r| r.protocol == protocol && r.status == "ok")
            .collect();
        let gas: u64 = sel.iter().map(|r| r.gas).sum();
        let projected: i128 = sel.iter().map(|r| r.projected()).sum();
        let rises = sel.iter().filter(|r| r.projected() > r.gas as i128).count();
        let rises_1 = sel
            .iter()
            .filter(|r| r.projected() * 100 > r.gas as i128 * 101)
            .count();
        let _ = writeln!(
            s,
            "# {group}: gas {gas}, projected {projected} ({:+.2}%); calls {}, bytes args {}, bytes results {}; projected rises {rises} rows, above 1% {rises_1}; peak memory max {} bytes (one frame {})",
            100.0 * (projected - gas as i128) as f64 / gas.max(1) as f64,
            sel.iter().map(|r| r.calls).sum::<u64>(),
            sel.iter().map(|r| r.bytes_args).sum::<u64>(),
            sel.iter().map(|r| r.bytes_rets).sum::<u64>(),
            sel.iter().map(|r| r.peak_mem).max().unwrap_or(0),
            sel.iter().map(|r| r.peak_frame).max().unwrap_or(0),
        );
    }
    let limit = Profile::default_profile().memory_bytes;
    let doubled: Vec<&str> = rows
        .iter()
        .filter(|r| r.protocol && 2 * r.peak_mem > limit)
        .map(|r| r.label.as_str())
        .collect();
    let _ = writeln!(
        s,
        "# protocol artifacts whose peak memory doubled exceeds the default profile's {limit} bytes (R14): {} {doubled:?}",
        doubled.len()
    );

    for (group, protocol) in [("tests", false), ("protocols", true)] {
        let mut hist: BTreeMap<u64, usize> = BTreeMap::new();
        arts.iter()
            .filter(|a| a.protocol == protocol)
            .for_each(|a| *hist.entry(a.k).or_default() += 1);
        let _ = writeln!(s, "# K histogram, {group} (K: artifacts): {hist:?}");
    }

    census_summary(&mut s, "all artifacts", &census(arts));
    census_summary(
        &mut s,
        "protocol artifacts (R1's probe)",
        &census(arts.iter().filter(|a| a.protocol)),
    );
    s
}

fn census_summary(s: &mut String, scope: &str, census: &[Census]) {
    let libs: Vec<&Census> = census.iter().filter(|c| c.lib).collect();
    let names: BTreeSet<&str> = libs.iter().map(|c| c.key.0.as_str()).collect();
    let excess: usize = libs.iter().map(|c| c.counts[0] - 1).sum();
    let drop = |from: usize, to: usize| -> usize {
        libs.iter().map(|c| c.counts[from] - c.counts[to]).sum()
    };
    let k_drop: usize = libs.iter().map(|c| c.counts[3] - c.after_k).sum();
    let f_drop: usize = libs.iter().map(|c| c.after_k - c.after_kf).sum();
    let other: usize = libs.iter().map(|c| c.after_kf - 1).sum();
    let varied = libs.iter().filter(|c| c.counts[0] > 1).count();
    let _ = writeln!(
        s,
        "# census, {scope}: {} lib/lang functions ({} names), {varied} with more than one variant; {} variants in all, mean {:.2} and max {} per function",
        libs.len(),
        names.len(),
        libs.iter().map(|c| c.counts[0]).sum::<usize>(),
        libs.iter().map(|c| c.counts[0]).sum::<usize>() as f64 / libs.len().max(1) as f64,
        libs.iter().map(|c| c.counts[0]).max().unwrap_or(0),
    );
    let _ = writeln!(
        s,
        "# census, {scope}: {excess} excess variants (variants - functions), removed in milestone order by a {} ({:.1}%), b {} ({:.1}%), e {} ({:.1}%), c/d (K held fixed) {} ({:.1}%), f (included files held fixed; not drift) {f_drop} ({:.1}%); unexplained {other} ({:.1}%)",
        drop(0, 1),
        pct(drop(0, 1), excess),
        drop(1, 2),
        pct(drop(1, 2), excess),
        drop(2, 3),
        pct(drop(2, 3), excess),
        k_drop,
        pct(k_drop, excess),
        pct(f_drop, excess),
        pct(other, excess),
    );
    let touched = |l: usize| libs.iter().filter(|c| c.counts[l] < c.counts[0]).count();
    let _ = writeln!(
        s,
        "# census, {scope}: functions whose variants drop when one source alone is removed: a {}, b {}, e {}; functions spanning more than one K: {}",
        touched(1),
        touched(4),
        touched(5),
        libs.iter().filter(|c| c.ks.len() > 1).count(),
    );
    for c in libs.iter().filter(|c| c.after_k > 1) {
        let what = match c.after_kf {
            1 => "source f",
            _ => "unexplained",
        };
        let _ = writeln!(
            s,
            "#   {what}: {} in {} ({} variants at one K)",
            c.key.0, c.key.1, c.after_k
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let root = PathBuf::from(
        args.next()
            .expect("usage: measure_isa2_pic ROOT OUT [THREADS]"),
    );
    let out = PathBuf::from(
        args.next()
            .expect("usage: measure_isa2_pic ROOT OUT [THREADS]"),
    );
    let threads: usize = args.next().map_or(1, |n| n.parse().unwrap());
    let lib = Lib {
        files: std::fs::read_dir(root.join("lib/lang"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "mb"))
            .map(|p| {
                let text = std::fs::read_to_string(&p).unwrap();
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                (name, text.clone(), strip_tests(&text))
            })
            .collect(),
    };
    let mut jobs = test_jobs(&root);
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    for f in files {
        let name = f.strip_prefix(&root).unwrap().display().to_string();
        jobs.push(Job::Protocol(name));
    }
    let protocol_jobs = jobs
        .iter()
        .filter(|j| matches!(j, Job::Protocol(..)))
        .count();
    let (next, results) = (
        AtomicUsize::new(0),
        Mutex::new((Vec::new(), Vec::new(), 0usize)),
    );
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let (label, measured) = match job {
                        Job::Tests(label, source) => {
                            (label, Some(measure_tests(label, source, &lib)))
                        }
                        Job::Protocol(name) => (name, measure_protocol(&root, name)),
                    };
                    eprintln!("measured {label}");
                    let mut r = results.lock().unwrap();
                    if let Some((rows, arts)) = measured {
                        r.0.extend(rows);
                        r.1.extend(arts);
                        r.2 += usize::from(matches!(job, Job::Protocol(..)));
                    }
                }
            });
        }
    });
    let (mut rows, mut arts, measured) = results.into_inner().unwrap();
    rows.sort_by(|a, b| (a.protocol, &a.label).cmp(&(b.protocol, &b.label)));
    arts.sort_by(|a, b| (a.protocol, &a.label).cmp(&(b.protocol, &b.label)));

    std::fs::create_dir_all(&out).unwrap();
    let mut gas = String::from(
        "label\tkind\tstatus\tK\tgas\tcalls\tbytes_args\tbytes_rets\tpeak_frame_bytes\tpeak_mem_bytes\tprojected_gas\tprojected_delta_pct\n",
    );
    rows.iter().for_each(|r| _ = writeln!(gas, "{}", r.tsv()));
    std::fs::write(out.join("gas.tsv"), gas).unwrap();

    let mut table = format!(
        "function\tfile\tsource\tartifacts\t{}\tafter_k\tafter_kf\tunexplained\tK\n",
        LEVEL_NAMES.join("\t")
    );
    for c in &census(&arts) {
        let ks: Vec<String> = c.ks.iter().map(u64::to_string).collect();
        let counts: Vec<String> = c.counts.iter().map(usize::to_string).collect();
        let _ = writeln!(
            table,
            "{}\t{}\t{:016x}\t{}\t{}\t{}\t{}\t{}\t{}",
            c.key.0,
            if c.lib { &c.key.1 } else { "-" },
            c.key.2,
            c.artifacts,
            counts.join("\t"),
            c.after_k,
            c.after_kf,
            c.after_kf - 1,
            ks.join(","),
        );
    }
    std::fs::write(out.join("census.tsv"), table).unwrap();

    let text = summary(&root, &rows, &arts, (measured, protocol_jobs - measured));
    std::fs::write(out.join("summary.txt"), &text).unwrap();
    print!("{text}");
}
