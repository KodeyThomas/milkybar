#!/usr/bin/env bash
# WS18 M2b lift-cost spike (crates/milkybar-symvm/README.md, §8 M2b). Throwaway; not run in CI.
# Applies the embedded patch (a measurement hook in milkybar-host, called after every executed
# entry) to a detached worktree of HEAD; milkybar-vm is unchanged. For every protocol under
# examples/ (examples/lang excluded) that the attack engine reads, it lowers the roles that
# `milkybar scan` replays at vm-isa-2, runs one honest session set at the
# threat's session count, and for each entry the host executes:
#   - exec: the plain VM run of that entry (min of 3);
#   - tag:  the same run through `execute_observed` with a tag-propagating observer (min of 3): a
#           shadow stack (one tag per word) and shadow memory (one tag per byte) per frame, driven
#           by `Isa::info`, `precompile::info` and `FuncMeta`; every op with a tagged input
#           allocates an arena node; entry arguments are fresh input nodes. It tags through
#           intrinsic bodies too, so it over-counts the design's lifter (§4.4 runs them untagged).
# A lift is the first execution of each distinct entry; the design's full lift adds one lockstep
# `execute` and 16 validation runs (§4.1), estimated as 17 x exec. It then times the AST attack
# engine on the same protocol. Prints one TSV row per protocol and the totals.
# Usage: scripts/measure-lift-cost.sh [threads]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
tree=$work/tree
# shellcheck disable=SC2329 # invoked by the trap
cleanup() {
    git -C "$root" worktree remove --force "$tree" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
git -C "$root" worktree add --quiet --detach "$tree" HEAD
git -C "$tree" apply <<'PATCH'
diff --git a/crates/milkybar-host/src/lib.rs b/crates/milkybar-host/src/lib.rs
--- a/crates/milkybar-host/src/lib.rs
+++ b/crates/milkybar-host/src/lib.rs
@@ -14,7 +14,11 @@ use milkybar_lower::{LoweredSet, Manifest};
 use milkybar_proto::artifact::Artifacts;
 use milkybar_proto::drive::{Abort, Session};
 use milkybar_proto::{AssertSite, Call, Channel, EntryKind, Generated};
-use milkybar_vm::{Outcome, Profile};
+use milkybar_vm::{Outcome, Profile, VerifiedArtifact};
+
+/// Measurement hook (scripts/measure-lift-cost.sh only): called after every executed entry.
+pub static LIFT_HOOK: std::sync::OnceLock<fn(&str, &VerifiedArtifact, usize, &[milkybar_vm::U256], &Profile)> =
+    std::sync::OnceLock::new();

 pub use network::{
     Delivery, Divergence, Draws, FaultNetwork, HonestNetwork, Network, Record, RecordingNetwork,
@@ -337,6 +341,9 @@ impl<'a> Host<'a> {
                 .artifact
                 .execute(manifest.function_index, &words, &self.profile)
                 .map_err(|e| self.unknown(&step, format!("{e:?}")))?;
+            if let Some(hook) = LIFT_HOOK.get() {
+                hook(symbol, &set.artifact, manifest.function_index, &words, &self.profile);
+            }
             if let Some((m, key)) = memo {
                 m.lock().map(|mut m| m.insert(key, outcome.clone())).ok();
             }
PATCH
crate=$work/crate
mkdir -p "$crate/src"
cp "$root/Cargo.lock" "$crate/"
cp "$tree/scripts/measured_program.rs" "$crate/src/"
cat >"$crate/Cargo.toml" <<EOF
[package]
name = "measure-lift-cost"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
milkybar-core = { path = "$tree/crates/milkybar-core" }
milkybar-host = { path = "$tree/crates/milkybar-host" }
milkybar-lang = { path = "$tree/crates/milkybar-lang" }
milkybar-proto = { path = "$tree/crates/milkybar-proto" }
milkybar-vm = { path = "$tree/crates/milkybar-vm" }
EOF
cat >"$crate/src/main.rs" <<'RUST'
mod measured_program;

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use milkybar_core::attack::{AttackOptions, attack};
use milkybar_host::{HonestNetwork, Host, LIFT_HOOK, RngDraws, SplitMix64};
use milkybar_vm::opcode::{self, Isa};
use milkybar_vm::{Event, FuncMeta, Observer, Profile, U256, VerifiedArtifact, precompile};

/// 0 is `Clear`; anything else names an arena node.
type Tag = u32;

#[derive(Default)]
struct Frame {
    stack: Vec<Tag>,
    mem: Vec<Tag>,
    returndata: Vec<Tag>,
}

/// What the current instruction still owes the shadow state once its memory events arrive.
#[derive(Clone, Copy)]
enum Pending {
    None,
    Load,
    Store(Tag),
    Copy,
    ReturnDataCopy,
    Xop(Tag),
    Output,
}

/// The spike's tag-propagating step loop, run as an observer of the real VM.
struct Tagger<'a> {
    code: &'a [u8],
    funcs: &'a [FuncMeta],
    isa: Isa,
    frames: Vec<Frame>,
    arena: Vec<(u8, Tag, Tag)>,
    guards: Vec<Tag>,
    pending: Pending,
    op: u8,
    scratch: Vec<Tag>,
    /// Shadow/real disagreements (stack height at `CALL`/`RET`, frame depth); must stay 0.
    drift: usize,
}

impl<'a> Tagger<'a> {
    fn new(artifact: &'a VerifiedArtifact, nargs: usize) -> Self {
        let mut t = Tagger {
            code: artifact.code(),
            funcs: artifact.funcs(),
            isa: artifact.isa(),
            frames: vec![Frame::default()],
            arena: vec![(0, 0, 0)],
            guards: Vec::new(),
            pending: Pending::None,
            op: 0,
            scratch: Vec::new(),
            drift: 0,
        };
        let args = (0..nargs).map(|_| t.node(0xFF, 0, 0)).collect();
        t.frames[0].stack = args;
        t
    }

    fn node(&mut self, op: u8, a: Tag, b: Tag) -> Tag {
        self.arena.push((op, a, b));
        (self.arena.len() - 1) as Tag
    }

    fn join(&mut self, a: Tag, b: Tag) -> Tag {
        match (a, b) {
            (0, 0) => 0,
            _ => self.node(self.op, a, b),
        }
    }

    fn top(&mut self) -> &mut Frame {
        self.frames.last_mut().unwrap()
    }

    fn pop(&mut self) -> Tag {
        self.top().stack.pop().unwrap_or_else(|| {
            self.drift += 1;
            0
        })
    }

    /// The tag of `len` bytes at `off`: their common tag, else a new node over them.
    fn read(&mut self, off: usize, len: usize) -> Tag {
        let mem = &self.frames.last().unwrap().mem;
        let at = |i| mem.get(off + i).copied().unwrap_or(0);
        let first = at(0);
        if (0..len).all(|i| at(i) == first) {
            return first;
        }
        let tags: Vec<Tag> = (0..len).map(at).collect();
        tags.into_iter().fold(0, |acc, t| self.join(acc, t))
    }

    fn write(&mut self, off: usize, tags: impl Iterator<Item = Tag>) {
        let mem = &mut self.top().mem;
        for (i, t) in tags.enumerate() {
            if mem.len() <= off + i {
                mem.resize(off + i + 1, 0);
            }
            mem[off + i] = t;
        }
    }

    fn step(&mut self, pc: u32, op: u8) {
        self.op = op;
        self.pending = Pending::None;
        match op {
            opcode::PUSH0 | opcode::PUSH1..=opcode::PUSH32 | opcode::RETURNDATASIZE => {
                self.top().stack.push(0)
            }
            opcode::DUP1..=opcode::DUP16 => {
                let s = &mut self.top().stack;
                let n = (op - opcode::DUP1) as usize + 1;
                match s.len().checked_sub(n) {
                    Some(i) => s.push(s[i]),
                    None => self.drift += 1,
                }
            }
            opcode::SWAP1..=opcode::SWAP16 => {
                let s = &mut self.top().stack;
                let (n, h) = ((op - opcode::SWAP1) as usize + 1, s.len());
                match h.checked_sub(n + 1) {
                    Some(i) => s.swap(i, h - 1),
                    None => self.drift += 1,
                }
            }
            opcode::MLOAD | opcode::MLOAD8 => {
                self.pop();
                self.pending = Pending::Load;
            }
            opcode::MSTORE | opcode::MSTORE8 => {
                self.pop();
                let v = self.pop();
                self.pending = Pending::Store(v);
            }
            opcode::MCOPY | opcode::RETURNDATACOPY => {
                (0..3).for_each(|_| _ = self.pop());
                self.scratch.clear();
                self.pending = match op {
                    opcode::MCOPY => Pending::Copy,
                    _ => Pending::ReturnDataCopy,
                };
            }
            opcode::RETURN | opcode::REVERT => {
                (0..2).for_each(|_| _ = self.pop());
                self.scratch.clear();
                self.pending = Pending::Output;
            }
            opcode::JUMPI => {
                let c = self.pop();
                if c != 0 {
                    self.guards.push(c);
                }
            }
            opcode::CALL => {
                let target =
                    u32::from_be_bytes(self.code[pc as usize + 1..][..4].try_into().unwrap());
                let nargs = self
                    .funcs
                    .get(target as usize)
                    .map_or(0, |f| f.nargs as usize);
                if self.top().stack.len() < nargs {
                    self.drift += 1;
                }
            }
            opcode::XOP => {
                let (x, mode) = (self.code[pc as usize + 1], self.code[pc as usize + 2]);
                let (needs, pushes) = precompile::info(x, mode)
                    .and_then(|i| i.stack)
                    .unwrap_or((0, 0));
                let acc = (0..needs).fold(0, |acc, _| {
                    let t = self.pop();
                    self.join(acc, t)
                });
                self.pending = Pending::Xop(acc);
                let status = self.node(op, acc, 0);
                (0..pushes).for_each(|_| self.top().stack.push(status));
            }
            _ => {
                let (needs, pushes) = self.isa.info(op).and_then(|i| i.stack).unwrap_or((0, 0));
                let acc = (0..needs).fold(0, |acc, _| {
                    let t = self.pop();
                    self.join(acc, t)
                });
                (0..pushes).for_each(|_| self.top().stack.push(acc));
            }
        }
    }

    fn mem_read(&mut self, depth: usize, off: usize, len: usize) {
        if depth + 1 != self.frames.len() {
            self.drift += 1;
        }
        match self.pending {
            Pending::Load => {
                let t = self.read(off, len);
                self.top().stack.push(t);
            }
            Pending::Copy | Pending::Output => {
                let mem = &self.frames.last().unwrap().mem;
                let tags = (0..len).map(|i| mem.get(off + i).copied().unwrap_or(0));
                self.scratch = tags.collect();
            }
            Pending::Xop(acc) => {
                let t = self.read(off, len);
                let t = self.join(acc, t);
                self.pending = Pending::Xop(t);
            }
            _ => {}
        }
    }

    fn mem_write(&mut self, off: usize, len: usize) {
        match self.pending {
            Pending::Store(t) => self.write(off, std::iter::repeat_n(t, len)),
            Pending::Copy => {
                let tags = std::mem::take(&mut self.scratch);
                self.write(
                    off,
                    tags.iter().copied().chain(std::iter::repeat(0)).take(len),
                );
            }
            Pending::ReturnDataCopy => {
                let tags = std::mem::take(&mut self.top().returndata);
                self.write(
                    off,
                    tags.iter().copied().chain(std::iter::repeat(0)).take(len),
                );
                self.top().returndata = tags;
            }
            Pending::Xop(acc) => {
                let t = match acc {
                    0 => 0,
                    _ => self.node(opcode::XOP, acc, 0),
                };
                self.write(off, std::iter::repeat_n(t, len));
            }
            _ => {}
        }
    }

    fn call(&mut self, target: usize) {
        let nargs = self.funcs[target].nargs as usize;
        let caller = self.top();
        let split = caller.stack.len().saturating_sub(nargs);
        let args = caller.stack.split_off(split);
        caller.returndata.clear();
        self.frames.push(Frame {
            stack: args,
            ..Frame::default()
        });
    }

    fn ret(&mut self, func_nrets: usize) {
        let callee = self.frames.pop().unwrap();
        let output = matches!(self.pending, Pending::Output);
        if !output && callee.stack.len() != func_nrets {
            self.drift += 1;
        }
        let caller = self.frames.last_mut().unwrap();
        if output {
            caller.stack.extend(std::iter::repeat_n(0, func_nrets + 1));
            caller.returndata = std::mem::take(&mut self.scratch);
        } else {
            caller.stack.extend(callee.stack);
            caller.stack.push(0);
            caller.returndata.clear();
        }
    }
}

/// Wraps the tagger with the callee function of each frame (for `RET`'s `nrets`).
struct Observed<'a> {
    t: Tagger<'a>,
    funcs: Vec<usize>,
}

impl Observer for Observed<'_> {
    fn event(&mut self, e: Event) {
        match e {
            Event::Step { pc, opcode, .. } => self.t.step(pc, opcode),
            Event::MemRead {
                frame_depth,
                offset,
                len,
            } => self.t.mem_read(frame_depth, offset as usize, len as usize),
            Event::MemWrite { offset, len, .. } => self.t.mem_write(offset as usize, len as usize),
            Event::Call { target } => {
                self.funcs.push(target);
                self.t.call(target);
            }
            Event::Ret => {
                let f = self.funcs.pop().unwrap_or(0);
                self.t.ret(self.t.funcs[f].nrets as usize);
            }
            _ => {}
        }
    }
}

/// One executed entry: symbol, plain VM time, tagged time, arena nodes, guards, drift.
struct Rec {
    symbol: String,
    exec: Duration,
    tag: Duration,
    nodes: usize,
    guards: usize,
    drift: usize,
    same: bool,
}

thread_local! {
    static RECS: RefCell<Vec<Rec>> = const { RefCell::new(Vec::new()) };
}

fn best<T>(mut f: impl FnMut() -> T) -> (Duration, T) {
    let mut out = None;
    let mut min = Duration::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        let r = f();
        min = min.min(t.elapsed());
        out = Some(r);
    }
    (min, out.unwrap())
}

fn hook(symbol: &str, a: &VerifiedArtifact, entry: usize, args: &[U256], profile: &Profile) {
    let (exec, plain) = best(|| a.execute(entry, args, profile).unwrap());
    let (tag, (tagged, t)) = best(|| {
        let mut o = Observed {
            t: Tagger::new(a, args.len()),
            funcs: vec![entry],
        };
        let out = a.execute_observed(entry, args, profile, &mut o).unwrap();
        (out, o.t)
    });
    RECS.with_borrow_mut(|r| {
        r.push(Rec {
            symbol: symbol.to_string(),
            exec,
            tag,
            nodes: t.arena.len() - 1,
            guards: t.guards.len(),
            drift: t.drift,
            same: plain == tagged,
        })
    });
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

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// file, entries, lift (distinct entries, tagged), exec of those, tagged all runs, exec all runs,
/// full lift estimate (lift + 17 x exec), AST attack time, nodes, guards, drift, mismatches;
/// then the per-entry lift times. `None` if the protocol does not lower or run.
fn measure(root: &Path, path: &Path) -> Option<(String, Vec<f64>)> {
    let name = path
        .strip_prefix(root.join("examples"))
        .unwrap()
        .display()
        .to_string();
    let program = measured_program::load(root, &format!("examples/{name}")).ok()?;
    let plan = program.plan().filter(|plan| plan.unrepresented.is_empty())?;
    let proto = &plan.engine_input;
    let profile = Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    };
    let (g, artifacts) = program.for_replay(&profile).ok()?;
    let mut host = Host::new(&g, &artifacts, profile);
    host.sessions = g.sessions();
    RECS.with_borrow_mut(Vec::clear);
    host.run(&mut RngDraws(&mut SplitMix64(1)), &mut HonestNetwork)
        .ok()?;
    let recs = RECS.with_borrow_mut(std::mem::take);
    let t = Instant::now();
    let _ = attack(proto, &AttackOptions::default(), &mut SplitMix64(7));
    let ast = t.elapsed();

    let mut seen = std::collections::HashSet::new();
    let lifts: Vec<&Rec> = recs.iter().filter(|r| seen.insert(&r.symbol)).collect();
    let sum = |rs: &[&Rec], f: fn(&Rec) -> Duration| rs.iter().map(|r| f(r)).sum::<Duration>();
    let all: Vec<&Rec> = recs.iter().collect();
    let (lift, lift_exec) = (sum(&lifts, |r| r.tag), sum(&lifts, |r| r.exec));
    let full = lift + 17 * lift_exec;
    let row = format!(
        "{name}\t{}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.3}\t{:.1}\t{}\t{}\t{}\t{}",
        lifts.len(),
        ms(lift),
        ms(lift_exec),
        ms(sum(&all, |r| r.tag)),
        ms(sum(&all, |r| r.exec)),
        ms(full),
        ms(ast),
        lifts.iter().map(|r| r.nodes).sum::<usize>(),
        lifts.iter().map(|r| r.guards).sum::<usize>(),
        recs.iter().map(|r| r.drift).sum::<usize>(),
        recs.iter().filter(|r| !r.same).count(),
    );
    Some((row, lifts.iter().map(|r| ms(r.tag)).collect()))
}

fn pct(xs: &[f64], p: f64) -> f64 {
    xs[((xs.len() - 1) as f64 * p).round() as usize]
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap());
    let threads: usize = std::env::args().nth(2).map_or(1, |n| n.parse().unwrap());
    LIFT_HOOK.set(hook).ok();
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    let (next, rows) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some(f) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    if let Some(r) = measure(&root, f) {
                        eprintln!("{}", r.0);
                        rows.lock().unwrap().push(r);
                    }
                }
            });
        }
    });
    let mut rows = rows.into_inner().unwrap();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    println!(
        "file\tentries\tlift_ms\tlift_exec_ms\ttag_all_ms\texec_all_ms\tfull_lift_ms\tast_ms\tnodes\tguards\tdrift\tmismatch"
    );
    rows.iter().for_each(|r| println!("{}", r.0));
    let groups: [(&str, fn(&str) -> bool); 4] = [
        ("corpus", |f| f.starts_with("corpus/")),
        ("heldout", |f| f.starts_with("heldout/")),
        ("other", |f| {
            !f.starts_with("corpus/") && !f.starts_with("heldout/")
        }),
        ("all", |_| true),
    ];
    for (group, keep) in groups {
        let sel: Vec<_> = rows.iter().filter(|r| keep(&r.0)).collect();
        let col = |i: usize| -> f64 {
            sel.iter()
                .map(|r| r.0.split('\t').nth(i).unwrap().parse::<f64>().unwrap())
                .sum()
        };
        let mut entries: Vec<f64> = sel.iter().flat_map(|r| r.1.iter().copied()).collect();
        entries.sort_by(f64::total_cmp);
        println!(
            "# {group}: {} protocols, {} entries; lift {:.1} ms (entry median {:.3}, p90 {:.3}, max {:.3}); lift exec {:.1} ms; honest session exec {:.1} ms, tagged {:.1} ms; full lift (lift + 17 x exec) {:.1} ms; AST {:.1} ms; lift/AST {:.2}%, full/AST {:.2}%; drift {}, mismatches {}",
            sel.len(),
            entries.len(),
            col(2),
            pct(&entries, 0.5),
            pct(&entries, 0.9),
            pct(&entries, 1.0),
            col(3),
            col(5),
            col(4),
            col(6),
            col(7),
            100.0 * col(2) / col(7),
            100.0 * col(6) / col(7),
            col(10),
            col(11),
        );
    }
    println!(
        "# {} protocols, {threads} threads, {:.1} s wall",
        rows.len(),
        start.elapsed().as_secs_f64()
    );
}
RUST
CARGO_TARGET_DIR="$root/target/measure-lift-cost" \
    cargo run --release --quiet --manifest-path "$crate/Cargo.toml" -- "$root" "$@"
