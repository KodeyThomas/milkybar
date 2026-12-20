//! `milkybar lower ct`: does a compiled function's execution depend on its secret arguments?
//!
//! The secret arguments are the `--secret-arg` names or, when there are none, the entry's
//! `secret` parameters (WS14 M6). Public arguments are fixed (from `--arg NAME=VALUE`, else
//! sampled once); secret arguments take edge values first, then seeded random ones. Each run is
//! reduced to three channels — the executed `(function, pc, opcode)` sequence plus every branch
//! direction, the frame-memory access sequence, and total gas — and compared with the first run
//! of its class (below). Each channel is
//! fingerprinted with a rolling hash, checkpointed every [`BLOCK`] events, so a run keeps one
//! word per block rather than its whole trace; a divergence is then located exactly by
//! re-running both inputs and capturing only the first differing block.
//!
//! The secrecy guarantee covers runs that agree on their declassified values, so samples are
//! sorted into classes: a sample whose control flow first parts from a class's first sample at a
//! branch on `declassify(..)` or `!declassify(..)`, with no memory divergence before it, belongs
//! to another class. Within a class, any divergence is a leak.
//!
//! Exit codes: 0 no leak observed (not a proof), 1 usage, read or compile error, 2 leak, 3
//! unknown (a run trapped or ran out of gas).

use std::hash::{DefaultHasher, Hash, Hasher};
use std::process;

use milkybar_lang::ir::{Expr, Label, Program, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::value::Value;
use milkybar_lang::{SourceMap, Type, U256};
use milkybar_lower::{ArgLayout, ArgSpec, Lowered};
use milkybar_vm::{Event, Observer, Outcome, Profile, U256 as Word};

use crate::lower::{Parsed, function_at, hex_of, parse_arg};

const BLOCK: u64 = 1024;
const DEFAULT_SAMPLES: usize = 32;

/// One observation on a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Obs {
    Op {
        func: usize,
        pc: u32,
        opcode: u8,
    },
    /// A `JUMPI` direction, which a branch to its own fallthrough would otherwise hide.
    Branch {
        pc: u32,
        taken: bool,
    },
    /// A precompile's digest of the operands its running time depends on: non-zero only for
    /// the `*_VT` ops, so a secret reaching one diverges here.
    Precompile {
        pc: u32,
        digest: u64,
    },
    Mem {
        pc: u32,
        write: bool,
        frame_depth: usize,
        offset: u64,
        len: u64,
    },
}

impl Obs {
    fn pc(self) -> u32 {
        match self {
            Obs::Op { pc, .. }
            | Obs::Branch { pc, .. }
            | Obs::Precompile { pc, .. }
            | Obs::Mem { pc, .. } => pc,
        }
    }
}

#[derive(Clone, Copy)]
enum Channel {
    Control,
    Memory,
}

impl Channel {
    fn label(self) -> &'static str {
        match self {
            Channel::Control => "control flow",
            Channel::Memory => "memory address",
        }
    }
}

/// A rolling fingerprint of one channel, optionally capturing one block of it. Each captured
/// event keeps its clock: the number of control-flow events before it.
#[derive(Default)]
struct Stream {
    state: u64,
    count: u64,
    checkpoints: Vec<u64>,
    window: Option<u64>,
    captured: Vec<(u64, Obs)>,
}

impl Stream {
    fn push(&mut self, obs: Obs, clock: u64) {
        if self.window == Some(self.count / BLOCK) {
            self.captured.push((clock, obs));
        }
        let mut h = DefaultHasher::new();
        (self.state, obs).hash(&mut h);
        self.state = h.finish();
        self.count += 1;
        if self.count.is_multiple_of(BLOCK) {
            self.checkpoints.push(self.state);
        }
    }

    /// The first block in which `self` and `other` differ, if they do.
    fn first_difference(&self, other: &Stream) -> Option<u64> {
        if (self.state, self.count) == (other.state, other.count) {
            return None;
        }
        let same = self.checkpoints.iter().zip(&other.checkpoints);
        Some(same.take_while(|(a, b)| a == b).count() as u64)
    }
}

/// The channel streams of one run, indexed by [`Channel`].
#[derive(Default)]
struct Probe {
    streams: [Stream; 2],
    pc: u32,
}

impl Probe {
    fn push(&mut self, channel: Channel, obs: Obs) {
        let clock = self.streams[Channel::Control as usize].count;
        self.streams[channel as usize].push(obs, clock);
    }
}

impl Observer for Probe {
    fn event(&mut self, event: Event) {
        let (write, frame_depth, offset, len) = match event {
            Event::Step {
                func, pc, opcode, ..
            } => {
                self.pc = pc;
                return self.push(Channel::Control, Obs::Op { func, pc, opcode });
            }
            Event::Branch { pc, taken } => {
                return self.push(Channel::Control, Obs::Branch { pc, taken });
            }
            Event::Precompile { pc, digest, .. } => {
                return self.push(Channel::Control, Obs::Precompile { pc, digest });
            }
            Event::MemRead {
                frame_depth,
                offset,
                len,
            } => (false, frame_depth, offset, len),
            Event::MemWrite {
                frame_depth,
                offset,
                len,
            } => (true, frame_depth, offset, len),
            _ => return,
        };
        let pc = self.pc;
        let obs = Obs::Mem {
            pc,
            write,
            frame_depth,
            offset,
            len,
        };
        self.push(Channel::Memory, obs);
    }
}

/// SplitMix64: a tiny deterministic generator for reproducible samples.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }

    fn word(&mut self) -> U256 {
        let mut half = || u128::from(self.next()) << 64 | u128::from(self.next());
        U256::from_u128(half())
            .wrapping_shl(128)
            .or_bits(U256::from_u128(half()))
    }
}

/// Sample `index` of a parameter: edge values for small indices, random ones past them.
fn sample(spec: &ArgSpec, index: usize, rng: &mut Rng) -> Value {
    let mut bytes = |len: u64| {
        let mut b = vec![0u8; len as usize];
        match (index, b.is_empty()) {
            (0, _) => {}
            (1, _) => b.fill(0xff),
            (2, false) => b[0] = 0x80,
            (3, false) => *b.last_mut().expect("non-empty") = 0x01,
            _ => b = rng.bytes(b.len()),
        }
        b
    };
    match &spec.layout {
        ArgLayout::Scalar { ty: Type::Bool } => {
            Value::Bool(index == 1 || (index > 1 && rng.next() & 1 == 1))
        }
        ArgLayout::Scalar { ty } => {
            let width = ty
                .int_bits()
                .expect("scalar entry arguments are integers or bool");
            // 0, 1, all ones, then the top bit, the middle bit and 2.
            let value = match index {
                0 => U256::ZERO,
                1 => U256::ONE,
                2 => U256::MAX,
                i => ([width - 1, width / 2, 1].get(i - 3))
                    .map_or_else(|| rng.word(), |&shift| U256::ONE.wrapping_shl(shift)),
            };
            Value::Int(value.truncate(width))
        }
        ArgLayout::FixedBytes { len, .. } => Value::Array(
            bytes(*len)
                .into_iter()
                .map(|b| Value::Int(U256::from_u64(b.into())))
                .collect(),
        ),
        ArgLayout::Bytes { message_words } => Value::Bytes(bytes(message_words * 32)),
    }
}

fn show(value: &Value) -> String {
    match value {
        Value::Int(v) => v.to_hex(),
        Value::Bool(b) => b.to_string(),
        Value::Bytes(b) => hex_of(b),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(show).collect::<Vec<_>>().join(", ")
        ),
        other => format!("{other:?}"),
    }
}

fn fail_usage(message: &str) -> ! {
    eprintln!("error: {message}");
    process::exit(1);
}

/// The first differing event of one channel between two runs.
struct Divergence {
    channel: Channel,
    event: u64,
    a: Option<(u64, Obs)>,
    b: Option<(u64, Obs)>,
}

impl Divergence {
    /// The control-flow events both runs had executed when this one occurred.
    fn clock(&self) -> u64 {
        [self.a, self.b]
            .into_iter()
            .flatten()
            .map(|(clock, _)| clock)
            .min()
            .unwrap_or(u64::MAX)
    }
}

/// How a sample compares with the representative of a class.
enum Verdict {
    Same,
    /// The runs first part at a `declassify`d branch: different classes, not a leak.
    Declassified,
    Leak,
}

/// The result of [`Checker::run`].
enum Run {
    /// Sample `.1` leaks against sample `.0`.
    Leak(usize, usize),
    /// No leak; the samples fell into this many declassification classes.
    Clean(usize),
}

struct Checker<'a> {
    lowered: &'a Lowered,
    sources: &'a SourceMap,
    profile: &'a Profile,
    /// `(statement, condition)` spans of every `if` or `assert` on `declassify(..)` or
    /// `!declassify(..)`.
    declassified: Vec<(Span, Span)>,
}

impl Checker<'_> {
    /// Runs one input, capturing `window`'s block; `Err` describes a run that cannot be compared.
    fn observe(
        &self,
        args: &[Word],
        window: Option<(Channel, u64)>,
    ) -> Result<(Probe, u64), String> {
        let mut probe = Probe::default();
        if let Some((channel, block)) = window {
            probe.streams[channel as usize].window = Some(block);
        }
        match self.lowered.artifact.execute_observed(
            self.lowered.entry,
            args,
            self.profile,
            &mut probe,
        ) {
            Ok(Outcome::Success { gas_used, .. } | Outcome::Revert { gas_used, .. }) => {
                Ok((probe, gas_used))
            }
            Ok(other) => Err(other.to_string()),
            Err(error) => Err(format!("VM host refused execution: {error}")),
        }
    }

    fn describe(&self, obs: Obs) -> String {
        let Some(span) = self.lowered.span_at(obs.pc()) else {
            return format!("{obs:?}");
        };
        let site = crate::root::site(self.sources, span);
        let func = function_at(self.lowered, obs.pc()).unwrap_or("<unknown>");
        format!(
            "{obs:?} in {func} at line {}: {}",
            site.line(),
            site.source_line()
        )
    }

    /// Whether the `JUMPI` at `pc` branches on a `declassify`d condition.
    fn declassified_branch(&self, pc: u32) -> bool {
        let Some(at) = self.lowered.span_at(pc) else {
            return false;
        };
        (self.declassified.iter())
            .any(|&(stmt, cond)| at == stmt || cond.start <= at.start && at.end <= cond.end)
    }

    /// Compares sample `b` with sample `a`, printing the first divergence if it is a leak.
    fn compare(
        &self,
        inputs: &[Vec<Word>],
        (a, base, base_gas): (usize, &Probe, u64),
        (b, run, gas): (usize, &Probe, u64),
    ) -> Result<Verdict, (usize, String)> {
        let trace = |i: usize, window| self.observe(&inputs[i], window).map_err(|why| (i, why));
        let diverge = |channel: Channel| -> Result<Option<Divergence>, (usize, String)> {
            let c = channel as usize;
            let Some(block) = base.streams[c].first_difference(&run.streams[c]) else {
                return Ok(None);
            };
            let (x, y) = (
                trace(a, Some((channel, block)))?.0,
                trace(b, Some((channel, block)))?.0,
            );
            let (x, y) = (&x.streams[c].captured, &y.streams[c].captured);
            let k = x.iter().zip(y).take_while(|(p, q)| p.1 == q.1).count();
            Ok(Some(Divergence {
                channel,
                event: block * BLOCK + k as u64,
                a: x.get(k).copied(),
                b: y.get(k).copied(),
            }))
        };
        let (control, memory) = (diverge(Channel::Control)?, diverge(Channel::Memory)?);
        // A declassified value may differ between samples, and the guarantee covers only runs
        // that agree on it; but memory events before the branch are still shared history.
        let leak = match (control, memory) {
            (Some(c), m) if self.splits_at_declassified(&c) => match m {
                Some(m) if m.clock() <= c.event => m,
                _ => return Ok(Verdict::Declassified),
            },
            (Some(d), _) | (None, Some(d)) => d,
            (None, None) if gas != base_gas => {
                println!("LEAK (gas): sample {b} uses {gas} gas, sample {a} uses {base_gas}");
                return Ok(Verdict::Leak);
            }
            (None, None) => return Ok(Verdict::Same),
        };
        let label = leak.channel.label();
        println!(
            "LEAK ({label}): sample {b} diverges from sample {a} at {label} event {}",
            leak.event
        );
        for (s, obs) in [(a, leak.a), (b, leak.b)] {
            let obs = obs.map_or("<end of trace>".into(), |(_, o)| self.describe(o));
            println!("  sample {s}: {obs}");
        }
        Ok(Verdict::Leak)
    }

    /// Whether both runs reach the same `declassify`d branch and take different directions.
    fn splits_at_declassified(&self, d: &Divergence) -> bool {
        match (d.a, d.b) {
            (Some((_, Obs::Branch { pc, .. })), Some((_, Obs::Branch { pc: other, .. }))) => {
                pc == other && self.declassified_branch(pc)
            }
            _ => false,
        }
    }

    /// Sorts the samples into classes by their `declassify`d branches and compares each with
    /// its class's first sample. `Err((i, why))`: sample `i` did not complete.
    fn run(&self, inputs: &[Vec<Word>]) -> Result<Run, (usize, String)> {
        let mut classes: Vec<(usize, Probe, u64)> = Vec::new();
        for i in 0..inputs.len() {
            let (probe, gas) = self.observe(&inputs[i], None).map_err(|why| (i, why))?;
            let mut joined = false;
            for (r, base, base_gas) in &classes {
                match self.compare(inputs, (*r, base, *base_gas), (i, &probe, gas))? {
                    Verdict::Same => joined = true,
                    Verdict::Declassified => continue,
                    Verdict::Leak => return Ok(Run::Leak(*r, i)),
                }
                break;
            }
            if !joined {
                classes.push((i, probe, gas));
            }
        }
        Ok(Run::Clean(classes.len()))
    }
}

/// The `declassify`d branch conditions of `program`, as [`Checker::declassified`] keeps them.
fn declassified_branches(program: &Program) -> Vec<(Span, Span)> {
    fn walk(stmts: &[Stmt], out: &mut Vec<(Span, Span)>) {
        for stmt in stmts {
            let cond = match stmt {
                Stmt::If {
                    cond, then, els, ..
                } => {
                    walk(&then.stmts, out);
                    walk(els.as_deref().map(std::slice::from_ref).unwrap_or(&[]), out);
                    cond
                }
                Stmt::Assert { cond, .. } => cond,
                Stmt::For { body, .. } => {
                    walk(&body.stmts, out);
                    continue;
                }
                Stmt::Block(block) => {
                    walk(&block.stmts, out);
                    continue;
                }
                _ => continue,
            };
            let inner = match cond {
                Expr::Unary {
                    op: UnOp::Not,
                    operand,
                    ..
                } => operand,
                other => other,
            };
            if let Expr::Declassify { span, .. } = inner {
                out.push((stmt.span(), *span));
            }
        }
    }
    let mut out = Vec::new();
    for func in &program.funcs {
        walk(&func.body.stmts, &mut out);
    }
    out
}

/// The secret parameters of `entry`: the `--secret-arg` names, else its `secret` qualifiers.
fn secret_params(parsed: &Parsed, program: &Program, entry: &str) -> Vec<String> {
    if !parsed.secret_args.is_empty() {
        return parsed.secret_args.clone();
    }
    let func = program.function(entry).expect("lowered entry exists");
    let secret: Vec<String> = (func.params.iter().zip(&func.labels.params))
        .filter(|(_, label)| **label == Some(Label::Secret))
        .map(|((name, _), _)| name.clone())
        .collect();
    if secret.is_empty() {
        fail_usage(&format!(
            "`{entry}` has no `secret` parameter; annotate one or pass --secret-arg NAME"
        ));
    }
    secret
}

/// Validates the secret names and `--arg NAME=VALUE` against the entry's parameters.
fn public_args(
    parsed: &Parsed,
    secret: &[String],
    args: &[ArgSpec],
    symbol: &str,
) -> Vec<(String, Value)> {
    let param = |name: &str, flag: &str| {
        let spec = args.iter().find(|a| a.name == name);
        spec.unwrap_or_else(|| {
            fail_usage(&format!("`{flag} {name}` is not a parameter of `{symbol}`"))
        })
    };
    for name in secret {
        param(name, "--secret-arg");
    }
    (parsed.values.iter())
        .map(|raw| {
            let (name, value) = (raw.split_once('=')).unwrap_or_else(|| {
                fail_usage("`lower ct` takes public arguments as `--arg NAME=VALUE`")
            });
            if secret.iter().any(|s| s == name) {
                fail_usage(&format!("`{name}` is both secret and public"));
            }
            let value = parse_arg(param(name, "--arg"), value).unwrap_or_else(|e| fail_usage(&e));
            (name.to_string(), value)
        })
        .collect()
}

pub(crate) fn lower_ct(
    parsed: &Parsed,
    program: &Program,
    sources: &SourceMap,
    lowered: &Lowered,
    profile: &Profile,
) {
    let manifest = &lowered.manifest;
    let entry = parsed.entry.as_deref().expect("validated entry");
    let secret_names = secret_params(parsed, program, entry);
    let public = public_args(parsed, &secret_names, &manifest.args, &manifest.symbol);
    let secret = |spec: &ArgSpec| secret_names.contains(&spec.name);
    let samples = parsed.samples.unwrap_or(DEFAULT_SAMPLES).max(2);
    let seed = parsed.seed.unwrap_or(0);

    // Unset public arguments are drawn once, past the edge values; secrets vary per sample.
    let mut rng = Rng(seed);
    let fixed: Vec<Value> = (manifest.args.iter())
        .map(
            |spec| match public.iter().find(|(name, _)| *name == spec.name) {
                Some((_, value)) => value.clone(),
                None => sample(spec, usize::MAX, &mut rng),
            },
        )
        .collect();
    let inputs: Vec<Vec<Value>> = (0..samples)
        .map(|i| {
            let mut draw = |(spec, v): (&ArgSpec, &Value)| {
                if secret(spec) {
                    sample(spec, i, &mut rng)
                } else {
                    v.clone()
                }
            };
            manifest.args.iter().zip(&fixed).map(&mut draw).collect()
        })
        .collect();
    let words: Vec<Vec<Word>> = (inputs.iter())
        .map(|values| {
            manifest
                .encode_args(values)
                .unwrap_or_else(|e| fail_usage(&e.to_string()))
        })
        .collect();

    println!("profile: {}", profile.record());
    println!(
        "entry: {}; secret: {}{}; samples: {samples}; seed: {seed:#x}",
        manifest.symbol,
        secret_names.join(", "),
        if parsed.secret_args.is_empty() {
            " (qualifiers)"
        } else {
            ""
        }
    );
    let named = |i: usize| manifest.args.iter().zip(&inputs[i]);
    for (spec, value) in named(0).filter(|(spec, _)| !secret(spec)) {
        println!("public {} = {}", spec.name, show(value));
    }
    let checker = Checker {
        lowered,
        sources,
        profile,
        declassified: declassified_branches(program),
    };
    match checker.run(&words) {
        Ok(Run::Clean(classes)) => {
            if classes > 1 {
                println!(
                    "declassified branches split the samples into {classes} classes; each sample was compared within its class"
                );
            }
            println!(
                "NO LEAK OBSERVED over {samples} samples (control flow, memory addresses and gas agree; not a proof)"
            );
        }
        Ok(Run::Leak(r, i)) => {
            for ((spec, a), (_, b)) in named(r).zip(named(i)).filter(|((spec, _), _)| secret(spec))
            {
                println!(
                    "  secret {} = {} (sample {r}) vs {} (sample {i})",
                    spec.name,
                    show(a),
                    show(b)
                );
            }
            process::exit(2);
        }
        Err((i, why)) => {
            println!("UNKNOWN: sample {i} did not complete: {why}");
            process::exit(3);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Identical steps, different branch direction: a `JUMPI` to its own fallthrough.
    #[test]
    fn branch_direction_alone_is_a_control_divergence() {
        let run = |taken| {
            let mut probe = Probe::default();
            probe.event(Event::Step {
                func: 0,
                pc: 7,
                opcode: 0x57,
                gas_before: 10,
            });
            probe.event(Event::Branch { pc: 7, taken });
            probe
        };
        let (a, b) = (run(false), run(true));
        let control = Channel::Control as usize;
        assert_eq!(
            a.streams[control].first_difference(&b.streams[control]),
            Some(0)
        );
        assert_eq!(
            a.streams[control].first_difference(&run(false).streams[control]),
            None
        );
    }

    /// A secret scalar reaching `EC_SMUL_VT` is a control divergence; at `EC_SMUL` it is not.
    #[test]
    fn a_secret_scalar_is_flagged_at_ec_smul_vt_only() {
        use milkybar_vm::precompile::{EC_SMUL, EC_SMUL_VT, SW_256, digest};
        let run = |op, k: u64| {
            let mut probe = Probe::default();
            let words = [milkybar_vm::u256::U256::from_u64(k)];
            probe.event(Event::Precompile {
                pc: 9,
                op,
                mode: SW_256,
                gas: 45_300,
                digest: digest(op, 1, &words),
            });
            probe
        };
        let control = Channel::Control as usize;
        let differ =
            |op| run(op, 1).streams[control].first_difference(&run(op, 2).streams[control]);
        assert_eq!(differ(EC_SMUL_VT), Some(0));
        assert_eq!(differ(EC_SMUL), None);
    }
}
