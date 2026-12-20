//! `milkybar lower ct`: does a compiled function's execution depend on its secret arguments?
//!
//! Public arguments are fixed (from `--arg NAME=VALUE`, else sampled once); secret arguments
//! take edge values first, then seeded random ones. Each run is reduced to three channels —
//! the executed `(function, pc, opcode)` sequence plus every branch direction, the frame-memory
//! access sequence, and total gas — and compared with the first run. Each channel is
//! fingerprinted with a rolling hash, checkpointed every [`BLOCK`] events, so a run keeps one
//! word per block rather than its whole trace; a divergence is then located exactly by
//! re-running both inputs and capturing only the first differing block.
//!
//! Exit codes: 0 no leak observed (not a proof), 1 usage, read or compile error, 2 leak, 3
//! unknown (a run trapped or ran out of gas).

use std::hash::{DefaultHasher, Hash, Hasher};
use std::process;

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
    const ALL: [Channel; 2] = [Channel::Control, Channel::Memory];

    fn label(self) -> &'static str {
        match self {
            Channel::Control => "control flow",
            Channel::Memory => "memory address",
        }
    }
}

/// A rolling fingerprint of one channel, optionally capturing one block of it.
#[derive(Default)]
struct Stream {
    state: u64,
    count: u64,
    checkpoints: Vec<u64>,
    window: Option<u64>,
    captured: Vec<Obs>,
}

impl Stream {
    fn push(&mut self, obs: Obs) {
        if self.window == Some(self.count / BLOCK) {
            self.captured.push(obs);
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

impl Observer for Probe {
    fn event(&mut self, event: Event) {
        let (write, frame_depth, offset, len) = match event {
            Event::Step {
                func, pc, opcode, ..
            } => {
                self.pc = pc;
                return self.streams[Channel::Control as usize].push(Obs::Op { func, pc, opcode });
            }
            Event::Branch { pc, taken } => {
                return self.streams[Channel::Control as usize].push(Obs::Branch { pc, taken });
            }
            Event::Precompile { pc, digest, .. } => {
                let obs = Obs::Precompile { pc, digest };
                return self.streams[Channel::Control as usize].push(obs);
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
        self.streams[Channel::Memory as usize].push(Obs::Mem {
            pc,
            write,
            frame_depth,
            offset,
            len,
        });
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

struct Checker<'a> {
    lowered: &'a Lowered,
    sources: &'a SourceMap,
    profile: &'a Profile,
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

    /// Compares every sample with sample 0 and reports the first leak. `Ok(Some(i))`: sample
    /// `i` leaks; `Ok(None)`: all agree; `Err((i, why))`: sample `i` did not complete.
    fn run(&self, inputs: &[Vec<Word>]) -> Result<Option<usize>, (usize, String)> {
        let trace = |i: usize, window| self.observe(&inputs[i], window).map_err(|why| (i, why));
        let (base, base_gas) = trace(0, None)?;
        for i in 1..inputs.len() {
            let (run, gas) = trace(i, None)?;
            for channel in Channel::ALL {
                let c = channel as usize;
                let Some(block) = base.streams[c].first_difference(&run.streams[c]) else {
                    continue;
                };
                let (a, b) = (
                    trace(0, Some((channel, block)))?.0,
                    trace(i, Some((channel, block)))?.0,
                );
                let (a, b) = (&a.streams[c].captured, &b.streams[c].captured);
                let k = a.iter().zip(b).take_while(|(x, y)| x == y).count();
                let label = channel.label();
                println!(
                    "LEAK ({label}): sample {i} diverges from sample 0 at {label} event {}",
                    block * BLOCK + k as u64
                );
                for (s, obs) in [(0, a.get(k)), (i, b.get(k))] {
                    let obs = obs.map_or("<end of trace>".into(), |&o| self.describe(o));
                    println!("  sample {s}: {obs}");
                }
                return Ok(Some(i));
            }
            if gas != base_gas {
                println!("LEAK (gas): sample {i} uses {gas} gas, sample 0 uses {base_gas}");
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
}

/// Validates `--secret-arg` and `--arg NAME=VALUE` against the entry's parameters.
fn public_args(parsed: &Parsed, args: &[ArgSpec], symbol: &str) -> Vec<(String, Value)> {
    let param = |name: &str, flag: &str| {
        let spec = args.iter().find(|a| a.name == name);
        spec.unwrap_or_else(|| {
            fail_usage(&format!("`{flag} {name}` is not a parameter of `{symbol}`"))
        })
    };
    for name in &parsed.secret_args {
        param(name, "--secret-arg");
    }
    (parsed.values.iter())
        .map(|raw| {
            let (name, value) = (raw.split_once('=')).unwrap_or_else(|| {
                fail_usage("`lower ct` takes public arguments as `--arg NAME=VALUE`")
            });
            if parsed.secret_args.iter().any(|s| s == name) {
                fail_usage(&format!("`{name}` is both secret and public"));
            }
            let value = parse_arg(param(name, "--arg"), value).unwrap_or_else(|e| fail_usage(&e));
            (name.to_string(), value)
        })
        .collect()
}

pub(crate) fn lower_ct(parsed: &Parsed, sources: &SourceMap, lowered: &Lowered, profile: &Profile) {
    let manifest = &lowered.manifest;
    let public = public_args(parsed, &manifest.args, &manifest.symbol);
    let secret = |spec: &ArgSpec| parsed.secret_args.contains(&spec.name);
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
        "entry: {}; secret: {}; samples: {samples}; seed: {seed:#x}",
        manifest.symbol,
        parsed.secret_args.join(", ")
    );
    let named = |i: usize| manifest.args.iter().zip(&inputs[i]);
    for (spec, value) in named(0).filter(|(spec, _)| !secret(spec)) {
        println!("public {} = {}", spec.name, show(value));
    }
    match (Checker {
        lowered,
        sources,
        profile,
    })
    .run(&words)
    {
        Ok(None) => println!(
            "NO LEAK OBSERVED over {samples} samples (control flow, memory addresses and gas agree; not a proof)"
        ),
        Ok(Some(i)) => {
            for ((spec, a), (_, b)) in named(0).zip(named(i)).filter(|((spec, _), _)| secret(spec))
            {
                println!(
                    "  secret {} = {} (sample 0) vs {} (sample {i})",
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
