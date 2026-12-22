use std::hash::{DefaultHasher, Hash, Hasher};
use std::process;

use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{Expr, Label, Place, Program, Stmt, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::value::Value;
use milkybar_lang::visit::expr_children;
use milkybar_lang::{SourceMap, Type, U256, Wide};
use milkybar_lower::{ArgLayout, ArgSpec, Lowered, WORD_BYTES};
use milkybar_vm::{Event, Observer, Outcome, Profile, U256 as Word};

use crate::lower::{Parsed, hex_of, parse_arg};

const BLOCK: u64 = 1024;
const DEFAULT_SAMPLES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Obs {
    Op {
        func: usize,
        pc: u32,
        opcode: u8,
    },
    Branch {
        pc: u32,
        taken: bool,
    },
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
            Self::Op { pc, .. }
            | Self::Branch { pc, .. }
            | Self::Precompile { pc, .. }
            | Self::Mem { pc, .. } => pc,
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
            Self::Control => "control flow",
            Self::Memory => "memory address",
        }
    }
}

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

    fn first_difference(&self, other: &Self) -> Option<u64> {
        if (self.state, self.count) == (other.state, other.count) {
            return None;
        }
        let same = self.checkpoints.iter().zip(&other.checkpoints);
        Some(same.take_while(|(a, b)| a == b).count() as u64)
    }
}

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
            let int = ty
                .int()
                .expect("scalar entry arguments are integers or bool");
            let width = int.width();
            let value = match index {
                0 => U256::ZERO,
                1 => U256::ONE,
                2 => U256::MAX,
                i => ([width - 1, width / 2, 1].get(i - 3))
                    .map_or_else(|| rng.word(), |&shift| U256::ONE.wrapping_shl(shift)),
            };
            Value::Int(int.wrap(value))
        }
        ArgLayout::Wide { int } => {
            let words = int.words();
            let value = int.wrap(Integer::from_be_bytes(&bytes(words * WORD_BYTES)));
            Value::Wide(Wide { value, words })
        }
        ArgLayout::FixedBytes { len, .. } => Value::Array(
            bytes(*len)
                .into_iter()
                .map(|b| Value::Int(U256::from_u64(b.into())))
                .collect(),
        ),
        ArgLayout::Bytes { message_words } => Value::Bytes(bytes(message_words * WORD_BYTES)),
    }
}

fn show_arg(spec: &ArgSpec, value: &Value) -> String {
    match (spec.ty.int(), value) {
        (Some(int), Value::Int(v)) if int.is_negative(*v) => int.value(*v).to_string(),
        _ => show(value),
    }
}

fn show(value: &Value) -> String {
    match value {
        Value::Int(v) => v.to_hex(),
        Value::Wide(wide) => wide.value.to_string(),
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

struct Divergence {
    channel: Channel,
    event: u64,
    a: Option<(u64, Obs)>,
    b: Option<(u64, Obs)>,
}

impl Divergence {
    fn clock(&self) -> u64 {
        [self.a, self.b]
            .into_iter()
            .flatten()
            .map(|(clock, _)| clock)
            .min()
            .unwrap_or(u64::MAX)
    }
}

enum Verdict {
    Same,
    Declassified,
    Leak,
}

enum Run {
    Leak(usize, usize),
    Clean(usize),
}

struct Checker<'a> {
    lowered: &'a Lowered,
    sources: &'a SourceMap,
    profile: &'a Profile,
    declassified: Vec<(Span, Span)>,
}

impl Checker<'_> {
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
        let func = self.lowered.sites().function_at(obs.pc());
        let func = func.map_or("<unknown>", |f| &f.name);
        let Some(span) = self.lowered.span_at(obs.pc()) else {
            return format!("{obs:?} in {func}");
        };
        let site = crate::root::site(self.sources, span);
        format!(
            "{obs:?} in {func} at line {}: {}",
            site.line(),
            site.source_line()
        )
    }

    fn declassified_branch(&self, pc: u32) -> bool {
        let Some(at) = self.lowered.span_at(pc) else {
            return false;
        };
        (self.declassified.iter())
            .any(|&(stmt, cond)| at == stmt || cond.start <= at.start && at.end <= cond.end)
    }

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

    fn splits_at_declassified(&self, d: &Divergence) -> bool {
        match (d.a, d.b) {
            (Some((_, Obs::Branch { pc, .. })), Some((_, Obs::Branch { pc: other, .. }))) => {
                pc == other && self.declassified_branch(pc)
            }
            _ => false,
        }
    }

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

fn declassified_branches(program: &Program) -> Vec<(Span, Span)> {
    fn subjects(expr: &Expr, out: &mut Vec<(Span, Span)>) {
        if let Expr::Match { subject, .. } = expr
            && let Expr::Declassify { span, .. } = **subject
        {
            out.push((span, span));
        }
        for part in expr_children(expr) {
            subjects(part, out);
        }
    }
    fn indices(place: &Place, out: &mut Vec<(Span, Span)>) {
        match place {
            Place::Local { .. } => {}
            Place::Index { base, index } => {
                indices(base, out);
                subjects(index, out);
            }
            Place::Field { base, .. } => indices(base, out),
        }
    }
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
                Stmt::For {
                    start, end, body, ..
                } => {
                    subjects(start, out);
                    subjects(end, out);
                    walk(&body.stmts, out);
                    continue;
                }
                Stmt::Block(block) => {
                    walk(&block.stmts, out);
                    continue;
                }
                Stmt::Assign { place, value, .. } => {
                    indices(place, out);
                    subjects(value, out);
                    continue;
                }
                Stmt::Let { value, .. } | Stmt::Call(value) => {
                    subjects(value, out);
                    continue;
                }
                Stmt::Return { value, .. } => {
                    if let Some(value) = value {
                        subjects(value, out);
                    }
                    continue;
                }
            };
            subjects(cond, out);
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
        println!("public {} = {}", spec.name, show_arg(spec, value));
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
                    show_arg(spec, a),
                    show_arg(spec, b)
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
#[path = "../../milkybar-lang/tests/common/variants.rs"]
mod variants;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_released_subject_splits_the_samples_but_not_a_branch_on_the_result() {
        let run = |body: &str| {
            let source = format!(
                "struct E {{ tag: u32, v: u64 }}
                fn match_120_u64(e: E, a: u64, b: u64, c: u64) -> u64 {{ return a; }}
                fn match_120_bool(e: E, a: bool, b: bool, c: bool) -> bool {{ return a; }}
                fn made(s: u64) -> E {{ return E {{ tag: (s & 1u64) as u32, v: s & 1u64 }}; }}
                fn f(s: u64, v: u64) -> u64 {{ {body} }}"
            );
            let variants = [("A", 1..1), ("B", 1..2), ("C", 2..2)];
            let program = variants::program(&source, &[("E", &variants)]);
            let profile = Profile::default_profile();
            let lowered = milkybar_lower::lower_program(&program, "f", &profile)
                .unwrap_or_else(|errors| panic!("{errors:?}"));
            let mut sources = SourceMap::default();
            sources.add("f.mb", &source);
            let checker = Checker {
                lowered: &lowered,
                sources: &sources,
                profile: &profile,
                declassified: declassified_branches(&program),
            };
            let inputs: Vec<_> = (0..4)
                .map(|s| vec![Word::from_u64(s), Word::from_u64(0)])
                .collect();
            checker.run(&inputs)
        };
        for (body, classes) in [
            (
                "return match_120_u64(declassify(made(s), \"r\"), v, 2u64, 3u64);",
                Some(2),
            ),
            ("return match_120_u64(made(s), v, 2u64, 3u64);", None),
            (
                "if match_120_bool(declassify(made(s), \"r\"), s == 1u64, false, s == 0u64) { return 1u64; } return 0u64;",
                None,
            ),
        ] {
            let found = match run(body) {
                Ok(Run::Clean(classes)) => Some(classes),
                Ok(Run::Leak(..)) => None,
                Err((_, why)) => panic!("{body}: {why}"),
            };
            assert_eq!(found, classes, "{body}");
        }
    }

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
