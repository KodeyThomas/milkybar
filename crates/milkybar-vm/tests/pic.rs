use std::collections::{HashMap, HashSet};

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::*;
use milkybar_vm::{
    Event, Outcome, Profile, RevertOrigin, TraceRecorder, TrapKind, U256, VerifiedArtifact,
};

const DUP2: u8 = DUP1 + 1;
const STEP_LIMIT: u64 = 100;
const REJECTED: u64 = 13;

struct Index {
    at: HashMap<&'static str, u32>,
}

impl Index {
    fn call<'f>(&self, f: &'f mut FuncAsm, name: &str) -> &'f mut FuncAsm {
        f.call(self.at[name])
    }
}

fn sum_to(_: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).push_u64(REJECTED).op(EQ).op(ISZERO).jumpi("ok");
    f.push_u64(7).push_u64(0).op(MSTORE8);
    f.push_u64(1).push_u64(0).op(REVERT);
    f.label("ok").push_u64(0).label("loop");
    f.op(DUP2).op(ISZERO).jumpi("done");
    f.op(DUP2)
        .op(ADD)
        .op(SWAP1)
        .push_u64(1)
        .op(SWAP1)
        .op(SUB)
        .op(SWAP1);
    f.jump("loop");
    f.label("done").op(SWAP1).op(POP).op(RET);
    f
}

fn collatz_step(_: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).push_u64(1).op(AND).jumpi("odd");
    f.push_u64(2).op(SWAP1).op(DIV).jump("end");
    f.label("odd").push_u64(3).op(MUL).push_u64(1).op(ADD);
    f.label("end").op(RET);
    f
}

fn collatz_len(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.push_u64(0).label("loop");
    f.op(DUP2).push_u64(1).op(EQ).jumpi("done");
    f.push_u64(STEP_LIMIT)
        .op(DUP2)
        .op(LT)
        .op(ISZERO)
        .jumpi("over");
    ix.call(f.push_u64(1).op(ADD).op(SWAP1), "collatz_step");
    f.op(SWAP1).jump("loop");
    f.label("done").op(SWAP1).op(POP).op(RET);
    f.label("over").trap(7);
    f
}

fn entry(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 0);
    f.op(DUP1).jumpi("go").op(PUSH0).op(PUSH0).op(REVERT);
    ix.call(f.label("go").op(DUP1), "sum_to");
    f.push_u64(0).op(MSTORE);
    ix.call(&mut f, "collatz_len").push_u64(32).op(MSTORE);
    f.push_u64(64).push_u64(0).op(RETURN);
    f
}

fn countdown(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).op(ISZERO).jumpi("base");
    f.push_u64(1).op(SWAP1).op(SUB);
    ix.call(&mut f, "countdown").push_u64(1).op(ADD).op(RET);
    f.label("base").op(RET);
    f
}

fn recurse(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 0);
    ix.call(&mut f, "countdown").push_u64(0).op(MSTORE);
    f.push_u64(32).push_u64(0).op(RETURN);
    f
}

fn padding(k: usize) -> FuncAsm {
    let mut f = FuncAsm::new(0, 0);
    f.jump("body").label("body");
    for _ in 0..k {
        f.op(PUSH0).op(POP);
    }
    f.jump("end").label("end").op(STOP);
    f
}

type Build = fn(&Index) -> FuncAsm;

const SUBJECTS: [(&str, Build); 6] = [
    ("sum_to", sum_to),
    ("collatz_step", collatz_step),
    ("collatz_len", collatz_len),
    ("entry", entry),
    ("countdown", countdown),
    ("recurse", recurse),
];

struct Layout {
    names: Vec<&'static str>,
    art: VerifiedArtifact,
    bytes: Vec<u8>,
}

fn layout(seed: u64, pads: usize, profile: &Profile) -> Layout {
    let pad_names = ["pad0", "pad1", "pad2", "pad3", "pad4"];
    let mut names: Vec<&'static str> = SUBJECTS.iter().map(|(n, _)| *n).collect();
    names.extend(&pad_names[..pads]);
    let mut state = seed;
    for i in (1..names.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        names.swap(i, (state >> 33) as usize % (i + 1));
    }
    let at = (0u32..).zip(&names).map(|(i, n)| (*n, i)).collect();
    let ix = Index { at };
    let mut p = Program::new();
    for (k, name) in names.iter().enumerate() {
        let func = match SUBJECTS.iter().find(|(n, _)| n == name) {
            Some((_, build)) => build(&ix),
            None => padding(3 * k + 1),
        };
        p.push_func(func);
    }
    let (bytes, art) = p
        .build_with_bytes(profile, Some(ix.at["entry"] as usize))
        .expect("verifies");
    Layout { names, art, bytes }
}

impl Layout {
    fn index(&self, name: &str) -> usize {
        self.names.iter().position(|n| *n == name).unwrap()
    }

    fn body(&self, name: &str) -> &[u8] {
        let i = self.index(name);
        let start = self.art.funcs()[i].entry_pc as usize;
        let start = self.bytes.len() - self.art.code().len() + start;
        let len = self.art.region_end(i) as usize - self.art.funcs()[i].entry_pc as usize;
        &self.bytes[start..start + len]
    }

    fn hash(&self, name: &str) -> [u8; 32] {
        self.art.function_hash(self.index(name))
    }

    fn locate(&self, pc: u32) -> (&'static str, u32) {
        let i = (0..self.names.len())
            .find(|&i| pc < self.art.region_end(i))
            .unwrap();
        (self.names[i], pc - self.art.funcs()[i].entry_pc)
    }

    fn run(&self, entry: &str, n: u64, profile: &Profile) -> (Outcome, Run) {
        let mut rec = TraceRecorder::new(1 << 20);
        let outcome = self
            .art
            .execute_observed(self.index(entry), &[U256::from_u64(n)], profile, &mut rec)
            .unwrap();
        assert!(!rec.truncated());
        let (outcome, stopped) = match outcome {
            Outcome::Trap { kind, pc, gas_used } => {
                let (name, pc) = self.locate(pc);
                (Outcome::Trap { kind, pc, gas_used }, name)
            }
            Outcome::Revert {
                output,
                gas_used,
                origin,
            } => {
                let name = self.names[origin.function as usize];
                let origin = RevertOrigin {
                    function: 0,
                    ..origin
                };
                let revert = Outcome::Revert {
                    output,
                    gas_used,
                    origin,
                };
                (revert, name)
            }
            other => (other, ""),
        };
        let trace = rec
            .events
            .into_iter()
            .map(|e| match e {
                Event::Step {
                    pc,
                    opcode,
                    gas_before,
                    ..
                } => {
                    let (name, pc) = self.locate(pc);
                    let step = Event::Step {
                        func: 0,
                        pc,
                        opcode,
                        gas_before,
                    };
                    (name, step)
                }
                Event::Branch { pc, taken } => {
                    let (name, pc) = self.locate(pc);
                    (name, Event::Branch { pc, taken })
                }
                Event::DynamicGas { pc, amount } => {
                    let (name, pc) = self.locate(pc);
                    (name, Event::DynamicGas { pc, amount })
                }
                Event::Call { target } => (self.names[target], Event::Call { target: 0 }),
                Event::Precompile { .. } => unreachable!("no precompiles here"),
                other => ("", other),
            })
            .collect();
        (outcome, Run { stopped, trace })
    }
}

#[derive(Debug, PartialEq)]
struct Run {
    stopped: &'static str,
    trace: Vec<(&'static str, Event)>,
}

fn profile_v2() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

#[test]
fn shuffled_layouts_run_identically() {
    let profile = profile_v2();
    let out_of_gas = Profile {
        gas_limit: 900,
        ..profile_v2()
    };
    let layouts: Vec<Layout> = (0..12)
        .map(|seed| layout(seed, seed as usize % 6, &profile))
        .collect();
    let starts: Vec<u32> = layouts
        .iter()
        .map(|l| l.art.funcs()[l.index("collatz_step")].entry_pc)
        .collect();
    assert!(
        starts.iter().any(|s| *s != starts[0]),
        "layouts must move code"
    );

    for (name, _) in SUBJECTS {
        let (body, hash) = (layouts[0].body(name), layouts[0].hash(name));
        for l in &layouts[1..] {
            assert_eq!(l.body(name), body, "{name} encodes differently");
            assert_eq!(l.hash(name), hash, "{name} hashes differently");
        }
    }
    let hashes: HashSet<[u8; 32]> = SUBJECTS.iter().map(|(n, _)| layouts[0].hash(n)).collect();
    assert_eq!(hashes.len(), SUBJECTS.len());
    let cases = [(0, &profile), (1, &profile), (6, &profile), (7, &profile)];
    let cases = cases
        .into_iter()
        .chain([(REJECTED, &profile), (27, &profile), (7, &out_of_gas)]);
    let mut kinds = Vec::new();
    for (n, profile) in cases {
        let want = layouts[0].run("entry", n, profile);
        for l in &layouts[1..] {
            assert_eq!(l.run("entry", n, profile), want, "n = {n}");
        }
        kinds.push(match want.0 {
            Outcome::Success { .. } => ("success", want.1.stopped),
            Outcome::Revert { .. } => ("revert", want.1.stopped),
            Outcome::Trap { .. } => ("trap", want.1.stopped),
            Outcome::OutOfGas { .. } => ("out of gas", want.1.stopped),
        });
    }
    let want = [
        ("revert", "entry"),
        ("success", ""),
        ("success", ""),
        ("success", ""),
        ("revert", "sum_to"),
        ("trap", "collatz_len"),
        ("out of gas", ""),
    ];
    assert_eq!(kinds, want);
    let (outcome, run) = layouts[0].run("entry", REJECTED, &profile);
    let at = layouts[0]
        .body("sum_to")
        .iter()
        .position(|&b| b == REVERT)
        .unwrap() as u32;
    let Outcome::Revert { output, origin, .. } = outcome else {
        panic!("{outcome}")
    };
    assert_eq!((output, origin.offset), (vec![7], at));
    assert!(!run.trace.iter().any(|(_, e)| matches!(e, Event::Ret)));
}

#[test]
fn self_recursion_runs_identically() {
    let profile = profile_v2();
    let layouts: Vec<Layout> = (0..12)
        .map(|seed| layout(seed, seed as usize % 6, &profile))
        .collect();
    let depth = profile.call_depth;
    for n in [0, 1, 5, depth - 2, depth - 1, depth + 40] {
        let want = layouts[0].run("recurse", n, &profile);
        for l in &layouts[1..] {
            assert_eq!(l.run("recurse", n, &profile), want, "n = {n}");
        }
        let calls = want
            .1
            .trace
            .iter()
            .filter(|(name, e)| *name == "countdown" && matches!(e, Event::Call { .. }))
            .count() as u64;
        if n < depth - 1 {
            let mut word = [0u8; 32];
            word[24..].copy_from_slice(&n.to_be_bytes());
            assert!(
                matches!(&want.0, Outcome::Success { output, .. } if *output == word),
                "n = {n}: {}",
                want.0
            );
            assert_eq!(calls, n + 1);
        } else {
            let Outcome::Trap { kind, pc, .. } = want.0 else {
                panic!("n = {n}: {}", want.0)
            };
            assert_eq!((kind, want.1.stopped), (TrapKind::CallDepth, "countdown"));
            assert_eq!(
                pc,
                layouts[0]
                    .body("countdown")
                    .iter()
                    .position(|&b| b == CALL)
                    .unwrap() as u32
            );
            assert_eq!(calls, depth - 1);
        }
    }
}

#[test]
fn hash_binds_the_callee() {
    let hashes = |leaf_value: u64| {
        let mut p = Program::new();
        p.func(0, 0).call(1).op(POP).op(STOP);
        p.func(0, 1).push_u64(leaf_value).op(RET);
        let (bytes, art) = p.build_with_bytes(&profile_v2(), Some(0)).unwrap();
        let code = bytes[bytes.len() - art.code().len()..].to_vec();
        let caller = code[..art.region_end(0) as usize].to_vec();
        (caller, art.function_hash(0), art.function_hash(1))
    };
    let (a, b) = (hashes(1), hashes(2));
    assert_eq!(a.0, b.0, "caller bodies are byte-identical");
    assert_ne!(a.2, b.2);
    assert_ne!(a.1, b.1);
}
