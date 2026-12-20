//! Position independence of `vm-isa-2`: the same functions assembled in
//! shuffled layouts, with unrelated padding functions between them, encode
//! their bodies identically, have equal function hashes, and run identically
//! once every pc and function index is mapped to `(function, offset)`. The
//! set includes a self-recursive function, run to a few depths and past the
//! profile's call depth, and a callee's `REVERT`, which ends the execution
//! with the same origin in every layout.

use std::collections::{HashMap, HashSet};

use milkybar_vm::asm::{FuncAsm, Program};
use milkybar_vm::opcode::*;
use milkybar_vm::{
    Event, Isa, Outcome, Profile, RevertOrigin, TraceRecorder, TrapKind, U256, VerifiedArtifact,
};

const DUP2: u8 = DUP1 + 1;
/// Collatz steps allowed before `collatz_len` traps.
const STEP_LIMIT: u64 = 100;
/// The input `sum_to` rejects.
const REJECTED: u64 = 13;

/// The global index of every function by name, and the ISA it is assembled for.
struct Index {
    at: HashMap<&'static str, u32>,
    isa: Isa,
}

impl Index {
    /// `CALL name`, then `POP` of the success word `vm-isa-1` pushes.
    fn call<'f>(&self, f: &'f mut FuncAsm, name: &str) -> &'f mut FuncAsm {
        f.call(self.at[name]);
        if self.isa == Isa::V1 {
            f.op(POP);
        }
        f
    }
}

/// `n -> 1 + 2 + ... + n`, by a counted loop; reverts on [`REJECTED`].
fn sum_to(_: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).push_u64(REJECTED).op(EQ).op(ISZERO).jumpi("ok");
    f.push_u64(7).push_u64(0).op(MSTORE8);
    f.push_u64(1).push_u64(0).op(REVERT);
    f.label("ok").push_u64(0).label("loop"); // n acc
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

/// One Collatz step: `x / 2` or `3x + 1`.
fn collatz_step(_: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).push_u64(1).op(AND).jumpi("odd");
    f.push_u64(2).op(SWAP1).op(DIV).jump("end");
    f.label("odd").push_u64(3).op(MUL).push_u64(1).op(ADD);
    f.label("end").op(RET);
    f
}

/// Steps from `x` to 1; traps with reason 7 past [`STEP_LIMIT`].
fn collatz_len(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.push_u64(0).label("loop"); // x c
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

/// Reverts on 0; otherwise returns `sum_to(n)` and `collatz_len(n)`.
fn entry(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 0);
    f.op(DUP1).jumpi("go").op(PUSH0).op(PUSH0).op(REVERT);
    ix.call(f.label("go").op(DUP1), "sum_to");
    f.push_u64(0).op(MSTORE);
    ix.call(&mut f, "collatz_len").push_u64(32).op(MSTORE);
    f.push_u64(64).push_u64(0).op(RETURN);
    f
}

/// `n -> n == 0 ? 0 : 1 + countdown(n - 1)`: a self-import.
fn countdown(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 1);
    f.op(DUP1).op(ISZERO).jumpi("base");
    f.push_u64(1).op(SWAP1).op(SUB);
    ix.call(&mut f, "countdown").push_u64(1).op(ADD).op(RET);
    f.label("base").op(RET);
    f
}

/// Returns `countdown(n)`.
fn recurse(ix: &Index) -> FuncAsm {
    let mut f = FuncAsm::new(1, 0);
    ix.call(&mut f, "countdown").push_u64(0).op(MSTORE);
    f.push_u64(32).push_u64(0).op(RETURN);
    f
}

/// A never-called function of a size set by `k`, with its own jumps.
fn padding(k: usize) -> FuncAsm {
    let mut f = FuncAsm::new(0, 0);
    f.jump("body").label("body");
    for _ in 0..k {
        f.op(PUSH0).op(POP);
    }
    f.jump("end").label("end").op(STOP);
    f
}

/// Builds a function, given the global index of every function by name.
type Build = fn(&Index) -> FuncAsm;

const SUBJECTS: [(&str, Build); 6] = [
    ("sum_to", sum_to),
    ("collatz_step", collatz_step),
    ("collatz_len", collatz_len),
    ("entry", entry),
    ("countdown", countdown),
    ("recurse", recurse),
];

/// One assembled layout: the function at each global index, by name.
struct Layout {
    names: Vec<&'static str>,
    art: VerifiedArtifact,
    bytes: Vec<u8>,
}

/// The subjects and `pads` padding functions in an order drawn from `seed`.
fn layout(isa: Isa, seed: u64, pads: usize, profile: &Profile) -> Layout {
    let pad_names = ["pad0", "pad1", "pad2", "pad3", "pad4"];
    let mut names: Vec<&'static str> = SUBJECTS.iter().map(|(n, _)| *n).collect();
    names.extend(&pad_names[..pads]);
    // Fisher-Yates with a fixed LCG, so every layout is reproducible.
    let mut state = seed;
    for i in (1..names.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        names.swap(i, (state >> 33) as usize % (i + 1));
    }
    let at = (0u32..).zip(&names).map(|(i, n)| (*n, i)).collect();
    let ix = Index { at, isa };
    let mut p = Program::with_isa(isa);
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

    /// The code bytes of function `name`.
    fn body(&self, name: &str) -> &[u8] {
        let i = self.index(name);
        let start = self.art.funcs()[i].entry_pc as usize;
        let start = self.bytes.len() - self.art.code().len() + start;
        let len = self.art.region_end(i) as usize - self.art.funcs()[i].entry_pc as usize;
        &self.bytes[start..start + len]
    }

    fn hash(&self, name: &str) -> [u8; 32] {
        self.art.function_hash(self.index(name)).unwrap()
    }

    /// The function containing `pc` and the offset from its `entry_pc`.
    fn locate(&self, pc: u32) -> (&'static str, u32) {
        let i = (0..self.names.len())
            .find(|&i| pc < self.art.region_end(i))
            .unwrap();
        (self.names[i], pc - self.art.funcs()[i].entry_pc)
    }

    /// Runs `entry(n)`; the outcome (a trap or revert located by function
    /// name and offset) and trace with every pc and function index replaced
    /// by a layout-free name and offset.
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

/// A run's layout-free trace, and the function a trap or revert stopped in.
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
        .map(|seed| layout(Isa::V2, seed, seed as usize % 6, &profile))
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
    // The hashes tell the subjects apart.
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
    // The cases cover a revert in the entry and in a callee, successes, a
    // trap and running out of gas.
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
    // The callee's `REVERT` ends the execution at its own offset, with its
    // output, and no `RET` follows the `CALL`.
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
        .map(|seed| layout(Isa::V2, seed, seed as usize % 6, &profile))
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
        // `recurse` and `n` nested `countdown` frames fit in `call_depth` frames.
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
            // The call that would open frame `call_depth + 1`, at the same
            // place in every layout.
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

/// A caller's hash binds its callee's: two artifacts whose caller bodies are
/// byte-identical, calling leaves that differ, give the callers different
/// hashes.
#[test]
fn hash_binds_the_callee() {
    let hashes = |leaf_value: u64| {
        let mut p = Program::with_isa(Isa::V2);
        p.func(0, 0).call(1).op(POP).op(STOP);
        p.func(0, 1).push_u64(leaf_value).op(RET);
        let (bytes, art) = p.build_with_bytes(&profile_v2(), Some(0)).unwrap();
        let code = bytes[bytes.len() - art.code().len()..].to_vec();
        let caller = code[..art.region_end(0) as usize].to_vec();
        (
            caller,
            art.function_hash(0).unwrap(),
            art.function_hash(1).unwrap(),
        )
    };
    let (a, b) = (hashes(1), hashes(2));
    assert_eq!(a.0, b.0, "caller bodies are byte-identical");
    assert_ne!(a.2, b.2);
    assert_ne!(a.1, b.1);
}

#[test]
fn isa1_bodies_move_with_their_layout() {
    let profile = Profile::default_profile();
    let layouts: Vec<Layout> = (0..12)
        .map(|seed| layout(Isa::V1, seed, seed as usize % 6, &profile))
        .collect();
    assert!(
        layouts
            .iter()
            .any(|l| l.body("collatz_step") != layouts[0].body("collatz_step"))
    );
}
