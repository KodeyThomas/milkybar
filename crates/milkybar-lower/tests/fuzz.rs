//! Seeded differential fuzzing over structs, nested arrays and `bytes`: random,
//! small, well-typed programs run on the interpreter and as lowered drivers on
//! the VM, and every test block's outcome class, rejection site and trap site
//! must agree. Indices and slice bounds are sometimes out of range, so trap
//! sites are compared too. `bytes` only grow by literals, which keeps them
//! within the inferred capacity `K`.

use milkybar_lang::{InterpOptions, compile};
use milkybar_lower::{CompiledTestOutcome as Out, run_tests_differential};
use milkybar_vm::Profile;
use std::fmt::Write;

const PRELUDE: &str = r#"
struct S { n: u64, v: [u8; 2] }
struct W { s: S, g: [[u8; 2]; 3] }
fn bump(s: S) -> S { let mut t = s; t.n = t.n + 1u64; return t; }
fn grow(b: bytes, x: u8) -> bytes { let mut c = b + b"gr"; c[0] = x; return c; }
fn row(w: W, i: u64) -> [u8; 2] { return w.g[i]; }
"#;

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

struct Gen {
    rng: Rng,
    in_loop: bool,
}

impl Gen {
    /// An index below `bound`, out of range one time in sixty, and sometimes
    /// computed so the bounds check is dynamic. A constant index out of range
    /// is a compile error, so the out-of-range one is computed.
    fn index(&mut self, bound: u64) -> String {
        match self.rng.below(60) {
            0 => format!("(len(b) * 0u64 + {bound}u64)"),
            1..=12 => format!("({} % {bound}u64)", self.u64(1)),
            13..=24 if self.in_loop && bound >= 3 => "i".into(),
            _ => format!("{}u64", self.rng.below(bound)),
        }
    }

    /// A byte index, out of range only when `b` has run short.
    fn byte_index(&mut self) -> String {
        match self.rng.below(8) {
            0 => "(len(b) - 1u64)".into(),
            1 => format!("({} % (len(b) + 1u64))", self.u64(1)),
            _ => format!("{}u64", self.rng.below(2)),
        }
    }

    fn u64(&mut self, depth: u32) -> String {
        let leaf = depth == 0 || self.rng.chance(3);
        match if leaf {
            self.rng.below(7)
        } else {
            7 + self.rng.below(2)
        } {
            0 => format!("{}u64", self.rng.below(1 << 20)),
            1 => format!("a[{}]", self.index(3)),
            2 => format!("(w.g[{}][{}] as u64)", self.index(3), self.index(2)),
            3 => format!("(w.s.v[{}] as u64)", self.index(2)),
            4 => ["w.s.n", "t.n", "len(b)"][self.rng.below(3) as usize].into(),
            5 => format!("(b[{}] as u64)", self.byte_index()),
            6 => format!("(row(w, {})[{}] as u64)", self.index(3), self.index(2)),
            7 => {
                let op = ["+", "-", "*", "^", "&", "|"][self.rng.below(6) as usize];
                format!("({} {op} {})", self.u64(depth - 1), self.u64(depth - 1))
            }
            _ => "bump(t).n".into(),
        }
    }

    fn u8(&mut self) -> String {
        match self.rng.below(5) {
            0 => format!("{}u8", self.rng.below(256)),
            1 => format!("w.g[{}][{}]", self.index(3), self.index(2)),
            2 => format!("b[{}]", self.byte_index()),
            3 => format!("(({}) as u8)", self.cond()),
            _ => format!("({} as u8)", self.u64(1)),
        }
    }

    fn literal(&mut self, min: u64) -> String {
        let len = min + self.rng.below(4);
        let text: String = (0..len)
            .map(|_| (b'a' + self.rng.below(26) as u8) as char)
            .collect();
        format!("b\"{text}\"")
    }

    fn slice(&mut self) -> String {
        let lo = self.rng.below(2);
        let hi = match self.rng.below(8) {
            0 => format!("{}u64", self.rng.below(6)),
            1 => format!("(len(b) - {}u64)", self.rng.below(2)),
            _ => "len(b)".into(),
        };
        format!("b[{lo}u64..{hi}]")
    }

    fn cond(&mut self) -> String {
        match self.rng.below(6) {
            0 => "w.s == t".into(),
            1 => format!("w.g[{}] == w.g[{}]", self.index(3), self.index(3)),
            2 => format!("b == {}", self.literal(0)),
            3 => format!("{} == {}", self.slice(), self.literal(0)),
            4 => format!("row(w, {}) != w.s.v", self.index(3)),
            _ => format!("{} < {}", self.u64(1), self.u64(1)),
        }
    }

    fn stmt(&mut self, out: &mut String, depth: u32) {
        let n = if depth == 0 { 12 } else { 14 };
        let line = match self.rng.below(n) {
            0 => format!("a[{}] = {};", self.index(3), self.u64(2)),
            1 => format!("w.g[{}][{}] = {};", self.index(3), self.index(2), self.u8()),
            2 => format!("w.s.v[{}] = {};", self.index(2), self.u8()),
            3 => format!("w.s.n = {};", self.u64(2)),
            4 => {
                ["w.s = bump(t);", "t = w.s;", "w.g[1] = w.s.v;"][self.rng.below(3) as usize].into()
            }
            5 => format!("b = b + {};", self.literal(0)),
            6 => format!("b = {};", self.slice()),
            7 => format!("b[{}] = {};", self.byte_index(), self.u8()),
            8 => format!("b = grow(b, {});", self.u8()),
            9 => format!("if {} {{ a[0] = a[0] + 1u64; }}", self.cond()),
            10 => format!("{{ let x = {}; a[2] = a[2] ^ x; }}", self.u64(2)),
            11 if self.rng.chance(4) => format!("assert({});", self.cond()),
            11 => format!("w.g[{}] = row(w, {});", self.index(3), self.index(3)),
            12 => {
                let (was, mut body) = (self.in_loop, String::new());
                self.in_loop = true;
                for _ in 0..2 {
                    self.stmt(&mut body, depth - 1);
                }
                self.in_loop = was;
                format!("for i in 0..3u64 {{ {body}}}")
            }
            _ => {
                let (mut then, mut els) = (String::new(), String::new());
                self.stmt(&mut then, depth - 1);
                self.stmt(&mut els, depth - 1);
                format!("if {} {{ {then}}} else {{ {els}}}", self.cond())
            }
        };
        write!(out, "{line} ").unwrap();
    }

    fn program(&mut self, tests: usize) -> String {
        let mut src = PRELUDE.to_string();
        for k in 0..tests {
            let (n, v0, v1) = (
                self.rng.below(100),
                self.rng.below(256),
                self.rng.below(256),
            );
            write!(
                src,
                "test \"fuzz {k}\" {{\n    let mut a = [{}u64, {}u64, 7u64];\n    \
                 let mut w = W {{ s: S {{ n: {n}u64, v: [{v0}u8, {v1}u8] }}, g: [[1u8, 2u8]; 3] }};\n    \
                 let mut t = w.s;\n    let mut b = {};\n    ",
                self.rng.below(9),
                self.rng.below(9),
                self.literal(3),
            )
            .unwrap();
            for _ in 0..8 {
                self.stmt(&mut src, 1);
            }
            let probe = self.u64(2);
            writeln!(
                src,
                "\n    assert(({probe} ^ a[0]) != {}u64);\n}}",
                self.rng.below(16)
            )
            .unwrap();
        }
        src
    }
}

/// 256 seeded programs of four test blocks each, at `vm-isa-1` and at `vm-isa-2` (whose `bytes`
/// move through call buffers and a heap); the seed and source are printed on any failure so it
/// can be reproduced alone.
#[test]
fn random_programs_agree_with_the_interpreter() {
    for schedule in [1, 2] {
        let profile = Profile {
            gas_schedule_id: schedule,
            ..Profile::default_profile()
        };
        let mut classes = [0usize; 3];
        for seed in 0..256u64 {
            let source = Gen {
                rng: Rng(seed),
                in_loop: false,
            }
            .program(4);
            let program =
                compile(&source).unwrap_or_else(|d| panic!("seed {seed}: {d:?}\n{source}"));
            let report = run_tests_differential(&program, &profile, &InterpOptions::default());
            for run in &report.tests {
                assert!(
                    run.agreed(),
                    "schedule {schedule}, seed {seed}, {}: {:?}\n{source}",
                    run.name,
                    run.verdict
                );
                match run.compiled {
                    Out::Return => classes[0] += 1,
                    Out::Reject { .. } => classes[1] += 1,
                    Out::Trap { .. } => classes[2] += 1,
                    ref other => panic!(
                        "schedule {schedule}, seed {seed}, {}: unexpected {other:?}\n{source}",
                        run.name
                    ),
                }
            }
        }
        // Every class must be exercised, or the generator has lost its reach.
        assert!(
            classes.iter().all(|&c| c >= 8),
            "schedule {schedule}: return/reject/trap counts {classes:?}"
        );
    }
}
