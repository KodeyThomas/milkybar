//! WS16 §2.3 bit-length bounds: one test per rule, and a soundness property test on random
//! programs (the interpreter never produces a value above an operation's bound, nor overflows
//! an operation the bounds prove).

use milkybar_lang::ir::{Bound, Expr, Program, Stmt};
use milkybar_lang::{InterpOptions, Outcome, compile, run_tests};

fn compile_ok(src: &str) -> Program {
    compile(src).unwrap_or_else(|diags| {
        let rendered: Vec<String> = diags.iter().map(|d| d.render("<src>", src)).collect();
        panic!("compile failed:\n{}\n{src}", rendered.join("\n"));
    })
}

fn find<'a>(stmts: &'a [Stmt], name: &str) -> Option<&'a Expr> {
    stmts.iter().find_map(|s| match s {
        Stmt::Let { name: n, value, .. } if n == name => Some(value),
        Stmt::Block(b) | Stmt::For { body: b, .. } => find(&b.stmts, name),
        Stmt::If { then, els, .. } => {
            find(&then.stmts, name).or_else(|| find(std::slice::from_ref(els.as_deref()?), name))
        }
        _ => None,
    })
}

/// The bound of the operation bound to `let name` in any function or test.
fn bound_in(program: &Program, name: &str) -> Bound {
    let value = program
        .funcs
        .iter()
        .map(|f| &f.body)
        .chain(program.tests.iter().map(|t| &t.body))
        .find_map(|b| find(&b.stmts, name))
        .unwrap_or_else(|| panic!("no `let {name}`"));
    match value {
        Expr::Binary { bound, .. } | Expr::Cast { bound, .. } => *bound,
        e => panic!("`{name}` is not an operation: {e:?}"),
    }
}

/// The bound of `let t = <expr>;` in `fn f(a: u64, b: u64, s: bytes)`, after `prelude`.
fn bound(prelude: &str, expr: &str) -> Bound {
    let src = format!(
        "const C8: u64 = 200u64;\nconst K: u64 = 8u64;\n\
         fn g(x: u64) -> u64 {{ return x; }}\n\
         fn f(a: u64, b: u64, s: bytes) -> u64 {{\n{prelude}\nlet t = {expr};\nreturn 0u64;\n}}"
    );
    bound_in(&compile_ok(&src), "t")
}

fn b(bits: u32, fits: bool) -> Bound {
    Bound { bits, fits }
}

#[test]
fn literal_and_const_are_their_bit_length() {
    assert_eq!(bound("", "5u64 | 0u64"), b(3, true));
    assert_eq!(bound("", "C8 | 0u64"), b(8, true));
}

#[test]
fn len_is_64_bits() {
    assert_eq!(
        bound("", "(len(s) as u256) * (len(s) as u256)"),
        b(128, true)
    );
    assert_eq!(bound("", "len(s) as u32"), b(32, false));
}

#[test]
fn and_is_the_min() {
    assert_eq!(bound("", "a & 0xFFFFu64"), b(16, true));
}

#[test]
fn or_and_xor_are_the_max() {
    assert_eq!(bound("", "C8 | 0xFFFFu64"), b(16, true));
    assert_eq!(bound("", "C8 ^ 1u64"), b(8, true));
}

#[test]
fn constant_shifts_move_the_bound() {
    assert_eq!(bound("", "a >> 8u64"), b(56, true));
    assert_eq!(bound("", "a >> K"), b(56, true));
    assert_eq!(bound("let x = a & 255u64;", "x << 8u64"), b(16, true));
    assert_eq!(bound("let x = a & 255u64;", "x << 60u64"), b(64, false));
}

#[test]
fn variable_shifts_are_the_type_width() {
    assert_eq!(bound("let x = a & 255u64;", "x >> b"), b(64, true));
    assert_eq!(bound("let x = a & 255u64;", "x << b"), b(64, false));
}

#[test]
fn add_is_the_max_plus_one() {
    assert_eq!(bound("let x = a >> 1u64;", "x + 255u64"), b(64, true));
    assert_eq!(bound("let x = a >> 1u64;", "x +% 255u64"), b(64, true));
    assert_eq!(bound("", "a + 1u64"), b(64, false));
    assert_eq!(bound("", "C8 + C8"), b(9, true));
}

#[test]
fn mul_is_the_sum() {
    let lo = "let x = a & 0xFFFFFFFFu64; let y = b >> 32u64;";
    assert_eq!(bound(lo, "x * y"), b(64, true));
    assert_eq!(bound(lo, "x *% y"), b(64, true));
    assert_eq!(bound(lo, "x * C8"), b(40, true));
    assert_eq!(bound(lo, "x * (y | 0x100000000u64)"), b(64, false));
}

#[test]
fn div_is_the_dividend_and_rem_the_min() {
    assert_eq!(bound("", "C8 / b"), b(8, true));
    assert_eq!(bound("", "a % C8"), b(8, true));
    assert_eq!(bound("", "C8 % b"), b(8, true));
}

#[test]
fn sub_is_never_proven() {
    assert_eq!(bound("", "C8 - 0u64"), b(64, false));
    assert_eq!(bound("", "C8 -% 0u64"), b(64, false));
}

#[test]
fn cast_keeps_the_operand_bound() {
    assert_eq!(bound("", "a as u32"), b(32, false));
    assert_eq!(bound("", "(a & 0xFFFFu64) as u32"), b(16, true));
    assert_eq!(bound("", "a as u128"), b(64, true));
    assert_eq!(bound("", "C8 as u8"), b(8, true));
    assert_eq!(bound("", "(a < b) as u8"), b(1, true));
}

#[test]
fn declassify_keeps_the_operand_bound() {
    assert_eq!(bound("", "declassify(C8, \"public\") + 1u64"), b(9, true));
    assert_eq!(
        bound("let x = declassify(a & 255u64, \"public\");", "x * x"),
        b(16, true)
    );
}

#[test]
fn everything_else_is_the_type_width() {
    assert_eq!(bound("", "g(1u64) & g(2u64)"), b(64, true));
    assert_eq!(bound("", "~C8 | 0u64"), b(64, true));
    assert_eq!(bound("let xs = [1u64; 4];", "xs[0] | 0u64"), b(64, true));
    assert_eq!(bound("", "a | 0u64"), b(64, true));
}

#[test]
fn non_integer_operations_are_unknown() {
    assert_eq!(bound("", "a < b"), Bound::UNKNOWN);
    assert_eq!(bound("", "s + s"), Bound::UNKNOWN);
}

#[test]
fn a_local_joins_every_let_and_assignment() {
    assert_eq!(bound("let mut x = 1u64; x = 255u64;", "x + x"), b(9, true));
    assert_eq!(bound("let mut x = 1u64; x = a;", "x + x"), b(64, false));
    let shadowed = "if a < b { let x = a; } let x = 3u64;";
    assert_eq!(bound(shadowed, "x * x"), b(64, false));
}

#[test]
fn a_loop_counter_is_bounded_by_the_end() {
    let p = compile_ok(
        "fn f(n: u64) -> u64 { for i in 0..16u64 { let t = i * i; } \
         for j in 0..n { let u = j * j; } return 0u64; }",
    );
    assert_eq!(bound_in(&p, "t"), b(10, true));
    assert_eq!(bound_in(&p, "u"), b(64, false));
}

#[test]
fn locals_reach_a_fixpoint() {
    let p = compile_ok(
        "fn f() -> u64 { let mut x = 1u64; let mut y = 1u64; \
         for i in 0..10u64 { let t = x + x; x = t; let u = y & 3u64; y = u + 1u64; } return 0u64; }",
    );
    assert_eq!(bound_in(&p, "t"), b(64, false));
    assert_eq!(bound_in(&p, "u"), b(2, true));
}

#[test]
fn test_bodies_are_annotated() {
    let p = compile_ok("test \"t\" { let t = 3u8 * 3u8; assert(t == 9u8); }");
    assert_eq!(bound_in(&p, "t"), b(4, true));
}

// --- Soundness on random programs ---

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

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
}

const WIDTHS: [u32; 6] = [8, 16, 32, 64, 128, 256];

/// How to check that an operation did not overflow, given its result.
enum Fits {
    /// `t >= lhs`.
    Add(String),
    /// `lhs == 0 || t / lhs == rhs`.
    Mul(String, String),
    /// `(t >> k) == lhs`.
    Shl(String, u32),
    /// `(t as uN) == x`.
    Cast(String, u32),
    /// Cannot overflow, or is never proven.
    Always,
}

struct Temp {
    name: String,
    width: u32,
    fits: Fits,
    /// The `let` line, and the same line with wrapping semantics (`+%`, a masked `as`).
    line: String,
    wrapped: String,
}

struct Gen {
    rng: Rng,
    src: String,
    temps: Vec<Temp>,
    /// Integer locals in scope: (name, width).
    scope: Vec<(String, u32)>,
    mutables: Vec<(String, u32)>,
    loops: u32,
}

impl Gen {
    /// A literal whose bit length is spread evenly over `0..=w`.
    fn literal(&mut self, w: u32) -> String {
        let len = self.rng.below(u64::from(w) + 1) as u32;
        let all_ones = self.rng.below(2) == 0;
        let hex: String = (0..len.div_ceil(4))
            .rev()
            .map(|i| {
                let top = len - 4 * i;
                let nibble = if all_ones { 15 } else { self.rng.below(16) };
                let nibble = if top < 4 {
                    nibble & ((1 << top) - 1) | 1 << (top - 1)
                } else {
                    nibble
                };
                char::from_digit(nibble as u32, 16).unwrap()
            })
            .collect();
        if hex.is_empty() {
            format!("0u{w}")
        } else {
            format!("0x{hex}u{w}")
        }
    }

    fn atom(&mut self, w: u32) -> String {
        let locals: Vec<String> = self
            .scope
            .iter()
            .filter(|(_, lw)| *lw == w)
            .map(|(n, _)| n.clone())
            .collect();
        match self.rng.below(10) {
            0..=6 if !locals.is_empty() => self.rng.pick(&locals).clone(),
            7 if w == 64 => "K".into(),
            _ => self.literal(w),
        }
    }

    fn line(&mut self, s: &str) {
        self.src.push_str(s);
        self.src.push('\n');
    }

    fn op(&mut self) {
        let w = *self.rng.pick(&WIDTHS);
        let (a, b) = (self.atom(w), self.atom(w));
        let name = format!("t{}", self.temps.len());
        let (expr, fits) = match self.rng.below(15) {
            0 => (format!("{a} + {b}"), Fits::Add(a)),
            1 => (format!("{a} +% {b}"), Fits::Add(a)),
            2 => (format!("{a} * {b}"), Fits::Mul(a, b)),
            3 => (format!("{a} *% {b}"), Fits::Mul(a, b)),
            4 => (format!("{a} - {b}"), Fits::Always),
            5 => (format!("{a} -% {b}"), Fits::Always),
            6 => (format!("{a} / ({b} | 1u{w})"), Fits::Always),
            7 => (format!("{a} % ({b} | 1u{w})"), Fits::Always),
            8 => (format!("{a} & {b}"), Fits::Always),
            9 => (format!("{a} | {b}"), Fits::Always),
            10 => (format!("{a} ^ {b}"), Fits::Always),
            11 => {
                let k = self.rng.below(u64::from(w)) as u32;
                (format!("{a} << {k}u64"), Fits::Shl(a, k))
            }
            12 => {
                let k = self.rng.below(u64::from(w)) as u32;
                (format!("{a} >> {k}u64"), Fits::Always)
            }
            13 => {
                // A local: a constant amount must be below the width.
                let k = self.rng.pick(&self.scope).0.clone();
                let op = if self.rng.below(2) == 0 { "<<" } else { ">>" };
                (format!("{a} {op} {k}"), Fits::Always)
            }
            _ => {
                let from = *self.rng.pick(&WIDTHS);
                let x = self.atom(from);
                (format!("{x} as u{w}"), Fits::Cast(x, from))
            }
        };
        let wrapped = match &fits {
            Fits::Cast(x, from) if *from > w => {
                let mask = "f".repeat(w as usize / 4);
                format!("({x} & 0x{mask}u{from}) as u{w}")
            }
            _ => [" + ", " - ", " * "].iter().fold(expr.clone(), |e, op| {
                e.replace(op, &format!("{}% ", op.trim_end()))
            }),
        };
        let line = format!("let {name}: u{w} = {expr};");
        let wrapped = format!("let {name}: u{w} = {wrapped};");
        self.line(&line);
        // Replaced by the checks once the bounds are known.
        self.line(&format!("//@{name}"));
        self.scope.push((name.clone(), w));
        self.temps.push(Temp {
            name,
            width: w,
            fits,
            line,
            wrapped,
        });
    }

    fn stmts(&mut self, n: u64, depth: u32) {
        for _ in 0..n {
            match self.rng.below(12) {
                0 if depth < 2 => {
                    let i = format!("i{}", self.loops);
                    self.loops += 1;
                    let end = self.rng.below(6) + 1;
                    self.line(&format!("for {i} in 0..{end}u64 {{"));
                    let mark = self.scope.len();
                    self.scope.push((i, 64));
                    self.stmts(4, depth + 1);
                    self.scope.truncate(mark);
                    self.line("}");
                }
                1 if depth < 2 => {
                    let w = *self.rng.pick(&WIDTHS);
                    let (a, b) = (self.atom(w), self.atom(w));
                    self.line(&format!("if {a} < {b} {{"));
                    let mark = self.scope.len();
                    self.stmts(3, depth + 1);
                    self.scope.truncate(mark);
                    self.line("} else {");
                    self.stmts(3, depth + 1);
                    self.scope.truncate(mark);
                    self.line("}");
                }
                2 | 3 => {
                    let (v, w) = self.rng.pick(&self.mutables).clone();
                    let value = self.atom(w);
                    self.line(&format!("{v} = {value};"));
                }
                _ => self.op(),
            }
        }
    }

    fn program(seed: u64) -> (String, Gen) {
        let mut g = Gen {
            rng: Rng(seed),
            src: String::new(),
            temps: Vec::new(),
            scope: Vec::new(),
            mutables: Vec::new(),
            loops: 0,
        };
        g.line("const K: u64 = 37u64;");
        let params: Vec<(String, u32)> = (0..4)
            .map(|i| (format!("p{i}"), *g.rng.pick(&WIDTHS)))
            .collect();
        let sig: Vec<String> = params.iter().map(|(p, w)| format!("{p}: u{w}")).collect();
        g.line(&format!("fn f({}) -> u64 {{", sig.join(", ")));
        g.scope.extend(params.iter().cloned());
        for i in 0..4 {
            let w = *g.rng.pick(&WIDTHS);
            let init = g.atom(w);
            g.line(&format!("let mut v{i}: u{w} = {init};"));
            g.mutables.push((format!("v{i}"), w));
        }
        g.scope.extend(g.mutables.clone());
        g.stmts(30, 0);
        g.line("return 0u64;\n}");
        for t in 0..4 {
            let args: Vec<String> = params.iter().map(|(_, w)| g.literal(*w)).collect();
            g.line(&format!("test \"r{t}\" {{ f({}); }}", args.join(", ")));
        }
        (std::mem::take(&mut g.src), g)
    }
}

/// The assertions that check `t` against its bound.
fn checks(t: &Temp, bound: Bound) -> String {
    let (n, w) = (&t.name, t.width);
    let mut out = String::new();
    if bound.bits < w {
        out += &format!("assert(({n} >> {}u64) == 0u{w});", bound.bits);
    }
    if bound.fits {
        out += &match &t.fits {
            Fits::Add(a) => format!("assert({n} >= {a});"),
            Fits::Mul(a, b) => format!("assert({a} == 0u{w} || {n} / {a} == {b});"),
            Fits::Shl(a, k) => format!("assert(({n} >> {k}u64) == {a});"),
            Fits::Cast(x, from) => format!("assert(({n} as u{from}) == {x});"),
            Fits::Always => String::new(),
        };
    }
    out
}

/// Checked arithmetic traps where the bounds do not prove an operation, so the property runs on
/// the same program with wrapping semantics: the bounds hold for every value it computes, and an
/// operation they prove never wraps (so its elided check could never have fired).
#[test]
fn bounds_are_sound_on_random_programs() {
    let (mut tight, mut proven) = (0, 0);
    for seed in 0..300 {
        let (src, g) = Gen::program(seed);
        let program = compile_ok(&src);
        let mut checked = src.clone();
        for t in &g.temps {
            let bound = bound_in(&program, &t.name);
            assert!(bound.bits <= t.width, "seed {seed}: `{}` {bound:?}", t.name);
            tight += usize::from(bound.bits < t.width);
            proven += usize::from(bound.fits && !matches!(t.fits, Fits::Always));
            checked = checked.replace(
                &format!("{}\n//@{}\n", t.line, t.name),
                &format!("{}\n{}\n", t.wrapped, checks(t, bound)),
            );
        }
        let program = compile_ok(&checked);
        for t in run_tests(&program, &InterpOptions::default()) {
            assert!(
                matches!(t.outcome, Outcome::Ok { .. }),
                "seed {seed}, test {}: {:?}\n{checked}",
                t.name,
                t.outcome
            );
        }
    }
    // The property is only as strong as the bounds it checks.
    assert!(
        tight > 1000 && proven > 500,
        "tight {tight}, proven {proven}"
    );
}

#[test]
fn proven_wrapping_operators_warn() {
    let src = "fn f(a: u64) -> u64 { let x = a & 255u64; return (x +% 1u64) *% (x -% 1u64) +% a; }";
    let warnings = compile_ok(src).warnings;
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let w = &warnings[0];
    assert_eq!(w.code, Some("L0428"));
    assert_eq!(&src[w.span.start..w.span.end], "x +% 1u64");
}
