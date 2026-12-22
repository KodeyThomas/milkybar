#[path = "common/agree.rs"]
mod agree;
mod common;

use std::fmt::Write;

use agree::agree;
use common::compile_ok;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::wide::Wide;
use milkybar_lang::{TrapKind, codes, compile, preview};
use milkybar_lower::{Lowered, lower_program};
use milkybar_vm::Profile;

const ITEMS: &str = "
struct S { a: UInt<512>, n: u8, b: Int<768> }
fn same<const B: usize>(x: UInt<B>) -> UInt<B> { return x; }
fn mix<const B: usize>(x: UInt<B>, y: UInt<B>) -> UInt<B> {
    let mut z: UInt<B> = 1;
    for i in 0..3 { z = (z *% x) +% (y >> i); }
    return z;
}
fn high<const B: usize>(x: UInt<B>, y: UInt<B>) -> UInt<B> {
    return (((x as UInt<2 * B>) * (y as UInt<2 * B>)) >> B) as UInt<B>;
}
fn doubled<const B: usize>(x: Int<B>) -> Int<B> { return x + x; }
fn swapped(s: S) -> S { return S { a: s.a ^ (s.n as UInt<512>), n: ~s.n, b: s.b -% 1 }; }
";

#[derive(Clone, Copy, PartialEq, Eq)]
struct Int {
    signed: bool,
    bits: u64,
}

const INTS: [Int; 11] = [
    unsigned(8),
    unsigned(64),
    unsigned(256),
    unsigned(512),
    unsigned(512),
    unsigned(768),
    unsigned(1024),
    signed(8),
    signed(256),
    signed(512),
    signed(768),
];

const fn unsigned(bits: u64) -> Int {
    Int {
        signed: false,
        bits,
    }
}

const fn signed(bits: u64) -> Int {
    Int { signed: true, bits }
}

impl Int {
    fn name(self) -> String {
        let Self { signed, bits } = self;
        match (signed, bits > 256) {
            (false, false) => format!("u{bits}"),
            (true, false) => format!("i{bits}"),
            (false, true) => format!("UInt<{bits}>"),
            (true, true) => format!("Int<{bits}>"),
        }
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }

    /// A value in the range of `int`, mostly small or next to a power of two.
    fn value(&mut self, int: Int) -> Integer {
        let magnitude_bits = int.bits - u64::from(int.signed);
        let one = Integer::from(1);
        let magnitude = match self.below(8) {
            0..=3 => Integer::from(self.below(100)),
            4 => &Integer::power_of_two(magnitude_bits) - &one,
            5 => Integer::power_of_two(self.below(magnitude_bits)),
            6 => &Integer::power_of_two(self.below(magnitude_bits)) - &one,
            _ => {
                let limbs: Vec<_> = (0..magnitude_bits / 64).map(|_| self.next()).collect();
                Integer::from_limbs(&limbs, false)
            }
        };
        if int.signed && self.one_in(2) {
            if self.one_in(6) {
                return -Integer::power_of_two(magnitude_bits);
            }
            return -magnitude;
        }
        if magnitude.bit_len() > magnitude_bits {
            return one;
        }
        magnitude
    }
}

struct Source {
    random: Random,
    locals: Vec<(String, Int, bool)>,
    in_scope: Vec<String>,
    declared: usize,
    is_constant: bool,
}

impl Source {
    fn new(seed: u64, is_constant: bool) -> Self {
        Self {
            random: Random(seed),
            locals: Vec::new(),
            in_scope: Vec::new(),
            declared: 0,
            is_constant,
        }
    }

    fn int(&mut self) -> Int {
        INTS[self.random.below(INTS.len() as u64) as usize]
    }

    fn local(&mut self, int: Int, assigned: bool) -> Option<String> {
        let names: Vec<_> = (self.locals.iter())
            .filter(|(_, ty, mutable)| *ty == int && (*mutable || !assigned))
            .collect();
        if names.is_empty() {
            return None;
        }
        Some(
            names[self.random.below(names.len() as u64) as usize]
                .0
                .clone(),
        )
    }

    fn leaf(&mut self, int: Int) -> String {
        if self.random.one_in(4)
            && let Some(name) = self.element(int)
        {
            return name;
        }
        if let Some(name) = self.local(int, false).filter(|_| !self.random.one_in(5)) {
            return name;
        }
        let small = self.random.below(100);
        format!("({small}u8 as {})", int.name())
    }

    fn element(&mut self, int: Int) -> Option<String> {
        if self.is_constant {
            return None;
        }
        let i = self.index(3);
        Some(match (int.signed, int.bits) {
            (false, 512) if self.random.one_in(2) => "s.a".into(),
            (false, 512) => format!("xs[{i}]"),
            (true, 768) if self.random.one_in(2) => "swapped(s).b".into(),
            (true, 768) => format!("ss[{i}].b"),
            (false, 8) if self.random.one_in(2) => format!("ss[{i}].n"),
            (false, 8) => format!("text[{i}]"),
            _ => return None,
        })
    }

    fn index(&mut self, len: u64) -> String {
        let int = [unsigned(8), unsigned(64), unsigned(512), unsigned(768)]
            [self.random.below(4) as usize];
        if self.random.one_in(50) {
            return format!("({} | 0)", self.expr(int, 0));
        }
        if self.random.one_in(3) {
            return format!("({} % {len})", self.expr(int, 1));
        }
        self.random.below(len).to_string()
    }

    fn literal(&mut self, int: Int) -> String {
        let value = self.random.value(int);
        if int.bits > 256 {
            format!("({value})")
        } else {
            format!("({value}{})", int.name())
        }
    }

    fn expr(&mut self, int: Int, depth: u32) -> String {
        if depth == 0 {
            return self.leaf(int);
        }
        let name = int.name();
        let a = self.expr(int, depth - 1);
        match self.random.below(if self.is_constant { 14 } else { 21 }) {
            0..=2 => {
                let op = self.random.pick(&["+", "+", "*", "/", "%", "-"]);
                let b = self.expr(int, depth - 1);
                format!("({a} {op} {b})")
            }
            3 | 4 => {
                let op = self.random.pick(&["+%", "-%", "*%", "/", "%"]);
                let b = self.expr(int, depth - 1);
                format!("({a} {op} {b})")
            }
            5 | 6 => {
                let op = self.random.pick(&["+", "*", "+%", "/", "%"]);
                format!("({a} {op} {})", self.literal(int))
            }
            7..=9 => {
                let from = self.int();
                format!("({} as {name})", self.expr(from, depth - 1))
            }
            10 if int.signed => format!("(-{a})"),
            10 => format!("(~{a})"),
            11..=13 if !int.signed => {
                let op = self.random.pick(&["<<", ">>", ">>", "&", "|", "^"]);
                let b = if op.len() == 2 {
                    self.random.below(int.bits).to_string()
                } else {
                    self.expr(int, depth - 1)
                };
                format!("({a} {op} {b})")
            }
            14 | 15 if !int.signed => {
                let by = self.int();
                let (by, op) = (unsigned(by.bits), self.random.pick(&["<<", ">>"]));
                format!(
                    "({a} {op} ({} % 1100))",
                    self.expr(unsigned(by.bits.max(64)), 0)
                )
            }
            16 if !int.signed => {
                let c = self.condition(depth - 1);
                let b = self.expr(int, depth - 1);
                format!("select({c}, {a}, {b})")
            }
            17 if !int.signed => {
                let f = self.random.pick(&["add", "sub", "mul"]);
                let b = self.expr(int, depth - 1);
                if self.random.one_in(2) {
                    format!("saturating_{f}({a}, {b})")
                } else {
                    format!("checked_{f}({a}, {b}).v")
                }
            }
            18 if !int.signed => format!("same::<{}>({a})", int.bits),
            18 => format!("doubled::<{}>({a})", int.bits),
            19 if !int.signed => {
                let f = self.random.pick(&["mix", "high"]);
                let b = self.expr(int, depth - 1);
                format!("{f}::<{}>({a}, {b})", int.bits)
            }
            _ => a,
        }
    }

    fn condition(&mut self, depth: u32) -> String {
        if depth > 0 && self.random.one_in(2) {
            let (a, b) = (self.condition(depth - 1), self.condition(depth - 1));
            return match self.random.below(5) {
                0 | 1 => format!("({a} && {b})"),
                2 | 3 => format!("({a} || {b})"),
                _ => format!("(!{a})"),
            };
        }
        let int = self.int();
        let op = self.random.pick(&["<", "<=", ">", ">=", "==", "!="]);
        let a = self.expr(int, depth);
        let b = if self.random.one_in(3) {
            self.literal(int)
        } else {
            self.expr(int, depth)
        };
        format!("({a} {op} {b})")
    }

    /// Declares a local, which often has the name of an earlier one of another type.
    fn declare(&mut self, out: &mut String, int: Int, value: &str) -> String {
        let shadowed = (self.locals.iter())
            .map(|(name, ..)| name)
            .find(|name| name.starts_with('v') && !self.in_scope.contains(name));
        let name = if let Some(name) = shadowed.cloned().filter(|_| self.random.one_in(2)) {
            name
        } else {
            self.declared += 1;
            format!("v{}", self.declared)
        };
        self.in_scope.push(name.clone());
        let mutable = self.random.one_in(2);
        let keyword = if mutable { "let mut" } else { "let" };
        let _ = write!(out, "{keyword} {name}: {} = {value}; ", int.name());
        self.locals.retain(|(other, ..)| *other != name);
        self.locals.push((name.clone(), int, mutable));
        name
    }

    fn fold(&mut self, out: &mut String, int: Int, name: &str) {
        let (ty, bits) = (int.name(), int.bits);
        let low = if bits > 512 {
            format!("% ((1u8 as {ty}) << 511)")
        } else {
            String::new()
        };
        let _ = if int.signed {
            let limit = if bits > 512 {
                format!("% {}", Integer::power_of_two(511))
            } else {
                String::new()
            };
            write!(
                out,
                "if {name} < 0 {{ acc = (acc *% 7) +% ((-(({name} + 1) {limit})) as UInt<512>); }}
                 else {{ acc = (acc *% 5) +% (({name} {limit}) as UInt<512>); }}\n"
            )
        } else {
            writeln!(out, "acc = (acc *% 3) +% (({name} {low}) as UInt<512>);")
        };
    }

    fn body(&mut self, out: &mut String, len: usize, depth: u32) {
        let outer = (self.locals.clone(), std::mem::take(&mut self.in_scope));
        for _ in 0..len {
            self.stmt(out, depth);
        }
        (self.locals, self.in_scope) = outer;
    }

    fn stmt(&mut self, out: &mut String, depth: u32) {
        let int = self.int();
        match self.random.below(if depth == 0 { 9 } else { 13 }) {
            0..=2 => {
                let value = self.expr(int, 2);
                let name = self.declare(out, int, &value);
                self.fold(out, int, &name);
            }
            3 | 4 => {
                if let Some(name) = self.local(int, true) {
                    let value = self.expr(int, 2);
                    let _ = writeln!(out, "{name} = {value};");
                    self.fold(out, int, &name);
                }
            }
            5 => {
                let value = self.expr(unsigned(512), 2);
                let _ = writeln!(out, "xs[{}] = {value};", self.index(3));
            }
            6 => {
                let value = self.expr(signed(768), 1);
                let _ = writeln!(out, "ss[{}].b = {value};", self.index(3));
            }
            7 => {
                let line = ["s = swapped(ss[I]);", "ss[I] = s;", "s.a = xs[I];"]
                    [self.random.below(3) as usize];
                let _ = writeln!(out, "{}", line.replace('I', &self.index(3)));
            }
            8 => {
                let (lo, hi) = (self.index(2), self.index(4));
                let _ = writeln!(out, "acc = acc +% (len(text[{lo}..{hi}]) as UInt<512>);");
            }
            9 | 10 => {
                let _ = writeln!(out, "if {} {{", self.condition(2));
                self.body(out, 2, depth - 1);
                let _ = writeln!(out, "}} else {{");
                self.body(out, 1, depth - 1);
                let _ = writeln!(out, "}}");
            }
            _ => {
                let start = self.expr(int, 0);
                let from = format!("n{}", self.declared);
                self.declared += 1;
                let var = format!("v{}", self.declared);
                self.declared += 1;
                let outer = self.locals.clone();
                self.locals.retain(|(other, ..)| *other != var);
                self.locals.push((var.clone(), int, false));
                let _ = writeln!(
                    out,
                    "let {from} = {start}; for {var} in {from}..({from} + {}) {{",
                    self.random.below(4)
                );
                self.body(out, 2, depth - 1);
                self.locals = outer;
                let _ = writeln!(out, "}}");
            }
        }
    }

    fn program(&mut self) -> String {
        let mut out = String::from(ITEMS);
        for k in 0..4 {
            let int = self.int();
            let value = self.random.value(int);
            let _ = writeln!(out, "const C{k}: {} = {value};", int.name());
            self.locals.push((format!("C{k}"), int, false));
        }
        out.push_str(
            "fn f(p: UInt<512>, q: Int<768>, r: u64) -> UInt<512> {
             let mut acc: UInt<512> = 0;
             let mut s = S { a: p, n: 200, b: q };
             let mut xs = [p, 1, p >> 256];
             let mut ss = [s, swapped(s), s];
             let text: bytes = b\"wide\";\n",
        );
        for (name, int) in [
            ("p", unsigned(512)),
            ("q", signed(768)),
            ("r", unsigned(64)),
        ] {
            self.locals.push((name.into(), int, false));
        }
        for _ in 0..6 {
            let int = self.int();
            let value = self.literal(int);
            self.declare(&mut out, int, &value);
        }
        for _ in 0..6 {
            self.stmt(&mut out, 2);
        }
        out.push_str("return acc; }\n");
        out
    }
}

#[test]
fn random_programs_with_wide_integers_agree_with_the_interpreter() {
    let profile = Profile::default_profile();
    let mut ends = [0; 4];
    for seed in 0..80 {
        let mut source = Source::new(seed, false);
        let text = source.program();
        let result = std::panic::catch_unwind(|| {
            let (program, lowered) = lowered(&text);
            let mut random = Random(!seed);
            (0..3)
                .map(|_| {
                    let args = [
                        Value::Wide(Wide {
                            value: random.value(unsigned(512)),
                            words: 2,
                        }),
                        Value::Wide(Wide {
                            value: random.value(signed(768)),
                            words: 3,
                        }),
                        Value::Int(random.value(unsigned(64)).to_u256().unwrap()),
                    ];
                    agree(&program, &lowered, &args, &profile)
                })
                .collect::<Vec<_>>()
        });
        for end in result.unwrap_or_else(|_| panic!("seed {seed}:\n{text}")) {
            let class = match end {
                Ok(_) => 0,
                Err((TrapKind::ArithmeticOverflow, _)) => 1,
                Err((TrapKind::DivisionByZero, _)) => 2,
                Err(_) => 3,
            };
            ends[class] += 1;
        }
    }
    assert!(ends.iter().all(|&n| n >= 5), "{ends:?}");
}

#[test]
fn a_constant_has_the_value_of_the_same_expression_at_run_time() {
    let profile = Profile::default_profile();
    let (mut folded, mut refused) = (0, 0);
    for seed in 0..300 {
        let mut source = Source::new(seed, true);
        let mut items = String::new();
        for k in 0..5 {
            let int = source.int();
            let value = source.random.value(int);
            let _ = writeln!(items, "const C{k}: {} = {value};", int.name());
            source.locals.push((format!("C{k}"), int, false));
        }
        let int = source.int();
        let (ty, e) = (int.name(), source.expr(int, 3));
        let run = format!("{items}fn f() -> {ty} {{ return {e}; }}");
        let (program, lowered) = lowered(&run);
        let at_run_time = agree(&program, &lowered, &[], &profile);
        let constant = format!("{items}const X: {ty} = {e}; fn f() -> {ty} {{ return X; }}");
        match compile(&constant) {
            Ok(program) => {
                let lowered = lower_program(&program, "f", &profile).unwrap();
                let value = agree(&program, &lowered, &[], &profile);
                assert_eq!(value, at_run_time, "seed {seed}: {constant}");
                folded += 1;
            }
            Err(errors) => {
                let expected = match at_run_time {
                    Err((TrapKind::ArithmeticOverflow, _)) => {
                        [codes::CONST_OVERFLOW, codes::CONST_CAST_OVERFLOW]
                    }
                    Err((TrapKind::DivisionByZero, _)) => [codes::NOT_CONSTANT; 2],
                    other => panic!("seed {seed}: {constant}\n{errors:?}\n{other:?}"),
                };
                assert!(
                    expected.contains(&errors[0].code),
                    "seed {seed}: {errors:?}"
                );
                refused += 1;
            }
        }
    }
    assert!(folded > 30 && refused > 30, "{folded} {refused}");
}

/// Lowers `f` of a source that both frontends must give the same bytecode.
fn lowered(source: &str) -> (Program, Lowered) {
    let profile = Profile::default_profile();
    let program = compile_ok(source);
    let lowered = lower_program(&program, "f", &profile).unwrap();
    let file = |path: &str| (path == "m.mb").then(|| source.to_string());
    let unified = preview::check("m.mb", file).checked.unwrap().program;
    let unified = lower_program(&unified, "f", &profile).unwrap();
    assert_eq!(unified.bytes, lowered.bytes);
    (program, lowered)
}

/// An expression of type `UInt<512>` that the analysis gives about `bits` bits, and that has as
/// many if all bits of `p` are set.
fn as_wide_as(random: &mut Random, bits: u64, depth: u32) -> String {
    if depth == 0 || !(3..=510).contains(&bits) {
        return format!("(p >> {})", 512 - bits);
    }
    let form = random.below(11);
    let mut part = |bits| as_wide_as(random, bits, depth - 1);
    let whole = part(bits);
    let by = 1 + bits / 3;
    match form {
        0 => format!("({} + {})", part(bits - 1), part(bits - 1)),
        1 | 2 => format!("({} * {})", part(by), part(bits - by)),
        3 => format!("(p % {whole})"),
        4 => format!("({whole} & p)"),
        5 => format!("({} | {whole})", part(by)),
        6 => format!("({} << {by})", part(bits - by)),
        7 => format!("({} >> 1)", part(bits + 1)),
        8 => format!("(({whole} as Int<768>) as UInt<512>)"),
        9 => format!("({whole} / (p >> 511))"),
        _ => format!("(({whole} ^ p) ^ p)"),
    }
}

#[test]
fn a_check_is_left_out_only_if_the_widest_operands_pass_it() {
    let profile = Profile::default_profile();
    let mut random = Random(11);
    let mut source = String::new();
    let mut functions = 0;
    let mut declare = |ty: &str, body: &str| {
        let _ = writeln!(source, "fn f{functions}(p: UInt<512>) -> {ty} {{ {body} }}");
        functions += 1;
    };
    for _ in 0..12 {
        for bits in [511, 512, 513] {
            let left = 2 + random.below(508);
            let (a, b) = (
                as_wide_as(&mut random, left, 3),
                as_wide_as(&mut random, bits - left, 3),
            );
            declare("UInt<512>", &format!("return {a} * {b};"));
        }
        let (a, b) = (
            as_wide_as(&mut random, 511, 2),
            as_wide_as(&mut random, 511, 2),
        );
        declare("UInt<512>", &format!("return {a} + {b};"));
        declare("UInt<512>", &format!("return ({a} + {b}) + {b};"));
        for (ty, room) in [
            ("u8", 8),
            ("i8", 7),
            ("u64", 64),
            ("u256", 256),
            ("i256", 255),
            ("Int<512>", 511),
        ] {
            for bits in [room, room + 1] {
                let e = as_wide_as(&mut random, bits, 3);
                declare(ty, &format!("return {e} as {ty};"));
            }
        }
    }
    for (ty, body) in [
        (
            "UInt<512>",
            "let mut x: UInt<512> = 1; for i in 0..511 { x = x * 2; } return x;",
        ),
        (
            "UInt<512>",
            "let mut x: UInt<512> = 1; for i in 0..512 { x = x * 2; } return x;",
        ),
        (
            "UInt<512>",
            "let mut x: UInt<512> = 1; for i in 0..10 { x = x * x + x; } return x;",
        ),
        (
            "UInt<512>",
            "let mut x = p >> 500; let mut y = x; for i in 0..42 { let t = x; x = y; y = t * 4096; } return x;",
        ),
        (
            "u8",
            "let mut x: UInt<512> = 1; for i in 0..9 { let y = x as u8; x = x + x; } return 0;",
        ),
        (
            "u8",
            "let x: UInt<512> = 7; { let x: UInt<1024> = 1 << 600; let y = x as u8; } return x as u8;",
        ),
        (
            "UInt<512>",
            "let a: Int<512> = -2; for i in a..1 { let y = i as UInt<512>; } return 0;",
        ),
        (
            "UInt<512>",
            "let mut x: Int<512> = 1; for i in 0..3 { let y = x as UInt<512>; x = x - 1; } return 0;",
        ),
        (
            "i8",
            "let mut x: Int<512> = 1; for i in 0..8 { let y = x as i8; x = x + x; } return 0;",
        ),
        (
            "u8",
            "for i in p >> 504..p { if i > 300 { return i as u8; } } return 0;",
        ),
        (
            "u8",
            "let mut a = [p >> 505, 1]; a[0] = a[0] + 128; return a[0] as u8;",
        ),
        (
            "u8",
            "let mut n = 1u8; for i in 0..3 { let x = (n as UInt<512>) << 3; n = x as u8; } return n;",
        ),
    ] {
        declare(ty, body);
    }
    let program = compile_ok(&source);
    let arg = |value| Value::Wide(Wide { value, words: 2 });
    let ones = &Integer::power_of_two(512) - &Integer::from(1);
    let mut checks = [0, 0];
    for k in 0..functions {
        let lowered = lower_program(&program, &format!("f{k}"), &profile).unwrap();
        let end = agree(&program, &lowered, &[arg(ones.clone())], &profile);
        checks[usize::from(end.is_ok())] += 1;
    }
    assert!(checks.iter().all(|&n| n >= 20), "{checks:?}");
}
