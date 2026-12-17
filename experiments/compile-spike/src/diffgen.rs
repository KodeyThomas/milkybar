//! Differential testing harness: generate random well-typed toy-language
//! programs, compile/execute them on S1, S2, S2b (pure bytecode) and S3, and
//! assert bit-identical results (or that all tiers trap).

use crate::lang::{Trap, Val};
use crate::s2_vm;
use crate::s2b_compiler::compile_s2b;
use crate::s2b_vm;
use crate::s3_transpile;
use crate::s1_interp;
use crate::{load_program, lang::ast::TProgram};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(if seed == 0 { 0x9e3779b97f4a7c15 } else { seed })
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone)]
struct Var {
    name: String,
    ty: String,
}

#[derive(Clone)]
struct HelperSig {
    name: String,
    ty: String,
    nparams: usize,
}

struct Gen {
    rng: Rng,
    vars: Vec<Var>,
    bools: Vec<String>,
    arrays: Vec<(String, String, usize)>, // name, elem type, len
    helpers: Vec<HelperSig>,
    loop_vars: Vec<String>,
    counter: usize,
    has_array_helper: bool,
}

fn numeric() -> &'static [&'static str] {
    &["u8", "u32", "u64", "u256"]
}

impl Gen {
    fn fresh(&mut self, prefix: &str) -> String {
        let n = self.counter;
        self.counter += 1;
        format!("{prefix}{n}")
    }

    fn lit_for(&mut self, ty: &str) -> String {
        let v = match ty {
            "u8" => format!("{}", self.rng.below(256)),
            "u32" => format!("{}", self.rng.next() as u32),
            "u64" => format!("{}", self.rng.next()),
            "u256" => {
                let a = self.rng.next();
                let b = self.rng.next();
                let c = self.rng.next();
                let d = self.rng.next();
                format!("0x{d:016x}{c:016x}{b:016x}{a:016x}")
            }
            _ => unreachable!(),
        };
        format!("({v} as {ty})")
    }

    fn vars_of(&self, ty: &str) -> Vec<String> {
        let mut out: Vec<String> = self.vars.iter().filter(|v| v.ty == ty).map(|v| v.name.clone()).collect();
        for lv in &self.loop_vars {
            out.push(format!("({lv} as {ty})"));
        }
        out
    }

    fn all_numeric_vars(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self.vars.iter().map(|v| (v.name.clone(), v.ty.clone())).collect();
        for lv in &self.loop_vars {
            out.push((lv.clone(), "u64".into()));
        }
        out
    }

    fn expr_num(&mut self, ty: &str, depth: u32) -> String {
        let leaf_chance = if depth == 0 { 100 } else { 35 };
        if self.rng.below(100) < leaf_chance {
            let cands = self.vars_of(ty);
            let other = self.all_numeric_vars().into_iter().filter(|(_, t)| t != ty).collect::<Vec<_>>();
            let choose = self.rng.below(100);
            if choose < 45 && !cands.is_empty() {
                cands[self.rng.below(cands.len() as u64) as usize].clone()
            } else if choose < 75 || other.is_empty() {
                self.lit_for(ty)
            } else {
                let (name, _) = other[self.rng.below(other.len() as u64) as usize].clone();
                format!("({name} as {ty})")
            }
        } else {
            let choice = self.rng.below(100);
            let a = self.expr_num(ty, depth - 1);
            if choice < 45 {
                let ops = ["+", "-", "*", "&", "|", "^"];
                let op = ops[self.rng.below(ops.len() as u64) as usize];
                let b = self.expr_num(ty, depth - 1);
                format!("(({a}) {op} ({b}))")
            } else if choice < 55 && ty != "u256" {
                let op = if self.rng.below(2) == 0 { "/" } else { "%" };
                let lit = match ty {
                    "u8" => 1 + self.rng.below(255),
                    "u32" => 1 + (self.rng.next() % (u32::MAX as u64)),
                    _ => 1 + self.rng.next().max(1),
                };
                format!("(({a}) {op} ({lit} as {ty}))")
            } else if choice < 72 {
                let op = if self.rng.below(2) == 0 { "<<" } else { ">>" };
                let b = self.expr_num(ty, depth - 1);
                format!("(({a}) {op} ({b}))")
            } else if choice < 84 {
                let f = if self.rng.below(2) == 0 { "rotl" } else { "rotr" };
                let b = self.expr_num(ty, depth - 1);
                format!("{f}(({a}), ({b}))")
            } else if choice < 90 {
                format!("(~({a}))")
            } else if choice < 96 {
                let oty = numeric()[self.rng.below(4) as usize];
                let x = self.expr_num(oty, depth - 1);
                format!("(({x}) as {ty})")
            } else {
                let hs: Vec<HelperSig> = self.helpers.iter().filter(|h| h.ty == ty).cloned().collect();
                if let Some(h) = hs.get(self.rng.below(hs.len().max(1) as u64) as usize) {
                    match h.nparams {
                        1 => format!("{}({a})", h.name),
                        _ => {
                            let b = self.expr_num(ty, depth - 1);
                            format!("{}({a}, {b})", h.name)
                        }
                    }
                } else {
                    let b = self.expr_num(ty, depth - 1);
                    format!("(({a}) + ({b}))")
                }
            }
        }
    }

    fn expr_bool(&mut self, depth: u32) -> String {
        if depth == 0 || self.rng.below(100) < 40 {
            let kind = self.rng.below(100);
            if kind < 70 {
                let ty = numeric()[self.rng.below(4) as usize];
                let op = ["<", "<=", ">", ">=", "==", "!="][self.rng.below(6) as usize];
                let a = self.expr_num(ty, 1);
                let b = self.expr_num(ty, 1);
                format!("(({a}) {op} ({b}))")
            } else if kind < 88 && !self.bools.is_empty() {
                let b = self.bools[self.rng.below(self.bools.len() as u64) as usize].clone();
                if self.rng.below(2) == 0 {
                    b
                } else {
                    format!("(!{b})")
                }
            } else if self.rng.below(2) == 0 {
                "true".into()
            } else {
                "false".into()
            }
        } else {
            let kind = self.rng.below(3);
            match kind {
                0 => {
                    let ty = numeric()[self.rng.below(4) as usize];
                    let op = ["<", "<=", ">", ">=", "==", "!="][self.rng.below(6) as usize];
                    let a = self.expr_num(ty, depth - 1);
                    let b = self.expr_num(ty, depth - 1);
                    format!("(({a}) {op} ({b}))")
                }
                1 => {
                    let a = self.expr_bool(depth - 1);
                    let b = self.expr_bool(depth - 1);
                    format!("(({a}) && ({b}))")
                }
                _ => {
                    let a = self.expr_bool(depth - 1);
                    let b = self.expr_bool(depth - 1);
                    format!("(({a}) || ({b}))")
                }
            }
        }
    }

    fn gen_mutation(&mut self, depth: u32, indent: usize) -> String {
        let pad = "    ".repeat(indent);
        let choice = self.rng.below(100);
        if choice < 45 && !self.vars.is_empty() {
            let idx = self.rng.below(self.vars.len() as u64) as usize;
            let v = self.vars[idx].clone();
            let e = self.expr_num(&v.ty, 2);
            format!("{pad}{} = {e};\n", v.name)
        } else if choice < 58 && !self.bools.is_empty() {
            let b = self.bools[self.rng.below(self.bools.len() as u64) as usize].clone();
            let e = self.expr_bool(2);
            format!("{pad}{b} = {e};\n")
        } else if choice < 85 && !self.arrays.is_empty() {
            let ai = self.rng.below(self.arrays.len() as u64) as usize;
            let (name, et, len) = self.arrays[ai].clone();
            let idx = self.safe_index(len);
            let val = self.expr_num(&et, 2);
            format!("{pad}{name}[{idx}] = {val};\n")
        } else if choice < 92 && self.has_array_helper {
            if let Some((name, et, len)) = self.arrays.iter().find(|(_, et, len)| et == "u32" && *len == 8).cloned() {
                let _ = (et, len);
                format!("{pad}{name} = ha({name});\n")
            } else {
                String::new()
            }
        } else if depth > 0 && choice < 96 {
            let cond = self.expr_bool(1);
            let k = 1 + self.rng.below(2);
            let mut s = format!("{pad}if {cond} {{\n");
            for _ in 0..k {
                s.push_str(&self.gen_mutation(depth - 1, indent + 1));
            }
            s.push_str(&format!("{pad}}}\n"));
            s
        } else {
            let cond = self.expr_bool(1);
            let e = self.expr_num("u64", 1);
            let name = self.fresh("tmp");
            format!("{pad}let {name}: u64 = {e};\n{pad}if {cond} {{ {name} = {name} + 1; }}\n")
        }
    }

    fn safe_index(&mut self, len: usize) -> String {
        let base = if let Some(v) = self.vars.iter().find(|v| v.ty == "u64") {
            v.name.clone()
        } else if let Some(lv) = self.loop_vars.last() {
            lv.clone()
        } else {
            "seed".into()
        };
        let add = self.rng.next();
        format!("(({base} + ({add} as u64)) % ({len} as u64))")
    }

    fn gen_top_stmt(&mut self, depth: u32, indent: usize) -> String {
        let pad = "    ".repeat(indent);
        let choice = self.rng.below(100);
        if choice < 20 {
            // new numeric variable
            let ty = numeric()[self.rng.below(4) as usize].to_string();
            let name = self.fresh("v");
            let e = self.expr_num(&ty, 2);
            self.vars.push(Var { name: name.clone(), ty: ty.clone() });
            format!("{pad}let {name}: {ty} = {e};\n")
        } else if choice < 28 {
            let name = self.fresh("b");
            let e = self.expr_bool(2);
            self.bools.push(name.clone());
            format!("{pad}let {name}: bool = {e};\n")
        } else if choice < 36 && depth > 0 {
            let cond = self.expr_bool(2);
            let k = 1 + self.rng.below(2);
            let mut s = format!("{pad}if {cond} {{\n");
            for _ in 0..k {
                s.push_str(&self.gen_mutation(depth - 1, indent + 1));
            }
            if self.rng.below(2) == 0 {
                s.push_str(&format!("{pad}}} else {{\n"));
                for _ in 0..(1 + self.rng.below(2)) {
                    s.push_str(&self.gen_mutation(depth - 1, indent + 1));
                }
            }
            s.push_str(&format!("{pad}}}\n"));
            s
        } else if choice < 48 && depth > 0 {
            let k = 1 + self.rng.below(4);
            let iv = self.fresh("i");
            self.loop_vars.push(iv.clone());
            let mut s = format!("{pad}for {iv} in 0..{k} {{\n");
            for _ in 0..(1 + self.rng.below(2)) {
                s.push_str(&self.gen_mutation(depth - 1, indent + 1));
            }
            s.push_str(&format!("{pad}}}\n"));
            self.loop_vars.pop();
            s
        } else if choice < 56 && depth > 0 {
            let k = 1 + self.rng.below(3);
            let wv = self.fresh("w");
            let mut s = format!("{pad}let {wv}: u64 = 0;\n{pad}while {wv} < {k} {{\n");
            self.loop_vars.push(wv.clone());
            for _ in 0..(1 + self.rng.below(2)) {
                s.push_str(&self.gen_mutation(depth - 1, indent + 1));
            }
            s.push_str(&format!("{pad}    {wv} = {wv} + 1;\n{pad}}}\n"));
            self.loop_vars.pop();
            s
        } else {
            self.gen_mutation(depth, indent)
        }
    }

    fn gen_helper(&mut self, idx: usize) -> (String, HelperSig) {
        let ty = numeric()[self.rng.below(4) as usize].to_string();
        let name = format!("h{idx}");
        let nparams = 2;
        let sig = HelperSig { name: name.clone(), ty: ty.clone(), nparams };
        // Temporarily set up a separate variable context for the helper body.
        let saved_vars = std::mem::take(&mut self.vars);
        let saved_bools = std::mem::take(&mut self.bools);
        let saved_arrays = std::mem::take(&mut self.arrays);
        let saved_loop = std::mem::take(&mut self.loop_vars);
        self.vars.push(Var { name: "a".into(), ty: ty.clone() });
        self.vars.push(Var { name: "b".into(), ty: ty.clone() });
        let init = self.expr_num(&ty, 2);
        let mut body = format!("    let r: {ty} = {init};\n");
        let k = 1 + self.rng.below(4);
        let iv = self.fresh("i");
        self.loop_vars.push(iv.clone());
        self.vars.push(Var { name: "r".into(), ty: ty.clone() });
        let start_expr = self.expr_num(&ty, 2);
        let upd_expr = self.expr_num(&ty, 2);
        self.vars.pop();
        self.loop_vars.pop();
        body.push_str(&format!("    let mutless_{iv}: u64 = 0;\n"));
        // use a for loop instead of the extra dummy variable
        body = body.replace(&format!("    let mutless_{iv}: u64 = 0;\n"), "");
        // r needs to be assignable: `let r` is assignable in the toy language
        body.push_str(&format!("    for {iv} in 0..{k} {{\n"));
        self.loop_vars.push(iv.clone());
        self.vars.push(Var { name: "r".into(), ty: ty.clone() });
        let loop_expr = self.expr_num(&ty, 2);
        self.vars.pop();
        self.loop_vars.pop();
        body.push_str(&format!("        r = {loop_expr};\n    }}\n"));
        let _ = start_expr;
        let _ = upd_expr;
        let b1 = self.expr_bool(2);
        let r1 = self.expr_num(&ty, 1);
        let r2 = self.expr_num(&ty, 1);
        body.push_str(&format!("    if {b1} {{\n        return {r1};\n    }}\n    return {r2};\n"));
        self.vars = saved_vars;
        self.bools = saved_bools;
        self.arrays = saved_arrays;
        self.loop_vars = saved_loop;
        let src = format!("fn {name}(a: {ty}, b: {ty}) -> {ty} {{\n{body}}}\n");
        (src, sig)
    }

    fn gen_array_helper(&mut self) -> String {
        let a = self.fresh("t");
        let b = self.fresh("t");
        let m = 1 + self.rng.below(0x7fff_ffff);
        let c = self.rng.below(0xffff_ffff);
        format!(
            "fn ha(x: u32[8]) -> u32[8] {{\n    let y: u32[8] = x;\n    for i in 0..8 {{\n        let {a}: u32 = (x[i] as u32);\n        let {b}: u32 = (y[i] as u32);\n        y[i] = (({a} * (i as u32)) + ({b} ^ ({m} as u32)) ^ ({c} as u32));\n        if (i == 0) && (x[0] == ({c} as u32)) {{\n            return y;\n        }}\n    }}\n    return y;\n}}\n"
        )
    }

    fn gen_program(&mut self, trap_mode: u64) -> String {
        let mut src = String::new();
        let nhelpers = 1 + self.rng.below(2);
        let mut sigs = Vec::new();
        for h in 0..nhelpers {
            let (hs, sig) = self.gen_helper(h as usize);
            src.push_str(&hs);
            src.push('\n');
            sigs.push(sig);
        }
        self.helpers = sigs;
        self.has_array_helper = self.rng.below(2) == 0;
        if self.has_array_helper {
            src.push_str(&self.gen_array_helper());
            src.push('\n');
        }
        // Base variables for diff_entry.
        self.vars.clear();
        self.bools.clear();
        self.arrays.clear();
        self.loop_vars.clear();
        self.vars.push(Var { name: "seed".into(), ty: "u64".into() });
        let v0_init = self.rng.next();
        self.vars.push(Var { name: "v0".into(), ty: "u64".into() });
        let x32 = self.rng.next() as u32;
        self.vars.push(Var { name: "v32".into(), ty: "u32".into() });
        let x8 = (self.rng.next() & 0xff) as u8;
        self.vars.push(Var { name: "v8".into(), ty: "u8".into() });
        let hi = self.rng.next();
        let lo = self.rng.next();
        self.vars.push(Var { name: "v256".into(), ty: "u256".into() });
        self.bools.push("b0".into());
        self.arrays.push(("a8".into(), "u8".into(), 8));
        self.arrays.push(("a32".into(), "u32".into(), 8));
        self.arrays.push(("a64".into(), "u64".into(), 8));
        self.arrays.push(("a256".into(), "u256".into(), 4));

        src.push_str(&format!(
            "fn diff_entry(seed: u64) -> u64[8] {{\n    let v0: u64 = seed ^ ({v0_init} as u64);\n    let v32: u32 = ((seed as u32) ^ ({x32} as u32));\n    let v8: u8 = ((seed as u8) ^ ({x8} as u8));\n    let v256: u256 = ((seed as u256) ^ (0x{hi:016x}{lo:016x}00000000000000000000000000000000 as u256));\n    let b0: bool = (seed == ({lo} as u64));\n    let a8: u8[8] = [(seed as u8); 8];\n    let a32: u32[8] = [((seed as u32) ^ ({x32} as u32)); 8];\n    let a64: u64[8] = [seed; 8];\n    let a256: u256[4] = [(seed as u256); 4];\n"
        ));
        if self.has_array_helper {
            src.push_str("    a32 = ha(a32);\n");
        }
        let mut stmts: Vec<String> = Vec::new();
        let nstmts = 10 + self.rng.below(15);
        for _ in 0..nstmts {
            let s = self.gen_top_stmt(2, 1);
            if !s.is_empty() {
                stmts.push(s);
            }
        }
        if trap_mode != 0 {
            let trap = match trap_mode {
                1 => "    v0 = v0 ^ (a8[100] as u64);\n".to_string(),
                2 => "    let trapz: u64 = 0;\n    v0 = v0 ^ (seed / trapz);\n".to_string(),
                3 => "    v0 = v0 ^ (a64[(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF as u256)] as u64);\n".to_string(),
                _ => "    a32[100] = (7 as u32);\n".to_string(),
            };
            let pos = (self.rng.below(stmts.len() as u64 + 1)) as usize;
            stmts.insert(pos.min(stmts.len()), trap);
        }
        for s in &stmts {
            src.push_str(s);
        }
        // Fold everything into acc.
        src.push_str("    let acc: u64[8] = [0; 8];\n");
        let mut slot = 0usize;
        let mut fold = |line: String, slot: &mut usize| {
            src.push_str(&line);
            *slot += 1;
        };
        fold(format!("    acc[{}] = acc[{}] ^ seed;\n", slot % 8, slot % 8), &mut slot);
        let vars_snapshot = self.vars.clone();
        for v in &vars_snapshot {
            match v.ty.as_str() {
                "u8" | "u32" | "u64" => {
                    fold(format!("    acc[{}] = acc[{}] ^ ({} as u64);\n", slot % 8, slot % 8, v.name), &mut slot);
                }
                "u256" => {
                    fold(format!("    acc[{}] = acc[{}] ^ ({} as u64);\n", slot % 8, slot % 8, v.name), &mut slot);
                    fold(
                        format!("    acc[{}] = acc[{}] ^ (({} >> 192) as u64);\n", slot % 8, slot % 8, v.name),
                        &mut slot,
                    );
                }
                _ => {}
            }
        }
        let bools_snapshot = self.bools.clone();
        for (i, b) in bools_snapshot.iter().enumerate() {
            fold(
                format!(
                    "    if {b} {{ acc[{}] = acc[{}] ^ ({} as u64); }} else {{ acc[{}] = acc[{}] ^ ({} as u64); }}\n",
                    slot % 8,
                    slot % 8,
                    0x55u64 + i as u64 * 17,
                    slot % 8,
                    slot % 8,
                    0xaau64 + i as u64 * 29
                ),
                &mut slot,
            );
        }
        let arr_snapshot = self.arrays.clone();
        for (name, et, len) in arr_snapshot {
            match et.as_str() {
                "u8" | "u32" | "u64" => {
                    fold(
                        format!(
                            "    for ii in 0..{len} {{ acc[{}] = acc[{}] ^ ({name}[ii] as u64); }}\n",
                            slot % 8,
                            slot % 8
                        ),
                        &mut slot,
                    );
                }
                "u256" => {
                    fold(
                        format!(
                            "    for ii in 0..{len} {{ acc[{}] = acc[{}] ^ ({name}[ii] as u64) ^ (({name}[ii] >> 192) as u64); }}\n",
                            slot % 8,
                            slot % 8
                        ),
                        &mut slot,
                    );
                }
                _ => {}
            }
        }
        let _ = fold;
        src.push_str("    return acc;\n}\n");
        src
    }
}

pub fn generate_program(program_index: u64, trap_mode: u64) -> String {
    let mut g = Gen {
        rng: Rng::new(0xC0FFEE_1234_5678u64.wrapping_add(program_index.wrapping_mul(0x9E37_79B9_7F4A_7C15))),
        vars: Vec::new(),
        bools: Vec::new(),
        arrays: Vec::new(),
        helpers: Vec::new(),
        loop_vars: Vec::new(),
        counter: 1000,
        has_array_helper: false,
    };
    g.gen_program(trap_mode)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Value([u64; 8]),
    Trap,
}

impl Outcome {
    pub fn hex(&self) -> String {
        match self {
            Outcome::Value(words) => {
                let mut s = String::new();
                for w in words {
                    s.push_str(&format!("{w:016x}"));
                }
                s
            }
            Outcome::Trap => "TRAP".to_string(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DiffRow {
    pub program: u64,
    pub trap_mode: u64,
    pub seed: u64,
    pub s1: String,
    pub s2: String,
    pub s2b: String,
    pub s3: String,
}

impl Outcome {
    fn from_val(v: Result<Val, Trap>) -> Result<Outcome, String> {
        match v {
            Ok(Val::A64(xs)) if xs.len() == 8 => {
                let mut out = [0u64; 8];
                out.copy_from_slice(&xs);
                Ok(Outcome::Value(out))
            }
            Ok(other) => Err(format!("unexpected result value {other:?}")),
            Err(_) => Ok(Outcome::Trap),
        }
    }
}

pub struct DiffReport {
    pub programs: usize,
    pub inputs_per_program: usize,
    pub total_runs: usize,
    pub traps: usize,
    pub mismatches: Vec<String>,
    pub s3_compile_errors: Vec<String>,
    pub s3_compile_times_ms: Vec<u128>,
    pub generator_note: String,
    pub rows: Vec<DiffRow>,
}

fn norm_run_s3(lib: &s3_transpile::S3Lib, seed: u64) -> Result<Outcome, String> {
    match lib.call_diff_entry(seed) {
        Ok(a) => Ok(Outcome::Value(a)),
        Err(_) => Ok(Outcome::Trap),
    }
}

pub fn run_diff(program_count: u64, inputs_per_program: usize, start_program: u64, verbose: bool) -> DiffReport {
    crate::silence_toy_traps();
    let mut report = DiffReport {
        programs: 0,
        inputs_per_program,
        total_runs: 0,
        traps: 0,
        mismatches: Vec::new(),
        s3_compile_errors: Vec::new(),
        s3_compile_times_ms: Vec::new(),
        generator_note: format!(
            "generator seed 0xC0FFEE12345678 + i*0x9E3779B97F4A7C15; trap modes cycle 0..4; start_program={start_program}"
        ),
        rows: Vec::new(),
    };
    let seeds: Vec<u64> = vec![
        0,
        1,
        0xDEAD_BEEF_CAFE_F00D,
        0xFFFF_FFFF_FFFF_FFFF,
        0x0123_4567_89AB_CDEF,
    ];
    for pi in start_program..(start_program + program_count) {
        let trap_mode = if pi % 5 == 4 { 1 + (pi / 5) % 4 } else { 0 };
        let src = generate_program(pi, trap_mode);
        let prog: TProgram = match load_program(&src) {
            Ok(p) => p,
            Err(e) => {
                report.mismatches.push(format!("program {pi}: generator produced invalid program: {e}\n{src}"));
                continue;
            }
        };
        let entry = match prog.func_id("diff_entry") {
            Some(f) => f,
            None => {
                report.mismatches.push(format!("program {pi}: missing diff_entry"));
                continue;
            }
        };
        let s2prog = match s2_vm::compile(&prog) {
            Ok(p) => p,
            Err(e) => {
                report.mismatches.push(format!("program {pi}: s2 compile error {e}"));
                continue;
            }
        };
        let s2bmod = match compile_s2b(&prog, false) {
            Ok(m) => m,
            Err(e) => {
                report.mismatches.push(format!("program {pi}: s2b compile error {e}\n{src}"));
                continue;
            }
        };
        let s3lib = match s3_transpile::compile_cached(&prog, 3) {
            Ok((lib, info)) => {
                report.s3_compile_times_ms.push(info.compile_time.as_millis());
                lib
            }
            Err(e) => {
                report.s3_compile_errors.push(format!("program {pi}: s3 compile error {e}"));
                continue;
            }
        };
        report.programs += 1;
        let mut program_mismatch = false;
        for &seed in seeds.iter().take(inputs_per_program) {
            let s1 = Outcome::from_val(s1_interp::run::<true>(&prog, entry, &[Val::U64(seed)], 5_000_000_000).map(|x| x.0));
            let s2 = s2_vm::run::<true>(&s2prog, entry, &[Val::U64(seed)], 5_000_000_000).map(|x| x.0);
            let s2 = Outcome::from_val(s2);
            let s2b = s2b_vm::run::<true>(&s2bmod, entry, &[Val::U64(seed)], 2_000_000_000);
            let s2b = match s2b {
                Ok(r) => Outcome::from_val(Ok(r.val)),
                Err(_) => Ok(Outcome::Trap),
            };
            let s3 = norm_run_s3(&s3lib, seed);
            report.total_runs += 1;
            let disp = |r: &Result<Outcome, String>| match r {
                Ok(o) => o.hex(),
                Err(e) => format!("HARNESS_ERROR({e})"),
            };
            report.rows.push(DiffRow {
                program: pi,
                trap_mode,
                seed,
                s1: disp(&s1),
                s2: disp(&s2),
                s2b: disp(&s2b),
                s3: disp(&s3),
            });
            match (&s1, &s2, &s2b, &s3) {
                (Ok(a), Ok(b), Ok(c), Ok(d)) => {
                    if matches!(a, Outcome::Trap) {
                        report.traps += 1;
                    }
                    if !(a == b && a == c && a == d) {
                        program_mismatch = true;
                        if report.mismatches.len() < 30 {
                            report.mismatches.push(format!(
                                "program {pi} seed {seed:#x}: s1={a:?} s2={b:?} s2b={c:?} s3={d:?}\n--- source ---\n{src}"
                            ));
                        }
                    }
                }
                _ => {
                    program_mismatch = true;
                    if report.mismatches.len() < 30 {
                        report.mismatches.push(format!(
                            "program {pi} seed {seed:#x}: harness error s1={s1:?} s2={s2:?} s2b={s2b:?} s3={s3:?}\n--- source ---\n{src}"
                        ));
                    }
                }
            }
        }
        if verbose {
            eprintln!("diff program {pi} ok={}", !program_mismatch);
        }
    }
    report
}

#[cfg(test)]
mod diff_tests {
    use super::*;

    #[test]
    fn differential_smoke_24_programs() {
        let rep = run_diff(24, 3, 0, false);
        eprintln!(
            "diff: programs={} runs={} traps={} mismatches={} s3_errors={}",
            rep.programs,
            rep.total_runs,
            rep.traps,
            rep.mismatches.len(),
            rep.s3_compile_errors.len()
        );
        for e in rep.s3_compile_errors.iter().take(3) {
            eprintln!("S3 ERR: {e}");
        }
        for m in rep.mismatches.iter().take(3) {
            eprintln!("MISMATCH: {m}");
        }
        assert!(rep.s3_compile_errors.is_empty(), "s3 compile errors");
        assert!(rep.mismatches.is_empty(), "mismatches found");
        assert_eq!(rep.programs, 24);
    }
}
