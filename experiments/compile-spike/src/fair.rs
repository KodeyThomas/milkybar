//! Fair stack-vs-register comparison harness: same locked-down 256-bit
//! feature set, same gas weights/memory/profiles, shared tuned 4x u64 word
//! core, no precompiles. Produces CSVs for timing, counters, correctness and
//! differential checks.

use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::diffgen::generate_program;
use crate::lang::ast::TProgram;
use crate::lang::{Trap, Val};
use crate::s2b_compiler::compile_s2b;
use crate::s2b_opt::{compile_s2b_opt, run_opt, run_opt_with_profile, validate_opt_module_with_profile, OptModule};
use crate::s2b_vm::{
    decode_function, run_with_profile as run_base_profile, validate_module_with_profile, ExecResult, ResourceProfile,
    S2bModule,
};
use crate::s2r::{compile_s2r, run_s2r, run_s2r_with_profile, validate_s2r_module_with_profile, S2rModule};
use crate::s1_interp;
use crate::s3_transpile;
use crate::native;
use crate::load_program;

const GAS_LIMIT: u64 = 1_000_000_000_000_000;

fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn hex_bytes(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect()
}

fn limbs32_from_be_hex(h: &str) -> [u32; 8] {
    let b = hex_bytes(h);
    assert_eq!(b.len(), 32);
    let mut out = [0u32; 8];
    for i in 0..8 {
        let off = 32 - (i + 1) * 4;
        out[i] = u32::from_be_bytes(b[off..off + 4].try_into().unwrap());
    }
    out
}

#[derive(Clone, Copy)]
enum Tier {
    Base,
    OptStack,
    Register,
}

impl Tier {
    fn name(self) -> &'static str {
        match self {
            Tier::Base => "S2b_stack_base",
            Tier::OptStack => "S2b_opt_stack",
            Tier::Register => "S2r_register256",
        }
    }
    fn module_name(self) -> &'static str {
        match self {
            Tier::Base => "stack baseline",
            Tier::OptStack => "optimized stack",
            Tier::Register => "256-bit register",
        }
    }
}

struct FairSuite {
    prog: TProgram,
    base: S2bModule,
    opt: OptModule,
    reg: S2rModule,
}

fn load_suite(src: &str) -> Result<FairSuite, String> {
    let prog = load_program(src)?;
    let base = compile_s2b(&prog, false)?;
    let opt = compile_s2b_opt(&prog)?;
    let reg = compile_s2r(&prog)?;
    Ok(FairSuite { prog, base, opt, reg })
}

impl FairSuite {
    fn func_id(&self, tier: Tier, name: &str) -> Result<usize, String> {
        match tier {
            Tier::Base => self.base.func_id(name),
            Tier::OptStack => self.opt.func_id(name),
            Tier::Register => self.reg.func_id(name),
        }
        .ok_or_else(|| format!("{} missing function {name}", tier.name()))
    }

    fn bytecode_bytes(&self, tier: Tier) -> usize {
        match tier {
            Tier::Base => self.base.bytecode_size(),
            Tier::OptStack => self.opt.bytecode_size(),
            Tier::Register => self.reg.bytecode_size(),
        }
    }

    fn instruction_count(&self, tier: Tier) -> Result<usize, String> {
        match tier {
            Tier::Base => {
                let mut n = 0usize;
                for f in &self.base.funcs {
                    n += decode_function(&self.base, &f.code)?.len();
                }
                Ok(n)
            }
            Tier::OptStack => Ok(self.opt.instruction_count()),
            Tier::Register => Ok(self.reg.instruction_count()),
        }
    }

    fn static_memory(&self, tier: Tier) -> u32 {
        match tier {
            Tier::Base => self.base.memory_size,
            Tier::OptStack => self.opt.memory_size,
            Tier::Register => self.reg.memory_size,
        }
    }

    fn validate_profiles(&self, tier: Tier) -> Result<(), String> {
        for p in [ResourceProfile::default_conservative(), ResourceProfile::researcher_large()] {
            match tier {
                Tier::Base => validate_module_with_profile(&self.base, &p)?,
                Tier::OptStack => validate_opt_module_with_profile(&self.opt, &p)?,
                Tier::Register => validate_s2r_module_with_profile(&self.reg, &p)?,
            }
        }
        Ok(())
    }

    fn run_with_profile(
        &self,
        tier: Tier,
        fname: &str,
        args: &[Val],
        profile: &ResourceProfile,
        gas: bool,
    ) -> Result<ExecResult, Trap> {
        let fid = self.func_id(tier, fname).map_err(Trap::InvalidBytecode)?;
        if gas {
            match tier {
                Tier::Base => run_base_profile::<true>(&self.base, fid, args, profile),
                Tier::OptStack => run_opt_with_profile::<true>(&self.opt, fid, args, profile),
                Tier::Register => run_s2r_with_profile::<true>(&self.reg, fid, args, profile),
            }
        } else {
            match tier {
                Tier::Base => run_base_profile::<false>(&self.base, fid, args, profile),
                Tier::OptStack => run_opt_with_profile::<false>(&self.opt, fid, args, profile),
                Tier::Register => run_s2r_with_profile::<false>(&self.reg, fid, args, profile),
            }
        }
    }

    fn run_gas(&self, tier: Tier, fname: &str, args: &[Val], gas_limit: u64) -> Result<ExecResult, Trap> {
        let fid = self.func_id(tier, fname).map_err(Trap::InvalidBytecode)?;
        match tier {
            Tier::Base => crate::s2b_vm::run::<true>(&self.base, fid, args, gas_limit),
            Tier::OptStack => run_opt::<true>(&self.opt, fid, args, gas_limit),
            Tier::Register => run_s2r::<true>(&self.reg, fid, args, gas_limit),
        }
    }
}

// ---------------------------------------------------------------------------
// Correctness / profile checks
// ---------------------------------------------------------------------------

struct CheckRow {
    check: String,
    tier: String,
    workload: String,
    ok: bool,
    detail: String,
}

fn wl_func_name(workload: &str) -> &'static str {
    match workload {
        "W1_perm" => "w1_perm",
        "W1_sha3_abc" => "sha3_256",
        "W2_modmul" => "w2_modmul_chain",
        "W2_scalarmult" => "w2_scalarmult",
        "W3_chain" => "w3_chain",
        "SLH_proxy" => "slh_proxy",
        other => panic!("unknown fair workload {other}"),
    }
}

fn check_workloads() -> Result<Vec<CheckRow>, String> {
    let mut rows = Vec::new();
    let w1 = load_suite(include_str!("../programs/w1.mbt"))?;
    let w2 = load_suite(include_str!("../programs/w2.mbt"))?;
    let w3 = load_suite(include_str!("../programs/w3.mbt"))?;
    let slh = load_suite(include_str!("../programs/slh_proxy.mbt"))?;

    for suite in [&w1, &w2, &w3, &slh] {
        for tier in [Tier::Base, Tier::OptStack, Tier::Register] {
            let r = suite.validate_profiles(tier);
            rows.push(CheckRow {
                check: "validate_default_and_researcher_profiles".into(),
                tier: tier.name().into(),
                workload: "all".into(),
                ok: r.is_ok(),
                detail: r.err().unwrap_or_else(|| "default+researcher profiles accepted".into()),
            });
        }
    }

    let pm1 = Val::A32(limbs32_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e")).to_vec());
    let gx = Val::A32(limbs32_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798")).to_vec());
    let gy = Val::A32(limbs32_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8")).to_vec());
    let k = Val::A32(limbs32_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef")).to_vec());
    let pm1_limbs = limbs32_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
    let gx_limbs = limbs32_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
    let gy_limbs = limbs32_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
    let k_limbs = limbs32_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));

    let mut buf_abc = vec![0u8; 136];
    buf_abc[..3].copy_from_slice(b"abc");

    let workloads: Vec<(&FairSuite, &str, &str, Vec<Val>, Result<Val, String>, bool)> = vec![
        (
            &w1,
            "W1_perm",
            "n=5",
            vec![Val::A64(vec![0u64; 25]), Val::U64(5)],
            Ok(Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec())),
            true,
        ),
        (
            &w1,
            "W1_sha3_abc",
            "len=3",
            vec![Val::A8(buf_abc.clone()), Val::U64(3)],
            {
                let mut b = [0u8; 136];
                b[..3].copy_from_slice(b"abc");
                Ok(Val::A8(native::w1::sha3_256(&b, 3).to_vec()))
            },
            true,
        ),
        (
            &w2,
            "W2_modmul",
            "n=10",
            vec![pm1.clone(), pm1.clone(), Val::U64(10)],
            Ok(Val::A32(native::w2::w2_modmul_chain(pm1_limbs, pm1_limbs, 10).to_vec())),
            true,
        ),
        (
            &w2,
            "W2_scalarmult",
            "k=deadbeef",
            vec![k.clone(), gx.clone(), gy.clone()],
            Ok(Val::A32(native::w2::w2_scalarmult(k_limbs, gx_limbs, gy_limbs).to_vec())),
            true,
        ),
        (
            &w3,
            "W3_chain",
            "n=3",
            vec![Val::A8(vec![0u8; 32]), Val::U64(3)],
            Ok(Val::A8(native::w3::w3_chain([0u8; 32], 3).to_vec())),
            true,
        ),
        (
            &slh,
            "SLH_proxy",
            "seed=0",
            vec![Val::U64(0)],
            Err("no native counterpart (SLH-DSA-128s-scale footprint proxy)".into()),
            false,
        ),
    ];

    let mut slh_vals: Vec<(Tier, Val)> = Vec::new();
    for (suite, wname, param, args, expected, has_native) in workloads {
        let mut vals: Vec<(Tier, Val)> = Vec::new();
        for tier in [Tier::Base, Tier::OptStack, Tier::Register] {
            let r = suite.run_gas(tier, wl_func_name(wname), &args, GAS_LIMIT);
            match r {
                Ok(er) => {
                    let ok = match &expected {
                        Ok(exp) => &er.val == exp,
                        Err(_) => true,
                    };
                    let detail = match &expected {
                        Ok(exp) => format!("native_match={} gas={} steps={}", &er.val == exp, er.gas_used, er.steps),
                        Err(note) => format!("{note}; gas={} steps={}", er.gas_used, er.steps),
                    };
                    rows.push(CheckRow {
                        check: if has_native { "workload_matches_native" } else { "proxy_outcome_recorded" }.into(),
                        tier: tier.name().into(),
                        workload: format!("{wname} {param}"),
                        ok,
                        detail,
                    });
                    vals.push((tier, er.val.clone()));
                }
                Err(e) => {
                    rows.push(CheckRow {
                        check: "workload_matches_native".into(),
                        tier: tier.name().into(),
                        workload: format!("{wname} {param}"),
                        ok: false,
                        detail: format!("run error {e:?}"),
                    });
                    if wname == "SLH_proxy" {
                        // keep pairing code simple below
                    }
                }
            }
        }
        if wname == "SLH_proxy" {
            slh_vals = vals;
        } else if vals.len() == 3 {
            let ok = vals[0].1 == vals[1].1 && vals[0].1 == vals[2].1;
            rows.push(CheckRow {
                check: "all_tiers_agree".into(),
                tier: "base,opt_stack,register".into(),
                workload: format!("{wname} {param}"),
                ok,
                detail: if ok { "all equal".into() } else { "tier mismatch".into() },
            });
        }
    }
    if slh_vals.len() == 3 {
        let ok = slh_vals[0].1 == slh_vals[1].1 && slh_vals[0].1 == slh_vals[2].1;
        rows.push(CheckRow {
            check: "proxy_all_tiers_agree".into(),
            tier: "base,opt_stack,register".into(),
            workload: "SLH_proxy seed=0".into(),
            ok,
            detail: if ok { "all equal; footprint proxy not a signature".into() } else { "proxy mismatch".into() },
        });
    }

    // Optimized stack retains exact base gas on all workloads (fusion only).
    let gas_cases: Vec<(&FairSuite, &str, &str, Vec<Val>)> = vec![
        (&w1, "W1_perm", "n=5", vec![Val::A64(vec![0u64; 25]), Val::U64(5)]),
        (&w1, "W1_sha3_abc", "len=3", vec![Val::A8(buf_abc.clone()), Val::U64(3)]),
        (&w2, "W2_modmul", "n=10", vec![pm1.clone(), pm1.clone(), Val::U64(10)]),
        (&w2, "W2_scalarmult", "k=deadbeef", vec![k, gx, gy]),
        (&w3, "W3_chain", "n=100", vec![Val::A8(vec![0u8; 32]), Val::U64(100)]),
        (&slh, "SLH_proxy", "seed=0", vec![Val::U64(0)]),
    ];
    for (suite, wname, param, args) in gas_cases {
        let b = suite.run_gas(Tier::Base, wl_func_name(wname), &args, GAS_LIMIT);
        let o = suite.run_gas(Tier::OptStack, wl_func_name(wname), &args, GAS_LIMIT);
        let (ok, detail) = match (b, o) {
            (Ok(b), Ok(o)) => (b.gas_used == o.gas_used, format!("base_gas={} opt_gas={} base_steps={} opt_steps={}", b.gas_used, o.gas_used, b.steps, o.steps)),
            (Err(eb), Err(eo)) => (std::mem::discriminant(&eb) == std::mem::discriminant(&eo), format!("trap parity base={eb:?} opt={eo:?}")),
            (b, o) => (false, format!("outcome mismatch base={b:?} opt={o:?}")),
        };
        rows.push(CheckRow {
            check: "optimized_stack_exact_base_gas".into(),
            tier: "S2b_opt_stack".into(),
            workload: format!("{wname} {param}"),
            ok,
            detail,
        });
    }
    // Register runs under researcher profile too (default checked above).
    let rp = ResourceProfile::researcher_large();
    let ok = match (w1.run_with_profile(Tier::Base, "w1_perm", &[Val::A64(vec![0u64; 25]), Val::U64(1)], &rp, true),
                    w1.run_with_profile(Tier::OptStack, "w1_perm", &[Val::A64(vec![0u64; 25]), Val::U64(1)], &rp, true),
                    w1.run_with_profile(Tier::Register, "w1_perm", &[Val::A64(vec![0u64; 25]), Val::U64(1)], &rp, true)) {
        (Ok(b), Ok(o), Ok(r)) => b.val == o.val && b.val == r.val,
        _ => false,
    };
    rows.push(CheckRow {
        check: "researcher_profile_executes_all_tiers".into(),
        tier: "base,opt_stack,register".into(),
        workload: "W1_perm n=1".into(),
        ok,
        detail: "larger explicit profile; hard ceilings preserved".into(),
    });
    let _ = w1.prog;
    Ok(rows)
}

pub fn write_correctness_csv(out_dir: &Path) -> Result<bool, String> {
    let rows = check_workloads()?;
    let mut out = String::from("check,tier,workload,ok,detail\n");
    let mut all_ok = true;
    for r in &rows {
        if !r.ok {
            all_ok = false;
        }
        out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_field(&r.check),
            csv_field(&r.tier),
            csv_field(&r.workload),
            r.ok,
            csv_field(&r.detail)
        ));
    }
    fs::write(out_dir.join("fair_correctness.csv"), out).map_err(|e| e.to_string())?;
    Ok(all_ok)
}

// ---------------------------------------------------------------------------
// Timing / counters
// ---------------------------------------------------------------------------

struct FairTimingRow {
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: &'static str,
    gas_mode: &'static str,
    units_per_call: u64,
    calls_per_sample: u64,
    repeats: usize,
    median_sample_ns: u128,
    min_sample_ns: u128,
    max_sample_ns: u128,
    ns_per_unit: f64,
    units_per_s: f64,
    notes: String,
}

fn record_fair_timing<F: FnMut()>(
    rows: &mut Vec<FairTimingRow>,
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: &'static str,
    gas_mode: &'static str,
    units_per_call: u64,
    target_ms: u64,
    notes: &str,
    mut f: F,
) {
    let t0 = Instant::now();
    f();
    let one_ns = t0.elapsed().as_nanos().max(1);
    let target_ns = target_ms as u128 * 1_000_000;
    let calls = ((target_ns / one_ns).max(1).min(20_000)) as u64;
    let (warmups, repeats) = if one_ns > 1_000_000_000 {
        (1usize, 2usize)
    } else if one_ns > 100_000_000 {
        (1usize, 3usize)
    } else {
        (2usize, 7usize)
    };
    for _ in 0..warmups {
        for _ in 0..calls {
            f();
        }
    }
    let mut samples: Vec<u128> = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let t = Instant::now();
        for _ in 0..calls {
            f();
        }
        samples.push(t.elapsed().as_nanos());
    }
    samples.sort_unstable();
    let median = samples[samples.len() / 2];
    let min = samples[0];
    let max = *samples.last().unwrap();
    let ns_per_unit = median as f64 / (calls as f64 * units_per_call as f64);
    let units_per_s = if ns_per_unit > 0.0 { 1_000_000_000.0 / ns_per_unit } else { 0.0 };
    rows.push(FairTimingRow {
        tier,
        workload,
        variant,
        param,
        gas_mode,
        units_per_call,
        calls_per_sample: calls,
        repeats,
        median_sample_ns: median,
        min_sample_ns: min,
        max_sample_ns: max,
        ns_per_unit,
        units_per_s,
        notes: notes.to_string(),
    });
}

struct FairCounterRow {
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: &'static str,
    bytecode_bytes: usize,
    static_memory_bytes: u32,
    module_instructions: usize,
    steps: u64,
    steps_per_unit: f64,
    gas_used: u64,
    gas_per_unit: f64,
    peak_stack_words: usize,
    peak_call_frames: usize,
    peak_memory_bytes: usize,
    notes: String,
}

pub fn env_csv() -> String {
    let mut rows = Vec::new();
    rows.push(("os".to_string(), std::env::consts::OS.to_string()));
    rows.push(("arch".to_string(), std::env::consts::ARCH.to_string()));
    rows.push(("available_parallelism".to_string(), std::thread::available_parallelism().map(|n| n.get().to_string()).unwrap_or_default()));
    for (key, cmd, args) in [
        ("cpu_brand", "sysctl", vec!["-n", "machdep.cpu.brand_string"]),
        ("cpu_core_count", "sysctl", vec!["-n", "hw.ncpu"]),
        ("physical_cpu_count", "sysctl", vec!["-n", "hw.physicalcpu"]),
        ("memory_bytes", "sysctl", vec!["-n", "hw.memsize"]),
        ("rustc_version", "rustc", vec!["--version"]),
        ("cargo_version", "cargo", vec!["--version"]),
    ] {
        let val = Command::new(cmd)
            .args(&args)
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();
        rows.push((key.to_string(), val));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    rows.push(("unix_time_utc_seconds".to_string(), now.to_string()));
    rows.push(("package_version".to_string(), env!("CARGO_PKG_VERSION").to_string()));
    rows.push(("fair_note".to_string(), "same locked-down feature set, gas weights/memory/profiles, shared tuned 4x u64 U256, no precompiles".to_string()));
    let mut out = String::from("key,value\n");
    for (k, v) in rows {
        out.push_str(&format!("{},{}\n", csv_field(&k), csv_field(&v)));
    }
    out
}

pub fn run_fair_bench(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    fs::write(out_dir.join("fair_environment.csv"), env_csv()).map_err(|e| e.to_string())?;
    let all_ok = write_correctness_csv(out_dir)?;

    let w1 = load_suite(include_str!("../programs/w1.mbt"))?;
    let w2 = load_suite(include_str!("../programs/w2.mbt"))?;
    let w3 = load_suite(include_str!("../programs/w3.mbt"))?;
    let slh = load_suite(include_str!("../programs/slh_proxy.mbt"))?;

    let pm1 = limbs32_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
    let gx = limbs32_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
    let gy = limbs32_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
    let k = limbs32_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));

    let w1_perm_args = vec![Val::A64(vec![0u64; 25]), Val::U64(5)];
    let mut buf_abc = vec![0u8; 136];
    buf_abc[..3].copy_from_slice(b"abc");
    let w1_sha_args = vec![Val::A8(buf_abc), Val::U64(3)];
    let w2_mod_args = vec![Val::A32(pm1.to_vec()), Val::A32(pm1.to_vec()), Val::U64(10)];
    let w2_sm_args = vec![Val::A32(k.to_vec()), Val::A32(gx.to_vec()), Val::A32(gy.to_vec())];
    let w3_chain_args = vec![Val::A8(vec![0u8; 32]), Val::U64(100)];
    let slh_args = vec![Val::U64(0)];

    let w1_perm_base = w1.func_id(Tier::Base, "w1_perm")?;
    let w1_perm_opt = w1.func_id(Tier::OptStack, "w1_perm")?;
    let w1_perm_reg = w1.func_id(Tier::Register, "w1_perm")?;
    let w1_sha_base = w1.func_id(Tier::Base, "sha3_256")?;
    let w1_sha_opt = w1.func_id(Tier::OptStack, "sha3_256")?;
    let w1_sha_reg = w1.func_id(Tier::Register, "sha3_256")?;
    let w2_mod_base = w2.func_id(Tier::Base, "w2_modmul_chain")?;
    let w2_mod_opt = w2.func_id(Tier::OptStack, "w2_modmul_chain")?;
    let w2_mod_reg = w2.func_id(Tier::Register, "w2_modmul_chain")?;
    let w2_sm_base = w2.func_id(Tier::Base, "w2_scalarmult")?;
    let w2_sm_opt = w2.func_id(Tier::OptStack, "w2_scalarmult")?;
    let w2_sm_reg = w2.func_id(Tier::Register, "w2_scalarmult")?;
    let w3_base = w3.func_id(Tier::Base, "w3_chain")?;
    let w3_opt = w3.func_id(Tier::OptStack, "w3_chain")?;
    let w3_reg = w3.func_id(Tier::Register, "w3_chain")?;
    let slh_base = slh.func_id(Tier::Base, "slh_proxy")?;
    let slh_opt = slh.func_id(Tier::OptStack, "slh_proxy")?;
    let slh_reg = slh.func_id(Tier::Register, "slh_proxy")?;

    let mut timings: Vec<FairTimingRow> = Vec::new();
    let note_stack = "metered gas-on; 256-bit stack VM; no precompiles";
    let note_opt = "metered gas-on; peephole superinstructions + cached top + block gas prepay; no precompiles";
    let note_reg = "metered gas-on; 256-bit register VM with scalar register allocation; no precompiles";

    // W1 Keccak-f permutation throughput
    record_fair_timing(&mut timings, "S2b_stack_base", "W1_perm", "pure", "n=5", "on", 5, 200, note_stack, || {
        let r = crate::s2b_vm::run::<true>(&w1.base, w1_perm_base, &w1_perm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2b_opt_stack", "W1_perm", "pure", "n=5", "on", 5, 200, note_opt, || {
        let r = run_opt::<true>(&w1.opt, w1_perm_opt, &w1_perm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2r_register256", "W1_perm", "pure", "n=5", "on", 5, 200, note_reg, || {
        let r = run_s2r::<true>(&w1.reg, w1_perm_reg, &w1_perm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });

    // W2 256-bit field modmul throughput
    record_fair_timing(&mut timings, "S2b_stack_base", "W2_modmul", "pure", "n=10", "on", 10, 200, note_stack, || {
        let r = crate::s2b_vm::run::<true>(&w2.base, w2_mod_base, &w2_mod_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2b_opt_stack", "W2_modmul", "pure", "n=10", "on", 10, 200, note_opt, || {
        let r = run_opt::<true>(&w2.opt, w2_mod_opt, &w2_mod_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2r_register256", "W2_modmul", "pure", "n=10", "on", 10, 200, note_reg, || {
        let r = run_s2r::<true>(&w2.reg, w2_mod_reg, &w2_mod_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });

    // W2 secp256k1 scalar multiplication proxy
    record_fair_timing(&mut timings, "S2b_stack_base", "W2_scalarmult", "pure", "k=deadbeef", "on", 1, 200, note_stack, || {
        let r = crate::s2b_vm::run::<true>(&w2.base, w2_sm_base, &w2_sm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2b_opt_stack", "W2_scalarmult", "pure", "k=deadbeef", "on", 1, 200, note_opt, || {
        let r = run_opt::<true>(&w2.opt, w2_sm_opt, &w2_sm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2r_register256", "W2_scalarmult", "pure", "k=deadbeef", "on", 1, 200, note_reg, || {
        let r = run_s2r::<true>(&w2.reg, w2_sm_reg, &w2_sm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });

    // W3 SLH-DSA-scale hash-chain proxy (sample n=100; full 10^5 extrapolated in analysis)
    record_fair_timing(&mut timings, "S2b_stack_base", "W3_chain", "pure", "n=100", "on", 100, 200, note_stack, || {
        let r = crate::s2b_vm::run::<true>(&w3.base, w3_base, &w3_chain_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2b_opt_stack", "W3_chain", "pure", "n=100", "on", 100, 200, note_opt, || {
        let r = run_opt::<true>(&w3.opt, w3_opt, &w3_chain_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_fair_timing(&mut timings, "S2r_register256", "W3_chain", "pure", "n=100", "on", 100, 200, note_reg, || {
        let r = run_s2r::<true>(&w3.reg, w3_reg, &w3_chain_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });

    let mut timing_out = String::from("tier,workload,variant,param,profile,gas_mode,calls_per_sample,units_per_call,repeats,median_sample_ns,min_sample_ns,max_sample_ns,ns_per_unit,units_per_s,notes\n");
    for r in &timings {
        timing_out.push_str(&format!(
            "{},{},{},{},default,{},{},{},{},{},{},{},{:.6},{:.3},{}\n",
            csv_field(r.tier),
            csv_field(r.workload),
            csv_field(r.variant),
            csv_field(r.param),
            csv_field(r.gas_mode),
            r.calls_per_sample,
            r.units_per_call,
            r.repeats,
            r.median_sample_ns,
            r.min_sample_ns,
            r.max_sample_ns,
            r.ns_per_unit,
            r.units_per_s,
            csv_field(&r.notes)
        ));
    }
    fs::write(out_dir.join("fair_timings.csv"), timing_out).map_err(|e| e.to_string())?;

    // Exact counters under default profile (one metered execution per workload).
    let default_profile = ResourceProfile::default_conservative();
    let mut counters: Vec<FairCounterRow> = Vec::new();
    let cases: Vec<(&FairSuite, &str, &str, &str, &str, &[Val], u64, Vec<(Tier, usize)>)> = vec![
        (&w1, "W1_perm", "pure", "n=5", "n=5", &w1_perm_args, 5, vec![(Tier::Base, w1_perm_base), (Tier::OptStack, w1_perm_opt), (Tier::Register, w1_perm_reg)]),
        (&w1, "W1_sha3_abc", "pure", "len=3", "len=3", &w1_sha_args, 1, vec![(Tier::Base, w1_sha_base), (Tier::OptStack, w1_sha_opt), (Tier::Register, w1_sha_reg)]),
        (&w2, "W2_modmul", "pure", "n=10", "n=10", &w2_mod_args, 10, vec![(Tier::Base, w2_mod_base), (Tier::OptStack, w2_mod_opt), (Tier::Register, w2_mod_reg)]),
        (&w2, "W2_scalarmult", "pure", "k=deadbeef", "k=deadbeef", &w2_sm_args, 1, vec![(Tier::Base, w2_sm_base), (Tier::OptStack, w2_sm_opt), (Tier::Register, w2_sm_reg)]),
        (&w3, "W3_chain", "pure", "n=100", "n=100", &w3_chain_args, 100, vec![(Tier::Base, w3_base), (Tier::OptStack, w3_opt), (Tier::Register, w3_reg)]),
        (&slh, "SLH_proxy", "pure", "seed=0", "seed=0", &slh_args, 1, vec![(Tier::Base, slh_base), (Tier::OptStack, slh_opt), (Tier::Register, slh_reg)]),
    ];
    for (suite, wname, variant, param, _param2, args, units, entries) in cases {
        for (tier, fid) in entries {
            let r = match tier {
                Tier::Base => crate::s2b_vm::run_with_profile::<true>(&suite.base, fid, args, &default_profile),
                Tier::OptStack => run_opt_with_profile::<true>(&suite.opt, fid, args, &default_profile),
                Tier::Register => run_s2r_with_profile::<true>(&suite.reg, fid, args, &default_profile),
            }
            .map_err(|e| format!("{wname} {} counter run: {e:?}", tier.name()))?;
            let mut note = format!("{}; encoded-size model for new VMs", tier.module_name());
            if matches!(tier, Tier::Register) {
                note.push_str("; peak_stack_words here = max register-file words per frame");
            }
            if wname == "SLH_proxy" {
                note.push_str("; proxy not a signature");
            }
            counters.push(FairCounterRow {
                tier: tier.name(),
                workload: wname,
                variant,
                param,
                bytecode_bytes: suite.bytecode_bytes(tier),
                static_memory_bytes: suite.static_memory(tier),
                module_instructions: suite.instruction_count(tier)?,
                steps: r.steps,
                steps_per_unit: r.steps as f64 / units as f64,
                gas_used: r.gas_used,
                gas_per_unit: r.gas_used as f64 / units as f64,
                peak_stack_words: r.peak_stack_words,
                peak_call_frames: r.peak_call_frames,
                peak_memory_bytes: r.peak_memory_bytes,
                notes: note,
            });
        }
    }
    let mut counter_out = String::from("tier,workload,variant,param,profile,bytecode_bytes,static_memory_bytes,module_instructions,steps,steps_per_unit,gas_used,gas_per_unit,peak_stack_words,peak_call_frames,peak_memory_bytes,notes\n");
    for r in &counters {
        counter_out.push_str(&format!(
            "{},{},{},{},default,{},{},{},{},{:.3},{},{:.3},{},{},{},{}\n",
            csv_field(r.tier),
            csv_field(r.workload),
            csv_field(r.variant),
            csv_field(r.param),
            r.bytecode_bytes,
            r.static_memory_bytes,
            r.module_instructions,
            r.steps,
            r.steps_per_unit,
            r.gas_used,
            r.gas_per_unit,
            r.peak_stack_words,
            r.peak_call_frames,
            r.peak_memory_bytes,
            csv_field(&r.notes)
        ));
    }
    fs::write(out_dir.join("fair_counters.csv"), counter_out).map_err(|e| e.to_string())?;
    println!(
        "fair: wrote {} timing rows, {} counter rows, {} correctness rows (all_ok={}) to {}",
        timings.len(),
        counters.len(),
        fs::read_to_string(out_dir.join("fair_correctness.csv")).map(|s| s.lines().count() - 1).unwrap_or(0),
        all_ok,
        out_dir.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Differential correctness: base S2b, optimized stack, 256-bit register vs
// S1/S2b/native-transpiled S3 on generated programs.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FairOutcome {
    Value([u64; 8]),
    Trap,
}

impl FairOutcome {
    fn hex(&self) -> String {
        match self {
            FairOutcome::Value(words) => {
                let mut s = String::new();
                for w in words {
                    s.push_str(&format!("{w:016x}"));
                }
                s
            }
            FairOutcome::Trap => "TRAP".into(),
        }
    }
}

fn outcome_from_val(v: Result<Val, Trap>) -> Result<FairOutcome, String> {
    match v {
        Ok(Val::A64(xs)) if xs.len() == 8 => {
            let mut out = [0u64; 8];
            out.copy_from_slice(&xs);
            Ok(FairOutcome::Value(out))
        }
        Ok(other) => Err(format!("unexpected result value {other:?}")),
        Err(_) => Ok(FairOutcome::Trap),
    }
}

struct FairDiffRow {
    program: u64,
    trap_mode: u64,
    seed: u64,
    s1: String,
    s2b: String,
    s3_native: String,
    opt_stack: String,
    register: String,
    agree: bool,
}

pub fn run_fair_diff_cmd(out_dir: &Path, programs: u64, inputs: usize, start: u64) -> Result<(), String> {
    crate::silence_toy_traps();
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let seeds: Vec<u64> = vec![0, 1, 0xDEAD_BEEF_CAFE_F00D, 0xFFFF_FFFF_FFFF_FFFF, 0x0123_4567_89AB_CDEF];
    let mut rows: Vec<FairDiffRow> = Vec::new();
    let mut mismatches: Vec<String> = Vec::new();
    let mut s3_errors: Vec<String> = Vec::new();
    let mut nprograms = 0usize;
    let mut traps = 0usize;

    for pi in start..(start + programs) {
        let trap_mode = if pi % 5 == 4 { 1 + (pi / 5) % 4 } else { 0 };
        let src = generate_program(pi, trap_mode);
        let prog = match load_program(&src) {
            Ok(p) => p,
            Err(e) => {
                mismatches.push(format!("program {pi}: generator produced invalid program: {e}"));
                continue;
            }
        };
        let entry = match prog.func_id("diff_entry") {
            Some(f) => f,
            None => {
                mismatches.push(format!("program {pi}: missing diff_entry"));
                continue;
            }
        };
        let base = match compile_s2b(&prog, false) {
            Ok(m) => m,
            Err(e) => {
                mismatches.push(format!("program {pi}: s2b compile error {e}"));
                continue;
            }
        };
        let opt = match compile_s2b_opt(&prog) {
            Ok(m) => m,
            Err(e) => {
                mismatches.push(format!("program {pi}: opt stack compile error {e}\n{src}"));
                continue;
            }
        };
        let reg = match compile_s2r(&prog) {
            Ok(m) => m,
            Err(e) => {
                mismatches.push(format!("program {pi}: register compile error {e}\n{src}"));
                continue;
            }
        };
        let s3lib = match s3_transpile::compile_cached(&prog, 3) {
            Ok((lib, _info)) => lib,
            Err(e) => {
                s3_errors.push(format!("program {pi}: s3 compile error {e}"));
                continue;
            }
        };
        nprograms += 1;
        for &seed in seeds.iter().take(inputs) {
            let s1 = outcome_from_val(s1_interp::run::<true>(&prog, entry, &[Val::U64(seed)], 5_000_000_000).map(|x| x.0));
            let s2b = match crate::s2b_vm::run::<true>(&base, entry, &[Val::U64(seed)], 2_000_000_000) {
                Ok(r) => outcome_from_val(Ok(r.val)),
                Err(_) => Ok(FairOutcome::Trap),
            };
            let opt_stack = match run_opt::<true>(&opt, entry, &[Val::U64(seed)], 2_000_000_000) {
                Ok(r) => outcome_from_val(Ok(r.val)),
                Err(_) => Ok(FairOutcome::Trap),
            };
            let register = match run_s2r::<true>(&reg, entry, &[Val::U64(seed)], 2_000_000_000) {
                Ok(r) => outcome_from_val(Ok(r.val)),
                Err(_) => Ok(FairOutcome::Trap),
            };
            let s3_native = match s3lib.call_diff_entry(seed) {
                Ok(v) => Ok(FairOutcome::Value(v)),
                Err(_) => Ok(FairOutcome::Trap),
            };
            let disp = |r: &Result<FairOutcome, String>| match r {
                Ok(o) => o.hex(),
                Err(e) => format!("HARNESS_ERROR({e})"),
            };
            let agree = match (&s1, &s2b, &s3_native, &opt_stack, &register) {
                (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => a == b && a == c && a == d && a == e,
                _ => false,
            };
            if agree {
                if matches!(s1, Ok(FairOutcome::Trap)) {
                    traps += 1;
                }
            } else if mismatches.len() < 30 {
                mismatches.push(format!(
                    "program {pi} seed {seed:#x}: s1={:?} s2b={:?} s3={:?} opt={:?} reg={:?}\n--- source ---\n{src}",
                    s1, s2b, s3_native, opt_stack, register
                ));
            }
            rows.push(FairDiffRow {
                program: pi,
                trap_mode,
                seed,
                s1: disp(&s1),
                s2b: disp(&s2b),
                s3_native: disp(&s3_native),
                opt_stack: disp(&opt_stack),
                register: disp(&register),
                agree,
            });
        }
    }
    let mut out = String::from("program,trap_mode,seed,s1,s2b,s3_native,opt_stack,register,agree\n");
    for r in &rows {
        out.push_str(&format!(
            "{},{},{:#x},{},{},{},{},{},{}\n",
            r.program, r.trap_mode, r.seed, r.s1, r.s2b, r.s3_native, r.opt_stack, r.register, r.agree
        ));
    }
    fs::write(out_dir.join("fair_differential.csv"), out).map_err(|e| e.to_string())?;
    let mut summary = String::from("key,value\n");
    let mut add = |k: &str, v: String| summary.push_str(&format!("{},{}\n", csv_field(k), csv_field(&v)));
    add("programs", nprograms.to_string());
    add("inputs_per_program", inputs.to_string());
    add("total_runs", rows.len().to_string());
    add("traps", traps.to_string());
    add("mismatches", mismatches.len().to_string());
    add("s3_compile_errors", s3_errors.len().to_string());
    add(
        "generator_note",
        format!("same generator as differential.csv; seed 0xC0FFEE12345678 + i*0x9E3779B97F4A7C15; trap modes cycle 0..4; start_program={start}"),
    );
    add(
        "reference_tiers",
        "s1 AST interpreter, s2b pure stack VM, s3 native-transpiled Rust (native oracle), opt stack VM, 256-bit register VM".to_string(),
    );
    add(
        "inputs_note",
        "seeds are the first K of [0, 1, 0xdeadbeefcafef00d, 0xffffffffffffffff, 0x0123456789abcdef]".to_string(),
    );
    fs::write(out_dir.join("fair_differential_summary.csv"), summary).map_err(|e| e.to_string())?;
    println!(
        "fairdiff: programs={} runs={} traps={} mismatches={} s3_errors={}",
        nprograms,
        rows.len(),
        traps,
        mismatches.len(),
        s3_errors.len()
    );
    for m in mismatches.iter().take(3) {
        eprintln!("MISMATCH: {m}");
    }
    for e in s3_errors.iter().take(3) {
        eprintln!("S3 ERR: {e}");
    }
    if !mismatches.is_empty() || !s3_errors.is_empty() {
        return Err(format!("fair differential failed: {} mismatches, {} s3 errors", mismatches.len(), s3_errors.len()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fair_smoke_correctness() {
        let rows = check_workloads().expect("checks");
        for r in &rows {
            if !r.ok {
                eprintln!("FAILED CHECK: {} {} {}: {}", r.check, r.tier, r.workload, r.detail);
            }
            assert!(r.ok, "check failed: {} {} {}", r.check, r.tier, r.workload);
        }
        assert!(!rows.is_empty());
    }

    #[test]
    fn fair_diff_smoke_4x2() {
        let dir = std::env::temp_dir().join("milkybar_fair_diff_smoke");
        let _ = fs::remove_dir_all(&dir);
        run_fair_diff_cmd(&dir, 4, 2, 0).expect("fair diff smoke");
        let s = fs::read_to_string(dir.join("fair_differential_summary.csv")).unwrap();
        assert!(s.contains("mismatches,0") || s.contains("mismatches,0\n"));
    }
}
