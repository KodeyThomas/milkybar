//! Benchmark and differential-test driver for the compile-spike experiment.
//!
//! Usage:
//!   cargo run --release --bin bench -- bench [--out results] [--fast]
//!   cargo run --release --bin bench -- diff  [--out results] [--programs N] [--inputs K] [--start I]
//!   cargo run --release --bin bench -- fair [--out results]
//!   cargo run --release --bin bench -- fairdiff [--out results] [--programs N] [--inputs K] [--start I]
//!   cargo run --release --bin bench -- cand [--out results]
//!
//! All timing is host wall-clock in a release build, with one calibration call,
//! warmup samples, repeated samples, and median/min/max reported. Slow tiers
//! are sampled and clearly marked; extrapolations live in the analysis document,
//! not in the raw CSV.

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use compile_spike::diffgen;
use compile_spike::lang::Val;
use compile_spike::s2b_compiler::compile_s2b;
use compile_spike::s2b_vm::{self, ResourceProfile, S2bModule};
use compile_spike::s3_transpile::{self, S3Lib};
use compile_spike::{load_program, native, s1_interp, s2_vm};
#[cfg(feature = "s4")]
use compile_spike::s4_jit::{self, S4Jit};

const FUEL_LIMIT: u64 = 1_000_000_000_000_000;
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

fn val_a32(limbs: [u32; 8]) -> Val {
    Val::A32(limbs.to_vec())
}

fn val_a64(a: [u64; 25]) -> Val {
    Val::A64(a.to_vec())
}

fn val_a8(a: [u8; 32]) -> Val {
    Val::A8(a.to_vec())
}

struct TimingRow {
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: String,
    gas_mode: &'static str,
    calls_per_sample: u64,
    units_per_call: u64,
    repeats: usize,
    median_sample_ns: u128,
    min_sample_ns: u128,
    max_sample_ns: u128,
    ns_per_unit: f64,
    units_per_s: f64,
    notes: String,
}

struct CounterRow {
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: String,
    bytecode_bytes: String,
    static_memory_bytes: String,
    instructions: String,
    steps: String,
    gas_used: String,
    notes: String,
}

struct HighWaterRow {
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: String,
    profile: String,
    peak_stack_words: usize,
    peak_call_frames: usize,
    peak_memory_bytes: usize,
    static_memory_bytes: u32,
    gas_used: u64,
    steps: u64,
    notes: String,
}

fn record_timing<F: FnMut()>(
    rows: &mut Vec<TimingRow>,
    tier: &'static str,
    workload: &'static str,
    variant: &'static str,
    param: &str,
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
    rows.push(TimingRow {
        tier,
        workload,
        variant,
        param: param.to_string(),
        gas_mode,
        calls_per_sample: calls,
        units_per_call,
        repeats,
        median_sample_ns: median,
        min_sample_ns: min,
        max_sample_ns: max,
        ns_per_unit,
        units_per_s,
        notes: notes.to_string(),
    });
}

fn write_timings(path: &Path, rows: &[TimingRow]) -> Result<(), String> {
    let mut out = String::from(
        "tier,workload,variant,param,profile,gas_mode,calls_per_sample,units_per_call,repeats,median_sample_ns,min_sample_ns,max_sample_ns,ns_per_unit,units_per_s,notes\n",
    );
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},default,{},{},{},{},{},{},{},{:.6},{:.3},{}\n",
            csv_field(r.tier),
            csv_field(r.workload),
            csv_field(r.variant),
            csv_field(&r.param),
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
    fs::write(path, out).map_err(|e| e.to_string())
}

fn write_counters(path: &Path, rows: &[CounterRow]) -> Result<(), String> {
    let mut out = String::from(
        "tier,workload,variant,param,profile,bytecode_bytes,static_memory_bytes,instructions,steps,gas_used,notes\n",
    );
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},default,{},{},{},{},{},{}\n",
            csv_field(r.tier),
            csv_field(r.workload),
            csv_field(r.variant),
            csv_field(&r.param),
            r.bytecode_bytes,
            r.static_memory_bytes,
            r.instructions,
            r.steps,
            r.gas_used,
            csv_field(&r.notes)
        ));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn write_high_water(path: &Path, rows: &[HighWaterRow]) -> Result<(), String> {
    let mut out = String::from(
        "tier,workload,variant,param,profile,peak_stack_words,peak_call_frames,peak_memory_bytes,static_memory_bytes,gas_used,steps,notes\n",
    );
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(r.tier),
            csv_field(r.workload),
            csv_field(r.variant),
            csv_field(&r.param),
            csv_field(&r.profile),
            r.peak_stack_words,
            r.peak_call_frames,
            r.peak_memory_bytes,
            r.static_memory_bytes,
            r.gas_used,
            r.steps,
            csv_field(&r.notes)
        ));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn write_profiles(path: &Path) -> Result<(), String> {
    let profiles = [
        ResourceProfile::default_conservative(),
        ResourceProfile::researcher_large(),
    ];
    let mut out = String::from(
        "profile,is_default,max_stack_words,max_call_depth,max_memory_bytes,gas_limit,hard_max_stack_words,hard_max_call_depth,hard_max_memory_bytes,notes\n",
    );
    for p in profiles {
        let is_default = p.name == "default";
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\n",
            csv_field(&p.name),
            is_default,
            p.max_stack_words,
            p.max_call_depth,
            p.max_memory_bytes,
            p.gas_limit,
            s2b_vm::HARD_MAX_STACK_WORDS,
            s2b_vm::HARD_MAX_CALL_DEPTH,
            s2b_vm::HARD_MAX_MEMORY_BYTES,
            csv_field("larger profiles are explicit flags; hard ceilings cannot be exceeded; sparse pages allocate only touched memory")
        ));
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn env_csv() -> String {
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
        let val = Command::new(cmd).args(&args).output().ok().map(|o| {
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }).unwrap_or_default();
        rows.push((key.to_string(), val));
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    rows.push(("unix_time_utc_seconds".to_string(), now.to_string()));
    rows.push(("package_version".to_string(), env!("CARGO_PKG_VERSION").to_string()));
    let mut out = String::from("key,value\n");
    for (k, v) in rows {
        out.push_str(&format!("{},{}\n", csv_field(&k), csv_field(&v)));
    }
    out
}

struct Suite {
    prog: compile_spike::lang::ast::TProgram,
    s2: s2_vm::CompiledProgram,
    s2b_pure: S2bModule,
    s2b_pre: S2bModule,
    s3: S3Lib,
    #[cfg(feature = "s4")]
    s4: S4Jit,
}

fn load_suite(src: &str) -> Result<Suite, String> {
    let prog = load_program(src)?;
    let s2 = s2_vm::compile(&prog).map_err(|e| format!("s2 compile: {e}"))?;
    let s2b_pure = compile_s2b(&prog, false).map_err(|e| format!("s2b pure compile: {e}"))?;
    s2b_vm::validate_module(&s2b_pure)?;
    let s2b_pre = compile_s2b(&prog, true).map_err(|e| format!("s2b pre compile: {e}"))?;
    s2b_vm::validate_module(&s2b_pre)?;
    let (s3, _s3_info) = s3_transpile::compile_cached(&prog, 3)?;
    #[cfg(feature = "s4")]
    let s4 = s4_jit::compile(&prog).map_err(|e| format!("s4 compile: {e}"))?;
    Ok(Suite {
        prog,
        s2,
        s2b_pure,
        s2b_pre,
        s3,
        #[cfg(feature = "s4")]
        s4,
    })
}

fn s2_instruction_count(p: &s2_vm::CompiledProgram) -> usize {
    p.funcs.iter().map(|f| f.code.len()).sum()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("bench");
    let get_opt = |name: &str| -> Option<String> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
    };
    let out_dir = PathBuf::from(get_opt("--out").unwrap_or_else(|| "results".to_string()));
    let fast = args.iter().any(|a| a == "--fast");
    let res = match cmd {
        "bench" => {
            fs::create_dir_all(&out_dir).ok();
            run_bench(&out_dir, fast)
        }
        "diff" => {
            fs::create_dir_all(&out_dir).ok();
            let programs: u64 = get_opt("--programs").and_then(|s| s.parse().ok()).unwrap_or(32);
            let inputs: usize = get_opt("--inputs").and_then(|s| s.parse().ok()).unwrap_or(3);
            let start: u64 = get_opt("--start").and_then(|s| s.parse().ok()).unwrap_or(0);
            run_diff_cmd(&out_dir, programs, inputs, start)
        }
        "s3" => {
            fs::create_dir_all(&out_dir).ok();
            run_s3_compile_cmd(&out_dir)
        }
        "edge" => {
            fs::create_dir_all(&out_dir).ok();
            run_edge_cmd(&out_dir)
        }
        "fair" => compile_spike::fair::run_fair_bench(&out_dir),
        "cand" => compile_spike::precompile_study::run_study_bench(&out_dir),
        "kopt" => {
            let reps = get_opt("--reps").and_then(|s| s.parse().ok()).unwrap_or(12);
            let target = get_opt("--target-ms").and_then(|s| s.parse().ok()).unwrap_or(40);
            compile_spike::keccak_opt_study::run_keccak_opt_bench(&out_dir, reps, target).map(|_| ())
        }
        "fairdiff" => {
            let programs: u64 = get_opt("--programs").and_then(|s| s.parse().ok()).unwrap_or(128);
            let inputs: usize = get_opt("--inputs").and_then(|s| s.parse().ok()).unwrap_or(5);
            let start: u64 = get_opt("--start").and_then(|s| s.parse().ok()).unwrap_or(0);
            compile_spike::fair::run_fair_diff_cmd(&out_dir, programs, inputs, start)
        }
        other => Err(format!("unknown subcommand {other}; use bench|diff|s3|edge")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run_bench(out_dir: &Path, fast: bool) -> Result<(), String> {
    fs::write(out_dir.join("environment.csv"), env_csv()).map_err(|e| e.to_string())?;

    let w1 = load_suite(include_str!("../../programs/w1.mbt"))?;
    let w2 = load_suite(include_str!("../../programs/w2.mbt"))?;
    let w3 = load_suite(include_str!("../../programs/w3.mbt"))?;

    let pm1 = limbs32_from_be_hex(concat!("ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"));
    let gx = limbs32_from_be_hex(concat!("79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07", "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"));
    let gy = limbs32_from_be_hex(concat!("483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8", "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"));
    let k = limbs32_from_be_hex(concat!("0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"));

    let mut timings: Vec<TimingRow> = Vec::new();
    let mut counters: Vec<CounterRow> = Vec::new();
    let mut high_water: Vec<HighWaterRow> = Vec::new();
    let default_profile = ResourceProfile::default_conservative();

    // ---- W1: Keccak-f permutation / SHA3-256("abc") / call overhead ----
    let perm_a = [0u64; 25];
    let perm_args = vec![val_a64(perm_a), Val::U64(5)];
    let w1_perm_fid_s1 = w1.prog.func_id("w1_perm").ok_or("w1_perm missing")?;
    let w1_perm_fid_s2 = w1.s2.func_id("w1_perm").ok_or("w1_perm s2 missing")?;
    let w1_perm_fid_s2b = w1.s2b_pure.func_id("w1_perm").ok_or("w1_perm s2b missing")?;
    let w1_perm_fid_pre = w1.s2b_pre.func_id("w1_perm").ok_or("w1_perm pre missing")?;

    record_timing(&mut timings, "S0_native", "W1_perm", "standard", "n=5", "none", 5, 20, "native Rust baseline", || {
        black_box(native::w1::w1_perm(perm_a, 5));
    });
    record_timing(&mut timings, "S1_ast", "W1_perm", "standard", "n=5", "off", 5, 20, "fuel counter disabled", || {
        let r = s1_interp::run::<false>(&w1.prog, w1_perm_fid_s1, &perm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S1_ast", "W1_perm", "standard", "n=5", "on", 5, 20, "fuel counter enabled", || {
        let r = s1_interp::run::<true>(&w1.prog, w1_perm_fid_s1, &perm_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W1_perm", "standard", "n=5", "off", 5, 20, "fuel counter disabled", || {
        let r = s2_vm::run::<false>(&w1.s2, w1_perm_fid_s2, &perm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W1_perm", "standard", "n=5", "on", 5, 20, "fuel counter enabled", || {
        let r = s2_vm::run::<true>(&w1.s2, w1_perm_fid_s2, &perm_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_perm", "pure", "n=5", "off", 5, 20, "gas metering disabled; no precompiles", || {
        let r = s2b_vm::run::<false>(&w1.s2b_pure, w1_perm_fid_s2b, &perm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_perm", "pure", "n=5", "on", 5, 20, "gas metering enabled; no precompiles", || {
        let r = s2b_vm::run::<true>(&w1.s2b_pure, w1_perm_fid_s2b, &perm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_perm", "precompiles_evidence", "n=5", "off", 5, 20, "EVIDENCE ONLY: KECCAK_F precompile; not initial design", || {
        let r = s2b_vm::run::<false>(&w1.s2b_pre, w1_perm_fid_pre, &perm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_perm", "precompiles_evidence", "n=5", "on", 5, 20, "EVIDENCE ONLY: KECCAK_F precompile; not initial design", || {
        let r = s2b_vm::run::<true>(&w1.s2b_pre, w1_perm_fid_pre, &perm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W1_perm", "standard", "n=5", "off", 5, 20, "unchecked Rust core_code path", || {
        black_box(w1.s3.call_w1_perm(perm_a, 5).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W1_perm", "standard", "n=5", "on", 5, 20, "fuel-checked core_checked path", || {
        black_box(w1.s3.call_w1_perm_fuel(perm_a, 5, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W1_perm", "standard", "n=5", "none", 5, 20, "Cranelift JIT prototype; no fuel/gas metering; u256 rejected", || {
        black_box(w1.s4.call_w1_perm(perm_a, 5).unwrap());
    });

    let buf_abc: [u8; 136] = {
        let mut b = [0u8; 136];
        b[..3].copy_from_slice(b"abc");
        b
    };
    let sha_args = vec![Val::A8(buf_abc.to_vec()), Val::U64(3)];
    let sha_fid_s1 = w1.prog.func_id("sha3_256").ok_or("sha3_256 missing")?;
    let sha_fid_s2 = w1.s2.func_id("sha3_256").ok_or("sha3_256 s2 missing")?;
    let sha_fid_s2b = w1.s2b_pure.func_id("sha3_256").ok_or("sha3_256 s2b missing")?;
    let sha_fid_pre = w1.s2b_pre.func_id("sha3_256").ok_or("sha3_256 pre missing")?;

    record_timing(&mut timings, "S0_native", "W1_sha3_abc", "standard", "len=3", "none", 1, 20, "native Rust baseline; 1 block (24 rounds, 1 Keccak-f permutation)", || {
        black_box(native::w1::sha3_256(&buf_abc, 3));
    });
    record_timing(&mut timings, "S1_ast", "W1_sha3_abc", "standard", "len=3", "off", 1, 20, "fuel counter disabled; 1 block", || {
        let r = s1_interp::run::<false>(&w1.prog, sha_fid_s1, &sha_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S1_ast", "W1_sha3_abc", "standard", "len=3", "on", 1, 20, "fuel counter enabled; 1 block", || {
        let r = s1_interp::run::<true>(&w1.prog, sha_fid_s1, &sha_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W1_sha3_abc", "standard", "len=3", "off", 1, 20, "fuel counter disabled; 1 block", || {
        let r = s2_vm::run::<false>(&w1.s2, sha_fid_s2, &sha_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W1_sha3_abc", "standard", "len=3", "on", 1, 20, "fuel counter enabled; 1 block", || {
        let r = s2_vm::run::<true>(&w1.s2, sha_fid_s2, &sha_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_sha3_abc", "pure", "len=3", "off", 1, 20, "gas metering disabled; no precompiles; 1 block", || {
        let r = s2b_vm::run::<false>(&w1.s2b_pure, sha_fid_s2b, &sha_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_sha3_abc", "pure", "len=3", "on", 1, 20, "gas metering enabled; no precompiles; 1 block", || {
        let r = s2b_vm::run::<true>(&w1.s2b_pure, sha_fid_s2b, &sha_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_sha3_abc", "precompiles_evidence", "len=3", "off", 1, 20, "EVIDENCE ONLY: KECCAK_F precompile; not initial design", || {
        let r = s2b_vm::run::<false>(&w1.s2b_pre, sha_fid_pre, &sha_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_sha3_abc", "precompiles_evidence", "len=3", "on", 1, 20, "EVIDENCE ONLY: KECCAK_F precompile; not initial design", || {
        let r = s2b_vm::run::<true>(&w1.s2b_pre, sha_fid_pre, &sha_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W1_sha3_abc", "standard", "len=3", "off", 1, 20, "unchecked Rust core_code path", || {
        black_box(w1.s3.call_sha3_256(buf_abc, 3).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W1_sha3_abc", "standard", "len=3", "on", 1, 20, "fuel-checked core_checked path", || {
        black_box(w1.s3.call_sha3_256_fuel(buf_abc, 3, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W1_sha3_abc", "standard", "len=3", "none", 1, 20, "Cranelift JIT prototype; no fuel/gas metering", || {
        black_box(w1.s4.call_sha3_256(buf_abc, 3).unwrap());
    });

    // Call/FFI overhead: w1_perm with n=0.
    let n0_args = vec![val_a64(perm_a), Val::U64(0)];
    record_timing(&mut timings, "S0_native", "W1_call_n0", "standard", "n=0", "none", 1, 20, "zero-permutation call overhead", || {
        black_box(native::w1::w1_perm(perm_a, 0));
    });
    record_timing(&mut timings, "S1_ast", "W1_call_n0", "standard", "n=0", "on", 1, 20, "zero-permutation call overhead", || {
        let r = s1_interp::run::<true>(&w1.prog, w1_perm_fid_s1, &n0_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W1_call_n0", "standard", "n=0", "on", 1, 20, "zero-permutation call overhead", || {
        let r = s2_vm::run::<true>(&w1.s2, w1_perm_fid_s2, &n0_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W1_call_n0", "pure", "n=0", "on", 1, 20, "zero-permutation call overhead", || {
        let r = s2b_vm::run::<true>(&w1.s2b_pure, w1_perm_fid_s2b, &n0_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W1_call_n0", "standard", "n=0", "off", 1, 20, "zero-permutation FFI call overhead", || {
        black_box(w1.s3.call_w1_perm(perm_a, 0).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W1_call_n0", "standard", "n=0", "on", 1, 20, "zero-permutation FFI call overhead with fuel", || {
        black_box(w1.s3.call_w1_perm_fuel(perm_a, 0, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W1_call_n0", "standard", "n=0", "none", 1, 20, "zero-permutation JIT call overhead", || {
        black_box(w1.s4.call_w1_perm(perm_a, 0).unwrap());
    });

    // ---- W2: field modmul chain and secp256k1 scalar multiplication ----
    let modmul_n: u64 = 10;
    let mod_args = vec![val_a32(pm1), val_a32(pm1), Val::U64(modmul_n)];
    let mod_fid_s1 = w2.prog.func_id("w2_modmul_chain").ok_or("w2_modmul_chain missing")?;
    let mod_fid_s2 = w2.s2.func_id("w2_modmul_chain").ok_or("w2_modmul_chain s2 missing")?;
    let mod_fid_s2b = w2.s2b_pure.func_id("w2_modmul_chain").ok_or("w2_modmul_chain s2b missing")?;
    let mod_fid_pre = w2.s2b_pre.func_id("w2_modmul_chain").ok_or("w2_modmul_chain pre missing")?;

    record_timing(&mut timings, "S0_native", "W2_modmul", "standard", "n=10", "none", modmul_n, 20, "native Rust baseline; 10 field multiplications", || {
        black_box(native::w2::w2_modmul_chain(pm1, pm1, modmul_n));
    });
    record_timing(&mut timings, "S1_ast", "W2_modmul", "standard", "n=10", "off", modmul_n, 20, "fuel counter disabled", || {
        let r = s1_interp::run::<false>(&w2.prog, mod_fid_s1, &mod_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S1_ast", "W2_modmul", "standard", "n=10", "on", modmul_n, 20, "fuel counter enabled", || {
        let r = s1_interp::run::<true>(&w2.prog, mod_fid_s1, &mod_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W2_modmul", "standard", "n=10", "off", modmul_n, 20, "fuel counter disabled", || {
        let r = s2_vm::run::<false>(&w2.s2, mod_fid_s2, &mod_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W2_modmul", "standard", "n=10", "on", modmul_n, 20, "fuel counter enabled", || {
        let r = s2_vm::run::<true>(&w2.s2, mod_fid_s2, &mod_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_modmul", "pure", "n=10", "off", modmul_n, 20, "gas metering disabled; no precompiles", || {
        let r = s2b_vm::run::<false>(&w2.s2b_pure, mod_fid_s2b, &mod_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_modmul", "pure", "n=10", "on", modmul_n, 20, "gas metering enabled; no precompiles", || {
        let r = s2b_vm::run::<true>(&w2.s2b_pure, mod_fid_s2b, &mod_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_modmul", "precompiles_evidence", "n=10", "off", modmul_n, 20, "EVIDENCE ONLY: SECP256K1_MULMOD precompile; not initial design", || {
        let r = s2b_vm::run::<false>(&w2.s2b_pre, mod_fid_pre, &mod_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_modmul", "precompiles_evidence", "n=10", "on", modmul_n, 20, "EVIDENCE ONLY: SECP256K1_MULMOD precompile; not initial design", || {
        let r = s2b_vm::run::<true>(&w2.s2b_pre, mod_fid_pre, &mod_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W2_modmul", "standard", "n=10", "off", modmul_n, 20, "unchecked Rust core_code path", || {
        black_box(w2.s3.call_w2_modmul_chain(pm1, pm1, modmul_n).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W2_modmul", "standard", "n=10", "on", modmul_n, 20, "fuel-checked core_checked path", || {
        black_box(w2.s3.call_w2_modmul_chain_fuel(pm1, pm1, modmul_n, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W2_modmul", "standard", "n=10", "none", modmul_n, 20, "Cranelift JIT prototype; no fuel/gas metering", || {
        black_box(w2.s4.call_w2_modmul_chain(pm1, pm1, modmul_n).unwrap());
    });

    let sm_args = vec![val_a32(k), val_a32(gx), val_a32(gy)];
    let sm_fid_s1 = w2.prog.func_id("w2_scalarmult").ok_or("w2_scalarmult missing")?;
    let sm_fid_s2 = w2.s2.func_id("w2_scalarmult").ok_or("w2_scalarmult s2 missing")?;
    let sm_fid_s2b = w2.s2b_pure.func_id("w2_scalarmult").ok_or("w2_scalarmult s2b missing")?;
    let sm_fid_pre = w2.s2b_pre.func_id("w2_scalarmult").ok_or("w2_scalarmult pre missing")?;

    record_timing(&mut timings, "S0_native", "W2_scalarmult", "standard", "k=deadbeef", "none", 1, 50, "native Rust baseline; secp256k1 G*k", || {
        black_box(native::w2::w2_scalarmult(k, gx, gy));
    });
    record_timing(&mut timings, "S1_ast", "W2_scalarmult", "standard", "k=deadbeef", "off", 1, 50, "fuel counter disabled", || {
        let r = s1_interp::run::<false>(&w2.prog, sm_fid_s1, &sm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S1_ast", "W2_scalarmult", "standard", "k=deadbeef", "on", 1, 50, "fuel counter enabled", || {
        let r = s1_interp::run::<true>(&w2.prog, sm_fid_s1, &sm_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W2_scalarmult", "standard", "k=deadbeef", "off", 1, 50, "fuel counter disabled", || {
        let r = s2_vm::run::<false>(&w2.s2, sm_fid_s2, &sm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W2_scalarmult", "standard", "k=deadbeef", "on", 1, 50, "fuel counter enabled", || {
        let r = s2_vm::run::<true>(&w2.s2, sm_fid_s2, &sm_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_scalarmult", "pure", "k=deadbeef", "off", 1, 50, "gas metering disabled; no precompiles", || {
        let r = s2b_vm::run::<false>(&w2.s2b_pure, sm_fid_s2b, &sm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_scalarmult", "pure", "k=deadbeef", "on", 1, 50, "gas metering enabled; no precompiles", || {
        let r = s2b_vm::run::<true>(&w2.s2b_pure, sm_fid_s2b, &sm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_scalarmult", "precompiles_evidence", "k=deadbeef", "off", 1, 50, "EVIDENCE ONLY: SECP256K1_MULMOD precompile; not initial design", || {
        let r = s2b_vm::run::<false>(&w2.s2b_pre, sm_fid_pre, &sm_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W2_scalarmult", "precompiles_evidence", "k=deadbeef", "on", 1, 50, "EVIDENCE ONLY: SECP256K1_MULMOD precompile; not initial design", || {
        let r = s2b_vm::run::<true>(&w2.s2b_pre, sm_fid_pre, &sm_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W2_scalarmult", "standard", "k=deadbeef", "off", 1, 50, "unchecked Rust core_code path", || {
        black_box(w2.s3.call_w2_scalarmult(k, gx, gy).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W2_scalarmult", "standard", "k=deadbeef", "on", 1, 50, "fuel-checked core_checked path", || {
        black_box(w2.s3.call_w2_scalarmult_fuel(k, gx, gy, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W2_scalarmult", "standard", "k=deadbeef", "none", 1, 50, "Cranelift JIT prototype; no fuel/gas metering", || {
        black_box(w2.s4.call_w2_scalarmult(k, gx, gy).unwrap());
    });

    // ---- W3: WOTS+-like hash chain ----
    let seed = [0u8; 32];
    let chain_sample_n: u64 = 100;
    let chain_full_n: u64 = 100_000;
    let chain_args = vec![val_a8(seed), Val::U64(chain_sample_n)];
    let chain_fid_s1 = w3.prog.func_id("w3_chain").ok_or("w3_chain missing")?;
    let chain_fid_s2 = w3.s2.func_id("w3_chain").ok_or("w3_chain s2 missing")?;
    let chain_fid_s2b = w3.s2b_pure.func_id("w3_chain").ok_or("w3_chain s2b missing")?;
    let chain_fid_pre = w3.s2b_pre.func_id("w3_chain").ok_or("w3_chain pre missing")?;

    record_timing(&mut timings, "S0_native", "W3_chain", "standard", "n=100", "none", chain_sample_n, 20, "native Rust baseline; sample n=100, per-hash units", || {
        black_box(native::w3::w3_chain(seed, chain_sample_n));
    });
    record_timing(&mut timings, "S1_ast", "W3_chain", "standard", "n=100", "off", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; fuel disabled", || {
        let r = s1_interp::run::<false>(&w3.prog, chain_fid_s1, &chain_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S1_ast", "W3_chain", "standard", "n=100", "on", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; fuel enabled", || {
        let r = s1_interp::run::<true>(&w3.prog, chain_fid_s1, &chain_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W3_chain", "standard", "n=100", "off", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; fuel disabled", || {
        let r = s2_vm::run::<false>(&w3.s2, chain_fid_s2, &chain_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2_bytecode", "W3_chain", "standard", "n=100", "on", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; fuel enabled", || {
        let r = s2_vm::run::<true>(&w3.s2, chain_fid_s2, &chain_args, FUEL_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().0);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "pure", "n=100", "off", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; no precompiles; gas disabled", || {
        let r = s2b_vm::run::<false>(&w3.s2b_pure, chain_fid_s2b, &chain_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "pure", "n=100", "on", chain_sample_n, 20, "sample n=100; extrapolate for n=100000; no precompiles; gas enabled", || {
        let r = s2b_vm::run::<true>(&w3.s2b_pure, chain_fid_s2b, &chain_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "precompiles_evidence", "n=100", "off", chain_sample_n, 20, "sample n=100; EVIDENCE ONLY: KECCAK_F precompile", || {
        let r = s2b_vm::run::<false>(&w3.s2b_pre, chain_fid_pre, &chain_args, 0);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "precompiles_evidence", "n=100", "on", chain_sample_n, 20, "sample n=100; EVIDENCE ONLY: KECCAK_F precompile", || {
        let r = s2b_vm::run::<true>(&w3.s2b_pre, chain_fid_pre, &chain_args, GAS_LIMIT);
        assert!(r.is_ok());
        black_box(r.unwrap().val);
    });
    record_timing(&mut timings, "S3_transpile", "W3_chain", "standard", "n=100", "off", chain_sample_n, 20, "sample n=100; unchecked Rust core_code path", || {
        black_box(w3.s3.call_w3_chain(seed, chain_sample_n).unwrap());
    });
    record_timing(&mut timings, "S3_transpile", "W3_chain", "standard", "n=100", "on", chain_sample_n, 20, "sample n=100; fuel-checked core_checked path", || {
        black_box(w3.s3.call_w3_chain_fuel(seed, chain_sample_n, FUEL_LIMIT).unwrap());
    });
    #[cfg(feature = "s4")]
    record_timing(&mut timings, "S4_cranelift_jit", "W3_chain", "standard", "n=100", "none", chain_sample_n, 20, "sample n=100; Cranelift JIT prototype", || {
        black_box(w3.s4.call_w3_chain(seed, chain_sample_n).unwrap());
    });

    // Full 10^5 chain where feasible: native, transpiled Rust, and the precompile evidence variant.
    if !fast {
        let full_args = vec![val_a8(seed), Val::U64(chain_full_n)];
        record_timing(&mut timings, "S0_native", "W3_chain", "standard", "n=100000", "none", chain_full_n, 100, "full 10^5 WOTS+-like chain; native Rust baseline", || {
            black_box(native::w3::w3_chain(seed, chain_full_n));
        });
        record_timing(&mut timings, "S3_transpile", "W3_chain", "standard", "n=100000", "off", chain_full_n, 100, "full 10^5 chain; unchecked Rust core_code path", || {
            black_box(w3.s3.call_w3_chain(seed, chain_full_n).unwrap());
        });
        record_timing(&mut timings, "S3_transpile", "W3_chain", "standard", "n=100000", "on", chain_full_n, 100, "full 10^5 chain; fuel-checked core_checked path", || {
            black_box(w3.s3.call_w3_chain_fuel(seed, chain_full_n, FUEL_LIMIT).unwrap());
        });
        record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "precompiles_evidence", "n=100000", "on", chain_full_n, 100, "full 10^5 chain; EVIDENCE ONLY: KECCAK_F precompile", || {
            let r = s2b_vm::run::<true>(&w3.s2b_pre, chain_fid_pre, &full_args, GAS_LIMIT);
            assert!(r.is_ok());
            black_box(r.unwrap().val);
        });
        record_timing(&mut timings, "S2b_stack_vm", "W3_chain", "precompiles_evidence", "n=100000", "off", chain_full_n, 100, "full 10^5 chain; EVIDENCE ONLY: KECCAK_F precompile", || {
            let r = s2b_vm::run::<false>(&w3.s2b_pre, chain_fid_pre, &full_args, 0);
            assert!(r.is_ok());
            black_box(r.unwrap().val);
        });
        #[cfg(feature = "s4")]
        record_timing(&mut timings, "S4_cranelift_jit", "W3_chain", "standard", "n=100000", "none", chain_full_n, 100, "full 10^5 chain; Cranelift JIT prototype", || {
            black_box(w3.s4.call_w3_chain(seed, chain_full_n).unwrap());
        });
        // Exact counters for the full 10^5 chain on the precompile evidence variant.
        let full_run = s2b_vm::run_with_profile::<true>(&w3.s2b_pre, chain_fid_pre, &full_args, &default_profile)
            .map_err(|e| format!("W3 precompile full counter: {e:?}"))?;
        counters.push(CounterRow {
            tier: "S2b_stack_vm",
            workload: "W3_chain",
            variant: "precompiles_evidence",
            param: "n=100000".to_string(),
            bytecode_bytes: w3.s2b_pre.bytecode_size().to_string(),
            static_memory_bytes: w3.s2b_pre.memory_size.to_string(),
            instructions: String::new(),
            steps: full_run.steps.to_string(),
            gas_used: full_run.gas_used.to_string(),
            notes: "EVIDENCE ONLY: full 10^5 chain; KECCAK_F precompile".to_string(),
        });
        high_water.push(HighWaterRow {
            tier: "S2b_stack_vm",
            workload: "W3_chain",
            variant: "precompiles_evidence",
            param: "n=100000".to_string(),
            profile: default_profile.name.clone(),
            peak_stack_words: full_run.peak_stack_words,
            peak_call_frames: full_run.peak_call_frames,
            peak_memory_bytes: full_run.peak_memory_bytes,
            static_memory_bytes: w3.s2b_pre.memory_size,
            gas_used: full_run.gas_used,
            steps: full_run.steps,
            notes: "EVIDENCE ONLY: full 10^5 chain; KECCAK_F precompile".to_string(),
        });
        // S2b pure full chain is intentionally sampled at n=100 (extrapolation in analysis);
        // record it only if a user asks via a dedicated longer run in the future.
        let _ = full_args;
    }

    // ---- Counters: static sizes + steps/gas on one execution ----
    let mut add_s2b_counter = |tier: &'static str, wl: &'static str, variant: &'static str, param: &str, module: &S2bModule, fid: usize, args: &[Val], gas: bool, note: &str| -> Result<(), String> {
        let r = if gas {
            s2b_vm::run_with_profile::<true>(module, fid, args, &default_profile).map_err(|e| format!("{wl} {variant} gas run: {e:?}"))?
        } else {
            s2b_vm::run_with_profile::<false>(module, fid, args, &default_profile).map_err(|e| format!("{wl} {variant} nogas run: {e:?}"))?
        };
        let (steps, gas_used) = if gas { (r.steps.to_string(), r.gas_used.to_string()) } else { (String::new(), String::new()) };
        counters.push(CounterRow {
            tier,
            workload: wl,
            variant,
            param: param.to_string(),
            bytecode_bytes: module.bytecode_size().to_string(),
            static_memory_bytes: module.memory_size.to_string(),
            instructions: String::new(),
            steps,
            gas_used,
            notes: note.to_string(),
        });
        if gas {
            high_water.push(HighWaterRow {
                tier,
                workload: wl,
                variant,
                param: param.to_string(),
                profile: default_profile.name.clone(),
                peak_stack_words: r.peak_stack_words,
                peak_call_frames: r.peak_call_frames,
                peak_memory_bytes: r.peak_memory_bytes,
                static_memory_bytes: module.memory_size,
                gas_used: r.gas_used,
                steps: r.steps,
                notes: note.to_string(),
            });
        }
        Ok(())
    };

    add_s2b_counter("S2b_stack_vm", "W1_perm", "pure", "n=5", &w1.s2b_pure, w1_perm_fid_s2b, &perm_args, true, "gas used for n=5 permutations; bytecode/memory are whole-module")?;
    add_s2b_counter("S2b_stack_vm", "W1_perm", "precompiles_evidence", "n=5", &w1.s2b_pre, w1_perm_fid_pre, &perm_args, true, "EVIDENCE ONLY")?;
    add_s2b_counter("S2b_stack_vm", "W1_sha3_abc", "pure", "len=3", &w1.s2b_pure, sha_fid_s2b, &sha_args, true, "gas used for sha3_256(\"abc\")")?;
    add_s2b_counter("S2b_stack_vm", "W1_sha3_abc", "precompiles_evidence", "len=3", &w1.s2b_pre, sha_fid_pre, &sha_args, true, "EVIDENCE ONLY")?;
    add_s2b_counter("S2b_stack_vm", "W2_modmul", "pure", "n=10", &w2.s2b_pure, mod_fid_s2b, &mod_args, true, "gas used for 10 field multiplications")?;
    add_s2b_counter("S2b_stack_vm", "W2_modmul", "precompiles_evidence", "n=10", &w2.s2b_pre, mod_fid_pre, &mod_args, true, "EVIDENCE ONLY")?;
    add_s2b_counter("S2b_stack_vm", "W2_scalarmult", "pure", "k=deadbeef", &w2.s2b_pure, sm_fid_s2b, &sm_args, true, "gas used for secp256k1 G*deadbeef")?;
    add_s2b_counter("S2b_stack_vm", "W2_scalarmult", "precompiles_evidence", "k=deadbeef", &w2.s2b_pre, sm_fid_pre, &sm_args, true, "EVIDENCE ONLY")?;
    add_s2b_counter("S2b_stack_vm", "W3_chain", "pure", "n=100", &w3.s2b_pure, chain_fid_s2b, &chain_args, true, "sample n=100; gas/steps for 100 hashes")?;
    add_s2b_counter("S2b_stack_vm", "W3_chain", "precompiles_evidence", "n=100", &w3.s2b_pre, chain_fid_pre, &chain_args, true, "EVIDENCE ONLY; sample n=100")?;

    // S1/S2 steps from fuel-enabled run (steps == fuel consumed).
    let mut add_interp_counter = |tier: &'static str, wl: &'static str, param: &str, steps: u64| {
        counters.push(CounterRow {
            tier,
            workload: wl,
            variant: "standard",
            param: param.to_string(),
            bytecode_bytes: String::new(),
            static_memory_bytes: String::new(),
            instructions: String::new(),
            steps: steps.to_string(),
            gas_used: String::new(),
            notes: "steps = fuel units consumed (fuel counter on)".to_string(),
        });
    };
    add_interp_counter("S1_ast", "W1_perm", "n=5", s1_interp::run::<true>(&w1.prog, w1_perm_fid_s1, &perm_args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?);
    add_interp_counter("S1_ast", "W1_sha3_abc", "len=3", s1_interp::run::<true>(&w1.prog, sha_fid_s1, &sha_args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?);
    add_interp_counter("S1_ast", "W2_modmul", "n=10", s1_interp::run::<true>(&w2.prog, mod_fid_s1, &mod_args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?);
    add_interp_counter("S1_ast", "W2_scalarmult", "k=deadbeef", s1_interp::run::<true>(&w2.prog, sm_fid_s1, &sm_args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?);
    add_interp_counter("S1_ast", "W3_chain", "n=100", s1_interp::run::<true>(&w3.prog, chain_fid_s1, &chain_args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?);

    let mut add_s2_counter = |wl: &'static str, prog_s2: &s2_vm::CompiledProgram, fid: usize, args: &[Val], param: &str| -> Result<(), String> {
        let steps = s2_vm::run::<true>(prog_s2, fid, args, FUEL_LIMIT).map(|x| x.1).map_err(|e| format!("{e:?}"))?;
        counters.push(CounterRow {
            tier: "S2_bytecode",
            workload: wl,
            variant: "standard",
            param: param.to_string(),
            bytecode_bytes: String::new(),
            static_memory_bytes: String::new(),
            instructions: s2_instruction_count(prog_s2).to_string(),
            steps: steps.to_string(),
            gas_used: String::new(),
            notes: "steps = fuel units consumed; instructions = whole-module instruction count".to_string(),
        });
        Ok(())
    };
    add_s2_counter("W1_perm", &w1.s2, w1_perm_fid_s2, &perm_args, "n=5")?;
    add_s2_counter("W1_sha3_abc", &w1.s2, sha_fid_s2, &sha_args, "len=3")?;
    add_s2_counter("W2_modmul", &w2.s2, mod_fid_s2, &mod_args, "n=10")?;
    add_s2_counter("W2_scalarmult", &w2.s2, sm_fid_s2, &sm_args, "k=deadbeef")?;
    add_s2_counter("W3_chain", &w3.s2, chain_fid_s2, &chain_args, "n=100")?;

    fs::write(out_dir.join("timings.csv"), "").map_err(|e| e.to_string())?;
    // SLH-DSA-128s-sized static-buffer footprint proxy (S2b pure bytecode).
    {
        let slh_src = include_str!("../../programs/slh_proxy.mbt");
        let slh_prog = load_program(slh_src)?;
        let slh_mod = compile_s2b(&slh_prog, false).map_err(|e| format!("slh_proxy s2b: {e}"))?;
        s2b_vm::validate_module_with_profile(&slh_mod, &default_profile).map_err(|e| format!("slh_proxy validate: {e}"))?;
        let slh_fid = slh_mod.func_id("slh_proxy").ok_or("slh_proxy entry missing")?;
        let slh_args = vec![Val::U64(0)];
        let r = s2b_vm::run_with_profile::<true>(&slh_mod, slh_fid, &slh_args, &default_profile)
            .map_err(|e| format!("slh_proxy run: {e:?}"))?;
        let note = "SLH-DSA-128s-sized static-buffer footprint proxy (not a signature); touches every array byte";
        counters.push(CounterRow {
            tier: "S2b_stack_vm",
            workload: "SLH_proxy",
            variant: "pure",
            param: "seed=0".to_string(),
            bytecode_bytes: slh_mod.bytecode_size().to_string(),
            static_memory_bytes: slh_mod.memory_size.to_string(),
            instructions: String::new(),
            steps: r.steps.to_string(),
            gas_used: r.gas_used.to_string(),
            notes: note.to_string(),
        });
        high_water.push(HighWaterRow {
            tier: "S2b_stack_vm",
            workload: "SLH_proxy",
            variant: "pure",
            param: "seed=0".to_string(),
            profile: default_profile.name.clone(),
            peak_stack_words: r.peak_stack_words,
            peak_call_frames: r.peak_call_frames,
            peak_memory_bytes: r.peak_memory_bytes,
            static_memory_bytes: slh_mod.memory_size,
            gas_used: r.gas_used,
            steps: r.steps,
            notes: note.to_string(),
        });
    }

    write_timings(&out_dir.join("timings.csv"), &timings)?;
    write_counters(&out_dir.join("counters.csv"), &counters)?;
    write_high_water(&out_dir.join("high_water_marks.csv"), &high_water)?;
    write_profiles(&out_dir.join("profiles.csv"))?;
    run_s3_compile_cmd(out_dir)?;
    #[cfg(feature = "s4")]
    run_s4_compile_cmd(out_dir)?;
    println!("wrote {} timing rows, {} counter rows, {} high-water rows to {}", timings.len(), counters.len(), high_water.len(), out_dir.display());
    Ok(())
}

#[cfg(feature = "s4")]
fn run_s4_compile_cmd(out_dir: &Path) -> Result<(), String> {
    let programs = [
        ("w1", include_str!("../../programs/w1.mbt")),
        ("w2", include_str!("../../programs/w2.mbt")),
        ("w3", include_str!("../../programs/w3.mbt")),
    ];
    let mut rows = vec!["program,attempt,compile_us,notes".to_string()];
    for (name, src) in programs {
        let prog = load_program(src)?;
        for attempt in 1..=3u32 {
            let t0 = Instant::now();
            let jit = s4_jit::compile(&prog)?;
            let us = t0.elapsed().as_micros();
            drop(jit);
            rows.push(format!("{name},{attempt},{us},Cranelift JIT compile only (no disk cache)"));
        }
    }
    fs::write(out_dir.join("s4_compile.csv"), rows.join("\n") + "\n").map_err(|e| e.to_string())?;
    println!("wrote s4 compile rows to {}", out_dir.join("s4_compile.csv").display());
    Ok(())
}

fn run_s3_compile_cmd(out_dir: &Path) -> Result<(), String> {
    let programs = [
        ("w1", include_str!("../../programs/w1.mbt")),
        ("w2", include_str!("../../programs/w2.mbt")),
        ("w3", include_str!("../../programs/w3.mbt")),
    ];
    let mut rows: Vec<String> = Vec::new();
    rows.push("program,opt_level,cache_state,attempt,time_us,source_bytes,source_lines,dylib_size_bytes,notes".to_string());
    for (name, src) in programs {
        let prog = load_program(src)?;
        for attempt in 1..=3u32 {
            let (lib, info) = s3_transpile::compile_cold(&prog, 3)?;
            rows.push(format!(
                "{name},3,cold,{attempt},{},{},{},{},rustc cdylib opt-level=3",
                info.compile_time.as_micros(),
                info.source_bytes,
                info.source_lines,
                info.dylib_size
            ));
            drop(lib);
        }
        // Warm cache hits: compile_cached finds the content-addressed dylib and loads it.
        let (lib0, _info0) = s3_transpile::compile_cached(&prog, 3)?;
        drop(lib0);
        for attempt in 1..=5u32 {
            let t0 = Instant::now();
            let (lib, info) = s3_transpile::compile_cached(&prog, 3)?;
            let us = t0.elapsed().as_micros();
            rows.push(format!(
                "{name},3,warm,{attempt},{},{},{},{},cache_hit={} (includes content hash + dlopen)",
                us,
                info.source_bytes,
                info.source_lines,
                info.dylib_size,
                info.cache_hit
            ));
            drop(lib);
        }
    }
    fs::write(out_dir.join("s3_compile.csv"), rows.join("\n") + "\n").map_err(|e| e.to_string())?;
    println!("wrote s3 compile rows to {}", out_dir.join("s3_compile.csv").display());
    Ok(())
}

fn run_edge_cmd(out_dir: &Path) -> Result<(), String> {
    use compile_spike::edge;
    let rows = edge::run_directed()?;
    let mut out = String::from("name,seed,s1,s2,s2b,s3,expected,ok\n");
    let mut all_ok = true;
    for r in &rows {
        if !r.ok {
            all_ok = false;
        }
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            csv_field(&r.name),
            r.seed,
            csv_field(&r.s1),
            csv_field(&r.s2),
            csv_field(&r.s2b),
            csv_field(&r.s3),
            csv_field(&r.expected),
            r.ok
        ));
    }
    fs::write(out_dir.join("directed_equivalence.csv"), out).map_err(|e| e.to_string())?;
    let rep = edge::run_precompile_equivalence()?;
    let mut pout = String::from("key,value\n");
    let mut add = |k: &str, v: String| pout.push_str(&format!("{},{}\n", csv_field(k), csv_field(&v)));
    add("keccak_states_checked", rep.keccak_states_checked.to_string());
    add("keccak_mismatches", rep.keccak_mismatches.to_string());
    add("fp_mul_pairs_checked", rep.fp_mul_pairs_checked.to_string());
    add("fp_mul_mismatches", rep.fp_mul_mismatches.to_string());
    add("pure_fp_mul_gas_per_op", rep.pure_fp_mul_gas_per_op.to_string());
    add("precompile_fp_mul_gas_per_op", rep.precompile_fp_mul_gas_per_op.to_string());
    add("pure_keccak_gas_per_perm", rep.pure_keccak_gas_per_perm.to_string());
    add("precompile_keccak_gas_per_perm", rep.precompile_keccak_gas_per_perm.to_string());
    add("notes", rep.notes.clone());
    fs::write(out_dir.join("precompile_equivalence.csv"), pout).map_err(|e| e.to_string())?;
    println!("wrote {} directed rows and precompile report to {}", rows.len(), out_dir.display());
    if all_ok && rep.keccak_mismatches == 0 && rep.fp_mul_mismatches == 0 {
        Ok(())
    } else {
        Err("directed or precompile equivalence failure".to_string())
    }
}

fn run_diff_cmd(out_dir: &Path, programs: u64, inputs: usize, start: u64) -> Result<(), String> {
    let rep = diffgen::run_diff(programs, inputs, start, false);
    let mut out = String::from("program,trap_mode,seed,s1,s2,s2b,s3\n");
    for r in &rep.rows {
        out.push_str(&format!(
            "{},{},{:#x},{},{},{},{}\n",
            r.program, r.trap_mode, r.seed, r.s1, r.s2, r.s2b, r.s3
        ));
    }
    fs::write(out_dir.join("differential.csv"), out).map_err(|e| e.to_string())?;
    let mut summary = String::from("key,value\n");
    let mut add = |k: &str, v: String| summary.push_str(&format!("{},{}\n", csv_field(k), csv_field(&v)));
    add("programs", rep.programs.to_string());
    add("inputs_per_program", rep.inputs_per_program.to_string());
    add("total_runs", rep.total_runs.to_string());
    add("traps", rep.traps.to_string());
    add("mismatches", rep.mismatches.len().to_string());
    add("s3_compile_errors", rep.s3_compile_errors.len().to_string());
    add("generator_note", rep.generator_note.clone());
    add("inputs_note", "seeds are the first K of [0, 1, 0xdeadbeefcafef00d, 0xffffffffffffffff, 0x0123456789abcdef]".to_string());
    fs::write(out_dir.join("differential_summary.csv"), summary).map_err(|e| e.to_string())?;
    println!(
        "diff: programs={} runs={} traps={} mismatches={} s3_errors={}",
        rep.programs,
        rep.total_runs,
        rep.traps,
        rep.mismatches.len(),
        rep.s3_compile_errors.len()
    );
    for m in rep.mismatches.iter().take(3) {
        eprintln!("MISMATCH: {m}");
    }
    for e in rep.s3_compile_errors.iter().take(3) {
        eprintln!("S3 ERROR: {e}");
    }
    if rep.mismatches.is_empty() && rep.s3_compile_errors.is_empty() {
        Ok(())
    } else {
        Err("differential mismatches or S3 compile errors".to_string())
    }
}
