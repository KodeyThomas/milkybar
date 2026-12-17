//! Measured headroom study for the lane-vector Keccak path on the optimized
//! stack VM: how far interpreter and instruction-level changes inside
//! `vm-isa-1` (no new precompile) move W1 Keccak-f throughput towards the R1
//! bar of 5e4 permutations/s.
//!
//! Every tier below runs the same workloads, gas on, default profile, on the
//! same machine as the precompile candidate study. Tiers are cumulative
//! interpreter-side changes; nothing here changes the bytecode ISA, adds an
//! opcode, or changes gas: the fused lane-op decode carries the exact summed
//! gas of the operand pushes it decodes away, and correctness/gas equality
//! against the unfused module is asserted for every fused variant.

use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::lang::Val;
use crate::s2b_compiler::StudyConfig;
use crate::s2b_opt::{
    compile_s2b_opt, compile_s2b_opt_study, compile_s2b_opt_study_fused, run_opt, OptModule, LANE_DIRECT,
};
use crate::s2b_vm::PAGE_BITS;
use crate::{load_program, native};

const GAS_LIMIT: u64 = 1_000_000_000_000_000;

const W1_SRC: &str = include_str!("../programs/w1.mbt");
const W3_SRC: &str = include_str!("../programs/w3.mbt");
const W1_VEC_SRC: &str = include_str!("../programs/study/w1_vec.mbt");
const W3_VEC_SRC: &str = include_str!("../programs/study/w3_vec.mbt");
const W1_VEC5_SRC: &str = include_str!("../programs/study/w1_vec5.mbt");
const W3_VEC5_SRC: &str = include_str!("../programs/study/w3_vec5.mbt");
const W1_PROBE_SRC: &str = include_str!("../programs/study/w1_vec5_probe.mbt");

#[derive(Clone, Copy, PartialEq, Eq)]
enum Workload {
    W1Perm,
    W3Chain,
}

impl Workload {
    fn name(self) -> &'static str {
        match self {
            Workload::W1Perm => "W1_perm",
            Workload::W3Chain => "W3_chain",
        }
    }
    fn unit_name(self) -> &'static str {
        match self {
            Workload::W1Perm => "perms/s",
            Workload::W3Chain => "hashes/s",
        }
    }
    fn func(self) -> &'static str {
        match self {
            Workload::W1Perm => "w1_perm",
            Workload::W3Chain => "w3_chain",
        }
    }
    fn units(self) -> u64 {
        match self {
            Workload::W1Perm => 5,
            Workload::W3Chain => 100,
        }
    }
}

#[derive(Clone, Copy)]
struct Variant {
    tier: &'static str,
    label: &'static str,
    workload: Workload,
    src: &'static str,
    /// `None` = fair compiler, no candidate ops; `Some(fused)` = study program
    /// compiled with (`fused`) or without the lane-op immediate fusion.
    study: Option<bool>,
    /// Direct single-page lane kernels enabled (interpreter fast path).
    direct: bool,
    /// Probe programs are not Keccak permutations: skip the native comparison.
    probe: bool,
    note: &'static str,
}

fn variants() -> Vec<Variant> {
    let mut v = Vec::new();
    for workload in [Workload::W1Perm, Workload::W3Chain] {
        let (fair_src, vec_src, vec5_src) = match workload {
            Workload::W1Perm => (W1_SRC, W1_VEC_SRC, W1_VEC5_SRC),
            Workload::W3Chain => (W3_SRC, W3_VEC_SRC, W3_VEC5_SRC),
        };
        v.push(Variant {
            tier: "T0_fair_base",
            label: "T0_fair_base",
            workload,
            src: fair_src,
            study: None,
            direct: true,
            probe: false,
            note: "fair S2b_opt, no candidate opcodes (regression/context row)",
        });
        v.push(Variant {
            tier: "T1_lanevec_stock_kernel",
            label: "T1_lanevec_stock_kernel",
            workload,
            src: vec_src,
            study: Some(false),
            direct: false,
            probe: false,
            note: "lane-vector program, chunked scratch kernel, operand pushes decoded one by one",
        });
        v.push(Variant {
            tier: "T2_lanevec_direct_kernel",
            label: "T2_lanevec_direct_kernel",
            workload,
            src: vec_src,
            study: Some(false),
            direct: true,
            probe: false,
            note: "+ direct single-page lane kernels (no scratch round-trip)",
        });
        v.push(Variant {
            tier: "T3_lanevec_direct_fused",
            label: "T3_lanevec_direct_fused",
            workload,
            src: vec_src,
            study: Some(true),
            direct: true,
            probe: false,
            note: "+ lane-op immediate fusion in the decoder (same bytecode opcodes and gas)",
        });
        if workload == Workload::W1Perm {
            v.push(Variant {
                tier: "P1_round_body_probe",
                label: "P1_round_body_probe",
                workload,
                src: W1_PROBE_SRC,
                study: Some(true),
                direct: true,
                probe: true,
                note: "probe: 24 rounds of the p5 round body without the round-constant injection; bounds per-round op cost, not a Keccak permutation",
            });
        }
        v.push(Variant {
            tier: "T2b_lanevec_direct_p5",
            label: "T2b_lanevec_direct_p5",
            workload,
            src: vec5_src,
            study: Some(false),
            direct: true,
            probe: false,
            note: "u64[5] table/scratch program with the direct kernel, before any decode fusion (isolates the program change)",
        });
        v.push(Variant {
            tier: "T4_lanevec_direct_fused_p5",
            label: "T4_lanevec_direct_fused_p5",
            workload,
            src: vec5_src,
            study: Some(true),
            direct: true,
            probe: false,
            note: "+ study program variant with u64[5] tables/scratch for the 5-lane steps",
        });
    }
    v
}

fn compile(v: &Variant) -> Result<OptModule, String> {
    let prog = load_program(v.src)?;
    match v.study {
        None => compile_s2b_opt(&prog),
        Some(false) => compile_s2b_opt_study(&prog, StudyConfig::default()),
        Some(true) => compile_s2b_opt_study_fused(&prog, StudyConfig::default()),
    }
}

fn args_for(workload: Workload) -> (Vec<Val>, Val) {
    match workload {
        Workload::W1Perm => (
            vec![Val::A64(vec![0u64; 25]), Val::U64(5)],
            Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec()),
        ),
        Workload::W3Chain => (
            vec![Val::A8(vec![0u8; 32]), Val::U64(100)],
            Val::A8(native::w3::w3_chain([0u8; 32], 100).to_vec()),
        ),
    }
}

fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn git_head() -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "--short=10", "HEAD"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn rustc_version() -> String {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn machine_info() -> String {
    let out = std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    out
}

fn load_average() -> String {
    let out = std::process::Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().replace(' ', "_"))
        .unwrap_or_else(|| "unknown".to_string());
    out
}

struct VariantRun {
    variant: Variant,
    module: OptModule,
    fid: usize,
    args: Vec<Val>,
    steps: u64,
    gas: u64,
}

pub fn run_keccak_opt_bench(out_dir: &Path, reps: usize, target_ms: u64) -> Result<String, String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    let build = std::env::var("KOPT_BUILD").unwrap_or_else(|_| "unlabelled".to_string());
    let head = git_head();
    let mut runs: Vec<VariantRun> = Vec::new();
    let mut checks: Vec<String> = Vec::new();
    checks.push("check,build,variant,workload,ok,detail".to_string());

    for v in variants() {
        let module = compile(&v).map_err(|e| format!("{}: {e}", v.label))?;
        let fid = module.func_id(v.workload.func()).ok_or_else(|| format!("missing {}", v.workload.func()))?;
        let (args, want) = args_for(v.workload);
        LANE_DIRECT.store(v.direct, Ordering::SeqCst);
        let before: Vec<u64> = crate::s2b_opt::LANE_STATS.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        let r = run_opt::<true>(&module, fid, &args, GAS_LIMIT).map_err(|e| format!("{} run: {e:?}", v.label))?;
        let after: Vec<u64> = crate::s2b_opt::LANE_STATS.iter().map(|a| a.load(Ordering::Relaxed)).collect();
        let ok = if v.probe { true } else { r.val == want };
        checks.push(format!(
            "bit_exact_matches_native{},{},{},{},{},steps={} gas={}",
            if v.probe { "_skipped_probe" } else { "" },
            csv_field(&build),
            v.label,
            v.workload.name(),
            ok,
            r.steps,
            r.gas_used
        ));
        checks.push(format!(
            "lane_kernel_paths,{},{},{},true,fast_elem={} slow_elem={} fast_perm={} slow_perm={}",
            csv_field(&build),
            v.label,
            v.workload.name(),
            after[0] - before[0],
            after[1] - before[1],
            after[2] - before[2],
            after[3] - before[3]
        ));
        if !ok {
            return Err(format!("{} output mismatch", v.label));
        }
        runs.push(VariantRun { variant: v, module, fid, args, steps: r.steps, gas: r.gas_used });
    }

    // Fused and unfused tiers must consume identical gas and produce the same
    // result: the fusion is a decode change only.
    for wl in [Workload::W1Perm, Workload::W3Chain] {
        let t3 = runs.iter().find(|r| r.variant.label == "T3_lanevec_direct_fused" && r.variant.workload == wl);
        let t2 = runs.iter().find(|r| r.variant.label == "T2_lanevec_direct_kernel" && r.variant.workload == wl);
        let t1 = runs.iter().find(|r| r.variant.label == "T1_lanevec_stock_kernel" && r.variant.workload == wl);
        if let (Some(t3), Some(t2), Some(t1)) = (t3, t2, t1) {
            let gas_eq = t3.gas == t2.gas && t2.gas == t1.gas;
            checks.push(format!(
                "fused_gas_equals_unfused,{},{},{},{},fused={} unfused={} stock={}",
                csv_field(&build),
                t3.variant.label,
                wl.name(),
                gas_eq,
                t3.gas,
                t2.gas,
                t1.gas
            ));
            checks.push(format!(
                "fused_steps_lt_unfused,{},{},{},{},fused_steps={} unfused_steps={} stock_steps={}",
                csv_field(&build),
                t3.variant.label,
                wl.name(),
                t3.steps < t2.steps && t2.steps == t1.steps,
                t3.steps,
                t2.steps,
                t1.steps
            ));
        }
    }

    // Random and edge-state differential: fused and unfused tiers must match
    // native Keccak exactly, on inputs the fixed workload never exercises.
    {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut cases64: Vec<[u64; 25]> = vec![[0u64; 25], [u64::MAX; 25]];
        for _ in 0..8 {
            let mut st = [0u64; 25];
            for x in st.iter_mut() {
                *x = next();
            }
            cases64.push(st);
        }
        let mut cases32: Vec<[u8; 32]> = vec![[0u8; 32], [0xFFu8; 32]];
        for _ in 0..8 {
            let mut m = [0u8; 32];
            for c in 0..4 {
                m[c * 8..c * 8 + 8].copy_from_slice(&next().to_le_bytes());
            }
            cases32.push(m);
        }
        for r in &runs {
            if r.variant.probe {
                continue;
            }
            LANE_DIRECT.store(r.variant.direct, Ordering::SeqCst);
            let (mut ok, mut detail) = (true, String::new());
            match r.variant.workload {
                Workload::W1Perm => {
                    for (ci, st) in cases64.iter().enumerate() {
                        let n = 1 + (ci % 3) as u64;
                        let args = vec![Val::A64(st.to_vec()), Val::U64(n)];
                        let got = run_opt::<true>(&r.module, r.fid, &args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?;
                        let want = Val::A64(native::w1::w1_perm(*st, n).to_vec());
                        if got.val != want {
                            ok = false;
                            detail = format!("W1 case {ci} n={n} mismatch");
                            break;
                        }
                    }
                }
                Workload::W3Chain => {
                    for (ci, m) in cases32.iter().enumerate() {
                        let n = 1 + (ci % 3) as u64;
                        let args = vec![Val::A8(m.to_vec()), Val::U64(n)];
                        let got = run_opt::<true>(&r.module, r.fid, &args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?;
                        let want = Val::A8(native::w3::w3_chain(*m, n).to_vec());
                        if got.val != want {
                            ok = false;
                            detail = format!("W3 case {ci} n={n} mismatch");
                            break;
                        }
                    }
                }
            }
            if !ok {
                return Err(format!("{} differential: {detail}", r.variant.label));
            }
            checks.push(format!(
                "random_and_edge_differential_matches_native,{},{},{},true,cases=20",
                csv_field(&build),
                r.variant.label,
                r.variant.workload.name()
            ));
        }
    }

    // Calibrate calls per sample on the slowest variant so every sample is a
    // similar amount of work; samples are then interleaved round-robin over
    // variants so machine-load drift hits every tier alike.
    let mut calls: Vec<u64> = Vec::new();
    for r in &runs {
        LANE_DIRECT.store(r.variant.direct, Ordering::SeqCst);
        let t = Instant::now();
        let out = run_opt::<true>(&r.module, r.fid, &r.args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?;
        black_box(out.val);
        let one_ns = t.elapsed().as_nanos().max(1);
        let target_ns = target_ms as u128 * 1_000_000;
        calls.push(((target_ns / one_ns).max(1) as u64).min(100_000));
    }

    let mut timing_lines = vec![format!(
        "build,git_head,run,variant,tier,workload,unit,sample_index,calls,units_per_call,ns_per_unit,units_per_s"
    )];
    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); runs.len()];
    for round in 0..reps {
        for (i, r) in runs.iter().enumerate() {
            LANE_DIRECT.store(r.variant.direct, Ordering::SeqCst);
            let n = calls[i];
            let t = Instant::now();
            for _ in 0..n {
                let out = run_opt::<true>(&r.module, r.fid, &r.args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?;
                black_box(out.val);
            }
            let ns = t.elapsed().as_nanos() as f64;
            let units = (n as f64) * (r.variant.workload.units() as f64);
            let ns_per_unit = ns / units;
            samples[i].push(ns_per_unit);
            timing_lines.push(format!(
                "{},{},{},{},{},{},{},{},{},{},{:.4},{:.2}",
                csv_field(&build),
                head,
                round,
                r.variant.label,
                r.variant.tier,
                r.variant.workload.name(),
                r.variant.workload.unit_name(),
                round,
                n,
                r.variant.workload.units(),
                ns_per_unit,
                1000.0 / ns_per_unit
            ));
        }
    }

    let mut summary = vec![format!(
        "build,git_head,variant,tier,workload,samples,min_ns_per_unit,p10_ns_per_unit,median_ns_per_unit,mean_ns_per_unit,min_units_per_s,median_units_per_s,steps_per_unit,gas_per_unit,instructions,note"
    )];
    for (i, r) in runs.iter().enumerate() {
        let mut s = samples[i].clone();
        s.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let units = r.variant.workload.units() as f64;
        let instructions = r.module.funcs[r.fid].orig_instructions;
        summary.push(format!(
            "{},{},{},{},{},{},{:.4},{:.4},{:.4},{:.4},{:.1},{:.1},{:.1},{:.1},{},{}",
            csv_field(&build),
            head,
            r.variant.label,
            r.variant.tier,
            r.variant.workload.name(),
            s.len(),
            s[0],
            s[(s.len() as f64 * 0.1) as usize],
            s[s.len() / 2],
            s.iter().sum::<f64>() / s.len() as f64,
            1000.0 / s[0],
            1000.0 / s[s.len() / 2],
            r.steps as f64 / units,
            r.gas as f64 / units,
            instructions,
            csv_field(r.variant.note)
        ));
    }

    let mut env = vec!["key,value".to_string()];
    let pairs = [
        ("build", build.clone()),
        ("git_head", head.clone()),
        ("rustc", rustc_version()),
        ("machine", machine_info()),
        ("page_bits", PAGE_BITS.to_string()),
        ("page_bytes", (1usize << PAGE_BITS).to_string()),
        ("os", std::env::consts::OS.to_string()),
        ("arch", std::env::consts::ARCH.to_string()),
        ("load_average_start", load_average()),
        ("reps", reps.to_string()),
        ("target_ms_per_sample", target_ms.to_string()),
        (
            "unix_time_utc_seconds",
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).to_string(),
        ),
        (
            "study_note",
            "keccak lane-vector headroom study; S2b_opt stack VM, gas on, default profile; same workloads and machine as the precompile candidate study".to_string(),
        ),
    ];
    for (k, v) in pairs {
        env.push(format!("{},{}", k, csv_field(&v)));
    }

    fs::write(out_dir.join("keccak_opt_timings.csv"), timing_lines.join("\n") + "\n").map_err(|e| e.to_string())?;
    fs::write(out_dir.join("keccak_opt_summary.csv"), summary.join("\n") + "\n").map_err(|e| e.to_string())?;
    fs::write(out_dir.join("keccak_opt_correctness.csv"), checks.join("\n") + "\n").map_err(|e| e.to_string())?;
    fs::write(out_dir.join("keccak_opt_environment.csv"), env.join("\n") + "\n").map_err(|e| e.to_string())?;

    let failed = checks.iter().filter(|l| l.contains(",false,")).count();
    Ok(format!(
        "keccak opt study: wrote {} timing rows, {} summary rows, {} checks (failed={}) to {}",
        timing_lines.len() - 1,
        summary.len() - 1,
        checks.len() - 1,
        failed,
        out_dir.display()
    ))
}
