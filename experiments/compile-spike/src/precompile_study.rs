//! Measured precompile-candidate study harness on the optimized stack VM.
//!
//! This module is experiment-only. It compiles source variants that use
//! study-gated candidate opcodes, measures gas-on wall-clock throughput on the
//! four requested workloads, records exact counters, verifies bit-exact outputs
//! against the native Rust references and runs random/boundary differential
//! checks. The fair S2b/S2b_opt path (no precompiles) is untouched.

use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::lang::{Trap, Val};
use crate::s2b_compiler::StudyConfig;
use crate::s2b_opt::{
    compile_s2b_opt, compile_s2b_opt_precompiles, compile_s2b_opt_study, run_opt, run_opt_with_profile,
    validate_opt_module_with_profile, OptModule,
};
use crate::s2b_vm::ResourceProfile;
use crate::{load_program, native};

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

fn limbs32_to_be_hex(a: &[u32; 8]) -> String {
    let mut s = String::new();
    for i in (0..8).rev() {
        s.push_str(&format!("{:08x}", a[i]));
    }
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    W1Perm,
    W2Modmul,
    W2Scalarmult,
    W3Chain,
}

impl Workload {
    fn all() -> [Workload; 4] {
        [Workload::W1Perm, Workload::W2Modmul, Workload::W2Scalarmult, Workload::W3Chain]
    }
    fn name(self) -> &'static str {
        match self {
            Workload::W1Perm => "W1_perm",
            Workload::W2Modmul => "W2_modmul",
            Workload::W2Scalarmult => "W2_scalarmult",
            Workload::W3Chain => "W3_chain",
        }
    }
    fn param(self) -> &'static str {
        match self {
            Workload::W1Perm => "n=5",
            Workload::W2Modmul => "n=10",
            Workload::W2Scalarmult => "k=deadbeef",
            Workload::W3Chain => "n=100",
        }
    }
    fn func(self) -> &'static str {
        match self {
            Workload::W1Perm => "w1_perm",
            Workload::W2Modmul => "w2_modmul_chain",
            Workload::W2Scalarmult => "w2_scalarmult",
            Workload::W3Chain => "w3_chain",
        }
    }
    fn units(self) -> u64 {
        match self {
            Workload::W1Perm => 5,
            Workload::W2Modmul => 10,
            Workload::W2Scalarmult => 1,
            Workload::W3Chain => 100,
        }
    }
    fn unit_name(self) -> &'static str {
        match self {
            Workload::W1Perm => "perms/s",
            Workload::W2Modmul => "modmuls/s",
            Workload::W2Scalarmult => "scalarmults/s",
            Workload::W3Chain => "hashes/s",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Candidate {
    Base,
    L64Alu,
    LaneVec,
    Limb32,
    Mul64,
    WideMulMod,
    MemCopy,
    LaneVecPlusMulMod,
    AllLowLevel,
    KeccakPrecompile,
    SecpPrecompile,
    AlgCombo,
}

impl Candidate {
    fn all() -> [Candidate; 12] {
        [
            Candidate::Base,
            Candidate::L64Alu,
            Candidate::LaneVec,
            Candidate::Limb32,
            Candidate::Mul64,
            Candidate::WideMulMod,
            Candidate::MemCopy,
            Candidate::LaneVecPlusMulMod,
            Candidate::AllLowLevel,
            Candidate::KeccakPrecompile,
            Candidate::SecpPrecompile,
            Candidate::AlgCombo,
        ]
    }
    fn name(self) -> &'static str {
        match self {
            Candidate::Base => "base_opt_stack",
            Candidate::L64Alu => "L64_ALU",
            Candidate::LaneVec => "LANE_VEC",
            Candidate::Limb32 => "LIMB32_ADDSUB",
            Candidate::Mul64 => "MUL64_128",
            Candidate::WideMulMod => "WIDE_MULMOD_OPCODE",
            Candidate::MemCopy => "MEMCOPY",
            Candidate::LaneVecPlusMulMod => "COMBO_LANEVEC_MULMOD",
            Candidate::AllLowLevel => "COMBO_ALL_LOWLEVEL",
            Candidate::KeccakPrecompile => "UPPER_KECCAK_F1600",
            Candidate::SecpPrecompile => "UPPER_SECP256K1_MULMOD",
            Candidate::AlgCombo => "UPPER_ALG_COMBO",
        }
    }
    fn kind(self) -> &'static str {
        match self {
            Candidate::Base => "baseline",
            Candidate::L64Alu
            | Candidate::LaneVec
            | Candidate::Limb32
            | Candidate::Mul64
            | Candidate::WideMulMod
            | Candidate::MemCopy => "low_level",
            Candidate::LaneVecPlusMulMod | Candidate::AllLowLevel => "low_level_combo",
            Candidate::KeccakPrecompile | Candidate::SecpPrecompile | Candidate::AlgCombo => "algorithm_upper_bound",
        }
    }
}

const W1_SRC: &str = include_str!("../programs/w1.mbt");
const W2_SRC: &str = include_str!("../programs/w2.mbt");
const W3_SRC: &str = include_str!("../programs/w3.mbt");
const W1_VEC_SRC: &str = include_str!("../programs/study/w1_vec.mbt");
const W2_LIMB_SRC: &str = include_str!("../programs/study/w2_limb.mbt");
const W2_MUL64_SRC: &str = include_str!("../programs/study/w2_mul64.mbt");
const W3_VEC_SRC: &str = include_str!("../programs/study/w3_vec.mbt");

fn compile_normal(src: &str) -> Result<OptModule, String> {
    let prog = load_program(src)?;
    compile_s2b_opt(&prog)
}

fn compile_study(src: &str, cfg: StudyConfig) -> Result<OptModule, String> {
    let prog = load_program(src)?;
    compile_s2b_opt_study(&prog, cfg)
}

fn compile_precompiles(src: &str) -> Result<OptModule, String> {
    let prog = load_program(src)?;
    compile_s2b_opt_precompiles(&prog)
}

#[derive(Clone, Copy)]
enum CompileMode {
    Normal,
    Study(StudyConfig),
    Precompiles,
}

fn compile_for(candidate: Candidate, workload: Workload) -> Result<(OptModule, String), String> {
    let base_src = match workload {
        Workload::W1Perm => W1_SRC,
        Workload::W2Modmul | Workload::W2Scalarmult => W2_SRC,
        Workload::W3Chain => W3_SRC,
    };
    let is_w1 = matches!(workload, Workload::W1Perm);
    let is_w3 = matches!(workload, Workload::W3Chain);
    let is_w2 = matches!(workload, Workload::W2Modmul | Workload::W2Scalarmult);
    let default_cfg = StudyConfig::default();
    let (src, mode, note): (&str, CompileMode, &str) = match candidate {
        Candidate::Base => (base_src, CompileMode::Normal, "fair S2b_opt, no precompiles/candidates"),
        Candidate::L64Alu => (
            base_src,
            CompileMode::Study(StudyConfig { l64_alu: true, ..default_cfg }),
            "study lowering of u64 rotate/xor/and-not to width-64 candidate opcodes",
        ),
        Candidate::LaneVec => {
            if is_w1 {
                (W1_VEC_SRC, CompileMode::Study(default_cfg), "w1_vec source: lane-array VXOR/VANDN/VROTL/VPERM")
            } else if is_w3 {
                (W3_VEC_SRC, CompileMode::Study(default_cfg), "w3_vec source: lane-array VXOR/VANDN/VROTL/VPERM")
            } else {
                (base_src, CompileMode::Normal, "no lane-vector opportunity in W2 program; fair base")
            }
        }
        Candidate::Limb32 => {
            if is_w2 {
                (W2_LIMB_SRC, CompileMode::Study(default_cfg), "w2_limb source: ADD32C/SUB32B on fp_add/fp_sub/sub_p/add_p")
            } else {
                (base_src, CompileMode::Normal, "no limb32 opportunity in this program; fair base")
            }
        }
        Candidate::Mul64 => {
            if is_w2 {
                (W2_MUL64_SRC, CompileMode::Study(default_cfg), "w2_mul64 source: widening MUL64 lo/hi family; only low half used on 32-bit limbs")
            } else {
                (base_src, CompileMode::Normal, "no 64x64 products in this program; fair base")
            }
        }
        Candidate::WideMulMod => {
            if is_w2 {
                (
                    W2_SRC,
                    CompileMode::Study(StudyConfig { fp_mul_mulmod: true, ..default_cfg }),
                    "compiler lowering fp_mul -> OP_MULMOD (existing wide modular-multiply opcode)",
                )
            } else {
                (base_src, CompileMode::Normal, "no fp_mul in this program; fair base")
            }
        }
        Candidate::MemCopy => (
            base_src,
            CompileMode::Study(StudyConfig { bulk_memcopy: true, ..default_cfg }),
            "compiler copy_mem lowering to bulk byte MEMCOPY candidate",
        ),
        Candidate::LaneVecPlusMulMod => {
            if is_w1 {
                (W1_VEC_SRC, CompileMode::Study(default_cfg), "w1_vec lane-array candidate")
            } else if is_w3 {
                (W3_VEC_SRC, CompileMode::Study(default_cfg), "w3_vec lane-array candidate")
            } else {
                (
                    W2_SRC,
                    CompileMode::Study(StudyConfig { fp_mul_mulmod: true, ..default_cfg }),
                    "fp_mul -> OP_MULMOD; lane-vector not used by W2",
                )
            }
        }
        Candidate::AllLowLevel => {
            if is_w1 {
                (
                    W1_VEC_SRC,
                    CompileMode::Study(StudyConfig { l64_alu: true, bulk_memcopy: true, fp_mul_mulmod: false }),
                    "w1_vec + L64 lowering + bulk MEMCOPY",
                )
            } else if is_w3 {
                (
                    W3_VEC_SRC,
                    CompileMode::Study(StudyConfig { l64_alu: true, bulk_memcopy: true, fp_mul_mulmod: false }),
                    "w3_vec + L64 lowering + bulk MEMCOPY",
                )
            } else {
                (
                    W2_LIMB_SRC,
                    CompileMode::Study(StudyConfig { l64_alu: true, bulk_memcopy: true, fp_mul_mulmod: true }),
                    "w2_limb + bulk MEMCOPY + fp_mul->OP_MULMOD",
                )
            }
        }
        Candidate::KeccakPrecompile => {
            if is_w1 {
                (W1_SRC, CompileMode::Precompiles, "evidence OP_PRECOMPILE_KECCAK_F (gas 200, algorithm upper bound)")
            } else if is_w3 {
                (W3_SRC, CompileMode::Precompiles, "evidence OP_PRECOMPILE_KECCAK_F (gas 200, algorithm upper bound)")
            } else {
                (base_src, CompileMode::Normal, "no keccak in W2; fair base")
            }
        }
        Candidate::SecpPrecompile => {
            if is_w2 {
                (W2_SRC, CompileMode::Precompiles, "evidence OP_PRECOMPILE_SECP256K1_MULMOD (gas 60, algorithm upper bound)")
            } else {
                (base_src, CompileMode::Normal, "no secp mulmod in this program; fair base")
            }
        }
        Candidate::AlgCombo => match workload {
            Workload::W1Perm => (W1_SRC, CompileMode::Precompiles, "evidence KECCAK_F precompile"),
            Workload::W3Chain => (W3_SRC, CompileMode::Precompiles, "evidence KECCAK_F precompile"),
            Workload::W2Modmul | Workload::W2Scalarmult => {
                (W2_SRC, CompileMode::Precompiles, "evidence SECP256K1_MULMOD precompile")
            }
        },
    };
    let module = match mode {
        CompileMode::Normal => compile_normal(src)?,
        CompileMode::Study(cfg) => compile_study(src, cfg)?,
        CompileMode::Precompiles => compile_precompiles(src)?,
    };
    Ok((module, note.to_string()))
}

fn workload_args() -> (Val, Val, Val, Val) {
    let pm1 = limbs32_from_be_hex(concat!(
        "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff",
        "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"
    ));
    let gx = limbs32_from_be_hex(concat!(
        "79be", "667e", "f9dc", "bbac", "55a0", "6295", "ce87", "0b07",
        "029b", "fcdb", "2dce", "28d9", "59f2", "815b", "16f8", "1798"
    ));
    let gy = limbs32_from_be_hex(concat!(
        "483a", "da77", "26a3", "c465", "5da4", "fbfc", "0e11", "08a8",
        "fd17", "b448", "a685", "5419", "9c47", "d08f", "fb10", "d4b8"
    ));
    let k = limbs32_from_be_hex(concat!(
        "0000", "0000", "0000", "0000", "0000", "0000", "0000", "0000",
        "0000", "0000", "0000", "0000", "0000", "0000", "dead", "beef"
    ));
    (Val::A32(pm1.to_vec()), Val::A32(gx.to_vec()), Val::A32(gy.to_vec()), Val::A32(k.to_vec()))
}

fn args_for(workload: Workload) -> (Vec<Val>, Val) {
    let (pm1, gx, gy, k) = workload_args();
    let pm1_limbs = match &pm1 { Val::A32(v) => { let mut a = [0u32; 8]; a.copy_from_slice(v); a }, _ => unreachable!() };
    let gx_limbs = match &gx { Val::A32(v) => { let mut a = [0u32; 8]; a.copy_from_slice(v); a }, _ => unreachable!() };
    let gy_limbs = match &gy { Val::A32(v) => { let mut a = [0u32; 8]; a.copy_from_slice(v); a }, _ => unreachable!() };
    let k_limbs = match &k { Val::A32(v) => { let mut a = [0u32; 8]; a.copy_from_slice(v); a }, _ => unreachable!() };
    match workload {
        Workload::W1Perm => (
            vec![Val::A64(vec![0u64; 25]), Val::U64(5)],
            Val::A64(native::w1::w1_perm([0u64; 25], 5).to_vec()),
        ),
        Workload::W2Modmul => (
            vec![Val::A32(pm1_limbs.to_vec()), Val::A32(pm1_limbs.to_vec()), Val::U64(10)],
            Val::A32(native::w2::w2_modmul_chain(pm1_limbs, pm1_limbs, 10).to_vec()),
        ),
        Workload::W2Scalarmult => (
            vec![Val::A32(k_limbs.to_vec()), Val::A32(gx_limbs.to_vec()), Val::A32(gy_limbs.to_vec())],
            Val::A32(native::w2::w2_scalarmult(k_limbs, gx_limbs, gy_limbs).to_vec()),
        ),
        Workload::W3Chain => (
            vec![Val::A8(vec![0u8; 32]), Val::U64(100)],
            Val::A8(native::w3::w3_chain([0u8; 32], 100).to_vec()),
        ),
    }
}

fn func_id(module: &OptModule, workload: Workload) -> Result<usize, String> {
    module.func_id(workload.func()).ok_or_else(|| format!("missing function {}", workload.func()))
}

struct TimingRow {
    candidate: String,
    kind: &'static str,
    workload: &'static str,
    unit_name: &'static str,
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
    speedup_vs_base: f64,
    module_note: String,
    notes: String,
}

fn record_timing<F: FnMut()>(
    rows: &mut Vec<TimingRow>,
    candidate: Candidate,
    workload: Workload,
    module_note: &str,
    target_ms: u64,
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
    } else if one_ns > 10_000_000 {
        (1usize, 5usize)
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
    let units_per_call = workload.units();
    let ns_per_unit = median as f64 / (calls as f64 * units_per_call as f64);
    let units_per_s = if ns_per_unit > 0.0 { 1_000_000_000.0 / ns_per_unit } else { 0.0 };
    rows.push(TimingRow {
        candidate: candidate.name().to_string(),
        kind: candidate.kind(),
        workload: workload.name(),
        unit_name: workload.unit_name(),
        param: workload.param(),
        gas_mode: "on",
        units_per_call,
        calls_per_sample: calls,
        repeats,
        median_sample_ns: median,
        min_sample_ns: min,
        max_sample_ns: max,
        ns_per_unit,
        units_per_s,
        speedup_vs_base: 1.0,
        module_note: module_note.to_string(),
        notes: "S2b_opt_stack, default profile, gas on; same harness/inputs as fair comparison".to_string(),
    });
}

struct CounterRow {
    candidate: String,
    kind: &'static str,
    workload: &'static str,
    param: &'static str,
    module_note: String,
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
}

struct CheckRow {
    check: String,
    candidate: String,
    workload: String,
    ok: bool,
    detail: String,
}

fn run_scalar_module(module: &OptModule, fid: usize, args: &[Val]) -> Result<crate::s2b_vm::ExecResult, Trap> {
    run_opt::<true>(module, fid, args, GAS_LIMIT)
}

fn differential_checks(samples: usize) -> Result<Vec<CheckRow>, String> {
    let mut rows = Vec::new();
    let mut push = |check: &str, candidate: &str, workload: &str, ok: bool, detail: String| {
        rows.push(CheckRow {
            check: check.to_string(),
            candidate: candidate.to_string(),
            workload: workload.to_string(),
            ok,
            detail,
        });
    };
    // Simple deterministic xorshift generator.
    let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let w1_candidates = [
        Candidate::L64Alu,
        Candidate::LaneVec,
        Candidate::MemCopy,
        Candidate::LaneVecPlusMulMod,
        Candidate::AllLowLevel,
        Candidate::KeccakPrecompile,
        Candidate::AlgCombo,
    ];
    for cand in w1_candidates {
        let (m1, note1) = compile_for(cand, Workload::W1Perm)?;
        let f1 = func_id(&m1, Workload::W1Perm)?;
        let (m3, note3) = compile_for(cand, Workload::W3Chain)?;
        let f3 = func_id(&m3, Workload::W3Chain)?;
        for case in 0..samples {
            let mut st = [0u64; 25];
            for x in st.iter_mut() {
                *x = next();
            }
            if case == 0 {
                st = [0u64; 25];
            } else if case == 1 {
                st = [u64::MAX; 25];
            }
            let args = vec![Val::A64(st.to_vec()), Val::U64(1)];
            let r = run_scalar_module(&m1, f1, &args).map_err(|e| format!("{} w1 run: {e:?}", cand.name()))?;
            let want = Val::A64(native::w1::w1_perm(st, 1).to_vec());
            push(
                "random_w1_perm_matches_native",
                cand.name(),
                "W1_perm random n=1",
                r.val == want,
                format!("case={case}; module={note1}"),
            );
            let mut msg = [0u8; 32];
            for c in 0..4 {
                let v = next().to_le_bytes();
                msg[c * 8..c * 8 + 8].copy_from_slice(&v);
            }
            let args3 = vec![Val::A8(msg.to_vec()), Val::U64(2)];
            let r3 = run_scalar_module(&m3, f3, &args3).map_err(|e| format!("{} w3 run: {e:?}", cand.name()))?;
            let want3 = Val::A8(native::w3::w3_chain(msg, 2).to_vec());
            push(
                "random_w3_chain_matches_native",
                cand.name(),
                "W3_chain random n=2",
                r3.val == want3,
                format!("case={case}; module={note3}"),
            );
        }
    }

    let pm1 = limbs32_from_be_hex(concat!(
        "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff", "ffff",
        "ffff", "ffff", "ffff", "ffff", "ffff", "fffe", "ffff", "fc2e"
    ));
    let w2_candidates = [
        Candidate::L64Alu,
        Candidate::Limb32,
        Candidate::Mul64,
        Candidate::WideMulMod,
        Candidate::MemCopy,
        Candidate::LaneVecPlusMulMod,
        Candidate::AllLowLevel,
        Candidate::SecpPrecompile,
        Candidate::AlgCombo,
    ];
    for cand in w2_candidates {
        let (m, note) = compile_for(cand, Workload::W2Modmul)?;
        let f_mul = m.func_id("fp_mul").ok_or_else(|| format!("{} missing fp_mul", cand.name()))?;
        let f_add = m.func_id("fp_add").ok_or_else(|| format!("{} missing fp_add", cand.name()))?;
        let f_sub = m.func_id("fp_sub").ok_or_else(|| format!("{} missing fp_sub", cand.name()))?;
        let mut cases: Vec<[u32; 8]> = vec![
            [0, 0, 0, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 0, 0],
            [2, 0, 0, 0, 0, 0, 0, 0],
            pm1,
            [0xFFFF_FFFE, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF],
            [0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFF, 0xFFFF_FFFE],
        ];
        for _ in 0..samples {
            let mut a = [0u32; 8];
            for x in a.iter_mut() {
                *x = next() as u32;
            }
            // Keep canonical (< p); reject the tiny p..2^256-1 band if hit.
            let ge_p = a[7] == u32::MAX && a[6] == u32::MAX && a[5] == u32::MAX && a[4] == u32::MAX
                && a[3] == u32::MAX && a[2] == u32::MAX && a[1] == 0xFFFF_FFFE && a[0] >= 0xFFFF_FC2F;
            if ge_p {
                a[0] = a[0].wrapping_sub(0x977);
            }
            cases.push(a);
        }
        for (i, a) in cases.iter().enumerate() {
            let b_idx = (i * 7 + 3) % cases.len();
            let b = cases[b_idx];
            // fp_mul
            let args = vec![Val::A32(a.to_vec()), Val::A32(b.to_vec())];
            let r = run_scalar_module(&m, f_mul, &args).map_err(|e| format!("{} fp_mul run: {e:?}", cand.name()))?;
            let want = Val::A32(native::w2::fp_mul(a, &b).to_vec());
            push(
                "differential_fp_mul_matches_native",
                cand.name(),
                &format!("fp_mul case={i}"),
                r.val == want,
                format!("a={} b={}; module={note}", limbs32_to_be_hex(a), limbs32_to_be_hex(&b)),
            );
            // fp_add / fp_sub
            let ra = run_scalar_module(&m, f_add, &args).map_err(|e| format!("{} fp_add run: {e:?}", cand.name()))?;
            let wa = Val::A32(native::w2::fp_add(a, &b).to_vec());
            push(
                "differential_fp_add_matches_native",
                cand.name(),
                &format!("fp_add case={i}"),
                ra.val == wa,
                format!("module={note}"),
            );
            let rs = run_scalar_module(&m, f_sub, &args).map_err(|e| format!("{} fp_sub run: {e:?}", cand.name()))?;
            let ws = Val::A32(native::w2::fp_sub(a, &b).to_vec());
            push(
                "differential_fp_sub_matches_native",
                cand.name(),
                &format!("fp_sub case={i}"),
                rs.val == ws,
                format!("module={note}"),
            );
        }
    }
    Ok(rows)
}

fn trap_checks() -> Result<Vec<CheckRow>, String> {
    let mut rows = Vec::new();
    let mut push = |check: &str, candidate: &str, workload: &str, ok: bool, detail: String| {
        rows.push(CheckRow {
            check: check.to_string(),
            candidate: candidate.to_string(),
            workload: workload.to_string(),
            ok,
            detail,
        });
    };
    let base_prog = load_program(W1_SRC)?;
    let fair = compile_s2b_opt(&base_prog)?;
    let fid = fair.func_id("w1_perm").ok_or("w1_perm missing")?;
    let args = vec![Val::A64(vec![0u64; 25]), Val::U64(1)];
    let ok0 = run_opt::<true>(&fair, fid, &args, 0).err().is_some();
    let detail0 = match run_opt::<true>(&fair, fid, &args, 0) {
        Err(Trap::OutOfGas) => "Err(OutOfGas)".to_string(),
        other => format!("unexpected {other:?}"),
    };
    push("fair_opt_zero_gas_is_outofgas", "base_opt_stack", "W1_perm n=1", ok0, detail0);
    let good = run_opt::<true>(&fair, fid, &args, GAS_LIMIT).map_err(|e| format!("fair run {e:?}"))?;
    let tight = good.gas_used.saturating_sub(1);
    let trap_ok = matches!(run_opt::<true>(&fair, fid, &args, tight), Err(Trap::OutOfGas));
    push("fair_opt_exact_gas_underflow_traps", "base_opt_stack", "W1_perm n=1", trap_ok, format!("gas_limit={tight} gas_used={}", good.gas_used));

    let (vec_mod, _) = compile_for(Candidate::LaneVec, Workload::W1Perm)?;
    let vfid = func_id(&vec_mod, Workload::W1Perm)?;
    let vgood = run_opt::<true>(&vec_mod, vfid, &args, GAS_LIMIT).map_err(|e| format!("vec run {e:?}"))?;
    let zero_ok = matches!(run_opt::<true>(&vec_mod, vfid, &args, 0), Err(Trap::OutOfGas));
    push("candidate_zero_gas_is_outofgas", "LANE_VEC", "W1_perm n=1", zero_ok, "Err(OutOfGas)".into());
    let tight_v = vgood.gas_used.saturating_sub(1);
    let tight_ok = matches!(run_opt::<true>(&vec_mod, vfid, &args, tight_v), Err(Trap::OutOfGas));
    push("candidate_tight_gas_is_outofgas", "LANE_VEC", "W1_perm n=1", tight_ok, format!("gas_limit={tight_v} gas_used={}", vgood.gas_used));
    let replay = run_opt::<true>(&vec_mod, vfid, &args, GAS_LIMIT).map_err(|e| format!("vec replay {e:?}"))?;
    push(
        "candidate_deterministic_replay",
        "LANE_VEC",
        "W1_perm n=1",
        replay.val == vgood.val && replay.gas_used == vgood.gas_used && replay.steps == vgood.steps,
        format!("gas={} steps={}", vgood.gas_used, vgood.steps),
    );

    // Tiny vector-op domain tests: invalid gather index, overlapping vperm, and valid gather.
    let bad_src = r#"
fn px_vperm(dst: u64[25], src: u64[25], slen: u64, idx: u64[25], n: u64) -> u64[25] {
    return dst;
}
fn bad_index() -> u64[25] {
    let a: u64[25] = [7; 25];
    let idx: u64[25] = [0; 25];
    let out: u64[25] = [0; 25];
    idx[0] = 25;
    px_vperm(out, a, 25, idx, 1);
    return out;
}
fn overlap() -> u64[25] {
    let a: u64[25] = [7; 25];
    let idx: u64[25] = [0; 25];
    px_vperm(a, a, 25, idx, 1);
    return a;
}
fn good_perm() -> u64[25] {
    let a: u64[25] = [0; 25];
    let idx: u64[25] = [0; 25];
    let out: u64[25] = [0; 25];
    a[0] = 41;
    idx[0] = 0;
    px_vperm(out, a, 25, idx, 1);
    return out;
}
"#;
    let bad_prog = load_program(bad_src)?;
    let bad_mod = compile_s2b_opt_study(&bad_prog, StudyConfig::default())?;
    let bi = bad_mod.func_id("bad_index").ok_or("bad_index missing")?;
    let ov = bad_mod.func_id("overlap").ok_or("overlap missing")?;
    let gp = bad_mod.func_id("good_perm").ok_or("good_perm missing")?;
    let r_bad = run_opt::<true>(&bad_mod, bi, &[], GAS_LIMIT);
    push(
        "vperm_invalid_index_traps",
        "LANE_VEC",
        "tiny domain program",
        matches!(r_bad, Err(Trap::TrapOpcode)),
        format!("{r_bad:?}"),
    );
    let r_ov = run_opt::<true>(&bad_mod, ov, &[], GAS_LIMIT);
    push(
        "vperm_overlap_traps",
        "LANE_VEC",
        "tiny domain program",
        matches!(r_ov, Err(Trap::TrapOpcode)),
        format!("{r_ov:?}"),
    );
    let r_gp = run_opt::<true>(&bad_mod, gp, &[], GAS_LIMIT);
    let gp_ok = match r_gp {
        Ok(v) => matches!(v.val, Val::A64(ref a) if a[0] == 41 && a[1] == 0),
        Err(_) => false,
    };
    push("vperm_valid_gather_works", "LANE_VEC", "tiny domain program", gp_ok, "out[0]=41".into());

    // Scalar width-64 candidate ops: rotate/xor/andn and widening mul lo/hi boundaries.
    let scalar_src = r#"
fn px_rotl64(a: u64, b: u64) -> u64 { return 0; }
fn px_rotr64(a: u64, b: u64) -> u64 { return 0; }
fn px_xor64(a: u64, b: u64) -> u64 { return 0; }
fn px_andn64(a: u64, b: u64) -> u64 { return 0; }
fn px_mul64_lo(a: u64, b: u64) -> u64 { return 0; }
fn px_mul64_hi(a: u64, b: u64) -> u64 { return 0; }
fn scalar_ops() -> u64[8] {
    let out: u64[8] = [0; 8];
    let x: u64 = 0x0123456789abcdef;
    out[0] = px_rotl64(x, 0);
    out[1] = px_rotl64(x, 1);
    out[2] = px_rotl64(x, 65);
    out[3] = px_rotr64(x, 1);
    out[4] = px_xor64(0xffffffffffffffff, 0x0f0f0f0f0f0f0f0f);
    out[5] = px_andn64(0xffff0000ffff0000, 0x123456789abcdef0);
    out[6] = px_mul64_lo(0xffffffffffffffff, 0xffffffffffffffff);
    out[7] = px_mul64_hi(0xffffffffffffffff, 0xffffffffffffffff);
    return out;
}
"#;
    let scalar_prog = load_program(scalar_src)?;
    let scalar_mod = compile_s2b_opt_study(&scalar_prog, StudyConfig::default())?;
    let sfid = scalar_mod.func_id("scalar_ops").ok_or("scalar_ops missing")?;
    let sr = run_opt::<true>(&scalar_mod, sfid, &[], GAS_LIMIT);
    let x: u64 = 0x0123_4567_89ab_cdef;
    let want = [x, x.rotate_left(1), x.rotate_left(1), x.rotate_right(1), 0xf0f0_f0f0_f0f0_f0f0, (!0xffff_0000_ffff_0000u64) & 0x1234_5678_9abc_def0, 1, u64::MAX - 1];
    let scalar_ok = match &sr {
        Ok(v) => matches!(&v.val, Val::A64(a) if a.as_slice() == want.as_slice()),
        Err(_) => false,
    };
    push(
        "scalar_l64_and_mul64_boundary_ops",
        "L64_ALU+MUL64_128",
        "tiny scalar program",
        scalar_ok,
        format!("{sr:?}"),
    );

    // Existing fair stack optimizer must continue rejecting precompiles/candidate modules.
    let pre_prog = load_program(W1_SRC)?;
    let pre_base = crate::s2b_compiler::compile_s2b(&pre_prog, false)?;
    let fair_reject = crate::s2b_opt::optimize_s2b_module(&pre_base).is_ok();
    push("fair_optimizer_accepts_no_precompiles", "base_opt_stack", "W1 source", fair_reject, "normal fair module optimizes".into());
    let pre_base2 = crate::s2b_compiler::compile_s2b(&pre_prog, true)?;
    let reject_pre = crate::s2b_opt::optimize_s2b_module(&pre_base2).is_err();
    push("fair_optimizer_rejects_precompiles", "base_opt_stack", "W1 source precompile variant", reject_pre, "optimize_s2b_module rejects precompiles_allowed".into());
    Ok(rows)
}

pub fn run_study_bench(out_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
    // Environment row file.
    let mut env = String::from("key,value\n");
    let mut add_env = |k: &str, v: String| env.push_str(&format!("{},{}\n", csv_field(k), csv_field(&v)));
    add_env("os", std::env::consts::OS.to_string());
    add_env("arch", std::env::consts::ARCH.to_string());
    for (key, cmd, args) in [
        ("cpu_brand", "sysctl", vec!["-n", "machdep.cpu.brand_string"]),
        ("cpu_core_count", "sysctl", vec!["-n", "hw.ncpu"]),
        ("physical_cpu_count", "sysctl", vec!["-n", "hw.physicalcpu"]),
        ("memory_bytes", "sysctl", vec!["-n", "hw.memsize"]),
        ("rustc_version", "rustc", vec!["--version"]),
        ("cargo_version", "cargo", vec!["--version"]),
    ] {
        let val = Command::new(cmd).args(&args).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
        add_env(key, val);
    }
    add_env("unix_time_utc_seconds", SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0).to_string());
    add_env("package_version", env!("CARGO_PKG_VERSION").to_string());
    add_env(
        "study_note",
        "precompile candidate study; S2b_opt_stack study path only; gas on; default profile; fair no-precompile path untouched".into(),
    );
    fs::write(out_dir.join("precompile_environment.csv"), env).map_err(|e| e.to_string())?;

    let mut checks: Vec<CheckRow> = Vec::new();

    // Workload correctness + profile validation for every candidate/workload.
    let default_profile = ResourceProfile::default_conservative();
    let researcher_profile = ResourceProfile::researcher_large();
    for cand in Candidate::all() {
        for w in Workload::all() {
            let (module, note) = compile_for(cand, w)?;
            let fid = func_id(&module, w)?;
            let (args, want) = args_for(w);
            let val_ok = validate_opt_module_with_profile(&module, &default_profile).is_ok()
                && validate_opt_module_with_profile(&module, &researcher_profile).is_ok();
            checks.push(CheckRow {
                check: "validates_default_and_researcher_profiles".into(),
                candidate: cand.name().into(),
                workload: w.name().into(),
                ok: val_ok,
                detail: note.clone(),
            });
            let r = match run_opt::<true>(&module, fid, &args, GAS_LIMIT) {
                Ok(r) => r,
                Err(e) => {
                    checks.push(CheckRow {
                        check: "workload_gas_on_matches_native".into(),
                        candidate: cand.name().into(),
                        workload: w.name().into(),
                        ok: false,
                        detail: format!("run error {e:?}"),
                    });
                    continue;
                }
            };
            checks.push(CheckRow {
                check: "workload_gas_on_matches_native".into(),
                candidate: cand.name().into(),
                workload: w.name().into(),
                ok: r.val == want,
                detail: format!("gas={} steps={} peak_stack={}", r.gas_used, r.steps, r.peak_stack_words),
            });
        }
    }
    checks.extend(differential_checks(12)?);
    checks.extend(trap_checks()?);
    let mut correctness_out = String::from("check,candidate,workload,ok,detail\n");
    let mut all_ok = true;
    for r in &checks {
        if !r.ok {
            all_ok = false;
        }
        correctness_out.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_field(&r.check),
            csv_field(&r.candidate),
            csv_field(&r.workload),
            r.ok,
            csv_field(&r.detail)
        ));
    }
    fs::write(out_dir.join("precompile_correctness.csv"), correctness_out).map_err(|e| e.to_string())?;

    let mut timings: Vec<TimingRow> = Vec::new();
    let mut counters: Vec<CounterRow> = Vec::new();
    for cand in Candidate::all() {
        for w in Workload::all() {
            let (module, note) = compile_for(cand, w)?;
            let fid = func_id(&module, w)?;
            let (args, want) = args_for(w);
            let r = run_opt_with_profile::<true>(&module, fid, &args, &default_profile)
                .map_err(|e| format!("counter run failed {} {}: {e:?}", cand.name(), w.name()))?;
            if r.val != want {
                return Err(format!("correctness failure during timing/counter run {} {}", cand.name(), w.name()));
            }
            counters.push(CounterRow {
                candidate: cand.name().to_string(),
                kind: cand.kind(),
                workload: w.name(),
                param: w.param(),
                module_note: note.clone(),
                bytecode_bytes: module.bytecode_size(),
                static_memory_bytes: module.memory_size,
                module_instructions: module.instruction_count(),
                steps: r.steps,
                steps_per_unit: r.steps as f64 / w.units() as f64,
                gas_used: r.gas_used,
                gas_per_unit: r.gas_used as f64 / w.units() as f64,
                peak_stack_words: r.peak_stack_words,
                peak_call_frames: r.peak_call_frames,
                peak_memory_bytes: r.peak_memory_bytes,
            });
            record_timing(&mut timings, cand, w, &note, 120, || {
                let rr = run_opt::<true>(&module, fid, &args, GAS_LIMIT).expect("study timing run");
                black_box(rr.val);
            });
        }
    }
    // Compute speedups relative to the base row for each workload.
    let mut base_rates: std::collections::HashMap<&'static str, f64> = std::collections::HashMap::new();
    for row in &timings {
        if row.candidate == Candidate::Base.name() {
            base_rates.insert(row.workload, row.units_per_s);
        }
    }
    for row in &mut timings {
        if let Some(base) = base_rates.get(row.workload) {
            row.speedup_vs_base = if *base > 0.0 { row.units_per_s / *base } else { 1.0 };
        }
    }
    let mut timing_out = String::from(
        "candidate,kind,workload,unit,param,profile,gas_mode,units_per_call,calls_per_sample,repeats,median_sample_ns,min_sample_ns,max_sample_ns,ns_per_unit,units_per_s,speedup_vs_base,module_note,notes\n",
    );
    for r in &timings {
        timing_out.push_str(&format!(
            "{},{},{},{},{},default,{},{},{},{},{},{},{},{:.6},{:.3},{:.3},{},{}\n",
            csv_field(&r.candidate),
            r.kind,
            r.workload,
            r.unit_name,
            r.param,
            r.gas_mode,
            r.units_per_call,
            r.calls_per_sample,
            r.repeats,
            r.median_sample_ns,
            r.min_sample_ns,
            r.max_sample_ns,
            r.ns_per_unit,
            r.units_per_s,
            r.speedup_vs_base,
            csv_field(&r.module_note),
            csv_field(&r.notes)
        ));
    }
    fs::write(out_dir.join("precompile_timings.csv"), timing_out).map_err(|e| e.to_string())?;

    let mut counter_out = String::from(
        "candidate,kind,workload,param,profile,bytecode_bytes,static_memory_bytes,module_instructions,steps,steps_per_unit,gas_used,gas_per_unit,peak_stack_words,peak_call_frames,peak_memory_bytes,module_note\n",
    );
    for r in &counters {
        counter_out.push_str(&format!(
            "{},{},{},{},default,{},{},{},{},{:.3},{},{:.3},{},{},{},{}\n",
            csv_field(&r.candidate),
            r.kind,
            r.workload,
            r.param,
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
            csv_field(&r.module_note)
        ));
    }
    fs::write(out_dir.join("precompile_counters.csv"), counter_out).map_err(|e| e.to_string())?;
    let failed = checks.iter().filter(|r| !r.ok).count();
    println!(
        "precompile study: wrote {} timing rows, {} counter rows, {} correctness rows (all_ok={}, failed={}) to {}",
        timings.len(),
        counters.len(),
        checks.len(),
        all_ok,
        failed,
        out_dir.display()
    );
    if !all_ok {
        for r in checks.iter().filter(|r| !r.ok) {
            eprintln!("FAIL {} {} {}: {}", r.check, r.candidate, r.workload, r.detail);
        }
        return Err(format!("{failed} precompile study checks failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn study_trap_and_domain_checks() {
        let rows = trap_checks().expect("trap checks");
        for r in &rows {
            assert!(r.ok, "{} {} {}: {}", r.check, r.candidate, r.workload, r.detail);
        }
    }

    #[test]
    fn study_differential_small() {
        let rows = differential_checks(3).expect("differential checks");
        for r in &rows {
            assert!(r.ok, "{} {} {}: {}", r.check, r.candidate, r.workload, r.detail);
        }
    }

    #[test]
    fn study_all_candidates_compile_and_run_correct() {
        for cand in Candidate::all() {
            for w in Workload::all() {
                let (module, note) = compile_for(cand, w).unwrap_or_else(|e| panic!("{} {}: {e}", cand.name(), w.name()));
                let fid = func_id(&module, w).unwrap();
                let (args, want) = args_for(w);
                let r = run_opt::<true>(&module, fid, &args, GAS_LIMIT)
                    .unwrap_or_else(|e| panic!("{} {} {note}: {e:?}", cand.name(), w.name()));
                assert_eq!(r.val, want, "{} {}", cand.name(), w.name());
                assert!(r.gas_used > 0);
            }
        }
    }
}
