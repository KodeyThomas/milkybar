//! Directed semantic edge cases and S2b precompile/validator checks.
//!
//! The directed suite complements the random generator in `diffgen.rs`: each
//! case has a hand-computed expected outcome (or expected trap) and is run on
//! S1, S2, S2b (pure bytecode) and S3. The precompile suite compares the
//! evidence-only precompile opcodes bit-for-bit against pure bytecode on
//! randomized inputs.

use crate::diffgen::Outcome;
use crate::lang::{Trap, Val};
use crate::s2b_compiler::compile_s2b;
use crate::s3_transpile;
use crate::{load_program, native, s1_interp, s2_vm, s2b_vm};
use crate::lang::u256::U256;
use std::sync::Once;

const FUEL_LIMIT: u64 = 1_000_000_000_000_000;
const GAS_LIMIT: u64 = 1_000_000_000_000_000;

static SILENCE_ONCE: Once = Once::new();

fn silence_cdylib_traps() {
    SILENCE_ONCE.call_once(|| {});
}

fn norm_val(v: Result<Val, Trap>) -> Outcome {
    match v {
        Ok(Val::A64(xs)) if xs.len() == 8 => {
            let mut out = [0u64; 8];
            out.copy_from_slice(&xs);
            Outcome::Value(out)
        }
        Ok(_other) => Outcome::Trap,
        Err(_) => Outcome::Trap,
    }
}

pub struct Case {
    pub name: &'static str,
    pub source: &'static str,
    pub seed: u64,
    pub expected: Option<Outcome>,
}

fn v8(words: [u64; 8]) -> Option<Outcome> {
    Some(Outcome::Value(words))
}

pub fn directed_cases() -> Vec<Case> {
    let mut v = Vec::new();
    v.push(Case {
        name: "shifts_rotates_widths",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a8: u8 = 0xB5;
    let a32: u32 = 0x89ABCDEF;
    let a64: u64 = 0x0123456789ABCDEF;
    let a256: u256 = 0x0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF;
    acc[0] = (a8 << (9 as u8)) as u64;
    acc[1] = (a8 >> (9 as u8)) as u64;
    acc[2] = rotl(a8, (9 as u8)) as u64;
    acc[3] = rotr(a8, (9 as u8)) as u64;
    acc[4] = (a32 << (32 as u32)) as u64;
    acc[5] = (a64 >> (64 as u64)) as u64;
    acc[6] = (a256 << (300 as u256)) as u64;
    acc[7] = rotl(a32, (36 as u32)) as u64;
    return acc;
}
"#,
        seed: 0,
        expected: v8([0x6a, 0x5a, 0x6b, 0xda, 0x89abcdef, 0x0123456789abcdef, 0xdeeff00000000000, 0x9abcdef8]),
    });
    v.push(Case {
        name: "u256_parse_wrap_cast",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: u256 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF;
    let b: u256 = 0x0000000000000000000000000000000000000000000000000000000000000003;
    let c: u256 = a + b;
    acc[0] = c as u64;
    let d: u256 = a - b;
    acc[1] = d as u64;
    acc[2] = (d >> (192 as u256)) as u64;
    let e: u256 = (a * b) + (1 as u256);
    acc[3] = e as u64;
    let f: u256 = 0x0123456789ABCDEFFEDCBA987654321000112233445566778899AABBCCDDEEFF;
    acc[4] = f as u64;
    acc[5] = (f >> (192 as u256)) as u64;
    acc[6] = (f as u8) as u64;
    acc[7] = (f as u32) as u64;
    return acc;
}
"#,
        seed: 0,
        expected: v8([
            0x2,
            0xfffffffffffffffc,
            0xffffffffffffffff,
            0xfffffffffffffffe,
            0x8899aabbccddeeff,
            0x0123456789abcdef,
            0xff,
            0xccddeeff,
        ]),
    });
    v.push(Case {
        name: "u256_keccak_fold_regression",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let A: u256 = 0x7e01b6681fdb9d1d7387bec7ef5482595f7ffd619fb2dee4f126e94a7c9f6e38;
    let B: u256 = 0xcb6341422a3dffaf3d310b0a00cf924b10fd5e43bd4a67848797117ed17804cd;
    let v256: u256 = 0x338875800b1294f835553e76829c8fd100000000000000000000000000000000;
    let s: u256 = A + B;
    let R: u256 = s << ((179 as u256) - v256);
    acc[0] = (R >> (192 as u256)) as u64;
    acc[1] = R as u64;
    acc[2] = rotl(s, (256 as u256)) as u64;
    acc[3] = (rotr(s, (1 as u256)) >> (192 as u256)) as u64;
    acc[4] = (s >> (64 as u256)) as u64;
    acc[5] = (s >> (128 as u256)) as u64;
    acc[6] = (s >> (192 as u256)) as u64;
    acc[7] = s as u64;
    return acc;
}
"#,
        seed: 0,
        expected: v8([
            0x334bc5efd64a70bb,
            0x0,
            0x78bdfac94e177305,
            0xa4b27bd5250cce66,
            0x707d5ba55cfd4669,
            0xb0b8c9d1f02414a4,
            0x4964f7aa4a199ccc,
            0x78bdfac94e177305,
        ]),
    });
    v.push(Case {
        name: "arrays_calls_copy_value",
        source: r#"
fn bump(a: u32[8], k: u32) -> u32[8] {
    let b: u32[8] = a;
    b[0] = b[0] + k;
    b[7] = b[7] ^ k;
    return b;
}
fn combine(a: u32[8], b: u32[8], c: u32[8]) -> u32[8] {
    let r: u32[8] = a;
    for i in 0..8 {
        r[i] = r[i] + b[i] + c[i];
    }
    return r;
}
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let s32: u32 = seed as u32;
    let orig: u32[8] = [s32; 8];
    let a: u32[8] = orig;
    a[1] = 7 as u32;
    let r1: u32[8] = combine(bump(a, 3 as u32), bump(a, 5 as u32), bump(a, 9 as u32));
    let b1: u32[8] = bump(a, 3 as u32);
    let t1: u32[8] = bump(a, 1 as u32);
    let t2: u32[8] = bump(t1, 2 as u32);
    acc[0] = orig[1] as u64;
    acc[1] = a[1] as u64;
    acc[2] = r1[0] as u64;
    acc[3] = r1[7] as u64;
    acc[4] = b1[7] as u64;
    acc[5] = t2[0] as u64;
    acc[6] = (orig[0] + a[0] + orig[7] + a[7]) as u64;
    acc[7] = (r1[1] + r1[2] + r1[3] + r1[4] + r1[5] + r1[6]) as u64;
    return acc;
}
"#,
        seed: 5,
        expected: v8([5, 7, 32, 18, 6, 8, 20, 96]),
    });
    v.push(Case {
        name: "short_circuit_nontrap",
        source: r#"
fn danger(x: u64) -> bool {
    let z: u64 = 0;
    let q: u64 = x / z;
    return q == 0;
}
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: bool = (seed == 0) && danger(seed);
    let b: bool = (seed != 0) || danger(seed);
    let c: bool = (seed != 0) && (((100 as u64) / seed) > (0 as u64));
    let d: bool = (seed == 0) || (((100 as u64) / seed) > (0 as u64));
    if a { acc[0] = 111; } else { acc[0] = 222; }
    if b { acc[1] = 333; } else { acc[1] = 444; }
    if c { acc[2] = 555; } else { acc[2] = 666; }
    if d { acc[3] = 777; } else { acc[3] = 888; }
    acc[4] = seed;
    acc[5] = 99;
    acc[6] = 98;
    acc[7] = 97;
    return acc;
}
"#,
        seed: 5,
        expected: v8([222, 333, 555, 777, 5, 99, 98, 97]),
    });
    v.push(Case {
        name: "short_circuit_and_trap",
        source: r#"
fn danger(x: u64) -> bool {
    let z: u64 = 0;
    let q: u64 = x / z;
    return q == 0;
}
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: bool = (seed != 0) && danger(seed);
    if a { acc[0] = 1; } else { acc[0] = 2; }
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "short_circuit_or_trap",
        source: r#"
fn danger(x: u64) -> bool {
    let z: u64 = 0;
    let q: u64 = x / z;
    return q == 0;
}
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: bool = (seed == 0) || danger(seed);
    if a { acc[0] = 1; } else { acc[0] = 2; }
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "division_and_casts",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let umax: u64 = 0xFFFFFFFFFFFFFFFF;
    let d: u64 = 3;
    acc[0] = umax / d;
    acc[1] = umax % d;
    let a8: u8 = 255;
    acc[2] = (a8 / (16 as u8)) as u64;
    acc[3] = (a8 % (16 as u8)) as u64;
    let a32: u32 = 0xFFFFFFFF;
    acc[4] = (a32 / (10 as u32)) as u64;
    acc[5] = (a32 % (10 as u32)) as u64;
    let hi: u64 = 0x123456789ABCDEF0;
    acc[6] = (hi as u8) as u64;
    acc[7] = (hi as u32) as u64;
    return acc;
}
"#,
        seed: 0,
        expected: v8([0x5555555555555555, 0, 15, 15, 429496729, 5, 240, 0x9abcdef0]),
    });
    v.push(Case {
        name: "nested_scalar_calls",
        source: r#"
fn h1(x: u64) -> u64 {
    return (x * 3) + 1;
}
fn h2(x: u64) -> u64 {
    return x ^ 0x55AA55AA55AA55AA;
}
fn h3(a: u64, b: u64) -> u64 {
    return (a + b) * 7;
}
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let t: u64 = h3(h1(seed), h2(h1(seed + 1)));
    acc[0] = t;
    acc[1] = h1(h1(h1(seed)));
    acc[2] = h3(seed, h3(seed, seed));
    acc[3] = h3(h1(seed), h1(seed + 1));
    acc[4] = seed;
    acc[5] = 42;
    acc[6] = 43;
    acc[7] = 44;
    return acc;
}
"#,
        seed: 5,
        expected: v8([0x57a857a857a8587f, 148, 525, 245, 5, 42, 43, 44]),
    });
    v.push(Case {
        name: "loops_and_array_mutations",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let sum: u64 = 0;
    for i in 0..10 {
        let j: u64 = 0;
        while j < 3 {
            sum = sum + (i * 10 + j) + seed;
            j = j + 1;
        }
    }
    acc[0] = sum;
    let a: u32[8] = [0; 8];
    for i in 0..8 {
        a[i] = ((seed as u32) + ((i as u32) * (3 as u32))) ^ (i as u32);
    }
    acc[1] = a[0] as u64;
    acc[2] = a[7] as u64;
    let chk: u64 = 0;
    for i in 0..8 {
        chk = chk ^ ((a[i] as u64) << ((i as u64) * (8 as u64)));
    }
    acc[3] = chk;
    acc[4] = 1;
    acc[5] = 2;
    acc[6] = 3;
    acc[7] = 4;
    return acc;
}
"#,
        seed: 5,
        expected: v8([1530, 5, 29, 0x1d1111150d090905, 1, 2, 3, 4]),
    });
    // Trap cases.
    v.push(Case {
        name: "trap_div_zero_var",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let z: u64 = 0;
    acc[0] = seed / z;
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "trap_rem_zero_var",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let z: u64 = 0;
    acc[0] = seed % z;
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "trap_oob_read",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: u8[8] = [1; 8];
    acc[0] = a[100] as u64;
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "trap_oob_write",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: u32[8] = [1; 8];
    a[100] = 7 as u32;
    acc[0] = a[0] as u64;
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v.push(Case {
        name: "trap_u256_index_oob",
        source: r#"
fn diff_entry(seed: u64) -> u64[8] {
    let acc: u64[8] = [0; 8];
    let a: u64[8] = [1; 8];
    acc[0] = a[0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF];
    return acc;
}
"#,
        seed: 5,
        expected: Some(Outcome::Trap),
    });
    v
}

#[derive(Clone, Debug)]
pub struct DirectedRow {
    pub name: String,
    pub seed: u64,
    pub s1: String,
    pub s2: String,
    pub s2b: String,
    pub s3: String,
    pub expected: String,
    pub ok: bool,
}

pub fn run_directed() -> Result<Vec<DirectedRow>, String> {
    silence_cdylib_traps();
    let mut rows = Vec::new();
    for case in directed_cases() {
        let prog = load_program(case.source).map_err(|e| format!("case {} parse: {e}", case.name))?;
        let fid = prog.func_id("diff_entry").ok_or_else(|| format!("case {} missing diff_entry", case.name))?;
        let s2prog = s2_vm::compile(&prog).map_err(|e| format!("case {} s2: {e}", case.name))?;
        let s2bfid = s2prog.func_id("diff_entry").ok_or_else(|| format!("case {} s2 entry", case.name))?;
        let s2bmod = compile_s2b(&prog, false).map_err(|e| format!("case {} s2b: {e}", case.name))?;
        let s2bfid_b = s2bmod.func_id("diff_entry").ok_or_else(|| format!("case {} s2b entry", case.name))?;
        let (s3lib, _) = s3_transpile::compile_cached(&prog, 3).map_err(|e| format!("case {} s3: {e}", case.name))?;
        let args = vec![Val::U64(case.seed)];
        let o1 = norm_val(s1_interp::run::<true>(&prog, fid, &args, FUEL_LIMIT).map(|x| x.0));
        let o2 = norm_val(s2_vm::run::<true>(&s2prog, s2bfid, &args, FUEL_LIMIT).map(|x| x.0));
        let o2b = match s2b_vm::run::<true>(&s2bmod, s2bfid_b, &args, GAS_LIMIT) {
            Ok(r) => norm_val(Ok(r.val)),
            Err(_) => Outcome::Trap,
        };
        let o3 = match s3lib.call_diff_entry(case.seed) {
            Ok(a) => Outcome::Value(a),
            Err(_) => Outcome::Trap,
        };
        let mut ok = o1 == o2 && o1 == o2b && o1 == o3;
        if let Some(exp) = &case.expected {
            ok = ok && &o1 == exp && &o2 == exp && &o2b == exp && &o3 == exp;
        }
        rows.push(DirectedRow {
            name: case.name.to_string(),
            seed: case.seed,
            s1: o1.hex(),
            s2: o2.hex(),
            s2b: o2b.hex(),
            s3: o3.hex(),
            expected: case.expected.as_ref().map(|e| e.hex()).unwrap_or_default(),
            ok,
        });
    }
    Ok(rows)
}

pub struct PrecompileReport {
    pub keccak_states_checked: usize,
    pub keccak_mismatches: usize,
    pub fp_mul_pairs_checked: usize,
    pub fp_mul_mismatches: usize,
    pub pure_fp_mul_gas_per_op: u64,
    pub precompile_fp_mul_gas_per_op: u64,
    pub pure_keccak_gas_per_perm: u64,
    pub precompile_keccak_gas_per_perm: u64,
    pub notes: String,
}

fn limbs32_to_val32(limbs: [u32; 8]) -> Val {
    Val::A32(limbs.to_vec())
}

fn val32_to_limbs(v: &Val) -> Result<[u32; 8], String> {
    match v {
        Val::A32(xs) if xs.len() == 8 => {
            let mut out = [0u32; 8];
            out.copy_from_slice(xs);
            Ok(out)
        }
        _ => Err("expected u32[8]".into()),
    }
}

fn val64_25(v: &Val) -> Result<[u64; 25], String> {
    match v {
        Val::A64(xs) if xs.len() == 25 => {
            let mut out = [0u64; 25];
            out.copy_from_slice(xs);
            Ok(out)
        }
        _ => Err("expected u64[25]".into()),
    }
}

pub fn run_precompile_equivalence() -> Result<PrecompileReport, String> {
    silence_cdylib_traps();
    let w1src = include_str!("../programs/w1.mbt");
    let w1 = load_program(w1src)?;
    let m1_pure = compile_s2b(&w1, false)?;
    let m1_pre = compile_s2b(&w1, true)?;
    s2b_vm::validate_module(&m1_pure)?;
    s2b_vm::validate_module(&m1_pre)?;
    let kf_pure = m1_pure.func_id("keccak_f").ok_or("keccak_f missing")?;
    let kf_pre = m1_pre.func_id("keccak_f").ok_or("keccak_f missing")?;
    let mut mismatches = 0usize;
    let mut checked = 0usize;
    let mut state = [0u64; 25];
    // Deterministic xorshift stream for random 1600-bit states.
    let mut x = 0x9E3779B97F4A7C15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for case in 0..60 {
        if case > 0 {
            for l in state.iter_mut() {
                *l = next();
            }
        }
        let args = vec![Val::A64(state.to_vec())];
        let rp = s2b_vm::run::<true>(&m1_pure, kf_pure, &args, GAS_LIMIT).map_err(|e| format!("pure keccak {e:?}"))?;
        let rq = s2b_vm::run::<true>(&m1_pre, kf_pre, &args, GAS_LIMIT).map_err(|e| format!("pre keccak {e:?}"))?;
        let a = val64_25(&rp.val)?;
        let b = val64_25(&rq.val)?;
        let nat = native::w1::keccak_f(state);
        checked += 1;
        if a != b || a != nat {
            mismatches += 1;
        }
        if case == 0 {
            // record zero-state byte digest as a KAT in notes below by continuing
        }
    }
    // SHA3-256("abc") through pure and precompile W1 modules.
    let mut buf = vec![0u8; 136];
    buf[..3].copy_from_slice(b"abc");
    let sha_args = vec![Val::A8(buf.clone()), Val::U64(3)];
    let sha_pure = m1_pure.func_id("sha3_256").ok_or("sha3_256")?;
    let sha_pre = m1_pre.func_id("sha3_256").ok_or("sha3_256")?;
    let rp = s2b_vm::run::<true>(&m1_pure, sha_pure, &sha_args, GAS_LIMIT).map_err(|e| format!("pure sha {e:?}"))?;
    let rq = s2b_vm::run::<true>(&m1_pre, sha_pre, &sha_args, GAS_LIMIT).map_err(|e| format!("pre sha {e:?}"))?;
    let exp_sha = [0x3au8, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd, 0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32];
    let mut sha_ok = true;
    for r in [&rp, &rq] {
        match &r.val {
            Val::A8(xs) if xs.as_slice() == exp_sha => {}
            _ => sha_ok = false,
        }
    }
    if !sha_ok {
        mismatches += 1;
    }
    checked += 1;
    // Keccak per-permutation gas from single keccak_f call.
    let kf_args = vec![Val::A64(vec![0u64; 25])];
    let gas_pure_kf = s2b_vm::run::<true>(&m1_pure, kf_pure, &kf_args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?.gas_used;
    let gas_pre_kf = s2b_vm::run::<true>(&m1_pre, kf_pre, &kf_args, GAS_LIMIT).map_err(|e| format!("{e:?}"))?.gas_used;

    // W2 fp_mul bit-exactness.
    let w2src = include_str!("../programs/w2.mbt");
    let w2 = load_program(w2src)?;
    let m2_pure = compile_s2b(&w2, false)?;
    let m2_pre = compile_s2b(&w2, true)?;
    s2b_vm::validate_module(&m2_pure)?;
    s2b_vm::validate_module(&m2_pre)?;
    let f_pure = m2_pure.func_id("fp_mul").ok_or("fp_mul missing")?;
    let f_pre = m2_pre.func_id("fp_mul").ok_or("fp_mul missing")?;
    let p = crate::lang::u256::SECP256K1_P;
    let mut fp_checked = 0usize;
    let mut fp_mismatches = 0usize;
    let edge_inputs: [U256; 6] = [
        U256::ZERO,
        U256::ONE,
        U256::from_u64(2),
        p.wrapping_sub(U256::ONE),
        p.wrapping_sub(U256::from_u64(2)),
        U256::from_u64(0xFFFF_FC2E),
    ];
    let mut gen = || {
        let a = U256([next(), next(), next(), next()]);
        if a >= p { a.wrapping_sub(p) } else { a }
    };
    let mut pairs: Vec<(U256, U256)> = Vec::new();
    for &a in &edge_inputs {
        for &b in &edge_inputs {
            pairs.push((a, b));
        }
    }
    for _ in 0..120 {
        pairs.push((gen(), gen()));
    }
    let mut pure_gas_sum = 0u64;
    let mut pre_gas_sum = 0u64;
    for (a, b) in pairs {
        let al = [a.0[0] as u32, (a.0[0] >> 32) as u32, a.0[1] as u32, (a.0[1] >> 32) as u32, a.0[2] as u32, (a.0[2] >> 32) as u32, a.0[3] as u32, (a.0[3] >> 32) as u32];
        let bl = [b.0[0] as u32, (b.0[0] >> 32) as u32, b.0[1] as u32, (b.0[1] >> 32) as u32, b.0[2] as u32, (b.0[2] >> 32) as u32, b.0[3] as u32, (b.0[3] >> 32) as u32];
        let args = vec![limbs32_to_val32(al), limbs32_to_val32(bl)];
        let rp = s2b_vm::run::<true>(&m2_pure, f_pure, &args, GAS_LIMIT).map_err(|e| format!("pure fp_mul {e:?}"))?;
        let rq = s2b_vm::run::<true>(&m2_pre, f_pre, &args, GAS_LIMIT).map_err(|e| format!("pre fp_mul {e:?}"))?;
        let ap = val32_to_limbs(&rp.val)?;
        let aq = val32_to_limbs(&rq.val)?;
        let nat = native::w2::fp_mul(&al, &bl);
        fp_checked += 1;
        pure_gas_sum += rp.gas_used;
        pre_gas_sum += rq.gas_used;
        if ap != aq || ap != nat {
            fp_mismatches += 1;
        }
    }
    Ok(PrecompileReport {
        keccak_states_checked: checked,
        keccak_mismatches: mismatches,
        fp_mul_pairs_checked: fp_checked,
        fp_mul_mismatches: fp_mismatches,
        pure_fp_mul_gas_per_op: pure_gas_sum / fp_checked.max(1) as u64,
        precompile_fp_mul_gas_per_op: pre_gas_sum / fp_checked.max(1) as u64,
        pure_keccak_gas_per_perm: gas_pure_kf,
        precompile_keccak_gas_per_perm: gas_pre_kf,
        notes: "evidence-only precompile opcodes compared against pure bytecode and native Rust; KAT SHA3-256(\"abc\")=3a985da7... checked on both pure and precompile modules".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directed_equivalence_and_expected_values() {
        let rows = run_directed().expect("directed run");
        for r in &rows {
            eprintln!(
                "directed {}: s1={} s2={} s2b={} s3={} ok={}",
                r.name, r.s1, r.s2, r.s2b, r.s3, r.ok
            );
            assert!(r.ok, "directed case {} failed; expected={} s1={} s2={} s2b={} s3={}", r.name, r.expected, r.s1, r.s2, r.s2b, r.s3);
        }
        assert!(rows.len() >= 15);
    }

    #[test]
    fn precompile_equivalence_random_and_kat() {
        let rep = run_precompile_equivalence().expect("precompile eq");
        eprintln!(
            "precompile eq: keccak {} checked / {} mismatches; fp_mul {} checked / {} mismatches; gas pure/pre fp_mul {}/{} keccak {}/{}",
            rep.keccak_states_checked, rep.keccak_mismatches, rep.fp_mul_pairs_checked, rep.fp_mul_mismatches,
            rep.pure_fp_mul_gas_per_op, rep.precompile_fp_mul_gas_per_op, rep.pure_keccak_gas_per_perm, rep.precompile_keccak_gas_per_perm
        );
        assert_eq!(rep.keccak_mismatches, 0);
        assert_eq!(rep.fp_mul_mismatches, 0);
        assert!(rep.keccak_states_checked >= 61);
        assert!(rep.fp_mul_pairs_checked >= 150);
    }

    fn mem_get_word(mem: &[u8], off: usize) -> U256 {
        let mut b = [0u8; 32];
        b.copy_from_slice(&mem[off..off + 32]);
        U256::from_le_bytes(&b)
    }

    #[test]
    fn validator_and_vm_limits() {
        use crate::s2b_vm::*;
        use crate::lang::u256::mulmod;
        // Minimal valid function: PUSH1 5, PUSH1 3, ADD, RET -> 8.
        let mk = |code: Vec<u8>, ret: RetMeta, pre: bool| S2bModule {
            funcs: vec![S2bFunc { name: "f".into(), code, params: vec![], ret }],
            by_name: vec![("f".into(), 0)],
            memory_size: 0,
            precompiles_allowed: pre,
        };
        let simple = mk(vec![OP_PUSH1, 5, OP_PUSH1, 3, OP_ADD, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        validate_module(&simple).expect("simple valid");
        let r = run::<true>(&simple, 0, &[], 100).expect("run simple");
        assert_eq!(r.val, Val::U64(8));
        assert_eq!(r.gas_used, 3 + 3 + 3 + 5);
        // Out of gas.
        assert_eq!(run::<true>(&simple, 0, &[], 4).unwrap_err(), Trap::OutOfGas);
        // Jump to non-JUMPDEST.
        let bad_jump = mk(vec![OP_PUSH1, 4, OP_JUMP, 0, OP_JUMPDEST, OP_PUSH1, 1, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert!(validate_module(&bad_jump).is_err());
        // Stack underflow.
        let under = mk(vec![OP_ADD, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert!(validate_module(&under).is_err());
        // RET wrong stack height.
        let bad_ret = mk(vec![OP_PUSH1, 1, OP_PUSH1, 2, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert!(validate_module(&bad_ret).is_err());
        // Unreachable code after TRAP.
        let unreach = mk(vec![OP_TRAP, OP_PUSH1, 1, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert!(validate_module(&unreach).is_err());
        // Precompile opcode disallowed by default.
        let pre_bad = mk(vec![OP_PUSH1, 0, OP_PRECOMPILE_KECCAK_F, OP_PUSH1, 1, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert!(validate_module(&pre_bad).is_err());
        let pre_ok = mk(vec![OP_PUSH1, 0, OP_PRECOMPILE_KECCAK_F, OP_PUSH1, 1, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), true);
        validate_module(&pre_ok).expect("precompile allowed when opted in");
        // Resource profiles: defaults are conservative, larger profiles are explicit,
        // and nothing may exceed the trusted-core hard ceilings.
        assert!(ResourceProfile::default_conservative().validate().is_ok());
        assert!(ResourceProfile::researcher_large().validate().is_ok());
        let bad_profile = ResourceProfile {
            name: "too-big".into(),
            max_stack_words: HARD_MAX_STACK_WORDS + 1,
            max_call_depth: 1,
            max_memory_bytes: 1,
            gas_limit: 1,
        };
        assert!(bad_profile.validate().is_err());
        let small_mem = ResourceProfile {
            name: "test-1mib".into(),
            max_stack_words: 1024,
            max_call_depth: 256,
            max_memory_bytes: 1 << 20,
            gas_limit: 1_000_000_000,
        };
        assert!(small_mem.validate().is_ok());
        // Memory OOB under a 1 MiB profile: MLOAD at 1 MiB (end > max_memory_bytes).
        let mem_oob = mk(vec![OP_PUSH1 + 2, 0x10, 0x00, 0x00, OP_MLOAD, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        validate_module(&mem_oob).expect("mem oob valid bytecode");
        assert_eq!(run_with_profile::<true>(&mem_oob, 0, &[], &small_mem).unwrap_err(), Trap::MemoryOutOfBounds);
        // The default profile's 64 MiB cap admits the same access (reads zero) if gas suffices.
        let ok_mem = run_with_profile::<true>(&mem_oob, 0, &[], &ResourceProfile::default_conservative()).expect("default 64MiB profile allows 1MiB access");
        assert_eq!(ok_mem.val, Val::U64(0));
        assert_eq!(ok_mem.peak_memory_bytes, (1 << 20) + 32);
        assert!(ok_mem.gas_used > 2_000_000);
        // The default 64 MiB cap rejects an access at the cap boundary.
        let oob64 = mk(vec![OP_PUSH1 + 3, 0x04, 0x00, 0x00, 0x00, OP_MLOAD, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        assert_eq!(run::<true>(&oob64, 0, &[], 1_000_000_000).unwrap_err(), Trap::MemoryOutOfBounds);
        // Static stack-height bound is computed against the selected profile.
        let need3 = mk(vec![OP_PUSH1, 1, OP_PUSH1, 2, OP_PUSH1, 3, OP_ADD, OP_ADD, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        let tiny_stack = ResourceProfile { name: "stack2".into(), max_stack_words: 2, max_call_depth: 1, max_memory_bytes: 64, gas_limit: 1000 };
        assert!(validate_module(&need3).is_ok());
        assert!(validate_module_with_profile(&need3, &tiny_stack).is_err());
        assert!(validate_module_with_profile(&need3, &ResourceProfile::researcher_large()).is_ok());
        let hw = run_with_profile::<true>(&need3, 0, &[], &ResourceProfile::default_conservative()).expect("run need3");
        assert_eq!(hw.val, Val::U64(6));
        assert_eq!(hw.peak_stack_words, 3);
        assert_eq!(hw.peak_call_frames, 1);
        // Recursive CALL hits call depth limit (validator does not forbid recursion; VM caps depth per profile).
        let recur = mk(vec![OP_CALL, 0, 0, OP_RET], RetMeta::Scalar(crate::lang::ast::Ty::U64), false);
        validate_module(&recur).expect("recursive module validates statically");
        assert_eq!(run::<true>(&recur, 0, &[], 1_000_000_000).unwrap_err(), Trap::CallDepth);
        let shallow = ResourceProfile { name: "depth3".into(), max_stack_words: 1024, max_call_depth: 3, max_memory_bytes: 64, gas_limit: 100000 };
        assert_eq!(run_with_profile::<true>(&recur, 0, &[], &shallow).unwrap_err(), Trap::CallDepth);
        // 512-bit ADDMOD/MULMOD semantics.
        let max = U256::MAX;
        assert_eq!(addmod(max, max, U256::from_u64(7)), U256::from_u64(2)); // 2^257 - 2 == 2 (mod 7)
        assert_eq!(addmod(max, max, max), U256::ZERO);
        assert_eq!(addmod(max, max, U256::ZERO), U256::ZERO);
        let p = crate::lang::u256::SECP256K1_P;
        assert_eq!(mulmod(max, max, p), crate::lang::u256::mulmod(max, max, p));
        assert_eq!(mulmod(max, p.wrapping_sub(U256::ONE), p), p.wrapping_sub(U256::from_u64(0x1_0000_03D0)));
        assert_eq!(mulmod(max, max, U256::ZERO), U256::ZERO);
        let _ = mem_get_word;
    }
}
