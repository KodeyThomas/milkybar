//! The calibration harness of `crates/milkybar-vm/README.md`, section 6: it
//! measures the `vm-isa-1` bytecode throughput `k` (gas per ns, the median over
//! lowered `lib/lang` workloads) and the worst-case time `t` of every precompile
//! on worst-case public parameters, derives each schedule 2 constant by the
//! rule `ceil(1.5 k t)`, and fails if any price is below it.
//!
//! Run on an idle machine with `scripts/calibrate-precompiles.sh`; it waits
//! for the one-minute load average to fall below `CALIBRATION_MAX_LOAD`
//! (default 1) before each of `CALIBRATION_RUNS` runs (default 5) and keeps
//! the worst time of each case.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::time::{Duration, Instant};

use milkybar_lang::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lower::{EntryShape, lower_entries};
use milkybar_vm::gas::*;
use milkybar_vm::precompile::*;
use milkybar_vm::{Outcome, Profile, U256};

fn hex(s: &str) -> U256 {
    let b: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    U256::from_be_slice(&b)
}

fn n(v: u64) -> U256 {
    U256::from_u64(v)
}

/// SplitMix64 words.
fn word(i: u64) -> U256 {
    let mut s = 0x1234_5678u64.wrapping_mul(i + 1);
    U256(std::array::from_fn(|_| {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z ^ (z >> 27)
    }))
}

/// The best time per call in ns over five batches of about 20 ms each.
fn time(mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    f();
    let once = start.elapsed().max(Duration::from_nanos(50));
    let iters = (Duration::from_millis(20).as_nanos() / once.as_nanos()).clamp(3, 1_000_000);
    (0..5)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..iters {
                f();
            }
            t.elapsed().as_nanos() as f64 / iters as f64
        })
        .fold(f64::MAX, f64::min)
}

/// The one-minute load average, where the platform reports it.
fn load() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/loadavg").ok().or_else(|| {
        let out = std::process::Command::new("sysctl")
            .args(["-n", "vm.loadavg"])
            .output()
            .ok()?;
        String::from_utf8(out.stdout).ok()
    })?;
    text.split_whitespace()
        .find_map(|w| w.trim_matches(['{', '}']).parse().ok())
}

/// A prime `c 2^s + 1` (Fermat to five bases, enough for a timing input)
/// and its least quadratic non-residue.
fn prime_with_two_adicity(s: usize) -> (U256, U256) {
    let pow = |a: U256, e: U256, m: U256| run(F_POW, &[a, e, m]).0;
    for c in (1u64..).step_by(2) {
        let m = n(c).shift_left(s as u32).wrapping_add(U256::ONE);
        if m.shift_right(s as u32) != n(c) {
            panic!("no prime with 2-adicity {s} below 2^256");
        }
        let minus = m.wrapping_sub(U256::ONE);
        if [2, 3, 5, 7, 11]
            .iter()
            .all(|&b| pow(n(b), minus, m) == U256::ONE)
        {
            let half = minus.shift_right(1);
            let z = (2u64..).map(n).find(|&z| pow(z, half, m) == minus).unwrap();
            return (m, z);
        }
    }
    unreachable!()
}

/// One measured case: `(op, mode, n)` and the label of its input.
type Case = (u8, u8, usize, String);

/// Every case's worst-case input words.
fn cases() -> Vec<(Case, Vec<U256>)> {
    let p25519 = hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
    let psecp = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f");
    let all_ones = U256::MAX;
    let mut out: Vec<(Case, Vec<U256>)> = Vec::new();
    let mut push = |op, mode, terms, label: &str, words: Vec<U256>| {
        out.push(((op, mode, terms, label.to_owned()), words));
    };
    for (label, m) in [
        ("2^255-19", p25519),
        ("secp256k1 p", psecp),
        ("2^256-1", all_ones),
    ] {
        let (a, b) = (word(1).div_rem(m).1, word(2).div_rem(m).1);
        for op in [F_ADD, F_SUB, F_MUL] {
            push(op, FIELD_256, 1, label, vec![a, b, m]);
        }
        for op in [F_NEG, F_SQR, F_INV] {
            push(op, FIELD_256, 1, label, vec![a, m]);
        }
        push(F_POW, FIELD_256, 1, label, vec![a, U256::MAX, m]);
    }
    // F_SQRT over the public 2-adicity `s` of `m - 1`.
    let bls = hex("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");
    let mut sqrt = vec![(psecp, n(3)), (p25519, n(2)), (bls, n(7))];
    sqrt.extend([64, 128, 192, 224].map(prime_with_two_adicity));
    // The descriptor takes any odd modulus, so `s` runs to 255 (`2^255 + 1`), past the last prime
    // (224); a composite modulus runs the same constant-time loop, with any `z`.
    let top = U256::ONE.shift_left(255).wrapping_add(U256::ONE);
    sqrt.extend([232, 240, 248].map(|s| (top.wrapping_add(U256::ONE.shift_left(s)), n(3))));
    sqrt.push((top, n(3)));
    for (m, z) in sqrt {
        push(F_SQRT, FIELD_256, 1, "", vec![n(4), z, m]);
    }
    // Curves: edwards25519 and secp256k1, their base points.
    let ed = [
        p25519,
        p25519.wrapping_sub(U256::ONE),
        hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
    ];
    let sw = [psecp, U256::ZERO, n(7)];
    let (bx, by) = (
        hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
        hex("6666666666666666666666666666666666666666666666666666666666666658"),
    );
    let bt = run(F_MUL, &[bx, by, p25519]).0;
    let (gx, gy) = (
        hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"),
        hex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
    );
    let mut dense = U256::ZERO;
    for i in (0..256).step_by(5) {
        dense.0[i / 64] |= 1 << (i % 64);
    }
    let shapes = [
        ("edwards25519", TE_256, vec![bx, by, U256::ONE, bt], ed),
        ("secp256k1", SW_256, vec![gx, gy, U256::ONE], sw),
    ];
    for (label, mode, base, desc) in shapes {
        // A second point, 7 * base, at a non-trivial projective scale.
        let mut q = run_op(EC_SMUL, mode, &[[n(7)].as_slice(), &base, &desc].concat()).0
            [..base.len()]
            .to_vec();
        if mode == SW_256 {
            q = run_op(EC_DBL, mode, &[q.as_slice(), &desc].concat()).0[..3].to_vec();
        }
        let p = &base;
        push(EC_ADD, mode, 1, label, [p, &q[..], &desc].concat());
        push(EC_DBL, mode, 1, label, [&q[..], &desc].concat());
        push(EC_NEG, mode, 1, label, [&q[..], &desc].concat());
        push(EC_EQ, mode, 1, label, [&q[..], &q[..], &desc].concat());
        push(EC_ON_CURVE, mode, 1, label, [&q[..], &desc].concat());
        push(EC_TO_AFFINE, mode, 1, label, [&q[..], &desc].concat());
        for (k, what) in [(word(3), "random"), (dense, "dense"), (U256::MAX, "ones")] {
            let words = [&[k], p.as_slice(), &desc].concat();
            push(EC_SMUL, mode, 1, &format!("{label}, {what}"), words.clone());
            push(EC_SMUL_VT, mode, 1, &format!("{label}, {what}"), words);
        }
        // Distinct points (i + 2) * base for up to 256 terms.
        let points: Vec<Vec<U256>> = (0..MAX_TERMS)
            .map(|i| {
                let w = [&[n(i + 2)], p.as_slice(), &desc].concat();
                run_op(EC_SMUL, mode, &w).0[..base.len()].to_vec()
            })
            .collect();
        for terms in [1, 2, 3, 4, 8, 16, 32, 64, 128, 256] {
            for (op, k) in [(EC_MSM, None), (EC_MSM_VT, Some(dense))] {
                let ks = (0..terms).map(|i| k.unwrap_or_else(|| word(100 + i as u64)));
                let words: Vec<U256> = ks
                    .chain(points[..terms].iter().flatten().copied())
                    .chain(desc)
                    .collect();
                push(op, mode, terms, label, words);
            }
        }
    }
    for (op, slots) in [(SHA256_BLOCK, 24), (SHA512_BLOCK, 24), (KECCAK_F1600, 25)] {
        push(op, 0, 1, "", (0..slots).map(|i| n(word(i).0[0])).collect());
    }
    out
}

fn measure_op((op, mode, _, _): &Case, words: &[U256]) -> f64 {
    let (op, mode) = (*op, *mode);
    if matches!(op, SHA256_BLOCK | SHA512_BLOCK | KECCAK_F1600) {
        time(|| {
            black_box(run_hash(op, black_box(words)));
        })
    } else {
        time(|| {
            black_box(run_op(op, mode, black_box(words)));
        })
    }
}

/// `k`: gas per ns of `vm-isa-1` bytecode on lowered `lib/lang` workloads. The files are pasted
/// together, a library that imports (WS17 M7) with its imports blanked.
fn throughput() -> Vec<(&'static str, f64)> {
    let lib = |f: &str| {
        let path = format!("{}/../../lib/lang/{f}", env!("CARGO_MANIFEST_DIR"));
        milkybar_lang::stdlib::unimported(&std::fs::read_to_string(path).expect("library readable"))
    };
    let workloads: [(&str, &[&str], &str); 6] = [
        ("emul", &["prims.mb", "ed25519.mb"], "emul(a, B).x"),
        (
            "ed25519 fe_inv",
            &["prims.mb", "ed25519.mb"],
            "fe_inv(a % P)",
        ),
        ("pmul", &["prims.mb", "secp256k1.mb"], "pmul(a % N, G).x"),
        (
            "secp256k1 fe_mul",
            &["prims.mb", "secp256k1.mb"],
            "fe_mul(a % P, a % P)",
        ),
        (
            "sha256_msg",
            &["sha256.mb"],
            "sha256_msg(b\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\")[0] as u256 + a",
        ),
        (
            "keccak_256",
            &["keccak.mb"],
            "keccak_256(b\"0123456789abcdef\")[0] as u256 + a",
        ),
    ];
    let profile = Profile {
        gas_schedule_id: 1,
        ..Profile::researcher(1 << 40)
    };
    workloads
        .iter()
        .map(|(name, files, body)| {
            let mut source: String = files.iter().map(|f| lib(f)).collect::<Vec<_>>().join("\n");
            source.push_str(&format!(
                "\nfn k_entry(a: u256) -> u256 {{ return {body}; }}\n"
            ));
            let program = milkybar_lang::compile(&source).expect("workload compiles");
            let set = lower_entries(&program, &[("k_entry", EntryShape::new())], &profile)
                .expect("workload lowers");
            let manifest = &set.entries[0];
            let a = Value::Int(LangU256 { limbs: word(9).0 });
            let args = manifest.encode_args(&[a]).expect("scalar arg");
            let run = || {
                set.artifact
                    .execute(manifest.function_index, &args, &profile)
                    .expect("runs")
            };
            let Outcome::Success { gas_used, .. } = run() else {
                panic!("{name} did not succeed")
            };
            let ns = time(|| {
                black_box(run());
            });
            (*name, gas_used as f64 / ns)
        })
        .collect()
}

/// Up to 1,000 gas, a multiple of 8; above, of 100.
fn round(g: f64) -> u64 {
    let g = g.ceil().max(1.0) as u64;
    let step = if g <= 1_000 { 8 } else { 100 };
    g.div_ceil(step) * step
}

fn two_adicity(m: U256) -> u64 {
    let m1 = m.wrapping_sub(U256::ONE);
    (0..256)
        .find(|&i| m1.shift_right(i).0[0] & 1 == 1)
        .unwrap_or(0) as u64
}

fn price(op: u8, mode: u8, terms: usize, words: &[U256]) -> u64 {
    info(op, mode).unwrap().gas + dynamic_gas(op, mode, terms, words)
}

#[test]
#[ignore = "timing: run on an idle machine with scripts/calibrate-precompiles.sh"]
fn calibrate() {
    let env = |name: &str, default: f64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let (runs, max_load) = (
        env("CALIBRATION_RUNS", 5.0) as usize,
        env("CALIBRATION_MAX_LOAD", 1.0),
    );
    let cases = cases();
    let mut worst = vec![0f64; cases.len()];
    let mut k_runs = Vec::new();
    // Earlier reports (`CALIBRATION_PRIOR`, comma-separated paths) count as runs too: the
    // last report in each gives its `k` and the worst time of every case it has, by row.
    let prior = std::env::var("CALIBRATION_PRIOR").unwrap_or_default();
    for path in prior.split(',').filter(|p| !p.is_empty()) {
        let text = std::fs::read_to_string(path).expect("prior report readable");
        let last = &text[text.rfind("\nk = ").expect("a report in the prior file")..];
        let k: f64 = last[5..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let times: BTreeMap<String, f64> = last
            .lines()
            .filter(|l| l.starts_with("| 0x"))
            .map(|l| {
                let cols: Vec<&str> = l.split('|').map(str::trim).collect();
                (cols[1..5].join(" | "), cols[5].parse().unwrap())
            })
            .collect();
        for (w, case) in worst.iter_mut().zip(&cases) {
            if let Some(&t) = times.get(&row(&case.0, &case.1)) {
                *w = w.max(t);
            }
        }
        println!("prior report {path}: k = {k:.4} gas/ns");
        k_runs.push(k);
    }
    let mut under = Vec::new();
    if runs == 0 {
        under = report(&cases, &worst, &k_runs);
    }
    for r in 1..=runs {
        let mut waited = 0;
        while load().is_some_and(|l| l >= max_load) {
            std::thread::sleep(Duration::from_secs(15));
            waited += 15;
        }
        let at_start = load();
        let k = throughput();
        for (w, (case, words)) in worst.iter_mut().zip(&cases) {
            *w = w.max(measure_op(case, words));
        }
        let mut ks: Vec<f64> = k.iter().map(|(_, k)| *k).collect();
        ks.sort_by(f64::total_cmp);
        let median = ks[ks.len() / 2];
        println!(
            "run {r}: load {} after {waited} s, k = {median:.4} gas/ns ({})",
            at_start.map_or("unknown".into(), |l| format!("{l:.2}")),
            k.iter()
                .map(|(n, k)| format!("{n} {k:.3}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        k_runs.push(median);
        // A full report after every run, so a run cut short still leaves one.
        println!("\n## After {r} of {runs} runs\n");
        under = report(&cases, &worst, &k_runs);
    }
    assert!(
        under.is_empty(),
        "priced below ceil(1.5 k t):\n{}",
        under.join("\n")
    );
}

/// Prints every case's worst time, `ceil(1.5 k t)` and price, and the schedule
/// constants derived from them; returns the cases priced below the rule.
fn report(cases: &[(Case, Vec<U256>)], worst: &[f64], k_runs: &[f64]) -> Vec<String> {
    // The pessimistic pairing: the largest `k` with every case's worst time.
    let k = k_runs.iter().copied().fold(0.0, f64::max);
    let needs = |t: f64| (1.5 * k * t).ceil();
    println!("\nk = {k:.4} gas/ns (largest per-run median)\n");
    println!("| op | mode | n | input | worst ns | needs `ceil(1.5 k t)` | price |");
    println!("|---|---:|---:|---|---:|---:|---:|");
    let mut need: BTreeMap<(u8, u8, usize, String), f64> = BTreeMap::new();
    let mut under = Vec::new();
    for ((case @ (op, mode, terms, _), words), &t) in cases.iter().zip(worst) {
        let (g, p, row) = (needs(t), price(*op, *mode, *terms, words), row(case, words));
        println!("| {row} | {t:.0} | {g:.0} | {p} |");
        if (p as f64) < g {
            under.push(format!("{row}: {p} < {g}"));
        }
        let label = row.rsplit(" | ").next().unwrap();
        let key = (
            *op,
            *mode,
            *terms,
            if *op == F_SQRT {
                label.to_owned()
            } else {
                String::new()
            },
        );
        let e = need.entry(key).or_default();
        *e = e.max(g);
    }
    // The constants, derived from the needs.
    let get = |op, mode, terms| need[&(op, mode, terms, String::new())];
    let max = |keys: &[(u8, u8)]| keys.iter().map(|&(o, m)| get(o, m, 1)).fold(0.0, f64::max);
    let mut derived: Vec<(&str, u64, u64)> = vec![
        (
            "G_F_ADD",
            G_F_ADD,
            round(max(&[(F_ADD, 0), (F_SUB, 0), (F_NEG, 0)])),
        ),
        ("G_F_MUL", G_F_MUL, round(max(&[(F_MUL, 0), (F_SQR, 0)]))),
        ("G_F_EXP", G_F_EXP, round(max(&[(F_INV, 0), (F_POW, 0)]))),
    ];
    let sqrt: Vec<(u64, f64)> = need
        .iter()
        .filter(|((op, ..), _)| *op == F_SQRT)
        .map(|((.., l), &g)| (l[4..].parse().unwrap(), g))
        .collect();
    let (s0, g0) = sqrt.iter().min_by_key(|(s, _)| *s).copied().unwrap();
    let step = sqrt
        .iter()
        // The loop's slope, from the large `s` where it dominates the noise.
        .filter(|(s, _)| *s >= 32)
        .map(|&(s, g)| ((g - g0) / (s * s - s0 * s0) as f64).ceil() as u64)
        .max()
        .unwrap_or(0)
        .max(G_F_SQRT_STEP);
    let sqrt_base = round(
        sqrt.iter()
            .map(|&(s, g)| g - (step * s * s) as f64)
            .fold(0.0, f64::max),
    );
    derived.push(("G_F_SQRT", G_F_SQRT, sqrt_base));
    derived.push(("G_F_SQRT_STEP", G_F_SQRT_STEP, step));
    for (name, cur, op, mode) in [
        ("G_EC_ADD_SW", G_EC_ADD_SW, EC_ADD, SW_256),
        ("G_EC_DBL_SW", G_EC_DBL_SW, EC_DBL, SW_256),
        ("G_EC_ADD_TE", G_EC_ADD_TE, EC_ADD, TE_256),
        ("G_EC_DBL_TE", G_EC_DBL_TE, EC_DBL, TE_256),
    ] {
        derived.push((name, cur, round(get(op, mode, 1))));
    }
    derived.push((
        "G_EC_NEG",
        G_EC_NEG,
        round(max(&[(EC_NEG, SW_256), (EC_NEG, TE_256)])),
    ));
    // `V`: Weierstrass validation is a discriminant, priced at its M4 value;
    // the Edwards `V` is what Edwards `EC_ON_CURVE` costs beyond the shared
    // `G_EC_ON_CURVE`, itself the Weierstrass price less `V_SW`.
    let v_sw = G_EC_V_SW;
    let on_curve = round(get(EC_ON_CURVE, SW_256, 1) - v_sw as f64);
    let v_te = round(get(EC_ON_CURVE, TE_256, 1) - on_curve as f64);
    let own = |op| round((get(op, SW_256, 1) - v_sw as f64).max(get(op, TE_256, 1) - v_te as f64));
    derived.push(("G_EC_EQ", G_EC_EQ, own(EC_EQ)));
    derived.push(("G_EC_ON_CURVE", G_EC_ON_CURVE, on_curve));
    derived.push(("G_EC_TO_AFFINE", G_EC_TO_AFFINE, own(EC_TO_AFFINE)));
    derived.push(("G_EC_V_SW", G_EC_V_SW, v_sw));
    derived.push(("G_EC_V_TE", G_EC_V_TE, v_te));
    for (smul, msm, mode, v, names) in [
        (
            EC_SMUL,
            EC_MSM,
            SW_256,
            v_sw,
            ["G_EC_SMUL_SW", "G_EC_MSM_SW"],
        ),
        (
            EC_SMUL,
            EC_MSM,
            TE_256,
            v_te,
            ["G_EC_SMUL_TE", "G_EC_MSM_TE"],
        ),
        (
            EC_SMUL_VT,
            EC_MSM_VT,
            SW_256,
            v_sw,
            ["G_EC_SMUL_VT_SW", "G_EC_MSM_VT_SW"],
        ),
        (
            EC_SMUL_VT,
            EC_MSM_VT,
            TE_256,
            v_te,
            ["G_EC_SMUL_VT_TE", "G_EC_MSM_VT_TE"],
        ),
    ] {
        // One term of `EC_MSM*` runs the `EC_SMUL*` code: both bound the base.
        let base = round(get(smul, mode, 1).max(get(msm, mode, 1)) - v as f64);
        let total = (base + v) as f64;
        let term = need
            .iter()
            .filter(|((op, m, t, _), _)| *op == msm && *m == mode && *t > 1)
            .map(|((.., t, _), &g)| (g - total) / (*t - 1) as f64)
            .fold(0.0, f64::max);
        let current = |name: &str| match name {
            "G_EC_SMUL_SW" => G_EC_SMUL_SW,
            "G_EC_SMUL_TE" => G_EC_SMUL_TE,
            "G_EC_SMUL_VT_SW" => G_EC_SMUL_VT_SW,
            "G_EC_SMUL_VT_TE" => G_EC_SMUL_VT_TE,
            "G_EC_MSM_SW" => G_EC_MSM_SW,
            "G_EC_MSM_TE" => G_EC_MSM_TE,
            "G_EC_MSM_VT_SW" => G_EC_MSM_VT_SW,
            _ => G_EC_MSM_VT_TE,
        };
        derived.push((names[0], current(names[0]), base));
        let term = (term.ceil().max(1.0) as u64).div_ceil(100) * 100;
        derived.push((names[1], current(names[1]), term));
    }
    for (name, cur, op) in [
        ("G_SHA256_BLOCK", G_SHA256_BLOCK, SHA256_BLOCK),
        ("G_SHA512_BLOCK", G_SHA512_BLOCK, SHA512_BLOCK),
        ("G_KECCAK_F1600", G_KECCAK_F1600, KECCAK_F1600),
    ] {
        derived.push((name, cur, round(get(op, 0, 1))));
    }
    println!("\n| constant | current | derived |\n|---|---:|---:|");
    for (name, cur, new) in &derived {
        let mark = if cur == new { "" } else { " (changes)" };
        println!("| `{name}` | {cur} | {new}{mark} |");
    }
    under
}

/// A case's row key in the report: op, mode, terms and its input label (`s` for `F_SQRT`).
fn row(&(op, mode, terms, ref label): &Case, words: &[U256]) -> String {
    let label = match op {
        F_SQRT => format!("s = {}", two_adicity(*words.last().unwrap())),
        _ => label.clone(),
    };
    format!("{op:#04x} | {mode} | {terms} | {label}")
}
