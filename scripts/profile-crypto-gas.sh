#!/usr/bin/env bash
# Measurement for the WS11 precompile design (crates/milkybar-vm/README.md): attribute the
# vm-isa-2 gas of one honest Schnorr and Diffie-Hellman session per role, and of the lib/lang test
# suites, to lib/lang function classes through the VM observer, and project gas under the
# precompile scenarios. Builds a throwaway crate against the workspace crates; not run in CI.
# The design's numbers were measured at vm-isa-1, before the curve libraries' field arithmetic
# moved to the precompiles.
# Usage: scripts/profile-crypto-gas.sh [proto] [suites]
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp "$root/Cargo.lock" "$work/"
cp "$root/scripts/measured_program.rs" "$root/scripts/measured_source.rs" "$work/src/"
cat >"$work/Cargo.toml" <<EOF
[package]
name = "profile-crypto-gas"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
milkybar-lang = { path = "$root/crates/milkybar-lang" }
milkybar-lower = { path = "$root/crates/milkybar-lower" }
milkybar-proto = { path = "$root/crates/milkybar-proto" }
milkybar-vm = { path = "$root/crates/milkybar-vm" }
EOF
cat >"$work/src/main.rs" <<'EOF'
//! Attribute vm-isa-2 gas to lib/lang function classes through the VM observer, and project it
//! under the WS11 precompile scenarios of crates/milkybar-vm/README.md.

mod measured_program;
mod measured_source;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{LoweredFunction, LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_vm::{Event, Observer, Outcome, Profile, VerifiedArtifact};

const CLASSES: [&str; 8] = [
    "field mul/sqr/reduce",
    "field add/sub/neg",
    "field inv/pow/sqrt",
    "point add/dbl/neg",
    "scalar mult (ladder)",
    "point enc/dec/eq/check",
    "hash (SHA-2, Keccak)",
    "everything else",
];
const OTHER: usize = 7;

/// The class of a lib/lang function; unlisted functions are "everything else".
fn class(name: &str) -> usize {
    let hash = ["sha256_", "sha512_", "keccak", "sha3_", "shake", "prim_sha", "prim_keccak"];
    if hash.iter().any(|p| name.starts_with(p))
        || ["rot", "absorb", "squeeze32", "load_state", "store_state"].contains(&name)
    {
        return 6;
    }
    match name {
        "mulmod"
        | "mulmod_ref"
        | "mulmod_mont"
        | "mont_mul"
        | "fe_mul"
        | "fmul"
        | "fmul_ref"
        | "fmul_mont"
        | "smul"
        | "smul_ref"
        | "smul_mont"
        | "ed25519_mod_l_64"
        | "ed25519_mod_l_u256"
        | "mb_scalar_wide"
        | "mb_scalar_from_wide" => 0,
        "addmod" | "submod" | "borrow_mask" | "fe_add" | "fe_sub" | "fadd" | "fsub" | "fneg"
        | "sadd" | "ssub" | "sneg" => 1,
        "powmod" | "fe_inv" | "finv" | "sinv" | "fsqrt" | "rist_sqrt_ratio" => 2,
        "eadd" | "edbl" | "eneg" | "identity" | "padd" | "pdbl" | "pneg" | "pinf" | "ppadd"
        | "ppdbl" => 3,
        "emul" | "emul_vartime" | "emul_checked" | "pmul" | "pmul_checked" => 4,
        "on_curve" | "epoint_eq" | "point_eq" | "enc_affine" | "encode" | "decode"
        | "decode_strict" | "rist_decode" | "rist_encode" | "rist_eq" | "rist_map"
        | "rist_from_uniform" | "rist_is_neg" | "rist_abs" | "scalar_canonical" => 5,
        _ => OTHER,
    }
}

const SCENARIOS: [&str; 4] = [
    "S0 MULMOD/ADDMOD",
    "S1 +FINV/FPOW/FSQRT",
    "S2 +curve, SMUL",
    "S3 +SHA-2, Keccak-f",
];

/// Projected gas per call of a lib/lang function a scenario replaces (precompile plus operand
/// traffic), or `None` where it stays bytecode.
fn replacement(name: &str) -> [Option<u64>; 4] {
    let (s1, s2, s3) = (1, 2, 3);
    let from = |first: usize, gas: u64| std::array::from_fn(|i| (i >= first).then_some(gas));
    match name {
        "mulmod" => from(0, 28),
        "addmod" | "submod" => from(0, 20),
        "powmod" => from(s1, 2_812),
        "eadd" => from(s2, 120),
        "edbl" => from(s2, 104),
        "ppadd" => from(s2, 152),
        "ppdbl" => from(s2, 128),
        "padd" | "pdbl" => from(s2, 3_050),
        "emul" => from(s2, 36_050),
        "pmul" => from(s2, 40_050),
        "emul_vartime" => from(s2, 27_050),
        "prim_sha256_block" => from(s3, 144),
        "prim_sha512_block" | "prim_keccak_f1600" => from(s3, 174),
        _ => [None; 4],
    }
}

#[derive(Clone, Copy)]
struct Frame {
    func: usize,
    /// Innermost and outermost classified function on the stack.
    leaf: usize,
    outer: usize,
    total: u64,
    /// Per scenario: inside a replaced function.
    replaced: [bool; 4],
}

#[derive(Default)]
struct Totals {
    gas: u64,
    leaf: [u64; 8],
    outer: [u64; 8],
    projected: [u64; 4],
    inclusive: BTreeMap<String, (u64, u64)>,
}

impl Totals {
    fn merge(&mut self, o: &Totals) {
        self.gas += o.gas;
        for i in 0..8 {
            self.leaf[i] += o.leaf[i];
            self.outer[i] += o.outer[i];
        }
        for i in 0..4 {
            self.projected[i] += o.projected[i];
        }
        for (k, (gas, calls)) in &o.inclusive {
            let e = self.inclusive.entry(k.clone()).or_default();
            *e = (e.0 + gas, e.1 + calls);
        }
    }
}

/// Charges the gas between consecutive `Step`s to the frame that executed the earlier
/// instruction; `Call` and `Ret` take effect at the next `Step`, after that charge.
struct Profiler<'a> {
    names: &'a HashMap<usize, String>,
    stack: Vec<Frame>,
    last_gas: u64,
    push: Option<usize>,
    pop: bool,
    t: Totals,
}

impl<'a> Profiler<'a> {
    fn new(names: &'a HashMap<usize, String>) -> Profiler<'a> {
        Profiler {
            names,
            stack: Vec::new(),
            last_gas: 0,
            push: None,
            pop: false,
            t: Totals::default(),
        }
    }

    fn enter(&mut self, func: usize) {
        let name = self.names.get(&func).map_or("?", String::as_str);
        let own = class(name);
        let parent = self.stack.last().copied();
        let (leaf, outer, outer_replaced) = parent.map_or((OTHER, OTHER, [false; 4]), |p| {
            (p.leaf, p.outer, p.replaced)
        });
        let mut replaced = outer_replaced;
        for (i, gas) in replacement(name).into_iter().enumerate() {
            if let (false, Some(gas)) = (outer_replaced[i], gas) {
                replaced[i] = true;
                self.t.projected[i] += gas;
            }
        }
        self.stack.push(Frame {
            func,
            leaf: if own == OTHER { leaf } else { own },
            outer: if outer == OTHER { own } else { outer },
            total: 0,
            replaced,
        });
    }

    fn leave(&mut self) {
        let f = self.stack.pop().expect("frame");
        let name = self.names.get(&f.func).cloned().unwrap_or_default();
        let e = self.t.inclusive.entry(name).or_default();
        *e = (e.0 + f.total, e.1 + 1);
        if let Some(p) = self.stack.last_mut() {
            p.total += f.total;
        }
    }

    fn charge(&mut self, gas: u64) {
        let Some(top) = self.stack.last_mut() else {
            return;
        };
        top.total += gas;
        let top = *top;
        self.t.leaf[top.leaf] += gas;
        self.t.outer[top.outer] += gas;
        for (i, replaced) in top.replaced.into_iter().enumerate() {
            if !replaced {
                self.t.projected[i] += gas;
            }
        }
    }

    fn finish(mut self, gas_used: u64) -> Totals {
        self.charge(gas_used - self.last_gas);
        while !self.stack.is_empty() {
            self.leave();
        }
        self.t.gas = gas_used;
        self.t
    }
}

impl Observer for Profiler<'_> {
    fn event(&mut self, event: Event) {
        match event {
            Event::Step {
                func, gas_before, ..
            } => {
                if self.stack.is_empty() {
                    self.enter(func);
                }
                self.charge(gas_before - self.last_gas);
                self.last_gas = gas_before;
                if std::mem::take(&mut self.pop) {
                    self.leave();
                }
                if let Some(target) = self.push.take() {
                    self.enter(target);
                }
            }
            Event::Call { target } => self.push = Some(target),
            Event::Ret => self.pop = true,
            _ => {}
        }
    }
}

/// The name of a library function without its module, by which `class` knows it.
fn bare(name: &str) -> &str {
    match name.strip_prefix("std/").and_then(|path| path.split_once("::")) {
        Some((_, name)) => name,
        None => name,
    }
}

fn profile_run(
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    entry: usize,
    args: &[milkybar_vm::U256],
    profile: &Profile,
) -> (Outcome, Totals) {
    let names = functions
        .iter()
        .map(|f| (f.vm_index, bare(&f.name).to_string()))
        .collect();
    let mut profiler = Profiler::new(&names);
    let outcome = artifact
        .execute_observed(entry, args, profile, &mut profiler)
        .expect("the VM host refused the run");
    let gas = outcome.gas_used();
    (outcome, profiler.finish(gas))
}

/// The VM as an executor, accumulating a profile per role.
struct RoleVm<'a> {
    entries: HashMap<String, (&'a LoweredSet, &'a Manifest, String)>,
    profile: Profile,
    roles: BTreeMap<String, Totals>,
}

impl Executor for RoleVm<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let (set, manifest, role) = self.entries[symbol].clone();
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest.encode_args(&values).expect("entry arguments");
        let (outcome, totals) = profile_run(
            &set.artifact,
            &set.functions,
            manifest.function_index,
            &words,
            &self.profile,
        );
        self.roles.entry(role).or_default().merge(&totals);
        match outcome {
            Outcome::Success { output, .. } => Ok(output),
            other => Err(Stop::Fault(format!("{symbol}: {other}"))),
        }
    }
}

/// One honest session with seeded draws; a profile per role.
fn protocol(root: &str, file: &str, profile: &Profile) -> Vec<(String, Totals)> {
    let program = measured_program::load(Path::new(root), file).expect("check");
    let (g, artifacts) = program.for_replay(profile).expect("lower");
    let mut entries = HashMap::new();
    let roles = g.roles.iter().map(|r| r.name.clone()).zip(&artifacts.roles);
    let global = std::iter::once(("verify_global".to_string(), &artifacts.global_verify));
    for (role, set) in roles.chain(global) {
        for m in set
            .iter()
            .flat_map(|set| set.entries.iter().map(move |m| (set, m)))
        {
            entries.insert(m.1.symbol.clone(), (m.0, m.1, role.clone()));
        }
    }
    let mut vm = RoleVm {
        entries,
        profile: profile.clone(),
        roles: BTreeMap::new(),
    };
    let mut state = 7u64;
    let mut byte = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (state ^ (state >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) as u8
    };
    let draws: Vec<[u8; 64]> = g
        .draws
        .iter()
        .map(|_| std::array::from_fn(|_| byte()))
        .collect();
    let session = drive::run(&g, &mut vm, &draws, &mut |_, b| Some(b.to_vec())).expect("run");
    assert!(session.all_accepted(&g), "{file}: honest session rejected");
    vm.roles
        .into_iter()
        .map(|(role, t)| (format!("{} {role}", g.protocol), t))
        .collect()
}

/// Every `test` block of the library files concatenated, all but the last without tests; a
/// library that imports (WS17 M7) with its imports blanked.
fn suite(root: &str, files: &[&str], profile: &Profile) -> Totals {
    let mut source = String::new();
    for (i, file) in files.iter().enumerate() {
        let text = std::fs::read_to_string(format!("{root}/lib/lang/{file}")).expect("read");
        let text = milkybar_lang::stdlib::unimported(&text);
        let mut skip = false;
        for line in text.lines() {
            skip |= i + 1 < files.len() && line.starts_with("test \"");
            if !skip {
                source.push_str(line);
                source.push('\n');
            }
            skip &= line != "}";
        }
    }
    let program = measured_source::compile(&source).expect("compile");
    let mut total = Totals::default();
    for test in milkybar_lower::lower_test_drivers(&program, profile) {
        let l = test.driver.expect("lowers");
        let (outcome, t) = profile_run(&l.artifact, &l.functions, l.entry, &[], profile);
        assert!(matches!(outcome, Outcome::Success { .. }), "{}", test.name);
        total.merge(&t);
    }
    total
}

fn row(label: &str, cells: impl IntoIterator<Item = String>) {
    let cells: Vec<String> = cells.into_iter().collect();
    println!("| {label} | {} |", cells.join(" | "));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = args[0].as_str();
    let picks: Vec<&String> = args[1..].iter().collect();
    let want = |k: &str| picks.is_empty() || picks.iter().any(|a| *a == k);
    let profile = Profile::researcher(1_000_000_000_000);
    let mut rows = Vec::new();
    if want("proto") {
        for file in ["examples/schnorr.mb", "examples/diffie_hellman.mb"] {
            rows.extend(protocol(root, file, &profile));
        }
    }
    let suites: [(&str, &[&str]); 10] = [
        ("sha256", &["sha256.mb"]),
        ("sha512", &["sha512.mb"]),
        ("keccak", &["keccak.mb"]),
        ("ed25519", &["prims.mb", "ed25519.mb"]),
        ("ristretto255", &["prims.mb", "ed25519.mb", "ristretto255.mb"]),
        (
            "Ed25519 sig",
            &["prims.mb", "ed25519.mb", "sha512.mb", "ed25519_sig.mb"],
        ),
        ("secp256k1", &["prims.mb", "secp256k1.mb"]),
        (
            "ECDSA",
            &["prims.mb", "secp256k1.mb", "sha256.mb", "ecdsa_secp256k1.mb"],
        ),
        ("BIP-340", &["prims.mb", "secp256k1.mb", "sha256.mb", "bip340.mb"]),
        ("ECDH", &["prims.mb", "secp256k1.mb", "ecdh_secp256k1.mb"]),
    ];
    if want("suites") {
        for (label, files) in suites {
            rows.push((format!("suite {label}"), suite(root, files, &profile)));
        }
    }
    let pct = |a: u64, b: u64| format!("{:.1}%", 100.0 * a as f64 / b.max(1) as f64);
    for (title, outer) in [("innermost", false), ("outermost", true)] {
        println!("\nGas share by the {title} classified lib/lang function on the stack:\n");
        row(
            "workload",
            ["gas".to_string()]
                .into_iter()
                .chain(CLASSES.map(String::from)),
        );
        for (name, t) in &rows {
            let shares = if outer { t.outer } else { t.leaf };
            row(
                name,
                [t.gas.to_string()]
                    .into_iter()
                    .chain(shares.map(|g| pct(g, t.gas))),
            );
        }
    }
    println!("\nProjected gas (reduction factor):\n");
    row(
        "workload",
        ["today".to_string()]
            .into_iter()
            .chain(SCENARIOS.map(String::from)),
    );
    for (name, t) in &rows {
        let cells = t
            .projected
            .iter()
            .map(|&p| format!("{p} ({:.0}x)", t.gas as f64 / p as f64));
        row(name, [t.gas.to_string()].into_iter().chain(cells));
    }
    println!("\nInclusive gas per call of the costliest functions:\n");
    for (name, t) in &rows {
        let mut fns: Vec<_> = t
            .inclusive
            .iter()
            .filter(|(f, _)| class(f) != OTHER)
            .collect();
        fns.sort_by_key(|(_, (gas, _))| std::cmp::Reverse(*gas));
        let top = fns
            .iter()
            .take(6)
            .map(|(f, (gas, calls))| format!("{f} {} x {}", calls, gas / calls));
        println!("{name}: {}", top.collect::<Vec<_>>().join(", "));
    }
}
EOF
CARGO_TARGET_DIR="$root/target/profile-crypto-gas" \
    cargo run --release --quiet --manifest-path "$work/Cargo.toml" -- "$root" "$@"
