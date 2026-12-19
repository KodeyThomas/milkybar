#!/usr/bin/env bash
# Measurement for the WS18 design (crates/milkybar-proto/README.md, "Design: everything through
# the VM"). For every protocol under examples/ (examples/lang excluded) it records how far the
# pipeline gets (parse, check, generate, type-check, lower; vm-isa-2 unless told otherwise), the wall time of each
# stage, one honest run on the VM against `milkybar run`, the AST attack engine's verdicts and
# time, and the VM replay of every ATTACK trace. Builds a throwaway crate against the workspace
# crates; not run in CI.
# Usage: scripts/measure-vm-coverage.sh [threads [isa]]   (a TSV row per protocol on stdout)
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp "$root/Cargo.lock" "$work/"
cat >"$work/Cargo.toml" <<EOF
[package]
name = "measure-vm-coverage"
version = "0.0.0"
edition = "2024"
publish = false

[workspace]

[dependencies]
milkybar-core = { path = "$root/crates/milkybar-core" }
milkybar-host = { path = "$root/crates/milkybar-host" }
milkybar-lang = { path = "$root/crates/milkybar-lang" }
milkybar-oracle = { path = "$root/crates/milkybar-oracle" }
milkybar-proto = { path = "$root/crates/milkybar-proto" }
milkybar-vm = { path = "$root/crates/milkybar-vm" }
EOF
cat >"$work/src/main.rs" <<'EOF'
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use milkybar_core::attack::{AttackClaim, AttackOptions, Verdict, attack};
use milkybar_oracle::RunOptions;
use milkybar_core::span::Severity;
use milkybar_host::{HonestNetwork, Host, RngDraws, ScriptedNetwork, SplitMix64, TraceDraws};
use milkybar_vm::Profile;

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// One TSV row: file, stage reached, cause, check/compile/vm/runtime/attack times (ms), gas,
/// runtime result, VM result, verdict counts, replays.
fn measure(root: &Path, path: &Path, isa: u32) -> String {
    let name = path.strip_prefix(root).unwrap().display().to_string();
    let source = std::fs::read_to_string(path).unwrap();
    let row = |stage: &str, cause: &str, rest: &str| format!("{name}\t{stage}\t{cause}\t{rest}");
    let t = Instant::now();
    let Ok(proto) = milkybar_core::parser::parse_str(&source) else {
        return row("parse", "parse error", "");
    };
    let errors: Vec<_> = milkybar_core::analyzer::analyze(&proto)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    let check_ms = ms(t);
    // `milkybar attack` (and `--confirm-vm`) analyse a protocol that `check` rejects, so the
    // pipeline goes on; the stage says whether `check` accepted it.
    let (ok, checked) = match errors.first() {
        Some(e) => ("unchecked", format!("check: {}", e.message)),
        None => ("ok", String::new()),
    };
    let row = |stage: &str, cause: &str, rest: &str| match stage {
        "ok" => row(ok, &checked, rest),
        _ if ok == "unchecked" => row(&format!("{stage} (unchecked)"), cause, rest),
        _ => row(stage, cause, rest),
    };
    let t = Instant::now();
    let g = match milkybar_proto::generate(&proto) {
        Ok(g) => g,
        Err(d) => return row("generate", &d.message, &format!("{check_ms:.1}")),
    };
    if let Err(d) = milkybar_lang::compile(&g.program()) {
        return row("typecheck", &d[0].message, &format!("{check_ms:.1}"));
    }
    let profile = Profile {
        gas_schedule_id: isa,
        ..Profile::default_profile()
    };
    let artifacts = match milkybar_proto::artifact::lower(&g, &profile) {
        Ok(a) => a,
        Err(e) => return row("lower", &e, &format!("{check_ms:.1}")),
    };
    let compile_ms = ms(t);
    let bytes: usize = artifacts.all().map(|s| s.bytes.len()).sum();

    let mut host = Host::new(&g, &artifacts, profile.clone());
    host.sessions = milkybar_host::threat_sessions(&proto);
    let t = Instant::now();
    let vm = host.run(&mut RngDraws(&mut SplitMix64(1)), &mut HonestNetwork);
    let vm_ms = ms(t);
    let (gas, vm_result) = match &vm {
        Ok(run) => (
            run.gas(),
            if run.sessions.iter().all(|s| s.all_accepted(&g)) { "pass" } else { "fail" }.to_string(),
        ),
        Err(u) => (0, format!("UNKNOWN {}", u.reason)),
    };
    let t = Instant::now();
    let rt = milkybar_oracle::run(&proto, &RunOptions::default(), &mut SplitMix64(1));
    let rt_ms = ms(t);
    let rt_result = match rt {
        Ok(r) if r.all_passed() => "pass".to_string(),
        Ok(_) => "fail".to_string(),
        Err(d) => format!("error {}", d.message),
    };

    let t = Instant::now();
    let report = attack(&proto, &AttackOptions::default(), &mut SplitMix64(7));
    let attack_ms = ms(t);
    let (mut verdicts, mut replays) = ([0usize; 5], [0usize; 4]);
    let mut replay_ms = 0.0;
    if let Ok(report) = &report {
        for r in &report.results {
            let i = match &r.verdict {
                Verdict::Holds(_) => 0,
                Verdict::Attack { .. } => 1,
                Verdict::Unknown(_) => 2,
                Verdict::Unsupported(_) => 3,
                Verdict::Vacuous(_) => 4,
            };
            verdicts[i] += 1;
            let Verdict::Attack { attack_trace, .. } = &r.verdict else {
                continue;
            };
            if matches!(attack_trace.claim, AttackClaim::NoExtractor { .. }) {
                replays[3] += 1;
                continue;
            }
            let t = Instant::now();
            let mut host = Host::new(&g, &artifacts, profile.clone());
            host.sessions = attack_trace.sessions;
            let outcome = ScriptedNetwork::new(&g, attack_trace).map(|mut net| {
                let run = host.run(&mut TraceDraws::new(attack_trace), &mut net);
                (run.is_ok(), net.finish().is_empty())
            });
            replay_ms += ms(t);
            replays[match outcome {
                Ok((true, true)) => 0,
                Ok((true, false)) => 1,
                _ => 2,
            }] += 1;
        }
    }
    let attack_cell = report.as_ref().map_or_else(
        |d| format!("error {}", d.message),
        |_| format!("H{} A{} U{} X{} V{}", verdicts[0], verdicts[1], verdicts[2], verdicts[3], verdicts[4]),
    );
    row(
        "ok",
        "",
        &format!(
            "{check_ms:.1}\t{compile_ms:.0}\t{vm_ms:.0}\t{rt_ms:.1}\t{attack_ms:.0}\t{replay_ms:.0}\t{gas}\t{bytes}\t{rt_result}\t{vm_result}\t{attack_cell}\treplay ok{} diverged{} unknown{} no-extractor{}",
            replays[0], replays[1], replays[2], replays[3]
        ),
    )
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap());
    let threads: usize = std::env::args().nth(2).map_or(4, |n| n.parse().unwrap());
    let isa: u32 = std::env::args().nth(3).map_or(2, |n| n.parse().unwrap());
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    let (next, rows) = (AtomicUsize::new(0), Mutex::new(Vec::new()));
    let start = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some(f) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let r = measure(&root, f, isa);
                    eprintln!("{r}");
                    rows.lock().unwrap().push(r);
                }
            });
        }
    });
    let mut rows = rows.into_inner().unwrap();
    rows.sort();
    println!("file\tstage\tcause\tcheck_ms\tcompile_ms\tvm_ms\truntime_ms\tattack_ms\treplay_ms\tgas\tartifact_bytes\truntime\tvm\tverdicts\treplays");
    rows.iter().for_each(|r| println!("{r}"));
    println!("# {} protocols, vm-isa-{isa}, {threads} threads, {:.1} s wall", files.len(), start.elapsed().as_secs_f64());
}
EOF
CARGO_TARGET_DIR="$root/target/measure-vm-coverage" \
    cargo run --release --quiet --manifest-path "$work/Cargo.toml" -- "$root" "$@"
