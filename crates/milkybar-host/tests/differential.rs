//! `milkybar vm-run` against `milkybar run`: under the same seeded RNG, the host's output for the
//! lowered roles on the VM equals the runtime's, honest and under `--tamper` / `--drop`.
//!
//! The default tests cover Schnorr and Diffie-Hellman with every fault, and the secp256k1 twin of
//! every runnable example (each `= Ristretto255;` becomes `Secp256k1 encoding sec1_compressed
//! hash sha256;`); the full legacy sweep is `cargo test -p milkybar-host --release -- --ignored`.

use std::path::{Path, PathBuf};

use milkybar_core::ast::Protocol;
use milkybar_core::group::GroupId;
use milkybar_core::runtime::{self, Fault, RunOptions};
use milkybar_core::span::Severity;
use milkybar_host::report::{Output, host_output, runtime_output};
use milkybar_host::{FaultNetwork, Host, RngDraws, SplitMix64};
use milkybar_proto::{Channel, artifact};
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

const SECP: &str = "Secp256k1 encoding sec1_compressed hash sha256;";

/// The protocol over secp256k1: each `= Ristretto255;` declaration becomes a secp256k1 one,
/// and a protocol without one gets the generator-less form.
fn twin(src: &str) -> String {
    if src.contains("= Ristretto255;") {
        return src.replace("= Ristretto255;", &format!("= {SECP}"));
    }
    let open = src
        .find("protocol")
        .and_then(|p| src[p..].find('{').map(|b| p + b + 1))
        .expect("a protocol");
    format!("{} group {SECP}{}", &src[..open], &src[open..])
}

/// Every example (outside `examples/lang/`) that `milkybar run` accepts, sorted.
fn runnable() -> Vec<(String, String, Protocol)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(&path).unwrap();
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            if analysis.iter().any(|d| d.severity == Severity::Error) {
                return None;
            }
            let report = runtime::run(&proto, &RunOptions::default(), &mut SplitMix64(1)).ok()?;
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            report.all_passed().then_some((name, source, proto))
        })
        .collect()
}

/// How a run with faults compared.
#[derive(Debug, Default)]
struct Tally {
    same: usize,
    /// The host stopped a role the runtime kept running: equal wherever both ran.
    stopped: usize,
    /// A role blocked on a dropped message it never reads: the runtime runs on, the host refuses.
    refused: usize,
}

/// What a command prints, or its error.
type Printed = Result<Output, String>;

/// `milkybar run` (`Err`: the runtime's error) and `milkybar vm-run` for one fault set.
fn outputs(
    host: &Host,
    proto: &Protocol,
    source: &str,
    faults: &[Fault],
    seed: u64,
) -> Result<(Printed, Printed), String> {
    let options = RunOptions {
        faults: faults.to_vec(),
    };
    let trace = faults.is_empty();
    let ours = runtime::run(proto, &options, &mut SplitMix64(seed))
        .map(|r| runtime_output(proto, source, &r, trace))
        .map_err(|d| d.message);
    let mut net = FaultNetwork {
        messages: &host.g.messages,
        group: host.g.backend.profile.group,
        faults: faults.to_vec(),
    };
    let run = host
        .run(&mut RngDraws(&mut SplitMix64(seed)), &mut net)
        .map_err(|u| u.to_string())?;
    Ok((ours, host_output(host, proto, source, &run, trace)))
}

/// The host's output may differ only where it stopped a role: a check it never ran or a message
/// it never sent. Never may it accept what the runtime rejects.
fn compare(
    faults: &[Fault],
    strict: bool,
    rt: Printed,
    vm: Printed,
    n: &mut Tally,
) -> Result<(), String> {
    let (rt, vm) = match (rt, vm) {
        (Err(_), Err(_)) => {
            n.same += 1;
            return Ok(());
        }
        (Ok(rt), Ok(vm)) if rt == vm => {
            n.same += 1;
            return Ok(());
        }
        (Ok(rt), Ok(vm)) if !strict && !vm.ok && !rt.ok => (rt, vm),
        (Ok(_), Err(e)) if !strict && e.contains("was dropped") => {
            n.refused += 1;
            return Ok(());
        }
        (rt, vm) => return Err(format!("{faults:?}: runtime {rt:#?}\nvm-run {vm:#?}")),
    };
    let lines = |o: &Output| o.stdout.lines().map(String::from).collect::<Vec<_>>();
    let (a, b) = (lines(&rt), lines(&vm));
    let stopped = a.len() == b.len()
        && a.iter()
            .zip(&b)
            .all(|(x, y)| x == y || y.ends_with(": NOT RUN") || y.ends_with(": NOT SENT"));
    if !stopped {
        return Err(format!(
            "{faults:?}: runtime\n{}vm-run\n{}",
            rt.stdout, vm.stdout
        ));
    }
    n.stopped += 1;
    Ok(())
}

/// Honest (with `--trace`), then `--tamper` and `--drop` of every wire variable.
fn check(
    name: &str,
    source: &str,
    proto: &Protocol,
    strict: bool,
    n: &mut Tally,
) -> Result<(), String> {
    let profile = Profile::default_profile();
    let g = milkybar_proto::generate(proto).map_err(|d| d.message)?;
    let artifacts = artifact::lower(&g, &profile)?;
    let host = Host::new(&g, &artifacts, profile);
    let seed = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
    });
    let (rt, vm) = outputs(&host, proto, source, &[], seed)?;
    if rt != vm {
        return Err(format!("honest: runtime {rt:#?}\nvm-run {vm:#?}"));
    }
    let mut vars: Vec<&str> = g
        .messages
        .iter()
        .filter(|m| matches!(m.channel, Channel::Wire { .. }))
        .map(|m| m.var.as_str())
        .collect();
    vars.sort();
    vars.dedup();
    for var in vars {
        for fault in [Fault::Tamper(var.into()), Fault::Drop(var.into())] {
            let (rt, vm) = outputs(&host, proto, source, std::slice::from_ref(&fault), seed)?;
            compare(&[fault], strict, rt, vm, n)?;
        }
    }
    Ok(())
}

fn sweep(filter: impl Fn(&str) -> bool, strict: bool) {
    let examples: Vec<_> = runnable().into_iter().filter(|e| filter(&e.0)).collect();
    sweep_over(examples, strict);
}

fn sweep_over(examples: Vec<(String, String, Protocol)>, strict: bool) {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let started = std::time::Instant::now();
    let results: Vec<(Vec<String>, Tally)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let examples = &examples;
                scope.spawn(move || {
                    let mut n = Tally::default();
                    let failures = examples
                        .iter()
                        .skip(t)
                        .step_by(threads)
                        .filter_map(|(name, source, proto)| {
                            check(name, source, proto, strict, &mut n)
                                .err()
                                .map(|e| format!("{name}: {e}"))
                        })
                        .collect();
                    (failures, n)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failures: Vec<&String> = results.iter().flat_map(|(f, _)| f).collect();
    println!(
        "{} examples in {:.1?}; faulted runs: {} identical, {} identical except where the host stopped a role, {} refused (a dropped message is never read)",
        examples.len(),
        started.elapsed(),
        results.iter().map(|(_, n)| n.same).sum::<usize>(),
        results.iter().map(|(_, n)| n.stopped).sum::<usize>(),
        results.iter().map(|(_, n)| n.refused).sum::<usize>(),
    );
    assert!(
        failures.is_empty(),
        "{} of {} examples differ:\n{}",
        failures.len(),
        examples.len(),
        failures
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn schnorr_and_diffie_hellman_match_the_runtime() {
    sweep(
        |name| name == "examples/schnorr.mb" || name == "examples/diffie_hellman.mb",
        true,
    );
}

#[test]
#[ignore = "every runnable example on the VM: minutes in release"]
fn every_example_matches_the_runtime() {
    sweep(|_| true, false);
}

/// The secp256k1 twin of every runnable legacy example that `milkybar run` accepts.
#[test]
fn secp256k1_twins_match_the_runtime() {
    let twins = runnable()
        .into_iter()
        .filter(|(_, _, proto)| {
            proto
                .group_profile()
                .is_ok_and(|p| p.group == GroupId::Ristretto255)
        })
        .filter_map(|(name, source, _)| {
            let source = twin(&source);
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let report = runtime::run(&proto, &RunOptions::default(), &mut SplitMix64(1)).ok()?;
            report
                .all_passed()
                .then(|| (format!("{name}@secp256k1"), source, proto))
        })
        .collect();
    sweep_over(twins, false);
}
