#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;
#[path = "../../milkybar-proto/tests/common/passing.rs"]
mod passing;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_core::ast::Protocol;
use milkybar_core::group::{self, GroupId, twin};
use milkybar_core::runtime::Fault;
use milkybar_core::span::Severity;
use milkybar_host::oracle::{RunOptions, runtime_output};
use milkybar_host::report::{Output, host_output};
use milkybar_host::{FaultNetwork, Host, RngDraws, SplitMix64};
use milkybar_proto::Channel;
use milkybar_vm::Profile;
use passing::passing;
use replay::{Frontend, Root};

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

fn runnable() -> Vec<(String, String, Protocol)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            let source = std::fs::read_to_string(old_text::legacy_form(&path)).unwrap();
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            if analysis.iter().any(|d| d.severity == Severity::Error) {
                return None;
            }
            let report =
                milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut SplitMix64(1))
                    .ok()?;
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            report.all_passed().then_some((name, source, proto))
        })
        .collect()
}

#[derive(Debug, Default)]
struct Tally {
    same: usize,
    stopped: usize,
    refused: usize,
}

type Printed = Result<Output, String>;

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
    let ours = milkybar_host::oracle::run(proto, &options, &mut SplitMix64(seed))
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

fn check(name: &str, source: &str, root: &Root, strict: bool, n: &mut Tally) -> Result<(), String> {
    let profile = Profile::default_profile();
    let (g, artifacts) = root.lower(&profile)?;
    let proto = root.protocol();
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
    vars.sort_unstable();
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
    judge(&examples, |(name, source, proto), n| {
        let root = Root::Legacy(Box::new(proto.clone()));
        Some(check(name, source, &root, strict, n).map_err(|e| format!("{name}: {e}")))
    });
}

/// Checks the accepted examples over `group` whose honest session passes, and returns their number.
fn sweep_unified(examples: &[(String, String)], group: group::Profile, strict: bool) -> usize {
    judge(examples, |(name, source), n| {
        let root = passing(Frontend::Unified, source, group)?;
        Some(check(name, source, &root, strict, n).map_err(|e| format!("{name}: {e}")))
    })
}

fn judge<T: Sync>(
    examples: &[T],
    check: impl Fn(&T, &mut Tally) -> Option<Result<(), String>> + Sync,
) -> usize {
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let started = std::time::Instant::now();
    let next = AtomicUsize::new(0);
    let results: Vec<(Vec<String>, Tally, usize)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut n = Tally::default();
                    let mut failures = Vec::new();
                    let mut checked = 0;
                    while let Some(example) = examples.get(next.fetch_add(1, Ordering::Relaxed)) {
                        if let Some(result) = check(example, &mut n) {
                            failures.extend(result.err());
                            checked += 1;
                        }
                    }
                    (failures, n, checked)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failures: Vec<&String> = results.iter().flat_map(|(f, ..)| f).collect();
    let checked: usize = results.iter().map(|(.., checked)| checked).sum();
    println!(
        "{checked} examples in {:.1?}; faulted runs: {} identical, {} identical except where the host stopped a role, {} refused (a dropped message is never read)",
        started.elapsed(),
        results.iter().map(|(_, n, _)| n.same).sum::<usize>(),
        results.iter().map(|(_, n, _)| n.stopped).sum::<usize>(),
        results.iter().map(|(_, n, _)| n.refused).sum::<usize>(),
    );
    assert!(
        failures.is_empty(),
        "{} of {checked} examples differ:\n{}",
        failures.len(),
        failures
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    checked
}

#[test]
fn probe() {
    let native = runnable();
    for (name, _, proto) in &native {
        println!("PROBE legacy {:?} {name}", proto.group_profile().unwrap());
    }
    for (name, source, proto) in &native {
        if proto.group_profile().is_ok_and(|p| p.group == GroupId::Ristretto255) {
            let source = twin(source, group::Profile::SECP256K1).unwrap();
            let proto = milkybar_core::parser::parse_str(&source).unwrap();
            let run = milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut SplitMix64(1));
            println!("PROBE legacy twin {} {name}@secp256k1", run.is_ok_and(|r| r.all_passed()));
        }
    }
    for (name, source) in replay::examples().iter().chain(&replay::twins()) {
        for group in [group::Profile::LEGACY, group::Profile::SECP256K1] {
            if passing(Frontend::Unified, source, group).is_some() {
                println!("PROBE unified {group:?} {name}");
            }
        }
    }
    for (name, source) in replay::examples() {
        if let Some(root) = passing(Frontend::Unified, &source, group::Profile::SECP256K1) {
            let mut n = Tally::default();
            let found = check(&name, &source, &root, false, &mut n);
            println!("PROBE native {name} {found:?} {n:?}");
        }
    }
}

fn is_schnorr_or_diffie_hellman(name: &str) -> bool {
    name == "examples/schnorr.mb" || name == "examples/diffie_hellman.mb"
}

#[test]
fn schnorr_and_diffie_hellman_match_the_runtime() {
    sweep(is_schnorr_or_diffie_hellman, true);
}

#[test]
fn unified_schnorr_and_diffie_hellman_match_the_runtime() {
    let mut examples = replay::examples();
    examples.retain(|(name, _)| is_schnorr_or_diffie_hellman(name));
    let checked = sweep_unified(&examples, group::Profile::LEGACY, true);
    assert_eq!(checked, 2);
}

#[test]
#[ignore = "every runnable example on the VM: minutes in release"]
fn every_example_matches_the_runtime() {
    sweep(|_| true, false);
}

#[test]
fn every_unified_example_matches_the_runtime() {
    let checked = sweep_unified(&replay::examples(), group::Profile::LEGACY, false);
    assert!(checked >= 90, "only {checked} examples run");
}

#[test]
fn unified_secp256k1_twins_match_the_runtime() {
    let checked = sweep_unified(&replay::twins(), group::Profile::SECP256K1, false);
    assert!(checked >= 90, "only {checked} twins run");
}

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
            let source = twin(&source, group::Profile::SECP256K1)?;
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let report =
                milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut SplitMix64(1))
                    .ok()?;
            report
                .all_passed()
                .then(|| (format!("{name}@secp256k1"), source, proto))
        })
        .collect();
    sweep_over(twins, false);
}
