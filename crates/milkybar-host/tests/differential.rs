#[path = "../../milkybar-proto/tests/common/passing.rs"]
mod passing;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;
#[path = "common/runnable.rs"]
mod runnable;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_core::ast::Protocol;
use milkybar_core::group;
use milkybar_core::runtime::Fault;
use milkybar_host::oracle::{RunOptions, runtime_output};
use milkybar_host::report::{Output, host_output};
use milkybar_host::{FaultNetwork, Host, RngDraws, SplitMix64};
use milkybar_proto::Channel;
use milkybar_vm::Profile;
use passing::passing;
use replay::{Frontend, Root};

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

/// Checks the accepted examples over `group` whose honest session passes, and returns their names.
fn sweep(examples: &[(String, String)], group: group::Profile, strict: bool) -> BTreeSet<String> {
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let started = std::time::Instant::now();
    let next = AtomicUsize::new(0);
    let results: Vec<(Vec<String>, Tally, Vec<&String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut n = Tally::default();
                    let mut failures = Vec::new();
                    let mut checked = Vec::new();
                    while let Some((name, source)) =
                        examples.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        if let Some(root) = passing(Frontend::Unified, source, group) {
                            let result = check(name, source, &root, strict, &mut n);
                            failures.extend(result.err().map(|e| format!("{name}: {e}")));
                            checked.push(name);
                        }
                    }
                    (failures, n, checked)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failures: Vec<&String> = results.iter().flat_map(|(f, ..)| f).collect();
    let checked: BTreeSet<_> = (results.iter())
        .flat_map(|(.., checked)| checked.iter().map(|name| (*name).clone()))
        .collect();
    println!(
        "{} examples in {:.1?}; faulted runs: {} identical, {} identical except where the host stopped a role, {} refused (a dropped message is never read)",
        checked.len(),
        started.elapsed(),
        results.iter().map(|(_, n, _)| n.same).sum::<usize>(),
        results.iter().map(|(_, n, _)| n.stopped).sum::<usize>(),
        results.iter().map(|(_, n, _)| n.refused).sum::<usize>(),
    );
    assert!(
        failures.is_empty(),
        "{} of {} examples differ:\n{}",
        failures.len(),
        checked.len(),
        failures
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    checked
}

#[test]
fn unified_schnorr_and_diffie_hellman_match_the_runtime() {
    let names = ["examples/diffie_hellman.mb", "examples/schnorr.mb"];
    let mut examples = replay::examples();
    examples.retain(|(name, _)| names.contains(&name.as_str()));
    let checked = sweep(&examples, group::Profile::LEGACY, true);
    assert!(checked.iter().eq(names), "{checked:?}");
}

#[test]
fn every_unified_example_matches_the_runtime() {
    let checked = sweep(&replay::examples(), group::Profile::LEGACY, false);
    runnable::expect_all("ristretto255", &checked);
}

#[test]
fn unified_secp256k1_twins_match_the_runtime() {
    let examples = runnable::secp256k1_examples();
    let checked = sweep(&examples, group::Profile::SECP256K1, false);
    runnable::expect_secp256k1(&checked);
}

#[test]
fn a_unified_example_without_a_group_matches_the_runtime() {
    let checked = sweep(&replay::examples(), group::Profile::NONE, false);
    assert!(checked.iter().eq([runnable::GROUPLESS]), "{checked:?}");
}
