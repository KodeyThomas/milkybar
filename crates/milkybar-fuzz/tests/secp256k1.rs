#[path = "../../milkybar-cli/tests/common/old_text.rs"]
mod old_text;
#[path = "../../milkybar-proto/tests/common/passing.rs"]
mod passing;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;
#[path = "../../milkybar-host/tests/common/runnable.rs"]
mod runnable;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_core::group::{self, twin};
use milkybar_core::span::Severity;
use milkybar_fuzz::{Config, Fuzzer};
use milkybar_host::SplitMix64;
use milkybar_host::oracle::RunOptions;
use milkybar_proto::Channel;
use milkybar_vm::Profile;
use passing::passing;
use replay::{Frontend, Root, on_both};

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") && !path.ends_with("groups") {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "mb") {
            out.push(path);
        }
    }
}

fn twins() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            let source = twin(
                &std::fs::read_to_string(old_text::legacy_form(&path)).unwrap(),
                group::Profile::SECP256K1,
            )?;
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            if analysis.iter().any(|d| d.severity == Severity::Error) {
                return None;
            }
            let report =
                milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut SplitMix64(1))
                    .ok()?;
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            report.all_passed().then_some((name, source))
        })
        .collect()
}

#[test]
fn every_receiving_role_of_every_twin_gets_its_honest_sessions() {
    let (_, roles) = honest_sessions(&twins(), |source| {
        Some(Frontend::Legacy.read(source).unwrap())
    });
    assert_eq!(roles, 154);
}

#[test]
fn every_receiving_role_of_every_unified_twin_gets_its_honest_sessions() {
    let (names, roles) = honest_sessions(&runnable::secp256k1_examples(), |source| {
        passing(Frontend::Unified, source, group::Profile::SECP256K1)
    });
    runnable::expect_secp256k1(&names);
    assert!(roles >= 153, "only {roles} receiving roles");
}

#[test]
fn the_receiving_role_of_an_example_without_a_group_gets_its_honest_sessions() {
    let mut examples = replay::examples();
    examples.retain(|(name, _)| name == runnable::GROUPLESS);
    let (names, roles) = honest_sessions(&examples, |source| {
        passing(Frontend::Unified, source, group::Profile::NONE)
    });
    assert_eq!((names.len(), roles), (1, 1));
}

/// Starts a fuzzer for every receiving role of the examples that `read` accepts, and returns the
/// names of those examples and the number of those roles.
fn honest_sessions(
    examples: &[(String, String)],
    read: impl Fn(&str) -> Option<Root> + Sync,
) -> (BTreeSet<String>, usize) {
    let profile = Profile::default_profile();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let next = AtomicUsize::new(0);
    let results: Vec<(Vec<&String>, usize, Vec<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let (mut names, mut roles, mut failures) = (Vec::new(), 0, Vec::new());
                    while let Some((name, source)) =
                        examples.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        let Some(root) = read(source) else { continue };
                        names.push(name);
                        let (g, artifacts) =
                            (root.lower(&profile)).unwrap_or_else(|e| panic!("{name}: {e}"));
                        let receivers = g.roles.iter().filter(|r| {
                            g.messages.iter().any(|m| {
                                m.to == r.name && matches!(m.channel, Channel::Wire { .. })
                            })
                        });
                        for r in receivers {
                            let config = Config::new(&r.name, 7);
                            let proto = root.protocol();
                            match Fuzzer::new(proto, &g, &artifacts, profile.clone(), config) {
                                Ok(_) => roles += 1,
                                Err(e) => failures.push(format!("{name} {}: {e}", r.name)),
                            }
                        }
                    }
                    (names, roles, failures)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let names: BTreeSet<_> = (results.iter())
        .flat_map(|r| r.0.iter().map(|name| (*name).clone()))
        .collect();
    let roles: usize = results.iter().map(|r| r.1).sum();
    let failures: Vec<&String> = results.iter().flat_map(|r| &r.2).collect();
    println!("{} examples, {roles} receiving roles", names.len());
    assert!(failures.is_empty(), "{failures:#?}");
    (names, roles)
}

#[test]
fn honest_secp256k1_verifiers_give_no_finding() {
    let schnorr = include_str!("../../../examples/schnorr.mb");
    let fiat_shamir = include_str!("../../../examples/corpus/schnorr_fiat_shamir.mb");
    let profile = Profile::default_profile();
    on_both(|frontend| {
        for (src, role) in [
            (schnorr, "Verifier"),
            (schnorr, "Prover"),
            (fiat_shamir, "Verifier"),
        ] {
            let source = twin(src, group::Profile::SECP256K1).unwrap();
            let root = frontend.read(&source).unwrap();
            let (g, artifacts) = root.lower(&profile).unwrap();
            let config = Config::new(role, 7);
            let proto = root.protocol();
            let f = Fuzzer::new(proto, &g, &artifacts, profile.clone(), config).unwrap();
            let r = f.fuzz(120);
            assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
            assert_eq!(r.cases, 120);
        }
    });
}
