#[path = "../../milkybar-proto/tests/common/passing.rs"]
mod passing;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;
#[path = "../../milkybar-host/tests/common/runnable.rs"]
mod runnable;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_core::group::{self, twin};
use milkybar_fuzz::{Config, Fuzzer};
use milkybar_proto::Channel;
use milkybar_vm::Profile;
use passing::passing;
use replay::Frontend;

#[test]
fn every_receiving_role_of_every_unified_twin_gets_its_honest_sessions() {
    let examples = runnable::secp256k1_examples();
    let (names, roles) = honest_sessions(&examples, group::Profile::SECP256K1);
    runnable::expect_secp256k1(&names);
    assert!(roles >= 153, "only {roles} receiving roles");
}

#[test]
fn the_receiving_role_of_an_example_without_a_group_gets_its_honest_sessions() {
    let mut examples = replay::examples();
    examples.retain(|(name, _)| name == runnable::GROUPLESS);
    let (names, roles) = honest_sessions(&examples, group::Profile::NONE);
    assert_eq!((names.len(), roles), (1, 1));
}

/// Starts a fuzzer for every receiving role of the accepted examples over `group` whose honest
/// session passes, and returns the names of those examples and the number of those roles.
fn honest_sessions(
    examples: &[(String, String)],
    group: group::Profile,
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
                        let Some(root) = passing(Frontend::Unified, source, group) else {
                            continue;
                        };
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
    for (src, role) in [
        (schnorr, "Verifier"),
        (schnorr, "Prover"),
        (fiat_shamir, "Verifier"),
    ] {
        let source = twin(src, group::Profile::SECP256K1).unwrap();
        let root = Frontend::Unified.read(&source).unwrap();
        let (g, artifacts) = root.lower(&profile).unwrap();
        let config = Config::new(role, 7);
        let proto = root.protocol();
        let f = Fuzzer::new(proto, &g, &artifacts, profile.clone(), config).unwrap();
        let r = f.fuzz(120);
        assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
        assert_eq!(r.cases, 120);
    }
}
