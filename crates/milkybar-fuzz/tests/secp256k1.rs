//! The fuzzer over secp256k1: for the twin of every runnable example (each `= Ristretto255;`
//! becomes `Secp256k1 encoding sec1_compressed hash sha256;`), every role that receives a wire
//! message gets its honest sessions, which accept and send the runtime's bytes; and the honest
//! Schnorr and Fiat-Shamir twins give no finding.

use std::path::{Path, PathBuf};

use milkybar_core::runtime::{self, RunOptions};
use milkybar_core::span::Severity;
use milkybar_fuzz::{Config, Fuzzer};
use milkybar_host::SplitMix64;
use milkybar_proto::{Channel, artifact};
use milkybar_vm::Profile;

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

/// `(name, twin source)` of every legacy example whose twin `milkybar run` accepts.
fn twins() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    walk(&root.join("examples"), &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            let source = twin(&std::fs::read_to_string(&path).ok()?);
            let proto = milkybar_core::parser::parse_str(&source).ok()?;
            let analysis = milkybar_core::analyzer::analyze(&proto);
            if analysis.iter().any(|d| d.severity == Severity::Error) {
                return None;
            }
            let report = runtime::run(&proto, &RunOptions::default(), &mut SplitMix64(1)).ok()?;
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            report.all_passed().then_some((name, source))
        })
        .collect()
}

#[test]
fn every_receiving_role_of_every_twin_gets_its_honest_sessions() {
    let twins = twins();
    let profile = Profile::default_profile();
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let results: Vec<(usize, Vec<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let (twins, profile) = (&twins, &profile);
                scope.spawn(move || {
                    let (mut roles, mut failures) = (0, Vec::new());
                    for (name, source) in twins.iter().skip(t).step_by(threads) {
                        let proto = milkybar_core::parser::parse_str(source).unwrap();
                        let g = milkybar_proto::generate(&proto).unwrap();
                        let artifacts = artifact::lower(&g, profile).unwrap();
                        let receivers = g.roles.iter().filter(|r| {
                            g.messages.iter().any(|m| {
                                m.to == r.name && matches!(m.channel, Channel::Wire { .. })
                            })
                        });
                        for r in receivers {
                            let config = Config::new(&r.name, 7);
                            match Fuzzer::new(&proto, &g, &artifacts, profile.clone(), config) {
                                Ok(_) => roles += 1,
                                Err(e) => failures.push(format!("{name} {}: {e}", r.name)),
                            }
                        }
                    }
                    (roles, failures)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let roles: usize = results.iter().map(|r| r.0).sum();
    let failures: Vec<&String> = results.iter().flat_map(|r| &r.1).collect();
    println!("{} twins, {roles} receiving roles", twins.len());
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(
        twins.len() >= 90 && roles >= 100,
        "{} twins, {roles} roles",
        twins.len()
    );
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
        let proto = milkybar_core::parser::parse_str(&twin(src)).unwrap();
        let g = milkybar_proto::generate(&proto).unwrap();
        let artifacts = artifact::lower(&g, &profile).unwrap();
        let config = Config::new(role, 7);
        let f = Fuzzer::new(&proto, &g, &artifacts, profile.clone(), config).unwrap();
        let r = f.fuzz(120);
        assert!(r.findings.is_empty(), "{role}: {:#?}", r.findings);
        assert_eq!(r.cases, 120);
    }
}
