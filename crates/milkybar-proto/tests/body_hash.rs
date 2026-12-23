mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::thread;

use common::replay::{self, Frontend};
use milkybar_core::group::{Profile as Group, twin};
use milkybar_lang::Span;
use milkybar_lower::{LoweredFunction, TEST_DRIVER_PREFIX};
use milkybar_vm::{Profile, VerifiedArtifact};

struct LibFile {
    name: String,
    full: String,
    bare: String,
}

const GROUP_GENERIC: &[(&str, &[&str])] =
    &[("mb_protocol.mb", &["mb_ristretto255.mb", "mb_secp256k1.mb"])];

type Key = (String, String, String);

type Bodies = Vec<(Key, [u8; 32])>;

fn library() -> Vec<LibFile> {
    let mut files: Vec<_> = std::fs::read_dir(common::root().join("lib/lang"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "mb"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|path| {
            let text = std::fs::read_to_string(path).unwrap();
            LibFile {
                name: path.file_name().unwrap().to_string_lossy().into_owned(),
                full: text.lines().map(|l| format!("{l}\n")).collect(),
                bare: milkybar_lang::stdlib::strip_tests(&text),
            }
        })
        .collect()
}

fn included_in<'l>(source: &str, lib: &'l [LibFile]) -> Vec<&'l LibFile> {
    lib.iter()
        .filter(|f| source.contains(&f.bare) || source.contains(&f.full))
        .collect()
}

fn bodies<'s>(
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    text_at: impl Fn(Span) -> Option<&'s str>,
    included: &[&LibFile],
) -> Bodies {
    functions
        .iter()
        .filter(|f| !f.is_wrapper && !f.name.starts_with(TEST_DRIVER_PREFIX))
        .filter_map(|f| {
            let text = text_at(f.span)?;
            let files: Vec<&str> = included
                .iter()
                .filter(|l| !text.is_empty() && l.full.contains(text))
                .map(|l| l.name.as_str())
                .collect();
            if files.is_empty() {
                return None;
            }
            let file = files.join(" ");
            let groups: Vec<&str> = GROUP_GENERIC
                .iter()
                .filter(|(generic, _)| *generic == file)
                .flat_map(|(_, modules)| *modules)
                .filter(|m| included.iter().any(|l| l.name == **m))
                .copied()
                .collect();
            let hash = artifact.function_hash(f.vm_index);
            Some(((file, f.name.clone(), groups.join(" ")), hash))
        })
        .collect()
}

fn isa_2(base: Profile) -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..base
    }
}

fn test_blocks(label: &str, files: &[String], lib: &[LibFile]) -> Vec<(String, Bodies)> {
    let (program, source) = common::bundle(files);
    let included = included_in(&source, lib);
    let text_at = |span: Span| source.get(span.start..span.end);
    let profile = isa_2(Profile::researcher(1_000_000_000_000));
    milkybar_lower::lower_test_drivers(&program, &profile)
        .into_iter()
        .map(|t| {
            let label = format!("{label}: {}", t.name);
            let l = t
                .driver
                .unwrap_or_else(|e| panic!("{label}: does not lower: {}", e[0].kind));
            let b = bodies(&l.artifact, &l.functions, text_at, &included);
            (label, b)
        })
        .collect()
}

fn protocol(frontend: Frontend, name: &str, text: &str, lib: &[LibFile]) -> Vec<(String, Bodies)> {
    let lowered = (frontend.read(text).ok())
        .and_then(|root| root.lowered(&isa_2(Profile::default_profile())));
    let Some((_, artifacts)) = lowered else {
        return Vec::new();
    };
    let sources = &artifacts.sources;
    let included = match frontend {
        Frontend::Legacy => included_in(&artifacts.source, lib),
        Frontend::Unified => {
            let is_loaded = |f: &&LibFile| {
                let path = format!("std/{}", f.name);
                sources.paths().any(|loaded| loaded == path)
            };
            lib.iter().filter(is_loaded).collect()
        }
    };
    let text_at = |span: Span| match frontend {
        Frontend::Legacy => artifacts.source.get(span.start..span.end),
        Frontend::Unified => {
            let (start, path, text) = sources.file(span.start);
            let is_library = path.starts_with("std/");
            is_library.then(|| text.get(span.start - start..span.end - start))?
        }
    };
    artifacts
        .all()
        .enumerate()
        .map(|(i, set)| {
            let label = format!("{name} ({frontend:?}) artifact {i}");
            let b = bodies(&set.artifact, &set.functions, text_at, &included);
            (label, b)
        })
        .collect()
}

#[test]
fn every_library_function_has_one_body_hash() {
    let lib = library();
    let programs = common::programs();
    let mut protocols: Vec<(Frontend, String, String)> = Vec::new();
    for (name, text) in common::sources() {
        if let Some(t) = twin(&text, Group::SECP256K1).filter(|t| *t != text) {
            protocols.push((Frontend::Legacy, format!("{name}@secp256k1"), t));
        }
        protocols.push((Frontend::Legacy, name, text));
    }
    let unified = replay::examples().into_iter().chain(replay::twins());
    protocols.extend(unified.map(|(name, text)| (Frontend::Unified, name, text)));
    let (tests, protos): (Vec<_>, Vec<_>) = thread::scope(|s| {
        let lib = &lib;
        let tests: Vec<_> = programs
            .iter()
            .map(|(l, f)| s.spawn(move || test_blocks(l, f, lib)))
            .collect();
        let protos: Vec<_> = protocols
            .iter()
            .map(|(frontend, n, t)| s.spawn(move || protocol(*frontend, n, t, lib)))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<'_, _>>| -> Vec<(String, Bodies)> {
            h.into_iter().flat_map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(protos))
    });
    let count = |frontend: Frontend| {
        let suffix = format!(" ({frontend:?})");
        let names = (protos.iter()).filter_map(|(l, _)| l.split(" artifact ").next());
        let lowered: BTreeSet<_> = names.filter(|name| name.ends_with(&suffix)).collect();
        lowered.len()
    };
    let protocol_count = count(Frontend::Legacy);
    let unified_count = count(Frontend::Unified);
    assert!(
        unified_count >= 200,
        "only {unified_count} unified protocols lowered"
    );
    assert!(
        tests.len() >= 100,
        "only {} test blocks lowered",
        tests.len()
    );
    assert!(
        protocol_count >= 100,
        "only {protocol_count} protocols lowered"
    );

    let mut seen: BTreeMap<Key, ([u8; 32], &str)> = BTreeMap::new();
    let (mut errors, mut reported) = (Vec::new(), BTreeSet::new());
    for (label, bodies) in tests.iter().chain(&protos) {
        for (key, hash) in bodies {
            let &mut (first, at) = seen.entry(key.clone()).or_insert((*hash, label));
            if first != *hash && reported.insert(key.clone()) {
                let (file, name, group) = key;
                errors.push(format!(
                    "{name} ({file} {group}): {} in {at}, {} in {label}",
                    hex(&first),
                    hex(hash),
                ));
            }
        }
    }
    assert!(
        errors.is_empty(),
        "library functions with more than one body:\n{}",
        errors.join("\n")
    );

    let files: BTreeSet<&str> = seen.keys().flat_map(|(file, ..)| file.split(' ')).collect();
    let missing: Vec<&str> = lib
        .iter()
        .map(|f| f.name.as_str())
        .filter(|f| !files.contains(f))
        .collect();
    assert!(missing.is_empty(), "no function seen from {missing:?}");
    eprintln!(
        "{} library functions (group-generic ones once per group), one hash each, over {} test \
         blocks and {} artifacts of {protocol_count} protocols",
        seen.len(),
        tests.len(),
        protos.len(),
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
