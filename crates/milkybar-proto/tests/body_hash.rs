//! Body stability, check 1 of `crates/milkybar-vm/README.md` R11: a `lib/lang` function
//! compiles to one body in every artifact. It lowers at `vm-isa-2` every `lib/lang` and
//! `examples/lang` test block, every bundle of `lib/lang/bundles.txt` (the signature bundles
//! among them) and every protocol under `examples/` that generates, with the secp256k1 twin of
//! each. For each library function it requires one `function_hash` across all the artifacts that
//! contain it, and names the function and two artifacts that disagree.
//!
//! A function is keyed by its defining file and its name, so one body must hold across every
//! bundle that includes the file. The one exception is the group-generic layer
//! ([`GROUP_GENERIC`]): `mb_protocol.mb` reads the group's constants and calls the group's codecs,
//! so its functions differ between the Ristretto255 and secp256k1 bundles by design (census
//! source f), and they are keyed by the group module the program includes as well. That is
//! stricter than keying every function by its whole bundle, which the lead's R11 note allows.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::thread;

use milkybar_core::group::{Profile as Group, twin};
use milkybar_lower::{LoweredFunction, TEST_DRIVER_PREFIX};
use milkybar_vm::{Profile, VerifiedArtifact};

/// A `lib/lang` file: its name, its text as a bundle's last file includes it, and its text
/// without `test` blocks, as the other files of a bundle and a protocol's prelude include it.
struct LibFile {
    name: String,
    full: String,
    bare: String,
}

/// Library files whose functions depend on the group module the program includes, with those
/// modules.
const GROUP_GENERIC: &[(&str, &[&str])] =
    &[("mb_protocol.mb", &["mb_ristretto255.mb", "mb_secp256k1.mb"])];

/// A library function: its defining files (more than one only if several included files have
/// the same text), its name and, for a [`GROUP_GENERIC`] file, the group modules included.
type Key = (String, String, String);

/// One artifact's library functions, each with its `function_hash`.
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

fn bodies(
    label: &str,
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    source: &str,
    lib: &[LibFile],
) -> Bodies {
    let included: Vec<&LibFile> = lib
        .iter()
        .filter(|f| source.contains(&f.bare) || source.contains(&f.full))
        .collect();
    functions
        .iter()
        .filter(|f| !f.is_wrapper && !f.name.starts_with(TEST_DRIVER_PREFIX))
        .filter_map(|f| {
            let text = source.get(f.span.start..f.span.end)?;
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
            let hash = artifact
                .function_hash(f.vm_index)
                .unwrap_or_else(|| panic!("{label}: {} has no function hash", f.name));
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

/// Every test block of one program, lowered.
fn test_blocks(label: &str, files: &[String], lib: &[LibFile]) -> Vec<(String, Bodies)> {
    let source = common::bundle(files);
    let program = milkybar_lang::compile(&source).expect("compiles");
    let profile = isa_2(Profile::researcher(1_000_000_000_000));
    milkybar_lower::lower_test_drivers(&program, &profile)
        .into_iter()
        .map(|t| {
            let label = format!("{label}: {}", t.name);
            let l = t
                .driver
                .unwrap_or_else(|e| panic!("{label}: does not lower: {}", e[0].kind));
            let b = bodies(&label, &l.artifact, &l.functions, &source, lib);
            (label, b)
        })
        .collect()
}

/// Every artifact of one protocol, lowered; none if it does not parse or generate.
fn protocol(name: &str, text: &str, lib: &[LibFile]) -> Vec<(String, Bodies)> {
    let Ok(proto) = milkybar_core::parser::parse_str(text) else {
        return Vec::new();
    };
    let Ok(g) = milkybar_proto::generate(&proto) else {
        return Vec::new();
    };
    let artifacts = milkybar_proto::artifact::lower(&g, &isa_2(Profile::default_profile()))
        .unwrap_or_else(|e| panic!("{name}: generates but does not lower: {e}"));
    artifacts
        .all()
        .enumerate()
        .map(|(i, set)| {
            let label = format!("{name} artifact {i}");
            let b = bodies(
                &label,
                &set.artifact,
                &set.functions,
                &artifacts.source,
                lib,
            );
            (label, b)
        })
        .collect()
}

#[test]
fn every_library_function_has_one_body_hash() {
    let lib = library();
    let programs = common::programs();
    let mut protocols: Vec<(String, String)> = Vec::new();
    for (name, text) in common::sources() {
        if let Some(t) = twin(&text, Group::SECP256K1).filter(|t| *t != text) {
            protocols.push((format!("{name}@secp256k1"), t));
        }
        protocols.push((name, text));
    }
    let (tests, protos): (Vec<_>, Vec<_>) = thread::scope(|s| {
        let lib = &lib;
        let tests: Vec<_> = programs
            .iter()
            .map(|(l, f)| s.spawn(move || test_blocks(l, f, lib)))
            .collect();
        let protos: Vec<_> = protocols
            .iter()
            .map(|(n, t)| s.spawn(move || protocol(n, t, lib)))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<'_, _>>| -> Vec<(String, Bodies)> {
            h.into_iter().flat_map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(protos))
    });
    let protocol_count = protos
        .iter()
        .map(|(l, _)| l.split(" artifact ").next().unwrap())
        .collect::<BTreeSet<_>>()
        .len();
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

    // Fail closed if the file detection breaks: every library file defines some function seen.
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
