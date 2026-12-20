//! R11 check 3 (`crates/milkybar-vm/README.md`): every row of [`PINS`] equals the
//! `function_hash` its library function has in every protocol artifact the lowering emits at
//! `vm-isa-2`, and [`bind`] fails closed. The artifacts are those of every protocol under
//! `examples/` (outside `examples/lang`) that generates, and of the secp256k1 twin of each.
//!
//! After a deliberate library change, `cargo test --release -p milkybar-symvm --test pins --
//! --ignored --nocapture` prints the table with the new hashes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::thread;

use milkybar_core::group::{self, twin};
use milkybar_lower::LoweredSet;
use milkybar_symvm::pin::{BindError, Group, Meaning, PINS, Pin, bind};
use milkybar_vm::Profile;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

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

fn profile(isa: u32) -> Profile {
    Profile {
        gas_schedule_id: isa,
        ..Profile::default_profile()
    }
}

/// Every protocol that generates, with its group and artifacts lowered at `isa`.
fn protocols(isa: u32) -> Vec<(String, Group, milkybar_proto::artifact::Artifacts)> {
    let mut files = Vec::new();
    walk(&root().join("examples"), &mut files);
    files.sort();
    let mut sources = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        let name = path.strip_prefix(root()).unwrap().display().to_string();
        if let Some(t) = twin(&text, group::Profile::SECP256K1).filter(|t| *t != text) {
            sources.push((format!("{name}@secp256k1"), t));
        }
        sources.push((name, text));
    }
    thread::scope(|s| {
        let handles: Vec<_> = sources
            .iter()
            .map(|(name, text)| {
                s.spawn(move || {
                    let proto = milkybar_core::parser::parse_str(text).ok()?;
                    let g = milkybar_proto::generate(&proto).ok()?;
                    let group = match g.backend.profile {
                        group::Profile::LEGACY => Group::Ristretto255,
                        group::Profile::SECP256K1 => Group::Secp256k1,
                        // A protocol with no group (WS20 part a) runs on the Ristretto255
                        // bundle, so its library bodies are that group's.
                        group::Profile::NONE => Group::Ristretto255,
                        other => panic!("{name}: no pin group for {other}"),
                    };
                    let artifacts = milkybar_proto::artifact::lower(&g, &profile(isa))
                        .unwrap_or_else(|e| panic!("{name}: generates but does not lower: {e}"));
                    Some((name.clone(), group, artifacts))
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().unwrap())
            .collect()
    })
}

/// The index of `pin`'s function in `set`, if the artifact has it; checks that it is the
/// library's function, not a generated one of the same name.
fn find(set: &LoweredSet, source: &str, pin: &Pin, file_text: &str) -> Option<usize> {
    let f = set
        .functions
        .iter()
        .find(|f| !f.is_wrapper && f.name == pin.function)?;
    // An imported module's function is named by its canonical path, `std/<file>::<item>`.
    if let Some((path, _)) = pin.function.split_once("::") {
        assert_eq!(path, format!("std/{}", pin.file), "{}", pin.function);
        return Some(f.vm_index);
    }
    let text = &source[f.span.start..f.span.end];
    assert!(
        file_text.contains(text),
        "{} in an artifact is not the one {} defines",
        pin.function,
        pin.file
    );
    Some(f.vm_index)
}

/// Per row of [`PINS`], the function hashes seen and where the first was seen.
fn observed() -> Vec<(BTreeSet<[u8; 32]>, Option<String>)> {
    let protocols = protocols(2);
    assert!(protocols.len() >= 100, "only {} protocols", protocols.len());
    let files: BTreeMap<&str, String> = PINS
        .iter()
        .map(|p| {
            let text = std::fs::read_to_string(root().join("lib/lang").join(p.file)).unwrap();
            (p.file, text)
        })
        .collect();
    let mut seen = vec![(BTreeSet::new(), None); PINS.len()];
    for (name, group, artifacts) in &protocols {
        for set in artifacts.all() {
            for (pin, (hashes, at)) in PINS.iter().zip(&mut seen) {
                if pin.group != *group {
                    continue;
                }
                if let Some(i) = find(set, &artifacts.source, pin, &files[pin.file]) {
                    let hash = set.artifact.function_hash(i).expect("isa 2 hashes");
                    hashes.insert(hash);
                    at.get_or_insert_with(|| name.clone());
                }
            }
        }
    }
    seen
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The [`PINS`] table as `src/pin.rs` writes it, with `hashes` in place of the pinned ones.
fn table(hashes: &[Option<[u8; 32]>]) -> String {
    PINS.iter()
        .zip(hashes)
        .map(|(p, h)| {
            let group = match p.group {
                Group::Ristretto255 => "R",
                Group::Secp256k1 => "S",
            };
            let hash = h.map_or_else(|| "?".repeat(64), |h| hex(&h));
            format!(
                "    row({:?}, {group}, {:?}, {:?}, \"{hash}\"),\n",
                p.meaning.id, p.file, p.function
            )
        })
        .collect()
}

#[test]
fn every_pin_is_the_body_the_lowering_emits() {
    let seen = observed();
    let mut errors = Vec::new();
    for (pin, (hashes, at)) in PINS.iter().zip(&seen) {
        let row = format!("{} over {:?} ({})", pin.meaning, pin.group, pin.function);
        match hashes.len() {
            0 => errors.push(format!("{row}: no protocol artifact has it")),
            1 if hashes.contains(&pin.body_sha256) => {}
            1 => errors.push(format!(
                "{row}: pinned {}, lowered {} (first in {})",
                hex(&pin.body_sha256),
                hex(hashes.first().unwrap()),
                at.as_deref().unwrap_or_default()
            )),
            n => errors.push(format!("{row}: {n} different bodies across artifacts")),
        }
    }
    let fresh: Vec<_> = seen
        .iter()
        .map(|(h, _)| (h.len() == 1).then(|| *h.first().unwrap()))
        .collect();
    assert!(
        errors.is_empty(),
        "{}\n\nregenerated table (src/pin.rs):\n{}",
        errors.join("\n"),
        table(&fresh)
    );
}

#[test]
#[ignore = "prints the regenerated pin table"]
fn regenerate() {
    let fresh: Vec<_> = observed()
        .iter()
        .map(|(h, _)| (h.len() == 1).then(|| *h.first().unwrap()))
        .collect();
    print!("{}", table(&fresh));
}

#[test]
fn rows_are_unique() {
    let keys: BTreeSet<(Meaning, Group)> = PINS.iter().map(|p| (p.meaning, p.group)).collect();
    assert_eq!(
        keys.len(),
        PINS.len(),
        "a meaning is pinned twice for one group"
    );
    let functions: BTreeSet<(Group, &str)> = PINS.iter().map(|p| (p.group, p.function)).collect();
    assert_eq!(functions.len(), PINS.len(), "a function is pinned twice");
}

/// The first protocol artifact over `pin`'s group, lowered at `isa`, that has `pin`'s function,
/// with that function's index.
fn artifact_with(pin: &Pin, isa: u32) -> (LoweredSet, usize) {
    let file = std::fs::read_to_string(root().join("lib/lang").join(pin.file)).unwrap();
    protocols(isa)
        .into_iter()
        .filter(|(_, group, _)| *group == pin.group)
        .find_map(|(_, _, mut a)| {
            let source = std::mem::take(&mut a.source);
            let sets = a.roles.into_iter().flatten().chain(a.global_verify);
            sets.into_iter()
                .find_map(|set| Some((find(&set, &source, pin, &file)?, set)))
        })
        .map(|(i, set)| (set, i))
        .expect("some protocol calls the row's function")
}

#[test]
fn bind_fails_closed() {
    let pin = PINS
        .iter()
        .find(|p| p.function == "mb_hash_scalar" && p.group == Group::Ristretto255)
        .unwrap();
    let (set, i) = artifact_with(pin, 2);
    let a = &set.artifact;
    let hash = a.function_hash(i);
    let (meaning, group) = (pin.meaning, pin.group);
    assert_eq!(bind(a, i, hash, meaning, group), Ok(pin));

    let other = Meaning {
        id: meaning.id,
        version: meaning.version + 1,
    };
    assert_eq!(
        bind(a, i, hash, other, group),
        Err(BindError::Unpinned {
            meaning: other,
            group
        })
    );
    // The secp256k1 row's body differs: mb_protocol.mb reads the group's constants.
    assert_eq!(
        bind(a, i, hash, meaning, Group::Secp256k1),
        Err(BindError::PinMismatch {
            function: i,
            meaning
        })
    );
    let n = a.funcs().len();
    assert_eq!(
        bind(a, n, hash, meaning, group),
        Err(BindError::FunctionOutOfRange { function: n })
    );
    assert_eq!(
        bind(a, i, None, meaning, group),
        Err(BindError::NoManifestHash { function: i })
    );
    let mut tampered = hash.unwrap();
    tampered[0] ^= 1;
    assert_eq!(
        bind(a, i, Some(tampered), meaning, group),
        Err(BindError::ManifestMismatch { function: i })
    );
    // Another function, with the manifest naming it honestly: its body is not the pinned one.
    let j = (0..n).find(|&j| j != i).unwrap();
    assert_eq!(
        bind(a, j, a.function_hash(j), meaning, group),
        Err(BindError::PinMismatch {
            function: j,
            meaning
        })
    );

    let (set1, i1) = artifact_with(pin, 1);
    assert_eq!(
        bind(&set1.artifact, i1, hash, meaning, group),
        Err(BindError::NoFunctionHash { function: i1 })
    );
}
