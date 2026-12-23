mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::thread;

use common::replay::{self, Frontend};
use milkybar_lang::{SourceMap, Span, ir, preview};
use milkybar_lower::{LoweredFunction, TEST_DRIVER_PREFIX};
use milkybar_vm::{Profile, VerifiedArtifact};

struct LibFile {
    name: String,
    full: String,
    bare: String,
}

/// The names of the types of the language, which no module declares.
const BUILTIN: [&str; 5] = ["Bytes", "CapacityError", "Option", "Result", "Vec"];

/// A function of the library by its module and its name. The compiler names some functions after
/// types or call sites of one program, and the key of such a function has the program as well.
type Key = (String, String, String);

type Bodies = BTreeMap<Key, [u8; 32]>;

/// A function that the text search or the source map found, with what each of them says.
struct Found {
    name: String,
    hash: [u8; 32],
    by_text: Option<String>,
    key: Option<Key>,
}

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

/// The `included` files that have the text of a function.
fn files_by_text(text: &str, included: &[&LibFile]) -> Option<String> {
    let files: Vec<&str> = included
        .iter()
        .filter(|l| !text.is_empty() && l.full.contains(text))
        .map(|l| l.name.as_str())
        .collect();
    (!files.is_empty()).then(|| files.join(" "))
}

/// The module of the library that a file is, which a test block reads from its directory.
fn module(path: &str) -> Option<&str> {
    path.strip_prefix("std/")
        .or_else(|| path.strip_prefix("lib/lang/"))
}

struct Origin<'a> {
    label: &'a str,
    program: &'a ir::Program,
    sources: &'a SourceMap,
}

impl Origin<'_> {
    /// The key of a function that the library declares. Its place and its name must agree.
    fn key(&self, f: &LoweredFunction) -> Option<Key> {
        let span = f.declared()?;
        let (start, path, text) = self.sources.file(span.start);
        let item = text.get(span.start - start..span.end - start);
        let item = item.filter(|item| !item.is_empty());
        let named = f.name.rsplit_once("::");
        let is_method = named.is_some_and(|(of, _)| of.contains("::"));
        let is_made = is_method || f.name.contains(['<', '$', '@']);
        let named = named.filter(|_| !is_made);
        let Some((module, item)) = module(path).zip(item) else {
            let is_library = named.is_some_and(|(of, _)| of.starts_with("std/"));
            assert!(!is_library, "{}: {} has no module", self.label, f.name);
            return None;
        };
        if is_made {
            assert!(
                f.name.contains(item),
                "{}: {} is {item}",
                self.label,
                f.name
            );
            let program = if self.is_own(&f.name) { self.label } else { "" };
            return Some((module.into(), f.name.clone(), program.into()));
        }
        let (of, name) = named.unwrap_or((module, f.name.as_str()));
        let of = of.strip_prefix("std/").unwrap_or(of);
        assert_eq!((of, name), (module, item), "{}: {}", self.label, f.name);
        Some((module.into(), item.into(), String::new()))
    }

    /// Whether a name has a call site or a type of the program in it.
    fn is_own(&self, name: &str) -> bool {
        let structs = self.program.structs.iter().map(|s| s.name.as_str());
        let fields = self.program.fields.iter().map(|f| f.name.as_str());
        let declared: BTreeSet<_> = structs
            .chain(fields)
            .filter_map(|name| name.split('<').next())
            .filter(|name| !name.contains("::") && !BUILTIN.contains(name))
            .collect();
        let mut parts = name.split(['<', '>', ',', '[', ']', ';', ' ']);
        name.contains('$') || parts.any(|part| declared.contains(part))
    }

    fn bodies(&self, artifact: &VerifiedArtifact, functions: &[LoweredFunction]) -> Bodies {
        let mut bodies = Bodies::new();
        for f in functions {
            if let Some(key) = self.key(f) {
                let other = bodies.insert(key, artifact.function_hash(f.vm_index));
                assert!(
                    other.is_none(),
                    "{}: {} has the key of another",
                    self.label,
                    f.name
                );
            }
        }
        bodies
    }
}

fn isa_2(base: Profile) -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..base
    }
}

fn is_searched(f: &LoweredFunction) -> bool {
    !f.is_wrapper && !f.name.starts_with(TEST_DRIVER_PREFIX)
}

/// The name that the unified frontend gives a function of the legacy one.
fn renamed(name: &str) -> &str {
    name.strip_prefix("lib/lang/").unwrap_or(name)
}

fn test_blocks(file: &str, lib: &[LibFile]) -> Vec<(String, Bodies, Vec<Found>)> {
    let loaded = preview::check(file, common::file);
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{file}: {errors:?}"));
    let origin = Origin {
        label: file,
        program: &checked.program,
        sources: &loaded.sources,
    };
    let (legacy, text) = common::bundle(&[file.to_string()]);
    let included = included_in(&text, lib);
    let profile = isa_2(Profile::researcher(1_000_000_000_000));
    let [unified, legacy] = [&checked.program, &legacy]
        .map(|program| milkybar_lower::lower_test_drivers(program, &profile));
    assert_eq!(unified.len(), legacy.len(), "{file}");
    unified
        .into_iter()
        .zip(legacy)
        .map(|(t, legacy)| {
            let label = format!("{file}: {}", t.name);
            let [l, legacy] = [t.driver, legacy.driver].map(|driver| {
                driver.unwrap_or_else(|e| panic!("{label}: does not lower: {}", e[0].kind))
            });
            assert_eq!(l.bytes, legacy.bytes, "{label}");
            assert_eq!(l.functions.len(), legacy.functions.len(), "{label}");
            let pairs = l.functions.iter().zip(&legacy.functions);
            let found = pairs
                .filter(|(f, _)| is_searched(f))
                .map(|(f, old)| {
                    assert_eq!(f.name, renamed(&old.name), "{label}");
                    let hash = l.artifact.function_hash(f.vm_index);
                    let old_hash = legacy.artifact.function_hash(old.vm_index);
                    assert_eq!(hash, old_hash, "{label}: {}", f.name);
                    let old_text = text.get(old.span.start..old.span.end);
                    let by_text = old_text.and_then(|text| files_by_text(text, &included));
                    let key = origin.key(f);
                    let file = key.as_ref().map(|(module, ..)| module);
                    assert_eq!(file, by_text.as_ref(), "{label}: {}", f.name);
                    Found {
                        name: old.name.clone(),
                        hash,
                        by_text,
                        key,
                    }
                })
                .collect();
            (label, origin.bodies(&l.artifact, &l.functions), found)
        })
        .collect()
}

fn protocol(name: &str, text: &str, lib: &[LibFile]) -> Vec<(String, Bodies, Vec<Found>)> {
    let Ok(root) = Frontend::Unified.read(text) else {
        return Vec::new();
    };
    let Some((_, artifacts)) = root.lowered(&isa_2(Profile::default_profile())) else {
        return Vec::new();
    };
    let sources = &artifacts.sources;
    let origin = Origin {
        label: name,
        program: &root.0.checked().program,
        sources,
    };
    let is_loaded = |f: &&LibFile| {
        let path = format!("std/{}", f.name);
        sources.paths().any(|loaded| loaded == path)
    };
    let included: Vec<_> = lib.iter().filter(is_loaded).collect();
    let text_at = |span: Span| {
        let (start, path, text) = sources.file(span.start);
        let is_library = path.starts_with("std/");
        is_library.then(|| text.get(span.start - start..span.end - start))?
    };
    artifacts
        .all()
        .enumerate()
        .map(|(i, set)| {
            let found = (set.functions.iter())
                .filter(|f| is_searched(f))
                .map(|f| Found {
                    name: f.name.clone(),
                    hash: set.artifact.function_hash(f.vm_index),
                    by_text: text_at(f.span).and_then(|text| files_by_text(text, &included)),
                    key: origin.key(f),
                })
                .collect();
            let bodies = origin.bodies(&set.artifact, &set.functions);
            (format!("{name} artifact {i}"), bodies, found)
        })
        .collect()
}

/// Requires that each comparison of the text search is still made, and that the source map only
/// corrects the file of a function. Writes each corrected file to the log of the job.
fn account(tests: &[Found], protocols: &[Found]) {
    let mut keys: BTreeMap<(&str, &str), BTreeSet<&Key>> = BTreeMap::new();
    let mut hashes: BTreeMap<(&str, &str), BTreeSet<[u8; 32]>> = BTreeMap::new();
    let mut corrected: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    let (mut kept, mut added, mut lost) = (0, 0, BTreeSet::new());
    for found in tests.iter().chain(protocols) {
        match (&found.by_text, &found.key) {
            (None, None) => {}
            (None, Some(_)) => added += 1,
            (Some(files), None) => {
                lost.insert((found.name.as_str(), files.as_str()));
            }
            (Some(files), Some(key)) => {
                let old = (files.as_str(), found.name.as_str());
                keys.entry(old).or_default().insert(key);
                hashes.entry(old).or_default().insert(found.hash);
                if *files == key.0 {
                    kept += 1;
                } else {
                    let change = (key.0.as_str(), found.name.as_str(), files.as_str());
                    *corrected.entry(change).or_default() += 1;
                }
            }
        }
    }
    assert!(lost.is_empty(), "no longer compared: {lost:#?}");
    let several: Vec<_> = (hashes.iter())
        .filter(|(_, hashes)| hashes.len() > 1)
        .collect();
    assert!(several.is_empty(), "{several:#?}");
    let split: Vec<_> = keys.iter().filter(|(_, keys)| keys.len() > 1).collect();

    let mut report = format!(
        "\nattribution: {kept} kept, {} corrected in {} forms, {added} added, 0 lost, {} split\n",
        corrected.values().sum::<usize>(),
        corrected.len(),
        split.len(),
    );
    for ((module, name, files), count) in &corrected {
        report += &format!("attribution: {count} x {name}: [{files}] -> {module}\n");
    }
    for ((files, name), keys) in &split {
        report += &format!("attribution: split {name} [{files}] -> {keys:?}\n");
    }
    write_to_job_log(&report);
    let is_per_program = |keys: &BTreeSet<&Key>| keys.iter().all(|(_, _, own)| !own.is_empty());
    let unexplained: Vec<_> = (split.iter())
        .filter(|(_, keys)| !is_per_program(keys))
        .collect();
    assert!(unexplained.is_empty(), "{unexplained:#?}");
}

/// nextest shows no output of a test that passes, so this writes to the output of nextest itself.
fn write_to_job_log(report: &str) {
    let parent = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let parent = parent
        .rsplit(") ")
        .next()
        .and_then(|rest| rest.split(' ').nth(1));
    let log = parent.map(|parent| format!("/proc/{parent}/fd/1"));
    let log = log.and_then(|log| std::fs::OpenOptions::new().append(true).open(log).ok());
    match log {
        Some(mut log) => std::io::Write::write_all(&mut log, report.as_bytes()).unwrap(),
        None => eprintln!("{report}"),
    }
}

#[test]
fn a_function_belongs_to_the_module_that_declares_it() {
    const SOURCE: &str = "import \"std/ed25519.mb\" as ed;
import \"std/secp256k1.mb\" as secp;
test \"both\" {
    assert(ed::addmod(1u256, 2u256, 7u256) == secp::addmod(1u256, 2u256, 7u256));
}
";
    let loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(SOURCE.to_string()),
        _ => common::file(path),
    });
    let program = loaded.checked.unwrap().program;
    let origin = Origin {
        label: "main.mb",
        program: &program,
        sources: &loaded.sources,
    };
    let profile = isa_2(Profile::default_profile());
    let [test] = &milkybar_lower::lower_test_drivers(&program, &profile)[..] else {
        panic!("one test")
    };
    let lowered = test.driver.as_ref().unwrap();
    let bodies = origin.bodies(&lowered.artifact, &lowered.functions);
    let found: Vec<_> = (bodies.keys())
        .filter(|(_, name, _)| name == "addmod")
        .map(|(module, _, program)| (module.as_str(), program.as_str()))
        .collect();
    assert_eq!(found, [("ed25519.mb", ""), ("secp256k1.mb", "")]);
}

#[test]
fn every_library_function_has_one_body_hash() {
    let lib = library();
    let programs = common::programs();
    let protocols = [replay::examples(), replay::twins()].concat();
    let (tests, protos): (Vec<_>, Vec<_>) = thread::scope(|s| {
        let lib = &lib;
        let tests: Vec<_> = programs
            .iter()
            .map(|file| s.spawn(move || test_blocks(file, lib)))
            .collect();
        let protos: Vec<_> = protocols
            .iter()
            .map(|(n, t)| s.spawn(move || protocol(n, t, lib)))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<'_, _>>| -> Vec<(String, Bodies, Vec<Found>)> {
            h.into_iter().flat_map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(protos))
    });
    let split = |blocks: Vec<(String, Bodies, Vec<Found>)>| -> (Vec<(String, Bodies)>, Vec<Found>) {
        let (blocks, found): (Vec<_>, Vec<_>) = blocks
            .into_iter()
            .map(|(label, bodies, found)| ((label, bodies), found))
            .unzip();
        (blocks, found.into_iter().flatten().collect())
    };
    let ((tests, by_test), (protos, by_protocol)) = (split(tests), split(protos));
    account(&by_test, &by_protocol);
    let names = (protos.iter()).filter_map(|(l, _)| l.split(" artifact ").next());
    let protocol_count = names.collect::<BTreeSet<_>>().len();
    assert!(
        tests.len() >= 100,
        "only {} test blocks lowered",
        tests.len()
    );
    assert!(
        protocol_count >= 200,
        "only {protocol_count} protocols lowered"
    );

    let mut seen: BTreeMap<Key, ([u8; 32], &str)> = BTreeMap::new();
    let (mut errors, mut reported) = (Vec::new(), BTreeSet::new());
    for (label, bodies) in tests.iter().chain(&protos) {
        for (key, hash) in bodies {
            let &mut (first, at) = seen.entry(key.clone()).or_insert((*hash, label));
            if first != *hash && reported.insert(key.clone()) {
                let (module, name, _) = key;
                errors.push(format!(
                    "{name} ({module}): {} in {at}, {} in {label}",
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

    let modules: BTreeSet<&str> = seen.keys().map(|(module, ..)| module.as_str()).collect();
    let missing: Vec<&str> = lib
        .iter()
        .map(|f| f.name.as_str())
        .filter(|f| !modules.contains(f))
        .collect();
    assert!(missing.is_empty(), "no function seen from {missing:?}");
    eprintln!(
        "{} library functions, one hash each, over {} test blocks and {} artifacts of \
         {protocol_count} protocols",
        seen.len(),
        tests.len(),
        protos.len(),
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
