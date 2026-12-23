mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::thread;

use common::replay::{self, Frontend};
use milkybar_lang::{SourceMap, ir, preview};
use milkybar_lower::{LoweredFunction, TEST_DRIVER_PREFIX};
use milkybar_vm::{Profile, VerifiedArtifact};

/// The names of the types of the language, which no module declares.
const BUILTIN: [&str; 5] = ["Bytes", "CapacityError", "Option", "Result", "Vec"];

/// A function of the library by its module and its name. The compiler names some functions after
/// types or call sites of one program, and the key of such a function has the program as well.
type Key = (String, String, String);

type Bodies = BTreeMap<Key, [u8; 32]>;

/// The files of `lib/lang` itself, each of which has tests.
fn library() -> BTreeSet<String> {
    std::fs::read_dir(common::root().join("lib/lang"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".mb"))
        .collect()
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
        if f.name.starts_with(TEST_DRIVER_PREFIX) {
            return None;
        }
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

fn test_blocks(file: &str) -> Vec<(String, Bodies)> {
    let loaded = preview::check(file, common::file);
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{file}: {errors:?}"));
    let origin = Origin {
        label: file,
        program: &checked.program,
        sources: &loaded.sources,
    };
    let profile = isa_2(Profile::researcher(1_000_000_000_000));
    milkybar_lower::lower_test_drivers(&checked.program, &profile)
        .into_iter()
        .map(|t| {
            let label = format!("{file}: {}", t.name);
            let l = t
                .driver
                .unwrap_or_else(|e| panic!("{label}: does not lower: {}", e[0].kind));
            (label, origin.bodies(&l.artifact, &l.functions))
        })
        .collect()
}

fn protocol(name: &str, text: &str) -> Vec<(String, Bodies)> {
    let Ok(root) = Frontend::Unified.read(text) else {
        return Vec::new();
    };
    let Some((_, artifacts)) = root.lowered(&isa_2(Profile::default_profile())) else {
        return Vec::new();
    };
    let origin = Origin {
        label: name,
        program: &root.0.checked().program,
        sources: &artifacts.sources,
    };
    artifacts
        .all()
        .enumerate()
        .map(|(i, set)| {
            let bodies = origin.bodies(&set.artifact, &set.functions);
            (format!("{name} artifact {i}"), bodies)
        })
        .collect()
}

#[test]
fn a_function_belongs_to_the_module_that_declares_it() {
    const SOURCE: &str = "import \"std/ed25519.mb\" as ed;
import \"std/secp256k1.mb\" as secp;
test \"both\" {
    assert(ed::addmod(1u256, 2u256, 7u256) == secp::addmod(1u256, 2u256, 7u256));
}
";
    const ROOT: &str = "lib/lang/both.mb";
    let loaded = preview::check(ROOT, |path| match path {
        ROOT => Some(SOURCE.to_string()),
        _ => common::file(path),
    });
    let program = loaded.checked.unwrap().program;
    let origin = Origin {
        label: ROOT,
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
    let is_driver = |(module, ..): &Key| module == "both.mb";
    assert!(!bodies.keys().any(is_driver), "{:?}", bodies.keys());
}

#[test]
fn every_library_function_has_one_body_hash() {
    let programs = common::programs();
    let protocols = [replay::examples(), replay::twins()].concat();
    let (tests, protos): (Vec<_>, Vec<_>) = thread::scope(|s| {
        let tests: Vec<_> = programs
            .iter()
            .map(|file| s.spawn(move || test_blocks(file)))
            .collect();
        let protos: Vec<_> = protocols
            .iter()
            .map(|(n, t)| s.spawn(move || protocol(n, t)))
            .collect();
        let join = |h: Vec<thread::ScopedJoinHandle<'_, _>>| -> Vec<(String, Bodies)> {
            h.into_iter().flat_map(|h| h.join().unwrap()).collect()
        };
        (join(tests), join(protos))
    });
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

    let modules: BTreeSet<String> = seen.keys().map(|(module, ..)| module.clone()).collect();
    let missing: Vec<_> = library().difference(&modules).cloned().collect();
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
