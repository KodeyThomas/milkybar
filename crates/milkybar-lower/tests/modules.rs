//! Modules lower as their concatenation does (milkybar-lang README, "Modules (WS17 design)", §4
//! and M3): each `lib/lang` bundle, rewritten into one module per file by [`split`], and each
//! bundle line loaded as a transitional bundle (§6, M5), gives every test driver the same bytes
//! and gas as the concatenated bundle, at both ISAs. An unused import costs nothing (§5, M6).
//! A library that imports (M7) runs with its imports before it and its aliases blanked, as it
//! did as a bundle. Also: an imported function cannot be an entry (L0449).

use std::collections::HashMap;

use milkybar_lang::token::TokenKind;
use milkybar_lang::{compile, compile_bundle, compile_root, lexer, module, parser, stdlib};
use milkybar_lower::{LowerErrorKind, lower_program, lower_test_drivers};
use milkybar_vm::Profile;

fn profile(isa: u32) -> Profile {
    Profile {
        gas_schedule_id: isa,
        ..Profile::researcher(1_000_000_000_000)
    }
}

/// A `lib/lang` file as a legacy file: imports and their aliases blanked (WS17 M7).
fn text(f: &str) -> String {
    stdlib::unimported(stdlib::file(f).unwrap())
}

/// The bundle as one source: every file but the last without its tests.
fn concatenate(files: &[&str]) -> String {
    let (last, rest) = files.split_last().unwrap();
    let mut out: String = rest.iter().map(|f| stdlib::strip_tests(&text(f))).collect();
    out.extend(text(last).lines().map(|l| format!("{l}\n")));
    out
}

/// The item names `text` defines.
fn items(text: &str) -> Vec<String> {
    let ast = parser::parse(&lexer::lex(text).unwrap()).unwrap();
    ast.structs
        .into_iter()
        .map(|s| s.name)
        .chain(ast.consts.into_iter().map(|c| c.name))
        .chain(ast.funcs.into_iter().map(|f| f.name))
        .collect()
}

/// In `text`, the start of each column-0 item keyword (`None`) and of each identifier that may
/// name an item (`Some(name)`): not a field after `.`, nor a name before `:`.
fn edits(text: &str) -> Vec<(usize, Option<String>)> {
    let tokens = lexer::lex(text).unwrap();
    let kind = |k: Option<usize>| k.and_then(|k| tokens.get(k)).map(|t| &t.kind);
    let mut out = Vec::new();
    for (k, t) in tokens.iter().enumerate() {
        let start = t.span.start;
        match &t.kind {
            TokenKind::Fn | TokenKind::Struct | TokenKind::Const | TokenKind::Table
                if start == 0 || text.as_bytes()[start - 1] == b'\n' =>
            {
                out.push((start, None))
            }
            TokenKind::Ident(name)
                if kind(k.checked_sub(1)) != Some(&TokenKind::Dot)
                    && kind(Some(k + 1)) != Some(&TokenKind::Colon) =>
            {
                out.push((start, Some(name.clone())))
            }
            _ => {}
        }
    }
    out
}

/// The bundle as modules, by path, with the root's path. Files that reference a later file's
/// items (the protocol adapters' cycle, which only M7(d) breaks) are joined into one module, as
/// their concatenation; every other file is its own. Module `i` imports each module `j < i` as
/// `mj`, qualifies every reference to an item of module `j` as `mj::NAME`, and marks its own items
/// `pub`.
fn split(files: &[&str]) -> (HashMap<String, String>, String) {
    let owner: HashMap<String, usize> = files
        .iter()
        .enumerate()
        .flat_map(|(i, f)| items(&text(f)).into_iter().map(move |n| (n, i)))
        .collect();
    let mut groups: Vec<&[&str]> = Vec::new();
    let mut start = 0;
    let mut reach = 0;
    for (i, f) in files.iter().enumerate() {
        let refs = edits(&text(f)).into_iter();
        reach = refs
            .filter_map(|(_, n)| owner.get(&n?).copied())
            .fold(reach.max(i), usize::max);
        if reach == i {
            groups.push(&files[start..=i]);
            start = i + 1;
        }
    }
    let mut owner = HashMap::new();
    let mut out = HashMap::new();
    let mut path = String::new();
    for (i, group) in groups.iter().enumerate() {
        path = group.last().unwrap().to_string();
        let text = concatenate(group);
        let mut module: String = (0..i)
            .map(|j| format!("import \"{}\" as m{j};\n", groups[j].last().unwrap()))
            .collect();
        let mut at = 0;
        for (pos, name) in edits(&text) {
            let insert = match name {
                None => "pub ".to_string(),
                Some(n) => match owner.get(&n) {
                    Some(j) => format!("m{j}::"),
                    None => continue,
                },
            };
            module.push_str(&text[at..pos]);
            module.push_str(&insert);
            at = pos;
        }
        module.push_str(&text[at..]);
        owner.extend(items(&text).into_iter().map(|n| (n, i)));
        out.insert(path.clone(), module);
    }
    (out, path)
}

/// A test driver: its name, bytes and gas.
type Driver = (String, Vec<u8>, u64);

/// Every test driver of `program` at `isa`.
fn drivers(program: &milkybar_lang::ir::Program, isa: u32) -> Vec<Driver> {
    let profile = profile(isa);
    lower_test_drivers(program, &profile)
        .into_iter()
        .map(|t| {
            let l = t.driver.expect("lowers");
            let gas = l
                .artifact
                .execute(l.entry, &[], &profile)
                .expect("runs")
                .gas_used();
            (t.name, l.bytes, gas)
        })
        .collect()
}

#[test]
fn every_bundle_lowers_as_its_concatenation() {
    for (name, files) in stdlib::bundles() {
        let files = stdlib::import_closure(&files);
        let joined = compile(&concatenate(&files)).expect("the bundle compiles");
        let (modules, root) = split(&files);
        // Only the protocol adapters' cycle keeps two files in one module.
        let cycle = files.contains(&"mb_protocol.mb");
        assert_eq!(modules.len() + usize::from(cycle), files.len(), "{name}");
        let loaded = compile_root(&root, |p| modules.get(p).cloned());
        let split = loaded.program.unwrap_or_else(|ds| {
            let ds: Vec<_> = ds.iter().map(|d| loaded.sources.render(d)).collect();
            panic!("bundle {name} as modules:\n{}", ds.concat())
        });
        // `split` imports every earlier module, used or not; every item is `pub`.
        assert!(
            loaded.warnings.iter().all(|w| w.code == Some("L0450")),
            "{name}: {:?}",
            loaded.warnings
        );
        assert_eq!(split.funcs.len(), joined.funcs.len(), "{name}");
        let std: Vec<String> = files.iter().map(|f| format!("std/{f}")).collect();
        let (root, line) = std.split_last().unwrap();
        let line: Vec<&str> = line.iter().map(String::as_str).collect();
        let loaded = compile_bundle(&line, root, module::std_file);
        let transitional = loaded.program.unwrap_or_else(|ds| {
            let ds: Vec<_> = ds.iter().map(|d| loaded.sources.render(d)).collect();
            panic!("bundle {name} as a transitional bundle:\n{}", ds.concat())
        });
        assert!(loaded.warnings.is_empty(), "{name}: {:?}", loaded.warnings);
        assert_eq!(transitional.funcs.len(), joined.funcs.len(), "{name}");
        for isa in [1, 2] {
            let a = drivers(&joined, isa);
            assert!(!a.is_empty(), "{name}: no tests");
            assert_eq!(a, drivers(&split, isa), "bundle {name} at isa {isa}");
            assert_eq!(
                a,
                drivers(&transitional, isa),
                "{name} transitional, isa {isa}"
            );
        }
    }
}

/// The `lib/lang` files that check on their own: the ones that import or need no other file.
fn standalone() -> Vec<&'static str> {
    stdlib::FILES
        .iter()
        .map(|(f, _)| *f)
        .filter(|f| {
            compile_root(&format!("std/{f}"), module::std_file)
                .program
                .is_ok()
        })
        .collect()
}

/// `text` with an import of each of `extra` as `zz0`, `zz1`, ...: half before the file, half
/// after its own imports.
fn with_imports(text: &str, extra: &[&str]) -> String {
    let imports = |ks: std::ops::Range<usize>| -> String {
        ks.map(|k| format!("import \"std/{}\" as zz{k};\n", extra[k]))
            .collect()
    };
    let half = extra.len() / 2;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .rposition(|l| l.starts_with("import "))
        .map_or(0, |i| i + 1);
    format!(
        "{}{}{}{}",
        imports(0..half),
        lines[..at].concat(),
        imports(half..extra.len()),
        lines[at..].concat()
    )
}

/// Every root function's artifact at `isa`, or its errors, and every test driver.
fn artifacts(
    program: &milkybar_lang::ir::Program,
    root: &[String],
    isa: u32,
) -> (Vec<Result<Vec<u8>, usize>>, Vec<Driver>) {
    let entries = root
        .iter()
        .map(|f| {
            lower_program(program, f, &profile(isa))
                .map(|l| l.bytes)
                // Spans and struct indices move: compare how many errors, not their text.
                .map_err(|e| e.len())
        })
        .collect();
    (entries, drivers(program, isa))
}

/// Import invariance (§5): every `examples/lang` program and every bundle as modules lower to the
/// same artifacts, test drivers and gas with unrelated `std/` imports added to the root.
#[test]
fn an_unused_import_changes_no_byte() {
    let standalone = standalone();
    assert!(standalone.len() >= 3, "{standalone:?}");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/lang");
    let mut cases: Vec<(String, HashMap<String, String>, String)> = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        cases.push((name.clone(), HashMap::from([(name.clone(), text)]), name));
    }
    for (name, files) in stdlib::bundles() {
        let (modules, root) = split(&stdlib::import_closure(&files));
        cases.push((name.to_string(), modules, root));
    }
    let mut entries = 0;
    for (name, files, root) in cases {
        let load = |files: &HashMap<String, String>| {
            let loaded = compile_root(&root, |p| {
                files.get(p).cloned().or_else(|| module::std_file(p))
            });
            let program = loaded.program.unwrap_or_else(|ds| panic!("{name}: {ds:?}"));
            (program, loaded.warnings)
        };
        let (program, _) = load(&files);
        let fns: Vec<String> = program
            .funcs
            .iter()
            .map(|f| f.name.clone())
            .filter(|f| !f.contains("::"))
            .collect();
        let extra: Vec<&str> = standalone
            .iter()
            .copied()
            .filter(|f| !files.contains_key(*f))
            .collect();
        let mut more = files.clone();
        more.insert(root.clone(), with_imports(&files[&root], &extra));
        let (imported, warnings) = load(&more);
        let unused = warnings.iter().filter(|w| w.code == Some("L0450"));
        assert!(unused.count() >= extra.len(), "{name}: {warnings:?}");
        assert!(imported.funcs.len() > program.funcs.len(), "{name}");
        for isa in [1, 2] {
            let a = artifacts(&program, &fns, isa);
            entries += a.0.iter().filter(|e| e.is_ok()).count();
            assert_eq!(a, artifacts(&imported, &fns, isa), "{name} at isa {isa}");
        }
    }
    assert!(entries > 100, "{entries} entries lower");
}

#[test]
fn an_imported_function_is_not_an_entry() {
    let files = HashMap::from([
        (
            "m.mb",
            "import \"a.mb\" as a;\nfn f() -> u8 { return a::g(); }",
        ),
        ("a.mb", "pub fn g() -> u8 { return 1; }"),
    ]);
    let program = compile_root("m.mb", |p| files.get(p).map(|t| t.to_string()))
        .program
        .expect("checks");
    assert!(lower_program(&program, "f", &profile(1)).is_ok());
    let err = lower_program(&program, "a.mb::g", &profile(1)).unwrap_err();
    assert_eq!(err[0].kind, LowerErrorKind::ImportedEntry("a.mb::g".into()));
    assert!(err[0].kind.to_string().contains("L0449"));
}
