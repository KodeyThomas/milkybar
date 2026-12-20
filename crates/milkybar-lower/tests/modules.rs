//! Modules lower as their concatenation does (milkybar-lang README, "Modules (WS17 design)", §4
//! and M3): each `lib/lang` bundle, rewritten into one module per file by [`split`], and each
//! bundle line loaded as a transitional bundle (§6, M5), gives every test driver the same bytes
//! and gas as the concatenated bundle, at both ISAs. Also: an imported function cannot be an
//! entry (L0449).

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

/// The bundle as one source: every file but the last without its tests.
fn concatenate(files: &[&str]) -> String {
    let (last, rest) = files.split_last().unwrap();
    let text = |f: &str| stdlib::file(f).unwrap();
    let mut out: String = rest.iter().map(|f| stdlib::strip_tests(text(f))).collect();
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
        .flat_map(|(i, f)| {
            items(stdlib::file(f).unwrap())
                .into_iter()
                .map(move |n| (n, i))
        })
        .collect();
    let mut groups: Vec<&[&str]> = Vec::new();
    let mut start = 0;
    let mut reach = 0;
    for (i, f) in files.iter().enumerate() {
        let refs = edits(stdlib::file(f).unwrap()).into_iter();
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

/// Every test driver of `program` at `isa`: its name, bytes and gas.
fn drivers(program: &milkybar_lang::ir::Program, isa: u32) -> Vec<(String, Vec<u8>, u64)> {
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
        assert!(loaded.warnings.is_empty(), "{name}: {:?}", loaded.warnings);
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
