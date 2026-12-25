use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_lang::{module, preview};

use super::manifest::{self, Class, Modules};
use super::{library, repository};

const DOCS: &str = "docs/single-language";
const REFERENCE: &str = "docs/single-language/14b-library-reference.md";
const LIBRARY_TESTS: &str = "../../scripts/check-lower-libs.sh";
const COLUMNS: usize = 8;
const ENGINE_COLUMNS: [usize; 2] = [2, 3];
const TRACE_COLUMN: usize = 6;
const SCAN_COLUMN: usize = 7;

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub fn files(directory: &str, extension: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![repository().join(directory)];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).expect("directory") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                directories.push(path);
            } else if path.extension().is_some_and(|e| e == extension) {
                found.push(path);
            }
        }
    }
    found
}

fn imports(path: &Path, text: &str) -> Vec<String> {
    let paths: Vec<String> = if path.extension().is_some_and(|e| e == "mb") {
        preview::imports(text)
            .unwrap_or_else(|e| panic!("{}: {e:?}", path.display()))
            .into_iter()
            .map(|import| import.path)
            .collect()
    } else {
        text.split("import")
            .skip(1)
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .filter_map(|rest| rest.trim_start().strip_prefix('"')?.split_once('"'))
            .map(|(path, _)| path.to_string())
            .collect()
    };
    (paths.iter())
        .filter_map(|path| module::canonical("main.mb", path).ok())
        .filter_map(|path| path.strip_prefix("std/").map(String::from))
        .collect()
}

fn internal(mut imports: Vec<String>, modules: &Modules) -> Vec<String> {
    imports.retain(|module| matches!(modules.get(module.as_str()), Some((_, Class::Internal))));
    imports
}

fn section<'a>(page: &'a str, heading: &str) -> &'a str {
    let (_, rest) = page
        .split_once(&format!("\n## {heading}\n"))
        .unwrap_or_else(|| panic!("{REFERENCE} has no section `{heading}`"));
    rest.split_once("\n## ")
        .map_or(rest, |(section, _)| section)
}

fn rows<'a>(section: &'a str, header: &str) -> impl Iterator<Item = Vec<&'a str>> {
    let (_, table) = section
        .split_once(header)
        .unwrap_or_else(|| panic!("{REFERENCE} has no table `{header}`"));
    table
        .lines()
        .skip(2)
        .map_while(|line| line.strip_prefix("| ")?.strip_suffix(" |"))
        .map(|row| row.split(" | ").collect())
}

fn code_spans(text: &str) -> impl Iterator<Item = &str> {
    text.split('`').skip(1).step_by(2)
}

fn class(name: &str) -> Class {
    match name {
        "Public" => Class::Public,
        "Advanced" => Class::Advanced,
        "Internal" => Class::Internal,
        _ => panic!("{REFERENCE}: `{name}` is not a class"),
    }
}

fn is_test(text: &str, function: &str) -> bool {
    let Some((before, _)) = text.split_once(&format!("\nfn {function}(")) else {
        return false;
    };
    let mut attributes = before
        .lines()
        .rev()
        .take_while(|line| line.starts_with("#["));
    attributes.any(|line| line == "#[test]")
}

fn trace_wrapper<'a>(script: &'a str, name: &str) -> Option<&'a str> {
    (script.lines()).find(|line| line.contains(&format!("fn {name}(")))
}

fn is_vector_suite(script: &str, name: &str) -> bool {
    script.lines().any(|line| {
        let row = line.split_once("_table=\"").map_or(line, |(_, row)| row);
        let mut fields = row.split(' ');
        fields.next() == Some(name) && fields.next().is_some_and(|n| n.parse::<u32>().is_ok())
    })
}

fn has_evidence(path: &str, text: &str, name: &str) -> bool {
    let extension = Path::new(path).extension().and_then(OsStr::to_str);
    match extension {
        _ if name.starts_with("property ") => text.contains(&format!("{name}(")),
        Some("rs") => is_test(text, name),
        Some("mb") => text.contains(&format!("test \"{name}\"")),
        Some("py") => text.contains(&format!("\ndef {name}(")),
        _ if name.starts_with("ct_") => trace_wrapper(text, name).is_some(),
        _ => is_vector_suite(text, name),
    }
}

fn mentions(text: &str, module: &str, source: &str) -> bool {
    let declared = module.strip_prefix("groups/").is_some_and(|group| {
        let group = group.trim_end_matches(".mb");
        text.contains("group G = ") && text.to_lowercase().contains(group)
    });
    let imported = [
        format!("std/{module}"),
        format!("lib/lang/{source}"),
        format!("\"{source}\""),
    ];
    declared || imported.iter().any(|name| text.contains(name))
}

fn covers(file: &Path, text: &str, name: &str, module: &str, source: &str) -> bool {
    if name.starts_with("ct_") {
        return trace_wrapper(text, name).is_some_and(|line| {
            mentions(line, module, source)
                || line
                    .trim_start_matches("ct_entries='")
                    .starts_with(&format!("{source}:"))
        });
    }
    let directory = file.parent().expect("a file is in a directory");
    let mut included = (text.split("include_str!(\"").skip(1))
        .filter_map(|rest| rest.split_once("\")"))
        .map(|(path, _)| directory.join(path))
        .filter(|path| path.extension().is_some_and(|e| e == "mb"));
    file.ends_with(Path::new("lib/lang").join(source))
        || mentions(text, module, source)
        || included.any(|path| mentions(&read(&path), module, source))
}

fn check_links(cell: &str, module: &str, source: &str, column: usize) -> Result<(), String> {
    let mut evidence = 0;
    for link in cell.split("](").skip(1) {
        let (link, _) = link.split_once(')').ok_or("a link has no end")?;
        let (target, name) = link.split_once(' ').unwrap_or((link, ""));
        let (path, heading) = target.split_once('#').unwrap_or((target, ""));
        let file = repository().join(DOCS).join(path);
        let text = read(&file);
        if !heading.is_empty() {
            let heading = heading.replace('-', " ");
            let mut headings = text.lines().filter_map(|line| line.strip_prefix('#'));
            if !headings.any(|h| h.trim_matches(['#', ' ']).eq_ignore_ascii_case(&heading)) {
                return Err(format!("{path} has no heading `{heading}`"));
            }
            continue;
        }
        let extension = Path::new(path).extension().and_then(OsStr::to_str);
        if !matches!(extension, Some("mb" | "py" | "rs" | "sh")) {
            return Err(format!("{path} is not a test or a script"));
        }
        let name = name.trim_matches('"');
        if name.is_empty() {
            if path != LIBRARY_TESTS || !ENGINE_COLUMNS.contains(&column) {
                return Err(format!("the link to {path} names no test"));
            }
        } else if column == SCAN_COLUMN {
            if !text.contains(name) {
                return Err(format!("{path} does not name `{name}`"));
            }
        } else if !has_evidence(path, &text, name) {
            return Err(format!("{path} has no test `{name}`"));
        } else if !covers(&file, &text, name, module, source) {
            return Err(format!("`{name}` in {path} does not use the module"));
        }
        evidence += 1;
    }
    if evidence == 0 {
        return Err("no link to a test or a script".to_string());
    }
    Ok(())
}

#[test]
fn no_tutorial_or_example_imports_an_internal_module() {
    let text = read(&library().join(manifest::FILE));
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    for path in ["std/prims.mb", "std/./prims.mb", "std/groups/../prims.mb"] {
        for space in [" ", "  ", "\n"] {
            let planted =
                format!("import \"std/sha256.mb\" as sha;\nimport{space}\"{path}\" as p;\n");
            for file in ["page.md", "program.mb"] {
                let found = internal(imports(Path::new(file), &planted), &modules);
                assert_eq!(found, ["prims.mb"], "{file}: {planted}");
            }
        }
    }

    let specification = vec![repository().join(DOCS).join("SPEC.md")];
    let reference = vec![repository().join(REFERENCE)];
    for group in [
        files("docs/tutorials", "md"),
        files("examples/unified", "mb"),
        specification,
        reference,
    ] {
        let mut found = 0;
        for path in group {
            let text = read(&path);
            let imports = imports(&path, &text);
            found += imports.len();
            let internal = internal(imports, &modules);
            assert!(
                internal.is_empty(),
                "{} imports internal modules of the library: {internal:?}",
                path.display()
            );
        }
        assert!(found > 0, "no import of a library module was found");
    }
}

#[test]
fn the_reference_lists_every_module_under_its_class() {
    let text = read(&library().join(manifest::FILE));
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let page = read(&repository().join(REFERENCE));
    let section = section(&page, "Before you depend on a module");
    let mut listed = BTreeMap::new();
    for row in rows(section, "| Class | Modules | What to expect |") {
        let (name, _) = row[0].split_once(',').unwrap_or((row[0], ""));
        for module in code_spans(row[1]) {
            let first = listed.insert(format!("{module}.mb"), class(name));
            assert_eq!(first, None, "`{module}` is listed twice");
        }
    }
    let expected: BTreeMap<String, Class> = (modules.iter())
        .map(|(logical, (_, class))| (logical.to_string(), *class))
        .collect();
    assert_eq!(listed, expected, "{REFERENCE} differs from the manifest");
}

#[test]
fn the_reference_has_the_evidence_for_every_public_and_advanced_module() {
    let text = read(&library().join(manifest::FILE));
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let page = read(&repository().join(REFERENCE));
    let section = section(&page, "What the tests show");
    let mut covered = BTreeMap::new();
    for row in rows(section, "| Module | Class |") {
        let module = format!("{}.mb", row[0].trim_matches('`'));
        assert_eq!(row.len(), COLUMNS, "`{module}`: {row:?}");
        let Some((source, _)) = modules.get(module.as_str()) else {
            panic!("`{module}` has a row but is not in the manifest");
        };
        for (column, cell) in row.iter().enumerate().skip(2) {
            if *cell != "none" {
                check_links(cell, &module, source, column)
                    .unwrap_or_else(|why| panic!("`{module}`: `{cell}`: {why}"));
            }
        }
        let first = covered.insert(module, class(row[1]));
        assert_eq!(first, None, "{} has two rows", row[0]);
    }
    let expected: BTreeMap<String, Class> = (modules.iter())
        .filter(|(_, (_, class))| *class != Class::Internal)
        .map(|(logical, (_, class))| (logical.to_string(), *class))
        .collect();
    assert_eq!(
        covered, expected,
        "the table of {REFERENCE} differs from the manifest; write `none` for a missing result"
    );
}

#[test]
fn a_link_that_shows_nothing_about_its_module_is_rejected() {
    let [engines, _] = ENGINE_COLUMNS;
    let all = "[both](../../scripts/check-lower-libs.sh)";
    let mac = "trace: [`mac`](../../scripts/check-lower-libs.sh \"ct_mac\")";
    let linear =
        |name: &str| format!("[products](../../crates/milkybar-proto/tests/linear.rs{name})");
    let law = |name: &str| {
        format!("[laws](../../crates/milkybar-cli/tests/fixtures/laws/library.mb \"{name}\")")
    };
    let vectors = |file: &str, name: &str| format!("[vectors](../../scripts/{file} \"{name}\")");
    let libs = |name: &str| vectors("check-lang-libs.sh", name);
    let signatures = |name: &str| vectors("check-lang-signatures.py", name);
    let products = linear(" \"products_and_transposition_keep_rows_and_columns_apart\"");
    for (cell, module, source, column) in [
        (all, "keccak.mb", "keccak.mb", engines),
        (all, "linear.mb", "unified/linear.mb", engines),
        (mac, "hmac_sha256.mb", "hmac_sha256.mb", TRACE_COLUMN),
        (&products, "linear.mb", "unified/linear.mb", engines),
        (
            &law("property vectors"),
            "linear.mb",
            "unified/linear.mb",
            engines,
        ),
        (&libs("keccak_f"), "keccak.mb", "keccak.mb", engines),
        (
            &libs("ristretto255"),
            "ristretto255.mb",
            "ristretto255.mb",
            engines,
        ),
        (
            &signatures("suite_bip340"),
            "bip340.mb",
            "bip340.mb",
            engines,
        ),
    ] {
        assert_eq!(check_links(cell, module, source, column), Ok(()), "{cell}");
    }
    for (cell, column, why) in [
        (all, TRACE_COLUMN, "names no test"),
        (mac, TRACE_COLUMN, "does not use the module"),
        (&linear(""), engines, "names no test"),
        (
            &linear(" \"no_such_test\""),
            engines,
            "has no test `no_such_test`",
        ),
        (&linear(" \"refused\""), engines, "has no test `refused`"),
        (&law("property vector"), engines, "has no test"),
        (
            "[examples](../../lib/lang/sha256.mb \"sha256: FIPS\")",
            engines,
            "has no test",
        ),
        (
            "[both](../../scripts/check-lower-libs.sh \"failures\")",
            engines,
            "has no test",
        ),
        (&libs("keccak"), engines, "has no test"),
        (&signatures("bip340"), engines, "has no test"),
        (
            "[wide](../../crates/milkybar-proto/tests/residue.rs \"a_runtime_modulus_agrees_with_integer_arithmetic\")",
            engines,
            "does not use the module",
        ),
        (
            "[examples](../../lib/lang/sha256.mb \"sha256: FIPS 180-4 examples\")",
            engines,
            "does not use the module",
        ),
        (
            "[every matrix](../../README.md \"a\")",
            engines,
            "is not a test or a script",
        ),
        (
            "[more fuel](12a-known-limitations.md#interpreter-budget)",
            engines,
            "no link to a test",
        ),
        (
            "[more fuel](12a-known-limitations.md#no-such-heading)",
            engines,
            "has no heading",
        ),
        ("yes", engines, "no link to a test"),
    ] {
        let error = check_links(cell, "linear.mb", "unified/linear.mb", column).expect_err(cell);
        assert!(error.contains(why), "{cell}: {error}");
    }
}
