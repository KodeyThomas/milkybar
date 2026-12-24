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

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn files(directory: &str, extension: &str) -> Vec<PathBuf> {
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

fn check_links(cell: &str, source: &str, may_cite_all_tests: bool) -> Result<(), String> {
    let mut evidence = 0;
    for link in cell.split("](").skip(1) {
        let (link, _) = link.split_once(')').ok_or("a link has no end")?;
        let (target, name) = link.split_once(' ').unwrap_or((link, ""));
        let (path, heading) = target.split_once('#').unwrap_or((target, ""));
        let text = read(&repository().join(DOCS).join(path));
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
            if path != LIBRARY_TESTS || !may_cite_all_tests {
                return Err(format!("the link to {path} names no test"));
            }
            if source.starts_with("unified/") {
                return Err(format!("{path} does not run `{source}`"));
            }
        }
        if !text.contains(name) {
            return Err(format!("{path} does not name `{name}`"));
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
                check_links(cell, source, ENGINE_COLUMNS.contains(&column))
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
    let all = "[both](../../scripts/check-lower-libs.sh)";
    assert_eq!(check_links(all, "keccak.mb", true), Ok(()));
    let one = "trace: [`mac`](../../scripts/check-lower-libs.sh \"ct_mac\")";
    assert_eq!(check_links(one, "hmac_sha256.mb", false), Ok(()));
    for (cell, source, may_cite_all_tests, why) in [
        (all, "unified/linear.mb", true, "does not run"),
        (all, "keccak.mb", false, "names no test"),
        (
            "[both](../../crates/milkybar-proto/tests/linear.rs)",
            "unified/linear.mb",
            true,
            "names no test",
        ),
        (
            "[both](../../crates/milkybar-proto/tests/linear.rs \"no_such_test\")",
            "unified/linear.mb",
            true,
            "does not name `no_such_test`",
        ),
        (
            "[every matrix](../../README.md \"a\")",
            "unified/linear.mb",
            false,
            "is not a test or a script",
        ),
        (
            "[more fuel](12a-known-limitations.md#interpreter-budget)",
            "ed25519.mb",
            true,
            "no link to a test",
        ),
        (
            "[more fuel](12a-known-limitations.md#no-such-heading)",
            "ed25519.mb",
            true,
            "has no heading",
        ),
        ("yes", "ed25519.mb", true, "no link to a test"),
    ] {
        let error = check_links(cell, source, may_cite_all_tests).expect_err(cell);
        assert!(error.contains(why), "{cell}: {error}");
    }
}
