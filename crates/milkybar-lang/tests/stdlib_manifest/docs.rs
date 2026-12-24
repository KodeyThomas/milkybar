use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use milkybar_lang::{module, preview};

use super::manifest::{self, Class, Modules};
use super::{library, repository};

const DOCS: &str = "docs/single-language";
const REFERENCE: &str = "docs/single-language/14b-library-reference.md";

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
