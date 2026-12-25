#[path = "stdlib_manifest/api.rs"]
mod api;
#[path = "stdlib_manifest/docs.rs"]
mod docs;
#[path = "stdlib_manifest/entries.rs"]
mod entries;
#[path = "../build/manifest.rs"]
mod manifest;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use manifest::Class;
use milkybar_lang::{module, stdlib};

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn library() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(manifest::LIBRARY)
}

fn directory(name: &str, files: &[&str]) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("stdlib-manifest")
        .join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear the directory");
    }
    fs::create_dir_all(&dir).expect("directory");
    for file in files {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().expect("parent")).expect("directory");
        fs::write(path, file).expect("file");
    }
    dir
}

fn unlisted(library: &Path, modules: &manifest::Modules) -> Vec<String> {
    let listed: HashSet<&str> = modules.values().map(|(source, _)| *source).collect();
    let mut found = Vec::new();
    let mut dirs = vec![String::new()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(library.join(&dir)).expect("library directory") {
            let entry = entry.expect("entry");
            let path = format!("{dir}{}", entry.file_name().to_str().expect("UTF-8 name"));
            if entry.path().is_dir() {
                dirs.push(format!("{path}/"));
            } else if path.ends_with(".mb") && !listed.contains(path.as_str()) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[test]
fn the_manifest_lists_every_library_file() {
    let text = fs::read_to_string(library().join(manifest::FILE)).expect("manifest");
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let missing = unlisted(&library(), &modules);
    assert!(
        missing.is_empty(),
        "add these files to lib/lang/{}: {missing:?}",
        manifest::FILE
    );
}

#[test]
fn every_entry_is_embedded_and_importable() {
    let text = fs::read_to_string(library().join(manifest::FILE)).expect("manifest");
    let modules = manifest::modules(&text, &library()).expect("valid manifest");
    let embedded: Vec<&str> = stdlib::FILES.iter().map(|(logical, _)| *logical).collect();
    assert_eq!(embedded, modules.keys().copied().collect::<Vec<_>>());
    for (logical, (source, _)) in modules {
        let import = format!("std/{logical}");
        assert_eq!(module::canonical("main.mb", &import), Ok(import.clone()));
        let on_disk = fs::read_to_string(library().join(source)).expect("source");
        assert_eq!(module::std_file(&import), Some(on_disk), "{import}");
    }
}

#[test]
fn the_table_does_not_depend_on_line_order() {
    let library = directory("order", &["a.mb", "deep/b.mb"]);
    let table = |text: &str| manifest::table(&manifest::modules(text, &library).expect("valid"));
    let expected = "&[\n    \
        (\"a.mb\", include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../lib/lang/a.mb\"))),\n    \
        (\"x/b.mb\", include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../lib/lang/deep/b.mb\"))),\n\
        ]\n";
    assert_eq!(
        table("# header\n\nstd/a.mb a.mb public\nstd/x/b.mb deep/b.mb internal\n"),
        expected
    );
    assert_eq!(
        table("std/x/b.mb   deep/b.mb  internal\r\nstd/a.mb a.mb advanced"),
        expected
    );
}

#[test]
fn an_entry_gives_its_class_wherever_its_source_is() {
    let library = directory("class", &["a.mb", "b.mb", "deep/c.mb"]);
    let text = "std/a.mb deep/c.mb public\nstd/b.mb b.mb advanced\nstd/c.mb a.mb internal";
    let modules = manifest::modules(text, &library).expect("valid");
    let classes: Vec<_> = (modules.iter())
        .map(|(logical, (_, class))| (*logical, *class))
        .collect();
    assert_eq!(
        classes,
        [
            ("a.mb", Class::Public),
            ("b.mb", Class::Advanced),
            ("c.mb", Class::Internal)
        ]
    );
}

#[test]
fn a_bad_entry_is_rejected_by_name() {
    let library = directory(
        "library/inner",
        &["a.mb", "b.mb", "notes.txt", "dir.mb/c.mb"],
    );
    fs::write(library.join("../outside.mb"), "").expect("outside file");
    let absolute = format!("std/c.mb {} public", library.join("a.mb").display());
    for (entry, why) in [
        (
            "std/a.mb b.mb public",
            "`std/a.mb` is already listed for `a.mb`",
        ),
        ("std/../c.mb b.mb public", "`../c.mb` is not a plain path"),
        (
            "std/x/../../c.mb b.mb public",
            "`x/../../c.mb` is not a plain path",
        ),
        ("std//c.mb b.mb public", "`/c.mb` is not a plain path"),
        ("std/./c.mb b.mb public", "`./c.mb` is not a plain path"),
        (
            "std/c.mb ../outside.mb public",
            "`../outside.mb` is not a plain path",
        ),
        ("std/c.mb C:\\b.mb public", "`C:\\b.mb` is not a plain path"),
        (&absolute, "is not a plain path"),
        ("std/c.mb c.mb public", "the library has no file `c.mb`"),
        ("std/c.mb dir.mb public", "the library has no file `dir.mb`"),
        (
            "std/c.mb notes.txt public",
            "`notes.txt` does not end in `.mb`",
        ),
        ("std/c b.mb public", "`c` does not end in `.mb`"),
        ("c.mb b.mb public", "`c.mb` does not start with `std/`"),
        ("std/c.mb", "an import path, a source file and a class"),
        ("std/c.mb b.mb", "an import path, a source file and a class"),
        (
            "std/c.mb b.mb public a.mb",
            "an import path, a source file and a class",
        ),
        (
            "std/c.mb b.mb open",
            "the class `open` is not `public`, `advanced` or `internal`",
        ),
        ("std/c.mb b.mb Public", "the class `Public` is not `public`"),
    ] {
        let text = format!("std/a.mb a.mb public\n{entry}\n");
        let error = manifest::modules(&text, &library).expect_err(entry);
        assert!(
            error.starts_with(&format!("line 2: `{entry}`: ")),
            "{error}"
        );
        assert!(error.contains(why), "{error}");
    }
}

#[cfg(unix)]
#[test]
fn a_link_out_of_the_library_is_rejected() {
    let library = directory("linked/inner", &["a.mb"]);
    fs::write(library.join("../outside.mb"), "").expect("outside file");
    std::os::unix::fs::symlink("../outside.mb", library.join("link.mb")).expect("link");
    let error = manifest::modules("std/link.mb link.mb public", &library).expect_err("link");
    assert_eq!(
        error,
        "line 1: `std/link.mb link.mb public`: `link.mb` links to a file outside the library"
    );
}

#[test]
fn an_unlisted_file_is_found_in_any_directory() {
    let library = directory(
        "unlisted",
        &[
            "a.mb",
            "forgotten.mb",
            "deep/b.mb",
            "deep/er/c.mb",
            "README.md",
        ],
    );
    let text = "std/a.mb a.mb public\nstd/b.mb deep/b.mb internal";
    let modules = manifest::modules(text, &library).expect("valid");
    assert_eq!(
        unlisted(&library, &modules),
        ["deep/er/c.mb", "forgotten.mb"]
    );
}
