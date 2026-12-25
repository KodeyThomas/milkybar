use std::fs;

use super::{Workspace, text};

#[test]
fn n1_a_library_module_runs_its_own_tests_from_the_binary() {
    let ws = Workspace::new("library");
    fs::create_dir(ws.0.join("std")).unwrap();
    ws.write("std/option.mb", "test \"on disk\" { assert false; }\n");
    let vm = ws.passes("test --library std/option.mb");
    let interpreter = ws.passes("test --library std/algebra.mb --interpreter");
    assert!(vm.contains("ok: the first value wins (gas "), "{vm}");
    assert!(!vm.contains("on disk"), "{vm}");
    assert!(
        interpreter.ends_with("summary: 4 test(s) passed, 0 failed\n"),
        "{interpreter}"
    );
    let from_disk = ws.run("test std/option.mb");
    assert_eq!(from_disk.status.code(), Some(1), "{}", text(&from_disk));
}

#[test]
fn n1_only_the_import_path_of_a_module_names_it() {
    let ws = Workspace::new("library-names");
    ws.write("option.mb", "test \"on disk\" { assert true; }\n");
    for path in ["option.mb", "-", "std/no_such.mb", "std/./option.mb"] {
        let out = ws.run(&format!("test --library {path} --json"));
        assert_eq!(out.status.code(), Some(1), "{path}");
        assert!(out.stdout.is_empty(), "{path}: {}", text(&out));
        let err = String::from_utf8(out.stderr).unwrap();
        let expected = format!("error: the library has no module `{path}`");
        assert!(err.starts_with(&expected), "{path}: {err}");
    }
}
