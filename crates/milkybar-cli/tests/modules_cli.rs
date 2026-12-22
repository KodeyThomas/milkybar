use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn tree(files: &[(&str, &str)]) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "milkybar-modules-cli-{}-{nanos}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    for (path, text) in files {
        let path = dir.join(path);
        fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        fs::write(path, text).expect("write");
    }
    dir
}

fn run(dir: &PathBuf, args: &[&str]) -> (i32, String) {
    let output: Output = Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run milkybar");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.code().unwrap_or(-1), text)
}

const ROOT: &str = "import \"lib/math.mb\" as m;\n\
fn twice(x: u64) -> u64 { return m::double(x); }\n\
fn halve(x: u64) -> u64 { return m::half(x); }\n\
test \"root\" { assert(twice(3u64) == 6u64); }\n";

const MATH: &str = "pub fn double(x: u64) -> u64 { return x + x; }\n\
pub fn half(x: u64) -> u64 {\n    assert(x % 2u64 == 0u64);\n    return x / 2u64;\n}\n\
test \"imported, never run\" { assert(false); }\n";

const PROFILE: [&str; 2] = ["--profile", "default"];

#[test]
fn lang_runs_only_the_roots_tests() {
    let dir = tree(&[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let (code, out) = run(&dir, &["lang", "check", "main.mb"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("(4 function(s), 1 test(s))"), "{out}");
    let (code, out) = run(&dir, &["lang", "run", "main.mb"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok: root"), "{out}");
    assert!(!out.contains("never run"), "{out}");
    let (code, out) = run(&dir, &["lang", "ir", "main.mb"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("lib/math.mb::double"), "{out}");
}

#[test]
fn lower_runs_an_entry_across_modules() {
    let dir = tree(&[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let mut args = vec!["lower", "run", "main.mb", "--entry", "twice", "--arg", "21"];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("result: 42"), "{out}");

    let mut args = vec!["lower", "run", "main.mb", "--entry", "halve", "--arg", "3"];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("rejection: assert in lib/math.mb::half at line 3 in lib/math.mb"),
        "{out}"
    );

    let mut args = vec!["lower", "run-tests", "main.mb"];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("differential: 1 test(s)"), "{out}");
}

#[test]
fn lower_compile_marks_imported_lines_unknown_in_the_sidecar() {
    let dir = tree(&[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let mut args = vec![
        "lower", "compile", "main.mb", "--entry", "halve", "--out", "a.mbvm",
    ];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_eq!(code, 0, "{out}");
    let sidecar = fs::read_to_string(dir.join("a.mbvm.manifest.json")).expect("sidecar");
    assert!(sidecar.contains("\"source_path\":\"main.mb\""), "{sidecar}");
    assert!(
        sidecar.contains("[1,\"lib/math.mb::half\",0,0]"),
        "{sidecar}"
    );

    let mut args = vec!["lower", "exec", "a.mbvm", "--arg", "3"];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("rejection: assert in lib/math.mb::half at line 0"),
        "{out}"
    );
}

#[test]
fn an_imported_function_is_not_an_entry() {
    let dir = tree(&[("main.mb", ROOT), ("lib/math.mb", MATH)]);
    let mut args = vec![
        "lower",
        "run",
        "main.mb",
        "--entry",
        "lib/math.mb::double",
        "--arg",
        "1",
    ];
    args.extend(PROFILE);
    let (code, out) = run(&dir, &args);
    assert_ne!(code, 0, "{out}");
    assert!(out.contains("L0449"), "{out}");
}

#[test]
fn diagnostics_name_the_module_file() {
    let dir = tree(&[
        ("main.mb", ROOT),
        ("lib/math.mb", &MATH.replace("x + x", "y")),
    ]);
    let (code, out) = run(&dir, &["lang", "check", "main.mb"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("--> lib/math.mb:1:"), "{out}");

    let dir = tree(&[("main.mb", "import \"lib/gone.mb\" as g;\n")]);
    let (code, out) = run(&dir, &["lang", "check", "main.mb"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("error[L0440]"), "{out}");
    assert!(out.contains("--> main.mb:1:"), "{out}");

    let dir = tree(&[(
        "main.mb",
        "import \"std/sha256.mb\" as s;\nfn f() -> u32 { return s::sha256_rotr(1u32, 2u64); }\n",
    )]);
    let (code, out) = run(&dir, &["lang", "check", "main.mb"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("error[L0445]"), "{out}");
    assert!(out.contains("std/sha256.mb"), "{out}");
}

#[test]
fn a_root_under_a_local_std_directory_is_read_from_disk() {
    let dir = tree(&[
        (
            "std/main.mb",
            ROOT.replace("lib/math.mb", "math.mb").as_str(),
        ),
        ("std/math.mb", MATH),
    ]);
    let (code, out) = run(&dir, &["lang", "run", "std/main.mb"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok: root"), "{out}");
}

#[test]
fn an_imported_modules_unknown_name_reads_as_written() {
    let math = MATH.replace("return x + x", "return x + y");
    let dir = tree(&[("main.mb", ROOT), ("lib/math.mb", &math)]);
    let (code, out) = run(&dir, &["lang", "check", "main.mb"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("unknown variable or constant `y`"), "{out}");
    assert!(out.contains("--> lib/math.mb:1:"), "{out}");
    assert!(!out.contains("lib/math.mb::y"), "{out}");
}

#[test]
fn a_local_file_never_replaces_a_library_module_of_the_same_name() {
    let dir = tree(&[
        (
            "main.mb",
            "import \"sha256.mb\" as near;\nimport \"./std/sha256.mb\" as nested;\n\
             import \"std/sha256.mb\" as library;\nimport \"std/hmac_sha256.mb\" as hmac;\n\
             test \"names\" {\n    assert(near::which() == 1u8);\n    \
             assert(nested::which() == 2u8);\n    \
             assert(library::sha256_msg(b\"\")[0] == 0xe3u8);\n    \
             assert(hmac::mac(b\"\", b\"\")[0] == 0xb6u8);\n}\n",
        ),
        ("sha256.mb", "pub fn which() -> u8 { return 1u8; }\n"),
        ("std/sha256.mb", "pub fn which() -> u8 { return 2u8; }\n"),
    ]);
    let (code, out) = run(&dir, &["lang", "run", "main.mb"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("ok: names"), "{out}");
}
