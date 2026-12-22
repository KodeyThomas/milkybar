mod common;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, SystemTime};

use common::{milkybar, repo_root, run_in, temp_path, text};

const UNTIDY: &str = "fn  one( )->u64{\nreturn 1 ;}";
const TIDY: &str = "fn one() -> u64 {\n    return 1;\n}\n";

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Directory {
    fn new(name: &str) -> Self {
        let directory = Self(temp_path("fmt", name));
        fs::create_dir_all(&directory.0).unwrap();
        directory
    }

    fn write(&self, name: &str, source: &str) {
        fs::write(self.0.join(name), source).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn run(&self, command: &str) -> Output {
        run_in(&self.0, &command.split(' ').collect::<Vec<_>>())
    }

    fn passes(&self, command: &str) -> String {
        let out = self.run(command);
        assert_eq!(out.status.code(), Some(0), "{command}: {}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let name = |e: std::io::Result<fs::DirEntry>| e.unwrap().file_name().into_string().unwrap();
        let mut names: Vec<_> = entries.map(name).collect();
        names.sort();
        names
    }
}

fn stderr(out: &Output) -> &str {
    std::str::from_utf8(&out.stderr).unwrap()
}

#[test]
fn d7_3_each_file_is_formatted_or_reported_on_its_own() {
    let dir = Directory::new("each");
    let (cut, new) = ("fn f(", "enum  Side { Left, Right }\n");
    dir.write("ill_typed.mb", "fn f()->u64{ return  true; }");
    dir.write("orphan.mb", "import  \"missing.mb\" as m;");
    dir.write("cut.mb", cut);
    dir.write("new.mb", new);
    let out = dir.run("fmt cut.mb ill_typed.mb new.mb orphan.mb --unified");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(dir.read("ill_typed.mb"), "fn f() -> u64 { return true; }\n");
    assert_eq!(dir.read("orphan.mb"), "import \"missing.mb\" as m;\n");
    assert_eq!(
        (dir.read("cut.mb"), dir.read("new.mb")),
        (cut.into(), new.into())
    );

    let reported = |name: &str| stderr(&dir.run(&format!("check {name} --unified"))).to_string();
    assert!(reported("cut.mb").contains("error[L0101]"));
    assert!(reported("new.mb").contains("error[L0460]"));
    let expected = format!(
        "{}cut.mb: parse failed\n{}new.mb: parse unsupported\n",
        reported("cut.mb"),
        reported("new.mb")
    );
    assert_eq!(stderr(&out), expected);
}

fn bytecode(build: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<_> = (fs::read_dir(build).unwrap())
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "mbvm"))
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, fs::read(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

#[test]
fn d7_4_c01_c02_a_change_of_layout_keeps_bytecode_gas_and_outcomes() {
    let seed = format!("--seed 0x{}", "07".repeat(32));
    for (root, protocol, others) in [
        ("approval.mb", "Approval", &[][..]),
        ("approval_imported.mb", "Approval", &["rules.mb"][..]),
        ("raffle.mb", "Raffle", &[][..]),
    ] {
        let dir = Directory::new(root);
        let files = || [root].into_iter().chain(others.iter().copied());
        let example = |name| fs::read_to_string(repo_root().join("examples/unified").join(name));
        for name in files() {
            let source = example(name).unwrap();
            let lines = source
                .lines()
                .map(|line| line.trim_start().to_string() + " \n\n");
            let untidy = lines
                .collect::<String>()
                .replace(": ", " :")
                .replace(" = ", "=");
            dir.write(name, &untidy);
        }
        let observe = |out: &str| {
            let build = format!("build {root} --unified --out {out}");
            dir.passes(&build);
            let home = dir.0.join(out).join(protocol);
            let name = fs::read_to_string(home.join("current")).unwrap();
            let bytecode = bytecode(&home.join("builds").join(name.trim_end()));
            assert!(!bytecode.is_empty());
            let runs = [
                dir.passes(&format!("test {root} --unified")),
                dir.passes(&format!("run {root} --unified {seed}")),
                dir.passes(&format!("run {out}/{protocol} --unified {seed}")),
            ];
            (name, (bytecode, runs))
        };
        let (before, untidy) = observe("before");
        dir.passes(&format!(
            "fmt {} --unified",
            files().collect::<Vec<_>>().join(" ")
        ));
        let (after, tidy) = observe("after");
        assert!(untidy == tidy, "{root}");
        assert!(tidy.1[0].contains("(gas "), "{}", tidy.1[0]);
        assert_ne!(before, after, "{root}: the name of the build");
        for name in files() {
            let source = dir.read(name);
            let blank = |s: &str| s.replace("\n\n", "\n");
            assert_eq!(blank(&source), blank(&example(name).unwrap()));
        }
    }
}

#[test]
fn d7_5_check_lists_the_files_that_would_change() {
    let dir = Directory::new("check");
    dir.write("tidy.mb", TIDY);
    dir.write("untidy.mb", UNTIDY);
    let out = dir.run("fmt tidy.mb untidy.mb --check --unified");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(text(&out), "untidy.mb\n");
    assert_eq!(dir.read("untidy.mb"), UNTIDY);
    assert_eq!(dir.passes("fmt tidy.mb --check --unified"), "");
}

#[test]
fn d7_5_an_unchanged_file_is_not_written() {
    let dir = Directory::new("unchanged");
    dir.write("tidy.mb", TIDY);
    let path = dir.0.join("tidy.mb");
    let earlier = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let file = fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(earlier).unwrap();
    assert_eq!(dir.passes("fmt tidy.mb --unified"), "");
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), earlier);
}

#[cfg(unix)]
#[test]
fn d7_5_links_and_permissions_stay_and_a_read_only_file_is_reported() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = Directory::new("replace");
    let mode = |name: &str| fs::metadata(dir.0.join(name)).unwrap().permissions().mode() & 0o777;
    let set = |name: &str, mode| {
        fs::set_permissions(dir.0.join(name), fs::Permissions::from_mode(mode)).unwrap();
    };
    fs::create_dir(dir.0.join("real")).unwrap();
    dir.write("real/target.mb", UNTIDY);
    set("real/target.mb", 0o640);
    symlink("real/target.mb", dir.0.join("link.mb")).unwrap();
    dir.write("sealed.mb", UNTIDY);
    set("sealed.mb", 0o444);

    let out = dir.run("fmt sealed.mb link.mb --unified");
    assert_eq!(out.status.code(), Some(1));
    let report = "error: failed to write sealed.mb, which stays unchanged: the file is read-only\n";
    assert_eq!(text(&out), report);
    assert_eq!(
        (dir.read("sealed.mb").as_str(), mode("sealed.mb")),
        (UNTIDY, 0o444)
    );
    let target = fs::read_link(dir.0.join("link.mb")).unwrap();
    assert_eq!(target, Path::new("real/target.mb"));
    assert_eq!(
        (dir.read("real/target.mb").as_str(), mode("link.mb")),
        (TIDY, 0o640)
    );
    assert_eq!(dir.names(), ["link.mb", "real", "sealed.mb"]);
    assert_eq!(fs::read_dir(dir.0.join("real")).unwrap().count(), 1);
}

#[test]
fn d7_5_usage_errors_come_before_any_file_is_read() {
    for (args, message) in [
        (
            &["missing.mb", "--unified", "--json"][..],
            "unknown flag '--json'",
        ),
        (
            &["missing.mb"],
            "`fmt` is a preview command and needs --unified",
        ),
        (
            &["-", "missing.mb", "--unified"],
            "`-` cannot be used with other files",
        ),
        (&["--unified"], "missing operand"),
    ] {
        let out = milkybar(&[&["fmt"], args].concat());
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let usage = "Usage: milkybar fmt <file.mb>... [options]";
        assert_eq!(
            text(&out),
            format!("error: {message}\n{usage}\n"),
            "{args:?}"
        );
    }
}

#[test]
fn standard_input_is_formatted_to_standard_output() {
    let run = |args: &[&str], source: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .args([&["fmt", "-", "--unified"], args].concat())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(source.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap())
    };
    assert_eq!(run(&[], UNTIDY), (Some(0), TIDY.to_string()));
    assert_eq!(run(&[], TIDY), (Some(0), TIDY.to_string()));
    assert_eq!(
        run(&["--check"], UNTIDY),
        (Some(1), "<stdin>\n".to_string())
    );
    assert_eq!(run(&["--check"], TIDY), (Some(0), String::new()));
    assert_eq!(run(&[], "fn f("), (Some(1), String::new()));
}

const PROJECT: &str = r#"{
  "format": "milkybar-project-1",
  "language": "unified-0.3",
  "targets": [
    { "name": "one", "root": "src/one.mb" },
    { "name": "two", "root": "src/two.mb" }
  ]
}"#;

fn project(name: &str) -> Directory {
    let dir = Directory::new(name);
    fs::create_dir_all(dir.0.join("app/src")).unwrap();
    fs::create_dir(dir.0.join("app/lib")).unwrap();
    dir.write("app/milkybar.json", PROJECT);
    dir.write(
        "app/src/one.mb",
        "import  \"std/collections/count.mb\" as count;
import  \"../lib/local.mb\" as local;
import  \"../../shared.mb\" as shared;",
    );
    dir.write("app/src/two.mb", "import  \"../lib/local.mb\" as local;");
    dir.write("app/lib/local.mb", "import  \"deep.mb\" as deep;");
    for other in ["app/lib/deep.mb", "app/lib/unused.mb", "shared.mb"] {
        dir.write(other, UNTIDY);
    }
    dir
}

#[test]
fn d7_6_a_project_formats_its_roots_and_their_modules_in_its_directory() {
    let dir = project("project");
    let command = "fmt --project app/milkybar.json --unified";
    let out = dir.run(&format!("{command} --check"));
    assert_eq!(out.status.code(), Some(1));
    let listed = "app/src/one.mb\napp/src/two.mb\napp/lib/local.mb\napp/lib/deep.mb\n";
    assert_eq!(text(&out), listed);
    let one = "app/src/one.mb\napp/lib/local.mb\napp/lib/deep.mb\n";
    let selected = "fmt one --project app/milkybar.json --check --unified";
    assert_eq!(text(&dir.run(selected)), one);

    assert_eq!(dir.passes(command), "");
    for other in ["app/lib/unused.mb", "shared.mb"] {
        assert_eq!(dir.read(other), UNTIDY, "{other}");
    }
    assert_eq!(dir.read("app/lib/deep.mb"), TIDY);
    assert_eq!(
        dir.read("app/lib/local.mb"),
        "import \"deep.mb\" as deep;\n"
    );
    let inside = |args: &str| {
        let args: Vec<_> = args.split(' ').collect();
        run_in(&dir.0.join("app"), &args)
    };
    let again = inside("fmt --project milkybar.json --check --unified");
    assert_eq!(
        (again.status.code(), text(&again)),
        (Some(0), String::new())
    );

    let unknown = inside("fmt three --project milkybar.json --unified");
    assert_eq!(unknown.status.code(), Some(1));
    assert!(stderr(&unknown).starts_with("error: the project has no target `three`"));
}

#[cfg(unix)]
#[test]
fn d7_6_a_link_out_of_the_project_is_reported_and_not_written() {
    let dir = project("project-link");
    fs::remove_file(dir.0.join("app/lib/deep.mb")).unwrap();
    std::os::unix::fs::symlink("../../shared.mb", dir.0.join("app/lib/deep.mb")).unwrap();
    let out = dir.run("fmt --project app/milkybar.json --unified");
    assert_eq!(out.status.code(), Some(1));
    let report = "app/lib/deep.mb leads out of the project directory, so it stays unchanged";
    assert_eq!(text(&out), format!("error: {report}\n"));
    assert_eq!(dir.read("shared.mb"), UNTIDY);
    assert_eq!(
        dir.read("app/src/two.mb"),
        "import \"../lib/local.mb\" as local;\n"
    );
}
