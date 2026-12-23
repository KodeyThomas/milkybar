mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;

use common::{repo_root, run_in, temp_path, text};
use json::Json;

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Directory {
    fn new(name: &str) -> Self {
        let directory = Self(temp_path("debug", name));
        fs::create_dir_all(&directory.0).unwrap();
        directory
    }

    fn with_schnorr(name: &str) -> Self {
        let directory = Self::new(name);
        directory.write("schnorr.mb", &schnorr());
        directory
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn debug(&self, source: &str, out: &str) -> Output {
        run_in(&self.0, &["debug", source, "--out", out])
    }

    fn records(&self, source: &str, out: &str) -> String {
        let output = self.debug(source, out);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output));
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert_eq!(stdout, format!("wrote {out}\n"));
        self.read(out)
    }

    fn refuses(&self, source: &str, out: &str, message: &str) {
        let output = self.debug(source, out);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{source}: {stderr}");
        assert!(output.stdout.is_empty(), "{source}");
        assert!(stderr.starts_with("error"), "{source}: {stderr}");
        assert!(stderr.contains(message), "{source}: {stderr}");
    }

    fn names(&self) -> Vec<String> {
        let entries = fs::read_dir(&self.0).unwrap();
        let mut names: Vec<_> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

fn schnorr() -> String {
    fs::read_to_string(repo_root().join("examples/goals/schnorr.mb")).unwrap()
}

#[cfg(unix)]
#[test]
fn debug_opens_the_recorded_session_unless_exporting() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    let dir = Directory::with_schnorr("launch");
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    dir.write(opener, "#!/bin/sh\nprintf '%s' \"$1\" > opened\n");
    fs::set_permissions(dir.0.join(opener), fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(&dir.0)
            .env("PATH", &dir.0)
            .env("TMPDIR", &dir.0)
            .args(args)
            .output()
            .unwrap()
    };
    let exported = run(&["debug", "schnorr.mb", "--out", "session.json"]);
    assert!(exported.status.success(), "{}", text(&exported));
    assert!(!dir.0.join("opened").exists());
    let launched = run(&["debug", "schnorr.mb"]);
    assert!(launched.status.success(), "{}", text(&launched));
    let path = dir.read("opened");
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains(dir.read("session.json").trim()));
    assert!(html.contains("MilkybarTrace.open("));
    assert!(String::from_utf8(launched.stdout).unwrap().contains(&path));
    dir.write(opener, "#!/bin/sh\nexit 1\n");
    let failed = run(&["debug", "schnorr.mb"]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        String::from_utf8(failed.stderr)
            .unwrap()
            .contains("open the browser")
    );
}

struct Message {
    role: String,
    direction: String,
    name: String,
    peer: String,
    bytes: u64,
}

struct Entry {
    failure: Option<(String, String)>,
    messages: Vec<Message>,
}

fn object<const N: usize>(value: &Json, keys: [&str; N]) -> [Json; N] {
    let Json::Obj(fields) = value else {
        panic!("expected an object, got {value}");
    };
    assert_eq!(fields.len(), N, "expected only {keys:?}, got {value}");
    keys.map(|key| value.get(key).unwrap().clone())
}

fn string(value: &Json) -> String {
    value.str().unwrap().to_string()
}

fn nullable<T>(value: &Json, read: impl Fn(&Json) -> T) -> Option<T> {
    (*value != Json::Null).then(|| read(value))
}

fn entries_in_schema(trace: &str, file: &str, source: &str) -> Vec<Entry> {
    assert!(trace.len() <= 8 << 20);
    assert_eq!(trace.find('\n'), Some(trace.len() - 1));
    let trace = Json::parse(trace).unwrap();
    let [version, protocol, files, entries] =
        object(&trace, ["version", "protocol", "files", "entries"]);
    assert_eq!(version.str(), Ok("milkybar-debug-1"));
    assert_eq!(protocol.str(), Ok("Schnorr"));
    let files = files.arr().unwrap();
    assert_eq!(files[0].str(), Ok(file));

    let span = |value: &Json| {
        let numbers = object(value, ["file", "start", "end"]);
        let [index, start, end] =
            numbers.map(|number| usize::try_from(number.num().unwrap()).unwrap());
        assert!(index < files.len() && start <= end, "{value}");
        if index == 0 {
            source.get(start..end).expect("a span in the root")
        } else {
            ""
        }
    };
    let mut captured = 0;
    let read = |entry: &Json| {
        let keys = [
            "role",
            "entry",
            "status",
            "failure",
            "span",
            "messages",
            "instruction_count",
            "instructions",
        ];
        let [
            role,
            name,
            status,
            failure,
            at,
            messages,
            count,
            instructions,
        ] = object(entry, keys);
        assert!(!string(&name).is_empty());
        nullable(&at, span);
        let role = nullable(&role, string).unwrap_or_default();
        let failure = nullable(&failure, |failure| {
            let [kind, at] = object(failure, ["kind", "span"]);
            let kind = string(&kind);
            assert!(["rejected", "trapped", "exhausted"].contains(&kind.as_str()));
            (
                kind,
                nullable(&at, span).unwrap_or_default().trim().to_string(),
            )
        });
        let expected = if failure.is_some() { "failed" } else { "ok" };
        assert_eq!(status.str(), Ok(expected));

        let instructions = instructions.arr().unwrap();
        assert!(instructions.len() as u64 <= count.num().unwrap());
        captured += instructions.len();
        for instruction in instructions {
            let [pc, op, at] = object(instruction, ["pc", "op", "span"]);
            pc.num().unwrap();
            let op = string(&op);
            let bare = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
            assert!(!op.is_empty() && op.bytes().all(bare), "{op}");
            nullable(&at, span);
        }
        let read = |message: &Json| {
            let [direction, name, peer, bytes] =
                object(message, ["direction", "name", "peer", "bytes"]);
            Message {
                role: role.clone(),
                direction: string(&direction),
                name: string(&name),
                peer: string(&peer),
                bytes: bytes.num().unwrap(),
            }
        };
        Entry {
            failure,
            messages: messages.arr().unwrap().iter().map(read).collect(),
        }
    };
    let entries: Vec<_> = entries.arr().unwrap().iter().map(read).collect();
    assert!((1..=4096).contains(&entries.len()));
    assert!((1..=65_536).contains(&captured));
    entries
}

#[test]
fn an_honest_session_is_recorded_in_the_schema() {
    let dir = Directory::with_schnorr("honest");
    let trace = dir.records("schnorr.mb", "trace.json");
    assert_eq!(dir.names(), ["schnorr.mb", "trace.json"]);
    assert_eq!(dir.read("schnorr.mb"), schnorr());

    let entries = entries_in_schema(&trace, "schnorr.mb", &schnorr());
    assert!(entries.iter().all(|entry| entry.failure.is_none()));
    let messages: Vec<_> = entries.iter().flat_map(|entry| &entry.messages).collect();
    for (name, from, to) in [
        ("R", "Prover", "Verifier"),
        ("c", "Verifier", "Prover"),
        ("s", "Prover", "Verifier"),
    ] {
        let moves: Vec<_> = messages
            .iter()
            .filter(|message| message.name == name)
            .map(|m| (&*m.role, &*m.direction, &*m.peer, m.bytes))
            .collect();
        assert_eq!(
            moves,
            [(from, "send", to, 32), (to, "receive", from, 32)],
            "{name}"
        );
    }
}

#[test]
fn a_trace_does_not_depend_on_the_values_drawn() {
    let dir = Directory::with_schnorr("values");
    let first = dir.records("schnorr.mb", "first.json");
    assert_eq!(first, dir.records("schnorr.mb", "second.json"));
}

#[test]
fn a_failed_entry_is_recorded_where_it_failed() {
    let source = schnorr().replace("s * G == R + c * X", "s * G == R");
    assert_ne!(source, schnorr());
    let dir = Directory::new("failed");
    dir.write("broken.mb", &source);
    let trace = dir.records("broken.mb", "trace.json");

    let entries = entries_in_schema(&trace, "broken.mb", &source);
    let (last, before) = entries.split_last().unwrap();
    assert!(before.iter().all(|entry| entry.failure.is_none()));
    let (kind, at) = last.failure.as_ref().expect("the last entry fails");
    assert_eq!(kind, "rejected");
    assert!(at.contains("s * G == R"), "{at}");
}

#[test]
fn a_source_that_cannot_run_leaves_no_file() {
    let dir = Directory::new("source");
    dir.write("cut.mb", "protocol P {\n");
    dir.write("functions.mb", "fn one() -> u64 { return 1; }\n");
    let before = dir.names();
    for (source, message) in [
        ("missing.mb", "missing.mb"),
        ("cut.mb", "cut.mb:"),
        ("functions.mb", "no protocol"),
    ] {
        dir.refuses(source, "trace.json", message);
        assert_eq!(dir.names(), before, "{source}");
    }
}

#[test]
fn an_existing_file_is_never_replaced() {
    let dir = Directory::with_schnorr("existing");
    dir.write("trace.json", "kept");
    dir.refuses("schnorr.mb", "trace.json", "trace.json already exists");
    dir.refuses("schnorr.mb", "schnorr.mb", "schnorr.mb already exists");
    assert_eq!(dir.read("trace.json"), "kept");
    assert_eq!(dir.read("schnorr.mb"), schnorr());
    assert_eq!(dir.names(), ["schnorr.mb", "trace.json"]);
}

#[cfg(unix)]
#[test]
fn a_link_is_not_followed() {
    let dir = Directory::with_schnorr("link");
    dir.write("kept.json", "kept");
    for (target, link) in [("kept.json", "link.json"), ("absent.json", "dangling.json")] {
        std::os::unix::fs::symlink(target, dir.0.join(link)).unwrap();
        dir.refuses("schnorr.mb", link, &format!("{link} already exists"));
        assert_eq!(fs::read_link(dir.0.join(link)).unwrap(), Path::new(target));
    }
    assert_eq!(dir.read("kept.json"), "kept");
    let names = ["dangling.json", "kept.json", "link.json", "schnorr.mb"];
    assert_eq!(dir.names(), names);
}

#[test]
fn a_missing_directory_is_reported_and_not_created() {
    let dir = Directory::with_schnorr("parent");
    let message = "error: failed to create absent/trace.json: ";
    dir.refuses("schnorr.mb", "absent/trace.json", message);
    assert_eq!(dir.names(), ["schnorr.mb"]);
}
