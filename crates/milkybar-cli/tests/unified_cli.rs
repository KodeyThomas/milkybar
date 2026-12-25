#[path = "unified/builds.rs"]
mod builds;
mod common;
#[path = "unified/diagnostics.rs"]
mod diagnostics;
#[path = "unified/download.rs"]
mod download;
#[path = "unified/event_declarations.rs"]
mod event_declarations;
#[path = "unified/events.rs"]
mod events;
#[path = "unified/goals.rs"]
mod goals;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "unified/laws.rs"]
mod laws;
#[path = "unified/library.rs"]
mod library;
#[path = "unified/mathematics.rs"]
mod mathematics;
#[path = "unified/project.rs"]
mod project;
#[path = "unified/records.rs"]
mod records;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;
#[path = "unified/sessions.rs"]
mod sessions;
#[path = "unified/state.rs"]
mod state;
#[path = "common/stream.rs"]
mod stream;
#[path = "unified/transcripts.rs"]
mod transcripts;
#[path = "unified/votes.rs"]
mod votes;

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use common::{repo_root, run_in, temp_path, text};
use milkybar_lang::integer::Integer;
use milkybar_lang::wide::{DEFAULT_INTEGER_BITS, MAX_INTEGER_BITS};
use milkybar_proto::manifest::sha256_hex;
use milkybar_vm::Profile;
use stream::{Diagnostic, Property, Sampling, Stream, assert_build_manifest};

const TRANSCRIPT: &str =
    "protocol Approval\n  [submit] Client -> Server send enabled: 01\n  verify Server: PASS\n";
const PASSING_TEST: &str = "ok: enabled requests pass (gas 135)\n";
const ANALYSIS: [&str; 5] = ["parse", "resolve", "type", "effects", "secrecy"];

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn example(name: &str) -> String {
    fs::read_to_string(repo_root().join("examples/unified").join(name)).unwrap()
}

impl Workspace {
    fn new(name: &str) -> Self {
        let workspace = Self(temp_path("unified", name));
        fs::create_dir_all(&workspace.0).unwrap();
        for file in ["approval.mb", "approval_imported.mb", "rules.mb"] {
            workspace.write(file, &example(file));
        }
        workspace
    }

    fn write(&self, path: &str, text: &str) {
        fs::write(self.0.join(path), text).unwrap();
    }

    fn change(&self, path: &str, from: &str, to: &str) {
        let before = fs::read_to_string(self.0.join(path)).unwrap();
        assert!(before.contains(from), "{path} has no {from:?}");
        self.write(path, &before.replace(from, to));
    }

    fn run(&self, command: &str) -> Output {
        run_in(&self.0, &command.split(' ').collect::<Vec<_>>())
    }

    fn passes(&self, command: &str) -> String {
        let out = self.run(command);
        assert_eq!(out.status.code(), Some(0), "{command}: {}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, command: &str, code: i32) -> String {
        let out = self.run(command);
        assert_eq!(out.status.code(), Some(code), "{command}: {}", text(&out));
        String::from_utf8(out.stderr).unwrap()
    }

    fn stream(&self, command: &str) -> Stream {
        let out = self.run(&format!("{command} --json"));
        let stdout = String::from_utf8(out.stdout.clone()).unwrap();
        let stream = stream::read(&stdout).unwrap_or_else(|e| panic!("{command}: {e}\n{stdout}"));
        assert_eq!(out.status.success(), stream.ok, "{command}: {}", text(&out));
        stream
    }

    fn files(&self, dir: &str) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![self.0.join(dir)];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let bytes = fs::read(&path).unwrap();
                    found.insert(path, bytes);
                }
            }
        }
        found
    }

    fn selected(&self, home: &str) -> PathBuf {
        let id = fs::read_to_string(self.0.join(home).join("current")).unwrap();
        self.0.join(home).join("builds").join(id.trim_end())
    }

    fn copy_selected(&self, home: &str, to: &str) -> PathBuf {
        let copy = self.0.join(to);
        fs::create_dir_all(&copy).unwrap();
        for entry in fs::read_dir(self.selected(home)).unwrap() {
            let path = entry.unwrap().path();
            fs::copy(&path, copy.join(path.file_name().unwrap())).unwrap();
        }
        copy
    }

    fn change_payload(&self, build: &str, file: &str, from: &str, to: &str) {
        let path = format!("{build}/{file}");
        let before = fs::read_to_string(self.0.join(&path)).unwrap();
        self.change(&path, from, to);
        let digest = |text: &str| sha256_hex(text.as_bytes());
        let recorded = digest(&before);
        let changed = digest(&before.replace(from, to));
        for path in self.files(build).into_keys() {
            let name = path.file_name().unwrap().to_str().unwrap();
            if name.ends_with(".json") && fs::read_to_string(&path).unwrap().contains(&recorded) {
                self.change_payload(build, name, &recorded, &changed);
            }
        }
    }

    fn assert_unsupported_build(&self, build: &str, reason: &str) {
        let command = format!("run {build}");
        let out = self.run(&command);
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(1), "{err}");
        assert!(out.stdout.is_empty(), "nothing ran");
        assert!(err.starts_with("error[V0004]: "), "{err}");
        assert!(err.contains(reason), "{err}");
        assert!(err.ends_with("\nverify unsupported\n"), "{err}");

        let stream = self.stream(&command);
        assert_eq!(statuses(&stream), ["unsupported", "skipped"], "{stream:?}");
        assert_eq!(stream.diagnostics.len(), 1, "{stream:?}");
        assert_eq!(stream.diagnostics[0].code, "V0004");
        assert!(stream.diagnostics[0].message.contains(reason), "{stream:?}");
    }
}

/// What a command prints about goals that it leaves unchecked.
fn notice(goals: &[&str], help: &str) -> String {
    let goals = goals.iter().map(|goal| format!("unchecked: goal {goal}\n"));
    format!("{}note: {help}\n", goals.collect::<String>())
}

fn statuses(stream: &Stream) -> Vec<&str> {
    stream.stages.iter().map(|(_, s)| s.as_str()).collect()
}

fn names(stream: &Stream) -> Vec<&str> {
    stream
        .stages
        .iter()
        .map(|(name, _)| name.as_str())
        .collect()
}

#[test]
fn c01_c02_all_four_commands_accept_both_versions_of_approval() {
    let ws = Workspace::new("approval");
    for (root, out) in [("approval.mb", "one"), ("approval_imported.mb", "two")] {
        let before = ws.files("").len();
        let checked = ws.passes(&format!("check {root} --all --profile default"));
        let expected: String = (ANALYSIS.iter().chain(&["lower", "verify"]))
            .map(|stage| format!("{stage}: passed\n"))
            .collect();
        assert_eq!(checked, expected);
        let tested = ws.passes(&format!("test {root}"));
        let summary = "summary: 1 test(s) passed, 0 failed\n";
        assert_eq!(tested, format!("{PASSING_TEST}{summary}"));
        assert_eq!(ws.passes(&format!("run {root}")), TRANSCRIPT);
        assert_eq!(ws.files("").len(), before, "only `build` writes files");

        let built = ws.passes(&format!("build {root} --out {out}"));
        let home = format!("{out}/Approval");
        let selected = ws.selected(&home);
        let shown = selected.strip_prefix(&ws.0).unwrap().display();
        assert_eq!(built, format!("built Approval: {shown}\n"));
        assert_eq!(ws.passes(&format!("run {home}")), TRANSCRIPT);
        assert_eq!(ws.passes(&format!("run {shown}")), TRANSCRIPT);
        assert_eq!(fs::read_to_string(ws.0.join(root)).unwrap(), example(root));
    }
    let library = ws.passes("test rules.mb");
    assert!(library.starts_with("ok: library self check ("), "{library}");
}

#[test]
fn every_command_emits_a_valid_stream() {
    let ws = Workspace::new("streams");
    for root in ["approval.mb", "approval_imported.mb"] {
        for (command, after) in [
            ("check ROOT", &[][..]),
            ("check ROOT --all", &["lower", "verify"]),
            ("test ROOT", &["lower", "verify", "test"]),
            ("test ROOT --interpreter", &["test"]),
            ("build ROOT --out ROOT.out", &["lower", "verify", "publish"]),
            ("run ROOT", &["lower", "verify", "execute"]),
        ] {
            let command = command.replace("ROOT", root);
            let stream = ws.stream(&command);
            assert!(stream.ok && stream.diagnostics.is_empty(), "{command}");
            assert!(command.starts_with(&stream.command));
            assert_eq!(stream.root, root);
            assert_eq!(names(&stream), [&ANALYSIS, after].concat(), "{command}");
        }
        let stream = ws.stream(&format!("run {root}.out/Approval"));
        assert_eq!(names(&stream), ["verify", "execute"]);
    }
    let out = ws.run("run approval.mb --json");
    assert_eq!(String::from_utf8(out.stderr).unwrap(), TRANSCRIPT);
}

#[test]
fn c57_c58_a_reader_rejects_truncated_and_unknown_records() {
    let ws = Workspace::new("reader");
    let valid = ws.passes("check approval.mb --json");
    assert!(stream::read(&valid).is_ok());
    let without_last = valid.trim_end().rsplit_once('\n').unwrap().0;
    assert!(stream::read(without_last).is_err());
    let extended = valid.replace("\"ok\":true", "\"ok\":true,\"note\":\"later\"");
    assert_ne!(extended, valid);
    assert!(stream::read(&extended).is_ok());
    for (from, to) in [
        ("\"passed\"", "\"finished\""),
        ("\"v\":2", "\"v\":3"),
        ("\"v\":2", "\"v\":2,\"v\":2"),
        ("\"kind\":\"stage\"", "\"kind\":\"step\""),
        ("\"errors\":0", "\"errors\":1"),
        ("\"ok\":true", "\"ok\":false"),
        ("\"stage\":\"type\"", "\"stage\":\"parse\""),
    ] {
        let changed = valid.replacen(from, to, 1);
        assert_ne!(changed, valid, "{from}");
        assert!(stream::read(&changed).is_err(), "{from} -> {to}");
    }
}

#[test]
fn c03_a_private_function_is_rejected_at_both_callers() {
    let ws = Workspace::new("private");
    ws.change("rules.mb", "pub fn", "fn");
    let stream = ws.stream("run approval_imported.mb");
    assert_eq!(
        stream.sites(),
        [("resolve", "L0445", 17, 11), ("resolve", "L0445", 10, 27)]
    );
    for d in &stream.diagnostics {
        assert_eq!(d.site.as_ref().unwrap().path, "approval_imported.mb");
        assert_eq!(d.related.len(), 1);
        assert_eq!(d.related[0].path, "rules.mb");
        assert_eq!((d.related[0].line, d.related[0].column), (1, 4));
    }
    let mut expected = vec!["passed", "failed"];
    expected.resize(8, "skipped");
    assert_eq!(statuses(&stream), expected);
    let human = ws.fails("run approval_imported.mb", 1);
    assert!(human.contains("--> approval_imported.mb:10:27"), "{human}");
}

#[test]
fn c04_c05_c06_name_and_syntax_cases_keep_their_sites() {
    let ws = Workspace::new("sites");
    ws.change("approval.mb", "        Client -> Server: enabled;\n", "");
    let stream = ws.stream("check approval.mb");
    assert_eq!(stream.sites(), [("resolve", "L0203", 11, 36)]);

    ws.write(
        "approval.mb",
        &example("approval.mb").replace("assert ok;", "assert(ok);"),
    );
    assert_eq!(ws.passes("run approval.mb"), TRANSCRIPT);

    let line = "test \"é\" { assert missing; }";
    let source = example("approval.mb") + line + "\n";
    ws.write("approval.mb", &source);
    let stream = ws.stream("check approval.mb");
    let site = stream.diagnostics[0].site.clone().unwrap();
    assert_eq!((site.column, site.end - site.start), (19, 7));
    assert_eq!(site.start - source.find(line).unwrap(), 19);

    ws.write("approval.mb", "fn broken(");
    let stream = ws.stream("check approval.mb --all");
    assert_eq!(stream.status("parse"), "failed");
    assert!(statuses(&stream)[1..].iter().all(|s| *s == "skipped"));
}

#[test]
fn c161_every_command_rejects_a_lone_carriage_return() {
    let ws = Workspace::new("carriage-return");
    let hidden = "// note\rfn g() -> bool { return x; }\n";
    let source = hidden.to_string() + &example("approval.mb");
    ws.write("approval.mb", &source);
    for command in [
        "check approval.mb",
        "test approval.mb",
        "build approval.mb --out built",
        "run approval.mb",
    ] {
        let stream = ws.stream(command);
        assert_eq!(stream.sites(), [("parse", "L0002", 1, 8)], "{command}");
        let site = stream.diagnostics[0].site.clone().unwrap();
        assert_eq!((site.start, site.end), (7, 8), "{command}");
    }
    ws.write("approval.mb", &example("approval.mb").replace('\n', "\r\n"));
    assert_eq!(ws.passes("run approval.mb"), TRANSCRIPT);
}

fn write_with_accent(ws: &Workspace, file: &str, accent: &[u8]) {
    let source = example(file);
    let source = [source.as_bytes(), b"// caf", accent, b"\n"].concat();
    fs::write(ws.0.join(file), source).unwrap();
}

fn says_not_utf8(message: &str, file: &str) -> bool {
    message.starts_with(&format!("failed to read {file}: ")) && message.contains("UTF-8")
}

#[test]
fn l1_every_command_says_why_it_cannot_read_an_import() {
    let ws = Workspace::new("import-not-utf8");
    write_with_accent(&ws, "rules.mb", "é".as_bytes());
    assert_eq!(ws.passes("run approval_imported.mb"), TRANSCRIPT);

    write_with_accent(&ws, "rules.mb", b"\xe9");
    for command in [
        "check approval_imported.mb",
        "test approval_imported.mb",
        "build approval_imported.mb --out built",
        "run approval_imported.mb",
    ] {
        let stream = ws.stream(command);
        assert_eq!(stream.sites(), [("resolve", "L0463", 1, 1)], "{command}");
        let error = &stream.diagnostics[0];
        assert_eq!(error.site.as_ref().unwrap().path, "approval_imported.mb");
        assert!(says_not_utf8(&error.message, "rules.mb"), "{error:?}");
        let mut expected = vec!["passed", "failed"];
        expected.resize(stream.stages.len(), "skipped");
        assert_eq!(statuses(&stream), expected, "{command}");
    }
    assert!(!ws.0.join("built").exists());

    fs::remove_file(ws.0.join("rules.mb")).unwrap();
    let stream = ws.stream("check approval_imported.mb");
    assert_eq!(stream.sites(), [("resolve", "L0440", 1, 1)]);
}

#[test]
fn l1_every_command_rejects_a_root_that_is_not_utf8() {
    let ws = Workspace::new("not-utf8");
    write_with_accent(&ws, "approval.mb", "é".as_bytes());
    assert_eq!(ws.passes("run approval.mb"), TRANSCRIPT);

    write_with_accent(&ws, "approval.mb", b"\xe9");
    let explains = |message: &str| says_not_utf8(message, "approval.mb");
    for command in [
        "check approval.mb",
        "test approval.mb",
        "build approval.mb --out built",
        "run approval.mb",
    ] {
        let stream = ws.stream(command);
        let [error] = &stream.diagnostics[..] else {
            panic!("{command}: {stream:?}")
        };
        assert_eq!((&error.stage[..], &error.code[..]), ("parse", "L0463"));
        assert!(error.site.is_none(), "{command}: {error:?}");
        assert!(explains(&error.message), "{command}: {error:?}");
        let mut expected = vec!["failed"];
        expected.resize(stream.stages.len(), "skipped");
        assert_eq!(statuses(&stream), expected, "{command}");
    }
    let errors = ws.fails("scan approval.mb", 1);
    let shown = errors.lines().next().unwrap();
    let message = shown.strip_prefix("error[L0463]: ").expect(&errors);
    assert!(explains(message), "{errors}");
    assert!(!ws.0.join("built").exists());
}

#[test]
fn c07_a_skipped_call_does_not_reject() {
    let ws = Workspace::new("skip");
    ws.write(
        "skip.mb",
        "fn helper() -> bool { assert false; return true; }
test \"skips\" { assert true || helper(); }
test \"reaches\" { assert false || helper(); }
test \"last\" { assert true; }
",
    );
    for engine in ["", " --interpreter"] {
        let command = format!("test skip.mb{engine}");
        let stream = ws.stream(&command);
        assert_eq!(stream.sites(), [("test", "V0002", 1, 23)]);
        let out = ws.run(&command);
        let lines = String::from_utf8(out.stdout).unwrap();
        let heads: Vec<_> = (lines.lines())
            .map(|l| l.split(" (").next().unwrap())
            .collect();
        assert_eq!(
            heads,
            [
                "ok: skips",
                "FAIL reaches",
                "ok: last",
                "summary: 2 test(s) passed, 1 failed"
            ]
        );
    }
}

#[test]
fn c08_a_false_rule_fails_the_test_and_the_verification_separately() {
    let ws = Workspace::new("false");
    ws.change("approval.mb", "return enabled;", "return false;");
    ws.change("rules.mb", "return enabled;", "return false;");
    for (root, test, verify) in [
        ("approval.mb", (19, 5), (15, 21)),
        ("approval_imported.mb", (17, 5), (13, 21)),
    ] {
        assert!(ws.stream(&format!("check {root} --all")).ok);
        for engine in ["", " --interpreter"] {
            let stream = ws.stream(&format!("test {root}{engine}"));
            assert_eq!(stream.sites(), [("test", "V0002", test.0, test.1)]);
            assert_eq!(stream.status("test"), "failed");
        }
        let stream = ws.stream(&format!("run {root}"));
        assert_eq!(stream.sites(), [("execute", "V0002", verify.0, verify.1)]);
        assert_eq!(stream.status("verify"), "passed");
        assert_eq!(stream.status("execute"), "failed");
        let out = ws.run(&format!("run {root}"));
        let shown = String::from_utf8(out.stdout).unwrap();
        assert_eq!(shown, TRANSCRIPT.replace("PASS", "FAIL"));

        ws.passes(&format!("build {root} --out {root}.out"));
        let stream = ws.stream(&format!("run {root}.out/Approval"));
        assert_eq!(stream.status("execute"), "failed");
        let [d] = &stream.diagnostics[..] else {
            panic!("{stream:?}")
        };
        assert_eq!(
            d.message,
            "`Server_verify` rejected: the assertion is false"
        );
        assert_eq!(stream.sites(), [("execute", "V0002", verify.0, verify.1)]);
    }
}

#[test]
fn an_unsupported_type_is_reported_with_the_errors_it_causes() {
    let ws = Workspace::new("unsupported");
    ws.change("approval.mb", "enabled: bool", "enabled: [(); 1]");
    let stream = ws.stream("check approval.mb");
    let codes: Vec<_> = stream.sites().iter().map(|s| (s.0, s.1, s.2)).collect();
    assert_eq!(codes[0], ("type", "L0460", 1));
    for caller in [12, 19] {
        assert!(codes.contains(&("type", "L0204", caller)), "{codes:?}");
    }
    assert_eq!(statuses(&stream)[..3], ["passed", "passed", "failed"]);

    ws.write("loop.mb", "test \"t\" { while true { assert true; } }\n");
    let stream = ws.stream("test loop.mb");
    assert_eq!(stream.status("parse"), "unsupported");
    assert_eq!(stream.status("test"), "skipped");
}

#[test]
fn a_blocked_role_does_not_verify() {
    let ws = Workspace::new("blocked");
    ws.write(
        "blocked.mb",
        "protocol P { role A {} role B {} step s {
  A { let x = false; }
  A -> B: x;
  A { assert x; }
} verify B { assert !x; } }
",
    );
    let out = ws.run("run blocked.mb");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "protocol P\n  [s] A -> B send x: NOT SENT\n  verify B: NOT RUN\n"
    );
    let stream = ws.stream("run blocked.mb");
    assert_eq!(
        stream.sites(),
        [("execute", "V0002", 4, 7), ("execute", "V0003", 3, 11)]
    );
}

const AGREE: &str = "protocol Agree {
    role Alice { secret k = 7u64; public p = 3u8; }
    role Bob { secret k = 7u64; knows Alice.p; }
    role Carol {}
    step derive {
        Alice { let left = k ^ 1u64; }
        Bob { let right = 1u64 ^ k; assert p == 3u8; }
        Carol { let ok = true; }
    }
    verify { assert Alice.left == Bob.right; }
    verify Alice {}
    verify Carol { assert ok; }
    verify {
        assert Bob.p == 3u8;
    }
}
";

#[test]
fn c111_a_global_check_passes_fails_or_does_not_run() {
    let ws = Workspace::new("global");
    let roles = "  verify Alice: PASS\n  verify Carol: PASS\n";
    let not_run = "  verify line 10: NOT RUN\n  verify line 14: NOT RUN\n";
    let cases = [
        ("", "", format!("{roles}  verify: PASS\n"), None),
        (
            "left == Bob",
            "left != Bob",
            format!("{roles}  verify: FAIL\n"),
            Some(("verify_global", 10, 14)),
        ),
        (
            "assert Bob.p == 3u8",
            "assert Bob.p == 4u8",
            format!("{roles}  verify: FAIL\n"),
            Some(("verify_global", 14, 9)),
        ),
        (
            "assert p == 3u8",
            "assert p == 4u8",
            format!("{roles}{not_run}"),
            Some(("Bob_step_derive_0", 7, 37)),
        ),
        (
            "verify Alice {}",
            "verify Alice { assert p == 4u8; }",
            format!("  verify Alice: FAIL\n  verify Carol: PASS\n{not_run}"),
            Some(("Alice_verify", 11, 20)),
        ),
        (
            "assert ok;",
            "assert !ok;",
            "  verify Alice: PASS\n  verify Carol: FAIL\n  verify: PASS\n".into(),
            Some(("Carol_verify", 12, 20)),
        ),
    ];
    for (from, to, expected, site) in cases {
        ws.write("agree.mb", &AGREE.replace(from, to));
        let status = i32::from(site.is_some());
        let stream = ws.stream("run agree.mb");
        let sites = site.map(|(_, line, column)| ("execute", "V0002", line, column));
        assert_eq!(stream.sites(), Vec::from_iter(sites), "{to}");

        let _ = fs::remove_dir_all(ws.0.join("o"));
        ws.passes("build agree.mb --out o");
        for root in ["agree.mb", "o/Agree"] {
            let out = ws.run(&format!("run {root}"));
            assert_eq!(out.status.code(), Some(status), "{to}: {}", text(&out));
            let transcript = String::from_utf8(out.stdout).unwrap();
            assert_eq!(transcript, format!("protocol Agree\n{expected}"), "{to}");
            let errors = String::from_utf8(out.stderr).unwrap();
            let symbols = errors.matches("rejected").count();
            assert_eq!(symbols, status as usize, "{to}: {errors}");
            if let Some((symbol, ..)) = site {
                assert!(errors.contains(&format!("`{symbol}` rejected")), "{errors}");
            }
        }
    }
}

const DIFFIE_HELLMAN: &str = "protocol DiffieHellman {
    group G = Ristretto255;

    role Alice { secret a = random(Scalar); }
    role Bob { secret b = random(Scalar); }

    step exchange {
        Alice { let A = a * G; }
        Bob { let B = b * G; }
        Alice -> Bob: A;
        Bob -> Alice: B;
    }

    step derive {
        Alice { let left = a * B; }
        Bob { let right = b * A; }
    }

    verify { assert Alice.left == Bob.right; }
}
";

#[test]
fn c111_diffie_hellman_passes_fails_and_does_not_run() {
    let ws = Workspace::new("diffie-hellman");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    ws.write("dh.mb", DIFFIE_HELLMAN);
    let checked = ws.passes("check dh.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    // The legacy `run` printed these points for the same seed.
    let messages = "protocol DiffieHellman
  [exchange] Alice -> Bob send A: 16713fa62d576a4781474e43cc6fa99236a05224c250c64f3c4e1e5f85937f35
  [exchange] Bob -> Alice send B: f01d3bf8b7c672b13d3c3a209fb4b1e26114339d81fd8e8ccb5020fbd91ac16f
";

    let right = "let right = b * A;";
    let bob = "role Bob {";
    for (changes, expected, site) in [
        (vec![], "  verify: PASS\n", None),
        (
            vec![("left == Bob", "left != Bob")],
            "  verify: FAIL\n",
            Some(("verify_global", 19, 14)),
        ),
        (
            vec![(right, "let right = b * A; assert right == A;")],
            "  verify line 19: NOT RUN\n",
            Some(("Bob_step_derive_0", 16, 34)),
        ),
        (
            vec![
                (bob, "role Carol { let C = 2 * G; } role Bob {"),
                (
                    "    verify {",
                    "    verify Carol { assert C == G; }\n    verify {",
                ),
            ],
            "  verify Carol: FAIL\n  verify: PASS\n",
            Some(("Carol_verify", 19, 20)),
        ),
    ] {
        let mut source = DIFFIE_HELLMAN.to_string();
        for (from, to) in &changes {
            assert!(source.contains(from), "{from}");
            source = source.replace(from, to);
        }
        ws.write("dh.mb", &source);
        let _ = fs::remove_dir_all(ws.0.join("o"));
        ws.passes("build dh.mb --out o");
        for root in ["dh.mb", "o/DiffieHellman"] {
            let out = ws.run(&format!("run {root} {seed}"));
            let status = i32::from(site.is_some());
            assert_eq!(out.status.code(), Some(status), "{root}: {}", text(&out));
            let transcript = String::from_utf8(out.stdout).unwrap();
            assert_eq!(transcript, format!("{messages}{expected}"), "{root}");
            let errors = String::from_utf8(out.stderr).unwrap();
            assert_eq!(errors.matches("rejected").count(), status as usize);
            if let Some((symbol, line, column)) = site {
                assert!(errors.contains(&format!("`{symbol}` rejected")), "{errors}");
                let at = format!("--> dh.mb:{line}:{column}\n");
                assert!(errors.contains(&at), "{root}: {errors}");
            }
        }
    }
}

#[test]
fn byte_strings_pass_through_all_four_commands() {
    let ws = Workspace::new("bytes");
    let source = r#"const MAGIC: Bytes<4> = b"MB01";
fn header(n: Bytes<2>) -> Bytes<6> { return MAGIC ++ n; }
protocol Frames {
  role A { public id = random(Bytes<32>); let n = b"\x02\x03"; }
  role B { knows A.id; }
  step s { A { let hdr = header(n); } A -> B: hdr; B { let back = hdr[4..6]; } B -> A: back; }
  verify A { assert back == n; }
  verify B { assert hdr[0..4] == MAGIC; }
  verify { assert A.id == B.id; }
}
test "header" { assert header(b"ab")[2..6] == b"01ab"; }
"#;
    let transcript = "protocol Frames
  [s] A -> B send hdr: 4d4230310203
  [s] B -> A send back: 0203
  verify A: PASS
  verify B: PASS
  verify: PASS
";
    ws.write("frames.mb", source);
    let checked = ws.passes("check frames.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    let tested = ws.passes("test frames.mb");
    assert!(tested.ends_with("1 test(s) passed, 0 failed\n"), "{tested}");
    ws.passes("build frames.mb --out o");
    for root in ["frames.mb", "o/Frames"] {
        let out = ws.run(&format!("run {root}"));
        assert_eq!(String::from_utf8(out.stdout).unwrap(), transcript, "{root}");
    }

    ws.copy_selected("o/Frames", "copy");
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/Frames.manifest.json")).unwrap();
    for (from, to, status) in [
        ("\"bytes6\"", "\"bytes06\"", "unsupported"),
        ("\"bytes6\"", "\"bytes5\"", "unsupported"),
        ("\"bytes6\", \"len\": 6", "\"bytes6\", \"len\": 5", "failed"),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}");
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write("copy/Frames.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

const COMMIT: &str = r#"fn commit(x: Bytes<32>, b: Bytes<32>) -> Bytes<32> { return hash("commit", x, b); }
protocol Commit {
  group G = Secp256k1 encoding sec1_compressed hash sha256;
  hash H = sha256;
  role A { secret x = random(Bytes<32>); nonce b = random(Bytes<32>); let P = 2 * G; }
  role B {}
  step s { A { let c = commit(x, b); } A -> B: c; A -> B: P; reveal A -> B: x; reveal A -> B: b; }
  step t { B { let k = hash_scalar("k", P - G, c); } B -> A: k; }
  verify B { assert c == H.hash("commit", x, b); }
  verify { assert A.k == hash_scalar("k", G, B.c); }
}
"#;

#[test]
fn hashes_pass_through_all_four_commands_and_never_take_the_identity() {
    let ws = Workspace::new("hash");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    ws.write("commit.mb", COMMIT);
    let checked = ws.passes("check commit.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    ws.passes("build commit.mb --out o");
    let honest = ws.passes(&format!("run commit.mb {seed}"));
    assert!(honest.ends_with("  verify B: PASS\n  verify: PASS\n"));
    assert_eq!(ws.passes(&format!("run o/Commit {seed}")), honest);

    ws.write("commit.mb", &COMMIT.replace("P - G", "P - 2 * G"));
    ws.passes("build commit.mb --out p");
    let reason = "a hash input is the identity point, which `sec1_compressed` cannot encode";
    let rejected = format!("`B_step_t_0` rejected: {reason}");
    for root in ["commit.mb", "p/Commit"] {
        let out = ws.run(&format!("run {root} {seed}"));
        assert_eq!(out.status.code(), Some(1), "{root}: {}", text(&out));
        let errors = String::from_utf8(out.stderr).unwrap();
        for text in ["M0903", &rejected, "--> commit.mb:8:41\n"] {
            assert!(errors.contains(text), "{root}: {text}: {errors}");
        }
    }
}

const SEALED: &str = "protocol Sealed {
  sig S = ed25519;
  kem Q = dhkem_x25519_hkdf_sha256;
  role A { secret sk = random(S.Sk); public vk = S.pk(sk); secret d = random(Q.Sk); }
  role B { knows A.vk; secret r = random(Q.Coins); }
  step s { A { let e = Q.pk(d); let t = S.sign(sk, \"key\", e); } A -> B: e; A -> B: t; }
  step k { B { let c = Q.encaps(e, r); let k = Q.key(e, r); } B -> A: c; A { let k = Q.decaps(d, c); } }
  verify B { assert S.verify(vk, \"key\", e, t); }
}
";

#[test]
fn signatures_and_encapsulation_pass_through_all_four_commands() {
    let ws = Workspace::new("sealed");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    ws.write("sealed.mb", SEALED);
    let checked = ws.passes("check sealed.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    ws.passes("build sealed.mb --out o");
    let honest = ws.passes(&format!("run sealed.mb {seed}"));
    assert!(honest.ends_with("  verify B: PASS\n"), "{honest}");
    assert_eq!(ws.passes(&format!("run o/Sealed {seed}")), honest);
    let audit = ws.passes("audit sealed.mb");
    let released = "releases its result";
    assert_eq!(audit.matches(released).count(), 4, "{audit}");
    ws.passes("fmt sealed.mb");
    ws.passes("fmt sealed.mb --check");
    assert_eq!(ws.passes(&format!("run sealed.mb {seed}")), honest);
}

const SCANNED: &str = "protocol Sealed {
  sig S = ed25519;
  kem Q = dhkem_x25519_hkdf_sha256;
  role A { secret sk = random(S.Sk); public vk = S.pk(sk); secret d = random(Q.Sk); }
  role B { knows A.vk; }
  step s { A { let e = Q.pk(d); let t = S.sign(sk, \"key\", e); } A -> B: e; A -> B: t; }
  step k {
    B { assert S.verify(vk, \"key\", e, t); secret r = random(Q.Coins); let c = Q.encaps(e, r); let k = Q.key(e, r); }
    B -> A: c;
    A { let k = Q.decaps(d, c); }
  }
  threat { sessions A = 1, B = 1; network active; }
  goal secrecy B.k;
  goal secrecy A.k;
}
";

#[test]
fn c143_no_goal_that_depends_on_an_unavailable_scheme_is_decided_too_well() {
    let ws = Workspace::new("scan-unavailable");
    let ecdsa = SCANNED.replace("ed25519;", "ecdsa_secp256k1;");
    let ml_kem = SCANNED.replace("dhkem_x25519_hkdf_sha256", "ml_kem_768");
    for (source, code, expected) in [
        (SCANNED, 2, ["HOLDS", "VIOLATED"]),
        (&ecdsa, 3, ["UNKNOWN", "UNKNOWN"]),
        (&ml_kem, 3, ["HOLDS", "UNKNOWN"]),
    ] {
        ws.write("p.mb", source);
        let out = ws.run("scan p.mb --json");
        assert_eq!(out.status.code(), Some(code), "{source}: {}", text(&out));
        let goals = String::from_utf8(out.stdout).unwrap();
        let verdicts: Vec<_> = (goals.lines())
            .map(|goal| {
                let (_, rest) = goal.split_once("\"verdict\":\"").expect("a verdict");
                rest.split_once('"').expect("a string").0
            })
            .collect();
        assert_eq!(verdicts, expected, "{source}");
    }
}

const DECLARED_ONLY: &str = "protocol Declared {
  sig S = ed25519;
  role A { secret kept = random(Bytes<32>); secret shown = random(Bytes<32>); }
  role B {}
  step s { reveal A -> B: shown; }
  threat { sessions A = 1, B = 1; network active; }
  goal secrecy A.kept;
  goal secrecy A.shown;
}
";

#[test]
fn c143_an_unused_ecdsa_declaration_leaves_every_goal_of_a_scan_unknown() {
    let ws = Workspace::new("scan-declared-only");
    let scheme = "ecdsa_secp256k1";
    let ecdsa = DECLARED_ONLY.replace("ed25519", scheme);
    for (source, code, expected) in [
        (DECLARED_ONLY, 2, ["HOLDS", "VIOLATED"]),
        (&ecdsa, 3, ["UNKNOWN", "UNKNOWN"]),
    ] {
        ws.write("p.mb", source);
        let checked = ws.stream("check p.mb");
        assert!(checked.ok, "{source}: {checked:?}");
        let out = ws.run("scan p.mb --json");
        assert_eq!(out.status.code(), Some(code), "{source}: {}", text(&out));
        let goals: Vec<_> = (String::from_utf8(out.stdout).unwrap().lines())
            .map(|goal| json::Json::parse(goal).unwrap())
            .collect();
        let field = |name| -> Vec<_> {
            (goals.iter())
                .map(|goal| goal.get(name).unwrap().str().unwrap())
                .collect()
        };
        assert_eq!(field("goal"), ["secrecy A.kept", "secrecy A.shown"]);
        assert_eq!(field("verdict"), expected, "{source}");
        for reason in field("reason") {
            let blamed = reason.contains(&format!("`S` ({scheme})"));
            assert_eq!(blamed, source == ecdsa, "{source}: {reason}");
        }
    }
}

#[test]
fn c143_a_scheme_without_an_implementation_passes_only_check() {
    let ws = Workspace::new("unavailable");
    let without_kem = SEALED.lines().filter(|line| !line.contains("Q."));
    let declared_only: String = without_kem.map(|line| format!("{line}\n")).collect();
    let declared_only = declared_only
        .replace("sig S = ed25519", "sig T = ecdsa_secp256k1")
        .replace(
            "  verify B",
            "  role A { let on = true; } role B {} step s { A -> B: on; }\n  verify B",
        )
        .replace("S.verify(vk, \"key\", e, t)", "on");
    for (source, scheme, line) in [
        (
            SEALED.replace("dhkem_x25519_hkdf_sha256", "ml_kem_768"),
            "ml_kem_768",
            3,
        ),
        (
            SEALED.replace("ed25519;", "ecdsa_secp256k1;"),
            "ecdsa_secp256k1",
            2,
        ),
        (declared_only, "ecdsa_secp256k1", 2),
    ] {
        ws.write("p.mb", &source);
        let checked = ws.stream("check p.mb");
        assert!(checked.ok, "{source}: {checked:?}");
        for command in ["check p.mb --all", "run p.mb", "build p.mb --out o"] {
            let stream = ws.stream(command);
            assert!(!stream.ok, "{command}");
            let own: Vec<_> = (stream.sites().into_iter())
                .filter(|(stage, ..)| *stage == "lower")
                .collect();
            assert_eq!(own, [("lower", "M1001", line, 11)], "{command}: {scheme}");
            let after = statuses(&stream).into_iter().skip_while(|s| *s == "passed");
            let mut after = after.collect::<Vec<_>>().into_iter();
            assert_eq!(after.next(), Some("unsupported"), "{command}: {stream:?}");
            assert!(
                after.all(|status| status == "skipped"),
                "{command}: {stream:?}"
            );
        }
        assert!(!ws.0.join("o").exists(), "{scheme} was published");
    }
}

const SHARED_KEYS: &str = r#"protocol Keys {
  mac M = hmac_sha256;
  aead E = chacha20_poly1305;
  psk k: E.Key shared A, B;
  psk j: M.Key shared A, B;
  role A { secret m = random(Bytes<32>); nonce n = random(E.Nonce); }
  role B {}
  step s { A { let c = E.enc(k, n, "ad", m); } A -> B: n; A -> B: c; }
  step t { B { let got: Bytes<32> = E.dec(k, n, "ad", c); let t = M.mac(j, got); } B -> A: t; }
  verify A { assert t == M.mac(j, m); }
}
"#;

#[test]
fn c136_c140_a_shared_key_seals_a_message_and_a_failed_decryption_ends_the_run() {
    let ws = Workspace::new("shared-keys");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    ws.write("keys.mb", SHARED_KEYS);
    let checked = ws.passes("check keys.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    ws.passes("build keys.mb --out o");
    let honest = ws.passes(&format!("run keys.mb {seed}"));
    assert!(honest.ends_with("  verify A: PASS\n"));
    assert!(!honest.contains(" k:") && !honest.contains(" j:"));
    assert_eq!(ws.passes(&format!("run o/Keys {seed}")), honest);

    for root in ["keys.mb", "o/Keys"] {
        let out = ws.run(&format!("run {root} --tamper c {seed}"));
        assert_eq!(out.status.code(), Some(1), "{root}: {}", text(&out));
        let rejected = "`B_step_t_0` rejected: `dec` failed";
        assert!(text(&out).contains(rejected), "{root}: {}", text(&out));
    }

    let other = SHARED_KEYS.replace("E.dec(k, n, \"ad\", c)", "E.dec(k, n, \"da\", c)");
    ws.write("keys.mb", &other);
    ws.passes("build keys.mb --out p");
    for root in ["keys.mb", "p/Keys"] {
        let out = ws.run(&format!("run {root} {seed}"));
        assert_eq!(out.status.code(), Some(1), "{root}: {}", text(&out));
        let unsent = "send t: NOT SENT\n  verify A: NOT RUN\n";
        assert!(text(&out).contains(unsent), "{root}: {}", text(&out));
        let errors = String::from_utf8(out.stderr).unwrap();
        for text in ["`B_step_t_0` rejected: `dec` failed", "--> keys.mb:9:37\n"] {
            assert!(errors.contains(text), "{root}: {text}: {errors}");
        }
    }
}

#[test]
fn a_sampled_input_of_fixed_width_is_shown_as_a_literal() {
    let ws = Workspace::new("sampled-bytes");
    ws.write(
        "p.mb",
        "property swap(x: Bytes<1>, y: Bytes<2>) { let j = x ++ y; assert j[1..3] == y; }
property never(x: Bytes<2>) { assert x[0..1] ++ x == b\"abc\"; }
",
    );
    let seed = format!("--samples 4 --seed 0x{}", "00".repeat(32));
    let outputs = ["", " --interpreter"].map(|engine| {
        let out = ws.run(&format!("test p.mb {seed}{engine}"));
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    });
    for output in outputs {
        assert!(output.contains("ok: swap (4 sample(s) passed)"), "{output}");
        assert!(output.contains("FAIL never (for x = b\",4\","), "{output}");
    }
}

#[test]
fn a_build_reads_a_group_value_only_with_its_own_encoding() {
    let ws = Workspace::new("group-encoding");
    let source = "struct Pair<T> { a: T, b: T }
protocol P { group G = Ristretto255; role A {} role B {}
 step s { A { let x: Scalar = 5; let X = 3 * G; let p = Pair { a: x, b: 7 }; }
  A -> B: x; A -> B: X; A -> B: p; B { let sum = p.a + p.b; } }
 verify B { assert X == 3 * G && sum == x + 7; }
}
";
    ws.write("main.mb", source);
    ws.passes("build main.mb --out o");
    let honest = ws.passes("run main.mb");
    ws.copy_selected("o/P", "copy");
    assert_eq!(ws.passes("run copy"), honest);
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/P.manifest.json")).unwrap();
    let scalar = "\"type\": \"Scalar\", \"encoding\": \"scalar-le32\"";
    for (from, to, status) in [
        ("\"scalar-le32\"", "\"point-ristretto255\"", "unsupported"),
        ("\"scalar-le32\"", "\"scalar-be32\"", "unsupported"),
        ("\"point-ristretto255\"", "\"scalar-le32\"", "unsupported"),
        (
            scalar,
            "\"type\": \"Scalar\", \"encoding\": \"bool-u8\"",
            "unsupported",
        ),
        ("{a: scalar-le32,", "{a: scalar,", "unsupported"),
        ("{a: scalar-le32,", "{a: u8,", "failed"),
        (
            "\"point-ristretto255\", \"len\": 32",
            "\"point-ristretto255\", \"len\": 128",
            "failed",
        ),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}");
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write("copy/P.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

#[test]
fn a_role_and_a_test_call_the_same_functions_over_a_group() {
    let ws = Workspace::new("group-functions");
    let library = "import \"std/groups/ristretto255.mb\" as g;
pub fn respond(k: g::Scalar, c: g::Scalar, x: g::Scalar) -> g::Scalar {
    let cx = c * x;
    return k + cx;
}
";
    let roles = |pk: &str, respond: &str, accepts: &str| {
        format!(
            "protocol Schnorr {{
    group G = Ristretto255;
    role Prover {{ secret x = random(Scalar); public X = {}; }}
    role Verifier {{ knows Prover.X; }}
    step commit {{
        Prover {{ nonce k = random(Scalar); let R = {}; }}
        Prover -> Verifier: R;
        Verifier {{ let c = random(Scalar); }}
        Verifier -> Prover: c;
    }}
    step respond {{ Prover {{ let s = {respond}; }} Prover -> Verifier: s; }}
    verify Verifier {{ assert {accepts}; }}
}}
",
            pk.replace('S', "x"),
            pk.replace('S', "k")
        )
    };
    let functions = "import \"helpers.mb\" as h;
fn pk(s: Scalar) -> Point { return s * G; }
fn accepts(s: Scalar, R: Point, c: Scalar, X: Point) -> bool { return pk(s) == R + c * X; }
test \"a response verifies\" { assert accepts(h::respond(5, 7, 3), pk(5), 7, pk(3)); }
";
    let root = roles("pk(S)", "h::respond(k, c, x)", "accepts(s, R, c, X)");
    ws.write("helpers.mb", library);
    ws.write("main.mb", &format!("{functions}{root}"));
    ws.write(
        "inlined.mb",
        &roles("S * G", "k + c * x", "s * G == R + c * X"),
    );

    let checked = ws.passes("check main.mb --all");
    assert!(
        checked.ends_with("lower: passed\nverify: passed\n"),
        "{checked}"
    );
    ws.passes("test main.mb");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    let transcript = ws.passes(&format!("run main.mb {seed}"));
    assert_eq!(transcript, ws.passes(&format!("run inlined.mb {seed}")));
    ws.passes("build main.mb --out o");
    assert_eq!(transcript, ws.passes(&format!("run o/Schnorr {seed}")));

    ws.write("helpers.mb", &library.replace("k + cx", "k - cx"));
    ws.fails("test main.mb", 1);
    ws.fails(&format!("run main.mb {seed}"), 1);
    ws.write("helpers.mb", &library.replace("k + cx", "cx"));
    let leaked = ws.fails("check main.mb", 1);
    assert!(leaked.contains("error[M0501]"), "{leaked}");

    ws.write("helpers.mb", library);
    let refused = ws.fails("check helpers.mb --all", 1);
    assert!(
        refused.contains("unsupported parameter type `Scalar`"),
        "{refused}"
    );
}

#[test]
fn an_operator_answers_for_its_implementation() {
    let ws = Workspace::new("operator");
    let source = "import \"std/algebra.mb\" as algebra;
opaque struct Small { v: u8 }
impl algebra::Additive for Small {
    fn zero() -> Self { return Small { v: 0 }; }
    fn add(a: Self, b: Self) -> Self {
        assert a.v < 200;
        return Small { v: a.v + b.v };
    }
}
fn sum(a: u8, b: u8) -> u8 {
    let c = Small { v: a } + Small { v: b };
    return c.v;
}
test \"sum\" { assert sum(START, 100) == 101; }
property total() { assert sum(START, 100) == 101; }
protocol Add {
    role Alice { let a: u8 = START; let b: u8 = 100; }
    role Bob {}
    step s { Alice { let c = Small { v: a } + Small { v: b }; let d = c.v; } Alice -> Bob: d; }
}
";
    for (start, code, inside) in [("156", "V0001", (7, 27)), ("200", "V0002", (6, 9))] {
        ws.write("p.mb", &source.replace("START", start));
        let related = |stream: &Stream| {
            let first = |d: &Diagnostic| (d.related[0].line, d.related[0].column);
            stream.diagnostics.iter().map(first).collect::<Vec<_>>()
        };
        for engine in ["", " --interpreter"] {
            let stream = ws.stream(&format!("test p.mb{engine}"));
            let sites = [("test", code, 11, 13), ("property", code, 11, 13)];
            assert_eq!(stream.sites(), sites, "{stream:?}");
            assert_eq!(related(&stream), [inside; 2], "{stream:?}");
        }
        let stream = ws.stream("run p.mb");
        assert_eq!(stream.sites()[0], ("execute", code, 19, 30), "{stream:?}");
        let first = &stream.diagnostics[0].related[0];
        assert_eq!((first.line, first.column), inside, "{stream:?}");
    }
}

#[test]
fn a_secp256k1_session_has_the_recorded_bytes_and_never_sends_the_identity() {
    let ws = Workspace::new("secp256k1");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    let curve = "Secp256k1 encoding sec1_compressed hash sha256";
    let source = DIFFIE_HELLMAN.replace("Ristretto255", curve);
    ws.write("dh.mb", &source);
    let checked = ws.passes("check dh.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    // The legacy `run` printed these points for the same seed.
    let messages = "protocol DiffieHellman
  [exchange] Alice -> Bob send A: 0224b275d3ece10cfcedb5fd0533d13f85759c01fa259eee0d2037ce79f415de61
  [exchange] Bob -> Alice send B: 027aa397c520093bdc362fe467fb026285d2380b4d6a92967215c2a307cb661fea
";
    ws.passes("build dh.mb --out o");
    for root in ["dh.mb", "o/DiffieHellman"] {
        let transcript = ws.passes(&format!("run {root} {seed}"));
        assert_eq!(transcript, format!("{messages}  verify: PASS\n"), "{root}");
    }

    let identity = source.replace("let A = a * G;", "let A = G - G;");
    ws.write("dh.mb", &identity);
    ws.passes("build dh.mb --out p");
    let messages = "protocol DiffieHellman
  [exchange] Alice -> Bob send A: NOT SENT
  [exchange] Bob -> Alice send B: NOT SENT
";
    let reason = "`A` is the identity point, which `sec1_compressed` cannot encode";
    let rejected = format!("`Alice_step_exchange_0` rejected: {reason}");
    for root in ["dh.mb", "p/DiffieHellman"] {
        let out = ws.run(&format!("run {root} {seed}"));
        assert_eq!(out.status.code(), Some(1), "{root}: {}", text(&out));
        let transcript = String::from_utf8(out.stdout).unwrap();
        let expected = format!("{messages}  verify line 19: NOT RUN\n");
        assert_eq!(transcript, expected, "{root}");
        let errors = String::from_utf8(out.stderr).unwrap();
        for text in ["M0903", &rejected, "--> dh.mb:10:23\n"] {
            assert!(errors.contains(text), "{root}: {text}: {errors}");
        }
    }

    ws.copy_selected("p/DiffieHellman", "copy");
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/DiffieHellman.manifest.json")).unwrap();
    for (from, to, status) in [
        (
            "\"group\": \"Secp256k1\"",
            "\"group\": \"P256\"",
            "unsupported",
        ),
        (
            "\"group\": \"Secp256k1\"",
            "\"group\": \"Ristretto255\"",
            "unsupported",
        ),
        (
            "\"group\": \"Secp256k1\"",
            "\"group\": \"none\"",
            "unsupported",
        ),
        (
            "\"point-sec1-compressed\"",
            "\"point-ristretto255\"",
            "unsupported",
        ),
        (
            "\"point-sec1-compressed\", \"len\": 33",
            "\"point-sec1-compressed\", \"len\": 32",
            "failed",
        ),
        (
            "\"kind\": \"encode\", \"line\": 10, \"message\": 0",
            "\"kind\": \"encode\", \"line\": 10, \"message\": 1",
            "failed",
        ),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}");
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write("copy/DiffieHellman.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

#[test]
fn the_inverse_of_a_received_zero_traps_at_the_call() {
    let ws = Workspace::new("inverse");
    let source = "protocol Inverse {
    group G = Ristretto255;
    role Alice { public z: Scalar = 0; }
    role Bob {}
    step s {
        Alice -> Bob: z;
        Bob { let one = z + 1; let y = one * inv(z); }
    }
}
";
    for (value, status) in [("5", 0), ("0", 1)] {
        ws.write(
            "inverse.mb",
            &source.replace("= 0;", &format!("= {value};")),
        );
        let _ = fs::remove_dir_all(ws.0.join("o"));
        ws.passes("build inverse.mb --out o");
        for root in ["inverse.mb", "o/Inverse"] {
            let out = ws.run(&format!("run {root}"));
            assert_eq!(out.status.code(), Some(status), "{}", text(&out));
            let errors = String::from_utf8(out.stderr).unwrap();
            let trap = "`Bob_step_s_0` trapped: DivisionByZero\n  --> inverse.mb:7:46\n";
            assert_eq!(errors.contains(trap), status == 1, "{root}: {errors}");
        }
    }
}

#[test]
fn c113_a_protocol_without_steps_runs_its_setup_and_its_checks() {
    let ws = Workspace::new("stepless");
    for (body, expected) in [
        ("", ""),
        ("verify A {}", "  verify A: PASS\n"),
        ("verify { assert A.x == 1u8; }", "  verify: PASS\n"),
        ("verify {}", ""),
        ("verify { assert len(B.none) == 0u64; }", "  verify: PASS\n"),
    ] {
        ws.write(
            "still.mb",
            &format!("protocol Still {{ role A {{ let x = 1u8; }} role B {{ let none = [0u8; 0]; }} {body} }}"),
        );
        ws.passes("check still.mb --all");
        ws.passes("build still.mb --out o");
        for root in ["still.mb", "o/Still"] {
            let transcript = ws.passes(&format!("run {root}"));
            assert_eq!(transcript, format!("protocol Still\n{expected}"));
        }
    }
}

#[test]
fn a_build_with_an_inconsistent_global_check_never_runs() {
    let ws = Workspace::new("global-manifest");
    ws.write("agree.mb", AGREE);
    ws.passes("build agree.mb --out o");
    let copy = ws.copy_selected("o/Agree", "copy");
    let manifest = fs::read_to_string(copy.join("build.json")).unwrap();
    let nested = fs::read_to_string(copy.join("Agree.manifest.json")).unwrap();
    let digest = |text: &str| sha256_hex(text.as_bytes());
    let both = "\"roles\": [\"Alice\", \"Bob\"]";
    for changed in [
        "\"roles\": [\"Alice\"]",
        "\"roles\": [\"Bob\", \"Alice\"]",
        "\"roles\": [\"Alice\", \"Alice\"]",
        "\"roles\": [\"Alice\", \"Carol\"]",
        "\"roles\": [\"Alice\", \"Dave\"]",
    ] {
        assert!(nested.contains(both), "{nested}");
        let changed = nested.replace(both, changed);
        ws.write("copy/Agree.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), ["failed", "skipped"], "{stream:?}");
    }
}

#[test]
fn exhausted_limits_are_not_failures_of_the_program() {
    let ws = Workspace::new("limits");
    let tight = "--profile researcher --gas 10";
    let stream = ws.stream(&format!("run approval.mb {tight}"));
    assert_eq!(stream.status("execute"), "limited");
    assert_eq!(stream.sites(), [("execute", "V0001", 10, 18)]);
    assert!(
        stream.diagnostics[0].message.contains("at most 10 gas"),
        "{stream:?}"
    );
    ws.fails(&format!("run approval.mb {tight}"), 3);
    assert!(ws.stream(&format!("check approval.mb --all {tight}")).ok);
    let stream = ws.stream(&format!("test approval.mb {tight}"));
    assert_eq!(stream.status("test"), "limited");
    ws.fails(&format!("test approval.mb {tight}"), 1);

    let params: Vec<_> = (0..1100).map(|i| format!("x{i}: bool")).collect();
    let wide = format!(
        "pub fn wide({}) -> bool {{ return x0; }}\n",
        params.join(", ")
    );
    ws.write("wide.mb", &wide);
    assert!(ws.stream("check wide.mb").ok);
    let stream = ws.stream("check wide.mb --all");
    assert_eq!(stream.status("verify"), "limited");
    assert_eq!(stream.sites(), [("verify", "V0004", 1, 8)]);
    let message = &stream.diagnostics[0].message;
    for needle in ["1100 arguments", "`default`", "1024 stack words"] {
        assert!(message.contains(needle), "{message}");
    }
    let larger = "--all --profile researcher --gas 1000";
    assert!(ws.stream(&format!("check wide.mb {larger}")).ok);
}

#[test]
fn o3_an_oversized_entry_is_reported_at_its_largest_value() {
    let ws = Workspace::new("oversized");
    let sent = |len: usize| {
        format!(
            "protocol P {{\n role A {{}} role B {{}}\n step s {{\n  A {{ let on = true;\n    \
             let big = [0u8; {len}]; }}\n  A -> B: big;\n  B {{ let r = big[0u64] == 0u8; }}\n }}\n \
             verify B {{ assert r; }}\n}}\n"
        )
    };
    let received = "protocol P {
 role A { let x = [0u8; 10000]; } role C { let y = [0u8; 8000]; }
 role B { let own = [0u8; 5000]; }
 step s {
  C -> B: y;
  A -> B: x;
  B { let r = x[0u64] == own[0u64]; }
 }
}
";
    let grouped = |len: usize, setup: &str, step: &str| {
        format!(
            "protocol P {{ group G = Ristretto255;\n role A {{\n  let big = [0u8; {len}]; {setup}\n \
             }}\n step s {{ A {{ {step} }} }}\n}}\n"
        )
    };
    let cases = [
        (
            grouped(32768, "let P = G;", "let on = true;"),
            "verify",
            "V0004",
            (3, 3),
            "`A_setup` needs 1029 stack words",
            "`big` of type `[u8; 32768]` takes 1024",
        ),
        (
            grouped(32704, "", "let x = random(Scalar);"),
            "verify",
            "V0004",
            (3, 3),
            "`A_step_s_0` needs 1025 stack words",
            "`big` of type `[u8; 32704]` takes 1022",
        ),
        (
            "field F = 1983167906370745796855745924098313119485214048892843657853946385823217373708934037475567631319145854542773636075070074912769 by { 2^408: 11 };
protocol P {
 role A {
  let big = [0u8; 32576]; }
 step s { A { let x = random(F); } }
}
"
            .into(),
            "verify",
            "V0004",
            (4, 3),
            "`A_step_s_0` needs 1025 stack words",
            "`big` of type `[u8; 32576]` takes 1018",
        ),
        (
            "enum E { All([UInt<4096>; 40]), None }
protocol P {
 role A {} role B {}
 step s {
  A { let e = E::None; }
  A -> B: e;
  B { let r = match e { E::All(xs) => xs[0] == 1, E::None => true }; }
 }
}
"
            .into(),
            "verify",
            "V0004",
            (5, 7),
            "`A_step_s_0` needs 1281 stack words",
            "`e` of type `E` takes 641",
        ),
        (
            sent(60000),
            "verify",
            "V0004",
            (5, 5),
            "`A_step_s_0` needs 3751 stack words",
            "`big` of type `[u8; 60000]` takes 1875",
        ),
        (
            sent(16383),
            "verify",
            "V0004",
            (5, 5),
            "`A_step_s_0` needs 1025 stack words",
            "`big` of type `[u8; 16383]` takes 512",
        ),
        (
            sent(3_000_000),
            "lower",
            "L0462",
            (5, 5),
            "`A_step_s_0` needs 187501 stack words",
            "`big` of type `[u8; 3000000]` takes 93750",
        ),
        (
            received.into(),
            "verify",
            "V0004",
            (6, 11),
            "`B_step_s_0` needs 1282 stack words",
            "`x` of type `[u8; 10000]` takes 313",
        ),
    ];
    for (source, stage, code, (line, column), needed, largest) in cases {
        ws.write("big.mb", &source);
        assert!(ws.stream("check big.mb").ok);
        for command in ["check big.mb --all", "build big.mb --out o"] {
            let stream = ws.stream(command);
            assert_eq!(stream.status(stage), "limited", "{command}");
            assert_eq!(stream.sites(), [(stage, code, line, column)], "{command}");
            let message = &stream.diagnostics[0].message;
            for needle in [
                needed,
                "the `default` profile allows 1024 per frame",
                largest,
            ] {
                assert!(message.contains(needle), "{message}");
            }
        }
        assert!(!ws.0.join("o").exists());
    }
    ws.write("big.mb", &sent(16000));
    ws.passes("build big.mb --out o");
}

const TRANSFER: &str = "protocol Transfer
  [quote] Bank -> Payer send rate: 0102
  [pay] Payer -> Bank send total: 00000000000fa708
  verify Payer: PASS
  verify Bank: PASS
";

#[test]
fn integers_pass_through_all_four_commands() {
    let ws = Workspace::new("integers");
    ws.write("transfer.mb", &example("transfer.mb"));
    let checked = ws.passes("check transfer.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    let tested = ws.passes("test transfer.mb");
    assert!(tested.ends_with("1 test(s) passed, 0 failed\n"), "{tested}");
    assert_eq!(ws.passes("run transfer.mb"), TRANSFER);
    ws.passes("build transfer.mb --out o");
    assert_eq!(ws.passes("run o/Transfer"), TRANSFER);

    ws.copy_selected("o/Transfer", "copy");
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/Transfer.manifest.json")).unwrap();
    for (from, to, status) in [
        ("\"type\": \"u64\"", "\"type\": \"u32\"", "failed"),
        ("\"type\": \"u64\"", "\"type\": \"u512\"", "unsupported"),
        ("\"inbox_len\": 8", "\"inbox_len\": 1", "failed"),
    ] {
        let changed = nested.replace(from, to);
        assert_ne!(changed, nested, "{from}");
        ws.write("copy/Transfer.manifest.json", &changed);
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

#[test]
fn r6_a_build_packs_the_messages_that_its_manifest_gives_variants() {
    let ws = Workspace::new("variants");
    ws.write(
        "main.mb",
        "struct Choice { index: u32, some: u16, other: u8 }
protocol P {
 role A {} role B {}
 step s {
  A { let one = Choice { index: 1, some: 0, other: 7 };
      let all = [one, Choice { index: 2, some: 0, other: 0 }, Choice { index: 0, some: 258, other: 0 }]; }
  A -> B: one; A -> B: all;
 }
 verify B { assert one == all[0] && all[1].index == 2 && all[2].some == 258; }
}
",
    );
    ws.passes("build main.mb --out o");
    ws.copy_selected("o/P", "copy");
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/P.manifest.json")).unwrap();
    let fixed = "{index: u32-be, some: u16-be, other: u8}";
    let run = |encoding: &str| {
        let changed = nested.replace(fixed, encoding);
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write("copy/P.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        ws.run("run copy")
    };
    for (encoding, one, all) in [
        (
            fixed,
            "00000001000007",
            "000000010000070000000200000000000000010200",
        ),
        (
            "enum(Some: u16-be, Other: u8, None)",
            "0000000107",
            "000000010700000002000000000102",
        ),
    ] {
        let out = run(encoding);
        let expected = format!(
            "protocol P\n  [s] A -> B send one: {one}\n  [s] A -> B send all: {all}\n  verify B: PASS\n"
        );
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            expected,
            "{encoding}"
        );
    }
    for (encoding, status) in [
        ("enum(Some: u16-be, Other: u8, None", "unsupported"),
        ("enum(Some: u16-be; Other: u8, None)", "unsupported"),
        ("enum(Some: Other)", "unsupported"),
        ("enum(Some: u16-be, Other: u16-be, None)", "failed"),
    ] {
        run(encoding);
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{encoding}");
    }
}

#[test]
fn a_build_packs_wide_payloads_like_a_run() {
    let ws = Workspace::new("wide-variants");
    ws.write(
        "main.mb",
        "field Q = 3329;
enum Offer { None, Bid(UInt<512>, u8), Low(Int<768>), Share(Q) }
protocol P {
 role A { let k = random(UInt<512>); } role B {}
 step s {
  A { let bid = Offer::Bid(258, 7); let held = Offer::Bid(k, 7); let low: Result<Offer, Q> = Result::Ok(Offer::Low(-2)); }
  A -> B: bid; A -> B: low;
  B { let next = match bid { Offer::Bid(x, n) => Option::Some(x * x), Offer::None => Option::None,
        Offer::Low(x) => Option::None, Offer::Share(q) => Option::None }; }
  B -> A: next;
 }
 verify A { assert next == Option::Some(66564) && held == Offer::Bid(k, 7); }
}
",
    );
    let run = ws.passes("run main.mb");
    let sent = [
        format!("bid: 00000001{:0>128}07", "102"),
        format!("low: 0000000000000002{}e", "f".repeat(191)),
        format!("next: 00000001{:0>128}", "10404"),
    ];
    for line in sent {
        assert!(run.contains(&line), "{line}\n{run}");
    }
    ws.passes("build main.mb --out o");
    assert_eq!(ws.passes("run o/P"), run);
}

const DRIFT: &str = "protocol Drift
  [report] Sensor -> Log send reading: fffeee90
  [report] Sensor -> Log send pair: 80ff
  verify Log: PASS
";

#[test]
fn c147_signed_integers_pass_through_all_four_commands() {
    let ws = Workspace::new("signed");
    let source = "test \"signs\" { assert -7i8 / 2 == -3; }
        protocol Drift {
          role Sensor {} role Log {}
          step report {
            Sensor { let reading: i32 = -70000; let pair = [-128i8, -1]; }
            Sensor -> Log: reading; Sensor -> Log: pair;
            Log { let scaled = reading / 7; }
          }
          verify Log { assert scaled == -10000 && pair[1u8] == -1; } }\n";
    ws.write("drift.mb", source);
    let checked = ws.passes("check drift.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    let tested = ws.passes("test drift.mb");
    assert!(tested.ends_with("1 test(s) passed, 0 failed\n"), "{tested}");
    assert_eq!(ws.passes("run drift.mb"), DRIFT);
    ws.passes("build drift.mb --out o");
    assert_eq!(ws.passes("run o/Drift"), DRIFT);
}

const TICKETS: &str = "protocol Tickets
  [issue] Desk -> Guest send first: 0007
  verify Guest: PASS
";

#[test]
fn t2_distinct_types_pass_through_all_four_commands() {
    let ws = Workspace::new("distinct");
    let source = "type TicketId = distinct u16;
type SeatId = distinct u16;
fn seat(id: SeatId) -> u16 { return id.value; }
protocol Tickets {
  role Desk { let first = TicketId(7); secret spare = random(TicketId); }
  role Guest {}
  step issue { Desk -> Guest: first; Guest { let seen = seat(SeatId(first.value)); } }
  verify Guest { assert seen == 7; }
}
test \"seats\" { assert seat(SeatId(3)) == 3; }
";
    ws.write("tickets.mb", source);
    let checked = ws.passes("check tickets.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    let tested = ws.passes("test tickets.mb");
    assert!(tested.ends_with("1 test(s) passed, 0 failed\n"), "{tested}");
    assert_eq!(ws.passes("run tickets.mb"), TICKETS);
    ws.passes("build tickets.mb --out o");
    assert_eq!(ws.passes("run o/Tickets"), TICKETS);

    ws.write(
        "wrong.mb",
        &source.replace("seat(SeatId(3))", "seat(TicketId(3))"),
    );
    for command in ["check", "test", "run"] {
        let stream = ws.stream(&format!("{command} wrong.mb"));
        assert_eq!(stream.sites(), [("type", "L0204", 10, 28)], "{command}");
    }
}

const LEDGER: &str = "fn accumulate(total: UInt<512>, delta: u64) -> UInt<512> {
    return total + (delta as UInt<512>);
}
fn square<const B: usize>(x: UInt<B>) -> UInt<B> { return x * x; }
fn top() -> UInt<512> { let zero: UInt<512> = 0; return zero -% 1; }
fn fits(delta: u64) -> bool { return accumulate(top() - 1000, delta) >= top() - 1000; }
pub fn scale(x: Int<1024>, y: Int<8>) -> Int<1024> { return x * (y as Int<1024>); }
pub fn same(x: UInt<256>) -> u256 { return x; }
test \"alias\" { let x: u256 = 7; assert same(x) == 7u256; }
test \"widths\" {
    let x: UInt<512> = 3;
    assert square(x) == 9 && square(x as UInt<1024>) == 9 && square(3u8) == 9;
}
test \"wraps\" { assert top() +% 1 == 0 && scale(-1, -128) == 128; }
protocol Ledger {
    role Client {}
    role Bank {}
    step credit {
        Client { let delta: u64 = 1000; }
        Client -> Bank: delta;
        Bank { let ok = fits(delta); }
        Bank -> Client: ok;
    }
    verify Client { assert ok; }
}
";

const CREDIT: &str = "protocol Ledger
  [credit] Client -> Bank send delta: 00000000000003e8
  [credit] Bank -> Client send ok: 01
  verify Client: PASS
";

#[test]
fn c43_c44_c46_wide_integers_pass_through_all_four_commands() {
    let ws = Workspace::new("wide");
    ws.write("ledger.mb", LEDGER);
    let checked = ws.passes("check ledger.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test ledger.mb{engine}"));
        assert!(tested.ends_with("3 test(s) passed, 0 failed\n"), "{tested}");
    }
    assert_eq!(ws.passes("run ledger.mb"), CREDIT);
    ws.passes("build ledger.mb --out o");
    assert_eq!(ws.passes("run o/Ledger"), CREDIT);

    ws.write("over.mb", &LEDGER.replace("= 1000;", "= 1001;"));
    let stream = ws.stream("run over.mb");
    assert_eq!(stream.sites(), [("execute", "V0001", 2, 12)]);
    let message = "`Bank_step_credit_0` trapped: ArithmeticOverflow";
    assert_eq!(stream.diagnostics[0].message, message);
    ws.write(
        "cast.mb",
        "test \"cast\" {\n    let x: Int<1024> = -1;\n    assert x as UInt<1024> == 0;\n}\n",
    );
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test cast.mb{engine}"));
        assert_eq!(stream.sites(), [("test", "V0001", 3, 12)], "{engine}");
        let message = "the test trapped: ArithmeticOverflow";
        assert_eq!(stream.diagnostics[0].message, message);
    }

    ws.passes("build ledger.mb --entry scale --out o");
    let artifact = ws.selected("o/scale").join("scale.mbvm");
    let artifact = artifact.to_str().unwrap();
    let ran = ws.passes(&format!(
        "lower exec {artifact} --profile default --arg -0x10 --arg 5"
    ));
    assert!(ran.contains("\nresult: -80\n"), "{ran}");
}

#[test]
fn a_wide_input_is_shown_in_decimal_and_its_domain_never_ends() {
    let ws = Workspace::new("wide-property");
    let least = (-Integer::power_of_two(511)).to_string();
    for (property, options, counted, shown) in [
        (
            "p(x: UInt<512>) { assert x < 3; }",
            "",
            ("failed", 4, 3, Some(4)),
            "for x = 3, the assertion is false",
        ),
        (
            "p(x: Int<512>) { assert x > 0; }",
            "",
            ("failed", 1, 0, Some(1)),
            &format!("for x = {least}, the assertion is false"),
        ),
        (
            "p(b: bool, x: Int<512>) { assert x < 0; }",
            " --max-cases 50",
            ("incomplete", 50, 50, None),
            "the case limit was reached; 50 of at least 2^128 case(s) completed",
        ),
        (
            "p(x: UInt<512>) { assert x < 3; }",
            &samples(4),
            ("failed", 1, 0, Some(1)),
            "for x = 2315270229450666576701523224621745904674577654351638470459378538250361565447845456898199416211970423352228296932461374444965662603485634495863293795984614, ",
        ),
        (
            "p(x: P) { assert x - x == 1; }",
            &samples(4),
            ("failed", 1, 0, Some(1)),
            "for x = 23884445302892890767761554325368897143752855278624528888577022636979869838088, ",
        ),
    ] {
        ws.write(
            "p.mb",
            &format!(
                "field P = 116861031711507117942968879996637373555345612423250313509121155759695164604417
    by {{ 2^240: 5, 3^2: 5, 7349: 2 }};\nproperty {property}\n"
            ),
        );
        let (_, found) = ws.property(options);
        assert_eq!(counts(&found), counted, "{property}{options}");
        let reason = found.reason.unwrap();
        assert!(reason.starts_with(shown), "{property}{options}: {reason}");
    }
}

const RESEARCHER: &str = "--profile researcher --gas 1000000000";

#[test]
fn c45_the_profile_decides_the_widest_integer() {
    assert_eq!(
        Profile::default_profile().max_integer_bits(),
        DEFAULT_INTEGER_BITS
    );
    assert_eq!(Profile::researcher(1).max_integer_bits(), MAX_INTEGER_BITS);
    let ws = Workspace::new("widest");
    let modulus = &(&Integer::from(1099) * &Integer::power_of_two(4086)) + &1.into();
    let field = format!(
        "field F = {modulus} by {{ 2^4086: 3 }};\n\
         test \"t\" {{ let x: F = 2; let y = x - 3; assert y * y == 1; }}\n"
    );
    for (source, message, (start, end)) in [
        (
            "fn f(x: UInt<4352>) -> UInt<4352> { return x * x; }\ntest \"t\" { assert f(3) == 9; }\n",
            "`UInt<4352>` needs 4352 bits, over the limit of 4096 bits",
            (13, 17),
        ),
        (
            &field,
            "the modulus of `F` needs 4097 bits, over the limit of 4096 bits",
            (10, 10 + modulus.to_string().len()),
        ),
    ] {
        ws.write("w.mb", source);
        for command in [
            "check w.mb",
            "check w.mb --all",
            "test w.mb",
            "test w.mb --interpreter",
            "build w.mb --out o",
            "run w.mb",
            "audit w.mb",
        ] {
            let error = ws.fails(command, 1);
            assert!(
                error.contains(&format!("error[L0214]: {message}\n")),
                "{command}: {error}"
            );
            if command.starts_with("audit") {
                continue;
            }
            let stream = ws.stream(command);
            assert_eq!(stream.status("type"), "limited", "{command}");
            assert_eq!(stream.diagnostics[0].message, message, "{command}");
            let site = stream.diagnostics[0].site.as_ref().unwrap();
            assert_eq!((site.start, site.end), (start, end), "{command}");
        }
        ws.passes(&format!("check w.mb --all {RESEARCHER}"));
        ws.passes(&format!("test w.mb {RESEARCHER}"));
    }

    let property =
        "property squares(x: u8) { assert square(x as UInt<4352>) >= x as UInt<4352>; }\n";
    let ledger = LEDGER.replace("<1024>", "<4352>") + property;
    ws.write("ledger.mb", &ledger);
    ws.fails("run ledger.mb", 1);
    ws.passes(&format!("check ledger.mb --all {RESEARCHER}"));
    let tested = ws.passes(&format!("test ledger.mb {RESEARCHER}"));
    let summary = "3 test(s) passed, 0 failed; 1 of 1 property(s) exhaustive\n";
    assert!(tested.ends_with(summary), "{tested}");
    let ran = ws.passes(&format!("run ledger.mb {RESEARCHER}"));
    assert!(ran.ends_with(CREDIT), "{ran}");
    ws.passes(&format!("build ledger.mb --out o {RESEARCHER}"));
    assert_eq!(ws.passes("run o/Ledger"), CREDIT);

    ws.write("w.mb", "fn f(x: UInt<257>) -> bool { return true; }\n");
    for profile in ["", RESEARCHER] {
        let command = format!("check w.mb --all {profile}");
        let stream = ws.stream(command.trim_end());
        assert_eq!(stream.status("type"), "failed", "{profile}");
        assert_eq!(stream.sites(), [("type", "L0205", 1, 14)], "{profile}");
    }
}

#[test]
fn a_limit_is_reported_as_one_unless_the_program_also_has_an_error() {
    let ws = Workspace::new("type-limits");
    let mut nested = String::from("struct S1<const N: usize> { a: [u8; N] }\n");
    for level in 2..=65 {
        let inner = level - 1;
        nested += &format!("struct S{level}<const N: usize> {{ a: S{inner}<N> }}\n");
    }
    nested += "fn f(x: S65<3>) -> u64 { return 0; }\n";
    let wide = "fn f() -> bool { let x: UInt<4352> = 1; return true; }\n";
    let wrong = format!("{wide}fn g() -> bool {{ return 1u8; }}\n");
    for (source, status, codes) in [
        (nested.as_str(), "limited", &["L0214"][..]),
        (wide, "limited", &["L0214"]),
        (&wrong, "failed", &["L0214", "L0204"]),
    ] {
        ws.write("l.mb", source);
        let stream = ws.stream("check l.mb");
        assert_eq!(stream.status("type"), status, "{stream:?}");
        let found: Vec<_> = stream.sites().iter().map(|site| site.1).collect();
        assert_eq!(found, codes);
    }
}

const RAFFLE: &str = "protocol Raffle
  [enter] Player -> Host send fits: 01
  verify Host: PASS
  verify Player: PASS
";

#[test]
fn a_seed_fixes_the_draws_of_a_run_and_of_its_build() {
    let ws = Workspace::new("setup");
    ws.write("raffle.mb", &example("raffle.mb"));
    let checked = ws.passes("check raffle.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    ws.passes("test raffle.mb");
    ws.passes("build raffle.mb --out o");
    let digits = "5a".repeat(32);
    for root in ["raffle.mb", "o/Raffle"] {
        let out = ws.run(&format!("run {root} --seed 0x{digits}"));
        assert_eq!(text(&out), format!("{RAFFLE}seed: 0x{digits}\n"));
        let seeds = [0, 1].map(|_| {
            let out = ws.run(&format!("run {root}"));
            assert_eq!(String::from_utf8(out.stdout).unwrap(), RAFFLE);
            String::from_utf8(out.stderr).unwrap()
        });
        assert!(seeds[0].starts_with("seed: 0x") && seeds[0].len() == 73);
        assert_ne!(seeds[0], seeds[1]);
        let error = ws.fails(&format!("run {root} --seed 7"), 1);
        assert!(error.contains("--seed needs 0x plus 64 lowercase hex digits"));
    }
    let out = ws.run("run approval.mb");
    assert!(out.stderr.is_empty(), "{}", text(&out));

    ws.write(
        "odd.mb",
        "protocol Odd { role A { let x = random(u64); } step s { A { let on = true; } }
         verify A { assert x % 2 == 0; } }",
    );
    ws.passes("build odd.mb --out o");
    let ends: Vec<_> = (0..16)
        .map(|n| {
            let seed = format!("--seed 0x{n:064x}");
            let [file, build] =
                ["odd.mb", "o/Odd"].map(|root| ws.run(&format!("run {root} {seed}")).status.code());
            assert_eq!(file, build, "{n}");
            file
        })
        .collect();
    assert!(
        ends.contains(&Some(0)) && ends.contains(&Some(1)),
        "{ends:?}"
    );
}

#[test]
fn a_build_with_altered_draws_never_runs() {
    let ws = Workspace::new("draws");
    ws.write("raffle.mb", &example("raffle.mb"));
    ws.passes("build raffle.mb --out o");
    ws.copy_selected("o/Raffle", "copy");
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/Raffle.manifest.json")).unwrap();
    for (from, to, status) in [
        ("\"rand_len\": 128", "\"rand_len\": 64", "failed"),
        (
            "\"step\": null, \"type\": \"[u8; 4]\"",
            "\"step\": null, \"type\": \"[u8; 65]\"",
            "unsupported",
        ),
        (
            "\"step\": null, \"type\": \"[u8; 4]\"",
            "\"step\": null, \"type\": \"[u16; 4]\"",
            "unsupported",
        ),
        (
            "\"channel\": \"knows\"",
            "\"channel\": \"other\"",
            "unsupported",
        ),
        ("\"kind\": \"setup\"", "\"kind\": \"prepare\"", "failed"),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}\n{nested}");
        ws.write("copy/Raffle.manifest.json", &changed);
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

#[test]
fn a_draw_or_a_secret_leaves_its_role_only_by_a_release() {
    let ws = Workspace::new("flows");
    let source = example("raffle.mb");
    ws.write(
        "sent.mb",
        &source.replace(
            "Player -> Host: fits;",
            "Player -> Host: sealed; Player -> Host: fits;",
        ),
    );
    for command in ["check sent.mb", "run sent.mb"] {
        let stream = ws.stream(command);
        assert_eq!(stream.sites(), [("secrecy", "M0501", 21, 25)], "{command}");
        let message = &stream.diagnostics[0].message;
        assert!(message.contains("`sealed`"), "{message}");
    }
    ws.write("public.mb", &source.replace("let sealed", "public sealed"));
    let stream = ws.stream("check public.mb");
    assert_eq!(stream.sites(), [("secrecy", "M0501", 16, 25)]);
}

#[test]
fn c168_a_loop_draws_what_the_same_bindings_draw() {
    let ws = Workspace::new("nested-draws");
    let source = |body: &str| {
        format!(
            "protocol Dice {{
  role Dealer {{ let salt = random(u8); }} role Player {{}}
  step roll {{ Dealer {{ {body} }} Dealer -> Player: total; Player {{ let own = random(u32); }} Player -> Dealer: own; }}
  verify Player {{ assert total < 1000; }}
}}
"
        )
    };
    ws.write(
        "loop.mb",
        &source(
            "let mut total = 0u64;
  for i in 0..4 { let die = random(u8); total = total + die as u64; if i > 9 { let skipped = random(u64); } }",
        ),
    );
    ws.write(
        "plain.mb",
        &source(
            "let a = random(u8); let b = random(u8); let c = random(u8); let d = random(u8);
  let total = a as u64 + b as u64 + c as u64 + d as u64;",
        ),
    );
    ws.passes("check loop.mb --all");
    for seed in [ZERO_SEED, &format!("0x{}", "5a".repeat(32))] {
        let run = |file: &str| ws.passes(&format!("run {file} --seed {seed}"));
        assert_eq!(run("loop.mb"), run("plain.mb"));
    }

    let stream = ws.stream("build loop.mb --out o");
    let refused = [("lower", "L0460", 4, 19), ("lower", "L0460", 4, 80)];
    assert_eq!(stream.sites(), refused);
    assert!(statuses(&stream).contains(&"unsupported"), "{stream:?}");
    assert!(!ws.0.join("o").exists());

    ws.write(
        "many.mb",
        &source("let total = 1; for i in 0..600 { let die = random(u8); }"),
    );
    let stream = ws.stream("check many.mb --all");
    assert_eq!(stream.stages.last().unwrap().1, "limited", "{stream:?}");
    assert!(stream.diagnostics[0].message.contains("`die` of type `u8`"));
}

const SCHNORR: &str = "protocol Schnorr {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }
    role Verifier { knows Prover.X; }

    step commit {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
        }
        Prover -> Verifier: R;
    }

    step challenge {
        Verifier { let c = random(Scalar); }
        Verifier -> Prover: c;
    }

    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
    }

    verify Verifier { assert s * G == R + c * X; }
}
";

#[test]
fn e3_schnorr_passes_through_all_commands() {
    let ws = Workspace::new("schnorr");
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    ws.write("schnorr.mb", SCHNORR);
    let stream = ws.stream("check schnorr.mb");
    assert_eq!(
        (names(&stream), stream.sites()),
        (ANALYSIS.to_vec(), vec![])
    );
    let checked = ws.passes("check schnorr.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));

    // The legacy `run` printed these values for the same seed.
    let expected = "protocol Schnorr
  [commit] Prover -> Verifier send R: f01d3bf8b7c672b13d3c3a209fb4b1e26114339d81fd8e8ccb5020fbd91ac16f
  [challenge] Verifier -> Prover send c: 435bce925249195daccf2f3596620a1e034dad1724024052d6fd2ec00d6db508
  [respond] Prover -> Verifier send s: 51707250406471903da30abbd3add033888235b88a9bfaa16c01fc679bde6003
  verify Verifier: PASS
";
    ws.passes("build schnorr.mb --out o");
    for root in ["schnorr.mb", "o/Schnorr"] {
        assert_eq!(ws.passes(&format!("run {root} {seed}")), expected);
    }

    let audit = ws.passes("audit schnorr.mb");
    for release in [
        "6:20 in `Prover_setup`: \"the product of a generator with a scalar is public\"",
        "25:29 in `Prover_step_respond_0`: \"protocol send\"",
    ] {
        let line = format!("declassify schnorr.mb:{release}");
        assert!(audit.lines().any(|found| found == line), "{line}\n{audit}");
    }
}

#[test]
fn e3_each_change_to_schnorr_is_rejected_at_the_sent_name() {
    let ws = Workspace::new("schnorr-changes");
    let response = "let s = k + c * x;";
    let send = "Prover -> Verifier: s;";
    for (changes, code, line, column) in [
        (
            vec![(send, "Prover -> Verifier: s; Prover -> Verifier: x;")],
            "M0501",
            25,
            52,
        ),
        (vec![(response, "let s = 2 * k + c * x;")], "M0501", 25, 29),
        (
            vec![
                (response, "let s = 2 * k + c * x;"),
                (send, "reveal Prover -> Verifier: s;"),
            ],
            "M0503",
            25,
            36,
        ),
        (
            vec![
                (
                    "let c = random(Scalar);",
                    "let c = random(Scalar); let d = random(Scalar);",
                ),
                (
                    "Verifier -> Prover: c;",
                    "Verifier -> Prover: c; Verifier -> Prover: d;",
                ),
                (response, "let s = k + c * x; let t = k + d * x;"),
                (send, "Prover -> Verifier: s; Prover -> Verifier: t;"),
            ],
            "M0502",
            25,
            52,
        ),
        (
            vec![(send, "Prover -> Verifier: s; reveal Prover -> Verifier: k;")],
            "M0503",
            25,
            59,
        ),
    ] {
        let mut source = SCHNORR.to_string();
        for (from, to) in &changes {
            assert_eq!(source.matches(from).count(), 1, "{from}");
            source = source.replace(from, to);
        }
        ws.write("schnorr.mb", &source);
        let stream = ws.stream("check schnorr.mb");
        let expected = [("secrecy", code, line, column)];
        assert_eq!(stream.sites(), expected, "{changes:?}");
    }
}

const GOALS: &str = "
    threat { sessions Prover = 2, Verifier = 2; network active; leak Prover.X; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, Bool };
}
";

fn schnorr_with_goals() -> String {
    let body = SCHNORR
        .strip_suffix("}\n")
        .expect("the end of the protocol");
    let body = body
        .replace("let s =", "let Bool =")
        .replace("Verifier: s;", "Verifier: Bool;")
        .replace("assert s *", "assert Bool *");
    format!("{body}{GOALS}")
}

#[test]
fn c124_goals_change_no_run_and_a_build_records_them() {
    let ws = Workspace::new("goals");
    let seed = format!("--seed 0x{}", "00".repeat(32));
    let plain = schnorr_with_goals().replace(GOALS, "}\n");
    let source = schnorr_with_goals()
        .replace(
            "leak Prover.X;",
            "leak Prover.X; leak Prover.x after step commit;",
        )
        .replace("goal secrecy Prover.x;", "goal secrecy Prover.x forward;");
    ws.write("goals.mb", &source);
    ws.write("plain.mb", &plain);
    let run = |root: &str| ws.passes(&format!("run {root} {seed}"));
    let expected = run("plain.mb");
    assert!(
        expected.ends_with("  verify Verifier: PASS\n"),
        "{expected}"
    );
    let goals = [
        "secrecy Prover.x forward",
        "soundness Verifier accepts => knows Prover.x",
        "agreement Verifier accepts with Prover on {X, R, c, Bool}",
    ];
    let help = "`milkybar scan goals.mb` looks for attacks on these goals";
    assert_eq!(run("goals.mb"), notice(&goals, help) + &expected);

    ws.passes("build goals.mb --out o");
    let help = "`milkybar scan` needs the source `goals.mb`, which a build does not hold";
    assert_eq!(run("o/Schnorr"), notice(&goals, help) + &expected);
    let copy = ws.copy_selected("o/Schnorr", "copy");
    let manifest = fs::read_to_string(copy.join("build.json")).unwrap();
    let nested = fs::read_to_string(copy.join("Schnorr.manifest.json")).unwrap();
    let words = nested.split_whitespace().collect::<Vec<_>>().join(" ");
    for recorded in [
        "\"kind\": \"secrecy\", \"roles\": [\"Prover\"], \"vars\": [\"x\"], \"injective\": false, \"forward\": true",
        "\"kind\": \"soundness\", \"roles\": [\"Verifier\", \"Prover\"], \"vars\": [\"x\"]",
        "\"vars\": [\"X\", \"R\", \"c\", \"Bool\"], \"injective\": true",
        "\"role\": \"Verifier\", \"sessions\": 2",
        "\"network\": \"active\", \"passive\": false",
        "\"owner\": \"Prover\", \"var\": \"X\", \"after_step\": null",
        "\"owner\": \"Prover\", \"var\": \"x\", \"after_step\": \"commit\"",
    ] {
        assert!(words.contains(recorded), "{recorded}\n{words}");
    }
    let digest = |text: &str| sha256_hex(text.as_bytes());
    for (from, to) in [
        ("\"kind\": \"secrecy\"", "\"kind\": \"never\""),
        ("\"kind\": \"secrecy\"", "\"kind\": \"privacy\""),
        ("\"kind\": \"secrecy\"", "\"kind\": \"agreement\""),
        ("\"forward\": false", "\"forward\": true"),
        ("\"forward\": true", "\"forward\": \"first\""),
        ("\"after_step\": \"commit\"", "\"after_step\": \"\""),
        ("\"after_step\": null", "\"after_step\": 1"),
        ("\"passive\": false", "\"passive\": true"),
        ("\"sessions\": 2", "\"sessions\": 9"),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}");
        ws.write("copy/Schnorr.manifest.json", &changed);
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), ["unsupported", "skipped"], "{to}");
    }
}

#[test]
fn a_build_refuses_a_declaration_that_its_manifest_cannot_record() {
    let ws = Workspace::new("unrecorded");
    let source = schnorr_with_goals();
    let secrecy = "goal secrecy Prover.x;";
    for (from, to, line, column) in [
        ("network active;", "interleave;", 30, 49),
        ("network active;", "rom programmable;", 30, 49),
        (
            "network active;",
            "corrupt Prover, Verifier after step commit;",
            30,
            49,
        ),
        (secrecy, "goal never { Prover.x == Verifier.c };", 32, 5),
        (
            secrecy,
            "goal secrecy Prover.x forward after step commit;",
            32,
            5,
        ),
        (
            secrecy,
            "goal secrecy Prover.Bool healing after step commit;",
            32,
            5,
        ),
    ] {
        ws.write("goals.mb", &source.replace(from, to));
        ws.passes("check goals.mb --all");
        ws.passes("run goals.mb");
        let stream = ws.stream("build goals.mb --out o");
        assert_eq!(stream.sites(), [("lower", "L0460", line, column)], "{to}");
        assert_eq!(stream.status("lower"), "unsupported", "{to}");
        assert_eq!(stream.status("publish"), "skipped", "{to}");
        assert!(!ws.0.join("o").exists(), "{to}");
    }
}

#[test]
fn a_warning_about_goals_belongs_to_resolve_and_stops_nothing() {
    let ws = Workspace::new("goal-warnings");
    let source = schnorr_with_goals()
        .replace("Verifier = 2;", "Verifier = 1;")
        .replace("goal secrecy Prover.x;", "goal secrecy Verifier.X;");
    ws.write("goals.mb", &source);
    let warnings = [("resolve", "M0801", 30, 5), ("resolve", "M0803", 32, 27)];
    let stream = ws.stream("check goals.mb");
    assert_eq!(stream.sites(), warnings);
    assert_eq!(stream.status("resolve"), "passed");
    ws.passes("build goals.mb --out o");

    ws.change("goals.mb", "k + c * x", "c * x");
    let stream = ws.stream("check goals.mb");
    let leak = ("secrecy", "M0501", 25, 29);
    assert_eq!(stream.sites(), [warnings[0], warnings[1], leak]);
    assert_eq!(stream.status("resolve"), "passed");
}

#[test]
fn c112_c114_a_goal_needs_its_own_acceptance_condition() {
    let ws = Workspace::new("acceptance");
    let goal = "    goal agreement Alice accepts with Bob on { B };\n}\n";
    let body = DIFFIE_HELLMAN.strip_suffix("}\n").unwrap();
    ws.write("dh.mb", &format!("{body}{goal}"));
    let stream = ws.stream("check dh.mb");
    assert_eq!(stream.sites(), [("resolve", "M0802", 20, 20)]);
    assert_eq!(stream.status("resolve"), "failed");
    ws.change("dh.mb", "    goal", "    verify Alice {}\n    goal");
    assert_eq!(ws.stream("check dh.mb").sites(), []);
}

const LOGIN: &str = "protocol Login {
    role User { secret pin = random([u8; 4]); }
    role Server {}

    step enter { reveal User -> Server: pin; }

    verify Server { assert pin[0] == pin[0]; }
    verify { assert User.pin == Server.pin; }
}
";

#[test]
fn a_revealed_secret_reaches_its_receiver() {
    let ws = Workspace::new("reveal");
    ws.write("login.mb", LOGIN);
    ws.passes("build login.mb --out o");
    let seeds = ["5a", "a5"].map(|byte| format!("--seed 0x{}", byte.repeat(32)));
    let sent = seeds.map(|seed| {
        let run = ws.passes(&format!("run login.mb {seed}"));
        assert_eq!(ws.passes(&format!("run o/Login {seed}")), run);
        let run = run.strip_prefix("protocol Login\n  [enter] User -> Server send pin: ");
        let (pin, checks) = run.unwrap().split_once('\n').unwrap();
        assert_eq!(checks, "  verify Server: PASS\n  verify: PASS\n");
        assert_eq!(pin.len(), 8, "{pin}");
        pin.to_string()
    });
    assert_ne!(sent[0], sent[1]);
    let audit = ws.passes("audit login.mb");
    let release = "declassify login.mb:5:41 in `User_step_enter_0`: \"reveal\"";
    assert!(audit.lines().any(|line| line == release), "{audit}");
}

#[test]
fn a_secret_message_stops_every_command_and_publishes_nothing() {
    let ws = Workspace::new("leaked-message");
    ws.write("login.mb", &LOGIN.replace("reveal ", ""));
    for command in [
        "check login.mb",
        "check login.mb --all",
        "test login.mb",
        "build login.mb --out out",
        "run login.mb",
    ] {
        let stream = ws.stream(command);
        assert_eq!(stream.sites(), [("secrecy", "M0501", 5, 34)], "{command}");
        let secrecy = names(&stream).iter().position(|name| *name == "secrecy");
        let statuses = statuses(&stream);
        let (before, after) = statuses.split_at(secrecy.unwrap());
        assert!(before.iter().all(|s| *s == "passed"), "{command}");
        assert_eq!(after[0], "failed", "{command}");
        assert!(after[1..].iter().all(|s| *s == "skipped"), "{command}");
    }
    assert!(!ws.0.join("out").exists());
    let error = ws.fails("audit login.mb", 1);
    assert!(error.contains("error[M0501]"), "{error}");

    ws.write(
        "login.mb",
        &LOGIN
            .replace("reveal ", "")
            .replace("pin[0] == pin[0]", "pin[0] == 7u16"),
    );
    let stream = ws.stream("check login.mb");
    assert_eq!(stream.sites(), [("type", "L0204", 7, 38)]);
    assert_eq!(stream.status("secrecy"), "skipped");
}

#[test]
fn a_secrecy_warning_stops_no_command() {
    let ws = Workspace::new("secrecy-warnings");
    ws.write(
        "known.mb",
        "protocol Known {
    group G = Ristretto255;
    role A { secret x: Scalar = 5; }
    role B {}
    step s {
        A { let X = x * G; }
        reveal A -> B: X;
    }
    verify B { assert X == 5 * G; }
}
",
    );
    for command in [
        "check known.mb",
        "check known.mb --all",
        "build known.mb --out o",
        "run known.mb",
    ] {
        let stream = ws.stream(command);
        let expected = [("secrecy", "M0506", 6, 21), ("secrecy", "M0509", 7, 24)];
        assert_eq!(stream.sites(), expected, "{command}");
        assert!(stream.ok && statuses(&stream).iter().all(|s| *s == "passed"));
    }
    let run = ws.passes("run o/Known");
    assert!(run.ends_with("  verify B: PASS\n"), "{run}");
}

#[test]
fn c101_a_product_with_a_received_point_needs_a_release() {
    let ws = Workspace::new("received-point");
    let source = DIFFIE_HELLMAN.replace(
        "Bob { let right = b * A; }",
        "Alice -> Bob: left; Bob { let right = b * A; }",
    );
    ws.write("dh.mb", &source);
    let stream = ws.stream("check dh.mb");
    assert_eq!(stream.sites(), [("secrecy", "M0501", 16, 23)]);
}

const SCREEN: &str = "fn pick(flag: bool) -> u64 {
    let mut n = 0u64;
    if declassify(flag, \"test\") { n = 1u64; }
    return n;
}

protocol Screen {
    group G = Ristretto255;

    role Client {
        secret x = random(Scalar);
        nonce k = random(Scalar);
        public limit = random(Scalar);
    }
    role Server {}

    step report {
        Client { let other = !(x == limit); }
        reveal Client -> Server: other;
    }

    verify Server { assert other; }
}
";

#[test]
fn c109_the_screen_protocol_runs_with_its_release_only() {
    let ws = Workspace::new("screen");
    ws.write("screen.mb", SCREEN);
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    assert_eq!(
        ws.passes(&format!("run screen.mb {seed}")),
        "protocol Screen\n  [report] Client -> Server send other: 01\n  verify Server: PASS\n"
    );
    ws.change("screen.mb", "reveal ", "");
    let stream = ws.stream("run screen.mb");
    assert_eq!(stream.sites(), [("secrecy", "M0501", 19, 27)]);
}

#[test]
fn c110_a_release_in_a_function_and_a_nested_nonce() {
    let ws = Workspace::new("picked");
    let picked = SCREEN
        .replace("let other = !(x == limit)", "let n = pick(x == limit)")
        .replace("reveal Client -> Server: other", "Client -> Server: n")
        .replace("assert other", "assert n <= 1");
    ws.write("picked.mb", &picked);
    let stream = ws.stream("check picked.mb");
    assert_eq!(stream.sites(), [("secrecy", "M0501", 19, 27)]);
    ws.change("picked.mb", "x == limit", "limit == limit");
    assert_eq!(ws.stream("check picked.mb").sites(), []);
    let seed = format!("--seed 0x{}", "5a".repeat(32));
    let run = ws.passes(&format!("run picked.mb {seed}"));
    assert!(run.contains(" send n: 0000000000000001\n"), "{run}");
    ws.change(
        "picked.mb",
        "Client { let n",
        "Client { if true { nonce j = random(u8); } let n",
    );
    let stream = ws.stream("check picked.mb");
    assert_eq!(stream.sites(), [("parse", "L0460", 18, 28)]);
    assert_eq!(stream.status("parse"), "unsupported");
}

const CHECKOUT: &str = "protocol Checkout
  [buy] Customer -> Shop send order: 000001f4000000fa0000007d010201
  [buy] Shop -> Customer send stamped: 010301
  verify Customer: PASS
  verify Shop: PASS
";

#[test]
fn arrays_and_structures_pass_through_all_four_commands() {
    let ws = Workspace::new("aggregates");
    ws.write("checkout.mb", &example("checkout.mb"));
    let checked = ws.passes("check checkout.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test checkout.mb{engine}"));
        assert!(tested.ends_with("1 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run checkout.mb"), CHECKOUT);
    ws.passes("build checkout.mb --out o");
    assert_eq!(ws.passes("run o/Checkout"), CHECKOUT);
    let nested = ws.selected("o/Checkout").join("Checkout.manifest.json");
    let nested = fs::read_to_string(nested).unwrap();
    let layout = "\"type\": \"Order\", \"encoding\": \"{items: [u32-be; 3], \
                  receipt: {number: u16-be, paid: bool-u8}}\", \"len\": 15";
    assert!(nested.contains(layout), "{nested}");

    ws.change("checkout.mb", "[500, 250, 125]", "[500, 250, 126 +% 500]");
    let stream = ws.stream("run checkout.mb");
    assert_eq!(
        stream.sites(),
        [("execute", "V0002", 32, 9), ("execute", "V0002", 29, 19)]
    );

    ws.write(
        "entry.mb",
        "struct S { a: [u8; 2] }\npub fn f(s: [S; 3]) -> u8 { return s[0].a[1]; }\n",
    );
    assert!(ws.stream("check entry.mb").ok);
    let stream = ws.stream("check entry.mb --all");
    assert_eq!(stream.status("lower"), "unsupported");
    assert_eq!(
        stream.diagnostics[0].message,
        "unsupported parameter type `[S; 3]`"
    );
}

const RECOVERY: &str = "protocol Recovery
  [deal] Dealer -> Holder send first: 000100f2
  [deal] Dealer -> Collector send second: 000200b9
  [open] Holder -> Collector send first: 000100f2
  [open] Collector -> Dealer send opened: 002a
  verify Dealer: PASS
";

const GENERIC: &str = "import \"poly.mb\" as poly;
fn sum<const N: usize>(xs: [u64; N]) -> u64 {
    let mut total = 0u64;
    for i in 0..N { total = total + xs[i]; }
    return total;
}
pub fn six() -> u64 { return sum([1, 2, 3]); }
pub fn open<const N: usize>(xs: [u64; N]) -> u64 { return sum(xs); }
protocol Product {
    role A {}
    role B {}
    step send {
        A { let p = poly::mul(poly::of([1, 2]), poly::of([3, 0, 1])); let total = sum(p.coeffs); }
        A -> B: p;
        A -> B: total;
    }
    verify B { assert sum(p.coeffs) == total; }
}
test \"product\" { assert(poly::mul(poly::of([2]), poly::of([1, 5])).coeffs == [2, 10]); }
";

const GENERIC_MODULE: &str = "pub struct Poly<const N: usize> where N >= 1 { coeffs: [u64; N] }
pub fn of<const N: usize>(coeffs: [u64; N]) -> Poly<N> { return Poly { coeffs: coeffs }; }
pub fn mul<const N: usize, const M: usize>(a: Poly<N>, b: Poly<M>) -> Poly<N + M - 1> {
    let mut coeffs = [0u64; N + M - 1];
    for i in 0..N { for j in 0..M {
        coeffs[i + j] = coeffs[i + j] + a.coeffs[i] * b.coeffs[j];
    } }
    return of(coeffs);
}
";

const PRODUCT: &str = "protocol Product
  [send] A -> B send p: 0000000000000003000000000000000600000000000000010000000000000002
  [send] A -> B send total: 000000000000000c
  verify B: PASS
";

#[test]
fn generic_items_pass_through_all_four_commands() {
    let ws = Workspace::new("generics");
    ws.write("main.mb", GENERIC);
    ws.write("poly.mb", GENERIC_MODULE);
    let checked = ws.passes("check main.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test main.mb{engine}"));
        assert!(tested.ends_with("1 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run main.mb"), PRODUCT);
    ws.passes("build main.mb --out o");
    assert_eq!(ws.passes("run o/Product"), PRODUCT);
    let typed = ws.passes("inspect main.mb --ir");
    for line in [
        "struct poly.mb::Poly<4> { coeffs: [u64; 4] }",
        "function 2 sum<..> at main.mb:2:4",
        "function 2 sum<3>(xs: [u64; 3]) -> u64 at main.mb:2:4",
    ] {
        assert!(typed.lines().any(|l| l == line), "{line}: {typed}");
    }
    ws.passes("build main.mb --entry six --out o");
    let refused = ws.fails("build main.mb --entry open --out o", 1);
    assert!(refused.contains("`open` is generic"), "{refused}");

    ws.change("main.mb", "poly::of([2])", "poly::of([])");
    let stream = ws.stream("check main.mb");
    assert_eq!(stream.sites(), [("type", "L0215", 19, 35)]);
    ws.change("main.mb", "let mut total = 0u64;", "let mut total = 0u8;");
    let stream = ws.stream("check main.mb");
    assert_eq!(stream.sites()[0].1, "L0204");
    ws.write(
        "leak.mb",
        "pub fn f<const N: usize>(k: secret [u64; N]) -> u64 { if k[0] == 1 { return 1; } return 0; }",
    );
    let stream = ws.stream("check leak.mb");
    assert_eq!(stream.sites(), [("secrecy", "L0401", 1, 58)]);
}

const TYPE_PARAMETERS: &str = "import \"list.mb\" as list;
field F = 97;
struct Vote { by: F, yes: bool }
fn tally(votes: list::List<Vote, 2>) -> F {
    let mut sum: F = 0;
    for i in 0..2 { if votes.items[i].yes { sum = sum + votes.items[i].by; } }
    return sum;
}
pub fn last(x: u64) -> u64 { return list::reverse(list::of([x, 1])).items[1]; }
pub fn same<T>(x: T) -> T { return x; }
protocol Ballot {
    role A {}
    role B {}
    step send {
        A { let votes = list::of([Vote { by: 96, yes: true }, Vote { by: 2, yes: true }]); }
        A -> B: votes;
        B { let sum = tally(list::reverse(votes)); }
    }
    verify B { assert sum == 1 && same(votes.items[0]).by == 96; }
}
test \"lists\" { assert(last(7) == 7 && list::reverse(list::of([true, false])).items[1]); }
";

const LIST: &str = "pub struct List<T, const N: usize> { items: [T; N] }
pub fn of<T, const N: usize>(items: [T; N]) -> List<T, N> { return List { items: items }; }
pub fn reverse<T, const N: usize>(xs: List<T, N>) -> List<T, N> {
    let mut items = xs.items;
    for i in 0..N { items[i] = xs.items[N - 1 - i]; }
    return of(items);
}
";

const BALLOT: &str = "protocol Ballot
  [send] A -> B send votes: 60010201
  verify B: PASS
";

#[test]
fn type_parameters_pass_through_all_four_commands() {
    let ws = Workspace::new("type-parameters");
    ws.write("main.mb", TYPE_PARAMETERS);
    ws.write("list.mb", LIST);
    let checked = ws.passes("check main.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test main.mb{engine}"));
        assert!(tested.ends_with("1 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run main.mb"), BALLOT);
    ws.passes("build main.mb --out o");
    assert_eq!(ws.passes("run o/Ballot"), BALLOT);
    ws.passes("build main.mb --entry last --out o");
    let refused = ws.fails("build main.mb --entry same --out o", 1);
    assert!(refused.contains("`same` is generic"), "{refused}");
    let typed = ws.passes("inspect main.mb --ir");
    for line in [
        "struct list.mb::List<Vote, 2> { items: [Vote; 2] }",
        "function 1 pub list.mb::reverse<..> at list.mb:3:8",
    ] {
        assert!(typed.lines().any(|l| l == line), "{line}: {typed}");
    }

    ws.change("main.mb", "list::of([true, false])", "list::of([])");
    let stream = ws.stream("check main.mb");
    assert_eq!(stream.sites(), [("type", "L0213", 21, 53)]);
    ws.change("list.mb", "return of(items);", "return of(items + items);");
    let stream = ws.stream("check main.mb");
    assert_eq!(stream.sites()[0], ("type", "L0204", 6, 15));
}

#[test]
fn fields_pass_through_all_four_commands() {
    let ws = Workspace::new("fields");
    ws.write("shares.mb", &example("shares.mb"));
    let checked = ws.passes("check shares.mb --all");
    assert!(checked.ends_with("lower: passed\nverify: passed\n"));
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test shares.mb{engine}"));
        assert!(tested.ends_with("1 test(s) passed, 0 failed\n"));
    }
    assert_eq!(ws.passes("run shares.mb"), RECOVERY);
    ws.passes("build shares.mb --out o");
    assert_eq!(ws.passes("run o/Recovery"), RECOVERY);
    let nested = ws.selected("o/Recovery").join("Recovery.manifest.json");
    let nested = fs::read_to_string(nested).unwrap();
    for layout in [
        "\"type\": \"F\", \"encoding\": \"field-0x101-be\", \"len\": 2",
        "\"type\": \"Share\", \"encoding\": \"{x: field-0x101-be, y: field-0x101-be}\", \"len\": 4",
    ] {
        assert!(nested.contains(layout), "{nested}");
    }

    let source = example("shares.mb");
    ws.write("trap.mb", &source.replace("200, 2)", "200, 1)"));
    let stream = ws.stream("run trap.mb");
    assert_eq!(stream.sites(), [("execute", "V0001", 10, 12)]);
    let message = "`Collector_step_open_0` trapped: DivisionByZero";
    assert_eq!(stream.diagnostics[0].message, message);

    ws.write("literal.mb", &source.replace("= 42;", "= 257;"));
    let stream = ws.stream("check literal.mb");
    assert_eq!(stream.sites(), [("type", "L0425", 20, 29)]);
    ws.write("composite.mb", &source.replace("257u256;", "259u256;"));
    let stream = ws.stream("check composite.mb");
    assert_eq!(stream.sites()[0], ("type", "L0426", 1, 7));
}

#[test]
fn residues_pass_through_all_four_commands() {
    let ws = Workspace::new("residues");
    ws.write(
        "clock.mb",
        "import \"std/residue.mb\" as residue;
type Hour = residue::Residue<12>;
struct Shift { hours: [Hour; 2], late: bool }
protocol Clock {
    role Desk { let now: Hour = residue::Residue::reduce(11u8); }
    role Wall {}
    step tell {
        Desk {
            let shift = Shift { hours: [now, now + residue::Residue::reduce(3u8)], late: true };
        }
        Desk -> Wall: shift;
    }
    verify Wall { assert residue::Residue::value(shift.hours[1]) == 2; }
}
test \"wrap\" {
    let hour: Hour = residue::Residue::reduce(23u8);
    assert(residue::Residue::value(hour * hour) == 1);
}
",
    );
    ws.passes("check clock.mb --all");
    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test clock.mb{engine}"));
        assert!(tested.ends_with("1 test(s) passed, 0 failed\n"));
    }
    let transcript = ws.passes("run clock.mb");
    assert!(transcript.contains("Desk -> Wall send shift: 0b0201\n"));
    ws.passes("build clock.mb --out o");
    assert_eq!(ws.passes("run o/Clock"), transcript);
    let nested = ws.selected("o/Clock").join("Clock.manifest.json");
    let nested = fs::read_to_string(nested).unwrap();
    let layout = "\"encoding\": \"{hours: [residue-0xc-be; 2], late: bool-u8}\", \"len\": 3";
    assert!(nested.contains(layout), "{nested}");
}

#[test]
fn a_build_reads_messages_of_an_imported_field_and_a_field_named_bool() {
    let ws = Workspace::new("field-names");
    ws.write(
        "lib.mb",
        "pub field Q = 3329u256 encoding little_endian;\npub fn q() -> Q { return 258; }\n",
    );
    ws.write(
        "main.mb",
        "import \"lib.mb\" as lib;
field Bool = 17u256;
protocol P {
    role A {}
    role B {}
    step s {
        A { let x: Bool = 16; let q = lib::q(); }
        A -> B: x;
        A -> B: q;
    }
    verify B { assert x == 16 && q == lib::q(); }
}
",
    );
    let transcript =
        "protocol P\n  [s] A -> B send x: 10\n  [s] A -> B send q: 0201\n  verify B: PASS\n";
    assert_eq!(ws.passes("run main.mb"), transcript);
    ws.passes("build main.mb --out o");
    assert_eq!(ws.passes("run o/P"), transcript);
    let nested = ws.selected("o/P").join("P.manifest.json");
    let nested = fs::read_to_string(nested).unwrap();
    let layout = "\"type\": \"lib.mb::Q\", \"encoding\": \"field-0xd01-le\", \"len\": 2";
    assert!(nested.contains(layout), "{nested}");
}

#[test]
fn a_build_reads_messages_of_a_structure_named_bool() {
    let ws = Workspace::new("structure-names");
    ws.write(
        "main.mb",
        "struct Bool { a: bool, n: u8 }
protocol P {
    role A {}
    role B {}
    step s { A { let x = Bool { a: true, n: 7 }; } A -> B: x; }
    verify B { assert x.a && x.n == 7; }
}
",
    );
    let transcript = "protocol P\n  [s] A -> B send x: 0107\n  verify B: PASS\n";
    assert_eq!(ws.passes("run main.mb"), transcript);
    ws.passes("build main.mb --out o");
    assert_eq!(ws.passes("run o/P"), transcript);
}

const QUORUM: &str = "protocol Quorum
  [vote] Board -> Clerk send votes: 01000101
  [vote] Clerk -> Board send passed: 01
  verify Board: PASS
  verify Clerk: PASS
";

#[test]
fn a_role_and_a_test_share_a_packaged_or_a_local_module() {
    let ws = Workspace::new("packaged");
    let packaged = example("quorum.mb");
    let library = repo_root().join("lib/lang/collections/count.mb");
    fs::create_dir(ws.0.join("collections")).unwrap();
    ws.write(
        "collections/count.mb",
        &fs::read_to_string(library).unwrap(),
    );
    ws.write("quorum.mb", &packaged);
    ws.write("local.mb", &packaged.replace("\"std/", "\""));

    for engine in ["", " --interpreter"] {
        let tested = ws.passes(&format!("test quorum.mb{engine}"));
        assert!(tested.starts_with("ok: three of four votes approve ("));
        assert!(tested.ends_with("\nsummary: 1 test(s) passed, 0 failed\n"));
        let local = ws.passes(&format!("test local.mb{engine}"));
        assert_eq!(local, tested);
        let own = ws.passes(&format!("test collections/count.mb{engine}"));
        assert!(own.starts_with("ok: count_true: none to all of four flags ("));
    }
    for (root, out) in [("quorum.mb", "packaged"), ("local.mb", "near")] {
        ws.passes(&format!("check {root} --all"));
        assert_eq!(ws.passes(&format!("run {root}")), QUORUM);
        ws.passes(&format!("build {root} --out {out}"));
        assert_eq!(ws.passes(&format!("run {out}/Quorum")), QUORUM);
    }
}

#[test]
fn a_local_file_never_replaces_a_packaged_module() {
    let ws = Workspace::new("conflicting");
    let packaged = example("quorum.mb");
    for dir in ["collections", "std/collections"] {
        fs::create_dir_all(ws.0.join(dir)).unwrap();
        ws.write(
            &format!("{dir}/count.mb"),
            "pub fn count_true(flags: [bool; 4]) -> u64 { return 0; }\n",
        );
    }
    ws.write("quorum.mb", &packaged);
    ws.passes("test quorum.mb");
    assert_eq!(ws.passes("run quorum.mb"), QUORUM);

    for (root, prefix) in [("near.mb", "\""), ("nested.mb", "\"./std/")] {
        ws.write(root, &packaged.replace("\"std/", prefix));
        let stream = ws.stream(&format!("test {root}"));
        assert_eq!(stream.sites()[0], ("test", "V0002", 23, 5), "{root}");
        let stream = ws.stream(&format!("run {root}"));
        let failed = [("execute", "V0002", 19, 20), ("execute", "V0002", 18, 20)];
        assert_eq!(stream.sites(), failed, "{root}");
    }

    ws.write(
        "std/collections/extra.mb",
        "pub fn f() -> u8 { return 1; }\n",
    );
    ws.write(
        "missing.mb",
        "import \"std/collections/extra.mb\" as extra;\ntest \"t\" { assert extra::f() == 1; }\n",
    );
    let stream = ws.stream("test missing.mb");
    assert_eq!(stream.sites(), [("resolve", "L0440", 1, 1)]);
}

#[test]
fn f6_every_variant_is_enumerated_on_both_engines() {
    let ws = Workspace::new("enum-property");
    ws.write(
        "p.mb",
        "enum K { X, Y, Z }
property total(k: K, on: bool) {
    let n = match k { K::X => 1u8, K::Y => 2, K::Z => 3 };
    assert n > 0 && (on || k == k);
}
property small(k: K) { assert match k { K::X => true, K::Y => true, K::Z => false }; }
property byte(x: u8) { assert x == x; }
test \"other\" { assert K::X != K::Y; }
",
    );
    ws.passes("check p.mb --all");
    for engine in ["", " --interpreter"] {
        let out = ws.run(&format!("test p.mb{engine}"));
        assert_eq!(out.status.code(), Some(1), "{engine}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        for line in [
            "ok: total (all 6 case(s) of `k: K, on: bool`)\n",
            "ok: byte (all 256 case(s) of `x: u8`)\n",
            "summary: 1 test(s) passed, 0 failed; 2 of 3 property(s) exhaustive\n",
        ] {
            assert!(stdout.contains(line), "{engine}: {line}: {stdout}");
        }
        let stream = ws.stream(&format!("test p.mb{engine}"));
        let [failed] = &stream.diagnostics[..] else {
            panic!("{engine}: {stream:?}");
        };
        assert!(failed.message.contains("K::Z"), "{}", failed.message);
    }
}

#[test]
fn only_an_input_without_an_enumeration_is_blamed() {
    let ws = Workspace::new("mixed-property");
    let types = "field Q = 17u256; type Id = distinct Q; struct Row { q: Id }
enum Side { L, R }
enum Held { One(Id), None }
";
    let unchecked = |input: &str| {
        let reason = format!("inputs like `{input}` cannot be enumerated");
        let message = format!("property `mixed` is unchecked: {reason}");
        ("property", "L0460", message)
    };
    let unlowered = |ty: &str| {
        let message = format!("unsupported parameter type `{ty}`");
        ("lower", "L0462", message)
    };
    for (inputs, blamed, on_the_vm) in [
        ("o: Side, r: Row", "r: Row", unlowered("Row")),
        ("h: Held, o: Side, q: Q", "h: Held", unlowered("Held")),
        (
            "o: Side, b: [u8; 65537]",
            "b: [u8; 65537]",
            unchecked("b: [u8; 65537]"),
        ),
    ] {
        ws.write(
            "p.mb",
            &format!("{types}property mixed({inputs}) {{ assert o == o; }}\n"),
        );
        for (engine, expected) in [
            (" --profile researcher --gas 10000000", on_the_vm),
            (" --interpreter", unchecked(blamed)),
        ] {
            let (stage, code, message) = expected;
            let stream = ws.stream(&format!("test p.mb{engine}"));
            assert_eq!(stream.sites(), [(stage, code, 4, 10)], "{inputs}");
            assert_eq!(stream.diagnostics[0].message, message);
        }
    }
}

#[test]
fn a_property_makes_wide_payloads_from_every_variant() {
    let ws = Workspace::new("wide-enum-property");
    ws.write(
        "p.mb",
        "enum Side { Low, High }
fn made(s: Side, x: UInt<512>) -> Result<UInt<512>, Int<768>> {
    return match s { Side::Low => Result::Ok(x), Side::High => Result::Err(-1 - (x as Int<768>)) };
}
property kept(s: Side, x: UInt<512>) {
    assert match made(s, x) {
        Result::Ok(y) => s == Side::Low && y == x,
        Result::Err(y) => s == Side::High && y + 1 == -(x as Int<768>),
    };
}
",
    );
    ws.passes("check p.mb --all");
    for engine in ["", " --interpreter"] {
        let out = ws.run(&format!("test p.mb --samples 40{engine}"));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(
            stdout.contains("ok: kept (40 sample(s) passed)"),
            "{stdout}"
        );
        let stream = ws.stream(&format!("test p.mb --max-cases 9{engine}"));
        assert_eq!(stream.status("property"), "incomplete", "{stream:?}");
    }
}

const ADDITIVE: &str = "trait Additive {
    fn zero() -> Self;
    fn add(a: Self, b: Self) -> Self;
}
field F = 17u256;
impl Additive for F {
    fn zero() -> Self { return 0; }
    fn add(a: Self, b: Self) -> Self { return a + b; }
}
property additive_identity(x: F) {
    assert F::add(x, F::zero()) == x;
}
";

#[test]
fn c39_an_interface_property_covers_every_value_of_a_field() {
    let ws = Workspace::new("c39");
    ws.write("p.mb", ADDITIVE);
    ws.passes("check p.mb --all --profile default");
    for options in ["", " --max-cases 17"] {
        let (stream, property) = ws.property(options);
        assert!(stream.ok, "{stream:?}");
        assert_eq!(counts(&property), ("exhaustive", 17, 17, None));
        assert_eq!(property.domain.unwrap(), ["x: F from 0 to 16"]);
    }
    for engine in ["", " --interpreter"] {
        let passed = ws.passes(&format!("test p.mb{engine}"));
        let line = "ok: additive_identity (all 17 case(s) of `x: F`)\n";
        assert!(passed.contains(line), "{passed}");
    }

    let (stream, property) = ws.property(" --max-cases 16");
    assert_eq!(counts(&property), ("incomplete", 16, 16, None));
    let reason = "the case limit was reached; 16 of 17 case(s) completed";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.sites(), [("property", "V0006", 10, 10)]);

    ws.change("p.mb", "return 0;", "return 1;");
    let (stream, property) = ws.property("");
    assert_eq!(counts(&property), ("failed", 1, 0, Some(1)));
    assert_eq!(stream.sites(), [("property", "V0002", 11, 5)]);

    ws.write(
        "p.mb",
        &ADDITIVE.replace("return a + b;", "if a == 16 { return b; } return a + b;"),
    );
    let (stream, property) = ws.property("");
    assert_eq!(counts(&property), ("failed", 17, 16, Some(17)));
    let reason = "for x = 16, the assertion is false; 16 of 17 case(s) completed";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.sites(), [("property", "V0002", 11, 5)]);
}

#[test]
fn c72_a_pairing_equation_holds_and_the_pairing_is_bilinear() {
    let ws = Workspace::new("c72");
    ws.write("p.mb", &example("pairing.mb"));
    ws.passes("check p.mb --all --profile default");
    for engine in ["", " --interpreter"] {
        let passed = ws.passes(&format!("test p.mb{engine}"));
        for line in [
            "ok: signature equation",
            "ok: bilinear (all 121 case(s) of `a: Zr, b: Zr`)\n",
        ] {
            assert!(passed.contains(line), "{passed}");
        }
    }
    ws.passes("build p.mb --out out");
    for run in ["run p.mb", "run out/Signing"] {
        let transcript = ws.passes(run);
        for sent in ["key: 041708", "m: 03", "signature: 040426"] {
            let line = format!("Signer -> Checker send {sent}\n");
            assert!(transcript.contains(&line), "{transcript}");
        }
        assert!(
            transcript.contains("verify Checker: PASS\n"),
            "{transcript}"
        );
    }
    ws.change("p.mb", "f = f * line(t, p, at);", "f = f * f;");
    let failed = ws.stream("test p.mb");
    assert!(!failed.ok, "{failed:?}");
    assert_eq!(failed.status("property"), "failed", "{failed:?}");
}

#[test]
fn m25_an_opaque_message_passes_through_every_command() {
    let pairing = example("pairing.mb");
    let start = pairing.find("opaque struct Target").unwrap();
    let ws = Workspace::new("opaque");
    let source = format!(
        "{}protocol P {{
    role A {{ let p = 3 * Point::generator(); }}
    role B {{}}
    step s {{ A -> B: p; B {{ let q = p + p; let z = 10 * q + q; }} B -> A: q; }}
    step t {{ B -> A: z; }}
    verify A {{ assert q == p + p; }}
}}
",
        &pairing[..start]
    );
    ws.write("p.mb", &source);
    ws.passes("check p.mb --all --profile default");
    ws.passes("build p.mb --out out");
    for run in ["run p.mb --trace", "run out/P"] {
        let out = ws.run(run);
        assert!(!out.status.success(), "{run}");
        let stdout = String::from_utf8(out.stdout).unwrap();
        for line in [
            "A -> B send p: 040e24",
            "B -> A send q: ",
            "B -> A send z: NOT SENT",
        ] {
            assert!(stdout.contains(line), "{stdout}");
        }
        let traced = "    p = 040e24\n";
        assert_eq!(stdout.contains(traced), run.contains("trace"), "{stdout}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        let reason = "`z` holds an opaque value that its module does not encode";
        assert!(
            stderr.contains("M0903") && stderr.contains(reason),
            "{stderr}"
        );
    }
    let out = ws.run("run p.mb --tamper p");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("`p` cannot be tampered with"), "{stderr}");
}

#[test]
fn f5_a_complete_property_says_nothing_about_another_implementation() {
    let ws = Workspace::new("implementations");
    ws.write(
        "p.mb",
        "import \"std/algebra.mb\" as algebra;
field F = 17u256;
struct Less { v: F }
impl algebra::Additive for Less {
    fn zero() -> Self { return Less { v: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Less { v: a.v - b.v }; }
}
property library(x: F) { assert F::add(F::zero(), x) == x; }
property local(x: F) { assert Less::add(Less::zero(), Less { v: x }).v == x; }
",
    );
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test p.mb{engine}"));
        let [library, local] = &stream.properties[..] else {
            panic!("{stream:?}")
        };
        assert_eq!(counts(library), ("exhaustive", 17, 17, None));
        assert_eq!(counts(local), ("failed", 2, 1, Some(2)));
        let reason = "for x = 1, the assertion is false; 1 of 17 case(s) completed";
        assert_eq!(local.reason.as_deref(), Some(reason));
        assert_eq!(stream.sites(), [("property", "V0002", 9, 24)]);
    }
}

#[test]
fn m7_each_law_of_an_interface_is_its_own_property() {
    let ws = Workspace::new("laws");
    let law = |law: &str| {
        ws.write(
            "p.mb",
            &format!("import \"std/algebra.mb\" as algebra;\nfield F = 5u256;\nproperty {law}\n"),
        );
        ws.property("")
    };
    for (source, attempted, completed) in [
        (
            "associative(a: F, b: F, c: F) { assert F::add(F::add(a, b), c) == F::add(a, F::add(b, c)); }",
            125,
            125,
        ),
        (
            "distributive(a: F, b: F, c: F) { assert F::mul(a, F::add(b, c)) == F::add(F::mul(a, b), F::mul(a, c)); }",
            125,
            125,
        ),
        (
            "opposite(x: F) { assert F::add(x, F::neg(x)) == F::zero(); }",
            5,
            5,
        ),
        (
            "inverse(x: F) where x != F::zero() {
    assert match F::inverse(x) { Option::Some(y) => F::mul(x, y) == F::one(), Option::None => false };
}",
            5,
            4,
        ),
        (
            "integers(x: u8) { assert u8::add(x, u8::zero()) == x; }",
            256,
            256,
        ),
    ] {
        let (stream, property) = law(source);
        assert!(stream.ok, "{source}: {stream:?}");
        let expected = ("exhaustive", attempted, completed, None);
        assert_eq!(counts(&property), expected, "{source}");
    }

    let (stream, property) = law(
        "reordered(a: u8, b: u8) { assert u8::add(u8::add(a, 255), b) == u8::add(a, u8::add(255, b)); }",
    );
    assert_eq!(counts(&property), ("failed", 2, 1, Some(2)));
    let reason = property.reason.unwrap();
    let expected = "for a = 0, b = 1, it trapped: ArithmeticOverflow; ";
    assert!(reason.starts_with(expected), "{reason}");
    let site = stream.diagnostics[0].site.as_ref().unwrap();
    assert_eq!(site.path, "std/algebra.mb");
}

#[test]
fn a_large_field_runs_up_to_the_case_limit() {
    let ws = Workspace::new("large-field");
    let wide =
        "field F = 116861031711507117942968879996637373555345612423250313509121155759695164604417
    by { 2^240: 5, 3^2: 5, 7349: 2 };";
    let word = "\nfield F = 209162349037657851246956028887041 by { 2^100: 13 };";
    let sizes = ["at least 2^128", "209162349037657851246956028887041"];
    for (field, size) in [wide, word].into_iter().zip(sizes) {
        ws.write(
            "p.mb",
            &format!("{field}\nproperty square(x: F) {{ assert x * x != 9; }}\n"),
        );
        ws.passes("check p.mb --all --profile default");
        let (stream, property) = ws.property(" --max-cases 3");
        assert_eq!(counts(&property), ("incomplete", 3, 3, None));
        let reason = format!("the case limit was reached; 3 of {size} case(s) completed");
        assert_eq!(property.reason, Some(reason));
        assert_eq!(stream.sites(), [("property", "V0006", 3, 10)]);
        let (_, property) = ws.property("");
        assert_eq!(counts(&property), ("failed", 4, 3, Some(4)));
        let reason = format!("for x = 3, the assertion is false; 3 of {size} case(s) completed");
        assert_eq!(property.reason, Some(reason));
    }
}

#[test]
fn a_buffer_runs_out_of_bounds_and_memory_at_its_own_site() {
    let ws = Workspace::new("buffers");
    ws.write(
        "b.mb",
        "const NAME: bytes = b\"milky\";
fn doubled(b: bytes, n: u64) -> bytes {
    let mut out = b;
    for i in 0..n { out = out + out; }
    return out;
}
test \"grows\" { assert len(doubled(NAME, 3)) == 40 && doubled(NAME, 1)[5..10] == NAME; }
test \"slice\" { assert NAME[1..6] == NAME; }
test \"index\" { assert NAME[5] == 0; }
test \"memory\" { assert len(doubled(NAME, 40)) == 0; }
",
    );
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test b.mb{engine}"));
        let sites = stream.sites();
        let bounds = [("test", "V0001", 8, 23), ("test", "V0001", 9, 23)];
        assert_eq!(sites[..2], bounds, "{engine}");
        let [(_, code, line, _)] = sites[2..] else {
            panic!("{engine}: {sites:?}");
        };
        assert_eq!((code, line), ("V0001", 4), "{engine}");
    }
}

#[test]
fn a_buffer_has_no_entry_layout() {
    let ws = Workspace::new("buffer-entry");
    ws.write("b.mb", "pub fn whole(b: bytes) -> bytes { return b; }\n");
    ws.passes("check b.mb");
    for command in ["check b.mb --all", "build b.mb --entry whole --out o"] {
        let stream = ws.stream(command);
        assert_eq!(stream.status("lower"), "unsupported", "{command}");
        let messages: Vec<_> = (stream.diagnostics.iter())
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            messages,
            [
                "unsupported entry parameter `b`: a `bytes` has no fixed length",
                "unsupported entry result: a `bytes` has no fixed length",
            ],
            "{command}"
        );
    }
    assert!(!ws.0.join("o").exists());
    ws.write("p.mb", "property p(b: bytes) { assert b == b; }\n");
    let stream = ws.stream("test p.mb --interpreter");
    assert_eq!(stream.status("property"), "unsupported");
    let message = "property `p` is unchecked: inputs like `b: bytes` cannot be enumerated";
    assert_eq!(stream.diagnostics[0].message, message);
}

const COUNTER: &str = "import \"limits.mb\" as limits;

pub fn capped(x: u64) -> u64 {
    let mut out = x;
    if out > limits::MAX {
        out = limits::MAX;
    }
    return out;
}

protocol Counter {
    role Client {}
    role Server {}

    step first {
        Client { let start = 40u64; }
        Client -> Server: start;
        Server {
            let mut total = start;
            for i in 0..3 { total = total + limits::STEPS[i]; }
        }
    }
    step second {
        Server { if total > limits::MAX { total = capped(total); } }
        Server -> Client: total;
    }

    verify Client { assert total == limits::MAX; }
}

test \"capping\" {
    let mut x = 48u64;
    for i in 0..4 { x = x + 1; assert capped(x) == x || x > limits::MAX; }
}
";

const LIMITS: &str = "pub const MAX: u64 = LOW + 10;
const LOW: u64 = 40;
pub table STEPS: [u64; 3] = [1, 2, 30];
";

#[test]
fn statements_and_constants_pass_through_all_four_commands() {
    let w = Workspace::new("statements");
    w.write("counter.mb", COUNTER);
    w.write("limits.mb", LIMITS);
    w.passes("check counter.mb --all --profile default");
    w.passes("test counter.mb");
    w.passes("test counter.mb --interpreter");
    let transcript = w.passes("run counter.mb");
    assert!(
        transcript.contains("[second] Server -> Client send total: 0000000000000032\n"),
        "{transcript}"
    );
    assert!(transcript.contains("verify Client: PASS"), "{transcript}");
    w.passes("build counter.mb --out built");
    assert_eq!(w.passes("run built/Counter"), transcript);
    w.passes("build counter.mb --out built --entry capped");
    w.change("limits.mb", "30]", "3]");
    let failure = w.fails("run counter.mb", 1);
    assert!(failure.contains("total == limits::MAX"), "{failure}");
}

#[test]
fn an_overflow_is_reported_with_its_cause_and_site() {
    let ws = Workspace::new("overflow");
    let source = example("transfer.mb");
    ws.write("role.mb", &source.replace("2_000_000", "1_000_000"));
    let stream = ws.stream("run role.mb");
    assert_eq!(stream.sites(), [("execute", "V0001", 22, 24)]);
    assert_eq!(stream.status("execute"), "failed");
    assert_eq!(
        stream.diagnostics[0].message,
        "`Bank_step_pay_0` trapped: ArithmeticOverflow"
    );

    let max = u64::MAX;
    ws.write(
        "test.mb",
        &source.replace("(1, 258) == 1;", &format!("({max}, 2) == 1;")),
    );
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test test.mb{engine}"));
        assert_eq!(stream.sites(), [("test", "V0001", 2, 21)]);
        assert_eq!(
            stream.diagnostics[0].message,
            "the test trapped: ArithmeticOverflow"
        );
    }
}

#[test]
fn a_full_check_reports_what_a_plain_check_does_not() {
    let ws = Workspace::new("clash");
    let source = example("approval.mb") + "fn Server_verify() -> bool { return true; }\n";
    ws.write("approval.mb", &source);
    for command in ["check approval.mb", "test approval.mb"] {
        let stream = ws.stream(command);
        assert!(stream.ok, "{command}: {stream:?}");
        let [warning] = &stream.diagnostics[..] else {
            panic!("{command}: {stream:?}")
        };
        assert_eq!(warning.stage, "secrecy");
        assert!(warning.message.contains("role entries is unchecked"));
    }
    for command in ["check approval.mb --all", "run approval.mb"] {
        let stream = ws.stream(command);
        assert_eq!(stream.status("secrecy"), "passed");
        assert_eq!(stream.status("lower"), "unsupported");
        assert!(stream.diagnostics[0].message.contains("`Server_verify`"));
    }
    let out = ws.run("audit approval.mb");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "{}", text(&out));
}

#[test]
fn a_command_without_a_target_selects_nothing() {
    let ws = Workspace::new("select");
    ws.write(
        "lib.mb",
        "import \"rules.mb\" as rules;
fn hidden() -> bool { return true; }
pub fn shown(x: bool) -> bool { return rules::accepted(x) && hidden(); }
",
    );
    let stream = ws.stream("test lib.mb");
    let [.., lower, verify, test] = statuses(&stream)[..] else {
        panic!("{stream:?}")
    };
    assert_eq!((lower, verify, test), ("skipped", "skipped", "failed"));
    assert_eq!(stream.diagnostics[0].code, "L0461");
    for (command, code, message) in [
        ("run lib.mb", "L0461", "no protocol to run"),
        ("build lib.mb --out o", "L0461", "with --entry: `shown`"),
        (
            "build lib.mb --out o --entry hidden",
            "L0445",
            "`hidden` is private",
        ),
        (
            "build lib.mb --out o --entry accepted",
            "L0461",
            "no protocol or function `accepted`",
        ),
    ] {
        let stream = ws.stream(command);
        assert_eq!(stream.status("resolve"), "failed", "{command}");
        let d = &stream.diagnostics[0];
        assert_eq!(d.code, code, "{command}");
        assert!(d.message.contains(message), "{command}: {}", d.message);
    }
    assert!(!ws.0.join("o").exists());

    ws.passes("build lib.mb --out o --entry shown");
    let build = ws.selected("o/shown");
    let manifest = fs::read_to_string(build.join("build.json")).unwrap();
    let manifest = assert_build_manifest(&manifest);
    assert_eq!(manifest.get("kind").unwrap().str(), Ok("function"));
    let artifact = build.join("shown.mbvm").display().to_string();
    let run = ws.passes(&format!(
        "lower exec {artifact} --profile default --arg true"
    ));
    assert!(run.contains("result: true"), "{run}");
    let stream = ws.stream("run o/shown");
    assert_eq!(stream.status("verify"), "unsupported");

    ws.passes("build approval.mb --out o --entry Approval");
    assert_eq!(ws.passes("run o/Approval"), TRANSCRIPT);
}

const CAP_PROTOCOL: &str = "
protocol P {
    role A {}
    role B {}
    step s { A { let x = cap(12); } A -> B: x; }
    verify B { assert x == 10; }
}
";

#[test]
fn only_test_evaluates_a_property() {
    let ws = Workspace::new("unchecked");
    ws.write(
        "cap.mb",
        &format!("{}{CAP_PROTOCOL}", example("small_cap.mb")),
    );
    for command in ["check cap.mb", "build cap.mb --out o", "run cap.mb"] {
        let out = ws.run(command);
        assert!(out.status.success(), "{command}: {}", text(&out));
        let stdout = String::from_utf8(out.stdout).unwrap();
        let unchecked = "unchecked: property small_cap";
        assert!(stdout.lines().any(|l| l == unchecked), "{stdout}");
        assert!(!stdout.contains("unchecked: contract"), "{stdout}");
        assert_eq!(ws.stream(command).status("property"), "absent");
    }
    let out = ws.run("inspect cap.mb --ir");
    let ir = String::from_utf8(out.stdout).unwrap();
    for line in [
        "  called by property \"small_cap\" at cap.mb:7:12",
        "property small_cap(x: u8) at cap.mb:6:10",
        "  assert (cap(x) <= 0xa) at cap.mb:7:5",
    ] {
        assert!(ir.lines().any(|l| l == line), "{line}\n{ir}");
    }
}

impl Workspace {
    fn property(&self, options: &str) -> (Stream, Property) {
        let command = format!("test p.mb{options}");
        let vm = self.stream(&command);
        let mut interpreted = self.stream(&format!("{command} --interpreter"));
        assert_eq!(vm.properties, interpreted.properties, "{command}");
        assert_eq!(vm.sites(), interpreted.sites(), "{command}");
        assert_eq!(vm.status("property"), interpreted.status("property"));
        let property = interpreted.properties.remove(0);
        assert!(interpreted.properties.is_empty(), "{interpreted:?}");
        (vm, property)
    }
}

fn counts(property: &Property) -> (&str, u64, u64, Option<u64>) {
    (
        property.outcome.as_str(),
        property.attempted,
        property.completed,
        property.failure_attempt,
    )
}

#[test]
fn c15_only_a_complete_enumeration_is_exhaustive() {
    let ws = Workspace::new("c15");
    ws.write("p.mb", &example("small_cap.mb"));
    for options in [" --max-cases 256", " --max-cases 257", ""] {
        let (stream, property) = ws.property(options);
        assert!(stream.ok, "{stream:?}");
        assert_eq!(property.name, "small_cap");
        assert_eq!(counts(&property), ("exhaustive", 256, 256, None));
        assert_eq!(property.reason, None);
        assert_eq!(property.domain.unwrap(), ["x: u8 from 0 to 255"]);
    }
    let (stream, property) = ws.property(" --max-cases 255");
    assert_eq!(counts(&property), ("incomplete", 255, 255, None));
    assert_eq!(property.domain.unwrap(), ["x: u8 from 0 to 255"]);
    let reason = "the case limit was reached; 255 of 256 case(s) completed";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.status("property"), "incomplete");
    assert_eq!(stream.sites(), [("property", "V0006", 6, 10)]);
    for engine in ["", " --interpreter"] {
        let passed = ws.passes(&format!("test p.mb{engine}"));
        assert!(passed.contains("ok: small_cap (all 256 case(s) of `x: u8`)\n"));
        let summary = "summary: 1 test(s) passed, 0 failed; 1 of 1 property(s) exhaustive\n";
        assert!(passed.ends_with(summary), "{passed}");
        let out = ws.run(&format!("test p.mb --max-cases 255{engine}"));
        assert_eq!(out.status.code(), Some(1));
        let stdout = String::from_utf8(out.stdout).unwrap();
        assert!(stdout.contains(&format!("incomplete: property small_cap ({reason})\n")));
        assert!(!stdout.contains("ok: small_cap"), "{stdout}");
    }
}

#[test]
fn c17_quota_passes_its_test_and_its_property_for_every_input() {
    let ws = Workspace::new("c17");
    let source = example("quota.mb");
    ws.write("q.mb", &source);
    let transcript =
        "protocol Quota\n  [request] Desk -> Client send granted: 01\n  verify Client: PASS\n";
    let ran = ws.passes("run q.mb");
    assert!(ran.ends_with(transcript), "{ran}");
    ws.passes("build q.mb --out built");
    assert_eq!(ws.passes("run built/Quota"), transcript);
    let summary = "summary: 1 test(s) passed, 0 failed; 1 of 1 property(s) exhaustive";
    for engine in ["", " --interpreter"] {
        let passed = ws.passes(&format!("test q.mb --contracts{engine}"));
        assert!(passed.contains("ok: last available slot"), "{passed}");
        assert!(passed.contains("ok: limit (all 256 case(s) of `used: u8`)\n"));
        assert!(passed.contains(summary), "{passed}");
    }
    ws.write("q.mb", &source.replace("return used < 2;", "return true;"));
    for contracts in ["", " --contracts"] {
        let failed = ws.run(&format!("test q.mb{contracts}"));
        assert_eq!(failed.status.code(), Some(1));
        let stdout = String::from_utf8(failed.stdout).unwrap();
        assert!(stdout.contains("for used = 2,"), "{stdout}");
    }
}

#[test]
fn y12_a_run_names_the_counter_that_is_at_its_maximum() {
    let ws = Workspace::new("counter");
    let source = |first: &str| {
        format!(
            "protocol P {{\n    role A {{\n        state public n: Counter = {first};\n    }}\n    role B {{}}\n\
             \n    step s {{\n        A {{\n            set n = n + 1;\n        }}\n        A -> B: n;\n    }}\n}}\n"
        )
    };
    ws.write("p.mb", &source("257"));
    let transcript = "protocol P\n  [s] A -> B send n: 0000000000000102\n";
    assert_eq!(ws.passes("run p.mb"), transcript);
    ws.passes("build p.mb --out built");
    assert_eq!(ws.passes("run built/P"), transcript);
    ws.write("p.mb", &source("18446744073709551615"));
    let failure = ws.fails("run p.mb", 1);
    assert!(
        failure.contains("`A_step_s_0` rejected: a `Counter` is at its maximum"),
        "{failure}"
    );
    assert!(failure.contains("p.mb:9:21"), "{failure}");
}

#[test]
fn c16_a_false_assertion_reports_its_input_and_site() {
    let ws = Workspace::new("c16");
    let source = example("small_cap.mb");
    ws.write("p.mb", &source.replace("x > 10u8", "x > 11u8"));
    let (stream, property) = ws.property("");
    assert_eq!(counts(&property), ("failed", 12, 11, Some(12)));
    let reason = "for x = 11, the assertion is false; 11 of 256 case(s) completed";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.status("property"), "failed");
    assert_eq!(stream.sites(), [("property", "V0002", 7, 5)]);
    let [diagnostic] = &stream.diagnostics[..] else {
        panic!("{stream:?}")
    };
    assert_eq!(
        diagnostic.message,
        format!("property `small_cap` failed: {reason}")
    );
    let declared = &diagnostic.related[0];
    assert_eq!((declared.line, declared.column), (6, 10));
    let err = ws.fails("test p.mb", 1);
    assert!(err.contains("for x = 11, the assertion is false"), "{err}");
}

#[test]
fn c42_a_wrong_shape_names_both_dimensions_and_the_matrix() {
    let ws = Workspace::new("c42");
    ws.write(
        "totals.mb",
        "import \"std/linear.mb\" as linear;
pub type Weights = linear::Matrix<u64, 2, 3>;
pub fn weights() -> Weights {
    return linear::Matrix::from_rows([[1, 2, 3], [4, 5, 6]]);
}
pub fn totals<const R: usize, const C: usize>(
    a: linear::Matrix<u64, R, C>,
    x: linear::Vector<u64, C>
) -> linear::Vector<u64, R> {
    return linear::Matrix::apply(a, x);
}
",
    );
    let message = "type mismatch: expected `std/linear.mb::Vector<u64, 3>`, \
                   found `std/linear.mb::Vector<u64, 2>`";
    let declared = "`a` is a `std/linear.mb::Matrix<u64, 2, 3>`, declared here";
    let argument = "this argument is a `std/linear.mb::Matrix<u64, 2, 3>`";
    let vector = ("std/linear.mb", 3, 12);
    for (call, column, note, related) in [
        (
            "linear::Matrix::apply(a, x)",
            38,
            declared,
            vec![vector, ("p.mb", 4, 5)],
        ),
        (
            "linear::Matrix::apply(t::weights(), x)",
            49,
            argument,
            vec![vector, ("p.mb", 6, 35)],
        ),
        (
            "t::totals(a, x)",
            26,
            declared,
            vec![vector, ("p.mb", 4, 5), ("totals.mb", 6, 8)],
        ),
    ] {
        ws.write(
            "p.mb",
            &format!(
                "import \"std/linear.mb\" as linear;
import \"totals.mb\" as t;
test \"two totals\" {{
    let a: t::Weights = t::weights();
    let x: linear::Vector<u64, 2> = linear::Vector::from_array([1, 0]);
    let y = {call};
    assert(y == y);
}}
"
            ),
        );
        let stream = ws.stream("check p.mb");
        assert_eq!(stream.sites(), [("type", "L0204", 6, column)], "{call}");
        let diagnostic = &stream.diagnostics[0];
        assert_eq!(diagnostic.message, message);
        let found: Vec<_> = (diagnostic.related.iter())
            .map(|r| (r.path.as_str(), r.line, r.column))
            .collect();
        assert_eq!(found, related, "{call}");
        let human = ws.fails("check p.mb", 1);
        assert!(human.contains(note), "{human}");
    }
}

const CONTRACT_CAP: &str = "fn cap(x: u8) -> u8
    ensures result <= 10u8
{
    if x > 10u8 {
        return 10u8;
    }
    return x;
}

property small_cap(x: u8) {
    assert cap(x) <= 10u8;
}
";

#[test]
fn c16_a_false_postcondition_reports_its_input_and_return() {
    let ws = Workspace::new("c16_contract");
    ws.write("p.mb", CONTRACT_CAP);
    let (stream, property) = ws.property(" --contracts");
    assert!(stream.ok && property.contracts, "{stream:?}");
    assert_eq!(counts(&property), ("exhaustive", 256, 256, None));

    ws.change("p.mb", "x > 10u8", "x > 11u8");
    for (options, clause, sites) in [
        ("", "assertion", &[(11, 5), (10, 10)][..]),
        (
            " --contracts",
            "postcondition",
            &[(2, 5), (7, 5), (10, 10), (11, 12)],
        ),
    ] {
        let (_, property) = ws.property(options);
        assert_eq!(property.contracts, !options.is_empty());
        assert_eq!(counts(&property), ("failed", 12, 11, Some(12)));
        let reason = format!("for x = 11, the {clause} is false; 11 of 256 case(s) completed");
        assert_eq!(property.reason, Some(reason));
        for engine in ["", " --interpreter"] {
            let stream = ws.stream(&format!("test p.mb{options}{engine}"));
            let [diagnostic] = &stream.diagnostics[..] else {
                panic!("{stream:?}")
            };
            assert_eq!(diagnostic.code, "V0002");
            let found: Vec<_> = (diagnostic.site.iter().chain(&diagnostic.related))
                .map(|site| (site.line, site.column))
                .collect();
            assert_eq!(found, sites, "{options}{engine}");
        }
    }

    ws.change("p.mb", "x > 11u8", "x > 10u8");
    ws.change("p.mb", "result <= 10u8", "x != 206");
    let (_, property) = ws.property(&format!(" --contracts{}", samples(4)));
    assert!(property.contracts);
    assert_eq!(counts(&property), ("failed", 3, 2, Some(3)));
    let (_, property) = ws.property(&samples(4));
    assert_eq!(counts(&property), ("sampled", 4, 4, None));
}

#[test]
fn a_false_precondition_is_a_failure_and_never_an_excluded_input() {
    let ws = Workspace::new("precondition");
    ws.write(
        "lib.mb",
        "pub fn next(x: u8) -> u8\n    requires x < 200\n{\n    return x + 1;\n}\n",
    );
    for (root, attempt, excluded) in [
        (
            "property p(x: u8) where x > 2 { assert lib::next(x) > x; }\n",
            201,
            3,
        ),
        (
            "property p(x: u8) where lib::next(x) > 3 { assert x > 2; }\n",
            201,
            3,
        ),
    ] {
        ws.write("p.mb", &format!("import \"lib.mb\" as lib;\n{root}"));
        let (stream, property) = ws.property(" --contracts");
        let completed = attempt - 1 - excluded;
        assert_eq!(
            counts(&property),
            ("failed", attempt, completed, Some(attempt))
        );
        assert_eq!(property.excluded, excluded);
        let reason = property.reason.unwrap();
        let expected = "for x = 200, the precondition is false; ";
        assert!(reason.starts_with(expected), "{reason}");
        let diagnostic = &stream.diagnostics[0];
        let site = diagnostic.site.as_ref().unwrap();
        assert_eq!((site.path.as_str(), site.line), ("lib.mb", 2));
        let call = &diagnostic.related[0];
        assert_eq!((call.path.as_str(), call.line), ("p.mb", 2));

        let (_, property) = ws.property("");
        let reason = property.reason.unwrap();
        assert!(reason.starts_with("for x = 255, it trapped"), "{reason}");
    }

    let root = "property p(xs: [u8; 2]) { assert lib::next(xs[0]) > xs[0]; }\n";
    ws.write("p.mb", &format!("import \"lib.mb\" as lib;\n{root}"));
    let (_, property) = ws.property(&format!(" --contracts{}", samples(4)));
    assert_eq!(counts(&property), ("failed", 2, 1, Some(2)));
    let reason = property.reason.unwrap();
    let expected = "for xs = [206, 29], the precondition is false; ";
    assert!(reason.starts_with(expected), "{reason}");
}

#[test]
fn a_changed_rule_breaks_its_contract_before_its_property() {
    let ws = Workspace::new("quota");
    let quota = "fn available(used: u8) -> bool
    ensures result == (used < 2u8)
{
    return used < 2u8;
}
test \"last available slot\" { assert(available(1u8)); assert(!available(2u8)); }
property limit(used: u8) { assert available(used) == (used < 2u8); }
";
    ws.write("p.mb", quota);
    for options in ["", " --contracts"] {
        let (stream, property) = ws.property(options);
        assert!(stream.ok, "{stream:?}");
        assert_eq!(counts(&property), ("exhaustive", 256, 256, None));
    }
    ws.change("p.mb", "return used < 2u8;", "return true;");
    for (options, line) in [("", 7), (" --contracts", 2)] {
        let (stream, property) = ws.property(options);
        assert_eq!(counts(&property), ("failed", 3, 2, Some(3)));
        assert_eq!(stream.status("test"), "failed");
        let lines: Vec<_> = stream.sites().iter().map(|site| site.2).collect();
        assert_eq!(lines, [if line == 2 { 2 } else { 6 }, line]);
    }
}

const CONTRACT_PROTOCOL: &str = "pub fn half(x: u8) -> u8
    requires x != 7
    ensures result < 5
{
    return x / 2;
}
protocol P {
    role A {}
    role B {}
    step s { A { let x = half(8); } A -> B: x; }
    verify B { assert x == 4; }
}
";

#[test]
fn a_false_contract_rejects_an_entry_of_a_run_and_of_its_build() {
    let ws = Workspace::new("contract_run");
    ws.write("p.mb", CONTRACT_PROTOCOL);
    let sent = "protocol P\n  [s] A -> B send x: 04\n  verify B: PASS\n";
    assert_eq!(ws.passes("run p.mb --contracts"), sent);
    let unchecked = format!("unchecked: contract of half\n{sent}");
    assert_eq!(ws.passes("run p.mb"), unchecked);
    ws.passes("check p.mb --contracts --all --profile default");

    ws.passes("build p.mb --contracts --out o");
    let checking = ws.selected("o/P");
    assert_eq!(ws.passes("run o/P"), sent);
    let mode = |build: &Path| {
        let manifest = fs::read_to_string(build.join("build.json")).unwrap();
        let manifest = assert_build_manifest(&manifest);
        manifest.get("contracts").unwrap() == &json::Json::Bool(true)
    };
    assert!(mode(&checking));
    ws.passes("build p.mb --out o");
    assert_ne!(ws.selected("o/P"), checking);
    assert!(!mode(&ws.selected("o/P")));

    for (argument, assertion, clause, site) in [
        ("half(7)", "x == 3", "precondition", (2, 10, 26)),
        ("half(10)", "x == 5", "postcondition", (3, 5, 5)),
    ] {
        let changed = CONTRACT_PROTOCOL.replace("half(8)", argument);
        ws.write("p.mb", &changed.replace("x == 4", assertion));
        ws.passes("run p.mb");
        let stream = ws.stream("run p.mb --contracts");
        assert_eq!(stream.status("execute"), "failed");
        let rejected = &stream.diagnostics[0];
        let message = format!("`A_step_s_0` rejected: the {clause} of `half` is false");
        assert_eq!(
            (rejected.code.as_str(), &rejected.message),
            ("V0002", &message)
        );
        let (line, related_line, related_column) = site;
        assert_eq!(rejected.site.as_ref().unwrap().line, line);
        let related = &rejected.related[0];
        assert_eq!(
            (related.line, related.column),
            (related_line, related_column)
        );

        ws.passes("build p.mb --out o");
        ws.passes("run o/P");
        ws.passes("build p.mb --contracts --out o");
        let built = ws.stream("run o/P");
        let failure = &built.diagnostics[0];
        assert_eq!(failure.message, message);
        assert_eq!(failure.site, rejected.site);
        assert_eq!(failure.related, rejected.related);
    }
}

#[test]
fn a_false_contract_fails_the_check_over_the_whole_protocol() {
    let ws = Workspace::new("contract_global");
    let global = "verify { assert half(A.x + B.x - 1) == 3; }";
    ws.write(
        "p.mb",
        &CONTRACT_PROTOCOL.replace("verify B { assert x == 4; }", global),
    );
    assert!(ws.passes("run p.mb").ends_with("  verify: PASS\n"));
    let stream = ws.stream("run p.mb --contracts");
    let [rejected] = &stream.diagnostics[..] else {
        panic!("{stream:?}")
    };
    let expected = "the precondition of `half` is false";
    assert!(rejected.message.ends_with(expected), "{rejected:?}");
    assert_eq!(rejected.site.as_ref().unwrap().line, 2);
    assert_eq!(rejected.related[0].line, 11);
}

#[test]
fn a_built_function_checks_the_call_of_its_host() {
    let ws = Workspace::new("contract_entry");
    ws.write("p.mb", CONTRACT_PROTOCOL);
    for (mode, status) in [("", 0), (" --contracts", 2)] {
        ws.passes(&format!("build p.mb --out o --entry half{mode}"));
        let artifact = ws.selected("o/half").join("half.mbvm");
        let exec = |x: u8| {
            let artifact = artifact.display();
            ws.run(&format!(
                "lower exec {artifact} --profile default --arg {x}"
            ))
        };
        assert!(text(&exec(8)).contains("result: 4"));
        for x in [7, 10] {
            let out = exec(x);
            assert_eq!(out.status.success(), status == 0, "{x}: {}", text(&out));
        }
    }
}

const BOUNDED_SQUARE: &str = "property bounded_square(x: u8) where x <= 15u8 {
    let y = x * x;
    assert y <= 225u8;
}
";

#[test]
fn c37_excluded_inputs_count_towards_the_case_limit() {
    let ws = Workspace::new("c37");
    ws.write("p.mb", BOUNDED_SQUARE);
    let (stream, property) = ws.property(" --max-cases 256");
    assert!(stream.ok, "{stream:?}");
    assert_eq!(counts(&property), ("exhaustive", 256, 16, None));
    assert_eq!((property.excluded, property.reason), (240, None));

    let (stream, property) = ws.property(" --max-cases 16");
    assert_eq!(counts(&property), ("incomplete", 16, 16, None));
    let reason = "the case limit was reached; 16 of 256 case(s) completed";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.sites(), [("property", "V0006", 1, 10)]);

    let (_, property) = ws.property(" --max-cases 17");
    let reason = "the case limit was reached; 16 of 256 case(s) completed, 1 excluded";
    assert_eq!(property.reason.as_deref(), Some(reason));
    for engine in ["", " --interpreter"] {
        let passed = ws.passes(&format!("test p.mb{engine}"));
        let line = "ok: bounded_square (all 16 admissible case(s) of `x: u8`, 240 excluded)\n";
        assert!(passed.contains(line), "{passed}");
    }
    ws.passes("check p.mb --all --profile default");
}

#[test]
fn c38_without_its_filter_the_property_traps_at_sixteen() {
    let ws = Workspace::new("c38");
    ws.write("p.mb", &BOUNDED_SQUARE.replace(" where x <= 15u8", ""));
    let (stream, property) = ws.property("");
    assert_eq!(counts(&property), ("failed", 17, 16, Some(17)));
    let reason = property.reason.unwrap();
    assert!(reason.starts_with("for x = 16, it trapped: "), "{reason}");
    assert_eq!(stream.sites(), [("property", "V0001", 2, 13)]);
}

#[test]
fn a_filter_that_admits_nothing_is_an_empty_domain_only_after_every_input() {
    let ws = Workspace::new("empty");
    ws.write("p.mb", &BOUNDED_SQUARE.replace("x <= 15u8", "false"));
    let (stream, property) = ws.property("");
    assert_eq!(counts(&property), ("empty_domain", 256, 0, None));
    assert_eq!(property.excluded, 256);
    let reason = "the filter excluded all 256 case(s)";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.status("property"), "incomplete");
    assert_eq!(stream.sites(), [("property", "V0007", 1, 10)]);
    let out = ws.run("test p.mb");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let line = format!("empty_domain: property bounded_square ({reason})\n");
    assert!(stdout.contains(&line), "{stdout}");
    assert!(stdout.contains("0 of 1 property(s) exhaustive"), "{stdout}");

    let (stream, property) = ws.property(" --max-cases 255");
    assert_eq!(counts(&property), ("incomplete", 255, 0, None));
    let reason = "the case limit was reached; 0 of 256 case(s) completed, 255 excluded";
    assert_eq!(property.reason.as_deref(), Some(reason));
    assert_eq!(stream.sites(), [("property", "V0006", 1, 10)]);
}

#[test]
fn f3_an_enumeration_records_its_exact_bounds() {
    let ws = Workspace::new("bounds");
    ws.write(
        "p.mb",
        "field F = 17u256;
property two(x: i8, b: bool) where b { assert x == x; }
property none() { assert 1 < 2; }
property wide(x: u256) { assert x == x; }
property over(x: [F; 1]) { assert x == x; }
",
    );
    let signed = ["x: i8 from -128 to 127", "b: bool from false to true"];
    let last = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let wide = [format!("x: u256 from 0 to {last}")];
    let stream = ws.stream("test p.mb --interpreter --max-cases 512");
    let [two, none, unfinished, over] = &stream.properties[..] else {
        panic!("{stream:?}")
    };
    assert_eq!(counts(two), ("exhaustive", 512, 256, None));
    assert_eq!(two.domain.as_ref().unwrap(), &signed);
    assert_eq!(counts(none), ("exhaustive", 1, 1, None));
    assert_eq!(none.domain.as_deref(), Some(&[][..]));
    assert_eq!(counts(unfinished), ("incomplete", 512, 512, None));
    assert_eq!(unfinished.domain.as_ref().unwrap(), &wide);
    assert_eq!(counts(over), ("exhaustive", 17, 17, None));
    let array = ["x: [F; 1] from [0] to [16]"];
    assert_eq!(over.domain.as_ref().unwrap(), &array);
    let out = ws.run("test p.mb --interpreter --max-cases 512");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let passed = "ok: two (all 256 admissible case(s) of `x: i8, b: bool`, 256 excluded)
ok: none (all 1 case(s))
incomplete: property wide";
    assert!(stdout.starts_with(passed), "{stdout}");

    let stream = ws.stream(&format!("test p.mb{}", samples(4)));
    assert!(stream.ok, "{stream:?}");
    assert!(stream.properties.iter().all(|p| p.domain.is_none()));
}

#[test]
fn f3_every_value_of_a_small_array_runs_once_in_order() {
    let ws = Workspace::new("small_arrays");
    let values: Vec<_> = (0..16u32)
        .map(|x| {
            [8, 4, 2, 1]
                .map(|bit| (x & bit != 0).to_string())
                .join(", ")
        })
        .collect();
    let mut source = String::from("property all(xs: [bool; 4]) { assert xs == xs; }\n");
    for (at, value) in values.iter().enumerate() {
        source += &format!("property p{at}(xs: [bool; 4]) {{ assert xs != [{value}]; }}\n");
    }
    ws.write("p.mb", &source);
    ws.passes("check p.mb --all --profile default");
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test p.mb{engine}"));
        let (all, failed) = stream.properties.split_first().unwrap();
        assert_eq!(counts(all), ("exhaustive", 16, 16, None));
        let ends = "xs: [bool; 4] from [false, false, false, false] to [true, true, true, true]";
        assert_eq!(all.domain.as_deref(), Some(&[ends.to_string()][..]));
        assert_eq!(failed.len(), 16);
        for ((property, value), at) in failed.iter().zip(&values).zip(0..) {
            assert_eq!(counts(property), ("failed", at + 1, at, Some(at + 1)));
            let reason =
                format!("for xs = [{value}], the assertion is false; {at} of 16 case(s) completed");
            assert_eq!(property.reason, Some(reason));
        }
    }
    let out = ws.run("test p.mb --max-cases 16");
    let line = "ok: all (all 16 case(s) of `xs: [bool; 4]`)\n";
    assert!(text(&out).contains(line), "{}", text(&out));
}

#[test]
fn f3_structures_and_payloads_are_enumerated_on_both_engines() {
    let ws = Workspace::new("enumerated_aggregates");
    ws.write(
        "lib.mb",
        "pub field F = 3u256;\npub struct Row { on: [bool; 1], f: F, id: bool }\n",
    );
    let types = "import \"lib.mb\" as lib;
enum Shape { Dot, Line(i8, bool), In(Option<lib::Row>) }
struct Pair { shape: Shape, none: [u256; 0] }
fn weight(s: Shape) -> u64 {
    return match s {
        Shape::Dot => 0,
        Shape::Line(x, up) => 1 + ((x as i64 + 128) as u64) * 2 + select(up, 1, 0),
        Shape::In(row) => 513 + match row { Option::None => 0, Option::Some(r) => 1 },
    };
}
";
    // One dot, 256 * 2 lines, no row, and 2 * 3 * 2 rows.
    for (property, counted, shown) in [
        (
            "p(p: Pair) { assert weight(p.shape) < 515; }",
            ("exhaustive", 526, 526, None),
            None,
        ),
        (
            "p(p: Pair) { assert weight(p.shape) != 0; }",
            ("failed", 1, 0, Some(1)),
            Some("Shape::Dot"),
        ),
        (
            "p(p: Pair) { assert weight(p.shape) != 1; }",
            ("failed", 2, 1, Some(2)),
            Some("Shape::Line(-128, false)"),
        ),
        (
            "p(p: Pair) { assert weight(p.shape) != 512; }",
            ("failed", 513, 512, Some(513)),
            Some("Shape::Line(127, true)"),
        ),
        (
            "p(p: Pair) { assert weight(p.shape) != 513; }",
            ("failed", 514, 513, Some(514)),
            Some("Shape::In(Option<lib.mb::Row>::None)"),
        ),
        (
            "p(p: Pair) { assert weight(p.shape) != 514; }",
            ("failed", 515, 514, Some(515)),
            Some(
                "Shape::In(Option<lib.mb::Row>::Some(lib.mb::Row { on: [false], f: 0, id: false }))",
            ),
        ),
    ] {
        ws.write("p.mb", &format!("{types}property {property}\n"));
        let (stream, result) = ws.property("");
        assert_eq!(counts(&result), counted, "{property}: {stream:?}");
        let last = "Option<lib.mb::Row>::Some(lib.mb::Row { on: [true], f: 2, id: true })";
        let ends = format!(
            "p: Pair from Pair {{ shape: Shape::Dot, none: [] }} \
             to Pair {{ shape: Shape::In({last}), none: [] }}"
        );
        assert_eq!(result.domain, Some(vec![ends]));
        if let Some(shown) = shown {
            let first = format!("for p = Pair {{ shape: {shown}, none: [] }}, the assertion");
            let reason = result.reason.unwrap();
            assert!(reason.starts_with(&first), "{reason}");
        }
    }
    ws.write(
        "p.mb",
        "property p(x: Option<bool>, on: [bool; 2]) where on[1] {
    assert match x { Option::Some(b) => b == b, Option::None => true };
}
",
    );
    let (stream, result) = ws.property("");
    assert!(stream.ok, "{stream:?}");
    assert_eq!(counts(&result), ("exhaustive", 12, 6, None));
    assert_eq!(result.excluded, 6);
}

#[test]
fn f3_an_input_type_runs_on_every_value_or_on_none() {
    let ws = Workspace::new("every_value");
    for (ty, cases, ends) in [
        (
            "Option<bool>",
            3,
            "Option<bool>::None to Option<bool>::Some(true)",
        ),
        ("Bytes<1>", 256, r#"b"\x00" to b"\xff""#),
        ("[u256; 0]", 1, "[] to []"),
    ] {
        ws.write("p.mb", &format!("property p(x: {ty}) {{ assert true; }}\n"));
        let (stream, property) = ws.property(&format!(" --max-cases {cases}"));
        assert!(stream.ok, "{stream:?}");
        assert_eq!(counts(&property), ("exhaustive", cases, cases, None));
        assert_eq!(property.domain, Some(vec![format!("x: {ty} from {ends}")]));
    }
    ws.write("p.mb", "property p(x: Vec<bool, 1>) { assert true; }\n");
    let refused = ws.stream("test p.mb");
    assert_eq!(refused.sites(), [("lower", "L0462", 1, 10)]);
    assert!(refused.properties.is_empty(), "{refused:?}");
    let unchecked = ws.stream("test p.mb --interpreter");
    assert_eq!(unchecked.status("property"), "unsupported");
    assert_eq!(counts(&unchecked.properties[0]), ("unchecked", 0, 0, None));
}

#[test]
fn f3_a_type_with_too_many_cases_is_incomplete_and_never_sampled() {
    let ws = Workspace::new("many_cases");
    let types = "struct Row { a: u8, b: [u8; 3] }\nenum Held { No, One(Row) }\n";
    for (ty, total) in [
        ("[bool; 11]", "2048"),
        ("[u8; 4]", "4294967296"),
        ("Row", "4294967296"),
        ("Held", "4294967297"),
        ("[bool; 128]", "at least 2^128"),
        ("[Held; 9]", "at least 2^128"),
    ] {
        ws.write(
            "p.mb",
            &format!("{types}property p(x: {ty}) {{ assert x == x; }}\n"),
        );
        let (stream, property) = ws.property(" --max-cases 1000");
        assert_eq!(counts(&property), ("incomplete", 1000, 1000, None), "{ty}");
        let reason = format!("the case limit was reached; 1000 of {total} case(s) completed");
        assert_eq!(property.reason, Some(reason));
        assert_eq!(property.sampling, None);
        assert_eq!(stream.status("property"), "incomplete");
        assert_eq!(stream.sites(), [("property", "V0006", 3, 10)]);
    }
}

#[test]
fn o3_a_failure_never_shows_the_value_of_a_secret_input() {
    let ws = Workspace::new("secret_input");
    let items = "struct Key { k: secret u8, id: u8 }
fn is(x: secret u8, y: u8) -> bool { return declassify(x == y, \"the test may tell\"); }
";
    for (property, options, failed, reason) in [
        (
            "p(b: bool, x: secret u8) { assert b || !is(x, 11); }",
            String::new(),
            ("failed", 12, 11, Some(12)),
            "for b = false, x = <secret>, the assertion is false; 11 of 512 case(s) completed",
        ),
        (
            "p(x: Key, y: public u8) { assert !is(x.k, 44); }",
            samples(4),
            ("failed", 1, 0, Some(1)),
            "for x = Key { k: <secret>, id: 52 }, y = 206, the assertion is false; \
             0 of 4 case(s) completed",
        ),
    ] {
        ws.write("p.mb", &format!("{items}property {property}\n"));
        let (stream, result) = ws.property(&options);
        assert_eq!(counts(&result), failed);
        assert_eq!(result.reason.as_deref(), Some(reason));
        let expected = format!("property `p` failed: {reason}");
        assert_eq!(stream.diagnostics[0].message, expected);
        if let Some(domain) = result.domain {
            let bounds = ["b: bool from false to true", "x: secret u8 from 0 to 255"];
            assert_eq!(domain, bounds);
        }
    }
}

#[test]
fn o3_a_failure_never_shows_the_variant_of_an_enum_with_a_secret_payload() {
    let ws = Workspace::new("secret_payload");
    ws.write(
        "p.mb",
        "struct Key { k: secret bool, id: bool }
enum Slot { Empty, Full(Key) }
property p(id: bool, s: Slot) { assert id; }
property q(s: Slot, id: bool) { assert !id; }
",
    );
    for engine in ["", " --interpreter"] {
        let stream = ws.stream(&format!("test p.mb{engine}"));
        let reasons: Vec<_> = (stream.properties.iter())
            .map(|property| property.reason.as_deref().unwrap())
            .collect();
        let expected = [
            "for id = false, s = <secret>, the assertion is false; 0 of 10 case(s) completed",
            "for s = <secret>, id = true, the assertion is false; 1 of 10 case(s) completed",
        ];
        assert_eq!(reasons, expected);
    }
}

#[test]
fn o6_a_reader_rejects_counts_that_contradict_the_outcome() {
    let ws = Workspace::new("counts");
    ws.write("p.mb", BOUNDED_SQUARE);
    let valid = ws.passes("test p.mb --json");
    assert!(stream::read(&valid).unwrap().ok);
    for (from, to) in [
        ("\"attempted\":\"256\"", "\"attempted\":\"257\""),
        ("\"attempted\":\"256\"", "\"attempted\":\"0256\""),
        ("\"completed\":\"16\"", "\"completed\":\"15\""),
        ("\"excluded\":\"240\"", "\"excluded\":\"241\""),
        ("\"outcome\":\"exhaustive\"", "\"outcome\":\"empty_domain\""),
        ("\"outcome\":\"exhaustive\"", "\"outcome\":\"failed\""),
        ("\"outcome\":\"exhaustive\"", "\"outcome\":\"proved\""),
        ("\"last\":\"255\"", "\"last\":255"),
        (
            "\"reason\":null,\"v\":2",
            "\"reason\":null,\"smaller_input\":\"x = 1\",\"v\":2",
        ),
    ] {
        let changed = valid.replacen(from, to, 1);
        assert_ne!(changed, valid, "{from}");
        assert!(stream::read(&changed).is_err(), "{from} -> {to}");
    }
}

#[test]
fn a_filter_that_stops_is_a_failure_and_not_an_exclusion() {
    let ws = Workspace::new("filter_stops");
    let small = "fn small(x: u8) -> bool {\n    assert x < 20;\n    return x > 2;\n}\n";
    for (filter, attempt, excluded, site) in [
        ("x * x > 8", 17, 3, ("property", "V0001", 5, 25)),
        ("small(x)", 21, 3, ("property", "V0002", 2, 5)),
    ] {
        ws.write(
            "p.mb",
            &format!("{small}property p(x: u8) where {filter} {{ assert x > 2; }}\n"),
        );
        let (stream, property) = ws.property("");
        let completed = attempt - 1 - excluded;
        assert_eq!(
            counts(&property),
            ("failed", attempt, completed, Some(attempt)),
            "{filter}"
        );
        assert_eq!(property.excluded, excluded);
        assert_eq!(stream.status("property"), "failed");
        assert_eq!(stream.sites(), [site], "{filter}");
        let reason = property.reason.unwrap();
        assert!(
            reason.starts_with(&format!("for x = {}, ", attempt - 1)),
            "{reason}"
        );
        assert!(reason.ends_with(", 3 excluded"), "{reason}");
    }

    ws.write(
        "p.mb",
        "property p(a: bool, b: u8) where a != (b < 254) { assert !a || b != 255; }\n",
    );
    let (_, property) = ws.property("");
    assert_eq!(counts(&property), ("failed", 512, 255, Some(512)));
    assert_eq!(property.excluded, 256);
    let reason = property.reason.unwrap();
    assert!(reason.starts_with("for a = true, b = 255, "), "{reason}");
}

#[test]
fn a_property_over_a_structure_without_an_enumeration_is_never_a_pass() {
    let ws = Workspace::new("aggregate_property");
    ws.write(
        "p.mb",
        "type Id = distinct u8;\nstruct S { a: Id }\nproperty p(s: [S; 2]) { assert s[0].a.value >= 0; }\n",
    );
    let stream = ws.stream("test p.mb --interpreter");
    assert_eq!(counts(&stream.properties[0]), ("unchecked", 0, 0, None));
    assert_eq!(stream.properties[0].domain, None);
    assert_eq!(stream.status("property"), "unsupported");
    let message = &stream.diagnostics[0].message;
    assert!(message.contains("inputs like `s: [S; 2]`"), "{message}");
    let stream = ws.stream("test p.mb");
    assert!(!stream.ok && stream.properties.is_empty(), "{stream:?}");
    assert_eq!(stream.status("lower"), "unsupported");
}

#[test]
fn a_property_stops_at_the_first_failure_in_order() {
    let ws = Workspace::new("order");
    for (property, first, attempt) in [
        (
            "p(a: bool, b: u8) { assert !a || b < 2; }",
            "a = true, b = 2",
            259,
        ),
        (
            "p(b: u8, a: bool) { assert !a || b < 2; }",
            "b = 2, a = true",
            6,
        ),
        (
            "p(a: u8, b: u8) { assert a == 0 || b == 0; }",
            "a = 1, b = 1",
            258,
        ),
        (
            "p(a: u8, b: u8) { let c = a * b; assert c >= 0; }",
            "a = 2, b = 128",
            641,
        ),
        (
            "p(x: u256, y: u16) { assert y != 300; }",
            "x = 0, y = 300",
            301,
        ),
        ("p(x: i8) { assert -x != x; }", "x = -128", 1),
        (
            "p(x: i8, y: i8) { assert x < -127 || y < 0; }",
            "x = -127, y = 0",
            385,
        ),
    ] {
        ws.write("p.mb", &format!("property {property}\n"));
        let (_, result) = ws.property("");
        assert_eq!(
            counts(&result),
            ("failed", attempt, attempt - 1, Some(attempt)),
            "{property}"
        );
        let reason = result.reason.unwrap();
        assert!(reason.starts_with(&format!("for {first}, ")), "{reason}");
    }
    ws.write("p.mb", "property p() { assert 1 > 2; }\n");
    let (_, result) = ws.property("");
    let reason = "the assertion is false; 0 of 1 case(s) completed";
    assert_eq!(result.reason.as_deref(), Some(reason));
}

#[test]
fn a_trap_is_a_failure_at_the_imported_operation() {
    let ws = Workspace::new("trap");
    ws.write(
        "lib.mb",
        "pub fn square(x: u8) -> u8 {\n    return x * x;\n}\nproperty never(x: u8) { assert x > x; }\n",
    );
    ws.write(
        "p.mb",
        "import \"lib.mb\" as lib;\nproperty p(x: u8) { assert lib::square(x) >= x; }\n",
    );
    let (stream, property) = ws.property("");
    assert_eq!(property.name, "p");
    assert_eq!(counts(&property), ("failed", 17, 16, Some(17)));
    let reason = property.reason.unwrap();
    assert!(
        reason.starts_with("for x = 16, it trapped: ArithmeticOverflow;"),
        "{reason}"
    );
    let site = stream.diagnostics[0].site.as_ref().unwrap();
    assert_eq!(
        (site.path.as_str(), site.line, site.column),
        ("lib.mb", 2, 12)
    );
    let declared = &stream.diagnostics[0].related[0];
    assert_eq!((declared.path.as_str(), declared.line), ("p.mb", 2));
}

#[test]
fn an_unfinished_domain_is_never_exhaustive_or_sampled() {
    let ws = Workspace::new("unfinished");
    for (inputs, total) in [
        ("x: u32", "4294967296"),
        ("x: u64, b: bool", "36893488147419103232"),
        ("x: u256", "at least 2^128"),
    ] {
        ws.write(
            "p.mb",
            &format!("property p({inputs}) {{ assert x < 1000; }}"),
        );
        let (stream, property) = ws.property(" --max-cases 1000");
        assert_eq!(counts(&property), ("incomplete", 1000, 1000, None));
        assert!(property.reason.unwrap().contains(&format!("of {total} ")));
        assert!(!stream.ok);
    }

    let mut chain = String::from("fn f0(x: u8) -> bool { return x == x; }\n");
    for i in 1..300 {
        chain += &format!("fn f{i}(x: u8) -> bool {{ return f{}(x); }}\n", i - 1);
    }
    ws.write(
        "deep.mb",
        &format!("{chain}property p(x: u8) {{ assert x < 3 || f299(x); }}\n"),
    );
    for engine in [" --profile researcher --gas 2000", " --interpreter"] {
        let stream = ws.stream(&format!("test deep.mb{engine}"));
        assert_eq!(stream.status("property"), "incomplete");
        let property = &stream.properties[0];
        assert_eq!(counts(property), ("incomplete", 4, 3, None), "{property:?}");
        let reason = property.reason.as_ref().unwrap();
        assert!(reason.starts_with("for x = 3, it "), "{reason}");
        assert!(reason.ends_with("; 3 of 256 case(s) completed"), "{reason}");
    }
}

const ZERO_SEED: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

fn samples(requested: u64) -> String {
    format!(" --samples {requested} --seed {ZERO_SEED}")
}

#[test]
fn c53_uniform_v1_draws_the_specified_values() {
    let ws = Workspace::new("c53");
    for (ty, drawn) in [
        ("u8", ["44", "52", "206", "29"]),
        ("F", ["12", "14", "3", "12"]),
        ("i8", ["-84", "-76", "78", "-99"]),
        ("[u8; 1]", ["[44]", "[52]", "[206]", "[29]"]),
    ] {
        let source = |assertion: &str| {
            format!("field F = 17u256;\nproperty p(x: {ty}) {{ assert {assertion}; }}\n")
        };
        let known: Vec<_> = drawn.iter().map(|value| format!("x == {value}")).collect();
        ws.write("p.mb", &source(&known.join(" || ")));
        let (stream, property) = ws.property(&samples(4));
        assert!(stream.ok, "{stream:?}");
        assert_eq!(counts(&property), ("sampled", 4, 4, None), "{ty}");
        let sampling = Sampling {
            seed: ZERO_SEED.to_string(),
            requested: 4,
        };
        assert_eq!(property.sampling, Some(sampling));
        for (at, value) in drawn.iter().enumerate() {
            let first = drawn.iter().position(|v| v == value).unwrap() as u64;
            ws.write("p.mb", &source(&format!("x != {value}")));
            let (stream, property) = ws.property(&samples(at as u64 + 1));
            let failed = ("failed", first + 1, first, Some(first + 1));
            assert_eq!(counts(&property), failed, "{ty} {value}");
            let reason = format!(
                "for x = {value}, the assertion is false; {first} of {} case(s) completed",
                at + 1
            );
            assert_eq!(property.reason, Some(reason));
            assert_eq!(
                stream.sites(),
                [("property", "V0002", 2, 19 + ty.len() as u64)]
            );
        }
    }
}

#[test]
fn c54_every_property_starts_the_stream_again() {
    let ws = Workspace::new("c54");
    let pair = "property pair(b: bool, x: u8) { assert b || x != 52; }\n";
    let other = "property other(x: u32) { assert x == x; }\n";
    for (source, at) in [(format!("{pair}{other}"), 0), (format!("{other}{pair}"), 1)] {
        ws.write("p.mb", &source);
        for engine in ["", " --interpreter"] {
            let stream = ws.stream(&format!("test p.mb{}{engine}", samples(4)));
            let property = &stream.properties[at];
            assert_eq!(counts(property), ("failed", 1, 0, Some(1)));
            let reason = property.reason.as_ref().unwrap();
            assert!(reason.starts_with("for b = false, x = 52, "), "{reason}");
            assert_eq!(counts(&stream.properties[1 - at]), ("sampled", 4, 4, None));
        }
    }
}

#[test]
fn c55_excluded_samples_are_counted_and_never_refilled() {
    let ws = Workspace::new("c55");
    ws.write("p.mb", &BOUNDED_SQUARE.replace("x <= 15u8", "false"));
    let (stream, property) = ws.property(&samples(4));
    assert_eq!(counts(&property), ("incomplete", 4, 0, None));
    assert_eq!(property.excluded, 4);
    assert_eq!(property.reason.as_deref(), Some("no_admissible_sample"));
    assert_eq!(stream.status("property"), "incomplete");
    assert_eq!(stream.sites(), [("property", "V0006", 1, 10)]);
    ws.fails(&format!("test p.mb{}", samples(4)), 1);

    ws.write("p.mb", &BOUNDED_SQUARE.replace("x <= 15u8", "x < 50"));
    let (stream, property) = ws.property(&samples(4));
    assert_eq!(counts(&property), ("failed", 1, 0, Some(1)));
    assert_eq!(stream.sites(), [("property", "V0001", 2, 13)]);

    ws.write(
        "p.mb",
        "property small(x: u8) where x < 50 { assert x < 45; }\n",
    );
    let (stream, property) = ws.property(&samples(4));
    assert!(stream.ok, "{stream:?}");
    assert_eq!(counts(&property), ("sampled", 4, 2, None));
    assert_eq!((property.excluded, property.reason), (2, None));
    let passed = ws.passes(&format!("test p.mb{}", samples(4)));
    let expected = format!(
        "ok: small (2 sample(s) passed, 2 excluded)\nsummary: 0 test(s) passed, 0 failed; \
         1 of 1 property(s) sampled by uniform-v1 with seed {ZERO_SEED}\n"
    );
    assert_eq!(passed, expected);
}

#[test]
fn c56_a_sampling_request_is_checked_before_the_source_is_read() {
    let ws = Workspace::new("c56");
    for (options, message) in [
        (
            "--samples 4 --sampler uniform-v2",
            "unknown sampler `uniform-v2`",
        ),
        ("--sampler uniform-v2", "unknown sampler `uniform-v2`"),
        ("--sampler uniform-v1", "need --samples"),
        (&format!("--seed {ZERO_SEED}"), "need --samples"),
        ("--samples 4 --seed 0x00", "64 lowercase hex digits"),
        ("--samples 4 --max-cases 4", "`--max-cases` limits"),
        ("--samples 0", "--samples needs a positive integer, got `0`"),
        (
            "--samples 18446744073709551616",
            "--samples needs a positive integer",
        ),
    ] {
        let out = ws.run(&format!("test absent.mb --json {options}"));
        assert_eq!(out.status.code(), Some(1), "{options}");
        assert!(out.stdout.is_empty(), "{options}");
        assert!(text(&out).contains(message), "{options}: {}", text(&out));
    }
}

#[test]
fn c59_a_sample_record_needs_its_seed() {
    let ws = Workspace::new("c59");
    ws.write("p.mb", &example("small_cap.mb"));
    let command = format!("test p.mb --json{}", samples(4));
    let valid = ws.passes(&command);
    assert!(stream::read(&valid).unwrap().ok);
    for (from, to) in [
        (format!(",\"seed\":\"{ZERO_SEED}\""), ""),
        ("\"mode\":\"sample\"".to_string(), "\"mode\":\"enumerate\""),
        (
            "\"outcome\":\"sampled\"".to_string(),
            "\"outcome\":\"exhaustive\"",
        ),
        ("\"requested\":\"4\"".to_string(), "\"requested\":\"5\""),
        ("\"uniform-v1\"".to_string(), "\"uniform-v2\""),
    ] {
        let changed = valid.replacen(&from, to, 1);
        assert_ne!(changed, valid, "{from}");
        assert!(stream::read(&changed).is_err(), "{from} -> {to}");
    }
}

#[test]
fn a_failing_sample_is_reported_with_a_smaller_input_that_fails_at_the_same_site() {
    let ws = Workspace::new("smaller_input");
    let low = "fn low(x: u64) -> bool { assert x < 10; return true; }\n";
    for (items, property, smaller) in [
        ("", "p(x: u64) { assert x < 1000; }", "x = 1000"),
        (
            "",
            "p(x: u64) where (x % 2 == 1) { assert x < 1000; }",
            "x = 1001",
        ),
        (
            "",
            "p(x: u64) { if x < 5000 { assert x < 100; } assert x < 5000; }",
            "x = 5000",
        ),
        (
            low,
            "p(x: u64) { if x >= 100 { assert low(x); } assert low(x); }",
            "x = 100",
        ),
        ("", "p(x: u8) { let y = x + 240; assert y == y; }", "x = 16"),
        (
            "enum E { A, B }\nstruct S { xs: [u8; 2], e: E }\n",
            "p(s: S) { assert s.xs[0] < 9; }",
            "s = S { xs: [9, 0], e: E::A }",
        ),
    ] {
        ws.write("p.mb", &format!("{items}property {property}\n"));
        let (stream, found) = ws.property(&samples(4));
        assert!(!stream.ok);
        assert_eq!(found.outcome, "failed", "{property}");
        assert_eq!(found.smaller_input.as_deref(), Some(smaller), "{property}");
        assert_eq!(ws.property(&samples(4)).1, found);
    }
}

#[test]
fn a_smaller_input_never_gives_away_a_secret_one() {
    let ws = Workspace::new("smaller_input_secret");
    let below = "fn below(x: secret u32, y: secret u32) -> bool {
    return declassify(((x as u64) -% (y as u64)) >> 63 == 1, \"one bit\");
}
";
    let account = "struct Account { pin: u32, limit: u32 }\n";
    let hidden = account.replace("pin: ", "pin: secret ");
    for (items, property, smaller) in [
        (
            account,
            "p(a: Account, x: u32) { assert below(x, a.pin); }",
            Some("a = Account { pin: 0, limit: 0 }, x = 0"),
        ),
        (
            &hidden,
            "p(a: Account, x: u32) { assert below(x, a.pin); }",
            None,
        ),
        (
            &hidden,
            "p(x: u32, a: [Account; 1]) { assert x < 9; }",
            None,
        ),
        ("", "p(x: u32, k: secret u32) { assert below(x, k); }", None),
    ] {
        ws.write("p.mb", &format!("{below}{items}property {property}\n"));
        let (_, found) = ws.property(&samples(8));
        assert_eq!(found.outcome, "failed", "{property}");
        assert_eq!(found.smaller_input.as_deref(), smaller, "{property}");
        let output = text(&ws.run(&format!("test p.mb{}", samples(8))));
        assert_eq!(output.contains("smaller"), smaller.is_some(), "{output}");
    }
}

#[test]
fn the_search_for_a_smaller_input_ends_when_it_has_used_its_gas_or_fuel() {
    let ws = Workspace::new("smaller_input_work");
    for (len, smaller) in [
        (10, Some("x = [44, 52, 206, 29], y = 1000")),
        (1_000_000, None),
    ] {
        ws.write(
            "p.mb",
            &format!(
                "fn copy(y: u64) -> u64 {{ let ys = [y; {len}]; return ys[7]; }}
property p(x: [u8; 4], y: u64) {{
    let is_drawn = x == [44, 52, 206, 29];
    if !is_drawn {{ assert copy(y) == y; }}
    assert !is_drawn || y < 1000;
}}
"
            ),
        );
        let (_, found) = ws.property(&samples(1));
        assert_eq!(counts(&found), ("failed", 1, 0, Some(1)));
        assert_eq!(found.smaller_input.as_deref(), smaller, "{len}");
    }
}

#[test]
fn the_search_for_a_smaller_input_changes_no_count_and_no_reason() {
    let ws = Workspace::new("smaller_input_counts");
    let source = "property p(x: u8) where (x != 44 && x != 52) { assert x < 200; }\n";
    ws.write("p.mb", source);
    let (stream, found) = ws.property(&samples(4));
    assert_eq!(counts(&found), ("failed", 3, 0, Some(3)));
    assert_eq!(found.excluded, 2);
    let reason = "for x = 206, the assertion is false; 0 of 4 case(s) completed, 2 excluded";
    assert_eq!(found.reason.as_deref(), Some(reason));
    assert_eq!(found.smaller_input.as_deref(), Some("x = 200"));
    let message = format!("property `p` failed: {reason}");
    assert_eq!(stream.diagnostics[0].message, message);
    let json = ws.run(&format!("test p.mb --json{}", samples(4)));
    assert_eq!(text(&json).matches("smaller").count(), 1);
    let out = ws.run(&format!("test p.mb{}", samples(4)));
    let ended = format!("FAIL p ({reason})\nsummary: 0 test(s) passed, 0 failed; ")
        + &format!("0 of 1 property(s) sampled by uniform-v1 with seed {ZERO_SEED}\n");
    assert_eq!(String::from_utf8(out.stdout).unwrap(), ended);
    let report = format!(
        "seed: {ZERO_SEED}
error[V0002]: {message}
  --> p.mb:1:48
   |
 1 | {source}   |                                                ^^^^^^^^^^^^^^
   = note: `p` is declared here (p.mb:1:10)
   = note: a smaller input fails at the same site: x = 200
property failed
"
    );
    assert_eq!(String::from_utf8(out.stderr).unwrap(), report);
    let (_, enumerated) = ws.property("");
    assert_eq!(counts(&enumerated), ("failed", 201, 198, Some(201)));
    assert_eq!(enumerated.smaller_input, None);
}

#[test]
fn no_smaller_input_is_reported_without_one_that_fails_in_the_body() {
    let ws = Workspace::new("no_smaller_input");
    let small = "fn small(x: u8) -> bool { assert x < 4; return true; }\n";
    for (items, property) in [
        ("", "p(x: u8) { assert x != 44; }"),
        (
            "",
            "p(x: u8) { if x < 44 { assert false; } assert x > 44; }",
        ),
        ("", "p() { assert false; }"),
        ("", "p(x: u8) where (x + 240 > 0) { assert true; }"),
        (small, "p(x: u8) where (small(x)) { assert true; }"),
    ] {
        ws.write("p.mb", &format!("{items}property {property}\n"));
        let (_, found) = ws.property(&samples(4));
        assert_eq!(counts(&found), ("failed", 1, 0, Some(1)), "{property}");
        assert_eq!(found.smaller_input, None, "{property}");
        let output = text(&ws.run(&format!("test p.mb{}", samples(4))));
        assert!(!output.contains("smaller"), "{output}");
    }
}

#[test]
fn a_covered_domain_stays_sampled_and_an_omitted_seed_is_reported() {
    let ws = Workspace::new("resampled");
    ws.write(
        "p.mb",
        "property p(a: bool) { assert a || !a; }\nproperty q() { assert 1 < 2; }\n",
    );
    let command = "test p.mb --json --samples 64";
    let first = ws.passes(command);
    let stream = stream::read(&first).unwrap();
    for property in &stream.properties {
        assert_eq!(counts(property), ("sampled", 64, 64, None));
    }
    let seed = &stream.properties[0].sampling.as_ref().unwrap().seed;
    assert_eq!(ws.passes(&format!("{command} --seed {seed}")), first);
}

#[test]
fn structures_and_arrays_are_drawn_in_declaration_and_index_order() {
    let ws = Workspace::new("sampled_aggregates");
    ws.write(
        "lib.mb",
        "pub field F = 17u256;\npub struct Row { a: u8, f: F, on: [bool; 2] }\n",
    );
    ws.write(
        "p.mb",
        "import \"lib.mb\" as lib;
struct Pair { row: lib::Row, tag: [u8; 0] }
property p(pair: Pair, n: [u16; 1]) where pair.row.on[0] {
    let twice = pair.row.f + pair.row.f;
    assert twice != 11 || n[0] != 15235 || pair.row.a != 44;
}
",
    );
    let (stream, property) = ws.property(&samples(1));
    assert_eq!(counts(&property), ("failed", 1, 0, Some(1)));
    let reason = property.reason.unwrap();
    let row = "Row { a: 44, f: 14, on: [true, false] }";
    assert!(
        reason.contains(row) && reason.contains("n = [15235]"),
        "{reason}"
    );
    assert_eq!(stream.sites(), [("property", "V0002", 5, 5)]);
}

#[test]
fn an_input_without_a_uniform_choice_is_unchecked_on_both_engines() {
    let ws = Workspace::new("unsampled");
    for (ty, check) in [
        ("bytes", "len(x) >= 0"),
        ("Checked<u8>", "x.ok || !x.ok"),
        ("[u8; 100000]", "x[0] >= 0"),
    ] {
        ws.write(
            "p.mb",
            &format!("property p(x: {ty}) {{ assert {check}; }}\nproperty q(x: u8) {{ assert x >= 0; }}\n"),
        );
        for engine in ["", " --interpreter"] {
            let stream = ws.stream(&format!("test p.mb{}{engine}", samples(4)));
            assert_eq!(counts(&stream.properties[0]), ("unchecked", 0, 0, None));
            let reason = format!("inputs like `x: {ty}` cannot be sampled");
            assert_eq!(stream.properties[0].reason, Some(reason));
            assert_eq!(counts(&stream.properties[1]), ("sampled", 4, 4, None));
            assert_eq!(stream.status("property"), "unsupported");
            assert_eq!(stream.sites(), [("property", "L0460", 1, 10)]);
        }
    }
}

#[test]
fn a_failed_test_does_not_hide_the_properties() {
    let ws = Workspace::new("both");
    let source = example("small_cap.mb");
    ws.write("p.mb", &source.replace("cap(200) == 10", "cap(200) == 11"));
    let (stream, property) = ws.property("");
    assert_eq!(stream.status("test"), "failed");
    assert_eq!(stream.status("property"), "passed");
    assert_eq!(counts(&property), ("exhaustive", 256, 256, None));
    assert!(!stream.ok);

    for limit in ["0", "-1", "many", "18446744073709551616"] {
        let command = format!("test absent.mb --json --max-cases {limit}");
        let out = ws.run(&command);
        assert_eq!(out.status.code(), Some(1), "{command}");
        assert!(out.stdout.is_empty(), "{command}");
        let expected = format!("error: --max-cases needs a positive integer, got `{limit}`");
        assert!(text(&out).contains(&expected), "{}", text(&out));
    }
}

#[test]
fn the_selected_stages_follow_the_items_of_the_root() {
    let ws = Workspace::new("selection");
    let source = example("small_cap.mb");
    let without_test = source.split("test ").next().unwrap();
    ws.write("cap.mb", without_test);
    let stream = ws.stream("test cap.mb");
    assert!(stream.ok, "{stream:?}");
    assert_eq!(
        (stream.status("test"), stream.properties.len()),
        ("absent", 1)
    );

    let import = "import \"cap.mb\" as lib;\n";
    ws.write(
        "root.mb",
        &format!("{import}test \"t\" {{ assert lib::cap(11) == 10; }}\n"),
    );
    let stream = ws.stream("test root.mb");
    assert!(stream.ok && stream.properties.is_empty(), "{stream:?}");
    assert_eq!(stream.status("property"), "absent");
    let out = ws.run("check root.mb");
    assert!(!String::from_utf8(out.stdout).unwrap().contains("unchecked"));

    ws.write(
        "effect.mb",
        "property p(x: u8) { assert random(u8) == x; }\n",
    );
    let stream = ws.stream("test effect.mb");
    assert_eq!(stream.status("type"), "passed");
    assert_eq!(stream.status("effects"), "failed");
    assert_eq!(stream.status("property"), "skipped");
    assert_eq!(stream.sites(), [("effects", "L0464", 1, 28)]);
}

#[test]
fn a_build_records_its_inputs_and_repeats_exactly() {
    let ws = Workspace::new("manifest");
    ws.passes("build approval_imported.mb --out o");
    let first = ws.files("o");
    let build = ws.selected("o/Approval");
    let text = fs::read_to_string(build.join("build.json")).unwrap();
    let manifest = assert_build_manifest(&text);
    assert_eq!(manifest.get("language").unwrap().str(), Ok("milkybar-0.1"));
    let digests = |key: &str| -> Vec<(String, String)> {
        (manifest.get(key).unwrap().arr().unwrap().iter())
            .map(|f| {
                let field = |k| f.get(k).unwrap().str().unwrap().to_string();
                (field("path"), field("sha256"))
            })
            .collect()
    };
    let expected = |dir: &Path, names: &[&str]| -> Vec<(String, String)> {
        (names.iter())
            .map(|n| (n.to_string(), sha256_hex(&fs::read(dir.join(n)).unwrap())))
            .collect()
    };
    assert_eq!(
        digests("sources"),
        expected(&ws.0, &["approval_imported.mb", "rules.mb"])
    );
    assert_eq!(
        digests("files"),
        expected(
            &build,
            &[
                "Approval.manifest.json",
                "Client.mbvm",
                "Client.mbvm.Client_step_submit_0.manifest.json",
                "Client.mbvm.map.json",
                "Server.mbvm",
                "Server.mbvm.Server_step_submit_0.manifest.json",
                "Server.mbvm.Server_verify.manifest.json",
                "Server.mbvm.map.json",
            ]
        )
    );
    ws.passes("build approval_imported.mb --out o");
    assert_eq!(ws.files("o"), first);

    let elsewhere = Workspace::new("manifest-elsewhere");
    let root = elsewhere.0.join("approval_imported.mb");
    ws.passes(&format!("build {} --out p", root.display()));
    assert_eq!(
        ws.selected("p/Approval").file_name(),
        build.file_name(),
        "a build does not depend on the checkout"
    );

    ws.change("rules.mb", "return enabled;", "return enabled == true;");
    ws.passes("build approval_imported.mb --out o");
    assert_ne!(ws.selected("o/Approval"), build);
    let after = ws.files("o");
    for (path, bytes) in &first {
        if !path.ends_with("current") {
            assert_eq!(after.get(path), Some(bytes), "{}", path.display());
        }
    }
}

#[test]
fn timing_reports_phases_and_work_counts_only_when_requested() {
    let ws = Workspace::new("timing");
    let reported = |command: &str, value: &str| -> Vec<String> {
        let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(&ws.0)
            .args(command.split(' '))
            .env("MILKYBAR_TIMING", value)
            .output()
            .unwrap();
        let stderr = String::from_utf8(out.stderr).unwrap();
        let lines = stderr.lines();
        lines
            .filter(|line| line.starts_with("timing ") || line.starts_with("count "))
            .map(|line| match line.strip_prefix("timing ") {
                Some(phase) => phase.split(' ').next().unwrap().to_string(),
                None => line.to_string(),
            })
            .collect()
    };
    let build = "build approval.mb --out out";
    let counts = [
        "count line-tables 2",
        "count reachability-traversals 3",
        "count primitive-scans 1",
        "count artifact-passes 8",
    ];
    assert_eq!(
        reported(build, "1"),
        [&["check", "analyse", "lower", "emit"][..], &counts].concat()
    );
    assert_eq!(reported(build, "0"), Vec::<String>::new());

    let counts = [
        "count line-tables 0",
        "count reachability-traversals 1",
        "count primitive-scans 1",
        "count artifact-passes 3",
    ];
    assert_eq!(
        reported("test approval.mb", "1"),
        [&["check", "analyse", "lower", "execute"][..], &counts].concat()
    );

    ws.write("broken.mb", "fn");
    let counts = [
        "count line-tables 0",
        "count reachability-traversals 0",
        "count primitive-scans 0",
        "count artifact-passes 0",
    ];
    assert_eq!(
        reported("build broken.mb --out broken", "1"),
        [&["check"][..], &counts].concat()
    );
}

#[test]
fn d9_1_work_does_not_grow_with_the_functions_of_an_artifact() {
    let ws = Workspace::new("work");
    let counts = |command: &str| -> Vec<String> {
        let out = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(&ws.0)
            .args(command.split(' '))
            .env("MILKYBAR_TIMING", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "{command}: {}", text(&out));
        (String::from_utf8(out.stderr).unwrap().lines())
            .filter(|l| l.starts_with("count primitive") || l.starts_with("count artifact"))
            .map(str::to_string)
            .collect()
    };
    for steps in [1, 2, 16] {
        let steps: String = (0..steps)
            .map(|i| format!("step s{i} {{ A {{ let x{i} = 97u8; }} A -> B: x{i}; }}\n"))
            .collect();
        ws.write(
            "steps.mb",
            &format!("protocol Steps {{ role A {{}} role B {{}}\n{steps}}}\n"),
        );
        assert_eq!(
            counts("check steps.mb --all"),
            ["count primitive-scans 1", "count artifact-passes 6"]
        );
        assert_eq!(
            counts("build steps.mb --out out"),
            ["count primitive-scans 1", "count artifact-passes 8"]
        );
        fs::remove_dir_all(ws.0.join("out")).unwrap();
    }
    for functions in [1, 2, 16] {
        let source: String = (0..functions)
            .map(|i| {
                format!(
                    "pub fn f{i}() -> bool {{ return true; }}\ntest \"t{i}\" {{ assert(f{i}()); }}\n"
                )
            })
            .collect();
        ws.write("functions.mb", &source);
        assert_eq!(
            counts("check functions.mb --all"),
            [
                "count primitive-scans 1".to_string(),
                format!("count artifact-passes {}", 6 * functions)
            ]
        );
    }
}

#[test]
fn d9_4_every_test_run_reads_the_current_sources() {
    let ws = Workspace::new("current");
    let command = "test approval_imported.mb";
    let passed = ws.passes(command);
    ws.change("rules.mb", "return enabled;", "return !enabled;");
    let failed = ws.stream(command);
    assert_eq!(failed.status("test"), "failed");
    let site = failed.sites();
    assert_eq!(site.len(), 1, "{failed:?}");

    let root = example("approval_imported.mb");
    ws.write("approval_imported.mb", &format!("\n\n{root}"));
    let moved = ws.stream(command);
    let (stage, code, line, column) = site[0];
    assert_eq!(moved.sites(), [(stage, code, line + 2, column)]);

    ws.write("approval_imported.mb", &root);
    ws.change("rules.mb", "return !enabled;", "return enabled;");
    assert_eq!(ws.passes(command), passed);
}

#[test]
fn a_failed_build_leaves_the_previous_build_usable() {
    let ws = Workspace::new("failed");
    ws.passes("build approval_imported.mb --out o");
    let before = ws.files("o");
    for (from, to, stage) in [
        ("return enabled;", "return missing;", "resolve"),
        ("-> bool", "-> u8", "type"),
        ("return enabled;", "return enabled", "parse"),
    ] {
        ws.write("rules.mb", &example("rules.mb").replacen(from, to, 1));
        let stream = ws.stream("build approval_imported.mb --out o");
        assert_ne!(stream.status(stage), "passed", "{stream:?}");
        assert_eq!(stream.status("publish"), "skipped");
        assert_eq!(ws.files("o"), before);
        assert_eq!(ws.passes("run o/Approval"), TRANSCRIPT);
    }
}

#[test]
fn a_conflicting_destination_changes_no_file() {
    let ws = Workspace::new("conflict");
    fs::create_dir(ws.0.join("in")).unwrap();
    ws.write("in/Approval", &example("approval.mb"));
    ws.write("other.mb", &example("approval.mb"));
    fs::create_dir_all(ws.0.join("unowned/Approval")).unwrap();
    ws.write("unowned/Approval/current", "notes\n");
    ws.passes("build approval.mb --out o");
    let before = ws.files("");
    for (command, needles) in [
        (
            "build in/Approval --out in",
            &["same file as the input in/Approval"][..],
        ),
        (
            "build approval.mb --out in",
            &["in/Approval", "not a directory"],
        ),
        (
            "build other.mb --out o",
            &[
                "refusing to replace the selected build o/Approval",
                "other.mb",
            ],
        ),
        (
            "build approval.mb --out unowned",
            &["unowned/Approval/current does not select a build"],
        ),
    ] {
        let out = ws.run(command);
        assert_eq!(out.status.code(), Some(1), "{command}");
        assert!(out.stdout.is_empty(), "{command}: {}", text(&out));
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.starts_with("error[V0005]: "), "{command}: {err}");
        for needle in needles {
            assert!(err.contains(needle), "{command}: {err}");
        }
        assert_eq!(ws.files(""), before, "{command}");
    }
}

#[cfg(unix)]
#[test]
fn an_input_linked_into_the_destination_is_refused() {
    let ws = Workspace::new("links");
    fs::create_dir_all(ws.0.join("o/Approval")).unwrap();
    fs::hard_link(ws.0.join("rules.mb"), ws.0.join("o/Approval/current")).unwrap();
    let err = ws.fails("build approval_imported.mb --out o", 1);
    assert!(err.contains("same file as the input rules.mb"), "{err}");
    fs::remove_file(ws.0.join("o/Approval/current")).unwrap();
    std::os::unix::fs::symlink(ws.0.join("rules.mb"), ws.0.join("o/Approval/builds")).unwrap();
    let err = ws.fails("build approval_imported.mb --out o", 1);
    assert!(err.contains("same file as the input rules.mb"), "{err}");
    assert_eq!(
        fs::read_to_string(ws.0.join("rules.mb")).unwrap(),
        example("rules.mb")
    );
}

#[test]
fn c61_a_changed_payload_is_rejected_before_execution() {
    let ws = Workspace::new("tamper");
    ws.passes("build approval.mb --out o");
    let build = ws.selected("o/Approval");
    let pointer = fs::read(ws.0.join("o/Approval/current")).unwrap();
    let paths: Vec<_> = ws.files("o").into_keys().collect();
    for path in paths.iter().filter(|p| p.starts_with(&build)) {
        let original = fs::read(path).unwrap();
        let mut changed = original.clone();
        *changed.last_mut().unwrap() ^= 1;
        fs::write(path, &changed).unwrap();
        let out = ws.run("run o/Approval --json");
        let stream = stream::read(&String::from_utf8(out.stdout).unwrap()).unwrap();
        assert_eq!(statuses(&stream), ["failed", "skipped"], "{path:?}");
        assert_eq!(stream.diagnostics[0].code, "V0004");
        assert!(out.stderr.is_empty(), "nothing ran");
        let err = ws.fails("build approval.mb --out o", 1);
        assert!(err.contains("V0005"), "{err}");
        assert_eq!(fs::read(path).unwrap(), changed);
        assert_eq!(fs::read(ws.0.join("o/Approval/current")).unwrap(), pointer);
        fs::write(path, original).unwrap();
    }
    assert_eq!(ws.passes("run o/Approval"), TRANSCRIPT);
    fs::remove_dir_all(&build).unwrap();
    ws.fails("run o/Approval", 1);
    ws.passes("build approval.mb --out o");
    assert_eq!(ws.passes("run o/Approval"), TRANSCRIPT);
}

#[test]
fn c62_an_unknown_or_inconsistent_build_never_runs() {
    let ws = Workspace::new("versions");
    ws.passes("build approval.mb --out o");
    ws.copy_selected("o/Approval", "copy");
    assert_eq!(ws.passes("run copy"), TRANSCRIPT);
    let manifest = fs::read_to_string(ws.0.join("copy/build.json")).unwrap();
    let nested = fs::read_to_string(ws.0.join("copy/Approval.manifest.json")).unwrap();
    for (from, to, status) in [
        ("milkybar-build-1", "milkybar-build-2", "unsupported"),
        ("milkybar-0.1", "milkybar-0.2", "unsupported"),
        ("milkybar-0.1", "unified-0.4", "unsupported"),
        ("vm-isa-2", "vm-isa-3", "unsupported"),
        ("mb-vm-gas-v2", "mb-vm-gas-v3", "unsupported"),
        ("\"name\":\"default\"", "\"name\":\"custom\"", "unsupported"),
        ("\"call_depth\":256", "\"call_depth\":255", "failed"),
        ("\"entry\":\"Approval\"", "\"entry\":\"Other\"", "failed"),
        (
            "\"path\":\"Client.mbvm\"",
            "\"path\":\"../Client.mbvm\"",
            "failed",
        ),
        ("\"kind\":\"protocol\"", "\"kind\":\"function\"", "failed"),
        (
            "\"contracts\":false",
            "\"contracts\":false,\"x\":1",
            "failed",
        ),
        (
            "{\"compiler\"",
            "{\"kind\":\"protocol\",\"compiler\"",
            "failed",
        ),
    ] {
        let changed = manifest.replacen(from, to, 1);
        assert_ne!(changed, manifest, "{from}");
        ws.write("copy/build.json", &changed);
        let out = ws.run("run copy --json");
        let stream = stream::read(&String::from_utf8(out.stdout).unwrap()).unwrap();
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
        assert!(out.stderr.is_empty(), "{to}: nothing ran");
    }
    let named = |language| manifest.replace("milkybar-0.1", language);
    ws.write("copy/build.json", &named("milkybar-0.2"));
    ws.assert_unsupported_build(
        "copy",
        "unsupported build language `milkybar-0.2` (expected `milkybar-0.1` or `unified-0.3`)",
    );
    let older = named("unified-0.3");
    assert_build_manifest(&older);
    ws.write("copy/build.json", &older);
    assert_eq!(ws.passes("run copy"), TRANSCRIPT);
    for (from, to, status) in [
        ("proto-manifest-5", "proto-manifest-6", "unsupported"),
        ("\"threat\": null", "\"threat\": {}", "unsupported"),
        (
            "\"type\": \"Bool\", \"encoding\"",
            "\"type\": \"Scalar\", \"encoding\"",
            "unsupported",
        ),
        (
            "\"encoding\": \"bool-u8\"",
            "\"encoding\": \"{on: bool-u8\"",
            "unsupported",
        ),
        (
            "\"protocol\": \"Approval\"",
            "\"protocol\": \"Other\"",
            "failed",
        ),
        ("\"gas_limit\": 1", "\"gas_limit\": 2", "failed"),
        ("\"message\": 0", "\"message\": 1", "failed"),
        ("\"inbox_len\": 1", "\"inbox_len\": 2", "failed"),
        (
            "\"Server_verify\"]",
            "\"Server_verify\", \"Server_verify\"]",
            "failed",
        ),
    ] {
        let changed = nested.replacen(from, to, 1);
        assert_ne!(changed, nested, "{from}");
        ws.write("copy/Approval.manifest.json", &changed);
        let digest = |text: &str| sha256_hex(text.as_bytes());
        ws.write(
            "copy/build.json",
            &manifest.replace(&digest(&nested), &digest(&changed)),
        );
        let stream = ws.stream("run copy");
        assert_eq!(statuses(&stream), [status, "skipped"], "{to}: {stream:?}");
    }
}

#[test]
fn d5_5_an_unknown_entry_manifest_format_is_unsupported() {
    let ws = Workspace::new("entry-format");
    ws.passes("build approval.mb --out o");
    ws.copy_selected("o/Approval", "protocol");
    assert_eq!(ws.passes("run protocol"), TRANSCRIPT);
    ws.change_payload(
        "protocol",
        "Server.mbvm.Server_verify.manifest.json",
        "milkybar-lower-manifest-4",
        "milkybar-lower-manifest-5",
    );
    let reason = "unsupported manifest format `milkybar-lower-manifest-5`";
    ws.assert_unsupported_build("protocol", reason);

    ws.write("inc.mb", "pub fn inc(x: u64) -> u64 { return x + 1u64; }\n");
    ws.passes("build inc.mb --entry inc --out o");
    ws.copy_selected("o/inc", "function");
    ws.assert_unsupported_build("function", "is a function build");
    ws.change_payload(
        "function",
        "inc.mbvm.manifest.json",
        "milkybar-lower-manifest-4",
        "milkybar-lower-manifest-5",
    );
    ws.assert_unsupported_build("function", reason);
}

#[test]
fn d5_5_an_unknown_source_map_format_is_unsupported() {
    let ws = Workspace::new("map-format");
    ws.passes("build approval.mb --out o");
    ws.copy_selected("o/Approval", "copy");
    assert_eq!(ws.passes("run copy"), TRANSCRIPT);
    let map = "Server.mbvm.map.json";
    let formats = ["milkybar-lower-map-2", "milkybar-lower-map-3"];
    ws.change(&format!("copy/{map}"), formats[0], formats[1]);
    let stream = ws.stream("run copy");
    assert_eq!(statuses(&stream), ["failed", "skipped"], "{stream:?}");

    ws.copy_selected("o/Approval", "copy");
    ws.change_payload("copy", map, formats[0], formats[1]);
    ws.assert_unsupported_build(
        "copy",
        "unsupported source map format `milkybar-lower-map-3`",
    );
}

#[test]
fn a_build_shares_one_source_map_per_artifact() {
    const ENTRIES: [(&str, &str); 3] = [
        ("Client", "Client_step_submit_0"),
        ("Server", "Server_step_submit_0"),
        ("Server", "Server_verify"),
    ];
    let ws = Workspace::new("maps");
    ws.passes("build approval.mb --out o");
    ws.copy_selected("o/Approval", "copy");
    let read = |file: &str| fs::read_to_string(ws.0.join("copy").join(file)).unwrap();
    let sidecar = |(role, entry): (&str, &str)| format!("{role}.mbvm.{entry}.manifest.json");
    let map = |role: &str| format!("{role}.mbvm.map.json");
    let digest = |text: &str| sha256_hex(text.as_bytes());
    let build = read("build.json");
    let originals: Vec<_> = (ENTRIES.map(sidecar).into_iter())
        .chain(["Client", "Server"].map(map))
        .map(|file| (read(&file), file))
        .collect();
    for (role, entry) in ENTRIES {
        let recorded = json::Json::parse(&read(&sidecar((role, entry)))).unwrap();
        let shared = recorded.get("map_sha256").unwrap().str().unwrap();
        assert_eq!(shared, digest(&read(&map(role))));
        assert!(recorded.get("positions").is_err(), "{entry}");
    }
    let replace = |changes: &[(String, String)]| {
        let mut inventory = build.clone();
        for (original, file) in &originals {
            let change = changes.iter().find(|(changed, _)| changed == file);
            let text = change.map_or(original, |(_, text)| text);
            inventory = inventory.replace(&digest(original), &digest(text));
            ws.write(&format!("copy/{file}"), text);
        }
        ws.write("copy/build.json", &inventory);
    };

    let (client, server) = (read(&map("Client")), read(&map("Server")));
    let verify = sidecar(ENTRIES[2]);
    let relinked = read(&verify).replace(&digest(&server), &digest(&client));
    let stale = server.replace("\"positions\":[[", "\"positions\":[ [");
    assert_ne!(stale, server);
    let unknown = server.replace("lower-map-2", "lower-map-3");
    let follow = |text: &str| {
        let mut changes = vec![(map("Server"), text.to_string())];
        for entry in &ENTRIES[1..] {
            let file = sidecar(*entry);
            let changed = read(&file).replace(&digest(&server), &digest(text));
            changes.push((file, changed));
        }
        changes
    };
    for (changes, reason) in [
        (vec![(verify, relinked)], "does not match manifest"),
        (vec![(map("Server"), stale)], "does not match manifest"),
        (follow(&client), "does not match source map artifact_sha256"),
        (follow(&unknown), "unsupported source map format"),
    ] {
        replace(&changes);
        let err = ws.fails("run copy", 1);
        assert!(err.contains(reason), "{reason}: {err}");
        replace(&[]);
    }
    let item = format!(
        "{{\"kind\":\"source_map\",\"path\":\"Server.mbvm.map.json\",\"sha256\":\"{}\"}}",
        digest(&server)
    );
    let unlisted = build.replace(&format!(",{item}"), "");
    assert_ne!(unlisted, build);
    ws.write("copy/build.json", &unlisted);
    let err = ws.fails("run copy", 1);
    assert!(
        err.contains("`Server.mbvm.map.json` is not in `files`"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn a_build_does_not_follow_symlinks() {
    let ws = Workspace::new("symlink");
    ws.passes("build approval.mb --out o");
    let copy = ws.copy_selected("o/Approval", "copy");
    let artifact = copy.join("Client.mbvm");
    fs::rename(&artifact, ws.0.join("Client.mbvm")).unwrap();
    std::os::unix::fs::symlink(ws.0.join("Client.mbvm"), artifact).unwrap();
    let err = ws.fails("run copy", 1);
    assert!(
        err.contains("`Client.mbvm` goes through a symlink"),
        "{err}"
    );
}

#[test]
fn stdin_keeps_its_name_and_resolves_imports() {
    let ws = Workspace::new("stdin");
    for (command, expected) in [
        ("check - --json", "\"ok\":true"),
        ("run -", TRANSCRIPT),
        ("test -", PASSING_TEST),
    ] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(std::env::temp_dir())
            .args(command.split(' '))
            .arg("--stdin-filename")
            .arg(ws.0.join("approval_imported.mb"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let root = example("approval_imported.mb");
        stdin.write_all(root.as_bytes()).unwrap();
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        let shown = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success() && shown.contains(expected), "{shown}");
    }
}

#[test]
fn an_unreadable_root_ends_a_complete_stream() {
    let ws = Workspace::new("missing");
    let stream = ws.stream("run absent.mb");
    assert_eq!(stream.status("parse"), "failed");
    assert_eq!(stream.diagnostics[0].code, "L0463");
    assert_eq!(stream.diagnostics[0].site, None);
}

const FAULTS: &str = "enum Answer { Yes, No(u8) }
struct Nothing {}
protocol Faults {
    role A { public x: u8 = 5; }
    role B { knows A.x; }
    step ask { A { let q: [u16; 2] = [1, 2]; let n = Nothing {}; } A -> B: q; A -> B: n; }
    step reply { B { let r = Answer::Yes; let last = q[0]; } B -> A: r; }
    step end { A { let q2 = q[0]; } A -> B: q2; }
    verify B { assert q[0] == 1; }
}
";

#[test]
fn a_fault_changes_each_delivery_of_its_name_from_source_and_build() {
    let ws = Workspace::new("faults");
    ws.write("f.mb", FAULTS);
    ws.passes("build f.mb --out o");
    let run = |faults: &str, code| {
        let [source, build] = ["f.mb", "o/Faults"].map(|root| {
            let out = ws.run(&format!("run {root} {faults}"));
            assert_eq!(
                out.status.code(),
                Some(code),
                "{root} {faults}: {}",
                text(&out)
            );
            String::from_utf8(out.stdout).unwrap()
        });
        assert_eq!(source, build, "{faults}");
        source
    };
    let sent = |step: &str, value: &str| format!("  [{step}] {value}\n");
    let q = sent("ask", "A -> B send q: 00000002  (TAMPERED, sent 00010002)");
    let n = sent("ask", "A -> B send n: ");
    let r = sent(
        "reply",
        "B -> A send r: 0000000100  (TAMPERED, sent 00000000)",
    );
    let q2 = sent("end", "A -> B send q2: 0001");
    let failed = "  verify B: FAIL\n";
    assert_eq!(
        run("--tamper q --tamper r", 1),
        format!("protocol Faults\n{q}{n}{r}{q2}{failed}")
    );
    let q = sent("ask", "A -> B send q: DROPPED");
    let r = sent("reply", "B -> A send r: NOT SENT");
    let q2 = sent("end", "A -> B send q2: NOT SENT");
    let not_run = "  verify B: NOT RUN\n";
    assert_eq!(
        run("--tamper q --drop q", 1),
        format!("protocol Faults\n{q}{n}{r}{q2}{not_run}")
    );

    for root in ["f.mb", "o/Faults"] {
        for (fault, message) in [
            ("--tamper x", "no step sends a message `x`"),
            ("--drop missing", "no step sends a message `missing`"),
            (
                "--tamper n",
                "`n` cannot be tampered with: its type has only one value",
            ),
        ] {
            let stream = ws.stream(&format!("run {root} {fault}"));
            assert_eq!(stream.status("execute"), "failed", "{root} {fault}");
            assert_eq!(stream.diagnostics[0].code, "L0461", "{root} {fault}");
            assert_eq!(stream.diagnostics[0].message, message, "{root}");
        }
    }
}

#[test]
fn a_trace_shows_the_bindings_and_the_gas_of_a_session() {
    let ws = Workspace::new("trace");
    ws.write("f.mb", FAULTS);
    let out = ws.run("run f.mb --trace");
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let bindings = "  role A:
    n =\x20
    q = 00010002
    q2 = 0001
    r = 00000000
    x = 05
  role B:
    last = 0001
    n =\x20
    q = 00010002
    q2 = 0001
    r = 00000000
    x = 05
  verify B: PASS
";
    assert!(stdout.ends_with(bindings), "{stdout}");
    let gas: Vec<(u64, String)> = (String::from_utf8(out.stderr).unwrap().lines())
        .map(|line| {
            let mut words = line.strip_prefix("  gas ").unwrap().split_whitespace();
            let gas = words.next().unwrap().parse().unwrap();
            (gas, words.next().unwrap().to_string())
        })
        .collect();
    let ((total, last), entries) = gas.split_last().unwrap();
    assert_eq!((last.as_str(), entries.len()), ("total", 9), "{gas:?}");
    assert_eq!(entries.iter().map(|(gas, _)| gas).sum::<u64>(), *total);
    assert!(entries.iter().all(|(gas, _)| *gas > 0), "{gas:?}");
    let last = &entries.last().unwrap().1;
    assert_eq!(last, "B_verify");

    ws.write(
        "none.mb",
        "protocol None {
            group G = Secp256k1 encoding sec1_compressed hash sha256;
            role A { let o = G - G; let p = o + G; }
        }",
    );
    let trace = ws.passes("run none.mb --trace");
    let generator = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    let bindings = format!("  role A:\n    o = the identity point\n    p = {generator}\n");
    assert_eq!(trace, format!("protocol None\n{bindings}"));
}

#[test]
fn a_trace_counts_an_entry_that_draws_on_demand_once() {
    let ws = Workspace::new("trace-draws");
    ws.write(
        "d.mb",
        "protocol D {
            role A {}
            role B {}
            step s {
                A { let mut sum = 0u8; for i in 0..3 { let k = random(bool); if k { sum = sum | 1; } } }
                A -> B: sum;
            }
        }",
    );
    let out = ws.run(&format!("run d.mb --trace --seed 0x{}", "5a".repeat(32)));
    let stderr = String::from_utf8(out.stderr.clone()).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));
    let entries = stderr.lines().filter(|l| l.ends_with(" A_step_s_0"));
    assert_eq!(entries.count(), 1, "{stderr}");
}

#[test]
fn inspection_shows_the_plan_and_the_releases() {
    let ws = Workspace::new("inspect");
    let ir = ws.passes("inspect approval_imported.mb --ir");
    for line in [
        "function 0 pub rules.mb::accepted(enabled: bool) -> bool at rules.mb:1:8",
        "  called by test \"enabled requests pass\" at approval_imported.mb:17:11",
        "  called by protocol \"Approval\" at approval_imported.mb:10:27",
        "transition 2 Server_verify after 1 at approval_imported.mb:13:21",
    ] {
        assert!(ir.lines().any(|l| l == line), "{line}\n{ir}");
    }
    let audit = ws.passes("audit approval_imported.mb");
    assert!(audit.starts_with("audit: approval_imported.mb rules.mb\n"));
    assert!(audit.ends_with(", 0 secrecy error(s), 0 warning(s)\n"));
    ws.change("rules.mb", "pub fn", "fn");
    for command in ["inspect", "audit"] {
        let ir = if command == "inspect" { " --ir" } else { "" };
        let command = format!("{command} approval_imported.mb{ir}");
        assert!(ws.fails(&command, 1).contains("error[L0445]"));
    }
}

#[test]
fn usage_errors_precede_any_file_access_and_stream() {
    let ws = Workspace::new("usage");
    for (command, message) in [
        (
            "check absent.mb --json --contracts",
            "`--contracts` needs --all",
        ),
        (
            "run . --json --contracts",
            "`--contracts` cannot change a finished build",
        ),
        (
            "run absent.mb --json --unchecked",
            "unknown flag '--unchecked'",
        ),
        ("run . --trace", "`--trace` needs the source"),
        (
            "test absent.mb --json --fuel 5",
            "`--fuel` needs --interpreter",
        ),
        (
            "check absent.mb --json --profile default",
            "`--profile` and `--gas` need --all",
        ),
        (
            "check absent.mb --json --all --profile fast",
            "unknown profile 'fast'",
        ),
        (
            "test absent.mb --json --interpreter --gas 5",
            "`--profile` and `--gas` cannot be used with --interpreter",
        ),
        ("build absent.mb --json", "missing --out DIR"),
        ("inspect absent.mb", "missing --ir"),
        (
            "check absent.mb --json --stdin-filename x.mb",
            "--stdin-filename can only be used with `-`",
        ),
    ] {
        let out = ws.run(command);
        assert_eq!(out.status.code(), Some(1), "{command}");
        assert!(out.stdout.is_empty(), "{command}: {}", text(&out));
        let err = String::from_utf8(out.stderr).unwrap();
        let expected = format!("error: {message}");
        assert!(err.starts_with(&expected), "{command}: {err}");
    }
}

#[test]
fn help_says_which_checks_each_command_makes() {
    let ws = Workspace::new("help");
    for (command, needles) in [
        ("check", &["--all then lowers", "no protocol verdict"][..]),
        (
            "run",
            &["`test` blocks do not run", "not a protocol verdict"],
        ),
        (
            "test",
            &[
                "lower and verify",
                "the protocol do not run",
                "without it, contracts are only type-checked",
            ],
        ),
        (
            "build",
            &["lower and verify", "Neither tests nor the protocol run"],
        ),
        ("audit", &["Make every check of `check`"]),
        ("inspect", &["Make every check of `check`"]),
    ] {
        let help = ws.passes(&format!("help {command}")).replace('\n', " ");
        for needle in needles {
            assert!(help.contains(needle), "{command}: {needle}\n{help}");
        }
    }
}

const VAULT: &str = "pub struct Key { bytes: secret [u8; 4], id: u8 }
pub fn derive(seed: secret u8) -> Key {
    return Key { bytes: [seed, seed ^ 1, seed ^ 2, seed ^ 3], id: 7 };
}
pub fn same(a: secret [u8; 4], b: [u8; 4]) -> public bool {
    let mut diff = 0u8;
    for i in 0..4 { diff = diff | (a[i] ^ b[i]); }
    return declassify(diff == 0, \"the comparison is reported\");
}
fn unused(x: secret u8) -> u8 { return declassify(x, \"never called\"); }
pub fn branch(x: u8) -> u8 { if x == 1 { return 2; } return x; }
test \"vault\" { assert declassify(derive(4).bytes == [4u8, 5, 6, 7], \"a known answer\"); }
";

const OPENS: &str = "import \"vault.mb\" as vault;
pub fn opens(seed: secret u8, tag: [u8; 4]) -> public bool {
    return vault::same(vault::derive(seed).bytes, tag);
}
pub fn raw(seed: secret u8) -> u8 { return vault::derive(seed).bytes[0]; }
test \"opens\" { assert opens(4, [4, 5, 6, 7]) && !opens(5, [4, 5, 6, 7]); }
";

#[test]
fn labels_pass_through_all_commands() {
    let ws = Workspace::new("labels");
    ws.write("vault.mb", VAULT);
    ws.write("opens.mb", OPENS);
    ws.passes("check opens.mb --all --profile default");
    let stream = ws.stream("check opens.mb");
    assert!(stream.ok);
    assert_eq!(stream.sites(), [("resolve", "L0451", 10, 4)]);
    for options in ["", " --interpreter"] {
        ws.passes(&format!("test opens.mb{options}"));
    }
    ws.passes("build opens.mb --entry opens --out out");
    let ir = ws.passes("inspect opens.mb --ir");
    for line in [
        "struct vault.mb::Key { bytes: secret [u8; 4], id: u8 }",
        "pub vault.mb::same(a: secret [u8; 4], b: [u8; 4]) -> public bool at vault.mb:5:8",
    ] {
        assert!(ir.contains(line), "{line}\n{ir}");
    }
    assert_eq!(
        ws.passes("audit opens.mb"),
        "audit: opens.mb vault.mb
declassify vault.mb:8:12 in `vault.mb::same`: \"the comparison is reported\"
declassify vault.mb:10:40 in `vault.mb::unused`: \"never called\"
2 declassification(s), 0 secrecy error(s), 0 warning(s)
1 release(s) in tests and properties of imported modules not listed; to see them, run `milkybar audit <module>` on the file of the module
"
    );
}

const DEEP: &str = "pub fn deep(x: secret u8) -> u8 { return declassify(x, \"transitive\"); }
test \"deep\" { let x: secret u8 = 1; assert declassify(x == 1, \"transitive test\"); }
";

const MIDDLE: &str = "import \"deep.mb\" as deep;
pub fn called(x: secret u8) -> u8 { return declassify(deep::deep(x) ^ x, \"called\"); }
fn unused(x: secret u8) -> u8 { return declassify(x, \"never called\"); }
test \"lib\" { let x: secret u8 = 1; assert declassify(x == 1, \"a test\"); }
property p(x: u8) where declassify(x < 9, \"a filter\") { assert declassify(x == x, \"a property\"); }
";

const ROOT: &str = "import \"lib.mb\" as lib;
import \"deep.mb\" as deep;
fn f(k: secret u8) -> u8 { return lib::called(k) ^ deep::deep(k); }
test \"root\" { let x: secret u8 = 1; assert declassify(x == 1, \"root test\"); }
property q(x: u8) where declassify(x < 9, \"root filter\") { assert declassify(x == x, \"root property\"); }
";

#[test]
fn e11_an_audit_counts_the_releases_in_tests_and_properties_of_imported_modules() {
    let ws = Workspace::new("audit-imported");
    ws.write("deep.mb", DEEP);
    ws.write("lib.mb", MIDDLE);
    ws.write("main.mb", ROOT);
    assert_eq!(
        ws.passes("audit main.mb"),
        "audit: main.mb lib.mb deep.mb
declassify main.mb:4:44 in test \"root\": \"root test\"
declassify main.mb:5:25 in `q`: \"root filter\"
declassify main.mb:5:67 in `q`: \"root property\"
declassify lib.mb:2:44 in `lib.mb::called`: \"called\"
declassify lib.mb:3:40 in `lib.mb::unused`: \"never called\"
declassify deep.mb:1:42 in `deep.mb::deep`: \"transitive\"
6 declassification(s), 0 secrecy error(s), 0 warning(s)
4 release(s) in tests and properties of imported modules not listed; to see them, run `milkybar audit <module>` on the file of the module
"
    );
    assert_eq!(
        ws.passes("audit lib.mb"),
        "audit: lib.mb deep.mb
declassify lib.mb:2:44 in `called`: \"called\"
declassify lib.mb:3:40 in `unused`: \"never called\"
declassify lib.mb:4:43 in test \"lib\": \"a test\"
declassify lib.mb:5:25 in `p`: \"a filter\"
declassify lib.mb:5:64 in `p`: \"a property\"
declassify deep.mb:1:42 in `deep.mb::deep`: \"transitive\"
6 declassification(s), 0 secrecy error(s), 0 warning(s)
1 release(s) in tests and properties of imported modules not listed; to see them, run `milkybar audit <module>` on the file of the module
"
    );
    assert_eq!(
        ws.passes("audit deep.mb"),
        "audit: deep.mb
declassify deep.mb:1:42 in `deep`: \"transitive\"
declassify deep.mb:2:44 in test \"deep\": \"transitive test\"
2 declassification(s), 0 secrecy error(s), 0 warning(s)
"
    );
}

#[test]
fn e11_an_audit_shows_the_errors_and_warnings_in_tests_of_imported_modules() {
    let ws = Workspace::new("audit-imported-errors");
    ws.write("deep.mb", DEEP);
    ws.write("lib.mb", MIDDLE);
    ws.write("main.mb", ROOT);
    ws.change(
        "lib.mb",
        "test \"lib\" {",
        "test \"lib\" { let y: secret u8 = 1; if y == 1 { } let z = declassify(1u8, \"needless\");",
    );
    let checked = ws.stream("check main.mb");
    let sites = checked.sites();
    let out = ws.run("audit main.mb");
    assert_eq!(out.status.code(), Some(1));
    let audit = String::from_utf8(out.stdout).unwrap();
    for (code, line) in [
        (
            "L0401",
            "error[L0401] lib.mb:4:39 in test \"lib\": the `if` condition depends on a secret",
        ),
        (
            "L0412",
            "warning[L0412] lib.mb:4:58 in test \"lib\": `declassify` of a value that is already public",
        ),
    ] {
        assert!(sites.iter().any(|site| site.1 == code), "{code}: {sites:?}");
        assert!(audit.lines().any(|l| l == line), "{line}\n{audit}");
    }
    let end = "6 declassification(s), 1 secrecy error(s), 1 warning(s)
5 release(s) in tests and properties of imported modules not listed; to see them, run `milkybar audit <module>` on the file of the module
";
    assert!(audit.ends_with(end), "{audit}");
}

#[test]
fn a_leak_stops_every_command_at_the_secrecy_stage() {
    let ws = Workspace::new("leak");
    let unused = ("resolve", "L0451", 10, 4);
    let files = |stream: &Stream| -> Vec<String> {
        let sites = stream.diagnostics.iter().map(|d| d.site.as_ref());
        sites.map(|site| site.unwrap().path.clone()).collect()
    };
    ws.write("vault.mb", VAULT);
    ws.write("opens.mb", OPENS);
    ws.change(
        "opens.mb",
        "return vault::derive(seed).bytes[0];",
        "return vault::branch(seed);",
    );
    for command in [
        "check opens.mb",
        "test opens.mb",
        "build opens.mb --entry opens --out out",
    ] {
        let stream = ws.stream(command);
        let leak = ("secrecy", "L0402", 5, 44);
        assert_eq!(stream.sites(), [unused, leak], "{command}");
        assert_eq!(files(&stream), ["vault.mb", "opens.mb"], "{command}");
    }
    assert!(!ws.0.join("out").exists());
    let out = ws.run("audit opens.mb");
    assert_eq!(out.status.code(), Some(1));
    let audit = String::from_utf8(out.stdout).unwrap();
    for line in [
        "error[L0402] opens.mb:5:44 in `raw`: a secret argument reaches the `if` condition in `vault.mb::branch`",
        "2 declassification(s), 1 secrecy error(s), 0 warning(s)",
        "1 release(s) in tests and properties of imported modules not listed; to see them, run `milkybar audit <module>` on the file of the module",
    ] {
        assert!(audit.lines().any(|l| l == line), "{line}\n{audit}");
    }

    ws.write("opens.mb", OPENS);
    ws.change(
        "vault.mb",
        "test \"vault\" {",
        "test \"vault\" { let made: secret u8 = 1; if made == 1 { }",
    );
    let stream = ws.stream("check opens.mb");
    assert_eq!(stream.sites(), [unused, ("secrecy", "L0401", 12, 44)]);
    assert_eq!(files(&stream), ["vault.mb", "vault.mb"]);
}

#[test]
fn a_build_refuses_a_result_that_may_be_secret() {
    let ws = Workspace::new("secret_result");
    ws.write("vault.mb", VAULT);
    ws.write("opens.mb", OPENS);
    let stream = ws.stream("build opens.mb --entry raw --out out");
    let unused = ("resolve", "L0451", 10, 4);
    assert_eq!(stream.sites(), [unused, ("lower", "L0460", 5, 8)]);
    assert_eq!(stream.status("publish"), "skipped");
    assert!(!ws.0.join("out").exists());
    ws.passes("check opens.mb --all");
}
