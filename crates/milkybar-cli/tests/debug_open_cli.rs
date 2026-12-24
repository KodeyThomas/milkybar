#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

#[allow(dead_code)]
#[path = "../src/json.rs"]
mod json;

use common::{repo_root, temp_path, text};
use json::Json;

const ALLOW: &str = "--dangerously-allow-secrets";
const FIELDS: &str = "trace must have exactly these fields: bindings, cases, checks, codes, files, \
                      goals, messages, missing, paths, phases, protocol, roles, runs, secrets, \
                      threat, version";
const LEFT_OUT: &str = "must be left out in a file that says it has no secrets";

struct Directory(PathBuf);

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Directory {
    /// With a command in place of the browser, which keeps the path of the page that it gets.
    fn new(name: &str) -> Self {
        let dir = Self(temp_path("debug-open", name));
        fs::create_dir_all(&dir.0).unwrap();
        for opener in ["open", "xdg-open"] {
            dir.write(opener, "#!/bin/sh\nprintf '%s' \"$1\" > opened\n");
            let executable = fs::Permissions::from_mode(0o700);
            fs::set_permissions(dir.0.join(opener), executable).unwrap();
        }
        dir
    }

    fn write(&self, name: &str, content: &str) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.0.join(name)).unwrap()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .current_dir(&self.0)
            .env("PATH", &self.0)
            .env("TMPDIR", &self.0)
            .args(args)
            .output()
            .unwrap()
    }

    fn page(&self, name: &str) -> String {
        let output = self.run(&["debug", name]);
        assert!(output.status.success(), "{name}: {}", text(&output));
        fs::read_to_string(self.read("opened")).unwrap()
    }

    fn refuses(&self, trace: &str, why: &str) {
        self.write("t.json", trace);
        let output = self.run(&["debug", "t.json"]);
        assert_eq!(output.status.code(), Some(1), "{why}");
        assert_eq!(text(&output), format!("error: cannot open t.json: {why}\n"));
        let pages = fs::read_dir(&self.0).unwrap();
        let mut names = pages.map(|entry| entry.unwrap().file_name().into_string().unwrap());
        assert!(names.all(|name| !name.starts_with("milkybar-") && name != "opened"));
    }
}

fn fixture(name: &str) -> Json {
    let path = repo_root().join(format!("gui/fixtures/{name}.json"));
    Json::parse_any(&fs::read_to_string(path).unwrap()).unwrap()
}

/// What is at a place such as `cases[1].run`.
fn at<'a>(json: &'a mut Json, place: &str) -> &'a mut Json {
    let steps = place.split(['.', '[']).filter(|step| !step.is_empty());
    steps.fold(json, |json, step| match json {
        Json::Obj(fields) => fields.get_mut(step).unwrap_or_else(|| panic!("no {place}")),
        Json::Arr(items) => {
            let index: usize = step.trim_end_matches(']').parse().unwrap();
            &mut items[index]
        }
        _ => panic!("{place} is in {json:.100}"),
    })
}

fn with(json: &Json, place: &str, value: impl Into<Json>) -> String {
    let mut json = json.clone();
    *at(&mut json, place) = value.into();
    json.to_string()
}

fn num(n: u64) -> Json {
    Json::Num(n)
}

fn written(json: &str) -> Json {
    Json::parse_any(json).unwrap()
}

#[test]
fn a_trace_opens_whatever_its_name_is_and_the_page_gets_it_unchanged() {
    let dir = Directory::new("fixtures");
    for name in ["schnorr", "signed_dh", "schnorr_path"] {
        let trace = fixture(name).to_string();
        dir.write("trace.mb", &format!(" \n{trace}\n"));
        let page = dir.page("trace.mb");
        let held = format!("data-from=\"file\">{}<", trace.replace('<', "\\u003c"));
        assert!(page.contains(&held), "{name}");
    }
    let schnorr = fs::read_to_string(repo_root().join("examples/goals/schnorr.mb")).unwrap();
    dir.write("protocol.json", &schnorr);
    assert!(dir.page("protocol.json").contains("data-from=\"run\">{"));
}

#[test]
fn what_an_export_writes_can_be_opened() {
    for name in [
        "goals/schnorr",
        "primitives/signed_dh",
        "corpus/dh_mac_hash",
        "goals/musig_2of2",
    ] {
        let dir = Directory::new("exports");
        let source = repo_root().join(format!("examples/{name}.mb"));
        fs::copy(source, dir.0.join("p.mb")).unwrap();
        for (out, flags) in [("safe.json", &[][..]), ("full.json", &[ALLOW])] {
            let export = dir.run(&[&["debug", "p.mb", "--out", out], flags].concat());
            assert!(export.status.success(), "{name}: {}", text(&export));
            let trace = dir.read(out).trim().replace('<', "\\u003c");
            assert!(dir.page(out).contains(&trace), "{name}: {out}");
        }
    }
}

#[test]
fn a_reference_to_something_that_is_not_there_is_refused() {
    let dir = Directory::new("references");
    let trace = fixture("schnorr");
    let session = "runs[0].sessions[0]";
    for (place, value, why) in [
        ("cases[1].run", num(17), "must refer to one of the 17 runs"),
        (
            "cases[1].honest",
            num(1 << 52),
            "must refer to one of the 17 runs",
        ),
        (
            "bindings[9].role",
            num(2),
            "must refer to one of the 2 roles",
        ),
        (
            "bindings[9].phase",
            num(5),
            "must refer to one of the 5 phases",
        ),
        (
            "messages[3].sender",
            num(10),
            "must refer to one of the 10 bindings",
        ),
        (
            "messages[3].receiver",
            num(10),
            "must refer to one of the 10 bindings",
        ),
        (
            "checks[0].uses[0]",
            num(10),
            "must refer to one of the 10 bindings",
        ),
        (
            "threat.sessions[1].role",
            num(2),
            "must refer to one of the 2 roles",
        ),
        (
            "phases[1].span.file",
            num(1),
            "must refer to one of the 1 files",
        ),
        (
            "phases[1].span.line",
            num(0),
            "must be a line of the file, counted from 1",
        ),
        (
            "phases[1].span.line",
            num(4_000),
            "must be a line of the file, counted from 1",
        ),
        (
            "cases[1].moves[0].name",
            "x".into(),
            "must name a message on the wire, and once",
        ),
        (
            "runs[0].setup[0].binds[0].binding",
            num(10),
            "must refer to one of the 10 bindings",
        ),
        (
            &format!("{session}.entries[1].receives[0]")[..],
            num(4),
            "must refer to one of the 4 messages",
        ),
        (
            &format!("{session}.transfers[1].message")[..],
            num(2),
            "must be the index of the item",
        ),
        (
            &format!("{session}.transfers")[..],
            Json::Arr(Vec::new()),
            "must have one item for each of the 4 messages",
        ),
        (
            &format!("{session}.outcomes")[..],
            Json::Arr(Vec::new()),
            "must have one item for each of the 2 roles",
        ),
        (
            "runs[3].sessions",
            Json::Arr(Vec::new()),
            "must not be empty",
        ),
        ("cases", Json::Arr(Vec::new()), "must not be empty"),
    ] {
        dir.refuses(&with(&trace, place, value), &format!("trace.{place} {why}"));
    }
    let replay = written(r#"{"kind":"replay","session":1}"#);
    dir.refuses(
        &with(&trace, &format!("{session}.transfers[1].action"), replay),
        &format!("trace.{session}.transfers[1].action.session must refer to one of the 1 sessions"),
    );
    let detail = written(r#"{"against":null,"code":0,"path":0}"#);
    dir.refuses(
        &with(&trace, &format!("{session}.entries[1].detail"), detail),
        &format!("trace.{session}.entries[1].detail.code must refer to one of the 0 codes"),
    );
    let offsets =
        "must have a start and an end in the file, in order and between characters, or neither";
    for (end, value) in [
        ("start", num(1 << 40)),
        ("end", num(0)),
        ("end", Json::Null),
    ] {
        dir.refuses(
            &with(&trace, &format!("phases[1].span.{end}"), value),
            &format!("trace.phases[1].span {offsets}"),
        );
    }
    dir.refuses(
        &with(&trace, "cases[0].run", num(1)),
        "trace.cases[0] must be the first run, with nothing changed",
    );
}

#[test]
fn a_condition_whose_parts_share_a_part_is_refused() {
    let dir = Directory::new("parts");
    let trace = fixture("schnorr");
    let part = |of: &str| {
        format!(
            r#"{{"kind":"and","of":[{of}],"operator":null,"result":"true","sides":[],"span":{{"end":null,"file":0,"line":1,"start":null}}}}"#
        )
    };
    let place = "runs[0].sessions[0].sides[0]";
    let rule = "must refer to later parts, each part being in one other";
    for (first, second, wrong) in [("1,1", "", 0), ("0", "", 0), ("2", "", 0), ("1", "1", 1)] {
        let parts = format!("{},{}", part(first), part(second));
        let sides = format!(r#"{{"evaluations":[{{"parts":[{parts}],"round":0}}],"total":1}}"#);
        dir.refuses(
            &with(&trace, place, written(&sides)),
            &format!("trace.{place}.evaluations[0].parts[{wrong}].of {rule}"),
        );
    }
}

#[test]
fn a_value_of_another_type_or_size_is_refused() {
    let dir = Directory::new("types");
    let trace = fixture("schnorr");
    let many = |item: &Json| Json::Arr(vec![item.clone(); 65_537]);
    let whole = "must be a whole number from 0 to 9007199254740991";
    let line = "must be text of 1 to 4096 characters without control characters";
    let hex = "must be at most 2097152 lowercase hex digits, two for each byte";
    for (place, value, why) in [
        ("cases[1].run", written("1.5"), whole),
        ("cases[1].run", written("-1"), whole),
        ("cases[1].run", written("1e3"), whole),
        ("cases[1].run", "1".into(), whole),
        ("cases[1].run", num(1 << 53), whole),
        ("cases[1].run", written("99999999999999999999999"), whole),
        ("cases[1].run", Json::Null, whole),
        ("secrets", num(1), "must be true or false"),
        ("protocol", "".into(), line),
        ("protocol", "a\u{1b}[31mred".into(), line),
        ("protocol", "a\u{9b}31mred".into(), line),
        ("roles[1]", "two\nlines".into(), line),
        ("bindings[0].name", "n".repeat(4_097).into(), line),
        ("roles", num(1), "must be a list of at most 65536"),
        (
            "roles",
            many(&"r".into()),
            "must be a list of at most 65536",
        ),
        (
            "goals[0].verdict",
            "proved".into(),
            "must be one of: holds, violated, unknown, unsupported, vacuous",
        ),
        (
            "runs[0].sessions[0].transfers[1].sent.hex",
            "abc".into(),
            hex,
        ),
        (
            "runs[0].sessions[0].transfers[1].sent",
            written(r#"{"hex":"ab","none":"x"}"#),
            "must be one of: {hex}, {left_out}, {none}",
        ),
        (
            "runs[0].sessions[0].transfers[1].action",
            written(r#"{"kind":"explode"}"#),
            "must be one of: {kind: deliver | alter | drop | choose | identity}, \
             {kind: replay, session}, {kind: derive, text}",
        ),
        (
            "threat.sessions[0]",
            written(r#"{"role":0}"#),
            "must have exactly these fields: count, role",
        ),
        (
            "threat.sessions[0]",
            written(r#"{"count":1,"role":0,"__proto__":0}"#),
            "must have exactly these fields: count, role",
        ),
    ] {
        dir.refuses(&with(&trace, place, value), &format!("trace.{place} {why}"));
    }
    let trace = trace.to_string();
    let twice = trace.replacen('{', r#"{"secrets":false,"#, 1);
    dir.refuses(&twice, FIELDS);
}

#[test]
fn a_file_that_is_not_json_is_refused_where_it_breaks() {
    let dir = Directory::new("syntax");
    let trace = fixture("schnorr").to_string();
    for (broken, why) in [
        (
            format!("{trace}x"),
            format!(
                "trace is not JSON: expected end of input at byte {}",
                trace.len()
            ),
        ),
        (
            trace.replace(r#""protocol":"Schnorr""#, "\"protocol\":\"Sch\u{1b}norr\""),
            "trace.protocol has a control character that is not escaped".into(),
        ),
        (
            trace.replace(r#""protocol":"Schnorr""#, r#""protocol":"\u001b]0;x""#),
            "trace.protocol must be text of 1 to 4096 characters without control characters".into(),
        ),
        (
            trace.replace(r#""protocol":"Schnorr""#, r#""protocol":"\q""#),
            "trace.protocol is not JSON: bad escape".into(),
        ),
    ] {
        dir.refuses(&broken, &why);
    }
    let inside = trace.rfind(r#""transfers""#).unwrap() + 5;
    dir.write("cut.json", &trace[..inside]);
    let output = dir.run(&["debug", "cut.json"]);
    assert_eq!(output.status.code(), Some(1));
    let output = text(&output);
    assert!(output.starts_with("error: cannot open cut.json: trace.runs["));
    assert!(output.contains(" is not JSON: "), "{output}");
}

#[test]
fn deep_nesting_and_a_large_file_end_with_an_error() {
    let dir = Directory::new("deep");
    let trace = fixture("schnorr").to_string();
    let lists = format!("{}{}", "[".repeat(1 << 20), "]".repeat(1 << 20));
    dir.refuses(
        &trace.replacen(r#""roles":["#, &format!(r#""roles":[{lists},"#), 1),
        "trace.roles[0] must be text of 1 to 4096 characters without control characters",
    );
    dir.refuses(&r#"{"a":"#.repeat(1 << 20), FIELDS);
    let large = format!("{trace}{}", " ".repeat((32 << 20) + 1 - trace.len()));
    dir.refuses(
        &large,
        "it is too large, and at most 33554432 bytes are allowed",
    );
}

#[test]
fn another_version_is_named() {
    let dir = Directory::new("versions");
    dir.refuses(
        r#"{"entries":[],"files":["a.mb"],"protocol":"P","version":"milkybar-debug-1"}"#,
        "it is a milkybar-debug-1 file of an older milkybar, and this one reads milkybar-debug-2; \
         record the protocol again with `milkybar debug FILE.mb --out TRACE.json`",
    );
    let trace = fixture("schnorr");
    dir.refuses(
        &with(&trace, "version", "milkybar-debug-3"),
        "it is a milkybar-debug-3 file, and this milkybar reads milkybar-debug-2",
    );
    dir.refuses(
        &with(&trace, "version", "milkybar-debug-\u{1b}[2J"),
        "its version is not milkybar-debug-2",
    );
    for other in ["{}", r#"{"format":"milkybar-project-1"}"#] {
        dir.refuses(
            other,
            "it is not a trace of `milkybar debug`: it has no version",
        );
    }
}

#[test]
fn markup_stays_text_and_no_path_is_opened() {
    let dir = Directory::new("markup");
    dir.write("private.txt", "KEPT-OUT-OF-THE-PAGE");
    let evil = "</script><script>alert(1)</script><img src=x onerror=alert(1)><!--";
    let mut trace = fixture("schnorr");
    for place in [
        "protocol",
        "roles[0]",
        "bindings[0].name",
        "goals[2].reason",
        "files[0].text",
    ] {
        *at(&mut trace, place) = evil.into();
    }
    // The spans of the fixture are not in the new text.
    fn unplaced(json: &mut Json) {
        match json {
            Json::Obj(fields) => {
                for (key, field) in fields {
                    match key.as_str() {
                        "start" | "end" => *field = Json::Null,
                        "line" => *field = Json::Num(1),
                        _ => unplaced(field),
                    }
                }
            }
            Json::Arr(items) => items.iter_mut().for_each(unplaced),
            _ => {}
        }
    }
    unplaced(&mut trace);
    dir.write("evil.json", &trace.to_string());
    let clean = {
        dir.write("clean.json", &fixture("schnorr").to_string());
        dir.page("clean.json")
    };
    for path in [
        "private.txt",
        "/etc/passwd",
        "../../private.txt",
        "file:///etc/passwd",
    ] {
        *at(&mut trace, "files[0].path") = path.into();
        dir.write("evil.json", &trace.to_string());
        let page = dir.page("evil.json");
        assert!(page.contains(r"\u003c/script>\u003cscript>alert(1)"));
        assert_eq!(page.matches('<').count(), clean.matches('<').count());
        assert!(!page.contains("KEPT-OUT-OF-THE-PAGE"));
    }
}

/// The fixture as an export without secrets has it.
fn without_secrets() -> Json {
    let dir = Directory::new("without");
    let source = repo_root().join("examples/goals/schnorr.mb");
    fs::copy(source, dir.0.join("p.mb")).unwrap();
    let output = dir.run(&["debug", "p.mb", "--out", "t.json"]);
    assert!(output.status.success(), "{}", text(&output));
    written(&dir.read("t.json"))
}

#[test]
fn a_file_that_says_it_has_no_secrets_has_none() {
    let dir = Directory::new("claims");
    let trace = without_secrets();
    let value = || written(r#"{"hex":"5e1f"}"#);
    let session = "runs[0].sessions[0]";
    for (place, value) in [
        ("files[0].text", "source".into()),
        ("goals[2].reason", "x is 5".into()),
        ("goals[2].derivation", Json::from_iter(["x is 5"])),
        ("goals[2].replay.detail", "x is 5".into()),
        ("paths", Json::from_iter(["{}"])),
        ("runs[0].setup[0].gas", num(5)),
        ("runs[0].setup[0].instructions", num(5)),
        ("runs[0].setup[0].binds[0].value", value()),
        (&format!("{session}.transfers[0].delivered")[..], value()),
        ("runs[1].sessions[0].transfers[1].sent", value()),
        (
            &format!("{session}.sides[0]")[..],
            written(r#"{"evaluations":[],"total":3}"#),
        ),
        (
            "runs[0].setup[0].computed",
            written(r#"{"operations":[],"total":3}"#),
        ),
    ] {
        dir.refuses(
            &with(&trace, place, value),
            &format!("trace.{place} {LEFT_OUT}"),
        );
    }
    let offsets = written(r#"{"end":9,"file":0,"line":1,"start":5}"#);
    dir.refuses(
        &with(&trace, "phases[1].span", offsets),
        &format!("trace.phases[1].span {LEFT_OUT}"),
    );
    // The answer has a secret label, so the prover's own copy is left out although it is sent.
    let mut sent = trace.clone();
    let answer = at(&mut sent, &format!("{session}.transfers[3].sent")).clone();
    let copy = format!("{session}.entries[4].binds[0].value");
    dir.refuses(
        &with(&trace, &copy, answer),
        &format!("trace.{copy} {LEFT_OUT}"),
    );
    let mut full = fixture("schnorr");
    *at(&mut full, "secrets") = Json::Bool(false);
    dir.refuses(
        &full.to_string(),
        &format!("trace.files[0].text {LEFT_OUT}"),
    );
}

/// The place of a path that an entry ran, in the fixture with paths, and what is there.
fn some_path(trace: &mut Json) -> (String, Json) {
    let detail = "runs[0].setup[0].detail";
    let index = at(trace, &format!("{detail}.path")).num().unwrap();
    let place = format!("paths[{index}]");
    let path = written(at(trace, &place).str().unwrap());
    (place, path)
}

#[test]
fn a_code_path_that_the_page_cannot_replay_is_refused() {
    let dir = Directory::new("paths");
    let mut trace = fixture("schnorr_path");
    let (place, path) = some_path(&mut trace);
    let steps = {
        let mut path = path.clone();
        let runs = at(&mut path, "runs").arr().unwrap().to_vec();
        let counts = runs.iter().skip(1).step_by(2);
        counts.map(|count| count.num().unwrap()).sum::<u64>()
    };
    let len = at(&mut trace, "codes[0].pc").arr().unwrap().len();
    let refuses = |inner: &str, value: Json, why: &str| {
        let broken = with(&path, inner, value);
        dir.refuses(
            &with(&trace, &place, broken),
            &format!("trace.{place}{why}"),
        );
    };
    let outside = format!("must begin a run within the {len} instructions of the code");
    refuses("runs[0]", num(1 << 52), &format!(".runs[0] {outside}"));
    refuses("runs[1]", num(1 << 52), &format!(".runs[0] {outside}"));
    refuses("runs[1]", num(0), &format!(".runs[0] {outside}"));
    refuses("runs", Json::from_iter([0_u64]), ".runs must have pairs");
    let sum = format!(".blocks must keep the {steps} instructions of `runs`");
    refuses("blocks", Json::Arr(Vec::new()), &sum);
    refuses(
        "blocks[0].kept",
        num(1 << 52),
        ".blocks[0].kept must be at most `ran`",
    );
    refuses(
        "marks",
        Json::Arr(Vec::new()),
        ".marks must have the stack before the first instruction, if there is one",
    );
    refuses(
        "marks[0].frames",
        Json::Arr(Vec::new()),
        ".marks[0].frames must not be empty",
    );
    refuses(
        "extra",
        Json::from_iter([steps, 1]),
        &format!(".extra must have an instruction below {steps}"),
    );
    refuses("stopped", num(0), ".stopped must be true or false");

    let broken = with(&path, "results", Json::Arr(Vec::new()));
    dir.write("t.json", &with(&trace, &place, broken));
    let output = dir.run(&["debug", "t.json"]);
    assert_eq!(output.status.code(), Some(1), "{}", text(&output));

    dir.refuses(
        &with(&trace, &place, "[".repeat(1 << 20)),
        &format!("trace.{place} must have exactly these fields: blocks, extra, marks, names, results, runs, stopped, words, writes"),
    );
    let detail = "runs[0].setup[0].detail";
    let against = format!(r#"{{"differs":[],"parts":{}}}"#, steps + 1);
    dir.refuses(
        &with(&trace, &format!("{detail}.against"), written(&against)),
        &format!("trace.{detail}.against.parts must be at most the {steps} kept instructions"),
    );
    dir.refuses(
        &with(&trace, "codes[0].op[0]", num(1 << 20)),
        &format!(
            "trace.codes[0].op[0] must refer to one of the {} operations",
            at(&mut trace.clone(), "codes[0].operations")
                .arr()
                .unwrap()
                .len()
        ),
    );
}

#[test]
fn a_small_file_cannot_ask_for_an_endless_replay() {
    let dir = Directory::new("endless");
    let mut trace = fixture("schnorr_path");
    let (place, mut path) = some_path(&mut trace);
    let len = at(&mut trace, "codes[0].pc").arr().unwrap().len() as u64;
    let times = (1_u64 << 26) / len + 1;
    let runs = (0..times).flat_map(|_| [0, len]);
    *at(&mut path, "runs") = runs.collect();
    dir.refuses(
        &with(&trace, &place, path.to_string()),
        &format!(
            "trace.{place} is too large to open: all paths together may have at most 67108864 \
             instructions"
        ),
    );
}

#[test]
fn a_trace_takes_no_options_and_writes_nothing() {
    let dir = Directory::new("options");
    dir.write("t.json", &fixture("schnorr").to_string());
    let seed = format!("0x{}", "11".repeat(32));
    for flags in [
        &["--out", "u.json"][..],
        &["--seed", &seed],
        &["--tamper", "R"],
        &["--drop", "R"],
    ] {
        let output = dir.run(&[&["debug", "t.json"], flags].concat());
        assert_eq!(output.status.code(), Some(1));
        let why = format!(
            "error: `{}` needs a protocol, and t.json is a recorded trace\n",
            flags[0]
        );
        assert!(text(&output).starts_with(&why), "{}", text(&output));
        assert!(!dir.0.join("u.json").exists() && !dir.0.join("opened").exists());
    }
}
