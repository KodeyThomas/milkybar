mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};

use common::{discover, milkybar, repo_root, temp_path, text};
use json::Json;

struct Server {
    process: Child,
    output: BufReader<ChildStdout>,
    shown: BTreeMap<String, Json>,
    requests: u64,
}

impl Server {
    fn start(folder: Option<&str>) -> Self {
        Self::offering(folder, r#"{"general":{"positionEncodings":["utf-8"]}}"#)
    }

    fn offering(folder: Option<&str>, capabilities: &str) -> Self {
        let mut process = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .args(["lsp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let output = BufReader::new(process.stdout.take().unwrap());
        let mut server = Self {
            process,
            output,
            shown: BTreeMap::new(),
            requests: 0,
        };
        let folder = folder.map_or(Json::Null, |folder| uri(folder).into());
        let params = format!(r#"{{"rootUri":{folder},"capabilities":{capabilities}}}"#);
        server.request("initialize", &params);
        server.notify("initialized", "{}");
        server
    }

    fn send(&mut self, fields: &str) {
        let body = format!(r#"{{"jsonrpc":"2.0",{fields}}}"#);
        let input = self.process.stdin.as_mut().unwrap();
        write!(input, "Content-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        input.flush().unwrap();
    }

    fn notify(&mut self, method: &str, params: &str) {
        self.send(&format!(r#""method":"{method}","params":{params}"#));
    }

    fn receive(&mut self) -> Json {
        let mut header = String::new();
        self.output.read_line(&mut header).unwrap();
        let length = header.trim_end().strip_prefix("Content-Length: ").unwrap();
        let mut body = vec![0; 2 + length.parse::<usize>().unwrap()];
        self.output.read_exact(&mut body).unwrap();
        Json::parse_any(std::str::from_utf8(&body[2..]).unwrap()).unwrap()
    }

    /// Sends a request and keeps the diagnostics that arrive before its answer.
    fn request(&mut self, method: &str, params: &str) -> Json {
        self.requests += 1;
        let id = self.requests;
        self.send(&format!(
            r#""id":{id},"method":"{method}","params":{params}"#
        ));
        loop {
            let message = self.receive();
            if message.get("id") == Ok(&id.into()) {
                return message.get("result").unwrap().clone();
            }
            let params = message.get("params").unwrap();
            let uri = params.get("uri").unwrap().str().unwrap().to_string();
            let diagnostics = params.get("diagnostics").unwrap().clone();
            self.shown.insert(uri, diagnostics);
        }
    }

    fn open(&mut self, path: &str) -> Json {
        let text = Json::from(fs::read_to_string(path).unwrap());
        let uri = Json::from(uri(path));
        let document = format!(r#"{{"textDocument":{{"uri":{uri},"version":1,"text":{text}}}}}"#);
        self.notify("textDocument/didOpen", &document);
        self.request("textDocument/documentSymbol", &document)
    }

    fn close(&mut self, path: &str) {
        let uri = Json::from(uri(path));
        let document = format!(r#"{{"textDocument":{{"uri":{uri}}}}}"#);
        self.notify("textDocument/didClose", &document);
        self.request("textDocument/documentSymbol", &document);
    }

    fn stop(mut self) {
        assert_eq!(self.request("shutdown", "null"), Json::Null);
        self.notify("exit", "null");
        assert_eq!(self.process.wait().unwrap().code(), Some(0));
        let mut rest = Vec::new();
        self.output.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }
}

fn uri(path: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/-._".contains(c);
    assert!(path.chars().all(is_plain), "{path} needs an encoded URI");
    format!("file://{path}")
}

/// The line and byte column of an offset, where a lone carriage return also ends a line.
fn point(text: &str, offset: usize) -> (usize, usize) {
    let before = &text[..offset];
    let after = &text[offset..];
    let inside = before.ends_with('\r') && after.starts_with('\n');
    let lines = before.replace("\r\n", "\n").replace('\r', "\n");
    let line = lines.matches('\n').count() - usize::from(inside);
    let start = before.rfind(['\r', '\n']).map_or(0, |at| at + 1);
    (line, offset - start)
}

type Site = (String, (usize, usize), (usize, usize));

/// A finding as an editor holds it: its site, severity, code and message, and the related sites.
type Finding = (Site, &'static str, String, String, Vec<(Site, String)>);

fn severity(name: &str) -> &'static str {
    match name {
        "error" | "1" => "error",
        "warning" | "2" => "warning",
        other => panic!("{other}"),
    }
}

fn string(record: &Json, key: &str) -> String {
    record.get(key).unwrap().str().unwrap().to_string()
}

fn checked(path: &str) -> Vec<Finding> {
    let out = milkybar(&["check", path, "--json"]);
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    let records = stdout.lines().map(|line| Json::parse(line).unwrap());
    let site = |site: &Json| {
        let path = string(site, "path");
        assert!(!path.starts_with("std/"), "{site} has no file to show");
        let text = fs::read_to_string(&path).unwrap();
        let at = |key| point(&text, site.get(key).unwrap().num().unwrap() as usize);
        (uri(&path), at("start"), at("end"))
    };
    let diagnostics = records.filter(|record| string(record, "kind") == "diagnostic");
    let mut found: Vec<Finding> = diagnostics
        .map(|record| {
            let mut message = string(&record, "message");
            let (outside, related): (Vec<_>, Vec<_>) = (record.get("related").unwrap())
                .arr()
                .unwrap()
                .iter()
                .partition(|site| string(site, "path").starts_with("std/"));
            for site in outside {
                let number = |key| site.get(key).unwrap().num().unwrap();
                let (note, path) = (string(site, "message"), string(site, "path"));
                let (line, column) = (number("line"), number("column"));
                message += &format!("\nnote: {note} ({path}:{line}:{column})");
            }
            if let Ok(help) = record.get("help") {
                message += &format!("\nhelp: {}", help.str().unwrap());
            }
            let related = related.iter().map(|r| (site(r), string(r, "message")));
            (
                site(record.get("site").unwrap()),
                severity(&string(&record, "severity")),
                string(&record, "code"),
                message,
                related.collect(),
            )
        })
        .collect();
    assert!(!stdout.is_empty(), "{path}: {}", text(&out));
    found.sort();
    found
}

fn shown(server: &Server) -> Vec<Finding> {
    let site = |uri: &str, range: &Json| {
        let at = |key| {
            let at = range.get(key).unwrap();
            let number = |key| at.get(key).unwrap().num().unwrap() as usize;
            (number("line"), number("character"))
        };
        (uri.to_string(), at("start"), at("end"))
    };
    let mut found = Vec::new();
    for (uri, diagnostics) in &server.shown {
        for diagnostic in diagnostics.arr().unwrap() {
            let related = diagnostic.get("relatedInformation").unwrap();
            let related = related.arr().unwrap().iter().map(|related| {
                let location = related.get("location").unwrap();
                let range = location.get("range").unwrap();
                let message = string(related, "message");
                (site(&string(location, "uri"), range), message)
            });
            found.push((
                site(uri, diagnostic.get("range").unwrap()),
                severity(&diagnostic.get("severity").unwrap().to_string()),
                string(diagnostic, "code"),
                string(diagnostic, "message"),
                related.collect(),
            ));
        }
    }
    found.sort();
    found
}

struct Workspace(PathBuf);

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copies(changed: impl Fn(&str) -> String) -> (Workspace, Vec<String>) {
    let copy = Workspace(temp_path("lsp", "roots"));
    fs::create_dir_all(&copy.0).unwrap();
    let examples = repo_root().join("examples/unified");
    let mut roots = Vec::new();
    for entry in fs::read_dir(examples).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let to = copy.0.join(name);
        if name.ends_with(".mb") {
            fs::write(&to, changed(&text)).unwrap();
            roots.push(to.to_str().unwrap().to_string());
        } else {
            fs::write(&to, text).unwrap();
        }
    }
    roots.sort();
    (copy, roots)
}

fn assert_same_findings(roots: &[String]) -> usize {
    let mut server = Server::start(None);
    let mut findings = 0;
    for root in roots {
        server.open(root);
        let expected = checked(root);
        assert_eq!(shown(&server), expected, "{root}");
        findings += expected.len();
        server.close(root);
        assert_eq!(shown(&server), [], "{root} is closed");
    }
    server.stop();
    findings
}

#[test]
fn d8_1_every_tracked_root_shows_what_check_reports() {
    let root = repo_root();
    let directories = [
        "lib/lang",
        "lib/lang/collections",
        "lib/lang/groups",
        "lib/lang/unified/groups",
    ];
    let library = directories.map(|directory| fs::read_dir(root.join(directory)).unwrap());
    let library = (library.into_iter().flatten()).map(|entry| entry.unwrap().path());
    let library = library.filter(|path| path.extension().is_some_and(|ext| ext == "mb"));
    let examples = discover(&root).into_iter().map(|path| root.join(path));
    let roots: Vec<_> = (examples.chain(library))
        .map(|path| path.to_str().unwrap().to_string())
        .collect();
    assert!(assert_same_findings(&roots) > 0);
}

#[test]
fn d8_1_every_unified_root_with_an_error_shows_what_check_reports() {
    let clash = "fn Server_verify() -> bool { return true; }\n";
    let leak = "fn leak(x: secret u8) -> u8 { if x == 1u8 { return 2u8; } return 3u8; }\n";
    let private = "struct Hidden { a: u8 }\npub fn hidden(h: Hidden) -> u8 { return h; }\n";
    let import = "import \"std/mb_wire.mb\" as wire;";
    let reaches = "fn reaches(n: secret u64) -> bytes { return wire::mb_le(1, n); }";
    type Change<'a> = &'a dyn Fn(&str) -> String;
    let changes: [(Change, usize); 9] = [
        (&|text| text.replace("bool", "u8"), 3),
        (&|text| text.replacen(';', "", 3), 9),
        (&|text| text.replace("let sealed", "public sealed"), 1),
        (&|text| text.replace("import \"", "import \"no/"), 2),
        (&|text| text.replace("pub fn", "fn"), 2),
        (&|text| format!("{text}{clash}"), 1),
        (&|text| format!("{text}{leak}"), 9),
        (&|text| format!("{text}{private}"), 9),
        (&|text| format!("{import}\n{text}{reaches}\n"), 9),
    ];
    for (at, (change, least)) in changes.into_iter().enumerate() {
        let (_copy, roots) = copies(change);
        let findings = assert_same_findings(&roots);
        assert!(findings >= least, "change {at} gives {findings} finding(s)");
    }
}

#[test]
fn d8_1_every_target_of_a_project_shows_what_check_reports() {
    let (copy, roots) = copies(|text| text.replace("bool", "u8"));
    let folder = copy.0.to_str().unwrap();
    let mut server = Server::start(Some(folder));
    server.request(
        "textDocument/documentSymbol",
        r#"{"textDocument":{"uri":"untitled:none"}}"#,
    );
    let mut expected: Vec<_> = (roots.iter())
        .filter(|root| !root.ends_with("/rules.mb"))
        .flat_map(|root| checked(root))
        .collect();
    expected.sort();
    expected.dedup();
    assert!(expected.len() >= 3);
    assert_eq!(shown(&server), expected);
    server.stop();
}

/// A workspace with a module and a program that names its constant after a character of four bytes
/// and two UTF-16 units.
fn named() -> (Workspace, String, String) {
    let copy = Workspace(temp_path("lsp", "names"));
    fs::create_dir_all(&copy.0).unwrap();
    let write = |name: &str, text: &str| {
        let path = copy.0.join(name);
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let library = write("lib.mb", "pub const LIMIT: u8 = 1 + 2;\n");
    let program = "import \"lib.mb\" as lib;\ntest \"\u{1d11e}\" { assert lib::LIMIT == 3; }\n";
    let program = write("main.mb", program);
    (copy, library, program)
}

const ENCODINGS: [(&str, usize); 2] = [("utf-8", 26), ("utf-16", 24)];

fn asked(path: &str, line: usize, character: usize) -> String {
    let uri = uri(path);
    format!(
        r#"{{"textDocument":{{"uri":"{uri}"}},"position":{{"line":{line},"character":{character}}},"context":{{"includeDeclaration":true}}}}"#
    )
}

fn located(path: &str, line: usize, start: usize) -> Json {
    let uri = uri(path);
    let end = start + "LIMIT".len();
    let range = format!(
        r#"{{"start":{{"line":{line},"character":{start}}},"end":{{"line":{line},"character":{end}}}}}"#
    );
    Json::parse_any(&format!(r#"{{"uri":"{uri}","range":{range}}}"#)).unwrap()
}

#[test]
fn d8_9_a_name_leads_to_its_declaration_in_both_encodings() {
    let (_copy, library, program) = named();
    for (encoding, start) in ENCODINGS {
        let offered = format!(r#"{{"general":{{"positionEncodings":["{encoding}"]}}}}"#);
        let mut server = Server::offering(None, &offered);
        server.open(&program);
        let place = asked(&program, 1, start);
        let definition = server.request("textDocument/definition", &place);
        assert_eq!(definition, located(&library, 0, 10), "{encoding}");
        let references = server.request("textDocument/references", &place);
        let expected = vec![located(&library, 0, 10), located(&program, 1, start)];
        assert_eq!(references, Json::Arr(expected), "{encoding}");
        server.stop();
    }
}

/// What a client that reads positions in `encoding` announces about `feature` of `textDocument`.
fn announcing(encoding: &str, feature: &str) -> String {
    format!(
        r#"{{"general":{{"positionEncodings":["{encoding}"]}},"textDocument":{{"{feature}":{{}}}}}}"#
    )
}

#[test]
fn d8_10_a_hover_shows_a_declaration_in_both_encodings() {
    let (_copy, _, program) = named();
    for (encoding, start) in ENCODINGS {
        let mut server = Server::offering(None, &announcing(encoding, "hover"));
        server.open(&program);
        let hover = server.request("textDocument/hover", &asked(&program, 1, start));
        let contents = hover.get("contents").unwrap();
        let value = "pub const LIMIT: u8 = 1 + 2\n// = 3";
        assert_eq!(contents.get("value"), Ok(&value.into()), "{encoding}");
        assert_eq!(contents.get("kind"), Ok(&"plaintext".into()));
        let place = located(&program, 1, start);
        assert_eq!(hover.get("range"), place.get("range"), "{encoding}");
        server.stop();
    }
}

#[test]
fn d8_11_an_alias_offers_the_items_of_its_module_in_both_encodings() {
    let (_copy, _, program) = named();
    for (encoding, start) in ENCODINGS {
        let mut server = Server::offering(None, &announcing(encoding, "completion"));
        server.open(&program);
        let place = asked(&program, 1, start + 1);
        let offered = server.request("textDocument/completion", &place);
        let expected = r#"{"isIncomplete":false,"items":[{"label":"LIMIT","kind":12}]}"#;
        assert_eq!(offered, Json::parse_any(expected).unwrap(), "{encoding}");
        server.stop();
    }
}

#[test]
fn d8_7_a_malformed_header_ends_the_process() {
    for (input, status) in [("Content-Type: x\r\n\r\n{}", 2), ("", 1)] {
        let mut process = Command::new(env!("CARGO_BIN_EXE_milkybar"))
            .args(["lsp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = process.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let out = process.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(status), "{}", text(&out));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn the_server_takes_no_file_and_no_option() {
    for (args, message) in [
        (&["lsp", "a.mb"][..], "unexpected argument 'a.mb'"),
        (&["lsp", "--json"], "unknown flag '--json'"),
    ] {
        let out = milkybar(args);
        assert_eq!(out.status.code(), Some(1));
        let err = String::from_utf8(out.stderr).unwrap();
        let expected = format!("error: {message}\nUsage: milkybar lsp\n");
        assert_eq!(err, expected);
    }
    let help = milkybar(&["help", "lsp"]);
    let help = String::from_utf8(help.stdout).unwrap();
    for needle in ["no protocol verdict", "no file is written"] {
        assert!(help.contains(needle), "{needle}\n{help}");
    }
}
