use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;

use milkybar_host::json::Json;

use super::position::Encoding::{self, Utf8, Utf16};
use super::server::serve;
use super::uri::{path_of, uri_of};

fn framed(body: impl ToString) -> Vec<u8> {
    let body = body.to_string();
    format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
}

fn frames(mut bytes: &[u8]) -> Vec<Json> {
    let mut found = Vec::new();
    while !bytes.is_empty() {
        let text = std::str::from_utf8(bytes).unwrap();
        let (header, rest) = text.split_once("\r\n\r\n").unwrap();
        let length = header.strip_prefix("Content-Length: ").unwrap();
        let (body, _) = rest.split_at(length.parse().unwrap());
        found.push(Json::parse_any(body).unwrap());
        bytes = &bytes[header.len() + 4 + body.len()..];
    }
    found
}

fn message(method: &str, params: Json) -> Json {
    Json::obj([
        ("jsonrpc", "2.0".into()),
        ("method", method.into()),
        ("params", params),
    ])
}

fn request(id: u64, method: &str, params: Json) -> Json {
    let Json::Obj(mut fields) = message(method, params) else {
        unreachable!()
    };
    fields.insert("id".into(), id.into());
    Json::Obj(fields)
}

fn initialize_in(folder: &str) -> Json {
    let params = format!(r#"{{"workspaceFolders":[{{"uri":"{folder}","name":"w"}}]}}"#);
    request(0, "initialize", Json::parse_any(&params).unwrap())
}

fn initialize(encoding: Encoding) -> Json {
    let offered = match encoding {
        Utf8 => r#"["utf-32","utf-8","utf-16"]"#,
        Utf16 => r#"["utf-16"]"#,
    };
    let params = format!(
        r#"{{"processId":-1,"capabilities":{{"general":{{"positionEncodings":{offered}}},
            "textDocument":{{"documentSymbol":{{"hierarchicalDocumentSymbolSupport":true}}}}}}}}"#
    );
    request(0, "initialize", Json::parse_any(&params).unwrap())
}

fn document(uri: &str, more: impl IntoIterator<Item = (&'static str, Json)>) -> Json {
    Json::obj([("uri", uri.into())].into_iter().chain(more))
}

fn open(uri: &str, text: &str) -> Json {
    let document = document(uri, [("version", 1.into()), ("text", text.into())]);
    let params = Json::obj([("textDocument", document)]);
    message("textDocument/didOpen", params)
}

fn change(uri: &str, version: u64, text: &str) -> Json {
    let changes = Json::Arr(vec![Json::obj([("text", text.into())])]);
    let params = [
        ("textDocument", document(uri, [("version", version.into())])),
        ("contentChanges", changes),
    ];
    message("textDocument/didChange", Json::obj(params))
}

fn about(method: &str, uri: &str) -> Json {
    message(method, Json::obj([("textDocument", document(uri, []))]))
}

fn symbols(id: u64, uri: &str) -> Json {
    let params = Json::obj([("textDocument", document(uri, []))]);
    request(id, "textDocument/documentSymbol", params)
}

fn at(id: u64, method: &str, uri: &str, (line, character): (u64, u64)) -> Json {
    let position = Json::obj([("line", line.into()), ("character", character.into())]);
    let context = Json::obj([("includeDeclaration", Json::Bool(true))]);
    let params = [
        ("textDocument", document(uri, [])),
        ("position", position),
        ("context", context),
    ];
    request(id, method, Json::obj(params))
}

const DEFINITION: &str = "textDocument/definition";
const REFERENCES: &str = "textDocument/references";

struct Session(Vec<Json>);

fn session(encoding: Encoding, messages: impl IntoIterator<Item = Json>) -> Session {
    session_from(initialize(encoding), messages)
}

fn session_from(first: Json, messages: impl IntoIterator<Item = Json>) -> Session {
    let last = [
        request(900, "shutdown", Json::Null),
        message("exit", Json::Null),
    ];
    let messages = [first].into_iter().chain(messages).chain(last);
    let input: Vec<u8> = messages.flat_map(framed).collect();
    let mut output = Vec::new();
    assert_eq!(serve(&input[..], &mut output), 0);
    Session(frames(&output))
}

impl Session {
    fn index(&self, id: u64) -> usize {
        let index = (self.0.iter()).position(|m| m.get("id") == Ok(&id.into()));
        index.unwrap_or_else(|| panic!("no answer to {id}"))
    }

    fn answer(&self, id: u64) -> &Json {
        self.0[self.index(id)].get("result").unwrap()
    }

    fn published(&self) -> impl Iterator<Item = &Json> {
        let is_answer = |m: &&Json| m.get("id").is_ok();
        self.0.iter().filter(move |m| !is_answer(m)).map(|m| {
            let method = m.get("method").unwrap();
            assert_eq!(method, &"textDocument/publishDiagnostics".into());
            m.get("params").unwrap()
        })
    }

    /// The diagnostics that an editor shows for `uri` when the answer to `id` arrives.
    fn shown(&self, uri: &str, id: u64) -> &[Json] {
        let before = &self.0[..self.index(id)];
        let of_uri = |m: &&Json| {
            let params = m.get("params");
            params.and_then(|p| p.get("uri")) == Ok(&uri.into())
        };
        let last = before.iter().rfind(of_uri);
        last.map_or(&[], |m| {
            let params = m.get("params").unwrap();
            params.get("diagnostics").unwrap().arr().unwrap()
        })
    }
}

fn text_of<'a>(json: &'a Json, key: &str) -> &'a str {
    json.get(key).unwrap().str().unwrap()
}

fn lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut rest = text;
    while let Some(at) = rest.find(['\r', '\n']) {
        lines.push(&rest[..at]);
        rest = &rest[at..];
        rest = rest.strip_prefix("\r\n").unwrap_or_else(|| &rest[1..]);
    }
    lines.push(rest);
    lines
}

fn selected(text: &str, range: &Json, encoding: Encoding) -> String {
    let point = |key: &str| {
        let point = range.get(key).unwrap();
        let number = |key| point.get(key).unwrap().num().unwrap() as usize;
        (number("line"), number("character"))
    };
    let ((line, start), (last, end)) = (point("start"), point("end"));
    assert_eq!(line, last);
    let line = lines(text)[line];
    match encoding {
        Utf8 => line[start..end].to_string(),
        Utf16 => {
            let units: Vec<_> = line.encode_utf16().collect();
            String::from_utf16(&units[start..end]).unwrap()
        }
    }
}

fn position(text: &str, needle: &str, encoding: Encoding) -> (u64, u64) {
    let mut found = lines(text)
        .into_iter()
        .enumerate()
        .filter_map(|(line, text)| {
            let before = &text[..text.find(needle)?];
            let character = match encoding {
                Utf8 => before.len(),
                Utf16 => before.encode_utf16().count(),
            };
            Some((line as u64, character as u64))
        });
    let position = found.next();
    position.unwrap_or_else(|| panic!("{needle}"))
}

struct Workspace(PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let id = std::process::id();
        let path = std::env::temp_dir().join(format!("milkybar-lsp {name}-{id}"));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn uri(&self) -> String {
        uri_of(self.0.to_str().unwrap())
    }

    fn write(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        fs::write(&path, text).unwrap();
        uri_of(path.to_str().unwrap())
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const APPROVAL: &str = include_str!("../../../../examples/unified/approval_imported.mb");
const RULES: &str = include_str!("../../../../examples/unified/rules.mb");
const QUORUM: &str = include_str!("../../../../examples/unified/quorum.mb");

#[test]
fn d8_2_a_definition_and_an_unsaved_change_cross_files() {
    let disk = Workspace::new("d8-2");
    let approval = &disk.write("approval_imported.mb", APPROVAL);
    let rules = &disk.write("rules.mb", RULES);
    let quorum = &disk.write("quorum.mb", QUORUM);
    let call = position(APPROVAL, "rules::accepted(enabled)", Utf8);
    let private = &RULES.replacen("pub fn", "fn", 1);
    let session = session(
        Utf8,
        [
            open(approval, APPROVAL),
            open(rules, RULES),
            at(1, DEFINITION, approval, call),
            change(rules, 2, private),
            symbols(2, approval),
            open(quorum, QUORUM),
            at(
                3,
                DEFINITION,
                quorum,
                position(QUORUM, "count::count_true", Utf8),
            ),
        ],
    );
    let definition = session.answer(1);
    assert_eq!(text_of(definition, "uri"), rules);
    let range = definition.get("range").unwrap();
    assert_eq!(selected(RULES, range, Utf8), "accepted");
    assert_eq!(range.get("start").unwrap().get("line"), Ok(&0.into()));

    assert!(session.shown(approval, 1).is_empty());
    let shown = session.shown(approval, 2);
    assert_eq!(shown.len(), 2);
    for diagnostic in shown {
        assert_eq!(text_of(diagnostic, "code"), "L0445");
        assert_eq!(text_of(diagnostic, "message"), "`accepted` is private");
        let range = diagnostic.get("range").unwrap();
        let call = selected(APPROVAL, range, Utf8);
        assert!(call.trim_start_matches('(').starts_with("rules::accepted("));
        let related = diagnostic.get("relatedInformation").unwrap();
        let [declaration] = related.arr().unwrap() else {
            panic!("{related}")
        };
        let location = declaration.get("location").unwrap();
        assert_eq!(text_of(location, "uri"), rules);
        let range = location.get("range").unwrap();
        assert_eq!(selected(private, range, Utf8), "accepted");
    }
    assert!(session.shown(rules, 2).is_empty());
    assert_eq!(fs::read_to_string(path_of(rules)).unwrap(), RULES);

    assert_eq!(session.answer(3), &Json::Null);
}

#[test]
fn d8_3_ranges_cover_the_same_characters_in_both_encodings() {
    let text = "test \"\u{1d11e}\" { assert missing; }\r\n\
        \ttest \"\u{e9}\" { assert missing; }\r\n\
        // a comment\r\n// that goes on \u{1d11e}\n\
        fn g() -> bool { return true; }\n\
        test \"\u{1d11e}\u{e9}\" { assert g(); }\r\n\
        test \"last\" { assert missing; }";
    let uri = "file:///d8/positions.mb";
    let unfinished = "fn\r\ng(\u{e9}";
    for (encoding, first, lone) in [(Utf8, 21, 7), (Utf16, 19, 5)] {
        assert_eq!(
            position(text, "missing", encoding),
            (0, first),
            "{encoding:?}"
        );
        let (line, start) = position(text, "g();", encoding);
        let session = session(
            encoding,
            [
                open(uri, text),
                at(1, DEFINITION, uri, (line, start - 1)),
                at(2, DEFINITION, uri, (line, start)),
                at(3, DEFINITION, uri, (line, start + 1)),
                at(4, DEFINITION, uri, (line, start + 2)),
                change(uri, 2, unfinished),
                symbols(5, uri),
                change(uri, 3, "// \u{1d11e}\r\u{e9}\r\nfn g("),
                symbols(6, uri),
            ],
        );
        let capabilities = session.answer(0).get("capabilities").unwrap();
        assert_eq!(text_of(capabilities, "positionEncoding"), encoding.name());

        let shown = session.shown(uri, 1);
        let ranges = shown.iter().map(|d| d.get("range").unwrap());
        let ranges: Vec<_> = ranges.collect();
        let covered: Vec<_> = (ranges.iter())
            .map(|r| selected(text, r, encoding))
            .collect();
        assert_eq!(covered, ["missing"; 3]);
        let start = |range: &Json| {
            let start = range.get("start").unwrap();
            let number = |key| start.get(key).unwrap().num().unwrap();
            (number("line"), number("character"))
        };
        let starts: Vec<_> = ranges.iter().map(|r| start(r)).collect();
        assert_eq!(starts[0], (0, first));
        assert_eq!(starts[1].0, 1);
        assert_eq!(starts[2].0, 6);

        assert_eq!(session.answer(1), &Json::Null);
        assert_eq!(session.answer(4), &Json::Null);
        for id in [2, 3] {
            let range = session.answer(id).get("range").unwrap();
            assert_eq!(start(range), (4, 3));
            assert_eq!(selected(text, range, encoding), "g");
        }

        let [error] = session.shown(uri, 5) else {
            panic!("one lexical error")
        };
        let range = error.get("range").unwrap();
        assert_eq!(selected(unfinished, range, encoding), "\u{e9}");
        assert_eq!(start(range), (1, 2));
        let [error] = session.shown(uri, 6) else {
            panic!("one carriage return error")
        };
        assert!(text_of(error, "message").contains("carriage return"));
        assert_eq!(start(error.get("range").unwrap()), (0, lone));
    }
}

#[test]
fn d8_4_nothing_runs_and_no_verdict_is_shown() {
    let text = "fn no() -> bool { return false; }
property never(x: u8) { assert no(); }
test \"fails\" { assert no(); }
protocol P {
    role A {}
    role B {}
    step s { A { let on = false; } A -> B: on; }
    verify B { assert on; }
}
";
    let uri = "file:///d8/fails.mb";
    let session = session(Utf8, [open(uri, text), symbols(1, uri)]);
    let published: Vec<_> = session.published().collect();
    assert_eq!(published.len(), 1);
    assert_eq!(
        published[0].get("diagnostics"),
        Ok(&Json::Arr(Vec::new())),
        "{}",
        published[0]
    );
    assert_eq!(session.0.len(), 4);
}

fn formatting(id: u64, uri: &str) -> Json {
    let options = Json::obj([("tabSize", 2.into()), ("insertSpaces", Json::Bool(true))]);
    let params = [("textDocument", document(uri, [])), ("options", options)];
    request(id, "textDocument/formatting", Json::obj(params))
}

/// The text after `edits`, if they are one edit of the whole of `text`.
fn edited(text: &str, edits: &Json, encoding: Encoding) -> String {
    let [edit] = edits.arr().unwrap() else {
        panic!("one edit: {edits}")
    };
    let lines = lines(text);
    let last = lines.last().unwrap();
    let width = match encoding {
        Utf8 => last.len(),
        Utf16 => last.encode_utf16().count(),
    };
    let point = |line: usize, character: usize| {
        Json::obj([
            ("line", (line as u64).into()),
            ("character", (character as u64).into()),
        ])
    };
    let whole = Json::obj([
        ("start", point(0, 0)),
        ("end", point(lines.len() - 1, width)),
    ]);
    assert_eq!(edit.get("range"), Ok(&whole), "{encoding:?}");
    text_of(edit, "newText").to_string()
}

#[test]
fn d8_5_a_document_that_does_not_parse_has_its_errors_and_no_symbols() {
    let disk = Workspace::new("d8-5");
    let rules = &disk.write("rules.mb", RULES);
    let broken = &RULES.replacen("return enabled;", "return enabled", 1);
    let session = session(
        Utf8,
        [
            open(rules, RULES),
            symbols(1, rules),
            change(rules, 2, broken),
            symbols(2, rules),
            at(
                3,
                DEFINITION,
                rules,
                position(RULES, "accepted(true)", Utf8),
            ),
            about("textDocument/didSave", rules),
            symbols(4, rules),
            formatting(5, rules),
        ],
    );
    let found = session.answer(1).arr().unwrap();
    let found: Vec<_> = found.iter().map(|s| text_of(s, "name")).collect();
    assert_eq!(found, ["accepted", "library self check"]);
    let [error] = session.shown(rules, 2) else {
        panic!("one syntax error")
    };
    assert_eq!(text_of(error, "code"), "L0101");
    let none = Json::Arr(Vec::new());
    assert_eq!(session.answer(2), &none);
    assert_eq!(session.answer(3), &Json::Null);
    assert_eq!(session.answer(4), &none);
    assert_eq!(session.answer(5), &none);

    let files: Vec<_> = fs::read_dir(&disk.0).unwrap().collect();
    assert_eq!(files.len(), 1);
    assert_eq!(fs::read_to_string(path_of(rules)).unwrap(), RULES);
}

#[test]
fn d8_5_formatting_gives_one_edit_or_none_and_writes_no_file() {
    let disk = Workspace::new("d8-5-format");
    let untidy = "// \u{e9}\u{1d11e}\r\nfn  f( x:u8 )->u8{return x;}\r\ntest \"\u{1d11e}\" { assert f(1u8)==1u8; }";
    let tidy = &milkybar_lang::preview::format(untidy).unwrap();
    assert_ne!(tidy, untidy);
    let uri = &disk.write("untidy.mb", untidy);
    let closed = &format!("{}/closed.mb", disk.uri());
    for encoding in [Utf8, Utf16] {
        let session = session(
            encoding,
            [
                open(uri, "fn f() {"),
                change(uri, 2, untidy),
                formatting(1, uri),
                change(uri, 3, tidy),
                formatting(2, uri),
                change(uri, 4, &untidy.replacen("{return", "{return;", 1)),
                formatting(3, uri),
                formatting(4, closed),
            ],
        );
        let capabilities = session.answer(0).get("capabilities").unwrap();
        assert_eq!(
            capabilities.get("documentFormattingProvider"),
            Ok(&Json::Bool(true))
        );
        let edits = session.answer(1);
        assert_eq!(&edited(untidy, edits, encoding), tidy, "{encoding:?}");
        let none = Json::Arr(Vec::new());
        for id in [2, 3, 4] {
            assert_eq!(session.answer(id), &none, "{id} {encoding:?}");
        }
        assert!(session.shown(uri, 1).is_empty());
        assert_eq!(session.shown(uri, 3).len(), 1);
    }
    let files: Vec<_> = fs::read_dir(&disk.0).unwrap().collect();
    assert_eq!(files.len(), 1);
    assert_eq!(fs::read_to_string(path_of(uri)).unwrap(), untidy);
}

struct Pieces<'a>(Vec<&'a [u8]>);

impl Read for Pieces<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Ok(0);
        }
        let piece = self.0.remove(0);
        into[..piece.len()].copy_from_slice(piece);
        Ok(piece.len())
    }
}

#[test]
fn d8_6_a_burst_of_changes_is_checked_once() {
    let uri = "file:///d8/burst.mb";
    let changes = (2..=51).map(|version| {
        let text = format!("test \"t\" {{ assert missing_{version}; }}");
        change(uri, version, &text)
    });
    let first: Vec<u8> = [initialize(Utf8), open(uri, RULES)]
        .into_iter()
        .flat_map(framed)
        .collect();
    let burst: Vec<u8> = changes.chain([symbols(1, uri)]).flat_map(framed).collect();
    let mut pieces = vec![&first[..]];
    pieces.extend(burst.chunks(burst.len() / 7 + 1));
    let mut output = Vec::new();
    assert_eq!(serve(Pieces(pieces), &mut output), 1);
    let session = Session(frames(&output));
    let versions: Vec<_> = (session.published())
        .map(|p| p.get("version").unwrap().num().unwrap())
        .collect();
    assert_eq!(versions, [1, 51]);
    let [shown] = session.shown(uri, 1) else {
        panic!("one finding")
    };
    assert!(text_of(shown, "message").contains("missing_51"));
    assert_eq!(session.answer(1).arr().unwrap().len(), 1);
}

fn run(input: &[u8]) -> (Vec<Json>, i32) {
    let mut output = Vec::new();
    let status = serve(input, &mut output);
    (frames(&output), status)
}

#[test]
fn d8_7_the_life_of_a_server_has_the_codes_of_the_protocol() {
    let uri = "file:///d8/life.mb";
    let cancel = |id: u64| message("$/cancelRequest", Json::obj([("id", id.into())]));
    let exit = || message("exit", Json::Null);
    let messages = [
        symbols(1, uri),
        initialize(Utf8),
        request(2, "textDocument/hover", Json::Null),
        symbols(3, uri),
        symbols(4, uri),
        cancel(3),
        request(
            5,
            DEFINITION,
            Json::obj([("textDocument", document(uri, []))]),
        ),
        initialize(Utf8),
        Json::Arr(Vec::new()),
        message("$/unknown", Json::Null),
        request(6, "shutdown", Json::Null),
        symbols(7, uri),
        exit(),
    ];
    let mut input: Vec<u8> = messages.into_iter().flat_map(framed).collect();
    input.extend(framed("{not JSON"));
    let (answers, status) = run(&input);
    let outcomes: Vec<_> = (answers.iter())
        .map(|answer| {
            let id = answer.get("id").unwrap().to_string();
            let code = answer.get("error").and_then(|e| e.get("code"));
            (id, code.map_or("ok".to_string(), ToString::to_string))
        })
        .collect();
    let expected = [
        ("1", "-32002"),
        ("0", "ok"),
        ("2", "-32601"),
        ("3", "-32800"),
        ("4", "ok"),
        ("5", "-32602"),
        ("0", "-32600"),
        ("null", "-32600"),
        ("6", "ok"),
        ("7", "-32600"),
    ];
    assert_eq!(
        outcomes,
        expected.map(|(id, code)| (id.into(), code.into()))
    );
    assert_eq!(status, 0);

    assert_eq!(run(&framed(exit())), (Vec::new(), 1));
    assert_eq!(run(b""), (Vec::new(), 1));
    let (answers, status) = run(&framed("{not JSON"));
    let code = answers[0].get("error").unwrap().get("code").unwrap();
    assert_eq!((code.to_string().as_str(), status), ("-32700", 1));

    for malformed in [
        "Content-Type: text\r\n\r\n{}",
        "Content-Length: many\r\n\r\n{}",
        "Content-Length: -1\r\n\r\n{}",
        "no header\r\n\r\n{}",
        "Content-Length: 20\r\n\r\n{}",
        "Content-Length: 18446744073709551615\r\n\r\n{}",
        &"x".repeat(5000),
    ] {
        let mut input = framed(initialize(Utf8));
        input.extend(malformed.bytes());
        let (answers, status) = run(&input);
        assert_eq!((answers.len(), status), (1, 2), "{malformed}");
    }
}

#[test]
fn d8_8_a_type_error_hides_no_definition() {
    let text = "fn wrong() -> u8 { return true; }
fn right(x: u8) -> u8 { return x; }
fn caller() -> u8 { return (right(right(1u8))); }
";
    let uri = "file:///d8/types.mb";
    let (line, start) = position(text, "right(right", Utf8);
    let session = session(
        Utf8,
        [
            open(uri, text),
            at(1, DEFINITION, uri, (line, start)),
            at(2, DEFINITION, uri, (line, start + 6)),
            at(3, REFERENCES, uri, position(text, "right(x", Utf8)),
        ],
    );
    assert_eq!(session.shown(uri, 1).len(), 1);
    for id in [1, 2] {
        let range = session.answer(id).get("range").unwrap();
        let line = range.get("start").unwrap().get("line");
        assert_eq!(line, Ok(&1.into()));
        assert_eq!(selected(text, range, Utf8), "right");
    }
    let places = session.answer(3).arr().unwrap();
    let places: Vec<_> = (places.iter())
        .map(|place| selected(text, place.get("range").unwrap(), Utf8))
        .collect();
    assert_eq!(places, ["right"; 3]);
}

#[test]
fn an_operator_names_no_function() {
    let text = "import \"std/algebra.mb\" as algebra;
opaque struct Key { v: u8 }
impl algebra::Additive for Key {
    fn zero() -> Self { return Key { v: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Key { v: a.v ^ b.v }; }
}
fn key(v: u8) -> Key { return Key { v: v }; }
fn sum(k: Key) -> Key { return key(1) + k; }
fn twice(k: Key) -> Key { return k + k; }
";
    let uri = "file:///d8/operator.mb";
    let (line, operand) = position(text, "k + k", Utf8);
    let session = session(
        Utf8,
        [
            open(uri, text),
            at(1, DEFINITION, uri, position(text, "key(1)", Utf8)),
            at(2, DEFINITION, uri, (line, operand)),
            at(3, REFERENCES, uri, position(text, "add(a", Utf8)),
        ],
    );
    assert!(session.shown(uri, 1).is_empty());
    let range = session.answer(1).get("range").unwrap();
    let line = range.get("start").unwrap().get("line");
    assert_eq!(line, Ok(&6.into()));
    assert_eq!(session.answer(2), &Json::Null);
    let places = session.answer(3).arr().unwrap();
    let places: Vec<_> = (places.iter())
        .map(|place| selected(text, place.get("range").unwrap(), Utf8))
        .collect();
    assert_eq!(places, ["add"]);
}

#[test]
fn a_root_is_checked_again_when_a_missing_import_appears_and_when_it_goes() {
    let (root, library) = ("file:///d8/a%20b/root.mb", "file:///d8/a%20b/lib.mb");
    let text = "import \"lib.mb\" as lib;\nfn f() -> bool { return lib::accepted(true); }\n";
    let session = session(
        Utf16,
        [
            open(root, text),
            symbols(1, root),
            open(library, RULES),
            symbols(2, root),
            at(3, REFERENCES, library, position(RULES, "accepted", Utf16)),
            about("textDocument/didClose", library),
            symbols(4, root),
            about("textDocument/didClose", root),
            symbols(5, root),
        ],
    );
    let codes = |id| {
        let shown = session.shown(root, id).iter();
        shown.map(|d| text_of(d, "code")).collect::<Vec<_>>()
    };
    assert_eq!(codes(1), ["L0440"]);
    assert!(codes(2).is_empty());
    let places = session.answer(3).arr().unwrap();
    let places: Vec<_> = places.iter().map(|p| text_of(p, "uri")).collect();
    assert_eq!(places, [library, library, root]);
    assert_eq!(codes(4), ["L0440"]);
    assert!(codes(5).is_empty());
    assert_eq!(session.answer(5), &Json::Arr(Vec::new()));
}

#[test]
fn a_finding_that_two_roots_share_is_shown_once() {
    let disk = Workspace::new("shared");
    let wrong = "pub struct Pair { a: u8 }
pub fn first(p: Pair) -> u8 { return p; }
";
    let importing = "import \"lib.mb\" as lib;
fn f(p: lib::Pair) -> u8 { return lib::first(p); }
";
    let library = &disk.write("lib.mb", wrong);
    let root = &disk.write("root.mb", importing);
    let session = session(
        Utf8,
        [
            open(root, importing),
            symbols(1, root),
            open(library, wrong),
            symbols(2, root),
            about("textDocument/didClose", library),
            symbols(3, root),
            about("textDocument/didClose", root),
            symbols(4, root),
        ],
    );
    for (id, name) in [(1, "lib.mb::Pair"), (2, "`Pair`"), (3, "lib.mb::Pair")] {
        let [shown] = session.shown(library, id) else {
            panic!("one finding for {id}")
        };
        assert!(text_of(shown, "message").contains(name), "{shown}");
        assert!(session.shown(root, id).is_empty());
    }
    assert!(session.shown(library, 4).is_empty());
}

/// Input that arrives one step after the other, each once the server has nothing left to do.
struct Steps<'a>(std::vec::IntoIter<&'a dyn Fn() -> Vec<Json>>);

impl Read for Steps<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let step = self.0.next().map_or_else(Vec::new, |step| step());
        let bytes: Vec<u8> = step.into_iter().flat_map(framed).collect();
        into[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}

fn in_steps(steps: Vec<&dyn Fn() -> Vec<Json>>) -> Session {
    let mut output = Vec::new();
    assert_eq!(serve(Steps(steps.into_iter()), &mut output), 1);
    Session(frames(&output))
}

fn project(roots: &[&str]) -> String {
    let targets = roots.iter().enumerate();
    let targets = targets.map(|(at, root)| format!(r#"{{"name":"t{at}","root":"{root}"}}"#));
    let targets = targets.collect::<Vec<_>>().join(",");
    format!(r#"{{"format":"milkybar-project-1","language":"milkybar-0.1","targets":[{targets}]}}"#)
}

#[test]
fn a_target_is_checked_with_the_open_text_of_what_it_loads() {
    let disk = Workspace::new("project");
    fs::create_dir_all(disk.0.join("src")).unwrap();
    disk.write(
        "milkybar.json",
        &project(&["src/approval.mb", "src/none.mb"]),
    );
    let approval = &disk.write("src/approval.mb", APPROVAL);
    let private = &RULES.replacen("pub fn", "fn", 1);
    let rules = &disk.write("src/rules.mb", private);
    let loose = &disk.write("loose.mb", "");
    let missing = &format!("{}/src/none.mb", disk.uri());
    let call = position(RULES, "accepted(true)", Utf16);
    let session = in_steps(vec![
        &|| vec![initialize_in(&disk.uri())],
        &|| vec![symbols(1, approval)],
        &|| vec![open(rules, RULES), at(2, DEFINITION, rules, call)],
        &|| vec![open(loose, "test \"t\" { assert x; }"), symbols(3, loose)],
        &|| vec![at(4, REFERENCES, rules, call)],
        &|| vec![about("textDocument/didClose", rules), symbols(5, rules)],
        &|| vec![open(missing, RULES), symbols(6, missing)],
    ]);
    let codes = |uri: &str, id| {
        let shown = session.shown(uri, id).iter();
        shown.map(|d| text_of(d, "code")).collect::<Vec<_>>()
    };
    assert_eq!(codes(approval, 1), ["L0445"; 2]);
    let [unread] = session.shown(missing, 1) else {
        panic!("one finding")
    };
    assert_eq!(text_of(unread, "code"), "L0463");
    let message = text_of(unread, "message");
    assert!(message.starts_with("failed to read "), "{message}");

    assert!(codes(approval, 2).is_empty());
    assert_eq!(text_of(session.answer(2), "uri"), rules);
    assert_eq!(codes(loose, 3), ["L0203"]);
    let places = session.answer(4).arr().unwrap();
    let mut places: Vec<_> = places.iter().map(|p| text_of(p, "uri")).collect();
    places.sort_unstable();
    assert_eq!(places, [approval, approval, rules, rules]);
    assert_eq!(codes(approval, 5), ["L0445"; 2]);
    assert!(codes(missing, 6).is_empty());
}

#[test]
fn an_import_that_is_not_utf8_is_shown_at_the_import_until_it_is_open() {
    let disk = Workspace::new("import-not-utf8");
    let approval = &disk.write("approval.mb", APPROVAL);
    let rules = &disk.write("rules.mb", RULES);
    let wrong = [RULES.as_bytes(), b"// caf\xe9\n"].concat();
    fs::write(disk.0.join("rules.mb"), wrong).unwrap();
    let session = in_steps(vec![
        &|| vec![initialize_in(&disk.uri())],
        &|| vec![open(approval, APPROVAL), symbols(1, approval)],
        &|| vec![open(rules, RULES), symbols(2, rules)],
    ]);
    let [error] = session.shown(approval, 1) else {
        panic!("one finding")
    };
    assert_eq!(text_of(error, "code"), "L0463");
    let message = text_of(error, "message");
    assert!(message.starts_with("failed to read "), "{message}");
    assert!(message.contains("rules.mb: ") && message.contains("UTF-8"));
    let range = error.get("range").unwrap();
    assert_eq!(selected(APPROVAL, range, Utf16), "import");
    assert!(session.shown(approval, 2).is_empty());
}

#[test]
fn a_refused_project_file_is_shown_once_and_read_again() {
    let disk = Workspace::new("refused");
    let wrong = "test \"t\" { assert x; }";
    let target = &disk.write("target.mb", wrong);
    let loose = &disk.write("loose.mb", RULES);
    disk.write("milkybar.json", &project(&["../target.mb"]));
    let session = in_steps(vec![
        &|| vec![initialize_in(&disk.uri())],
        &|| vec![open(loose, RULES), symbols(1, loose)],
        &|| {
            disk.write("milkybar.json", &project(&["target.mb"]));
            vec![about("textDocument/didSave", loose), symbols(2, loose)]
        },
        &|| {
            fs::remove_file(disk.0.join("milkybar.json")).unwrap();
            vec![about("textDocument/didSave", loose), symbols(3, loose)]
        },
    ]);
    let is_message = |m: &&Json| m.get("method") == Ok(&"window/showMessage".into());
    let messages: Vec<_> = session.0.iter().filter(is_message).collect();
    let [message] = messages[..] else {
        panic!("one message")
    };
    let text = text_of(message.get("params").unwrap(), "message");
    assert!(text.starts_with("invalid project file "), "{text}");
    assert!(text.contains("`targets[0].root` needs"), "{text}");
    assert!(session.shown(target, 1).is_empty());
    assert_eq!(session.answer(1).arr().unwrap().len(), 2);
    assert_eq!(session.shown(target, 2).len(), 1);
    assert!(session.shown(target, 3).is_empty());
}

#[test]
fn a_project_file_that_turns_invalid_takes_its_targets_away() {
    let disk = Workspace::new("invalidated");
    let calling = "import \"rules.mb\" as rules;
fn f() -> bool { return rules::accepted(true); }
";
    let wrong = &format!("{calling}fn wrong() -> u8 {{ return true; }}\n");
    let worse = &format!("{wrong}fn worse() -> u8 {{ return false; }}\n");
    let rules = &disk.write("rules.mb", RULES);
    let target = &disk.write("target.mb", wrong);
    let loose = &disk.write("loose.mb", calling);
    let file = &disk.write("milkybar.json", &project(&["target.mb"]));
    let call = position(calling, "accepted", Utf16);
    let save = |uri: &str| about("textDocument/didSave", uri);
    let session = in_steps(vec![
        &|| vec![initialize_in(&disk.uri())],
        &|| vec![symbols(1, target)],
        &|| vec![open(loose, calling), at(2, REFERENCES, loose, call)],
        &|| {
            disk.write("milkybar.json", &project(&["target.mb", "../loose.mb"]));
            vec![save(loose), at(3, REFERENCES, loose, call)]
        },
        &|| {
            disk.write("target.mb", worse);
            vec![save(target), symbols(4, target)]
        },
        &|| vec![change(loose, 2, wrong), at(5, REFERENCES, loose, call)],
        &|| {
            fs::remove_file(disk.0.join("milkybar.json")).unwrap();
            vec![save(target), symbols(6, target)]
        },
        &|| vec![save(loose), at(7, REFERENCES, loose, call)],
        &|| vec![open(target, wrong), at(8, REFERENCES, loose, call)],
    ]);

    let is_wrong = |uri: &str, id| {
        let [finding] = session.shown(uri, id) else {
            panic!("one finding in {uri} for {id}")
        };
        assert_eq!(text_of(finding, "code"), "L0204");
        let message = "type mismatch: expected `u8`, found `bool`";
        assert_eq!(text_of(finding, "message"), message);
        let range = finding.get("range").unwrap();
        assert_eq!(selected(wrong, range, Utf16), "true");
    };
    let callers = |id| {
        let places = session.answer(id).arr().unwrap().iter();
        places.map(|p| text_of(p, "uri")).collect::<Vec<_>>()
    };
    is_wrong(target, 1);
    assert_eq!(session.answer(1).arr().unwrap().len(), 2);
    is_wrong(target, 2);
    assert!(session.shown(loose, 2).is_empty());
    assert_eq!(callers(2), [loose, rules, rules, target]);

    let is_refusal = |m: &Json| m.get("method") == Ok(&"window/showMessage".into());
    let refusals: Vec<_> = (0..session.0.len())
        .filter(|&at| is_refusal(&session.0[at]))
        .collect();
    let [refusal] = refusals[..] else {
        panic!("one refusal")
    };
    assert!((session.index(2)..session.index(3)).contains(&refusal));
    let refusal = session.0[refusal].get("params").unwrap();
    let expected = format!(
        "invalid project file {}: `targets[1].root` needs a relative path with forward slashes and without `.`, `..`, an empty part, a backslash or a colon, got \"../loose.mb\"",
        path_of(file)
    );
    assert_eq!(text_of(refusal, "message"), expected);

    for id in 3..=7 {
        assert!(session.shown(target, id).is_empty(), "{id}");
    }
    for id in [4, 6] {
        assert_eq!(session.answer(id), &Json::Arr(Vec::new()), "{id}");
    }
    for id in [3, 5, 7] {
        assert_eq!(callers(id), [loose, rules, rules], "{id}");
    }
    is_wrong(loose, 5);
    is_wrong(loose, 7);

    is_wrong(target, 8);
    assert_eq!(callers(8), [loose, rules, rules, target]);
    let uri = &target.as_str().into();
    let of_target = |m: &&Json| m.get("params").and_then(|p| p.get("uri")) == Ok(uri);
    let findings = (session.0.iter().filter(of_target)).map(|m| {
        let shown = m.get("params").unwrap().get("diagnostics").unwrap();
        shown.arr().unwrap().len()
    });
    assert_eq!(findings.collect::<Vec<_>>(), [1, 0, 1]);
}

#[test]
fn symbols_have_the_shape_that_the_client_reads() {
    let uri = "file:///d8/approval.mb";
    let nested = session(Utf8, [open(uri, APPROVAL), symbols(1, uri)]);
    let [protocol, test] = nested.answer(1).arr().unwrap() else {
        panic!("two items")
    };
    assert_eq!(text_of(test, "name"), "enabled requests pass");
    let children = protocol.get("children").unwrap().arr().unwrap();
    let children: Vec<_> = children.iter().map(|c| text_of(c, "name")).collect();
    assert_eq!(children, ["Client", "Server", "submit"]);

    let plain = request(
        0,
        "initialize",
        Json::obj([("capabilities", Json::obj([]))]),
    );
    let messages = [plain, open(uri, APPROVAL), symbols(1, uri)];
    let input: Vec<u8> = messages.into_iter().flat_map(framed).collect();
    let flat = Session(run(&input).0);
    let flat = flat.answer(1).arr().unwrap();
    let flat: Vec<_> = (flat.iter())
        .map(|s| {
            (
                text_of(s, "name"),
                s.get("containerName").map(Json::to_string),
            )
        })
        .collect();
    let inside = || Ok("\"Approval\"".to_string());
    assert_eq!(flat.len(), 5);
    assert!(flat[0].1.is_err() && flat[4].1.is_err());
    assert_eq!(
        flat[1..4],
        [
            ("Client", inside()),
            ("Server", inside()),
            ("submit", inside())
        ]
    );
}

#[test]
fn a_uri_names_the_path_that_an_import_resolves_to() {
    for (uri, path) in [
        ("file:///a/b.mb", "/a/b.mb"),
        ("file://localhost/a/./x/../b.mb", "/a/b.mb"),
        ("file:///a%20b/%C3%A9.mb", "/a b/\u{e9}.mb"),
        ("file://host/a.mb", "file://host/a.mb"),
        ("file:///a%2.mb", "file:///a%2.mb"),
        ("untitled:Untitled-1", "untitled:Untitled-1"),
    ] {
        assert_eq!(path_of(uri), path);
    }
    assert_eq!(uri_of("/a b/\u{e9}%.mb"), "file:///a%20b/%C3%A9%25.mb");
    assert_eq!(uri_of("untitled:Untitled-1"), "untitled:Untitled-1");
}

const NAMES: &str = "pub const LIMIT: u8 = 2;
pub struct Pair { left: u8, right: u8 }
pub enum Shape { Empty, Full(u8) }
pub trait Doubled { type Out; fn doubled(a: Self) -> Self::Out; }
";
const USES: &str = "import \"names.mb\" as names;
type Alias = names::Pair; struct Own { half: u8 }
impl names::Doubled for Own { type Out = u8; fn doubled(a: Self) -> u8 { return a.half * 2; } }
fn size(s: names::Shape) -> u8 {
    return match s { names::Shape::Empty => 0, names::Shape::Full(n) => n };
}
fn sum<T: names::Doubled<Out = u8>, const N: usize>(items: [T; N]) -> u8 {
    let mut total = 0u8;
    for i in 0..N { total = total ^ T::doubled(items[i]); }
    return total;
}
test \"\u{1d11e}\" { let p = Alias { left: names::LIMIT, right: 1 }; let q = Own { half: p.left }; assert sum([q]) == Own::doubled(q); }
";

type Named<'a> = (&'a str, &'a str, &'a str, u64);

fn assert_definitions(files: &[(&str, &str)], text: &str, encoding: Encoding, named: &[Named]) {
    let (uri, _) = files[0];
    let places = named.iter().map(|(before, name, ..)| {
        let (line, start) = position(text, &format!("{before}{name}"), encoding);
        (line, start + before.len() as u64)
    });
    let requests = (1..)
        .zip(places)
        .map(|(id, place)| at(id, DEFINITION, uri, place));
    let opened = files.iter().map(|(uri, text)| open(uri, text));
    let session = session(encoding, opened.chain(requests));
    assert!(
        session.shown(uri, 1).is_empty(),
        "{:?}",
        session.shown(uri, 1)
    );
    for (id, (before, name, file, line)) in (1..).zip(named) {
        let answer = session.answer(id);
        assert_ne!(answer, &Json::Null, "{before}{name}");
        assert_eq!(text_of(answer, "uri"), *file, "{before}{name}");
        let range = answer.get("range").unwrap();
        let (_, text) = files.iter().find(|(uri, _)| uri == file).unwrap();
        assert_eq!(&selected(text, range, encoding), name);
        let start = range.get("start").unwrap();
        assert_eq!(start.get("line"), Ok(&(*line).into()), "{before}{name}");
    }
}

#[test]
fn d8_9_every_kind_of_name_has_a_definition() {
    let (uses, names) = ("file:///d8/uses.mb", "file:///d8/names.mb");
    for encoding in [Utf8, Utf16] {
        let files = [(uses, USES), (names, NAMES)];
        assert_definitions(
            &files,
            USES,
            encoding,
            &[
                ("= names::", "Pair", names, 1),
                ("impl names::", "Doubled", names, 3),
                ("for ", "Own", uses, 1),
                ("{ type ", "Out", names, 3),
                ("; fn ", "doubled", names, 3),
                ("return a.", "half", uses, 1),
                ("return ", "a", uses, 2),
                ("match ", "s", uses, 3),
                ("s { names::Shape::", "Empty", names, 2),
                ("s { names::", "Shape", names, 2),
                ("(n) => ", "n", uses, 4),
                ("Doubled<", "Out", names, 3),
                ("items: [", "T", uses, 6),
                ("items: [T; ", "N", uses, 6),
                ("{ ", "total", uses, 7),
                ("items[", "i", uses, 8),
                ("^ T::", "doubled", names, 3),
                ("let p = ", "Alias", uses, 1),
                ("Alias { ", "left", names, 1),
                ("half: p.", "left", names, 1),
                ("left: names::", "LIMIT", names, 0),
                ("== Own::", "doubled", uses, 2),
                ("sum([", "q", uses, 11),
            ],
        );
    }
}

const EXCHANGE: &str = "protocol Exchange {
    group G = Ristretto255 encoding ristretto255 hash sha256;
    role Alice { knows Bob.B; secret a = random(Scalar); }
    role Bob { secret b = random(Scalar); public B = b * G; }
    step exchange {
        Alice { let A = a * G; }
        Alice -> Bob: A;
    }
    step derive {
        Bob { let k = hash(\"\u{1d11e}\", b * A); }
        Alice { let k = hash(\"\u{1d11e}\", a * B); }
    }
    verify { assert Alice.k == Bob.k; }
    threat { sessions Alice = 1, Bob = 1; network active; corrupt Bob after step exchange; }
    goal secrecy Alice.k;
}
";

fn references<'a>(
    files: &[(&'a str, &str)],
    (before, name): (&str, &str),
    encoding: Encoding,
) -> Vec<(&'a str, u64, String)> {
    let (uri, text) = files[0];
    let (line, start) = position(text, &format!("{before}{name}"), encoding);
    let place = (line, start + before.len() as u64);
    let opened = files.iter().map(|(uri, text)| open(uri, text));
    let session = session(encoding, opened.chain([at(1, REFERENCES, uri, place)]));
    let places = session.answer(1).arr().unwrap().iter().map(|place| {
        let (uri, text) = (files.iter())
            .find(|(uri, _)| *uri == text_of(place, "uri"))
            .unwrap();
        let range = place.get("range").unwrap();
        let line = range.get("start").unwrap().get("line").unwrap();
        (*uri, line.num().unwrap(), selected(text, range, encoding))
    });
    places.collect()
}

#[test]
fn d8_9_roles_steps_and_messages_have_definitions() {
    let uri = "file:///d8/exchange.mb";
    for encoding in [Utf8, Utf16] {
        assert_definitions(
            &[(uri, EXCHANGE)],
            EXCHANGE,
            encoding,
            &[
                ("knows ", "Bob", uri, 3),
                ("knows Bob.", "B", uri, 3),
                ("b * ", "G", uri, 1),
                ("-> ", "Bob", uri, 3),
                ("Bob: ", "A", uri, 5),
                ("b * ", "A", uri, 5),
                ("a * ", "B", uri, 3),
                ("assert ", "Alice", uri, 2),
                ("== Bob.", "k", uri, 9),
                ("after step ", "exchange", uri, 4),
                ("secrecy Alice.", "k", uri, 10),
            ],
        );
    }
}

#[test]
fn d8_9_references_cross_files_and_include_the_declaration() {
    let (uses, names) = ("file:///d8/uses.mb", "file:///d8/names.mb");
    let named = |uri, line, name: &str| (uri, line, name.to_string());
    for encoding in [Utf8, Utf16] {
        let from = |files: &[(&'static str, &str)], name| references(files, name, encoding);
        let library = [(names, NAMES), (uses, USES)];
        assert_eq!(
            from(&library, ("const ", "LIMIT")),
            [named(names, 0, "LIMIT"), named(uses, 11, "LIMIT")]
        );
        assert_eq!(
            from(&library, ("{ ", "left")),
            [
                named(names, 1, "left"),
                named(uses, 11, "left"),
                named(uses, 11, "left")
            ]
        );
        let program = [(uses, USES), (names, NAMES)];
        let imports = from(&program, ("as ", "names"));
        assert_eq!(imports.len(), 1 + USES.matches("names::").count());
        assert!(imports.iter().all(|(uri, ..)| *uri == uses));
        let at_the_alias = from(&program, ("left: ", "names"));
        assert_eq!(at_the_alias, from(&program, ("left: names::", "LIMIT")));
        let total = from(&program, ("mut ", "total"));
        assert_eq!(total.len(), 4);
    }
}

fn announcing(encoding: Encoding, features: &str) -> Json {
    let encoding = encoding.name();
    let params = format!(
        r#"{{"capabilities":{{"general":{{"positionEncodings":["{encoding}"]}},"textDocument":{features}}}}}"#
    );
    request(0, "initialize", Json::parse_any(&params).unwrap())
}

const HOVER: &str = "textDocument/hover";

const HOVERED: &str = "import \"std/algebra.mb\" as algebra;
const WIDTH: usize = 4 * 8;
fn mix(key: secret [u8; WIDTH], pad: u8) -> secret u8 {
    let half: secret u8 = key[0] ^ 77;
    let twice = half ^ pad;
    return twice;
}
fn squared(x: u32) -> u32 { return algebra::power(x, 2u256); }
test \"\u{1d11e}\" { let shown = WIDTH; assert shown == 32; }
";

#[test]
fn d8_10_hover_shows_a_declaration_and_no_value_of_a_local() {
    let uri = "file:///d8/hover.mb";
    let hovered = [
        ("; ", "WIDTH", "const WIDTH: usize = 4 * 8\n// = 32"),
        ("= ", "key", "key: secret [u8; WIDTH]"),
        ("^ ", "pad", "pad: u8"),
        ("= ", "half", "let half: secret u8"),
        ("return ", "twice", "let twice: u8"),
        (
            "fn ",
            "mix",
            "fn mix(key: secret [u8; WIDTH], pad: u8) -> secret u8",
        ),
        ("return ", "algebra", "import \"std/algebra.mb\" as algebra"),
        ("assert ", "shown", "let shown: u64"),
    ];
    for (encoding, format) in [(Utf8, "markdown"), (Utf16, "plaintext")] {
        let place = |(before, name): (&str, &str)| {
            let (line, start) = position(HOVERED, &format!("{before}{name}"), encoding);
            (line, start + before.len() as u64)
        };
        let requests = (hovered.iter().zip(1..))
            .map(|((before, name, _), id)| at(id, HOVER, uri, place((before, name))));
        let features = format!(r#"{{"hover":{{"contentFormat":["{format}"]}}}}"#);
        let last = [
            at(80, HOVER, uri, place(("algebra::", "power"))),
            at(81, HOVER, uri, place(("", "return"))),
        ];
        let session = session_from(
            announcing(encoding, &features),
            [open(uri, HOVERED)].into_iter().chain(requests).chain(last),
        );
        assert!(
            session.shown(uri, 1).is_empty(),
            "{:?}",
            session.shown(uri, 1)
        );
        let capabilities = session.answer(0).get("capabilities").unwrap();
        assert_eq!(capabilities.get("hoverProvider"), Ok(&Json::Bool(true)));
        let contents = |id| {
            let contents = session.answer(id).get("contents").unwrap();
            assert_eq!(text_of(contents, "kind"), format);
            let value = text_of(contents, "value");
            let fenced = value.strip_prefix("```milkybar\n");
            let inside = fenced.and_then(|value| value.strip_suffix("\n```"));
            assert_eq!(inside.is_some(), format == "markdown");
            inside.unwrap_or(value)
        };
        for ((_, name, declared), id) in hovered.iter().zip(1..) {
            assert_eq!(contents(id), *declared);
            let range = session.answer(id).get("range").unwrap();
            assert_eq!(&selected(HOVERED, range, encoding), name);
        }
        assert!(
            contents(80).starts_with("pub fn power<"),
            "{}",
            contents(80)
        );
        assert_eq!(session.answer(81), &Json::Null);
    }
}

#[test]
fn d8_10_only_a_client_that_shows_hovers_is_offered_them() {
    let session = session(Utf8, [at(1, HOVER, "file:///d8/none.mb", (0, 0))]);
    let capabilities = session.answer(0).get("capabilities").unwrap();
    assert_eq!(capabilities.get("hoverProvider"), Ok(&Json::Bool(false)));
    let refused = session.0[session.index(1)].get("error").unwrap();
    assert_eq!(refused.get("code").unwrap().to_string(), "-32601");
}

const COMPLETION: &str = "textDocument/completion";

fn completed(session: &Session, id: u64) -> Vec<(&str, u64)> {
    let list = session.answer(id);
    let items = list.get("items").unwrap().arr().unwrap();
    let is_incomplete = Json::Bool(items.is_empty());
    assert_eq!(list.get("isIncomplete"), Ok(&is_incomplete));
    let items = items.iter();
    items
        .map(|item| {
            (
                text_of(item, "label"),
                item.get("kind").unwrap().num().unwrap(),
            )
        })
        .collect()
}

const OFFERING: &str = "pub const LIMIT: u8 = 2;
const HIDDEN: u8 = 3;
pub struct Pair { left: u8, right: u8 }
pub fn first(p: Pair) -> u8 { return p.left ^ HIDDEN; }
";

const COMPLETED: &str = "import \"offering.mb\" as offering;
const WIDTH: usize = 2;
struct Own { half: u8, rest: u8 }
fn inner(own: Own, items: [u8; WIDTH]) -> u8 {
    for i in 0..WIDTH { let ended = items[i]; }
    let first = items[0]; // no words
    let last = offering::L ^ f;
    return last;
}
fn pair(p: offering::P) -> u8 { return 1; }
test \"\u{1d11e}\" { let seen = i;  let later = 1u8; assert later == 1; }
";

#[test]
fn d8_11_completion_offers_the_names_in_scope() {
    let (uri, library) = ("file:///d8/completed.mb", "file:///d8/offering.mb");
    let items = [
        ("Own", 7),
        ("WIDTH", 12),
        ("inner", 3),
        ("offering", 9),
        ("pair", 3),
    ];
    let with = |more: &[(&'static str, u64)]| {
        let mut offered: Vec<_> = items.iter().chain(more).copied().collect();
        offered.sort_unstable();
        offered
    };
    let asked = [
        ("^ ", "f", with(&[("first", 6), ("items", 6), ("own", 6)])),
        (
            "offering::",
            "L",
            vec![("LIMIT", 12), ("Pair", 7), ("first", 3)],
        ),
        ("p: offering::", "P", vec![("Pair", 7)]),
        ("let seen = ", "i", with(&[])),
        ("seen = i;", " ", with(&[("seen", 6)])),
        ("let ", "last", vec![]),
        ("// no ", "words", vec![]),
        ("fn ", "pair", vec![]),
        ("{ ", "half", vec![]),
        ("", "return", vec![]),
    ];
    for encoding in [Utf8, Utf16] {
        let requests = asked.iter().zip(1..).map(|((before, name, _), id)| {
            let (line, start) = position(COMPLETED, &format!("{before}{name}"), encoding);
            at(id, COMPLETION, uri, (line, start + before.len() as u64 + 1))
        });
        let opened = [open(library, OFFERING), open(uri, COMPLETED)];
        let session = session_from(
            announcing(encoding, r#"{"completion":{}}"#),
            opened.into_iter().chain(requests),
        );
        let capabilities = session.answer(0).get("capabilities").unwrap();
        let provider = capabilities.get("completionProvider").unwrap();
        let characters = provider.get("triggerCharacters").unwrap();
        assert_eq!(characters, &Json::Arr(vec![".".into(), ":".into()]));
        for ((before, name, offered), id) in asked.iter().zip(1..) {
            assert_eq!(&completed(&session, id), offered, "{before}{name}");
        }
    }
}

#[test]
fn d8_11_a_value_offers_its_fields_and_only_of_the_text_on_screen() {
    let uri = "file:///d8/fields.mb";
    let text = "struct Own { half: u8, rest: u8 }
struct Sealed { own: Own }
fn f(sealed: Sealed, x: u8) -> u8 { return sealed.own.h ^ x.h; }
";
    let unfinished = &text.replace("own.h ", "own. ");
    let renamed = &text.replace("rest", "later");
    for encoding in [Utf8, Utf16] {
        let ask = |id, before: &str| {
            let (line, start) = position(text, before, encoding);
            at(id, COMPLETION, uri, (line, start + before.len() as u64))
        };
        let session = session_from(
            announcing(encoding, r#"{"completion":{}}"#),
            [
                open(uri, text),
                ask(1, "sealed.own.h"),
                ask(2, "sealed.o"),
                ask(3, "x.h"),
                change(uri, 2, unfinished),
                ask(4, "sealed.own."),
                ask(5, "return "),
                change(uri, 3, renamed),
                ask(6, "sealed.own.h"),
            ],
        );
        assert_eq!(completed(&session, 1), [("half", 5), ("rest", 5)]);
        assert_eq!(completed(&session, 2), [("own", 5)]);
        assert_eq!(completed(&session, 3), []);
        assert_eq!(completed(&session, 4), []);
        assert_eq!(completed(&session, 5), []);
        assert_eq!(completed(&session, 6), [("half", 5), ("later", 5)]);
    }
}

#[test]
fn d8_11_a_role_offers_what_it_knows_at_a_step() {
    let uri = "file:///d8/exchange.mb";
    let asked = [
        ("Alice { let A = ", "a", vec![("B", 6), ("G", 12), ("a", 6)]),
        ("Alice -> Bob: ", "A", vec![("A", 6), ("B", 6), ("a", 6)]),
        ("Alice -> ", "Bob", vec![("Bob", 7)]),
        (
            "after step ",
            "exchange",
            vec![("derive", 18), ("exchange", 18)],
        ),
        (
            "assert ",
            "Alice",
            vec![("Alice", 7), ("Bob", 7), ("G", 12)],
        ),
        ("assert Alice.", "k", vec![]),
    ];
    for encoding in [Utf8, Utf16] {
        let requests = asked.iter().zip(1..).map(|((before, name, _), id)| {
            let (line, start) = position(EXCHANGE, &format!("{before}{name}"), encoding);
            at(id, COMPLETION, uri, (line, start + before.len() as u64))
        });
        let session = session_from(
            announcing(encoding, r#"{"completion":{}}"#),
            [open(uri, EXCHANGE)].into_iter().chain(requests),
        );
        for ((before, name, offered), id) in asked.iter().zip(1..) {
            assert_eq!(&completed(&session, id), offered, "{before}{name}");
        }
    }
}

#[test]
fn d8_11_an_open_position_offers_what_the_place_takes() {
    let uri = "file:///d8/brackets.mb";
    let text = "const TWO: usize = 2;
struct Own { half: u8 }
enum Kind { Full(u8), Empty }
fn sum(a: u64, b: u64) -> u64 { return a + b; }
fn typed(own: Own) -> u8 { let t: [ Own; TWO] = [own, own]; let u: [  u8; 2] = [1, 2]; return 1; }
fn matched(k: Kind) -> u8 { return match k { Kind::Full(  n) => n, Kind::Empty => 0 }; }
fn called(x: u64) -> u64 { let t = [ x,  x]; return sum( 1, t[0]); }
protocol Desk {
    role A {
        state public s: [ u8; 2] = [0, 0];
        state public last: u64 = 0;
        on receive( raw: u64) from B { set last = sum(  raw, 1); }
    }
    role B { on timeout { send 1u64 to A; } }
}
";
    let types = vec![("Kind", 7), ("Own", 7)];
    let with = |more: &[(&'static str, u64)]| {
        let items = [("Kind", 7), ("Own", 7), ("TWO", 12)];
        let functions = ["called", "matched", "sum", "typed"].map(|name| (name, 3));
        let mut offered: Vec<_> = (items.iter().chain(&functions).chain(more))
            .copied()
            .collect();
        offered.sort_unstable();
        offered
    };
    let asked = [
        ("let t: [", types),
        ("let u: [ ", vec![]),
        ("Full( ", vec![]),
        ("let t = [", with(&[("x", 6)])),
        ("[ x, ", with(&[("x", 6)])),
        ("return sum(", with(&[("t", 6), ("x", 6)])),
        ("state public s: [", vec![]),
        ("on receive(", vec![]),
        ("last = sum( ", with(&[("last", 6), ("raw", 6), ("s", 6)])),
    ];
    for encoding in [Utf8, Utf16] {
        let requests = asked.iter().zip(1..).map(|((before, _), id)| {
            let (line, start) = position(text, before, encoding);
            at(id, COMPLETION, uri, (line, start + before.len() as u64))
        });
        let session = session_from(
            announcing(encoding, r#"{"completion":{}}"#),
            [open(uri, text)].into_iter().chain(requests),
        );
        for ((before, offered), id) in asked.iter().zip(1..) {
            assert_eq!(&completed(&session, id), offered, "{before}");
        }
    }
}

#[test]
fn d8_11_only_a_client_that_completes_is_offered_names() {
    let session = session(Utf8, [at(1, COMPLETION, "file:///d8/none.mb", (0, 0))]);
    let capabilities = session.answer(0).get("capabilities").unwrap();
    assert!(capabilities.get("completionProvider").is_err());
    let refused = session.0[session.index(1)].get("error").unwrap();
    assert_eq!(refused.get("code").unwrap().to_string(), "-32601");
}
