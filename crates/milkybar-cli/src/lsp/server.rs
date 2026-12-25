use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Read, Write};
use std::path::Path;

use milkybar_lang::preview::{self, NameKind, Symbol, SymbolKind, Unformatted};
use milkybar_lang::{Span, module};
use milkybar_source::{Diagnostic, FileSpan};

use super::position::{Encoding, Lines};
use super::root::{Root, is_embedded, severity};
use super::uri::{path_of, uri_of};
use super::wire::{Incoming, send};
use crate::json::Json;
use crate::root::{Unread, read_file};
use crate::unified::project;

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const METHOD_NOT_FOUND: i32 = -32601;
const INVALID_PARAMS: i32 = -32602;
const NOT_INITIALIZED: i32 = -32002;
const CANCELLED: i32 = -32800;
const INTERNAL_ERROR: i32 = -32603;

const PLAIN: &str = "plaintext";

const PROJECT_FILE: &str = "milkybar.json";

const MALFORMED_INPUT: i32 = 2;

struct Failure {
    code: i32,
    message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Self {
        let message = message.into();
        Self { code, message }
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::new(INVALID_PARAMS, message)
    }
}

enum Message {
    Request {
        id: Json,
        method: String,
        params: Json,
        cancelled: bool,
    },
    Notification {
        method: String,
        params: Json,
    },
    Response,
    Malformed {
        id: Json,
        failure: Failure,
    },
}

impl Message {
    fn new(message: Result<Json, String>) -> Self {
        let malformed = |id, code, message: String| Self::Malformed {
            id,
            failure: Failure::new(code, message),
        };
        let mut fields = match message {
            Ok(Json::Obj(fields)) => fields,
            Ok(_) => return malformed(Json::Null, INVALID_REQUEST, "not an object".into()),
            Err(error) => return malformed(Json::Null, PARSE_ERROR, error),
        };
        let id = match fields.remove("id") {
            Some(id @ (Json::Num(_) | Json::Str(_) | Json::Rendered(_))) => Some(id),
            None => None,
            Some(_) if fields.contains_key("error") => return Self::Response,
            Some(_) => {
                let message = "an id is a number or a string".into();
                return malformed(Json::Null, INVALID_REQUEST, message);
            }
        };
        let params = fields.remove("params").unwrap_or(Json::Null);
        match (fields.remove("method"), id) {
            (Some(Json::Str(method)), Some(id)) => Self::Request {
                id,
                method,
                params,
                cancelled: false,
            },
            (Some(Json::Str(method)), None) => Self::Notification { method, params },
            (None, Some(_)) if fields.contains_key("result") || fields.contains_key("error") => {
                Self::Response
            }
            (_, id) => {
                let id = id.unwrap_or(Json::Null);
                malformed(id, INVALID_REQUEST, "a message needs a `method`".into())
            }
        }
    }
}

fn cancel(messages: &mut [Message]) {
    for at in 0..messages.len() {
        let (before, rest) = messages.split_at_mut(at);
        let Message::Notification { method, params } = &rest[0] else {
            continue;
        };
        if method != "$/cancelRequest" {
            continue;
        }
        for message in before {
            if let Message::Request { id, cancelled, .. } = message
                && params.get("id") == Ok(id)
            {
                *cancelled = true;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Created,
    Running,
    ShutDown,
}

struct Document {
    uri: String,
    version: Json,
    text: String,
}

struct Published {
    uri: String,
    version: Json,
    diagnostics: Vec<Json>,
}

struct Server<W> {
    output: W,
    phase: Phase,
    encoding: Encoding,
    nested_symbols: bool,
    /// The first format that the client reads in a hover, if it shows any.
    hover: Option<&'static str>,
    completes: bool,
    documents: BTreeMap<String, Document>,
    roots: BTreeMap<String, Root>,
    /// The project files of the workspace folders, whether they exist or not.
    projects: Vec<String>,
    /// Why project files were refused, as last shown.
    refused: Vec<String>,
    /// Whether anything changed since the roots were last checked.
    unsettled: bool,
    /// The roots to check again, if they are still roots.
    stale: BTreeSet<String>,
    /// The files whose diagnostics may differ from those published.
    touched: BTreeSet<String>,
    published: BTreeMap<String, Published>,
}

/// Answers the messages of `input` until it ends or asks to exit, and returns the exit status.
pub fn serve(input: impl Read, output: impl Write) -> i32 {
    let mut server = Server {
        output,
        phase: Phase::Created,
        encoding: Encoding::Utf16,
        nested_symbols: false,
        hover: None,
        completes: false,
        documents: BTreeMap::new(),
        roots: BTreeMap::new(),
        projects: Vec::new(),
        refused: Vec::new(),
        unsettled: false,
        stale: BTreeSet::new(),
        touched: BTreeSet::new(),
        published: BTreeMap::new(),
    };
    server.run(Incoming::new(input)).unwrap_or_else(|error| {
        eprintln!("error: failed to write a message: {error}");
        1
    })
}

impl<W: Write> Server<W> {
    fn run(&mut self, mut incoming: Incoming<impl Read>) -> io::Result<i32> {
        loop {
            let batch = incoming.waiting();
            let mut messages: Vec<_> = batch.messages.into_iter().map(Message::new).collect();
            cancel(&mut messages);
            for message in messages {
                match message {
                    Message::Notification { method, .. } if method == "exit" => {
                        self.output.flush()?;
                        return Ok(self.exit_status());
                    }
                    Message::Notification { method, params } => self.notified(&method, params),
                    Message::Request {
                        id,
                        method,
                        params,
                        cancelled,
                    } => {
                        let answer = if cancelled && self.phase == Phase::Running {
                            Err(Failure::new(CANCELLED, "the request was cancelled"))
                        } else {
                            self.answer(&method, &params)?
                        };
                        self.respond(id, answer)?;
                    }
                    Message::Response => {}
                    Message::Malformed { id, failure } => self.respond(id, Err(failure))?,
                }
            }
            self.settle()?;
            self.output.flush()?;
            match batch.end {
                None => {}
                Some(Ok(())) => return Ok(self.exit_status()),
                Some(Err(malformed)) => {
                    eprintln!("error: {malformed}");
                    return Ok(MALFORMED_INPUT);
                }
            }
        }
    }

    fn exit_status(&self) -> i32 {
        i32::from(self.phase != Phase::ShutDown)
    }

    fn respond(&mut self, id: Json, answer: Result<Json, Failure>) -> io::Result<()> {
        let outcome = match answer {
            Ok(result) => ("result", result),
            Err(Failure { code, message }) => {
                let code = Json::Rendered(code.to_string().into());
                let error = Json::obj([("code", code), ("message", message.into())]);
                ("error", error)
            }
        };
        let response = Json::obj([("jsonrpc", "2.0".into()), ("id", id), outcome]);
        send(&mut self.output, &response)
    }

    fn answer(&mut self, method: &str, params: &Json) -> io::Result<Result<Json, Failure>> {
        let refused = |code, message: &str| Ok(Err(Failure::new(code, message)));
        match (self.phase, method) {
            (Phase::Created, "initialize") => return Ok(Ok(self.initialize(params))),
            (Phase::Created, _) => {
                return refused(NOT_INITIALIZED, "the server is not initialized");
            }
            (Phase::ShutDown, _) => return refused(INVALID_REQUEST, "the server is shut down"),
            (Phase::Running, "initialize") => {
                return refused(INVALID_REQUEST, "the server is already initialized");
            }
            (Phase::Running, "shutdown") => {
                self.phase = Phase::ShutDown;
                return Ok(Ok(Json::Null));
            }
            (Phase::Running, _) => {}
        }
        if method == "textDocument/formatting" {
            self.settle()?;
            return Ok(self.formatting(params));
        }
        let answer = match method {
            "textDocument/documentSymbol" => Self::symbols,
            "textDocument/definition" => Self::definition,
            "textDocument/references" => Self::references,
            "textDocument/hover" if self.hover.is_some() => Self::hover,
            "textDocument/completion" if self.completes => Self::completion,
            _ => {
                let message = format!("unknown request `{method}`");
                return Ok(Err(Failure::new(METHOD_NOT_FOUND, message)));
            }
        };
        self.settle()?;
        Ok(answer(self, params).map_err(Failure::from))
    }

    fn initialize(&mut self, params: &Json) -> Json {
        self.phase = Phase::Running;
        self.projects = project_files(params);
        self.unsettled = true;
        let capability = |path: &[&str]| {
            let start = params.get("capabilities").ok();
            path.iter().fold(start, |at, key| at?.get(key).ok())
        };
        let encodings = capability(&["general", "positionEncodings"]);
        let offered = encodings.and_then(|offered| offered.arr().ok());
        if offered.is_some_and(|offered| offered.contains(&"utf-8".into())) {
            self.encoding = Encoding::Utf8;
        }
        let nested = [
            "textDocument",
            "documentSymbol",
            "hierarchicalDocumentSymbolSupport",
        ];
        self.nested_symbols = capability(&nested) == Some(&Json::Bool(true));
        self.hover = capability(&["textDocument", "hover"]).map(|hover| {
            let formats = hover.get("contentFormat").and_then(Json::arr);
            let formats = formats.unwrap_or_default().iter();
            let known = |format: &Json| {
                ["markdown", PLAIN]
                    .into_iter()
                    .find(|f| *format == (*f).into())
            };
            formats.filter_map(known).next().unwrap_or(PLAIN)
        });
        self.completes = capability(&["textDocument", "completion"]).is_some();
        let synchronization = Json::obj([
            ("openClose", Json::Bool(true)),
            ("change", 1.into()),
            ("save", Json::Bool(true)),
        ]);
        let capabilities = [
            ("positionEncoding", self.encoding.name().into()),
            ("textDocumentSync", synchronization),
            ("documentSymbolProvider", Json::Bool(true)),
            ("definitionProvider", Json::Bool(true)),
            ("referencesProvider", Json::Bool(true)),
            ("documentFormattingProvider", Json::Bool(true)),
            ("hoverProvider", Json::Bool(self.hover.is_some())),
        ];
        let completion = self.completes.then(|| {
            let characters = [".", ":"].map(Json::from).into_iter().collect();
            let options = Json::obj([("triggerCharacters", characters)]);
            ("completionProvider", options)
        });
        let capabilities = Json::obj(capabilities.into_iter().chain(completion));
        let server = Json::obj([
            ("name", "milkybar".into()),
            ("version", env!("CARGO_PKG_VERSION").into()),
        ]);
        Json::obj([("capabilities", capabilities), ("serverInfo", server)])
    }

    fn notified(&mut self, method: &str, mut params: Json) {
        if self.phase != Phase::Running {
            return;
        }
        let Some(mut document) = take(&mut params, "textDocument") else {
            return;
        };
        let Some(Json::Str(uri)) = take(&mut document, "uri") else {
            return;
        };
        let path = path_of(&uri);
        let version = take(&mut document, "version").unwrap_or(Json::Null);
        match method {
            "textDocument/didOpen" => {
                let Some(Json::Str(text)) = take(&mut document, "text") else {
                    return;
                };
                let document = Document { uri, version, text };
                self.documents.insert(path.clone(), document);
            }
            "textDocument/didChange" => {
                let Some(Json::Arr(mut changes)) = take(&mut params, "contentChanges") else {
                    return;
                };
                let text = changes.pop().and_then(|mut last| take(&mut last, "text"));
                let (Some(document), Some(Json::Str(text))) = (self.documents.get_mut(&path), text)
                else {
                    return;
                };
                document.text = text;
                document.version = version;
            }
            "textDocument/didSave" => {}
            "textDocument/didClose" => {
                self.documents.remove(&path);
            }
            _ => return,
        }
        self.changed(path);
    }

    fn changed(&mut self, path: String) {
        let affected = (self.roots.iter()).filter(|(_, r)| r.incomplete || r.loads(&path));
        self.stale.extend(affected.map(|(root, _)| root.clone()));
        self.touched.insert(path.clone());
        self.stale.insert(path);
        self.unsettled = true;
    }

    /// Checks the roots that a change affects and publishes what differs.
    fn settle(&mut self) -> io::Result<()> {
        if !std::mem::take(&mut self.unsettled) {
            return Ok(());
        }
        let targets = self.targets()?;
        let stale = std::mem::take(&mut self.stale);
        let gone = |root: &&String| !targets.contains(*root) && !self.documents.contains_key(*root);
        let gone: Vec<_> = self.roots.keys().filter(gone).cloned().collect();
        for root in gone {
            self.replace(root, None);
        }
        for target in &targets {
            if stale.contains(target) || !self.roots.contains_key(target) {
                self.check(target);
            }
        }
        let documents = self
            .documents
            .keys()
            .filter(|path| !targets.contains(*path));
        for path in documents.cloned().collect::<Vec<_>>() {
            if (targets.iter()).any(|target| self.roots[target].loads(&path)) {
                self.replace(path, None);
            } else if stale.contains(&path) || !self.roots.contains_key(&path) {
                self.check(&path);
            }
        }
        for path in std::mem::take(&mut self.touched) {
            if !is_embedded(&path) {
                self.publish(path)?;
            }
        }
        Ok(())
    }

    /// The roots that the project files of the workspace list. Each file is read again, because
    /// no message says that it changed.
    fn targets(&mut self) -> io::Result<BTreeSet<String>> {
        let mut roots = BTreeSet::new();
        let mut refused = Vec::new();
        for file in self.projects.iter().filter(|file| Path::new(file).exists()) {
            match project::load(file) {
                Ok(targets) => roots.extend(targets.into_iter().map(|target| target.root)),
                Err(message) => refused.push(message),
            }
        }
        if refused != self.refused {
            for message in &refused {
                let params = [("type", 1.into()), ("message", message.as_str().into())];
                self.notify("window/showMessage", Json::obj(params))?;
            }
            self.refused = refused;
        }
        Ok(roots)
    }

    fn check(&mut self, path: &str) {
        let missing = || Unread {
            message: String::new(),
            is_missing: true,
        };
        let root = Root::check(path, |file| match self.documents.get(file) {
            Some(document) => Ok(document.text.clone()),
            None if is_embedded(file) => module::std_file(file).ok_or_else(missing),
            None if file.starts_with('/') => read_file(file),
            None => Err(missing()),
        });
        self.replace(path.to_string(), Some(root));
    }

    fn replace(&mut self, path: String, root: Option<Root>) {
        for root in self.roots.remove(&path).iter().chain(&root) {
            self.touched.extend(root.files().map(str::to_string));
        }
        self.touched.insert(path.clone());
        if let Some(root) = root {
            self.roots.insert(path, root);
        }
    }

    fn publish(&mut self, path: String) -> io::Result<()> {
        let diagnostics = self.diagnostics(&path);
        let open = self.documents.get(&path);
        let before = self.published.get(&path);
        let uri = match (open, before) {
            (Some(document), _) => document.uri.clone(),
            (None, Some(before)) => before.uri.clone(),
            (None, None) => uri_of(&path),
        };
        let version = open.map_or(Json::Null, |document| document.version.clone());
        let is_open = open.is_some();
        let mut renamed = None;
        match before {
            Some(before) if before.uri != uri => renamed = Some(before.uri.clone()),
            Some(before) if before.version == version && before.diagnostics == diagnostics => {
                return Ok(());
            }
            None if !is_open && diagnostics.is_empty() => return Ok(()),
            _ => {}
        }
        if let Some(old) = renamed {
            self.show(&old, &Json::Null, &[])?;
        }
        self.show(&uri, &version, &diagnostics)?;
        if is_open || !diagnostics.is_empty() {
            let published = Published {
                uri,
                version,
                diagnostics,
            };
            self.published.insert(path, published);
        } else {
            self.published.remove(&path);
        }
        Ok(())
    }

    fn show(&mut self, uri: &str, version: &Json, diagnostics: &[Json]) -> io::Result<()> {
        let version = (*version != Json::Null).then(|| ("version", version.clone()));
        let params = [
            ("uri", uri.into()),
            ("diagnostics", diagnostics.iter().cloned().collect()),
        ];
        let params = Json::obj(params.into_iter().chain(version));
        self.notify("textDocument/publishDiagnostics", params)
    }

    fn notify(&mut self, method: &str, params: Json) -> io::Result<()> {
        let notification = Json::obj([
            ("jsonrpc", "2.0".into()),
            ("method", method.into()),
            ("params", params),
        ]);
        send(&mut self.output, &notification)
    }

    /// The roots that load `path`, starting with its own.
    fn roots_of<'a>(&'a self, path: &str) -> impl Iterator<Item = &'a Root> {
        let others = (self.roots.iter()).filter(move |(root, r)| *root != path && r.loads(path));
        (self.roots.get(path).into_iter()).chain(others.map(|(_, root)| root))
    }

    /// What every root finds in `path`. A finding that an earlier root made is not repeated.
    fn diagnostics(&self, path: &str) -> Vec<Json> {
        let mut seen = HashSet::new();
        let mut shown = Vec::new();
        for root in self.roots_of(path) {
            let mut found = Vec::new();
            for finding in &root.findings {
                let (file, range, message) = root.shown(finding, self.encoding);
                if file != path {
                    continue;
                }
                let related = self.related(root, finding);
                let key = [
                    range.to_string(),
                    finding.code.to_string(),
                    unqualified(&related.to_string()),
                    unqualified(&message),
                ];
                if seen.contains(&key) {
                    continue;
                }
                found.push(key);
                shown.push(Json::obj([
                    ("range", range),
                    ("severity", severity(finding).into()),
                    ("code", finding.code.into()),
                    ("source", "milkybar".into()),
                    ("message", message.into()),
                    ("relatedInformation", related),
                ]));
            }
            seen.extend(found);
        }
        shown
    }

    fn related(&self, root: &Root, finding: &Diagnostic) -> Json {
        let sites = finding.related.iter().filter_map(|related| {
            let location = self.location(root, related.span)?;
            let message = related.message.as_str().into();
            Some(Json::obj([("location", location), ("message", message)]))
        });
        sites.collect()
    }

    fn uri(&self, path: &str) -> String {
        let open = self.documents.get(path);
        open.map_or_else(|| uri_of(path), |document| document.uri.clone())
    }

    fn location(&self, root: &Root, span: FileSpan) -> Option<Json> {
        let (path, range) = root.place(span, self.encoding)?;
        Some(location(self.uri(path), range))
    }

    /// One edit that replaces the whole open document by its layout, or none if the layout is
    /// the same or the document does not parse.
    fn formatting(&self, params: &Json) -> Result<Json, Failure> {
        let uri = params.get("textDocument")?.get("uri")?.str()?;
        let Some(document) = self.documents.get(&path_of(uri)) else {
            return Ok(Json::Arr(Vec::new()));
        };
        let text = &document.text;
        match preview::format(text) {
            Ok(formatted) if formatted == *text => Ok(Json::Arr(Vec::new())),
            Ok(formatted) => {
                let range = Lines::new(text).range(text, 0..text.len(), self.encoding);
                let edit = Json::obj([("range", range), ("newText", formatted.into())]);
                Ok(Json::Arr(vec![edit]))
            }
            Err(Unformatted::Unparsed(_)) => Ok(Json::Arr(Vec::new())),
            Err(Unformatted::Altered) => Err(Failure::new(
                INTERNAL_ERROR,
                "the formatter would change a token or a comment, so it changes nothing",
            )),
        }
    }

    fn symbols(&self, params: &Json) -> Result<Json, String> {
        let uri = params.get("textDocument")?.get("uri")?.str()?;
        let path = path_of(uri);
        let Some(root) = self.roots_of(&path).next() else {
            return Ok(Json::Arr(Vec::new()));
        };
        let mut found = Vec::new();
        for symbol in root.symbols(&path) {
            if self.nested_symbols {
                found.extend(nested(root, symbol, self.encoding));
            } else {
                flat(root, symbol, None, uri, self.encoding, &mut found);
            }
        }
        Ok(Json::Arr(found))
    }

    /// The first root in which `find` gives a declaration for the position in `params`.
    fn name<T>(
        &self,
        params: &Json,
        find: impl Fn(&Root, usize) -> Option<T>,
    ) -> Result<Option<(&Root, T)>, String> {
        let path = path_of(params.get("textDocument")?.get("uri")?.str()?);
        let position = params.get("position")?;
        let at = (
            position.get("line")?.num()?,
            position.get("character")?.num()?,
        );
        let mut roots = self.roots_of(&path);
        Ok(roots.find_map(|root| {
            let offset = root.offset(&path, at, self.encoding)?;
            Some((root, find(root, offset)?))
        }))
    }

    fn definition(&self, params: &Json) -> Result<Json, String> {
        let place = self
            .name(params, Root::defined_at)?
            .and_then(|(root, start)| self.span_location(root, root.declaration(start)?.span));
        Ok(place.unwrap_or(Json::Null))
    }

    /// The declaration of the name at the position, as its source writes it.
    fn hover(&self, params: &Json) -> Result<Json, String> {
        let format = self.hover.unwrap_or(PLAIN);
        let shown = self.name(params, Root::name_at)?;
        let shown = shown.and_then(|(root, (span, start))| {
            let written = root.written(start)?;
            let value = if format == PLAIN {
                written
            } else {
                format!("```milkybar\n{written}\n```")
            };
            let contents = Json::obj([("kind", format.into()), ("value", value.into())]);
            let range = root.range(span, self.encoding)?;
            Some(Json::obj([("contents", contents), ("range", range)]))
        });
        Ok(shown.unwrap_or(Json::Null))
    }

    fn completion(&self, params: &Json) -> Result<Json, String> {
        let offered = self.name(params, Root::offered)?;
        let offered = offered.map_or_else(Vec::new, |(_, offered)| offered);
        let is_empty = offered.is_empty();
        let items = offered.into_iter().map(|(name, kind)| {
            let kind = completion_kind(kind).into();
            Json::obj([("label", name.into()), ("kind", kind)])
        });
        Ok(Json::obj([
            ("isIncomplete", Json::Bool(is_empty)),
            ("items", items.collect()),
        ]))
    }

    fn span_location(&self, root: &Root, span: Span) -> Option<Json> {
        let (path, range) = root.range_of(span, self.encoding)?;
        Some(location(self.uri(path), range))
    }

    fn references(&self, params: &Json) -> Result<Json, String> {
        let context = params.get("context");
        let with_declaration =
            context.and_then(|c| c.get("includeDeclaration")) == Ok(&Json::Bool(true));
        let named = |root: &Root, offset| {
            let declared = root.declared_at(offset);
            declared.or_else(|| root.named_at(offset))
        };
        let Some((path, start)) =
            (self.name(params, named)?).map(|(root, start)| root.split(start))
        else {
            return Ok(Json::Arr(Vec::new()));
        };
        let mut places = BTreeMap::new();
        for root in self.roots.values() {
            for span in root.uses_of(path, start, with_declaration) {
                if let Some(location) = self.span_location(root, span) {
                    places.insert(root.split(span.start), location);
                }
            }
        }
        Ok(places.into_values().collect())
    }
}

fn project_files(params: &Json) -> Vec<String> {
    let uri = |object: &Json, key| Some(object.get(key).ok()?.str().ok()?.to_string());
    let folders = params.get("workspaceFolders").and_then(Json::arr);
    let uris: Vec<_> = match folders {
        Ok(folders) => folders.iter().filter_map(|f| uri(f, "uri")).collect(),
        Err(_) => uri(params, "rootUri").into_iter().collect(),
    };
    let folders = uris.iter().map(|uri| path_of(uri));
    (folders.filter(|folder| folder.starts_with('/')))
        .map(|folder| format!("{folder}/{PROJECT_FILE}"))
        .collect()
}

fn take(object: &mut Json, key: &str) -> Option<Json> {
    match object {
        Json::Obj(fields) => fields.remove(key),
        _ => None,
    }
}

/// `message` without the module paths that a type of another module is shown with, because they
/// depend on the root.
fn unqualified(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut rest = message;
    while let Some((before, after)) = rest.split_once(".mb::") {
        out += before.trim_end_matches(|c: char| c.is_alphanumeric() || "/._-".contains(c));
        rest = after;
    }
    out + rest
}

fn location(uri: String, range: Json) -> Json {
    Json::obj([("uri", uri.into()), ("range", range)])
}

fn symbol_kind(kind: SymbolKind) -> u64 {
    match kind {
        SymbolKind::Protocol => 2,
        SymbolKind::Role => 5,
        SymbolKind::Test | SymbolKind::Property => 6,
        SymbolKind::Function => 12,
        SymbolKind::Trait => 11,
        SymbolKind::Constant => 14,
        SymbolKind::Type | SymbolKind::Impl => 23,
        SymbolKind::Step => 24,
    }
}

fn completion_kind(kind: NameKind) -> u64 {
    match kind {
        NameKind::Function => 3,
        NameKind::Field | NameKind::Variant | NameKind::Member => 5,
        NameKind::Local | NameKind::Parameter => 6,
        NameKind::Type | NameKind::TypeParameter | NameKind::Role => 7,
        NameKind::Trait => 8,
        NameKind::Import | NameKind::Protocol => 9,
        NameKind::Constant | NameKind::Line => 12,
        NameKind::Step => 18,
    }
}

fn nested(root: &Root, symbol: &Symbol, encoding: Encoding) -> Option<Json> {
    let children = symbol.children.iter();
    let children = children.filter_map(|child| nested(root, child, encoding));
    Some(Json::obj([
        ("name", symbol.name.as_str().into()),
        ("kind", symbol_kind(symbol.kind).into()),
        ("range", root.range(symbol.extent, encoding)?),
        ("selectionRange", root.range(symbol.span, encoding)?),
        ("children", children.collect()),
    ]))
}

fn flat(
    root: &Root,
    symbol: &Symbol,
    container: Option<&str>,
    uri: &str,
    encoding: Encoding,
    found: &mut Vec<Json>,
) {
    let Some(range) = root.range(symbol.extent, encoding) else {
        return;
    };
    let fields = [
        ("name", symbol.name.as_str().into()),
        ("kind", symbol_kind(symbol.kind).into()),
        ("location", location(uri.to_string(), range)),
    ];
    let container = container.map(|name| ("containerName", name.into()));
    found.push(Json::obj(fields.into_iter().chain(container)));
    for child in &symbol.children {
        flat(root, child, Some(&symbol.name), uri, encoding, found);
    }
}
