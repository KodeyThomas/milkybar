//! `milkybar lower exec <artifact>`: run a compiled `MBVM` artifact without its source.
//!
//! `lower compile` writes `<artifact>.manifest.json` next to the artifact. The sidecar records
//! the entry selection, the typed argument and result layout, the `assert` rejection tags and
//! a pc-to-line source map, so `exec` can encode `--arg` values and report outcomes exactly as
//! `lower run` does. The artifact is re-verified under the requested profile and its hash must
//! match the sidecar; any mismatch is an error, never a silent fallback.

use std::collections::BTreeMap;
use std::fs;
use std::process;

use milkybar_lang::{Bits, Span, Type};
use milkybar_lower::{ArgLayout, ArgSpec, Lowered, Manifest, RejectTag, ResultLayout, ResultSpec};
use milkybar_vm::Profile;

use crate::lower::{Parsed, ReportSites, hex_of, report_outcome};

const FORMAT: &str = "milkybar-lower-manifest-1";

/// Path of the sidecar manifest for an artifact path.
pub(crate) fn sidecar_path(artifact: &str) -> String {
    format!("{artifact}.manifest.json")
}

// ---------------------------------------------------------------------------
// Writing

fn type_name(ty: &Type) -> String {
    ty.to_string()
}

fn parse_type(raw: &str) -> Option<Type> {
    match raw {
        "bool" => Some(Type::Bool),
        "bytes" => Some(Type::Bytes),
        "()" => Some(Type::Unit),
        _ => {
            if let Some(bits) = Bits::from_name(raw) {
                return Some(Type::U(bits));
            }
            let inner = raw.strip_prefix('[')?.strip_suffix(']')?;
            let (elem, len) = inner.split_once("; ")?;
            Some(Type::Array(Box::new(parse_type(elem)?), len.parse().ok()?))
        }
    }
}

fn arg_json(spec: &ArgSpec) -> Json {
    let mut obj = BTreeMap::new();
    obj.insert("name".into(), Json::Str(spec.name.clone()));
    obj.insert("type".into(), Json::Str(type_name(&spec.ty)));
    obj.insert("first_word".into(), Json::Num(u64::from(spec.first_word)));
    obj.insert("words".into(), Json::Num(u64::from(spec.words)));
    match &spec.layout {
        ArgLayout::Scalar { .. } => {
            obj.insert("layout".into(), Json::Str("scalar".into()));
        }
        ArgLayout::FixedBytes { len, packed_words } => {
            obj.insert("layout".into(), Json::Str("fixed_bytes".into()));
            obj.insert("len".into(), Json::Num(*len));
            obj.insert("packed_words".into(), Json::Num(*packed_words));
        }
        ArgLayout::Bytes { message_words } => {
            obj.insert("layout".into(), Json::Str("bytes".into()));
            obj.insert("message_words".into(), Json::Num(*message_words));
        }
    }
    Json::Obj(obj)
}

fn result_json(spec: &ResultSpec) -> Json {
    let mut obj = BTreeMap::new();
    obj.insert("type".into(), Json::Str(type_name(&spec.ty)));
    obj.insert("stack_words".into(), Json::Num(u64::from(spec.stack_words)));
    match &spec.layout {
        ResultLayout::Unit => {
            obj.insert("layout".into(), Json::Str("unit".into()));
        }
        ResultLayout::Scalar { .. } => {
            obj.insert("layout".into(), Json::Str("scalar".into()));
        }
        ResultLayout::FixedBytes { len, packed_words } => {
            obj.insert("layout".into(), Json::Str("fixed_bytes".into()));
            obj.insert("len".into(), Json::Num(*len));
            obj.insert("packed_words".into(), Json::Num(*packed_words));
        }
        ResultLayout::Bytes { capacity_words } => {
            obj.insert("layout".into(), Json::Str("bytes".into()));
            obj.insert("capacity_words".into(), Json::Num(*capacity_words));
        }
    }
    Json::Obj(obj)
}

/// Render the sidecar manifest for a lowered artifact.
pub(crate) fn sidecar_json(lowered: &Lowered, source: &str, source_path: &str) -> String {
    let m = &lowered.manifest;
    let line_of = |span: Span| span.line_col(source).0 as u64;
    let mut obj = BTreeMap::new();
    obj.insert("format".into(), Json::Str(FORMAT.into()));
    obj.insert(
        "artifact_sha256".into(),
        Json::Str(hex_of(&lowered.artifact.artifact_hash())[2..].to_string()),
    );
    obj.insert("source_path".into(), Json::Str(source_path.into()));
    obj.insert("symbol".into(), Json::Str(m.symbol.clone()));
    obj.insert("entry".into(), Json::Num(m.function_index as u64));
    obj.insert(
        "source_function".into(),
        Json::Num(m.source_function as u64),
    );
    obj.insert("nargs".into(), Json::Num(u64::from(m.nargs)));
    obj.insert("nrets".into(), Json::Num(u64::from(m.nrets)));
    obj.insert(
        "args".into(),
        Json::Arr(m.args.iter().map(arg_json).collect()),
    );
    obj.insert("result".into(), result_json(&m.result));
    obj.insert(
        "rejection_tags".into(),
        Json::Arr(
            m.rejection_tags
                .iter()
                .map(|t| {
                    let mut o = BTreeMap::new();
                    o.insert("tag".into(), Json::Num(t.tag));
                    o.insert("function".into(), Json::Str(t.function.clone()));
                    o.insert("line".into(), Json::Num(line_of(t.span)));
                    Json::Obj(o)
                })
                .collect(),
        ),
    );
    obj.insert(
        "functions".into(),
        Json::Arr(
            lowered
                .functions
                .iter()
                .map(|f| {
                    let meta = &lowered.artifact.funcs()[f.vm_index];
                    let mut o = BTreeMap::new();
                    o.insert("name".into(), Json::Str(f.name.clone()));
                    o.insert("vm_index".into(), Json::Num(f.vm_index as u64));
                    o.insert("entry_pc".into(), Json::Num(u64::from(meta.entry_pc)));
                    o.insert(
                        "end_pc".into(),
                        Json::Num(u64::from(lowered.artifact.region_end(f.vm_index))),
                    );
                    Json::Obj(o)
                })
                .collect(),
        ),
    );
    obj.insert(
        "source_map".into(),
        Json::Arr(
            lowered
                .source_map
                .iter()
                .map(|p| {
                    let mut o = BTreeMap::new();
                    o.insert(
                        "function".into(),
                        Json::Num(lowered.functions[p.function].vm_index as u64),
                    );
                    o.insert("pc".into(), Json::Num(u64::from(p.pc)));
                    o.insert("line".into(), Json::Num(line_of(p.span)));
                    o.insert("span_start".into(), Json::Num(p.span.start as u64));
                    Json::Obj(o)
                })
                .collect(),
        ),
    );
    let mut out = String::new();
    Json::Obj(obj).write(&mut out);
    out.push('\n');
    out
}

// ---------------------------------------------------------------------------
// Reading

struct SidecarFunction {
    name: String,
    vm_index: u64,
    entry_pc: u64,
    end_pc: u64,
}

struct SourceMapEntry {
    function: u64,
    pc: u64,
    line: u64,
    span_start: u64,
}

/// A sidecar manifest read back from disk.
pub(crate) struct Sidecar {
    pub manifest: Manifest,
    pub artifact_sha256: String,
    pub source_path: String,
    tag_lines: BTreeMap<u64, u64>,
    functions: Vec<SidecarFunction>,
    source_map: Vec<SourceMapEntry>,
}

impl ReportSites for Sidecar {
    fn reject_line(&self, tag: &RejectTag) -> usize {
        self.tag_lines.get(&tag.tag).copied().unwrap_or(0) as usize
    }

    fn trap_site(&self, pc: u32) -> Option<(String, usize)> {
        let pc = u64::from(pc);
        let func = self
            .functions
            .iter()
            .find(|f| pc >= f.entry_pc && pc < f.end_pc)?;
        let line = self
            .source_map
            .iter()
            .filter(|p| p.function == func.vm_index && p.pc <= pc)
            .max_by_key(|p| (p.pc, p.span_start))
            .map(|p| p.line)?;
        Some((func.name.clone(), line as usize))
    }
}

fn field<'a>(obj: &'a BTreeMap<String, Json>, key: &str) -> Result<&'a Json, String> {
    obj.get(key).ok_or_else(|| format!("missing field `{key}`"))
}

fn num(obj: &BTreeMap<String, Json>, key: &str) -> Result<u64, String> {
    match field(obj, key)? {
        Json::Num(n) => Ok(*n),
        _ => Err(format!("field `{key}` must be a number")),
    }
}

fn u16_field(obj: &BTreeMap<String, Json>, key: &str) -> Result<u16, String> {
    u16::try_from(num(obj, key)?).map_err(|_| format!("field `{key}` does not fit u16"))
}

fn string(obj: &BTreeMap<String, Json>, key: &str) -> Result<String, String> {
    match field(obj, key)? {
        Json::Str(s) => Ok(s.clone()),
        _ => Err(format!("field `{key}` must be a string")),
    }
}

fn objects<'a>(
    obj: &'a BTreeMap<String, Json>,
    key: &str,
) -> Result<Vec<&'a BTreeMap<String, Json>>, String> {
    match field(obj, key)? {
        Json::Arr(items) => items
            .iter()
            .map(|item| match item {
                Json::Obj(o) => Ok(o),
                _ => Err(format!("entries of `{key}` must be objects")),
            })
            .collect(),
        _ => Err(format!("field `{key}` must be an array")),
    }
}

fn typed(obj: &BTreeMap<String, Json>) -> Result<Type, String> {
    let raw = string(obj, "type")?;
    parse_type(&raw).ok_or_else(|| format!("unsupported type `{raw}`"))
}

fn parse_arg_spec(obj: &BTreeMap<String, Json>) -> Result<ArgSpec, String> {
    let ty = typed(obj)?;
    let layout = match string(obj, "layout")?.as_str() {
        "scalar" => ArgLayout::Scalar { ty: ty.clone() },
        "fixed_bytes" => ArgLayout::FixedBytes {
            len: num(obj, "len")?,
            packed_words: num(obj, "packed_words")?,
        },
        "bytes" => ArgLayout::Bytes {
            message_words: num(obj, "message_words")?,
        },
        other => return Err(format!("unknown argument layout `{other}`")),
    };
    Ok(ArgSpec {
        name: string(obj, "name")?,
        ty,
        layout,
        first_word: u16_field(obj, "first_word")?,
        words: u16_field(obj, "words")?,
    })
}

fn parse_result_spec(obj: &BTreeMap<String, Json>) -> Result<ResultSpec, String> {
    let ty = typed(obj)?;
    let layout = match string(obj, "layout")?.as_str() {
        "unit" => ResultLayout::Unit,
        "scalar" => ResultLayout::Scalar { ty: ty.clone() },
        "fixed_bytes" => ResultLayout::FixedBytes {
            len: num(obj, "len")?,
            packed_words: num(obj, "packed_words")?,
        },
        "bytes" => ResultLayout::Bytes {
            capacity_words: num(obj, "capacity_words")?,
        },
        other => return Err(format!("unknown result layout `{other}`")),
    };
    Ok(ResultSpec {
        ty,
        layout,
        stack_words: u16_field(obj, "stack_words")?,
    })
}

pub(crate) fn parse_sidecar(text: &str) -> Result<Sidecar, String> {
    let root = Json::parse(text)?;
    let Json::Obj(obj) = root else {
        return Err("manifest must be a JSON object".into());
    };
    let format = string(&obj, "format")?;
    if format != FORMAT {
        return Err(format!(
            "unsupported manifest format `{format}` (expected {FORMAT})"
        ));
    }
    let artifact_sha256 = string(&obj, "artifact_sha256")?;
    let mut hash = [0u8; 32];
    if artifact_sha256.len() != 64 {
        return Err("`artifact_sha256` must be 64 hex digits".into());
    }
    for (i, byte) in hash.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&artifact_sha256[2 * i..2 * i + 2], 16)
            .map_err(|_| "`artifact_sha256` must be hex".to_string())?;
    }
    let args = objects(&obj, "args")?
        .into_iter()
        .map(parse_arg_spec)
        .collect::<Result<Vec<_>, _>>()?;
    let result = match field(&obj, "result")? {
        Json::Obj(o) => parse_result_spec(o)?,
        _ => return Err("field `result` must be an object".into()),
    };
    let mut tag_lines = BTreeMap::new();
    let mut rejection_tags = Vec::new();
    for t in objects(&obj, "rejection_tags")? {
        let tag = num(t, "tag")?;
        tag_lines.insert(tag, num(t, "line")?);
        rejection_tags.push(RejectTag {
            tag,
            function: string(t, "function")?,
            // Byte offsets are not meaningful without the source; lines come from `tag_lines`.
            span: Span::new(0, 0),
        });
    }
    let functions = objects(&obj, "functions")?
        .into_iter()
        .map(|f| {
            Ok(SidecarFunction {
                name: string(f, "name")?,
                vm_index: num(f, "vm_index")?,
                entry_pc: num(f, "entry_pc")?,
                end_pc: num(f, "end_pc")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let source_map = objects(&obj, "source_map")?
        .into_iter()
        .map(|p| {
            Ok(SourceMapEntry {
                function: num(p, "function")?,
                pc: num(p, "pc")?,
                line: num(p, "line")?,
                span_start: num(p, "span_start")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let manifest = Manifest {
        symbol: string(&obj, "symbol")?,
        function_index: num(&obj, "entry")? as usize,
        source_function: num(&obj, "source_function")? as usize,
        nargs: u16_field(&obj, "nargs")?,
        nrets: u16_field(&obj, "nrets")?,
        args,
        result,
        rejection_tags,
        artifact_hash: hash,
    };
    Ok(Sidecar {
        manifest,
        artifact_sha256,
        source_path: string(&obj, "source_path")?,
        tag_lines,
        functions,
        source_map,
    })
}

// ---------------------------------------------------------------------------
// The `exec` action

pub(crate) fn lower_exec(parsed: &Parsed, profile: &Profile) {
    let artifact_path = parsed.path.as_str();
    let manifest_path = sidecar_path(artifact_path);
    let bytes = match fs::read(artifact_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("error: failed to read artifact {artifact_path}: {err}");
            process::exit(1);
        }
    };
    let text = match fs::read_to_string(&manifest_path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!(
                "error: failed to read manifest {manifest_path}: {err} (re-run `lower compile` to write it)"
            );
            process::exit(1);
        }
    };
    let sidecar = match parse_sidecar(&text) {
        Ok(sidecar) => sidecar,
        Err(err) => {
            eprintln!("error: malformed manifest {manifest_path}: {err}");
            process::exit(1);
        }
    };
    let entry = sidecar.manifest.function_index;
    let artifact = match milkybar_vm::verify(&bytes, profile, Some(entry)) {
        Ok(artifact) => artifact,
        Err(reason) => {
            eprintln!("error: the declared profile cannot verify the artifact: {reason}");
            process::exit(2);
        }
    };
    if artifact.artifact_hash() != sidecar.manifest.artifact_hash {
        eprintln!(
            "error: artifact sha256={} does not match manifest artifact_sha256={}",
            &hex_of(&artifact.artifact_hash())[2..],
            sidecar.artifact_sha256
        );
        process::exit(1);
    }
    let manifest = &sidecar.manifest;
    let args = crate::lower::encode_cli_args(manifest, &manifest.symbol, &parsed.values);
    println!(
        "profile: {}\nentry: {} (nargs {}, source function {})\nartifact: {} bytes sha256={}\nsource: {}",
        profile.record(),
        manifest.symbol,
        manifest.nargs,
        manifest.source_function,
        bytes.len(),
        sidecar.artifact_sha256,
        sidecar.source_path
    );
    let outcome = match artifact.execute(entry, &args, profile) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("error: VM host refused execution: {error}");
            process::exit(1);
        }
    };
    let code = report_outcome(outcome, manifest, &sidecar, profile);
    if code != 0 {
        process::exit(code);
    }
}

// ---------------------------------------------------------------------------
// Minimal JSON: objects, arrays, strings, unsigned integers. Enough for the sidecar and no more.

enum Json {
    Obj(BTreeMap<String, Json>),
    Arr(Vec<Json>),
    Str(String),
    Num(u64),
}

impl Json {
    fn write(&self, out: &mut String) {
        match self {
            Json::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_str(k, out);
                    out.push(':');
                    v.write(out);
                }
                out.push('}');
            }
            Json::Arr(items) => {
                out.push('[');
                for (i, v) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write(out);
                }
                out.push(']');
            }
            Json::Str(s) => write_str(s, out),
            Json::Num(n) => out.push_str(&n.to_string()),
        }
    }

    fn parse(text: &str) -> Result<Json, String> {
        let mut p = JsonParser {
            bytes: text.as_bytes(),
            pos: 0,
        };
        let value = p.value(0)?;
        p.ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing data at byte {}", p.pos));
        }
        Ok(value)
    }
}

fn write_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> Result<(), String> {
        self.ws();
        if self.bytes.get(self.pos) == Some(&byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected `{}` at byte {}", byte as char, self.pos))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > 16 {
            return Err("nesting too deep".into());
        }
        self.ws();
        match self.bytes.get(self.pos) {
            Some(b'{') => {
                self.pos += 1;
                let mut map = BTreeMap::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(Json::Obj(map));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.eat(b':')?;
                    let value = self.value(depth + 1)?;
                    if map.insert(key.clone(), value).is_some() {
                        return Err(format!("duplicate key `{key}`"));
                    }
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(Json::Obj(map));
                        }
                        _ => return Err(format!("expected `,` or `}}` at byte {}", self.pos)),
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.bytes.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.bytes.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err(format!("expected `,` or `]` at byte {}", self.pos)),
                    }
                }
            }
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b) if b.is_ascii_digit() => {
                let start = self.pos;
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                let digits = std::str::from_utf8(&self.bytes[start..self.pos])
                    .expect("ASCII digits are UTF-8");
                digits
                    .parse()
                    .map(Json::Num)
                    .map_err(|_| format!("number out of range at byte {start}"))
            }
            _ => Err(format!("unexpected input at byte {}", self.pos)),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(format!("expected a string at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = Vec::new();
        loop {
            match self.bytes.get(self.pos) {
                None => return Err("unterminated string".into()),
                Some(b'"') => {
                    self.pos += 1;
                    return String::from_utf8(out).map_err(|_| "string is not UTF-8".into());
                }
                Some(b'\\') => {
                    let esc = self.bytes.get(self.pos + 1).copied();
                    self.pos += 2;
                    match esc {
                        Some(b'"') => out.push(b'"'),
                        Some(b'\\') => out.push(b'\\'),
                        Some(b'/') => out.push(b'/'),
                        Some(b'n') => out.push(b'\n'),
                        Some(b't') => out.push(b'\t'),
                        Some(b'r') => out.push(b'\r'),
                        Some(b'u') => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .and_then(|h| std::str::from_utf8(h).ok())
                                .and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32)
                                .ok_or("bad \\u escape")?;
                            self.pos += 4;
                            let mut buf = [0u8; 4];
                            out.extend_from_slice(hex.encode_utf8(&mut buf).as_bytes());
                        }
                        _ => return Err("bad escape".into()),
                    }
                }
                Some(&b) => {
                    out.push(b);
                    self.pos += 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_types_round_trip() {
        for raw in ["u8", "u256", "bool", "bytes", "()", "[u8; 32]", "[u8; 0]"] {
            let ty = parse_type(raw).expect(raw);
            assert_eq!(type_name(&ty), raw);
        }
        assert!(parse_type("struct#0").is_none());
    }

    #[test]
    fn json_round_trips_and_rejects_junk() {
        let text = r#"{"a":[1,2,{"b":"x\"y\\z\u0001"}],"c":"d"}"#;
        let value = Json::parse(text).expect("parse");
        let mut out = String::new();
        value.write(&mut out);
        assert_eq!(out, text);
        for bad in ["{", "{\"a\":1,}", "[1 2]", "{\"a\":1,\"a\":2}", "-1", "1x"] {
            assert!(Json::parse(bad).is_err(), "{bad}");
        }
    }
}
