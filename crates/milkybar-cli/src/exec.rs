use std::fs;
use std::process;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_lang::{SourceMap, Span, Type};
use milkybar_lower::{
    ArgLayout, EntryShape, LoweredFunction, Manifest, RejectTag, ResultLayout, SourcePos,
};
use milkybar_vm::{Profile, RejectReason, VerifiedArtifact};

use crate::json::Json;
use crate::lower::{Parsed, ReportSites, encode_cli_args, hex_of, report_outcome};
use crate::unified::{Invalid, unsupported};

const INLINE_FORMAT: &str = "milkybar-lower-manifest-2";
const SHARED_FORMAT: &str = "milkybar-lower-manifest-3";
const MAP_FORMAT: &str = "milkybar-lower-map-1";

pub(crate) fn sidecar_path(artifact: &str, entry: Option<&str>) -> String {
    match entry {
        Some(entry) => format!("{artifact}.{entry}.manifest.json"),
        None => format!("{artifact}.manifest.json"),
    }
}

pub(crate) fn map_path(artifact: &str) -> String {
    format!("{artifact}.map.json")
}

fn sha256_hex(digest: &[u8; 32]) -> String {
    hex_of(digest).split_off(2)
}

fn sorted_lines(sources: &SourceMap, source_map: &[SourcePos]) -> Vec<(u32, u64)> {
    LINE_TABLES_BUILT.fetch_add(1, Ordering::Relaxed);
    let mut rows: Vec<(u32, usize, u64)> = source_map
        .iter()
        .map(|p| (p.pc, p.span.start, root_line(sources, p.span)))
        .collect();
    rows.sort_unstable();
    rows.into_iter().map(|(pc, _, line)| (pc, line)).collect()
}

fn root_line(sources: &SourceMap, span: Span) -> u64 {
    match sources.root_line(span.start) {
        Some(line) => line as u64,
        None => 0,
    }
}

static LINE_TABLES_BUILT: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn line_tables_built() -> usize {
    LINE_TABLES_BUILT.load(Ordering::Relaxed)
}

fn function_table(artifact: &VerifiedArtifact, functions: &[LoweredFunction]) -> Json {
    functions
        .iter()
        .map(|f| {
            let start = artifact.funcs()[f.vm_index].entry_pc;
            let end = artifact.region_end(f.vm_index);
            Json::Arr(vec![
                f.name.as_str().into(),
                u64::from(start).into(),
                u64::from(end).into(),
            ])
        })
        .collect()
}

fn line_table(sources: &SourceMap, source_map: &[SourcePos]) -> Json {
    sorted_lines(sources, source_map)
        .into_iter()
        .map(|(pc, line)| Json::from_iter([u64::from(pc), line]))
        .collect()
}

pub(crate) struct ArtifactSidecar<'a> {
    sources: &'a SourceMap,
    fields: Vec<(&'static str, Json)>,
}

impl<'a> ArtifactSidecar<'a> {
    pub(crate) fn inline(
        sources: &'a SourceMap,
        artifact: &VerifiedArtifact,
        functions: &[LoweredFunction],
        source_map: &[SourcePos],
    ) -> Self {
        Self {
            sources,
            fields: vec![
                ("format", INLINE_FORMAT.into()),
                (
                    "artifact_sha256",
                    sha256_hex(&artifact.artifact_hash()).into(),
                ),
                ("functions", function_table(artifact, functions).rendered()),
                ("lines", line_table(sources, source_map).rendered()),
            ],
        }
    }

    pub(crate) fn with_shared_map(
        sources: &'a SourceMap,
        artifact: &VerifiedArtifact,
        functions: &[LoweredFunction],
        source_map: &[SourcePos],
    ) -> (Self, String) {
        let artifact_sha256: Json = sha256_hex(&artifact.artifact_hash()).into();
        let map = Json::obj([
            ("format", MAP_FORMAT.into()),
            ("artifact_sha256", artifact_sha256.clone()),
            ("functions", function_table(artifact, functions)),
            ("lines", line_table(sources, source_map)),
        ]);
        let map = format!("{map}\n");
        let map_sha256 = sha256_hex(&milkybar_vm::sha256(map.as_bytes()));
        let sidecar = Self {
            sources,
            fields: vec![
                ("format", SHARED_FORMAT.into()),
                ("artifact_sha256", artifact_sha256),
                ("map_sha256", map_sha256.into()),
            ],
        };
        (sidecar, map)
    }
}

pub(crate) fn sidecar_json(
    shared: &ArtifactSidecar<'_>,
    m: &Manifest,
    source_path: &str,
) -> String {
    let params = m.args.iter().map(|arg| {
        let words = match arg.layout {
            ArgLayout::Bytes { message_words } => Some(message_words),
            _ => None,
        };
        Json::Arr(vec![
            arg.name.as_str().into(),
            arg.ty.to_string().into(),
            words.into(),
        ])
    });
    let result_words = match m.result.layout {
        ResultLayout::Bytes { capacity_words } => Some(capacity_words),
        _ => None,
    };
    let tags = m.rejection_tags.iter().map(|tag| {
        Json::Arr(vec![
            tag.tag.into(),
            tag.function.as_str().into(),
            root_line(shared.sources, tag.span).into(),
            (tag.scope as u64).into(),
        ])
    });
    let json = Json::obj(shared.fields.iter().cloned().chain([
        ("source_path", source_path.into()),
        ("symbol", m.symbol.as_str().into()),
        ("entry", (m.function_index as u64).into()),
        ("source_function", (m.source_function as u64).into()),
        ("params", params.collect()),
        ("ret", m.result.wire_type().to_string().into()),
        ("result_words", result_words.into()),
        ("rejection_tags", tags.collect()),
    ]));
    format!("{json}\n")
}

pub(crate) struct Sidecar {
    pub(crate) manifest: Manifest,
    artifact_sha256: String,
    pub(crate) source_path: String,
    tag_lines: Vec<((u64, usize), usize)>,
    functions: Vec<(String, u64, u64)>,
    lines: Vec<(u64, usize)>,
}

fn unverified(reason: RejectReason) -> String {
    format!("the declared profile cannot verify the artifact: {reason}")
}

pub(crate) fn verify_artifact(bytes: &[u8], profile: &Profile) -> Result<VerifiedArtifact, String> {
    milkybar_vm::verify(bytes, profile, None).map_err(unverified)
}

impl Sidecar {
    pub(crate) fn check(&self, artifact: &VerifiedArtifact) -> Result<(), String> {
        let manifest = &self.manifest;
        let entry = manifest.function_index;
        artifact.check_top_entry(entry).map_err(unverified)?;
        if artifact.artifact_hash() != manifest.artifact_hash {
            return Err(format!(
                "artifact sha256={} does not match manifest artifact_sha256={}",
                &hex_of(&artifact.artifact_hash())[2..],
                self.artifact_sha256
            ));
        }
        if artifact.funcs()[entry].nargs != manifest.nargs {
            return Err(format!(
                "manifest entry takes {} word(s), the artifact entry {}",
                manifest.nargs,
                artifact.funcs()[entry].nargs
            ));
        }
        Ok(())
    }
}

impl ReportSites for Sidecar {
    fn reject_line(&self, tag: &RejectTag) -> String {
        self.tag_lines
            .iter()
            .find(|(t, _)| *t == (tag.tag, tag.scope))
            .map_or(0, |&(_, line)| line)
            .to_string()
    }

    fn trap_site(&self, pc: u32) -> Option<(String, String)> {
        let pc = u64::from(pc);
        let (name, start, _) = self
            .functions
            .iter()
            .find(|(_, start, end)| (*start..*end).contains(&pc))?;
        let (_, line) = self
            .lines
            .iter()
            .rev()
            .find(|(at, _)| (*start..=pc).contains(at))?;
        Some((name.clone(), line.to_string()))
    }
}

fn parse_type(raw: &str) -> Result<Type, String> {
    let ty = match raw {
        "bool" => Some(Type::Bool),
        "bytes" => Some(Type::Bytes),
        "()" => Some(Type::Unit),
        _ => Type::integer(raw).or_else(|| {
            let (elem, len) = raw.strip_prefix('[')?.strip_suffix(']')?.split_once("; ")?;
            Some(Type::Array(
                Box::new(parse_type(elem).ok()?),
                len.parse().ok()?,
            ))
        }),
    };
    ty.ok_or_else(|| format!("unsupported entry type `{raw}`"))
}

fn line(json: &Json) -> Result<usize, String> {
    usize::try_from(json.num()?).map_err(|_| "line out of range".to_string())
}

fn tuples<'a, const N: usize>(json: &'a Json, key: &str) -> Result<Vec<&'a [Json; N]>, String> {
    json.get(key)?
        .arr()?
        .iter()
        .map(|item| {
            item.arr()?
                .try_into()
                .map_err(|_| format!("`{key}` entries must have {N} items"))
        })
        .collect()
}

fn shared_map_sha256(manifest: &Json) -> Result<Option<&str>, Invalid> {
    match manifest.get("format")?.str()? {
        INLINE_FORMAT => Ok(None),
        SHARED_FORMAT => Ok(Some(manifest.get("map_sha256")?.str()?)),
        format => Err(unsupported(format!(
            "unsupported manifest format `{format}` (expected `{INLINE_FORMAT}` or `{SHARED_FORMAT}`)"
        ))),
    }
}

fn parse_map(bytes: &[u8], map_sha256: &str, manifest: &Json) -> Result<Json, Invalid> {
    let actual = sha256_hex(&milkybar_vm::sha256(bytes));
    if actual != map_sha256 {
        return Err(
            format!("sha256={actual} does not match manifest map_sha256={map_sha256}").into(),
        );
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8")?;
    let map = Json::parse(text)?;
    let format = map.get("format")?.str()?;
    if format != MAP_FORMAT {
        return Err(unsupported(format!(
            "unsupported source map format `{format}` (expected `{MAP_FORMAT}`)"
        )));
    }
    if map.get("artifact_sha256")? != manifest.get("artifact_sha256")? {
        return Err("artifact_sha256 does not match the manifest".into());
    }
    Ok(map)
}

fn load_sidecar(artifact: &str, manifest_path: &str) -> Result<Sidecar, String> {
    let text = fs::read_to_string(manifest_path).map_err(|err| {
        format!(
            "failed to read manifest {manifest_path}: {err} (re-run `lower compile` to write it; an artifact with several entries needs --entry NAME)"
        )
    })?;
    let malformed = |err| format!("malformed manifest {manifest_path}: {err}");
    let manifest = Json::parse(&text).map_err(malformed)?;
    let Some(map_sha256) = shared_map_sha256(&manifest)
        .map_err(|err| format!("invalid manifest {manifest_path}: {}", err.message))?
    else {
        return parse_sidecar(&manifest, &manifest).map_err(malformed);
    };
    let path = map_path(artifact);
    let bytes = fs::read(&path).map_err(|err| {
        format!(
            "failed to read source map {path}: {err} (`compile` writes it next to the artifact)"
        )
    })?;
    let map = parse_map(&bytes, map_sha256, &manifest)
        .map_err(|err| format!("invalid source map {path}: {}", err.message))?;
    parse_sidecar(&manifest, &map).map_err(malformed)
}

pub(crate) fn parse_bundled_sidecar<'a>(
    text: &str,
    map: impl FnOnce() -> Result<&'a [u8], String>,
) -> Result<Sidecar, Invalid> {
    let manifest = Json::parse(text)?;
    let Some(map_sha256) = shared_map_sha256(&manifest)? else {
        return Ok(parse_sidecar(&manifest, &manifest)?);
    };
    let map =
        parse_map(map()?, map_sha256, &manifest).map_err(|err| err.within("invalid source map"))?;
    Ok(parse_sidecar(&manifest, &map)?)
}

fn parse_sidecar(json: &Json, tables: &Json) -> Result<Sidecar, String> {
    let artifact_sha256 = json.get("artifact_sha256")?.str()?.to_string();
    let hash: Vec<u8> = (0..artifact_sha256.len())
        .step_by(2)
        .map(|i| {
            artifact_sha256
                .get(i..i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        })
        .collect::<Option<_>>()
        .ok_or("`artifact_sha256` must be hex")?;
    let mut shape = EntryShape::new();
    let mut params = Vec::new();
    for [name, ty, words] in tuples::<3>(json, "params")? {
        let name = name.str()?;
        if let Some(words) = words.opt_num()? {
            shape = shape.with_bytes_arg(name, words);
        }
        params.push((name.to_string(), parse_type(ty.str()?)?));
    }
    if let Some(words) = json.get("result_words")?.opt_num()? {
        shape = shape.with_bytes_result(words);
    }
    let symbol = json.get("symbol")?.str()?;
    let ret = parse_type(json.get("ret")?.str()?)?;
    let mut manifest =
        milkybar_lower::entry_manifest(symbol, &params, &ret, &shape).map_err(|errors| {
            let reasons: Vec<String> = errors.iter().map(ToString::to_string).collect();
            format!("entry signature does not lower: {}", reasons.join("; "))
        })?;
    manifest.function_index =
        usize::try_from(json.get("entry")?.num()?).map_err(|_| "entry out of range")?;
    manifest.source_function =
        usize::try_from(json.get("source_function")?.num()?).map_err(|_| "index out of range")?;
    manifest.artifact_hash = hash
        .try_into()
        .map_err(|_| "`artifact_sha256` must be 32 bytes")?;
    let mut tag_lines = Vec::new();
    for [tag, function, at, scope] in tuples::<4>(json, "rejection_tags")? {
        let scope = usize::try_from(scope.num()?).map_err(|_| "tag scope out of range")?;
        tag_lines.push(((tag.num()?, scope), line(at)?));
        manifest.rejection_tags.push(RejectTag {
            tag: tag.num()?,
            function: function.str()?.to_string(),
            scope,
            span: Span::new(0, 0),
            blame: None,
        });
    }
    let functions = tuples::<3>(tables, "functions")?
        .into_iter()
        .map(|[name, start, end]| Ok((name.str()?.to_string(), start.num()?, end.num()?)))
        .collect::<Result<_, String>>()?;
    let lines = tuples::<2>(tables, "lines")?
        .into_iter()
        .map(|[pc, at]| Ok((pc.num()?, line(at)?)))
        .collect::<Result<_, String>>()?;
    Ok(Sidecar {
        manifest,
        artifact_sha256,
        source_path: json.get("source_path")?.str()?.to_string(),
        tag_lines,
        functions,
        lines,
    })
}

fn fail(message: String) -> ! {
    eprintln!("error: {message}");
    process::exit(1);
}

pub(crate) fn lower_exec(parsed: &Parsed, profile: &Profile) {
    let path = parsed.path.as_str();
    let manifest_path = sidecar_path(path, parsed.entry.as_deref());
    let bytes =
        fs::read(path).unwrap_or_else(|err| fail(format!("failed to read artifact {path}: {err}")));
    let sidecar = load_sidecar(path, &manifest_path).unwrap_or_else(|err| fail(err));
    let manifest = &sidecar.manifest;
    if let Some(name) = parsed
        .entry
        .as_deref()
        .filter(|&name| name != manifest.symbol)
    {
        fail(format!(
            "manifest {manifest_path} is for entry `{}`, not `{name}`",
            manifest.symbol
        ));
    }
    let entry = manifest.function_index;
    let artifact = verify_artifact(&bytes, profile)
        .and_then(|artifact| sidecar.check(&artifact).map(|()| artifact))
        .unwrap_or_else(|reason| fail(reason));
    let args = encode_cli_args(manifest, &manifest.symbol, &parsed.values);
    println!("profile: {}", profile.record());
    println!(
        "entry: {} (nargs {}, source function {})",
        manifest.symbol, manifest.nargs, manifest.source_function
    );
    println!(
        "artifact: {} bytes sha256={}",
        bytes.len(),
        sidecar.artifact_sha256
    );
    println!("source: {}", sidecar.source_path);
    let outcome = artifact
        .execute(entry, &args, profile)
        .unwrap_or_else(|error| fail(format!("VM host refused execution: {error}")));
    match report_outcome(outcome, manifest, &sidecar, profile) {
        0 => {}
        code => process::exit(code),
    }
}

#[cfg(test)]
mod tests {
    use milkybar_lower::SourcePos;

    use super::{
        ArtifactSidecar, INLINE_FORMAT, MAP_FORMAT, SHARED_FORMAT, parse_map, parse_sidecar,
        parse_type, root_line, sha256_hex, shared_map_sha256, sidecar_json, sorted_lines,
    };
    use crate::json::Json;
    use crate::lower::ReportSites;
    use milkybar_lang::{SourceMap, Span};

    #[test]
    fn shared_maps_resolve_every_pc_like_inline_tables() {
        let source = "protocol P { role A {} role B {} \
                      step s { A { let x = true; } A -> B: x; } \
                      verify B { assert x; } }";
        let proto = milkybar_core::parser::parse_str(source).expect("parse");
        let generated = milkybar_proto::generate(&proto).expect("generate");
        let lowered = milkybar_proto::artifact::prepare(&generated)
            .expect("prepare")
            .lower(&milkybar_vm::Profile::default_profile())
            .expect("lower");
        for set in lowered.roles.iter().flatten() {
            let sources = &lowered.sources;
            let inline =
                ArtifactSidecar::inline(sources, &set.artifact, &set.functions, &set.source_map);
            let (shared, map) = ArtifactSidecar::with_shared_map(
                sources,
                &set.artifact,
                &set.functions,
                &set.source_map,
            );
            let end = set
                .functions
                .iter()
                .map(|f| set.artifact.region_end(f.vm_index))
                .max()
                .expect("functions");
            for entry in &set.entries {
                let inline = Json::parse(&sidecar_json(&inline, entry, "P.mb")).expect("inline");
                assert_eq!(shared_map_sha256(&inline), Ok(None));
                let inline = parse_sidecar(&inline, &inline).expect("inline sidecar");

                let manifest = Json::parse(&sidecar_json(&shared, entry, "P.mb")).expect("shared");
                let digest = shared_map_sha256(&manifest)
                    .expect("format")
                    .expect("shared map");
                let map = parse_map(map.as_bytes(), digest, &manifest).expect("map");
                let shared = parse_sidecar(&manifest, &map).expect("shared sidecar");

                assert!((0..end).any(|pc| inline.trap_site(pc).is_some()));
                for pc in 0..=end {
                    assert_eq!(inline.trap_site(pc), shared.trap_site(pc), "pc {pc}");
                }
                assert_eq!(inline.tag_lines, shared.tag_lines);
            }
        }
    }

    #[test]
    fn source_maps_must_match_digest_format_and_artifact() {
        let manifest = Json::obj([("artifact_sha256", "aa".into())]);
        let map = |format: &str, artifact: &str| {
            Json::obj([
                ("format", format.into()),
                ("artifact_sha256", artifact.into()),
            ])
            .to_string()
        };
        let parse = |text: &str| {
            let digest = sha256_hex(&milkybar_vm::sha256(text.as_bytes()));
            parse_map(text.as_bytes(), &digest, &manifest)
        };
        let good = map(MAP_FORMAT, "aa");
        assert!(parse(&good).is_ok());
        for (text, status, expected) in [
            (
                map("milkybar-lower-map-2", "aa"),
                "unsupported",
                "unsupported source map format `milkybar-lower-map-2`",
            ),
            (
                map(SHARED_FORMAT, "aa"),
                "unsupported",
                "unsupported source map",
            ),
            (
                map(MAP_FORMAT, "bb"),
                "failed",
                "does not match the manifest",
            ),
            ("{".to_string(), "failed", "expected a string"),
        ] {
            let error = parse(&text).expect_err(&text);
            assert_eq!(error.status.as_str(), status, "{text}");
            assert!(error.message.contains(expected), "{text}: {error:?}");
        }
        let stale = parse_map(good.as_bytes(), "00", &manifest).expect_err("digest");
        assert_eq!(stale.status.as_str(), "failed");
        assert!(
            stale.message.contains("manifest map_sha256=00"),
            "{stale:?}"
        );
    }

    #[test]
    fn manifest_formats_are_closed() {
        let format = |name: &str| Json::obj([("format", name.into())]);
        assert_eq!(shared_map_sha256(&format(INLINE_FORMAT)), Ok(None));
        for (name, status, expected) in [
            (SHARED_FORMAT, "failed", "missing field `map_sha256`"),
            (
                "milkybar-lower-manifest-1",
                "unsupported",
                "unsupported manifest format `milkybar-lower-manifest-1`",
            ),
            (
                "milkybar-lower-manifest-4",
                "unsupported",
                "unsupported manifest format `milkybar-lower-manifest-4`",
            ),
        ] {
            let manifest = format(name);
            let error = shared_map_sha256(&manifest).expect_err(name);
            assert_eq!(error.status.as_str(), status, "{name}");
            assert!(error.message.contains(expected), "{name}: {error:?}");
        }
    }

    #[test]
    fn root_lines_match_site_resolution() {
        let mut sources = SourceMap::default();
        sources.add("main.mb", "one\ntwo\nthree");
        let module_start = sources.add("lib.mb", "a\nb\n");
        let line = |at: usize| root_line(&sources, Span::new(at, at));
        let expected = |at: usize| {
            let site = crate::root::site(&sources, Span::new(at, at));
            site.module.map_or(site.line as u64, |_| 0)
        };
        for at in 0..=module_start + 4 {
            assert_eq!(line(at), expected(at), "offset {at}");
        }
        assert_eq!([0, 3, 4, 13, module_start].map(line), [1, 1, 2, 3, 0]);
    }

    #[test]
    fn line_table_sorts_duplicate_pcs_by_span_start() {
        let mut sources = SourceMap::default();
        sources.add("main.mb", "one\ntwo\nthree");
        let entry = |pc, start| SourcePos {
            function: 0,
            pc,
            span: Span::new(start, start),
        };
        let lines = sorted_lines(
            &sources,
            &[entry(5, 4), entry(5, 0), entry(3, 8), entry(5, 8)],
        );
        assert_eq!(lines, [(3, 3), (5, 1), (5, 2), (5, 3)]);
    }

    #[test]
    fn entry_types_round_trip() {
        for raw in [
            "u8",
            "u256",
            "i8",
            "i256",
            "UInt<512>",
            "Int<1024>",
            "UInt<65536>",
            "bool",
            "bytes",
            "()",
            "[u8; 32]",
            "[u8; 0]",
        ] {
            assert_eq!(parse_type(raw).expect(raw).to_string(), raw);
        }
        for raw in [
            "struct#0",
            "u512",
            "UInt<256>",
            "UInt<257>",
            "UInt<0512>",
            "Int<65792>",
        ] {
            assert!(parse_type(raw).is_err(), "{raw}");
        }
    }
}
