use std::collections::{HashMap, HashSet};
use std::fs;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_host::build::sidecar::{
    Code, MapFile, MapLink, SITE_FORMAT, SITE_MAP_FORMAT, Sidecar, map_path, sha256_hex,
    sidecar_path, verify_artifact,
};
#[cfg(test)]
use milkybar_host::build::sidecar::{INLINE_FORMAT, LINE_MAP_FORMAT, SHARED_FORMAT};
use milkybar_host::json::Json;
use milkybar_lang::ir::Blame;
use milkybar_lang::module::relative;
use milkybar_lang::{SourceMap, Span};
#[cfg(test)]
use milkybar_lower::SourcePos;
use milkybar_lower::{ArgLayout, LoweredFunction, Manifest, RejectTag, ResultLayout, Sites};
use milkybar_vm::{Profile, VerifiedArtifact};

use crate::lower::{Parsed, ReportSites, encode_cli_args, report_outcome};

#[cfg(test)]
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

fn function_row(artifact: &VerifiedArtifact, f: &LoweredFunction) -> Vec<Json> {
    vec![
        f.name.as_str().into(),
        u64::from(artifact.funcs()[f.vm_index].entry_pc).into(),
        u64::from(artifact.region_end(f.vm_index)).into(),
    ]
}

#[cfg(test)]
fn function_table(code: Sites) -> Json {
    (code.functions.iter())
        .map(|f| Json::Arr(function_row(code.artifact, f)))
        .collect()
}

#[cfg(test)]
fn line_table(sources: &SourceMap, source_map: &[SourcePos]) -> Json {
    sorted_lines(sources, source_map)
        .into_iter()
        .map(|(pc, line)| Json::from_iter([u64::from(pc), line]))
        .collect()
}

/// The distinct sites of an artifact and the number of each.
struct SiteTable {
    sources: Json,
    sites: Json,
    numbers: HashMap<Span, u64>,
}

impl SiteTable {
    fn new(sources: &SourceMap, spans: HashSet<Span>) -> Self {
        let registry = sources.registry();
        let mut is_used = vec![false; registry.len()];
        let mut sites: Vec<_> = (spans.into_iter())
            .map(|span| {
                let at = (sources.to_file_span(span)).expect("code has a place in the sources");
                is_used[at.file.0 as usize] = true;
                (at, span)
            })
            .collect();
        let root = sources.paths().next().unwrap_or_default();
        let mut files: Vec<_> = (sources.paths().enumerate())
            .filter(|(file, _)| is_used[*file])
            .map(|(file, path)| (relative(root, path), file))
            .collect();
        files.sort_unstable();
        let mut rank = vec![0; registry.len()];
        for (place, (_, file)) in files.iter().enumerate() {
            rank[*file] = place;
        }
        let rank = |file: milkybar_source::SourceId| rank[file.0 as usize];
        sites.sort_unstable_by_key(|(at, _)| (rank(at.file), at.start, at.end));
        let rows = sites.iter().map(|&(at, _)| {
            let (line, column) = registry.char_line_col(at).expect("a site has a position");
            [rank(at.file), at.start, at.end, line, column]
                .into_iter()
                .map(|n| n as u64)
                .collect::<Json>()
        });
        Self {
            sources: files.into_iter().map(|(path, _)| path).collect(),
            sites: rows.collect(),
            numbers: sites.iter().map(|(_, span)| *span).zip(0..).collect(),
        }
    }
}

fn tag_spans(tag: &RejectTag) -> impl Iterator<Item = Span> {
    let judged = match tag.blame {
        Some(Blame::Call(at)) => at,
        Some(Blame::Return(at)) => Some(at),
        None => None,
    };
    std::iter::once(tag.span).chain(judged)
}

pub(crate) struct ArtifactSidecar<'a> {
    sources: &'a SourceMap,
    fields: Vec<(&'static str, Json)>,
    numbers: Option<HashMap<Span, u64>>,
}

impl<'a> ArtifactSidecar<'a> {
    /// The oldest manifest, which `lower exec` still reads.
    #[cfg(test)]
    pub(crate) fn inline(sources: &'a SourceMap, code: Sites) -> Self {
        Self {
            sources,
            fields: vec![
                ("format", INLINE_FORMAT.into()),
                (
                    "artifact_sha256",
                    sha256_hex(&code.artifact.artifact_hash()).into(),
                ),
                ("functions", function_table(code).rendered()),
                ("lines", line_table(sources, code.source_map).rendered()),
            ],
            numbers: None,
        }
    }

    /// The manifest and line map of older builds, which are still read.
    #[cfg(test)]
    pub(crate) fn with_shared_map(sources: &'a SourceMap, code: Sites) -> (Self, String) {
        let map = [
            ("functions", function_table(code)),
            ("lines", line_table(sources, code.source_map)),
        ];
        Self::linked(sources, code, (SHARED_FORMAT, LINE_MAP_FORMAT), map, None)
    }

    /// Records the sites of the code, of its rejection `tags` and of the messages that its entries
    /// receive, which are at `sent`.
    pub(crate) fn with_site_map(
        sources: &'a SourceMap,
        code: Sites,
        tags: &[RejectTag],
        sent: impl IntoIterator<Item = Span>,
    ) -> (Self, String) {
        LINE_TABLES_BUILT.fetch_add(1, Ordering::Relaxed);
        let mut spans: HashSet<_> = code.source_map.iter().map(|pos| pos.span).collect();
        let called: Vec<_> = spans.intersection(code.operator_calls).copied().collect();
        spans.extend(code.functions.iter().filter_map(LoweredFunction::declared));
        spans.extend(tags.iter().flat_map(tag_spans));
        spans.extend(sent);
        let table = SiteTable::new(sources, spans);
        let number = |span: Span| table.numbers[&span];
        let mut operators: Vec<_> = called.into_iter().map(number).collect();
        operators.sort_unstable();
        let functions = code.functions.iter().map(|f| {
            let mut row = function_row(code.artifact, f);
            row.push(f.declared().map(number).into());
            Json::Arr(row)
        });
        let positions = (code.source_map.iter())
            .map(|pos| Json::from_iter([u64::from(pos.pc), number(pos.span)]));
        let map = [
            ("functions", functions.collect()),
            ("positions", positions.collect()),
            ("operators", operators.into_iter().collect()),
            ("sources", table.sources),
            ("sites", table.sites),
        ];
        let formats = (SITE_FORMAT, SITE_MAP_FORMAT);
        Self::linked(sources, code, formats, map, Some(table.numbers))
    }

    fn linked<const N: usize>(
        sources: &'a SourceMap,
        code: Sites,
        (format, map_format): (&str, &str),
        tables: [(&str, Json); N],
        numbers: Option<HashMap<Span, u64>>,
    ) -> (Self, String) {
        let artifact_sha256: Json = sha256_hex(&code.artifact.artifact_hash()).into();
        let header = [
            ("format", map_format.into()),
            ("artifact_sha256", artifact_sha256.clone()),
        ];
        let map = format!("{}\n", Json::obj(header.into_iter().chain(tables)));
        let map_sha256 = sha256_hex(&milkybar_vm::sha256(map.as_bytes()));
        let sidecar = Self {
            sources,
            fields: vec![
                ("format", format.into()),
                ("artifact_sha256", artifact_sha256),
                ("map_sha256", map_sha256.into()),
            ],
            numbers,
        };
        (sidecar, map)
    }

    fn tag(&self, tag: &RejectTag) -> Json {
        let at = match &self.numbers {
            Some(numbers) => numbers[&tag.span],
            None => root_line(self.sources, tag.span),
        };
        let mut row = vec![
            tag.tag.into(),
            tag.function.as_str().into(),
            at.into(),
            (tag.scope as u64).into(),
        ];
        if let Some(numbers) = &self.numbers {
            row.push(tag.blame.map_or(Json::Null, |blame| {
                let judged = match blame {
                    Blame::Call(at) => at,
                    Blame::Return(at) => Some(at),
                };
                let judged = judged.map(|at| numbers[&at]);
                Json::Arr(vec![blame.clause().into(), judged.into()])
            }));
        }
        Json::Arr(row)
    }
}

/// The manifest of an entry. `sent` has the site of each message that it receives, which only a
/// manifest with a site map records.
pub(crate) fn sidecar_json(
    shared: &ArtifactSidecar<'_>,
    m: &Manifest,
    source_path: &str,
    sent: &[Span],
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
    let tags = m.rejection_tags.iter().map(|tag| shared.tag(tag));
    let inbox = shared.numbers.as_ref().map(|numbers| {
        let numbers = sent.iter().map(|at| numbers[at]);
        ("inbox", numbers.collect())
    });
    let fields = [
        ("source_path", source_path.into()),
        ("symbol", m.symbol.as_str().into()),
        ("entry", (m.function_index as u64).into()),
        ("source_function", (m.source_function as u64).into()),
        ("params", params.collect()),
        ("ret", m.result.wire_type().to_string().into()),
        ("result_words", result_words.into()),
        ("rejection_tags", tags.collect()),
    ];
    let fields = shared.fields.iter().cloned().chain(fields).chain(inbox);
    format!("{}\n", Json::obj(fields))
}

fn fail(message: String) -> ! {
    eprintln!("error: {message}");
    process::exit(1);
}

fn read_manifest(path: &str) -> Result<Json, String> {
    let text = fs::read_to_string(path).map_err(|err| {
        format!(
            "failed to read manifest {path}: {err} (`build` writes it next to the artifact; an artifact with several entries needs --entry NAME)"
        )
    })?;
    Json::parse_escaped(&text).map_err(|err| format!("malformed manifest {path}: {err}"))
}

fn read_map(artifact: &str, link: &MapLink) -> Result<MapFile, String> {
    let path = map_path(artifact);
    let bytes = fs::read(&path).map_err(|err| {
        format!("failed to read source map {path}: {err} (`build` writes it next to the artifact)")
    })?;
    MapFile::read(&bytes, link).map_err(|err| format!("invalid source map {path}: {}", err.message))
}

fn load_sidecar(
    artifact_path: &str,
    manifest_path: &str,
    json: &Json,
    artifact: &VerifiedArtifact,
) -> Result<(Sidecar, SourceMap), String> {
    let malformed = |err| format!("malformed manifest {manifest_path}: {err}");
    let root = json
        .get("source_path")
        .and_then(Json::str)
        .map_err(malformed)?;
    let link = MapLink::of(json)
        .map_err(|err| format!("invalid manifest {manifest_path}: {}", err.message))?;
    let (code, mut sources) = if let Some(link) = link {
        let map = read_map(artifact_path, &link)?;
        let others = map.paths().filter(|path| *path != root);
        let mut sources = SourceMap::without_text(std::iter::once(root).chain(others));
        let code = map
            .resolve(artifact, &mut sources)
            .map_err(|err| format!("invalid source map {}: {err}", map_path(artifact_path)))?;
        (code.linked(&link)?, sources)
    } else {
        let mut sources = SourceMap::without_text([root]);
        let code = Code::inline(json, artifact, &mut sources).map_err(malformed)?;
        (Arc::new(code), sources)
    };
    let sidecar = Sidecar::read(json, code, artifact, &mut sources).map_err(malformed)?;
    Ok((sidecar, sources))
}

pub(crate) fn lower_exec(parsed: &Parsed, profile: &Profile) {
    let path = parsed.path.as_str();
    let manifest_path = sidecar_path(path, parsed.entry.as_deref());
    let bytes =
        fs::read(path).unwrap_or_else(|err| fail(format!("failed to read artifact {path}: {err}")));
    let json = read_manifest(&manifest_path).unwrap_or_else(|err| fail(err));
    let artifact = verify_artifact(&bytes, profile).unwrap_or_else(|reason| fail(reason));
    let (sidecar, sources) =
        load_sidecar(path, &manifest_path, &json, &artifact).unwrap_or_else(|err| fail(err));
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
    let args = encode_cli_args(manifest, &manifest.symbol, &parsed.values);
    println!("profile: {}", profile.record());
    println!(
        "entry: {} (nargs {}, source function {})",
        manifest.symbol, manifest.nargs, manifest.source_function
    );
    println!(
        "artifact: {} bytes sha256={}",
        bytes.len(),
        sha256_hex(&artifact.artifact_hash())
    );
    println!("source: {}", sources.paths().next().unwrap_or_default());
    let outcome = artifact
        .execute(entry, &args, profile)
        .unwrap_or_else(|error| fail(format!("VM host refused execution: {error}")));
    let sites = ReportSites {
        code: sidecar.code.sites(&artifact),
        sources: &sources,
    };
    match report_outcome(outcome, manifest, &sites, profile) {
        0 => {}
        code => process::exit(code),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use milkybar_host::build::sidecar::parse_type;
    use milkybar_host::json::Json;
    use milkybar_lang::{SourceMap, Span};
    use milkybar_lower::{LoweredSet, SourcePos};
    use milkybar_vm::VerifiedArtifact;

    use super::{
        ArtifactSidecar, Code, INLINE_FORMAT, LINE_MAP_FORMAT, MapFile, MapLink, SHARED_FORMAT,
        SITE_FORMAT, SITE_MAP_FORMAT, Sidecar, root_line, sha256_hex, sidecar_json, sorted_lines,
    };
    use crate::lower::ReportSites;

    struct Read {
        sidecar: Sidecar,
        sources: SourceMap,
    }

    impl Read {
        fn new(manifest: &str, map: Option<&str>, artifact: &VerifiedArtifact) -> Self {
            let manifest = Json::parse(manifest).expect("a manifest");
            let mut sources = SourceMap::without_text(["P.mb"]);
            let link = MapLink::of(&manifest).expect("a known format");
            assert_eq!(link.is_some(), map.is_some());
            let code = if let Some((link, map)) = link.zip(map) {
                let map = MapFile::read(map.as_bytes(), &link).expect("a map");
                let shared = map.resolve(artifact, &mut sources).expect("tables");
                shared.linked(&link).expect("the same map")
            } else {
                Arc::new(Code::inline(&manifest, artifact, &mut sources).expect("tables"))
            };
            let sidecar =
                Sidecar::read(&manifest, code, artifact, &mut sources).expect("a sidecar");
            Self { sidecar, sources }
        }

        fn trap_site<'a>(&'a self, artifact: &'a VerifiedArtifact, pc: u32) -> Option<String> {
            let sites = ReportSites {
                code: self.sidecar.code.sites(artifact),
                sources: &self.sources,
            };
            sites
                .trap_site(pc)
                .map(|(name, line)| format!("{name} {line}"))
        }

        fn tag_lines(&self) -> Vec<Option<usize>> {
            (self.sidecar.manifest.rejection_tags.iter())
                .map(|tag| self.sources.root_line(tag.span.start))
                .collect()
        }
    }

    fn lowered() -> (SourceMap, Vec<LoweredSet>) {
        let source = "protocol P { role A {} role B {}\n\
                      step s { A { let x = true; } A -> B: x; }\n\
                      verify B { assert x; } }";
        let loaded = milkybar_lang::preview::check("P.mb", |_| Some(source.to_string()));
        let checked = loaded.checked.expect("a checked protocol");
        let program = milkybar_proto::plan::Program::new("P.mb", loaded.sources, checked)
            .unwrap_or_else(|_| panic!("a plan"));
        let direct = program.direct().expect("a program").expect("a protocol");
        let profile = milkybar_vm::Profile::default_profile();
        let sets = direct.lower(&profile).expect("artifacts").roles;
        (
            program.sources().clone(),
            sets.into_iter().flatten().collect(),
        )
    }

    #[test]
    fn every_format_resolves_a_position_to_the_same_line() {
        let (sources, sets) = lowered();
        assert_eq!(sets.len(), 2);
        for set in &sets {
            let artifact = &set.artifact;
            let inline = ArtifactSidecar::inline(&sources, set.sites());
            let (lines, line_map) = ArtifactSidecar::with_shared_map(&sources, set.sites());
            let (sites, site_map) =
                ArtifactSidecar::with_site_map(&sources, set.sites(), &set.rejection_tags, []);
            let end = (0..set.functions.len())
                .map(|f| artifact.region_end(f))
                .max()
                .expect("functions");
            for entry in &set.entries {
                let manifest = |shared| sidecar_json(shared, entry, "P.mb", &[]);
                let inline = Read::new(&manifest(&inline), None, artifact);
                let lines = Read::new(&manifest(&lines), Some(&line_map), artifact);
                let sites = Read::new(&manifest(&sites), Some(&site_map), artifact);
                assert!((0..end).any(|pc| inline.trap_site(artifact, pc).is_some()));
                for pc in 0..=end {
                    let expected = inline.trap_site(artifact, pc);
                    assert_eq!(lines.trap_site(artifact, pc), expected, "pc {pc}");
                    assert_eq!(sites.trap_site(artifact, pc), expected, "pc {pc}");
                    let recorded = sites.sidecar.code.sites(artifact).span_at(pc);
                    let recorded = recorded.map(|at| (at, sites.sources.locate(at)));
                    let original = set.span_at(pc).map(|at| (at, sources.locate(at)));
                    assert_eq!(recorded, original, "pc {pc}");
                }
                assert_eq!(inline.tag_lines(), lines.tag_lines());
                assert_eq!(inline.tag_lines(), sites.tag_lines());
                assert_eq!(sites.sidecar.manifest.rejection_tags, entry.rejection_tags);
            }
        }
    }

    #[test]
    fn source_maps_must_match_digest_and_format() {
        let map = |format: &str| Json::obj([("format", format.into())]).to_string();
        let digest = |text: &str| sha256_hex(&milkybar_vm::sha256(text.as_bytes()));
        let read = |text: &str, sha256: &str| {
            let format = SITE_MAP_FORMAT;
            MapFile::read(text.as_bytes(), &MapLink { sha256, format })
        };
        let good = map(SITE_MAP_FORMAT);
        assert!(read(&good, &digest(&good)).is_ok());
        for (text, status, expected) in [
            (
                map("milkybar-lower-map-3"),
                "unsupported",
                "unsupported source map format `milkybar-lower-map-3`",
            ),
            (
                map(SHARED_FORMAT),
                "unsupported",
                "unsupported source map format",
            ),
            (
                map(LINE_MAP_FORMAT),
                "failed",
                "its format is `milkybar-lower-map-1`, but the manifest needs `milkybar-lower-map-2`",
            ),
            ("{".to_string(), "failed", "expected a string"),
        ] {
            let error = read(&text, &digest(&text)).err().expect(&text);
            assert_eq!(error.status.as_str(), status, "{text}");
            assert!(error.message.contains(expected), "{text}: {error:?}");
        }
        let stale = read(&good, "00").err().expect("a digest");
        assert_eq!(stale.status.as_str(), "failed");
        assert!(
            stale.message.contains("manifest map_sha256=00"),
            "{stale:?}"
        );
    }

    #[test]
    fn manifest_formats_are_closed() {
        let format = |name: &str| Json::obj([("format", name.into())]);
        assert!(matches!(MapLink::of(&format(INLINE_FORMAT)), Ok(None)));
        for (name, status, expected) in [
            (SHARED_FORMAT, "failed", "missing field `map_sha256`"),
            (SITE_FORMAT, "failed", "missing field `map_sha256`"),
            (
                "milkybar-lower-manifest-1",
                "unsupported",
                "unsupported manifest format `milkybar-lower-manifest-1`",
            ),
            (
                "milkybar-lower-manifest-5",
                "unsupported",
                "unsupported manifest format `milkybar-lower-manifest-5`",
            ),
        ] {
            let manifest = format(name);
            let error = MapLink::of(&manifest).err().expect(name);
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
