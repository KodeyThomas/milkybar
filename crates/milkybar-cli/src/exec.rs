use std::collections::{HashMap, HashSet};
use std::fs;
use std::process;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use milkybar_lang::ir::Blame;
use milkybar_lang::module::relative;
use milkybar_lang::{SourceMap, Span, Type};
use milkybar_lower::{
    ArgLayout, EntryShape, LoweredFunction, Manifest, RejectTag, ResultLayout, Sites, SourcePos,
};
use milkybar_vm::{Profile, RejectReason, VerifiedArtifact};

use crate::json::Json;
use crate::lower::{Parsed, ReportSites, encode_cli_args, hex_of, report_outcome};
use crate::unified::{Invalid, unsupported};

const INLINE_FORMAT: &str = "milkybar-lower-manifest-2";
const SHARED_FORMAT: &str = "milkybar-lower-manifest-3";
const SITE_FORMAT: &str = "milkybar-lower-manifest-4";
const LINE_MAP_FORMAT: &str = "milkybar-lower-map-1";
const SITE_MAP_FORMAT: &str = "milkybar-lower-map-2";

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

fn unverified(reason: RejectReason) -> String {
    format!("the declared profile cannot verify the artifact: {reason}")
}

pub(crate) fn verify_artifact(bytes: &[u8], profile: &Profile) -> Result<VerifiedArtifact, String> {
    milkybar_vm::verify(bytes, profile, None).map_err(unverified)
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

fn index(json: &Json, what: &str) -> Result<usize, String> {
    usize::try_from(json.num()?).map_err(|_| format!("{what} out of range"))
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

/// The map that a manifest shares with the other entries of its artifact.
pub(crate) struct MapLink<'a> {
    sha256: &'a str,
    format: &'static str,
}

impl<'a> MapLink<'a> {
    /// None if the manifest holds its tables itself.
    pub(crate) fn of(manifest: &'a Json) -> Result<Option<Self>, Invalid> {
        let format = match manifest.get("format")?.str()? {
            INLINE_FORMAT => return Ok(None),
            SHARED_FORMAT => LINE_MAP_FORMAT,
            SITE_FORMAT => SITE_MAP_FORMAT,
            format => {
                return Err(unsupported(format!(
                    "unsupported manifest format `{format}` (expected `{INLINE_FORMAT}`, \
                     `{SHARED_FORMAT}` or `{SITE_FORMAT}`)"
                )));
            }
        };
        let sha256 = manifest.get("map_sha256")?.str()?;
        Ok(Some(Self { sha256, format }))
    }

    fn check_digest(&self, actual: &str) -> Result<(), String> {
        if actual == self.sha256 {
            return Ok(());
        }
        Err(format!(
            "sha256={actual} does not match manifest map_sha256={}",
            self.sha256
        ))
    }

    fn check_format(&self, actual: &str) -> Result<(), String> {
        if actual == self.format {
            return Ok(());
        }
        Err(format!(
            "its format is `{actual}`, but the manifest needs `{}`",
            self.format
        ))
    }
}

pub(crate) struct MapFile {
    sha256: String,
    json: Json,
}

impl MapFile {
    pub(crate) fn read(bytes: &[u8], link: &MapLink) -> Result<Self, Invalid> {
        let sha256 = sha256_hex(&milkybar_vm::sha256(bytes));
        link.check_digest(&sha256)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8")?;
        let json = Json::parse(text)?;
        let format = json.get("format")?.str()?;
        if ![LINE_MAP_FORMAT, SITE_MAP_FORMAT].contains(&format) {
            return Err(unsupported(format!(
                "unsupported source map format `{format}` (expected `{LINE_MAP_FORMAT}` or \
                 `{SITE_MAP_FORMAT}`)"
            )));
        }
        link.check_format(format)?;
        Ok(Self { sha256, json })
    }

    fn paths(&self) -> impl Iterator<Item = &str> {
        let sources = self.json.get("sources").and_then(Json::arr);
        sources
            .into_iter()
            .flatten()
            .filter_map(|path| path.str().ok())
    }

    /// The code that this map describes. `sources` has the files that it may name.
    pub(crate) fn resolve(
        self,
        artifact: &VerifiedArtifact,
        sources: &mut SourceMap,
    ) -> Result<SharedCode, String> {
        check_artifact(&self.json, "source map", artifact)?;
        let has_sites = self.json.get("format")?.str()? == SITE_MAP_FORMAT;
        let code = if has_sites {
            Code::with_sites(&self.json, artifact, sources)?
        } else {
            Code::with_lines(&self.json, artifact, sources)?
        };
        Ok(SharedCode {
            sha256: self.sha256,
            code: Rc::new(code),
        })
    }
}

/// The code of an artifact as its map describes it, for all of its entries.
pub(crate) struct SharedCode {
    sha256: String,
    code: Rc<Code>,
}

impl SharedCode {
    pub(crate) fn linked(&self, link: &MapLink) -> Result<Rc<Code>, String> {
        link.check_digest(&self.sha256)?;
        link.check_format(if self.code.has_sites() {
            SITE_MAP_FORMAT
        } else {
            LINE_MAP_FORMAT
        })?;
        Ok(Rc::clone(&self.code))
    }
}

/// Where the code of an artifact is in the source, read from its map or from an older manifest.
///
/// The older formats know only lines of the root. Such a line stands for itself as the offset in
/// a root without text, and 0 stands for a place in another file.
pub(crate) struct Code {
    functions: Vec<LoweredFunction>,
    source_map: Vec<SourcePos>,
    operator_calls: HashSet<Span>,
    /// Every site of the map by its number, which older formats lack.
    sites: Option<Vec<Span>>,
}

impl Code {
    pub(crate) fn has_sites(&self) -> bool {
        self.sites.is_some()
    }

    pub(crate) fn sites<'a>(&'a self, artifact: &'a VerifiedArtifact) -> Sites<'a> {
        Sites {
            artifact,
            functions: &self.functions,
            source_map: &self.source_map,
            operator_calls: &self.operator_calls,
        }
    }

    fn at_line(line: &Json, sources: &mut SourceMap) -> Result<Span, String> {
        let line = index(line, "line")?;
        (sources.record(0, (line, line), (line, 1))).map_err(|e| format!("line {line}: {e}"))
    }

    fn site(sites: &[Span], number: &Json) -> Result<Span, String> {
        let number = index(number, "site")?;
        (sites.get(number).copied()).ok_or_else(|| format!("there is no site {number}"))
    }

    pub(crate) fn inline(
        manifest: &Json,
        artifact: &VerifiedArtifact,
        sources: &mut SourceMap,
    ) -> Result<Self, String> {
        check_artifact(manifest, "manifest", artifact)?;
        Self::with_lines(manifest, artifact, sources)
    }

    fn with_lines(
        json: &Json,
        artifact: &VerifiedArtifact,
        sources: &mut SourceMap,
    ) -> Result<Self, String> {
        let functions = tuples::<3>(json, "functions")?;
        let functions = functions.into_iter().map(|row| Ok((row, None)));
        let positions = tuples::<2>(json, "lines")?;
        let positions = (positions.into_iter())
            .map(|[pc, line]| Ok((pc.num()?, Self::at_line(line, sources)?)));
        Self::new(artifact, functions, positions)
    }

    fn with_sites(
        json: &Json,
        artifact: &VerifiedArtifact,
        sources: &mut SourceMap,
    ) -> Result<Self, String> {
        let files = (json.get("sources")?.arr()?.iter())
            .map(|path| {
                let path = path.str()?;
                (sources.paths().position(|listed| listed == path))
                    .ok_or_else(|| format!("`{path}` is not in the `sources` of the build"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let sites = (tuples::<5>(json, "sites")?.into_iter())
            .map(|[file, start, end, line, column]| {
                let file = index(file, "source")?;
                let file =
                    *(files.get(file)).ok_or_else(|| format!("there is no source {file}"))?;
                let range = (index(start, "byte")?, index(end, "byte")?);
                let (line, column) = (index(line, "line")?, index(column, "column")?);
                if line == 0 || column == 0 {
                    return Err("lines and columns start at 1".to_string());
                }
                (sources.record(file, range, (line, column)))
                    .map_err(|e| format!("the site of bytes {} to {}: {e}", range.0, range.1))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let functions = tuples::<4>(json, "functions")?;
        let functions = functions.into_iter().map(|[row @ .., site]| {
            let declared = match site {
                Json::Null => None,
                site => Some(Self::site(&sites, site)?),
            };
            Ok((row, declared))
        });
        let positions = tuples::<2>(json, "positions")?;
        let positions =
            (positions.into_iter()).map(|[pc, site]| Ok((pc.num()?, Self::site(&sites, site)?)));
        let code = Self::new(artifact, functions, positions)?;
        let operator_calls = (json.get("operators")?.arr()?.iter())
            .map(|site| Self::site(&sites, site))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            operator_calls,
            sites: Some(sites),
            ..code
        })
    }

    fn new<'a>(
        artifact: &VerifiedArtifact,
        functions: impl Iterator<Item = Result<(&'a [Json; 3], Option<Span>), String>>,
        positions: impl Iterator<Item = Result<(u64, Span), String>>,
    ) -> Result<Self, String> {
        let functions = functions
            .zip(0..)
            .map(|(row, vm_index)| {
                let ([name, start, end], declared) = row?;
                let name = name.str()?;
                let (start, end) = (start.num()?, end.num()?);
                let meta = artifact.funcs().get(vm_index).filter(|meta| {
                    let region = (meta.entry_pc, artifact.region_end(vm_index));
                    (start, end) == (region.0.into(), region.1.into())
                });
                let meta = meta.ok_or_else(|| {
                    format!("`{name}` is not at positions {start} to {end} of the artifact")
                })?;
                Ok(LoweredFunction {
                    name: name.to_string(),
                    vm_index,
                    nargs: meta.nargs,
                    nrets: meta.nrets,
                    span: declared.unwrap_or(Span::new(0, 0)),
                    is_wrapper: declared.is_none(),
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        if functions.len() != artifact.funcs().len() {
            return Err("`functions` does not list every function of the artifact".into());
        }
        let mut source_map: Vec<SourcePos> = Vec::new();
        let mut function = 0;
        for position in positions {
            let (pc, span) = position?;
            let pc = u32::try_from(pc).map_err(|_| "position out of range")?;
            let last = source_map.last().map(|pos| pos.pc);
            if last.is_some_and(|last| pc < last) {
                return Err(format!("position {pc} is out of order"));
            }
            if last == Some(pc) {
                source_map.pop();
            }
            while function < functions.len() && pc >= artifact.region_end(function) {
                function += 1;
            }
            if function == functions.len() || pc < artifact.funcs()[function].entry_pc {
                return Err(format!("position {pc} is outside every function"));
            }
            source_map.push(SourcePos { function, pc, span });
        }
        Ok(Self {
            functions,
            source_map,
            operator_calls: HashSet::new(),
            sites: None,
        })
    }
}

fn check_artifact(json: &Json, what: &str, artifact: &VerifiedArtifact) -> Result<(), String> {
    let actual = sha256_hex(&artifact.artifact_hash());
    let recorded = json.get("artifact_sha256")?.str()?;
    if actual == recorded {
        return Ok(());
    }
    Err(format!(
        "artifact sha256={actual} does not match {what} artifact_sha256={recorded}"
    ))
}

pub(crate) struct Sidecar {
    pub(crate) manifest: Manifest,
    /// The site of each message that the entry receives, which older formats do not record.
    pub(crate) sent: Vec<Span>,
    pub(crate) code: Rc<Code>,
}

impl Sidecar {
    pub(crate) fn read(
        json: &Json,
        code: Rc<Code>,
        artifact: &VerifiedArtifact,
        sources: &mut SourceMap,
    ) -> Result<Self, String> {
        check_artifact(json, "manifest", artifact)?;
        let mut manifest = entry_manifest(json)?;
        manifest.artifact_hash = artifact.artifact_hash();
        let entry = manifest.function_index;
        artifact.check_top_entry(entry).map_err(unverified)?;
        if artifact.funcs()[entry].nargs != manifest.nargs {
            return Err(format!(
                "manifest entry takes {} word(s), the artifact entry {}",
                manifest.nargs,
                artifact.funcs()[entry].nargs
            ));
        }
        let mut read_tag = |[tag, function, at, scope]: [&Json; 4], blame| {
            manifest.rejection_tags.push(RejectTag {
                tag: tag.num()?,
                function: function.str()?.to_string(),
                scope: index(scope, "tag scope")?,
                span: match &code.sites {
                    Some(sites) => Code::site(sites, at)?,
                    None => Code::at_line(at, sources)?,
                },
                blame,
            });
            Ok::<_, String>(())
        };
        let mut sent = Vec::new();
        if let Some(sites) = &code.sites {
            for [row @ .., blame] in tuples::<5>(json, "rejection_tags")? {
                read_tag(row.each_ref(), read_blame(blame, sites)?)?;
            }
            for at in json.get("inbox")?.arr()? {
                sent.push(Code::site(sites, at)?);
            }
        } else {
            for row in tuples::<4>(json, "rejection_tags")? {
                read_tag(row.each_ref(), None)?;
            }
        }
        Ok(Self {
            manifest,
            sent,
            code,
        })
    }
}

fn read_blame(json: &Json, sites: &[Span]) -> Result<Option<Blame>, String> {
    if *json == Json::Null {
        return Ok(None);
    }
    let [clause, at] = json.arr()? else {
        return Err("a blame has a clause and a site".into());
    };
    Ok(Some(match (clause.str()?, at) {
        ("precondition", Json::Null) => Blame::Call(None),
        ("precondition", at) => Blame::Call(Some(Code::site(sites, at)?)),
        ("postcondition", at) => Blame::Return(Code::site(sites, at)?),
        (clause, _) => return Err(format!("there is no clause `{clause}`")),
    }))
}

fn entry_manifest(json: &Json) -> Result<Manifest, String> {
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
    manifest.function_index = index(json.get("entry")?, "entry")?;
    manifest.source_function = index(json.get("source_function")?, "index")?;
    Ok(manifest)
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
    Json::parse(&text).map_err(|err| format!("malformed manifest {path}: {err}"))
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
        (Rc::new(code), sources)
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
    use std::rc::Rc;

    use milkybar_lang::{SourceMap, Span};
    use milkybar_lower::{LoweredSet, SourcePos};
    use milkybar_vm::VerifiedArtifact;

    use super::{
        ArtifactSidecar, Code, INLINE_FORMAT, LINE_MAP_FORMAT, MapFile, MapLink, SHARED_FORMAT,
        SITE_FORMAT, SITE_MAP_FORMAT, Sidecar, parse_type, root_line, sha256_hex, sidecar_json,
        sorted_lines,
    };
    use crate::json::Json;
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
                Rc::new(Code::inline(&manifest, artifact, &mut sources).expect("tables"))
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
