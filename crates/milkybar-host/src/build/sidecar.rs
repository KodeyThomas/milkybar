use std::collections::HashSet;
use std::sync::Arc;

use milkybar_lang::ir::Blame;
use milkybar_lang::value::Value;
use milkybar_lang::{SourceMap, Span, Type};
use milkybar_lower::{
    EntryShape, LoweredFunction, Manifest, RejectTag, Sites, SourcePos, source_trap,
};
use milkybar_vm::outcome::TrapKind;
use milkybar_vm::{Outcome, Profile, RejectReason, U256, VerifiedArtifact};

use super::{Invalid, unsupported};
use crate::json::Json;

pub const INLINE_FORMAT: &str = "milkybar-lower-manifest-2";
pub const SHARED_FORMAT: &str = "milkybar-lower-manifest-3";
pub const SITE_FORMAT: &str = "milkybar-lower-manifest-4";
pub const LINE_MAP_FORMAT: &str = "milkybar-lower-map-1";
pub const SITE_MAP_FORMAT: &str = "milkybar-lower-map-2";

pub fn sidecar_path(artifact: &str, entry: Option<&str>) -> String {
    match entry {
        Some(entry) => format!("{artifact}.{entry}.manifest.json"),
        None => format!("{artifact}.manifest.json"),
    }
}

pub fn map_path(artifact: &str) -> String {
    format!("{artifact}.map.json")
}

pub fn sha256_hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn unverified(reason: RejectReason) -> String {
    format!("the declared profile cannot verify the artifact: {reason}")
}

pub fn verify_artifact(bytes: &[u8], profile: &Profile) -> Result<VerifiedArtifact, String> {
    milkybar_vm::verify(bytes, profile, None).map_err(unverified)
}

pub fn parse_type(raw: &str) -> Result<Type, String> {
    let ty = match raw {
        "bool" => Some(Type::Bool),
        "bytes" => Some(Type::Bytes),
        "()" => Some(Type::Unit),
        _ => Type::integer(raw).or_else(|| {
            let (elem, len) = raw.strip_prefix('[')?.strip_suffix(']')?.split_once("; ")?;
            Some(Type::array(parse_type(elem).ok()?, len.parse().ok()?))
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
pub struct MapLink<'a> {
    pub sha256: &'a str,
    pub format: &'static str,
}

impl<'a> MapLink<'a> {
    /// None if the manifest holds its tables itself.
    pub fn of(manifest: &'a Json) -> Result<Option<Self>, Invalid> {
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

pub struct MapFile {
    sha256: String,
    json: Json,
}

impl MapFile {
    pub fn read(bytes: &[u8], link: &MapLink) -> Result<Self, Invalid> {
        let sha256 = sha256_hex(&milkybar_vm::sha256(bytes));
        link.check_digest(&sha256)?;
        let text = std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8")?;
        let json = Json::parse_escaped(text)?;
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

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        let sources = self.json.get("sources").and_then(Json::arr);
        sources
            .into_iter()
            .flatten()
            .filter_map(|path| path.str().ok())
    }

    /// The code that this map describes. `sources` has the files that it may name.
    pub fn resolve(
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
            code: Arc::new(code),
        })
    }
}

/// The code of an artifact as its map describes it, for all of its entries.
pub struct SharedCode {
    sha256: String,
    code: Arc<Code>,
}

impl SharedCode {
    pub fn linked(&self, link: &MapLink) -> Result<Arc<Code>, String> {
        link.check_digest(&self.sha256)?;
        link.check_format(if self.code.has_sites() {
            SITE_MAP_FORMAT
        } else {
            LINE_MAP_FORMAT
        })?;
        Ok(Arc::clone(&self.code))
    }
}

/// Where the code of an artifact is in the source, read from its map or from an older manifest.
///
/// The older formats know only lines of the root. Such a line stands for itself as the offset in
/// a root without text, and 0 stands for a place in another file.
pub struct Code {
    functions: Vec<LoweredFunction>,
    source_map: Vec<SourcePos>,
    operator_calls: HashSet<Span>,
    /// Every site of the map by its number, which older formats lack.
    sites: Option<Vec<Span>>,
}

impl Code {
    pub fn has_sites(&self) -> bool {
        self.sites.is_some()
    }

    pub fn sites<'a>(&'a self, artifact: &'a VerifiedArtifact) -> Sites<'a> {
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

    pub fn inline(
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

pub struct Sidecar {
    pub manifest: Manifest,
    /// The site of each message that the entry receives, which older formats do not record.
    pub sent: Vec<Span>,
    pub code: Arc<Code>,
}

impl Sidecar {
    pub fn read(
        json: &Json,
        code: Arc<Code>,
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

/// Why an entry did not finish. All but a fault have its arguments.
#[derive(Clone, Debug)]
pub enum Halt {
    Rejected { args: Vec<U256>, tag: RejectTag },
    Stopped { args: Vec<U256>, outcome: Outcome },
    Fault(String),
}

/// Runs one entry on the VM and sets the gas it used.
pub fn execute(
    manifest: &Manifest,
    artifact: &VerifiedArtifact,
    args: &[&[u8]],
    profile: &Profile,
    gas: &mut u64,
) -> Result<Vec<u8>, Halt> {
    let fault = |reason: String| Halt::Fault(format!("`{}`: {reason}", manifest.symbol));
    let byte = |&b: &u8| Value::Int(milkybar_lang::U256::from_u64(u64::from(b)));
    let values: Vec<_> = (args.iter())
        .map(|arg| Value::Array(arg.iter().map(byte).collect()))
        .collect();
    let args = (manifest.encode_args(&values)).map_err(|e| fault(e.to_string()))?;
    let outcome = artifact
        .execute(manifest.function_index, &args, profile)
        .map_err(|e| fault(e.to_string()))?;
    *gas = outcome.gas_used();
    match outcome {
        Outcome::Success { output, .. } => Ok(output),
        Outcome::Revert { output, origin, .. } => {
            let tag = manifest
                .rejection_tag_from_output(origin, &output)
                .ok_or_else(|| fault("reverted without a rejection tag".into()))?
                .clone();
            Err(Halt::Rejected { args, tag })
        }
        outcome => Err(Halt::Stopped { args, outcome }),
    }
}

/// Why an entry trapped or which limit it reached, as the end of a sentence about it.
pub fn stop_reason(outcome: &Outcome, profile: &Profile) -> String {
    let name = profile.name.as_str();
    let limit = |reached: &str, limit: u64, unit: &str| {
        format!("{reached}: the `{name}` profile allows at most {limit} {unit}")
    };
    match outcome {
        Outcome::OutOfGas { .. } => limit("ran out of gas", profile.gas_limit, "gas"),
        Outcome::Trap { kind, .. } => match kind {
            TrapKind::CallDepth => {
                limit("nested its calls too deeply", profile.call_depth, "frames")
            }
            TrapKind::MemoryLimit => limit("ran out of memory", profile.memory_bytes, "bytes"),
            TrapKind::StackOverflow => limit(
                "overflowed its stack",
                profile.stack_words_per_frame,
                "words per frame",
            ),
            TrapKind::User(reason) => {
                let cause = source_trap(*reason);
                let cause = cause.map_or_else(|| kind.to_string(), |c| c.name().to_string());
                format!("trapped: {cause}")
            }
            _ => format!("trapped: {kind}"),
        },
        other => format!("stopped: {other}"),
    }
}

/// The operation at which an entry trapped, or else the declaration of the entry.
pub fn stopped_at(code: Sites<'_>, symbol: &str, outcome: &Outcome) -> Option<Span> {
    let trapped = match outcome {
        Outcome::Trap { pc, .. } => code.span_at(*pc),
        _ => None,
    };
    trapped.or_else(|| code.function(symbol).map(|f| f.span))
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
