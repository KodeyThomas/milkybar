//! `milkybar lower exec <artifact>`: run a compiled `MBVM` artifact without its source.
//!
//! `lower compile` writes `<artifact>.manifest.json` beside the artifact: the entry signature
//! and shape (from which `milkybar_lower::entry_manifest` rebuilds the argument and result
//! layout), the `assert` tags with their lines, and a pc-to-line map. `exec` re-verifies the
//! artifact under the given profile and refuses a sidecar whose hash or arity disagrees. An
//! artifact with several entries has one sidecar per entry, `<artifact>.<entry>.manifest.json`,
//! selected with `--entry NAME`.

use std::fs;
use std::process;

use milkybar_lang::{Bits, SourceMap, Span, Type};
use milkybar_lower::{
    ArgLayout, EntryShape, LoweredFunction, Manifest, RejectTag, ResultLayout, SourcePos,
};
use milkybar_vm::{Profile, VerifiedArtifact};

use crate::json::Json;
use crate::lower::{Parsed, ReportSites, encode_cli_args, hex_of, report_outcome};

/// Version 2 adds each tag's scope (`vm-isa-2` tags are per-function ordinals), so a version 1
/// sidecar, whose tags carry none, is refused.
const FORMAT: &str = "milkybar-lower-manifest-2";

/// The sidecar of `artifact`, or of its entry `entry` when it holds several.
pub(crate) fn sidecar_path(artifact: &str, entry: Option<&str>) -> String {
    match entry {
        Some(entry) => format!("{artifact}.{entry}.manifest.json"),
        None => format!("{artifact}.manifest.json"),
    }
}

/// Render the sidecar manifest for entry `m` of a lowered artifact. Its lines are lines of the
/// root, `source_path`; a span in an imported module has line 0, unknown, since the format
/// names one file.
pub(crate) fn sidecar_json(
    artifact: &VerifiedArtifact,
    functions: &[LoweredFunction],
    source_map: &[SourcePos],
    m: &Manifest,
    sources: &SourceMap,
    source_path: &str,
) -> String {
    let line = |span: Span| {
        let site = crate::root::site(sources, span);
        site.module.map_or(site.line as u64, |_| 0)
    };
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
            line(tag.span).into(),
            tag.scope.map(|f| f as u64).into(),
        ])
    });
    let functions = functions.iter().map(|f| {
        let start = artifact.funcs()[f.vm_index].entry_pc;
        let end = artifact.region_end(f.vm_index);
        Json::Arr(vec![
            f.name.as_str().into(),
            u64::from(start).into(),
            u64::from(end).into(),
        ])
    });
    // Sorted as `Lowered::span_at` breaks ties, so the last entry at or before a pc wins.
    let mut lines: Vec<_> = source_map
        .iter()
        .map(|p| (p.pc, p.span.start, line(p.span)))
        .collect();
    lines.sort_unstable();
    let json = Json::obj([
        ("format", FORMAT.into()),
        (
            "artifact_sha256",
            hex_of(&artifact.artifact_hash())[2..].into(),
        ),
        ("source_path", source_path.into()),
        ("symbol", m.symbol.as_str().into()),
        ("entry", (m.function_index as u64).into()),
        ("source_function", (m.source_function as u64).into()),
        ("params", params.collect()),
        ("ret", m.result.wire_type().to_string().into()),
        ("result_words", result_words.into()),
        ("rejection_tags", tags.collect()),
        ("functions", functions.collect()),
        (
            "lines",
            lines
                .iter()
                .map(|&(pc, _, line)| Json::from_iter([u64::from(pc), line]))
                .collect(),
        ),
    ]);
    format!("{json}\n")
}

/// A sidecar manifest read back from disk.
pub(crate) struct Sidecar {
    manifest: Manifest,
    artifact_sha256: String,
    source_path: String,
    /// Each tag's word and scope, and its line.
    tag_lines: Vec<((u64, Option<usize>), usize)>,
    functions: Vec<(String, u64, u64)>,
    lines: Vec<(u64, usize)>,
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
        _ => Bits::from_name(raw).map(Type::U).or_else(|| {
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

/// Each element of the array field `key`, which must be a fixed-length tuple.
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

pub(crate) fn parse_sidecar(text: &str) -> Result<Sidecar, String> {
    let json = Json::parse(text)?;
    if json.get("format")?.str()? != FORMAT {
        return Err(format!("unsupported manifest format (expected {FORMAT})"));
    }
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
    for [name, ty, words] in tuples::<3>(&json, "params")? {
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
    for [tag, function, at, scope] in tuples::<4>(&json, "rejection_tags")? {
        let scope = scope
            .opt_num()?
            .map(|f| usize::try_from(f).map_err(|_| "tag scope out of range"))
            .transpose()?;
        tag_lines.push(((tag.num()?, scope), line(at)?));
        manifest.rejection_tags.push(RejectTag {
            tag: tag.num()?,
            function: function.str()?.to_string(),
            scope,
            span: Span::new(0, 0),
        });
    }
    let functions = tuples::<3>(&json, "functions")?
        .into_iter()
        .map(|[name, start, end]| Ok((name.str()?.to_string(), start.num()?, end.num()?)))
        .collect::<Result<_, String>>()?;
    let lines = tuples::<2>(&json, "lines")?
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
    let text = fs::read_to_string(&manifest_path).unwrap_or_else(|err| {
        fail(format!(
            "failed to read manifest {manifest_path}: {err} (re-run `lower compile` to write it; an artifact with several entries needs --entry NAME)"
        ))
    });
    let sidecar = parse_sidecar(&text)
        .unwrap_or_else(|err| fail(format!("malformed manifest {manifest_path}: {err}")));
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
    let artifact = milkybar_vm::verify(&bytes, profile, Some(entry)).unwrap_or_else(|reason| {
        eprintln!("error: the declared profile cannot verify the artifact: {reason}");
        process::exit(1);
    });
    if artifact.artifact_hash() != manifest.artifact_hash {
        fail(format!(
            "artifact sha256={} does not match manifest artifact_sha256={}",
            &hex_of(&artifact.artifact_hash())[2..],
            sidecar.artifact_sha256
        ));
    }
    if artifact.funcs()[entry].nargs != manifest.nargs {
        fail(format!(
            "manifest entry takes {} word(s), the artifact entry {}",
            manifest.nargs,
            artifact.funcs()[entry].nargs
        ));
    }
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
    use super::parse_type;

    #[test]
    fn entry_types_round_trip() {
        for raw in ["u8", "u256", "bool", "bytes", "()", "[u8; 32]", "[u8; 0]"] {
            assert_eq!(parse_type(raw).expect(raw).to_string(), raw);
        }
        assert!(parse_type("struct#0").is_err());
    }
}
