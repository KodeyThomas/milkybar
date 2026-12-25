use std::collections::HashMap;
use std::collections::hash_map::Entry as Written;
use std::fmt::Write;
use std::fs;
use std::ops::Range;
use std::path::Path;

use milkybar_core::codes;
use milkybar_core::runtime::OsRng;
use milkybar_host::json::Json;
use milkybar_lang::module::relative;
use milkybar_lang::{Diagnostic, SourceMap, Span, preview};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::debug::{self, Direction, Failure, Step, Transfer};
use milkybar_proto::plan::{Direct, Program};
use milkybar_proto::slots_len;
use milkybar_source::SourceId;
use milkybar_vm::Profile;
use milkybar_vm::opcode::Op;
use milkybar_vm::precompile::XopOp;
use rand_core::RngCore;

use crate::diag::render_lang;
use crate::root::{logical_root, module_text};
use crate::unified::plain_check;

const VERSION: &str = "milkybar-debug-1";
const MAX_BYTES: usize = 8 << 20;
const MAX_FILES: usize = 4_096;
const MAX_MESSAGES: usize = 65_536;
/// In the units of UTF-16, which a viewer counts.
const MAX_NAME: usize = 4_096;

/// Runs one session of the protocol in `path` with ordinary delivery and returns what its entries
/// did as JSON. Diagnostics go to stderr.
pub fn record(path: &Path) -> Result<Vec<u8>, String> {
    let shown = path.display();
    let failed = |why: &str| format!("cannot record {shown}: {why}");
    let text = fs::read_to_string(path).map_err(|e| format!("failed to read {shown}: {e}"))?;
    let root = logical_root(shown.to_string());
    let profile = Profile::default_profile();
    let loaded = preview::check_within(&root, profile.max_integer_bits(), |module| {
        module_text(&root, &text, module)
    });
    let (program, findings) = plain_check(&root, loaded);
    let sources = (program.as_ref()).map_or_else(|sources| sources, Program::sources);
    for (_, finding) in &findings {
        finding.print(sources);
    }
    let has_errors = findings.iter().any(|(_, finding)| finding.is_error());
    let program = (program.ok().filter(|_| !has_errors))
        .ok_or_else(|| failed("it does not pass `milkybar check`"))?;

    let protocol = (program.checked().protocol.as_ref())
        .ok_or_else(|| failed("the root module has no protocol"))?;
    let direct = (program.direct()).map_err(|errors| {
        let messages: Vec<_> = errors.iter().map(|error| error.message.as_str()).collect();
        failed(&messages.join("; "))
    })?;
    let direct = direct.ok_or_else(|| {
        let name = &protocol.name;
        failed(&format!(
            "the protocol `{name}` has handlers, and only one with steps can be recorded"
        ))
    })?;
    let artifacts = direct.lower(&profile).map_err(|errors| {
        for error in &errors {
            let at = error.source_span().unwrap_or(protocol.span);
            let error = Diagnostic::error(codes::NOT_LOWERED, error.kind.to_string(), at);
            eprint!("{}", render_lang(&error, program.sources()));
        }
        failed("it does not compile for the `default` profile")
    })?;
    let mut random = |bytes: &mut [u8]| OsRng.fill_bytes(bytes);
    let trace = trace(&direct, &artifacts, profile, &mut random).map_err(|why| failed(&why))?;
    Ok(trace.into_bytes())
}

/// Records a session whose draws take their bytes from `fill`.
fn trace(
    direct: &Direct,
    artifacts: &Artifacts,
    profile: Profile,
    fill: &mut dyn FnMut(&mut [u8]),
) -> Result<String, String> {
    let mut draws = |draw: usize| {
        let len = direct.draws[draw].len;
        let mut slots = vec![0; slots_len(len)];
        fill(&mut slots[..len]);
        Ok(slots)
    };
    let mut network = |_: usize, sent: &[u8]| Some(sent.to_vec());
    let entries = debug::record(direct, artifacts, profile, &mut draws, &mut network)?;
    if entries.is_empty() {
        return Err("the protocol has nothing to run".into());
    }
    let messages: usize = entries.iter().map(|entry| entry.messages.len()).sum();
    within(messages, MAX_MESSAGES, "messages")?;
    let json = to_json(direct, artifacts, &entries)?;
    within(json.len(), MAX_BYTES, "bytes")?;
    Ok(json)
}

fn within(count: usize, most: usize, what: &str) -> Result<(), String> {
    if count > most {
        return Err(format!(
            "the recording has {count} {what}, and at most {most} are allowed"
        ));
    }
    Ok(())
}

fn name(text: &str) -> Result<Json, String> {
    let len = text.encode_utf16().count();
    if (1..=MAX_NAME).contains(&len) && !text.contains(char::is_control) {
        return Ok(text.into());
    }
    Err(format!(
        "a name in a recording has 1 to {MAX_NAME} characters and no control character, unlike `{}`",
        text.escape_debug()
    ))
}

/// The files that spans refer to by their index, the root first.
struct Files<'a> {
    sources: &'a SourceMap,
    ids: Vec<SourceId>,
}

impl<'a> Files<'a> {
    fn new(sources: &'a SourceMap) -> Self {
        Self {
            sources,
            ids: vec![SourceId(0)],
        }
    }

    /// The JSON of a span. Code that the compiler makes has an empty one at the start.
    fn span(&mut self, span: Option<Span>) -> String {
        let placed = span.filter(|&span| span != Span::new(0, 0));
        let Some(at) = placed.and_then(|span| self.sources.to_file_span(span)) else {
            return Json::Null.to_string();
        };
        let known = self.ids.iter().position(|&id| id == at.file);
        let file = known.unwrap_or_else(|| {
            self.ids.push(at.file);
            self.ids.len() - 1
        });
        format!(r#"{{"file":{file},"start":{},"end":{}}}"#, at.start, at.end)
    }

    /// Their paths from the directory of the root, which do not tell where that is.
    fn paths(&self) -> Result<Json, String> {
        within(self.ids.len(), MAX_FILES, "files")?;
        let registry = self.sources.registry();
        let path = |id: SourceId| registry.path(id).unwrap_or_default();
        let root = path(SourceId(0));
        (self.ids.iter())
            .map(|&id| name(&relative(root, path(id))))
            .collect()
    }
}

fn to_json(
    direct: &Direct,
    artifacts: &Artifacts,
    entries: &[debug::Entry],
) -> Result<String, String> {
    let mut files = Files::new(direct.sources());
    let mut out = String::new();
    let mut written: HashMap<(Option<usize>, u32), Range<usize>> = HashMap::new();
    for entry in entries {
        if !out.is_empty() {
            out.push(',');
        }
        let (set, _) = (artifacts.get(&entry.symbol)).expect("an entry that ran is compiled");
        let role = match entry.role {
            Some(role) => name(&direct.roles[role].name)?,
            None => Json::Null,
        };
        let function = set.functions.iter().find(|f| f.name == entry.symbol);
        let (status, failure) = match entry.failure {
            None => ("ok", Json::Null.to_string()),
            Some((kind, at)) => {
                let kind = match kind {
                    Failure::Rejected => "rejected",
                    Failure::Trapped => "trapped",
                    Failure::Exhausted => "exhausted",
                };
                let span = files.span(Some(at));
                ("failed", format!(r#"{{"kind":"{kind}","span":{span}}}"#))
            }
        };
        let messages: Json = (entry.messages.iter())
            .map(|transfer| message(direct, transfer))
            .collect::<Result<_, _>>()?;
        let _ = write!(
            out,
            r#"{{"role":{role},"entry":{},"status":"{status}","failure":{failure},"span":{},"messages":{messages},"instruction_count":{},"instructions":["#,
            name(&entry.symbol)?,
            files.span(function.map(|f| f.span)),
            entry.executed,
        );
        for (at, step) in entry.steps.iter().enumerate() {
            if at > 0 {
                out.push(',');
            }
            match written.entry((entry.role, step.pc)) {
                Written::Occupied(same) => out.extend_from_within(same.get().clone()),
                Written::Vacant(first) => {
                    let start = out.len();
                    let (pc, op) = (step.pc, operation(set.artifact.code(), step));
                    let span = files.span(set.span_at(pc));
                    let _ = write!(out, r#"{{"pc":{pc},"op":"{op}","span":{span}}}"#);
                    first.insert(start..out.len());
                }
            }
        }
        out.push_str("]}");
    }
    Ok(format!(
        "{{\"version\":\"{VERSION}\",\"protocol\":{},\"files\":{},\"entries\":[{out}]}}\n",
        name(&direct.protocol)?,
        files.paths()?,
    ))
}

fn message(direct: &Direct, transfer: &Transfer) -> Result<Json, String> {
    let message = &direct.messages[transfer.message];
    let (direction, peer) = match transfer.direction {
        Direction::Receive => ("receive", &message.from),
        Direction::Send => ("send", &message.to),
    };
    Ok(Json::obj([
        ("direction", direction.into()),
        ("name", name(&message.var)?),
        ("peer", name(peer)?),
        ("bytes", (transfer.len as u64).into()),
    ]))
}

/// The name that the assembler has for an executed instruction.
fn operation(code: &[u8], step: &Step) -> String {
    match Op::decode(step.opcode).expect("an executed instruction") {
        Op::Xop => {
            let precompile = XopOp::decode(code[step.pc as usize + 1]);
            precompile.expect("an executed precompile").to_string()
        }
        op => op.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use milkybar_proto::plan::compile;

    use super::*;

    fn traced(root: &str, files: &[(&str, &str)], drawn: u8) -> String {
        let program = compile(root, |path| {
            let file = files.iter().find(|(name, _)| *name == path);
            file.map(|(_, text)| text.to_string())
        })
        .unwrap_or_else(|rejected| panic!("{:?}", rejected.diagnostics));
        let direct = program.direct().unwrap().unwrap();
        let profile = Profile::default_profile();
        let artifacts = direct.lower(&profile).unwrap();
        trace(&direct, &artifacts, profile, &mut |bytes| bytes.fill(drawn)).unwrap()
    }

    fn list<'a>(value: &'a Json, key: &str) -> &'a [Json] {
        value.get(key).unwrap().arr().unwrap()
    }

    fn at(span: &Json) -> (usize, Range<usize>) {
        let number = |key| span.get(key).unwrap().num().unwrap() as usize;
        (number("file"), number("start")..number("end"))
    }

    #[test]
    fn spans_are_local_to_files_whose_paths_do_not_tell_where_the_root_is() {
        let rules = "// Größe\npub fn small(n: u8) -> bool { return n < 9; }\n";
        let root = "import \"../shared/rules.mb\" as rules;
            protocol P { role A {} role B {}
                step s { A { let n = 3u8; } A -> B: n; B { let ok = rules::small(n); } }
                verify B { assert ok; } }";
        let files = [
            ("/home/someone/app/root.mb", root),
            ("/home/someone/shared/rules.mb", rules),
        ];
        let json = traced(files[0].0, &files, 0);
        assert!(!json.contains("someone"), "{json}");
        let trace = Json::parse(&json).unwrap();
        let names: Vec<_> = (list(&trace, "files").iter())
            .map(|name| name.str().unwrap())
            .collect();
        assert_eq!(names, ["root.mb", "../shared/rules.mb"]);

        let texts = [root, rules];
        let instructions = (list(&trace, "entries").iter()).flat_map(|e| list(e, "instructions"));
        let spans = (instructions.map(|i| i.get("span").unwrap())).filter(|&s| *s != Json::Null);
        let shown: Vec<_> = spans
            .map(at)
            .map(|(file, range)| &texts[file][range])
            .collect();
        let returned = |text: &&str| text.trim_end_matches(';') == "return n < 9";
        assert!(shown.iter().any(returned), "{shown:?}");
        assert!(shown.iter().any(|text| text.contains("3u8")), "{shown:?}");
    }

    #[test]
    fn a_trace_does_not_depend_on_a_secret() {
        let source = "struct Key { bytes: secret [u8; 2], id: u8 }
            protocol P { role A { secret x = random([u8; 2]); } role B {}
                step s { A { let v = Key { bytes: x, id: 3 }; } reveal A -> B: v;
                    B { let z = v.id; } }
                verify B { assert z == 3; } }";
        let files = [("p.mb", source)];
        let json = traced("p.mb", &files, 0x5a);
        let received = r#"{"bytes":3,"direction":"receive","name":"v","peer":"A"}"#;
        assert!(json.contains(received), "{json}");
        assert_eq!(json, traced("p.mb", &files, 0xc3));
    }

    #[test]
    fn a_name_has_the_bounds_that_a_viewer_accepts() {
        let longest = "\u{1f600}".repeat(MAX_NAME / 2);
        assert_eq!(name(&longest), Ok(longest.as_str().into()));
        for refused in ["", "a\nb", "\u{7f}", "\u{85}", &format!("{longest}a")] {
            assert!(name(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_trap_is_the_last_entry_and_a_cut_entry_has_its_whole_count() {
        let source = "protocol P { role A {} role B {}
            step s { A { let mut n = 0u64; for i in 0..20000 { n = n + i; } let zero = 0u8; }
                A -> B: zero; B { let q = 1u8 / zero; let on = true; } B -> A: on; }
            verify A { assert on; } }";
        let trace = Json::parse(&traced("p.mb", &[("p.mb", source)], 0)).unwrap();
        let [looped, trapped] = list(&trace, "entries") else {
            panic!("{trace}");
        };
        let count = |entry: &Json| entry.get("instruction_count").unwrap().num().unwrap() as usize;
        assert_eq!(looped.get("status").unwrap().str(), Ok("ok"));
        assert_eq!(*looped.get("failure").unwrap(), Json::Null);
        assert!(list(looped, "instructions").len() < count(looped));

        assert_eq!(trapped.get("status").unwrap().str(), Ok("failed"));
        let failure = trapped.get("failure").unwrap();
        assert_eq!(failure.get("kind").unwrap().str(), Ok("trapped"));
        let (file, range) = at(failure.get("span").unwrap());
        assert_eq!((file, &source[range]), (0, "1u8 / zero"));
        assert_eq!(list(trapped, "instructions").len(), count(trapped));
        let last = list(trapped, "instructions").last().unwrap();
        assert_eq!(last.get("op").unwrap().str(), Ok("TRAP"));
        let messages = list(trapped, "messages");
        assert_eq!(messages.len(), 1, "a trapped entry sends nothing");
        assert_eq!(messages[0].get("direction").unwrap().str(), Ok("receive"));
    }
}
