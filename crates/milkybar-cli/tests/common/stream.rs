use std::collections::BTreeSet;

use milkybar_host::json::Json;

const RECORD: &str =
    include_str!("../../../../docs/single-language/schemas/unified-jsonl-v2.schema.json");
const BUILD: &str = include_str!("../../../../docs/single-language/schemas/build-v1.schema.json");
const EVENTS: &str = include_str!("../../../../docs/single-language/schemas/events-v1.schema.json");
const PROJECT: &str =
    include_str!("../../../../docs/single-language/schemas/project-v1.schema.json");

pub fn assert_build_manifest(text: &str) -> Json {
    let schema = Json::parse(BUILD).unwrap();
    let value = Json::parse(text).unwrap();
    assert!(conforms(&schema, &value, &schema), "{text}");
    value
}

pub fn is_project_file(text: &str) -> bool {
    let schema = Json::parse(PROJECT).unwrap();
    Json::parse(text).is_ok_and(|value| conforms(&schema, &value, &schema))
}

pub fn is_event_file(text: &str) -> bool {
    let schema = Json::parse(EVENTS).unwrap();
    Json::parse(text).is_ok_and(|value| conforms(&schema, &value, &schema))
}

fn matches_pattern(pattern: &str, text: &str) -> bool {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    let hex = |s: &str| s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let positive = !text.is_empty() && !text.starts_with('0') && digits(text);
    match pattern {
        "^[1-9][0-9]*$" => positive,
        "^(0|[1-9][0-9]*)$" => text == "0" || positive,
        "^0x[0-9a-f]{64}$" => text
            .strip_prefix("0x")
            .is_some_and(|d| d.len() == 64 && hex(d)),
        "^[a-f0-9]{64}$" => text.len() == 64 && hex(text),
        "^[A-Za-z0-9_-]+$" => !text.is_empty() && text.bytes().all(|b| word(b) || b == b'-'),
        "^[A-Za-z_][A-Za-z0-9_]*$" => {
            !text.is_empty() && !digits(&text[..1]) && text.bytes().all(word)
        }
        r"^(?!\.{1,2}(/|$))[^/\\:]+(/(?!\.{1,2}(/|$))[^/\\:]+)*$" => {
            let ordinary = |part| !["", ".", ".."].contains(&part);
            !text.contains(['\\', ':']) && text.split('/').all(ordinary)
        }
        "^([0-9A-Fa-f]{2})*$" => {
            text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit())
        }
        other => panic!("unknown pattern {other}"),
    }
}

fn has_type(name: &str, value: &Json) -> bool {
    match value {
        Json::Null => name == "null",
        Json::Bool(_) => name == "boolean",
        Json::Num(_) => name == "integer",
        Json::Str(_) => name == "string",
        Json::Arr(_) => name == "array",
        Json::Obj(_) => name == "object",
        Json::Rendered(_) => false,
    }
}

fn conforms(schema: &Json, value: &Json, root: &Json) -> bool {
    let Json::Obj(rules) = schema else {
        panic!("a schema is an object")
    };
    let holds = |schema: &Json| conforms(schema, value, root);
    let limit = |rule: &Json| rule.num().unwrap();
    rules.iter().all(|(key, rule)| match key.as_str() {
        "$schema" | "$defs" | "title" | "then" | "else" => true,
        "$ref" => {
            let name = rule.str().unwrap().strip_prefix("#/$defs/").unwrap();
            holds(root.get("$defs").unwrap().get(name).unwrap())
        }
        "oneOf" => rule.arr().unwrap().iter().filter(|s| holds(s)).count() == 1,
        "not" => !holds(rule),
        "if" => {
            let branch = if holds(rule) { "then" } else { "else" };
            rules.get(branch).is_none_or(holds)
        }
        "const" => rule == value,
        "enum" => rule.arr().unwrap().contains(value),
        "type" => match rule {
            Json::Arr(names) => names.iter().any(|n| has_type(n.str().unwrap(), value)),
            name => has_type(name.str().unwrap(), value),
        },
        "required" => (rule.arr().unwrap().iter()).all(|k| value.get(k.str().unwrap()).is_ok()),
        "properties" => {
            let Json::Obj(properties) = rule else {
                panic!("properties is an object")
            };
            (properties.iter())
                .all(|(k, schema)| value.get(k).map_or(true, |v| conforms(schema, v, root)))
        }
        "additionalProperties" => match (rule, value) {
            (Json::Bool(false), Json::Obj(fields)) => {
                let known = schema.get("properties").unwrap();
                fields.keys().all(|k| known.get(k).is_ok())
            }
            _ => true,
        },
        "items" => (value.arr()).map_or(true, |items| {
            items.iter().all(|item| conforms(rule, item, root))
        }),
        "minItems" => value.arr().map_or(true, |v| v.len() as u64 >= limit(rule)),
        "uniqueItems" => value.arr().map_or(true, |items| {
            let distinct: BTreeSet<_> = items.iter().map(ToString::to_string).collect();
            distinct.len() == items.len()
        }),
        "minLength" => (value.str()).map_or(true, |s| s.chars().count() as u64 >= limit(rule)),
        "pattern" => (value.str()).map_or(true, |s| matches_pattern(rule.str().unwrap(), s)),
        "minimum" => value.num().map_or(true, |n| n >= limit(rule)),
        "maximum" => value.num().map_or(true, |n| n <= limit(rule)),
        "multipleOf" => value.num().map_or(true, |n| n % limit(rule) == 0),
        other => panic!("unknown schema keyword {other}"),
    })
}

#[derive(Debug)]
pub struct Diagnostic {
    pub stage: String,
    pub code: String,
    pub message: String,
    pub site: Option<Site>,
    pub related: Vec<Site>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub path: String,
    pub start: usize,
    pub end: usize,
    pub line: u64,
    pub column: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Property {
    pub name: String,
    pub outcome: String,
    pub attempted: u64,
    pub excluded: u64,
    pub completed: u64,
    pub contracts: bool,
    pub failure_attempt: Option<u64>,
    pub reason: Option<String>,
    pub smaller_input: Option<String>,
    pub sampling: Option<Sampling>,
    pub domain: Option<Vec<String>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Sampling {
    pub seed: String,
    pub requested: u64,
}

#[derive(Debug)]
pub struct Stream {
    pub command: String,
    pub root: String,
    pub stages: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
    pub properties: Vec<Property>,
    pub ok: bool,
    pub unchecked_goals: Vec<String>,
    pub help: Option<String>,
}

impl Stream {
    pub fn status(&self, stage: &str) -> &str {
        let found = self.stages.iter().find(|(name, _)| name == stage);
        found.map_or("absent", |(_, status)| status)
    }

    pub fn sites(&self) -> Vec<(&str, &str, u64, u64)> {
        (self.diagnostics.iter())
            .map(|d| {
                let site = d.site.as_ref().expect("a site");
                (d.stage.as_str(), d.code.as_str(), site.line, site.column)
            })
            .collect()
    }
}

fn site(json: &Json) -> Site {
    let num = |key| json.get(key).unwrap().num().unwrap();
    Site {
        path: json.get("path").unwrap().str().unwrap().to_string(),
        start: num("start") as usize,
        end: num("end") as usize,
        line: num("line"),
        column: num("column"),
    }
}

fn bounds(input: &Json) -> String {
    let text = |key| input.get(key).unwrap().str().unwrap();
    let (name, ty) = (text("name"), text("type"));
    format!("{name}: {ty} from {} to {}", text("first"), text("last"))
}

fn property(record: &Json) -> Result<Property, String> {
    let text = |key| record.get(key).and_then(Json::str).map(str::to_string);
    let number = |text: String| text.parse::<u64>().map_err(|e| e.to_string());
    let count = |key| number(text(key)?);
    let sampling = match record.get("sampling") {
        Err(_) => None,
        Ok(replay) => Some(Sampling {
            seed: replay.get("seed")?.str()?.to_string(),
            requested: number(replay.get("requested")?.str()?.to_string())?,
        }),
    };
    let (attempted, excluded, completed) =
        (count("attempted")?, count("excluded")?, count("completed")?);
    let property = Property {
        name: text("name")?,
        outcome: text("outcome")?,
        attempted,
        excluded,
        completed,
        contracts: *record.get("contracts")? == Json::Bool(true),
        failure_attempt: count("failure_attempt").ok(),
        reason: text("reason").ok(),
        smaller_input: text("smaller_input").ok(),
        sampling,
        domain: (record.get("domain").ok())
            .map(|inputs| inputs.arr().unwrap().iter().map(bounds).collect()),
    };
    if let Some(Sampling { requested, .. }) = property.sampling {
        let finished = attempted == requested && completed > 0;
        if attempted > requested || (property.outcome == "sampled" && !finished) {
            return Err(format!("inconsistent samples: {property:?}"));
        }
    }
    if property.smaller_input.is_some()
        && (property.outcome != "failed" || property.sampling.is_none())
    {
        return Err(format!("a smaller input than no sample: {property:?}"));
    }
    let settled = excluded + completed;
    let consistent = match property.outcome.as_str() {
        "exhaustive" => settled == attempted && completed > 0,
        "empty_domain" => settled == attempted && completed == 0 && excluded > 0,
        "failed" => settled < attempted && property.failure_attempt == Some(attempted),
        "unchecked" => attempted == 0,
        _ => settled <= attempted,
    };
    if !consistent {
        return Err(format!("inconsistent counts: {property:?}"));
    }
    Ok(property)
}

pub fn read(text: &str) -> Result<Stream, String> {
    let schema = Json::parse(RECORD).unwrap();
    let mut records = Vec::new();
    for line in text.lines() {
        let record = Json::parse(line)?;
        if !conforms(&schema, &record, &schema) {
            return Err(format!("not a v2 record: {line}"));
        }
        records.push(record);
    }
    let string = |json: &Json, key: &str| json.get(key).unwrap().str().unwrap().to_string();
    let Some((begin, rest)) = records.split_first() else {
        return Err("empty stream".into());
    };
    let Some((summary, results)) = rest.split_last() else {
        return Err("truncated stream".into());
    };
    if string(begin, "kind") != "begin" || string(summary, "kind") != "summary" {
        return Err("a stream runs from `begin` to `summary`".into());
    }
    let mut pending: Vec<String> = (begin.get("stages")?.arr()?.iter())
        .map(|s| s.str().unwrap().to_string())
        .collect();
    let goals = summary.get("unchecked_goals").and_then(Json::arr);
    let goals = goals.unwrap_or_default().iter().map(Json::str);
    let mut stream = Stream {
        command: string(begin, "command"),
        root: string(begin, "root"),
        stages: Vec::new(),
        diagnostics: Vec::new(),
        properties: Vec::new(),
        ok: *summary.get("ok")? == Json::Bool(true),
        unchecked_goals: goals
            .map(|goal| goal.map(str::to_string))
            .collect::<Result<_, _>>()?,
        help: (summary.get("help").ok()).map(|help| help.str().unwrap().to_string()),
    };
    if stream.help.is_some() == stream.unchecked_goals.is_empty() {
        return Err("unchecked goals and the help on them come together".into());
    }
    let (mut errors, mut warnings) = (0, 0);
    for record in results {
        match string(record, "kind").as_str() {
            "diagnostic" => {
                let stage = string(record, "stage");
                if !pending.contains(&stage) {
                    return Err(format!("a diagnostic follows the result of `{stage}`"));
                }
                match string(record, "severity").as_str() {
                    "error" => errors += 1,
                    "warning" => warnings += 1,
                    _ => {}
                }
                stream.diagnostics.push(Diagnostic {
                    stage,
                    code: string(record, "code"),
                    message: string(record, "message"),
                    site: Some(record.get("site")?)
                        .filter(|s| **s != Json::Null)
                        .map(site),
                    related: record.get("related")?.arr()?.iter().map(site).collect(),
                });
            }
            "property" => {
                if !pending.iter().any(|stage| stage == "property") {
                    return Err("a property outside a pending `property` stage".into());
                }
                stream.properties.push(property(record)?);
            }
            "stage" => {
                let stage = string(record, "stage");
                let succeeded =
                    |p: &Property| matches!(p.outcome.as_str(), "exhaustive" | "sampled");
                if stage == "property"
                    && string(record, "status") == "passed"
                    && !stream.properties.iter().all(succeeded)
                {
                    return Err("`property` passed without every property succeeding".into());
                }
                if pending.first() != Some(&stage) {
                    return Err(format!("`{stage}` is out of order"));
                }
                pending.remove(0);
                stream.stages.push((stage, string(record, "status")));
            }
            other => return Err(format!("unexpected `{other}` record")),
        }
    }
    if !pending.is_empty() {
        return Err(format!("no result for {pending:?}"));
    }
    if summary.get("errors")?.num()? != errors || summary.get("warnings")?.num()? != warnings {
        return Err("the summary miscounts the diagnostics".into());
    }
    let passed = stream.stages.iter().all(|(_, status)| status == "passed");
    if stream.ok != (passed && errors == 0) {
        return Err("`ok` contradicts the stages".into());
    }
    Ok(stream)
}
