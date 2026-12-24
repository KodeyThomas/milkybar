use std::collections::HashSet;

use super::shape::{Checked, Shape, Value, Wrong};
use super::trace::VERSION;
use crate::json::{Json, Parser};

const SCHEMA: &str = include_str!("../../../../gui/trace.schema.json");
/// The page replays every path, so all of them together are limited.
const MAX_STEPS: u64 = 1 << 26;
const LEFT_OUT: &str = "must be left out in a file that says it has no secrets";

/// Whether a file is a trace and not a protocol, which cannot start with a brace.
pub fn is_trace(file: &[u8]) -> bool {
    file.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
}

/// Checks a trace that may come from anybody: its version, its shape and everything that it refers
/// to. No error quotes the file.
pub fn check(trace: &str) -> Result<(), String> {
    let schema = Json::parse_any(SCHEMA)?;
    let path = Shape::new(schema.get("$defs")?.get("path")?)?;
    let shape = Shape::new(&schema)?;
    let place = |wrong: Wrong| wrong.within("trace").to_string();
    let read = shape
        .read(trace)
        .map_err(|wrong| other_version(trace).unwrap_or_else(|| place(wrong)))?;
    Trace::new(&read).check(&path).map_err(place)
}

/// Why a file with another version, or without one, cannot be opened. A file that breaks off or
/// is not JSON may have one that is not found.
fn other_version(trace: &str) -> Option<String> {
    let Some(version) = version(trace).ok()? else {
        return Some("it is not a trace of `milkybar debug`: it has no version".into());
    };
    if version == VERSION {
        return None;
    }
    let number = version.strip_prefix("milkybar-debug-");
    let number = number.filter(|n| n.len() < 5 && n.bytes().all(|b| b.is_ascii_digit()));
    Some(match number {
        Some("1") => format!(
            "it is a milkybar-debug-1 file of an older milkybar, and this one reads {VERSION}; \
             record the protocol again with `milkybar debug FILE.mb --out TRACE.json`"
        ),
        Some(number) => {
            format!("it is a milkybar-debug-{number} file, and this milkybar reads {VERSION}")
        }
        None => format!("its version is not {VERSION}"),
    })
}

/// The version of a file whatever else is in it, found without keeping any of it.
fn version(trace: &str) -> Result<Option<String>, String> {
    let mut parser = Parser::any(trace);
    let mut depth = 0_usize;
    while let Some(byte) = parser.peek() {
        match byte {
            b'"' => {
                let is_key = parser.string()? == "version" && depth == 1;
                if is_key && parser.peek() == Some(b':') {
                    parser.pos += 1;
                    return parser.string().map(Some);
                }
                continue;
            }
            b'{' | b'[' => depth += 1,
            b'}' | b']' if depth > 0 => depth -= 1,
            b'}' | b']' => return parser.err("end of input"),
            _ => {}
        }
        parser.pos += 1;
    }
    if depth > 0 {
        return parser.err("`}`");
    }
    Ok(None)
}

fn need(holds: bool, at: &str, rule: impl Into<String>) -> Checked {
    if holds {
        Ok(())
    } else {
        Err(Wrong::new(at, rule))
    }
}

/// Checks each item of the list in a field.
fn each<'v, 's>(
    record: &'v Value<'s>,
    field: &str,
    mut check: impl FnMut(usize, &'v Value<'s>) -> Checked,
) -> Checked {
    for (nth, item) in record[field].list().iter().enumerate() {
        check(nth, item).map_err(|wrong| wrong.within(&format!(".{field}[{nth}]")))?;
    }
    Ok(())
}

/// Checks that a field, which may be null or a list, has only indices below `len`.
fn refers(record: &Value, field: &str, len: usize, what: &str) -> Checked {
    let rule = || format!("must refer to one of the {len} {what}");
    match &record[field] {
        Value::Null => Ok(()),
        Value::Counts(all) => match all.iter().position(|&n| n >= len as u64) {
            Some(nth) => Err(Wrong::new(format!(".{field}[{nth}]"), rule())),
            None => Ok(()),
        },
        one => need(one.count() < len as u64, &format!(".{field}"), rule()),
    }
}

struct Trace<'a> {
    all: &'a Value<'a>,
    secrets: bool,
    /// The text of each file and how many lines it has.
    files: Vec<Option<(&'a str, u64)>>,
}

/// What of a path the differences to another one refer to.
struct Kept {
    steps: u64,
    blocks: usize,
}

impl<'a> Trace<'a> {
    fn new(all: &'a Value<'a>) -> Self {
        let text = |file: &'a Value| {
            let text = file["text"].text()?;
            Some((text, 1 + text.matches('\n').count() as u64))
        };
        Self {
            all,
            secrets: all["secrets"].flag(),
            files: all["files"].list().iter().map(text).collect(),
        }
    }

    fn len(&self, field: &str) -> usize {
        self.all[field].list().len()
    }

    fn refers(&self, record: &Value, field: &str, table: &str) -> Checked {
        refers(record, field, self.len(table), table)
    }

    fn check(&self, path: &Shape) -> Checked {
        for field in ["files", "roles", "runs", "cases"] {
            need(
                self.len(field) > 0,
                &format!(".{field}"),
                "must not be empty",
            )?;
        }
        self.leaves_out()?;
        self.tables()?;
        each(self.all, "runs", |_, run| self.run(run))?;
        self.cases()?;
        self.paths(path)
    }

    fn span(&self, record: &Value, field: &str) -> Checked {
        let at = &record[field];
        if at.is_null() {
            return Ok(());
        }
        self.place(at)
            .map_err(|wrong| wrong.within(&format!(".{field}")))
    }

    fn place(&self, at: &Value) -> Checked {
        self.refers(at, "file", "files")?;
        let file = self.files[at["file"].count() as usize];
        let line = at["line"].count();
        need(
            line > 0 && file.is_none_or(|(_, lines)| line <= lines),
            ".line",
            "must be a line of the file, counted from 1",
        )?;
        let (start, end) = (at["start"].number(), at["end"].number());
        if !self.secrets {
            return need(start.is_none() && end.is_none(), "", LEFT_OUT);
        }
        let is_char = |at: u64| file.is_none_or(|(text, _)| text.is_char_boundary(at as usize));
        let fits = match (start, end) {
            (None, None) => true,
            (Some(start), Some(end)) => start <= end && is_char(start) && is_char(end),
            _ => false,
        };
        need(
            fits,
            "",
            "must have a start and an end in the file, in order and between characters, or neither",
        )
    }

    fn tables(&self) -> Checked {
        each(self.all, "phases", |_, phase| self.span(phase, "span"))?;
        each(self.all, "bindings", |_, binding| {
            self.refers(binding, "role", "roles")?;
            self.refers(binding, "phase", "phases")?;
            self.span(binding, "span")
        })?;
        each(self.all, "messages", |_, message| {
            self.refers(message, "phase", "phases")?;
            self.refers(message, "sender", "bindings")?;
            self.refers(message, "receiver", "bindings")?;
            self.span(message, "span")
        })?;
        each(self.all, "checks", |_, check| {
            self.refers(check, "role", "roles")?;
            self.refers(check, "phase", "phases")?;
            self.refers(check, "uses", "bindings")?;
            self.span(check, "span")
        })?;
        each(self.all, "goals", |_, goal| self.span(goal, "span"))?;
        let threat = &self.all["threat"];
        self.span(threat, "span")
            .and_then(|()| self.refers(threat, "corrupt", "roles"))
            .and_then(|()| {
                each(threat, "sessions", |_, session| {
                    self.refers(session, "role", "roles")
                })
            })
            .map_err(|wrong| wrong.within(".threat"))
    }

    /// Whoever reads that a file has no secrets may pass it on, so that has to be true.
    fn leaves_out(&self) -> Checked {
        if self.secrets {
            return Ok(());
        }
        each(self.all, "files", |_, file| {
            need(file["text"].is_null(), ".text", LEFT_OUT)
        })?;
        for field in ["codes", "paths"] {
            need(self.len(field) == 0, &format!(".{field}"), LEFT_OUT)?;
        }
        each(self.all, "goals", |_, goal| {
            need(goal["reason"].is_null(), ".reason", LEFT_OUT)?;
            let derivation = goal["derivation"].list();
            need(derivation.is_empty(), ".derivation", LEFT_OUT)?;
            let detail = goal["replay"].get("detail");
            need(
                detail.is_none_or(Value::is_null),
                ".replay.detail",
                LEFT_OUT,
            )
        })?;
        let messages = self.all["messages"].list();
        let bindings = self.all["bindings"].list();
        each(self.all, "runs", |nth, run| {
            let is_sent = |message: usize| nth == 0 && !messages[message]["alter"].is_null();
            let mut sent = HashSet::new();
            each(run, "sessions", |_, session| {
                each(session, "sides", |_, sides| {
                    need(sides.is_null(), "", LEFT_OUT)
                })?;
                each(session, "transfers", |at, transfer| {
                    let text = transfer["action"].get("text");
                    need(text.is_none_or(Value::is_null), ".action.text", LEFT_OUT)?;
                    for field in ["sent", "delivered"] {
                        let hex = transfer[field].get("hex").and_then(Value::text);
                        // The number of messages is not checked yet.
                        let is_open = at < messages.len() && is_sent(at);
                        need(hex.is_none() || is_open, &format!(".{field}"), LEFT_OUT)?;
                        sent.extend(hex);
                    }
                    Ok(())
                })
            })?;
            let entry = |_, entry: &Value| {
                for field in ["instructions", "gas", "computed", "detail"] {
                    need(entry[field].is_null(), &format!(".{field}"), LEFT_OUT)?;
                }
                each(entry, "binds", |_, bind| {
                    self.refers(bind, "binding", "bindings")?;
                    let hex = bind["value"].get("hex").and_then(Value::text);
                    let is_secret = bindings[bind["binding"].count() as usize]["secret"].flag();
                    let is_open = hex.is_none_or(|hex| !is_secret && sent.contains(hex));
                    need(is_open, ".value", LEFT_OUT)
                })
            };
            each(run, "setup", entry)?;
            each(run, "sessions", |_, session| {
                each(session, "entries", entry)
            })
        })
    }

    fn run(&self, run: &Value) -> Checked {
        let sessions = run["sessions"].list().len();
        need(sessions > 0, ".sessions", "must not be empty")?;
        each(run, "setup", |_, entry| self.entry(entry))?;
        each(run, "sessions", |_, session| {
            let every = [
                ("transfers", "messages"),
                ("outcomes", "roles"),
                ("checks", "checks"),
                ("sides", "checks"),
            ];
            for (field, table) in every {
                let len = self.len(table);
                let rule = format!("must have one item for each of the {len} {table}");
                let fits = session[field].list().len() == len;
                need(fits, &format!(".{field}"), rule)?;
            }
            each(session, "transfers", |nth, transfer| {
                let is_own = transfer["message"].count() == nth as u64;
                need(is_own, ".message", "must be the index of the item")?;
                let action = &transfer["action"];
                if action.get("session").is_none() {
                    return Ok(());
                }
                refers(action, "session", sessions, "sessions")
                    .map_err(|wrong| wrong.within(".action"))
            })?;
            each(session, "outcomes", |_, outcome| {
                self.refers(outcome, "message", "messages")?;
                self.span(outcome, "span")
            })?;
            each(session, "sides", |_, sides| self.sides(sides))?;
            if !session["verify"].is_null() {
                self.span(&session["verify"], "span")
                    .map_err(|wrong| wrong.within(".verify"))?;
            }
            each(session, "entries", |_, entry| self.entry(entry))
        })
    }

    fn sides(&self, sides: &Value) -> Checked {
        if sides.is_null() {
            return Ok(());
        }
        let len = sides["evaluations"].list().len() as u64;
        need(
            sides["total"].count() >= len,
            ".total",
            "must count all evaluations",
        )?;
        each(sides, "evaluations", |_, evaluation| {
            let len = evaluation["parts"].list().len();
            let mut is_used = vec![false; len];
            each(evaluation, "parts", |nth, part| {
                self.span(part, "span")?;
                each(part, "sides", |_, side| self.span(side, "span"))?;
                for &inner in part["of"].counts() {
                    let fits = inner > nth as u64 && inner < len as u64;
                    // A part of two others could make a small file a page without an end.
                    need(
                        fits && !std::mem::replace(&mut is_used[inner as usize], true),
                        ".of",
                        "must refer to later parts, each part being in one other",
                    )?;
                }
                Ok(())
            })
        })
    }

    fn entry(&self, entry: &Value) -> Checked {
        self.refers(entry, "role", "roles")?;
        self.refers(entry, "phase", "phases")?;
        self.refers(entry, "receives", "messages")?;
        self.refers(entry, "sends", "messages")?;
        each(entry, "binds", |_, bind| {
            self.refers(bind, "binding", "bindings")
        })?;
        let computed = &entry["computed"];
        if !computed.is_null() {
            let len = computed["operations"].list().len() as u64;
            need(
                computed["total"].count() >= len,
                ".computed.total",
                "must count all operations",
            )?;
            each(computed, "operations", |_, operation| {
                self.span(operation, "span")
            })
            .map_err(|wrong| wrong.within(".computed"))?;
        }
        let detail = &entry["detail"];
        if detail.is_null() {
            return Ok(());
        }
        self.refers(detail, "code", "codes")
            .and_then(|()| self.refers(detail, "path", "paths"))
            .map_err(|wrong| wrong.within(".detail"))
    }

    fn cases(&self) -> Checked {
        let runs = self.all["runs"].list();
        let bindings = self.all["bindings"].list();
        let messages = self.all["messages"].list().iter();
        let wire: HashSet<_> = messages
            .filter(|message| !message["alter"].is_null())
            .filter_map(|message| bindings[message["sender"].count() as usize]["name"].text())
            .collect();
        each(self.all, "cases", |nth, case| {
            for field in ["run", "honest"] {
                self.refers(case, field, "runs")?;
            }
            self.refers(case, "goals", "goals")?;
            let [run, honest] = ["run", "honest"].map(|field| case[field].count());
            let draws = |run: u64| runs[run as usize]["draws"].count();
            need(
                draws(run) == draws(honest),
                ".honest",
                "must be a run with the same draws",
            )?;
            let moves = &case["moves"];
            if nth == 0 {
                let is_untouched = !moves.is_null() && moves.list().is_empty();
                let is_first = run == 0 && honest == 0;
                let rule = "must be the first run, with nothing changed";
                need(is_untouched && is_first, "", rule)?;
            }
            if moves.is_null() {
                return Ok(());
            }
            let mut changed = HashSet::new();
            each(case, "moves", |_, change| {
                let name = change["name"].text();
                let is_new = name.is_some_and(|name| wire.contains(name) && changed.insert(name));
                need(is_new, ".name", "must name a message on the wire, and once")
            })
        })
    }

    fn details(&self, mut check: impl FnMut(&Value) -> Checked) -> Checked {
        let mut entry = |_, entry: &Value| {
            let detail = &entry["detail"];
            if detail.is_null() {
                return Ok(());
            }
            check(detail).map_err(|wrong| wrong.within(".detail"))
        };
        each(self.all, "runs", |_, run| {
            each(run, "setup", &mut entry)?;
            each(run, "sessions", |_, session| {
                each(session, "entries", &mut entry)
            })
        })
    }

    fn paths(&self, shape: &Shape) -> Checked {
        let mut codes = Vec::new();
        each(self.all, "codes", |_, code| {
            codes.push(self.code(code)?);
            Ok(())
        })?;
        let mut used = vec![None; self.len("paths")];
        self.details(|detail| {
            let code = detail["code"].count() as usize;
            let known = *used[detail["path"].count() as usize].get_or_insert(code);
            need(known == code, ".code", "must be the one code of the path")
        })?;
        let mut left = MAX_STEPS;
        let mut kept = Vec::new();
        each(self.all, "paths", |nth, text| {
            let path = shape.read(text.text().unwrap_or_default())?;
            // Nothing shows a path that no entry has.
            let code = used[nth].map(|code: usize| &codes[code]);
            kept.push(
                code.map(|code| self.path(&path, code, &mut left))
                    .transpose()?,
            );
            Ok(())
        })?;
        self.details(|detail| {
            let against = &detail["against"];
            let kept = kept[detail["path"].count() as usize].as_ref();
            let Some(kept) = kept.filter(|_| !against.is_null()) else {
                return Ok(());
            };
            let parts = against["parts"].number();
            let rule = format!("must be at most the {} kept instructions", kept.steps);
            need(
                parts.is_none_or(|parts| parts <= kept.steps),
                ".parts",
                rule,
            )
            .and_then(|()| {
                each(against, "differs", |_, block| {
                    refers(block, "block", kept.blocks, "blocks")?;
                    let is_percent = block["share"].counts().iter().all(|&share| share <= 100);
                    need(is_percent, ".share", "must have at most 100 percent each")
                })
            })
            .map_err(|wrong| wrong.within(".against"))
        })
    }

    fn code(&self, code: &Value) -> Checked<Code> {
        let len = code["pc"].counts().len();
        for field in ["op", "arg", "of", "at"] {
            let rule = format!("must have one item for each of the {len} in `pc`");
            let fits = code[field].counts().len() == len;
            need(fits, &format!(".{field}"), rule)?;
        }
        each(code, "places", |_, place| self.place(place))?;
        let places = code["places"].list().len();
        let words = code["words"].list();
        let routines = code["routines"].list();
        each(code, "routines", |_, routine| {
            refers(routine, "place", places, "places")?;
            let fits = routine["takes"].count() <= routine["pops"].count();
            need(fits, ".takes", "must be at most `pops`")
        })?;
        let operations = code["operations"].list();
        refers(code, "op", operations.len(), "operations")?;
        refers(code, "of", routines.len(), "routines")?;
        let at = code["at"].counts().iter();
        if let Some(nth) = at.clone().position(|&at| at > places as u64) {
            let rule = format!("must be 0, or one more than one of the {places} places");
            return Err(Wrong::new(format!(".at[{nth}]"), rule));
        }
        let has_zero = words.iter().any(|word| word.text() == Some("0"));
        let mut effects = Vec::with_capacity(len);
        let rows = code["op"]
            .counts()
            .iter()
            .zip(code["arg"].counts())
            .zip(code["of"].counts());
        for (nth, ((&op, &arg), &of)) in rows.enumerate() {
            let operation = &operations[op as usize];
            let is_empty = operation["name"].text() == Some("PUSH0");
            let (effect, fits) = match operation["kind"].text() {
                Some("push") => {
                    let fits = if is_empty {
                        has_zero
                    } else {
                        arg < words.len() as u64
                    };
                    (Effect::Push, fits)
                }
                Some("dup") => (Effect::Dup(arg), arg > 0),
                Some("swap") => (Effect::Swap(arg), arg > 0),
                Some("call") => match routines.get(arg as usize) {
                    Some(callee) => {
                        let [pops, takes] = ["pops", "takes"].map(|field| callee[field].count());
                        (Effect::Call { pops, takes }, true)
                    }
                    None => (Effect::Return(0), false),
                },
                Some("return") => (Effect::Return(routines[of as usize]["gives"].count()), true),
                _ => {
                    let [pops, gives] = ["pops", "gives"].map(|field| operation[field].count());
                    (Effect::Other { pops, gives }, true)
                }
            };
            need(
                fits,
                &format!(".arg[{nth}]"),
                "must be a word, a depth or a routine, as the operation needs it",
            )?;
            effects.push(effect);
        }
        Ok(Code {
            effects,
            words: words.len(),
            places,
        })
    }

    /// Checks that the page can replay a path: nothing takes more than there is.
    fn path(&self, path: &Value, code: &Code, left: &mut u64) -> Checked<Kept> {
        let (runs, rest) = path["runs"].counts().as_chunks::<2>();
        need(rest.is_empty(), ".runs", "must have pairs")?;
        let len = code.effects.len() as u64;
        let mut steps = 0;
        for (nth, run) in runs.iter().enumerate() {
            let fits = run[0] < len && (1..=len - run[0]).contains(&run[1]);
            let rule = format!("must begin a run within the {len} instructions of the code");
            need(fits, &format!(".runs[{}]", 2 * nth), rule)?;
            steps += run[1];
        }
        let rule = format!(
            "is too large to open: all paths together may have at most {MAX_STEPS} instructions"
        );
        *left = left
            .checked_sub(steps)
            .ok_or_else(|| Wrong::new("", rule))?;

        let mut kept = 0_u64;
        each(path, "blocks", |_, block| {
            refers(block, "place", code.places, "places")?;
            self.refers(block, "binding", "bindings")?;
            self.refers(block, "check", "checks")?;
            let own = block["kept"].count();
            need(
                own <= block["ran"].count(),
                ".kept",
                "must be at most `ran`",
            )?;
            kept = kept.saturating_add(own);
            Ok(())
        })?;
        let rule = format!("must keep the {steps} instructions of `runs`");
        need(kept == steps, ".blocks", rule)?;

        let words = code.words + path["words"].list().len();
        let results = path["results"].counts().len();
        refers(path, "results", words, "words")?;
        for (field, size) in [("extra", 2), ("writes", 1)] {
            let rule = format!("must have an instruction below {steps}");
            let fits = match &path[field] {
                Value::Counts(all) => {
                    all.len().is_multiple_of(size) && all.iter().step_by(size).all(|&at| at < steps)
                }
                all => all.list().iter().all(|item| item["at"].count() < steps),
            };
            need(fits, &format!(".{field}"), rule)?;
        }
        each(path, "writes", |_, write| {
            refers(write, "words", words, "words")
        })?;
        each(path, "names", |_, name| {
            refers(name, "word", words, "words")?;
            self.refers(name, "binding", "bindings")
        })?;

        let mut before = None;
        each(path, "marks", |_, mark| {
            let at = mark["at"].count();
            let follows = before.map_or(at == 0, |before| at > before);
            before = Some(at);
            let rule = format!("must start at 0 and go up, below {steps}");
            need(follows && at < steps, ".at", rule)?;
            let fits = mark["results"].count() <= results as u64;
            need(fits, ".results", format!("must be at most {results}"))?;
            let frames = mark["frames"].list();
            need(!frames.is_empty(), ".frames", "must not be empty")?;
            for (nth, frame) in frames.iter().enumerate() {
                let known = frame.counts().iter().all(|&word| word < words as u64);
                let rule = format!("must refer to the {words} words");
                need(known, &format!(".frames[{nth}]"), rule)?;
            }
            Ok(())
        })?;
        need(
            before.is_some() == (steps > 0),
            ".marks",
            "must have the stack before the first instruction, if there is one",
        )?;
        replay(path, code, steps, results as u64)?;
        Ok(Kept {
            steps,
            blocks: path["blocks"].list().len(),
        })
    }
}

/// What an instruction does to the height of the stack.
#[derive(Clone, Copy)]
enum Effect {
    Push,
    Dup(u64),
    Swap(u64),
    Call { pops: u64, takes: u64 },
    Return(u64),
    Other { pops: u64, gives: u64 },
}

struct Code {
    effects: Vec<Effect>,
    words: usize,
    places: usize,
}

/// Follows the height of the stack as `gui/src/code/replay.ts` follows its words. The page never
/// runs the last instruction, since it shows the stack before each.
fn replay(path: &Value, code: &Code, steps: u64, results: u64) -> Checked {
    let mut marks = path["marks"].list().iter().peekable();
    let mut frames: Vec<u64> = Vec::new();
    let mut taken = 0;
    let (runs, _) = path["runs"].counts().as_chunks::<2>();
    let ran = runs.iter().flat_map(|run| run[0]..run[0] + run[1]);
    for (step, row) in (0..steps.saturating_sub(1)).zip(ran) {
        if let Some(mark) = marks.next_if(|mark| mark["at"].count() == step) {
            let heights = mark["frames"].list().iter();
            frames = heights.map(|frame| frame.counts().len() as u64).collect();
            taken = mark["results"].count();
        }
        let followed = follow(&mut frames, &mut taken, results, code.effects[row as usize]);
        followed.ok_or_else(|| {
            let rule = format!("takes more than there is at its instruction {step}");
            Wrong::new("", rule)
        })?;
    }
    Ok(())
}

fn follow(frames: &mut Vec<u64>, taken: &mut u64, results: u64, effect: Effect) -> Option<()> {
    let top = frames.last_mut()?;
    match effect {
        Effect::Push => *top += 1,
        Effect::Dup(depth) => {
            top.checked_sub(depth)?;
            *top += 1;
        }
        Effect::Swap(depth) => {
            top.checked_sub(depth)?.checked_sub(1)?;
        }
        Effect::Call { pops, takes } => {
            *top = top.checked_sub(pops)?;
            frames.push(takes);
        }
        Effect::Return(gives) => {
            // The outermost call returns to nothing.
            if frames.len() > 1 {
                frames.pop()?.checked_sub(gives)?;
                *frames.last_mut()? += gives;
            }
        }
        Effect::Other { pops, gives } => {
            *top = top.checked_sub(pops)?;
            *taken = taken.checked_add(gives).filter(|taken| *taken <= results)?;
            *top += gives;
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_is_found_wherever_it_is() {
        for (text, found) in [
            (r#"{"a":[{"version":"x"}],"version":"y"}"#, Some("y")),
            (r#"{"b":"version","version" : "y""#, Some("y")),
            (r#"{"a":{"version":"x"}}"#, None),
            ("{}", None),
        ] {
            assert_eq!(version(text).unwrap().as_deref(), found, "{text}");
        }
        for text in ["{", "{}}", r#"{"version":2}"#, r#"{"a":"\q"}"#, r#"{"a"#] {
            assert!(version(text).is_err(), "{text}");
        }
        assert!(version(&"[".repeat(1_000_000)).is_err());
    }

    #[test]
    fn a_protocol_is_no_trace() {
        for (file, trace) in [
            ("{}", true),
            (" \n\t{", true),
            ("", false),
            ("// {\nprotocol P {}", false),
            ("[{}]", false),
        ] {
            assert_eq!(is_trace(file.as_bytes()), trace, "{file}");
        }
    }
}
