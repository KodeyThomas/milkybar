use std::borrow::Cow;
use std::fmt::{Display, Write};

use milkybar_host::build;
use milkybar_host::json::Json;
use milkybar_lang::property::UNIFORM_V1;
use milkybar_lang::{Diagnostic, Severity, SourceMap, Span};
use milkybar_source::{FileSpan, SourceId, Stage, diagnostic_json_v2};

use super::property::Sampling;
use crate::diag::ascii;
use crate::lower::hex_of;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Failed,
    Unsupported,
    Limited,
    Incomplete,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Unsupported => "unsupported",
            Self::Limited => "limited",
            Self::Incomplete => "incomplete",
        }
    }
}

impl From<build::Status> for Status {
    fn from(status: build::Status) -> Self {
        match status {
            build::Status::Failed => Self::Failed,
            build::Status::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub status: Status,
    pub diagnostic: Box<Diagnostic>,
    /// The calls that led to it, innermost first.
    pub calls: Vec<Span>,
    placed: bool,
}

impl Finding {
    pub fn at(status: Status, diagnostic: Diagnostic) -> Self {
        Self {
            status,
            diagnostic: Box::new(diagnostic),
            calls: Vec::new(),
            placed: true,
        }
    }

    pub fn unplaced(status: Status, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            diagnostic: Box::new(Diagnostic::error(code, message, Span::new(0, 0))),
            calls: Vec::new(),
            placed: false,
        }
    }

    pub fn placed_if(
        status: Status,
        code: &'static str,
        message: impl Into<String>,
        span: Option<Span>,
    ) -> Self {
        match span {
            Some(span) => Self::at(status, Diagnostic::error(code, message, span)),
            None => Self::unplaced(status, code, message),
        }
    }

    pub fn is_error(&self) -> bool {
        self.diagnostic.severity == Severity::Error
    }

    /// Whether this is the failure `first` again, at the same place and through the same calls.
    pub fn repeats(&self, first: &Self) -> bool {
        self.placed && self == first
    }

    /// Its own place, the places that it relates and the calls that led to it.
    pub fn sites(&self) -> impl Iterator<Item = Span> {
        let related = self.diagnostic.notes.iter().filter_map(|(_, at)| *at);
        (std::iter::once(self.diagnostic.span).chain(related)).chain(self.calls.iter().copied())
    }

    /// The diagnostic with each call that it does not relate yet.
    fn traced(&self) -> Cow<'_, Diagnostic> {
        let mut traced = Cow::Borrowed(&*self.diagnostic);
        for &call in &self.calls {
            let is_related = traced.notes.iter().any(|(_, at)| *at == Some(call));
            if call != traced.span && !is_related {
                let notes = &mut traced.to_mut().notes;
                notes.push(("called here".to_string(), Some(call)));
            }
        }
        traced
    }

    /// The record that `--json` prints. Without a place, its file is not in `sources`.
    pub fn shared(&self, stage: Stage, sources: &SourceMap) -> milkybar_source::Diagnostic {
        (self.placed)
            .then(|| self.traced().into_shared(sources, stage))
            .flatten()
            .unwrap_or_else(|| {
                let nowhere = FileSpan::new(SourceId(u32::MAX), 0, 0);
                milkybar_source::Diagnostic::error(
                    self.diagnostic.code,
                    stage,
                    self.diagnostic.message.as_str(),
                    nowhere,
                )
            })
    }

    fn json(&self, stage: Stage, sources: &SourceMap) -> String {
        diagnostic_json_v2(sources.registry(), &self.shared(stage, sources))
    }

    pub fn print(&self, sources: &SourceMap) {
        if self.placed {
            eprint!("{}", crate::diag::render_lang(&self.traced(), sources));
        } else {
            let Diagnostic { code, message, .. } = &*self.diagnostic;
            eprintln!("error[{code}]: {message}");
        }
    }
}

pub struct Bounds<'a> {
    pub name: &'a str,
    pub ty: String,
    pub first: String,
    pub last: String,
}

pub struct PropertyResult<'a> {
    pub name: &'a str,
    pub outcome: &'static str,
    pub domain: Option<Vec<Bounds<'a>>>,
    pub sampling: Option<&'a Sampling>,
    pub attempted: u64,
    pub excluded: u64,
    pub completed: u64,
    pub contracts: bool,
    pub reason: Option<&'a str>,
    /// A smaller input than the sample that failed, which fails at the same site.
    pub smaller_input: Option<&'a str>,
}

pub struct Report {
    json: bool,
    lists_passes: bool,
    stages: std::vec::IntoIter<Stage>,
    stopped: Option<(Stage, Status)>,
    errors: u64,
    warnings: u64,
    /// The goals that the command leaves unchecked, and where to look at them.
    unchecked: Option<(Vec<String>, String)>,
}

impl Report {
    pub fn begin(command: &str, root: &str, stages: Vec<Stage>, json: bool) -> Self {
        if json {
            let names = stages.iter().map(|stage| stage.as_str());
            println!(
                "{}",
                Json::obj([
                    ("v", 2.into()),
                    ("kind", "begin".into()),
                    ("command", command.into()),
                    ("root", root.into()),
                    ("stages", names.collect()),
                ])
            );
        }
        Self {
            json,
            lists_passes: command == "check",
            stages: stages.into_iter(),
            stopped: None,
            errors: 0,
            warnings: 0,
            unchecked: None,
        }
    }

    pub fn settle(&mut self, stage: Stage, findings: &[Finding], sources: &SourceMap) -> bool {
        for finding in findings {
            if finding.is_error() {
                self.errors += 1;
            } else {
                self.warnings += 1;
            }
            if self.json {
                println!("{}", finding.json(stage, sources));
            } else {
                finding.print(sources);
            }
        }
        let mut errors = findings.iter().filter(|f| f.is_error());
        let Some(first) = errors.next() else {
            let independent = |stopped| (stopped, stage) == (Stage::Test, Stage::Property);
            let blocker = self.stopped.map(|(stopped, _)| stopped);
            let blocked = blocker.filter(|s| !independent(*s)).map(skipped_after);
            let passed = blocked.is_none();
            self.close(stage, if passed { "passed" } else { "skipped" }, blocked);
            return passed;
        };
        let status = if errors.all(|f| f.status == first.status) {
            first.status
        } else {
            Status::Failed
        };
        self.stopped.get_or_insert((stage, status));
        let reason = first.diagnostic.message.clone();
        self.close(stage, status.as_str(), Some(reason));
        false
    }

    pub fn skip(&mut self, stage: Stage, reason: &str) {
        self.stopped.get_or_insert((stage, Status::Failed));
        self.close(stage, "skipped", Some(reason.to_string()));
    }

    fn close(&mut self, stage: Stage, status: &str, reason: Option<String>) {
        assert_eq!(self.stages.next(), Some(stage), "stages close in order");
        if self.json {
            let reason = reason.map_or(Json::Null, Json::Str);
            println!(
                "{}",
                Json::obj([
                    ("v", 2.into()),
                    ("kind", "stage".into()),
                    ("stage", stage.as_str().into()),
                    ("status", status.into()),
                    ("reason", reason),
                ])
            );
        } else if self.lists_passes {
            match reason {
                Some(reason) if crate::tty::stdout_is_tty() && !crate::tty::unicode() => {
                    println!("{}: {status} ({})", stage.as_str(), ascii(&reason));
                }
                Some(reason) => println!("{}: {status} ({reason})", stage.as_str()),
                None => println!("{}: {status}", stage.as_str()),
            }
        } else if status != "passed" && status != "skipped" {
            eprintln!("{} {status}", stage.as_str());
        }
    }

    pub fn progress(&self, text: impl Display) {
        if self.json {
            eprintln!("{text}");
        } else {
            println!("{text}");
        }
    }

    /// Names the goals that the command leaves unchecked, here and in the summary record.
    pub fn leave_goals(&mut self, goals: Vec<String>, help: String) {
        if goals.is_empty() {
            return;
        }
        for goal in &goals {
            self.progress(format!("unchecked: goal {goal}"));
        }
        self.progress(format!("note: {help}"));
        self.unchecked = Some((goals, help));
    }

    pub fn transcript(&self, text: &str, full_values: bool) {
        if !self.json && crate::tty::stdout_is_tty() {
            print!("{}", crate::run_view::render(text, full_values));
        } else {
            self.progress(text.trim_end());
        }
    }

    /// Draws the gas of each test on a terminal, where the lines above only name it.
    pub fn test_gas(&self, gas: &[(&str, u64)]) {
        if self.json || gas.is_empty() || !crate::tty::stdout_is_tty() {
            return;
        }
        println!("compiled gas:");
        for bar in crate::tty::gas_bars(gas, None) {
            println!("  {bar}");
        }
    }

    pub fn test(&self, name: &str, passed: bool, note: &str) {
        match (self.json, passed) {
            (false, true) => crate::tty::pass(name, note),
            (false, false) => crate::tty::fail(name, note),
            (true, true) => eprintln!("ok: {name} ({note})"),
            (true, false) => eprintln!("FAIL {name} ({note})"),
        }
    }

    pub fn property(&self, result: &PropertyResult) {
        let &PropertyResult {
            name,
            outcome,
            ref domain,
            sampling,
            attempted,
            excluded,
            completed,
            contracts,
            reason,
            smaller_input,
        } = result;
        if self.json {
            let failure =
                (outcome == "failed").then(|| ("failure_attempt", attempted.to_string().into()));
            let mode = sampling.map_or("enumerate", |_| "sample");
            let sampling = sampling.map(|sampling| {
                let replay = Json::obj([
                    ("id", UNIFORM_V1.into()),
                    ("seed", hex_of(&sampling.seed).into()),
                    ("requested", sampling.requested.to_string().into()),
                ]);
                ("sampling", replay)
            });
            let domain = domain.as_ref().map(|inputs| {
                let inputs = inputs.iter().map(|input| {
                    Json::obj([
                        ("name", input.name.into()),
                        ("type", input.ty.as_str().into()),
                        ("first", input.first.as_str().into()),
                        ("last", input.last.as_str().into()),
                    ])
                });
                ("domain", inputs.collect())
            });
            let fields = [
                ("v", 2.into()),
                ("kind", "property".into()),
                ("name", name.into()),
                ("mode", mode.into()),
                ("outcome", outcome.into()),
                ("attempted", attempted.to_string().into()),
                ("excluded", excluded.to_string().into()),
                ("completed", completed.to_string().into()),
                ("contracts", Json::Bool(contracts)),
                ("reason", reason.map_or(Json::Null, Json::from)),
            ];
            let smaller_input = smaller_input.map(|input| ("smaller_input", input.into()));
            let fields = fields.into_iter().chain(failure).chain(smaller_input);
            println!("{}", Json::obj(fields.chain(domain).chain(sampling)));
        }
        let note = reason.unwrap_or_default();
        match outcome {
            "exhaustive" => {
                let admissible = if excluded > 0 { "admissible " } else { "" };
                let mut note = format!("all {completed} {admissible}case(s)");
                let inputs = domain.iter().flatten();
                let inputs: Vec<_> = inputs.map(|i| format!("{}: {}", i.name, i.ty)).collect();
                if !inputs.is_empty() {
                    let _ = write!(note, " of `{}`", inputs.join(", "));
                }
                if excluded > 0 {
                    let _ = write!(note, ", {excluded} excluded");
                }
                self.test(name, true, &note);
            }
            "sampled" if excluded == 0 => {
                self.test(name, true, &format!("{completed} sample(s) passed"));
            }
            "sampled" => {
                let note = format!("{completed} sample(s) passed, {excluded} excluded");
                self.test(name, true, &note);
            }
            "failed" => self.test(name, false, note),
            _ => self.progress(format!("{outcome}: property {name} ({note})")),
        }
    }

    pub fn finish(mut self) -> i32 {
        if let Some((stopped, _)) = self.stopped {
            while let Some(&stage) = self.stages.as_slice().first() {
                self.close(stage, "skipped", Some(skipped_after(stopped)));
            }
        }
        assert_eq!(self.stages.next(), None, "every stage has a result");
        if self.json {
            let fields = [
                ("v", 2.into()),
                ("kind", "summary".into()),
                ("ok", Json::Bool(self.stopped.is_none())),
                ("errors", self.errors.into()),
                ("warnings", self.warnings.into()),
            ];
            let unchecked = (self.unchecked.take().into_iter()).flat_map(|(goals, help)| {
                let goals: Json = goals.into_iter().collect();
                [("unchecked_goals", goals), ("help", help.into())]
            });
            println!("{}", Json::obj(fields.into_iter().chain(unchecked)));
        }
        match self.stopped {
            None => 0,
            Some((Stage::Execute, Status::Limited)) => 3,
            Some(_) => 1,
        }
    }
}

fn skipped_after(stage: Stage) -> String {
    format!("`{}` did not pass", stage.as_str())
}
