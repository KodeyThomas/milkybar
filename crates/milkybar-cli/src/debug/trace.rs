use std::cell::RefCell;
use std::collections::BTreeMap;

use milkybar_core::attack::{Basis, Compromised, Forgery, GoalResult, Verdict};
use milkybar_core::span;

use milkybar_core::runtime::Fault;
use milkybar_lang::module::relative;
use milkybar_lang::preview::{self, Protocol, SetupItem, Threat};
use milkybar_lang::{SourceMap, Span};
use milkybar_proto::debug::Failure;
use milkybar_proto::encoding::Change;
use milkybar_proto::plan::Action as Done;
use milkybar_proto::{Channel, EntryKind};
use milkybar_source::SourceId;

use super::cases::{Action, Case, End, Entry, Run, SessionRun, Shown, Subject, Verify, changed};
use crate::confirm_vm::Replay;
use crate::engine;
use crate::json::Json;

const VERSION: &str = "milkybar-debug-2";
/// In the units of UTF-16, which a viewer counts.
const MAX_NAME: usize = 4_096;

/// The verdict on a goal, with the replay of its attack.
pub type Goal<'a> = (&'a GoalResult, Option<&'a Replay>);

pub struct Trace<'a> {
    pub subject: &'a Subject<'a>,
    pub protocol: &'a Protocol,
    pub sources: &'a SourceMap,
    pub runs: &'a [Run],
    pub cases: &'a [Case],
    pub goals: Vec<Goal<'a>>,
    /// The sessions of each role that `scan` ran.
    pub sessions: usize,
    /// Whether it holds every value. Otherwise it holds only what the untouched run sent.
    pub secrets: bool,
    /// The path of the root as the user gave it, if the trace may tell it.
    pub typed: Option<&'a str>,
    /// The files that spans refer to by their index, the root first.
    files: RefCell<Vec<SourceId>>,
}

/// Why a value is left out if it is no value that the untouched run sent.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    honest: bool,
    secret: bool,
    /// Whether this is what a message carried on the wire.
    sent: bool,
}

fn num(n: usize) -> Json {
    Json::Num(n as u64)
}

fn nums(all: &[usize]) -> Json {
    all.iter().map(|&n| num(n)).collect()
}

fn or_null(value: Option<Json>) -> Json {
    value.unwrap_or(Json::Null)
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

fn failure(failure: Failure) -> &'static str {
    match failure {
        Failure::Rejected => "rejected",
        Failure::Trapped => "trapped",
        Failure::Exhausted => "exhausted",
    }
}

impl<'a> Trace<'a> {
    pub fn new(
        subject: &'a Subject<'a>,
        (protocol, sources): (&'a Protocol, &'a SourceMap),
        (runs, cases): (&'a [Run], &'a [Case]),
        (goals, sessions): (Vec<Goal<'a>>, usize),
        secrets: bool,
        typed: Option<&'a str>,
    ) -> Self {
        Self {
            subject,
            protocol,
            sources,
            runs,
            cases,
            goals,
            sessions,
            secrets,
            typed,
            files: RefCell::new(vec![SourceId(0)]),
        }
    }

    pub fn json(&self) -> Result<String, String> {
        let s = &self.subject.plan.sequence;
        let roles = s.roles.iter().map(|role| name(role));
        let bindings = (0..s.bindings.len()).map(|id| self.binding(id));
        let messages = (0..s.messages.len()).map(|id| self.message(id));
        let runs = self.runs.iter().enumerate();
        let runs = runs.map(|(id, run)| self.run(run, id == 0));
        let mut fields = vec![
            ("version", VERSION.into()),
            ("codes", Json::Arr(Vec::new())),
            ("paths", Json::Arr(Vec::new())),
            ("missing", "nothing".into()),
            ("secrets", Json::Bool(self.secrets)),
            ("protocol", name(&self.subject.direct.protocol)?),
            ("roles", roles.collect::<Result<_, _>>()?),
            ("phases", self.phases()?),
            ("bindings", bindings.collect::<Result<_, _>>()?),
            ("messages", messages.collect::<Result<_, _>>()?),
            ("checks", self.checks()),
            ("threat", self.threat()?),
            (
                "goals",
                self.goals.iter().map(|goal| self.goal(goal)).collect(),
            ),
            ("runs", runs.collect::<Result<_, _>>()?),
            (
                "cases",
                (self.cases.iter())
                    .map(|case| self.case(case))
                    .collect::<Result<_, _>>()?,
            ),
        ];
        fields.push(("files", self.files()?));
        Ok(format!("{}\n", Json::obj(fields)))
    }

    /// The files that a span named, so it comes after all spans. Paths start at the directory of
    /// the root and do not tell where that is, except that of the root itself if it is `typed`.
    fn files(&self) -> Result<Json, String> {
        let registry = self.sources.registry();
        let path = |id: SourceId| registry.path(id).unwrap_or_default();
        let root = path(SourceId(0));
        (self.files.borrow().iter())
            .map(|&id| {
                let text = registry.get(id).filter(|_| self.secrets);
                let typed = self.typed.filter(|_| id == SourceId(0));
                let shown = typed.and_then(|typed| name(typed).ok());
                Ok(Json::obj([
                    (
                        "path",
                        shown.map_or_else(|| name(&relative(root, path(id))), Ok)?,
                    ),
                    ("text", or_null(text.map(Into::into))),
                ]))
            })
            .collect()
    }

    /// Code that the compiler makes has an empty span at the start, which is no place.
    fn span(&self, span: Span) -> Json {
        let placed = Some(span).filter(|&span| span != Span::new(0, 0));
        let Some(at) = placed.and_then(|span| self.sources.to_file_span(span)) else {
            return Json::Null;
        };
        let mut files = self.files.borrow_mut();
        let known = files.iter().position(|&id| id == at.file);
        let file = known.unwrap_or_else(|| {
            files.push(at.file);
            files.len() - 1
        });
        // The distance between two offsets is the length of what the source has there.
        let offset = |at| or_null(self.secrets.then(|| num(at)));
        Json::obj([
            ("file", num(file)),
            ("line", num(self.sources.line_col(span.start).0)),
            ("start", offset(at.start)),
            ("end", offset(at.end)),
        ])
    }

    /// The first place in `span` where the source has `name` as a word, or all of it.
    fn named(&self, span: Span, name: &str) -> Json {
        let (base, _, text) = self.sources.file(span.start);
        let written = text.get(span.start - base..span.end.saturating_sub(base));
        let found = written.and_then(|written| {
            written.match_indices(name).map(|(at, _)| at).find(|&at| {
                let before = written[..at].chars().next_back();
                let after = written[at + name.len()..].chars().next();
                !before
                    .into_iter()
                    .chain(after)
                    .any(|c| c == '_' || c.is_alphanumeric())
            })
        });
        self.span(found.map_or(span, |at| {
            Span::new(span.start + at, span.start + at + name.len())
        }))
    }

    /// The line that sends or imports the value named at `span`, without its semicolon.
    fn whole(&self, span: Span) -> Span {
        let steps = self.protocol.steps.iter().flat_map(|step| &step.actions);
        let sent = steps.filter_map(|action| match action {
            preview::Action::Send(send) if send.span == span => Some(send.extent),
            _ => None,
        });
        let setup = self.protocol.setup.iter().flatten();
        let imported = setup.filter_map(|(_, item)| match item {
            SetupItem::Import {
                span: at, extent, ..
            } if *at == span => Some(*extent),
            _ => None,
        });
        let extent = sent.chain(imported).next().unwrap_or(span);
        Span::new(extent.start, span.end)
    }

    fn phases(&self) -> Result<Json, String> {
        let phase = |kind: &str, text: &str, span| -> Result<Json, String> {
            Ok(Json::obj([
                ("kind", kind.into()),
                ("name", name(text)?),
                ("span", span),
            ]))
        };
        let mut phases = vec![phase("setup", "setup", Json::Null)];
        phases.extend(
            (self.protocol.steps.iter())
                .map(|step| phase("step", &step.name, self.named(step.span, &step.name))),
        );
        phases.extend(
            self.protocol
                .verifies
                .first()
                .map(|verify| phase("verify", "verify", self.named(verify.extent, "verify"))),
        );
        phases.into_iter().collect()
    }

    fn step(&self, name: &str) -> usize {
        let step = self
            .protocol
            .steps
            .iter()
            .position(|step| step.name == name);
        step.map_or(0, |step| step + 1)
    }

    fn phase(&self, transition: Option<usize>) -> usize {
        let transitions = &self.subject.plan.sequence.transitions;
        match transition.map(|id| &transitions[id].kind) {
            Some(EntryKind::Setup(_)) => 0,
            Some(EntryKind::Step { step, .. }) => self.step(step),
            Some(EntryKind::Verify) | None => self.protocol.steps.len() + 1,
        }
    }

    fn is_secret(&self, binding: usize) -> bool {
        let labels = &self.subject.plan.flow.labels;
        labels.get(binding).is_none_or(|label| label.secret)
    }

    fn is_drawn(&self, binding: usize) -> bool {
        let mut draws = self.subject.plan.sequence.draws.iter();
        draws.any(|draw| draw.binding() == Some(binding))
    }

    fn binding(&self, id: usize) -> Result<Json, String> {
        let plan = self.subject.plan;
        let binding = &plan.sequence.bindings[id];
        let mut transitions = plan.sequence.transitions.iter();
        let written = transitions.position(|t| t.writes.contains(&id));
        let ty = (self.subject.direct).type_name(binding.role, self.subject.slot(id));
        Ok(Json::obj([
            ("role", num(binding.role)),
            ("phase", num(self.phase(written))),
            ("name", name(&binding.name)?),
            ("type", name(&ty)?),
            ("origin", plan.flow.labels[id].origin.name().into()),
            ("drawn", Json::Bool(self.is_drawn(id))),
            ("secret", Json::Bool(self.is_secret(id))),
            ("span", self.named(binding.span, &binding.name)),
        ]))
    }

    fn message(&self, id: usize) -> Result<Json, String> {
        let message = &self.subject.plan.sequence.messages[id];
        let alter = match &self.subject.direct.messages[id].channel {
            Channel::Known => Json::Null,
            Channel::Wire { .. } => self.alter(id)?,
        };
        Ok(Json::obj([
            (
                "phase",
                num(message.step.as_deref().map_or(0, |step| self.step(step))),
            ),
            ("sender", num(message.source)),
            ("receiver", num(message.target)),
            ("reveal", Json::Bool(message.reveal)),
            ("span", self.span(self.whole(message.span))),
            ("alter", alter),
        ]))
    }

    /// What altering a message does to the value of the untouched run.
    fn alter(&self, id: usize) -> Result<Json, String> {
        let direct = self.subject.direct;
        let var = &direct.messages[id].var;
        let refused =
            |reason: String| Json::obj([("kind", "refused".into()), ("reason", reason.into())]);
        if let Err(reason) = self.subject.faults(&[Fault::Tamper(var.clone())]) {
            return Ok(refused(reason));
        }
        let encoding = direct.message_encoding(id);
        let sent = self.runs[0].sessions[0].transfers[id].carried.sent.clone();
        let altered =
            (sent.or_else(|| encoding.example())).and_then(|sent| encoding.altered(&sent));
        let Some(altered) = altered else {
            return Ok(refused(format!("`{var}` is never sent")));
        };
        let kind = match altered.change {
            Change::AddOne => "add_one",
            Change::AddGenerator => "add_generator",
            Change::FlipBit => "flip_bit",
            Change::Negate => "negate",
            Change::OtherVariant => "other_variant",
            Change::OtherLength => "other_length",
        };
        let part = match altered.path.as_str() {
            "" => Json::Null,
            path => name(&format!("{var}{path}"))?,
        };
        let mut fields = vec![("kind", kind.into()), ("part", part)];
        if altered.change == Change::AddGenerator {
            let mut generators = self
                .protocol
                .groups
                .iter()
                .filter_map(|g| g.generator.as_ref());
            let generator = generators.next().map_or("generator", |(name, _)| name);
            fields.push(("generator", name(generator)?));
        }
        Ok(Json::obj(fields))
    }

    fn checks(&self) -> Json {
        let plan = self.subject.plan;
        (self.subject.assertions.iter())
            .map(|assertion| {
                let role = assertion
                    .transition
                    .map(|id| plan.sequence.transitions[id].role);
                Json::obj([
                    ("role", or_null(role.map(num))),
                    ("phase", num(self.phase(assertion.transition))),
                    ("span", self.span(assertion.span)),
                    ("uses", nums(&assertion.uses)),
                    (
                        "secret",
                        Json::Bool(plan.flow.secret_checks.contains(&assertion.span)),
                    ),
                ])
            })
            .collect()
    }

    fn threat(&self) -> Result<Json, String> {
        let roles = &self.protocol.roles;
        let id = |name: &str| roles.iter().position(|role| role.name == name);
        let threat = self.protocol.threat.as_ref();
        let declared = threat.map_or(&[][..], |threat| &threat.sessions);
        let counts: Vec<_> = if declared.is_empty() {
            (0..roles.len()).map(|role| (role, self.sessions)).collect()
        } else {
            (declared.iter())
                .filter_map(|(role, count)| Some((id(&role.text)?, *count as usize)))
                .collect()
        };
        let sessions = (counts.into_iter())
            .map(|(role, count)| Json::obj([("role", num(role)), ("count", num(count))]));
        let is_passive = threat.is_some_and(|t| t.network.is_some_and(|network| network.passive));
        let corrupt = threat.into_iter().flat_map(|threat| &threat.corrupt);
        let corrupt = corrupt.flat_map(|corrupt| &corrupt.roles);
        let leaks = threat.into_iter().flat_map(|threat| &threat.leaks);
        let leaks = leaks.map(|leak| {
            name(&format!(
                "{}.{}",
                leak.value.role.text, leak.value.value.text
            ))
        });
        Ok(Json::obj([
            (
                "span",
                or_null(threat.map(|threat| self.span(threat.extent))),
            ),
            ("sessions", sessions.collect()),
            (
                "network",
                if is_passive { "passive" } else { "active" }.into(),
            ),
            (
                "corrupt",
                corrupt.filter_map(|role| id(&role.text)).map(num).collect(),
            ),
            ("leaks", leaks.collect::<Result<_, _>>()?),
            ("declared", self.declared(threat)),
        ]))
    }

    /// The first place that declares each setting, or none if `scan` uses its default.
    fn declared(&self, threat: Option<&Threat>) -> Json {
        let place = |span: Option<Span>| or_null(span.map(|span| self.span(span)));
        let sessions = threat.and_then(|t| Some(t.sessions.first()?.0.span));
        let network = threat.and_then(|t| Some(t.network?.span));
        let corrupt = threat.and_then(|t| Some(t.corrupt.first()?.extent));
        let leaks = threat.and_then(|t| Some(t.leaks.first()?.extent));
        Json::obj([
            ("sessions", place(sessions)),
            ("network", place(network)),
            ("corrupt", place(corrupt)),
            ("leaks", place(leaks)),
        ])
    }

    /// Text of `scan` may quote a value or the source, so without the secrets there is none.
    fn prose(&self, text: &str) -> Json {
        let shown = Some(text).filter(|text| self.secrets && !text.is_empty());
        or_null(shown.map(Into::into))
    }

    fn goal(&self, (result, replay): &Goal) -> Json {
        let span::Span { start, end, .. } = result.span;
        let derivation = match &result.verdict {
            Verdict::Violated { derivation, .. } => &derivation[..],
            _ => &[],
        };
        let (reason, derivation, others) = match result.forgeries.split_first() {
            Some((shown, others)) => (shown.summary.as_str(), &shown.derivation[..], others),
            None => (engine::reason(&result.verdict), derivation, &[][..]),
        };
        let other = |forgery: &Forgery| {
            Json::obj([
                ("reason", self.prose(&forgery.summary)),
                ("steps", self.steps(&forgery.derivation)),
            ])
        };
        let replay = replay.map(|replay| {
            let detail = match replay {
                Replay::Confirmed { .. } => Json::Null,
                Replay::NotReproduced(why) | Replay::Unknown(why) | Replay::Skipped(why) => {
                    self.prose(why)
                }
            };
            Json::obj([("status", replay.status().into()), ("detail", detail)])
        });
        Json::obj([
            ("text", result.goal.as_str().into()),
            ("span", self.span(Span::new(start, end))),
            (
                "verdict",
                engine::kind(&result.verdict).to_lowercase().into(),
            ),
            ("basis", or_null(result.basis.map(basis))),
            (
                "leak",
                or_null(result.compromised.as_ref().map(|c| self.leak(c))),
            ),
            ("reason", self.prose(reason)),
            ("derivation", self.steps(derivation)),
            ("others", others.iter().map(other).collect()),
            ("replay", or_null(replay)),
        ])
    }

    fn steps(&self, derivation: &[String]) -> Json {
        let shown = if self.secrets { derivation } else { &[] };
        shown.iter().map(String::as_str).collect()
    }

    fn leak(&self, compromised: &Compromised) -> Json {
        let s = &self.subject.plan.sequence;
        let bindings: Vec<_> = (s.bindings.iter().enumerate())
            .filter(|&(id, binding)| {
                let mut values = compromised.values.iter();
                self.is_secret(id)
                    && values
                        .any(|(role, name)| *role == s.roles[binding.role] && *name == binding.name)
            })
            .map(|(id, _)| id)
            .collect();
        let after = compromised.after_step.as_deref();
        Json::obj([
            ("after", or_null(after.map(|step| num(self.step(step))))),
            ("bindings", nums(&bindings)),
        ])
    }

    /// The values that a session of `run` drew, those of the setup included.
    fn drawn<'r>(&self, run: &'r Run, session: &'r SessionRun) -> BTreeMap<usize, &'r [u8]> {
        let entries = run.setup.iter().chain(&session.entries);
        let written = entries.flat_map(|entry| entry.outcome.iter().flatten());
        written
            .filter(|(binding, _)| self.is_drawn(*binding))
            .filter_map(|(binding, shown)| Some((*binding, shown.as_deref().ok()?)))
            .collect()
    }

    fn case(&self, case: &Case) -> Result<Json, String> {
        let moves = case.moves.as_ref().map(|moves| {
            let moves = moves.iter().map(|change| -> Result<Json, String> {
                let kind = match change {
                    Fault::Tamper(_) => "alter",
                    Fault::Drop(_) => "drop",
                };
                Ok(Json::obj([
                    ("name", name(changed(change))?),
                    ("move", kind.into()),
                ]))
            });
            moves.collect::<Result<Json, _>>()
        });
        let honest = self.drawn(&self.runs[0], &self.runs[0].sessions[0]);
        let run = &self.runs[case.run];
        let shared = run.sessions.iter().map(|session| {
            let drawn = self.drawn(run, session).into_iter();
            let same = drawn.filter(|(binding, value)| honest.get(binding) == Some(value));
            nums(&same.map(|(binding, _)| binding).collect::<Vec<_>>())
        });
        Ok(Json::obj([
            ("run", num(case.run)),
            ("honest", num(case.honest)),
            ("moves", or_null(moves.transpose()?)),
            ("goals", nums(&case.goals)),
            ("shared", shared.collect()),
        ]))
    }

    /// The only place that writes a value.
    fn value(&self, shown: &Shown, held: Held) -> Json {
        if !self.secrets && !(held.honest && held.sent) {
            let why = match held {
                Held { secret: true, .. } => "secret",
                Held { honest: false, .. } => "other_run",
                Held { .. } => "not_sent",
            };
            return Json::obj([("left_out", why.into())]);
        }
        match shown {
            Ok(bytes) => {
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                Json::obj([("hex", hex.into())])
            }
            Err(why) => Json::obj([("none", (*why).into())]),
        }
    }

    fn run(&self, run: &Run, honest: bool) -> Result<Json, String> {
        let mut sent = vec![false; self.subject.plan.sequence.bindings.len()];
        if let Some(session) = run.sessions.first().filter(|_| honest) {
            let s = &self.subject.plan.sequence;
            for (id, transfer) in session.transfers.iter().enumerate() {
                let is_wire = self.subject.direct.messages[id].channel != Channel::Known;
                if is_wire && transfer.carried.sent.is_some() {
                    sent[s.messages[id].source] = true;
                    sent[s.messages[id].target] = true;
                }
            }
        }
        let entry = |entry| self.entry(entry, run, honest, &sent);
        let sessions = run.sessions.iter().map(|session| {
            let entries = session.entries.iter().map(entry);
            Ok(Json::obj([
                ("transfers", self.transfers(session, honest)),
                ("entries", entries.collect::<Result<_, String>>()?),
                (
                    "outcomes",
                    session.ends.iter().map(|end| self.outcome(*end)).collect(),
                ),
                ("checks", self.results(run, session)),
                (
                    "sides",
                    (self.subject.assertions.iter())
                        .map(|_| Json::Null)
                        .collect(),
                ),
                (
                    "verify",
                    or_null(session.verify.map(|verify| self.verify(verify))),
                ),
            ]))
        });
        Ok(Json::obj([
            ("draws", num(run.draws)),
            (
                "setup",
                run.setup.iter().map(entry).collect::<Result<_, _>>()?,
            ),
            ("sessions", sessions.collect::<Result<_, String>>()?),
        ]))
    }

    fn transfers(&self, session: &SessionRun, honest: bool) -> Json {
        let messages = &self.subject.plan.sequence.messages;
        (session.transfers.iter().zip(messages).enumerate())
            .map(|(id, (transfer, message))| {
                let held = Held {
                    honest,
                    secret: self.is_secret(message.source),
                    sent: self.subject.direct.messages[id].channel != Channel::Known,
                };
                let value = |bytes: &Option<Vec<u8>>| {
                    or_null(
                        bytes
                            .as_ref()
                            .map(|bytes| self.value(&Ok(bytes.clone()), held)),
                    )
                };
                let kind = match transfer.action {
                    Action::Deliver => "deliver",
                    Action::Alter => "alter",
                    Action::Drop => "drop",
                    Action::Choose => "choose",
                    Action::Identity => "identity",
                    Action::Replay(_) => "replay",
                    Action::Derive(_) => "derive",
                };
                let mut action = vec![("kind", kind.into())];
                match &transfer.action {
                    Action::Replay(session) => action.push(("session", num(*session))),
                    Action::Derive(text) => action.push(("text", self.prose(text))),
                    _ => {}
                }
                Json::obj([
                    ("message", num(id)),
                    ("action", Json::obj(action)),
                    ("sent", value(&transfer.carried.sent)),
                    ("delivered", value(&transfer.carried.delivered)),
                ])
            })
            .collect()
    }

    fn entry(&self, entry: &Entry, run: &Run, honest: bool, sent: &[bool]) -> Result<Json, String> {
        let s = &self.subject.plan.sequence;
        let transition = entry.transition.map(|id| &s.transitions[id]);
        let sends: Vec<_> = (transition.iter().flat_map(|t| &t.body))
            .filter_map(|done| match done {
                Done::Send(message) if entry.outcome.is_ok() => Some(*message),
                _ => None,
            })
            .collect();
        let binds = (entry.outcome.iter().flatten())
            .map(|(binding, shown)| {
                let carried = |transfer: &super::cases::Transfer| {
                    let same = |bytes: &Option<Vec<u8>>| bytes.as_ref() == shown.as_ref().ok();
                    same(&transfer.carried.sent)
                };
                // A mutable binding can hold another value than the one that was sent.
                let is_sent =
                    sent[*binding] && run.sessions.iter().flat_map(|s| &s.transfers).any(carried);
                let secret = self.is_secret(*binding);
                let held = Held {
                    honest,
                    secret,
                    sent: is_sent && !secret,
                };
                Json::obj([
                    ("binding", num(*binding)),
                    ("value", self.value(shown, held)),
                ])
            })
            .collect();
        let count = |n: u64| {
            if self.secrets {
                Json::Num(n)
            } else {
                Json::Null
            }
        };
        let ended = match &entry.outcome {
            Ok(_) => "ok",
            Err((kind, _)) => failure(*kind),
        };
        Ok(Json::obj([
            ("role", or_null(transition.map(|t| num(t.role)))),
            ("phase", num(self.phase(entry.transition))),
            ("symbol", name(&entry.call.symbol)?),
            ("instructions", count(entry.call.instructions)),
            ("gas", count(entry.gas)),
            ("ended", ended.into()),
            ("receives", nums(transition.map_or(&[], |t| &t.receives))),
            ("sends", nums(&sends)),
            ("binds", binds),
            ("computed", Json::Null),
            ("detail", Json::Null),
        ]))
    }

    fn outcome(&self, end: End) -> Json {
        let (result, message, span) = match end {
            End::Accepted => ("accepted", None, None),
            End::Finished => ("finished", None, None),
            End::Stopped => ("stopped", None, None),
            End::Waiting(message) => ("waiting", Some(num(message)), None),
            End::Failed(kind, at) => (failure(kind), None, Some(self.span(at))),
        };
        Json::obj([
            ("result", result.into()),
            ("message", or_null(message)),
            ("span", or_null(span)),
            ("reason", Json::Null),
        ])
    }

    fn verify(&self, verify: Verify) -> Json {
        let (result, span) = match verify {
            Verify::Passed => ("passed", Json::Null),
            Verify::NotRun => ("not_run", Json::Null),
            Verify::Failed(kind, at) => (failure(kind), self.span(at)),
        };
        Json::obj([("result", result.into()), ("span", span)])
    }

    /// How each assertion went. One in which its entry stopped fails.
    fn results(&self, run: &Run, session: &SessionRun) -> Json {
        (0..self.subject.assertions.len())
            .map(|id| {
                let mut entries = run.setup.iter().chain(&session.entries);
                let entry = entries.find(|entry| entry.call.reached.contains(&id));
                match entry {
                    None => "not_run",
                    Some(entry) if entry.outcome.is_err() && entry.call.last == Some(id) => "fails",
                    Some(_) => "holds",
                }
            })
            .collect()
    }
}

fn basis(basis: Basis) -> Json {
    match basis {
        Basis::Search {
            sessions,
            configurations,
            exhaustive,
        } => Json::obj([
            ("kind", "search".into()),
            ("sessions", num(sessions)),
            ("configurations", num(configurations)),
            ("exhaustive", Json::Bool(exhaustive)),
        ]),
        Basis::Rule(rule) => Json::obj([("kind", "rule".into()), ("name", rule.into())]),
    }
}
