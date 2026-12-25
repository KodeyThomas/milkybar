use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Write;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::runtime::Fault;
use milkybar_host::build::Bundle;
use milkybar_host::report::wire_line;
use milkybar_lang::contract::source_name;
use milkybar_lang::ir::Blame;
use milkybar_lang::preview::{counter::is_increment, encodes_operand, failing_operation};
use milkybar_lang::value::Value;
use milkybar_lang::{Diagnostic, SourceMap, Span, U256};
use milkybar_lower::{Manifest, RejectTag, Sites, source_trap};
use milkybar_proto::drive::{Abort, Host, Schedule, Session, Stop};
use milkybar_proto::encoding::Encoding;
use milkybar_proto::plan::Direct;
use milkybar_proto::{Backend, Channel, EntryKind, Ty, slots_len};
use milkybar_vm::outcome::TrapKind;
use milkybar_vm::{Outcome, Profile};
use rand_core::RngCore;

use super::report::{Finding, Status};
use super::{blamed, called_from, has_open_calls};

pub struct Entry<'a> {
    pub manifest: &'a Manifest,
    pub code: Sites<'a>,
    /// Whether the code and the manifest have sites, and not only lines of the root.
    pub has_sites: bool,
}

pub type Entries<'a> = HashMap<&'a str, Entry<'a>>;

pub fn built_entries(bundle: &Bundle) -> Entries<'_> {
    (bundle.parts())
        .map(|(symbol, sidecar, code)| {
            let entry = Entry {
                manifest: &sidecar.manifest,
                code,
                has_sites: sidecar.code.has_sites(),
            };
            (symbol, entry)
        })
        .collect()
}

impl Entry<'_> {
    /// Where the source declares what it runs.
    pub fn declared(&self) -> Option<Span> {
        let function = self.code.function(&self.manifest.symbol);
        function.filter(|_| self.has_sites).map(|f| f.span)
    }

    fn traced(&self, finding: Finding, call: &Call, profile: &Profile) -> Finding {
        let entry = self.manifest.function_index;
        called_from(finding, self.code.open_calls(entry, &call.args, profile))
    }
}

pub struct Runnable<'a> {
    pub protocol: &'a str,
    pub sources: &'a SourceMap,
    pub schedule: Schedule<'a>,
    pub entries: Entries<'a>,
    pub draw_lens: Vec<usize>,
    pub draw_sites: HashMap<Span, usize>,
    pub unencodable: HashMap<(&'a str, u64), usize>,
    /// The site where each message is sent, if it is known.
    pub sent: HashMap<usize, Span>,
}

impl<'a> Runnable<'a> {
    pub fn built(bundle: &'a Bundle) -> Self {
        Self {
            protocol: &bundle.entry,
            sources: &bundle.sources,
            schedule: bundle.schedule(),
            entries: built_entries(bundle),
            draw_lens: bundle.draws.clone(),
            draw_sites: HashMap::new(),
            unencodable: (bundle.unencodable.iter())
                .map(|((symbol, tag), &message)| ((symbol.as_str(), *tag), message))
                .collect(),
            sent: bundle.sent.clone(),
        }
    }
}

pub const MAX_SESSIONS: usize = 1_000;

/// What a run is asked to do.
#[derive(Clone, Debug)]
pub struct Request {
    pub sessions: usize,
    pub seed: Option<[u8; 32]>,
    pub faults: Vec<Fault>,
    pub trace: bool,
    pub full_values: bool,
}

enum Interference {
    Drop,
    Tamper(Encoding),
}

/// What happens to each message on its way, by its number.
#[derive(Default)]
pub struct Faults(HashMap<usize, Interference>);

impl Faults {
    /// Every fault has to change a message, since a run without it would pass for a test of it.
    pub fn new(
        requested: &[Fault],
        schedule: &Schedule,
        encoding: impl Fn(usize) -> Encoding,
    ) -> Result<Self, String> {
        let mut faults = HashMap::new();
        for fault in requested {
            let (Fault::Drop(name) | Fault::Tamper(name)) = fault;
            let mut carried = false;
            for (id, message) in schedule.messages.iter().enumerate() {
                if message.var != *name || message.channel == Channel::Known {
                    continue;
                }
                carried = true;
                if matches!(fault, Fault::Drop(_)) {
                    faults.insert(id, Interference::Drop);
                    continue;
                }
                let encoding = encoding(id);
                if !encoding.can_be_tampered() {
                    let reason = if encoding.holds_codec() {
                        "only the module of its opaque type knows another value"
                    } else {
                        "its type has only one value"
                    };
                    return Err(format!("`{name}` cannot be tampered with: {reason}"));
                }
                faults.entry(id).or_insert(Interference::Tamper(encoding));
            }
            if !carried {
                return Err(format!("no step sends a message `{name}`"));
            }
        }
        Ok(Self(faults))
    }

    fn deliver(&self, message: usize, sent: &[u8]) -> Option<Vec<u8>> {
        match self.0.get(&message) {
            None => Some(sent.to_vec()),
            Some(Interference::Drop) => None,
            Some(Interference::Tamper(encoding)) => {
                Some(encoding.tampered(sent).expect("a sent value has another"))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct Call {
    pub symbol: String,
    pub args: Vec<milkybar_vm::U256>,
}

#[derive(Clone, Debug)]
pub enum Cause {
    Rejected { call: Box<Call>, tag: RejectTag },
    Blocked { role: String, message: usize },
    Stopped { call: Box<Call>, outcome: Outcome },
    Fault(String),
}

/// What one session did, or what was left of it when the run stopped.
pub struct Run {
    pub transcript: String,
    /// The gas of each entry that ran, in order. The setup counts to the first session.
    pub gas: Vec<(String, u64)>,
    pub troubles: Vec<Cause>,
}

pub fn own_rejections(manifest: &Manifest) -> impl Iterator<Item = &RejectTag> {
    (manifest.rejection_tags.iter()).filter(|tag| tag.function == manifest.symbol)
}

pub fn describe_stop(what: &str, outcome: &Outcome, profile: &Profile) -> (Status, String) {
    let name = profile.name.as_str();
    let limit = |reached: &str, limit: u64, unit: &str| {
        let message =
            format!("{what} {reached}: the `{name}` profile allows at most {limit} {unit}");
        (Status::Limited, message)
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
                (Status::Failed, format!("{what} trapped: {cause}"))
            }
            _ => (Status::Failed, format!("{what} trapped: {kind}")),
        },
        other => (Status::Failed, format!("{what} stopped: {other}")),
    }
}

impl Cause {
    pub fn describe(
        &self,
        runnable: &Runnable,
        profile: &Profile,
    ) -> (Status, &'static str, String) {
        let schedule = &runnable.schedule;
        match self {
            Self::Rejected { call, tag } => {
                let symbol = &call.symbol;
                let unencodable = runnable.unencodable.get(&(symbol.as_str(), tag.tag));
                let unencodable = unencodable.filter(|_| tag.function == *symbol);
                if let Some(&id) = unencodable {
                    let message = &schedule.messages[id];
                    let var = &message.var;
                    if message.ty == Ty::Point {
                        return unencodable_point(symbol, &format!("`{var}`"), schedule.backend);
                    }
                    let message = format!(
                        "`{symbol}` rejected: `{var}` holds an opaque value that its module does \
                         not encode"
                    );
                    return (Status::Failed, codes::UNENCODABLE, message);
                }
                self.describe_entry(schedule.backend, profile)
            }
            Self::Blocked { role, message } => {
                let var = &schedule.messages[*message].var;
                let message = format!("role `{role}` is blocked: `{var}` was never delivered");
                (Status::Failed, codes::ROLE_BLOCKED, message)
            }
            Self::Stopped { .. } | Self::Fault(_) => self.describe_entry(schedule.backend, profile),
        }
    }

    /// Describes what one entry did, without the schedule around it.
    pub fn describe_entry(
        &self,
        backend: &Backend,
        profile: &Profile,
    ) -> (Status, &'static str, String) {
        match self {
            Self::Rejected { call, tag } => {
                let symbol = &call.symbol;
                if encodes_operand(&tag.function) {
                    return unencodable_point(symbol, "a hash input", backend);
                }
                if let Some(operation) = failing_operation(&tag.function) {
                    let message = format!("`{symbol}` rejected: `{operation}` failed");
                    return (Status::Failed, codes::ENTRY_REJECTED, message);
                }
                if is_increment(&tag.function) {
                    let message = format!("`{symbol}` rejected: a `Counter` is at its maximum");
                    return (Status::Failed, codes::ENTRY_REJECTED, message);
                }
                let function = source_name(&tag.function);
                let what = match tag.blame.map(Blame::clause) {
                    Some(clause) => format!("{clause} of `{function}`"),
                    None if function == symbol => "assertion".into(),
                    None => format!("assertion in `{function}`"),
                };
                let message = format!("`{symbol}` rejected: the {what} is false");
                (Status::Failed, codes::ENTRY_REJECTED, message)
            }
            Self::Blocked { role, .. } => {
                let message = format!("role `{role}` is blocked");
                (Status::Failed, codes::ROLE_BLOCKED, message)
            }
            Self::Stopped { call, outcome } => {
                let what = format!("`{}`", call.symbol);
                let (status, message) = describe_stop(&what, outcome, profile);
                (status, codes::VM_STOPPED, message)
            }
            Self::Fault(message) => (Status::Failed, codes::VM_STOPPED, message.clone()),
        }
    }

    /// Reports it as `described`, at the place where the entry stopped, with the calls that led
    /// there and the operator that answers for it.
    pub fn placed(
        &self,
        (status, code, message): (Status, &'static str, String),
        entries: &Entries,
        sources: &SourceMap,
        profile: &Profile,
    ) -> Finding {
        match self {
            Self::Rejected { call, tag } => {
                let entry = &entries[call.symbol.as_str()];
                if entry.has_sites {
                    let mut finding =
                        Finding::at(status, Diagnostic::error(code, message, tag.span));
                    finding.diagnostic.notes.extend(blamed(tag.blame));
                    return entry.traced(finding, call, profile);
                }
                let root = sources.paths().next().unwrap_or_default();
                let message = match root_line(sources, tag) {
                    0 => message,
                    line => format!("{message} (`{root}` line {line})"),
                };
                Finding::unplaced(status, code, message)
            }
            Self::Stopped { call, outcome } => {
                let entry = &entries[call.symbol.as_str()];
                if !entry.has_sites {
                    return Finding::unplaced(status, code, message);
                }
                let trapped = match outcome {
                    Outcome::Trap { pc, .. } => entry.code.span_at(*pc),
                    _ => None,
                };
                let at = trapped.or_else(|| entry.declared());
                let finding = Finding::placed_if(status, code, message, at);
                if has_open_calls(outcome) {
                    entry.traced(finding, call, profile)
                } else {
                    finding
                }
            }
            Self::Blocked { .. } | Self::Fault(_) => Finding::unplaced(status, code, message),
        }
    }
}

fn root_line(sources: &SourceMap, tag: &RejectTag) -> usize {
    sources.root_line(tag.span.start).unwrap_or_default()
}

fn unencodable_point(
    symbol: &str,
    what: &str,
    backend: &Backend,
) -> (Status, &'static str, String) {
    let encoding = backend.profile.encoding.spec().name;
    let message = format!(
        "`{symbol}` rejected: {what} is the identity point, which `{encoding}` cannot encode"
    );
    (Status::Failed, codes::UNENCODABLE, message)
}

pub fn is_exhausted(outcome: &Outcome) -> bool {
    match outcome {
        Outcome::OutOfGas { .. } => true,
        Outcome::Trap { kind, .. } => kind.is_exhaustion(),
        Outcome::Success { .. } | Outcome::Revert { .. } => false,
    }
}

/// Runs one entry on the VM and sets the gas it used.
pub fn call(
    entries: &Entries,
    symbol: &str,
    args: &[&[u8]],
    profile: &Profile,
    gas: &mut u64,
) -> Result<Vec<u8>, Cause> {
    let fault = |reason: String| Cause::Fault(format!("`{symbol}`: {reason}"));
    let Entry { manifest, code, .. } =
        (entries.get(symbol)).ok_or_else(|| fault("no artifact".into()))?;
    let byte = |&b: &u8| Value::Int(U256::from_u64(u64::from(b)));
    let values: Vec<_> = (args.iter())
        .map(|arg| Value::Array(arg.iter().map(byte).collect()))
        .collect();
    let words = (manifest.encode_args(&values)).map_err(|e| fault(e.to_string()))?;
    let outcome = (code.artifact)
        .execute(manifest.function_index, &words, profile)
        .map_err(|e| fault(e.to_string()))?;
    *gas = outcome.gas_used();
    let stopped = |args| {
        Box::new(Call {
            symbol: symbol.to_string(),
            args,
        })
    };
    match outcome {
        Outcome::Success { output, .. } => Ok(output),
        Outcome::Revert { output, origin, .. } => {
            let tag = manifest
                .rejection_tag_from_output(origin, &output)
                .ok_or_else(|| fault("reverted without a rejection tag".into()))?;
            Err(Cause::Rejected {
                call: stopped(words),
                tag: tag.clone(),
            })
        }
        outcome => Err(Cause::Stopped {
            call: stopped(words),
            outcome,
        }),
    }
}

impl Runnable<'_> {
    /// Runs the sessions one after another and gives each to `ended`. The transcripts show the
    /// bindings of the roles of `traced`.
    pub fn run(
        &self,
        profile: &Profile,
        request: &Request,
        faults: &Faults,
        traced: Option<&Direct>,
        ended: &mut dyn FnMut(Run),
    ) {
        let mut stream = (request.seed.is_some() || !self.draw_lens.is_empty())
            .then(|| Sha256CtrDrbg::new(crate::resolve_seed(request.seed)));
        let mut draws = |draw: usize| {
            let missing = || format!("draw {draw} is not declared");
            let len = *self.draw_lens.get(draw).ok_or_else(missing)?;
            let mut slots = vec![0; slots_len(len)];
            (stream.as_mut().ok_or_else(missing)?).fill_bytes(&mut slots[..len]);
            Ok(slots)
        };
        let mut stopped = None;
        let spent = RefCell::new(Vec::<(String, u64)>::new());
        let mut execute = |symbol: &str, args: &[&[u8]]| {
            let mut gas = spent.borrow_mut();
            if gas.last().is_none_or(|(last, _)| last != symbol) {
                gas.push((symbol.to_string(), 0));
            }
            let (_, used) = gas.last_mut().expect("the entry that runs");
            call(&self.entries, symbol, args, profile, used).map_err(|cause| match cause {
                Cause::Rejected { call, tag } => Stop::Reject((call, tag)),
                cause => {
                    stopped = Some(cause);
                    Stop::Fault(String::new())
                }
            })
        };
        let malformed = |message| Stop::Fault(format!("message {message} is malformed"));
        let wanted = |(_, tag): &(Box<Call>, RejectTag)| self.draw_sites.get(&tag.span).copied();
        let mut host = Host {
            exec: &mut execute,
            malformed: &malformed,
            wanted: &wanted,
            draws: &mut draws,
        };
        let deliver = &mut |_, message, sent: &[u8]| faults.deliver(message, sent);
        let ran = (self.schedule).each_session(request.sessions, &mut host, deliver, &mut |s| {
            ended(Run {
                transcript: self.transcript(&s, traced),
                gas: spent.take(),
                troubles: self.troubles(s),
            });
        });
        if let Err(reason) = ran {
            ended(Run {
                transcript: String::new(),
                gas: spent.take(),
                troubles: vec![stopped.unwrap_or(Cause::Fault(reason))],
            });
        }
    }

    /// What each cause of `run` tells the author.
    pub fn findings(&self, causes: &[Cause], profile: &Profile) -> Vec<Finding> {
        (causes.iter())
            .map(|cause| {
                let described = cause.describe(self, profile);
                if let Cause::Blocked { message: sent, .. } = cause {
                    let (status, code, message) = described;
                    let at = self.sent.get(sent).copied();
                    return Finding::placed_if(status, code, message, at);
                }
                cause.placed(described, &self.entries, self.sources, profile)
            })
            .collect()
    }

    fn transcript(
        &self,
        session: &Session<(Box<Call>, RejectTag)>,
        traced: Option<&Direct>,
    ) -> String {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut out = String::new();
        let values = session.sent.iter().zip(&session.delivered);
        for (message, (sent, delivered)) in self.schedule.messages.iter().zip(values) {
            let Channel::Wire { step, .. } = &message.channel else {
                continue;
            };
            let head = format!(
                "  [{step}] {} -> {} send {}",
                message.from, message.to, message.var
            );
            match sent {
                Some(sent) => {
                    let delivered = delivered.as_deref().map(hex);
                    wire_line(&mut out, &head, delivered.as_deref(), &hex(sent));
                }
                None => {
                    let _ = writeln!(out, "{head}: NOT SENT");
                }
            }
        }
        if let Some(direct) = traced {
            let mut roles: Vec<_> = (0..self.schedule.roles.len()).collect();
            roles.sort_unstable_by_key(|&role| &self.schedule.roles[role].name);
            for role in roles {
                let _ = writeln!(out, "  role {}:", self.schedule.roles[role].name);
                let Some(state) = &session.states[role] else {
                    continue;
                };
                let mut bindings = direct.bindings(role, state);
                bindings.sort_unstable();
                for (name, value) in bindings {
                    let value = value.map_or_else(Into::into, |bytes| hex(&bytes));
                    let _ = writeln!(out, "    {name} = {value}");
                }
            }
        }
        for (id, role) in self.schedule.roles.iter().enumerate() {
            let Some(verify) = role.entries.iter().find(|e| e.kind == EntryKind::Verify) else {
                continue;
            };
            let outcome = match &session.aborted[id] {
                _ if session.accepted[id] => "PASS",
                Some(Abort::Rejected((call, _))) if call.symbol == verify.symbol => "FAIL",
                _ => "NOT RUN",
            };
            let _ = writeln!(out, "  verify {}: {outcome}", role.name);
        }
        match (self.schedule.global_verify, &session.global) {
            (None, _) => {}
            (Some(_), Some(Ok(()))) => out.push_str("  verify: PASS\n"),
            (Some(_), Some(Err(_))) => out.push_str("  verify: FAIL\n"),
            (Some(global), None) => {
                let entry = self.entries.get(global.symbol.as_str());
                for tag in entry.into_iter().flat_map(|e| own_rejections(e.manifest)) {
                    let line = root_line(self.sources, tag);
                    let _ = writeln!(out, "  verify line {line}: NOT RUN");
                }
            }
        }
        out
    }

    fn troubles(&self, session: Session<(Box<Call>, RejectTag)>) -> Vec<Cause> {
        let global = session.global.and_then(Result::err);
        let global = global.map(|(call, tag)| Cause::Rejected { call, tag });
        (self.schedule.roles.iter().zip(session.aborted))
            .filter_map(|(role, abort)| {
                Some(match abort? {
                    Abort::Rejected((call, tag)) => Cause::Rejected { call, tag },
                    Abort::Blocked(message) => Cause::Blocked {
                        role: role.name.clone(),
                        message,
                    },
                })
            })
            .chain(global)
            .collect()
    }
}
