use std::collections::HashMap;
use std::fmt::Write;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::runtime::Fault;
use milkybar_host::report::wire_line;
use milkybar_lang::contract::source_name;
use milkybar_lang::ir::Blame;
use milkybar_lang::preview::{counter::is_increment, encodes_operand};
use milkybar_lang::value::Value;
use milkybar_lang::{Span, U256};
use milkybar_lower::{Manifest, RejectTag, source_trap};
use milkybar_proto::drive::{Abort, Schedule, Session, Stop};
use milkybar_proto::encoding::Encoding;
use milkybar_proto::plan::Direct;
use milkybar_proto::{Backend, Channel, EntryKind, Ty, slots_len};
use milkybar_vm::outcome::TrapKind;
use milkybar_vm::{Outcome, Profile, VerifiedArtifact};
use rand_core::RngCore;

use super::report::Status;

pub struct Runnable<'a> {
    pub protocol: &'a str,
    pub schedule: Schedule<'a>,
    pub entries: Entries<'a>,
    pub draw_lens: Vec<usize>,
    pub draw_sites: HashMap<Span, usize>,
    pub unencodable: HashMap<(&'a str, u64), usize>,
    /// The root line of each assertion over the whole protocol.
    pub global_lines: Vec<String>,
}

/// What a run is asked to do besides an ordinary session.
#[derive(Clone, Debug, Default)]
pub struct Request {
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

pub struct Run {
    pub transcript: String,
    /// The gas of each entry that ran, in order.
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

pub type Entries<'a> = HashMap<&'a str, (&'a VerifiedArtifact, &'a Manifest)>;

/// Runs one entry on the VM and sets the gas it used.
pub fn call(
    entries: &Entries,
    symbol: &str,
    args: &[&[u8]],
    profile: &Profile,
    gas: &mut u64,
) -> Result<Vec<u8>, Cause> {
    let fault = |reason: String| Cause::Fault(format!("`{symbol}`: {reason}"));
    let (artifact, manifest) = (entries.get(symbol)).ok_or_else(|| fault("no artifact".into()))?;
    let byte = |&b: &u8| Value::Int(U256::from_u64(u64::from(b)));
    let values: Vec<_> = (args.iter())
        .map(|arg| Value::Array(arg.iter().map(byte).collect()))
        .collect();
    let words = (manifest.encode_args(&values)).map_err(|e| fault(e.to_string()))?;
    let outcome = artifact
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
    /// Runs a session, whose transcript shows the bindings of the roles of `traced`.
    pub fn run(
        &self,
        profile: &Profile,
        seed: Option<[u8; 32]>,
        faults: &Faults,
        traced: Option<&Direct>,
    ) -> Run {
        let mut stream = (seed.is_some() || !self.draw_lens.is_empty())
            .then(|| Sha256CtrDrbg::new(crate::resolve_seed(seed)));
        let mut draws = |draw: usize| {
            let missing = || format!("draw {draw} is not declared");
            let len = *self.draw_lens.get(draw).ok_or_else(missing)?;
            let mut slots = vec![0; slots_len(len)];
            (stream.as_mut().ok_or_else(missing)?).fill_bytes(&mut slots[..len]);
            Ok(slots)
        };
        let mut stopped = None;
        let mut gas: Vec<(String, u64)> = Vec::new();
        let mut execute = |symbol: &str, args: &[&[u8]]| {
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
        let deliver = &mut |message, sent: &[u8]| faults.deliver(message, sent);
        let ran = (self.schedule).run(&mut execute, &malformed, &wanted, &mut draws, deliver);
        match ran {
            Ok(session) => Run {
                transcript: self.transcript(&session, traced),
                gas,
                troubles: self.troubles(session),
            },
            Err(reason) => Run {
                transcript: format!("protocol {}\n", self.protocol),
                gas,
                troubles: vec![stopped.unwrap_or(Cause::Fault(reason))],
            },
        }
    }

    fn transcript(
        &self,
        session: &Session<(Box<Call>, RejectTag)>,
        traced: Option<&Direct>,
    ) -> String {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut out = format!("protocol {}\n", self.protocol);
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
            (Some(_), None) => {
                for line in &self.global_lines {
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
