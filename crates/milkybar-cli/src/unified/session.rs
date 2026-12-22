use std::collections::HashMap;
use std::fmt::Write;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::contract::source_name;
use milkybar_lang::ir::Blame;
use milkybar_lang::value::Value;
use milkybar_lang::{Diagnostic, SourceMap, Span, U256};
use milkybar_lower::{Manifest, RejectTag, Sites, source_trap};
use milkybar_proto::drive::{Abort, Schedule, Session, Stop};
use milkybar_proto::{Channel, EntryKind, slots_len};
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

impl Entry<'_> {
    fn traced(&self, finding: Finding, call: &Call, profile: &Profile) -> Finding {
        let entry = self.manifest.function_index;
        called_from(finding, self.code.open_calls(entry, &call.args, profile))
    }
}

pub struct Runnable<'a> {
    pub protocol: &'a str,
    pub sources: &'a SourceMap,
    pub schedule: Schedule<'a>,
    pub entries: HashMap<&'a str, Entry<'a>>,
    pub draw_lens: Vec<usize>,
    pub draw_sites: HashMap<Span, usize>,
    pub unencodable: HashMap<(&'a str, u64), usize>,
    /// The site where each message is sent, if it is known.
    pub sent: HashMap<usize, Span>,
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
                if let Some(&message) = unencodable.filter(|_| tag.function == *symbol) {
                    let var = &schedule.messages[message].var;
                    let encoding = schedule.backend.profile.encoding.spec().name;
                    let message = format!(
                        "`{symbol}` rejected: `{var}` is the identity point, which `{encoding}` \
                         cannot encode"
                    );
                    return (Status::Failed, codes::UNENCODABLE, message);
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
            Self::Blocked { role, message } => {
                let var = &schedule.messages[*message].var;
                let message = format!("role `{role}` is blocked: `{var}` was never delivered");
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

impl Runnable<'_> {
    pub fn run(&self, profile: &Profile, seed: Option<[u8; 32]>) -> Run {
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
        let mut call = |symbol: &str, args: &[&[u8]]| {
            self.call(symbol, args, profile)
                .map_err(|cause| match cause {
                    Cause::Rejected { call, tag } => Stop::Reject((call, tag)),
                    cause => {
                        stopped = Some(cause);
                        Stop::Fault(String::new())
                    }
                })
        };
        let malformed = |message| Stop::Fault(format!("message {message} is malformed"));
        let wanted = |(_, tag): &(Box<Call>, RejectTag)| self.draw_sites.get(&tag.span).copied();
        let deliver = &mut |_, sent: &[u8]| Some(sent.to_vec());
        let ran = (self.schedule).run(&mut call, &malformed, &wanted, &mut draws, deliver);
        match ran {
            Ok(session) => Run {
                transcript: self.transcript(&session),
                troubles: self.troubles(session),
            },
            Err(reason) => Run {
                transcript: format!("protocol {}\n", self.protocol),
                troubles: vec![stopped.unwrap_or(Cause::Fault(reason))],
            },
        }
    }

    /// What each cause of `run` tells the author.
    pub fn findings(&self, causes: &[Cause], profile: &Profile) -> Vec<Finding> {
        (causes.iter())
            .map(|cause| self.finding(cause, profile))
            .collect()
    }

    fn finding(&self, cause: &Cause, profile: &Profile) -> Finding {
        let (status, code, message) = cause.describe(self, profile);
        match cause {
            Cause::Rejected { call, tag } => {
                let entry = &self.entries[call.symbol.as_str()];
                if entry.has_sites {
                    let mut finding =
                        Finding::at(status, Diagnostic::error(code, message, tag.span));
                    finding.diagnostic.notes.extend(blamed(tag.blame));
                    return entry.traced(finding, call, profile);
                }
                let root = self.sources.paths().next().unwrap_or_default();
                let message = match self.root_line(tag) {
                    0 => message,
                    line => format!("{message} (`{root}` line {line})"),
                };
                Finding::unplaced(status, code, message)
            }
            Cause::Stopped { call, outcome } => {
                let entry = &self.entries[call.symbol.as_str()];
                if !entry.has_sites {
                    return Finding::unplaced(status, code, message);
                }
                let trapped = match outcome {
                    Outcome::Trap { pc, .. } => entry.code.span_at(*pc),
                    _ => None,
                };
                let declared = || entry.code.function(&call.symbol).map(|f| f.span);
                let at = trapped.or_else(declared);
                let finding = Finding::placed_if(status, code, message, at);
                if has_open_calls(outcome) {
                    entry.traced(finding, call, profile)
                } else {
                    finding
                }
            }
            Cause::Blocked { message: sent, .. } => {
                Finding::placed_if(status, code, message, self.sent.get(sent).copied())
            }
            Cause::Fault(_) => Finding::unplaced(status, code, message),
        }
    }

    fn root_line(&self, tag: &RejectTag) -> usize {
        self.sources.root_line(tag.span.start).unwrap_or_default()
    }

    fn call(&self, symbol: &str, args: &[&[u8]], profile: &Profile) -> Result<Vec<u8>, Cause> {
        let fault = |reason: String| Cause::Fault(format!("`{symbol}`: {reason}"));
        let Entry { manifest, code, .. } =
            (self.entries.get(symbol)).ok_or_else(|| fault("no artifact".into()))?;
        let byte = |&b: &u8| Value::Int(U256::from_u64(u64::from(b)));
        let values: Vec<_> = (args.iter())
            .map(|arg| Value::Array(arg.iter().map(byte).collect()))
            .collect();
        let words = (manifest.encode_args(&values)).map_err(|e| fault(e.to_string()))?;
        let outcome = (code.artifact)
            .execute(manifest.function_index, &words, profile)
            .map_err(|e| fault(e.to_string()))?;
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

    fn transcript(&self, session: &Session<(Box<Call>, RejectTag)>) -> String {
        let mut out = format!("protocol {}\n", self.protocol);
        for (message, sent) in self.schedule.messages.iter().zip(&session.sent) {
            let Channel::Wire { step, .. } = &message.channel else {
                continue;
            };
            let bytes = sent.as_ref().map_or_else(
                || "NOT SENT".to_string(),
                |sent| sent.iter().map(|b| format!("{b:02x}")).collect(),
            );
            let _ = writeln!(
                out,
                "  [{step}] {} -> {} send {}: {bytes}",
                message.from, message.to, message.var
            );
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
                    let line = self.root_line(tag);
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
