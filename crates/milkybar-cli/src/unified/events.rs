use std::collections::HashMap;
use std::fmt::Write;
use std::fs;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_host::build::Bundle;
use milkybar_host::json::Json;
use milkybar_lang::SourceMap;
use milkybar_proto::events::{
    self, DEFAULT_EVENT_LIMIT, End, Event, EventId, Halt, Host, Input, Machine, Message, Place,
    Policy, Supply, Verdict,
};
use milkybar_proto::{Backend, DRAW_LEN};
use milkybar_vm::Profile;
use rand_core::RngCore;

use super::project::Object;
use super::report::{Finding, Status};
use super::session::{Cause, Entries, Entry, built_entries, call, is_exhausted};
use crate::lower::parse_hex_bytes;

const FORMAT: &str = "milkybar-events-1";

/// Reads and validates a whole event file. The names in it are matched during the run.
pub fn load(file: &str, policy: Option<Policy>, limit: Option<u64>) -> Result<Supply, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("failed to read {file}: {e}"))?;
    let invalid = |what: String| format!("invalid event file {file}: {what}");
    let list = Json::parse(&text).map_err(invalid)?;
    let list = Object::new(&list, String::new()).map_err(invalid)?;
    let format = list.text("format").map_err(invalid)?;
    if format != FORMAT {
        return Err(format!(
            "unsupported event file {file}: `format` is {}, and this compiler reads `{FORMAT}`",
            Json::from(format)
        ));
    }
    Ok(Supply {
        policy: policy.unwrap_or_default(),
        events: read(&list).map_err(invalid)?,
        limit: limit.unwrap_or(DEFAULT_EVENT_LIMIT),
    })
}

fn read(list: &Object) -> Result<Vec<Event>, String> {
    list.close(&["format", "events"])?;
    let Json::Arr(events) = list.required("events")? else {
        return Err(list.needs("events", "an array"));
    };
    (events.iter().enumerate())
        .map(|(at, event)| {
            let event = Object::new(event, format!("events[{at}]"))?;
            let Json::Num(tick) = *event.required("tick")? else {
                return Err(event.needs("tick", "an unsigned integer of at most 64 bits"));
            };
            let input = match event.text("on")? {
                "timeout" => {
                    event.close(&["tick", "to", "on"])?;
                    Input::Timeout
                }
                "receive" => {
                    event.close(&["tick", "to", "on", "from", "type", "payload"])?;
                    let hex = event.text("payload")?;
                    Input::Delivery {
                        from: event.text("from")?.to_string(),
                        ty: event.text("type")?.to_string(),
                        payload: (Some(hex).filter(|hex| !hex.starts_with("0x")))
                            .and_then(|hex| parse_hex_bytes(hex, "payload").ok())
                            .ok_or_else(|| {
                                event.needs("payload", "two hexadecimal digits for each byte")
                            })?,
                    }
                }
                _ => return Err(event.needs("on", "`receive` or `timeout`")),
            };
            Ok(Event {
                tick,
                to: event.text("to")?.to_string(),
                input,
            })
        })
        .collect()
}

pub struct Runnable<'a> {
    pub machine: &'a Machine,
    pub sources: &'a SourceMap,
    pub entries: Entries<'a>,
    /// The slots of the draw that rejects an entry with this tag for want of them.
    pub draws: HashMap<(&'a str, u64), usize>,
    pub backend: &'static Backend,
}

impl<'a> Runnable<'a> {
    /// The build of a protocol with handlers.
    pub fn built(bundle: &'a Bundle) -> Option<Self> {
        Some(Self {
            machine: bundle.machine.as_ref()?,
            sources: &bundle.sources,
            entries: built_entries(bundle),
            draws: (bundle.draw_tags.iter())
                .map(|((symbol, tag), &slots)| ((symbol.as_str(), *tag), slots))
                .collect(),
            backend: bundle.backend,
        })
    }
}

pub struct Trouble {
    pub status: Status,
    pub code: &'static str,
    pub message: String,
    pub cause: Option<Cause>,
    /// The entry that rejected its payload.
    pub receiver: Option<String>,
}

pub struct Run {
    pub transcript: String,
    pub troubles: Vec<Trouble>,
}

impl Runnable<'_> {
    pub fn run(&self, profile: &Profile, seed: Option<[u8; 32]>, supply: &Supply) -> Run {
        let mut stream = (seed.is_some() || self.machine.entries().any(|e| e.max_draws > 0))
            .then(|| Sha256CtrDrbg::new(crate::resolve_seed(seed)));
        let mut slots = |count: usize| {
            let mut bytes = vec![0; count * DRAW_LEN];
            stream.as_mut()?.fill_bytes(&mut bytes);
            Some(bytes)
        };
        let mut execute = |symbol: &str, args: &[&[u8]]| {
            call(&self.entries, symbol, args, profile, &mut 0).map_err(|cause| match cause {
                Cause::Rejected { .. } => Halt::Rejected(cause),
                Cause::Stopped { ref outcome, .. } if is_exhausted(outcome) => {
                    Halt::Exhausted(cause)
                }
                Cause::Stopped { .. } => Halt::Trapped(cause),
                Cause::Blocked { .. } => Halt::Fault(String::new()),
                Cause::Fault(reason) => Halt::Fault(reason),
            })
        };
        let wanted = |symbol: &str, cause: &Cause| match cause {
            Cause::Rejected { tag, .. } if tag.function == symbol => {
                self.draws.get(&(symbol, tag.tag)).copied()
            }
            _ => None,
        };
        let mut host = Host {
            execute: &mut execute,
            wanted: &wanted,
            slots: &mut slots,
        };
        match self.machine.run(supply, &mut host) {
            Ok(run) => Run {
                transcript: self.transcript(&run, supply),
                troubles: self.troubles(run, supply, profile),
            },
            Err(reason) => Run {
                transcript: format!("protocol {}\n", self.machine.protocol),
                troubles: vec![Trouble {
                    status: Status::Failed,
                    code: codes::VM_STOPPED,
                    message: reason,
                    cause: None,
                    receiver: None,
                }],
            },
        }
    }

    /// What each trouble of `run` tells the author.
    pub fn findings(&self, troubles: Vec<Trouble>, profile: &Profile) -> Vec<Finding> {
        (troubles.into_iter())
            .map(|trouble| {
                let Trouble {
                    status,
                    code,
                    message,
                    cause,
                    receiver,
                } = trouble;
                if let Some(cause) = cause {
                    let described = (status, code, message);
                    return cause.placed(described, &self.entries, self.sources, profile);
                }
                let receiver = receiver.and_then(|symbol| self.entries.get(symbol.as_str()));
                let handler = receiver.and_then(Entry::declared);
                Finding::placed_if(status, code, message, handler)
            })
            .collect()
    }

    fn transcript(&self, run: &events::Run<Cause>, supply: &Supply) -> String {
        let machine = self.machine;
        let mut out = format!(
            "protocol {}\n  policy {}, event limit {}\n",
            machine.protocol,
            supply.policy.name(),
            supply.limit
        );
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (number, dispatch) in (1..).zip(&run.dispatches) {
            let failed = matches!(&run.end, End::Stopped { at: Place::Dispatch(at), .. } if at + 1 == number);
            let _ = write!(
                out,
                "  {number}. tick {}, {}: {}",
                dispatch.tick,
                self.describe(dispatch.event, supply, &run.messages),
                if failed { "FAIL" } else { "ok" }
            );
            let _ = match dispatch.slots {
                0 => writeln!(out),
                slots => writeln!(out, ", {slots} draw slot(s)"),
            };
            for message in &run.messages[dispatch.sent.clone()] {
                let (from, to) = (machine.name(message.from), machine.name(message.to));
                let (ty, payload) = (&message.ty, hex(&message.payload));
                let _ = writeln!(out, "       {from} -> {to} {ty}: {payload}");
            }
        }
        for (instance, state) in run.states.iter().enumerate() {
            let Some(state) = state else { continue };
            let (name, role) = (machine.name(instance), machine.instance(instance).role);
            for field in machine.roles[role]
                .state
                .iter()
                .filter(|field| field.persistent)
            {
                let value = if field.secret {
                    "(secret)".to_string()
                } else {
                    hex(&state[field.offset..field.offset + field.len])
                };
                let _ = writeln!(out, "  state {name}.{}: {value}", field.name);
            }
        }
        for (instance, verdict) in run.verdicts.iter().enumerate() {
            let verdict = match verdict {
                Verdict::NoClaim => continue,
                Verdict::Undecided => "UNDECIDED",
                Verdict::Accepts => "ACCEPTS",
                Verdict::Rejects(_) => "REJECTS",
            };
            let _ = writeln!(out, "  verify {}: {verdict}", machine.name(instance));
        }
        out.push_str(match &run.end {
            End::Complete if run.is_accepting() => "  run: complete, accepting\n",
            End::Complete if machine.verifies.is_empty() => {
                "  run: complete, without an acceptance condition\n"
            }
            End::Complete => "  run: complete, not accepting\n",
            End::Incomplete { .. } => "  run: incomplete\n",
            End::Stopped { .. } => "  run: stopped\n",
        });
        out
    }

    fn troubles(
        &self,
        run: events::Run<Cause>,
        supply: &Supply,
        profile: &Profile,
    ) -> Vec<Trouble> {
        let trouble = |status, code, message| Trouble {
            status,
            code,
            message,
            cause: None,
            receiver: None,
        };
        let stopped = match run.end {
            End::Complete => None,
            End::Incomplete { next, tick } => {
                let message = format!(
                    "the event limit {} was reached; the next event is a {} at tick {tick}",
                    supply.limit,
                    self.describe(next, supply, &run.messages),
                );
                Some(trouble(Status::Incomplete, codes::RUN_INCOMPLETE, message))
            }
            End::Stopped { at, cause } => {
                let place = match at {
                    Place::Setup(instance) => {
                        format!("setup of `{}`", self.machine.name(instance))
                    }
                    Place::Dispatch(at) => format!("dispatch {}", at + 1),
                    Place::Verify { instance, .. } => {
                        format!("verification of `{}`", self.machine.name(instance))
                    }
                };
                let event = match at {
                    Place::Dispatch(at) => {
                        self.describe(run.dispatches[at].event, supply, &run.messages)
                    }
                    Place::Setup(_) | Place::Verify { .. } => String::new(),
                };
                Some(match cause {
                    events::Cause::Unmatched => {
                        let message = format!("{place}: no handler is for a {event}");
                        trouble(Status::Failed, codes::EVENT_UNMATCHED, message)
                    }
                    events::Cause::Malformed { component, defect } => {
                        let message = format!(
                            "{place}: the payload of a {event} is rejected: `{component}` is malformed: {defect}"
                        );
                        let receiver = match at {
                            Place::Dispatch(at) => run.dispatches[at].handler,
                            Place::Setup(_) | Place::Verify { .. } => None,
                        };
                        let handler = receiver.map(|(instance, at)| {
                            let role = self.machine.instance(instance).role;
                            &self.machine.roles[role].handlers[at]
                        });
                        Trouble {
                            receiver: handler.map(|handler| handler.entry.symbol.clone()),
                            ..trouble(Status::Failed, codes::ENTRY_REJECTED, message)
                        }
                    }
                    events::Cause::Rejected(cause)
                    | events::Cause::Trapped(cause)
                    | events::Cause::Exhausted(cause) => {
                        failed(&place, cause, self.backend, profile)
                    }
                    events::Cause::NoSlots { needed } => {
                        let message = format!("{place}: a draw needs {needed} more slot(s)");
                        trouble(Status::Limited, codes::VM_STOPPED, message)
                    }
                })
            }
        };
        let rejected = (run.verdicts.into_iter().enumerate()).filter_map(|(instance, verdict)| {
            let Verdict::Rejects(cause) = verdict else {
                return None;
            };
            let place = format!("verification of `{}`", self.machine.name(instance));
            Some(failed(&place, cause, self.backend, profile))
        });
        stopped.into_iter().chain(rejected).collect()
    }

    fn describe(&self, event: EventId, supply: &Supply, messages: &[Message]) -> String {
        let delivery = |ty: &str, from: &str, to: &str| format!("`{ty}` from `{from}` to `{to}`");
        match event {
            EventId::Supplied(at) => {
                let Event { to, input, .. } = &supply.events[at];
                match input {
                    Input::Timeout => format!("timeout to `{to}`"),
                    Input::Delivery { from, ty, .. } => delivery(ty, from, to),
                }
            }
            EventId::Sent(at) => {
                let Message { from, to, ty, .. } = &messages[at];
                let [from, to] = [from, to].map(|&instance| self.machine.name(instance));
                delivery(ty, &from, &to)
            }
        }
    }
}

fn failed(place: &str, cause: Cause, backend: &Backend, profile: &Profile) -> Trouble {
    let (status, code, message) = cause.describe_entry(backend, profile);
    Trouble {
        status,
        code,
        message: format!("{place}: {message}"),
        cause: Some(cause),
        receiver: None,
    }
}
