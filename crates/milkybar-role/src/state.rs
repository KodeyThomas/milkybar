use std::fmt;

use milkybar_host::build::sidecar::{Halt, execute, stop_reason, stopped_at};
use milkybar_proto::{self as proto, Channel, EntryKind, slots_len};

use crate::{Entry, Error, Expected, Message, Role};

#[derive(Clone, Default)]
pub(crate) struct Progress {
    pub(crate) done: usize,
    pub(crate) stopped: bool,
    pub(crate) after_setup: Vec<u8>,
    pub(crate) current: Vec<u8>,
}

/// What a role keeps between its entries. `Debug` leaves out its values.
pub struct State {
    role: Role,
    progress: Progress,
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("role", &self.role)
            .field("done", &self.progress.done)
            .field("stopped", &self.progress.stopped)
            .finish_non_exhaustive()
    }
}

impl State {
    pub(crate) fn new(role: Role, progress: Progress) -> Self {
        Self { role, progress }
    }

    pub fn role(&self) -> &Role {
        &self.role
    }

    /// The state for storage. It holds the secrets of the role in the clear.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.progress.to_bytes(&self.role)
    }

    /// Whether an entry of this session was rejected or failed.
    pub fn is_stopped(&self) -> bool {
        self.progress.stopped
    }

    /// What [`run`](Self::run) runs next. There is none at the end of a session and after a stop.
    pub fn next_entry(&self) -> Option<Entry> {
        let entry = self.pending()?;
        let bundle = self.role.bundle();
        Some(Entry {
            name: entry.symbol.clone(),
            step: match &entry.kind {
                EntryKind::Step { step, .. } => Some(step.clone()),
                EntryKind::Setup(_) | EntryKind::Verify => None,
            },
            receives: (entry.inbox.iter())
                .map(|slot| self.expected(slot.message))
                .collect(),
            draws: entry.draws.iter().map(|&draw| bundle.draws[draw]).collect(),
        })
    }

    fn pending(&self) -> Option<&proto::Entry> {
        let mut entries = self.role.entries();
        let next = entries.nth(self.progress.done);
        next.filter(|_| !self.progress.stopped)
    }

    fn expected(&self, message: usize) -> Expected {
        let sent = &self.role.bundle().messages[message];
        Expected {
            from: sent.from.clone(),
            to: sent.to.clone(),
            step: step_of(&sent.channel),
            name: sent.var.clone(),
            len: self.role.bundle().encodings[message].wire_len(),
        }
    }

    /// Runs the next entry with the messages that it receives, in the order of
    /// [`Entry::receives`]. `random` fills one buffer for each length in [`Entry::draws`].
    ///
    /// The state changes when the step is committed. Without that, only a rejection or a failure
    /// changes it, which stops the role until [`next_session`](Self::next_session).
    pub fn run(
        &mut self,
        messages: &[Message],
        mut random: impl FnMut(&mut [u8]) -> Result<(), String>,
    ) -> Result<Step<'_>, Error> {
        let Some(entry) = self.pending() else {
            let reason = if self.progress.stopped {
                "the role has stopped in this session"
            } else {
                "the session has no entry left"
            };
            return Err(Error::OutOfOrder(reason.into()));
        };
        let inbox = self.inbox(entry, messages)?;
        let mut rand = Vec::new();
        for &draw in &entry.draws {
            let len = self.role.bundle().draws[draw];
            let start = rand.len();
            rand.resize(start + slots_len(len), 0);
            random(&mut rand[start..start + len]).map_err(Error::Randomness)?;
        }
        match self.execute(entry, &inbox, &rand) {
            Ok((next, messages)) => Ok(Step {
                state: self,
                next,
                messages,
            }),
            Err(error) => {
                self.progress.stopped = true;
                Err(error)
            }
        }
    }

    fn inbox(&self, entry: &proto::Entry, messages: &[Message]) -> Result<Vec<u8>, Error> {
        let refused = |reason: String| Err(Error::Message(reason));
        if messages.len() != entry.inbox.len() {
            return refused(format!(
                "`{}` takes {} message(s), not {}",
                entry.symbol,
                entry.inbox.len(),
                messages.len()
            ));
        }
        let schedule = self.role.bundle().schedule();
        let mut inbox = Vec::with_capacity(entry.inbox_len);
        for (slot, message) in entry.inbox.iter().zip(messages) {
            let expected = self.expected(slot.message);
            let is_expected = message.from == expected.from
                && message.to == expected.to
                && message.step == expected.step
                && message.name == expected.name;
            if !is_expected {
                return refused(format!(
                    "`{}` waits for {expected}, not for {message}",
                    entry.symbol
                ));
            }
            if (schedule.unpack(slot.message, &message.bytes, &mut inbox)).is_none() {
                return refused(format!("{message} has the wrong length or variant"));
            }
        }
        Ok(inbox)
    }

    fn execute(
        &self,
        entry: &proto::Entry,
        inbox: &[u8],
        rand: &[u8],
    ) -> Result<(Progress, Vec<Message>), Error> {
        let bundle = self.role.bundle();
        let failed = |reason: String| Error::Failed {
            entry: entry.symbol.clone(),
            reason,
            place: None,
        };
        let (sidecar, code) =
            (bundle.part(&entry.symbol)).ok_or_else(|| failed("it has no code".into()))?;
        let args = entry.args(&self.progress.current, inbox, rand);
        let profile = &bundle.profile;
        let out = execute(&sidecar.manifest, code.artifact, &args, profile, &mut 0);
        let out = out.map_err(|halt| match halt {
            Halt::Rejected { tag, .. } => Error::Rejected {
                entry: entry.symbol.clone(),
                place: bundle.sources.locate(tag.span),
            },
            Halt::Stopped { outcome, .. } => Error::Failed {
                entry: entry.symbol.clone(),
                reason: format!("it {}", stop_reason(&outcome, profile)),
                place: stopped_at(code, &entry.symbol, &outcome)
                    .filter(|_| sidecar.code.has_sites())
                    .map(|at| bundle.sources.locate(at)),
            },
            Halt::Fault(reason) => failed(reason),
        })?;
        let mut next = self.progress.clone();
        next.done += 1;
        if entry.kind == EntryKind::Verify {
            return Ok((next, Vec::new()));
        }
        let schedule = bundle.schedule();
        let (state, sent) = schedule
            .outcome(self.role.layout(), entry, &out)
            .map_err(failed)?;
        next.current = state.to_vec();
        if next.done == self.role.setup_len() {
            next.after_setup.clone_from(&next.current);
        }
        let messages = sent.into_iter().map(|(message, bytes)| {
            let expected = self.expected(message);
            expected.with_bytes(bytes)
        });
        Ok((next, messages.collect()))
    }

    /// Ends this session, finished or not, and starts another one. It has the values of the setup,
    /// and the persistent fields as the last committed entry left them.
    pub fn next_session(&mut self) -> Result<(), Error> {
        let setup = self.role.setup_len();
        if self.progress.done < setup {
            let reason = "the setup of the role has not finished";
            return Err(Error::OutOfOrder(reason.into()));
        }
        if let Some(shared) = &self.role.bundle().role_nonce {
            return Err(Error::SharedNonce {
                role: shared.role.clone(),
                nonce: shared.nonce.clone(),
            });
        }
        let Progress {
            after_setup,
            current,
            ..
        } = &mut self.progress;
        if !after_setup.is_empty() {
            let schedule = self.role.bundle().schedule();
            schedule.carry_fields(self.role.layout(), current, after_setup);
        }
        current.clone_from(after_setup);
        self.progress.done = setup;
        self.progress.stopped = false;
        Ok(())
    }
}

fn step_of(channel: &Channel) -> Option<String> {
    match channel {
        Channel::Wire { step, .. } => Some(step.clone()),
        Channel::Known => None,
    }
}

/// An entry that ran, with its new state and its messages. Dropping it undoes the entry.
#[must_use = "an entry has no effect until its step is committed"]
pub struct Step<'a> {
    state: &'a mut State,
    next: Progress,
    messages: Vec<Message>,
}

impl fmt::Debug for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Step")
            .field("done", &self.next.done)
            .field("messages", &self.messages)
            .finish_non_exhaustive()
    }
}

impl Step<'_> {
    /// Gives the new state to `store` and, once that has succeeded, the messages to the caller. If
    /// `store` fails, the state is as before and nothing can be sent.
    pub fn commit<E>(self, store: impl FnOnce(&[u8]) -> Result<(), E>) -> Result<Vec<Message>, E> {
        store(&self.next.to_bytes(&self.state.role))?;
        self.state.progress = self.next;
        Ok(self.messages)
    }
}
