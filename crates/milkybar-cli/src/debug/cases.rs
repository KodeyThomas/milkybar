use std::collections::HashMap;
use std::sync::Arc;

use milkybar_core::attack::{AttackClaim, AttackTrace, Verdict, WireAction};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::runtime::Fault;
use milkybar_host::{
    Draws as HostDraws, HonestNetwork, Host, Network, ScriptedNetwork, TraceDraws,
};
use milkybar_lang::Span;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::debug::path::{self, Code, Sites};
use milkybar_proto::debug::{self, Call, Calls, Carried, Failure};
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::plan::{Assertion, Direct, Plan, as_written};
use milkybar_proto::{AssertSite, Channel, Draw, EntryKind, Generated, slots_len};
use milkybar_vm::{Outcome, Profile};
use rand_core::RngCore;

use crate::scan::Found;
use crate::unified::Faults;

/// The most messages of which every mix of changes is recorded.
const MIXED: usize = 3;

/// The bytes of a value, or what it is if it has none.
pub type Shown = Result<Vec<u8>, &'static str>;

pub struct Entry {
    pub transition: Option<usize>,
    pub call: Call,
    pub gas: u64,
    /// The bindings that it wrote, or how and where it stopped.
    pub outcome: Result<Vec<(usize, Shown)>, (Failure, Span)>,
}

pub enum Action {
    Deliver,
    Alter,
    Drop,
    Choose,
    Identity,
    Replay(usize),
    Derive(String),
}

pub struct Transfer {
    pub action: Action,
    pub carried: Carried,
}

#[derive(Clone, Copy)]
pub enum End {
    Accepted,
    Finished,
    Failed(Failure, Span),
    Waiting(usize),
    Stopped,
}

#[derive(Clone, Copy)]
pub enum Verify {
    Passed,
    Failed(Failure, Span),
    NotRun,
}

pub struct SessionRun {
    pub transfers: Vec<Transfer>,
    pub entries: Vec<Entry>,
    pub ends: Vec<End>,
    pub verify: Option<Verify>,
}

pub struct Run {
    /// Runs with the same number drew the same values.
    pub draws: usize,
    pub setup: Vec<Entry>,
    pub sessions: Vec<SessionRun>,
}

pub struct Case {
    pub run: usize,
    pub honest: usize,
    /// The messages that change, or none for an attack of `scan`.
    pub moves: Option<Vec<Fault>>,
    pub goals: Vec<usize>,
}

/// What an entry returned, or how and where it stopped.
type Output = Result<Vec<u8>, (Failure, Span)>;
/// Finds what a role stores in a slot in the output of an entry.
type State<'a> = dyn Fn(usize, usize, &[u8]) -> Option<Vec<u8>> + 'a;

/// What a protocol is, and how it is compiled.
pub struct Subject<'a> {
    pub plan: &'a Plan,
    pub direct: &'a Direct<'a>,
    pub artifacts: &'a Artifacts,
    pub profile: Profile,
    pub assertions: Vec<Assertion>,
    /// What the code of an entry does, if the paths through it are recorded.
    pub sites: Option<Sites>,
}

/// Values for the draws, each fixed by its number and by how often it was made before.
struct Values {
    stream: Sha256CtrDrbg,
    drawn: HashMap<(usize, usize), Vec<u8>>,
}

impl Values {
    fn get(&mut self, draw: usize, nth: usize, len: usize) -> Vec<u8> {
        let stream = &mut self.stream;
        let fresh = || {
            let mut slots = vec![0; slots_len(len)];
            stream.fill_bytes(&mut slots[..len]);
            slots
        };
        self.drawn.entry((draw, nth)).or_insert_with(fresh).clone()
    }
}

/// The draws of an attack, and fresh ones where the attack stopped a role before it drew.
struct Completed<'a> {
    attack: TraceDraws,
    stream: &'a mut Sha256CtrDrbg,
}

impl HostDraws for Completed<'_> {
    fn draw(&mut self, session: Option<usize>, index: usize, d: &Draw) -> Result<[u8; 64], String> {
        self.attack.draw(session, index, d).or_else(|_| {
            let mut slot = [0; 64];
            self.stream.fill_bytes(&mut slot[..d.len.min(64)]);
            Ok(slot)
        })
    }
}

/// Records the untouched run, the runs in which messages change and the attacks that `found` has
/// under the names of the engine. `compiled` is the code on which those were replayed.
pub fn record(
    subject: &Subject,
    found: &Found,
    compiled: Option<(&Generated, &Artifacts)>,
    seed: [u8; 32],
    requested: &[Fault],
) -> Result<(Vec<Run>, Vec<Case>), String> {
    let attacks: Vec<_> = (found.report.results.iter().enumerate())
        .filter_map(|(goal, result)| match &result.verdict {
            Verdict::Violated { attack_trace, .. } => Some((goal, &**attack_trace)),
            _ => None,
        })
        .collect();
    let mut values = Values {
        stream: Sha256CtrDrbg::new(seed),
        drawn: HashMap::new(),
    };
    if let Some(((_, trace), (g, _))) = attacks.first().zip(compiled) {
        values.drawn = subject.drawn(g, trace);
    }
    // The first attack shares the values of the other runs only if it made every draw.
    let own = usize::from(values.drawn.len() < subject.direct.draws.len());
    let mut runs = Vec::new();
    let mut cases = Vec::new();
    let codes = subject.codes(subject.artifacts);
    for moves in subject.mixes(requested) {
        let faults = subject.faults(&moves)?;
        let run = subject.run(&faults, &moves, &mut values, &codes)?;
        if moves != requested && !subject.sends(&run, &moves) {
            continue;
        }
        cases.push(Case {
            run: runs.len(),
            honest: 0,
            moves: Some(moves),
            goals: Vec::new(),
        });
        runs.push(run);
    }
    let Some((g, artifacts)) = compiled.filter(|(g, _)| subject.matches(g)) else {
        return Ok((runs, cases));
    };
    let codes = subject.codes(artifacts);
    for (nth, (goal, trace)) in attacks.into_iter().enumerate() {
        let Ok(mut network) = ScriptedNetwork::new(g, trace) else {
            continue;
        };
        let mut draws = TraceDraws::new(trace);
        let attack = subject.replay(
            (g, artifacts, &codes),
            trace,
            nth + own,
            &mut draws,
            &mut network,
        );
        if !network.finish().is_empty() {
            continue;
        }
        let mut draws = Completed {
            attack: TraceDraws::new(trace),
            stream: &mut values.stream,
        };
        let honest = subject.replay(
            (g, artifacts, &codes),
            trace,
            nth + own,
            &mut draws,
            &mut HonestNetwork,
        );
        let (Some(mut attack), Some(honest)) = (attack, honest) else {
            continue;
        };
        subject.name_actions(&mut attack, trace, g);
        cases.push(Case {
            run: runs.len(),
            honest: runs.len() + 1,
            moves: None,
            goals: vec![goal],
        });
        runs.extend([attack, honest]);
    }
    Ok((runs, cases))
}

pub fn changed(fault: &Fault) -> &str {
    let (Fault::Tamper(name) | Fault::Drop(name)) = fault;
    name
}

impl Subject<'_> {
    /// The names of the messages on the wire, in the order in which they are first sent.
    pub fn sent_names(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for message in &self.direct.messages {
            if message.channel != Channel::Known && !names.contains(&message.var.as_str()) {
                names.push(message.var.as_str());
            }
        }
        names
    }

    pub fn faults(&self, moves: &[Fault]) -> Result<Faults, String> {
        let encoding = |message| self.direct.message_encoding(message);
        Faults::new(moves, &self.direct.session(), encoding)
    }

    /// No change first, then every mix of a few messages or each change alone, and last the
    /// requested one.
    fn mixes(&self, requested: &[Fault]) -> Vec<Vec<Fault>> {
        let names = self.sent_names();
        let every = names.len() <= MIXED;
        let mut mixes = vec![Vec::new()];
        for name in names {
            let changes = [Fault::Tamper(name.into()), Fault::Drop(name.into())];
            let changes = changes.map(|change| vec![change]);
            let changes: Vec<_> = (changes.into_iter())
                .filter(|change| self.faults(change).is_ok())
                .collect();
            let bases = if every { mixes.len() } else { 1 };
            for base in 0..bases {
                for change in &changes {
                    mixes.push([&mixes[base][..], change].concat());
                }
            }
        }
        mixes.sort_by_key(Vec::len);
        if !mixes.iter().any(|mix| mix == requested) {
            mixes.push(requested.to_vec());
        }
        mixes
    }

    /// Whether every message that changes is sent at all.
    fn sends(&self, run: &Run, moves: &[Fault]) -> bool {
        moves.iter().all(|change| {
            let messages = self.direct.messages.iter().zip(&run.sessions[0].transfers);
            messages
                .filter(|(message, _)| message.var == changed(change))
                .any(|(message, transfer)| {
                    message.channel != Channel::Known && transfer.carried.sent.is_some()
                })
        })
    }

    fn codes(&self, artifacts: &Artifacts) -> Vec<Arc<Code>> {
        let sites = self.sites.as_ref();
        sites.map_or_else(Vec::new, |sites| path::codes(artifacts, sites))
    }

    fn run(
        &self,
        faults: &Faults,
        moves: &[Fault],
        values: &mut Values,
        codes: &[Arc<Code>],
    ) -> Result<Run, String> {
        let direct = self.direct;
        let mut made = vec![0; direct.draws.len()];
        let mut draws = |draw: usize| -> Result<Vec<u8>, String> {
            made[draw] += 1;
            Ok(values.get(draw, made[draw] - 1, direct.draws[draw].len))
        };
        let mut network = |message: usize, sent: &[u8]| faults.deliver(message, sent);
        let recording = debug::record(
            direct,
            self.artifacts,
            self.profile.clone(),
            (&self.spans(), codes),
            &mut draws,
            &mut network,
        )?;
        let ended = (recording.entries.last()).and_then(|last| match last.outcome {
            Err((Failure::Rejected, _)) | Ok(_) => None,
            Err((failure, at)) => Some((self.role(&last.call.symbol), failure, at)),
        });
        let entries: Vec<_> = (recording.entries.into_iter())
            .map(|entry| {
                let state = |role: usize, slot: usize, out: &[u8]| {
                    let var = &direct.roles[role].state[slot];
                    let len = direct.session().backend.state_len(var.ty);
                    Some(out.get(var.offset..var.offset + len)?.to_vec())
                };
                self.entry(entry.call, entry.gas, entry.outcome, &state)
            })
            .collect();
        let (ends, verify) = match (&recording.session, ended) {
            (Some(session), _) => self.ends(session, |site| site.span),
            (None, Some(ended)) => self.cut(&entries, &recording.messages, ended),
            (None, None) => unreachable!("a session without a result has a failed entry"),
        };
        let action = |message: usize| {
            let message = &direct.messages[message];
            let change = moves.iter().find(|change| changed(change) == message.var);
            match change.filter(|_| message.channel != Channel::Known) {
                None => Action::Deliver,
                Some(Fault::Tamper(_)) => Action::Alter,
                Some(Fault::Drop(_)) => Action::Drop,
            }
        };
        let transfers = (recording.messages.into_iter().enumerate())
            .map(|(message, carried)| Transfer {
                action: action(message),
                carried,
            })
            .collect();
        let (setup, entries) = entries.into_iter().partition(|entry| self.is_setup(entry));
        Ok(Run {
            draws: 0,
            setup,
            sessions: vec![SessionRun {
                transfers,
                entries,
                ends,
                verify,
            }],
        })
    }

    pub fn spans(&self) -> Vec<Span> {
        self.assertions.iter().map(|a| a.span).collect()
    }

    fn transition(&self, symbol: &str) -> Option<usize> {
        let s = &self.plan.sequence;
        (s.transitions.iter()).position(|transition| s.symbol(transition) == symbol)
    }

    fn role(&self, symbol: &str) -> Option<usize> {
        let transition = self.transition(symbol)?;
        Some(self.plan.sequence.transitions[transition].role)
    }

    fn is_setup(&self, entry: &Entry) -> bool {
        entry.transition.is_some_and(|transition| {
            let kind = &self.plan.sequence.transitions[transition].kind;
            matches!(kind, EntryKind::Setup(_))
        })
    }

    /// The place of a binding in the state of its role.
    pub fn slot(&self, binding: usize) -> usize {
        let bindings = &self.plan.sequence.bindings;
        let before = bindings[..binding].iter();
        before.filter(|b| b.role == bindings[binding].role).count()
    }

    fn entry(&self, call: Call, gas: u64, outcome: Output, state: &State) -> Entry {
        let transition = self.transition(&call.symbol);
        let outcome = outcome.map(|out| {
            let transition = transition.map(|id| &self.plan.sequence.transitions[id]);
            let Some(t) = transition.filter(|t| t.kind != EntryKind::Verify) else {
                return Vec::new();
            };
            (t.writes.iter())
                .filter_map(|&binding| {
                    let slot = self.slot(binding);
                    let raw = state(t.role, slot, &out)?;
                    Some((binding, self.direct.shown(t.role, slot, &raw)))
                })
                .collect()
        });
        Entry {
            transition,
            call,
            gas,
            outcome,
        }
    }

    fn has_verify(&self, role: usize) -> bool {
        let mut transitions = self.plan.sequence.transitions.iter();
        transitions.any(|t| t.role == role && t.kind == EntryKind::Verify)
    }

    fn ends<S>(&self, session: &Session<S>, at: impl Fn(&S) -> Span) -> (Vec<End>, Option<Verify>) {
        let ends = (session.aborted.iter().enumerate())
            .map(|(role, aborted)| match aborted {
                Some(Abort::Rejected(site)) => End::Failed(Failure::Rejected, at(site)),
                Some(Abort::Blocked(message)) => End::Waiting(*message),
                None if self.has_verify(role) && session.accepted[role] => End::Accepted,
                None => End::Finished,
            })
            .collect();
        let verify = self.plan.global.as_ref().map(|_| match &session.global {
            Some(Ok(())) => Verify::Passed,
            Some(Err(site)) => Verify::Failed(Failure::Rejected, at(site)),
            None => Verify::NotRun,
        });
        (ends, verify)
    }

    /// The ends of a session that an entry ended for every role.
    fn cut(
        &self,
        entries: &[Entry],
        messages: &[Carried],
        (role, failure, at): (Option<usize>, Failure, Span),
    ) -> (Vec<End>, Option<Verify>) {
        let s = &self.plan.sequence;
        let ends = (0..s.roles.len())
            .map(|id| {
                if role == Some(id) {
                    return End::Failed(failure, at);
                }
                let own = |entry: &&Entry| {
                    (entry.transition)
                        .is_some_and(|transition| s.transitions[transition].role == id)
                };
                let ran = || entries.iter().filter(own);
                if let Some(Err((failure, at))) = ran().next_back().map(|entry| &entry.outcome) {
                    return End::Failed(*failure, *at);
                }
                let mut left = s
                    .transitions
                    .iter()
                    .filter(|t| t.role == id)
                    .skip(ran().count());
                let Some(next) = left.next() else {
                    return if self.has_verify(id) {
                        End::Accepted
                    } else {
                        End::Finished
                    };
                };
                let lost = (next.receives.iter()).find(|&&message| {
                    messages[message].sent.is_some() && messages[message].delivered.is_none()
                });
                lost.map_or(End::Stopped, |&message| End::Waiting(message))
            })
            .collect();
        let verify = self.plan.global.as_ref().map(|_| match role {
            None => Verify::Failed(failure, at),
            Some(_) => Verify::NotRun,
        });
        (ends, verify)
    }

    /// Whether the code on which attacks were replayed has the same roles and messages.
    fn matches(&self, g: &Generated) -> bool {
        let written = |name: &str| {
            let mut name = name.to_string();
            as_written(&mut name);
            name
        };
        let direct = self.direct;
        g.roles.len() == direct.roles.len()
            && g.messages.len() == direct.messages.len()
            && (g.roles.iter().zip(&direct.roles)).all(|(a, b)| written(&a.name) == b.name)
            && (g.messages.iter().zip(&direct.messages)).all(|(a, b)| written(&a.var) == b.var)
    }

    /// The draws of the session that an attack breaks, by their numbers.
    fn drawn(&self, g: &Generated, trace: &AttackTrace) -> HashMap<(usize, usize), Vec<u8>> {
        let session = match &trace.claim {
            AttackClaim::SecrecyDerived { session, .. } => session.unwrap_or(0),
            AttackClaim::AgreementViolated { session, .. }
            | AttackClaim::SoundnessForged { session, .. } => *session,
            AttackClaim::NoExtractor { .. } => 0,
        };
        let mut draws = TraceDraws::new(trace);
        if g.draws.len() != self.direct.draws.len() {
            return HashMap::new();
        }
        (g.draws.iter().zip(&self.direct.draws).enumerate())
            .filter(|(_, (d, own))| slots_len(own.len) == 64 && d.len == own.len)
            .filter_map(|(draw, (d, _))| {
                let session = d.step.as_ref().map(|_| session);
                let slot = draws.draw(session, draw, d).ok()?;
                Some(((draw, 0), slot.to_vec()))
            })
            .collect()
    }

    /// Runs the sessions of an attack, or none if a role traps or lacks a draw.
    fn replay(
        &self,
        (g, artifacts, codes): (&Generated, &Artifacts, &[Arc<Code>]),
        trace: &AttackTrace,
        draws: usize,
        values: &mut dyn HostDraws,
        network: &mut dyn Network,
    ) -> Option<Run> {
        let mut host = Host::new(g, artifacts, self.profile.clone()).watched(Calls::new(
            artifacts,
            &self.spans(),
            codes,
        ));
        host.sessions = trace.sessions;
        let ran = host.run(values, network).ok()?;
        let calls = host.into_calls()?.calls;
        let state = |role: usize, slot: usize, out: &[u8]| {
            let name = &self.direct.roles[role].state[slot].name;
            let var = g.roles[role].state.iter().find(|var| {
                let mut written = var.name.clone();
                as_written(&mut written);
                written == *name
            })?;
            let len = g.backend.state_len(var.ty);
            Some(out.get(var.offset..var.offset + len)?.to_vec())
        };
        let mut setup = Vec::new();
        let mut sessions: Vec<_> = (ran.sessions.iter())
            .map(|session: &Session<AssertSite>| {
                let (ends, verify) =
                    self.ends(session, |site| Span::new(site.span.start, site.span.end));
                let transfers = (session.sent.iter().zip(&session.delivered))
                    .map(|(sent, delivered)| Transfer {
                        action: Action::Deliver,
                        carried: Carried {
                            sent: sent.clone(),
                            delivered: delivered.clone(),
                        },
                    })
                    .collect();
                SessionRun {
                    transfers,
                    entries: Vec::new(),
                    ends,
                    verify,
                }
            })
            .collect();
        for (step, call) in ran.steps.into_iter().zip(calls) {
            let gas = step.gas();
            let outcome = match (step.outcome, step.rejected) {
                (_, Some(site)) => {
                    let at = Span::new(site.span.start, site.span.end);
                    Err((Failure::Rejected, at))
                }
                (Outcome::Success { output, .. }, None) => Ok(output),
                _ => return None,
            };
            let entry = self.entry(call, gas, outcome, &state);
            match step.session {
                None => setup.push(entry),
                Some(session) => sessions.get_mut(session)?.entries.push(entry),
            }
        }
        Some(Run {
            draws,
            setup,
            sessions,
        })
    }

    /// What the attacker did to each message, as `trace` tells it.
    fn name_actions(&self, run: &mut Run, trace: &AttackTrace, g: &Generated) {
        let on_wire = |channel: &Channel| match channel {
            Channel::Wire { wire, .. } => Some(*wire),
            Channel::Known => None,
        };
        let wires: Vec<_> = g.messages.iter().map(|m| on_wire(&m.channel)).collect();
        let per_session = wires.iter().flatten().count();
        for event in &trace.wires {
            let wire = event.slot % per_session;
            let message = wires.iter().position(|w| *w == Some(wire));
            let session = run.sessions.get_mut(event.session);
            let Some((message, session)) = message.zip(session) else {
                continue;
            };
            session.transfers[message].action = match &event.action {
                _ if event.delivered.is_none() => Action::Drop,
                WireAction::Honest => Action::Deliver,
                WireAction::Replay { from_session } => Action::Replay(*from_session),
                WireAction::Chosen => Action::Choose,
                WireAction::Offset => Action::Alter,
                WireAction::Identity => Action::Identity,
                WireAction::Derived { description } => {
                    let mut text = description.clone();
                    as_written(&mut text);
                    Action::Derive(text)
                }
            };
        }
    }
}
