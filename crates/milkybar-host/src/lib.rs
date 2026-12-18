//! The session host: runs every role of a lowered protocol on the VM, one or more sessions in a
//! row, with the randomness and the network supplied by the caller. See the crate README.

mod network;
pub mod report;

use std::collections::HashMap;

use milkybar_core::ast::Protocol;
use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::{AssertSite, Call, Channel, EntryKind, Generated};
use milkybar_vm::{Outcome, Profile};

pub use network::{
    Delivery, Draws, FaultNetwork, HonestNetwork, Network, Record, RecordingNetwork, RngDraws,
    ScriptedNetwork, SplitMix64, TraceDraws,
};

/// One VM call: an entry of a role (`role` is `None` for the global `verify`) in a session
/// (`None` for the role-level setup, which runs once).
#[derive(Debug, Clone)]
pub struct Step {
    pub session: Option<usize>,
    pub role: Option<usize>,
    pub symbol: String,
    pub outcome: Outcome,
    /// The failing `assert` of a `REVERT`.
    pub rejected: Option<AssertSite>,
}

impl Step {
    pub fn gas(&self) -> u64 {
        self.outcome.gas_used()
    }
}

/// A completed run: every call in order, and each session's result.
#[derive(Debug, Clone, Default)]
pub struct Run {
    pub steps: Vec<Step>,
    pub sessions: Vec<Session>,
}

impl Run {
    pub fn gas(&self) -> u64 {
        self.steps.iter().map(Step::gas).sum()
    }

    /// The call of `symbol` in `session`, if it ran (setup entries have no session).
    pub fn step(&self, session: Option<usize>, symbol: &str) -> Option<&Step> {
        self.steps
            .iter()
            .find(|s| s.session == session && s.symbol == symbol)
    }
}

/// A trap, exhaustion or harness error: the run proves nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    /// The role, or `verify` for the global block.
    pub role: String,
    pub symbol: String,
    pub session: Option<usize>,
    /// 1-based line of [`Generated::program`] (the `<Protocol>.mb` `milkybar compile` writes).
    pub line: Option<usize>,
    pub reason: String,
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UNKNOWN: role {}, entry {}", self.role, self.symbol)?;
        if let Some(s) = self.session {
            write!(f, ", session {s}")?;
        }
        if let Some(line) = self.line {
            write!(f, ", generated line {line}")?;
        }
        write!(f, ": {}", self.reason)
    }
}

/// The session count of a protocol's `threat` block: the largest per-role count, 1 without one.
/// The attack engine runs every role in every session the same way.
pub fn threat_sessions(proto: &Protocol) -> usize {
    proto.threat.as_ref().map_or(1, |t| {
        t.sessions
            .iter()
            .map(|(_, n)| *n as usize)
            .max()
            .unwrap_or(1)
    })
}

/// Runs a protocol's lowered roles. The role-level setup entries run once; each session then
/// runs every step and `verify` entry from the post-setup states, as `runtime::replay` and the
/// attack engine do.
pub struct Host<'a> {
    pub g: &'a Generated,
    pub artifacts: &'a Artifacts,
    pub profile: Profile,
    /// Sessions per run; [`threat_sessions`] gives the protocol's own.
    pub sessions: usize,
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    /// The entry holding each generated `assert`, by [`AssertSite::line`].
    assert_entry: HashMap<usize, &'a str>,
}

impl<'a> Host<'a> {
    pub fn new(g: &'a Generated, artifacts: &'a Artifacts, profile: Profile) -> Host<'a> {
        let entries = artifacts
            .all()
            .flat_map(|set| {
                set.entries
                    .iter()
                    .map(move |m| (m.symbol.as_str(), (set, m)))
            })
            .collect();
        let assert_entry = artifacts
            .all()
            .flat_map(|set| &set.rejection_tags)
            .filter_map(|t| {
                let site = g.assert_at(t.span.line_col(&artifacts.source).0)?;
                Some((site.line, t.function.as_str()))
            })
            .collect();
        Host {
            g,
            artifacts,
            profile,
            sessions: 1,
            entries,
            assert_entry,
        }
    }

    /// The entry whose body holds the generated `assert` at `site`.
    pub fn entry_of(&self, site: &AssertSite) -> Option<&'a str> {
        self.assert_entry.get(&site.line).copied()
    }

    /// Run the setup once and then [`Host::sessions`] sessions. Any trap or exhaustion aborts the
    /// whole run as [`Unknown`].
    pub fn run(&self, draws: &mut dyn Draws, net: &mut dyn Network) -> Result<Run, Unknown> {
        let (g, n) = (self.g, self.g.roles.len());
        let mut run = Run::default();
        let mut slots = vec![[0u8; 64]; g.draws.len()];
        let mut setup = Session {
            states: vec![None; n],
            sent: vec![None; g.messages.len()],
            delivered: vec![None; g.messages.len()],
            aborted: vec![None; n],
            accepted: vec![false; n],
            global: None,
        };
        let draw = |slots: &mut [[u8; 64]], draws: &mut dyn Draws, session: Option<usize>| {
            for (i, d) in g.draws.iter().enumerate() {
                if d.step.is_some() == session.is_some() {
                    slots[i] = draws.draw(session, i, d).map_err(|reason| Unknown {
                        role: d.role.clone(),
                        symbol: format!("random {}", d.var),
                        session,
                        line: None,
                        reason,
                    })?;
                }
            }
            Ok(())
        };
        let is_setup =
            |c: &&Call| matches!(g.roles[c.role].entries[c.entry].kind, EntryKind::Setup(_));
        draw(&mut slots, draws, None)?;
        for call in g.schedule.iter().filter(is_setup) {
            self.call(None, call, &slots, &mut setup, net, &mut run)?;
        }
        for s in 0..self.sessions {
            draw(&mut slots, draws, Some(s))?;
            let mut session = setup.clone();
            for call in g.schedule.iter().filter(|c| !is_setup(c)) {
                self.call(Some(s), call, &slots, &mut session, net, &mut run)?;
            }
            self.global(s, &mut session, &mut run)?;
            run.sessions.push(session);
        }
        Ok(run)
    }

    /// One role entry: its state, delivered inbox and draws in, its state and outbox out.
    fn call(
        &self,
        session: Option<usize>,
        call: &Call,
        slots: &[[u8; 64]],
        s: &mut Session,
        net: &mut dyn Network,
        run: &mut Run,
    ) -> Result<(), Unknown> {
        let (role, e) = (
            &self.g.roles[call.role],
            &self.g.roles[call.role].entries[call.entry],
        );
        if s.aborted[call.role].is_some() {
            return Ok(());
        }
        if let Some(missing) = e.inbox.iter().find(|m| s.delivered[m.message].is_none()) {
            s.aborted[call.role] = Some(Abort::Blocked(missing.message));
            return Ok(());
        }
        let inbox: Vec<u8> = e
            .inbox
            .iter()
            .flat_map(|m| s.delivered[m.message].clone().unwrap_or_default())
            .collect();
        let rand: Vec<u8> = e.draws.iter().flat_map(|&d| slots[d]).collect();
        let state = s.states[call.role].clone().unwrap_or_default();
        let args = [
            (e.takes_state, &state[..]),
            (!inbox.is_empty(), &inbox),
            (!rand.is_empty(), &rand),
        ];
        let args: Vec<&[u8]> = args.iter().filter(|a| a.0).map(|a| a.1).collect();
        let step = self.execute(session, Some(call.role), &e.symbol, &args)?;
        match (&step.outcome, &step.rejected) {
            (_, Some(site)) => s.aborted[call.role] = Some(Abort::Rejected(site.clone())),
            _ if e.kind == EntryKind::Verify => s.accepted[call.role] = true,
            (Outcome::Success { output, .. }, None) => {
                if output.len() != role.state_len + e.outbox_len {
                    return Err(self.unknown(&step, format!("result is {} bytes", output.len())));
                }
                for slot in &e.outbox {
                    let m = &self.g.messages[slot.message];
                    let at = role.state_len + slot.offset;
                    let bytes = &output[at..at + m.ty.wire_len()];
                    s.sent[slot.message] = Some(bytes.to_vec());
                    s.delivered[slot.message] = match (&m.channel, session) {
                        (Channel::Wire { .. }, Some(session)) => {
                            match net.deliver(session, slot.message, bytes) {
                                Delivery::Deliver(b) => Some(b),
                                Delivery::Drop => None,
                            }
                        }
                        // A `knows` import is not on the wire: the network never sees it.
                        _ => Some(bytes.to_vec()),
                    };
                }
                s.states[call.role] = Some(output[..role.state_len].to_vec());
            }
            _ => unreachable!("execute returns only success or a rejection"),
        }
        run.steps.push(step);
        Ok(())
    }

    /// The global `verify` block over the final states of the roles it reads, if none aborted.
    fn global(&self, session: usize, s: &mut Session, run: &mut Run) -> Result<(), Unknown> {
        let Some(gv) = &self.g.global_verify else {
            return Ok(());
        };
        let states: Option<Vec<&[u8]>> = gv
            .roles
            .iter()
            .map(|&r| {
                s.aborted[r]
                    .is_none()
                    .then_some(s.states[r].as_deref())
                    .flatten()
            })
            .collect();
        let Some(states) = states else {
            return Ok(());
        };
        let step = self.execute(Some(session), None, &gv.symbol, &states)?;
        s.global = Some(step.rejected.clone().map_or(Ok(()), Err));
        run.steps.push(step);
        Ok(())
    }

    /// Execute an entry: a success or a `REVERT` with a known `assert`, anything else is
    /// [`Unknown`].
    fn execute(
        &self,
        session: Option<usize>,
        role: Option<usize>,
        symbol: &str,
        args: &[&[u8]],
    ) -> Result<Step, Unknown> {
        let mut step = Step {
            session,
            role,
            symbol: symbol.to_string(),
            outcome: Outcome::OutOfGas { gas_used: 0 },
            rejected: None,
        };
        let (set, manifest) = *self
            .entries
            .get(symbol)
            .ok_or_else(|| self.unknown(&step, "no artifact".into()))?;
        let byte = |b: &u8| Value::Int(U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest
            .encode_args(&values)
            .map_err(|e| self.unknown(&step, format!("{e:?}")))?;
        step.outcome = set
            .artifact
            .execute(manifest.function_index, &words, &self.profile)
            .map_err(|e| self.unknown(&step, format!("{e:?}")))?;
        let source = &self.artifacts.source;
        match &step.outcome {
            Outcome::Success { .. } => Ok(step),
            Outcome::Revert { output, .. } => {
                let site = manifest
                    .rejection_tag_from_output(output)
                    .and_then(|t| self.g.assert_at(t.span.line_col(source).0));
                step.rejected = Some(site.cloned().ok_or_else(|| {
                    self.unknown(&step, "REVERT without a protocol assert".into())
                })?);
                Ok(step)
            }
            Outcome::Trap { pc, .. } => {
                let mut unknown = self.unknown(&step, step.outcome.to_string());
                unknown.line = span_at(set, *pc).map(|span| span.line_col(source).0);
                Err(unknown)
            }
            Outcome::OutOfGas { .. } => Err(self.unknown(&step, step.outcome.to_string())),
        }
    }

    fn unknown(&self, step: &Step, reason: String) -> Unknown {
        Unknown {
            role: step
                .role
                .map_or("verify".into(), |r| self.g.roles[r].name.clone()),
            symbol: step.symbol.clone(),
            session: step.session,
            line: None,
            reason,
        }
    }
}

/// The source span recorded at a trap `pc`, or the nearest one before it in the same function
/// (as `milkybar_lower::Lowered::span_at`).
fn span_at(set: &LoweredSet, pc: u32) -> Option<milkybar_lang::Span> {
    let function = set.functions.iter().find_map(|f| {
        let start = set.artifact.funcs()[f.vm_index].entry_pc;
        (pc >= start && pc < set.artifact.region_end(f.vm_index)).then_some(f.vm_index)
    })?;
    set.source_map
        .iter()
        .filter(|p| p.function == function && p.pc <= pc)
        .max_by_key(|p| (p.pc, p.span.start))
        .map(|p| p.span)
}
