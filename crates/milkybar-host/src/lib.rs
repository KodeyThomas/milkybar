//! The session host: runs every role of a lowered protocol on the VM, one or more sessions in a
//! row, with the randomness and the network supplied by the caller. See the crate README.

mod network;
#[cfg(feature = "oracle")]
pub mod oracle;
pub mod replay;
pub mod report;

use std::collections::HashMap;
use std::sync::Mutex;

use milkybar_lang::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::{AssertSite, Call, Channel, EntryKind, Generated};
use milkybar_vm::{Outcome, Profile};

pub use network::{
    Delivery, Divergence, Draws, FaultNetwork, HonestNetwork, Network, Record, RecordingNetwork,
    RngDraws, ScriptedNetwork, SplitMix64, TraceDraws, wire_bytes,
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

/// A completed run: every call in order, the state after the role-level setup, and each
/// session's result.
#[derive(Debug, Clone, Default)]
pub struct Run {
    pub steps: Vec<Step>,
    pub setup: Session,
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
    /// Out of gas or a profile-limit trap.
    pub exhausted: bool,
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

/// Entry outcomes by symbol and arguments.
type Memo = Mutex<HashMap<(String, Vec<u8>), Outcome>>;

/// Runs a protocol's lowered roles. The role-level setup entries run once; each session then
/// runs every step and `verify` entry from the post-setup states, as `runtime::replay` and the
/// attack engine do.
pub struct Host<'a> {
    pub g: &'a Generated,
    pub artifacts: &'a Artifacts,
    pub profile: Profile,
    /// Sessions per run; [`Generated::sessions`] gives the protocol's own.
    pub sessions: usize,
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    /// The entry holding each generated `assert`, by [`AssertSite::line`].
    assert_entry: HashMap<usize, &'a str>,
    /// Per entry, the [`Generated::source`] line that first reads each of its draws.
    draw_lines: HashMap<&'a str, Vec<Option<usize>>>,
    /// With [`Host::memoized`]: each entry's outcome by its arguments.
    memo: Option<Memo>,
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
                let site = g.assert_at(milkybar_proto::program_line(&artifacts.source, t.span))?;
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
            draw_lines: draw_lines(g),
            memo: None,
        }
    }

    /// Cache every entry's outcome by its arguments, so runs that share a prefix (as a fuzzer's
    /// do) execute it once. Entries are pure functions of their arguments.
    pub fn memoized(mut self) -> Host<'a> {
        self.memo = Some(Mutex::default());
        self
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
        let mut rand = Rand {
            g,
            eager: draws.whole_session(),
            draws,
            slots: vec![[0u8; 64]; g.draws.len()],
        };
        let mut setup = Session {
            states: vec![None; n],
            sent: vec![None; g.messages.len()],
            delivered: vec![None; g.messages.len()],
            aborted: vec![None; n],
            accepted: vec![false; n],
            global: None,
        };
        let is_setup =
            |c: &&Call| matches!(g.roles[c.role].entries[c.entry].kind, EntryKind::Setup(_));
        rand.begin(None)?;
        for call in g.schedule.iter().filter(is_setup) {
            self.call(None, call, &mut rand, &mut setup, net, &mut run)?;
        }
        run.setup = setup.clone();
        // Each role's `state` fields persist from session to session: an entry loads them from
        // the role's store and one that completes stores them back (WS20 part b).
        let persistent: Vec<Vec<(usize, usize)>> = (g.roles.iter())
            .map(|r| {
                (r.state.iter().filter(|v| v.persistent))
                    .map(|v| (v.offset, v.offset + g.backend.state_len(v.ty)))
                    .collect()
            })
            .collect();
        let mut store = setup.states.clone();
        let copy = |from: &[u8], to: &mut [u8], ranges: &[(usize, usize)]| {
            for &(i, j) in ranges {
                to[i..j].copy_from_slice(&from[i..j]);
            }
        };
        for s in 0..self.sessions {
            rand.begin(Some(s))?;
            let mut session = setup.clone();
            for call in g.schedule.iter().filter(|c| !is_setup(c)) {
                let r = call.role;
                if let (Some(saved), Some(state)) = (&store[r], &mut session.states[r]) {
                    copy(saved, state, &persistent[r]);
                }
                self.call(Some(s), call, &mut rand, &mut session, net, &mut run)?;
                if session.aborted[r].is_none()
                    && let (Some(state), Some(saved)) = (&session.states[r], &mut store[r])
                {
                    copy(state, saved, &persistent[r]);
                }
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
        rand: &mut Rand,
        s: &mut Session,
        net: &mut dyn Network,
        run: &mut Run,
    ) -> Result<(), Unknown> {
        let (role, e) = (
            &self.g.roles[call.role],
            &self.g.roles[call.role].entries[call.entry],
        );
        if s.aborted[call.role].is_none()
            && let Some(missing) = e.inbox.iter().find(|m| s.delivered[m.message].is_none())
        {
            s.aborted[call.role] = Some(Abort::Blocked(missing.message));
        }
        if s.aborted[call.role].is_some() {
            self.inject(session, call, s, net);
            return Ok(());
        }
        let inbox: Vec<u8> = e
            .inbox
            .iter()
            .flat_map(|m| s.delivered[m.message].clone().unwrap_or_default())
            .collect();
        let (rand, missing) = rand.take(session, &e.draws);
        let state = s.states[call.role].clone().unwrap_or_default();
        let args = [
            (e.takes_state, &state[..]),
            (!inbox.is_empty(), &inbox),
            (!rand.is_empty(), &rand),
        ];
        let args: Vec<&[u8]> = args.iter().filter(|a| a.0).map(|a| a.1).collect();
        let step = self.execute(session, Some(call.role), &e.symbol, &args)?;
        // A draw the source lacks is fine only if the entry stopped at an `assert` before reading
        // it, as `runtime::replay` stops a role before its later bindings.
        if let Some((k, reason)) = missing {
            let read = self.draw_lines.get(e.symbol.as_str()).and_then(|l| l[k]);
            let stopped_before = |site: &AssertSite| read.is_some_and(|line| site.line < line);
            if !step.rejected.as_ref().is_some_and(stopped_before) {
                return Err(self.unknown(&step, reason));
            }
        }
        match (&step.outcome, &step.rejected) {
            (_, Some(site)) => {
                s.aborted[call.role] = Some(Abort::Rejected(site.clone()));
                self.inject(session, call, s, net);
            }
            _ if e.kind == EntryKind::Verify => s.accepted[call.role] = true,
            (Outcome::Success { output, .. }, None) => {
                if output.len() != role.state_len + e.outbox_len {
                    return Err(self.unknown(&step, format!("result is {} bytes", output.len())));
                }
                for slot in &e.outbox {
                    let m = &self.g.messages[slot.message];
                    let at = role.state_len + slot.offset;
                    let len = self.g.backend.wire_len(m.ty);
                    let bytes = &output[at..at + len];
                    s.sent[slot.message] = Some(bytes.to_vec());
                    s.delivered[slot.message] = match (&m.channel, session) {
                        // A delivery of another length than the slot's is
                        // dropped, so its receiver stops, as `Value::transmit`
                        // has it.
                        (Channel::Wire { .. }, Some(session)) => {
                            match net.deliver(session, slot.message, bytes) {
                                Delivery::Deliver(b) => Some(b).filter(|b| b.len() == len),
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

    /// A stopped role sends nothing, but the network may deliver in its name.
    fn inject(&self, session: Option<usize>, call: &Call, s: &mut Session, net: &mut dyn Network) {
        let Some(session) = session else { return };
        for slot in &self.g.roles[call.role].entries[call.entry].outbox {
            let m = &self.g.messages[slot.message];
            if let Channel::Wire { .. } = m.channel {
                let len = self.g.backend.wire_len(m.ty);
                s.delivered[slot.message] =
                    net.inject(session, slot.message).filter(|b| b.len() == len);
            }
        }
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
        let memo = self
            .memo
            .as_ref()
            .map(|m| (m, (symbol.to_string(), args.concat())));
        let cached = memo
            .as_ref()
            .and_then(|(m, key)| m.lock().ok()?.get(key).cloned());
        step.outcome = match cached {
            Some(outcome) => outcome,
            None => {
                let outcome = set
                    .artifact
                    .execute(manifest.function_index, &words, &self.profile)
                    .map_err(|e| self.unknown(&step, format!("{e:?}")))?;
                if let Some((m, key)) = memo {
                    m.lock().map(|mut m| m.insert(key, outcome.clone())).ok();
                }
                outcome
            }
        };
        let source = &self.artifacts.source;
        match &step.outcome {
            Outcome::Success { .. } => Ok(step),
            Outcome::Revert { output, origin, .. } => {
                let site = manifest
                    .rejection_tag_from_output(*origin, output)
                    .and_then(|t| {
                        self.g
                            .assert_at(milkybar_proto::program_line(source, t.span))
                    });
                step.rejected = Some(site.cloned().ok_or_else(|| {
                    self.unknown(&step, "REVERT without a protocol assert".into())
                })?);
                Ok(step)
            }
            Outcome::Trap { pc, .. } => {
                let mut unknown = self.unknown(&step, step.outcome.to_string());
                unknown.line = span_at(set, *pc)
                    .map(|span| milkybar_proto::program_line(source, span))
                    .filter(|&line| line > 0);
                unknown.exhausted = step.outcome.is_exhaustion();
                Err(unknown)
            }
            Outcome::OutOfGas { .. } => Err(Unknown {
                exhausted: true,
                ..self.unknown(&step, step.outcome.to_string())
            }),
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
            exhausted: false,
        }
    }
}

/// The draws of a run. An eager source ([`Draws::whole_session`]) gives every draw of a session
/// at its start, in [`Generated::draws`] order; otherwise each draw is taken when its entry runs,
/// so a binding a stopped role never reaches takes nothing.
struct Rand<'a> {
    g: &'a Generated,
    draws: &'a mut dyn Draws,
    eager: bool,
    slots: Vec<[u8; 64]>,
}

impl Rand<'_> {
    fn get(&mut self, session: Option<usize>, i: usize) -> Result<[u8; 64], String> {
        self.draws.draw(session, i, &self.g.draws[i])
    }

    /// Start the setup (`None`) or a session: an eager source gives all its draws now.
    fn begin(&mut self, session: Option<usize>) -> Result<(), Unknown> {
        if !self.eager {
            return Ok(());
        }
        for i in 0..self.g.draws.len() {
            let d = &self.g.draws[i];
            if d.step.is_some() == session.is_some() {
                self.slots[i] = self.get(session, i).map_err(|reason| Unknown {
                    role: d.role.clone(),
                    symbol: format!("random {}", d.var),
                    session,
                    line: None,
                    reason,
                    exhausted: false,
                })?;
            }
        }
        Ok(())
    }

    /// The `rand` argument of an entry that is about to run and, from a lazy source, its first
    /// missing draw (position in the entry, reason), which reads as zeros.
    fn take(
        &mut self,
        session: Option<usize>,
        draws: &[usize],
    ) -> (Vec<u8>, Option<(usize, String)>) {
        let mut missing = None;
        if !self.eager {
            for (k, &i) in draws.iter().enumerate() {
                self.slots[i] = self.get(session, i).unwrap_or_else(|reason| {
                    missing.get_or_insert((k, reason));
                    [0; 64]
                });
            }
        }
        (draws.iter().flat_map(|&i| self.slots[i]).collect(), missing)
    }
}

/// Per entry, the line of [`Generated::source`] that first reads each draw: the generated code
/// copies draw `k` into `rnd_k` at the top of the entry and reads it where the binding is.
fn draw_lines(g: &Generated) -> HashMap<&str, Vec<Option<usize>>> {
    let lines: Vec<&str> = g.source.lines().collect();
    let reads = |line: &str, name: &str| {
        !line.contains("let mut rnd_")
            && !line.contains("= rand[")
            && line
                .match_indices(name)
                .any(|(at, _)| !line[at + name.len()..].starts_with(|c: char| c.is_ascii_digit()))
    };
    let entries = g.roles.iter().flat_map(|r| &r.entries);
    entries
        .map(|e| {
            let head = format!("fn {}(", e.symbol);
            let start = lines.iter().position(|l| l.starts_with(&head));
            let first_read = |k: usize| {
                let name = format!("rnd_{k}");
                let at = lines[start? + 1..]
                    .iter()
                    .take_while(|l| !l.starts_with('}'))
                    .position(|l| reads(l, &name))?;
                Some(start? + 2 + at)
            };
            (
                e.symbol.as_str(),
                (0..e.draws.len()).map(first_read).collect(),
            )
        })
        .collect()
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
