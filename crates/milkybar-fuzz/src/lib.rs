//! The implementation-level attacker: a structure-aware fuzzer that mutates the wire messages one
//! role receives and checks the role's lowered code against the reference runtime and itself. See
//! the crate README.

pub mod mutate;
pub mod script;
mod timing;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use milkybar_core::ast::Protocol;
use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_core::runtime::{self, Replay};
use milkybar_core::term::Value;
use milkybar_host::{Delivery, Draws, HonestNetwork, Host, Network, Run, SplitMix64, wire_bytes};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::Session;
use milkybar_proto::{Channel, Draw, EntryKind, Generated, Ty};
use milkybar_vm::Profile;
use rand_core::RngCore;

/// A finding class; each is reported separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// The VM role accepts what the reference runtime rejects, or the reverse.
    Divergence,
    /// Two byte-distinct messages are both accepted and decode to the same values.
    Malleability,
    /// Attacker input makes an entry trap instead of `REVERT`.
    Crash,
    /// Attacker input runs out of gas, or raises an entry's gas past `k` times its honest cost.
    Exhaustion,
    /// The gas of a rejection depends on which secret-dependent check failed.
    Timing,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::Divergence => "acceptance divergence",
            Class::Malleability => "malleability",
            Class::Crash => "crash on attacker input",
            Class::Exhaustion => "resource exhaustion",
            Class::Timing => "timing signal",
        }
    }
}

/// One mutated delivery: message `message` (an index into [`Generated::messages`]) arrives as
/// `bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub message: usize,
    pub op: String,
    pub bytes: Vec<u8>,
}

/// A test case: honest session `session` of the pool with some deliveries replaced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub session: usize,
    pub fields: Vec<Field>,
}

/// What a case showed: its finding, if any, and whether the role accepted.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub class: Class,
    /// Identifies the finding up to the fields mutated (entry, line or direction).
    pub site: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub class: Class,
    pub summary: String,
    /// The minimised case, or for a timing signal the cases whose gas differs.
    pub cases: Vec<Case>,
}

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub cases: usize,
    pub accepted: usize,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub role: String,
    pub seed: u64,
    /// Honest sessions to mutate and to replay fields from (at least 2).
    pub sessions: usize,
    /// The resource-exhaustion factor `k` over the honest gas of an entry.
    pub gas_factor: u64,
}

impl Config {
    pub fn new(role: &str, seed: u64) -> Config {
        Config {
            role: role.to_string(),
            seed,
            sessions: 4,
            gas_factor: 4,
        }
    }
}

/// The result of running one case on the VM and the reference runtime.
#[derive(Debug, Clone)]
pub struct Trial {
    pub verdict: Option<Verdict>,
    /// The VM role finished and every `verify` of it accepted.
    pub accepted: bool,
    /// The reference runtime's acceptance, where it gives one.
    pub reference: Option<bool>,
    /// A rejection by the role's `verify` entry: the failing assert (a line of
    /// [`Generated::program`]) and the entry's gas.
    pub rejection: Option<(usize, u64)>,
}

/// One honest session: its run and the draws that produced it, labelled as the runtime expects.
struct Honest {
    run: Run,
    draws: Vec<(String, Value)>,
}

impl Honest {
    fn session(&self) -> &Session {
        &self.run.sessions[0]
    }
}

pub struct Fuzzer<'a> {
    proto: &'a Protocol,
    g: &'a Generated,
    host: Host<'a>,
    config: Config,
    role: usize,
    /// The wire messages the role receives: the fields to mutate.
    pub targets: Vec<usize>,
    verify: Option<&'a str>,
    honest: Vec<Honest>,
    /// The largest honest gas of each entry.
    baseline: HashMap<String, u64>,
    /// Generated lines of the role's `verify` asserts that read one of its secrets.
    secret_lines: BTreeSet<usize>,
}

impl<'a> Fuzzer<'a> {
    /// Run the honest sessions every case starts from. Fails if one does not accept, or if the
    /// reference runtime and the VM disagree on its wire bytes (then no oracle can be trusted).
    pub fn new(
        proto: &'a Protocol,
        g: &'a Generated,
        artifacts: &'a Artifacts,
        profile: Profile,
        config: Config,
    ) -> Result<Fuzzer<'a>, String> {
        let role = g
            .roles
            .iter()
            .position(|r| r.name == config.role)
            .ok_or_else(|| format!("no role `{}`", config.role))?;
        let targets: Vec<usize> = (0..g.messages.len())
            .filter(|&m| {
                g.messages[m].to == config.role
                    && matches!(g.messages[m].channel, Channel::Wire { .. })
            })
            .collect();
        if targets.is_empty() {
            return Err(format!("role {} receives no wire message", config.role));
        }
        let verify = g.roles[role]
            .entries
            .iter()
            .find(|e| e.kind == EntryKind::Verify)
            .map(|e| e.symbol.as_str());
        let host = Host::new(g, artifacts, profile).memoized();
        let secret_lines = timing::secret_lines(g, &host, verify);
        let mut fuzzer = Fuzzer {
            proto,
            g,
            host,
            config,
            role,
            targets,
            verify,
            honest: Vec::new(),
            baseline: HashMap::new(),
            secret_lines,
        };
        for s in 0..fuzzer.config.sessions.max(2) {
            let honest = fuzzer.honest(s)?;
            for step in &honest.run.steps {
                let gas = fuzzer.baseline.entry(step.symbol.clone()).or_default();
                *gas = step.gas().max(*gas);
            }
            fuzzer.honest.push(honest);
        }
        Ok(fuzzer)
    }

    fn honest(&self, session: usize) -> Result<Honest, String> {
        let mut draws = PoolDraws::new(self.group(), self.config.seed, session);
        let run = self
            .host
            .run(&mut draws, &mut HonestNetwork)
            .map_err(|u| format!("honest session {session}: {u}"))?;
        if !run.sessions[0].all_accepted(self.g) {
            return Err(format!("honest session {session} does not accept"));
        }
        let draws = draws.labels;
        let plan = Replay {
            sessions: 1,
            draws: draws.clone(),
            deliveries: BTreeMap::new(),
        };
        let report = runtime::replay(self.proto, &plan).map_err(|d| d.message)?;
        let agrees = self.g.messages.iter().enumerate().all(|(m, msg)| {
            let Channel::Wire { wire, .. } = msg.channel else {
                return true;
            };
            let reference = report.wire.get(wire).and_then(|w| wire_bytes(&w.sent));
            reference.is_some() && reference == run.sessions[0].sent[m]
        });
        if !agrees {
            return Err(format!(
                "honest session {session}: the reference runtime sends other wire bytes than the VM"
            ));
        }
        Ok(Honest { run, draws })
    }

    pub fn generated(&self) -> &'a Generated {
        self.g
    }

    fn group(&self) -> GroupId {
        self.g.backend.profile.group
    }

    /// The honest bytes of message `m` in pool session `session`.
    pub fn sent(&self, session: usize, m: usize) -> &[u8] {
        self.honest[session].session().sent[m]
            .as_deref()
            .expect("an honest session sends every message")
    }

    /// `step.var` of a wire message.
    pub fn label(&self, m: usize) -> String {
        let msg = &self.g.messages[m];
        match &msg.channel {
            Channel::Wire { step, .. } => format!("{step}.{}", msg.var),
            Channel::Known => msg.var.clone(),
        }
    }

    /// The honest gas of each entry the role and its peers run, largest over the pool.
    pub fn baseline(&self) -> &HashMap<String, u64> {
        &self.baseline
    }

    /// Run `cases` on every core and return their trials, in order.
    pub fn trials(&self, cases: &[Case]) -> Vec<Trial> {
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
        let mut out: Vec<(usize, Trial)> = std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|t| {
                    s.spawn(move || {
                        (t..cases.len())
                            .step_by(threads)
                            .map(|i| (i, self.trial(&cases[i])))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            workers
                .into_iter()
                .flat_map(|w| w.join().expect("a fuzz worker panicked"))
                .collect()
        });
        out.sort_by_key(|(i, _)| *i);
        out.into_iter().map(|(_, t)| t).collect()
    }

    /// Run one case on the VM and the reference runtime, and apply every per-case oracle.
    pub fn trial(&self, case: &Case) -> Trial {
        let mut draws = PoolDraws::new(self.group(), self.config.seed, case.session);
        let mut net = Mutating(&case.fields);
        let reference = self.reference(case);
        let mut trial = Trial {
            verdict: None,
            accepted: false,
            reference,
            rejection: None,
        };
        let run = match self.host.run(&mut draws, &mut net) {
            Ok(run) => run,
            Err(u) => {
                let line = u
                    .line
                    .map_or(String::new(), |l| format!(" at generated line {l}"));
                let at = format!("{} entry {}{line}", u.role, u.symbol);
                trial.verdict = Some(Verdict {
                    class: if u.exhausted {
                        Class::Exhaustion
                    } else {
                        Class::Crash
                    },
                    summary: format!("{}: {}", at, u.reason),
                    site: at,
                });
                return trial;
            }
        };
        let session = &run.sessions[0];
        trial.accepted = session.aborted[self.role].is_none()
            && (self.verify.is_none() || session.accepted[self.role]);
        trial.rejection = self
            .verify
            .and_then(|v| run.step(Some(0), v))
            .and_then(|s| Some((program_line(self.g, s.rejected.as_ref()?.line), s.gas())));
        let k = self.config.gas_factor;
        let heavy = run.steps.iter().find(|s| {
            self.baseline
                .get(&s.symbol)
                .is_some_and(|&b| s.gas() > k * b)
        });
        let honest = self.honest[case.session].session();
        trial.verdict = if let Some(s) = heavy {
            Some(Verdict {
                class: Class::Exhaustion,
                site: format!("entry {}", s.symbol),
                summary: format!(
                    "entry {} uses {} gas, over {k} times its honest {}",
                    s.symbol,
                    s.gas(),
                    self.baseline[&s.symbol]
                ),
            })
        } else if trial.accepted && session.states[self.role] == honest.states[self.role] {
            Some(Verdict {
                class: Class::Malleability,
                site: String::new(),
                summary: format!(
                    "role {} accepts byte-distinct messages that decode to the honest values",
                    self.config.role
                ),
            })
        } else if trial.reference.is_some_and(|d| d != trial.accepted) {
            let (vm, rt) = if trial.accepted {
                ("accepts", "rejects")
            } else {
                ("rejects", "accepts")
            };
            let summary = format!(
                "the VM role {} {vm} where the reference runtime {rt}",
                self.config.role
            );
            Some(Verdict {
                class: Class::Divergence,
                site: vm.into(),
                summary,
            })
        } else {
            None
        };
        trial
    }

    /// Whether the reference runtime's role accepts the case: an undecodable field is a rejection,
    /// otherwise the runtime replays the session with the decoded values delivered. `None` for a
    /// role without a `verify` block (the runtime reports no acceptance for it) or a runtime
    /// error.
    fn reference(&self, case: &Case) -> Option<bool> {
        let mut deliveries = BTreeMap::new();
        for f in &case.fields {
            let m = &self.g.messages[f.message];
            let Channel::Wire { wire, .. } = m.channel else {
                return None;
            };
            let Some(value) = decode(self.group(), m.ty, &f.bytes) else {
                return Some(false);
            };
            deliveries.insert(wire, Some(value));
        }
        self.verify?;
        let plan = Replay {
            sessions: 1,
            draws: self.honest[case.session].draws.clone(),
            deliveries,
        };
        let report = runtime::replay(self.proto, &plan).ok()?;
        Some(report.accepted[0].contains(&self.config.role))
    }

    /// `n` cases: a sweep of every deterministic candidate, swap and replay over the targets,
    /// then random cases of one or two fields, all derived from the seed.
    pub fn cases(&self, n: usize) -> Vec<Case> {
        let mut rng = SplitMix64(mix(self.config.seed, u64::MAX));
        let one = |m: usize, (op, bytes): (String, Vec<u8>)| Case {
            session: 0,
            fields: vec![Field {
                message: m,
                op,
                bytes,
            }],
        };
        let mut sweep: Vec<Case> = Vec::new();
        for &m in &self.targets {
            let ty = self.g.messages[m].ty;
            sweep.extend(
                mutate::fixed(self.group(), ty, self.sent(0, m))
                    .into_iter()
                    .map(|c| one(m, c)),
            );
            sweep.push(one(m, self.replay(m, 0, 1)));
            for &other in self.targets.iter().filter(|&&o| o > m) {
                if self.g.messages[other].ty == ty {
                    let mut swap = one(m, self.replay(other, 0, 0));
                    swap.fields.push(self.field(other, self.replay(m, 0, 0)));
                    sweep.push(swap);
                }
            }
        }
        let random = std::iter::repeat_with(|| self.random(&mut rng));
        sweep
            .into_iter()
            .chain(random)
            .filter(|c| !self.is_noop(c))
            .take(n)
            .collect()
    }

    fn field(&self, message: usize, (op, bytes): (String, Vec<u8>)) -> Field {
        Field { message, op, bytes }
    }

    /// Message `m` as sent in pool session `from`, delivered in session `to`.
    fn replay(&self, m: usize, to: usize, from: usize) -> (String, Vec<u8>) {
        let op = if to == from {
            format!("swapped in from {}", self.label(m))
        } else {
            format!("replayed from session {from}")
        };
        (op, self.sent(from, m).to_vec())
    }

    fn random(&self, rng: &mut SplitMix64) -> Case {
        let session = pick(rng, self.honest.len());
        let mut targets = self.targets.clone();
        let mut case = Case {
            session,
            fields: Vec::new(),
        };
        let fields = if pick(rng, 4) == 0 { 2 } else { 1 };
        for _ in 0..fields.min(targets.len()) {
            let m = targets.swap_remove(pick(rng, targets.len()));
            let ty = self.g.messages[m].ty;
            let same: Vec<usize> = self
                .targets
                .iter()
                .copied()
                .filter(|&o| o != m && self.g.messages[o].ty == ty)
                .collect();
            let candidate = match pick(rng, 8) {
                0 => {
                    let other = 1 + pick(rng, self.honest.len() - 1);
                    self.replay(m, session, (session + other) % self.honest.len())
                }
                1 if !same.is_empty() => self.replay(same[pick(rng, same.len())], session, session),
                _ => mutate::random(self.group(), ty, self.sent(session, m), rng),
            };
            case.fields.push(self.field(m, candidate));
        }
        case
    }

    /// A case that delivers every field as sent tests nothing.
    fn is_noop(&self, case: &Case) -> bool {
        case.fields
            .iter()
            .all(|f| f.bytes == self.sent(case.session, f.message))
    }

    /// Drop fields while the case still shows the same class at the same site.
    pub fn minimise(&self, case: &Case, verdict: &Verdict) -> Case {
        let mut case = case.clone();
        let same = |v: &Option<Verdict>| {
            v.as_ref()
                .is_some_and(|v| v.class == verdict.class && v.site == verdict.site)
        };
        let mut i = 0;
        while case.fields.len() > 1 && i < case.fields.len() {
            let mut smaller = case.clone();
            smaller.fields.remove(i);
            if !self.is_noop(&smaller) && same(&self.trial(&smaller).verdict) {
                case = smaller;
            } else {
                i += 1;
            }
        }
        case
    }

    /// Run `n` cases and report the distinct findings, each minimised.
    pub fn fuzz(&self, n: usize) -> Report {
        let cases = self.cases(n);
        let trials = self.trials(&cases);
        let mut report = Report {
            cases: cases.len(),
            accepted: trials.iter().filter(|t| t.accepted).count(),
            findings: Vec::new(),
        };
        let mut seen = BTreeSet::new();
        let key = |v: &Verdict, c: &Case| {
            let mut fields: Vec<usize> = c.fields.iter().map(|f| f.message).collect();
            fields.sort();
            (v.class, v.site.clone(), fields)
        };
        for (case, trial) in cases.iter().zip(&trials) {
            let Some(v) = &trial.verdict else { continue };
            if !seen.insert(key(v, case)) {
                continue;
            }
            let min = self.minimise(case, v);
            if min == *case || seen.insert(key(v, &min)) {
                let fields: Vec<String> =
                    min.fields.iter().map(|f| self.label(f.message)).collect();
                report.findings.push(Finding {
                    class: v.class,
                    summary: format!("{} (fields {})", v.summary, fields.join(", ")),
                    cases: vec![min],
                });
            }
        }
        report
            .findings
            .extend(timing::findings(self, &cases, &trials));
        report.findings.sort_by_key(|f| f.class);
        report
    }
}

/// The line of [`Generated::program`] for line `line` of [`Generated::source`].
fn program_line(g: &Generated, line: usize) -> usize {
    g.preamble_lines() + line
}

/// A uniform-enough index below `n` (`n > 0`).
pub(crate) fn pick(rng: &mut SplitMix64, n: usize) -> usize {
    (rng.next_u64() % n as u64) as usize
}

/// A value from a wire encoding as the reference runtime decodes it; `None` if it rejects it.
pub fn decode(group: GroupId, ty: Ty, b: &[u8]) -> Option<Value> {
    match ty {
        Ty::Scalar => Fq::from_canonical(group, b).map(Value::Scalar),
        Ty::Point => Elem::decode(group, b).map(Value::Point),
        Ty::Bytes(_) => Some(Value::Bytes(b.to_vec())),
        Ty::Bool => match b {
            [0] => Some(Value::Bool(false)),
            [1] => Some(Value::Bool(true)),
            _ => None,
        },
        Ty::Counter => Some(Value::Counter(u64::from_be_bytes(b.try_into().ok()?))),
    }
}

/// An independent stream seed from `seed` and `i`.
fn mix(seed: u64, i: u64) -> u64 {
    SplitMix64(seed ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).next_u64()
}

/// The draws of pool session `session`: the role-level ones from one stream shared by the whole
/// pool (so its sessions are sessions of the same parties), the session's from its own stream.
/// Each draw is recorded under the runtime's label so `runtime::replay` reproduces it.
struct PoolDraws {
    group: GroupId,
    long: SplitMix64,
    session: SplitMix64,
    labels: Vec<(String, Value)>,
}

impl PoolDraws {
    fn new(group: GroupId, seed: u64, session: usize) -> PoolDraws {
        PoolDraws {
            group,
            long: SplitMix64(mix(seed, 0)),
            session: SplitMix64(mix(seed, session as u64 + 1)),
            labels: Vec::new(),
        }
    }
}

impl Draws for PoolDraws {
    /// Every draw at the start of the setup and of the session, so a role that stops shifts no
    /// other role's values.
    fn whole_session(&self) -> bool {
        true
    }

    fn draw(&mut self, session: Option<usize>, _: usize, d: &Draw) -> Result<[u8; 64], String> {
        let rng = if session.is_some() {
            &mut self.session
        } else {
            &mut self.long
        };
        let mut slot = [0u8; 64];
        let (label, value) = match d.ty {
            Ty::Scalar => {
                rng.fill_bytes(&mut slot[..d.len]);
                let s = Fq::from_wide(self.group, &slot[..d.len]);
                (d.var.clone(), Value::Scalar(s))
            }
            Ty::Bytes(n) => {
                rng.fill_bytes(&mut slot[..n]);
                (d.var.clone(), Value::Bytes(slot[..n].to_vec()))
            }
            ty => return Err(format!("cannot draw a {}", ty.name())),
        };
        let label = match session {
            None => format!("{}.{label}", d.role),
            Some(s) => format!("{}.{label}#{s}", d.role),
        };
        self.labels.push((label, value));
        Ok(slot)
    }
}

/// Delivers a case's fields in place of the honest bytes, everything else as sent.
struct Mutating<'c>(&'c [Field]);

impl Network for Mutating<'_> {
    fn deliver(&mut self, _: usize, message: usize, sent: &[u8]) -> Delivery {
        let field = self.0.iter().rfind(|f| f.message == message);
        Delivery::Deliver(field.map_or(sent, |f| &f.bytes).to_vec())
    }
}
