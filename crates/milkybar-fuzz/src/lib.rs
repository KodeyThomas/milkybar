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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Divergence,
    Malleability,
    Crash,
    Exhaustion,
    Timing,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::Divergence => "acceptance divergence",
            Self::Malleability => "malleability",
            Self::Crash => "crash on attacker input",
            Self::Exhaustion => "resource exhaustion",
            Self::Timing => "timing signal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    pub message: usize,
    pub op: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Case {
    pub session: usize,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub class: Class,
    pub site: String,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub class: Class,
    pub summary: String,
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
    pub sessions: usize,
    pub gas_factor: u64,
    /// Spells a name of the protocol as its source does.
    pub as_written: fn(&mut String),
}

impl Config {
    pub fn new(role: &str, seed: u64) -> Self {
        Self {
            role: role.to_string(),
            seed,
            sessions: 4,
            gas_factor: 4,
            as_written: |_| {},
        }
    }
}

#[derive(Debug, Clone)]
pub struct Trial {
    pub verdict: Option<Verdict>,
    pub accepted: bool,
    pub reference: Option<bool>,
    /// The assertion at which `verify` stopped, by its number in the record, and the gas.
    pub rejection: Option<(usize, u64)>,
}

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
    pub targets: Vec<usize>,
    verify: Option<&'a str>,
    honest: Vec<Honest>,
    baseline: HashMap<String, u64>,
    secret_checks: BTreeSet<usize>,
}

/// Why a role without a delivery cannot be fuzzed.
pub fn no_wire_message(role: &str) -> String {
    format!("role {role} receives no wire message")
}

impl<'a> Fuzzer<'a> {
    pub fn new(
        proto: &'a Protocol,
        g: &'a Generated,
        artifacts: &'a Artifacts,
        profile: Profile,
        config: Config,
    ) -> Result<Self, String> {
        let role = (g.roles.iter())
            .position(|r| written(config.as_written, &r.name) == config.role)
            .ok_or_else(|| format!("no role `{}`", config.role))?;
        let name = &g.roles[role].name;
        let targets: Vec<usize> = (0..g.messages.len())
            .filter(|&m| {
                g.messages[m].to == *name && matches!(g.messages[m].channel, Channel::Wire { .. })
            })
            .collect();
        if targets.is_empty() {
            return Err(no_wire_message(&config.role));
        }
        let verify = g.roles[role]
            .entries
            .iter()
            .find(|e| e.kind == EntryKind::Verify)
            .map(|e| e.symbol.as_str());
        let host = Host::new(g, artifacts, profile).memoized();
        let secret_checks = timing::secret_checks(g, verify);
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
            secret_checks,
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

    pub fn sent(&self, session: usize, m: usize) -> &[u8] {
        self.honest[session].session().sent[m]
            .as_deref()
            .expect("an honest session sends every message")
    }

    pub fn label(&self, m: usize) -> String {
        let msg = &self.g.messages[m];
        match &msg.channel {
            Channel::Wire { step, .. } => {
                written(self.config.as_written, &format!("{step}.{}", msg.var))
            }
            Channel::Known => written(self.config.as_written, &msg.var),
        }
    }

    /// The line of the assertion with this number in the record.
    pub fn place(&self, check: usize) -> String {
        let site = &self.g.asserts[check];
        if site.line > 0 {
            return format!("generated line {}", self.g.program_line(site.line));
        }
        (self.host.artifacts.place(site.span.start)).expect("every source has a line")
    }

    pub fn baseline(&self) -> &HashMap<String, u64> {
        &self.baseline
    }

    pub fn trials(&self, cases: &[Case]) -> Vec<Trial> {
        let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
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
                let line =
                    (u.trapped_at).map_or_else(String::new, |at| format!(" at {}", at.description));
                let role = written(self.config.as_written, &u.role);
                let at = format!("{role} entry {}{line}", u.symbol);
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
            .and_then(|s| {
                let site = s.rejected.as_ref()?;
                let check = self.g.asserts.iter().position(|a| a == site)?;
                Some((check, s.gas()))
            });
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
        Some(report.accepted[0].contains(&self.g.roles[self.role].name))
    }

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

    fn is_noop(&self, case: &Case) -> bool {
        case.fields
            .iter()
            .all(|f| f.bytes == self.sent(case.session, f.message))
    }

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
            fields.sort_unstable();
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

fn written(as_written: fn(&mut String), name: &str) -> String {
    let mut name = name.to_string();
    as_written(&mut name);
    name
}

pub(crate) fn pick(rng: &mut SplitMix64, n: usize) -> usize {
    (rng.next_u64() % n as u64) as usize
}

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

fn mix(seed: u64, i: u64) -> u64 {
    SplitMix64(seed ^ i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).next_u64()
}

struct PoolDraws {
    group: GroupId,
    long: SplitMix64,
    session: SplitMix64,
    labels: Vec<(String, Value)>,
}

impl PoolDraws {
    fn new(group: GroupId, seed: u64, session: usize) -> Self {
        Self {
            group,
            long: SplitMix64(mix(seed, 0)),
            session: SplitMix64(mix(seed, session as u64 + 1)),
            labels: Vec::new(),
        }
    }
}

impl Draws for PoolDraws {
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

struct Mutating<'c>(&'c [Field]);

impl Network for Mutating<'_> {
    fn deliver(&mut self, _: usize, message: usize, sent: &[u8]) -> Delivery {
        let field = self.0.iter().rfind(|f| f.message == message);
        Delivery::Deliver(field.map_or(sent, |f| &f.bytes).to_vec())
    }
}
