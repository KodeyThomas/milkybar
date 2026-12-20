//! The seam between the attacker search and the runs it searches over (WS18 M9a; the
//! symbolic VM's README, section 4.6).
//!
//! The solver consumes [`RunData`] and never asks how it was built. [`RunSource`] is the one
//! way the engine builds it: [`Ast`] evaluates the protocol's expressions (`sim.rs`), and the
//! [`Vm`] evaluates the entry summaries the symbolic VM lifts from the compiled artifact
//! ([`Summary`], WS18 M9b). WS18 M10 rebases the syntactic HOLDS rules one module at a time:
//! a source also answers the rules rebased so far ([`RunSource::tag_binding`],
//! [`RunSource::special_soundness`], [`RunSource::analyze_soundness`], the fragment and
//! coverage checks and the oracle's slots), and
//! [`compare_rules`] sets both engines' answers side by side. Everything else the engine reads
//! from the protocol stays on the AST until later M10 PRs. `attack` uses the AST engine;
//! [`attack_with_summary`], [`compare`] and [`compare_rules`] are for the engines'
//! differential (WS18 M11) and its tests.

use std::cell::RefCell;

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use super::bind::{TagBinding, summary_tag_binding, tag_binding};
use super::coverage::{
    agreement_coverage_gap, secrecy_coverage_gap, summary_agreement_coverage_gap,
    summary_secrecy_coverage_gap,
};
use super::declared::{Replayed, TraceReplay, ast_replay};
use super::driver::attack_in;
use super::fragment::{in_fragment, summary_in_fragment};
use super::goals;
use super::oracle::{Slot, describe_slots, slots, summary_slots};
use super::report::describe;
use super::schedule::{self, Event};
use super::sim::{
    MarkerPlan, Opt, RunData, SimError, options_for, send_slots, simulate_on, simulate_with,
};
use super::soundness::{
    SoundnessGate, SoundnessShape, analyze_soundness, summary_analyze_soundness,
};
use super::special::{special_soundness, summary_special_soundness};
use super::summary::{Prepared, Summary, VmRun};
use super::{AttackOptions, AttackReport, AttackTrace, GoalResult, Verdict};
use crate::ast::{GoalKind, Protocol};
use crate::group::{Field, GroupId};
use crate::span::Diagnostic;

/// Builds one run of `sessions` sessions under the attacker's delivery `config`, with the
/// owner of `rewind` rewound and the marker run of `markers`, if any.
pub(super) trait RunSource<F: Field> {
    /// The run over an explicit schedule of `sessions` sessions' events.
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, F>, SimError>;

    /// The sequential schedule: sessions one after another, each message delivered as soon
    /// as it is sent.
    fn sequential(&self, sessions: usize) -> Vec<Event>;

    /// Why some run this source was asked for could not be built faithfully, if any: the
    /// driver then reports no goal as holding. The engine skips a configuration whose run
    /// fails, which is sound only when the failure is the protocol's (an evaluation error);
    /// a source that cannot tell (the symbolic VM's `UNKNOWN` lift) records it here instead.
    fn gap(&self) -> Option<String> {
        None
    }

    /// A hash tag that settles the agreement `goal`, read from this source's view of the
    /// protocol (`bind.rs`).
    fn tag_binding(&self, goal: &goals::Agreement<'_>) -> Option<TagBinding>;

    /// Why the derivation search does not apply to `verifier`'s goals, if it does not
    /// (`fragment.rs`).
    fn in_fragment(&self, verifier: &str) -> Result<(), String>;

    /// What the delivery menu misses for an agreement goal, if anything (`coverage.rs`).
    fn agreement_coverage_gap(&self, goal: &GoalKind) -> Option<String>;

    /// What the secrecy search misses, if anything (`coverage.rs`).
    fn secrecy_coverage_gap(&self) -> Option<String>;

    /// The send slots of a session and what the verifier compares each delivered value
    /// with, for the oracle search.
    fn oracle_slots(&self, verifier: &str) -> Vec<Slot<'_>>;

    /// A replay of `trace`'s draws and deliveries, for the declared counts' agreement
    /// re-check.
    fn replay(&self, trace: &AttackTrace) -> Result<Box<dyn Replayed + '_>, String>;

    /// The proof structure of the soundness goal `verifier accepts => knows owner.witness`
    /// and its gate, read from this source's view of the protocol (`soundness.rs`).
    fn analyze_soundness(&self, verifier: &str, owner: &str, witness: &str) -> SoundnessShape<F>;

    /// Why the verifier's acceptance implies knowledge of `owner.witness` by special
    /// soundness, read from this source's view of the protocol (`special.rs`); `run` is an
    /// honest run.
    fn special_soundness<R: RngCore + CryptoRng>(
        &self,
        run: &RunData<'_, R, F>,
        verifier: &str,
        owner: &str,
        witness: &str,
    ) -> Option<String>;

    /// [`RunSource::run_on`] over the sequential schedule.
    fn run<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
    ) -> Result<RunData<'a, R, F>, SimError> {
        let events = self.sequential(sessions);
        self.run_on(rng, sessions, config, rewind, markers, &events)
    }
}

/// The AST engine: runs evaluate the protocol's expressions.
#[derive(Clone, Copy)]
pub(super) struct Ast<'p>(pub(super) &'p Protocol);

impl<F: Field> RunSource<F> for Ast<'_> {
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, F>, SimError> {
        simulate_on(self.0, rng, sessions, config, rewind, markers, events)
    }

    fn sequential(&self, sessions: usize) -> Vec<Event> {
        schedule::sequential(self.0, sessions)
    }

    fn tag_binding(&self, goal: &goals::Agreement<'_>) -> Option<TagBinding> {
        tag_binding(self.0, goal)
    }

    fn special_soundness<R: RngCore + CryptoRng>(
        &self,
        run: &RunData<'_, R, F>,
        verifier: &str,
        owner: &str,
        witness: &str,
    ) -> Option<String> {
        special_soundness(self.0, run, verifier, owner, witness)
    }

    fn analyze_soundness(&self, verifier: &str, owner: &str, witness: &str) -> SoundnessShape<F> {
        analyze_soundness(self.0, verifier, owner, witness)
    }

    fn in_fragment(&self, verifier: &str) -> Result<(), String> {
        in_fragment(self.0, verifier)
    }

    fn agreement_coverage_gap(&self, goal: &GoalKind) -> Option<String> {
        agreement_coverage_gap(self.0, goal)
    }

    fn secrecy_coverage_gap(&self) -> Option<String> {
        secrecy_coverage_gap(self.0)
    }

    fn oracle_slots(&self, verifier: &str) -> Vec<Slot<'_>> {
        slots(self.0, verifier)
    }

    fn replay(&self, trace: &AttackTrace) -> Result<Box<dyn Replayed + '_>, String> {
        Ok(Box::new(ast_replay(self.0, trace)?))
    }
}

/// The symbolic VM's runs: every binding and assertion evaluated from the entry summaries.
/// Anything a summary cannot answer is a [`RunSource::gap`].
pub(super) struct Vm<'p> {
    proto: &'p Protocol,
    replayer: Option<&'p dyn TraceReplay>,
    prepared: Prepared<'p>,
    gap: RefCell<Option<String>>,
}

impl<'p> Vm<'p> {
    pub(super) fn new(proto: &'p Protocol, summary: &'p Summary) -> Vm<'p> {
        Vm {
            proto,
            replayer: None,
            prepared: Prepared::new(proto, summary),
            gap: RefCell::new(None),
        }
    }

    fn record(&self, why: String) -> SimError {
        let message = format!("the VM run is incomplete: {why}");
        self.gap.borrow_mut().get_or_insert(why);
        message.into()
    }
}

impl<F: Field> RunSource<F> for Vm<'_> {
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, F>, SimError> {
        if let Some(why) = &self.prepared.gap {
            return Err(self.record(why.clone()));
        }
        let mut vm = Some(VmRun::new(&self.prepared));
        let (p, run) = (self.proto, &mut vm);
        let r = simulate_with(p, rng, sessions, config, rewind, markers, events, run);
        match vm.and_then(|v| v.gap) {
            Some(why) => Err(self.record(why)),
            None => r,
        }
    }

    fn sequential(&self, sessions: usize) -> Vec<Event> {
        schedule::sequential(self.proto, sessions)
    }

    fn gap(&self) -> Option<String> {
        self.gap.borrow().clone()
    }

    fn tag_binding(&self, goal: &goals::Agreement<'_>) -> Option<TagBinding> {
        if self.prepared.summary.has_branches() {
            return None;
        }
        summary_tag_binding(self.prepared.summary, goal)
    }

    fn special_soundness<R: RngCore + CryptoRng>(
        &self,
        run: &RunData<'_, R, F>,
        verifier: &str,
        owner: &str,
        witness: &str,
    ) -> Option<String> {
        let summary = self.prepared.summary;
        if summary.has_branches() {
            return None;
        }
        summary_special_soundness(self.proto, summary, run, verifier, owner, witness)
    }

    fn analyze_soundness(&self, verifier: &str, owner: &str, witness: &str) -> SoundnessShape<F> {
        summary_analyze_soundness(self.prepared.summary, verifier, owner, witness)
    }

    fn in_fragment(&self, verifier: &str) -> Result<(), String> {
        if self.prepared.summary.has_branches() {
            return Err("a branching summary is not yet supported by the fragment check".into());
        }
        summary_in_fragment(self.proto, self.prepared.summary, verifier)
    }

    fn agreement_coverage_gap(&self, goal: &GoalKind) -> Option<String> {
        if self.prepared.summary.has_branches() {
            return Some("a branching summary is not yet supported by coverage analysis".into());
        }
        summary_agreement_coverage_gap(self.prepared.summary, goal)
    }

    fn secrecy_coverage_gap(&self) -> Option<String> {
        if self.prepared.summary.has_branches() {
            return Some("a branching summary is not yet supported by coverage analysis".into());
        }
        summary_secrecy_coverage_gap(self.prepared.summary)
    }

    fn oracle_slots(&self, verifier: &str) -> Vec<Slot<'_>> {
        if self.prepared.summary.has_branches() {
            return Vec::new();
        }
        summary_slots(self.proto, self.prepared.summary, verifier)
    }

    /// The compiled protocol's replay, when the caller gave one; without it no re-check
    /// passes.
    fn replay(&self, trace: &AttackTrace) -> Result<Box<dyn Replayed + '_>, String> {
        let replayer = (self.replayer).ok_or("a run the VM source cannot replay")?;
        Ok(Box::new(replayer.replay(trace)?))
    }
}

/// [`attack`](super::attack) over the runs of `summary` instead of the AST engine's. A run
/// the summary cannot build where the AST engine would stop with an error (the honest run, a
/// menu run) leaves every goal `UNKNOWN`. `replayer` replays an attack on the compiled
/// protocol for the declared counts' agreement re-check; without one, an agreement attack
/// that needs the re-check is `UNKNOWN`.
pub fn attack_with_summary<R: RngCore + CryptoRng>(
    proto: &Protocol,
    summary: &Summary,
    replayer: Option<&dyn TraceReplay>,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, Diagnostic> {
    let vm = Vm {
        replayer,
        ..Vm::new(proto, summary)
    };
    let report = match proto.group_profile()?.group {
        GroupId::Ristretto255 => {
            attack_in::<R, curve25519_dalek::Scalar, _>(proto, &vm, options, rng)
        }
        GroupId::Secp256k1 => attack_in::<R, k256::Scalar, _>(proto, &vm, options, rng),
    };
    let gap = vm.gap.borrow().clone();
    match (report, gap) {
        (Err(_), Some(gap)) => Ok(AttackReport {
            results: (proto.goals.iter())
                .map(|g| GoalResult {
                    goal: describe(g),
                    span: g.span,
                    verdict: Verdict::Unknown(format!("the VM source built no run: {gap}")),
                })
                .collect(),
            configs: 0,
            exhaustive: false,
            sessions: sessions(proto),
            notes: Vec::new(),
            // Every verdict is UNKNOWN: there is no ATTACK to replay.
            replay_required: false,
        }),
        (report, _) => report,
    }
}

/// Sessions per run: the largest per-role count of the `threat` block, 1 without one.
fn sessions(proto: &Protocol) -> usize {
    (proto.threat.iter())
        .flat_map(|t| t.sessions.iter().map(|(_, n)| *n as usize))
        .max()
        .unwrap_or(1)
}

/// What one syntactic HOLDS rule concludes for one goal on each engine's view of the
/// protocol: the reason it gives, or `None` where it does not apply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleOutcome {
    pub rule: &'static str,
    pub goal: String,
    pub ast: Option<String>,
    pub vm: Option<String>,
}

/// The syntactic HOLDS rules rebased onto summaries (WS18 M10), on both engines' views of
/// the protocol, for every goal they apply to. During the migration a rule may conclude on
/// the VM only where it concludes on the AST (the symbolic VM's README, section 6.10).
pub fn compare_rules(proto: &Protocol, summary: &Summary) -> Vec<RuleOutcome> {
    match proto.group_profile().map(|p| p.group) {
        Ok(GroupId::Ristretto255) => rules_in::<curve25519_dalek::Scalar>(proto, summary),
        Ok(GroupId::Secp256k1) => rules_in::<k256::Scalar>(proto, summary),
        Err(_) => Vec::new(),
    }
}

fn rules_in<F: Field>(proto: &Protocol, summary: &Summary) -> Vec<RuleOutcome> {
    // The honest run special soundness checks its reading against; the AST engine's for
    // both, as the runs agree wherever the summary has no gap.
    let mut rng = Drbg::new(7, 0);
    let honest = RunSource::<F>::run(&Ast(proto), &mut rng, sessions(proto), &[], None, None);
    let outcome = |rule, g, ast, vm| RuleOutcome {
        rule,
        goal: describe(g),
        ast,
        vm,
    };
    (proto.goals.iter())
        .filter_map(|g| match &g.kind {
            GoalKind::Agreement {
                verifier,
                peer,
                vars,
                injective,
            } => {
                let names: Vec<String> = vars.iter().map(|v| v.name.clone()).collect();
                let goal = goals::Agreement {
                    verifier: &verifier.name,
                    peer: &peer.name,
                    vars: &names,
                    injective: *injective,
                };
                let ast = tag_binding(proto, &goal).map(|b| b.describe());
                let vm = summary_tag_binding(summary, &goal).map(|b| b.describe());
                let fragment = |r: Result<(), String>| r.ok().map(|()| "in the fragment".into());
                let v = &verifier.name;
                let covered = |gap: Option<String>| gap.is_none().then(|| "covered".into());
                Some(vec![
                    outcome("tag_binding", g, ast, vm),
                    outcome(
                        "fragment",
                        g,
                        fragment(in_fragment(proto, v)),
                        fragment(summary_in_fragment(proto, summary, v)),
                    ),
                    outcome(
                        "agreement_coverage",
                        g,
                        covered(agreement_coverage_gap(proto, &g.kind)),
                        covered(summary_agreement_coverage_gap(summary, &g.kind)),
                    ),
                    outcome(
                        "oracle_slots",
                        g,
                        Some(describe_slots(&slots(proto, v))),
                        (summary.gap.is_none())
                            .then(|| describe_slots(&summary_slots(proto, summary, v))),
                    ),
                ])
            }
            GoalKind::Soundness {
                verifier,
                owner,
                var,
            } => {
                let (v, o, w) = (&verifier.name, &owner.name, &var.name);
                let (a, b) = (
                    analyze_soundness::<F>(proto, v, o, w),
                    summary_analyze_soundness::<F>(summary, v, o, w),
                );
                let pass = |s: &SoundnessShape<F>| {
                    (s.gate == SoundnessGate::Pass).then(|| s.gate.reason().to_string())
                };
                let mut out = vec![
                    outcome("soundness_gate", g, pass(&a), pass(&b)),
                    outcome("soundness_shape", g, Some(a.describe()), Some(b.describe())),
                ];
                if let Ok(run) = &honest {
                    let ast = special_soundness(proto, run, v, o, w);
                    let vm = summary_special_soundness(proto, summary, run, v, o, w);
                    out.push(outcome("special_soundness", g, ast, vm));
                }
                Some(out)
            }
            GoalKind::Secrecy { .. } => {
                let covered = |gap: Option<String>| gap.is_none().then(|| "covered".into());
                let (ast, vm) = (
                    covered(secrecy_coverage_gap(proto)),
                    covered(summary_secrecy_coverage_gap(summary)),
                );
                Some(vec![outcome("secrecy_coverage", g, ast, vm)])
            }
            _ => None,
        })
        .flatten()
        .collect()
}

/// How the two engines' runs of one protocol compare.
#[derive(Clone, Debug, Default)]
pub struct Agreement {
    /// Runs compared: the honest one, one per delivery option of each slot, a rewinding run
    /// per role and a marker run.
    pub runs: usize,
    /// Runs whose `RunData` are equal, or that both engines refuse.
    pub agree: usize,
    /// Why the VM source could not build some run, if it could not.
    pub gap: Option<String>,
    /// Runs on which the engines differ, described.
    pub differ: Vec<String>,
}

/// Builds the same runs from the AST and from `summary`, with the same randomness, and
/// compares their `RunData` field by field (WS18 M9b's isomorphism test).
pub fn compare(proto: &Protocol, summary: &Summary, seed: u64) -> Result<Agreement, Diagnostic> {
    match proto.group_profile()?.group {
        GroupId::Ristretto255 => Ok(compare_in::<curve25519_dalek::Scalar>(proto, summary, seed)),
        GroupId::Secp256k1 => Ok(compare_in::<k256::Scalar>(proto, summary, seed)),
    }
}

fn compare_in<F: Field>(proto: &Protocol, summary: &Summary, seed: u64) -> Agreement {
    let sessions = sessions(proto);
    let slots = send_slots(proto).len();
    let plan = |sessions, config, rewind, markers| Plan {
        sessions,
        config,
        rewind,
        markers,
    };
    let mut plans = vec![plan(sessions, Vec::new(), None, None)];
    for k in 0..slots * sessions {
        for opt in options_for::<F>(k / slots.max(1), false)
            .into_iter()
            .skip(1)
        {
            let mut config = vec![Opt::Honest; k + 1];
            config[k] = opt;
            plans.push(plan(sessions, config, None, None));
        }
    }
    for r in &proto.roles {
        plans.push(plan(2, Vec::new(), Some(r.name.name.clone()), None));
    }
    if let Some(role) = proto.verifies.iter().find_map(|v| v.role.as_ref()) {
        let markers = MarkerPlan {
            session: 0,
            role: role.name.clone(),
            generic: true,
        };
        plans.push(plan(sessions, Vec::new(), None, Some(markers)));
    }
    let (ast, vm) = (Ast(proto), Vm::new(proto, summary));
    let mut out = Agreement::default();
    for (i, p) in plans.iter().enumerate() {
        let (sessions, config) = (&p.sessions, &p.config);
        let (rewind, markers) = (&p.rewind, &p.markers);
        let (mut a, mut b) = (Drbg::new(seed, i), Drbg::new(seed, i));
        let (rewind, markers) = (rewind.as_deref(), markers.as_ref());
        let x = RunSource::<F>::run(&ast, &mut a, *sessions, config, rewind, markers);
        let y = RunSource::<F>::run(&vm, &mut b, *sessions, config, rewind, markers);
        out.runs += 1;
        let what = || {
            let opts: Vec<String> = config.iter().map(Opt::label).collect();
            format!(
                "{sessions} sessions, {opts:?}, rewind {rewind:?}, markers {}",
                markers.is_some()
            )
        };
        match (x, y) {
            (Ok(x), Ok(y)) => match diff(&x, &y) {
                None => out.agree += 1,
                Some(d) => out.differ.push(format!("{}: {d}", what())),
            },
            (Err(_), Err(_)) if RunSource::<F>::gap(&vm).is_none() => out.agree += 1,
            (_, Err(_)) if RunSource::<F>::gap(&vm).is_some() => {}
            (Err(e), Ok(_)) => out
                .differ
                .push(format!("{}: only the AST fails: {e}", what())),
            (Ok(_), Err(e)) => out
                .differ
                .push(format!("{}: only the VM fails: {e}", what())),
            (Err(_), Err(_)) => unreachable!("matched above"),
        }
    }
    out.gap = RunSource::<F>::gap(&vm);
    out
}

/// One run both engines build.
struct Plan<F: Field> {
    sessions: usize,
    config: Vec<Opt<F>>,
    rewind: Option<String>,
    markers: Option<MarkerPlan>,
}

/// The first field on which two runs differ.
fn diff<R: RngCore + CryptoRng, F: Field>(a: &RunData<R, F>, b: &RunData<R, F>) -> Option<String> {
    let (x, y) = (&a.ctx, &b.ctx);
    if x.atoms.len() != y.atoms.len() {
        let labels = |c: &super::eval::Ctx<R, F>| -> Vec<String> {
            c.atoms.iter().map(|t| t.label.clone()).collect()
        };
        return Some(format!("atoms {:?} against {:?}", labels(x), labels(y)));
    }
    for (i, (s, t)) in x.atoms.iter().zip(&y.atoms).enumerate() {
        let same = s.label == t.label
            && s.val == t.val
            && s.attacker == t.attacker
            && s.deps == t.deps
            && s.key == t.key;
        if !same {
            return Some(format!("atom {i}: {} against {}", s.label, t.label));
        }
    }
    fn wire<F: Field>(w: &super::sim::Wire<F>) -> impl PartialEq + '_ {
        let head = (
            w.session,
            w.slot_index,
            &w.step,
            &w.from,
            &w.to,
            &w.var,
            w.reveal,
        );
        (
            head,
            (&w.sent, &w.delivered, w.opt.label(), w.aborted_delivery),
        )
    }
    let solve = |s: &super::sim::SolveTrace<F>| {
        let slots: Vec<_> = (s.slots.iter())
            .map(|m| (m.slot, m.is_point, m.var.clone(), m.marker, m.sent.clone()))
            .collect();
        (
            s.asserts.clone(),
            s.algebraic,
            slots,
            s.step_asserts,
            s.bytes_atoms.clone(),
        )
    };
    let fields: [(&str, bool); 10] = [
        ("draws", x.draws == y.draws),
        (
            "markers",
            x.markers == y.markers && x.marker_deps == y.marker_deps,
        ),
        ("long-term environments", a.longterm == b.longterm),
        ("session environments", a.envs == b.envs),
        (
            "public names",
            a.role_publics == b.role_publics && a.session_publics == b.session_publics,
        ),
        (
            "wires",
            a.wires.iter().map(wire).eq(b.wires.iter().map(wire)),
        ),
        ("accepting roles", a.accepted == b.accepted),
        ("aborted roles", a.aborted == b.aborted),
        (
            "acceptance condition",
            a.solve.as_ref().map(solve) == b.solve.as_ref().map(solve),
        ),
        (
            "generators",
            x.generators == y.generators && x.gen0 == y.gen0,
        ),
    ];
    let first = fields.iter().find(|(_, same)| !same)?.0;
    let detail = match first {
        "session environments" => (a.envs.iter().zip(&b.envs).enumerate())
            .flat_map(|(s, (p, q))| {
                p.iter().flat_map(move |(role, e)| {
                    let f = q.get(role);
                    e.iter()
                        .filter(move |(v, d)| f.and_then(|f| f.get(*v)) != Some(*d))
                        .map(move |(v, _)| format!("session {s} {role}.{v}"))
                })
            })
            .take(3)
            .collect::<Vec<_>>()
            .join(", "),
        "aborted roles" => format!("{:?} against {:?}", a.aborted, b.aborted),
        _ => String::new(),
    };
    Some(format!("{first} differ {detail}"))
}

/// SHA-256 in counter mode: the same stream for both engines' runs.
struct Drbg {
    key: [u8; 32],
    counter: u64,
    buf: Vec<u8>,
}

impl Drbg {
    fn new(seed: u64, run: usize) -> Drbg {
        let key = Sha256::new()
            .chain_update(seed.to_le_bytes())
            .chain_update((run as u64).to_le_bytes())
            .finalize()
            .into();
        Drbg {
            key,
            counter: 0,
            buf: Vec::new(),
        }
    }
}

impl RngCore for Drbg {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.buf.is_empty() {
                let block = Sha256::new()
                    .chain_update(self.key)
                    .chain_update(self.counter.to_le_bytes())
                    .finalize();
                self.counter += 1;
                self.buf = block.into_iter().rev().collect();
            }
            *byte = self.buf.pop().expect("refilled");
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Drbg {}
