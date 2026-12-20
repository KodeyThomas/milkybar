//! Per-role session counts that differ (`sessions A = 1, B = 2`) are searched
//! collapsed to the largest: every role runs every session. That run has role
//! sessions the threat does not declare, so its verdicts are settled against
//! the declared counts afterwards:
//!
//! - an ATTACK stands only when it holds with every out-of-count role session
//!   removed: no message such a session sent, and nothing derived from one,
//!   reaches a session the claim depends on;
//! - an agreement HOLDS whose peer runs fewer sessions than the largest count
//!   is no evidence, since an out-of-count peer session can supply the match;
//! - secrecy and soundness HOLDS stand: removing role sessions only takes
//!   knowledge and transcripts away from the attacker.
//!
//! The agreement re-check replays the attack's draws and deliveries: on the AST runtime for
//! the AST engine, and on the compiled protocol for the VM source (WS18 M10, [`TraceReplay`]).

use std::collections::{BTreeMap, BTreeSet};

use super::goals::max_matching;
use super::source::RunSource;
use super::{AttackClaim, AttackTrace, GoalResult, Verdict, WireAction, WireEvent};
use crate::ast::{GoalKind, Protocol};
use crate::group::Field;
use crate::runtime::{Replay, ReplayReport, replay};

/// A replay of an attack trace's draws and deliveries, as the agreement re-check reads it.
pub(super) trait Replayed {
    fn sessions(&self) -> usize;
    /// Whether `role`'s `verify` accepts in session `s`.
    fn accepted(&self, s: usize, role: &str) -> bool;
    /// Whether `a` in session `sa` and `b` in session `sb` hold the same value of `var`
    /// (`false` when `a` holds none).
    fn same(&self, var: &str, a: (usize, &str), b: (usize, &str)) -> bool;
}

impl Replayed for ReplayReport {
    fn sessions(&self) -> usize {
        self.sessions.len()
    }

    fn accepted(&self, s: usize, role: &str) -> bool {
        self.accepted[s].contains(role)
    }

    fn same(&self, var: &str, (sa, a): (usize, &str), (sb, b): (usize, &str)) -> bool {
        let get = |s: usize, r: &str| self.sessions[s].get(r).and_then(|e| e.get(var));
        get(sa, a).is_some_and(|x| get(sb, b) == Some(x))
    }
}

/// A replay of an attack trace on the compiled protocol: per session, the roles whose
/// `verify` accepts and each role's state variables, wire-encoded.
#[derive(Clone, Debug, Default)]
pub struct VmReplay {
    pub accepted: Vec<BTreeSet<String>>,
    /// Per session, by role, then by variable; a role that never ran has none.
    pub states: Vec<BTreeMap<String, BTreeMap<String, Vec<u8>>>>,
}

impl Replayed for VmReplay {
    fn sessions(&self) -> usize {
        self.states.len()
    }

    fn accepted(&self, s: usize, role: &str) -> bool {
        self.accepted[s].contains(role)
    }

    fn same(&self, var: &str, (sa, a): (usize, &str), (sb, b): (usize, &str)) -> bool {
        let get = |s: usize, r: &str| self.states[s].get(r).and_then(|e| e.get(var));
        get(sa, a).is_some_and(|x| get(sb, b) == Some(x))
    }
}

/// Replays an attack trace on the compiled protocol, for the VM source's agreement
/// re-check; the host implements it.
pub trait TraceReplay {
    fn replay(&self, trace: &AttackTrace) -> Result<VmReplay, String>;
}

/// The AST runtime's replay of `trace`.
pub(super) fn ast_replay(proto: &Protocol, trace: &AttackTrace) -> Result<ReplayReport, String> {
    let plan = Replay {
        sessions: trace.sessions,
        draws: trace.draws.clone(),
        deliveries: (trace.wires.iter())
            .map(|w| (w.slot, w.delivered.clone()))
            .collect(),
    };
    replay(proto, &plan).map_err(|_| "a run that does not replay".to_string())
}

pub(super) struct Declared {
    counts: BTreeMap<String, usize>,
    max: usize,
    /// A corrupt role or a leak hands the attacker session values directly.
    exposed: bool,
}

impl Declared {
    /// The declared counts, when they differ; `None` when the collapsed run is
    /// exactly the declared one.
    pub(super) fn of(proto: &Protocol) -> Option<Self> {
        let t = proto.threat.as_ref()?;
        let counts: BTreeMap<String, usize> = t
            .sessions
            .iter()
            .map(|(r, n)| (r.name.clone(), *n as usize))
            .collect();
        let max = counts.values().copied().max()?;
        counts.values().any(|n| *n != max).then_some(Declared {
            counts,
            max,
            exposed: t.corrupts() || !t.leaks.is_empty(),
        })
    }

    /// The declared count of `role`; an undeclared role runs the largest.
    fn count(&self, role: &str) -> usize {
        self.counts.get(role).copied().unwrap_or(self.max)
    }

    /// The verdict under the declared counts; `bounds` as in [`Verdict::within`].
    pub(super) fn settle<F: Field>(
        &self,
        src: &impl RunSource<F>,
        kind: &GoalKind,
        r: &mut GoalResult,
        bounds: &str,
    ) {
        r.verdict = match (&r.verdict, kind) {
            (Verdict::Attack { attack_trace, .. }, _) => {
                match self.check(src, kind, attack_trace) {
                    Ok(()) => return,
                    Err(why) => {
                        Verdict::Unknown(format!("an attack was found, but it relies on {why}"))
                            .within(bounds)
                    }
                }
            }
            (Verdict::Holds(m), GoalKind::Agreement { peer, .. })
                if self.count(&peer.name) < self.max =>
            {
                let (peer, n) = (&peer.name, self.count(&peer.name));
                Verdict::Unknown(format!(
                    "no attack found, but {peer} runs {n} session(s) under the declared counts while every role ran {}, and an extra {peer} session can supply the match; the collapsed run gave: {m}",
                    self.max
                ))
            }
            _ => return,
        };
    }

    /// Why `trace` does not hold under the declared counts, if it does not.
    pub(super) fn check<F: Field>(
        &self,
        src: &impl RunSource<F>,
        kind: &GoalKind,
        trace: &AttackTrace,
    ) -> Result<(), String> {
        let present = |role: &str, s: usize| s < self.count(role);
        // Role sessions whose state may differ once out-of-count sessions are
        // removed, and whether the attacker has seen a value from one.
        let mut tainted: BTreeSet<(&str, usize)> = BTreeSet::new();
        let mut seen = self.exposed;
        let mut bad: Vec<bool> = Vec::new();
        for w in &trace.wires {
            let src =
                !present(&w.from, w.session) || tainted.contains(&(w.from.as_str(), w.session));
            let delivered = match &w.action {
                WireAction::Honest | WireAction::Offset => src,
                WireAction::Replay { from_session } => {
                    let source = |v: &&WireEvent| {
                        (v.session, &v.step, &v.from, &v.to, &v.var)
                            == (*from_session, &w.step, &w.from, &w.to, &w.var)
                    };
                    match trace.wires.iter().zip(&bad).find(|(v, _)| source(v)) {
                        Some((_, b)) => *b,
                        // An interleaved copy of a wire not yet walked, whose
                        // taint is unknown here: count it tainted.
                        None => src || trace.wires.iter().any(|v| source(&v)),
                    }
                }
                WireAction::Chosen | WireAction::Identity => false,
                WireAction::Derived { .. } => seen,
            };
            seen |= src && !w.injected;
            bad.push(if w.injected { delivered } else { src });
            if delivered {
                tainted.insert((w.to.as_str(), w.session));
            }
        }
        let ok = |role: &str, s: usize| present(role, s) && !tainted.contains(&(role, s));
        let session = |role: &str, s: usize| {
            format!(
                "{role} session {s}, which is beyond its declared count of {} or received a value from one",
                self.count(role)
            )
        };
        match &trace.claim {
            AttackClaim::NoExtractor { .. } => Ok(()),
            AttackClaim::SecrecyDerived { .. } if seen => {
                Err("what the attacker saw of a session beyond a declared count".into())
            }
            AttackClaim::SecrecyDerived {
                owner,
                session: Some(s),
                ..
            } if !ok(owner, *s) => Err(session(owner, *s)),
            AttackClaim::SecrecyDerived { .. } => Ok(()),
            AttackClaim::SoundnessForged {
                verifier,
                session: s,
            } if !ok(verifier, *s) => Err(session(verifier, *s)),
            AttackClaim::SoundnessForged { .. } => Ok(()),
            AttackClaim::AgreementViolated {
                verifier,
                peer,
                session: vs,
                injective,
                ..
            } => {
                if !ok(verifier, *vs) {
                    return Err(session(verifier, *vs));
                }
                let GoalKind::Agreement { vars, .. } = kind else {
                    return Err("a claim for another goal".into());
                };
                let run = src.replay(trace)?;
                let n = run.sessions();
                let accepting: Vec<usize> = (0..n)
                    .filter(|s| run.accepted(*s, verifier) && ok(verifier, *s))
                    .collect();
                // A tainted peer session may hold anything, so it matches every one.
                let matches = |v: usize, p: usize| {
                    !ok(peer, p)
                        || vars
                            .iter()
                            .all(|x| run.same(&x.name, (v, verifier), (p, peer)))
                };
                let adj: Vec<Vec<usize>> = accepting
                    .iter()
                    .map(|v| {
                        (0..n)
                            .filter(|p| present(peer, *p) && matches(*v, *p))
                            .collect()
                    })
                    .collect();
                let unmatched = accepting
                    .iter()
                    .position(|v| v == vs)
                    .is_some_and(|i| adj[i].is_empty());
                if unmatched || (*injective && max_matching(&adj, n) < adj.len()) {
                    Ok(())
                } else {
                    Err(format!(
                        "{peer} or {verifier} sessions beyond their declared counts"
                    ))
                }
            }
        }
    }
}
