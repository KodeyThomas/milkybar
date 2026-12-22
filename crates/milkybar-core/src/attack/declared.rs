use std::collections::{BTreeMap, BTreeSet};

use super::goals::max_matching;
use super::source::RunSource;
use super::{AttackClaim, AttackTrace, GoalResult, Verdict, WireAction, WireEvent};
use crate::ast::{GoalKind, Protocol};
use crate::group::Field;
use crate::runtime::{Replay, ReplayReport, replay};

pub(super) trait Replayed {
    fn sessions(&self) -> usize;
    fn accepted(&self, s: usize, role: &str) -> bool;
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

#[derive(Clone, Debug, Default)]
pub struct VmReplay {
    pub accepted: Vec<BTreeSet<String>>,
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

pub trait TraceReplay {
    fn replay(&self, trace: &AttackTrace) -> Result<VmReplay, String>;
}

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
    exposed: bool,
}

impl Declared {
    pub(super) fn of(proto: &Protocol) -> Option<Self> {
        let t = proto.threat.as_ref()?;
        let counts: BTreeMap<String, usize> = t
            .sessions
            .iter()
            .map(|(r, n)| (r.name.clone(), *n as usize))
            .collect();
        let max = counts.values().copied().max()?;
        counts.values().any(|n| *n != max).then_some(Self {
            counts,
            max,
            exposed: t.corrupts() || !t.leaks.is_empty(),
        })
    }

    fn count(&self, role: &str) -> usize {
        self.counts.get(role).copied().unwrap_or(self.max)
    }

    pub(super) fn settle<F: Field>(
        &self,
        src: &impl RunSource<F>,
        kind: &GoalKind,
        r: &mut GoalResult,
        bounds: &str,
    ) {
        r.verdict = match (&r.verdict, kind) {
            (Verdict::Violated { attack_trace, .. }, _) => {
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

    pub(super) fn check<F: Field>(
        &self,
        src: &impl RunSource<F>,
        kind: &GoalKind,
        trace: &AttackTrace,
    ) -> Result<(), String> {
        let present = |role: &str, s: usize| s < self.count(role);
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
