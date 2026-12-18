//! Attacks on agreement goals whose acceptance condition the derivation search
//! cannot solve (a `hash`, `hash_scalar` or `inv` in `verify`, several verifying
//! roles, step asserts). The attacker delivers on a wire exactly the value the
//! verifier's assert compares it with, and the delivery is kept only when the
//! attacker's knowledge before that slot already derives the value.

use curve25519_dalek::scalar::Scalar;
use std::mem::discriminant;

use rand_core::{CryptoRng, RngCore};

use super::Verdict;
use super::algebra::Dual;
use super::budget::WorkBudget;
use super::deriv::{DAtom, Deriv, DerivTerm, ItemPath};
use super::goals::check_agreement;
use super::know::{KnowledgeSpec, build_knowledge_until};
use super::sim::{Opt, options_for, simulate};
use crate::ast::{BinaryOp, Expr, ExprKind, Protocol, StepItem};
use crate::runtime::Value;

/// An agreement goal: `verifier` accepts with `peer` on `vars`.
pub(super) struct Agreement<'a> {
    pub(super) verifier: &'a str,
    pub(super) peer: &'a str,
    pub(super) vars: &'a [String],
    pub(super) injective: bool,
}

/// A recording RNG: rewinding it replays the same draws, so a run can be
/// repeated with one delivery changed and every honest value kept.
struct Tape<'r, R> {
    rng: &'r mut R,
    log: Vec<u8>,
    pos: usize,
}

impl<R: RngCore> RngCore for Tape<'_, R> {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let end = self.pos + dest.len();
        if end > self.log.len() {
            let start = self.log.len();
            self.log.resize(end, 0);
            self.rng.fill_bytes(&mut self.log[start..]);
        }
        dest.copy_from_slice(&self.log[self.pos..end]);
        self.pos = end;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl<R: CryptoRng> CryptoRng for Tape<'_, R> {}

/// One send slot of a session, seen from the verifier.
struct Slot<'p> {
    var: &'p str,
    to_verifier: bool,
    /// What the verifier compares the delivered value with, when one of its
    /// `verify` asserts is `var == E` or `E == var`.
    expected: Option<&'p Expr>,
}

fn slots<'p>(proto: &'p Protocol, verifier: &str) -> Vec<Slot<'p>> {
    let compared = |var: &str| {
        proto
            .verifies
            .iter()
            .filter(|v| v.role.as_ref().is_some_and(|r| r.name == verifier))
            .flat_map(|v| &v.asserts)
            .find_map(|a| match &a.expr.kind {
                ExprKind::Binary {
                    op: BinaryOp::Eq,
                    left,
                    right,
                } => match (&left.kind, &right.kind) {
                    (ExprKind::Ident(n), _) if n == var => Some(&**right),
                    (_, ExprKind::Ident(n)) if n == var => Some(&**left),
                    _ => None,
                },
                _ => None,
            })
    };
    proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .filter_map(|it| match it {
            StepItem::Send(sd) => Some(sd),
            _ => None,
        })
        .flat_map(|sd| {
            let to_verifier = sd.to.name == verifier && sd.from.name != verifier;
            sd.vars.iter().map(move |v| Slot {
                var: &v.name,
                to_verifier,
                expected: to_verifier.then(|| compared(&v.name)).flatten(),
            })
        })
        .collect()
}

/// The oracle search for one agreement goal.
pub(super) struct Oracle<'a> {
    pub(super) proto: &'a Protocol,
    pub(super) sessions: usize,
    pub(super) spec: &'a KnowledgeSpec<'a>,
    pub(super) goal: Agreement<'a>,
    pub(super) budget: WorkBudget,
}

impl Oracle<'_> {
    /// Search menu configurations in which some wires to the verifier carry the
    /// value its assert expects. A run is reported only when it violates the
    /// goal and every such value is derivable from what the attacker held before
    /// its slot, confirmed against the concrete value.
    pub(super) fn attack<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        max_configs: usize,
    ) -> Option<Verdict> {
        let slots = slots(self.proto, self.goal.verifier);
        let nslots = slots.len();
        if !slots.iter().any(|s| s.to_verifier) {
            return None;
        }
        let mut tape = Tape {
            rng,
            log: Vec::new(),
            pos: 0,
        };
        let honest = vec![Opt::Honest; self.sessions * nslots];
        let sent: Vec<Option<Value>> = {
            let run = simulate(self.proto, &mut tape, self.sessions, &honest, None, None).ok()?;
            (0..honest.len())
                .map(|k| {
                    let w = run.wires.iter().find(|w| w.slot_index == k)?;
                    Some(w.sent.val.clone())
                })
                .collect()
        };
        let kind = |k: usize| sent[k].as_ref().map(discriminant);
        // `None` is the oracle delivery, placed right after `Honest`. A wire to
        // the verifier may also carry a copy of an earlier wire of its session
        // with the same type. Offset is left out: its Bytes form is an attacker
        // atom built from the honest value, which the timed knowledge would
        // treat as known before that value exists.
        let menus: Vec<Vec<Option<Opt>>> = (0..honest.len())
            .map(|k| {
                let mut opts: Vec<Option<Opt>> = options_for(k / nslots, false)
                    .into_iter()
                    .filter(|o| !matches!(o, Opt::Offset))
                    .map(Some)
                    .collect();
                let slot = &slots[k % nslots];
                if slot.expected.is_some() {
                    opts.insert(1, None);
                }
                if slot.to_verifier {
                    let point = matches!(sent[k], Some(Value::Point(_)));
                    let copies =
                        (k - k % nslots..k).filter(|j| kind(*j).is_some() && kind(*j) == kind(k));
                    opts.extend(
                        copies.map(|j| Some(copy(slot.var, point, j, slots[j % nslots].var))),
                    );
                }
                opts
            })
            .collect();
        // Wires with an expected value come first, then the other wires to the
        // verifier, so an oracle delivery with a few changed wires is reached
        // however many wires precede it.
        let mut order: Vec<usize> = (0..menus.len()).collect();
        order.sort_by_key(|k| {
            let slot = &slots[k % nslots];
            (slot.expected.is_none(), !slot.to_verifier)
        });
        for choice in by_deviations(&menus, &order, max_configs) {
            if self.budget.exhausted() {
                break;
            }
            if !choice
                .iter()
                .any(|c| matches!(c, None | Some(Opt::Derived(_))))
            {
                continue;
            }
            tape.log.clear();
            let oracle: Vec<(usize, &str, &Expr)> = (0..choice.len())
                .filter(|k| choice[*k].is_none())
                .filter_map(|k| {
                    let slot = &slots[k % nslots];
                    Some((k, slot.var, slot.expected?))
                })
                .collect();
            if let Some(v) = self.try_config(&mut tape, &choice, &oracle) {
                return Some(v);
            }
        }
        None
    }

    fn try_config<R: RngCore + CryptoRng>(
        &self,
        tape: &mut Tape<'_, R>,
        choice: &[Option<Opt>],
        oracle: &[(usize, &str, &Expr)],
    ) -> Option<Verdict> {
        let (verifier, nslots) = (self.goal.verifier, choice.len() / self.sessions);
        let mut values: Vec<Option<Value>> = vec![None; oracle.len()];
        // The expected value can depend on the delivery itself through later
        // steps; repeat until the delivered value is the one the verifier
        // expects.
        for _ in 0..3 {
            tape.pos = 0;
            let mut config: Vec<Opt> = choice
                .iter()
                .map(|c| c.clone().unwrap_or(Opt::Honest))
                .collect();
            for ((k, var, _), v) in oracle.iter().zip(&values) {
                if let Some(v) = v {
                    config[*k] = forced(var, verifier, v);
                }
            }
            let mut run = simulate(self.proto, tape, self.sessions, &config, None, None).ok()?;
            let expected: Vec<Dual> = oracle
                .iter()
                .map(|(k, _, e)| run.ctx.eval(run.envs[k / nslots].get(verifier)?, e).ok())
                .collect::<Option<_>>()?;
            if expected
                .iter()
                .any(|d| !matches!(d.val, Value::Scalar(_) | Value::Point(_) | Value::Bytes(_)))
            {
                return None;
            }
            if expected
                .iter()
                .zip(&values)
                .any(|(d, v)| v.as_ref() != Some(&d.val))
            {
                values = expected.into_iter().map(|d| Some(d.val)).collect();
                continue;
            }
            let Some(Verdict::Attack {
                summary,
                trace,
                attack_trace,
                ..
            }) = check_agreement(
                &run,
                verifier,
                self.goal.peer,
                self.goal.vars,
                self.goal.injective,
            )
            else {
                return None;
            };
            let mut derivation = Vec::new();
            for ((k, var, _), d) in oracle.iter().zip(&expected) {
                let mut know =
                    build_knowledge_until(&run, self.spec, Some(*k), self.budget.clone());
                if !know.derivable(&d.sym) {
                    return None;
                }
                let (how, true) = know.explain(d)? else {
                    return None;
                };
                derivation.push(format!(
                    "{var}' = the value {verifier}'s verify compares it with, which the attacker derives before that slot: {how}"
                ));
            }
            return Some(Verdict::Attack {
                summary,
                trace,
                derivation,
                attack_trace,
            });
        }
        None
    }
}

fn copy(var: &str, point: bool, slot: usize, from: &str) -> Opt {
    Opt::Derived(Deriv {
        point,
        terms: vec![DerivTerm {
            atom: DAtom::Item(ItemPath::Wire { slot }),
            coef: Scalar::ONE,
        }],
        text: format!("{var}' = {from}, copied from its own wire"),
    })
}

fn forced(var: &str, verifier: &str, val: &Value) -> Opt {
    Opt::Derived(Deriv {
        point: matches!(val, Value::Point(_)),
        terms: vec![DerivTerm {
            atom: DAtom::Forced(val.clone()),
            coef: Scalar::ONE,
        }],
        text: format!("{var}' = the value {verifier}'s verify compares {var} with"),
    })
}

/// Up to `cap` menu configurations, fewest non-honest wires first; each
/// menu's first option is `Honest`, and wires are varied in `order`.
fn by_deviations(menus: &[Vec<Option<Opt>>], order: &[usize], cap: usize) -> Vec<Vec<Option<Opt>>> {
    fn pick(
        menus: &[Vec<Option<Opt>>],
        rest: &[usize],
        left: usize,
        choice: &mut Vec<Option<Opt>>,
        out: &mut Vec<Vec<Option<Opt>>>,
        cap: usize,
    ) {
        if left == 0 {
            out.push(choice.clone());
            return;
        }
        for (i, &k) in rest.iter().enumerate() {
            for opt in &menus[k][1..] {
                if out.len() == cap {
                    return;
                }
                choice[k] = opt.clone();
                pick(menus, &rest[i + 1..], left - 1, choice, out, cap);
            }
            choice[k] = menus[k][0].clone();
        }
    }
    let mut out = Vec::new();
    let mut choice: Vec<Option<Opt>> = menus.iter().map(|m| m[0].clone()).collect();
    for deviations in 1..=order.len() {
        pick(menus, order, deviations, &mut choice, &mut out, cap);
    }
    out
}
