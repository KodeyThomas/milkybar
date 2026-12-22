use std::mem::discriminant;

use rand_core::{CryptoRng, RngCore};

use super::Verdict;
use super::algebra::Dual;
use super::budget::WorkBudget;
use super::deriv::{DAtom, Deriv, DerivTerm, ItemPath};
use super::goals::{Agreement, check_agreement};
use super::know::{KnowledgeSpec, build_knowledge_until};
use super::sim::RunData;
use super::sim::{Opt, options_for};
use super::source::RunSource;
use super::summary::{Check, Node, Part, Summary};
use crate::ast::{BinaryOp, Expr, ExprKind, Protocol, StepItem};
use crate::group::Field;
use crate::span::Span;
use crate::term::Value;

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

pub(super) struct Slot<'p> {
    pub(super) var: &'p str,
    pub(super) to_verifier: bool,
    pub(super) expected: Option<Expected<'p>>,
}

#[derive(Clone, Copy)]
pub(super) enum Expected<'p> {
    Expr(&'p Expr),
    Side(Span, bool),
}

impl Expected<'_> {
    fn value<R: RngCore + CryptoRng, F: Field>(
        self,
        run: &mut RunData<'_, R, F>,
        session: usize,
        verifier: &str,
    ) -> Option<Dual<F>> {
        match self {
            Expected::Expr(e) => run.ctx.eval(run.envs[session].get(verifier)?, e).ok(),
            Expected::Side(span, right) => {
                let (a, b) = run.verify_sides[session].get(&span)?;
                Some(if right { b } else { a }.clone())
            }
        }
    }
}

pub(super) fn describe_slots(slots: &[Slot<'_>]) -> String {
    let named = slots.iter().filter(|s| s.expected.is_some()).map(|s| s.var);
    named.collect::<Vec<_>>().join(", ")
}

fn send_slots<'p>(
    proto: &'p Protocol,
    verifier: &str,
    compared: impl Fn(&str) -> Option<Expected<'p>>,
) -> Vec<Slot<'p>> {
    let sends = (proto.steps.iter().flat_map(|st| &st.items)).filter_map(|it| match it {
        StepItem::Send(sd) => Some(sd),
        _ => None,
    });
    sends
        .flat_map(|sd| {
            let to_verifier = sd.to.name == verifier && sd.from.name != verifier;
            sd.vars.iter().map(move |v| (v, to_verifier))
        })
        .map(|(v, to_verifier)| Slot {
            var: &v.name,
            to_verifier,
            expected: to_verifier.then(|| compared(&v.name)).flatten(),
        })
        .collect()
}

pub(super) fn slots<'p>(proto: &'p Protocol, verifier: &str) -> Vec<Slot<'p>> {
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
                    (ExprKind::Ident(n), _) if n == var => Some(Expected::Expr(right)),
                    (_, ExprKind::Ident(n)) if n == var => Some(Expected::Expr(left)),
                    _ => None,
                },
                _ => None,
            })
    };
    send_slots(proto, verifier, compared)
}

pub(super) fn summary_slots<'p>(
    proto: &'p Protocol,
    summary: &Summary,
    verifier: &str,
) -> Vec<Slot<'p>> {
    if summary.has_branches() {
        return Vec::new();
    }
    let entries = summary.entries.iter();
    let verify = entries
        .filter(|e| e.role == verifier && e.part == Part::Verify)
        .filter_map(|e| e.single());
    let constraints: Vec<(Span, &Node, &Node)> = verify
        .flat_map(|l| {
            l.constraints
                .iter()
                .filter_map(move |&(n, want, ref check)| {
                    let (Check::Protocol(span), Node::Eq(a, b), true) =
                        (check, &l.nodes[n as usize], want)
                    else {
                        return None;
                    };
                    Some((*span, &l.nodes[*a as usize], &l.nodes[*b as usize]))
                })
        })
        .collect();
    let compared = |var: &str| {
        let is = |n: &Node| matches!(n, Node::Field(v) | Node::Inbox(v) if v == var);
        constraints.iter().find_map(|&(span, a, b)| {
            (is(a).then_some(Expected::Side(span, true)))
                .or_else(|| is(b).then_some(Expected::Side(span, false)))
        })
    };
    send_slots(proto, verifier, compared)
}

pub(super) struct Oracle<'a, S> {
    pub(super) src: &'a S,
    pub(super) sessions: usize,
    pub(super) spec: &'a KnowledgeSpec<'a>,
    pub(super) goal: Agreement<'a>,
    pub(super) budget: WorkBudget,
}

impl<S> Oracle<'_, S> {
    pub(super) fn attack<R: RngCore + CryptoRng, F: Field>(
        &self,
        rng: &mut R,
        max_configs: usize,
    ) -> Option<Verdict>
    where
        S: RunSource<F>,
    {
        let slots = self.src.oracle_slots(self.goal.verifier);
        let nslots = slots.len();
        if !slots.iter().any(|s| s.to_verifier) {
            return None;
        }
        let mut tape = Tape {
            rng,
            log: Vec::new(),
            pos: 0,
        };
        let honest = vec![Opt::<F>::Honest; self.sessions * nslots];
        let sent: Vec<Option<Value>> = {
            let run = self
                .src
                .run(&mut tape, self.sessions, &honest, None, None)
                .ok()?;
            (0..honest.len())
                .map(|k| {
                    let w = run.wires.iter().find(|w| w.slot_index == k)?;
                    Some(w.sent.val.clone())
                })
                .collect()
        };
        let kind = |k: usize| sent[k].as_ref().map(discriminant);
        let menus: Vec<Vec<Option<Opt<F>>>> = (0..honest.len())
            .map(|k| {
                let mut opts: Vec<Option<Opt<F>>> = options_for(k / nslots, false)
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
            let oracle: Vec<(usize, &str, Expected)> = (0..choice.len())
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

    fn try_config<R: RngCore + CryptoRng, F: Field>(
        &self,
        tape: &mut Tape<'_, R>,
        choice: &[Option<Opt<F>>],
        oracle: &[(usize, &str, Expected)],
    ) -> Option<Verdict>
    where
        S: RunSource<F>,
    {
        let (verifier, nslots) = (self.goal.verifier, choice.len() / self.sessions);
        let mut values: Vec<Option<Value>> = vec![None; oracle.len()];
        for _ in 0..3 {
            tape.pos = 0;
            let mut config: Vec<Opt<F>> = choice
                .iter()
                .map(|c| c.clone().unwrap_or(Opt::Honest))
                .collect();
            for ((k, var, _), v) in oracle.iter().zip(&values) {
                if let Some(v) = v {
                    config[*k] = forced(var, verifier, v);
                }
            }
            let mut run = self
                .src
                .run(tape, self.sessions, &config, None, None)
                .ok()?;
            let expected: Vec<Dual<F>> = oracle
                .iter()
                .map(|&(k, _, e)| e.value(&mut run, k / nslots, verifier))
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
            let Some(Verdict::Violated {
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
            return Some(Verdict::Violated {
                summary,
                trace,
                derivation,
                attack_trace,
            });
        }
        None
    }
}

fn copy<F: Field>(var: &str, point: bool, slot: usize, from: &str) -> Opt<F> {
    Opt::Derived(Deriv {
        point,
        terms: vec![DerivTerm {
            atom: DAtom::Item(ItemPath::Wire { slot }),
            coef: F::ONE,
        }],
        text: format!("{var}' = {from}, copied from its own wire"),
    })
}

fn forced<F: Field>(var: &str, verifier: &str, val: &Value) -> Opt<F> {
    Opt::Derived(Deriv {
        point: matches!(val, Value::Point(_)),
        terms: vec![DerivTerm {
            atom: DAtom::Forced(val.clone()),
            coef: F::ONE,
        }],
        text: format!("{var}' = the value {verifier}'s verify compares {var} with"),
    })
}

fn by_deviations<F: Field>(
    menus: &[Vec<Option<Opt<F>>>],
    order: &[usize],
    cap: usize,
) -> Vec<Vec<Option<Opt<F>>>> {
    fn pick<F: Field>(
        menus: &[Vec<Option<Opt<F>>>],
        rest: &[usize],
        left: usize,
        choice: &mut Vec<Option<Opt<F>>>,
        out: &mut Vec<Vec<Option<Opt<F>>>>,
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
    let mut choice: Vec<Option<Opt<F>>> = menus.iter().map(|m| m[0].clone()).collect();
    for deviations in 1..=order.len() {
        pick(menus, order, deviations, &mut choice, &mut out, cap);
    }
    out
}
