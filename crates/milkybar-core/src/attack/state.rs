//! Persistent state (WS20 part b, §3 and §4): `state` bindings, `set`, `Counter`, the
//! orderings, `be_bytes` and `now()`.
//!
//! The simulation threads each role's `state` bindings through its sessions as the generated
//! code does (`sim.rs`, `Store`). What is left to the attacker is the value of each `Counter`
//! it delivers, which [`Picks`] covers by intervals; [`holds_gap`] says when a HOLDS cannot
//! rest on that cover.

use std::collections::BTreeSet;

use crate::analyzer::{Ty, wire_types};
use crate::ast::*;

/// `(role, name)` of each `state` binding.
pub(super) fn names(proto: &Protocol) -> Vec<(String, String)> {
    (proto.roles.iter())
        .flat_map(|r| r.items.iter().map(move |i| (&r.name.name, i)))
        .filter_map(|(role, item)| match item {
            RoleItem::Binding(b) if b.state => Some((role.clone(), b.name.name.clone())),
            _ => None,
        })
        .collect()
}

/// Every role-level and step binding, with its role.
fn bindings(proto: &Protocol) -> impl Iterator<Item = (&str, &BindingStmt)> {
    let role_level = (proto.roles.iter()).flat_map(|r| {
        r.items.iter().filter_map(move |i| match i {
            RoleItem::Binding(b) => Some((r.name.name.as_str(), b)),
            RoleItem::Knows(_) => None,
        })
    });
    let steps = (proto.steps.iter().flat_map(|s| &s.items)).flat_map(|i| match i {
        StepItem::RoleBlock(rb) => (rb.stmts.iter())
            .filter_map(|s| match s {
                LocalStmt::Binding(b) => Some((rb.role.name.as_str(), b)),
                _ => None,
            })
            .collect(),
        StepItem::Send(_) => Vec::new(),
    });
    role_level.chain(steps)
}

/// Every `set`, with its role.
fn sets(proto: &Protocol) -> impl Iterator<Item = (&str, &SetStmt)> {
    (proto.steps.iter().flat_map(|s| &s.items)).flat_map(|i| match i {
        StepItem::RoleBlock(rb) => (rb.stmts.iter())
            .filter_map(|s| match s {
                LocalStmt::Set(st) => Some((rb.role.name.as_str(), st)),
                _ => None,
            })
            .collect(),
        StepItem::Send(_) => Vec::new(),
    })
}

fn calls(e: &Expr, name: &str) -> bool {
    super::bytes::any_node(
        e,
        &mut |e| matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == name),
    )
}

/// Whether the protocol uses persistent state or counters at all.
pub(super) fn uses(proto: &Protocol) -> bool {
    let counter = |e: &Expr| {
        super::bytes::any_node(e, &mut |e| match &e.kind {
            ExprKind::Binary { op, .. } => op.is_order(),
            ExprKind::Call { callee, .. } => matches!(callee.name.as_str(), "be_bytes" | "now"),
            _ => false,
        })
    };
    sets(proto).next().is_some()
        || bindings(proto)
            .any(|(_, b)| b.state || b.ty.as_ref().is_some_and(|t| t.name == "Counter"))
        || (super::bytes::exprs(proto).into_iter()).any(|(_, e)| counter(e))
}

/// The names each role computes from `seeds` (or from a `nonce` binding, with `nonce`),
/// through its bindings.
fn tainted<'a>(
    proto: &'a Protocol,
    mut out: BTreeSet<(&'a str, &'a str)>,
    nonce: bool,
) -> BTreeSet<(&'a str, &'a str)> {
    loop {
        let before = out.len();
        for (role, b) in bindings(proto) {
            if (nonce && b.kind == BindingKind::Nonce) || reads(&out, role, &b.value) {
                out.insert((role, &b.name.name));
            }
        }
        if out.len() == before {
            return out;
        }
    }
}

fn reads(names: &BTreeSet<(&str, &str)>, role: &str, e: &Expr) -> bool {
    super::bytes::any_node(
        e,
        &mut |e| matches!(&e.kind, ExprKind::Ident(n) if names.contains(&(role, n.as_str()))),
    )
}

/// Why the protocol is outside the engine's state model, if it is: a `set` stores a value
/// computed from a `nonce`. The engine treats a nonce as fresh in its session, which a value
/// kept for the next session is not.
pub(super) fn outside(proto: &Protocol) -> Option<&'static str> {
    let from_nonce = tainted(proto, BTreeSet::new(), true);
    sets(proto)
        .any(|(role, st)| reads(&from_nonce, role, &st.value))
        .then_some(
            "a `set` keeps a value computed from a `nonce` for later sessions, where the engine would treat it as fresh",
        )
}

/// Why a HOLDS cannot rest on the search of a stateful protocol, if it cannot. The run
/// threads the state exactly (sequential sessions), and [`Picks`] covers every `Counter` the
/// attacker delivers; nothing covers `now()`, the bytes of a chosen counter, nor what a
/// delivered value kept in state does later.
pub(super) fn holds_gap(proto: &Protocol) -> Option<&'static str> {
    let exprs = super::bytes::exprs(proto);
    // A delivered value other than a `Counter` (a state `Counter` holds only counters) that
    // a `set` keeps: the menu's generic choices are not shown to cover what it carries on.
    let received = (proto.steps.iter().flat_map(|s| &s.items))
        .filter_map(|i| match i {
            StepItem::Send(sd) => Some(sd),
            StepItem::RoleBlock(_) => None,
        })
        .flat_map(|sd| {
            sd.vars
                .iter()
                .map(|v| (sd.to.name.as_str(), v.name.as_str()))
        })
        .collect();
    let delivered = tainted(proto, received, false);
    let counters: BTreeSet<(&str, &str)> = (bindings(proto))
        .filter(|(_, b)| b.state && b.ty.as_ref().is_some_and(|t| t.name == "Counter"))
        .map(|(r, b)| (r, b.name.name.as_str()))
        .collect();
    if sets(proto).any(|(role, st)| {
        !counters.contains(&(role, st.name.name.as_str())) && reads(&delivered, role, &st.value)
    }) {
        return Some("a `set` keeps a delivered value that is not a `Counter`");
    }
    if bindings(proto).any(|(_, b)| calls(&b.value, "now")) {
        return Some("the attacker's `now()` values are not searched");
    }
    let chosen = wire_types(proto).contains(&Some(Ty::Counter));
    if chosen && exprs.iter().any(|(_, e)| calls(e, "be_bytes")) {
        return Some(
            "the bytes of a delivered `Counter` (`be_bytes`) are outside the interval cover",
        );
    }
    None
}

/// The interval menu of the `Counter` wire slots (decision 6's abstraction, §4).
///
/// Every `Counter` of a run is a protocol literal, a delivered value, or one of those plus at
/// most `k` increments (each `+ 1` site runs once a session). Two choices of delivered values
/// are indistinguishable to every comparison, equality and overflow check of the run when,
/// for each pair of bases (literals, 0, 2^64 - 1 and earlier deliveries), their difference is
/// the same where it is at most `k + 1` in size and of the same sign elsewhere. Candidate `i`
/// enumerates every base plus each offset in `-(k + 1)..=k + 1`, and a point far from both
/// ends of each wider gap, so it meets every class.
#[derive(Clone, Debug, Default)]
pub(super) struct Picks {
    /// Literals of the protocol, with 0 and 2^64 - 1.
    consts: Vec<u64>,
    k: u64,
    /// Each slot's position in a session when it carries a `Counter`.
    slots: Vec<bool>,
}

impl Picks {
    pub(super) fn new(proto: &Protocol, sessions: usize) -> Picks {
        let slots: Vec<bool> = (wire_types(proto).iter())
            .map(|t| *t == Some(Ty::Counter))
            .collect();
        if !slots.contains(&true) {
            return Picks::default();
        }
        let mut consts = BTreeSet::from([0, u64::MAX]);
        let mut incs = 0u64;
        for (_, e) in super::bytes::exprs(proto) {
            super::bytes::any_node(e, &mut |e| {
                match &e.kind {
                    ExprKind::Int(n) => {
                        consts.insert(*n);
                    }
                    ExprKind::Binary {
                        op: BinaryOp::Add,
                        right,
                        ..
                    } if matches!(right.kind, ExprKind::Int(_)) => {
                        // At most once a session (more than a role-level binding runs).
                        incs += sessions as u64;
                    }
                    _ => {}
                }
                false
            });
        }
        for (_, st) in sets(proto) {
            super::bytes::any_node(&st.value, &mut |e| {
                if let ExprKind::Int(n) = e.kind {
                    consts.insert(n);
                }
                false
            });
        }
        Picks {
            consts: consts.into_iter().collect(),
            k: incs,
            slots,
        }
    }

    /// Whether run slot `slot` carries a `Counter`.
    pub(super) fn counter(&self, slot: usize) -> bool {
        let n = self.slots.len();
        n > 0 && self.slots[slot % n]
    }

    /// The number of `Counter` slots before run slot `slot`.
    fn earlier(&self, slot: usize) -> usize {
        (0..slot).filter(|&j| self.counter(j)).count()
    }

    /// The menu length of run slot `slot`: an upper bound on [`Picks::candidates`].
    pub(super) fn radix(&self, slot: usize) -> usize {
        let bases = self.consts.len() + self.earlier(slot);
        let span = 2 * (self.k as usize + 1) + 1;
        bases * span + bases + 1
    }

    /// Candidate values, given the values delivered on earlier `Counter` slots.
    pub(super) fn candidates(&self, earlier: impl IntoIterator<Item = u64>) -> Vec<u64> {
        let bases: BTreeSet<u64> = self.consts.iter().copied().chain(earlier).collect();
        let reach = self.k + 1;
        let mut out = BTreeSet::new();
        for &b in &bases {
            out.extend((b.saturating_sub(reach))..=b.saturating_add(reach));
        }
        let sorted: Vec<u64> = bases.into_iter().collect();
        for w in sorted.windows(2) {
            if w[1] - w[0] > 2 * reach + 1 {
                out.insert(w[0] + (w[1] - w[0]) / 2);
            }
        }
        out.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::Picks;

    /// Every delivered value meets a candidate that no comparison with a base, shifted by at
    /// most `k`, tells apart from it.
    #[test]
    fn the_candidates_meet_every_class() {
        for k in 0..3u64 {
            let picks = Picks {
                consts: vec![0, 7, 40, u64::MAX],
                k,
                slots: vec![true],
            };
            for earlier in [vec![], vec![20], vec![u64::MAX - 3, 41]] {
                let bases: Vec<u64> = picks.consts.iter().chain(&earlier).copied().collect();
                let class = |d: u64| -> Vec<i128> {
                    let r = k as i128 + 1;
                    (bases.iter())
                        .map(|&b| (d as i128 - b as i128).clamp(-r, r))
                        .collect()
                };
                let cands: Vec<Vec<i128>> = (picks.candidates(earlier.clone()).into_iter())
                    .map(class)
                    .collect();
                assert!(picks.candidates(earlier.clone()).len() <= picks.radix(earlier.len()));
                let near_max = (0..100).map(|i| u64::MAX - i);
                for d in (0..200).chain(near_max).chain([1 << 40]) {
                    assert!(cands.contains(&class(d)), "k={k} earlier={earlier:?} d={d}");
                }
            }
        }
    }
}
