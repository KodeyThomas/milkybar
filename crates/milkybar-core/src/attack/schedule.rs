//! The event schedule `simulate` executes (README §4.1–4.2).
//!
//! A run is a list of events over role instances `(session, role)`. Sequential
//! composition runs every event of session 0, then session 1, and so on, with
//! each delivery immediately after its send. [`interleaved`] orders the same
//! events so that a delivery may copy a value another session sent later.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use crate::ast::{Protocol, StepItem};

/// One scheduled event. `step` and `item` index `proto.steps[step].items[item]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    /// Run one role block of a session.
    Step {
        session: usize,
        step: usize,
        item: usize,
    },
    /// Put the sender's value for `vars[var]` of a send on the wire at the
    /// global `slot` (`session * slots_per_session + slot`).
    Send {
        session: usize,
        step: usize,
        item: usize,
        var: usize,
        slot: usize,
    },
    /// The attacker hands the value in flight at `slot` to its receiver.
    Deliver { slot: usize },
    /// Run a session's `verify` blocks.
    Verify { session: usize },
}

/// Sessions run one after another, each delivered as soon as it is sent.
pub(super) fn sequential(proto: &Protocol, sessions: usize) -> Vec<Event> {
    let mut events = Vec::new();
    let mut slot = 0;
    for session in 0..sessions {
        for (step, st) in proto.steps.iter().enumerate() {
            for (item, it) in st.items.iter().enumerate() {
                match it {
                    StepItem::RoleBlock(_) => events.push(Event::Step {
                        session,
                        step,
                        item,
                    }),
                    StepItem::Send(sd) => {
                        for var in 0..sd.vars.len() {
                            events.push(Event::Send {
                                session,
                                step,
                                item,
                                var,
                                slot,
                            });
                            events.push(Event::Deliver { slot });
                            slot += 1;
                        }
                    }
                }
            }
        }
        events.push(Event::Verify { session });
    }
    events
}

/// One representative schedule for a run whose delivery at global slot `k`
/// copies the value sent at `source(k)`, or `None` when no schedule can
/// (README §4.2).
///
/// Events of one role instance keep their protocol order, a delivery follows
/// its own send, and a copying delivery follows the send it copies. Events
/// related by none of these commute: they touch different instances' state,
/// and the only state instances share is the sent values, so every schedule
/// that respects these edges produces the same run up to the order of fresh
/// draws. One topological order therefore stands for all of them; picking the
/// lowest sequential position first makes it [`sequential`] whenever every
/// source is an earlier session. A cycle means the copies need a value before
/// it exists, which no execution realises.
pub(super) fn interleaved(
    proto: &Protocol,
    sessions: usize,
    source: impl Fn(usize) -> Option<usize>,
) -> Option<Vec<Event>> {
    let events = sequential(proto, sessions);
    let send_of: BTreeMap<usize, usize> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| match *e {
            Event::Send { slot, .. } => Some((slot, i)),
            _ => None,
        })
        .collect();
    let send_item = |i: usize| {
        let Event::Send {
            session,
            step,
            item,
            ..
        } = events[i]
        else {
            unreachable!("send_of indexes sends")
        };
        let StepItem::Send(sd) = &proto.steps[step].items[item] else {
            unreachable!("a send event names a send")
        };
        (session, sd)
    };
    let mut succ: Vec<Vec<usize>> = vec![Vec::new(); events.len()];
    let mut last: BTreeMap<(usize, &str), usize> = BTreeMap::new();
    for (i, e) in events.iter().enumerate() {
        let instance = match *e {
            Event::Step {
                session,
                step,
                item,
            } => {
                let StepItem::RoleBlock(rb) = &proto.steps[step].items[item] else {
                    unreachable!("a step event names a role block")
                };
                (session, rb.role.name.as_str())
            }
            Event::Send { .. } => {
                let (session, sd) = send_item(i);
                (session, sd.from.name.as_str())
            }
            Event::Deliver { slot } => {
                let own = send_of[&slot];
                succ[own].push(i);
                if let Some(&src) = source(slot).and_then(|k| send_of.get(&k)) {
                    succ[src].push(i);
                }
                let (session, sd) = send_item(own);
                (session, sd.to.name.as_str())
            }
            Event::Verify { session } => {
                for (_, &j) in last.range((session, "")..(session + 1, "")) {
                    succ[j].push(i);
                }
                continue;
            }
        };
        if let Some(prev) = last.insert(instance, i) {
            succ[prev].push(i);
        }
    }
    let mut indegree = vec![0usize; events.len()];
    for &j in succ.iter().flatten() {
        indegree[j] += 1;
    }
    let mut ready: BinaryHeap<Reverse<usize>> = (0..events.len())
        .filter(|&i| indegree[i] == 0)
        .map(Reverse)
        .collect();
    let mut order = Vec::with_capacity(events.len());
    while let Some(Reverse(i)) = ready.pop() {
        order.push(events[i]);
        for &j in &succ[i] {
            indegree[j] -= 1;
            if indegree[j] == 0 {
                ready.push(Reverse(j));
            }
        }
    }
    (order.len() == events.len()).then_some(order)
}

#[cfg(test)]
mod tests {
    use super::Event::{self, *};

    #[test]
    fn sequential_runs_sessions_in_order_with_global_slots() {
        let proto = crate::parser::parse_str(include_str!("../../../../examples/bad_ecdh_leak.mb"))
            .expect("parse");
        let session = |session: usize| -> Vec<Event> {
            let wire = |step, item, slot| {
                [
                    Send {
                        session,
                        step,
                        item,
                        var: 0,
                        slot,
                    },
                    Deliver { slot },
                ]
            };
            let base = session * 3;
            [wire(0, 0, base), wire(0, 1, base + 1)]
                .concat()
                .into_iter()
                .chain([Step {
                    session,
                    step: 1,
                    item: 0,
                }])
                .chain(wire(1, 1, base + 2))
                .chain([Verify { session }])
                .collect()
        };
        assert_eq!(
            super::sequential(&proto, 2),
            [session(0), session(1)].concat()
        );
    }
}
