//! The event schedule `simulate` executes (README §4.1).
//!
//! A run is a list of events over session instances. Today only sequential
//! composition is built: every event of session 0, then session 1, and so on,
//! with each delivery immediately after its send. Interleaving (M15.5) builds
//! other orders over the same events.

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
