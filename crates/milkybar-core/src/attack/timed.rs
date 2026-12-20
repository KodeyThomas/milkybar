//! Timed compromise (attack README §5): `corrupt R after step s`, `leak R.x
//! after step s`, and the `forward`/`healing after step s` secrecy goals.
//!
//! "After step `s`" is the moment step `s` first completes: in the sequential
//! schedule, after session 0's step `s`, so the attacker may use what it
//! learns from global slot [`cut`] on. A corruption reveals what the role
//! holds at that moment, its long-term state and session 0's values bound by
//! then; a leak exposes the variable from that moment on, so every instance of
//! it reaches the end-of-run knowledge. Secrecy is judged on that end-of-run
//! knowledge, which a later corruption cannot shrink, and every delivery the
//! search tries is one the attacker can make without the compromised values,
//! so a run it explores is a run of the timed model. What the search does not
//! try is a delivery forged *with* them; the driver therefore never reports
//! HOLDS while an attacker-chosen delivery can follow the compromise.

use std::collections::BTreeSet;

use crate::ast::{LocalStmt, Protocol, StepItem};

/// Something the attacker learns at a point in time.
#[derive(Clone, Debug)]
pub(super) struct Grant {
    pub(super) role: String,
    /// The long-term value revealed, or `None` for the role's whole long-term state.
    pub(super) var: Option<String>,
    /// The session values revealed: `None` exposes `var` in every session (a
    /// leak); `Some(names)` reveals those of session 0 (a corruption).
    pub(super) held: Option<BTreeSet<String>>,
    /// The first global slot whose delivery may use the grant.
    pub(super) at: usize,
}

impl Grant {
    /// Whether the grant reveals `role.name` of the long-term state.
    pub(super) fn longterm(&self, role: &str, name: &str) -> bool {
        self.role == role && self.var.as_ref().is_none_or(|v| v == name)
    }

    /// Whether the grant reveals `role.name#session`.
    pub(super) fn session(&self, session: usize, role: &str, name: &str) -> bool {
        self.role == role
            && match &self.held {
                None => self.var.as_deref() == Some(name),
                Some(held) => session == 0 && held.contains(name),
            }
    }
}

/// The index of step `name`.
pub(super) fn step_index(proto: &Protocol, name: &str) -> Option<usize> {
    proto.steps.iter().position(|s| s.name.name == name)
}

/// The first global slot after step `step`: the sends of steps `0..=step`.
pub(super) fn cut(proto: &Protocol, step: usize) -> usize {
    proto.steps[..=step]
        .iter()
        .flat_map(|s| &s.items)
        .map(|it| match it {
            StepItem::Send(sd) => sd.vars.len(),
            StepItem::RoleBlock(_) => 0,
        })
        .sum()
}

/// The steps in which `role` binds or receives `name`.
fn binding_steps<'p>(proto: &'p Protocol, role: &'p str) -> impl Iterator<Item = (usize, &'p str)> {
    proto.steps.iter().enumerate().flat_map(move |(i, st)| {
        st.items.iter().flat_map(move |it| {
            let names: Vec<&str> = match it {
                StepItem::RoleBlock(rb) if rb.role.name == role => rb
                    .stmts
                    .iter()
                    .filter_map(|s| match s {
                        LocalStmt::Binding(b) => Some(b.name.name.as_str()),
                        LocalStmt::Set(s) => Some(s.name.name.as_str()),
                        LocalStmt::Assert(_) => None,
                    })
                    .collect(),
                StepItem::Send(sd) if sd.to.name == role => {
                    sd.vars.iter().map(|v| v.name.as_str()).collect()
                }
                _ => Vec::new(),
            };
            names.into_iter().map(move |n| (i, n))
        })
    })
}

/// The session values `role` holds once step `step` has run, and whether
/// that set is exact: a name bound both by then and later is left out, since
/// the run keeps only its final value, and the set is then inexact.
pub(super) fn held_after(proto: &Protocol, role: &str, step: usize) -> (BTreeSet<String>, bool) {
    let (mut early, mut late) = (BTreeSet::new(), BTreeSet::new());
    for (i, n) in binding_steps(proto, role) {
        if i <= step { &mut early } else { &mut late }.insert(n.to_string());
    }
    let exact = early.is_disjoint(&late);
    (early.difference(&late).cloned().collect(), exact)
}

/// Whether `role` binds or receives `name` in a step at or before `step`, or
/// holds it as a long-term value.
pub(super) fn bound_by(proto: &Protocol, role: &str, name: &str, step: usize) -> bool {
    let longterm = proto.roles.iter().any(|r| {
        r.name.name == role
            && r.items.iter().any(|it| match it {
                crate::ast::RoleItem::Binding(b) => b.name.name == name,
                crate::ast::RoleItem::Knows(k) => k.var.name == name,
            })
    });
    longterm || binding_steps(proto, role).any(|(i, n)| i <= step && n == name)
}

/// The corruption of `role` once step `step` has run.
pub(super) fn corruption(proto: &Protocol, role: &str, step: usize) -> (Grant, bool) {
    let (held, exact) = held_after(proto, role, step);
    let grant = Grant {
        role: role.to_string(),
        var: None,
        held: Some(held),
        at: cut(proto, step),
    };
    (grant, exact)
}

/// The leak of `owner.var` once step `step` has run.
pub(super) fn leak(proto: &Protocol, owner: &str, var: &str, step: usize) -> Grant {
    Grant {
        role: owner.to_string(),
        var: Some(var.to_string()),
        held: None,
        at: cut(proto, step),
    }
}
