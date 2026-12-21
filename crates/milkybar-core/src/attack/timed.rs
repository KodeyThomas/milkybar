use std::collections::BTreeSet;

use crate::ast::{LocalStmt, Protocol, StepItem};

#[derive(Clone, Debug)]
pub(super) struct Grant {
    pub(super) role: String,
    pub(super) var: Option<String>,
    pub(super) held: Option<BTreeSet<String>>,
    pub(super) at: usize,
}

impl Grant {
    pub(super) fn longterm(&self, role: &str, name: &str) -> bool {
        self.role == role && self.var.as_ref().is_none_or(|v| v == name)
    }

    pub(super) fn session(&self, session: usize, role: &str, name: &str) -> bool {
        self.role == role
            && match &self.held {
                None => self.var.as_deref() == Some(name),
                Some(held) => session == 0 && held.contains(name),
            }
    }
}

pub(super) fn step_index(proto: &Protocol, name: &str) -> Option<usize> {
    proto.steps.iter().position(|s| s.name.name == name)
}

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

pub(super) fn held_after(proto: &Protocol, role: &str, step: usize) -> (BTreeSet<String>, bool) {
    let (mut early, mut late) = (BTreeSet::new(), BTreeSet::new());
    for (i, n) in binding_steps(proto, role) {
        if i <= step { &mut early } else { &mut late }.insert(n.to_string());
    }
    let exact = early.is_disjoint(&late);
    (early.difference(&late).cloned().collect(), exact)
}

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

pub(super) fn leak(proto: &Protocol, owner: &str, var: &str, step: usize) -> Grant {
    Grant {
        role: owner.to_string(),
        var: Some(var.to_string()),
        held: None,
        at: cut(proto, step),
    }
}
