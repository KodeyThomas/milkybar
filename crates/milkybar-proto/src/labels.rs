//! The one labelling function (WS18 design §5): which role state is secret and which protocol
//! checks read a secret. The manifest `labels`, the fuzzer's timing oracle and WS14's generated
//! qualifiers all read it, so they cannot drift.

use std::collections::{BTreeMap, BTreeSet};

use milkybar_core::ast::{
    BindingKind, BindingStmt, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem,
};
use milkybar_core::span::Span;

use crate::generate::RoleGen;
use crate::{Channel, Message};

/// Where a state variable's value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Secret,
    Nonce,
    Public,
    Let,
    /// Read from a wire message.
    Received,
    /// Imported by a role-level `knows`.
    Knows,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Secret => "secret",
            Origin::Nonce => "nonce",
            Origin::Public => "public",
            Origin::Let => "let",
            Origin::Received => "received",
            Origin::Knows => "knows",
        }
    }
}

/// A state variable's label. A variable with no binding, import or receive (a macro temporary
/// the generator introduced) is `Public`, which over-approximates the attacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Label {
    pub origin: Origin,
    /// A `secret` or `nonce` binding, or a `let` computed from one, that the role never sends:
    /// every send declassifies.
    pub secret: bool,
}

/// Each binding of `role` in evaluation order: role-level items, then its step blocks.
fn bindings<'p>(proto: &'p Protocol, role: &'p str) -> impl Iterator<Item = &'p BindingStmt> {
    let own = proto
        .roles
        .iter()
        .filter(move |r| r.name.name == role)
        .flat_map(|r| &r.items)
        .filter_map(|i| match i {
            RoleItem::Binding(b) => Some(b),
            RoleItem::Knows(_) => None,
        });
    let local = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .filter_map(move |i| match i {
            StepItem::RoleBlock(b) if b.role.name == role => Some(&b.stmts),
            _ => None,
        })
        .flatten()
        .filter_map(|s| match s {
            LocalStmt::Binding(b) => Some(b),
            LocalStmt::Assert(_) | LocalStmt::Set(_) => None,
        });
    own.chain(local)
}

/// Whether `e`, evaluated by `role` (`None`: the global `verify`), reads a name in `secret`.
fn reads(e: &Expr, role: Option<&str>, secret: &BTreeMap<String, BTreeSet<String>>) -> bool {
    let of = |r: &str, n: &str| secret.get(r).is_some_and(|s| s.contains(n));
    match &e.kind {
        ExprKind::Ident(n) => role.is_some_and(|r| of(r, n)),
        ExprKind::Qualified { role: r, var } => {
            role.is_none_or(|own| own == r.name) && of(&r.name, &var.name)
        }
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => reads(expr, role, secret),
        ExprKind::Binary { left, right, .. } => {
            reads(left, role, secret) || reads(right, role, secret)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| reads(a, role, secret)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => false,
    }
}

/// The labelling of a planned protocol, computed before emission so that the generated code
/// carries it as qualifiers (WS14 M8) and [`crate::Role::labels`] repeats it.
pub(crate) struct Labelling {
    /// Per role, the label of each state field, in field order.
    pub(crate) roles: Vec<Vec<Label>>,
    /// Per role, the fields computed from a `secret` or `nonce` binding, sent or not. A sent one
    /// stays secret in the generated code until the entry that sends it.
    pub(crate) tainted: Vec<BTreeSet<String>>,
    /// The protocol `assert`s (step and `verify`) that read a secret of their role.
    pub(crate) checks: Vec<Span>,
}

impl Labelling {
    /// Whether the protocol `assert` at `span` reads a secret.
    pub(crate) fn secret_check(&self, span: Span) -> bool {
        self.checks.contains(&span)
    }
}

/// Label the state of every role of `roles` (name and fields), which exchange `messages`.
pub(crate) fn label(proto: &Protocol, roles: &[RoleGen], messages: &[Message]) -> Labelling {
    let mut secret: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut tainted = Vec::new();
    for r in roles {
        let sent: BTreeSet<&str> = messages
            .iter()
            .filter(|m| m.from == r.name && matches!(m.channel, Channel::Wire { .. }))
            .map(|m| m.var.as_str())
            .collect();
        let mut own = BTreeMap::from([(r.name.clone(), BTreeSet::new())]);
        let mut all = BTreeMap::from([(r.name.clone(), BTreeSet::new())]);
        for b in bindings(proto, &r.name) {
            let reads_in = |set: &BTreeMap<String, BTreeSet<String>>| match b.kind {
                BindingKind::Secret | BindingKind::Nonce => true,
                BindingKind::Let => reads(&b.value, Some(&r.name), set),
                BindingKind::Public => false,
            };
            let name = &b.name.name;
            if reads_in(&own) && !sent.contains(name.as_str()) {
                own.get_mut(&r.name).unwrap().insert(name.clone());
            }
            if reads_in(&all) {
                all.get_mut(&r.name).unwrap().insert(name.clone());
            }
        }
        secret.extend(own);
        tainted.extend(all.into_values());
    }
    let labels = roles
        .iter()
        .map(|r| {
            let declared: BTreeMap<&str, Origin> = bindings(proto, &r.name)
                .map(|b| {
                    let origin = match b.kind {
                        BindingKind::Secret => Origin::Secret,
                        BindingKind::Nonce => Origin::Nonce,
                        BindingKind::Public => Origin::Public,
                        BindingKind::Let => Origin::Let,
                    };
                    (b.name.name.as_str(), origin)
                })
                .collect();
            let origin = |var: &str| {
                declared.get(var).copied().unwrap_or_else(|| {
                    let received = messages.iter().find(|m| m.to == r.name && m.var == var);
                    match received.map(|m| &m.channel) {
                        Some(Channel::Known) => Origin::Knows,
                        Some(Channel::Wire { .. }) => Origin::Received,
                        None => Origin::Public,
                    }
                })
            };
            r.fields
                .iter()
                .map(|(v, _)| Label {
                    origin: origin(v),
                    secret: secret[&r.name].contains(v),
                })
                .collect()
        })
        .collect();
    let step_checks = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .filter_map(|i| match i {
            StepItem::RoleBlock(b) => Some(b),
            StepItem::Send(_) => None,
        })
        .flat_map(|b| {
            b.stmts.iter().filter_map(|s| match s {
                LocalStmt::Assert(a) => Some((Some(b.role.name.as_str()), a)),
                LocalStmt::Binding(_) | LocalStmt::Set(_) => None,
            })
        });
    let verify_checks = proto.verifies.iter().flat_map(|v| {
        let role = v.role.as_ref().map(|r| r.name.as_str());
        v.asserts.iter().map(move |a| (role, a))
    });
    let checks = step_checks
        .chain(verify_checks)
        .filter(|(role, a)| reads(&a.expr, *role, &secret))
        .map(|(_, a)| a.span)
        .collect();
    Labelling {
        roles: labels,
        tainted,
        checks,
    }
}
