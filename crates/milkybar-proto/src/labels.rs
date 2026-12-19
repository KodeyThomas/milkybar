//! The one labelling function (WS18 design §5): which role state is secret and which protocol
//! checks read a secret. The manifest `labels`, the fuzzer's timing oracle and WS14's generated
//! qualifiers all read it, so they cannot drift.

use std::collections::{BTreeMap, BTreeSet};

use milkybar_core::ast::{
    BindingKind, BindingStmt, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem,
};
use milkybar_core::span::Span;

use crate::{AssertKind, Channel, Generated};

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
            LocalStmt::Assert(_) => None,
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
        ExprKind::Unary { expr, .. } => reads(expr, role, secret),
        ExprKind::Binary { left, right, .. } => {
            reads(left, role, secret) || reads(right, role, secret)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| reads(a, role, secret)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => false,
    }
}

/// Fills [`crate::Role::labels`] and [`crate::AssertSite::secret`] of `g`, generated from `proto`.
pub(crate) fn label(proto: &Protocol, g: &mut Generated) {
    let mut secret: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for r in &g.roles {
        let sent: BTreeSet<&str> = g
            .messages
            .iter()
            .filter(|m| m.from == r.name && matches!(m.channel, Channel::Wire { .. }))
            .map(|m| m.var.as_str())
            .collect();
        let mut own = BTreeMap::from([(r.name.clone(), BTreeSet::new())]);
        for b in bindings(proto, &r.name) {
            let tainted = match b.kind {
                BindingKind::Secret | BindingKind::Nonce => true,
                BindingKind::Let => reads(&b.value, Some(&r.name), &own),
                BindingKind::Public => false,
            };
            if tainted && !sent.contains(b.name.name.as_str()) {
                own.get_mut(&r.name).unwrap().insert(b.name.name.clone());
            }
        }
        secret.extend(own);
    }
    for r in &mut g.roles {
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
                let received = g.messages.iter().find(|m| m.to == r.name && m.var == var);
                match received.map(|m| &m.channel) {
                    Some(Channel::Known) => Origin::Knows,
                    Some(Channel::Wire { .. }) => Origin::Received,
                    None => Origin::Public,
                }
            })
        };
        r.labels = r
            .state
            .iter()
            .map(|v| Label {
                origin: origin(&v.name),
                secret: secret[&r.name].contains(&v.name),
            })
            .collect();
    }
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
                LocalStmt::Binding(_) => None,
            })
        });
    let verify_checks = proto.verifies.iter().flat_map(|v| {
        let role = v.role.as_ref().map(|r| r.name.as_str());
        v.asserts.iter().map(move |a| (role, a))
    });
    let checks: Vec<Span> = step_checks
        .chain(verify_checks)
        .filter(|(role, a)| reads(&a.expr, *role, &secret))
        .map(|(_, a)| a.span)
        .collect();
    for a in &mut g.asserts {
        a.secret = a.kind == AssertKind::Protocol && checks.contains(&a.span);
    }
}
