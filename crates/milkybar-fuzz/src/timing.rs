//! The timing oracle: the gas of a `verify` rejection, by which secret-dependent check failed.

use std::collections::{BTreeMap, BTreeSet};

use milkybar_core::ast::{BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};
use milkybar_proto::{AssertKind, Generated};

use crate::{Case, Class, Finding, Fuzzer, Trial};

/// Lines of [`Generated::program`] holding an `assert` of `role`'s `verify` block that reads one of
/// its secrets: a `secret` or `nonce` binding, or a `let` computed from one, that it never sends.
pub(crate) fn secret_lines(proto: &Protocol, g: &Generated, role: &str) -> BTreeSet<usize> {
    let sent: BTreeSet<&str> = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .filter_map(|i| match i {
            StepItem::Send(s) if s.from.name == role => Some(&s.vars),
            _ => None,
        })
        .flatten()
        .map(|v| v.name.as_str())
        .collect();
    let own = proto
        .roles
        .iter()
        .filter(|r| r.name.name == role)
        .flat_map(|r| &r.items)
        .filter_map(|i| match i {
            RoleItem::Binding(b) => Some(b),
            RoleItem::Knows(_) => None,
        });
    let local = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .filter_map(|i| match i {
            StepItem::RoleBlock(b) if b.role.name == role => Some(&b.stmts),
            _ => None,
        })
        .flatten()
        .filter_map(|s| match s {
            LocalStmt::Binding(b) => Some(b),
            LocalStmt::Assert(_) => None,
        });
    let mut secret = BTreeSet::new();
    for b in own.chain(local) {
        let tainted = match b.kind {
            BindingKind::Secret | BindingKind::Nonce => true,
            BindingKind::Let => reads(&b.value, role, &secret),
            BindingKind::Public => false,
        };
        if tainted && !sent.contains(b.name.name.as_str()) {
            secret.insert(b.name.name.clone());
        }
    }
    let spans: Vec<_> = proto
        .verifies
        .iter()
        .filter(|v| v.role.as_ref().is_some_and(|r| r.name == role))
        .flat_map(|v| &v.asserts)
        .filter(|a| reads(&a.expr, role, &secret))
        .map(|a| a.span)
        .collect();
    g.asserts
        .iter()
        .filter(|a| a.kind == AssertKind::Protocol && spans.contains(&a.span))
        .map(|a| crate::program_line(a.line))
        .collect()
}

fn reads(e: &Expr, role: &str, names: &BTreeSet<String>) -> bool {
    match &e.kind {
        ExprKind::Ident(n) => names.contains(n),
        ExprKind::Qualified { role: r, var } => r.name == role && names.contains(&var.name),
        ExprKind::Unary { expr, .. } => reads(expr, role, names),
        ExprKind::Binary { left, right, .. } => {
            reads(left, role, names) || reads(right, role, names)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| reads(a, role, names)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => false,
    }
}

/// Within one pool session (so with the role's secrets fixed): a secret-dependent check whose
/// rejections cost different gas, and secret-dependent checks that cost different gas from each
/// other when they fail.
pub(crate) fn findings(f: &Fuzzer, cases: &[Case], trials: &[Trial]) -> Vec<Finding> {
    let mut by: BTreeMap<(usize, usize), Vec<(u64, usize)>> = BTreeMap::new();
    for (i, (c, t)) in cases.iter().zip(trials).enumerate() {
        if let Some((line, gas)) = t.rejection.filter(|r| f.secret_lines.contains(&r.0)) {
            by.entry((c.session, line)).or_default().push((gas, i));
        }
    }
    let finding = |summary: String, at: &[usize]| Finding {
        class: Class::Timing,
        summary,
        cases: at.iter().map(|&i| cases[i].clone()).collect(),
    };
    let mut out = Vec::new();
    let mut varies = BTreeSet::new();
    for ((session, line), v) in &by {
        let (lo, hi) = (v.iter().min().unwrap(), v.iter().max().unwrap());
        if lo.0 != hi.0 && varies.insert(*line) {
            out.push(finding(
                format!(
                    "rejections at the secret-dependent check on generated line {line} cost {} to {} gas ({} rejections in session {session})",
                    lo.0,
                    hi.0,
                    v.len()
                ),
                &[lo.1, hi.1],
            ));
        }
    }
    let sessions: BTreeSet<usize> = by.keys().map(|k| k.0).collect();
    for s in sessions {
        let lines: Vec<(&usize, &(u64, usize))> = by
            .range((s, 0)..=(s, usize::MAX))
            .map(|((_, l), v)| (l, v.iter().min().unwrap()))
            .collect();
        if lines.iter().any(|(_, g)| g.0 != lines[0].1.0) {
            let costs: Vec<String> = lines
                .iter()
                .map(|(l, g)| format!("line {l}: {}", g.0))
                .collect();
            let at: Vec<usize> = lines.iter().map(|(_, g)| g.1).collect();
            out.push(finding(
                format!(
                    "rejection gas tells which secret-dependent check failed ({})",
                    costs.join(", ")
                ),
                &at,
            ));
            break;
        }
    }
    out
}
