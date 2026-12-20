use std::collections::BTreeSet;

use crate::ast::{
    BindingKind, BindingStmt, Expr, ExprKind, Ident, LocalStmt, Protocol, RoleItem, StepItem,
};
use crate::codes;
use crate::span::Diagnostic;

fn collect_literals(e: &Expr, out: &mut BTreeSet<u64>) {
    match &e.kind {
        ExprKind::Int(n) => {
            out.insert(*n);
        }
        ExprKind::Unary { expr, .. } => collect_literals(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_literals(left, out);
            collect_literals(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                collect_literals(a, out);
            }
        }
        _ => {}
    }
}

pub(super) fn protocol_literals(proto: &Protocol) -> BTreeSet<u64> {
    let mut out = BTreeSet::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                collect_literals(&b.value, &mut out);
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) => {
                    for s in &rb.stmts {
                        match s {
                            LocalStmt::Binding(b) => collect_literals(&b.value, &mut out),
                            LocalStmt::Assert(a) => collect_literals(&a.expr, &mut out),
                            LocalStmt::Set(s) => collect_literals(&s.value, &mut out),
                        }
                    }
                }
                StepItem::Send(_) => {}
            }
        }
    }
    for v in &proto.verifies {
        for a in &v.asserts {
            collect_literals(&a.expr, &mut out);
        }
    }
    out
}

/// Every variable name that is sent on a wire, plainly or with `reveal`.
pub(super) fn wire_sent_names(proto: &Protocol) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    for step in &proto.steps {
        for item in &step.items {
            if let StepItem::Send(send) = item {
                for v in &send.vars {
                    out.insert(v.name.as_str());
                }
            }
        }
    }
    out
}

/// The role that declares `name` as a role-level `public` binding, if any.
pub(super) fn public_decl<'a>(
    proto: &'a Protocol,
    name: &str,
) -> Option<(&'a str, &'a BindingStmt)> {
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.kind == BindingKind::Public
                && b.name.name == name
            {
                return Some((r.name.name.as_str(), b));
            }
        }
    }
    None
}

pub(super) fn role_binding<'a>(
    proto: &'a Protocol,
    role: &str,
    name: &str,
) -> Option<&'a BindingStmt> {
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it
                && rb.role.name == role
            {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && b.name.name == name
                    {
                        return Some(b);
                    }
                }
            }
        }
    }
    for r in &proto.roles {
        if r.name.name != role {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == name
            {
                return Some(b);
            }
        }
    }
    None
}

pub(super) fn wire_delivered_to(proto: &Protocol, role: &str, name: &str) -> bool {
    proto.steps.iter().any(|st| {
        st.items.iter().any(|it| match it {
            StepItem::Send(send) => {
                send.to.name == role
                    && send.from.name != role
                    && send.vars.iter().any(|v| v.name == name)
            }
            _ => false,
        })
    })
}

pub(super) fn bindings_with_owner(proto: &Protocol) -> Vec<(&str, &BindingStmt)> {
    let mut out = Vec::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                out.push((r.name.name.as_str(), b));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        out.push((rb.role.name.as_str(), b));
                    }
                }
            }
        }
    }
    out
}

pub(super) fn role_exists(proto: &Protocol, id: &Ident) -> Result<(), Diagnostic> {
    if proto.roles.iter().any(|r| r.name.name == id.name) {
        Ok(())
    } else {
        Err(Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("unknown role `{}`", id.name),
            id.span,
        ))
    }
}

pub(super) fn shadowed_generator_binding(proto: &Protocol) -> Option<&BindingStmt> {
    let gens: BTreeSet<&str> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.as_str())
        .collect();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && gens.contains(b.name.name.as_str())
            {
                return Some(b);
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && gens.contains(b.name.name.as_str())
                    {
                        return Some(b);
                    }
                }
            }
        }
    }
    None
}

pub(super) fn expr_references(e: &Expr, name: &str) -> bool {
    match &e.kind {
        ExprKind::Ident(n) => n == name,
        ExprKind::Qualified { var, .. } => var.name == name,
        ExprKind::Unary { expr, .. } => expr_references(expr, name),
        ExprKind::Binary { left, right, .. } => {
            expr_references(left, name) || expr_references(right, name)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| expr_references(a, name)),
        _ => false,
    }
}

pub(super) fn expr_refs(e: &Expr, out: &mut BTreeSet<String>) {
    match &e.kind {
        ExprKind::Ident(n) => {
            out.insert(n.clone());
        }
        ExprKind::Qualified { var, .. } => {
            out.insert(var.name.clone());
        }
        ExprKind::Unary { expr, .. } => expr_refs(expr, out),
        ExprKind::Binary { left, right, .. } => {
            expr_refs(left, out);
            expr_refs(right, out);
        }
        ExprKind::Call { args, .. } => {
            for a in args {
                expr_refs(a, out);
            }
        }
        _ => {}
    }
}

pub(super) fn ident_name(e: &Expr) -> Option<String> {
    match &e.kind {
        ExprKind::Ident(n) => Some(n.clone()),
        _ => None,
    }
}

pub(super) fn verifier_trusts(
    proto: &Protocol,
    verifier: &str,
    owner: &str,
    statement: &str,
) -> bool {
    for r in &proto.roles {
        if r.name.name != verifier {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Knows(k) = it
                && k.owner.name == owner
                && k.var.name == statement
            {
                return true;
            }
        }
    }
    false
}

/// Structural equality of two expressions, ignoring source spans: expansion
/// copies a macro argument and gives each copy its own span.
pub(super) fn same_expr(a: &Expr, b: &Expr) -> bool {
    match (&a.kind, &b.kind) {
        (ExprKind::Ident(x), ExprKind::Ident(y)) => x == y,
        (ExprKind::Qualified { role: r1, var: v1 }, ExprKind::Qualified { role: r2, var: v2 }) => {
            r1.name == r2.name && v1.name == v2.name
        }
        (ExprKind::Int(x), ExprKind::Int(y)) => x == y,
        (ExprKind::String(x), ExprKind::String(y)) => x == y,
        (ExprKind::Bool(x), ExprKind::Bool(y)) => x == y,
        (ExprKind::Unary { op: o1, expr: e1 }, ExprKind::Unary { op: o2, expr: e2 }) => {
            o1 == o2 && same_expr(e1, e2)
        }
        (
            ExprKind::Binary {
                op: o1,
                left: l1,
                right: r1,
            },
            ExprKind::Binary {
                op: o2,
                left: l2,
                right: r2,
            },
        ) => o1 == o2 && same_expr(l1, l2) && same_expr(r1, r2),
        (
            ExprKind::Call {
                callee: c1,
                args: a1,
            },
            ExprKind::Call {
                callee: c2,
                args: a2,
            },
        ) => {
            c1.name == c2.name
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(x, y)| same_expr(x, y))
        }
        _ => false,
    }
}

pub(super) fn find_binding_value<'a>(
    proto: &'a Protocol,
    owner: &str,
    name: &str,
) -> Option<&'a Expr> {
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                if rb.role.name != owner {
                    continue;
                }
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && b.name.name == name
                    {
                        return Some(&b.value);
                    }
                }
            }
        }
    }
    for r in &proto.roles {
        if r.name.name != owner {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == name
            {
                return Some(&b.value);
            }
        }
    }
    None
}
