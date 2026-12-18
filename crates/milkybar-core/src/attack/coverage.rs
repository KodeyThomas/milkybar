use std::collections::{BTreeMap, BTreeSet};

use super::syntax::{
    bindings_with_owner, expr_refs, public_decl, role_binding, verifier_trusts, wire_delivered_to,
    wire_sent_names,
};
use crate::ast::{BinaryOp, BindingKind, Expr, ExprKind, GoalKind, LocalStmt, Protocol, StepItem};

/// The hash label and payload arguments of a `hash` or `hash_scalar` call whose
/// first argument is a string literal.
pub(super) fn hash_call_parts(e: &Expr) -> Option<(&str, &[Expr])> {
    let ExprKind::Call { callee, args } = &e.kind else {
        return None;
    };
    if callee.name != "hash" && callee.name != "hash_scalar" {
        return None;
    }
    let ExprKind::String(label) = &args.first()?.kind else {
        return None;
    };
    Some((label.as_str(), &args[1..]))
}

fn is_hash_tag_call(e: &Expr) -> bool {
    hash_call_parts(e).is_some()
}

fn is_inv_call(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == "inv")
}

/// Follow identifier aliases in `role` and arithmetic structure to the first
/// call `is_target` accepts. The flag says whether the call was reached through
/// arithmetic or a non-alias call rather than directly through aliases.
fn resolve_call<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
    is_target: fn(&Expr) -> bool,
) -> Option<(&'a Expr, bool)> {
    if is_target(expr) {
        return Some((expr, false));
    }
    match &expr.kind {
        ExprKind::Ident(name) => {
            if !visited.insert(name.clone()) {
                return None;
            }
            let b = role_binding(proto, role, name)?;
            resolve_call(proto, role, &b.value, visited, is_target)
        }
        ExprKind::Qualified { role: r, var } => {
            if !visited.insert(format!("{}.{}", r.name, var.name)) {
                return None;
            }
            let b = role_binding(proto, &r.name, &var.name)?;
            resolve_call(proto, &r.name, &b.value, visited, is_target)
        }
        ExprKind::Unary { expr, .. } => {
            resolve_call(proto, role, expr, visited, is_target).map(|(found, _)| (found, true))
        }
        ExprKind::Binary { left, right, .. } => resolve_call(proto, role, left, visited, is_target)
            .or_else(|| resolve_call(proto, role, right, visited, is_target))
            .map(|(found, _)| (found, true)),
        ExprKind::Call { args, .. } => args
            .iter()
            .find_map(|a| resolve_call(proto, role, a, visited, is_target))
            .map(|(found, _)| (found, true)),
        _ => None,
    }
}

/// Follow identifier aliases in `role` to the first `hash` tag call reached.
fn resolve_hash_tag<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
) -> Option<(&'a Expr, bool)> {
    resolve_call(proto, role, expr, visited, is_hash_tag_call)
}

/// Follow identifier aliases in `role` to the first `inv` call reached.
fn resolve_inv_call<'a>(
    proto: &'a Protocol,
    role: &str,
    expr: &'a Expr,
    visited: &mut BTreeSet<String>,
) -> Option<(&'a Expr, bool)> {
    resolve_call(proto, role, expr, visited, is_inv_call)
}

/// Whether the payloads of two same-label tags have no distinguishing literal
/// or role qualifier at the same argument position. A differing literal such as
/// a direction string separates the tags even though their label matches.
fn tag_payloads_lack_direction_separation(a: &Expr, b: &Expr) -> bool {
    let (Some((_, a_args)), Some((_, b_args))) = (hash_call_parts(a), hash_call_parts(b)) else {
        return false;
    };
    if a_args.len() != b_args.len() {
        return false;
    }
    !a_args
        .iter()
        .zip(b_args)
        .any(|(x, y)| match (&x.kind, &y.kind) {
            (ExprKind::String(l), ExprKind::String(r)) => l != r,
            (ExprKind::Int(l), ExprKind::Int(r)) => l != r,
            (ExprKind::Bool(l), ExprKind::Bool(r)) => l != r,
            (
                ExprKind::Qualified { role: lr, var: lv },
                ExprKind::Qualified { role: rr, var: rv },
            ) => lr.name != rr.name || lv.name != rv.name,
            _ => false,
        })
}

fn expr_attacker_computable(
    proto: &Protocol,
    role: &str,
    e: &Expr,
    wire_sent: &BTreeSet<&str>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    match &e.kind {
        ExprKind::Ident(name) => name_attacker_computable(proto, role, name, wire_sent, visiting),
        ExprKind::Qualified { role: r, var } => {
            name_attacker_computable(proto, &r.name, &var.name, wire_sent, visiting)
        }
        ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::String(_) => true,
        ExprKind::Unary { expr, .. } => {
            expr_attacker_computable(proto, role, expr, wire_sent, visiting)
        }
        ExprKind::Binary { left, right, .. } => {
            expr_attacker_computable(proto, role, left, wire_sent, visiting)
                && expr_attacker_computable(proto, role, right, wire_sent, visiting)
        }
        ExprKind::Call { callee, args } => {
            callee.name != "random"
                && args
                    .iter()
                    .all(|a| expr_attacker_computable(proto, role, a, wire_sent, visiting))
        }
    }
}

fn name_attacker_computable(
    proto: &Protocol,
    role: &str,
    name: &str,
    wire_sent: &BTreeSet<&str>,
    visiting: &mut BTreeSet<String>,
) -> bool {
    if wire_sent.contains(name) {
        return true;
    }
    if proto.groups.iter().any(|g| g.generator.name == name) {
        return true;
    }
    if !visiting.insert(name.to_string()) {
        return false;
    }
    let computed = match role_binding(proto, role, name) {
        Some(b) => match b.kind {
            BindingKind::Public => true,
            BindingKind::Secret | BindingKind::Nonce => false,
            BindingKind::Let => {
                expr_attacker_computable(proto, role, &b.value, wire_sent, visiting)
            }
        },
        None => public_decl(proto, name).is_some(),
    };
    visiting.remove(name);
    computed
}

fn expand_binding_refs(proto: &Protocol, role: &str, names: &mut BTreeSet<String>) {
    loop {
        let before = names.len();
        let snapshot: Vec<String> = names.iter().cloned().collect();
        for name in snapshot {
            if let Some(b) = role_binding(proto, role, &name) {
                expr_refs(&b.value, names);
            }
        }
        if names.len() == before {
            break;
        }
    }
}

/// The delivery menu copies a value only on its own slot (`Replay`) or replaces
/// it outright (`Chosen`, `Offset`, `Identity`), so several agreement tuples sit
/// outside what the search covers. This is a verdict-boundary predicate: it
/// names missing coverage, it does not search for anything.
///
/// * a tuple variable is a plain copy of a received wire value, so the attacker
///   would have to move that value onto a different wire;
/// * a wire-delivered tuple hash whose binding expression is computable from wire
///   values (directly or nested in arithmetic), so the menu cannot synthesise an
///   attacker-chosen hash on that wire;
/// * a wire-delivered tuple inverse whose binding expression is computable from
///   wire values (directly or nested in arithmetic), so the menu cannot
///   synthesise an attacker-chosen inverse on that wire;
/// * two wire tags from distinct roles share a hash label and a payload with no
///   distinguishing literal or role qualifier, so the menu cannot copy a tag
///   from one role's wire onto another (reflection);
/// * the verifier's acceptance depends on a public value delivered on the wire
///   without `knows`, so the menu cannot substitute that value and synthesise the
///   matching tag (unknown key share).
pub(super) fn agreement_coverage_gap(proto: &Protocol, goal: &GoalKind) -> Option<String> {
    let GoalKind::Agreement { verifier, vars, .. } = goal else {
        return None;
    };
    let tuple: BTreeSet<&str> = vars.iter().map(|v| v.name.as_str()).collect();
    let wire_sent = wire_sent_names(proto);
    for step in &proto.steps {
        for item in &step.items {
            let StepItem::RoleBlock(rb) = item else {
                continue;
            };
            for stmt in &rb.stmts {
                let LocalStmt::Binding(b) = stmt else {
                    continue;
                };
                let ExprKind::Ident(src) = &b.value.kind else {
                    continue;
                };
                if !tuple.contains(b.name.name.as_str()) {
                    continue;
                }
                let received_from_peer = proto.steps.iter().any(|st| {
                    st.items.iter().any(|it| match it {
                        StepItem::Send(send) => {
                            send.to.name == rb.role.name
                                && send.from.name != rb.role.name
                                && send.vars.iter().any(|v| v.name == *src)
                        }
                        _ => false,
                    })
                });
                if received_from_peer {
                    return Some(format!(
                        "`{}` is a plain copy of the received wire value `{}`, and delivering a captured value on a different wire is not part of the modelled menu",
                        b.name.name, src
                    ));
                }
            }
        }
    }
    let bindings = bindings_with_owner(proto);
    let mut visiting = BTreeSet::new();
    for (owner, b) in &bindings {
        if !tuple.contains(b.name.name.as_str()) || !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((hash, nested)) = resolve_hash_tag(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        let Some((label, _)) = hash_call_parts(hash) else {
            continue;
        };
        if expr_attacker_computable(proto, owner, hash, &wire_sent, &mut visiting)
            && expr_attacker_computable(proto, owner, &b.value, &wire_sent, &mut visiting)
        {
            return Some(if nested {
                format!(
                    "`{}` is a wire-delivered expression containing a `{label}` hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu",
                    b.name.name
                )
            } else {
                format!(
                    "`{}` is a wire-delivered `{label}` hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu",
                    b.name.name
                )
            });
        }
    }
    for (owner, b) in &bindings {
        if !tuple.contains(b.name.name.as_str()) || !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((inv, nested)) = resolve_inv_call(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        if expr_attacker_computable(proto, owner, inv, &wire_sent, &mut visiting)
            && expr_attacker_computable(proto, owner, &b.value, &wire_sent, &mut visiting)
        {
            return Some(if nested {
                format!(
                    "`{}` is a wire-delivered expression containing `inv` over values computable from the wire; synthesising an attacker-chosen inverse on that wire is not part of the modelled menu",
                    b.name.name
                )
            } else {
                format!(
                    "`{}` is a wire-delivered `inv` over values computable from the wire; synthesising an attacker-chosen inverse on that wire is not part of the modelled menu",
                    b.name.name
                )
            });
        }
    }
    let mut tags_by_label: BTreeMap<&str, Vec<(&str, &str, &Expr)>> = BTreeMap::new();
    for (owner, b) in &bindings {
        if !wire_sent.contains(b.name.name.as_str()) {
            continue;
        }
        let mut visited = BTreeSet::new();
        let Some((hash, _)) = resolve_hash_tag(proto, owner, &b.value, &mut visited) else {
            continue;
        };
        if let Some((label, _)) = hash_call_parts(hash) {
            tags_by_label
                .entry(label)
                .or_default()
                .push((*owner, b.name.name.as_str(), hash));
        }
    }
    for (label, tags) in &tags_by_label {
        let mut sorted = tags.clone();
        sorted.sort_unstable_by_key(|(owner, name, _)| (*owner, *name));
        for i in 0..sorted.len() {
            let (role_a, name_a, expr_a) = sorted[i];
            for (role_b, name_b, expr_b) in sorted.iter().skip(i + 1) {
                if role_a == *role_b {
                    continue;
                }
                if !tuple.contains(name_a) && !tuple.contains(*name_b) {
                    continue;
                }
                if !tag_payloads_lack_direction_separation(expr_a, expr_b) {
                    continue;
                }
                return Some(format!(
                    "wire tags `{name_a}` ({role_a}) and `{name_b}` ({role_b}) share the hash label `{label}`; without direction separation the modelled menu cannot copy a tag from one wire onto another (reflection)"
                ));
            }
        }
    }
    let tuple_has_tag = bindings.iter().any(|(owner, b)| {
        if !tuple.contains(b.name.name.as_str()) {
            return false;
        }
        let mut visited = BTreeSet::new();
        resolve_hash_tag(proto, owner, &b.value, &mut visited).is_some()
    });
    if tuple_has_tag {
        let mut operands: BTreeSet<String> = BTreeSet::new();
        for v in &proto.verifies {
            if !v.role.as_ref().is_some_and(|r| r.name == verifier.name) {
                continue;
            }
            for a in &v.asserts {
                expr_refs(&a.expr, &mut operands);
            }
        }
        expand_binding_refs(proto, &verifier.name, &mut operands);
        for name in &operands {
            let Some((owner, _)) = public_decl(proto, name) else {
                continue;
            };
            if owner != verifier.name
                && wire_delivered_to(proto, &verifier.name, name)
                && !verifier_trusts(proto, &verifier.name, owner, name)
            {
                return Some(format!(
                    "`{}`'s acceptance depends on `{name}`, a public value received from `{owner}` on the wire without `knows`; substituting that wire value and synthesising the matching tag is not part of the modelled menu",
                    verifier.name
                ));
            }
        }
    }
    None
}

/// Secrecy is decided over concrete runs whose deliveries come from the menu
/// and one-slot constants, so a delivery chosen in relation to other wires is
/// never tried. That is complete only while no delivered value can reshape
/// what is revealed: in a product of a value depending on a delivery with a
/// value the attacker cannot compute, the delivery may cancel a mask (for
/// example `k * (u - 2*v - 3)` with `u = 2*v + 3`), so a secrecy HOLDS is not
/// claimed for such a protocol.
pub(super) fn secrecy_coverage_gap(proto: &Protocol) -> Option<String> {
    for (owner, b) in bindings_with_owner(proto) {
        let delivered = |side: &Expr| {
            let mut names = BTreeSet::new();
            expr_refs(side, &mut names);
            expand_binding_refs(proto, owner, &mut names);
            names.iter().any(|n| wire_delivered_to(proto, owner, n))
        };
        let hidden = |side: &Expr| hidden_in(proto, owner, side);
        let mut stack = vec![&b.value];
        while let Some(e) = stack.pop() {
            match &e.kind {
                ExprKind::Binary { op, left, right } => {
                    if *op == BinaryOp::Mul
                        && ((delivered(left) && hidden(right))
                            || (delivered(right) && hidden(left)))
                    {
                        return Some(format!(
                            "`{}` of `{owner}` multiplies a delivered value by one the attacker cannot compute, and deliveries related across wires are not searched",
                            b.name.name
                        ));
                    }
                    stack.extend([&**left, &**right]);
                }
                ExprKind::Unary { expr, .. } => stack.push(expr),
                ExprKind::Call { args, .. } => stack.extend(args),
                _ => {}
            }
        }
    }
    None
}

/// Whether `e`, evaluated by `owner`, depends on a value of `owner` the
/// attacker cannot compute: a secret, a nonce or an unsent local `random`
/// draw. The walk stops at values `owner` itself sends or declares public, and
/// at names `owner` does not bind (received or imported values). Names are
/// resolved within `owner` only, so a same-named value of another role never
/// makes a hidden one look known.
fn hidden_in(proto: &Protocol, owner: &str, e: &Expr) -> bool {
    fn draws(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Call { callee, args } => callee.name == "random" || args.iter().any(draws),
            ExprKind::Binary { left, right, .. } => draws(left) || draws(right),
            ExprKind::Unary { expr, .. } => draws(expr),
            _ => false,
        }
    }
    let sent_by_owner = |name: &str| {
        proto.steps.iter().flat_map(|st| &st.items).any(|it| {
            matches!(it, StepItem::Send(sd) if sd.from.name == owner && sd.vars.iter().any(|v| v.name == name))
        })
    };
    if draws(e) {
        return true;
    }
    let mut stack = BTreeSet::new();
    expr_refs(e, &mut stack);
    let mut seen = BTreeSet::new();
    while let Some(name) = stack.pop_first() {
        if !seen.insert(name.clone()) || sent_by_owner(&name) {
            continue;
        }
        let Some(b) = role_binding(proto, owner, &name) else {
            continue;
        };
        match b.kind {
            BindingKind::Secret | BindingKind::Nonce => return true,
            BindingKind::Public => {}
            BindingKind::Let if draws(&b.value) => return true,
            BindingKind::Let => expr_refs(&b.value, &mut stack),
        }
    }
    false
}
