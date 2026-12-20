use std::collections::{BTreeMap, BTreeSet};

use super::facts::{Facts, first_writer, node_refs, reachable};
use super::summary::{Entry, Node, NodeId, Origin, Part, Summary};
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
        ExprKind::Int(_) | ExprKind::Bool(_) | ExprKind::String(_) | ExprKind::Bytes(_) => true,
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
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
/// attacker may be unable to compute: a secret, a nonce or a local `random`
/// draw, sent or not, since a sent draw under the same name in another step
/// does not make this one known. Every binding of `owner` with a referenced
/// name counts, so neither shadowing nor a same-named value of another role
/// hides one; names `owner` does not bind (received or imported) stop the walk.
fn hidden_in(proto: &Protocol, owner: &str, e: &Expr) -> bool {
    fn draws(e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Call { callee, args } => callee.name == "random" || args.iter().any(draws),
            ExprKind::Binary { left, right, .. } => draws(left) || draws(right),
            ExprKind::Unary { expr, .. } => draws(expr),
            _ => false,
        }
    }
    let bindings = bindings_with_owner(proto);
    let mut stack = BTreeSet::new();
    expr_refs(e, &mut stack);
    let mut seen = BTreeSet::new();
    if draws(e) {
        return true;
    }
    while let Some(name) = stack.pop_first() {
        if !seen.insert(name.clone()) {
            continue;
        }
        for (_, b) in bindings
            .iter()
            .filter(|(o, b)| *o == owner && b.name.name == name)
        {
            match b.kind {
                BindingKind::Secret | BindingKind::Nonce => return true,
                BindingKind::Let if draws(&b.value) => return true,
                BindingKind::Let => expr_refs(&b.value, &mut stack),
                BindingKind::Public => {}
            }
        }
    }
    false
}

/// A summary node in its entry.
type At<'s> = (&'s Entry, NodeId);

/// The children of a summary node.
fn children(node: &Node) -> Vec<NodeId> {
    match node {
        Node::Field(_)
        | Node::Inbox(_)
        | Node::Draw { .. }
        | Node::Generator(_)
        | Node::Identity
        | Node::Const(_)
        | Node::Bytes(_)
        | Node::True => Vec::new(),
        &Node::Add(a, b)
        | &Node::Sub(a, b)
        | &Node::Mul(a, b)
        | &Node::PointAdd(a, b)
        | &Node::Eq(a, b) => vec![a, b],
        &Node::Neg(a)
        | &Node::Inv(a)
        | &Node::Pow(a, _)
        | &Node::PointDbl(a)
        | &Node::PointNeg(a)
        | &Node::Not(a)
        | &Node::NonZero(a)
        | &Node::Slice { base: a, .. } => vec![a],
        Node::Concat(parts) => parts.clone(),
        Node::Msm(pairs) => pairs.iter().flat_map(|&(k, p)| [k, p]).collect(),
        Node::Hash { items, .. } => items.iter().map(|i| i.1).collect(),
    }
}

/// The coverage predicates over the entry summaries (WS18 M10). They over-approximate the
/// AST's: every value a predicate cannot tell is treated as the one that reports a gap.
struct Cover<'s> {
    facts: Facts<'s>,
    summary: &'s Summary,
}

impl<'s> Cover<'s> {
    /// Every binding: a setup or step write other than a received value's own.
    fn bindings(&self) -> Vec<(&'s str, &'s str, At<'s>)> {
        let summary: &'s Summary = self.summary;
        (summary.entries.iter())
            .filter(|e| e.part != Part::Verify)
            .filter_map(|e| e.single().map(|l| (e, l)))
            .flat_map(|(e, l)| l.writes.iter().map(move |(v, n)| (e, l, v, *n)))
            .filter(|(_, l, v, n)| !matches!(&l.nodes[*n as usize], Node::Inbox(w) if w == *v))
            .map(|(e, _, v, n)| (e.role.as_str(), v.as_str(), (e, n)))
            .collect()
    }

    /// Every node `kind` accepts that `at` reaches, through `role`'s bindings of the names it
    /// reads, each with whether arithmetic or a call lies on the way.
    fn reach(&self, role: &str, at: At<'s>, kind: fn(&Node) -> bool) -> Vec<(At<'s>, bool)> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack = vec![(at, false)];
        while let Some(((e, n), nested)) = stack.pop() {
            if !seen.insert((std::ptr::from_ref(e), n)) {
                continue;
            }
            let node = &e.paths[0].nodes[n as usize];
            if kind(node) {
                out.push(((e, n), nested));
            }
            match node {
                Node::Field(v) | Node::Inbox(v) => {
                    let writers = self.facts.writers(role, v);
                    stack.extend(writers.into_iter().map(|w| (w, nested)));
                }
                _ => stack.extend(children(node).into_iter().map(|m| ((e, m), true))),
            }
        }
        out
    }

    /// The first node `kind` accepts that `at` reaches, as the AST's `resolve_call` finds it:
    /// a name through `role`'s first binding of it, else the parts in source order.
    fn first(
        &self,
        role: &str,
        at: At<'s>,
        kind: fn(&Node) -> bool,
        seen: &mut BTreeSet<String>,
    ) -> Option<At<'s>> {
        let (e, n) = at;
        let node = &e.paths[0].nodes[n as usize];
        if kind(node) {
            return Some(at);
        }
        match node {
            Node::Field(v) | Node::Inbox(v) => {
                let next = first_writer(&self.facts, role, v).filter(|_| seen.insert(v.clone()))?;
                self.first(role, next, kind, seen)
            }
            _ => (children(node).into_iter()).find_map(|m| self.first(role, (e, m), kind, seen)),
        }
    }

    /// Whether the attacker may compute node `at` of `role` from its parts: `false` only for
    /// a draw, or a name labelled secret or nonce (or a binding built from one), that no wire
    /// carries. A part the entry writes to a wire-sent name is known as such.
    fn computable(&self, role: &str, (e, n): At<'s>, visiting: &mut BTreeSet<String>) -> bool {
        match &e.paths[0].nodes[n as usize] {
            Node::Field(v) | Node::Inbox(v) => self.name_computable(role, v, visiting),
            Node::Draw { var, .. } => self.facts.wire_sent(var),
            node => (children(node).into_iter()).all(|m| {
                (e.paths[0].writes.iter()).any(|w| w.1 == m && self.facts.wire_sent(&w.0))
                    || self.computable(role, (e, m), visiting)
            }),
        }
    }

    fn name_computable(&self, role: &str, var: &str, visiting: &mut BTreeSet<String>) -> bool {
        if self.facts.wire_sent(var) {
            return true;
        }
        if !visiting.insert(var.to_string()) {
            return false;
        }
        let computed = match self.facts.origin(role, var) {
            Some(Origin::Secret | Origin::Nonce) => false,
            Some(Origin::Let) => {
                let writers = self.facts.writers(role, var);
                writers.is_empty()
                    || (writers.into_iter()).any(|w| self.computable(role, w, visiting))
            }
            _ => true,
        };
        visiting.remove(var);
        computed
    }
}

/// [`agreement_coverage_gap`] over the entry summaries: the same five gaps, each reported
/// wherever the summary cannot rule it out. A summary with a gap is a coverage gap.
pub(super) fn summary_agreement_coverage_gap(summary: &Summary, goal: &GoalKind) -> Option<String> {
    let GoalKind::Agreement { verifier, vars, .. } = goal else {
        return None;
    };
    if let Some(gap) = &summary.gap {
        return Some(format!(
            "the symbolic VM has no summary of the protocol: {gap}"
        ));
    }
    if summary.has_branches() {
        return Some("a branching summary is not yet supported by coverage analysis".into());
    }
    let cover = Cover {
        facts: Facts(summary),
        summary,
    };
    let facts = &cover.facts;
    let tuple: BTreeSet<&str> = vars.iter().map(|v| v.name.as_str()).collect();
    let bindings = cover.bindings();
    // A plain copy of a received value.
    for &(role, var, (e, n)) in &bindings {
        let (Node::Field(src) | Node::Inbox(src)) = &e.paths[0].nodes[n as usize] else {
            continue;
        };
        if tuple.contains(var) && src != var && facts.delivered(role, src) {
            return Some(format!(
                "`{var}` is a plain copy of the received wire value `{src}`, and delivering a captured value on a different wire is not part of the modelled menu"
            ));
        }
    }
    let is_hash = |n: &Node| matches!(n, Node::Hash { .. });
    let is_inv = |n: &Node| matches!(n, Node::Inv(_));
    let mut visiting = BTreeSet::new();
    for &(role, var, at) in &bindings {
        if !tuple.contains(var) || !facts.wire_sent(var) {
            continue;
        }
        for (target, nested) in cover.reach(role, at, is_hash) {
            let Node::Hash { tag: label, .. } = &target.0.paths[0].nodes[target.1 as usize] else {
                continue;
            };
            if cover.computable(role, target, &mut visiting)
                && cover.computable(role, at, &mut visiting)
            {
                let what = if nested {
                    "expression containing a"
                } else {
                    ""
                };
                return Some(format!(
                    "`{var}` is a wire-delivered {what}{}`{label}` hash over values computable from the wire; synthesising an attacker-chosen hash on that wire is not part of the modelled menu",
                    if nested { " " } else { "" }
                ));
            }
        }
        for (target, nested) in cover.reach(role, at, is_inv) {
            if cover.computable(role, target, &mut visiting)
                && cover.computable(role, at, &mut visiting)
            {
                let what = if nested { "expression containing " } else { "" };
                return Some(format!(
                    "`{var}` is a wire-delivered {what}`inv` over values computable from the wire; synthesising an attacker-chosen inverse on that wire is not part of the modelled menu"
                ));
            }
        }
    }
    // Wire tags of two roles that share a label without a separating constant.
    let mut tags: Vec<(&str, &str, At)> = Vec::new();
    for &(role, var, at) in bindings.iter().filter(|b| facts.wire_sent(b.1)) {
        // The first hash, as the AST takes it: a later one is not the wire's tag.
        let first = cover.first(role, at, is_hash, &mut BTreeSet::new());
        tags.extend(first.map(|t| (role, var, t)));
    }
    tags.sort_by_key(|t| (t.0, t.1));
    for (i, &(role_a, name_a, (ea, na))) in tags.iter().enumerate() {
        for &(role_b, name_b, (eb, nb)) in &tags[i + 1..] {
            let (
                Node::Hash {
                    tag: la, items: ia, ..
                },
                Node::Hash {
                    tag: lb, items: ib, ..
                },
            ) = (
                &ea.paths[0].nodes[na as usize],
                &eb.paths[0].nodes[nb as usize],
            )
            else {
                continue;
            };
            if role_a == role_b || la != lb || (!tuple.contains(name_a) && !tuple.contains(name_b))
            {
                continue;
            }
            let separated = ia.len() != ib.len()
                || ia.iter().zip(ib).any(|(x, y)| {
                    matches!(
                        (&ea.paths[0].nodes[x.1 as usize], &eb.paths[0].nodes[y.1 as usize]),
                        (Node::Const(p), Node::Const(q)) if p != q
                    )
                });
            if !separated {
                return Some(format!(
                    "wire tags `{name_a}` ({role_a}) and `{name_b}` ({role_b}) share the hash label `{la}`; without direction separation the modelled menu cannot copy a tag from one wire onto another (reflection)"
                ));
            }
        }
    }
    // A public value of another role, delivered without `knows`, that acceptance reads.
    let has_tag = (bindings.iter())
        .any(|&(role, var, at)| tuple.contains(var) && !cover.reach(role, at, is_hash).is_empty());
    if has_tag {
        let verifier = verifier.name.as_str();
        let mut operands: BTreeSet<String> = (summary.entries.iter())
            .filter(|e| e.role == verifier && e.part == Part::Verify)
            .flat_map(|e| {
                e.paths[0]
                    .constraints
                    .iter()
                    .flat_map(move |c| node_refs(e, c.0))
            })
            .map(String::from)
            .collect();
        loop {
            let more: BTreeSet<String> = (operands.iter())
                .flat_map(|v| facts.writers(verifier, v))
                .flat_map(|(e, n)| node_refs(e, n))
                .map(String::from)
                .collect();
            let before = operands.len();
            operands.extend(more);
            if operands.len() == before {
                break;
            }
        }
        for name in &operands {
            let owners = (summary.origins.iter())
                .filter(|(r, v, o)| v == name && *o == Origin::Public && r != verifier);
            for (owner, _, _) in owners {
                let known = (summary.messages.iter())
                    .any(|m| m.known && m.from == *owner && m.to == verifier && m.var == *name);
                if facts.delivered(verifier, name) && !known {
                    return Some(format!(
                        "`{verifier}`'s acceptance depends on `{name}`, a public value received from `{owner}` on the wire without `knows`; substituting that wire value and synthesising the matching tag is not part of the modelled menu"
                    ));
                }
            }
        }
    }
    None
}

/// [`secrecy_coverage_gap`] over the entry summaries: a product, anywhere in a role's setup
/// or step entries, of a value that reaches a delivery with one that reaches a draw, or a
/// name labelled secret or nonce (or not labelled at all). A summary with a gap is a
/// coverage gap.
pub(super) fn summary_secrecy_coverage_gap(summary: &Summary) -> Option<String> {
    if let Some(gap) = &summary.gap {
        return Some(format!(
            "the symbolic VM has no summary of the protocol: {gap}"
        ));
    }
    if summary.has_branches() {
        return Some("a branching summary is not yet supported by coverage analysis".into());
    }
    let facts = Facts(summary);
    // Whether a node reaches a name of `role` that `bad` accepts, through `role`'s bindings.
    let reaches =
        |role: &str, (e, n): At, bad: &dyn Fn(&str) -> bool, stop: &dyn Fn(&str) -> bool| {
            let mut seen = BTreeSet::new();
            let mut stack = vec![(e, n)];
            while let Some((e, n)) = stack.pop() {
                let mut nodes = BTreeSet::new();
                reachable(e, n, &mut nodes);
                for m in nodes {
                    if let Node::Field(v) | Node::Inbox(v) = &e.paths[0].nodes[m as usize] {
                        if bad(v) {
                            return true;
                        }
                        if !stop(v) && seen.insert(v.clone()) {
                            stack.extend(facts.writers(role, v));
                        }
                    }
                }
            }
            false
        };
    for e in summary.entries.iter().filter(|e| e.part != Part::Verify) {
        let role = e.role.as_str();
        let delivered = |at: At| reaches(role, at, &|v| facts.delivered(role, v), &|_| false);
        let hidden = |(e, n): At| {
            let draws = |e: &Entry, n: NodeId| {
                let mut nodes = BTreeSet::new();
                reachable(e, n, &mut nodes);
                nodes
                    .into_iter()
                    .any(|m| matches!(e.paths[0].nodes[m as usize], Node::Draw { .. }))
            };
            if draws(e, n) {
                return true;
            }
            let secret = |v: &str| {
                matches!(
                    facts.origin(role, v),
                    Some(Origin::Secret | Origin::Nonce) | None
                ) || facts.writers(role, v).iter().any(|&(w, k)| draws(w, k))
            };
            let public = |v: &str| matches!(facts.origin(role, v), Some(Origin::Public));
            reaches(role, (e, n), &secret, &public)
        };
        for (m, node) in e.paths[0].nodes.iter().enumerate() {
            let pairs: Vec<(NodeId, NodeId)> = match node {
                &Node::Mul(a, b) => vec![(a, b)],
                Node::Msm(pairs) => pairs.clone(),
                _ => continue,
            };
            for (a, b) in pairs {
                let (a, b) = ((e, a), (e, b));
                if (delivered(a) && hidden(b)) || (delivered(b) && hidden(a)) {
                    let var = (e.paths[0].writes.iter())
                        .find(|w| w.1 == m as NodeId)
                        .map_or("a value", |w| w.0.as_str());
                    return Some(format!(
                        "`{var}` of `{role}` multiplies a delivered value by one the attacker cannot compute, and deliveries related across wires are not searched"
                    ));
                }
            }
        }
    }
    None
}
