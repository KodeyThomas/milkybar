use std::collections::{BTreeMap, BTreeSet};

use super::facts::reachable;
use super::summary::{Check, Entry, Node, NodeId, Part, Summary};
use crate::ast::{BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};

/// Whitelist pass for expression constructs, independent of degree.
fn check_construct(e: &Expr) -> Result<(), String> {
    match &e.kind {
        ExprKind::Int(_) | ExprKind::Ident(_) => Ok(()),
        ExprKind::Qualified { .. } => Err("a qualified reference appears".into()),
        ExprKind::String(_) => Err("a Str value appears".into()),
        ExprKind::Bool(_) => Err("a Bool value appears".into()),
        ExprKind::Bytes(_) | ExprKind::Slice { .. } => {
            Err("a byte-string operation appears".into())
        }
        ExprKind::Unary { expr, .. } => check_construct(expr),
        ExprKind::Binary { op, left, right } => {
            if matches!(op, BinaryOp::Eq | BinaryOp::Neq) {
                return Err("a comparison (Bool) appears".into());
            }
            if *op == BinaryOp::Concat {
                return Err("a byte-string operation appears".into());
            }
            check_construct(left)?;
            check_construct(right)
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => {
                if args.len() != 1 {
                    return Err("random expects one type argument".into());
                }
                match &args[0].kind {
                    ExprKind::Ident(t) if t == "Scalar" => Ok(()),
                    ExprKind::Ident(t) if t == "Bytes" => Err("a Bytes value appears".into()),
                    _ => Err("unsupported random argument".into()),
                }
            }
            "hash" | "hash_scalar" => match args.split_first() {
                Some((tag, payload)) if matches!(tag.kind, ExprKind::String(_)) => {
                    payload.iter().try_for_each(check_construct)
                }
                _ => Err("a hash without a string tag appears".into()),
            },
            "inv" => Err("inv appears in a protocol expression".into()),
            other => Err(format!("unsupported function `{other}` appears")),
        },
    }
}

/// Conservative syntactic degree: identifiers unknown to the map count as
/// degree 1, generators and literals as 0. Anything unsupported is clamped to 3
/// so it is caught by the whitelist check, not by this pass.
fn expr_degree_raw(e: &Expr, gens: &BTreeSet<String>, degs: &BTreeMap<String, u32>) -> u32 {
    match &e.kind {
        ExprKind::Int(_) => 0,
        ExprKind::Ident(n) => {
            if let Some(d) = degs.get(n) {
                (*d).min(3)
            } else if gens.contains(n) {
                0
            } else {
                1
            }
        }
        ExprKind::Unary { expr, .. } => expr_degree_raw(expr, gens, degs),
        ExprKind::Binary { op, left, right } => {
            let dl = expr_degree_raw(left, gens, degs);
            let dr = expr_degree_raw(right, gens, degs);
            match op {
                BinaryOp::Add | BinaryOp::Sub => dl.max(dr),
                BinaryOp::Mul => dl.saturating_add(dr).min(3),
                BinaryOp::Concat
                | BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => 3,
            }
        }
        ExprKind::Call { callee, args }
            if callee.name == "random"
                && args.len() == 1
                && matches!(&args[0].kind, ExprKind::Ident(t) if t == "Scalar") =>
        {
            1
        }
        ExprKind::Call { callee, .. } if callee.name == "hash" || callee.name == "hash_scalar" => 1,
        _ => 3,
    }
}

fn check_expr(
    e: &Expr,
    gens: &BTreeSet<String>,
    degs: &BTreeMap<String, u32>,
) -> Result<u32, String> {
    match &e.kind {
        ExprKind::Int(_) => Ok(0),
        ExprKind::Ident(n) => {
            let d = if let Some(d) = degs.get(n) {
                *d
            } else if gens.contains(n) {
                0
            } else {
                1
            };
            if d > 2 {
                Err("a term has degree above 2".into())
            } else {
                Ok(d)
            }
        }
        ExprKind::Qualified { .. } => Err("a qualified reference appears".into()),
        ExprKind::String(_) => Err("a Str value appears".into()),
        ExprKind::Bool(_) => Err("a Bool value appears".into()),
        ExprKind::Bytes(_) | ExprKind::Slice { .. } => {
            Err("a byte-string operation appears".into())
        }
        ExprKind::Unary { expr, .. } => check_expr(expr, gens, degs),
        ExprKind::Binary { op, left, right } => {
            let dl = check_expr(left, gens, degs)?;
            let dr = check_expr(right, gens, degs)?;
            match op {
                BinaryOp::Add | BinaryOp::Sub => {
                    let d = dl.max(dr);
                    if d > 2 {
                        Err("a term has degree above 2".into())
                    } else {
                        Ok(d)
                    }
                }
                BinaryOp::Mul => {
                    let d = dl.saturating_add(dr);
                    if d > 2 {
                        Err("a term has degree above 2".into())
                    } else {
                        Ok(d)
                    }
                }
                BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => Err("a comparison (Bool) appears".into()),
                BinaryOp::Concat => Err("a byte-string operation appears".into()),
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => {
                if args.len() != 1 {
                    return Err("random expects one type argument".into());
                }
                match &args[0].kind {
                    ExprKind::Ident(t) if t == "Scalar" => Ok(1),
                    ExprKind::Ident(t) if t == "Bytes" => Err("a Bytes value appears".into()),
                    _ => Err("unsupported random argument".into()),
                }
            }
            "hash" | "hash_scalar" => match args.split_first() {
                Some((tag, payload)) if matches!(tag.kind, ExprKind::String(_)) => {
                    for a in payload {
                        check_expr(a, gens, degs)?;
                    }
                    Ok(1)
                }
                _ => Err("a hash without a string tag appears".into()),
            },
            "inv" => Err("inv appears in a protocol expression".into()),
            other => Err(format!("unsupported function `{other}` appears")),
        },
    }
}

/// The fragment's conditions on the protocol's structure: the threat model, the `verify`
/// blocks, step-level asserts and `public` bindings, generator names and count. Both views
/// of the protocol read them from the AST.
fn fragment_structure(proto: &Protocol, verifier: &str) -> Result<(), String> {
    if let Some(t) = &proto.threat {
        if t.passive {
            return Err("the network is passive".into());
        }
        if t.corrupts() {
            return Err("the threat model corrupts a role".into());
        }
        if !t.leaks.is_empty() {
            return Err("the threat model leaks a value".into());
        }
    }
    let gens: BTreeSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .collect();
    let mut saw_verifier = false;
    for v in &proto.verifies {
        match &v.role {
            None => return Err("a global verify block is present".into()),
            Some(r) => {
                if r.name != verifier {
                    return Err(format!("another role `{}` has a verify block", r.name));
                }
                saw_verifier = true;
            }
        }
        for a in &v.asserts {
            let ExprKind::Binary {
                op: BinaryOp::Eq, ..
            } = &a.expr.kind
            else {
                return Err("a verify assert is not an equality".into());
            };
        }
    }
    if !saw_verifier {
        return Err("the verifier has no verify block".into());
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    match s {
                        LocalStmt::Assert(_) => return Err("a role asserts inside a step".into()),
                        LocalStmt::Binding(b) if b.kind == BindingKind::Public => {
                            return Err("a step-level public binding is present".into());
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    // Generator names are resolved by identity: a binding named like a group
    // generator would shadow it during concrete evaluation but not in the
    // syntactic degree pass, so the whole protocol is out of fragment.
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && gens.contains(&b.name.name)
            {
                return Err(format!(
                    "a binding named `{}` in role `{}` shadows the generator",
                    b.name.name, r.name.name
                ));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s
                        && gens.contains(&b.name.name)
                    {
                        return Err(format!(
                            "a binding named `{}` in step `{}` shadows the generator",
                            b.name.name, st.name.name
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Default-deny syntactic whitelist for the derivation search.
///
/// The search is only allowed to run when the entire protocol lies in this
/// fragment:
///   * any number of declared generators, each its own symbolic atom; with
///     more than one, the search itself accepts only scalar deliveries and no
///     hash, and splits each point assert per generator (`search.rs`);
///   * a single verifier role, no global `verify`, every verify assert an
///     equality `l == r`;
///   * every expression in roles, steps and verify is built from `+ - *`,
///     constants, variables, `G`, `random(Scalar)`, and `hash`/`hash_scalar`
///     with a string tag over such values (a hash counts as degree 1), with
///     polynomial degree at most 2; no `inv`, other `Str`, `Bool`, `Bytes`, or
///     comparison anywhere;
///   * no step-level assert, no step-level `public` binding;
///   * no `passive`, `corrupt` or `leak` in the threat model.
pub(super) fn in_fragment(proto: &Protocol, verifier: &str) -> Result<(), String> {
    fragment_structure(proto, verifier)?;
    let gens: BTreeSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .collect();

    // Constructs first, so the reason names the offending construct rather
    // than a knock-on degree effect.
    for v in &proto.verifies {
        for a in &v.asserts {
            if let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &a.expr.kind
            {
                check_construct(left).map_err(|e| format!("in verify: {e}"))?;
                check_construct(right).map_err(|e| format!("in verify: {e}"))?;
            }
        }
    }
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                check_construct(&b.value).map_err(|e| format!("in role `{}`: {e}", r.name.name))?;
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        check_construct(&b.value)
                            .map_err(|e| format!("in step `{}`: {e}", st.name.name))?;
                    }
                }
            }
        }
    }

    // Propagate a conservative degree for every bound variable across roles and
    // steps (globally, and taking the maximum when a name is reused), so that
    // chains of squarings like a2 = a1 * a1 cannot hide unbounded degree behind
    // an identifier.
    let mut bindings: Vec<(String, &Expr)> = Vec::new();
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                bindings.push((b.name.name.clone(), &b.value));
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        bindings.push((b.name.name.clone(), &b.value));
                    }
                }
            }
        }
    }
    let mut degs: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..=bindings.len() {
        let mut changed = false;
        for (name, expr) in &bindings {
            let d = expr_degree_raw(expr, &gens, &degs);
            let entry = degs.entry(name.clone()).or_insert(0);
            if d > *entry {
                *entry = d;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for v in &proto.verifies {
        for a in &v.asserts {
            let ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } = &a.expr.kind
            else {
                return Err("a verify assert is not an equality".into());
            };
            check_expr(left, &gens, &degs).map_err(|e| format!("in verify: {e}"))?;
            check_expr(right, &gens, &degs).map_err(|e| format!("in verify: {e}"))?;
        }
    }
    for r in &proto.roles {
        for it in &r.items {
            if let RoleItem::Binding(b) = it {
                check_expr(&b.value, &gens, &degs)
                    .map_err(|e| format!("in role `{}`: {e}", r.name.name))?;
            }
        }
    }
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Binding(b) = s {
                        check_expr(&b.value, &gens, &degs)
                            .map_err(|e| format!("in step `{}`: {e}", st.name.name))?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// [`in_fragment`] over the entry summaries (WS18 M10): the structural conditions from the
/// protocol, and the expression whitelist and degree bound over summary node kinds. Every
/// value an entry writes and both sides of every `verify` constraint are built from fields,
/// deliveries, scalar draws, generators and constants with `+ - *` and products by points,
/// and hashes of such values (degree 1), of degree at most 2; an inverse, power, comparison,
/// bytes draw or identity anywhere is outside it. A variable's degree is the largest of all writes of its name, as the AST's
/// is the largest of all bindings, so evaluating within an entry hides no degree. A summary
/// with a gap is outside the fragment.
pub(super) fn summary_in_fragment(
    proto: &Protocol,
    summary: &Summary,
    verifier: &str,
) -> Result<(), String> {
    if let Some(gap) = &summary.gap {
        return Err(format!(
            "the symbolic VM has no summary of the protocol: {gap}"
        ));
    }
    if summary.has_branches() {
        return Err("a branching summary is not yet supported by the fragment check".into());
    }
    fragment_structure(proto, verifier)?;
    // The roots: every write, and both sides of every `verify` constraint.
    let mut roots: Vec<(&Entry, NodeId)> = Vec::new();
    for e in &summary.entries {
        let l = &e.paths[0];
        roots.extend(l.writes.iter().map(|w| (e, w.1)));
        if e.part != Part::Verify {
            continue;
        }
        for &(n, want, ref check) in &l.constraints {
            if !matches!(check, Check::Protocol(_)) {
                continue;
            }
            let Node::Eq(l, r) = l.nodes[n as usize] else {
                return Err("a verify assert is not an equality".into());
            };
            if !want {
                return Err("a verify assert is not an equality".into());
            }
            roots.extend([(e, l), (e, r)]);
        }
    }
    for &(e, n) in &roots {
        let mut nodes = BTreeSet::new();
        reachable(e, n, &mut nodes);
        for m in nodes {
            node_construct(&e.paths[0].nodes[m as usize])?;
        }
    }
    // Degrees by name, to a fixpoint over every write.
    let mut degs: BTreeMap<&str, u32> = BTreeMap::new();
    for _ in 0..=roots.len() {
        let mut changed = false;
        for e in &summary.entries {
            for (v, n) in &e.paths[0].writes {
                let d = node_degree(e, *n, &degs);
                let entry = degs.entry(v.as_str()).or_insert(0);
                if d > *entry {
                    *entry = d;
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for &(e, n) in &roots {
        let mut nodes = BTreeSet::new();
        reachable(e, n, &mut nodes);
        if nodes.into_iter().any(|m| node_degree(e, m, &degs) > 2) {
            return Err("a term has degree above 2".into());
        }
    }
    Ok(())
}

/// Whether a node kind is inside the fragment's whitelist.
fn node_construct(node: &Node) -> Result<(), String> {
    match node {
        Node::Field(_)
        | Node::Inbox(_)
        | Node::Draw { bytes: None, .. }
        | Node::Generator(_)
        | Node::Const(_)
        | Node::Add(..)
        | Node::Sub(..)
        | Node::Neg(_)
        | Node::Mul(..)
        | Node::PointAdd(..)
        | Node::PointNeg(_)
        | Node::Msm(_)
        | Node::Hash { .. } => Ok(()),
        Node::Draw { bytes: Some(_), .. }
        | Node::Bytes(_)
        | Node::Slice { .. }
        | Node::Concat(_) => Err("a Bytes value appears".into()),
        Node::Inv(_) => Err("inv appears in a protocol expression".into()),
        Node::Eq(..) | Node::Not(_) | Node::NonZero(_) | Node::True => {
            Err("a comparison (Bool) appears".into())
        }
        Node::Pow(..) | Node::PointDbl(_) | Node::Identity => {
            Err(format!("a node outside the fragment appears ({node:?})"))
        }
    }
}

/// The degree of node `n` of `e`, capped at 3: a variable's is the largest of its name's
/// writes (1 for a name nothing writes), and a node an entry writes is at least its
/// variable's.
fn node_degree(e: &Entry, n: NodeId, degs: &BTreeMap<&str, u32>) -> u32 {
    let named = |v: &str| degs.get(v).copied().unwrap_or(1).min(3);
    let own = match &e.paths[0].nodes[n as usize] {
        Node::Field(v) | Node::Inbox(v) => named(v),
        Node::Generator(_) | Node::Const(_) | Node::Bytes(_) | Node::Identity | Node::True => 0,
        Node::Draw { .. } | Node::Hash { .. } => 1,
        &Node::Add(a, b) | &Node::Sub(a, b) | &Node::PointAdd(a, b) => {
            node_degree(e, a, degs).max(node_degree(e, b, degs))
        }
        &Node::Neg(a) | &Node::PointNeg(a) | &Node::PointDbl(a) => node_degree(e, a, degs),
        &Node::Mul(a, b) => (node_degree(e, a, degs) + node_degree(e, b, degs)).min(3),
        Node::Msm(pairs) => (pairs.iter())
            .map(|&(k, p)| (node_degree(e, k, degs) + node_degree(e, p, degs)).min(3))
            .max()
            .unwrap_or(0),
        _ => 3,
    };
    let written = (e.paths[0].writes.iter())
        .filter(|w| w.1 == n)
        .map(|w| named(&w.0));
    written.fold(own, u32::max)
}
