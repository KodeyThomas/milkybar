use std::collections::{BTreeMap, BTreeSet};

use super::sim::derived_terms_allowed;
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

/// Default-deny syntactic whitelist for the derivation search.
///
/// The search is only allowed to run when the entire protocol lies in this
/// fragment:
///   * one declared group (multiple generators are refused: the symbolic model
///     has a single basepoint and cannot distinguish them);
///   * a single verifier role, no global `verify`, every verify assert an
///     equality `l == r`;
///   * every expression in roles, steps and verify is built from `+ - *`,
///     constants, variables, `G` and `random(Scalar)`, with polynomial degree at
///     most 2; no `hash`, `hash_scalar`, `inv`, `Str`, `Bool`, `Bytes`, or
///     comparison anywhere;
///   * no step-level assert, no step-level `public` binding;
///   * no `passive`, `corrupt` or `leak` in the threat model.
pub(super) fn in_fragment(proto: &Protocol, verifier: &str) -> Result<(), String> {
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
    if !derived_terms_allowed(proto) {
        return Err(format!(
            "the protocol declares multiple generators ({}); they are not distinguished by the single-basepoint symbolic model",
            proto.groups.len()
        ));
    }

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
