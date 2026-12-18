use std::collections::{HashMap, HashSet};

use super::{FnSig, FnTy};
use crate::analyzer::op_symbol;
use crate::ast::*;
use crate::span::Diagnostic;

pub(super) fn check_no_fn_shadowing_in_protocol(
    proto: &Protocol,
    fn_map: &HashMap<String, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    for role in &proto.roles {
        for item in &role.items {
            match item {
                RoleItem::Binding(b) => {
                    if fn_map.contains_key(&b.name.name) {
                        diags.push(Diagnostic::error(
                            format!("binding `{}` shadows `fn {}`", b.name.name, b.name.name),
                            b.name.span,
                        ));
                    }
                }
                RoleItem::Knows(k) => {
                    if fn_map.contains_key(&k.var.name) {
                        diags.push(Diagnostic::error(
                            format!(
                                "`knows` target `{}` shadows `fn {}`",
                                k.var.name, k.var.name
                            ),
                            k.var.span,
                        ));
                    }
                }
            }
        }
    }
    for step in &proto.steps {
        for item in &step.items {
            if let StepItem::RoleBlock(rb) = item {
                for stmt in &rb.stmts {
                    if let LocalStmt::Binding(b) = stmt
                        && fn_map.contains_key(&b.name.name)
                    {
                        diags.push(Diagnostic::error(
                            format!("binding `{}` shadows `fn {}`", b.name.name, b.name.name),
                            b.name.span,
                        ));
                    }
                }
            }
        }
    }
}

fn collect_fn_callees(expr: &Expr, fn_map: &HashMap<String, usize>, out: &mut Vec<usize>) {
    match &expr.kind {
        ExprKind::Call { callee, args } => {
            if let Some(&idx) = fn_map.get(&callee.name)
                && !out.contains(&idx)
            {
                out.push(idx);
            }
            for a in args {
                collect_fn_callees(a, fn_map, out);
            }
        }
        ExprKind::Unary { expr, .. } => collect_fn_callees(expr, fn_map, out),
        ExprKind::Binary { left, right, .. } => {
            collect_fn_callees(left, fn_map, out);
            collect_fn_callees(right, fn_map, out);
        }
        ExprKind::Ident(_)
        | ExprKind::Qualified { .. }
        | ExprKind::Int(_)
        | ExprKind::String(_)
        | ExprKind::Bool(_) => {}
    }
}

pub(super) fn check_acyclic(
    fns: &[FnDecl],
    fn_map: &HashMap<String, usize>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut adj: Vec<Vec<usize>> = Vec::with_capacity(fns.len());
    for f in fns {
        let mut callees = Vec::new();
        for l in &f.lets {
            collect_fn_callees(&l.value, fn_map, &mut callees);
        }
        collect_fn_callees(&f.body, fn_map, &mut callees);
        adj.push(callees);
    }

    // 0 = unvisited, 1 = on stack, 2 = done
    let mut state = vec![0u8; fns.len()];
    let mut stack: Vec<usize> = Vec::new();

    fn dfs(
        u: usize,
        adj: &[Vec<usize>],
        fns: &[FnDecl],
        state: &mut [u8],
        stack: &mut Vec<usize>,
        diags: &mut Vec<Diagnostic>,
    ) {
        state[u] = 1;
        stack.push(u);
        for &v in &adj[u] {
            if state[v] == 1 {
                if let Some(pos) = stack.iter().position(|&x| x == v) {
                    let mut names: Vec<&str> = stack[pos..]
                        .iter()
                        .map(|&i| fns[i].name.name.as_str())
                        .collect();
                    names.push(fns[v].name.name.as_str());
                    diags.push(Diagnostic::error(
                        format!("recursive `fn` call cycle: `{}`", names.join(" -> ")),
                        fns[v].span,
                    ));
                }
            } else if state[v] == 0 {
                dfs(v, adj, fns, state, stack, diags);
            }
        }
        stack.pop();
        state[u] = 2;
    }

    for i in 0..fns.len() {
        if state[i] == 0 {
            dfs(i, &adj, fns, &mut state, &mut stack, diags);
        }
    }
}

pub(super) fn check_fn_body(
    f: &FnDecl,
    sig: &FnSig,
    generators: &HashSet<String>,
    fn_map: &HashMap<String, usize>,
    sigs: &[FnSig],
    diags: &mut Vec<Diagnostic>,
) {
    let mut local_tys: HashMap<String, Option<FnTy>> = HashMap::new();
    for (p, &ty) in f.params.iter().zip(sig.params.iter()) {
        local_tys.insert(p.name.name.clone(), Some(ty));
    }

    for l in &f.lets {
        let inferred = check_fn_expr(&l.value, &local_tys, generators, fn_map, sigs, diags);
        let bound_ty = if let Some(ann) = &l.ty {
            match FnTy::from_name(&ann.name) {
                Some(ann_ty) => {
                    if let Some(inf) = inferred
                        && inf != ann_ty
                    {
                        diags.push(Diagnostic::error(
                            format!(
                                "type annotation `{}` conflicts with inferred type `{}`",
                                ann_ty.as_str(),
                                inf.as_str()
                            ),
                            ann.span,
                        ));
                    }
                    Some(ann_ty)
                }
                None => {
                    diags.push(Diagnostic::error(
                        format!(
                            "unknown type annotation `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                            ann.name
                        ),
                        ann.span,
                    ));
                    inferred
                }
            }
        } else {
            inferred
        };
        // Insert even `None` (poison) so later uses do not report spurious free identifiers.
        local_tys.insert(l.name.name.clone(), bound_ty);
    }

    if let Some(body_ty) = check_fn_expr(&f.body, &local_tys, generators, fn_map, sigs, diags)
        && body_ty != sig.ret
    {
        diags.push(Diagnostic::error(
            format!(
                "`fn {}` declared return type `{}` but body has type `{}`",
                f.name.name,
                sig.ret.as_str(),
                body_ty.as_str()
            ),
            f.body.span,
        ));
    }
}

fn check_fn_expr(
    expr: &Expr,
    local_tys: &HashMap<String, Option<FnTy>>,
    generators: &HashSet<String>,
    fn_map: &HashMap<String, usize>,
    sigs: &[FnSig],
    diags: &mut Vec<Diagnostic>,
) -> Option<FnTy> {
    match &expr.kind {
        ExprKind::Int(_) => Some(FnTy::Scalar),
        ExprKind::Bool(_) => Some(FnTy::Bool),
        ExprKind::String(_) => {
            diags.push(Diagnostic::error(
                "string literals in `fn` bodies are only allowed as the first tag argument to `hash`",
                expr.span,
            ));
            None
        }
        ExprKind::Ident(name) => {
            if let Some(&ty_opt) = local_tys.get(name) {
                ty_opt
            } else if generators.contains(name) {
                Some(FnTy::Point)
            } else {
                diags.push(Diagnostic::error(
                    format!(
                        "free identifier `{name}` in `fn` body; only parameters, local `let`s, and group generators are in scope"
                    ),
                    expr.span,
                ));
                None
            }
        }
        ExprKind::Qualified { .. } => {
            diags.push(Diagnostic::error(
                "qualified `Role.var` references are not allowed inside a `fn` body",
                expr.span,
            ));
            None
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: inner,
        } => {
            let ty = check_fn_expr(inner, local_tys, generators, fn_map, sigs, diags)?;
            if ty == FnTy::Scalar || ty == FnTy::Point {
                Some(ty)
            } else {
                diags.push(Diagnostic::error(
                    format!(
                        "unary `-` requires a `Scalar` or `Point` operand, found `{}`",
                        ty.as_str()
                    ),
                    inner.span,
                ));
                None
            }
        }
        ExprKind::Binary { op, left, right } => {
            let lt = check_fn_expr(left, local_tys, generators, fn_map, sigs, diags);
            let rt = check_fn_expr(right, local_tys, generators, fn_map, sigs, diags);
            let (lt, rt) = (lt?, rt?);
            match op {
                BinaryOp::Add | BinaryOp::Sub => {
                    if lt == FnTy::Scalar && rt == FnTy::Scalar {
                        Some(FnTy::Scalar)
                    } else if lt == FnTy::Point && rt == FnTy::Point {
                        Some(FnTy::Point)
                    } else {
                        diags.push(Diagnostic::error(
                            format!(
                                "type mismatch: `{}` requires both sides to be `Scalar` or both `Point`, found `{}` and `{}`",
                                op_symbol(*op),
                                lt.as_str(),
                                rt.as_str()
                            ),
                            expr.span,
                        ));
                        None
                    }
                }
                BinaryOp::Mul => {
                    if lt == FnTy::Scalar && rt == FnTy::Scalar {
                        Some(FnTy::Scalar)
                    } else if (lt == FnTy::Scalar && rt == FnTy::Point)
                        || (lt == FnTy::Point && rt == FnTy::Scalar)
                    {
                        Some(FnTy::Point)
                    } else {
                        diags.push(Diagnostic::error(
                            format!(
                                "type mismatch: `*` is valid for `Scalar * Scalar` or `Scalar * Point`, found `{} * {}`",
                                lt.as_str(),
                                rt.as_str()
                            ),
                            expr.span,
                        ));
                        None
                    }
                }
                BinaryOp::Eq | BinaryOp::Neq => {
                    if lt == rt {
                        Some(FnTy::Bool)
                    } else {
                        diags.push(Diagnostic::error(
                            format!(
                                "type mismatch: `{}` requires matching types, found `{}` and `{}`",
                                op_symbol(*op),
                                lt.as_str(),
                                rt.as_str()
                            ),
                            expr.span,
                        ));
                        None
                    }
                }
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => {
                diags.push(Diagnostic::error(
                    "`random` is not allowed inside a `fn` body in S1",
                    expr.span,
                ));
                None
            }
            "hash_scalar" => {
                diags.push(Diagnostic::error(
                    "`hash_scalar` is not allowed inside a `fn` body in S1",
                    expr.span,
                ));
                None
            }
            "inv" => {
                if args.len() != 1 {
                    diags.push(Diagnostic::error(
                        format!("`inv` expects exactly 1 argument, got {}", args.len()),
                        expr.span,
                    ));
                    return None;
                }
                if is_zero_literal(&args[0]) {
                    diags.push(Diagnostic::error(
                        "inv(0) is not allowed (division by zero in the group)",
                        args[0].span,
                    ));
                    return None;
                }
                let t = check_fn_expr(&args[0], local_tys, generators, fn_map, sigs, diags)?;
                if t != FnTy::Scalar {
                    diags.push(Diagnostic::error(
                        format!("`inv` expects a `Scalar` argument, found `{}`", t.as_str()),
                        args[0].span,
                    ));
                    return None;
                }
                Some(FnTy::Scalar)
            }
            "hash" => {
                if args.len() < 2 {
                    diags.push(Diagnostic::error(
                        "`hash` expects a tag and at least one payload argument",
                        expr.span,
                    ));
                    return None;
                }
                match &args[0].kind {
                    ExprKind::String(s) if !s.is_empty() => {}
                    ExprKind::String(_) => {
                        diags.push(Diagnostic::error(
                            "`hash` tag must be non-empty",
                            args[0].span,
                        ));
                        return None;
                    }
                    _ => {
                        diags.push(Diagnostic::error(
                            "`hash` tag must be a string literal (non-empty)",
                            args[0].span,
                        ));
                        return None;
                    }
                }
                let mut ok = true;
                for arg in &args[1..] {
                    match check_fn_expr(arg, local_tys, generators, fn_map, sigs, diags) {
                        Some(FnTy::Scalar | FnTy::Point | FnTy::Bytes) => {}
                        Some(other) => {
                            diags.push(Diagnostic::error(
                                format!(
                                    "`hash` payload arguments must be `Scalar`, `Point`, or `Bytes`, found `{}`",
                                    other.as_str()
                                ),
                                arg.span,
                            ));
                            ok = false;
                        }
                        None => ok = false,
                    }
                }
                if ok { Some(FnTy::Bytes) } else { None }
            }
            other => {
                let Some(&target_idx) = fn_map.get(other) else {
                    diags.push(Diagnostic::error(
                        format!(
                            "unknown callee `{other}` in `fn` body (expected a declared `fn`, `hash`, or `inv`)"
                        ),
                        callee.span,
                    ));
                    return None;
                };
                let target_sig = &sigs[target_idx];
                if args.len() != target_sig.params.len() {
                    diags.push(Diagnostic::error(
                        format!(
                            "`{other}` expects {} argument(s), got {}",
                            target_sig.params.len(),
                            args.len()
                        ),
                        expr.span,
                    ));
                    return None;
                }
                let mut ok = true;
                for (arg, &expected) in args.iter().zip(target_sig.params.iter()) {
                    match check_fn_expr(arg, local_tys, generators, fn_map, sigs, diags) {
                        Some(got) if got == expected => {}
                        Some(got) => {
                            diags.push(Diagnostic::error(
                                format!(
                                    "type mismatch in call to `{other}`: expected `{}`, found `{}`",
                                    expected.as_str(),
                                    got.as_str()
                                ),
                                arg.span,
                            ));
                            ok = false;
                        }
                        None => ok = false,
                    }
                }
                if ok { Some(target_sig.ret) } else { None }
            }
        },
    }
}

fn is_zero_literal(expr: &Expr) -> bool {
    let mut rest = &expr.kind;
    loop {
        match rest {
            ExprKind::Int(0) => return true,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => rest = &inner.kind,
            _ => return false,
        }
    }
}
