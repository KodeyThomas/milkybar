//! Stage S1 — Hygienic, call-by-value `fn` macro validation and AST-to-AST expansion.
//!
//! Runs directly after parsing (`parser::parse` / `parser::parse_str`) and before
//! `analyzer`, `runtime`, and `attack`. After `expand` succeeds, `proto.fns` is empty
//! and no `ExprKind::Call` in the AST refers to a `fn`.

use std::collections::{HashMap, HashSet};

use crate::analyzer::RESERVED_NAMES;
use crate::ast::*;
use crate::codes;
use crate::span::{Diagnostic, Span, drop_repeated_unknown_names};

/// Maximum call nesting depth during expansion.
pub const MAX_EXPAND_DEPTH: usize = 32;

/// Maximum cumulative AST nodes and hoisted bindings emitted across an entire protocol.
pub const MAX_EXPAND_NODES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FnTy {
    Scalar,
    Point,
    Bytes,
    Bool,
}

impl FnTy {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            "Scalar" => Some(FnTy::Scalar),
            "Point" => Some(FnTy::Point),
            "Bytes" => Some(FnTy::Bytes),
            "Bool" => Some(FnTy::Bool),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            FnTy::Scalar => "Scalar",
            FnTy::Point => "Point",
            FnTy::Bytes => "Bytes",
            FnTy::Bool => "Bool",
        }
    }
}

struct FnSig {
    params: Vec<FnTy>,
    ret: FnTy,
}

/// `H.hash(..)` for a `hash H = ..;` declaration is the protocol's one hash (WS20 part a, §3.1),
/// so it becomes the built-in `hash(..)`, with its span, before any other pass sees it.
fn rewrite_hash_calls(proto: &mut Protocol) {
    fn walk(e: &mut Expr, names: &[String]) {
        match &mut e.kind {
            ExprKind::Call { callee, args } => {
                if let Some((decl, "hash")) = callee.name.split_once('.')
                    && names.iter().any(|n| n == decl)
                {
                    callee.name = "hash".into();
                }
                args.iter_mut().for_each(|a| walk(a, names));
            }
            ExprKind::Slice { expr, .. } | ExprKind::Unary { expr, .. } => walk(expr, names),
            ExprKind::Binary { left, right, .. } => {
                walk(left, names);
                walk(right, names);
            }
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bytes(_)
            | ExprKind::Bool(_) => {}
        }
    }
    let names: Vec<String> = proto.hashes.iter().map(|h| h.name.name.clone()).collect();
    if names.is_empty() {
        return;
    }
    for r in &mut proto.roles {
        for item in &mut r.items {
            if let RoleItem::Binding(b) = item {
                walk(&mut b.value, &names);
            }
        }
    }
    for s in &mut proto.steps {
        for item in &mut s.items {
            if let StepItem::RoleBlock(rb) = item {
                for st in &mut rb.stmts {
                    match st {
                        LocalStmt::Binding(b) => walk(&mut b.value, &names),
                        LocalStmt::Assert(a) => walk(&mut a.expr, &names),
                        LocalStmt::Set(s) => walk(&mut s.value, &names),
                    }
                }
            }
        }
    }
    for v in &mut proto.verifies {
        v.asserts.iter_mut().for_each(|a| walk(&mut a.expr, &names));
    }
    for f in &mut proto.fns {
        f.lets.iter_mut().for_each(|l| walk(&mut l.value, &names));
        walk(&mut f.body, &names);
    }
}

/// Validate all `fn` declarations and expand every `fn` call in `proto`.
pub fn expand(mut proto: Protocol) -> Result<Protocol, Vec<Diagnostic>> {
    rewrite_hash_calls(&mut proto);
    if proto.fns.is_empty() {
        return Ok(proto);
    }

    let mut diags = Vec::new();

    // 1. Collect protocol-level namespaces.
    let generators: HashSet<String> = proto
        .groups
        .iter()
        .map(|g| g.generator.name.clone())
        .filter(|name| !RESERVED_NAMES.contains(&name.as_str()))
        .collect();
    let role_names: HashSet<String> = proto.roles.iter().map(|r| r.name.name.clone()).collect();
    let step_names: HashSet<String> = proto.steps.iter().map(|s| s.name.name.clone()).collect();

    // 2. Validate fn headers and build fn_map / fn_sigs.
    let mut fn_map: HashMap<String, usize> = HashMap::new();
    let mut fn_sigs: Vec<Option<FnSig>> = Vec::with_capacity(proto.fns.len());

    for (idx, f) in proto.fns.iter().enumerate() {
        let name = f.name.name.as_str();
        let mut header_ok = true;

        if RESERVED_NAMES.contains(&name) {
            diags.push(Diagnostic::error(
                codes::RESERVED_NAME,
                format!("`fn` name `{name}` is reserved"),
                f.name.span,
            ));
            header_ok = false;
        } else if fn_map.contains_key(name) {
            diags.push(Diagnostic::error(
                codes::DUPLICATE_NAME,
                format!("duplicate `fn` declaration `{name}`"),
                f.name.span,
            ));
            header_ok = false;
        } else if generators.contains(name) {
            diags.push(Diagnostic::error(
                codes::NAME_CLASH,
                format!("`fn` name `{name}` collides with a group generator"),
                f.name.span,
            ));
            header_ok = false;
        } else if role_names.contains(name) {
            diags.push(Diagnostic::error(
                codes::NAME_CLASH,
                format!("`fn` name `{name}` collides with a role name"),
                f.name.span,
            ));
            header_ok = false;
        } else if step_names.contains(name) {
            diags.push(Diagnostic::error(
                codes::NAME_CLASH,
                format!("`fn` name `{name}` collides with a step name"),
                f.name.span,
            ));
            header_ok = false;
        } else {
            fn_map.insert(name.to_string(), idx);
        }

        let ret_ty = match FnTy::from_name(&f.ret_ty.name) {
            Some(t) => Some(t),
            None => {
                diags.push(Diagnostic::error(codes::UNKNOWN_TYPE,
                    format!(
                        "invalid `fn` return type `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                        f.ret_ty.name
                    ),
                    f.ret_ty.span,
                ));
                header_ok = false;
                None
            }
        };

        let mut seen_params = HashSet::new();
        let mut param_tys = Vec::with_capacity(f.params.len());
        for p in &f.params {
            let pname = p.name.name.as_str();
            if RESERVED_NAMES.contains(&pname) {
                diags.push(Diagnostic::error(
                    codes::RESERVED_NAME,
                    format!("`fn` parameter name `{pname}` is reserved"),
                    p.name.span,
                ));
                header_ok = false;
            } else if generators.contains(pname) {
                diags.push(Diagnostic::error(
                    codes::NAME_CLASH,
                    format!("`fn` parameter `{pname}` shadows a group generator"),
                    p.name.span,
                ));
                header_ok = false;
            } else if !seen_params.insert(pname.to_string()) {
                diags.push(Diagnostic::error(
                    codes::DUPLICATE_NAME,
                    format!("duplicate parameter `{pname}` in `fn {}`", f.name.name),
                    p.name.span,
                ));
                header_ok = false;
            }

            match FnTy::from_name(&p.ty.name) {
                Some(t) => param_tys.push(t),
                None => {
                    diags.push(Diagnostic::error(codes::UNKNOWN_TYPE,
                        format!(
                            "invalid parameter type `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                            p.ty.name
                        ),
                        p.ty.span,
                    ));
                    header_ok = false;
                }
            }
        }

        if header_ok {
            fn_sigs.push(Some(FnSig {
                params: param_tys,
                ret: ret_ty.unwrap(),
            }));
        } else {
            fn_sigs.push(None);
        }
    }

    // Check that no parameter, fn local, or protocol binding/knows shadows a declared fn name.
    for f in &proto.fns {
        let mut local_names: HashSet<String> = HashSet::new();
        for p in &f.params {
            if fn_map.contains_key(&p.name.name) {
                diags.push(Diagnostic::error(
                    codes::NAME_CLASH,
                    format!(
                        "`fn` parameter `{}` shadows `fn {}`",
                        p.name.name, p.name.name
                    ),
                    p.name.span,
                ));
            }
            local_names.insert(p.name.name.clone());
        }
        for l in &f.lets {
            let lname = l.name.name.as_str();
            if RESERVED_NAMES.contains(&lname) {
                diags.push(Diagnostic::error(
                    codes::RESERVED_NAME,
                    format!("local binding name `{lname}` is reserved"),
                    l.name.span,
                ));
            } else if generators.contains(lname) {
                diags.push(Diagnostic::error(
                    codes::NAME_CLASH,
                    format!("local binding `{lname}` shadows a group generator"),
                    l.name.span,
                ));
            } else if fn_map.contains_key(lname) {
                diags.push(Diagnostic::error(
                    codes::NAME_CLASH,
                    format!("local binding `{lname}` shadows `fn {lname}`"),
                    l.name.span,
                ));
            } else if !local_names.insert(lname.to_string()) {
                diags.push(Diagnostic::error(
                    codes::NAME_CLASH,
                    format!(
                        "local binding `{lname}` shadows an earlier parameter or local in `fn {}`",
                        f.name.name
                    ),
                    l.name.span,
                ));
            }
        }
    }

    check_no_fn_shadowing_in_protocol(&proto, &fn_map, &mut diags);

    if !diags.is_empty() {
        return Err(diags);
    }

    // 3. Check call graph is acyclic (no direct or mutual recursion).
    check_acyclic(&proto.fns, &fn_map, &mut diags);
    if !diags.is_empty() {
        return Err(diags);
    }

    // 4. Static scope & type check of every fn body (even uncalled ones).
    let sigs: Vec<FnSig> = fn_sigs.into_iter().map(|s| s.unwrap()).collect();
    for (idx, f) in proto.fns.iter().enumerate() {
        check_fn_body(f, &sigs[idx], &generators, &fn_map, &sigs, &mut diags);
    }
    drop_repeated_unknown_names(&mut diags);
    if !diags.is_empty() {
        return Err(diags);
    }

    // 5. Expand all call sites in the protocol and remove proto.fns.
    let fns = std::mem::take(&mut proto.fns);
    let mut expander = Expander {
        fns,
        fn_map,
        next_id: 0,
        nodes_emitted: 0,
        diags: Vec::new(),
    };

    expander.expand_protocol(&mut proto);

    if !expander.diags.is_empty() {
        return Err(expander.diags);
    }

    Ok(proto)
}

fn check_no_fn_shadowing_in_protocol(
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
                            codes::NAME_CLASH,
                            format!("binding `{}` shadows `fn {}`", b.name.name, b.name.name),
                            b.name.span,
                        ));
                    }
                }
                RoleItem::Knows(k) => {
                    if fn_map.contains_key(&k.var.name) {
                        diags.push(Diagnostic::error(
                            codes::NAME_CLASH,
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
                            codes::NAME_CLASH,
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
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
            collect_fn_callees(expr, fn_map, out)
        }
        ExprKind::Binary { left, right, .. } => {
            collect_fn_callees(left, fn_map, out);
            collect_fn_callees(right, fn_map, out);
        }
        ExprKind::Ident(_)
        | ExprKind::Qualified { .. }
        | ExprKind::Int(_)
        | ExprKind::String(_)
        | ExprKind::Bytes(_)
        | ExprKind::Bool(_) => {}
    }
}

fn check_acyclic(fns: &[FnDecl], fn_map: &HashMap<String, usize>, diags: &mut Vec<Diagnostic>) {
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
                        codes::CYCLE,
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

fn check_fn_body(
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
                            codes::TYPE_MISMATCH,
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
                    diags.push(Diagnostic::error(codes::UNKNOWN_TYPE,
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
        // Insert even if `None` (poison) so downstream uses do not emit spurious free-ident errors.
        local_tys.insert(l.name.name.clone(), bound_ty);
    }

    if let Some(body_ty) = check_fn_expr(&f.body, &local_tys, generators, fn_map, sigs, diags)
        && body_ty != sig.ret
    {
        diags.push(Diagnostic::error(
            codes::TYPE_MISMATCH,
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
        ExprKind::Bytes(_) | ExprKind::Slice { .. } => {
            diags.push(Diagnostic::error(
                codes::NOT_ALLOWED_HERE,
                "byte literals and slices are not supported in `fn` bodies yet",
                expr.span,
            ));
            None
        }
        ExprKind::String(_) => {
            diags.push(Diagnostic::error(codes::NOT_ALLOWED_HERE,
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
                diags.push(Diagnostic::error(codes::UNKNOWN_NAME,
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
                codes::NOT_ALLOWED_HERE,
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
                    codes::TYPE_MISMATCH,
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
                BinaryOp::Concat => {
                    diags.push(Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        "`++` is not supported in `fn` bodies yet",
                        expr.span,
                    ));
                    None
                }
                BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
                    diags.push(Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        "`Counter` orderings are not supported in `fn` bodies",
                        expr.span,
                    ));
                    None
                }
                BinaryOp::Add | BinaryOp::Sub => {
                    if lt == FnTy::Scalar && rt == FnTy::Scalar {
                        Some(FnTy::Scalar)
                    } else if lt == FnTy::Point && rt == FnTy::Point {
                        Some(FnTy::Point)
                    } else {
                        diags.push(Diagnostic::error(codes::TYPE_MISMATCH,
                            format!(
                                "type mismatch: `{}` requires both sides to be `Scalar` or both `Point`, found `{}` and `{}`",
                                op.symbol(),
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
                        diags.push(Diagnostic::error(codes::TYPE_MISMATCH,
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
                            codes::TYPE_MISMATCH,
                            format!(
                                "type mismatch: `{}` requires matching types, found `{}` and `{}`",
                                op.symbol(),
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
                    codes::NOT_ALLOWED_HERE,
                    "`random` is not allowed inside a `fn` body in S1",
                    expr.span,
                ));
                None
            }
            "hash_scalar" => {
                diags.push(Diagnostic::error(
                    codes::NOT_ALLOWED_HERE,
                    "`hash_scalar` is not allowed inside a `fn` body in S1",
                    expr.span,
                ));
                None
            }
            "inv" => {
                if args.len() != 1 {
                    diags.push(Diagnostic::error(
                        codes::ARITY,
                        format!("`inv` expects exactly 1 argument, got {}", args.len()),
                        expr.span,
                    ));
                    return None;
                }
                if is_zero_literal(&args[0]) {
                    diags.push(Diagnostic::error(
                        codes::INV_ZERO,
                        "inv(0) is not allowed (division by zero in the group)",
                        args[0].span,
                    ));
                    return None;
                }
                let t = check_fn_expr(&args[0], local_tys, generators, fn_map, sigs, diags)?;
                if t != FnTy::Scalar {
                    diags.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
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
                        codes::HASH_ARGS,
                        "`hash` expects a tag and at least one payload argument",
                        expr.span,
                    ));
                    return None;
                }
                match &args[0].kind {
                    ExprKind::String(s) if !s.is_empty() => {}
                    ExprKind::String(_) => {
                        diags.push(Diagnostic::error(
                            codes::HASH_ARGS,
                            "`hash` tag must be non-empty",
                            args[0].span,
                        ));
                        return None;
                    }
                    _ => {
                        diags.push(Diagnostic::error(
                            codes::HASH_ARGS,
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
                            diags.push(Diagnostic::error(codes::HASH_ARGS,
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
                    diags.push(Diagnostic::error(codes::UNKNOWN_NAME,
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
                        codes::ARITY,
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
                                codes::TYPE_MISMATCH,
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

struct Expander {
    fns: Vec<FnDecl>,
    fn_map: HashMap<String, usize>,
    next_id: usize,
    nodes_emitted: usize,
    diags: Vec<Diagnostic>,
}

impl Expander {
    fn fresh_name(&mut self) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("$fn_{id}")
    }

    fn bump_nodes(&mut self, count: usize, span: Span) -> Result<(), ()> {
        if self.nodes_emitted > MAX_EXPAND_NODES {
            return Err(());
        }
        self.nodes_emitted += count;
        if self.nodes_emitted > MAX_EXPAND_NODES {
            self.diags.push(Diagnostic::error(codes::EXPANSION_TOO_LARGE,
                format!(
                    "macro expansion exceeded limit of {MAX_EXPAND_NODES} AST nodes; factor or simplify `fn` calls"
                ),
                span,
            ));
            return Err(());
        }
        Ok(())
    }

    fn expand_protocol(&mut self, proto: &mut Protocol) {
        // Roles
        for role in &mut proto.roles {
            let old_items = std::mem::take(&mut role.items);
            let mut new_items = Vec::with_capacity(old_items.len());
            for item in old_items {
                match item {
                    RoleItem::Knows(k) => new_items.push(RoleItem::Knows(k)),
                    RoleItem::Binding(mut b) => {
                        let mut hoisted = Vec::new();
                        if let Ok(expanded) =
                            self.expand_expr(&b.value, None, &mut hoisted, 0, false)
                        {
                            b.value = expanded;
                        }
                        for h in hoisted {
                            new_items.push(RoleItem::Binding(h));
                        }
                        new_items.push(RoleItem::Binding(b));
                    }
                }
            }
            role.items = new_items;
        }

        // Steps
        for step in &mut proto.steps {
            for item in &mut step.items {
                if let StepItem::RoleBlock(rb) = item {
                    let old_stmts = std::mem::take(&mut rb.stmts);
                    let mut new_stmts = Vec::with_capacity(old_stmts.len());
                    for stmt in old_stmts {
                        match stmt {
                            LocalStmt::Binding(mut b) => {
                                let mut hoisted = Vec::new();
                                if let Ok(expanded) =
                                    self.expand_expr(&b.value, None, &mut hoisted, 0, false)
                                {
                                    b.value = expanded;
                                }
                                for h in hoisted {
                                    new_stmts.push(LocalStmt::Binding(h));
                                }
                                new_stmts.push(LocalStmt::Binding(b));
                            }
                            LocalStmt::Assert(mut a) => {
                                let mut hoisted = Vec::new();
                                if let Ok(expanded) =
                                    self.expand_expr(&a.expr, None, &mut hoisted, 0, true)
                                {
                                    a.expr = expanded;
                                }
                                for h in hoisted {
                                    new_stmts.push(LocalStmt::Binding(h));
                                }
                                new_stmts.push(LocalStmt::Assert(a));
                            }
                            LocalStmt::Set(mut st) => {
                                let mut hoisted = Vec::new();
                                if let Ok(expanded) =
                                    self.expand_expr(&st.value, None, &mut hoisted, 0, false)
                                {
                                    st.value = expanded;
                                }
                                for h in hoisted {
                                    new_stmts.push(LocalStmt::Binding(h));
                                }
                                new_stmts.push(LocalStmt::Set(st));
                            }
                        }
                    }
                    rb.stmts = new_stmts;
                }
            }
        }

        // Verify blocks — fn calls rejected cleanly in S1.
        for v in &proto.verifies {
            for a in &v.asserts {
                self.reject_fn_calls_in(&a.expr, "verify");
            }
        }

        // GoalKind::Never — fn calls rejected cleanly in S1.
        for g in &proto.goals {
            if let GoalKind::Never { expr } = &g.kind {
                self.reject_fn_calls_in(expr, "goal never");
            }
        }
    }

    fn reject_fn_calls_in(&mut self, expr: &Expr, site: &str) {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                if self.fn_map.contains_key(&callee.name) {
                    let mut diag = Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        format!("`fn` calls are not supported inside `{site}` in S1"),
                        expr.span,
                    );
                    if site == "verify" {
                        diag = diag.with_help(
                            "bind the result in a step block (e.g. `let ok = my_fn(...);`) and assert `ok` in `verify`",
                        );
                    } else if site == "goal never" {
                        diag = diag.with_help(
                            "bind the result in a step block (e.g. `let ok = my_fn(...);`) first; `goal never` only accepts expressions over declared bindings",
                        );
                    }
                    self.diags.push(diag);
                }
                for a in args {
                    self.reject_fn_calls_in(a, site);
                }
            }
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.reject_fn_calls_in(expr, site)
            }
            ExprKind::Binary { left, right, .. } => {
                self.reject_fn_calls_in(left, site);
                self.reject_fn_calls_in(right, site);
            }
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bytes(_)
            | ExprKind::Bool(_) => {}
        }
    }

    fn check_forbidden_in_fn_arg(&mut self, expr: &Expr, in_assert: bool) -> bool {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let mut bad = false;
                if callee.name == "random" {
                    self.diags.push(Diagnostic::error(codes::RANDOM_PLACEMENT,
                        "bare `random(...)` is only allowed as the direct RHS of a binding, not as an argument to `fn`",
                        expr.span,
                    ));
                    bad = true;
                } else if in_assert && callee.name == "hash_scalar" {
                    self.diags.push(Diagnostic::error(codes::NOT_ALLOWED_HERE,
                        "`hash_scalar(...)` is not allowed inside a `fn` argument within an `assert` in S1",
                        expr.span,
                    ));
                    bad = true;
                }
                for a in args {
                    if self.check_forbidden_in_fn_arg(a, in_assert) {
                        bad = true;
                    }
                }
                bad
            }
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.check_forbidden_in_fn_arg(expr, in_assert)
            }
            ExprKind::Binary { left, right, .. } => {
                let l = self.check_forbidden_in_fn_arg(left, in_assert);
                let r = self.check_forbidden_in_fn_arg(right, in_assert);
                l || r
            }
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bytes(_)
            | ExprKind::Bool(_) => false,
        }
    }

    fn expand_expr(
        &mut self,
        expr: &Expr,
        env: Option<&HashMap<String, String>>,
        hoisted: &mut Vec<BindingStmt>,
        depth: usize,
        in_assert: bool,
    ) -> Result<Expr, ()> {
        if env.is_some() {
            self.bump_nodes(1, expr.span)?;
        }
        match &expr.kind {
            ExprKind::Ident(name) => {
                let resolved = match env.and_then(|e| e.get(name)) {
                    Some(fresh) => fresh.clone(),
                    None => name.clone(),
                };
                Ok(Expr {
                    kind: ExprKind::Ident(resolved),
                    span: expr.span,
                })
            }
            ExprKind::Qualified { role, var } => Ok(Expr {
                kind: ExprKind::Qualified {
                    role: role.clone(),
                    var: var.clone(),
                },
                span: expr.span,
            }),
            ExprKind::Int(n) => Ok(Expr {
                kind: ExprKind::Int(*n),
                span: expr.span,
            }),
            ExprKind::String(s) => Ok(Expr {
                kind: ExprKind::String(s.clone()),
                span: expr.span,
            }),
            ExprKind::Bool(b) => Ok(Expr {
                kind: ExprKind::Bool(*b),
                span: expr.span,
            }),
            ExprKind::Bytes(b) => Ok(Expr {
                kind: ExprKind::Bytes(b.clone()),
                span: expr.span,
            }),
            ExprKind::Slice {
                expr: inner,
                start,
                end,
            } => {
                let inner_exp = self.expand_expr(inner, env, hoisted, depth, in_assert)?;
                Ok(Expr {
                    kind: ExprKind::Slice {
                        expr: Box::new(inner_exp),
                        start: *start,
                        end: *end,
                    },
                    span: expr.span,
                })
            }
            ExprKind::Unary { op, expr: inner } => {
                let inner_exp = self.expand_expr(inner, env, hoisted, depth, in_assert)?;
                Ok(Expr {
                    kind: ExprKind::Unary {
                        op: *op,
                        expr: Box::new(inner_exp),
                    },
                    span: expr.span,
                })
            }
            ExprKind::Binary { op, left, right } => {
                let l = self.expand_expr(left, env, hoisted, depth, in_assert)?;
                let r = self.expand_expr(right, env, hoisted, depth, in_assert)?;
                Ok(Expr {
                    kind: ExprKind::Binary {
                        op: *op,
                        left: Box::new(l),
                        right: Box::new(r),
                    },
                    span: expr.span,
                })
            }
            ExprKind::Call { callee, args } => {
                let Some(&fn_idx) = self.fn_map.get(&callee.name) else {
                    // Builtin call: expand arguments left-to-right, keep builtin call.
                    let mut exp_args = Vec::with_capacity(args.len());
                    for a in args {
                        exp_args.push(self.expand_expr(a, env, hoisted, depth, in_assert)?);
                    }
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: callee.clone(),
                            args: exp_args,
                        },
                        span: expr.span,
                    });
                };

                let call_span = expr.span;
                if depth >= MAX_EXPAND_DEPTH {
                    self.diags.push(Diagnostic::error(
                        codes::TOO_DEEP,
                        format!("`fn` call nesting depth exceeded {MAX_EXPAND_DEPTH}"),
                        call_span,
                    ));
                    return Err(());
                }

                let expected_arity = self.fns[fn_idx].params.len();
                if args.len() != expected_arity {
                    self.diags.push(Diagnostic::error(
                        codes::ARITY,
                        format!(
                            "`{}` expects {} argument(s), got {}",
                            callee.name,
                            expected_arity,
                            args.len()
                        ),
                        call_span,
                    ));
                    return Err(());
                }

                if depth == 0 {
                    let mut arg_forbidden = false;
                    for a in args {
                        if self.check_forbidden_in_fn_arg(a, in_assert) {
                            arg_forbidden = true;
                        }
                    }
                    if arg_forbidden {
                        return Err(());
                    }
                }

                // 1. Expand caller arguments left-to-right (call-by-value).
                let mut exp_args = Vec::with_capacity(args.len());
                for a in args {
                    exp_args.push(self.expand_expr(a, env, hoisted, depth + 1, in_assert)?);
                }

                // Clone the declaration so we can mutate `self` while expanding its body.
                let decl = self.fns[fn_idx].clone();

                // 2. Bind each argument once to a fresh hygienic `let` with parameter type annotation.
                let mut body_env: HashMap<String, String> = HashMap::new();
                for (param, arg_expr) in decl.params.iter().zip(exp_args) {
                    self.bump_nodes(1, call_span)?;
                    let fresh = self.fresh_name();
                    let arg_span = arg_expr.span;
                    hoisted.push(BindingStmt {
                        state: false,
                        kind: BindingKind::Let,
                        name: Ident {
                            name: fresh.clone(),
                            span: arg_span,
                        },
                        ty: Some(Ident {
                            name: param.ty.name.clone(),
                            span: arg_span,
                        }),
                        value: arg_expr,
                        span: arg_span,
                    });
                    body_env.insert(param.name.name.clone(), fresh);
                }

                // 3. Expand local `let` bindings inside the fn body in order.
                for let_stmt in &decl.lets {
                    let val_exp = self.expand_expr(
                        &let_stmt.value,
                        Some(&body_env),
                        hoisted,
                        depth + 1,
                        in_assert,
                    )?;
                    self.bump_nodes(1, call_span)?;
                    let fresh = self.fresh_name();
                    hoisted.push(BindingStmt {
                        state: false,
                        kind: BindingKind::Let,
                        name: Ident {
                            name: fresh.clone(),
                            span: let_stmt.name.span,
                        },
                        ty: let_stmt.ty.clone(),
                        value: val_exp,
                        span: let_stmt.span,
                    });
                    body_env.insert(let_stmt.name.name.clone(), fresh);
                }

                // 4. Expand the result expression and bind it with the declared return type.
                let res_exp =
                    self.expand_expr(&decl.body, Some(&body_env), hoisted, depth + 1, in_assert)?;
                self.bump_nodes(1, call_span)?;
                let ret_fresh = self.fresh_name();
                hoisted.push(BindingStmt {
                    state: false,
                    kind: BindingKind::Let,
                    name: Ident {
                        name: ret_fresh.clone(),
                        span: call_span,
                    },
                    ty: Some(Ident {
                        name: decl.ret_ty.name.clone(),
                        span: call_span,
                    }),
                    value: res_exp,
                    span: call_span,
                });

                Ok(Expr {
                    kind: ExprKind::Ident(ret_fresh),
                    span: call_span,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer;
    use crate::attack::{self, AttackOptions, Verdict};
    use crate::lexer;
    use crate::parser::{parse, parse_str};
    use crate::runtime::{self, OsRng, RunOptions};
    use crate::span::Severity;

    fn count_callee_in_expr(expr: &Expr, name: &str) -> usize {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let here = usize::from(callee.name == name);
                here + args
                    .iter()
                    .map(|a| count_callee_in_expr(a, name))
                    .sum::<usize>()
            }
            ExprKind::Unary { expr, .. } => count_callee_in_expr(expr, name),
            ExprKind::Binary { left, right, .. } => {
                count_callee_in_expr(left, name) + count_callee_in_expr(right, name)
            }
            _ => 0,
        }
    }

    fn count_callee_in_proto(proto: &Protocol, name: &str) -> usize {
        let mut n = 0;
        for r in &proto.roles {
            for item in &r.items {
                if let RoleItem::Binding(b) = item {
                    n += count_callee_in_expr(&b.value, name);
                }
            }
        }
        for s in &proto.steps {
            for item in &s.items {
                if let StepItem::RoleBlock(rb) = item {
                    for stmt in &rb.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => n += count_callee_in_expr(&b.value, name),
                            LocalStmt::Assert(a) => n += count_callee_in_expr(&a.expr, name),
                            LocalStmt::Set(s) => n += count_callee_in_expr(&s.value, name),
                        }
                    }
                }
            }
        }
        for v in &proto.verifies {
            for a in &v.asserts {
                n += count_callee_in_expr(&a.expr, name);
            }
        }
        for g in &proto.goals {
            if let GoalKind::Never { expr } = &g.kind {
                n += count_callee_in_expr(expr, name);
            }
        }
        n
    }

    #[test]
    fn expands_basic_fn_with_lets_nested_calls_and_clears_fns() {
        let src = r#"
            protocol Basic {
                fn two_g() -> Point { G + G }
                fn pubkey(x: Scalar) -> Point { x * G }
                fn shifted(x: Scalar) -> Point {
                    let p = pubkey(x);
                    let q: Point = two_g();
                    p + q
                }
                group G = Ristretto255;

                role Alice {
                    secret x = random(Scalar);
                    public P = shifted(x);
                }
                verify Alice {
                    assert P == (x + 2) * G;
                }
            }
        "#;
        let proto = parse_str(src).expect("should parse and expand");
        assert!(
            proto.fns.is_empty(),
            "proto.fns must be cleared after expansion"
        );
        assert_eq!(count_callee_in_proto(&proto, "shifted"), 0);
        assert_eq!(count_callee_in_proto(&proto, "pubkey"), 0);
        assert_eq!(count_callee_in_proto(&proto, "two_g"), 0);

        let diags = analyzer::analyze(&proto);
        assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");

        let report = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
        assert!(report.all_passed());
    }

    #[test]
    fn parser_parse_entrypoint_also_expands() {
        let src = r#"
            protocol ViaParse {
                group G = Ristretto255;
                fn id(x: Scalar) -> Scalar { x }
                role A { public y = id(7); }
            }
        "#;
        let tokens = lexer::lex(src).expect("lex");
        let proto = parse(&tokens).expect("parse");
        assert!(proto.fns.is_empty());
        assert_eq!(count_callee_in_proto(&proto, "id"), 0);
    }

    #[test]
    fn call_by_value_evaluates_argument_once_and_blocks_oracle_duplication() {
        let src = r#"
            protocol ZeroTrick {
                group G = Ristretto255;
                fn zero(c: Scalar) -> Scalar { c - c }

                role Prover {
                    secret x = random(Scalar);
                    public X = x * G;
                }
                role Verifier {
                    knows Prover.X;
                }
                step prove {
                    Prover {
                        nonce k = random(Scalar);
                        let R = k * G;
                        let s = k + zero(hash_scalar("t", X, R)) * x;
                    }
                    Prover -> Verifier: R, s;
                }
                verify Verifier {
                    assert s * G == R;
                }
                goal soundness Verifier accepts => knows Prover.x;
            }
        "#;
        let proto = parse_str(src).expect("parse and expand");
        // Argument `hash_scalar` must occur EXACTLY ONCE in the expanded AST.
        assert_eq!(count_callee_in_proto(&proto, "hash_scalar"), 1);
        assert_eq!(count_callee_in_proto(&proto, "zero"), 0);

        let diags = analyzer::analyze(&proto);
        assert!(
            diags.iter().all(|d| d.severity != Severity::Error),
            "unexpected errors: {diags:?}"
        );

        let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
        assert!(run_rep.all_passed());

        // Attack engine must find ATTACK (no extractor), NEVER a false HOLDS.
        let atk = attack::attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert_eq!(atk.results.len(), 1);
        assert!(
            matches!(atk.results[0].verdict, Verdict::Attack { .. }),
            "expected soundness ATTACK, got {:?}",
            atk.results[0].verdict
        );
    }

    #[test]
    fn hygiene_prevents_caller_collision_and_capture() {
        let src = r#"
            protocol Hygiene {
                group G = Ristretto255;
                fn compute(x: Scalar) -> Scalar {
                    let t = x + 10;
                    t * 2
                }
                role A {
                    public x = 5;
                    public t = 99;
                    public r = compute(3);
                }
                verify A {
                    assert x == 5;
                    assert t == 99;
                    assert r == 26;
                }
            }
        "#;
        let proto = parse_str(src).expect("expand");
        assert!(analyzer::analyze(&proto).is_empty());
        let rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
        assert!(rep.all_passed());

        // Capture attempt must fail at declaration.
        let bad_capture = r#"
            protocol BadCapture {
                fn steal(y: Scalar) -> Scalar { x + y }
                role A { secret x = random(Scalar); let r = steal(1); }
            }
        "#;
        let errs = parse_str(bad_capture).unwrap_err();
        assert!(
            errs.iter()
                .any(|d| d.message.contains("free identifier `x`")),
            "expected free identifier error, got {errs:?}"
        );
    }

    #[test]
    fn a_free_identifier_is_reported_once() {
        let src = "protocol P {
            fn f(y: Scalar) -> Scalar { x + y * x }
            fn g(y: Scalar) -> Scalar { y - x }
            role A { let r = f(1); }
        }";
        let errs = parse_str(src).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].code, crate::codes::UNKNOWN_NAME);
    }

    #[test]
    fn unused_parameter_is_still_evaluated_and_type_checked() {
        let src = r#"
            protocol UnusedParam {
                group G = Ristretto255;
                fn keep_first(a: Scalar, b: Point) -> Scalar { a }
                role A {
                    let y = keep_first(1, 2);
                }
            }
        "#;
        let proto = parse_str(src).expect("expands");
        let diags = analyzer::analyze(&proto);
        assert!(
            diags
                .iter()
                .any(|d| d.severity == Severity::Error && d.message.contains("Point")),
            "expected type mismatch for unused param `b: Point`, got {diags:?}"
        );
        // Even `--unchecked` runtime must reject the ill-typed unused argument.
        let run_err = runtime::run(&proto, &RunOptions::default(), &mut OsRng).unwrap_err();
        assert!(
            run_err.message.contains("Point"),
            "expected runtime type error, got {run_err:?}"
        );
    }

    #[test]
    fn rejects_recursion_direct_and_mutual() {
        let direct = r#"
            protocol DirectRec {
                fn f(x: Scalar) -> Scalar { f(x) }
                role A { public a = f(1); }
            }
        "#;
        let errs = parse_str(direct).unwrap_err();
        assert!(
            errs.iter()
                .any(|d| d.message.contains("cycle") && d.message.contains("f -> f")),
            "expected direct cycle error, got {errs:?}"
        );

        let mutual = r#"
            protocol MutualRec {
                fn a(x: Scalar) -> Scalar { b(x) }
                fn b(x: Scalar) -> Scalar { a(x) }
                role A { public v = a(1); }
            }
        "#;
        let errs = parse_str(mutual).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("cycle")),
            "expected mutual cycle error, got {errs:?}"
        );
    }

    #[test]
    fn rejects_forbidden_body_constructs() {
        let cases = [
            (
                "protocol P { fn f(x: Scalar) -> Scalar { random(Scalar) } role A {} }",
                "`random` is not allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { hash_scalar(\"t\", x) } role A {} }",
                "`hash_scalar` is not allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { secret y = x; y } role A {} }",
                "only `let` is allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { nonce y = x; y } role A {} }",
                "only `let` is allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { public y = x; y } role A {} }",
                "only `let` is allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { reveal A -> B: x; x } role A {} }",
                "`reveal` is not allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { assert x == x; x } role A {} }",
                "`assert` is not allowed",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { A.x } role A { secret x = random(Scalar); } }",
                "qualified `Role.var`",
            ),
            (
                "protocol P { fn f(x: Scalar) -> Scalar { inv(0) } role A {} }",
                "inv(0)",
            ),
            (
                "protocol P { fn bad(x: Scalar) -> Scalar { true } role A {} }",
                "declared return type `Scalar`",
            ),
        ];

        for (src, needle) in cases {
            let errs = parse_str(src).unwrap_err();
            assert!(
                errs.iter().any(|d| d.message.contains(needle)),
                "for `{src}`, expected `{needle}`, got {errs:?}"
            );
        }
    }

    #[test]
    fn rejects_random_in_fn_arg_and_hash_scalar_in_assert_fn_arg() {
        let rand_in_arg = r#"
            protocol P {
                fn id(x: Scalar) -> Scalar { x }
                role A { secret x = id(random(Scalar)); }
            }
        "#;
        let errs = parse_str(rand_in_arg).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("random")),
            "expected random-in-arg error, got {errs:?}"
        );

        let rand_in_assert_arg = r#"
            protocol P {
                fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
                role A {}
                step s { A { assert eq(random(Scalar), 0); } }
            }
        "#;
        let errs = parse_str(rand_in_assert_arg).unwrap_err();
        assert!(errs.iter().any(|d| d.message.contains("random")));

        let hs_in_assert_arg = r#"
            protocol P {
                fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
                role A { public x = 1; }
                step s { A { assert eq(hash_scalar("t", x), 0); } }
            }
        "#;
        let errs = parse_str(hs_in_assert_arg).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("hash_scalar")),
            "expected hash_scalar-in-assert-arg error, got {errs:?}"
        );
    }

    #[test]
    fn rejects_fn_in_verify_and_goal_never() {
        let in_verify = r#"
            protocol P {
                fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
                role A { public x = 1; }
                verify A { assert eq(x, 1); }
            }
        "#;
        let errs = parse_str(in_verify).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("`verify`")),
            "expected verify rejection, got {errs:?}"
        );

        let in_never = r#"
            protocol P {
                fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
                role A { public x = 1; }
                goal never { eq(A.x, 1) };
            }
        "#;
        let errs = parse_str(in_never).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("`goal never`")),
            "expected goal never rejection, got {errs:?}"
        );
        assert!(
            errs.iter().any(|d| d
                .help
                .as_deref()
                .is_some_and(|help| help.contains("step block"))),
            "expected goal never rejection to include the step-block help hint, got {errs:?}"
        );
    }

    #[test]
    fn enforces_node_and_depth_expansion_bounds() {
        // Doubling DAG: 20 levels would produce > 2^20 nodes without incremental cap.
        let mut src = String::from("protocol Blowup {\n    fn f0(x: Scalar) -> Scalar { x + x }\n");
        for i in 1..=20 {
            src.push_str(&format!(
                "    fn f{i}(x: Scalar) -> Scalar {{ f{prev}(x) + f{prev}(x) }}\n",
                prev = i - 1
            ));
        }
        src.push_str("    role A { public y = f20(1); }\n}\n");
        let errs = parse_str(&src).unwrap_err();
        assert_eq!(errs.len(), 1, "should emit node-limit error once: {errs:?}");
        assert!(
            errs[0].message.contains("exceeded limit"),
            "unexpected error: {:?}",
            errs[0]
        );

        // Linear chain exceeding MAX_EXPAND_DEPTH (32).
        let mut deep = String::from("protocol Deep {\n    fn d0(x: Scalar) -> Scalar { x }\n");
        for i in 1..=35 {
            deep.push_str(&format!(
                "    fn d{i}(x: Scalar) -> Scalar {{ d{prev}(x) }}\n",
                prev = i - 1
            ));
        }
        deep.push_str("    role A { public y = d35(1); }\n}\n");
        let errs = parse_str(&deep).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains("nesting depth")),
            "expected depth limit error, got {errs:?}"
        );
    }

    #[test]
    fn rejects_fn_shadowing_and_name_collisions() {
        let shadow_binding = r#"
            protocol P {
                fn f(x: Scalar) -> Scalar { x }
                role A { public f = 1; }
            }
        "#;
        let errs = parse_str(shadow_binding).unwrap_err();
        assert!(errs.iter().any(|d| d.message.contains("shadows `fn f`")));

        let collide_gen = r#"
            protocol P {
                group G = Ristretto255;
                fn G(x: Scalar) -> Scalar { x }
                role A {}
            }
        "#;
        let errs = parse_str(collide_gen).unwrap_err();
        assert!(errs.iter().any(|d| d.message.contains("group generator")));

        let shadow_local = r#"
            protocol P {
                fn f(x: Scalar) -> Scalar {
                    let x = 1;
                    x
                }
                role A {}
            }
        "#;
        let errs = parse_str(shadow_local).unwrap_err();
        assert!(errs.iter().any(|d| d.message.contains("shadows")));
    }

    #[test]
    fn labels_no_secret_laundering_and_nonce_hygiene_preserved() {
        // Secret cannot be laundered to public through a fn.
        let launder = r#"
            protocol Launder {
                fn id(x: Scalar) -> Scalar { x }
                role A {
                    secret s = random(Scalar);
                    public p = id(s);
                }
            }
        "#;
        let proto = parse_str(launder).expect("expands");
        let diags = analyzer::analyze(&proto);
        assert!(
            diags
                .iter()
                .any(|d| d.severity == Severity::Error && d.message.contains("public")),
            "expected strict public error, got {diags:?}"
        );

        // Doubling a nonce inside a fn (`n + n + s`) breaks affine masking and errors at send.
        let double_nonce = r#"
            protocol DoubleNonce {
                fn bad_mask(n: Scalar, s: Scalar) -> Scalar { n + n + s }
                role A { secret x = random(Scalar); }
                role B {}
                step s1 {
                    A {
                        nonce k = random(Scalar);
                        let y = bad_mask(k, x);
                    }
                    A -> B: y;
                }
            }
        "#;
        let proto = parse_str(double_nonce).expect("expands");
        let diags = analyzer::analyze(&proto);
        assert!(
            diags.iter().any(|d| d.severity == Severity::Error),
            "expected send error on doubled nonce, got {diags:?}"
        );

        // Passing a nonce through a fn into `hash` keeps direct-nonce blinding:
        // with a fresh nonce (and a secret payload) it is a valid masked commitment.
        let hash_through_fn = r#"
            protocol HashThroughFn {
                fn commit_hidden(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
                role A { secret choice = random(Scalar); nonce r = random(Scalar); }
                role B {}
                step s1 {
                    A { let c = commit_hidden(choice, r); }
                    A -> B: c;
                }
            }
        "#;
        let proto = parse_str(hash_through_fn).expect("expands");
        let diags = analyzer::analyze(&proto);
        assert!(
            diags.is_empty(),
            "nonce-through-fn hash should match hand-expanded hash blinding, got {diags:?}"
        );

        // Low-entropy secret through pubkey(x) still emits A-2 DLog warning.
        let low_entropy = r#"
            protocol LowEnt {
                group G = Ristretto255;
                fn pubkey(s: Scalar) -> Point { s * G }
                role A {
                    secret x = 42;
                    public X = pubkey(x);
                }
            }
        "#;
        let proto = parse_str(low_entropy).expect("expands");
        let diags = analyzer::analyze(&proto);
        assert!(
            diags
                .iter()
                .any(|d| d.severity == Severity::Warning && d.message.contains("A-2")),
            "expected A-2 warning, got {diags:?}"
        );
    }

    #[test]
    fn schnorr_with_fn_holds_in_attack_engine() {
        let src = r#"
            protocol SchnorrFnGoals {
                group G = Ristretto255;
                fn pubkey(s: Scalar) -> Point { s * G }
                fn resp(k: Scalar, c: Scalar, x: Scalar) -> Scalar {
                    let cx = c * x;
                    k + cx
                }

                role Prover {
                    secret x = random(Scalar);
                    public X = pubkey(x);
                }
                role Verifier { knows Prover.X; }

                step commit {
                    Prover { nonce k = random(Scalar); let R = pubkey(k); }
                    Prover -> Verifier: R;
                }
                step challenge {
                    Verifier { let c = random(Scalar); }
                    Verifier -> Prover: c;
                }
                step respond {
                    Prover { let s = resp(k, c, x); }
                    Prover -> Verifier: s;
                }
                verify Verifier {
                    assert s * G == R + c * X;
                }
                threat { sessions Prover = 2, Verifier = 2; network active; }
                goal secrecy Prover.x;
                goal soundness Verifier accepts => knows Prover.x;
            }
        "#;
        let proto = parse_str(src).expect("expand");
        assert!(analyzer::analyze(&proto).is_empty());
        let rep = attack::attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
        assert_eq!(rep.results.len(), 2);
        assert!(matches!(rep.results[0].verdict, Verdict::Holds(_)));
        // Soundness fails closed: the rewound second session is not accepted, so the
        // goal is UNKNOWN rather than an unjustified HOLDS.
        assert!(matches!(rep.results[1].verdict, Verdict::Unknown(_)));
    }

    fn diag_multiset(src: &str) -> Vec<(u8, String)> {
        let proto = parse_str(src).unwrap_or_else(|e| panic!("should parse and expand: {e:?}"));
        let mut out: Vec<_> = analyzer::analyze(&proto)
            .into_iter()
            .map(|d| {
                (
                    match d.severity {
                        Severity::Error => 0,
                        Severity::Warning => 1,
                    },
                    d.message,
                )
            })
            .collect();
        out.sort();
        out
    }

    fn assert_macro_matches_hand(macro_src: &str, hand_src: &str) -> Vec<(u8, String)> {
        let macro_diags = diag_multiset(macro_src);
        let hand_diags = diag_multiset(hand_src);
        assert_eq!(
            macro_diags, hand_diags,
            "macro and hand-expanded diagnostics must match"
        );
        macro_diags
    }

    #[test]
    fn nonce_through_fn_into_hash_rejected_as_nonce_reuse_like_hand_expansion() {
        let linear_macro = r#"
            protocol NonceReuseViaFn {
                group G = Ristretto255;
                fn id(x: Scalar) -> Scalar { x }
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
                step s2 {
                    Alice { let c = hash("t", id(k1), dummy, blind); }
                    Alice -> Bob: c;
                }
            }
        "#;
        let linear_hand = r#"
            protocol NonceReuseViaFn {
                group G = Ristretto255;
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
                step s2 {
                    Alice { let c = hash("t", k1, dummy, blind); }
                    Alice -> Bob: c;
                }
            }
        "#;
        let diags = assert_macro_matches_hand(linear_macro, linear_hand);
        assert_eq!(diags.len(), 1, "expected one nonce-reuse error: {diags:?}");
        assert!(
            diags[0].1.contains("k1") && diags[0].1.contains("already linearly consumed"),
            "unexpected diagnostic: {diags:?}"
        );

        let blinded_macro = r#"
            protocol HashThenLinear {
                group G = Ristretto255;
                fn id(x: Scalar) -> Scalar { x }
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let c = hash("t", id(k1), dummy, blind); }
                    Alice -> Bob: c;
                }
                step s2 {
                    Alice { let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
            }
        "#;
        let blinded_hand = r#"
            protocol HashThenLinear {
                group G = Ristretto255;
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let c = hash("t", k1, dummy, blind); }
                    Alice -> Bob: c;
                }
                step s2 {
                    Alice { let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
            }
        "#;
        let diags = assert_macro_matches_hand(blinded_macro, blinded_hand);
        assert_eq!(diags.len(), 1, "expected one nonce-reuse error: {diags:?}");
        assert!(
            diags[0].1.contains("k1") && diags[0].1.contains("already hash-blinded"),
            "unexpected diagnostic: {diags:?}"
        );

        let commit_reuse_macro = r#"
            protocol HashFnThenLinear {
                group G = Ristretto255;
                fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("t", m, r) }
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); let c = commit_msg(dummy, k1); }
                    Alice -> Bob: c;
                }
                step s2 {
                    Alice { let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
            }
        "#;
        let commit_reuse_hand = r#"
            protocol HashFnThenLinear {
                group G = Ristretto255;
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); let c = hash("t", dummy, k1); }
                    Alice -> Bob: c;
                }
                step s2 {
                    Alice { let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
            }
        "#;
        let diags = assert_macro_matches_hand(commit_reuse_macro, commit_reuse_hand);
        assert_eq!(diags.len(), 1, "expected one nonce-reuse error: {diags:?}");
        assert!(
            diags[0].1.contains("k1") && diags[0].1.contains("already hash-blinded"),
            "unexpected diagnostic: {diags:?}"
        );

        let revealed_macro = r#"
            protocol RevealedThenHash {
                group G = Ristretto255;
                fn id(x: Scalar) -> Scalar { x }
                role Alice { secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                    reveal Alice -> Bob: k1;
                }
                step s2 {
                    Alice { let c = hash("t", id(k1), dummy, blind); }
                    Alice -> Bob: c;
                }
            }
        "#;
        let revealed_hand = r#"
            protocol RevealedThenHash {
                group G = Ristretto255;
                role Alice { secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                    reveal Alice -> Bob: k1;
                }
                step s2 {
                    Alice { let c = hash("t", k1, dummy, blind); }
                    Alice -> Bob: c;
                }
            }
        "#;
        let diags = assert_macro_matches_hand(revealed_macro, revealed_hand);
        assert_eq!(diags.len(), 1, "expected one nonce-reuse error: {diags:?}");
        assert!(
            diags[0].1.contains("k1") && diags[0].1.contains("already been revealed"),
            "unexpected diagnostic: {diags:?}"
        );

        let double_macro = r#"
            protocol TwoHashesAndReveal {
                group G = Ristretto255;
                fn id(x: Scalar) -> Scalar { x }
                role Alice { secret s1 = random(Scalar); secret s2 = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                    Alice { let c1 = hash("t", id(k1), s1, blind); }
                    Alice -> Bob: c1;
                }
                step s2 {
                    Alice { let c2 = hash("t", s2, k1); }
                    Alice -> Bob: c2;
                }
                step s3 {
                    reveal Alice -> Bob: s2, k1;
                }
            }
        "#;
        let double_hand = r#"
            protocol TwoHashesAndReveal {
                group G = Ristretto255;
                role Alice { secret s1 = random(Scalar); secret s2 = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                    Alice { let c1 = hash("t", k1, s1, blind); }
                    Alice -> Bob: c1;
                }
                step s2 {
                    Alice { let c2 = hash("t", s2, k1); }
                    Alice -> Bob: c2;
                }
                step s3 {
                    reveal Alice -> Bob: s2, k1;
                }
            }
        "#;
        let diags = assert_macro_matches_hand(double_macro, double_hand);
        assert_eq!(
            diags.len(),
            2,
            "expected one error and one warning: {diags:?}"
        );
        assert!(diags.iter().any(|(sev, msg)| *sev == 0
            && msg.contains("already hash-blinded in a different commitment")));
        assert!(
            diags
                .iter()
                .any(|(sev, msg)| *sev == 1 && msg.contains("never revealed"))
        );

        // A fn body local `let rr = r` must not launder the nonce either.
        let local_alias = r#"
            protocol NonceViaFnLocalAlias {
                group G = Ristretto255;
                fn commit_hidden(m: Scalar, r: Scalar) -> Bytes {
                    let rr = r;
                    hash("t", m, rr)
                }
                role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
                role Bob {}
                step s1 {
                    Alice { nonce k1 = random(Scalar); let sig = k1 + x; }
                    Alice -> Bob: sig;
                }
                step s2 {
                    Alice { let c = commit_hidden(dummy, k1); }
                    Alice -> Bob: c;
                }
            }
        "#;
        let diags = diag_multiset(local_alias);
        assert!(
            diags.iter().any(|(sev, msg)| *sev == 0
                && msg.contains("k1")
                && msg.contains("already linearly consumed")),
            "nonce through fn local let alias must still be a direct nonce: {diags:?}"
        );
    }

    #[test]
    fn inv_zero_through_fn_param_rejected_like_hand_expansion() {
        let zero_macro = r#"
            protocol InvZeroViaFn {
                fn my_inv(x: Scalar) -> Scalar { inv(x) }
                role Alice { let y = my_inv(0); }
            }
        "#;
        let zero_hand = r#"
            protocol InvZeroViaFn {
                role Alice { let y = inv(0); }
            }
        "#;
        let diags = assert_macro_matches_hand(zero_macro, zero_hand);
        assert_eq!(diags.len(), 1, "expected one inv(0) error: {diags:?}");
        assert!(diags[0].1.contains("inv(0) is not allowed"));

        let neg_macro = r#"
            protocol InvNegZeroViaFn {
                fn my_inv(x: Scalar) -> Scalar { inv(-x) }
                role Alice { let y = my_inv(0); }
            }
        "#;
        let neg_hand = r#"
            protocol InvNegZeroViaFn {
                role Alice { let y = inv(-0); }
            }
        "#;
        let diags = assert_macro_matches_hand(neg_macro, neg_hand);
        assert_eq!(diags.len(), 1, "expected one inv(0) error: {diags:?}");
        assert!(diags[0].1.contains("inv(0) is not allowed"));

        // User-written `let z = 0; inv(z)` stays conservative (not literal-zero rejected).
        let user_alias = r#"
            protocol InvUserAlias {
                role Alice { let z = 0; let y = inv(z); }
            }
        "#;
        let diags = diag_multiset(user_alias);
        assert!(
            diags.iter().all(|(_, msg)| !msg.contains("inv(0)")),
            "user alias must stay conservative: {diags:?}"
        );
    }

    #[test]
    fn fn_calls_inside_assert_match_hand_expansion_diagnostics() {
        let macro_src = r#"
            protocol AssertDlogFn {
                group G = Ristretto255;
                fn pubkey(s: Scalar) -> Point { s * G }
                fn eq_points(a: Point, b: Point) -> Bool { a == b }
                role Alice { secret x = 42; let P = 42 * G; }
                step s1 {
                    Alice {
                        assert pubkey(x) == P;
                        assert eq_points(pubkey(x), P);
                    }
                }
            }
        "#;
        let hand_src = r#"
            protocol AssertDlogFn {
                group G = Ristretto255;
                role Alice { secret x = 42; let P = 42 * G; }
                step s1 {
                    Alice {
                        assert x * G == P;
                        assert (x * G) == P;
                    }
                }
            }
        "#;
        let diags = assert_macro_matches_hand(macro_src, hand_src);
        assert!(
            diags.is_empty(),
            "fn calls inside asserts must suppress DLog warnings: {diags:?}"
        );
    }

    #[test]
    fn hash_committed_secret_roots_match_hand_expansion() {
        let tweak_macro = r#"
            protocol CommitSecretViaFn {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", tweak(choice), r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: choice, r; }
            }
        "#;
        let tweak_hand = r#"
            protocol CommitSecretViaFn {
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", choice + 1, r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: choice, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(tweak_macro, tweak_hand);
        assert!(
            diags.is_empty(),
            "tweak(choice) through fn must commit the revealed `choice`: {diags:?}"
        );

        let unrevealed_macro = r#"
            protocol CommitUnrevealedViaFn {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", tweak(choice), r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: r; }
            }
        "#;
        let unrevealed_hand = r#"
            protocol CommitUnrevealedViaFn {
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", choice + 1, r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: r; }
            }
        "#;
        let diags = assert_macro_matches_hand(unrevealed_macro, unrevealed_hand);
        assert!(
            diags
                .iter()
                .any(|(sev, msg)| *sev == 1 && msg.contains("never revealed")),
            "committed unrevealed secret must still warn: {diags:?}"
        );

        let gen_macro = r#"
            protocol HashDlogGenFn {
                group G = Ristretto255;
                fn gen() -> Point { G }
                role Alice { secret x = random(Scalar); secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", x * gen(), choice, r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: choice, r; }
            }
        "#;
        let gen_hand = r#"
            protocol HashDlogGenFn {
                group G = Ristretto255;
                role Alice { secret x = random(Scalar); secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step commit { Alice { let c = hash("c", x * G, choice, r); } Alice -> Bob: c; }
                step open { reveal Alice -> Bob: choice, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(gen_macro, gen_hand);
        assert!(
            diags.is_empty(),
            "x * gen() DLog carve-out must not commit x: {diags:?}"
        );

        let blind_macro = r#"
            protocol NonceThroughFnIntoHash {
                fn commit_hidden(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step publish { Alice { let c = commit_hidden(choice, r); } Alice -> Bob: c; }
            }
        "#;
        let blind_hand = r#"
            protocol NonceThroughFnIntoHash {
                role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
                role Bob {}
                step publish { Alice { let c = hash("c", choice, r); } Alice -> Bob: c; }
            }
        "#;
        let diags = assert_macro_matches_hand(blind_macro, blind_hand);
        assert!(
            diags.is_empty(),
            "fresh nonce passed through fn into hash must blind like hand expansion: {diags:?}"
        );
    }

    #[test]
    fn named_macro_results_match_hand_expansion_in_commit_tracking() {
        let reveal_x_macro = r#"
            protocol NamedMacroRevealX {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = tweak(x); let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let reveal_x_hand = r#"
            protocol NamedMacroRevealX {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(reveal_x_macro, reveal_x_hand);
        assert_eq!(
            diags.iter().filter(|(sev, _)| *sev == 1).count(),
            1,
            "revealing x leaves the named derived y unrevealed: {diags:?}"
        );

        let reveal_y_macro = r#"
            protocol NamedMacroRevealY {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = tweak(x); let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let reveal_y_hand = r#"
            protocol NamedMacroRevealY {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(reveal_y_macro, reveal_y_hand);
        assert!(
            diags.is_empty(),
            "revealing the named derived result must close its commitment: {diags:?}"
        );

        let combine_reveal_z_macro = r#"
            protocol NamedCombineRevealZ {
                fn combine(a: Scalar, b: Scalar) -> Scalar { a + b }
                role A { secret x = random(Scalar); secret v = 7; }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let z = combine(x, v); let cm = hash("c", z, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: z, r; }
            }
        "#;
        let combine_reveal_z_hand = r#"
            protocol NamedCombineRevealZ {
                role A { secret x = random(Scalar); secret v = 7; }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let z = x + v; let cm = hash("c", z, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: z, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(combine_reveal_z_macro, combine_reveal_z_hand);
        assert!(
            diags.is_empty(),
            "combine(x, v) bound to z must behave like hand z = x + v: {diags:?}"
        );

        let combine_reveal_inputs_macro = r#"
            protocol NamedCombineRevealInputs {
                fn combine(a: Scalar, b: Scalar) -> Scalar { a + b }
                role A { secret x = random(Scalar); secret v = 7; }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let z = combine(x, v); let cm = hash("c", z, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, v, r; }
            }
        "#;
        let combine_reveal_inputs_hand = r#"
            protocol NamedCombineRevealInputs {
                role A { secret x = random(Scalar); secret v = 7; }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let z = x + v; let cm = hash("c", z, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, v, r; }
            }
        "#;
        let diags =
            assert_macro_matches_hand(combine_reveal_inputs_macro, combine_reveal_inputs_hand);
        assert_eq!(
            diags.iter().filter(|(sev, _)| *sev == 1).count(),
            1,
            "revealing combine inputs must not close the named derived z commitment: {diags:?}"
        );

        let alias_reveal_y_macro = r#"
            protocol NamedMacroUserAlias {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = tweak(x); let y2 = y; let cm = hash("c", y2, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let alias_reveal_y_hand = r#"
            protocol NamedMacroUserAlias {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = x + 1; let y2 = y; let cm = hash("c", y2, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(alias_reveal_y_macro, alias_reveal_y_hand);
        assert!(
            diags.is_empty(),
            "user alias y2 of named y must reveal the same committed y: {diags:?}"
        );

        let commit_named_arg_reveal_y_macro = r#"
            protocol NamedArgCommitRevealY {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = tweak(x); let cm = commit_msg(y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let commit_named_arg_reveal_y_hand = r#"
            protocol NamedArgCommitRevealY {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: y, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(
            commit_named_arg_reveal_y_macro,
            commit_named_arg_reveal_y_hand,
        );
        assert!(
            diags.is_empty(),
            "commit_msg(y, r) with named y must not emit a spurious warning: {diags:?}"
        );

        let commit_named_arg_reveal_x_macro = r#"
            protocol NamedArgCommitRevealX {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = tweak(x); let cm = commit_msg(y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let commit_named_arg_reveal_x_hand = r#"
            protocol NamedArgCommitRevealX {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let diags = assert_macro_matches_hand(
            commit_named_arg_reveal_x_macro,
            commit_named_arg_reveal_x_hand,
        );
        assert_eq!(
            diags.iter().filter(|(sev, _)| *sev == 1).count(),
            1,
            "commit_msg(y, r) with named y must warn when only x is revealed: {diags:?}"
        );

        let commit_inline_reveal_x_macro = r#"
            protocol InlineArgCommitRevealX {
                fn tweak(m: Scalar) -> Scalar { m + 1 }
                fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let cm = commit_msg(tweak(x), r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let commit_inline_reveal_x_hand = r#"
            protocol InlineArgCommitRevealX {
                role A { secret x = random(Scalar); }
                role B {}
                step c {
                    A { nonce r = random(Scalar); let cm = hash("c", x + 1, r); }
                    A -> B: cm;
                }
                step o { reveal A -> B: x, r; }
            }
        "#;
        let diags =
            assert_macro_matches_hand(commit_inline_reveal_x_macro, commit_inline_reveal_x_hand);
        assert!(
            diags.is_empty(),
            "inline commit_msg(tweak(x), r) commits x like hand hash(x + 1): {diags:?}"
        );
    }

    #[test]
    fn type_mismatch_does_not_cascade_into_fn_body() {
        let src = include_str!("../../../examples/bad_fn_type_mismatch.mb");
        let proto = parse_str(src).expect("bad_fn_type_mismatch.mb should expand");
        let diags = analyzer::analyze(&proto);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert_eq!(
            errors.len(),
            1,
            "expected a single caller type-annotation error, got {diags:?}"
        );
        assert!(
            errors[0]
                .message
                .contains("conflicts with the inferred type")
        );
        assert!(
            !diags.iter().any(|d| d.message.contains("`*` is valid")),
            "body type error must not cascade: {diags:?}"
        );
    }

    #[test]
    fn examples_fn_macro_and_bad_fn_match_expectations() {
        let good = include_str!("../../../examples/fn_macro.mb");
        let proto = parse_str(good).expect("fn_macro.mb should parse and expand");
        let diags = analyzer::analyze(&proto);
        assert!(diags.is_empty(), "fn_macro.mb diagnostics: {diags:?}");
        let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
        assert!(run_rep.all_passed());

        // These must fail during parse/expand:
        for (name, src) in [
            (
                "bad_fn_recursion.mb",
                include_str!("../../../examples/bad_fn_recursion.mb"),
            ),
            (
                "bad_fn_random.mb",
                include_str!("../../../examples/bad_fn_random.mb"),
            ),
            (
                "bad_fn_hash_scalar.mb",
                include_str!("../../../examples/bad_fn_hash_scalar.mb"),
            ),
            (
                "bad_fn_arity.mb",
                include_str!("../../../examples/bad_fn_arity.mb"),
            ),
            (
                "bad_fn_capture.mb",
                include_str!("../../../examples/bad_fn_capture.mb"),
            ),
        ] {
            assert!(
                parse_str(src).is_err(),
                "{name} should fail at parse/expand stage"
            );
        }

        // These positive regression examples must expand, analyze with the expected
        // diagnostics, and run:
        for (name, src, expected_warnings) in [
            (
                "fn_macro_assert_dlog.mb",
                include_str!("../../../examples/fn_macro_assert_dlog.mb"),
                0,
            ),
            (
                "fn_macro_hash_secret_tweak.mb",
                include_str!("../../../examples/fn_macro_hash_secret_tweak.mb"),
                0,
            ),
            (
                "fn_macro_hash_dlog_gen.mb",
                include_str!("../../../examples/fn_macro_hash_dlog_gen.mb"),
                0,
            ),
            (
                "fn_macro_nonce_hash_blind.mb",
                include_str!("../../../examples/fn_macro_nonce_hash_blind.mb"),
                0,
            ),
            (
                "fn_macro_named_result_reveal.mb",
                include_str!("../../../examples/fn_macro_named_result_reveal.mb"),
                0,
            ),
            (
                "fn_macro_commit_named_arg.mb",
                include_str!("../../../examples/fn_macro_commit_named_arg.mb"),
                0,
            ),
            (
                "fn_macro_combine_alias.mb",
                include_str!("../../../examples/fn_macro_combine_alias.mb"),
                0,
            ),
            (
                "fn_macro_named_result_unrevealed.mb",
                include_str!("../../../examples/fn_macro_named_result_unrevealed.mb"),
                1,
            ),
        ] {
            let proto = parse_str(src).unwrap_or_else(|e| panic!("{name} should expand: {e:?}"));
            let diags = analyzer::analyze(&proto);
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(errors.is_empty(), "{name} errors: {errors:?}");
            let warnings = diags
                .iter()
                .filter(|d| d.severity == Severity::Warning)
                .count();
            assert_eq!(
                warnings, expected_warnings,
                "{name} warning count mismatch: {diags:?}"
            );
            let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng)
                .unwrap_or_else(|e| panic!("{name} should run: {e:?}"));
            assert!(run_rep.all_passed(), "{name} runtime assertions failed");
        }

        // These expand cleanly and MUST be rejected by analyzer::analyze:
        for (name, src) in [
            (
                "bad_fn_type_mismatch.mb",
                include_str!("../../../examples/bad_fn_type_mismatch.mb"),
            ),
            (
                "bad_fn_nonce_reuse.mb",
                include_str!("../../../examples/bad_fn_nonce_reuse.mb"),
            ),
            (
                "bad_fn_nonce_hash_linear.mb",
                include_str!("../../../examples/bad_fn_nonce_hash_linear.mb"),
            ),
            (
                "bad_fn_nonce_hash_blinded.mb",
                include_str!("../../../examples/bad_fn_nonce_hash_blinded.mb"),
            ),
            (
                "bad_fn_nonce_hash_revealed.mb",
                include_str!("../../../examples/bad_fn_nonce_hash_revealed.mb"),
            ),
            (
                "bad_fn_nonce_hash_double.mb",
                include_str!("../../../examples/bad_fn_nonce_hash_double.mb"),
            ),
            (
                "bad_fn_inv_zero_param.mb",
                include_str!("../../../examples/bad_fn_inv_zero_param.mb"),
            ),
        ] {
            let p = parse_str(src).unwrap_or_else(|e| panic!("{name} should expand: {e:?}"));
            let diags = analyzer::analyze(&p);
            assert!(
                diags.iter().any(|d| d.severity == Severity::Error),
                "{name} should be rejected by analyzer, got {diags:?}"
            );
        }
    }

    #[test]
    fn rewrite_hash_calls_recurses_into_slice() {
        let src = r#"
protocol P {
    hash H = sha256;
    role A { secret m = random(Bytes); }
    step s { A { let k: Bytes<16> = H.hash("t", m)[0..16]; } }
    goal secrecy A.m;
}
"#;
        let proto = parse_str(src).expect("should parse and expand");
        let StepItem::RoleBlock(rb) = &proto.steps[0].items[0] else {
            panic!("expected role block");
        };
        let LocalStmt::Binding(b) = &rb.stmts[0] else {
            panic!("expected binding");
        };
        let ExprKind::Slice {
            expr,
            start: 0,
            end: 16,
        } = &b.value.kind
        else {
            panic!("expected slice, got {:?}", b.value.kind);
        };
        let ExprKind::Call { callee, .. } = &expr.kind else {
            panic!("expected call inside slice, got {:?}", expr.kind);
        };
        assert_eq!(callee.name, "hash");
    }
}
