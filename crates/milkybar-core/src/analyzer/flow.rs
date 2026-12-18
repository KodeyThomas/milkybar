use std::collections::{BTreeMap, BTreeSet};

use super::{BaseLabel, Ctx, Flow, NonceId, Ty, join_base, negate_affine, op_symbol};
use crate::ast::{self, BinaryOp, BindingKind, Expr, ExprKind, UnaryOp};

impl Ctx<'_> {
    pub(super) fn contains_random(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                callee.name == "random" || args.iter().any(|a| self.contains_random(a))
            }
            ExprKind::Unary { expr, .. } => self.contains_random(expr),
            ExprKind::Binary { left, right, .. } => {
                self.contains_random(left) || self.contains_random(right)
            }
            ExprKind::Qualified { .. }
            | ExprKind::Ident(_)
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bool(_) => false,
        }
    }

    pub(super) fn contains_qualified(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Qualified { .. } => true,
            ExprKind::Unary { expr, .. } => self.contains_qualified(expr),
            ExprKind::Binary { left, right, .. } => {
                self.contains_qualified(left) || self.contains_qualified(right)
            }
            ExprKind::Call { args, .. } => args.iter().any(|a| self.contains_qualified(a)),
            _ => false,
        }
    }

    pub(super) fn expr_flow(&mut self, expr: &Expr, role_idx: usize) -> Flow {
        match &expr.kind {
            ExprKind::Int(_) => Flow::public(Ty::Scalar),
            ExprKind::String(_) => Flow::public(Ty::String),
            ExprKind::Bool(_) => Flow::public(Ty::Bool),
            ExprKind::Ident(name) => {
                if let Some(&gen_binding) = self.group_generator_by_name.get(name) {
                    let binding = &self.bindings[gen_binding];
                    let flow = binding
                        .flow
                        .clone()
                        .unwrap_or_else(|| Flow::public(Ty::Point));
                    return flow;
                }
                match self.roles[role_idx].scope.get(name) {
                    Some(&binding_id) => self.ensure_flow(binding_id),
                    None => {
                        self.error(format!("unknown identifier `{name}`"), expr.span);
                        Flow::poison()
                    }
                }
            }
            ExprKind::Qualified { .. } => {
                self.error(
                    "qualified `Role.var` references are only allowed in a global `verify` block",
                    expr.span,
                );
                Flow::poison()
            }
            ExprKind::Unary { op, expr } => {
                let inner = self.expr_flow(expr, role_idx);
                if self.is_poison(&inner) {
                    return Flow::poison();
                }
                match op {
                    UnaryOp::Neg => {
                        if inner.ty != Ty::Scalar && inner.ty != Ty::Point {
                            self.error(
                                format!(
                                    "unary `-` requires a `Scalar` or `Point` operand, found `{}`",
                                    inner.ty.name()
                                ),
                                expr.span,
                            );
                            return Flow::poison();
                        }
                        Flow {
                            ty: inner.ty,
                            base: inner.base,
                            affine: negate_affine(&inner.affine),
                            residue_nonce_deps: {
                                let mut r = inner.residue_nonce_deps.clone();
                                r.extend(inner.affine.keys().copied().filter(|id| {
                                    inner
                                        .affine
                                        .get(id)
                                        .map(|c| c.checked_neg().is_none())
                                        .unwrap_or(false)
                                }));
                                r
                            },
                            hash_blinding: BTreeSet::new(),
                            has_secret_term: inner.has_secret_term,
                            has_unblinded_secret_hash: inner.has_unblinded_secret_hash,
                            generator: None,
                            hash_committed_secrets: Vec::new(),
                            derived_from_random: inner.derived_from_random,
                        }
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lf = self.expr_flow(left, role_idx);
                let rf = self.expr_flow(right, role_idx);
                self.flow_binary(*op, &lf, &rf, expr)
            }
            ExprKind::Call { callee, args } => self.flow_call(callee, args, expr, role_idx),
        }
    }

    pub(super) fn flow_binary(&mut self, op: BinaryOp, lf: &Flow, rf: &Flow, expr: &Expr) -> Flow {
        if self.is_poison(lf) || self.is_poison(rf) {
            return Flow::poison();
        }

        let ty = match op {
            BinaryOp::Add | BinaryOp::Sub => {
                if lf.ty == Ty::Scalar && rf.ty == Ty::Scalar {
                    Ty::Scalar
                } else if lf.ty == Ty::Point && rf.ty == Ty::Point {
                    Ty::Point
                } else if lf.ty == Ty::Bytes && rf.ty == Ty::Bytes {
                    self.error(
                        format!(
                            "type mismatch: `{}` is not defined for Bytes",
                            op_symbol(op)
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                } else {
                    self.error(
                        format!(
                            "type mismatch: `{}` requires both sides to be `Scalar` or both `Point`, found `{}` and `{}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
            BinaryOp::Mul => {
                if lf.ty == Ty::Scalar && rf.ty == Ty::Scalar {
                    Ty::Scalar
                } else if (lf.ty == Ty::Scalar && rf.ty == Ty::Point)
                    || (lf.ty == Ty::Point && rf.ty == Ty::Scalar)
                {
                    Ty::Point
                } else {
                    self.error(
                        format!(
                            "type mismatch: `{}` is valid for `Scalar * Scalar` or `Scalar * Point`, found `{} * {}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
            BinaryOp::Eq | BinaryOp::Neq => {
                if lf.ty == rf.ty && lf.ty != Ty::Error && lf.ty != Ty::String {
                    Ty::Bool
                } else {
                    self.error(
                        format!(
                            "type mismatch: `{}` requires both sides to be the same comparable type (`Scalar`, `Point`, `Bytes`, or `Bool`), found `{}` and `{}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
        };

        if self.is_poison(lf) || self.is_poison(rf) {
            return Flow::poison();
        }

        if op == BinaryOp::Mul {
            let (scalar_side, point_side) = if lf.ty == Ty::Point {
                (rf, lf)
            } else {
                (lf, rf)
            };
            if point_side.generator.is_some() {
                // DLog carve-out: a public point; warn when the scalar is a secret not drawn from `random(Scalar)`.
                if scalar_side.base == BaseLabel::Secret
                    && !scalar_side.derived_from_random
                    && !self.dlog_warnings_disabled
                {
                    self.warning(
                        "secret used in a DLog carve-out (`scalar * generator`) was not derived from `random(Scalar)` — at most public keys of high-entropy secrets are safe to expose (A-2)",
                        expr.span,
                    );
                }
                return Flow {
                    ty: Ty::Point,
                    base: BaseLabel::Public,
                    affine: BTreeMap::new(),
                    residue_nonce_deps: BTreeSet::new(),
                    hash_blinding: BTreeSet::new(),
                    has_secret_term: false,
                    has_unblinded_secret_hash: false,
                    generator: None,
                    hash_committed_secrets: Vec::new(),
                    derived_from_random: false,
                };
            }
        }

        let base = join_base(lf.base, rf.base);

        let mut affine = BTreeMap::new();
        let mut residue = lf.residue_nonce_deps.clone();
        residue.extend(rf.residue_nonce_deps.iter().copied());

        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                let neg_right = op == BinaryOp::Sub;
                let mut rhs_affine = rf.affine.clone();
                if neg_right {
                    let mut negated = BTreeMap::new();
                    for (id, c) in rf.affine.iter() {
                        match c.checked_neg() {
                            Some(nc) => {
                                negated.insert(*id, nc);
                            }
                            None => {
                                residue.insert(*id);
                            }
                        }
                    }
                    rhs_affine = negated;
                }
                let mut all_keys: BTreeSet<NonceId> = BTreeSet::new();
                all_keys.extend(lf.affine.keys().copied());
                all_keys.extend(rhs_affine.keys().copied());
                for id in all_keys {
                    let l = lf.affine.get(&id).copied().unwrap_or(0);
                    let r = rhs_affine.get(&id).copied().unwrap_or(0);
                    match l.checked_add(r) {
                        Some(sum) if sum != 0 => {
                            affine.insert(id, sum);
                        }
                        _ => {
                            residue.insert(id);
                        }
                    }
                }
            }
            BinaryOp::Mul => {
                // Scalar×Scalar kills affine terms; every operand nonce lands in residue.
                affine = BTreeMap::new();
                residue.extend(lf.affine.keys().copied());
                residue.extend(rf.affine.keys().copied());
                residue.extend(lf.hash_blinding.iter().copied());
                residue.extend(rf.hash_blinding.iter().copied());
            }
            BinaryOp::Eq | BinaryOp::Neq => {
                affine = BTreeMap::new();
                residue.extend(lf.affine.keys().copied());
                residue.extend(rf.affine.keys().copied());
                residue.extend(lf.hash_blinding.iter().copied());
                residue.extend(rf.hash_blinding.iter().copied());
            }
        }

        Flow {
            ty,
            base,
            affine,
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: lf.has_secret_term || rf.has_secret_term,
            has_unblinded_secret_hash: lf.has_unblinded_secret_hash || rf.has_unblinded_secret_hash,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }

    /// Secret binding ids referenced in `expr`, normalising identity aliases and looking through `$fn_N` bindings.
    fn collect_secret_binding_ids(&self, expr: &Expr, role_idx: usize, out: &mut Vec<usize>) {
        let mut seen_expansion = BTreeSet::new();
        self.collect_secret_binding_ids_inner(expr, role_idx, out, &mut seen_expansion);
    }

    fn collect_secret_binding_ids_inner(
        &self,
        expr: &Expr,
        role_idx: usize,
        out: &mut Vec<usize>,
        seen_expansion: &mut BTreeSet<usize>,
    ) {
        match &expr.kind {
            ExprKind::Ident(name) => {
                if let Some(&binding_id) = self.roles[role_idx].scope.get(name) {
                    let root = self.identity_alias_root(binding_id);
                    let has_secret = self.bindings[root]
                        .flow
                        .as_ref()
                        .map(|f| f.has_secret_term)
                        .unwrap_or(false);
                    if has_secret {
                        if self.is_expansion_binding(root) {
                            if seen_expansion.insert(root)
                                && let Some(source) = &self.bindings[root].source
                            {
                                self.collect_secret_binding_ids_inner(
                                    &source.value,
                                    role_idx,
                                    out,
                                    seen_expansion,
                                );
                            }
                            return;
                        }
                        if !out.contains(&root) {
                            out.push(root);
                        }
                    }
                }
            }
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => {}
            ExprKind::Qualified { .. } => {}
            ExprKind::Unary { expr, .. } => {
                self.collect_secret_binding_ids_inner(expr, role_idx, out, seen_expansion);
            }
            ExprKind::Binary {
                op: crate::ast::BinaryOp::Mul,
                left,
                right,
            } => {
                // `x * G` is public, so secrets inside it are not committed by this hash.
                let left_is_gen = self.expr_has_generator_flow(left, role_idx);
                let right_is_gen = self.expr_has_generator_flow(right, role_idx);
                if !left_is_gen && !right_is_gen {
                    self.collect_secret_binding_ids_inner(left, role_idx, out, seen_expansion);
                    self.collect_secret_binding_ids_inner(right, role_idx, out, seen_expansion);
                }
            }
            ExprKind::Binary { left, right, .. } => {
                self.collect_secret_binding_ids_inner(left, role_idx, out, seen_expansion);
                self.collect_secret_binding_ids_inner(right, role_idx, out, seen_expansion);
            }
            ExprKind::Call { args, .. } => {
                for arg in args {
                    self.collect_secret_binding_ids_inner(arg, role_idx, out, seen_expansion);
                }
            }
        }
    }

    /// Follows identity aliases (`let y = x`) and expansion temporaries; derived bindings are their own root.
    fn identity_alias_root(&self, binding_id: usize) -> usize {
        let mut current = binding_id;
        let mut last_non_expansion = None;
        let mut seen = BTreeSet::new();
        while seen.insert(current) {
            let binding = &self.bindings[current];
            if !self.is_expansion_binding(current) {
                last_non_expansion = Some(current);
            }
            if binding.kind != BindingKind::Let {
                break;
            }
            let Some(source) = &binding.source else {
                break;
            };
            let ExprKind::Ident(name) = &source.value.kind else {
                break;
            };
            let Some(&target) = self.roles[binding.role].scope.get(name) else {
                break;
            };
            if target == current {
                break;
            }
            current = target;
        }
        last_non_expansion.unwrap_or(current)
    }

    fn expr_has_generator_flow(&self, expr: &Expr, role_idx: usize) -> bool {
        let ExprKind::Ident(name) = &expr.kind else {
            return false;
        };
        if let Some(&gen_binding) = self.group_generator_by_name.get(name) {
            return self.bindings[gen_binding]
                .flow
                .as_ref()
                .map(|f| f.generator.is_some())
                .unwrap_or(false);
        }
        match self.roles[role_idx].scope.get(name) {
            Some(&binding_id) => self.bindings[binding_id]
                .flow
                .as_ref()
                .map(|f| f.generator.is_some())
                .unwrap_or(false),
            None => false,
        }
    }

    pub(super) fn mark_revealed(&mut self, binding_id: usize) {
        let root = self.identity_alias_root(binding_id);
        self.revealed_secrets.insert(binding_id);
        self.revealed_secrets.insert(root);
    }

    fn flow_call(
        &mut self,
        callee: &ast::Ident,
        args: &[Expr],
        expr: &Expr,
        role_idx: usize,
    ) -> Flow {
        match callee.name.as_str() {
            "inv" => self.flow_inv(args, expr, role_idx),
            "hash" | "hash_scalar" => self.flow_hash(callee, args, expr, role_idx),
            "random" => {
                self.error(
                    "bare `random(...)` is only allowed as the direct RHS of a binding",
                    expr.span,
                );
                Flow::poison()
            }
            other => {
                self.error(
                    format!(
                        "unknown builtin `{other}` (expected `random`, `hash`, `hash_scalar`, or `inv`)"
                    ),
                    callee.span,
                );
                Flow::poison()
            }
        }
    }

    fn flow_inv(&mut self, args: &[Expr], expr: &Expr, role_idx: usize) -> Flow {
        if args.len() != 1 {
            self.error(
                format!("`inv` expects exactly 1 argument, got {}", args.len()),
                expr.span,
            );
            return Flow::poison();
        }
        if self.is_zero_literal_through_expansion(&args[0], role_idx) {
            self.error(
                "inv(0) is not allowed (division by zero in the group)",
                args[0].span,
            );
            return Flow::poison();
        }
        let arg_flow = self.expr_flow(&args[0], role_idx);
        if self.is_poison(&arg_flow) {
            return Flow::poison();
        }
        if arg_flow.ty != Ty::Scalar {
            self.error(
                format!(
                    "`inv` expects a Scalar argument, found `{}`",
                    arg_flow.ty.name()
                ),
                args[0].span,
            );
            return Flow::poison();
        }

        let mut residue = arg_flow.residue_nonce_deps.clone();
        for id in arg_flow.affine.keys() {
            residue.insert(*id);
        }
        residue.extend(arg_flow.hash_blinding.iter().copied());

        Flow {
            ty: Ty::Scalar,
            base: match arg_flow.base {
                BaseLabel::Nonce => BaseLabel::Secret,
                other => other,
            },
            affine: BTreeMap::new(),
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: arg_flow.has_secret_term,
            has_unblinded_secret_hash: arg_flow.has_unblinded_secret_hash,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: arg_flow.derived_from_random,
        }
    }

    fn flow_hash(
        &mut self,
        callee: &ast::Ident,
        args: &[Expr],
        expr: &Expr,
        role_idx: usize,
    ) -> Flow {
        let is_scalar_hash = callee.name == "hash_scalar";
        let ty = if is_scalar_hash {
            Ty::Scalar
        } else {
            Ty::Bytes
        };

        if args.len() < 2 {
            self.error(
                format!(
                    "`{}` expects a tag and at least one payload argument",
                    callee.name
                ),
                expr.span,
            );
            return Flow::poison();
        }

        let tag = match &args[0].kind {
            ExprKind::String(s) => s.clone(),
            _ => {
                self.error(
                    format!("`{}` tag must be a string literal (non-empty)", callee.name),
                    args[0].span,
                );
                return Flow::poison();
            }
        };
        if tag.is_empty() {
            self.error(
                format!("`{}` tag must be non-empty", callee.name),
                args[0].span,
            );
            return Flow::poison();
        }

        let mut arg_flows = Vec::new();
        for arg in &args[1..] {
            let f = self.expr_flow(arg, role_idx);
            if self.is_poison(&f) {
                return Flow::poison();
            }
            if f.ty != Ty::Scalar && f.ty != Ty::Point && f.ty != Ty::Bytes {
                self.error(
                    format!(
                        "`{}` payload arguments must be `Scalar`, `Point`, or `Bytes`, found `{}`",
                        callee.name,
                        f.ty.name()
                    ),
                    arg.span,
                );
                return Flow::poison();
            }
            arg_flows.push(f);
        }

        // A direct nonce arg is an identifier bound by `nonce` whose nonce is Unused.
        let mut blinded_nonces: BTreeSet<NonceId> = BTreeSet::new();
        let mut committed_secrets: Vec<usize> = Vec::new();
        let mut any_direct_nonce_arg = false;

        for (arg, f) in args[1..].iter().zip(arg_flows.iter()) {
            if let ExprKind::Ident(var_name) = &arg.kind
                && let Some(&binding_id) = self.roles[role_idx].scope.get(var_name)
            {
                let direct_id = self.expansion_alias_root(binding_id);
                let binding = &self.bindings[direct_id];
                if binding.kind == BindingKind::Nonce
                    && let Some(nonce_id) = binding
                        .flow
                        .as_ref()
                        .and_then(|fl| fl.affine.keys().next().copied())
                {
                    blinded_nonces.insert(nonce_id);
                    any_direct_nonce_arg = true;
                }
            }
            let _ = f;
        }

        for arg in &args[1..] {
            let mut collected = Vec::new();
            self.collect_secret_binding_ids(arg, role_idx, &mut collected);
            for id in collected {
                if !committed_secrets.contains(&id) {
                    committed_secrets.push(id);
                }
            }
        }

        let has_secret_payload = arg_flows.iter().any(|f| f.has_secret_term);

        let residue: BTreeSet<NonceId> =
            arg_flows.iter().flat_map(|f| f.all_nonce_deps()).collect();

        if any_direct_nonce_arg && has_secret_payload {
            return Flow {
                ty,
                base: BaseLabel::Secret,
                affine: BTreeMap::new(),
                residue_nonce_deps: residue,
                hash_blinding: blinded_nonces,
                has_secret_term: true,
                has_unblinded_secret_hash: false,
                generator: None,
                hash_committed_secrets: committed_secrets,
                derived_from_random: false,
            };
        }

        let any_secret_arg = arg_flows.iter().any(|f| f.has_secret_term);
        let has_non_public = arg_flows.iter().any(|f| {
            f.base != BaseLabel::Public || !f.all_nonce_deps().is_empty() || f.has_secret_term
        });
        Flow {
            ty,
            base: if has_non_public {
                BaseLabel::Secret
            } else {
                BaseLabel::Public
            },
            affine: BTreeMap::new(),
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: any_secret_arg,
            has_unblinded_secret_hash: any_secret_arg,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }
}
