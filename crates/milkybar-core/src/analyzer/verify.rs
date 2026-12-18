use std::collections::{BTreeMap, BTreeSet};

use super::{BaseLabel, Ctx, Flow, NonceId, Ty, negate_affine};
use crate::ast::{self, Expr, ExprKind, UnaryOp};

impl Ctx<'_> {
    fn check_global_assert(&mut self, assert_stmt: &ast::AssertStmt) {
        if self.contains_random(&assert_stmt.expr) {
            self.error(
                "`random(...)` is not allowed inside assertions",
                assert_stmt.expr.span,
            );
            return;
        }
        let mut flow = self.expr_flow_global(&assert_stmt.expr);
        if self.is_poison(&flow) {
            return;
        }
        if flow.ty != Ty::Bool {
            self.error(
                format!(
                    "`assert` requires a Bool expression, found `{}`",
                    flow.ty.name()
                ),
                assert_stmt.expr.span,
            );
        }
        flow.ty = Ty::Bool;
    }

    fn expr_flow_global(&mut self, expr: &Expr) -> Flow {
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
                self.error(
                    format!("unknown identifier `{name}` in global verify"),
                    expr.span,
                );
                Flow::poison()
            }
            ExprKind::Qualified { role, var } => {
                let role_idx = match self.roles_by_name.get(role.name.as_str()) {
                    Some(&id) => id,
                    None => {
                        self.error(
                            format!("unknown role `{}` in qualified reference", role.name),
                            role.span,
                        );
                        return Flow::poison();
                    }
                };
                if let Some(&binding_id) = self.roles[role_idx].scope.get(&var.name) {
                    self.ensure_flow(binding_id)
                } else {
                    self.error(
                        format!(
                            "unknown identifier `{var_name}` in role `{role_name}`",
                            var_name = var.name,
                            role_name = role.name
                        ),
                        var.span,
                    );
                    Flow::poison()
                }
            }
            ExprKind::Unary { op, expr } => {
                let inner = self.expr_flow_global(expr);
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
                let lf = self.expr_flow_global(left);
                let rf = self.expr_flow_global(right);
                self.flow_binary(*op, &lf, &rf, expr)
            }
            ExprKind::Call { callee, args } => self.flow_call_global(callee, args, expr),
        }
    }

    fn flow_call_global(&mut self, callee: &ast::Ident, args: &[Expr], expr: &Expr) -> Flow {
        match callee.name.as_str() {
            "inv" => self.flow_inv_global(args, expr),
            "hash" | "hash_scalar" => self.flow_hash_global(callee, args, expr),
            "random" => {
                self.error(
                    "bare `random(...)` is not allowed in a verify block",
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

    fn flow_inv_global(&mut self, args: &[Expr], expr: &Expr) -> Flow {
        if args.len() != 1 {
            self.error(
                format!("`inv` expects exactly 1 argument, got {}", args.len()),
                expr.span,
            );
            return Flow::poison();
        }
        let mut rest = &args[0].kind;
        loop {
            match rest {
                ExprKind::Int(0) => break,
                ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr: e,
                } => rest = &e.kind,
                _ => break,
            }
        }
        let is_zero_literal = matches!(rest, ExprKind::Int(0));
        if is_zero_literal {
            self.error(
                "inv(0) is not allowed (division by zero in the group)",
                args[0].span,
            );
            return Flow::poison();
        }
        let arg_flow = self.expr_flow_global(&args[0]);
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

    fn flow_hash_global(&mut self, callee: &ast::Ident, args: &[Expr], expr: &Expr) -> Flow {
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
            let f = self.expr_flow_global(arg);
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

        let residue: BTreeSet<NonceId> =
            arg_flows.iter().flat_map(|f| f.all_nonce_deps()).collect();

        let any_secret_arg = arg_flows.iter().any(|f| f.has_secret_term);
        let has_non_public = arg_flows.iter().any(|f| {
            f.base != BaseLabel::Public || !f.all_nonce_deps().is_empty() || f.has_secret_term
        });

        if has_non_public {
            Flow {
                ty,
                base: BaseLabel::Secret,
                affine: BTreeMap::new(),
                residue_nonce_deps: residue,
                hash_blinding: BTreeSet::new(),
                has_secret_term: any_secret_arg,
                has_unblinded_secret_hash: any_secret_arg,
                generator: None,
                hash_committed_secrets: Vec::new(),
                derived_from_random: false,
            }
        } else {
            Flow::public(ty)
        }
    }

    pub(super) fn process_verifies(&mut self) {
        let prev_dlog_warnings_disabled = self.dlog_warnings_disabled;
        self.dlog_warnings_disabled = true;
        let verifies = self.proto.verifies.clone();
        for verify in &verifies {
            let role_idx: Option<usize> = match &verify.role {
                Some(r) => match self.roles_by_name.get(r.name.as_str()) {
                    Some(&id) => Some(id),
                    None => {
                        self.error(format!("unknown role `{}` in verify", r.name), r.span);
                        None
                    }
                },
                None => None,
            };

            match (verify.role.as_ref(), role_idx) {
                (Some(_), Some(role_idx)) => {
                    for a in &verify.asserts {
                        self.check_local_assert(role_idx, a);
                    }
                }
                (None, _) => {
                    for a in &verify.asserts {
                        self.check_global_assert(a);
                    }
                }
                _ => {}
            }
        }
        self.dlog_warnings_disabled = prev_dlog_warnings_disabled;
    }
}
