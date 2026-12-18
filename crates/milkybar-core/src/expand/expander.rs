use std::collections::HashMap;

use super::{MAX_EXPAND_DEPTH, MAX_EXPAND_NODES};
use crate::ast::*;
use crate::span::{Diagnostic, Span};

pub(super) struct Expander {
    pub(super) fns: Vec<FnDecl>,
    pub(super) fn_map: HashMap<String, usize>,
    pub(super) next_id: usize,
    pub(super) nodes_emitted: usize,
    pub(super) diags: Vec<Diagnostic>,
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
            self.diags.push(Diagnostic::error(
                format!(
                    "macro expansion exceeded limit of {MAX_EXPAND_NODES} AST nodes; factor or simplify `fn` calls"
                ),
                span,
            ));
            return Err(());
        }
        Ok(())
    }

    pub(super) fn expand_protocol(&mut self, proto: &mut Protocol) {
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
                        }
                    }
                    rb.stmts = new_stmts;
                }
            }
        }

        for v in &proto.verifies {
            for a in &v.asserts {
                self.reject_fn_calls_in(&a.expr, "verify");
            }
        }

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
            ExprKind::Unary { expr, .. } => self.reject_fn_calls_in(expr, site),
            ExprKind::Binary { left, right, .. } => {
                self.reject_fn_calls_in(left, site);
                self.reject_fn_calls_in(right, site);
            }
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bool(_) => {}
        }
    }

    fn check_forbidden_in_fn_arg(&mut self, expr: &Expr, in_assert: bool) -> bool {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                let mut bad = false;
                if callee.name == "random" {
                    self.diags.push(Diagnostic::error(
                        "bare `random(...)` is only allowed as the direct RHS of a binding, not as an argument to `fn`",
                        expr.span,
                    ));
                    bad = true;
                } else if in_assert && callee.name == "hash_scalar" {
                    self.diags.push(Diagnostic::error(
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
            ExprKind::Unary { expr, .. } => self.check_forbidden_in_fn_arg(expr, in_assert),
            ExprKind::Binary { left, right, .. } => {
                let l = self.check_forbidden_in_fn_arg(left, in_assert);
                let r = self.check_forbidden_in_fn_arg(right, in_assert);
                l || r
            }
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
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
                        format!("`fn` call nesting depth exceeded {MAX_EXPAND_DEPTH}"),
                        call_span,
                    ));
                    return Err(());
                }

                let expected_arity = self.fns[fn_idx].params.len();
                if args.len() != expected_arity {
                    self.diags.push(Diagnostic::error(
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

                let mut exp_args = Vec::with_capacity(args.len());
                for a in args {
                    exp_args.push(self.expand_expr(a, env, hoisted, depth + 1, in_assert)?);
                }

                let decl = self.fns[fn_idx].clone();

                // Each argument is bound once to a fresh hygienic `let` typed by its parameter.
                let mut body_env: HashMap<String, String> = HashMap::new();
                for (param, arg_expr) in decl.params.iter().zip(exp_args) {
                    self.bump_nodes(1, call_span)?;
                    let fresh = self.fresh_name();
                    let arg_span = arg_expr.span;
                    hoisted.push(BindingStmt {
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

                let res_exp =
                    self.expand_expr(&decl.body, Some(&body_env), hoisted, depth + 1, in_assert)?;
                self.bump_nodes(1, call_span)?;
                let ret_fresh = self.fresh_name();
                hoisted.push(BindingStmt {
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
