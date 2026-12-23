//! The operands of `inv` that E10 refuses with L0427, found in the legacy syntax tree without the
//! labels of the unified frontend. Only that frontend has the rule.

use std::collections::HashMap;

use milkybar_core::ast::{
    BinaryOp, BindingKind, BindingStmt, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem,
};
use milkybar_core::span::Span;

#[derive(Clone, Copy)]
struct Label {
    /// `None` for an expression that no rule below covers.
    secret: Option<bool>,
    /// A draw, or the negation, inverse or `let` copy of one.
    uniform: bool,
}

const PUBLIC: Label = Label {
    secret: Some(false),
    uniform: false,
};

struct Labels<'p> {
    protocol: &'p Protocol,
    names: HashMap<(&'p str, &'p str), Label>,
    refused: Vec<Span>,
}

/// The first refused operand of each statement of a protocol without errors, in source order. The
/// frontend reports one leak for each statement.
pub fn refused(protocol: &Protocol) -> Vec<Span> {
    let mut labels = Labels {
        protocol,
        names: HashMap::new(),
        refused: Vec::new(),
    };
    for psk in &protocol.psks {
        for role in &psk.roles {
            let secret = Label {
                secret: Some(true),
                uniform: false,
            };
            (labels.names).insert((role.name.as_str(), psk.name.name.as_str()), secret);
        }
    }
    for role in &protocol.roles {
        for item in &role.items {
            match item {
                RoleItem::Knows(knows) => {
                    (labels.names)
                        .insert((role.name.name.as_str(), knows.var.name.as_str()), PUBLIC);
                }
                RoleItem::Binding(binding) => labels.bind(&role.name.name, binding),
            }
        }
    }
    for item in protocol.steps.iter().flat_map(|step| &step.items) {
        match item {
            StepItem::RoleBlock(block) => {
                for stmt in &block.stmts {
                    labels.statement(&block.role.name, stmt);
                }
            }
            // Without a secrecy error, every value that is sent is public or released.
            StepItem::Send(send) => {
                for var in &send.vars {
                    (labels.names).insert((send.to.name.as_str(), var.name.as_str()), PUBLIC);
                }
            }
        }
    }
    for verify in &protocol.verifies {
        let role = verify.role.as_ref().map_or("", |role| &role.name);
        for assert in &verify.asserts {
            labels.check(role, &assert.expr);
        }
    }
    labels.refused.sort_by_key(|span| (span.start, span.end));
    labels.refused
}

impl<'p> Labels<'p> {
    fn bind(&mut self, role: &'p str, binding: &'p BindingStmt) {
        self.check(role, &binding.value);
        let value = self.label(role, &binding.value);
        let secret = match binding.kind {
            BindingKind::Secret | BindingKind::Nonce => Some(true),
            BindingKind::Public => Some(false),
            BindingKind::Let => value.secret,
        };
        let label = Label {
            secret,
            uniform: value.uniform && !binding.state,
        };
        (self.names).insert((role, binding.name.name.as_str()), label);
    }

    fn statement(&mut self, role: &'p str, stmt: &'p LocalStmt) {
        match stmt {
            LocalStmt::Binding(binding) => self.bind(role, binding),
            LocalStmt::Assert(assert) => self.check(role, &assert.expr),
            LocalStmt::Set(set) => {
                self.check(role, &set.value);
                let stored = self.label(role, &set.value).secret;
                if let Some(field) = self.names.get_mut(&(role, set.name.name.as_str())) {
                    field.secret = either(field.secret, stored);
                }
            }
        }
    }

    fn check(&mut self, role: &str, statement: &Expr) {
        let mut operands = Vec::new();
        inverted(statement, &mut operands);
        let first = (operands.into_iter())
            .filter(|operand| {
                let label = self.label(role, operand);
                let secret = (label.secret)
                    .unwrap_or_else(|| panic!("no rule for the operand of `inv`: {operand:?}"));
                secret && !label.uniform
            })
            .map(|operand| operand.span)
            .min_by_key(|span| (span.start, span.end));
        self.refused.extend(first);
    }

    fn label(&self, role: &str, e: &Expr) -> Label {
        let mixed = |secret| Label {
            secret,
            uniform: false,
        };
        match &e.kind {
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {
                PUBLIC
            }
            ExprKind::Ident(name) if self.is_generator(name) => PUBLIC,
            ExprKind::Ident(name) => {
                (self.names.get(&(role, name.as_str())).copied()).unwrap_or(mixed(None))
            }
            ExprKind::Qualified { .. } => mixed(None),
            ExprKind::Slice { expr, .. } => mixed(self.label(role, expr).secret),
            ExprKind::Unary { expr, .. } => self.label(role, expr),
            ExprKind::Binary {
                op: BinaryOp::Mul,
                left,
                right,
            } if [left, right].iter().any(
                |factor| matches!(&factor.kind, ExprKind::Ident(name) if self.is_generator(name)),
            ) =>
            {
                PUBLIC
            }
            ExprKind::Binary { left, right, .. } => mixed(either(
                self.label(role, left).secret,
                self.label(role, right).secret,
            )),
            ExprKind::Call { callee, args } => match (callee.name.as_str(), &args[..]) {
                ("random", _) => Label {
                    secret: Some(false),
                    uniform: true,
                },
                ("inv", [operand]) => self.label(role, operand),
                ("hash" | "hash_scalar", args) => mixed(
                    (args.iter())
                        .map(|arg| self.label(role, arg).secret)
                        .fold(Some(false), either),
                ),
                _ => mixed(None),
            },
        }
    }

    fn is_generator(&self, name: &str) -> bool {
        (self.protocol.groups.iter()).any(|group| group.generator.name == name)
    }
}

fn either(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    Some(a? | b?)
}

fn inverted<'e>(e: &'e Expr, found: &mut Vec<&'e Expr>) {
    match &e.kind {
        ExprKind::Slice { expr, .. } | ExprKind::Unary { expr, .. } => inverted(expr, found),
        ExprKind::Binary { left, right, .. } => {
            inverted(left, found);
            inverted(right, found);
        }
        ExprKind::Call { callee, args } => {
            if callee.name == "inv" {
                found.extend(args);
            }
            for arg in args {
                inverted(arg, found);
            }
        }
        ExprKind::Ident(_)
        | ExprKind::Qualified { .. }
        | ExprKind::Int(_)
        | ExprKind::String(_)
        | ExprKind::Bytes(_)
        | ExprKind::Bool(_) => {}
    }
}
