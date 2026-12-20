//! Byte strings in the engine (WS20 part b, `crates/milkybar-core/README.md`,
//! "Byte strings and state"). Until the `bytes/1` theory (M2), a protocol with
//! a width other than 32, a byte literal, `++` or a slice is outside the
//! engine, and every goal is UNKNOWN.

use crate::ast::{
    BinaryOp, BindingStmt, Expr, ExprKind, GoalKind, LocalStmt, Protocol, RoleItem, StepItem,
    bytes_width,
};

/// Why the protocol is outside the engine's byte model, if it is.
pub(super) fn outside(proto: &Protocol) -> Option<&'static str> {
    let bindings = proto
        .roles
        .iter()
        .flat_map(|r| &r.items)
        .filter_map(|i| match i {
            RoleItem::Binding(b) => Some(b),
            RoleItem::Knows(_) => None,
        })
        .chain(
            proto
                .steps
                .iter()
                .flat_map(|s| &s.items)
                .filter_map(|i| match i {
                    StepItem::RoleBlock(rb) => Some(&rb.stmts),
                    StepItem::Send(_) => None,
                })
                .flatten()
                .filter_map(|s| match s {
                    LocalStmt::Binding(b) => Some(b),
                    LocalStmt::Assert(_) => None,
                }),
        );
    let mut exprs: Vec<&Expr> = Vec::new();
    for b in bindings {
        if annotated_width(b) {
            return Some(WHY);
        }
        exprs.push(&b.value);
    }
    let asserts = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .flat_map(|i| match i {
            StepItem::RoleBlock(rb) => rb.stmts.as_slice(),
            StepItem::Send(_) => &[],
        });
    exprs.extend(asserts.filter_map(|s| match s {
        LocalStmt::Assert(a) => Some(&a.expr),
        LocalStmt::Binding(_) => None,
    }));
    exprs.extend(
        proto
            .verifies
            .iter()
            .flat_map(|v| &v.asserts)
            .map(|a| &a.expr),
    );
    exprs.extend(proto.goals.iter().filter_map(|g| match &g.kind {
        GoalKind::Never { expr } => Some(expr),
        _ => None,
    }));
    exprs.into_iter().any(uses).then_some(WHY)
}

const WHY: &str = "the protocol uses a byte string other than a 32-byte `Bytes`, a byte literal, `++` or a slice, which the engine does not model until the `bytes/1` theory (WS20 part b, M2)";

fn annotated_width(b: &BindingStmt) -> bool {
    b.ty.as_ref()
        .and_then(|t| bytes_width(&t.name))
        .is_some_and(|n| n != 32)
}

fn uses(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Bytes(_) | ExprKind::Slice { .. } => true,
        ExprKind::Binary {
            op: BinaryOp::Concat,
            ..
        } => true,
        ExprKind::Ident(t) => bytes_width(t).is_some_and(|n| n != 32),
        ExprKind::Unary { expr, .. } => uses(expr),
        ExprKind::Binary { left, right, .. } => uses(left) || uses(right),
        ExprKind::Call { args, .. } => args.iter().any(uses),
        ExprKind::Qualified { .. } | ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => {
            false
        }
    }
}
