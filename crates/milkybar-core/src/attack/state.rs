//! Persistent state (WS20 part b, §3): `state` bindings, `set`, `Counter`, the
//! orderings and `be_bytes`. The engine has no theory for them yet (M4), so a
//! protocol that uses any is left UNKNOWN.

use crate::ast::*;

/// Why the protocol is outside the engine's state model, if it is.
pub(super) fn outside(proto: &Protocol) -> Option<&'static str> {
    let bindings = (proto.roles.iter().flat_map(|r| &r.items))
        .filter_map(|i| match i {
            RoleItem::Binding(b) => Some(b),
            RoleItem::Knows(_) => None,
        })
        .chain(
            (proto.steps.iter().flat_map(|s| &s.items))
                .filter_map(|i| match i {
                    StepItem::RoleBlock(rb) => Some(&rb.stmts),
                    StepItem::Send(_) => None,
                })
                .flatten()
                .filter_map(|s| match s {
                    LocalStmt::Binding(b) => Some(b),
                    _ => None,
                }),
        );
    let sets = proto.steps.iter().flat_map(|s| &s.items).any(|i| {
        matches!(i, StepItem::RoleBlock(rb) if rb.stmts.iter().any(|s| matches!(s, LocalStmt::Set(_))))
    });
    let mut counter = |e: &Expr| match &e.kind {
        ExprKind::Binary { op, .. } => op.is_order(),
        ExprKind::Call { callee, .. } => callee.name == "be_bytes",
        _ => false,
    };
    let uses = sets
        || { bindings }.any(|b| b.state || b.ty.as_ref().is_some_and(|t| t.name == "Counter"))
        || (super::bytes::exprs(proto).into_iter())
            .any(|(_, e)| super::bytes::any_node(e, &mut counter));
    uses.then_some(
        "the protocol keeps persistent state (`state`, `set`, `Counter`, an ordering or `be_bytes`), which the engine does not yet analyse (WS20 part b, M4)",
    )
}
