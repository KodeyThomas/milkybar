//! Agreement settled by a hash tag. When the verifier checks a value `t`
//! against `H(L, a..)`, `L` labels only the peer's binding `t = H(L, b..)`, and
//! the attacker can neither change `t` (it is pinned with `knows`) nor compute
//! `H(L, a..)` (an argument is a network-independent key it never derives),
//! then acceptance means `a.. = b..` for some peer run in the random-oracle
//! model. Every agreed variable sitting at the same argument position on both
//! sides, or being `t` itself, then matches the peer's.

use std::collections::BTreeSet;

use super::coverage::hash_call_parts;
use super::goals::Agreement;
use super::syntax::{
    bindings_with_owner, expr_refs, role_binding, same_expr, shadowed_generator_binding,
    verifier_trusts, wire_delivered_to, wire_sent_names,
};
use crate::ast::{BinaryOp, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};

/// Why a tag settles an agreement goal.
pub(super) struct TagBinding {
    /// Candidate keys among the verifier's hash arguments; at least one must
    /// stay underivable in every run. Empty when the tag is pinned with `knows`.
    pub(super) keys: Vec<String>,
    pinned: bool,
    reason: String,
}

impl TagBinding {
    /// Whether the binding still stands: pinned, or with a key never derived.
    pub(super) fn holds(&self) -> bool {
        self.pinned || !self.keys.is_empty()
    }

    pub(super) fn describe(&self) -> String {
        match self.keys.first() {
            Some(k) => format!(
                "{} and the key `{k}`, which no explored run lets the attacker derive",
                self.reason
            ),
            None => format!("{} and the tag pinned with `knows`", self.reason),
        }
    }
}

/// Every hash label in `e`, nested ones included.
fn hash_labels<'e>(e: &'e Expr, out: &mut Vec<&'e str>) {
    if let Some((label, _)) = hash_call_parts(e) {
        out.push(label);
    }
    match &e.kind {
        ExprKind::Unary { expr, .. } => hash_labels(expr, out),
        ExprKind::Binary { left, right, .. } => {
            hash_labels(left, out);
            hash_labels(right, out);
        }
        ExprKind::Call { args, .. } => args.iter().for_each(|a| hash_labels(a, out)),
        _ => {}
    }
}

/// How many times `role` gets a value named `name`: bindings, `knows` and
/// deliveries.
pub(super) fn definitions(proto: &Protocol, role: &str, name: &str) -> usize {
    let role_level = proto
        .roles
        .iter()
        .filter(|r| r.name.name == role)
        .flat_map(|r| &r.items)
        .filter(|it| match it {
            RoleItem::Binding(b) => b.name.name == name,
            RoleItem::Knows(k) => k.var.name == name,
        })
        .count();
    let in_steps: usize = proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .map(|it| match it {
            StepItem::RoleBlock(rb) if rb.role.name == role => rb
                .stmts
                .iter()
                .filter(|s| matches!(s, LocalStmt::Binding(b) if b.name.name == name))
                .count(),
            StepItem::Send(sd) if sd.to.name == role => {
                sd.vars.iter().filter(|v| v.name == name).count()
            }
            _ => 0,
        })
        .sum();
    role_level + in_steps
}

/// Whether `role`'s single value of `name` never depends on a delivered value.
fn network_independent(
    proto: &Protocol,
    role: &str,
    name: &str,
    seen: &mut BTreeSet<String>,
) -> bool {
    if wire_delivered_to(proto, role, name) {
        return false;
    }
    if !seen.insert(name.to_string()) || proto.groups.iter().any(|g| g.generator.name == name) {
        return true;
    }
    match definitions(proto, role, name) {
        // Not a value of the role, such as the type in `random(Scalar)`.
        0 => true,
        1 => role_binding(proto, role, name).is_none_or(|b| {
            let mut refs = BTreeSet::new();
            expr_refs(&b.value, &mut refs);
            refs.iter()
                .all(|r| network_independent(proto, role, r, seen))
        }),
        _ => false,
    }
}

/// The variable an argument injectively encodes: `v`, `v * g` or `g * v` for a
/// generator `g`.
fn encoded_var<'e>(proto: &Protocol, e: &'e Expr) -> Option<&'e str> {
    let ident = |e: &'e Expr| match &e.kind {
        ExprKind::Ident(n) => Some(n.as_str()),
        _ => None,
    };
    let generator = |e: &Expr| matches!(&e.kind, ExprKind::Ident(n) if proto.groups.iter().any(|g| g.generator.name == *n));
    match &e.kind {
        ExprKind::Ident(n) => Some(n),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } if generator(right) => ident(left),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } if generator(left) => ident(right),
        _ => None,
    }
}

/// A hash tag in the verifier's `verify` block that settles the goal, if any.
/// The caller still owes the evidence that `key` is never derived.
pub(super) fn tag_binding(proto: &Protocol, goal: &Agreement<'_>) -> Option<TagBinding> {
    let (verifier, peer) = (goal.verifier, goal.peer);
    if verifier == peer || shadowed_generator_binding(proto).is_some() {
        return None;
    }
    let mut labels = Vec::new();
    for (_, b) in bindings_with_owner(proto) {
        hash_labels(&b.value, &mut labels);
    }
    let once = |n: &str| definitions(proto, peer, n) == 1;
    let checks = proto
        .verifies
        .iter()
        .filter(|v| v.role.as_ref().is_some_and(|r| r.name == verifier))
        .flat_map(|v| &v.asserts)
        .filter_map(|a| match &a.expr.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } => Some([(&**left, &**right), (&**right, &**left)]),
            _ => None,
        })
        .flatten();
    checks.into_iter().find_map(|(side, hash)| {
        let (ExprKind::Ident(tag), ExprKind::Call { callee, .. }) = (&side.kind, &hash.kind) else {
            return None;
        };
        let (label, args) = hash_call_parts(hash)?;
        // `label` hashes nothing but the peer's single binding of `tag`.
        let peer_value = &role_binding(proto, peer, tag)?.value;
        let (peer_label, peer_args) = hash_call_parts(peer_value)?;
        let same_call = matches!(&peer_value.kind, ExprKind::Call { callee: c, .. } if c.name == callee.name)
            && peer_label == label
            && peer_args.len() == args.len()
            && labels.iter().filter(|l| **l == label).count() == 1
            && once(tag)
            && role_binding(proto, verifier, tag).is_none();
        let covered = goal.vars.iter().all(|v| {
            v == tag
                || args.iter().zip(peer_args).any(|(a, b)| {
                    same_expr(a, b) && encoded_var(proto, a) == Some(v.as_str()) && once(v)
                })
        });
        // A `knows` import is pinned only if no wire to the verifier can
        // overwrite it under the same name.
        let pinned = verifier_trusts(proto, verifier, peer, tag) && !wire_delivered_to(proto, verifier, tag);
        let from_peer_only = wire_delivered_to(proto, verifier, tag)
            && proto.steps.iter().flat_map(|st| &st.items).all(|it| match it {
                StepItem::Send(sd) if sd.to.name == verifier => {
                    sd.from.name == peer || sd.vars.iter().all(|v| v.name != *tag)
                }
                _ => true,
            });
        // A key is a value of the verifier's own that never goes on a wire and
        // never depends on one.
        let sent = wire_sent_names(proto);
        let keys: Vec<String> = args
            .iter()
            .filter_map(|a| match &a.kind {
                ExprKind::Ident(k)
                    if !pinned
                        && !sent.contains(k.as_str())
                        && role_binding(proto, verifier, k).is_some()
                        && network_independent(proto, verifier, k, &mut BTreeSet::new()) =>
                {
                    Some(k.clone())
                }
                _ => None,
            })
            .collect();
        let binding = TagBinding {
            keys,
            pinned,
            reason: format!(
                "`{verifier}` checks `{tag}` against a `{label}` hash that only `{peer}` computes, over every agreed value"
            ),
        };
        (same_call && covered && (pinned || from_peer_only) && binding.holds()).then_some(binding)
    })
}
