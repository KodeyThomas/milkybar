//! Agreement settled by a hash tag. When the verifier checks a value `t`
//! against `H(L, a..)`, `L` labels only the peer's binding `t = H(L, b..)`, and
//! the attacker can neither change `t` (it is pinned with `knows`) nor compute
//! `H(L, a..)` (an argument is a network-independent key it never derives),
//! then acceptance means `a.. = b..` for some peer run in the random-oracle
//! model. Every agreed variable sitting at the same argument position on both
//! sides, or being `t` itself, then matches the peer's.
//!
//! [`tag_binding`] reads these premises from the protocol's syntax (the AST engine);
//! [`summary_tag_binding`] reads the same premises from the entry summaries' dataflow and
//! the manifest's messages (the symbolic VM, WS18 M10; its README, sections 2 and 6.10).

use std::collections::BTreeSet;

use super::coverage::hash_call_parts;
use super::goals::Agreement;
use super::summary::{Entry, Node, NodeId, Part, Summary};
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

/// The tag rule's facts about a protocol, from its entry summaries and messages.
struct Facts<'s>(&'s Summary);

impl<'s> Facts<'s> {
    /// The setup and step entries of `role` that write `var` other than by receiving it,
    /// with the node they write.
    fn writers(&self, role: &str, var: &str) -> Vec<(&'s Entry, NodeId)> {
        let summary: &'s Summary = self.0;
        (summary.entries.iter())
            .filter(|e| e.role == role && e.part != Part::Verify)
            .flat_map(|e| e.writes.iter().map(move |(v, n)| (e, v, *n)))
            .filter(|(e, v, n)| {
                *v == var && !matches!(&e.nodes[*n as usize], Node::Inbox(w) if w == var)
            })
            .map(|(e, _, n)| (e, n))
            .collect()
    }

    /// Whether another role sends `var` to `role` on the network.
    fn delivered(&self, role: &str, var: &str) -> bool {
        (self.0.messages.iter()).any(|m| !m.known && m.to == role && m.from != role && m.var == var)
    }

    /// How many times `role` gets a value named `var`: writes, imports and deliveries.
    fn definitions(&self, role: &str, var: &str) -> usize {
        let received = (self.0.messages.iter()).filter(|m| m.to == role && m.var == var);
        self.writers(role, var).len() + received.count()
    }

    /// Whether `role`'s single value of `var` never depends on a delivered value.
    fn network_independent(&self, role: &str, var: &str, seen: &mut BTreeSet<String>) -> bool {
        if self.delivered(role, var) {
            return false;
        }
        if !seen.insert(var.to_string()) {
            return true;
        }
        match (self.definitions(role, var), &self.writers(role, var)[..]) {
            // Not a value of the role, or a `knows` import.
            (0, _) | (1, []) => true,
            (1, [(e, n)]) => {
                (node_refs(e, *n).iter()).all(|r| self.network_independent(role, r, seen))
            }
            _ => false,
        }
    }
}

/// The nodes of `e` that node `n` is built from, `n` included.
fn reachable(e: &Entry, n: NodeId, out: &mut BTreeSet<NodeId>) {
    if !out.insert(n) {
        return;
    }
    let mut go = |m: &NodeId| reachable(e, *m, out);
    match &e.nodes[n as usize] {
        Node::Field(_)
        | Node::Inbox(_)
        | Node::Draw { .. }
        | Node::Generator(_)
        | Node::Identity
        | Node::Const(_)
        | Node::True => {}
        Node::Add(a, b)
        | Node::Sub(a, b)
        | Node::Mul(a, b)
        | Node::PointAdd(a, b)
        | Node::Eq(a, b) => {
            go(a);
            go(b);
        }
        Node::Neg(a)
        | Node::Inv(a)
        | Node::Pow(a, _)
        | Node::PointDbl(a)
        | Node::PointNeg(a)
        | Node::Not(a)
        | Node::NonZero(a) => go(a),
        Node::Msm(terms) => terms.iter().for_each(|(k, p)| {
            go(k);
            go(p);
        }),
        Node::Hash { items, .. } => items.iter().for_each(|(_, x)| go(x)),
    }
}

/// The variables node `n` of `e` reads: the fields and deliveries it depends on.
fn node_refs(e: &Entry, n: NodeId) -> BTreeSet<&str> {
    let mut nodes = BTreeSet::new();
    reachable(e, n, &mut nodes);
    (nodes.into_iter())
        .filter_map(|m| match &e.nodes[m as usize] {
            Node::Field(v) | Node::Inbox(v) => Some(v.as_str()),
            _ => None,
        })
        .collect()
}

/// The node that holds `var` once `e` has run: its write, else the field it received.
fn value(e: &Entry, var: &str) -> Option<NodeId> {
    let field = || {
        let at = e
            .nodes
            .iter()
            .position(|n| matches!(n, Node::Field(v) if v == var))?;
        Some(at as NodeId)
    };
    (e.writes.iter())
        .find(|(v, _)| v == var)
        .map(|w| w.1)
        .or_else(field)
}

/// How node `n` of `e` injectively encodes `var`: as itself (`None`), or times a generator.
fn encoding<'e>(e: &'e Entry, n: NodeId, var: &str) -> Option<Option<&'e str>> {
    let v = value(e, var)?;
    match &e.nodes[n as usize] {
        _ if n == v => Some(None),
        Node::Msm(terms) => match terms[..] {
            [(k, g)] if k == v => match &e.nodes[g as usize] {
                Node::Generator(g) => Some(Some(g.as_str())),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

/// [`tag_binding`] over the entry summaries: the verifier's `verify` constraint compares the
/// field `tag` with a hash node, the peer's one write of `tag` is a hash node with the same
/// tag and as many items, and every agreed value is an item of both, encoded the same way.
pub(super) fn summary_tag_binding(summary: &Summary, goal: &Agreement<'_>) -> Option<TagBinding> {
    let (verifier, peer) = (goal.verifier, goal.peer);
    if verifier == peer || summary.gap.is_some() {
        return None;
    }
    let facts = Facts(summary);
    // The tag of every hash a binding computes, once per entry and node.
    let mut labels = Vec::new();
    for e in summary.entries.iter().filter(|e| e.part != Part::Verify) {
        let mut nodes = BTreeSet::new();
        e.writes.iter().for_each(|w| reachable(e, w.1, &mut nodes));
        labels.extend(
            nodes
                .into_iter()
                .filter_map(|n| match &e.nodes[n as usize] {
                    Node::Hash { tag, .. } => Some(tag.as_str()),
                    _ => None,
                }),
        );
    }
    let once = |v: &str| facts.definitions(peer, v) == 1;
    let sent: BTreeSet<&str> = (summary.messages.iter())
        .filter(|m| !m.known)
        .map(|m| m.var.as_str())
        .collect();
    let checks = (summary.entries.iter())
        .filter(|e| e.role == verifier && e.part == Part::Verify)
        .flat_map(|e| e.constraints.iter().map(move |c| (e, c)))
        .filter_map(|(e, &(n, want, _))| match e.nodes[n as usize] {
            Node::Eq(a, b) if want => Some([(e, a, b), (e, b, a)]),
            _ => None,
        })
        .flatten();
    checks.into_iter().find_map(|(e, side, hash)| {
        let (Node::Field(tag), Node::Hash { scalar, tag: label, items }) =
            (&e.nodes[side as usize], &e.nodes[hash as usize])
        else {
            return None;
        };
        let [(p, at)] = facts.writers(peer, tag)[..] else {
            return None;
        };
        let Node::Hash {
            scalar: peer_scalar,
            tag: peer_label,
            items: peer_items,
        } = &p.nodes[at as usize]
        else {
            return None;
        };
        let same_call = scalar == peer_scalar
            && label == peer_label
            && items.len() == peer_items.len()
            && labels.iter().filter(|l| **l == label.as_str()).count() == 1
            && once(tag)
            && facts.writers(verifier, tag).is_empty();
        let covered = goal.vars.iter().all(|v| {
            v == tag
                || items.iter().zip(peer_items).any(|(&(ka, a), &(kb, b))| {
                    let enc = encoding(e, a, v);
                    ka == kb && enc.is_some() && enc == encoding(p, b, v) && once(v)
                })
        });
        let imported = (summary.messages.iter())
            .any(|m| m.known && m.from == peer && m.to == verifier && m.var == *tag);
        let pinned = imported && !facts.delivered(verifier, tag);
        let from_peer_only = facts.delivered(verifier, tag)
            && (summary.messages.iter())
                .filter(|m| !m.known && m.to == verifier && m.var == *tag)
                .all(|m| m.from == peer);
        let keys: Vec<String> = items
            .iter()
            .filter_map(|&(_, a)| match &e.nodes[a as usize] {
                Node::Field(k)
                    if !pinned
                        && !sent.contains(k.as_str())
                        && !facts.writers(verifier, k).is_empty()
                        && facts.network_independent(verifier, k, &mut BTreeSet::new()) =>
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
