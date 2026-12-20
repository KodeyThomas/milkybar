//! Dataflow facts about a protocol's entry summaries and the manifest's messages, which the
//! syntactic HOLDS rules read once rebased onto summaries (WS18 M10; the symbolic VM's
//! README, section 2).

use std::collections::BTreeSet;

use super::summary::{Entry, Node, NodeId, Part, Summary};

/// What the rebased rules read about a protocol: its entry summaries and messages.
pub(super) struct Facts<'s>(pub(super) &'s Summary);

impl<'s> Facts<'s> {
    /// The setup and step entries of `role` that write `var` other than by receiving it,
    /// with the node they write.
    pub(super) fn writers(&self, role: &str, var: &str) -> Vec<(&'s Entry, NodeId)> {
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
    pub(super) fn delivered(&self, role: &str, var: &str) -> bool {
        (self.0.messages.iter()).any(|m| !m.known && m.to == role && m.from != role && m.var == var)
    }

    /// How many times `role` gets a value named `var`: writes, imports and deliveries.
    pub(super) fn definitions(&self, role: &str, var: &str) -> usize {
        let received = (self.0.messages.iter()).filter(|m| m.to == role && m.var == var);
        self.writers(role, var).len() + received.count()
    }

    /// Whether `role`'s single value of `var` never depends on a delivered value.
    pub(super) fn network_independent(
        &self,
        role: &str,
        var: &str,
        seen: &mut BTreeSet<String>,
    ) -> bool {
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
pub(super) fn reachable(e: &Entry, n: NodeId, out: &mut BTreeSet<NodeId>) {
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
pub(super) fn node_refs(e: &Entry, n: NodeId) -> BTreeSet<&str> {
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
pub(super) fn value(e: &Entry, var: &str) -> Option<NodeId> {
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

/// The variable node `n` of `e` stands for: a field the entry does not rebind, a delivery,
/// a draw, or a value the entry writes.
pub(super) fn var_name(e: &Entry, n: NodeId) -> Option<&str> {
    let written = |v: &str| e.writes.iter().any(|w| w.0 == v);
    match &e.nodes[n as usize] {
        Node::Field(v) if !written(v) => Some(v),
        Node::Inbox(v) | Node::Draw { var: v, .. } => Some(v),
        _ => (e.writes.iter()).find(|w| w.1 == n).map(|w| w.0.as_str()),
    }
}

impl<'s> Facts<'s> {
    /// The position of `e` among the summary's entries.
    pub(super) fn index(&self, e: &Entry) -> usize {
        (self.0.entries.iter())
            .position(|x| std::ptr::eq(x, e))
            .expect("an entry of this summary")
    }
}
