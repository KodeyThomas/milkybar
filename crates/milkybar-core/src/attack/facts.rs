//! Dataflow facts about a protocol's entry summaries and the manifest's messages, which the
//! syntactic HOLDS rules read once rebased onto summaries (WS18 M10; the symbolic VM's
//! README, section 2).

use std::collections::BTreeSet;

use super::summary::{Entry, Leaf, Node, NodeId, Origin, Part, Summary};

/// The sole leaf of `e`, when `e` has exactly one path.
pub(super) fn leaf(e: &Entry) -> Option<&Leaf> {
    e.single()
}

/// What the rebased rules read about a protocol: its entry summaries and messages.
pub(super) struct Facts<'s>(pub(super) &'s Summary);

impl<'s> Facts<'s> {
    /// The setup and step entries of `role` that write `var` other than by receiving it,
    /// with the node they write.
    pub(super) fn writers(&self, role: &str, var: &str) -> Vec<(&'s Entry, NodeId)> {
        let summary: &'s Summary = self.0;
        (summary.entries.iter())
            .filter(|e| e.role == role && e.part != Part::Verify)
            .filter_map(|e| e.single().map(|l| (e, l)))
            .flat_map(|(e, l)| l.writes.iter().map(move |(v, n)| (e, l, v, *n)))
            .filter(|(_, l, v, n)| {
                *v == var && !matches!(&l.nodes[*n as usize], Node::Inbox(w) if w == var)
            })
            .map(|(e, _, _, n)| (e, n))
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
    let Some(l) = leaf(e) else {
        return;
    };
    if !out.insert(n) {
        return;
    }
    let mut go = |m: &NodeId| reachable(e, *m, out);
    match &l.nodes[n as usize] {
        Node::Field(_)
        | Node::Inbox(_)
        | Node::Draw { .. }
        | Node::Generator(_)
        | Node::Identity
        | Node::Const(_)
        | Node::Bytes(_)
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
        | Node::NonZero(a)
        | Node::Slice { base: a, .. } => go(a),
        Node::Concat(parts) => parts.iter().for_each(go),
        Node::Msm(terms) => terms.iter().for_each(|(k, p)| {
            go(k);
            go(p);
        }),
        Node::Hash { items, .. } => items.iter().for_each(|(_, x)| go(x)),
    }
}

/// The variables node `n` of `e` reads: the fields and deliveries it depends on.
pub(super) fn node_refs(e: &Entry, n: NodeId) -> BTreeSet<&str> {
    let Some(l) = leaf(e) else {
        return BTreeSet::new();
    };
    let mut nodes = BTreeSet::new();
    reachable(e, n, &mut nodes);
    (nodes.into_iter())
        .filter_map(|m| match &l.nodes[m as usize] {
            Node::Field(v) | Node::Inbox(v) => Some(v.as_str()),
            _ => None,
        })
        .collect()
}

/// The node that holds `var` once `e` has run: its write, else the field it received.
pub(super) fn value(e: &Entry, var: &str) -> Option<NodeId> {
    let l = leaf(e)?;
    let field = || {
        let at = l
            .nodes
            .iter()
            .position(|n| matches!(n, Node::Field(v) if v == var))?;
        Some(at as NodeId)
    };
    (l.writes.iter())
        .find(|(v, _)| v == var)
        .map(|w| w.1)
        .or_else(field)
}

/// The variable node `n` of `e` stands for: a field the entry does not rebind, a delivery,
/// a draw, or a value the entry writes.
pub(super) fn var_name(e: &Entry, n: NodeId) -> Option<&str> {
    let l = leaf(e)?;
    let written = |v: &str| l.writes.iter().any(|w| w.0 == v);
    match &l.nodes[n as usize] {
        Node::Field(v) if !written(v) => Some(v),
        Node::Inbox(v) | Node::Draw { var: v, .. } => Some(v),
        _ => (l.writes.iter()).find(|w| w.1 == n).map(|w| w.0.as_str()),
    }
}

impl<'s> Facts<'s> {
    /// The label of `role`'s state variable `var`, if the manifest names it.
    pub(super) fn origin(&self, role: &str, var: &str) -> Option<Origin> {
        let origins = &self.0.origins;
        (origins.iter())
            .find(|(r, v, _)| r == role && v == var)
            .map(|o| o.2)
    }

    /// Whether another role sends `var` on the network.
    pub(super) fn wire_sent(&self, var: &str) -> bool {
        (self.0.messages.iter()).any(|m| !m.known && m.var == var)
    }

    /// The position of `e` among the summary's entries.
    pub(super) fn index(&self, e: &Entry) -> usize {
        (self.0.entries.iter())
            .position(|x| std::ptr::eq(x, e))
            .expect("an entry of this summary")
    }
}

/// The node a role binds `var` to first: its first step write, else its setup write.
pub(super) fn first_writer<'s>(
    facts: &Facts<'s>,
    role: &str,
    var: &str,
) -> Option<(&'s Entry, NodeId)> {
    let writers = facts.writers(role, var);
    let step = writers
        .iter()
        .find(|(e, _)| matches!(e.part, Part::Step(_)));
    step.or(writers.first()).copied()
}
