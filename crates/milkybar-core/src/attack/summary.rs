//! Entry summaries: the public form of the run seam (WS18 M9b; the symbolic VM's README,
//! sections 4.1 and 4.6).
//!
//! `milkybar-symvm` lifts each entry of a protocol's compiled artifact once and resolves its
//! byte inputs against the manifest: a state field becomes the role's variable, an inbox slot
//! the delivered variable, a draw the binding that draws it. What it hands over is a
//! [`Summary`], and the engine evaluates it with the same `Dual` arithmetic, atoms and
//! interning as the AST engine (`eval.rs`), so the two engines' `RunData` can be compared
//! value for value. `RunData` itself stays private: a public builder would have to expose the
//! evaluator's atoms, markers and rewinding, and a second implementation of them could drift.
//!
//! The statement skeleton (which names a role block binds, in which order, and where it
//! asserts) still comes from the AST, as does everything else the engine reads from the
//! protocol that WS18 M10 has not yet rebased (the tag rule of `bind.rs`, special soundness and
//! the soundness gate read the summary and its [`Message`]s); every value bound and every assertion's outcome come from the summary. Anything the summary cannot answer faithfully is a gap, which ends the run and
//! takes every `HOLDS` from the report ([`super::source::RunSource::gap`]).

use std::collections::{BTreeMap, HashMap};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Dual, Env, Ev, Poly, Sym, poly_mul_bounded};
use super::bytes;
use super::eval::Ctx;
use crate::ast::{BinaryOp, LocalStmt, Protocol, RoleItem, StepItem};
use crate::group::{Field, Fq, GroupId};
use crate::span::Span;
use crate::term::{Value, apply_binary};

/// An index into [`Entry::nodes`].
pub type NodeId = u32;

/// One term of an entry summary, over the entry's inputs.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Node {
    /// The role's variable as the entry received it in its state.
    Field(String),
    /// The value delivered for this variable: one of the entry's inbox slots.
    Inbox(String),
    /// The `random(Scalar)` (or, with `bytes`, `random(Bytes<n>)` of `n` bytes) that the
    /// binding of `var` draws.
    Draw {
        var: String,
        bytes: Option<usize>,
    },
    Generator(String),
    Identity,
    /// A scalar constant, as its canonical residue in little-endian order.
    Const([u8; 32]),
    Add(NodeId, NodeId),
    Sub(NodeId, NodeId),
    Neg(NodeId),
    Mul(NodeId, NodeId),
    Inv(NodeId),
    Pow(NodeId, u32),
    PointAdd(NodeId, NodeId),
    PointDbl(NodeId),
    PointNeg(NodeId),
    /// `Σ kᵢ·Pᵢ` over (scalar, point) pairs.
    Msm(Vec<(NodeId, NodeId)>),
    Eq(NodeId, NodeId),
    Not(NodeId),
    NonZero(NodeId),
    /// `hash` (or `hash_scalar`) of a tag and payload items, each with its item kind (1 a
    /// scalar, 2 a point, 3 bytes).
    Hash {
        scalar: bool,
        tag: String,
        items: Vec<(u8, NodeId)>,
    },
    /// A byte string constant (`b"..."`, or a hex literal).
    Lit(Vec<u8>),
    /// Bytes `i..j` of a byte string (`x[i..j]`).
    Slice(NodeId, usize, usize),
    /// Byte strings concatenated in order (`x ++ y`).
    Cat(Vec<NodeId>),
    /// A check that holds by construction: a scalar read back from the role's state, or the
    /// decoding of a delivered value, which the delivery already decoded.
    True,
}

/// The assertion a constraint implements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Check {
    /// A protocol `assert` (in a role block or a `verify` block) at this span.
    Protocol(Span),
    /// The decoding of a delivered value.
    Decode,
    /// That a hashed or sent point has an encoding.
    Encode,
}

/// Which part of a role an entry runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// Role-level bindings and imports.
    Setup,
    /// Statements of this step.
    Step(String),
    /// The role's `verify` blocks.
    Verify,
}

/// Maximum number of guarded paths (leaves) allowed per entry summary (`milkybar-symvm` README
/// §4.5). Exceeding this cap fails closed (`UNKNOWN`).
pub const MAX_PATHS: usize = 16;

/// One guarded execution path (leaf) of an entry summary.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub nodes: Vec<Node>,
    /// The state variables the path changes, each with its new value.
    pub writes: Vec<(String, NodeId)>,
    /// In execution order: a Bool node, the value it must have, and the assertion it is.
    pub constraints: Vec<(NodeId, bool, Check)>,
    /// Bool nodes and the direction this path holds along.
    pub guards: Vec<(NodeId, bool)>,
}

/// The summary of one entry: its guarded execution paths (leaves).
#[derive(Clone, Debug)]
pub struct Entry {
    pub symbol: String,
    pub role: String,
    pub part: Part,
    pub paths: Vec<Leaf>,
}

impl Entry {
    /// The sole leaf when the entry has exactly one path.
    pub fn single(&self) -> Option<&Leaf> {
        (self.paths.len() == 1).then(|| &self.paths[0])
    }
}

/// A message of the protocol, from the manifest: a send, or a role-level `knows` import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub to: String,
    pub var: String,
    /// A `knows` import rather than a send on the network.
    pub known: bool,
}

/// Where a role's state variable gets its value, from the manifest's labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Secret,
    Nonce,
    Public,
    Let,
    /// Read from a wire message.
    Received,
    /// Imported by a role-level `knows`.
    Knows,
}

/// Every entry of a protocol's artifact, or why the protocol has no faithful summary.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub entries: Vec<Entry>,
    /// Every message of the protocol, in the manifest's order.
    pub messages: Vec<Message>,
    /// `(role, var, origin)` of every role's state variable, from the manifest's labels.
    pub origins: Vec<(String, String, Origin)>,
    /// Set when some entry did not lift whole or failed validation: no run is built.
    pub gap: Option<String>,
}

impl Summary {
    /// Whether any entry has other than a single lifted path.
    pub fn has_branches(&self) -> bool {
        self.entries.iter().any(|e| e.paths.len() != 1)
    }
}

/// The scalar a [`Node::Const`] holds, if it is canonical in `group`.
pub(super) fn const_scalar(group: GroupId, le: &[u8; 32]) -> Option<Fq> {
    let mut b = *le;
    if group == GroupId::Secp256k1 {
        b.reverse();
    }
    Fq::from_canonical(group, &b)
}

/// A binding: its role, its step (`None` at role level) and its variable.
type Binding = (String, Option<String>, String);

/// `(leaf, node)` pairs for a binding across an entry's leaves.
type LeafNodes = Vec<(usize, NodeId)>;
type LeafSlice<'a> = &'a [(usize, NodeId)];

/// An entry binding's location: `(entry, leaves)`.
type Writer = Result<(usize, LeafNodes), String>;

/// The engine's index of a [`Summary`] against the protocol's statements, built once.
pub(super) struct Prepared<'s> {
    pub(super) summary: &'s Summary,
    writes: HashMap<Binding, Writer>,
    /// A protocol assertion's span: its entry and `(leaf, constraint)` per leaf.
    asserts: HashMap<Span, (usize, Vec<(usize, usize)>)>,
    /// Why no run can be built, if no run can.
    pub(super) gap: Option<String>,
}

impl<'s> Prepared<'s> {
    pub(super) fn new(proto: &Protocol, summary: &'s Summary) -> Prepared<'s> {
        let mut p = Prepared {
            summary,
            writes: HashMap::new(),
            asserts: HashMap::new(),
            gap: summary.gap.clone(),
        };
        let mut by_part = BTreeMap::<_, Vec<(usize, usize, NodeId)>>::new();
        for (e, entry) in summary.entries.iter().enumerate() {
            if entry.paths.is_empty() {
                p.gap
                    .get_or_insert(format!("`{}` has no lifted path", entry.symbol));
                continue;
            }
            if entry.paths.len() > MAX_PATHS {
                p.gap.get_or_insert(format!(
                    "`{}` exceeds the {MAX_PATHS}-path summary limit",
                    entry.symbol
                ));
                continue;
            }
            for (l, leaf) in entry.paths.iter().enumerate() {
                for (c, (_, _, check)) in leaf.constraints.iter().enumerate() {
                    if let Check::Protocol(span) = check {
                        let slot = p.asserts.entry(*span).or_insert((e, Vec::new()));
                        if slot.0 != e || slot.1.iter().any(|&(ll, _)| ll == l) {
                            p.gap.get_or_insert(format!(
                                "two constraints for the assert at {span:?}"
                            ));
                        } else {
                            slot.1.push((l, c));
                        }
                    }
                }
                let step = match &entry.part {
                    Part::Setup => None,
                    Part::Step(s) => Some(s.as_str()),
                    Part::Verify => continue,
                };
                for (var, n) in &leaf.writes {
                    // A received value is bound by the delivery, not by a statement.
                    if !matches!(leaf.nodes[*n as usize], Node::Inbox(_)) {
                        let key: (&str, Option<&str>, &str) = (&entry.role, step, var);
                        by_part.entry(key).or_default().push((e, l, *n));
                    }
                }
            }
        }
        // Each statement's entry, and the entries no statement reaches.
        let mut reached = vec![false; summary.entries.len()];
        let mut bind = |role: &str, step: Option<&str>, var: &str, twice: bool| {
            let found = match by_part.get(&(role, step, var)).map(Vec::as_slice) {
                Some(hits) if !hits.is_empty() => {
                    let e = hits[0].0;
                    let same_entry = hits.iter().all(|h| h.0 == e);
                    let mut leaves = Vec::with_capacity(hits.len());
                    let mut dup_leaf = false;
                    for &(_, l, n) in hits {
                        if leaves.iter().any(|&(ll, _)| ll == l) {
                            dup_leaf = true;
                        }
                        leaves.push((l, n));
                    }
                    if twice || dup_leaf {
                        Err(format!("`{role}.{var}` is bound twice in one entry"))
                    } else if !same_entry {
                        Err(format!("`{role}.{var}` is written by several entries"))
                    } else {
                        reached[e] = true;
                        Ok((e, leaves))
                    }
                }
                _ => Err(format!("no entry writes `{role}.{var}`")),
            };
            let key = (role.to_string(), step.map(String::from), var.to_string());
            p.writes.insert(key, found);
        };
        for r in &proto.roles {
            for it in &r.items {
                if let RoleItem::Binding(b) = it {
                    bind(&r.name.name, None, &b.name.name, false);
                }
            }
        }
        for st in &proto.steps {
            let mut seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();
            for it in &st.items {
                let StepItem::RoleBlock(rb) = it else {
                    continue;
                };
                for stmt in &rb.stmts {
                    if let LocalStmt::Binding(b) = stmt {
                        *seen.entry((&rb.role.name, &b.name.name)).or_default() += 1;
                    }
                }
            }
            for ((role, var), n) in seen {
                bind(role, Some(&st.name.name), var, n > 1);
            }
        }
        for &(e, _) in p.asserts.values() {
            reached[e] = true;
        }
        // An entry no statement reaches only receives: its checks must hold by construction.
        for (entry, _) in summary.entries.iter().zip(&reached).filter(|(_, r)| !**r) {
            let all_trivial = entry.paths.iter().all(|leaf| {
                let trivial = |n: NodeId| leaf.nodes[n as usize] == Node::True;
                let checks = leaf.constraints.iter().map(|c| (c.0, c.1));
                checks
                    .chain(leaf.guards.iter().copied())
                    .all(|(n, v)| v && trivial(n))
            });
            if !all_trivial {
                p.gap.get_or_insert(format!(
                    "`{}` checks values no statement of the protocol reads",
                    entry.symbol
                ));
            }
        }
        p
    }
}

/// An entry the run is inside, for one role instance: the role's variables as the entry
/// received them, the selected leaf (once its guards decide), and each node's value so far.
struct Open<F: Field> {
    entry: usize,
    leaf: Option<usize>,
    start: Env<F>,
    memo: HashMap<(usize, NodeId), Dual<F>>,
    draws: HashMap<String, Dual<F>>,
    checked: Vec<bool>,
    aborted: bool,
}

/// One run's evaluation of a [`Prepared`] summary.
pub(super) struct VmRun<'p, F: Field> {
    prepared: &'p Prepared<'p>,
    /// By `(session, role)`; `None` is role level.
    open: BTreeMap<(Option<usize>, String), Open<F>>,
    /// The variable whose binding is being evaluated: only it may draw.
    drawing: Option<String>,
    pub(super) gap: Option<String>,
}

impl<'p, F: Field> VmRun<'p, F> {
    pub(super) fn new(prepared: &'p Prepared<'p>) -> VmRun<'p, F> {
        VmRun {
            prepared,
            open: BTreeMap::new(),
            drawing: None,
            gap: prepared.gap.clone(),
        }
    }

    fn fail(&mut self, why: impl Into<String>) -> Ev {
        let why = why.into();
        let message = format!("the VM run is incomplete: {why}");
        self.gap.get_or_insert(why);
        Ev::fatal(message)
    }

    fn entry(&self, e: usize) -> &'p Entry {
        let summary: &'p Summary = self.prepared.summary;
        &summary.entries[e]
    }

    /// Enters entry `e` for the role instance, first leaving the one it was inside.
    fn enter<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        key: &(Option<usize>, String),
        e: usize,
        env: &Env<F>,
    ) -> Result<(), Ev> {
        if let Some(o) = self.open.get_mut(key).filter(|o| o.entry == e) {
            // A value bound since the entry began (an import, a delivery) is one it reads as
            // received; one it rebinds itself it reads as its own node, never as a field.
            for (k, d) in env {
                o.start.entry(k.clone()).or_insert_with(|| d.clone());
            }
            return Ok(());
        }
        self.leave(ctx, key)?;
        let entry = self.entry(e);
        let max_constraints = entry
            .paths
            .iter()
            .map(|l| l.constraints.len())
            .max()
            .unwrap_or(0);
        let open = Open {
            entry: e,
            leaf: (entry.paths.len() == 1).then_some(0),
            start: env.clone(),
            memo: HashMap::new(),
            draws: HashMap::new(),
            checked: vec![false; max_constraints],
            aborted: false,
        };
        self.open.insert(key.clone(), open);
        Ok(())
    }

    /// Selects the unique leaf whose guards match the run's concrete values.
    fn select_leaf<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        open: &mut Open<F>,
    ) -> Result<usize, Ev> {
        if let Some(l) = open.leaf {
            return Ok(l);
        }
        let entry = self.entry(open.entry);
        let mut matched = Vec::new();
        for (l, leaf) in entry.paths.iter().enumerate() {
            let mut ok = true;
            for &(n, dir) in &leaf.guards {
                if self.truth(ctx, open, l, n)? != Some(dir) {
                    ok = false;
                    break;
                }
            }
            if ok {
                matched.push(l);
            }
        }
        match matched[..] {
            [l] => {
                open.leaf = Some(l);
                Ok(l)
            }
            [] => Err(self.fail(format!("`{}` leaves its lifted paths", entry.symbol))),
            _ => Err(self.fail(format!("`{}` has overlapping guards", entry.symbol))),
        }
    }

    /// Leaves the entry the role instance is inside: the guards it assumed must hold, and so
    /// must every constraint no statement checked, unless the role already stopped.
    fn leave<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        key: &(Option<usize>, String),
    ) -> Result<(), Ev> {
        let Some(mut open) = self.open.remove(key) else {
            return Ok(());
        };
        let entry = self.entry(open.entry);
        if open.aborted {
            return Ok(());
        }
        self.drawing = None;
        let l = self.select_leaf(ctx, &mut open)?;
        let leaf = &entry.paths[l];
        for &(n, dir) in &leaf.guards {
            if self.truth(ctx, &mut open, l, n)? != Some(dir) {
                return Err(self.fail(format!("`{}` leaves its lifted path", entry.symbol)));
            }
        }
        for (c, &(n, want, _)) in leaf.constraints.iter().enumerate() {
            if !open.checked[c] && self.truth(ctx, &mut open, l, n)? != Some(want) {
                return Err(self.fail(format!(
                    "`{}` rejects where the protocol does not",
                    entry.symbol
                )));
            }
        }
        Ok(())
    }

    /// Leaves every entry: the end of the run.
    pub(super) fn finish<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
    ) -> Result<(), Ev> {
        let keys: Vec<_> = self.open.keys().cloned().collect();
        keys.iter().try_for_each(|k| self.leave(ctx, k))
    }

    fn truth<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        open: &mut Open<F>,
        leaf: usize,
        n: NodeId,
    ) -> Result<Option<bool>, Ev> {
        match self.node(ctx, open, leaf, n) {
            Ok(Dual {
                val: Value::Bool(b),
                ..
            }) => Ok(Some(b)),
            Ok(_) => Err(self.fail("a check is not a Bool")),
            Err(Ev::Unbound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The value the summary gives the binding of `var`; `random` says the statement is a
    /// `random(..)` draw, which its node must then be.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn binding<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        session: Option<usize>,
        role: &str,
        step: Option<&str>,
        var: &str,
        env: &Env<F>,
        random: bool,
    ) -> Result<Dual<F>, Ev> {
        let (e, leaves) = self.write(role, step, var, random)?;
        let key = (session, role.to_string());
        self.enter(ctx, &key, e, env)?;
        let mut open = self.open.remove(&key).expect("entered");
        let r = match self.select_leaf(ctx, &mut open) {
            Ok(l) => match leaves.iter().find(|&&(ll, _)| ll == l) {
                Some(&(_, n)) => {
                    self.drawing = Some(var.to_string());
                    let r = self.node(ctx, &mut open, l, n);
                    self.drawing = None;
                    r
                }
                None => Err(self.fail(format!("`{role}.{var}` is absent on path {l}"))),
            },
            Err(err) => Err(err),
        };
        open.aborted |= matches!(r, Err(Ev::Unbound));
        self.open.insert(key, open);
        r
    }

    #[allow(clippy::too_many_arguments)]
    /// A `random(..)` binding the rewinding replays from its first session: its node must be
    /// that draw, which then stands for it in the rest of the entry.
    pub(super) fn replayed_draw<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        session: usize,
        role: &str,
        step: &str,
        var: &str,
        env: &Env<F>,
        value: &Dual<F>,
    ) -> Result<(), Ev> {
        let (e, _) = self.write(role, Some(step), var, true)?;
        let key = (Some(session), role.to_string());
        self.enter(ctx, &key, e, env)?;
        let open = self.open.get_mut(&key).expect("entered");
        open.draws.insert(var.to_string(), value.clone());
        Ok(())
    }

    fn write(
        &mut self,
        role: &str,
        step: Option<&str>,
        var: &str,
        random: bool,
    ) -> Result<(usize, LeafSlice<'p>), Ev> {
        let key = (role.to_string(), step.map(String::from), var.to_string());
        let (e, leaves) = match self.prepared.writes.get(&key) {
            Some(Ok((e, leaves))) => (*e, leaves.as_slice()),
            Some(Err(why)) => return Err(self.fail(why.clone())),
            None => return Err(self.fail(format!("`{role}.{var}` has no summary"))),
        };
        let entry = self.entry(e);
        let draw = leaves.iter().all(|&(l, n)| {
            matches!(&entry.paths[l].nodes[n as usize], Node::Draw { var: v, .. } if v == var)
        });
        if random != draw {
            return Err(self.fail(format!("`{role}.{var}` draws in only one engine")));
        }
        Ok((e, leaves))
    }

    /// The outcome of the protocol assertion at `span`, as a Bool: whether its constraint has
    /// the value the entry needs.
    pub(super) fn assertion<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        session: usize,
        role: &str,
        span: Span,
        env: &Env<F>,
    ) -> Result<Dual<F>, Ev> {
        let Some((e, cs)) = self.prepared.asserts.get(&span) else {
            return Err(self.fail(format!("no constraint for `{role}`'s assert at {span:?}")));
        };
        let (e, cs) = (*e, cs.clone());
        if self.entry(e).role != role {
            return Err(self.fail(format!("the assert at {span:?} is another role's")));
        }
        let key = (Some(session), role.to_string());
        self.enter(ctx, &key, e, env)?;
        let mut open = self.open.remove(&key).expect("entered");
        let r = match self.select_leaf(ctx, &mut open) {
            Ok(l) => match cs.iter().find(|&&(ll, _)| ll == l) {
                Some(&(_, c)) => {
                    open.checked[c] = true;
                    let (n, want, _) = self.entry(e).paths[l].constraints[c];
                    match self.truth(ctx, &mut open, l, n) {
                        Ok(Some(b)) => Ok(Dual {
                            sym: Sym::Bool,
                            val: Value::Bool(b == want),
                        }),
                        Ok(None) => Err(Ev::Unbound),
                        Err(e) => Err(e),
                    }
                }
                None => Err(self.fail(format!(
                    "no constraint for `{role}`'s assert at {span:?} on path {l}"
                ))),
            },
            Err(err) => Err(err),
        };
        open.aborted |= !matches!(
            r,
            Ok(Dual {
                val: Value::Bool(true),
                ..
            })
        );
        self.open.insert(key, open);
        r
    }

    /// The two sides of the `verify` assertion at `span` when it is an equality the entry needs
    /// to hold, for the derivation search's acceptance condition.
    pub(super) fn sides<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        session: usize,
        role: &str,
        span: Span,
    ) -> Option<(Sym<F>, Sym<F>)> {
        let (e, cs) = self.prepared.asserts.get(&span)?;
        let key = (Some(session), role.to_string());
        let mut open = self.open.remove(&key)?;
        let mut sides = None;
        if open.entry == *e
            && let Some(l) = open.leaf
            && let Some(&(_, c)) = cs.iter().find(|&&(ll, _)| ll == l)
        {
            let (n, want, _) = self.entry(*e).paths[l].constraints[c];
            if want && let Node::Eq(a, b) = self.entry(*e).paths[l].nodes[n as usize] {
                let a = self.node(ctx, &mut open, l, a);
                let b = self.node(ctx, &mut open, l, b);
                sides = a.ok().zip(b.ok()).map(|(a, b)| (a.sym, b.sym));
            }
        }
        self.open.insert(key, open);
        sides
    }

    /// The values both sides of the `verify` assertion at `span` already have, when it is an
    /// equality the entry needs to hold: read back after the assertion is checked, so nothing
    /// new is evaluated.
    pub(super) fn side_values(
        &self,
        session: usize,
        role: &str,
        span: Span,
    ) -> Option<(Dual<F>, Dual<F>)> {
        let (e, cs) = self.prepared.asserts.get(&span)?;
        let open = self.open.get(&(Some(session), role.to_string()))?;
        let l = open.leaf?;
        let &(_, c) = cs.iter().find(|&&(ll, _)| ll == l)?;
        let (n, want, _) = self.entry(*e).paths[l].constraints[c];
        let Node::Eq(a, b) = self.entry(*e).paths[l].nodes[n as usize] else {
            return None;
        };
        let side = |m: NodeId| open.memo.get(&(l, m)).cloned();
        (open.entry == *e && want).then(|| side(a).zip(side(b)))?
    }

    fn node<R: RngCore + CryptoRng>(
        &mut self,
        ctx: &mut Ctx<'_, R, F>,
        open: &mut Open<F>,
        leaf: usize,
        n: NodeId,
    ) -> Result<Dual<F>, Ev> {
        if let Some(d) = open.memo.get(&(leaf, n)) {
            return Ok(d.clone());
        }
        let node = &self.entry(open.entry).paths[leaf].nodes[n as usize];
        let d = match node {
            Node::Field(v) | Node::Inbox(v) => open.start.get(v).cloned().ok_or(Ev::Unbound)?,
            Node::Draw { var, bytes } => match open.draws.get(var) {
                Some(d) => d.clone(),
                None if self.drawing.as_ref() == Some(var) => {
                    let label = ctx.label.clone();
                    let d = if let Some(n) = *bytes {
                        let mut b = vec![0u8; n];
                        ctx.rng.fill_bytes(&mut b);
                        ctx.fresh_bytes(label.clone(), false, b)
                    } else {
                        ctx.fresh_scalar(label.clone(), false)
                    };
                    ctx.draws.push((label, d.val.clone()));
                    open.draws.insert(var.clone(), d.clone());
                    d
                }
                None => return Err(self.fail(format!("the draw of `{var}` is read before it"))),
            },
            Node::Generator(g) => match ctx.generator(g) {
                Some(d) => d,
                None => return Err(self.fail(format!("no generator `{g}`"))),
            },
            Node::Identity => Dual {
                sym: Sym::Point(Poly::default()),
                val: Value::Point(F::identity().into()),
            },
            Node::Const(le) => {
                let Some(x) = const_scalar(F::GROUP, le) else {
                    return Err(self.fail("a constant is not a canonical scalar"));
                };
                Dual {
                    sym: Sym::Scalar(Poly::constant(F::from_fq(x))),
                    val: Value::Scalar(x),
                }
            }
            &Node::Add(a, b) | &Node::PointAdd(a, b) => {
                let (a, b) = (
                    self.node(ctx, open, leaf, a)?,
                    self.node(ctx, open, leaf, b)?,
                );
                self.binary(BinaryOp::Add, a, b)?
            }
            &Node::Sub(a, b) => {
                let (a, b) = (
                    self.node(ctx, open, leaf, a)?,
                    self.node(ctx, open, leaf, b)?,
                );
                self.binary(BinaryOp::Sub, a, b)?
            }
            &Node::Mul(a, b) => {
                let (a, b) = (
                    self.node(ctx, open, leaf, a)?,
                    self.node(ctx, open, leaf, b)?,
                );
                self.binary(BinaryOp::Mul, a, b)?
            }
            &Node::PointDbl(a) => {
                let a = self.node(ctx, open, leaf, a)?;
                self.binary(BinaryOp::Add, a.clone(), a)?
            }
            &Node::Neg(a) | &Node::PointNeg(a) => match self.node(ctx, open, leaf, a)? {
                Dual {
                    sym: Sym::Scalar(p),
                    val: Value::Scalar(s),
                } => Dual {
                    sym: Sym::Scalar(p.neg()),
                    val: Value::Scalar(-s),
                },
                Dual {
                    sym: Sym::Point(p),
                    val: Value::Point(q),
                } => Dual {
                    sym: Sym::Point(p.neg()),
                    val: Value::Point(-q),
                },
                _ => return Err(self.fail("a negation of a value that is no scalar or point")),
            },
            &Node::Pow(a, k) => {
                let a = self.node(ctx, open, leaf, a)?;
                let one = Dual {
                    sym: Sym::Scalar(Poly::constant(F::ONE)),
                    val: Value::Scalar(F::ONE.into()),
                };
                let mut acc = one;
                for _ in 0..k {
                    acc = self.binary(BinaryOp::Mul, acc, a.clone())?;
                }
                acc
            }
            &Node::Inv(a) => match self.node(ctx, open, leaf, a)? {
                // The compiled entry traps on `inv(0)`: the participant aborts, as in the AST
                // engine, and the rest of the run goes on without it.
                Dual {
                    val: Value::Scalar(s),
                    ..
                } if s.is_zero() => return Err(Ev::Unbound),
                Dual {
                    sym: Sym::Scalar(p),
                    val: Value::Scalar(s),
                } => {
                    let val = Value::Scalar(s.invert());
                    let id = ctx.intern(true, "\0inv", vec![Sym::Scalar(p)], val.clone());
                    Dual {
                        sym: Sym::Scalar(Poly::atom(id)),
                        val,
                    }
                }
                _ => return Err(self.fail("`inv` of a value that is no scalar")),
            },
            Node::Msm(terms) => {
                let mut acc: Option<Dual<F>> = None;
                for &(k, p) in terms {
                    let (k, p) = (
                        self.node(ctx, open, leaf, k)?,
                        self.node(ctx, open, leaf, p)?,
                    );
                    let term = self.binary(BinaryOp::Mul, k, p)?;
                    acc = Some(match acc {
                        None => term,
                        Some(a) => self.binary(BinaryOp::Add, a, term)?,
                    });
                }
                match acc {
                    Some(d) => d,
                    None => return Err(self.fail("an empty multi-scalar multiplication")),
                }
            }
            &Node::Eq(a, b) => {
                let (a, b) = (
                    self.node(ctx, open, leaf, a)?,
                    self.node(ctx, open, leaf, b)?,
                );
                self.binary(BinaryOp::Eq, a, b)?
            }
            &Node::Not(a) => match self.node(ctx, open, leaf, a)?.val {
                Value::Bool(b) => bool_dual(!b),
                _ => return Err(self.fail("a negation of a value that is no Bool")),
            },
            &Node::NonZero(a) => match self.node(ctx, open, leaf, a)?.val {
                Value::Scalar(s) => bool_dual(!s.is_zero()),
                _ => return Err(self.fail("a zero test of a value that is no scalar")),
            },
            Node::Hash { scalar, tag, items } => {
                let mut payload = Vec::with_capacity(items.len());
                for &(kind, m) in items {
                    let d = self.node(ctx, open, leaf, m)?;
                    let expect = match &d.val {
                        Value::Scalar(_) => 1,
                        Value::Point(_) => 2,
                        Value::Bytes(_) => 3,
                        _ => 0,
                    };
                    if kind != expect {
                        return Err(
                            self.fail(format!("a hash item of kind {kind} is no such value"))
                        );
                    }
                    payload.push(d);
                }
                ctx.hash(*scalar, tag, &payload)?
            }
            Node::True => bool_dual(true),
            // Byte strings exactly as `eval.rs` evaluates literals, slices and `++`.
            Node::Lit(b) => Dual {
                sym: Sym::Cat(vec![bytes::Part::Lit(b.clone())]),
                val: Value::Bytes(b.clone()),
            },
            &Node::Slice(m, i, j) => {
                let d = self.node(ctx, open, leaf, m)?;
                let sliced = match &d.val {
                    Value::Bytes(b) => bytes::parts(&d.sym, b.len())
                        .and_then(|p| bytes::slice(&p, i, j))
                        .zip(b.get(i..j)),
                    _ => None,
                };
                let Some((p, b)) = sliced else {
                    return Err(self.fail("a slice out of its byte string"));
                };
                Dual {
                    val: Value::Bytes(b.to_vec()),
                    sym: bytes::sym(&ctx.atoms, p),
                }
            }
            Node::Cat(xs) => {
                let mut acc: Option<(Vec<bytes::Part>, Vec<u8>)> = None;
                for &m in xs {
                    let d = self.node(ctx, open, leaf, m)?;
                    let Value::Bytes(b) = &d.val else {
                        return Err(self.fail("`++` of a value that is not a byte string"));
                    };
                    let Some(p) = bytes::parts(&d.sym, b.len()) else {
                        return Err(self.fail("`++` of a value that is not a byte string"));
                    };
                    acc = Some(match acc {
                        None => (p, b.clone()),
                        Some((q, a)) => (bytes::concat(q, p), [&a[..], b].concat()),
                    });
                }
                let Some((p, b)) = acc else {
                    return Err(self.fail("an empty concatenation"));
                };
                Dual {
                    val: Value::Bytes(b),
                    sym: bytes::sym(&ctx.atoms, p),
                }
            }
        };
        open.memo.insert((leaf, n), d.clone());
        Ok(d)
    }

    /// `a op b` exactly as `eval.rs` evaluates it.
    fn binary(&mut self, op: BinaryOp, a: Dual<F>, b: Dual<F>) -> Result<Dual<F>, Ev> {
        let sym = match (op, &a.sym, &b.sym) {
            (BinaryOp::Add, Sym::Scalar(x), Sym::Scalar(y)) => Sym::Scalar(x.add(y)),
            (BinaryOp::Add, Sym::Point(x), Sym::Point(y)) => Sym::Point(x.add(y)),
            (BinaryOp::Sub, Sym::Scalar(x), Sym::Scalar(y)) => Sym::Scalar(x.sub(y)),
            (BinaryOp::Sub, Sym::Point(x), Sym::Point(y)) => Sym::Point(x.sub(y)),
            (BinaryOp::Mul, Sym::Scalar(x), Sym::Scalar(y)) => match poly_mul_bounded(x, y) {
                Some(p) => Sym::Scalar(p),
                None => return Err(self.fail("the product budget")),
            },
            (BinaryOp::Mul, Sym::Scalar(x), Sym::Point(y)) => match poly_mul_bounded(x, y) {
                Some(p) => Sym::Point(p),
                None => return Err(self.fail("the product budget")),
            },
            (BinaryOp::Eq, _, _) => Sym::Bool,
            _ => return Err(self.fail(format!("an ill-typed {op:?}"))),
        };
        match apply_binary(op, a.val, b.val, Span::new(0, 0)) {
            Ok(val) => Ok(Dual { sym, val }),
            Err(d) => Err(self.fail(d.message)),
        }
    }
}

fn bool_dual<F: Field>(b: bool) -> Dual<F> {
    Dual {
        sym: Sym::Bool,
        val: Value::Bool(b),
    }
}
