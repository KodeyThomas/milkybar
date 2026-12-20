//! The concurrency guard. Sessions run one after another, so ROS-style attacks
//! that open several signing sessions at once and answer them together (Wagner's
//! attack on MuSig, FROST and blind Schnorr) are out of reach. An agreement or
//! soundness HOLDS on a protocol shaped like a multi-signature or a blind
//! signature is therefore no evidence, and becomes UNKNOWN.
//!
//! The shapes are found syntactically, over the values a role computes:
//!
//! - an aggregate: a sum with one term from each of two signers' nonces
//!   (`R = R1 + R2`), not counting hash inputs;
//! - a sum of one signer's responses to different nonces under the same
//!   secrets (`s1 + s2`), as two of its signing sessions would give;
//! - an unblinding: a role offsets or scales a signer's response by a fresh
//!   draw of its own that already went into what it sent that signer
//!   (`s' = s + alpha`).
//!
//! A signer is a role that sends a value depending, other than through a hash,
//! on both a secret and a fresh draw of its own; its response is such a value.
//! Two signers that each sign separately match none of these.
//!
//! The guard lifts per shape (README §4.7). So far only the aggregate does,
//! when the driver's interleaved menu was exhaustive and `ros_risk` finds no
//! signer whose challenge the attacker can steer after seeing its nonce.

use std::collections::BTreeSet;

use super::syntax::{bindings_with_owner, role_binding};
use crate::ast::{
    BinaryOp, BindingKind, BindingStmt, Expr, ExprKind, LocalStmt, Protocol, RoleItem, SendStmt,
    StepItem, UnaryOp,
};

pub(super) const REASON: &str = "sessions run sequentially; concurrent (ROS-style) attacks on multi-signature and blind-signature protocols are not modelled";

pub(super) const LIFTED: &str = "the concurrency guard lifts for this shape: the interleaved search was exhaustive and every signer's challenge is fixed, or bound by a commitment, before it reveals its nonce (attack README §4.7)";

/// The `RosLinear` note for `goal`, left UNKNOWN on the concurrency-sensitive
/// `shape` under `rom programmable` (README §4.5–4.6). It names the risk and
/// decides nothing: no relation is solved and no forgery is built.
pub(super) fn ros_note(goal: &str, shape: &str) -> String {
    format!(
        "RosLinear: `{goal}` stays UNKNOWN on a concurrency-sensitive shape ({shape}); concurrent signing sessions risk a ROS-style forgery, which needs a hash relation (Wagner-style search) outside the symbolic model, so it is neither confirmed nor ruled out; see crates/milkybar-core/src/attack/README.md §4.5"
    )
}

/// A value a role draws: its owner, its name, and whether it is a secret
/// rather than a fresh draw (`nonce`, or `random(..)` in any other binding).
type Origin = (String, String, bool);

const ASSERT: &str = "an assert";

/// Which concurrency-sensitive shape a protocol has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// Two signers' nonces summed (`R1 + R2`).
    Aggregate,
    /// One signer's responses to different nonces summed.
    Responses,
    /// A signer's response offset or scaled by the receiver's own draw.
    Unblinding,
}

/// The first concurrency-sensitive shape in `proto`, described.
#[cfg(test)]
pub(super) fn shape(proto: &Protocol) -> Option<String> {
    shapes(proto).into_iter().next().map(|(_, s)| s)
}

/// Every concurrency-sensitive shape in `proto`, described, in the order
/// `shape` would find them.
pub(super) fn shapes(proto: &Protocol) -> Vec<(Kind, String)> {
    let mut out = Vec::new();
    let sends: Vec<&SendStmt> = proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .filter_map(|it| match it {
            StepItem::Send(s) => Some(s),
            _ => None,
        })
        .collect();
    let signers: BTreeSet<&str> = sends
        .iter()
        .filter(|s| {
            let from = s.from.name.as_str();
            s.vars
                .iter()
                .any(|v| responds(&name_origins(proto, from, &v.name, false), from))
        })
        .map(|s| s.from.name.as_str())
        .collect();
    let response = |o: &BTreeSet<Origin>| signers.iter().copied().find(|s| responds(o, s));
    // Whether `role` sent `to` a value depending on its draw `d`.
    let sent = |role: &str, to: &str, d: &str| {
        sends.iter().any(|s| {
            s.from.name == role
                && s.to.name == to
                && s.vars
                    .iter()
                    .any(|v| draws(&name_origins(proto, role, &v.name, true), role).contains(d))
        })
    };
    // The one signer with nonces in `o`, if exactly one has.
    let only = |o: &BTreeSet<Origin>| {
        let mut it = signers.iter().filter(|s| !draws(o, s).is_empty());
        it.next().filter(|_| it.next().is_none())
    };
    for (role, what, e) in computations(proto) {
        let sums = sum_terms(proto, role, e);
        for (i, a) in sums.iter().enumerate() {
            for b in &sums[i + 1..] {
                // Two signers' nonces summed (`R1 + R2`), hash inputs aside.
                if let (Some(x), Some(y)) = (only(a), only(b))
                    && x != y
                {
                    out.push((
                        Kind::Aggregate,
                        format!("{what} in {role} sums nonces of {x} and {y}"),
                    ));
                }
                // One signer's responses to different nonces under the same
                // secrets summed, as two signing sessions would give. Responses
                // for different secrets (Okamoto's `s1*G + s2*H`) are one proof.
                if let Some(s) = response(a)
                    && response(b) == Some(s)
                    && draws(a, s) != draws(b, s)
                    && secrets(a, s) == secrets(b, s)
                {
                    out.push((
                        Kind::Responses,
                        format!("{what} in {role} sums responses of {s} to different nonces"),
                    ));
                }
            }
        }
        // An unblinding: another role's response offset or scaled by a draw of
        // this role's own that already went into what it sent the signer.
        if what == ASSERT {
            continue;
        }
        let factors = factors(e);
        for a in &factors {
            let Some(s) = response(&origins(proto, role, a, false)).filter(|s| *s != role) else {
                continue;
            };
            let unblinds = factors.iter().any(|b| {
                let o = origins(proto, role, b, true);
                !has(&o, s, true) && draws(&o, role).iter().any(|d| sent(role, s, d))
            });
            if unblinds {
                out.push((
                    Kind::Unblinding,
                    format!("{what} in {role} unblinds the response of {s}"),
                ));
            }
        }
    }
    out
}

/// A step item's place in a session: step index, then item index.
type Pos = (usize, usize);

/// Why a ROS-style forgery stays in reach (README §4.5), or `None` when no
/// signer's challenge can be steered after it reveals its nonce.
///
/// ROS needs the attacker to choose, after seeing a session's nonce, an input
/// that reaches the coefficient of the signer's secret. So for every response
/// a role sends, each term carrying its secret or a draw may depend (through
/// hashes and its own bindings) only on values it received before it first
/// sent a value carrying one of the response's draws, or on a later value
/// bound by an earlier step assert `hash(.., v, ..) == t`, with `t` received
/// before that reveal: a commitment, as in three-round MuSig. Terms with
/// neither are attacker-known offsets that teach it nothing. A name this
/// cannot place counts as a risk.
pub(super) fn ros_risk(proto: &Protocol) -> Option<String> {
    let items: Vec<(Pos, &StepItem)> = proto
        .steps
        .iter()
        .enumerate()
        .flat_map(|(i, st)| st.items.iter().enumerate().map(move |(j, it)| ((i, j), it)))
        .collect();
    let sends = || {
        items.iter().filter_map(|(p, it)| match it {
            StepItem::Send(s) => Some((*p, s)),
            _ => None,
        })
    };
    for (at, s) in sends() {
        let role = s.from.name.as_str();
        for v in &s.vars {
            if !responds(&name_origins(proto, role, &v.name, false), role) {
                continue;
            }
            let Some(b) = unique_binding(proto, role, &v.name) else {
                return Some(format!(
                    "the response `{}` of {role} has no single binding",
                    v.name
                ));
            };
            let own: BTreeSet<String> = draws(&origins(proto, role, &b.value, false), role)
                .into_iter()
                .map(str::to_string)
                .collect();
            let carries = |name: &str| {
                draws(&name_origins(proto, role, name, false), role)
                    .iter()
                    .any(|d| own.contains(*d))
            };
            let published =
                |b: &BindingStmt| b.kind == BindingKind::Public && carries(&b.name.name);
            // The first send or `public` binding carrying one of its draws;
            // a role-level `public` one (`None`) comes before every step.
            let early = role_bindings(proto, role).any(published).then_some(None);
            let reveal = items
                .iter()
                .filter(|(p, it)| *p <= at && reveals(it, role, carries, published))
                .map(|(p, _)| Some(*p))
                .chain(early)
                .min()
                .unwrap_or(Some(at));
            // The last place `role` receives each name, so a name received
            // twice counts as late.
            let mut received = std::collections::BTreeMap::new();
            for (p, x) in sends().filter(|(_, x)| x.to.name == role) {
                for w in &x.vars {
                    received.insert(w.name.as_str(), p);
                }
            }
            let committed = |n: &str| {
                items.iter().any(|(p, it)| {
                    let StepItem::RoleBlock(rb) = it else {
                        return false;
                    };
                    *p < at
                        && rb.role.name == role
                        && rb.stmts.iter().any(|st| {
                            matches!(st, LocalStmt::Assert(a) if commits(&a.expr, n, |t| {
                                received.get(t).is_some_and(|q| Some(*q) < reveal)
                            }))
                        })
                })
            };
            for term in terms(&b.value) {
                let o: BTreeSet<Origin> = term
                    .iter()
                    .flat_map(|f| origins(proto, role, f, false))
                    .collect();
                if !has(&o, role, true) && !has(&o, role, false) {
                    continue;
                }
                let mut ins = Inputs {
                    proto,
                    role,
                    seen: BTreeSet::new(),
                    out: BTreeSet::new(),
                };
                if !term.iter().all(|f| ins.expr(f)) {
                    return Some(format!(
                        "the response `{}` of {role} depends on a value this check cannot place",
                        v.name
                    ));
                }
                let late = ins.out.into_iter().find(|n| {
                    received.get(n.as_str()).is_none_or(|q| Some(*q) > reveal) && !committed(n)
                });
                if let Some(n) = late {
                    return Some(format!(
                        "the response `{}` of {role} depends on `{n}`, received after {role} revealed its nonce and bound by no earlier commitment",
                        v.name
                    ));
                }
            }
        }
    }
    None
}

/// Whether `it` has `role` send a value that `carries` a draw, or bind one
/// `published`.
fn reveals(
    it: &StepItem,
    role: &str,
    carries: impl Fn(&str) -> bool,
    published: impl Fn(&BindingStmt) -> bool,
) -> bool {
    match it {
        StepItem::Send(x) => x.from.name == role && x.vars.iter().any(|w| carries(&w.name)),
        StepItem::RoleBlock(rb) => {
            rb.role.name == role
                && rb
                    .stmts
                    .iter()
                    .any(|st| matches!(st, LocalStmt::Binding(b) if published(b)))
        }
    }
}

/// `role`'s role-level bindings.
fn role_bindings<'a>(proto: &'a Protocol, role: &str) -> impl Iterator<Item = &'a BindingStmt> {
    proto
        .roles
        .iter()
        .filter(move |r| r.name.name == role)
        .flat_map(|r| &r.items)
        .filter_map(|it| match it {
            RoleItem::Binding(b) => Some(b),
            _ => None,
        })
}

/// Whether `e` is `hash(.., n, ..) == t` (either way round) with `t` early.
fn commits(e: &Expr, n: &str, early: impl Fn(&str) -> bool) -> bool {
    let ExprKind::Binary {
        op: BinaryOp::Eq,
        left,
        right,
    } = &e.kind
    else {
        return false;
    };
    let hashes = |e: &Expr| {
        matches!(&e.kind, ExprKind::Call { callee, args }
            if matches!(callee.name.as_str(), "hash" | "hash_scalar")
                && args.iter().any(|a| matches!(&a.kind, ExprKind::Ident(x) if x == n)))
    };
    let early = |e: &Expr| matches!(&e.kind, ExprKind::Ident(t) if early(t));
    (hashes(left) && early(right)) || (hashes(right) && early(left))
}

/// The terms of `e` as a sum, each a product of factors: `(a + b) * c` is
/// `a*c` and `b*c`.
fn terms(e: &Expr) -> Vec<Vec<&Expr>> {
    match &e.kind {
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub,
            left,
            right,
        } => [terms(left), terms(right)].concat(),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            let right = terms(right);
            terms(left)
                .iter()
                .flat_map(|l| right.iter().map(move |r| [l.as_slice(), r].concat()))
                .collect()
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => terms(expr),
        _ => vec![vec![e]],
    }
}

/// `role`'s binding of `name`, if it binds it exactly once.
fn unique_binding<'a>(proto: &'a Protocol, role: &str, name: &str) -> Option<&'a BindingStmt> {
    let mut it = bindings_with_owner(proto)
        .into_iter()
        .filter(|(r, b)| *r == role && b.name.name == name);
    it.next().filter(|_| it.next().is_none()).map(|(_, b)| b)
}

/// The names `role` receives on the wire that an expression depends on,
/// through hashes and its own bindings; `knows` values are authenticated and
/// long-term, so they are not inputs.
struct Inputs<'a> {
    proto: &'a Protocol,
    role: &'a str,
    seen: BTreeSet<String>,
    out: BTreeSet<String>,
}

impl Inputs<'_> {
    /// False when a name resolves to nothing this can place.
    fn expr(&mut self, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Ident(n) => self.name(n),
            ExprKind::Qualified { .. } => false,
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => true,
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => self.expr(expr),
            ExprKind::Binary { left, right, .. } => self.expr(left) && self.expr(right),
            ExprKind::Call { callee, .. } if callee.name == "random" => true,
            ExprKind::Call { args, .. } => args.iter().all(|a| self.expr(a)),
        }
    }

    fn name(&mut self, n: &str) -> bool {
        if !self.seen.insert(n.to_string())
            || self.proto.groups.iter().any(|g| g.generator.name == n)
        {
            return true;
        }
        let own: Vec<&BindingStmt> = bindings_with_owner(self.proto)
            .into_iter()
            .filter(|(r, b)| *r == self.role && b.name.name == n)
            .map(|(_, b)| b)
            .collect();
        match own.as_slice() {
            [b] => return self.expr(&b.value),
            [] => {}
            _ => return false,
        }
        match resolve(self.proto, self.role, n) {
            Some(owner) if owner == self.role => false,
            Some(_) => {
                let knows = self.proto.roles.iter().any(|r| {
                    r.name.name == self.role
                        && r.items
                            .iter()
                            .any(|it| matches!(it, RoleItem::Knows(k) if k.var.name == n))
                });
                if !knows {
                    self.out.insert(n.to_string());
                }
                true
            }
            None => false,
        }
    }
}

/// Whether `o` holds both a secret and a fresh draw of `role`: a response.
fn responds(o: &BTreeSet<Origin>, role: &str) -> bool {
    has(o, role, true) && has(o, role, false)
}

fn has(o: &BTreeSet<Origin>, role: &str, secret: bool) -> bool {
    o.iter().any(|(r, _, s)| r == role && *s == secret)
}

/// The fresh draws of `role` among `o`.
fn draws<'a>(o: &'a BTreeSet<Origin>, role: &str) -> BTreeSet<&'a str> {
    of(o, role, false)
}

/// The secrets of `role` among `o`.
fn secrets<'a>(o: &'a BTreeSet<Origin>, role: &str) -> BTreeSet<&'a str> {
    of(o, role, true)
}

fn of<'a>(o: &'a BTreeSet<Origin>, role: &str, secret: bool) -> BTreeSet<&'a str> {
    o.iter()
        .filter(|(r, _, s)| r == role && *s == secret)
        .map(|(_, n, _)| n.as_str())
        .collect()
}

/// Every binding value (labelled by its name) and every assert side (labelled
/// `an assert`), with the role that computes it.
fn computations(proto: &Protocol) -> Vec<(&str, String, &Expr)> {
    let mut out: Vec<(&str, String, &Expr)> = bindings_with_owner(proto)
        .into_iter()
        .map(|(r, b)| (r, format!("`{}`", b.name.name), &b.value))
        .collect();
    let asserts = proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .flat_map(|it| match it {
            StepItem::RoleBlock(rb) => rb
                .stmts
                .iter()
                .filter_map(|s| match s {
                    LocalStmt::Assert(a) => Some((rb.role.name.as_str(), &a.expr)),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        });
    let verifies = proto.verifies.iter().flat_map(|v| {
        let role = v.role.as_ref().map_or("", |r| r.name.as_str());
        v.asserts.iter().map(move |a| (role, &a.expr))
    });
    for (role, e) in asserts.chain(verifies) {
        match &e.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq | BinaryOp::Neq,
                left,
                right,
            } => out.extend([left, right].map(|s| (role, ASSERT.to_string(), &**s))),
            _ => out.push((role, ASSERT.to_string(), e)),
        }
    }
    out
}

/// The origins of each term of `e` as a sum, hash inputs aside, with products
/// multiplied out: `(ka + kb) * G` has the terms `ka*G` and `kb*G`.
fn sum_terms(proto: &Protocol, role: &str, e: &Expr) -> Vec<BTreeSet<Origin>> {
    match &e.kind {
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub,
            left,
            right,
        } => [sum_terms(proto, role, left), sum_terms(proto, role, right)].concat(),
        ExprKind::Binary {
            op: BinaryOp::Mul,
            left,
            right,
        } => {
            let right = sum_terms(proto, role, right);
            sum_terms(proto, role, left)
                .iter()
                .flat_map(|l| right.iter().map(move |r| l.union(r).cloned().collect()))
                .collect()
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => sum_terms(proto, role, expr),
        _ => vec![origins(proto, role, e, false)],
    }
}

/// The operands of a sum or product, flattened.
fn factors(e: &Expr) -> Vec<&Expr> {
    match &e.kind {
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul,
            left,
            right,
        } => [factors(left), factors(right)].concat(),
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => factors(expr),
        _ => vec![e],
    }
}

/// The secrets and fresh draws `e`, computed by `role`, depends on; through
/// hash inputs only when `through_hash`.
fn origins(proto: &Protocol, role: &str, e: &Expr, through_hash: bool) -> BTreeSet<Origin> {
    let mut walk = Walk {
        proto,
        through_hash,
        seen: BTreeSet::new(),
        out: BTreeSet::new(),
    };
    walk.expr(role, e);
    walk.out
}

fn name_origins(proto: &Protocol, role: &str, name: &str, through_hash: bool) -> BTreeSet<Origin> {
    let mut walk = Walk {
        proto,
        through_hash,
        seen: BTreeSet::new(),
        out: BTreeSet::new(),
    };
    if let Some(owner) = resolve(proto, role, name) {
        walk.name(owner, name);
    }
    walk.out
}

struct Walk<'a> {
    proto: &'a Protocol,
    through_hash: bool,
    seen: BTreeSet<(String, String)>,
    out: BTreeSet<Origin>,
}

impl Walk<'_> {
    fn expr(&mut self, role: &str, e: &Expr) {
        match &e.kind {
            ExprKind::Ident(n) => {
                if let Some(owner) = resolve(self.proto, role, n) {
                    self.name(owner, n);
                }
            }
            ExprKind::Qualified { role, var } => self.name(&role.name, &var.name),
            ExprKind::Unary { expr, .. } => self.expr(role, expr),
            ExprKind::Binary { left, right, .. } => {
                self.expr(role, left);
                self.expr(role, right);
            }
            ExprKind::Call { callee, args }
                if self.through_hash || !matches!(callee.name.as_str(), "hash" | "hash_scalar") =>
            {
                for a in args {
                    self.expr(role, a);
                }
            }
            _ => {}
        }
    }

    fn name(&mut self, owner: &str, name: &str) {
        if !self.seen.insert((owner.to_string(), name.to_string())) {
            return;
        }
        let Some(b) = role_binding(self.proto, owner, name) else {
            return;
        };
        let random =
            matches!(&b.value.kind, ExprKind::Call { callee, .. } if callee.name == "random");
        if b.kind == BindingKind::Secret || b.kind == BindingKind::Nonce || random {
            let secret = b.kind == BindingKind::Secret;
            self.out
                .insert((owner.to_string(), name.to_string(), secret));
        }
        self.expr(owner, &b.value);
    }
}

/// The role whose binding `name` means inside `role`: its own, the sender of a
/// value delivered to it, or the owner of a value it `knows`.
fn resolve<'a>(proto: &'a Protocol, role: &'a str, name: &str) -> Option<&'a str> {
    if role_binding(proto, role, name).is_some() {
        return Some(role);
    }
    let sender = proto
        .steps
        .iter()
        .flat_map(|st| &st.items)
        .find_map(|it| match it {
            StepItem::Send(s) if s.to.name == role && s.vars.iter().any(|v| v.name == name) => {
                Some(s.from.name.as_str())
            }
            _ => None,
        });
    sender.or_else(|| {
        proto
            .roles
            .iter()
            .filter(|r| r.name.name == role)
            .flat_map(|r| &r.items)
            .find_map(|it| match it {
                RoleItem::Knows(k) if k.var.name == name => Some(k.owner.name.as_str()),
                _ => None,
            })
    })
}
