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

use std::collections::BTreeSet;

use super::syntax::{bindings_with_owner, role_binding};
use crate::ast::{
    BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, SendStmt, StepItem,
    UnaryOp,
};

pub(super) const REASON: &str = "sessions run sequentially; concurrent (ROS-style) attacks on multi-signature and blind-signature protocols are not modelled";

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

/// The first concurrency-sensitive shape in `proto`, described.
pub(super) fn shape(proto: &Protocol) -> Option<String> {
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
                    return Some(format!("{what} in {role} sums nonces of {x} and {y}"));
                }
                // One signer's responses to different nonces under the same
                // secrets summed, as two signing sessions would give. Responses
                // for different secrets (Okamoto's `s1*G + s2*H`) are one proof.
                if let Some(s) = response(a)
                    && response(b) == Some(s)
                    && draws(a, s) != draws(b, s)
                    && secrets(a, s) == secrets(b, s)
                {
                    return Some(format!(
                        "{what} in {role} sums responses of {s} to different nonces"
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
                return Some(format!("{what} in {role} unblinds the response of {s}"));
            }
        }
    }
    None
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
