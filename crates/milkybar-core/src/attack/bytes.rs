use std::collections::BTreeMap;

use super::algebra::{Atom, Sym};
use crate::ast::{BinaryOp, Expr, ExprKind, GoalKind, LocalStmt, Protocol, RoleItem, StepItem};
use crate::group::Field;
use crate::term::Value;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Part {
    Atom { id: usize, lo: usize, hi: usize },
    Lit(Vec<u8>),
}

impl Part {
    fn len(&self) -> usize {
        match self {
            Self::Atom { lo, hi, .. } => hi - lo,
            Self::Lit(b) => b.len(),
        }
    }
}

fn push(out: &mut Vec<Part>, p: Part) {
    match (out.last_mut(), p) {
        (Some(Part::Atom { id, hi, .. }), Part::Atom { id: j, lo, hi: h })
            if *id == j && *hi == lo =>
        {
            *hi = h;
        }
        (Some(Part::Lit(a)), Part::Lit(b)) => a.extend(b),
        (_, p) if p.len() > 0 => out.push(p),
        _ => {}
    }
}

pub(super) fn concat(mut a: Vec<Part>, b: Vec<Part>) -> Vec<Part> {
    for p in b {
        push(&mut a, p);
    }
    a
}

pub(super) fn slice(x: &[Part], i: usize, j: usize) -> Option<Vec<Part>> {
    if i >= j || j > x.iter().map(Part::len).sum() {
        return None;
    }
    let (mut out, mut at) = (Vec::new(), 0);
    for p in x {
        let (s, e) = (at, at + p.len());
        at = e;
        let (lo, hi) = (i.max(s), j.min(e));
        if lo < hi {
            push(
                &mut out,
                match p {
                    Part::Atom { id, lo: a, .. } => Part::Atom {
                        id: *id,
                        lo: a + lo - s,
                        hi: a + hi - s,
                    },
                    Part::Lit(b) => Part::Lit(b[lo - s..hi - s].to_vec()),
                },
            );
        }
    }
    Some(out)
}

pub(super) fn width<F: Field>(atoms: &[Atom<F>], id: usize) -> usize {
    atoms[id].val.width().unwrap_or(0)
}

pub(super) fn parts<F: Field>(s: &Sym<F>, n: usize) -> Option<Vec<Part>> {
    match s {
        Sym::Bytes(id) => Some(vec![Part::Atom {
            id: *id,
            lo: 0,
            hi: n,
        }]),
        Sym::Cat(p) => Some(p.clone()),
        _ => None,
    }
}

pub(super) fn sym<F: Field>(atoms: &[Atom<F>], parts: Vec<Part>) -> Sym<F> {
    match parts[..] {
        [Part::Atom { id, lo: 0, hi }] if hi == width(atoms, id) => Sym::Bytes(id),
        _ => Sym::Cat(parts),
    }
}

pub(super) fn atoms_of(parts: &[Part]) -> impl Iterator<Item = usize> + '_ {
    parts.iter().filter_map(|p| match p {
        Part::Atom { id, .. } => Some(*id),
        Part::Lit(_) => None,
    })
}

pub(super) fn value<F: Field>(atoms: &[Atom<F>], parts: &[Part]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for p in parts {
        match p {
            Part::Atom { id, lo, hi } => match &atoms[*id].val {
                Value::Bytes(b) => out.extend(b.get(*lo..*hi)?),
                _ => return None,
            },
            Part::Lit(b) => out.extend(b),
        }
    }
    Some(out)
}

#[derive(Clone, Debug, Default)]
pub(super) struct Ranges(BTreeMap<usize, Vec<(usize, usize)>>);

impl Ranges {
    pub(super) fn add(&mut self, parts: &[Part]) {
        for p in parts {
            if let Part::Atom { id, lo, hi } = *p {
                let v = self.0.entry(id).or_default();
                let (mut lo, mut hi) = (lo, hi);
                v.retain(|&(a, b)| {
                    let apart = b < lo || hi < a;
                    if !apart {
                        (lo, hi) = (lo.min(a), hi.max(b));
                    }
                    apart
                });
                let at = v.partition_point(|&(a, _)| a < lo);
                v.insert(at, (lo, hi));
            }
        }
    }

    pub(super) fn covers(&self, id: usize, lo: usize, hi: usize) -> bool {
        self.0
            .get(&id)
            .is_some_and(|v| v.iter().any(|&(a, b)| a <= lo && hi <= b))
    }

    pub(super) fn whole<'a, F: Field>(
        &'a self,
        atoms: &'a [Atom<F>],
    ) -> impl Iterator<Item = usize> + 'a {
        self.0
            .keys()
            .copied()
            .filter(|&id| width(atoms, id) > 0 && self.covers(id, 0, width(atoms, id)))
    }

    pub(super) fn of(&self, id: usize) -> &[(usize, usize)] {
        self.0.get(&id).map_or(&[], Vec::as_slice)
    }
}

pub(super) fn outside(proto: &Protocol) -> Option<&'static str> {
    (builds(proto) && super::symmetric::uses_primitives(proto)).then_some(
        "the protocol builds byte strings (a byte literal, `++` or a slice) and declares a primitive or a `psk`, whose theories the engine does not yet combine with the `bytes/1` theory",
    )
}

pub(super) fn builds(proto: &Protocol) -> bool {
    exprs(proto)
        .into_iter()
        .any(|(_, e)| any_node(e, &mut is_op))
}

pub(super) fn structured_delivery(proto: &Protocol) -> Option<String> {
    let all = exprs(proto);
    let mut builders: Vec<&str> = all
        .iter()
        .filter(|(_, e)| any_node(e, &mut is_op))
        .map(|(r, _)| *r)
        .collect();
    let imports = proto.roles.iter().flat_map(|r| {
        r.items.iter().filter_map(move |i| match i {
            RoleItem::Knows(k) => Some((r.name.name.as_str(), k.owner.name.as_str())),
            RoleItem::Binding(_) => None,
        })
    });
    for (role, owner) in imports {
        if builders.contains(&owner) {
            builders.push(role);
        }
    }
    let receivers = proto
        .steps
        .iter()
        .flat_map(|s| &s.items)
        .filter_map(|i| match i {
            StepItem::Send(sd) => Some(sd.vars.iter().map(|_| sd.to.name.as_str())),
            StepItem::RoleBlock(_) => None,
        })
        .flatten()
        .zip(crate::analyzer::wire_types(proto))
        .filter(|(_, t)| t.as_ref().is_some_and(super::super::analyzer::Ty::is_bytes))
        .map(|(to, _)| to);
    let global = builders.contains(&"");
    for role in receivers {
        if global || builders.contains(&role) {
            return Some(format!(
                "`{role}` receives a byte string and builds byte strings, and deliveries that are literals or built from known parts are not searched"
            ));
        }
    }
    None
}

fn is_op(e: &Expr) -> bool {
    matches!(
        e.kind,
        ExprKind::Bytes(_)
            | ExprKind::Slice { .. }
            | ExprKind::Binary {
                op: BinaryOp::Concat,
                ..
            }
    )
}

pub(super) fn any_node(e: &Expr, f: &mut impl FnMut(&Expr) -> bool) -> bool {
    f(e) || match &e.kind {
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => any_node(expr, f),
        ExprKind::Binary { left, right, .. } => any_node(left, f) || any_node(right, f),
        ExprKind::Call { args, .. } => args.iter().any(|a| any_node(a, f)),
        _ => false,
    }
}

pub(super) fn exprs(proto: &Protocol) -> Vec<(&str, &Expr)> {
    let mut out: Vec<(&str, &Expr)> = Vec::new();
    for r in &proto.roles {
        for i in &r.items {
            if let RoleItem::Binding(b) = i {
                out.push((&r.name.name, &b.value));
            }
        }
    }
    for i in proto.steps.iter().flat_map(|s| &s.items) {
        if let StepItem::RoleBlock(rb) = i {
            for st in &rb.stmts {
                out.push((
                    &rb.role.name,
                    match st {
                        LocalStmt::Binding(b) => &b.value,
                        LocalStmt::Assert(a) => &a.expr,
                        LocalStmt::Set(s) => &s.value,
                    },
                ));
            }
        }
    }
    for v in &proto.verifies {
        let role = v.role.as_ref().map_or("", |r| r.name.as_str());
        out.extend(v.asserts.iter().map(|a| (role, &a.expr)));
    }
    out.extend(proto.goals.iter().filter_map(|g| match &g.kind {
        GoalKind::Never { expr } => Some(("", expr)),
        _ => None,
    }));
    out
}
