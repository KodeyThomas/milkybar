use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use crate::ast::{
    self, BinaryOp, BindingKind, Expr, ExprKind, GoalKind, LocalStmt, PrimKind, Protocol, RoleItem,
    StepItem,
};

pub(super) const MIN_ENTROPY_BITS: u64 = 128;
pub(super) const HOLDS_ASSUMPTION: &str =
    "assumes independent random draws of at least 128 bits are uniform and unguessable";

#[derive(Default, Clone)]
struct Entropy {
    sources: BTreeMap<String, u64>,
    unknown: bool,
    cap: Option<u64>,
    window: Option<(u64, u64)>,
}

impl Entropy {
    fn add(&mut self, other: Self) {
        let fresh = other
            .sources
            .iter()
            .map(|(name, bits)| bits.saturating_sub(self.sources.get(name).copied().unwrap_or(0)))
            .fold(0_u64, u64::saturating_add);
        let bound = self.max_bits().saturating_add(other.max_bits().min(fresh));
        self.unknown |= other.unknown;
        for (name, bits) in other.sources {
            self.sources
                .entry(name)
                .and_modify(|old| *old = (*old).max(bits))
                .or_insert(bits);
        }
        self.cap = Some(bound);
        self.window = None;
    }

    fn cap(&mut self, bits: u64) {
        for width in self.sources.values_mut() {
            *width = (*width).min(bits);
        }
        self.cap = Some(self.cap.map_or(bits, |cap| cap.min(bits)));
    }

    fn max_bits(&self) -> u64 {
        let total = self
            .sources
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
        self.cap.map_or(total, |cap| total.min(cap))
    }

    fn bits(&self) -> Option<u64> {
        (!self.unknown).then(|| self.max_bits())
    }

    fn reason(&self) -> Option<String> {
        if self.sources.is_empty() && !self.unknown {
            return None;
        }
        let bits = self.bits();
        if bits.is_some_and(|n| n >= MIN_ENTROPY_BITS) {
            return None;
        }
        let (name, width) = self
            .sources
            .iter()
            .next()
            .map(|(name, bits)| (name.as_str(), format!("{bits} bits")))
            .unwrap_or(("an unresolved value", "unknown width".into()));
        Some(format!(
            "cannot establish HOLDS: `{name}` has {width} of entropy; an attacker may enumerate it"
        ))
    }
}

struct Analyzer<'a> {
    proto: &'a Protocol,
    bindings: BTreeMap<String, &'a Expr>,
    knows: BTreeMap<String, String>,
    received: BTreeMap<String, Vec<String>>,
    public: BTreeSet<String>,
    exposed: BTreeMap<String, Vec<(u64, u64)>>,
    resolved: RefCell<BTreeMap<String, Entropy>>,
    raw: bool,
    nonces: RefCell<BTreeSet<String>>,
    draws: RefCell<BTreeMap<String, u64>>,
    uses: RefCell<BTreeMap<BTreeMap<String, u64>, u64>>,
    narrow: RefCell<Option<String>>,
}

impl<'a> Analyzer<'a> {
    fn new(proto: &'a Protocol) -> Self {
        let mut bindings = BTreeMap::new();
        let mut knows = BTreeMap::new();
        let mut received: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut public = BTreeSet::new();
        let mut ranges: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
        for role in &proto.roles {
            for item in &role.items {
                match item {
                    RoleItem::Binding(b) => {
                        let key = format!("{}.{}", role.name.name, b.name.name);
                        if b.kind == BindingKind::Public {
                            public.insert(key.clone());
                        }
                        bindings.insert(key, &b.value);
                    }
                    RoleItem::Knows(k) => {
                        knows.insert(
                            format!("{}.{}", role.name.name, k.var.name),
                            format!("{}.{}", k.owner.name, k.var.name),
                        );
                    }
                }
            }
        }
        for step in &proto.steps {
            for item in &step.items {
                if let StepItem::Send(send) = item {
                    for var in &send.vars {
                        let from = format!("{}.{}", send.from.name, var.name);
                        received
                            .entry(format!("{}.{}", send.to.name, var.name))
                            .or_default()
                            .push(from.clone());
                        public.insert(from);
                    }
                }
                if let StepItem::RoleBlock(block) = item {
                    for stmt in &block.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => {
                                let key = format!("{}.{}", block.role.name, b.name.name);
                                if let Entry::Vacant(slot) = bindings.entry(key) {
                                    if b.kind == BindingKind::Public {
                                        public.insert(slot.key().clone());
                                    }
                                    slot.insert(&b.value);
                                }
                            }
                            LocalStmt::Set(s) => {
                                bindings
                                    .entry(format!("{}.{}", block.role.name, s.name.name))
                                    .or_insert(&s.value);
                            }
                            LocalStmt::Assert(_) => {}
                        }
                    }
                }
            }
        }
        for step in &proto.steps {
            for item in &step.items {
                if let StepItem::Send(send) = item {
                    for var in &send.vars {
                        let key = format!("{}.{}", send.from.name, var.name);
                        if let Some(Expr {
                            kind: ExprKind::Slice { expr, start, end },
                            ..
                        }) = bindings.get(&key)
                            && let ExprKind::Ident(source) = &expr.kind
                        {
                            ranges
                                .entry(format!("{}.{}", send.from.name, source))
                                .or_default()
                                .push((*start, *end));
                        }
                    }
                }
            }
        }
        Self {
            proto,
            bindings,
            knows,
            received,
            public,
            exposed: ranges,
            resolved: RefCell::default(),
            raw: false,
            nonces: RefCell::default(),
            draws: RefCell::default(),
            uses: RefCell::default(),
            narrow: RefCell::default(),
        }
    }

    fn raw(proto: &'a Protocol) -> Self {
        Self {
            raw: true,
            draws: RefCell::new(
                proto
                    .psks
                    .iter()
                    .map(|p| (p.name.name.clone(), 256))
                    .collect(),
            ),
            ..Self::new(proto)
        }
    }

    fn narrow(&self) -> Option<String> {
        let mut seen = BTreeSet::new();
        let none = BTreeMap::new();
        for role in &self.proto.roles {
            for item in &role.items {
                if let RoleItem::Binding(b) = item {
                    let key = format!("{}.{}", role.name.name, b.name.name);
                    self.expr(&b.value, &role.name.name, &none, &mut seen, &key);
                }
            }
        }
        for step in &self.proto.steps {
            for item in &step.items {
                if let StepItem::RoleBlock(block) = item {
                    let role = block.role.name.as_str();
                    for stmt in &block.stmts {
                        let (name, value) = match stmt {
                            LocalStmt::Binding(b) => (&b.name.name, &b.value),
                            LocalStmt::Set(s) => (&s.name.name, &s.value),
                            LocalStmt::Assert(a) => {
                                self.expr(&a.expr, role, &none, &mut seen, "verify");
                                continue;
                            }
                        };
                        self.expr(value, role, &none, &mut seen, &format!("{role}.{name}"));
                    }
                }
            }
        }
        for verify in &self.proto.verifies {
            let role = verify.role.as_ref().map_or("", |r| r.name.as_str());
            for assertion in &verify.asserts {
                self.expr(&assertion.expr, role, &none, &mut seen, "verify");
            }
        }
        for goal in &self.proto.goals {
            if let GoalKind::Never { expr } = &goal.kind {
                self.expr(expr, "", &none, &mut seen, "verify");
            }
        }
        self.narrow.take().or_else(|| self.coincidence())
    }

    fn coincidence(&self) -> Option<String> {
        let uses = self.uses.borrow();
        let draws = self.draws.borrow();
        let nonces = self.nonces.borrow();
        let persistent: BTreeSet<String> = self
            .proto
            .roles
            .iter()
            .flat_map(|role| {
                role.items.iter().filter_map(move |item| match item {
                    RoleItem::Binding(b) => Some(format!("{}.{}", role.name.name, b.name.name)),
                    RoleItem::Knows(_) => None,
                })
            })
            .chain(self.proto.psks.iter().map(|p| p.name.name.clone()))
            .collect();
        let whole = |name: &str, bits: u64| draws.get(name) == Some(&bits);
        let narrow = |parts: [&BTreeMap<&str, u64>; 2], bits: u64| {
            if bits >= MIN_ENTROPY_BITS {
                return None;
            }
            let (name, width) = parts
                .into_iter()
                .flatten()
                .filter(|(name, _)| !nonces.contains(**name))
                .min_by_key(|(_, bits)| **bits)?;
            Some(format!(
                "cannot establish HOLDS: `{name}` has {width} bits of entropy; a coincidence between such values may hide an attack"
            ))
        };
        for (i, (left, left_cap)) in uses.iter().enumerate() {
            let (fresh, bits) = unshared(left, *left_cap, |name, bits| {
                whole(name, bits) && persistent.contains(name)
            });
            if let Some(reason) = narrow([&fresh, &BTreeMap::new()], bits) {
                return Some(reason);
            }
            for (right, right_cap) in uses.iter().skip(i + 1) {
                let (mine, ours) = unshared(left, *left_cap, |name, bits| {
                    whole(name, bits) && right.get(name) == Some(&bits)
                });
                let (theirs, their_bits) = unshared(right, *right_cap, |name, bits| {
                    whole(name, bits) && left.get(name) == Some(&bits)
                });
                if let Some(reason) = narrow([&mine, &theirs], ours.max(their_bits)) {
                    return Some(reason);
                }
            }
        }
        None
    }

    fn consume(&self, value: &Entropy) {
        if !self.raw || self.narrow.borrow().is_some() {
            return;
        }
        if value.max_bits() >= MIN_ENTROPY_BITS {
            if !value.sources.is_empty() {
                self.uses
                    .borrow_mut()
                    .entry(value.sources.clone())
                    .and_modify(|cap| *cap = (*cap).min(value.max_bits()))
                    .or_insert_with(|| value.max_bits());
            }
            return;
        }
        let nonces = self.nonces.borrow();
        if let Some((name, bits)) = value
            .sources
            .iter()
            .filter(|(name, _)| !nonces.contains(*name))
            .min_by_key(|(_, bits)| **bits)
        {
            *self.narrow.borrow_mut() = Some(format!(
                "cannot establish HOLDS: `{name}` has {bits} bits of entropy; a coincidence between such values may hide an attack"
            ));
        }
    }

    fn aead_nonce(&self, ty: &Expr) -> bool {
        let (prim, item) = match &ty.kind {
            ExprKind::Ident(ty) => ty.split_once('.').unwrap_or((ty, "")),
            ExprKind::Qualified { role, var } => (role.name.as_str(), var.name.as_str()),
            _ => return false,
        };
        item == "Nonce"
            && self
                .proto
                .prim(prim)
                .is_some_and(|p| p.kind == PrimKind::Aead)
    }

    fn name(&self, key: &str, seen: &mut BTreeSet<String>) -> Entropy {
        if let Some(known) = self.resolved.borrow().get(key) {
            return known.clone();
        }
        if !seen.insert(key.to_string()) {
            return Entropy {
                unknown: true,
                ..Entropy::default()
            };
        }
        let result = if let Some(expr) = self.bindings.get(key) {
            let (role, _) = key.split_once('.').unwrap_or(("", key));
            self.expr(expr, role, &BTreeMap::new(), seen, key)
        } else if let Some(target) = self.knows.get(key) {
            self.name(target, seen)
        } else if let Some(senders) = self.received.get(key) {
            let mut entropies = senders.iter().map(|from| self.public_entropy(from, seen));
            let first = entropies.next().unwrap_or_default();
            if first.reason().is_some() {
                first
            } else {
                entropies
                    .find(|entropy| entropy.reason().is_some())
                    .unwrap_or(first)
            }
        } else if let Some((role, name)) = key.split_once('.')
            && self
                .proto
                .psks
                .iter()
                .any(|p| p.name.name == name && p.roles.iter().any(|r| r.name == role))
        {
            Entropy {
                sources: BTreeMap::from([(name.to_string(), 256)]),
                ..Entropy::default()
            }
        } else {
            Entropy {
                unknown: true,
                ..Entropy::default()
            }
        };
        seen.remove(key);
        self.resolved
            .borrow_mut()
            .insert(key.to_string(), result.clone());
        result
    }

    fn expr(
        &self,
        expr: &Expr,
        role: &str,
        locals: &BTreeMap<String, Entropy>,
        seen: &mut BTreeSet<String>,
        label: &str,
    ) -> Entropy {
        match &expr.kind {
            ExprKind::Ident(name) => locals.get(name).cloned().unwrap_or_else(|| {
                if name == "G" || self.proto.groups.iter().any(|g| g.generator.name == *name) {
                    Entropy::default()
                } else if self.proto.psks.iter().any(|p| p.name.name == *name) {
                    Entropy {
                        sources: BTreeMap::from([(name.clone(), 256)]),
                        ..Entropy::default()
                    }
                } else if self.public.contains(&format!("{role}.{name}"))
                    || self
                        .knows
                        .get(&format!("{role}.{name}"))
                        .is_some_and(|key| self.public.contains(key))
                {
                    let key = self
                        .knows
                        .get(&format!("{role}.{name}"))
                        .cloned()
                        .unwrap_or_else(|| format!("{role}.{name}"));
                    self.public_entropy(&key, seen)
                } else {
                    self.name(&format!("{role}.{name}"), seen)
                }
            }),
            ExprKind::Qualified { role, var } => {
                let key = format!("{}.{}", role.name, var.name);
                if self.public.contains(&key) {
                    self.public_entropy(&key, seen)
                } else {
                    self.name(&key, seen)
                }
            }
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {
                Entropy::default()
            }
            ExprKind::Slice { expr, start, end } => {
                let mut out = self.expr(expr, role, locals, seen, label);
                out.window = out
                    .window
                    .map(|(lo, hi)| (lo.saturating_add(*start), lo.saturating_add(*end).min(hi)));
                out.cap(end.saturating_sub(*start).saturating_mul(8));
                out
            }
            ExprKind::Unary { expr, .. } => self.expr(expr, role, locals, seen, label),
            ExprKind::Binary { op, left, right } => {
                let mut out = self.expr(left, role, locals, seen, label);
                let other = self.expr(right, role, locals, seen, label);
                if *op != BinaryOp::Concat {
                    self.consume(&out);
                    self.consume(&other);
                }
                if matches!(op, BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul) {
                    if out.reason().is_some() {
                        return out;
                    }
                    if other.reason().is_some() {
                        return other;
                    }
                }
                out.add(other);
                out
            }
            ExprKind::Call { callee, args } if callee.name == "random" => {
                let bits = args.first().and_then(|a| match &a.kind {
                    ExprKind::Ident(ty) => width(ty).or_else(|| {
                        let (prim, item) = ty.split_once('.')?;
                        self.proto
                            .prim(prim)
                            .filter(|p| p.kind.types().contains(&item))
                            .map(|p| prim_width(p.kind, item))
                    }),
                    ExprKind::Qualified { role, var } => self
                        .proto
                        .prim(&role.name)
                        .filter(|p| p.kind.types().contains(&var.name.as_str()))
                        .map(|p| prim_width(p.kind, &var.name)),
                    _ => None,
                });
                if bits.is_some() && args.first().is_some_and(|a| self.aead_nonce(a)) {
                    self.nonces.borrow_mut().insert(label.to_string());
                }
                if let Some(bits) = bits {
                    self.draws.borrow_mut().insert(label.to_string(), bits);
                }
                match bits {
                    Some(bits) => Entropy {
                        sources: BTreeMap::from([(label.to_string(), bits)]),
                        unknown: false,
                        cap: None,
                        window: Some((0, bits / 8)),
                    },
                    None => Entropy {
                        unknown: true,
                        ..Entropy::default()
                    },
                }
            }
            ExprKind::Call { callee, args }
                if args.len() == 4
                    && callee.name.strip_suffix(".dec").is_some_and(|prim| {
                        self.proto
                            .prim(prim)
                            .is_some_and(|p| p.kind == PrimKind::Aead)
                    }) =>
            {
                self.plaintext(&args[3], role, seen)
            }
            ExprKind::Call { callee, args } => {
                let values: Vec<_> = args
                    .iter()
                    .map(|a| self.expr(a, role, locals, seen, label))
                    .collect();
                if let Some(fun) = self.proto.fns.iter().find(|f| f.name.name == callee.name) {
                    let mut frame: BTreeMap<_, _> = fun
                        .params
                        .iter()
                        .zip(values)
                        .map(|(p, value)| (p.name.name.clone(), value))
                        .collect();
                    for stmt in &fun.lets {
                        let value = self.expr(&stmt.value, role, &frame, seen, label);
                        frame.insert(stmt.name.name.clone(), value);
                    }
                    return self.expr(&fun.body, role, &frame, seen, label);
                }
                let mut out = Entropy::default();
                for value in values {
                    self.consume(&value);
                    out.add(value);
                }
                if let Some(bits) = callee
                    .name
                    .strip_prefix("u")
                    .and_then(|n| n.parse::<u64>().ok())
                {
                    out.cap(bits);
                }
                if let Some(bits) = args.last().and_then(|a| match a.kind {
                    ExprKind::Int(n) if callee.name.contains("expand") => Some(n.saturating_mul(8)),
                    _ => None,
                }) {
                    out.cap(bits);
                }
                out
            }
        }
    }

    fn plaintext(&self, ct: &Expr, role: &str, seen: &mut BTreeSet<String>) -> Entropy {
        let key = match &ct.kind {
            ExprKind::Ident(name) => format!("{role}.{name}"),
            ExprKind::Qualified { role, var } => format!("{}.{}", role.name, var.name),
            _ => String::new(),
        };
        let origins = if self.bindings.contains_key(&key) {
            vec![key]
        } else {
            self.received.get(&key).cloned().unwrap_or_default()
        };
        origins
            .into_iter()
            .map(|origin| {
                let (from, _) = origin.split_once('.').unwrap_or(("", &origin));
                match self.bindings.get(&origin).map(|e| &e.kind) {
                    Some(ExprKind::Call { callee, args })
                        if args.len() == 4 && callee.name.ends_with(".enc") =>
                    {
                        self.expr(&args[3], from, &BTreeMap::new(), seen, &origin)
                    }
                    _ => Entropy {
                        unknown: true,
                        ..Entropy::default()
                    },
                }
            })
            .min_by_key(|entropy| entropy.bits().map_or(0, |bits| bits.saturating_add(1)))
            .unwrap_or(Entropy {
                unknown: true,
                ..Entropy::default()
            })
    }

    fn public_entropy(&self, key: &str, seen: &mut BTreeSet<String>) -> Entropy {
        let entropy = self.name(key, seen);
        if self.raw || entropy.reason().is_some() {
            entropy
        } else {
            Entropy::default()
        }
    }

    fn goal(&self, goal: &GoalKind) -> Option<String> {
        let mut seen = BTreeSet::new();
        match goal {
            GoalKind::Secrecy { owner, var, .. } => {
                let key = format!("{}.{}", owner.name, var.name);
                let entropy = self.adjust(self.name(&key, &mut seen));
                entropy.reason().or_else(|| {
                    entropy.sources.is_empty().then(|| format!(
                        "cannot establish HOLDS: `{key}` has 0 bits of entropy; an attacker may enumerate it"
                    ))
                })
            }
            GoalKind::ZeroKnowledge { owner, var } => self
                .adjust(self.name(&format!("{}.{}", owner.name, var.name), &mut seen))
                .reason(),
            GoalKind::Agreement {
                verifier,
                peer,
                vars,
                ..
            } => {
                for var in vars {
                    if let Some(reason) = self
                        .adjust(self.name(&format!("{}.{}", peer.name, var.name), &mut seen))
                        .reason()
                    {
                        return Some(reason);
                    }
                }
                self.assertions(&verifier.name, &mut seen)
            }
            GoalKind::Soundness {
                verifier,
                owner,
                var,
            } => self
                .adjust(self.name(&format!("{}.{}", owner.name, var.name), &mut seen))
                .reason()
                .or_else(|| self.assertions(&verifier.name, &mut seen)),
            GoalKind::Never { expr } => self.expr_reason(expr, "", &mut seen),
        }
    }

    fn adjust(&self, mut entropy: Entropy) -> Entropy {
        let window = entropy
            .window
            .filter(|_| entropy.sources.len() == 1)
            .unwrap_or((0, u64::MAX));
        for (name, bits) in &mut entropy.sources {
            let ranges = self.exposed.get(name).map_or(&[][..], Vec::as_slice);
            *bits = bits.saturating_sub(revealed_bits(ranges, window));
        }
        entropy
    }

    fn assertions(&self, role: &str, seen: &mut BTreeSet<String>) -> Option<String> {
        for step in &self.proto.steps {
            for item in &step.items {
                if let StepItem::RoleBlock(block) = item
                    && block.role.name == role
                {
                    for stmt in &block.stmts {
                        if let LocalStmt::Assert(assertion) = stmt
                            && let Some(reason) = self.expr_reason(&assertion.expr, role, seen)
                        {
                            return Some(reason);
                        }
                    }
                }
            }
        }
        for verify in &self.proto.verifies {
            if verify.role.as_ref().is_some_and(|r| r.name == role) {
                for assertion in &verify.asserts {
                    if let Some(reason) = self.expr_reason(&assertion.expr, role, seen) {
                        return Some(reason);
                    }
                }
            }
        }
        None
    }

    fn expr_reason(&self, expr: &Expr, role: &str, seen: &mut BTreeSet<String>) -> Option<String> {
        if let Some(reason) = self
            .expr(expr, role, &BTreeMap::new(), seen, "verify")
            .reason()
        {
            return Some(reason);
        }
        match &expr.kind {
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.expr_reason(expr, role, seen)
            }
            ExprKind::Binary { left, right, .. } => self
                .expr_reason(left, role, seen)
                .or_else(|| self.expr_reason(right, role, seen)),
            ExprKind::Call { callee, args } if callee.name == "random" => {
                let _ = args;
                None
            }
            ExprKind::Call { args, .. } => {
                args.iter().find_map(|a| self.expr_reason(a, role, seen))
            }
            _ => None,
        }
    }
}

fn unshared(
    sources: &BTreeMap<String, u64>,
    cap: u64,
    shared: impl Fn(&str, u64) -> bool,
) -> (BTreeMap<&str, u64>, u64) {
    let part: BTreeMap<&str, u64> = sources
        .iter()
        .filter(|(name, bits)| !shared(name, **bits))
        .map(|(name, bits)| (name.as_str(), *bits))
        .collect();
    let bits = part
        .values()
        .copied()
        .fold(0_u64, u64::saturating_add)
        .min(cap);
    (part, bits)
}

fn revealed_bits(ranges: &[(u64, u64)], (lo, hi): (u64, u64)) -> u64 {
    let mut ranges = ranges.to_vec();
    ranges.sort_unstable();
    let (mut end, mut bytes) = (lo, 0_u64);
    for (start, stop) in ranges {
        let (from, to) = (start.max(end), stop.min(hi));
        if from < to {
            bytes = bytes.saturating_add(to - from);
            end = to;
        }
    }
    bytes.saturating_mul(8)
}

fn width(ty: &str) -> Option<u64> {
    ast::bytes_width(ty)
        .map(|n| n.saturating_mul(8))
        .or(match ty {
            "Scalar" | "Point" => Some(256),
            "Bool" => Some(1),
            "U8" => Some(8),
            "U16" => Some(16),
            "U32" => Some(32),
            "U64" => Some(64),
            _ => None,
        })
}

fn prim_width(kind: PrimKind, item: &str) -> u64 {
    if kind == PrimKind::Aead && item == "Nonce" {
        96
    } else {
        256
    }
}

pub(super) fn reason(proto: &Protocol, goal: &GoalKind) -> Option<String> {
    Analyzer::new(proto).goal(goal)
}

pub(super) fn narrow_value(proto: &Protocol) -> Option<String> {
    Analyzer::raw(proto).narrow()
}
