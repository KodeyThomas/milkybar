//! Static analyzer: role knowledge, algebraic types, and secret/nonce flow.

use crate::ast::{self, BinaryOp, BindingKind, Expr, ExprKind, Protocol, UnaryOp};
use crate::span::{Diagnostic, Severity, Span};
use std::collections::{BTreeMap, BTreeSet, HashMap};

mod decl;
mod flow;
mod send;
#[cfg(test)]
mod tests;
mod verify;

pub const CURVE_ALLOWLIST: [&str; 1] = ["Ristretto255"];

/// Identifiers user code may not bind, declare or shadow.
pub const RESERVED_NAMES: [&str; 10] = [
    "Scalar",
    "Point",
    "Bytes",
    "Bool",
    "String",
    "random",
    "hash",
    "hash_scalar",
    "inv",
    "Ristretto255",
];

pub type NonceId = usize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ty {
    Scalar,
    Point,
    Bytes,
    Bool,
    String,
    Error,
}

impl Ty {
    pub fn name(&self) -> &'static str {
        match self {
            Ty::Scalar => "Scalar",
            Ty::Point => "Point",
            Ty::Bytes => "Bytes",
            Ty::Bool => "Bool",
            Ty::String => "String",
            Ty::Error => "Error",
        }
    }

    fn from_name(name: &str) -> Option<Ty> {
        match name {
            "Scalar" => Some(Ty::Scalar),
            "Point" => Some(Ty::Point),
            "Bytes" => Some(Ty::Bytes),
            "Bool" => Some(Ty::Bool),
            "String" => None, // String is not a valid type annotation in v1
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BaseLabel {
    Public,
    Secret,
    Nonce,
    Error,
}

fn join_base(a: BaseLabel, b: BaseLabel) -> BaseLabel {
    match (a, b) {
        (BaseLabel::Error, _) | (_, BaseLabel::Error) => BaseLabel::Error,
        (BaseLabel::Public, BaseLabel::Public) => BaseLabel::Public,
        _ => BaseLabel::Secret,
    }
}

#[derive(Debug, Clone)]
pub struct Flow {
    pub ty: Ty,
    pub base: BaseLabel,
    /// Top-level additive coefficient per nonce; zero-net or overflowed keys live in `residue_nonce_deps`.
    pub affine: BTreeMap<NonceId, i64>,
    /// Every nonce in a non-affine position.
    pub residue_nonce_deps: BTreeSet<NonceId>,
    /// Nonces directly blinded by a `hash`/`hash_scalar` call.
    pub hash_blinding: BTreeSet<NonceId>,
    pub has_secret_term: bool,
    /// Consulted at send/reveal time, never at binding time.
    pub has_unblinded_secret_hash: bool,
    /// `Some(group_id)` iff this value is the declared generator symbol.
    pub generator: Option<usize>,
    /// For hash-masked flows: the secret bindings hashed with the blinding nonce.
    pub hash_committed_secrets: Vec<usize>,
    pub derived_from_random: bool,
}

impl Flow {
    pub fn poison() -> Flow {
        Flow {
            ty: Ty::Error,
            base: BaseLabel::Error,
            affine: BTreeMap::new(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }

    pub fn public(ty: Ty) -> Flow {
        Flow {
            ty,
            base: BaseLabel::Public,
            affine: BTreeMap::new(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }

    pub fn all_nonce_deps(&self) -> BTreeSet<NonceId> {
        let mut out = BTreeSet::new();
        out.extend(self.affine.keys().copied());
        out.extend(self.hash_blinding.iter().copied());
        out.extend(self.residue_nonce_deps.iter().copied());
        out
    }

    pub fn is_public(&self) -> bool {
        self.ty != Ty::Error
            && self.base == BaseLabel::Public
            && self.affine.is_empty()
            && self.hash_blinding.is_empty()
            && self.residue_nonce_deps.is_empty()
            && !self.has_secret_term
            && !self.has_unblinded_secret_hash
    }

    /// One nonce at coefficient ±1, not in residue, no hash mask, and a genuine secret term.
    pub fn is_affine_masked(&self) -> Option<NonceId> {
        if self.ty == Ty::Error || self.base == BaseLabel::Error {
            return None;
        }
        if !self.hash_blinding.is_empty() {
            return None;
        }
        if self.affine.len() != 1 {
            return None;
        }
        let (id, c) = self.affine.iter().next().unwrap();
        if *c != 1 && *c != -1 {
            return None;
        }
        if self.residue_nonce_deps.contains(id) {
            return None;
        }
        if !self.has_secret_term {
            return None;
        }
        Some(*id)
    }

    /// At least one direct-blinded nonce, no affine term, and a genuine secret term.
    pub fn is_hash_masked(&self) -> Option<BTreeSet<NonceId>> {
        if self.ty == Ty::Error || self.base == BaseLabel::Error {
            return None;
        }
        if self.hash_blinding.is_empty() {
            return None;
        }
        if !self.affine.is_empty() {
            return None;
        }
        if !self.has_secret_term {
            return None;
        }
        Some(self.hash_blinding.clone())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NonceState {
    Unused,
    HashBlinded {
        commitment_binding: usize,
        committed_secrets: Vec<usize>,
    },
    LinearlyConsumed {
        binding_id: usize,
    },
    Revealed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyntheticTag {
    Normal,
    Generator(usize),
    Received {
        sender_role: usize,
        source_binding: usize,
    },
    Knows {
        owner_role: usize,
        owner_binding: usize,
    },
}

#[derive(Debug, Clone)]
pub struct Binding {
    pub id: usize,
    pub name: String,
    pub role: usize, // owning role; usize::MAX for global group generators
    pub kind: BindingKind,
    pub synthetic: SyntheticTag,
    pub flow: Option<Flow>,
    pub derived_from_random: bool,
    pub span: crate::span::Span,
    /// `None` for synthetic bindings.
    pub source: Option<ast::BindingStmt>,
}

struct Role {
    name: String,
    scope: HashMap<String, usize>,
}

struct Group {
    name: String,
}

struct Ctx<'a> {
    proto: &'a Protocol,
    dlog_warnings_disabled: bool,
    in_progress: BTreeSet<usize>,
    diags: Vec<Diagnostic>,
    bindings: Vec<Binding>,
    nonces: Vec<NonceState>,
    groups: Vec<Group>,
    group_generator_by_name: HashMap<String, usize>,
    roles: Vec<Role>,
    roles_by_name: HashMap<String, usize>,
    sent: BTreeSet<(usize, usize)>, // (binding_id, receiver_role) — idempotent re-sends
    send_reveals: HashMap<(usize, usize), bool>, // (binding_id, receiver_role) -> reveal mode
    revealed_secrets: BTreeSet<usize>,
    pending_hash_blinded_warnings: Vec<(Span, String, Vec<usize>)>,
}

/// Diagnostics sorted by span then severity.
pub fn analyze(proto: &Protocol) -> Vec<Diagnostic> {
    let mut ctx = Ctx::new(proto);
    ctx.validate_global();
    ctx.process_roles_and_steps();
    ctx.process_verifies();
    ctx.finish()
}

impl<'a> Ctx<'a> {
    fn new(proto: &'a Protocol) -> Ctx<'a> {
        Ctx {
            proto,
            dlog_warnings_disabled: false,
            in_progress: BTreeSet::new(),
            diags: Vec::new(),
            bindings: Vec::new(),
            nonces: Vec::new(),
            groups: Vec::new(),
            group_generator_by_name: HashMap::new(),
            roles: Vec::new(),
            roles_by_name: HashMap::new(),
            sent: BTreeSet::new(),
            send_reveals: HashMap::new(),
            revealed_secrets: BTreeSet::new(),
            pending_hash_blinded_warnings: Vec::new(),
        }
    }

    fn error(&mut self, message: impl Into<String>, span: crate::span::Span) {
        self.diags.push(Diagnostic::error(message, span));
    }

    fn warning(&mut self, message: impl Into<String>, span: crate::span::Span) {
        self.diags.push(Diagnostic::warning(message, span));
    }

    fn is_poison(&self, flow: &Flow) -> bool {
        flow.ty == Ty::Error || flow.base == BaseLabel::Error
    }

    /// A hoisted `$fn_N` binding from macro expansion; source cannot spell `$` names.
    fn is_expansion_binding(&self, binding_id: usize) -> bool {
        let binding = &self.bindings[binding_id];
        binding.kind == BindingKind::Let
            && binding.synthetic == SyntheticTag::Normal
            && binding.name.starts_with("$fn_")
            && binding.source.is_some()
    }

    /// Follows expansion aliases (`let $fn_N = <ident>`) only; user aliases are not followed.
    fn expansion_alias_root(&self, binding_id: usize) -> usize {
        let mut current = binding_id;
        let mut seen = BTreeSet::new();
        while seen.insert(current) {
            if !self.is_expansion_binding(current) {
                break;
            }
            let Some(source) = self.bindings[current].source.as_ref() else {
                break;
            };
            let ExprKind::Ident(name) = &source.value.kind else {
                break;
            };
            let role = self.bindings[current].role;
            let Some(&target) = self.roles[role].scope.get(name) else {
                break;
            };
            if target == current {
                break;
            }
            current = target;
        }
        current
    }

    /// Literal-zero check for `inv` that looks through expansion bindings only.
    fn is_zero_literal_through_expansion(&self, expr: &Expr, role_idx: usize) -> bool {
        let mut seen = BTreeSet::new();
        self.is_zero_literal_through_expansion_inner(expr, role_idx, &mut seen)
    }

    fn is_zero_literal_through_expansion_inner(
        &self,
        expr: &Expr,
        role_idx: usize,
        seen: &mut BTreeSet<usize>,
    ) -> bool {
        match &expr.kind {
            ExprKind::Int(0) => true,
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr: inner,
            } => self.is_zero_literal_through_expansion_inner(inner, role_idx, seen),
            ExprKind::Ident(name) => {
                let Some(&binding_id) = self.roles[role_idx].scope.get(name) else {
                    return false;
                };
                if !self.is_expansion_binding(binding_id) || !seen.insert(binding_id) {
                    return false;
                }
                let Some(source) = self.bindings[binding_id].source.as_ref() else {
                    return false;
                };
                self.is_zero_literal_through_expansion_inner(&source.value, role_idx, seen)
            }
            _ => false,
        }
    }

    fn alloc_nonce(&mut self) -> NonceId {
        self.nonces.push(NonceState::Unused);
        self.nonces.len() - 1
    }

    fn finish(mut self) -> Vec<Diagnostic> {
        // Hash-blinding warnings fire only for secrets never revealed anywhere.
        for (span, msg, committed_secrets) in self.pending_hash_blinded_warnings.drain(..) {
            let any_unrevealed = committed_secrets
                .iter()
                .any(|id| !self.revealed_secrets.contains(id));
            if any_unrevealed {
                self.diags.push(Diagnostic::warning(msg, span));
            }
        }
        self.diags.sort_by(|a, b| {
            a.span
                .start
                .cmp(&b.span.start)
                .then(a.span.end.cmp(&b.span.end))
                .then(match (a.severity, b.severity) {
                    (Severity::Error, Severity::Error) => std::cmp::Ordering::Equal,
                    (Severity::Error, Severity::Warning) => std::cmp::Ordering::Less,
                    (Severity::Warning, Severity::Error) => std::cmp::Ordering::Greater,
                    (Severity::Warning, Severity::Warning) => std::cmp::Ordering::Equal,
                })
        });
        let mut deduped: Vec<Diagnostic> = Vec::new();
        for d in self.diags {
            if let Some(last) = deduped.last()
                && last.span == d.span
                && last.message == d.message
                && last.severity == d.severity
            {
                continue;
            }
            deduped.push(d);
        }
        deduped
    }
}

pub(crate) fn op_symbol(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Eq => "==",
        BinaryOp::Neq => "!=",
    }
}

fn collect_expr_idents(expr: &Expr, out: &mut Vec<(String, Span)>) {
    match &expr.kind {
        ExprKind::Ident(name) => out.push((name.clone(), expr.span)),
        ExprKind::Qualified { .. } | ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bool(_) => {
        }
        ExprKind::Unary { expr, .. } => collect_expr_idents(expr, out),
        ExprKind::Binary { left, right, .. } => {
            collect_expr_idents(left, out);
            collect_expr_idents(right, out);
        }
        ExprKind::Call { args, .. } => {
            for arg in args {
                collect_expr_idents(arg, out);
            }
        }
    }
}

fn negate_affine(affine: &BTreeMap<NonceId, i64>) -> BTreeMap<NonceId, i64> {
    let mut out = BTreeMap::new();
    for (id, c) in affine {
        if let Some(nc) = c.checked_neg()
            && nc != 0
        {
            out.insert(*id, nc);
        }
    }
    out
}
