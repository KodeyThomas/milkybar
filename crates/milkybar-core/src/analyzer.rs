//! Phase 1 — static analyzer: Role & Knowledge Check, Strict Algebraic Type Check,
//! and Security Flow & Affine [Nonce Hygiene Check.
//!
//! Design: per-role knowledge isolation, poison sentinels (`Ty::Error`, `BaseLabel::Error`),
//! affine `i64` nonce coefficient tracking with `residue_nonce_deps`, strict
//! `public` RHS check, hash-masking with direct-nonce-arg + `committed_secrets`,
//! and the nonce lifecycle `Unused → HashBlinded | LinearlyConsumed → Revealed`.
//!
//! The analysis runs sequentially over the ordered items so that every value is
//! analyzed at the point it is created/used (receiver bindings are registered at
//! the send, nonce states transition at sends, `revealed_secrets` tracks reveal
//! history for the unrevealed-secret warning). Diagnostics from all three
//! logical passes (structural / type / security) are collected and reported
//! together, with cascade suppression on poisoned expressions.

use crate::ast::{self, BinaryOp, BindingKind, Expr, ExprKind, GoalKind, Ident, Protocol, UnaryOp};
use crate::codes;
use crate::span::{Diagnostic, Severity, Span, drop_repeated_unknown_names};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[path = "analyzer_prims.rs"]
mod prims;

/// Identifiers that may NOT be bound, declared, or shadowed by user code.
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

// ---------------------------------------------------------------------------
// Static types & flows
// ---------------------------------------------------------------------------

/// A string is never a value: `compile` (milkybar-proto) has no encoding for one, so `check` and
/// `run` refuse it too rather than accept protocols `compile` rejects.
const STRING_ONLY_AS_TAG: &str =
    "a string literal is only allowed as the tag (first argument) of `hash`/`hash_scalar`";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ty {
    Scalar,
    Point,
    /// `Bytes<N>`; `Bytes` is `Bytes<32>` (WS20 part b).
    Bytes(u32),
    Bool,
    /// An integer below 2^64 with `+ 1` and the orderings (WS20 part b, §3).
    Counter,
    /// A type of a primitive declaration (`E.Key`): the declaration's index in
    /// `Protocol::prims` and the type's name. Each is distinct from every other
    /// type, another declaration's included (WS20 part a, §2).
    Prim(usize, &'static str),
    Error,
}

impl Ty {
    /// `Bytes`, the 32-byte digest and draw.
    pub const BYTES: Ty = Ty::Bytes(32);

    pub fn name(&self) -> Cow<'static, str> {
        match self {
            Ty::Scalar => "Scalar".into(),
            Ty::Point => "Point".into(),
            Ty::Bytes(n) => ast::bytes_type(u64::from(*n)).into(),
            Ty::Bool => "Bool".into(),
            Ty::Counter => "Counter".into(),
            Ty::Prim(_, ty) => (*ty).into(),
            Ty::Error => "Error".into(),
        }
    }

    /// A built-in type; `Bytes<N>` only with `1 <= N <= 65536`.
    fn from_name(name: &str) -> Option<Ty> {
        match name {
            "Scalar" => Some(Ty::Scalar),
            "Point" => Some(Ty::Point),
            "Bool" => Some(Ty::Bool),
            "Counter" => Some(Ty::Counter),
            _ => ast::bytes_width(name)
                .filter(|n| (1..=ast::MAX_BYTES).contains(n))
                .map(|n| Ty::Bytes(n as u32)),
        }
    }

    pub fn is_bytes(&self) -> bool {
        matches!(self, Ty::Bytes(_))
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

/// Expression/binding analysis record. See Section 3.1 of the design doc.
#[derive(Debug, Clone)]
pub struct Flow {
    pub ty: Ty,
    pub base: BaseLabel,
    /// Top-level additive coefficient per nonce (zero-net / overflowed keys are in
    /// `residue_nonce_deps` instead).
    pub affine: BTreeMap<NonceId, i64>,
    /// Every nonce in a NON-affine position (inside secret bindings, multiplication,
    /// `inv`, `hash`, `==`, `!=`, dropped/overflowed affine terms).
    pub residue_nonce_deps: BTreeSet<NonceId>,
    /// NonceIds direct-blinded by a `hash`/`hash_scalar` call (non-empty only for
    /// direct hash-masked flows).
    pub hash_blinding: BTreeSet<NonceId>,
    /// True iff this expression contains a genuine `Secret` term.
    pub has_secret_term: bool,
    /// True iff this expression contains an unblinded deterministic hash of Secret
    /// args (consulted at send/reveal time, never at binding time).
    pub has_unblinded_secret_hash: bool,
    /// `Some(group_id)` iff this Point value IS the declared group generator symbol.
    pub generator: Option<usize>,
    /// Only for hash-masked flows: the binding ids of the secret bindings that were
    /// hashed with the blinded nonce(s).
    pub hash_committed_secrets: Vec<usize>,
    /// True if this value came from a direct `random(Scalar)`/`random(Bytes)` call.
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

    /// Affine-Masked: exactly one nonce at top-level coefficient ±1, nonce not in
    /// residue, no hash-masking, has a genuine secret term (Section 3.1).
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

    /// Hash-Masked: at least one nonce is direct-blinded, no affine, genuine secret.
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

// ---------------------------------------------------------------------------
// Nonce lifecycle
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Binding registry
// ---------------------------------------------------------------------------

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
    /// Source statement — stored for lazy flow computation (None for synthetic).
    pub source: Option<ast::BindingStmt>,
}

// ---------------------------------------------------------------------------
// Roles & groups
// ---------------------------------------------------------------------------

struct Role {
    name: String,
    scope: HashMap<String, usize>, // persistent scope: owned + received + knows imports
}

struct Group {
    name: String,
}

struct Ctx<'a> {
    proto: &'a Protocol,
    dlog_warnings_disabled: bool,
    in_progress: BTreeSet<usize>, // lazy-flow cycle detection (NEW-7)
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
    /// The annotation of the binding whose right-hand side is being analysed,
    /// which `E.dec` and `K.expand` take their result type from.
    annotation: Option<Ident>,
    /// The type of every wire slot of a session so far, in send order.
    wire: Vec<Option<Ty>>,
}

/// Informational notes for `check`: each legacy `group G = Ristretto255;` is an
/// exact, permanent alias of the full declaration. They never affect the exit
/// status, and [`analyze`] does not return them, so `run` and `attack` output
/// stays unchanged.
pub fn alias_notes(proto: &Protocol) -> Vec<Diagnostic> {
    proto
        .groups
        .iter()
        .filter(|g| g.clauses.is_none() && g.curve.name == "Ristretto255")
        .map(|g| {
            Diagnostic::warning(codes::GROUP_ALIAS,
                format!(
                    "`group {} = Ristretto255;` means `group {0} = Ristretto255 encoding ristretto255 hash sha256;`",
                    g.generator.name
                ),
                g.span,
            )
            .with_help("an exact alias, kept permanently; only other groups need the full declaration")
        })
        .collect()
}

/// Warning M0200 for `check`: a protocol with no `group` line and no WS20 declaration still
/// means Ristretto255 + SHA-256 (WS20 part a, phase W). Like [`alias_notes`], [`analyze`] does
/// not return it, so `run` and `attack` output and every verdict stay unchanged.
pub fn default_group_warning(proto: &Protocol) -> Option<Diagnostic> {
    let silent = proto.groups.is_empty() && proto.group_spec.is_none() && !proto.has_ws20_decls();
    silent.then(|| {
        Diagnostic::warning(
            crate::codes::DEFAULT_GROUP,
            "no `group` line: this protocol uses Ristretto255 + SHA-256 by default",
            proto.name.span,
        )
        .with_help("write `group G = Ristretto255;`, an exact alias of the default, before it goes (WS20 part a, phase N)")
    })
}

/// Public entry: analyze a parsed protocol. Returns all diagnostics (errors and
/// warnings), sorted by span then severity.
pub fn analyze(proto: &Protocol) -> Vec<Diagnostic> {
    let mut ctx = Ctx::new(proto);
    ctx.validate_global();
    ctx.check_role_entries();
    ctx.process_roles_and_steps();
    ctx.process_verifies();
    ctx.process_goals();
    ctx.finish()
}

/// The type of every wire slot of one session of a protocol the checker
/// accepts, in send order (the run slot `session * len + i` is slot `i`): the
/// sender's binding type. A delivery is decoded at this type, so a byte
/// string of another width aborts its receiver (`Value::transmit`).
pub fn wire_types(proto: &Protocol) -> Vec<Option<Ty>> {
    let mut ctx = Ctx::new(proto);
    ctx.validate_global();
    ctx.check_role_entries();
    ctx.process_roles_and_steps();
    ctx.wire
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
            annotation: None,
            wire: Vec::new(),
        }
    }

    // Diagnostics helpers --------------------------------------------------

    fn error(&mut self, code: &'static str, message: impl Into<String>, span: crate::span::Span) {
        self.diags.push(Diagnostic::error(code, message, span));
    }

    /// An error in a well-formed protocol: see [`Diagnostic::discipline`].
    fn discipline(
        &mut self,
        code: &'static str,
        message: impl Into<String>,
        span: crate::span::Span,
    ) {
        let mut d = Diagnostic::error(code, message, span);
        d.discipline = true;
        self.diags.push(d);
    }

    fn warning(&mut self, code: &'static str, message: impl Into<String>, span: crate::span::Span) {
        self.diags.push(Diagnostic::warning(code, message, span));
    }

    /// Phase W (WS20 part a, §3.1): a protocol with a WS20 declaration and no `group` line has
    /// no group, so no `Scalar` or `Point`. Reported once, at the first such value.
    fn check_grouped(&mut self, flow: &Flow, span: crate::span::Span) {
        if matches!(flow.ty, Ty::Scalar | Ty::Point)
            && self.proto.groupless()
            && !self
                .diags
                .iter()
                .any(|d| d.code == crate::codes::NO_GROUP_VALUE)
        {
            let d = Diagnostic::error(
                crate::codes::NO_GROUP_VALUE,
                format!(
                    "this protocol has no group, so it has no `{}`",
                    flow.ty.name()
                ),
                span,
            )
            .with_help("a protocol with a WS20 declaration has a group only if it says so: add `group G = Ristretto255;`");
            self.diags.push(d);
        }
    }

    fn is_poison(&self, flow: &Flow) -> bool {
        flow.ty == Ty::Error || flow.base == BaseLabel::Error
    }

    /// True for a hoisted `let $fn_N = ...` binding emitted by macro expansion.
    /// Source code cannot spell names beginning with `$`, so this cannot collide
    /// with a user binding.
    fn is_expansion_binding(&self, binding_id: usize) -> bool {
        let binding = &self.bindings[binding_id];
        binding.kind == BindingKind::Let
            && binding.synthetic == SyntheticTag::Normal
            && binding.name.starts_with("$fn_")
            && binding.source.is_some()
    }

    /// Follow bare-identifier aliases introduced by expansion (`let $fn_N = <ident>`)
    /// back to the first non-synthetic binding, or the first binding whose RHS is
    /// not a bare identifier. User-written aliases are deliberately not followed.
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

    /// Literal-zero check for `inv` that additionally looks through expansion
    /// bindings, so `my_inv(0)` (hoisted to `$fn_0 = 0; inv($fn_0)`) behaves like
    /// hand-expanded `inv(0)`. User-written aliases stay conservative, matching
    /// the analyzer's existing literal-only `inv(0)` rule.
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

    // Validation / phase 1 --------------------------------------------------

    fn validate_global(&mut self) {
        // Groups: one profile from the catalog, shared by every declaration.
        if let Err(d) = self.proto.group_profile() {
            self.diags.push(d);
        }
        for g in &self.proto.groups {
            let gen_name = &g.generator.name;

            if RESERVED_NAMES.contains(&gen_name.as_str()) {
                self.error(
                    codes::RESERVED_NAME,
                    format!("group generator name `{gen_name}` is reserved"),
                    g.generator.span,
                );
                continue;
            }
            if self.groups.iter().any(|g| g.name == *gen_name) {
                self.error(
                    codes::DUPLICATE_NAME,
                    format!("duplicate group generator name `{gen_name}`"),
                    g.generator.span,
                );
                continue;
            }

            let group_id = self.groups.len();
            let generator_binding = self.alloc_global_generator(gen_name, group_id, g);
            self.group_generator_by_name
                .insert(gen_name.clone(), generator_binding);
            self.groups.push(Group {
                name: gen_name.clone(),
            });
        }

        // `attack` collapses differing counts to the largest (attack/declared.rs).
        if let Some(t) = &self.proto.threat
            && let Some(max) = t.sessions.iter().map(|(_, n)| *n).max()
            && t.sessions.iter().any(|(_, n)| *n != max)
        {
            self.diags.push(
                Diagnostic::warning(codes::SESSION_COUNTS,
                    format!("per-role session counts differ; `attack` runs every role for {max} sessions"),
                    t.span,
                )
                .with_help("an ATTACK stands only when it holds under the declared counts, and an agreement whose peer runs fewer sessions cannot HOLD"),
            );
        }

        // Every `after step <name>` names a step (attack README §5.3).
        let threat_steps = self.proto.threat.iter().flat_map(|t| {
            let leaks = t.leaks.iter().filter_map(|l| l.after_step.as_ref());
            leaks.chain(t.corrupt_after.iter().map(|c| &c.after_step))
        });
        let goal_steps = self.proto.goals.iter().filter_map(|g| match &g.kind {
            GoalKind::Secrecy { timed, .. } => timed.as_ref().map(|t| &t.step),
            _ => None,
        });
        for step in threat_steps.chain(goal_steps) {
            if !self.proto.steps.iter().any(|s| s.name.name == step.name) {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown step `{}`", step.name),
                    step.span,
                );
            }
        }

        // Roles
        let mut role_names = HashMap::new();
        for role in &self.proto.roles {
            let name = &role.name.name;
            if RESERVED_NAMES.contains(&name.as_str()) {
                self.error(
                    codes::RESERVED_NAME,
                    format!("role name `{name}` is reserved"),
                    role.name.span,
                );
                continue;
            }
            if role_names.insert(name.clone(), ()).is_some() {
                self.error(
                    codes::DUPLICATE_NAME,
                    format!("duplicate role name `{name}`"),
                    role.name.span,
                );
                continue;
            }
            if self.group_generator_by_name.contains_key(name) {
                self.error(
                    codes::NAME_CLASH,
                    format!("role name `{name}` collides with a group generator"),
                    role.name.span,
                );
                continue;
            }
            let role_id = self.roles.len();
            self.roles_by_name.insert(name.clone(), role_id);
            self.roles.push(Role {
                name: name.clone(),
                scope: HashMap::new(),
            });
        }

        self.validate_prims();

        // Steps: structural uniqueness only
        let mut step_names = HashMap::new();
        for step in &self.proto.steps {
            let name = &step.name.name;
            if RESERVED_NAMES.contains(&name.as_str()) {
                self.error(
                    codes::RESERVED_NAME,
                    format!("step name `{name}` is reserved"),
                    step.name.span,
                );
                continue;
            }
            if step_names.insert(name.clone(), ()).is_some() {
                self.error(
                    codes::DUPLICATE_NAME,
                    format!("duplicate step name `{name}`"),
                    step.name.span,
                );
                continue;
            }
            if self.group_generator_by_name.contains_key(name) {
                self.error(
                    codes::NAME_CLASH,
                    format!("step name `{name}` collides with a group generator"),
                    step.name.span,
                );
                continue;
            }
            if self.roles_by_name.contains_key(name) {
                self.error(
                    codes::NAME_CLASH,
                    format!("step name `{name}` collides with a role name"),
                    step.name.span,
                );
                continue;
            }
        }
    }

    /// What the generator needs of each role's entry functions, checked here so that every
    /// protocol without an ill-formed error compiles: an acting role holds state, and no two
    /// roles generate the same name (`A_step_x` in step `y` and `A` in step `x_step_y` both make
    /// `A_step_x_step_y_0`). The names are a superset of the generator's: each role-level item
    /// may open a setup entry, and each step item one entry per role.
    fn check_role_entries(&mut self) {
        use ast::{LocalStmt, StepItem};
        let p = self.proto;
        let mut owner: HashMap<String, usize> = HashMap::new();
        for (r, role) in p.roles.iter().enumerate() {
            let n = &role.name.name;
            let in_step = |s: &ast::StepDecl| {
                s.items.iter().any(|i| match i {
                    StepItem::RoleBlock(b) => b.role.name == *n,
                    StepItem::Send(s) => s.from.name == *n || s.to.name == *n,
                })
            };
            let items = || p.steps.iter().flat_map(|s| &s.items);
            let binds = items().any(|i| match i {
                StepItem::RoleBlock(b) => {
                    b.role.name == *n && b.stmts.iter().any(|s| matches!(s, LocalStmt::Binding(_)))
                }
                StepItem::Send(s) => s.to.name == *n,
            });
            let verifies = p
                .verifies
                .iter()
                .any(|v| v.role.as_ref().is_some_and(|v| v.name == *n));
            if role.items.is_empty() && !binds && (verifies || p.steps.iter().any(in_step)) {
                self.error(
                    codes::NOT_COMPILABLE,
                    format!("role `{n}` acts but holds no state"),
                    role.name.span,
                );
            }
            let mut names = vec![
                format!("{n}_State"),
                format!("{n}_setup"),
                format!("{n}_verify"),
            ];
            names.extend((1..role.items.len()).map(|i| format!("{n}_setup_{i}")));
            for s in p.steps.iter().filter(|s| in_step(s)) {
                names.extend((0..s.items.len()).map(|i| format!("{n}_step_{}_{i}", s.name.name)));
            }
            let clash = names.into_iter().find_map(|name| match owner.get(&name) {
                Some(&o) if p.roles[o].name.name != *n => Some((name, o)),
                Some(_) => None,
                None => {
                    owner.insert(name, r);
                    None
                }
            });
            if let Some((name, o)) = clash {
                self.error(
                    codes::GENERATED_NAME_CLASH,
                    format!(
                        "role `{n}` may generate the name `{name}`, as role `{}` does; rename the role or the step",
                        p.roles[o].name.name
                    ),
                    role.name.span,
                );
            }
        }
    }

    /// Checks the binding NAME only (reserved/generator-shadow/per-role uniqueness).
    /// Returns true if the name is admissible.
    fn check_binding_name(&mut self, role_idx: usize, stmt: &ast::BindingStmt, site: &str) -> bool {
        let name = stmt.name.name.as_str();
        if RESERVED_NAMES.contains(&name) {
            self.error(
                codes::RESERVED_NAME,
                format!("binding name `{name}` is reserved"),
                stmt.name.span,
            );
            return false;
        }
        if self.group_generator_by_name.contains_key(name) {
            self.error(
                codes::NAME_CLASH,
                format!("binding name `{name}` shadows a global group generator"),
                stmt.name.span,
            );
            return false;
        }
        if self.roles[role_idx].scope.contains_key(name) {
            self.error(
                codes::DUPLICATE_NAME,
                format!(
                    "binding `{name}` already exists in role `{}` ({site})",
                    self.roles[role_idx].name
                ),
                stmt.name.span,
            );
            return false;
        }
        true
    }

    /// Validate a knows stmt: Owner declared, Var declared by Owner (public kind),
    /// no self-knows, no collisions. Registers a synthetic knows-import binding.
    fn check_knows(&mut self, role_idx: usize, knows: &ast::KnowsStmt) {
        let parent_name = self.roles[role_idx].name.clone();
        let owner_name = knows.owner.name.as_str();

        if owner_name == parent_name {
            self.error(
                codes::BAD_KNOWS,
                format!(
                    "self-knows `knows {owner_name}.{}` is not allowed",
                    knows.var.name
                ),
                knows.span,
            );
            return;
        }

        let owner_id = match self.roles_by_name.get(owner_name) {
            Some(&id) => id,
            None => {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown role `{owner_name}` in knows"),
                    knows.owner.span,
                );
                return;
            }
        };

        let var_name = knows.var.name.clone();
        if RESERVED_NAMES.contains(&var_name.as_str()) {
            self.error(
                codes::RESERVED_NAME,
                format!("knows target var `{var_name}` is reserved"),
                knows.var.span,
            );
            return;
        }

        let owner_binding_id = match self.roles[owner_id].scope.get(&var_name) {
            Some(&id) => id,
            None => {
                self.error(codes::UNKNOWN_NAME,
                    format!(
                        "unknown binding `{var_name}` in role `{owner_name}` (knows target must be a binding declared by {owner_name})"
                    ),
                    knows.var.span,
                );
                return;
            }
        };

        let src = &self.bindings[owner_binding_id];
        if src.synthetic != SyntheticTag::Normal {
            self.error(codes::BAD_KNOWS,
                format!(
                    "`knows {}.{var_name}` — `{var_name}` is a knows-imported binding (transitive knows are not allowed)",
                    owner_name
                ),
                knows.var.span,
            );
            return;
        }
        if src.source.as_ref().is_some_and(|b| b.state) {
            self.error(
                codes::BAD_STATE,
                format!(
                    "`knows {owner_name}.{var_name}` — `{var_name}` is a `state` binding, which changes from session to session"
                ),
                knows.var.span,
            );
            return;
        }
        if src.kind != BindingKind::Public {
            self.error(codes::BAD_KNOWS,
                format!(
                    "`knows {}.{var_name}` — `{var_name}` is not a public binding of `{owner_name}`",
                    owner_name
                ),
                knows.var.span,
            );
            return;
        }

        if self.roles[role_idx].scope.contains_key(&var_name) {
            self.error(codes::NAME_CLASH,
                format!(
                    "knows target name `{var_name}` collides with an existing binding in role `{parent_name}`"
                ),
                knows.var.span,
            );
            return;
        }
        if self.group_generator_by_name.contains_key(&var_name) {
            self.error(
                codes::NAME_CLASH,
                format!("knows target name `{var_name}` collides with a group generator"),
                knows.var.span,
            );
            return;
        }

        // Register a synthetic knows-import binding
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.clone(),
            role: role_idx,
            kind: BindingKind::Public, // knows imports are public values (per syntactic check)
            synthetic: SyntheticTag::Knows {
                owner_role: owner_id,
                owner_binding: owner_binding_id,
            },
            flow: None, // derived lazily on first reference
            derived_from_random: false,
            span: knows.var.span,
            source: None,
        });
        self.roles[role_idx].scope.insert(var_name.clone(), id);
    }

    /// Allocate the global generator binding (Public Point, synthetic).
    fn alloc_global_generator(&mut self, name: &str, group_id: usize, g: &ast::GroupDecl) -> usize {
        let id = self.bindings.len();
        let flow = Flow {
            ty: Ty::Point,
            base: BaseLabel::Public,
            affine: BTreeMap::new(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: Some(group_id),
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        };
        self.bindings.push(Binding {
            id,
            name: name.to_string(),
            role: usize::MAX,
            kind: BindingKind::Let,
            synthetic: SyntheticTag::Generator(group_id),
            flow: Some(flow),
            derived_from_random: false,
            span: g.generator.span,
            source: None,
        });
        id
    }

    // Binding flow computation (pass 2) -------------------------------------

    fn process_roles_and_steps(&mut self) {
        // Phase 1a: register role-level bindings (skeletons, lazy flows) — iterate
        // REGISTERED roles only (no duplicate/rejected role items leak into the first
        // role's scope)
        self.register_psks();
        let registered: Vec<usize> = (0..self.roles.len()).collect();
        for role_idx in registered {
            let role_name = self.roles[role_idx].name.clone();
            let role = self
                .proto
                .roles
                .iter()
                .find(|r| r.name.name == role_name)
                .unwrap();
            for item in &role.items {
                if let ast::RoleItem::Binding(b) = item {
                    if b.state && !matches!(b.kind, BindingKind::Secret | BindingKind::Public) {
                        self.error(
                            codes::BAD_STATE,
                            "`state` takes a `secret` or `public` binding",
                            b.span,
                        );
                    }
                    self.register_binding_skeleton(role_idx, b, "role-level");
                }
            }
        }

        // Phase 1b: resolve knows (skeletons + role-level bindings registered now)
        let knows_list: Vec<(usize, ast::KnowsStmt)> = self
            .roles
            .iter()
            .enumerate()
            .flat_map(|(role_idx, _)| {
                let role = self
                    .proto
                    .roles
                    .iter()
                    .find(|r| r.name.name == self.roles[role_idx].name)
                    .unwrap();
                role.items.iter().filter_map(move |item| match item {
                    ast::RoleItem::Knows(k) => Some((role_idx, k.clone())),
                    _ => None,
                })
            })
            .collect();
        for (role_idx, knows) in knows_list {
            self.check_knows(role_idx, &knows);
        }

        // Phase 1b ordering: role-level bindings may only reference same-role
        // bindings / knows imports declared earlier (matches runtime resolution).
        self.check_role_level_ordering();

        // Phase 1c: force all role-level + knows bindings to completion BEFORE
        // steps execute — role-level bindings must only see role-level + knows
        // bindings (NEVER step-local or received bindings).
        let ids: Vec<usize> = self
            .bindings
            .iter()
            .filter(|b| b.flow.is_none())
            .map(|b| b.id)
            .collect();
        for id in ids {
            self.ensure_flow(id);
        }

        // Process steps in declared order (flows computed lazily as needed)
        for step in &self.proto.steps {
            self.process_step(step);
        }

        // Final sweep: compute any remaining uncomputed flows (step-local bindings that
        // were never referenced — strict checks like public-RHS must still fire)
        let ids: Vec<usize> = self
            .bindings
            .iter()
            .filter(|b| b.flow.is_none())
            .map(|b| b.id)
            .collect();
        for id in ids {
            self.ensure_flow(id);
        }
    }

    /// Role-level bindings may only reference same-role role-level bindings or
    /// `knows` imports declared earlier in that role's item list. This matches the
    /// runtime's per-role declaration order: lazy skeleton registration in Phase
    /// 1a would otherwise accept same-role forward references that `milkybar run`
    /// rejects with "circular or unresolved role-level dependency".
    fn check_role_level_ordering(&mut self) {
        let mut errors: Vec<(String, Span)> = Vec::new();
        for role_idx in 0..self.roles.len() {
            let role_name = self.roles[role_idx].name.clone();
            let Some(role) = self.proto.roles.iter().find(|r| r.name.name == role_name) else {
                continue;
            };
            let mut decl_index: HashMap<String, usize> = HashMap::new();
            for (idx, item) in role.items.iter().enumerate() {
                match item {
                    ast::RoleItem::Binding(b) => {
                        if let Some(&id) = self.roles[role_idx].scope.get(&b.name.name) {
                            let binding = &self.bindings[id];
                            if binding.role == role_idx
                                && binding.synthetic == SyntheticTag::Normal
                                && binding.span == b.span
                            {
                                decl_index.insert(b.name.name.clone(), idx);
                            }
                        }
                    }
                    ast::RoleItem::Knows(k) => {
                        if let Some(&id) = self.roles[role_idx].scope.get(&k.var.name) {
                            let binding = &self.bindings[id];
                            if binding.role == role_idx
                                && matches!(binding.synthetic, SyntheticTag::Knows { .. })
                                && binding.span == k.var.span
                            {
                                decl_index.insert(k.var.name.clone(), idx);
                            }
                        }
                    }
                }
            }
            for (idx, item) in role.items.iter().enumerate() {
                let ast::RoleItem::Binding(b) = item else {
                    continue;
                };
                let Some(&id) = self.roles[role_idx].scope.get(&b.name.name) else {
                    continue;
                };
                let binding = &self.bindings[id];
                if binding.role != role_idx
                    || binding.synthetic != SyntheticTag::Normal
                    || binding.span != b.span
                {
                    continue;
                }
                let mut idents = Vec::new();
                collect_expr_idents(&b.value, &mut idents);
                for (ident_name, ident_span) in idents {
                    if let Some(&decl_idx) = decl_index.get(&ident_name)
                        && decl_idx > idx
                    {
                        errors.push((
                                format!(
                                    "forward reference: role-level binding `{}` uses `{ident_name}` before it is declared in role `{role_name}`; bindings and `knows` imports must be declared before use",
                                    b.name.name
                                ),
                                ident_span,
                            ));
                    }
                }
            }
        }
        for (message, span) in errors {
            self.error(codes::CYCLE, message, span);
        }
    }

    fn process_step(&mut self, step: &ast::StepDecl) {
        for item in &step.items {
            match item {
                ast::StepItem::RoleBlock(rb) => self.process_role_block(rb),
                ast::StepItem::Send(s) => self.process_send(s),
            }
        }
    }

    fn process_role_block(&mut self, rb: &ast::RoleBlock) {
        let role_idx = match self.roles_by_name.get(rb.role.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown role `{}` in role block", rb.role.name),
                    rb.role.span,
                );
                return;
            }
        };
        let stmts = &rb.stmts;
        let mut idx = 0;
        let mut set = Vec::new();
        while idx < stmts.len() {
            match &stmts[idx] {
                ast::LocalStmt::Binding(b) => {
                    if b.kind == BindingKind::Let && b.name.name.starts_with("$fn_") {
                        let mut end = idx;
                        while end < stmts.len() {
                            match &stmts[end] {
                                ast::LocalStmt::Binding(next)
                                    if next.kind == BindingKind::Let
                                        && next.name.name.starts_with("$fn_") =>
                                {
                                    end += 1;
                                }
                                _ => break,
                            }
                        }
                        // Hoisted bindings for a `LocalStmt::Assert` are part of the
                        // assertion expression; evaluate them with DLog warnings suppressed
                        // just like the inline hand-expanded expression.
                        if matches!(stmts.get(end), Some(ast::LocalStmt::Assert(_))) {
                            let previous = self.dlog_warnings_disabled;
                            self.dlog_warnings_disabled = true;
                            for stmt in &stmts[idx..end] {
                                if let ast::LocalStmt::Binding(next) = stmt {
                                    self.register_binding(role_idx, next, "step");
                                }
                            }
                            self.dlog_warnings_disabled = previous;
                            idx = end;
                            continue;
                        }
                    }
                    self.register_binding(role_idx, b, "step");
                    idx += 1;
                }
                ast::LocalStmt::Assert(a) => {
                    self.check_local_assert(role_idx, a);
                    idx += 1;
                }
                ast::LocalStmt::Set(st) => {
                    self.check_set(role_idx, st, &mut set);
                    idx += 1;
                }
            }
        }
    }

    /// `set NAME = EXPR;` in a block of `role_idx`: a `state` binding of that role, set once
    /// per block, with a value of its type and a label it allows.
    fn check_set<'s>(&mut self, role_idx: usize, st: &'s ast::SetStmt, set: &mut Vec<&'s str>) {
        let name = st.name.name.as_str();
        let target = self.roles[role_idx].scope.get(name).copied().filter(|&id| {
            let b = &self.bindings[id];
            b.role == role_idx && b.source.as_ref().is_some_and(|s| s.state)
        });
        let Some(id) = target else {
            let role = &self.roles[role_idx].name;
            self.error(
                codes::BAD_SET,
                format!("`set {name}` names no `state` binding of role `{role}`"),
                st.name.span,
            );
            return;
        };
        if set.contains(&name) {
            let msg = format!("`{name}` is set twice in one block");
            self.error(codes::BAD_SET, msg, st.span);
            return;
        }
        set.push(name);
        let want = self.ensure_flow(id);
        let mut flow = self.expr_flow(&st.value, role_idx);
        if self.is_poison(&want) || self.is_poison(&flow) {
            return;
        }
        if want.ty == Ty::Counter && is_int(&st.value) {
            flow.ty = Ty::Counter;
        }
        if flow.ty != want.ty {
            let msg = format!(
                "`set {name}` gives a `{}` to a `{}` binding",
                self.ty_label(flow.ty),
                self.ty_label(want.ty)
            );
            self.error(codes::BAD_SET, msg, st.value.span);
        } else if self.bindings[id].kind == BindingKind::Public && !flow.is_public() {
            let msg = format!("`{name}` is `state public`, so `set` takes only a public value");
            self.error(codes::BAD_SET, msg, st.value.span);
        }
    }

    /// Creates the skeleton binding (name check + scope registration) without
    /// computing the flow. Flow is computed lazily on first reference via `ensure_flow`.
    fn register_binding_skeleton(
        &mut self,
        role_idx: usize,
        stmt: &ast::BindingStmt,
        site: &str,
    ) -> Option<usize> {
        if !self.check_binding_name(role_idx, stmt, site) {
            return None;
        }
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: stmt.name.name.clone(),
            role: role_idx,
            kind: stmt.kind,
            synthetic: SyntheticTag::Normal,
            flow: None,
            derived_from_random: false,
            span: stmt.span,
            source: Some(stmt.clone()),
        });
        self.roles[role_idx]
            .scope
            .insert(stmt.name.name.clone(), id);
        Some(id)
    }

    /// Ensures the binding's flow is computed (lazily) and returns it. On failure,
    /// sets Flow::poison so downstream uses propagate silently (IMP-7).
    fn ensure_flow(&mut self, binding_id: usize) -> Flow {
        if let Some(flow) = self.bindings[binding_id].flow.clone() {
            return flow;
        }
        // NEW-7 cycle detection
        if !self.in_progress.insert(binding_id) {
            self.error(
                codes::CYCLE,
                format!(
                    "cyclic or self-referential binding `{}`",
                    self.bindings[binding_id].name
                ),
                self.bindings[binding_id].span,
            );
            self.bindings[binding_id].flow = Some(Flow::poison());
            return Flow::poison();
        }
        let Binding { source, role, .. } = self.bindings[binding_id].clone();
        if let Some(stmt) = source {
            self.compute_binding_flow(binding_id, role, &stmt);
        } else if let Some(synthetic_flow) = self.compute_synthetic_flow(binding_id) {
            self.bindings[binding_id].flow = Some(synthetic_flow.clone());
        } else {
            self.bindings[binding_id].flow = Some(Flow::poison());
        }
        self.in_progress.remove(&binding_id);
        self.bindings[binding_id]
            .flow
            .clone()
            .unwrap_or_else(Flow::poison)
    }

    /// Computes the flow of a synthetic binding (knows/received).
    fn compute_synthetic_flow(&mut self, binding_id: usize) -> Option<Flow> {
        let synthetic = self.bindings[binding_id].synthetic.clone();
        match synthetic {
            SyntheticTag::Knows { owner_binding, .. } => {
                // Owner flow must exist — compute it if not already (lazy)
                Some(self.ensure_flow(owner_binding))
            }
            SyntheticTag::Received { source_binding, .. } => {
                let src_ty = self.bindings[source_binding]
                    .flow
                    .as_ref()
                    .map(|f| f.ty)
                    .unwrap_or(Ty::Error);
                Some(Flow::public(src_ty))
            }
            _ => None,
        }
    }

    /// Full binding for step-level statements — evaluates the RHS BEFORE inserting the
    /// binding into scope (so self-references report the unknown identifier, NEW-7), then
    /// inserts the (possibly poisoned) binding for later references (IMP-7).
    fn register_binding(
        &mut self,
        role_idx: usize,
        stmt: &ast::BindingStmt,
        site: &str,
    ) -> Option<usize> {
        if !self.check_binding_name(role_idx, stmt, site) {
            return None;
        }
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: stmt.name.name.clone(),
            role: role_idx,
            kind: stmt.kind,
            synthetic: SyntheticTag::Normal,
            flow: None,
            derived_from_random: false,
            span: stmt.span,
            source: Some(stmt.clone()),
        });
        self.compute_binding_flow(id, role_idx, stmt);
        self.roles[role_idx]
            .scope
            .insert(stmt.name.name.clone(), id);
        Some(id)
    }

    /// Computes and stores the binding's flow (general case).
    /// Full binding — skeleton + flow computation, but the caller (step loop) uses this
    /// to also register the binding for later references. Returns the binding id.
    fn compute_binding_flow(
        &mut self,
        binding_id: usize,
        role_idx: usize,
        stmt: &ast::BindingStmt,
    ) {
        // ---- nonce: must be a direct random(...) call ----
        if stmt.kind == BindingKind::Nonce {
            self.compute_nonce_flow(binding_id, stmt);
            return;
        }

        // ---- bare random(...) in RHS: special-cased per binding kind ----
        if self.is_bare_random_call(&stmt.value) {
            self.compute_random_binding_flow(binding_id, stmt);
            return;
        }

        // ---- reject any other random(...) occurrence in the RHS ----
        if self.contains_random(&stmt.value) {
            self.discipline(
                codes::RANDOM_PLACEMENT,
                "bare `random(...)` is only allowed as the direct RHS of a binding",
                stmt.value.span,
            );
            self.bindings[binding_id].flow = Some(Flow::poison());
            return;
        }

        // ---- general case ----
        // `E.dec` and `K.expand` take their type from the annotation of the binding they are
        // the whole right-hand side of.
        self.annotation = stmt.ty.clone().filter(|_| {
            matches!(&stmt.value.kind, ExprKind::Call { callee, .. } if callee.name.contains('.'))
        });
        let mut flow = self.expr_flow(&stmt.value, role_idx);
        self.annotation = None;
        if self.is_poison(&flow) {
            self.bindings[binding_id].flow = Some(Flow::poison());
            return;
        }

        // Binding-kind overrides
        match stmt.kind {
            BindingKind::Secret => {
                // absorption: base Secret, affine killed, nonces retained in residue
                let all_deps = flow.all_nonce_deps();
                flow.base = BaseLabel::Secret;
                flow.affine = BTreeMap::new();
                flow.hash_blinding = BTreeSet::new();
                flow.residue_nonce_deps = all_deps;
                flow.has_secret_term = true;
                flow.generator = None; // NEW-3: never launder generator through Secret
            }
            BindingKind::Public => {
                // strict public check (Pass 3 — errors must not modify the stored flow)
                if !flow.is_public() {
                    self.discipline(codes::SECRET_SENT,
                        "`public` RHS must be strictly public (literals, `x * G`, hashes of public data); nonce/secret-containing values require `let` + a send-site check, or `reveal`",
                        stmt.value.span,
                    );
                    self.bindings[binding_id].flow = Some(Flow::poison());
                    return; // strict failure — poison flow, binding still registered
                }
                flow.base = BaseLabel::Public;
                flow.derived_from_random = false;
            }
            BindingKind::Let => {
                // inherit everything
            }
            BindingKind::Nonce => unreachable!(),
        }

        // Type annotation check
        self.check_type_annotation(&mut flow, stmt);

        self.bindings[binding_id].derived_from_random = flow.derived_from_random;
        self.bindings[binding_id].flow = Some(flow);
    }

    /// Computes the flow of a `nonce` binding — RHS must be a direct random call.
    fn compute_nonce_flow(&mut self, binding_id: usize, stmt: &ast::BindingStmt) {
        let ty = match self.validate_direct_random(&stmt.value) {
            Some(t) => t,
            None => {
                self.discipline(
                    codes::RANDOM_PLACEMENT,
                    "nonce must be initialized directly from `random(Scalar)` or `random(Bytes)`",
                    stmt.span,
                );
                self.bindings[binding_id].flow = Some(Flow::poison());
                return;
            }
        };

        // An AEAD nonce is public: only its uniqueness matters (WS20 part a §3.3).
        if let Ty::Prim(..) = ty {
            let mut flow = Flow {
                derived_from_random: true,
                ..Flow::public(ty)
            };
            self.check_type_annotation(&mut flow, stmt);
            self.bindings[binding_id].derived_from_random = true;
            self.bindings[binding_id].flow = Some(flow);
            return;
        }
        let nonce_id = self.alloc_nonce();
        let mut flow = Flow {
            ty,
            base: BaseLabel::Nonce,
            affine: [(nonce_id, 1i64)].into_iter().collect(),
            residue_nonce_deps: BTreeSet::new(),
            hash_blinding: BTreeSet::new(),
            has_secret_term: false,
            has_unblinded_secret_hash: false,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: true,
        };

        self.check_type_annotation(&mut flow, stmt);
        self.bindings[binding_id].derived_from_random = true;
        self.bindings[binding_id].flow = Some(flow);
    }

    /// Computes the flow of a bare-random-RHS binding (secret/public/let).
    fn compute_random_binding_flow(&mut self, binding_id: usize, stmt: &ast::BindingStmt) {
        let ty = match self.validate_direct_random(&stmt.value) {
            Some(t) => t,
            None => {
                self.bindings[binding_id].flow = Some(Flow::poison());
                return;
            }
        };

        let mut flow = match stmt.kind {
            BindingKind::Secret => Flow {
                ty,
                base: BaseLabel::Secret,
                has_secret_term: true,
                derived_from_random: true,
                ..Flow::public(ty)
            },
            BindingKind::Public | BindingKind::Let => {
                let mut f = Flow::public(ty);
                f.derived_from_random = true;
                f
            }
            BindingKind::Nonce => unreachable!("nonces handled by compute_nonce_flow"),
        };

        self.check_type_annotation(&mut flow, stmt);
        self.bindings[binding_id].derived_from_random = true;
        self.bindings[binding_id].flow = Some(flow);
    }

    fn validate_direct_random(&mut self, value: &Expr) -> Option<Ty> {
        // Must be Call("random", [Ident("Scalar"|"Bytes")])
        if let ExprKind::Call { callee, args } = &value.kind {
            if callee.name != "random" {
                return None; // not random — caller handles
            }
            if args.len() != 1 {
                self.error(
                    codes::ARITY,
                    "random() takes exactly one argument: the type name (`Scalar` or `Bytes`)",
                    value.span,
                );
                return None;
            }
            match &args[0].kind {
                ExprKind::Ident(s) if s.contains('.') => {
                    let ty = self.prim_random_ty(s, args[0].span);
                    (ty != Ty::Error).then_some(ty)
                }
                ExprKind::Ident(s) if s == "Scalar" => Some(Ty::Scalar),
                ExprKind::Ident(s) if ast::bytes_width(s).is_some() => {
                    match self.bytes_ty(s, args[0].span)? {
                        Ty::Bytes(n) if n > 64 => {
                            self.error(
                                codes::WIDE_DRAW,
                                format!("`random({s})` draws more than 64 bytes"),
                                args[0].span,
                            );
                            None
                        }
                        ty => Some(ty),
                    }
                }
                ExprKind::Ident(s) => {
                    self.error(
                        codes::UNKNOWN_TYPE,
                        format!("random() argument must be `Scalar` or `Bytes`, got `{s}`"),
                        args[0].span,
                    );
                    None
                }
                _ => {
                    self.error(
                        codes::UNKNOWN_TYPE,
                        "random() argument must be the type name `Scalar` or `Bytes`",
                        args[0].span,
                    );
                    None
                }
            }
        } else {
            None
        }
    }

    /// The type a `Bytes<N>` name denotes, or M0221 when `N` is out of range.
    fn bytes_ty(&mut self, name: &str, span: Span) -> Option<Ty> {
        let ty = Ty::from_name(name);
        if ty.is_none() {
            self.error(
                codes::BYTES_WIDTH,
                format!(
                    "`{name}` is not a byte-string type: the width is 1 to {}",
                    ast::MAX_BYTES
                ),
                span,
            );
        }
        ty
    }

    fn is_bare_random_call(&self, value: &Expr) -> bool {
        matches!(
            &value.kind,
            ExprKind::Call { callee, .. } if callee.name == "random"
        )
    }

    fn check_type_annotation(&mut self, flow: &mut Flow, stmt: &ast::BindingStmt) {
        if let Some(ann) = &stmt.ty {
            let ann_ty = self.ty_of_name(&ann.name);
            if ann_ty == Ty::Error && ast::bytes_width(&ann.name).is_some() {
                self.bytes_ty(&ann.name, ann.span);
                *flow = Flow::poison();
                return;
            }
            if ann_ty == Ty::Error {
                self.error(codes::UNKNOWN_TYPE,
                    format!(
                        "unknown type annotation `{}` (expected `Scalar`, `Point`, `Bytes`, or `Bool`)",
                        ann.name
                    ),
                    ann.span,
                );
                return;
            }
            if ann_ty == Ty::Counter && flow.ty == Ty::Scalar && is_int(&stmt.value) {
                flow.ty = Ty::Counter;
                return;
            }
            if flow.ty != Ty::Error && ann_ty != flow.ty {
                let message = format!(
                    "type annotation `{}` conflicts with the inferred type `{}`",
                    ann.name,
                    self.ty_label(flow.ty)
                );
                match ann_ty.is_bytes() && flow.ty.is_bytes() {
                    true => self.error(codes::BYTES_MISMATCH, message, ann.span),
                    false => self.error(codes::TYPE_MISMATCH, message, ann.span),
                }
                *flow = Flow::poison();
            }
        }
    }

    /// The owning role and its declared session count, when the nonce is bound at
    /// role level (drawn once, shared by every session) and that role runs more
    /// than one session.
    fn nonce_shared_by_sessions(&self, nonce_id: NonceId) -> Option<(String, u32)> {
        let binding = self.bindings.iter().find(|b| {
            b.kind == BindingKind::Nonce
                && b.flow
                    .as_ref()
                    .is_some_and(|f| f.affine.contains_key(&nonce_id))
        })?;
        let role = &self.roles.get(binding.role)?.name;
        let (_, sessions) = self
            .proto
            .threat
            .as_ref()?
            .sessions
            .iter()
            .find(|(r, _)| r.name == *role)?;
        let role_level = self.proto.roles.iter().any(|r| {
            r.name.name == *role
                && r.items.iter().any(|item| {
                    matches!(item, ast::RoleItem::Binding(stmt) if binding.source.as_ref() == Some(stmt))
                })
        });
        (role_level && *sessions > 1).then(|| (role.clone(), *sessions))
    }

    /// Name of the binding that owns a nonce (for diagnostics).
    fn nonce_binding_name(&self, nonce_id: NonceId) -> String {
        for b in &self.bindings {
            if b.kind == BindingKind::Nonce
                && let Some(flow) = &b.flow
                && flow.affine.contains_key(&nonce_id)
            {
                return b.name.clone();
            }
        }
        for b in &self.bindings {
            if let Some(flow) = &b.flow
                && flow.affine.contains_key(&nonce_id)
            {
                return b.name.clone();
            }
        }
        format!("nonce#{nonce_id}")
    }

    // Expressions -----------------------------------------------------------

    fn contains_random(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Call { callee, args } => {
                callee.name == "random" || args.iter().any(|a| self.contains_random(a))
            }
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.contains_random(expr)
            }
            ExprKind::Binary { left, right, .. } => {
                self.contains_random(left) || self.contains_random(right)
            }
            ExprKind::Qualified { .. }
            | ExprKind::Ident(_)
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bytes(_)
            | ExprKind::Bool(_) => false,
        }
    }

    fn contains_qualified(&self, expr: &Expr) -> bool {
        match &expr.kind {
            ExprKind::Qualified { .. } => true,
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.contains_qualified(expr)
            }
            ExprKind::Binary { left, right, .. } => {
                self.contains_qualified(left) || self.contains_qualified(right)
            }
            ExprKind::Call { args, .. } => args.iter().any(|a| self.contains_qualified(a)),
            _ => false,
        }
    }

    fn expr_flow(&mut self, expr: &Expr, role_idx: usize) -> Flow {
        let flow = self.expr_flow_inner(expr, role_idx);
        self.check_grouped(&flow, expr.span);
        flow
    }

    fn expr_flow_inner(&mut self, expr: &Expr, role_idx: usize) -> Flow {
        match &expr.kind {
            ExprKind::Int(_) => Flow::public(Ty::Scalar),
            ExprKind::String(_) => {
                self.error(codes::NOT_ALLOWED_HERE, STRING_ONLY_AS_TAG, expr.span);
                Flow::poison()
            }
            ExprKind::Bytes(b) => self.flow_literal(b, expr.span),
            ExprKind::Slice {
                expr: inner,
                start,
                end,
            } => {
                let f = self.expr_flow(inner, role_idx);
                self.flow_slice(f, *start, *end, expr.span)
            }
            ExprKind::Bool(_) => Flow::public(Ty::Bool),
            ExprKind::Ident(name) => {
                // global generator?
                if let Some(&gen_binding) = self.group_generator_by_name.get(name) {
                    let binding = &self.bindings[gen_binding];
                    let flow = binding
                        .flow
                        .clone()
                        .unwrap_or_else(|| Flow::public(Ty::Point));
                    // recompute the generator symbol (the clone already carries it)
                    return flow;
                }
                match self.roles[role_idx].scope.get(name) {
                    Some(&binding_id) => self.ensure_flow(binding_id),
                    None => {
                        self.error(
                            codes::UNKNOWN_NAME,
                            format!("unknown identifier `{name}`"),
                            expr.span,
                        );
                        Flow::poison()
                    }
                }
            }
            ExprKind::Qualified { .. } => {
                self.error(
                    codes::NOT_ALLOWED_HERE,
                    "qualified `Role.var` references are only allowed in a global `verify` block",
                    expr.span,
                );
                Flow::poison()
            }
            ExprKind::Unary { op, expr } => {
                let inner = self.expr_flow(expr, role_idx);
                if self.is_poison(&inner) {
                    return Flow::poison();
                }
                match op {
                    UnaryOp::Neg => {
                        if inner.ty != Ty::Scalar && inner.ty != Ty::Point {
                            self.error(
                                codes::TYPE_MISMATCH,
                                format!(
                                    "unary `-` requires a `Scalar` or `Point` operand, found `{}`",
                                    inner.ty.name()
                                ),
                                expr.span,
                            );
                            return Flow::poison();
                        }
                        Flow {
                            ty: inner.ty,
                            base: inner.base,
                            affine: negate_affine(&inner.affine, &inner.residue_nonce_deps),
                            residue_nonce_deps: {
                                let mut r = inner.residue_nonce_deps.clone();
                                r.extend(inner.affine.keys().copied().filter(|id| {
                                    // any affine key that overflowed the negation goes to residue
                                    inner
                                        .affine
                                        .get(id)
                                        .map(|c| c.checked_neg().is_none())
                                        .unwrap_or(false)
                                }));
                                r
                            },
                            hash_blinding: BTreeSet::new(),
                            has_secret_term: inner.has_secret_term,
                            has_unblinded_secret_hash: inner.has_unblinded_secret_hash,
                            generator: None, // NEW-3: never launder generator through negation
                            hash_committed_secrets: Vec::new(),
                            derived_from_random: inner.derived_from_random,
                        }
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lf = self.expr_flow(left, role_idx);
                let rf = self.expr_flow(right, role_idx);
                self.flow_binary(*op, &lf, &rf, expr)
            }
            ExprKind::Call { callee, args } => self.flow_call(callee, args, expr, role_idx),
        }
    }

    /// A byte literal: a public constant of its length.
    fn flow_literal(&mut self, b: &[u8], span: Span) -> Flow {
        match self.bytes_ty(&ast::bytes_type(b.len() as u64), span) {
            Some(ty) => Flow::public(ty),
            None => Flow::poison(),
        }
    }

    /// `b[start..end]`: the label of `b`, with every nonce it holds in a
    /// non-affine position.
    fn flow_slice(&mut self, inner: Flow, start: u64, end: u64, span: Span) -> Flow {
        if self.is_poison(&inner) {
            return Flow::poison();
        }
        let Ty::Bytes(n) = inner.ty else {
            self.error(
                codes::BAD_SLICE,
                format!(
                    "only a byte string can be sliced, found `{}`",
                    inner.ty.name()
                ),
                span,
            );
            return Flow::poison();
        };
        if start >= end || end > u64::from(n) {
            self.error(
                codes::BAD_SLICE,
                format!("slice `[{start}..{end}]` is not within `Bytes<{n}>`: it needs `{start} < {end} <= {n}`"),
                span,
            );
            return Flow::poison();
        }
        let mut residue = inner.residue_nonce_deps;
        residue.extend(inner.affine.keys().copied());
        residue.extend(inner.hash_blinding.iter().copied());
        Flow {
            ty: Ty::Bytes((end - start) as u32),
            base: match inner.base {
                BaseLabel::Nonce => BaseLabel::Secret,
                other => other,
            },
            residue_nonce_deps: residue,
            has_secret_term: inner.has_secret_term,
            has_unblinded_secret_hash: inner.has_unblinded_secret_hash,
            ..Flow::public(Ty::Bytes((end - start) as u32))
        }
    }

    fn flow_binary(&mut self, op: BinaryOp, lf: &Flow, rf: &Flow, expr: &Expr) -> Flow {
        // Poison propagation check — earlier operand errors already emitted
        if self.is_poison(lf) || self.is_poison(rf) {
            return Flow::poison();
        }
        // An integer literal next to a `Counter` is a `Counter`.
        let ExprKind::Binary { left, right, .. } = &expr.kind else {
            unreachable!("flow_binary is called on a binary expression")
        };
        let (mut lf, mut rf) = (lf.clone(), rf.clone());
        if lf.ty == Ty::Counter && rf.ty == Ty::Scalar && is_int(right) {
            rf.ty = Ty::Counter;
        }
        if rf.ty == Ty::Counter && lf.ty == Ty::Scalar && is_int(left) {
            lf.ty = Ty::Counter;
        }
        let (lf, rf) = (&lf, &rf);
        let counter = lf.ty == Ty::Counter || rf.ty == Ty::Counter;
        let increment =
            op == BinaryOp::Add && lf.ty == Ty::Counter && matches!(right.kind, ExprKind::Int(1));
        let ordered = lf.ty == Ty::Counter && rf.ty == Ty::Counter;
        if (counter || op.is_order())
            && !increment
            && !(ordered && (op.is_order() || matches!(op, BinaryOp::Eq | BinaryOp::Neq)))
        {
            self.error(
                codes::COUNTER_OP,
                format!(
                    "`{}` on `{}` and `{}`: a `Counter` allows only `c + 1`, and `==`, `!=`, `<`, `<=`, `>`, `>=` between `Counter`s",
                    op_symbol(op),
                    self.ty_label(lf.ty),
                    self.ty_label(rf.ty)
                ),
                expr.span,
            );
            return Flow::poison();
        }

        // Type rules
        let ty = match op {
            BinaryOp::Add if increment => Ty::Counter,
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => Ty::Bool,
            BinaryOp::Add | BinaryOp::Sub => {
                if lf.ty == Ty::Scalar && rf.ty == Ty::Scalar {
                    Ty::Scalar
                } else if lf.ty == Ty::Point && rf.ty == Ty::Point {
                    Ty::Point
                } else if lf.ty.is_bytes() && rf.ty.is_bytes() {
                    self.error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "type mismatch: `{}` is not defined for Bytes",
                            op_symbol(op)
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                } else {
                    self.error(codes::TYPE_MISMATCH,
                        format!(
                            "type mismatch: `{}` requires both sides to be `Scalar` or both `Point`, found `{}` and `{}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
            BinaryOp::Mul => {
                if lf.ty == Ty::Scalar && rf.ty == Ty::Scalar {
                    Ty::Scalar
                } else if (lf.ty == Ty::Scalar && rf.ty == Ty::Point)
                    || (lf.ty == Ty::Point && rf.ty == Ty::Scalar)
                {
                    Ty::Point
                } else {
                    self.error(codes::TYPE_MISMATCH,
                        format!(
                            "type mismatch: `{}` is valid for `Scalar * Scalar` or `Scalar * Point`, found `{} * {}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
            BinaryOp::Concat => match (lf.ty, rf.ty) {
                (Ty::Bytes(a), Ty::Bytes(b)) if u64::from(a + b) <= ast::MAX_BYTES => {
                    Ty::Bytes(a + b)
                }
                (Ty::Bytes(a), Ty::Bytes(b)) => {
                    self.error(
                        codes::BYTES_MISMATCH,
                        format!(
                            "`++` makes `Bytes<{}>`, wider than the limit of {}",
                            a + b,
                            ast::MAX_BYTES
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
                (l, r) => {
                    self.error(
                        codes::BYTES_MISMATCH,
                        format!(
                            "type mismatch: `++` joins two byte strings, found `{}` and `{}`",
                            self.ty_label(l),
                            self.ty_label(r)
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            },
            BinaryOp::Eq | BinaryOp::Neq
                if lf.ty.is_bytes() && rf.ty.is_bytes() && lf.ty != rf.ty =>
            {
                self.error(
                    codes::BYTES_MISMATCH,
                    format!(
                        "type mismatch: `{}` compares byte strings of one width, found `{}` and `{}`",
                        op_symbol(op),
                        lf.ty.name(),
                        rf.ty.name()
                    ),
                    expr.span,
                );
                return Flow::poison();
            }
            BinaryOp::Eq | BinaryOp::Neq => {
                if lf.ty == rf.ty && lf.ty != Ty::Error {
                    Ty::Bool
                } else {
                    self.error(codes::TYPE_MISMATCH,
                        format!(
                            "type mismatch: `{}` requires both sides to be the same comparable type (`Scalar`, `Point`, `Bytes`, or `Bool`), found `{}` and `{}`",
                        op_symbol(op),
                            lf.ty.name(),
                            rf.ty.name()
                        ),
                        expr.span,
                    );
                    return Flow::poison();
                }
            }
        };

        // Poison propagation check — earlier operand errors already emitted
        if self.is_poison(lf) || self.is_poison(rf) {
            return Flow::poison();
        }

        // Generator carve-out (Scalar Op Point / Point Op Scalar)
        if op == BinaryOp::Mul {
            let (scalar_side, point_side) = if lf.ty == Ty::Point {
                (rf, lf)
            } else {
                (lf, rf)
            };
            if point_side.generator.is_some() {
                // Public Point — DLog carve-out. Clears nonce_deps, does not spend nonces.
                //
                // Low-entropy DLog advisory warning (A-2) — warn when the scalar is a
                // genuine Secret that was not derived from random(Scalar).
                if scalar_side.base == BaseLabel::Secret
                    && !scalar_side.derived_from_random
                    && !self.dlog_warnings_disabled
                {
                    self.warning(codes::LOW_ENTROPY_DLOG,
                        "secret used in a DLog carve-out (`scalar * generator`) was not derived from `random(Scalar)` — at most public keys of high-entropy secrets are safe to expose (A-2)",
                        expr.span,
                    );
                }
                return Flow {
                    ty: Ty::Point,
                    base: BaseLabel::Public,
                    affine: BTreeMap::new(),
                    residue_nonce_deps: BTreeSet::new(),
                    hash_blinding: BTreeSet::new(),
                    has_secret_term: false,
                    has_unblinded_secret_hash: false,
                    generator: None,
                    hash_committed_secrets: Vec::new(),
                    derived_from_random: false,
                };
            }
        }

        let base = join_base(lf.base, rf.base);

        // Affine/residual bookkeeping
        let mut affine = BTreeMap::new();
        let mut residue = lf.residue_nonce_deps.clone();
        residue.extend(rf.residue_nonce_deps.iter().copied());

        match op {
            BinaryOp::Add | BinaryOp::Sub => {
                // Scalar-only affine combination
                let neg_right = op == BinaryOp::Sub;
                let mut rhs_affine = rf.affine.clone();
                if neg_right {
                    let mut negated = BTreeMap::new();
                    for (id, c) in rf.affine.iter() {
                        match c.checked_neg() {
                            Some(nc) => {
                                negated.insert(*id, nc);
                            }
                            None => {
                                residue.insert(*id);
                            }
                        }
                    }
                    rhs_affine = negated;
                }
                let mut all_keys: BTreeSet<NonceId> = BTreeSet::new();
                all_keys.extend(lf.affine.keys().copied());
                all_keys.extend(rhs_affine.keys().copied());
                for id in all_keys {
                    let l = lf.affine.get(&id).copied().unwrap_or(0);
                    let r = rhs_affine.get(&id).copied().unwrap_or(0);
                    match l.checked_add(r) {
                        Some(sum) if sum != 0 => {
                            affine.insert(id, sum);
                        }
                        _ => {
                            residue.insert(id);
                        }
                    }
                }
                // Hash-blinding is killed (every operator), keys already in residue
            }
            BinaryOp::Mul | BinaryOp::Concat => {
                // Scalar×Scalar: affine killed. Every nonce (affine/residue/hash) in
                // either operand lands in the result's residue. `++` is the same.
                affine = BTreeMap::new();
                residue.extend(lf.affine.keys().copied());
                residue.extend(rf.affine.keys().copied());
                residue.extend(lf.hash_blinding.iter().copied());
                residue.extend(rf.hash_blinding.iter().copied());
            }
            BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => {
                affine = BTreeMap::new();
                residue.extend(lf.affine.keys().copied());
                residue.extend(rf.affine.keys().copied());
                residue.extend(lf.hash_blinding.iter().copied());
                residue.extend(rf.hash_blinding.iter().copied());
            }
        }

        Flow {
            ty,
            base,
            affine,
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: lf.has_secret_term || rf.has_secret_term,
            has_unblinded_secret_hash: lf.has_unblinded_secret_hash || rf.has_unblinded_secret_hash,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }

    /// Recursively collect the binding ids referenced anywhere in `expr` whose
    /// stored flow has genuine secret content. Identity aliases (`let y = x`)
    /// are normalized to the binding they alias, so hashing an alias tracks the
    /// underlying secret; derived bindings (`let z = x + y`) remain their own
    /// committed binding. Expansion bindings (`$fn_N`) are transparent: record the
    /// underlying user secret bindings instead of the unnameable hygienic binding.
    fn collect_secret_binding_ids(&self, expr: &Expr, role_idx: usize, out: &mut Vec<usize>) {
        let mut seen_expansion = BTreeSet::new();
        self.collect_secret_binding_ids_inner(expr, role_idx, out, &mut seen_expansion);
    }

    fn collect_secret_binding_ids_inner(
        &self,
        expr: &Expr,
        role_idx: usize,
        out: &mut Vec<usize>,
        seen_expansion: &mut BTreeSet<usize>,
    ) {
        match &expr.kind {
            ExprKind::Ident(name) => {
                if let Some(&binding_id) = self.roles[role_idx].scope.get(name) {
                    let root = self.identity_alias_root(binding_id);
                    let has_secret = self.bindings[root]
                        .flow
                        .as_ref()
                        .map(|f| f.has_secret_term)
                        .unwrap_or(false);
                    if has_secret {
                        if self.is_expansion_binding(root) {
                            if seen_expansion.insert(root)
                                && let Some(source) = &self.bindings[root].source
                            {
                                self.collect_secret_binding_ids_inner(
                                    &source.value,
                                    role_idx,
                                    out,
                                    seen_expansion,
                                );
                            }
                            return;
                        }
                        if !out.contains(&root) {
                            out.push(root);
                        }
                    }
                }
            }
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {}
            ExprKind::Qualified { .. } => {}
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
                self.collect_secret_binding_ids_inner(expr, role_idx, out, seen_expansion);
            }
            ExprKind::Binary {
                op: crate::ast::BinaryOp::Mul,
                left,
                right,
            } => {
                // DLog carve-out (`x * G` / `G * x`): the result is Public — secrets
                // nested inside it are NOT committed by this hash (NEW-2). Detect the
                // carve-out via the operand's evaluated flow.generator rather than its
                // identifier name so generator aliases are handled too.
                let left_is_gen = self.expr_has_generator_flow(left, role_idx);
                let right_is_gen = self.expr_has_generator_flow(right, role_idx);
                if !left_is_gen && !right_is_gen {
                    self.collect_secret_binding_ids_inner(left, role_idx, out, seen_expansion);
                    self.collect_secret_binding_ids_inner(right, role_idx, out, seen_expansion);
                }
            }
            ExprKind::Binary { left, right, .. } => {
                self.collect_secret_binding_ids_inner(left, role_idx, out, seen_expansion);
                self.collect_secret_binding_ids_inner(right, role_idx, out, seen_expansion);
            }
            ExprKind::Call { args, .. } => {
                for arg in args {
                    self.collect_secret_binding_ids_inner(arg, role_idx, out, seen_expansion);
                }
            }
        }
    }

    /// Follow identity aliases (`let y = x`, where the entire RHS is another
    /// binding name) to the binding whose value they alias. Revealing an alias
    /// reveals the aliased value; revealing an arbitrary derived expression such
    /// as `z = x + y` does not reveal its inputs. Expansion-generated `$fn_*`
    /// bindings are transparent, but a user-written derived binding such as
    /// `let y = tweak(x)` stays the alias root (`y`) rather than leaking out to
    /// `$fn_*`; only an inline expansion temporary may be returned and unwrapped.
    fn identity_alias_root(&self, binding_id: usize) -> usize {
        let mut current = binding_id;
        let mut last_non_expansion = None;
        let mut seen = BTreeSet::new();
        while seen.insert(current) {
            let binding = &self.bindings[current];
            if !self.is_expansion_binding(current) {
                last_non_expansion = Some(current);
            }
            if binding.kind != BindingKind::Let {
                break;
            }
            let Some(source) = &binding.source else {
                break;
            };
            let ExprKind::Ident(name) = &source.value.kind else {
                break;
            };
            let Some(&target) = self.roles[binding.role].scope.get(name) else {
                break;
            };
            if target == current {
                break;
            }
            current = target;
        }
        last_non_expansion.unwrap_or(current)
    }

    /// `Flow::generator` is only ever carried by an identifier resolving to the
    /// generator symbol (and `let`/`public` aliases of it); operators and calls
    /// clear the flag, so checking the resolved identifier's flow mirrors
    /// `flow.generator.is_some()` for an operand expression.
    fn expr_has_generator_flow(&self, expr: &Expr, role_idx: usize) -> bool {
        let ExprKind::Ident(name) = &expr.kind else {
            return false;
        };
        if let Some(&gen_binding) = self.group_generator_by_name.get(name) {
            return self.bindings[gen_binding]
                .flow
                .as_ref()
                .map(|f| f.generator.is_some())
                .unwrap_or(false);
        }
        match self.roles[role_idx].scope.get(name) {
            Some(&binding_id) => self.bindings[binding_id]
                .flow
                .as_ref()
                .map(|f| f.generator.is_some())
                .unwrap_or(false),
            None => false,
        }
    }

    fn mark_revealed(&mut self, binding_id: usize) {
        let root = self.identity_alias_root(binding_id);
        self.revealed_secrets.insert(binding_id);
        self.revealed_secrets.insert(root);
    }

    // Builtin calls ---------------------------------------------------------

    fn flow_call(
        &mut self,
        callee: &ast::Ident,
        args: &[Expr],
        expr: &Expr,
        role_idx: usize,
    ) -> Flow {
        match callee.name.as_str() {
            "inv" => self.flow_inv(args, expr, role_idx),
            "hash" | "hash_scalar" => self.flow_hash(callee, args, expr, role_idx),
            "be_bytes" => {
                let arg = (args.len() == 1).then(|| self.expr_flow(&args[0], role_idx));
                self.flow_be_bytes(arg, expr)
            }
            name if name.contains('.') => self.flow_prim(callee, args, expr, role_idx),
            "random" => {
                self.discipline(
                    codes::RANDOM_PLACEMENT,
                    "bare `random(...)` is only allowed as the direct RHS of a binding",
                    expr.span,
                );
                Flow::poison()
            }
            other => {
                self.error(codes::UNKNOWN_NAME,
                    format!(
                        "unknown builtin `{other}` (expected `random`, `hash`, `hash_scalar`, or `inv`)"
                    ),
                    callee.span,
                );
                Flow::poison()
            }
        }
    }

    /// `be_bytes(c)`: a `Counter`'s 8 big-endian bytes, with its label.
    fn flow_be_bytes(&mut self, arg: Option<Flow>, expr: &Expr) -> Flow {
        match arg {
            Some(f) if self.is_poison(&f) => Flow::poison(),
            Some(f) if f.ty == Ty::Counter => Flow {
                ty: Ty::Bytes(8),
                derived_from_random: false,
                ..f
            },
            _ => {
                let msg = "`be_bytes` takes one `Counter`";
                self.error(codes::COUNTER_OP, msg, expr.span);
                Flow::poison()
            }
        }
    }

    fn flow_inv(&mut self, args: &[Expr], expr: &Expr, role_idx: usize) -> Flow {
        if args.len() != 1 {
            self.error(
                codes::ARITY,
                format!("`inv` expects exactly 1 argument, got {}", args.len()),
                expr.span,
            );
            return Flow::poison();
        }
        // static inv(0) check — unroll arbitrary unary Neg layers (and look through
        // expansion bindings so `my_inv(0)` matches hand-expanded `inv(0)`)
        if self.is_zero_literal_through_expansion(&args[0], role_idx) {
            self.discipline(
                codes::INV_ZERO,
                "inv(0) is not allowed (division by zero in the group)",
                args[0].span,
            );
            return Flow::poison();
        }
        let arg_flow = self.expr_flow(&args[0], role_idx);
        if self.is_poison(&arg_flow) {
            return Flow::poison();
        }
        if arg_flow.ty != Ty::Scalar {
            self.error(
                codes::TYPE_MISMATCH,
                format!(
                    "`inv` expects a Scalar argument, found `{}`",
                    arg_flow.ty.name()
                ),
                args[0].span,
            );
            return Flow::poison();
        }

        let mut residue = arg_flow.residue_nonce_deps.clone();
        for id in arg_flow.affine.keys() {
            residue.insert(*id);
        }
        residue.extend(arg_flow.hash_blinding.iter().copied());

        Flow {
            ty: Ty::Scalar,
            base: match arg_flow.base {
                BaseLabel::Nonce => BaseLabel::Secret,
                other => other,
            },
            affine: BTreeMap::new(),
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: arg_flow.has_secret_term,
            has_unblinded_secret_hash: arg_flow.has_unblinded_secret_hash,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: arg_flow.derived_from_random,
        }
    }

    fn flow_hash(
        &mut self,
        callee: &ast::Ident,
        args: &[Expr],
        expr: &Expr,
        role_idx: usize,
    ) -> Flow {
        let is_scalar_hash = callee.name == "hash_scalar";
        let ty = if is_scalar_hash {
            Ty::Scalar
        } else {
            Ty::BYTES
        };

        if args.len() < 2 {
            self.error(
                codes::HASH_ARGS,
                format!(
                    "`{}` expects a tag and at least one payload argument",
                    callee.name
                ),
                expr.span,
            );
            return Flow::poison();
        }

        // tag must be a string literal
        let tag = match &args[0].kind {
            ExprKind::String(s) => s.clone(),
            _ => {
                self.error(
                    codes::HASH_ARGS,
                    format!("`{}` tag must be a string literal (non-empty)", callee.name),
                    args[0].span,
                );
                return Flow::poison();
            }
        };
        if tag.is_empty() {
            self.error(
                codes::HASH_ARGS,
                format!("`{}` tag must be non-empty", callee.name),
                args[0].span,
            );
            return Flow::poison();
        }

        // payload args must each be Scalar | Point | Bytes
        let mut arg_flows = Vec::new();
        for arg in &args[1..] {
            let f = self.expr_flow(arg, role_idx);
            if self.is_poison(&f) {
                return Flow::poison();
            }
            if !matches!(
                f.ty,
                Ty::Scalar | Ty::Point | Ty::Bytes(_) | Ty::Counter | Ty::Prim(..)
            ) {
                self.error(
                    codes::HASH_ARGS,
                    format!(
                        "`{}` payload arguments must be `Scalar`, `Point`, `Bytes` or `Counter`, found `{}`",
                        callee.name,
                        f.ty.name()
                    ),
                    arg.span,
                );
                return Flow::poison();
            }
            arg_flows.push(f);
        }

        // Direct-nonce rule: an arg is a direct nonce binding (Ident of a
        // BindingKind::Nonce binding) whose nonce is Unused.
        let mut blinded_nonces: BTreeSet<NonceId> = BTreeSet::new();
        let mut committed_secrets: Vec<usize> = Vec::new();
        let mut any_direct_nonce_arg = false;

        for (arg, f) in args[1..].iter().zip(arg_flows.iter()) {
            // direct nonce binding?
            if let ExprKind::Ident(var_name) = &arg.kind
                && let Some(&binding_id) = self.roles[role_idx].scope.get(var_name)
            {
                let direct_id = self.expansion_alias_root(binding_id);
                let binding = &self.bindings[direct_id];
                if binding.kind == BindingKind::Nonce
                    && let Some(nonce_id) = binding
                        .flow
                        .as_ref()
                        .and_then(|fl| fl.affine.keys().next().copied())
                {
                    // Include ALL direct nonce args — Branch 3 validates state at send
                    blinded_nonces.insert(nonce_id);
                    any_direct_nonce_arg = true;
                }
                // Committed secrets: collected recursively below
            }
            let _ = f;
        }

        // Collect secret binding ids recursively from payload args (NEW-2)
        for arg in &args[1..] {
            let mut collected = Vec::new();
            self.collect_secret_binding_ids(arg, role_idx, &mut collected);
            for id in collected {
                if !committed_secrets.contains(&id) {
                    committed_secrets.push(id);
                }
            }
        }

        let has_secret_payload = arg_flows.iter().any(|f| f.has_secret_term);

        let residue: BTreeSet<NonceId> =
            arg_flows.iter().flat_map(|f| f.all_nonce_deps()).collect();

        // Hash-Masked: direct nonce + Secret payload
        if any_direct_nonce_arg && has_secret_payload {
            return Flow {
                ty,
                base: BaseLabel::Secret,
                affine: BTreeMap::new(),
                residue_nonce_deps: residue,
                hash_blinding: blinded_nonces,
                has_secret_term: true,
                has_unblinded_secret_hash: false,
                generator: None,
                hash_committed_secrets: committed_secrets,
                derived_from_random: false,
            };
        }

        // Unblinded: base = Secret if any payload arg is Secret-base or has nonce_deps
        let any_secret_arg = arg_flows.iter().any(|f| f.has_secret_term);
        let has_non_public = arg_flows.iter().any(|f| {
            f.base != BaseLabel::Public || !f.all_nonce_deps().is_empty() || f.has_secret_term
        });
        Flow {
            ty,
            base: if has_non_public {
                BaseLabel::Secret
            } else {
                BaseLabel::Public
            },
            affine: BTreeMap::new(),
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: any_secret_arg,
            has_unblinded_secret_hash: any_secret_arg,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: false,
        }
    }

    // Sends -----------------------------------------------------------------

    fn process_send(&mut self, s: &ast::SendStmt) {
        // Role checks
        let sender_idx = match self.roles_by_name.get(s.from.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown role `{}` in send", s.from.name),
                    s.from.span,
                );
                return;
            }
        };
        let receiver_idx = match self.roles_by_name.get(s.to.name.as_str()) {
            Some(&id) => id,
            None => {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown role `{}` in send", s.to.name),
                    s.to.span,
                );
                return;
            }
        };
        if sender_idx == receiver_idx {
            self.error(codes::BAD_SEND, "self-send `A -> A` is not allowed", s.span);
            return;
        }

        // Distinct vars
        let mut seen = BTreeSet::new();
        for v in &s.vars {
            if !seen.insert(v.name.clone()) {
                self.error(
                    codes::DUPLICATE_NAME,
                    format!("duplicate variable `{}` in a single `SendStmt`", v.name),
                    v.span,
                );
                return;
            }
        }

        for v in &s.vars {
            let sender_binding_id = self.roles[sender_idx].scope.get(&v.name).copied();
            let receiver_had_binding = self.roles[receiver_idx].scope.contains_key(&v.name);
            self.process_send_var(sender_idx, receiver_idx, s, v);
            let ty = sender_binding_id.map(|id| self.ensure_flow(id).ty);
            self.wire.push(ty);
            if !receiver_had_binding && !self.roles[receiver_idx].scope.contains_key(&v.name) {
                // The send failed before registering the receiver binding; register a
                // poison entry so downstream uses do not cascade `unknown identifier`.
                self.poison_receiver_binding(
                    sender_idx,
                    receiver_idx,
                    sender_binding_id,
                    &v.name,
                    v.span,
                );
            }
        }
    }

    fn poison_receiver_binding(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        sender_binding_id: Option<usize>,
        var_name: &str,
        span: Span,
    ) {
        if self.group_generator_by_name.contains_key(var_name)
            || self.roles[receiver_idx].scope.contains_key(var_name)
        {
            return;
        }
        let synthetic = match sender_binding_id {
            Some(source_binding) => SyntheticTag::Received {
                sender_role: sender_idx,
                source_binding,
            },
            None => SyntheticTag::Normal,
        };
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.to_string(),
            role: receiver_idx,
            kind: BindingKind::Let,
            synthetic,
            flow: Some(Flow::poison()),
            derived_from_random: false,
            span,
            source: None,
        });
        self.roles[receiver_idx]
            .scope
            .insert(var_name.to_string(), id);
    }

    fn process_send_var(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        s: &ast::SendStmt,
        v: &ast::Ident,
    ) {
        let name = v.name.clone();

        // Generator → error
        if self.group_generator_by_name.contains_key(&name) {
            self.error(
                codes::BAD_SEND,
                format!("sending the global group generator `{name}` is not allowed"),
                v.span,
            );
            return;
        }

        // Resolve sender binding
        let binding_id = match self.roles[sender_idx].scope.get(&name).copied() {
            Some(id) => id,
            None => {
                self.error(
                    codes::UNKNOWN_NAME,
                    format!(
                        "unknown identifier `{name}` in role `{}`",
                        self.roles[sender_idx].name
                    ),
                    v.span,
                );
                return;
            }
        };

        let is_reveal = s.is_reveal;

        // Idempotent re-send
        if self.sent.contains(&(binding_id, receiver_idx)) {
            let prior_reveal = self.send_reveals.get(&(binding_id, receiver_idx)).copied();
            let flow = self.bindings[binding_id].flow.clone();
            // Only enforce reveal-mode match when the binding requires reveal
            // (unmasked Secret/Nonce); masked and Public flows may flip mode.
            let requires_reveal = flow
                .as_ref()
                .map(|f| {
                    (f.base == BaseLabel::Secret || f.base == BaseLabel::Nonce)
                        && f.is_affine_masked().is_none()
                        && f.is_hash_masked().is_none()
                })
                .unwrap_or(false);
            if requires_reveal && prior_reveal.is_some() && prior_reveal != Some(is_reveal) {
                self.discipline(
                    codes::BAD_SEND,
                    format!(
                        "re-send of `{name}` to `{}` must use the same reveal mode (previously {})",
                        self.roles[receiver_idx].name,
                        if prior_reveal.unwrap() {
                            "revealed"
                        } else {
                            "non-reveal"
                        }
                    ),
                    v.span,
                );
            }
            if !requires_reveal && is_reveal {
                let msg = if flow.as_ref().map(|f| f.is_public()).unwrap_or(false) {
                    "redundant `reveal` of a public value (nothing to reveal)"
                } else {
                    "redundant `reveal` of a masked value"
                };
                self.warning(codes::REDUNDANT_REVEAL, msg, v.span);
            }
            return;
        }
        self.send_reveals
            .insert((binding_id, receiver_idx), is_reveal);

        // Receiver collision check (not idempotent)
        let existing = self.roles[receiver_idx].scope.get(&name).copied();
        let idempotent = match existing {
            Some(existing_id) => match self.bindings[existing_id].synthetic {
                SyntheticTag::Received {
                    sender_role: s2,
                    source_binding: src,
                } => s2 == sender_idx && src == binding_id,
                _ => false,
            },
            None => false,
        };
        if !idempotent && existing.is_some() {
            self.error(codes::BAD_SEND,
                    format!(
                        "receiver `{}` already has a binding named `{}` — sending `{}` would overwrite it",
                        self.roles[receiver_idx].name, name, name
                    ),
                    v.span,
                );
            return;
        }

        // Resolve binding flow — lazily
        let flow = self.ensure_flow(binding_id);

        // Branch 1: Public
        if flow.is_public() {
            if is_reveal {
                self.warning(
                    codes::REDUNDANT_REVEAL,
                    "redundant `reveal` of a public value (nothing to reveal)",
                    v.span,
                );
            }
        }
        // Branch 2: Affine-Masked
        else if let Some(nonce_id) = flow.is_affine_masked() {
            if is_reveal {
                self.warning(
                    codes::REDUNDANT_REVEAL,
                    "redundant `reveal` of a masked value",
                    v.span,
                );
            }
            match self.nonces[nonce_id].clone() {
                NonceState::Unused => {
                    if let Some((role, sessions)) = self.nonce_shared_by_sessions(nonce_id) {
                        let nonce_name = self.nonce_binding_name(nonce_id);
                        self.discipline(codes::NONCE_REUSE,
                            format!(
                                "nonce `{nonce_name}` is declared at role level, so all {sessions} sessions of `{role}` reuse it to mask `{name}` (key-recovery risk); declare it inside the step that uses it"
                            ),
                            v.span,
                        );
                        return;
                    }
                    self.nonces[nonce_id] = NonceState::LinearlyConsumed { binding_id };
                }
                NonceState::LinearlyConsumed { binding_id: prev } => {
                    if prev != binding_id {
                        let nonce_name = self.nonce_binding_name(nonce_id);
                        self.discipline(codes::NONCE_REUSE,
                            format!(
                                "nonce `{nonce_name}` is already linearly consumed by a different binding (key-recovery risk)"
                            ),
                            v.span,
                        );
                        return;
                    }
                }
                NonceState::HashBlinded { .. } => {
                    let nonce_name = self.nonce_binding_name(nonce_id);
                    self.discipline(codes::NONCE_REUSE,
                        format!(
                            "nonce `{nonce_name}` is already hash-blinded — can't also linearly consume it (key-recovery risk)"
                        ),
                        v.span,
                    );
                    return;
                }
                NonceState::Revealed => {
                    let nonce_name = self.nonce_binding_name(nonce_id);
                    self.discipline(codes::NONCE_REUSE,
                        format!("nonce `{nonce_name}` has already been revealed — can't linearly consume it"),
                        v.span,
                    );
                    return;
                }
            }
        }
        // Branch 3: Hash-Masked
        else if let Some(hash_ids) = flow.is_hash_masked() {
            if is_reveal {
                self.warning(
                    codes::REDUNDANT_REVEAL,
                    "redundant `reveal` of a masked value",
                    v.span,
                );
            }
            // Validate all blinding nonces BEFORE mutating any state (ADV-3)
            let mut precheck_failed = false;
            for nonce_id in hash_ids.iter() {
                match self.nonces[*nonce_id].clone() {
                    NonceState::Unused => {}
                    NonceState::HashBlinded {
                        commitment_binding: prev_binding,
                        ..
                    } => {
                        if prev_binding != binding_id {
                            let nonce_name = self.nonce_binding_name(*nonce_id);
                            let prev_name = self.bindings[prev_binding].name.clone();
                            self.discipline(codes::NONCE_REUSE,
                                format!(
                                    "nonce `{nonce_name}` is already hash-blinded in a different commitment (`{prev_name}`)"
                                ),
                                v.span,
                            );
                            precheck_failed = true;
                            break;
                        }
                    }
                    NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.discipline(codes::NONCE_REUSE,
                            format!(
                                "nonce `{nonce_name}` is already linearly consumed — can't also hash-blind it (key-recovery risk)"
                            ),
                            v.span,
                        );
                        precheck_failed = true;
                        break;
                    }
                    NonceState::Revealed => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.discipline(codes::NONCE_REUSE,
                            format!("nonce `{nonce_name}` has already been revealed — can't hash-blind it"),
                            v.span,
                        );
                        precheck_failed = true;
                        break;
                    }
                }
            }
            if precheck_failed {
                return;
            }
            for nonce_id in hash_ids.iter() {
                let committed_secrets = flow.hash_committed_secrets.clone();
                self.nonces[*nonce_id] = NonceState::HashBlinded {
                    commitment_binding: binding_id,
                    committed_secrets,
                };
            }
        }
        // Branch 4: Nonce
        else if flow.base == BaseLabel::Nonce {
            if !is_reveal {
                self.discipline(
                    codes::SECRET_SENT,
                    format!("nonce `{name}` can never be sent without `reveal`"),
                    v.span,
                );
                return;
            }
            // Direct nonce send — consume state per the reveal rule
            let Some(&nonce_id) = flow.affine.keys().next() else {
                self.error(
                    codes::UNCLASSIFIED_NONCE,
                    format!("cannot classify nonce-base value `{name}`"),
                    v.span,
                );
                return;
            };
            match self.nonces[nonce_id].clone() {
                NonceState::Unused => {
                    self.nonces[nonce_id] = NonceState::Revealed;
                    self.mark_revealed(binding_id);
                }
                NonceState::HashBlinded {
                    commitment_binding,
                    committed_secrets,
                } => {
                    // Residual-nonce check: inspect the commitment binding's flow for
                    // Unused/LinearlyConsumed nonces OTHER than this one (New-1)
                    let commitment_flow = self.bindings[commitment_binding]
                        .flow
                        .clone()
                        .unwrap_or_else(Flow::poison);
                    for other_id in commitment_flow.all_nonce_deps() {
                        if other_id == nonce_id {
                            continue;
                        }
                        match self.nonces[other_id] {
                            NonceState::Unused => {
                                let other_name = self.nonce_binding_name(other_id);
                                self.discipline(codes::UNSAFE_REVEAL,
                                    format!(
                                        "nonce `{name}` is blinded alongside unused nonce `{other_name}` — revealing it would de-blind a commitment containing unrevealed nonce material"
                                    ),
                                    v.span,
                                );
                                return;
                            }
                            NonceState::LinearlyConsumed { .. } => {
                                let other_name = self.nonce_binding_name(other_id);
                                self.discipline(codes::UNSAFE_REVEAL,
                                    format!(
                                        "nonce `{name}` is blinded alongside linearly consumed nonce `{other_name}` — revealing it would de-blind a commitment containing linearly consumed nonce material"
                                    ),
                                    v.span,
                                );
                                return;
                            }
                            _ => {}
                        }
                    }
                    // Defer the unrevealed-secret warning to finish()
                    self.pending_hash_blinded_warnings.push((
                        v.span,
                        format!(
                            "nonce `{name}` is blinded alongside secrets that are never revealed in this protocol — revealing it weakens the commitment (A-2/B-11)"
                        ),
                        committed_secrets.clone(),
                    ));
                    self.nonces[nonce_id] = NonceState::Revealed;
                    self.mark_revealed(binding_id);
                }
                NonceState::LinearlyConsumed { .. } => {
                    self.discipline(codes::UNSAFE_REVEAL,
                        format!(
                            "nonce `{name}` is already linearly consumed and can never be revealed (key-recovery!)"
                        ),
                        v.span,
                    );
                    return;
                }
                NonceState::Revealed => {
                    // idempotent reveal
                    self.mark_revealed(binding_id);
                }
            }
        }
        // Branch 5: Secret
        else if flow.base == BaseLabel::Secret {
            if flow.has_unblinded_secret_hash {
                self.warning(codes::UNBLINDED_HASH,
                    "sending a deterministic hash of a secret without nonce blinding — dictionary/brute-force risk (A-2)",
                    v.span,
                );
            }
            if !is_reveal {
                self.discipline(
                    codes::SECRET_SENT,
                    format!("secret `{name}` cannot be sent without `reveal`"),
                    v.span,
                );
                return;
            }

            // Reveal forbidden if Unused/LinearlyConsumed nonce deps present; HashBlinded
            // nonces transition to Revealed after a residual-nonce check (NEW-6c).
            // Atomic pre-check: validate ALL nonces BEFORE mutating any state (NEW-9).
            let all = flow.all_nonce_deps();
            let mut to_reveal: Vec<(NonceId, String, Vec<usize>)> = Vec::new();
            for nonce_id in all.iter() {
                match self.nonces[*nonce_id].clone() {
                    NonceState::Unused => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.discipline(codes::UNSAFE_REVEAL,
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` which has not been used — revealing it is unsafe"
                            ),
                            v.span,
                        );
                        return;
                    }
                    NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.discipline(codes::UNSAFE_REVEAL,
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` (LinearlyConsumed) — revealing it compounds key-recovery"
                            ),
                            v.span,
                        );
                        return;
                    }
                    NonceState::HashBlinded {
                        commitment_binding,
                        committed_secrets,
                    } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        // Residual-nonce check on the commitment
                        let commitment_flow = self.bindings[commitment_binding]
                            .flow
                            .clone()
                            .unwrap_or_else(Flow::poison);
                        for other_id in commitment_flow.all_nonce_deps() {
                            if other_id == *nonce_id {
                                continue;
                            }
                            match self.nonces[other_id] {
                                NonceState::Unused => {
                                    let other_name = self.nonce_binding_name(other_id);
                                    self.discipline(codes::UNSAFE_REVEAL,
                                        format!(
                                            "secret `{name}` reveals nonce `{nonce_name}` whose commitment contains unused nonce `{other_name}` — revealing it would de-blind the commitment"
                                        ),
                                        v.span,
                                    );
                                    return;
                                }
                                NonceState::LinearlyConsumed { .. } => {
                                    let other_name = self.nonce_binding_name(other_id);
                                    self.discipline(codes::UNSAFE_REVEAL,
                                        format!(
                                            "secret `{name}` reveals nonce `{nonce_name}` whose commitment contains linearly consumed nonce `{other_name}` — revealing it would de-blind the commitment"
                                        ),
                                        v.span,
                                    );
                                    return;
                                }
                                _ => {}
                            }
                        }
                        to_reveal.push((*nonce_id, nonce_name, committed_secrets));
                    }
                    NonceState::Revealed => {} // idempotent
                }
            }
            // Commit: transition + defer warnings only after ALL validations passed
            for (nonce_id, nonce_name, committed_secrets) in to_reveal {
                self.pending_hash_blinded_warnings.push((
                    v.span,
                    format!(
                        "nonce `{nonce_name}` is blinded alongside secrets that are never revealed in this protocol — revealing it weakens the commitment (A-2/B-11)"
                    ),
                    committed_secrets,
                ));
                self.nonces[nonce_id] = NonceState::Revealed;
            }

            self.mark_revealed(binding_id);
        } else if flow.base == BaseLabel::Error {
            // Poison — already reported
        } else {
            // Unclassified — enforce the same nonce-dep check as Branch 5 before revealing
            if !is_reveal {
                self.discipline(
                    codes::SECRET_SENT,
                    format!("cannot send `{name}` without `reveal`"),
                    v.span,
                );
                return;
            }
            let all = flow.all_nonce_deps();
            for nonce_id in all.iter() {
                match self.nonces[*nonce_id] {
                    NonceState::Unused | NonceState::LinearlyConsumed { .. } => {
                        let nonce_name = self.nonce_binding_name(*nonce_id);
                        self.discipline(codes::UNSAFE_REVEAL,
                            format!(
                                "secret `{name}` contains nonce `{nonce_name}` — revealing it is unsafe"
                            ),
                            v.span,
                        );
                        return;
                    }
                    _ => {}
                }
            }
            self.mark_revealed(binding_id);
        }

        // Register the receiver binding — only on success
        let final_flow = self.bindings[binding_id]
            .flow
            .clone()
            .unwrap_or_else(Flow::poison);
        if self.is_poison(&final_flow) {
            return;
        }
        self.register_receiver_binding(sender_idx, receiver_idx, binding_id, &name);
        self.sent.insert((binding_id, receiver_idx));
    }

    fn register_receiver_binding(
        &mut self,
        sender_idx: usize,
        receiver_idx: usize,
        sender_binding_id: usize,
        var_name: &str,
    ) {
        let src_flow = self.ensure_flow(sender_binding_id);
        let recv_flow = Flow::public(src_flow.ty);
        let id = self.bindings.len();
        self.bindings.push(Binding {
            id,
            name: var_name.to_string(),
            role: receiver_idx,
            kind: BindingKind::Let,
            synthetic: SyntheticTag::Received {
                sender_role: sender_idx,
                source_binding: sender_binding_id,
            },
            flow: Some(recv_flow),
            derived_from_random: false,
            span: self.bindings[sender_binding_id].span,
            source: None,
        });
        self.roles[receiver_idx]
            .scope
            .insert(var_name.to_string(), id);
    }

    // Asserts ---------------------------------------------------------------

    fn check_local_assert(&mut self, role_idx: usize, assert_stmt: &ast::AssertStmt) {
        if self.contains_random(&assert_stmt.expr) {
            self.error(
                codes::RANDOM_PLACEMENT,
                "`random(...)` is not allowed inside assertions",
                assert_stmt.expr.span,
            );
            return;
        }
        if self.contains_qualified(&assert_stmt.expr) {
            self.error(codes::NOT_ALLOWED_HERE,
                "qualified `Role.var` references are not allowed in a local `verify` block or a role block",
                assert_stmt.expr.span,
            );
            return;
        }
        // Assertions never transmit — suppress the low-entropy DLog advisory inside
        // asserts (NEW-6 / attempt-3 polish)
        let prev_dlog_warnings_disabled = self.dlog_warnings_disabled;
        self.dlog_warnings_disabled = true;
        let mut flow = self.expr_flow(&assert_stmt.expr, role_idx);
        self.dlog_warnings_disabled = prev_dlog_warnings_disabled;
        if self.is_poison(&flow) {
            return;
        }
        if flow.ty != Ty::Bool {
            self.error(
                codes::TYPE_MISMATCH,
                format!(
                    "`assert` requires a Bool expression, found `{}`",
                    flow.ty.name()
                ),
                assert_stmt.expr.span,
            );
        }
        flow.ty = Ty::Bool;
    }

    fn check_global_assert(&mut self, assert_stmt: &ast::AssertStmt) {
        if self.contains_random(&assert_stmt.expr) {
            self.error(
                codes::RANDOM_PLACEMENT,
                "`random(...)` is not allowed inside assertions",
                assert_stmt.expr.span,
            );
            return;
        }
        let mut flow = self.expr_flow_global(&assert_stmt.expr);
        if self.is_poison(&flow) {
            return;
        }
        if flow.ty != Ty::Bool {
            self.error(
                codes::TYPE_MISMATCH,
                format!(
                    "`assert` requires a Bool expression, found `{}`",
                    flow.ty.name()
                ),
                assert_stmt.expr.span,
            );
        }
        flow.ty = Ty::Bool;
    }

    fn expr_flow_global(&mut self, expr: &Expr) -> Flow {
        let flow = self.expr_flow_global_inner(expr);
        self.check_grouped(&flow, expr.span);
        flow
    }

    fn expr_flow_global_inner(&mut self, expr: &Expr) -> Flow {
        match &expr.kind {
            ExprKind::Int(_) => Flow::public(Ty::Scalar),
            ExprKind::String(_) => {
                self.error(codes::NOT_ALLOWED_HERE, STRING_ONLY_AS_TAG, expr.span);
                Flow::poison()
            }
            ExprKind::Bytes(b) => self.flow_literal(b, expr.span),
            ExprKind::Slice {
                expr: inner,
                start,
                end,
            } => {
                let f = self.expr_flow_global(inner);
                self.flow_slice(f, *start, *end, expr.span)
            }
            ExprKind::Bool(_) => Flow::public(Ty::Bool),
            ExprKind::Ident(name) => {
                if let Some(&gen_binding) = self.group_generator_by_name.get(name) {
                    let binding = &self.bindings[gen_binding];
                    let flow = binding
                        .flow
                        .clone()
                        .unwrap_or_else(|| Flow::public(Ty::Point));
                    return flow;
                }
                self.error(
                    codes::UNKNOWN_NAME,
                    format!("unknown identifier `{name}` in global verify"),
                    expr.span,
                );
                Flow::poison()
            }
            ExprKind::Qualified { role, var } => {
                let role_idx = match self.roles_by_name.get(role.name.as_str()) {
                    Some(&id) => id,
                    None => {
                        self.error(
                            codes::UNKNOWN_NAME,
                            format!("unknown role `{}` in qualified reference", role.name),
                            role.span,
                        );
                        return Flow::poison();
                    }
                };
                if let Some(&binding_id) = self.roles[role_idx].scope.get(&var.name) {
                    self.ensure_flow(binding_id)
                } else {
                    self.error(
                        codes::UNKNOWN_NAME,
                        format!(
                            "unknown identifier `{var_name}` in role `{role_name}`",
                            var_name = var.name,
                            role_name = role.name
                        ),
                        var.span,
                    );
                    Flow::poison()
                }
            }
            ExprKind::Unary { op, expr } => {
                let inner = self.expr_flow_global(expr);
                if self.is_poison(&inner) {
                    return Flow::poison();
                }
                match op {
                    UnaryOp::Neg => {
                        if inner.ty != Ty::Scalar && inner.ty != Ty::Point {
                            self.error(
                                codes::TYPE_MISMATCH,
                                format!(
                                    "unary `-` requires a `Scalar` or `Point` operand, found `{}`",
                                    inner.ty.name()
                                ),
                                expr.span,
                            );
                            return Flow::poison();
                        }
                        Flow {
                            ty: inner.ty,
                            base: inner.base,
                            affine: negate_affine(&inner.affine, &inner.residue_nonce_deps),
                            residue_nonce_deps: {
                                let mut r = inner.residue_nonce_deps.clone();
                                r.extend(inner.affine.keys().copied().filter(|id| {
                                    inner
                                        .affine
                                        .get(id)
                                        .map(|c| c.checked_neg().is_none())
                                        .unwrap_or(false)
                                }));
                                r
                            },
                            hash_blinding: BTreeSet::new(),
                            has_secret_term: inner.has_secret_term,
                            has_unblinded_secret_hash: inner.has_unblinded_secret_hash,
                            generator: None, // NEW-3: never launder generator through negation
                            hash_committed_secrets: Vec::new(),
                            derived_from_random: inner.derived_from_random,
                        }
                    }
                }
            }
            ExprKind::Binary { op, left, right } => {
                let lf = self.expr_flow_global(left);
                let rf = self.expr_flow_global(right);
                self.flow_binary(*op, &lf, &rf, expr)
            }
            ExprKind::Call { callee, args } => self.flow_call_global(callee, args, expr),
        }
    }

    fn flow_call_global(&mut self, callee: &ast::Ident, args: &[Expr], expr: &Expr) -> Flow {
        match callee.name.as_str() {
            "inv" => self.flow_inv_global(args, expr),
            "hash" | "hash_scalar" => self.flow_hash_global(callee, args, expr),
            "be_bytes" => {
                let arg = (args.len() == 1).then(|| self.expr_flow_global(&args[0]));
                self.flow_be_bytes(arg, expr)
            }
            "random" => {
                self.error(
                    codes::RANDOM_PLACEMENT,
                    "bare `random(...)` is not allowed in a verify block",
                    expr.span,
                );
                Flow::poison()
            }
            other => {
                self.error(codes::UNKNOWN_NAME,
                    format!(
                        "unknown builtin `{other}` (expected `random`, `hash`, `hash_scalar`, or `inv`)"
                    ),
                    callee.span,
                );
                Flow::poison()
            }
        }
    }

    fn flow_inv_global(&mut self, args: &[Expr], expr: &Expr) -> Flow {
        if args.len() != 1 {
            self.error(
                codes::ARITY,
                format!("`inv` expects exactly 1 argument, got {}", args.len()),
                expr.span,
            );
            return Flow::poison();
        }
        // static inv(0) check — unroll arbitrary unary Neg layers
        let mut rest = &args[0].kind;
        loop {
            match rest {
                ExprKind::Int(0) => break,
                ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr: e,
                } => rest = &e.kind,
                _ => break,
            }
        }
        let is_zero_literal = matches!(rest, ExprKind::Int(0));
        if is_zero_literal {
            self.discipline(
                codes::INV_ZERO,
                "inv(0) is not allowed (division by zero in the group)",
                args[0].span,
            );
            return Flow::poison();
        }
        let arg_flow = self.expr_flow_global(&args[0]);
        if self.is_poison(&arg_flow) {
            return Flow::poison();
        }
        if arg_flow.ty != Ty::Scalar {
            self.error(
                codes::TYPE_MISMATCH,
                format!(
                    "`inv` expects a Scalar argument, found `{}`",
                    arg_flow.ty.name()
                ),
                args[0].span,
            );
            return Flow::poison();
        }
        let mut residue = arg_flow.residue_nonce_deps.clone();
        for id in arg_flow.affine.keys() {
            residue.insert(*id);
        }
        residue.extend(arg_flow.hash_blinding.iter().copied());
        Flow {
            ty: Ty::Scalar,
            base: match arg_flow.base {
                BaseLabel::Nonce => BaseLabel::Secret,
                other => other,
            },
            affine: BTreeMap::new(),
            residue_nonce_deps: residue,
            hash_blinding: BTreeSet::new(),
            has_secret_term: arg_flow.has_secret_term,
            has_unblinded_secret_hash: arg_flow.has_unblinded_secret_hash,
            generator: None,
            hash_committed_secrets: Vec::new(),
            derived_from_random: arg_flow.derived_from_random,
        }
    }

    fn flow_hash_global(&mut self, callee: &ast::Ident, args: &[Expr], expr: &Expr) -> Flow {
        let is_scalar_hash = callee.name == "hash_scalar";
        let ty = if is_scalar_hash {
            Ty::Scalar
        } else {
            Ty::BYTES
        };

        if args.len() < 2 {
            self.error(
                codes::HASH_ARGS,
                format!(
                    "`{}` expects a tag and at least one payload argument",
                    callee.name
                ),
                expr.span,
            );
            return Flow::poison();
        }
        let tag = match &args[0].kind {
            ExprKind::String(s) => s.clone(),
            _ => {
                self.error(
                    codes::HASH_ARGS,
                    format!("`{}` tag must be a string literal (non-empty)", callee.name),
                    args[0].span,
                );
                return Flow::poison();
            }
        };
        if tag.is_empty() {
            self.error(
                codes::HASH_ARGS,
                format!("`{}` tag must be non-empty", callee.name),
                args[0].span,
            );
            return Flow::poison();
        }

        let mut arg_flows = Vec::new();
        for arg in &args[1..] {
            let f = self.expr_flow_global(arg);
            if self.is_poison(&f) {
                return Flow::poison();
            }
            if !matches!(
                f.ty,
                Ty::Scalar | Ty::Point | Ty::Bytes(_) | Ty::Counter | Ty::Prim(..)
            ) {
                self.error(
                    codes::HASH_ARGS,
                    format!(
                        "`{}` payload arguments must be `Scalar`, `Point`, `Bytes` or `Counter`, found `{}`",
                        callee.name,
                        f.ty.name()
                    ),
                    arg.span,
                );
                return Flow::poison();
            }
            arg_flows.push(f);
        }

        // Global verify has no role scope — no direct nonce bindings.
        let residue: BTreeSet<NonceId> =
            arg_flows.iter().flat_map(|f| f.all_nonce_deps()).collect();

        let any_secret_arg = arg_flows.iter().any(|f| f.has_secret_term);
        let has_non_public = arg_flows.iter().any(|f| {
            f.base != BaseLabel::Public || !f.all_nonce_deps().is_empty() || f.has_secret_term
        });

        if has_non_public {
            Flow {
                ty,
                base: BaseLabel::Secret,
                affine: BTreeMap::new(),
                residue_nonce_deps: residue,
                hash_blinding: BTreeSet::new(),
                has_secret_term: any_secret_arg,
                has_unblinded_secret_hash: any_secret_arg,
                generator: None,
                hash_committed_secrets: Vec::new(),
                derived_from_random: false,
            }
        } else {
            Flow::public(ty)
        }
    }

    // Verify blocks ----------------------------------------------------------

    fn process_verifies(&mut self) {
        let prev_dlog_warnings_disabled = self.dlog_warnings_disabled;
        self.dlog_warnings_disabled = true;
        let verifies = self.proto.verifies.clone();
        for verify in &verifies {
            let role_idx: Option<usize> = match &verify.role {
                Some(r) => match self.roles_by_name.get(r.name.as_str()) {
                    Some(&id) => Some(id),
                    None => {
                        self.error(
                            codes::UNKNOWN_NAME,
                            format!("unknown role `{}` in verify", r.name),
                            r.span,
                        );
                        None
                    }
                },
                None => None,
            };

            match (verify.role.as_ref(), role_idx) {
                (Some(_), Some(role_idx)) => {
                    for a in &verify.asserts {
                        self.check_local_assert(role_idx, a);
                    }
                }
                (None, _) => {
                    for a in &verify.asserts {
                        self.check_global_assert(a);
                    }
                }
                _ => {} // role unknown — error already emitted
            }
        }
        self.dlog_warnings_disabled = prev_dlog_warnings_disabled;
    }

    // Goals ------------------------------------------------------------------

    /// Resolve every role and variable a goal names, as `attack` does, so `check` rejects the
    /// same mistakes; warn on a secrecy goal for a value declared `public`.
    fn process_goals(&mut self) {
        let proto = self.proto;
        for goal in &proto.goals {
            match &goal.kind {
                GoalKind::Secrecy { owner, var, .. } => {
                    let Some(id) = self.goal_var(owner, var) else {
                        continue;
                    };
                    let mut root = &self.bindings[id];
                    while let SyntheticTag::Knows { owner_binding, .. } = root.synthetic {
                        root = &self.bindings[owner_binding];
                    }
                    if root.synthetic == SyntheticTag::Normal && root.kind == BindingKind::Public {
                        self.diags.push(
                            Diagnostic::warning(
                                codes::SECRECY_OF_PUBLIC,
                                format!(
                                    "secrecy goal for `{}.{}`, which is declared `public`",
                                    owner.name, var.name
                                ),
                                var.span,
                            )
                            .with_help("a `public` value is known to the attacker"),
                        );
                    }
                }
                GoalKind::ZeroKnowledge { owner, var } => {
                    self.goal_var(owner, var);
                }
                GoalKind::Soundness {
                    verifier,
                    owner,
                    var,
                } => {
                    self.goal_role(verifier);
                    self.goal_var(owner, var);
                }
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    ..
                } => {
                    for role in [verifier, peer] {
                        if self.goal_role(role).is_some() {
                            vars.iter().for_each(|var| _ = self.goal_var(role, var));
                        }
                    }
                }
                GoalKind::Never { expr } => self.goal_expr(expr),
            }
        }
    }

    /// Resolve the names in a `never` predicate: `Role.x` as in other goals, a bare name only
    /// as a group generator, and a callee only as a builtin.
    fn goal_expr(&mut self, expr: &Expr) {
        match &expr.kind {
            ExprKind::Qualified { role, var } => _ = self.goal_var(role, var),
            ExprKind::Ident(name) if !self.group_generator_by_name.contains_key(name) => {
                self.diags.push(
                    Diagnostic::error(
                        codes::UNKNOWN_NAME,
                        format!("unknown name `{name}` in goal"),
                        expr.span,
                    )
                    .with_help("name a role's value as `Role.x`"),
                );
            }
            ExprKind::Unary { expr, .. } => self.goal_expr(expr),
            ExprKind::Binary { left, right, .. } => {
                self.goal_expr(left);
                self.goal_expr(right);
            }
            ExprKind::Call { callee, args } => {
                if !matches!(
                    callee.name.as_str(),
                    "random" | "hash" | "hash_scalar" | "inv" | "be_bytes"
                ) {
                    self.error(codes::UNKNOWN_NAME,
                        format!(
                            "unknown builtin `{}` (expected `random`, `hash`, `hash_scalar`, or `inv`)",
                            callee.name
                        ),
                        callee.span,
                    );
                }
                args.iter().for_each(|arg| self.goal_expr(arg));
            }
            _ => {}
        }
    }

    fn goal_role(&mut self, role: &Ident) -> Option<usize> {
        let found = self.roles_by_name.get(&role.name).copied();
        if found.is_none() {
            self.error(
                codes::UNKNOWN_NAME,
                format!("unknown role `{}` in goal", role.name),
                role.span,
            );
        }
        found
    }

    fn goal_var(&mut self, role: &Ident, var: &Ident) -> Option<usize> {
        let role_idx = self.goal_role(role)?;
        let found = self.roles[role_idx].scope.get(&var.name).copied();
        if found.is_none() {
            self.error(
                codes::UNKNOWN_NAME,
                format!(
                    "role `{}` never holds a value named `{}`",
                    role.name, var.name
                ),
                var.span,
            );
        }
        found
    }

    // Diagnostics finish -----------------------------------------------------

    fn finish(mut self) -> Vec<Diagnostic> {
        // Flush deferred hash-blinding warnings — only emit for secrets never revealed in the protocol
        for (span, msg, committed_secrets) in self.pending_hash_blinded_warnings.drain(..) {
            // Warn if ANY committed secret was never revealed in this protocol (NEW-2)
            let any_unrevealed = committed_secrets
                .iter()
                .any(|id| !self.revealed_secrets.contains(id));
            if any_unrevealed {
                self.diags
                    .push(Diagnostic::warning(codes::WEAK_COMMITMENT, msg, span));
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
        drop_repeated_unknown_names(&mut deduped);
        deduped
    }
}

fn op_symbol(op: BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Concat => "++",
        BinaryOp::Eq => "==",
        BinaryOp::Neq => "!=",
        BinaryOp::Lt => "<",
        BinaryOp::Le => "<=",
        BinaryOp::Gt => ">",
        BinaryOp::Ge => ">=",
    }
}

/// Whether `e` is an integer literal, which is a `Counter` where one is expected.
fn is_int(e: &Expr) -> bool {
    matches!(e.kind, ExprKind::Int(_))
}

fn collect_expr_idents(expr: &Expr, out: &mut Vec<(String, Span)>) {
    match &expr.kind {
        ExprKind::Ident(name) => out.push((name.clone(), expr.span)),
        ExprKind::Qualified { .. }
        | ExprKind::Int(_)
        | ExprKind::String(_)
        | ExprKind::Bytes(_)
        | ExprKind::Bool(_) => {}
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => {
            collect_expr_idents(expr, out)
        }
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

/// Negate each coefficient in `affine`, dropping keys whose checked_neg fails.
fn negate_affine(
    affine: &BTreeMap<NonceId, i64>,
    _residue: &BTreeSet<NonceId>,
) -> BTreeMap<NonceId, i64> {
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

// ---------------------------------------------------------------------------
// Test suite
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::analyze;
    use crate::parser::parse_str;
    use crate::span::Severity;

    fn diags_for(file: &str) -> Vec<crate::span::Diagnostic> {
        let path = format!("{}/../../examples/{}", env!("CARGO_MANIFEST_DIR"), file);
        let source = std::fs::read_to_string(&path).unwrap();
        let ast = parse_str(&source).unwrap();
        analyze(&ast)
    }

    fn expect_no_errors(file: &str) {
        let diags = diags_for(file);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "expected no errors in {file}, got: {errors:?}"
        );
    }

    fn expect_errors(file: &str, needle: &str) {
        let diags = diags_for(file);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.iter().any(|d| d.message.contains(needle)),
            "expected an error containing `{needle}` in {file}, got: {:?}",
            errors.iter().map(|d| &d.message).collect::<Vec<_>>()
        );
    }

    /// Label and nonce errors are discipline errors; scoping and type errors are ill-formed.
    #[test]
    fn errors_split_into_ill_formed_and_discipline() {
        let split = |file| {
            let errors = diags_for(file)
                .into_iter()
                .filter(|d| d.severity == Severity::Error);
            errors.map(|d| d.discipline).collect::<Vec<_>>()
        };
        for file in [
            "bad_secret_leak.mb",
            "bad_nonce_reuse.mb",
            "bad_fn_nonce_reuse.mb",
        ] {
            let s = split(file);
            assert!(!s.is_empty() && s.iter().all(|&d| d), "{file}: {s:?}");
        }
        for file in ["bad_unknown_var.mb", "bad_fn_type_mismatch.mb"] {
            let s = split(file);
            assert!(!s.is_empty() && s.iter().all(|&d| !d), "{file}: {s:?}");
        }
    }

    fn ill_formed(body: &str) -> Vec<String> {
        let src = format!("protocol T {{ group G = Ristretto255; {body} }}");
        let diags = analyze(&parse_str(&src).unwrap());
        diags
            .into_iter()
            .filter(|d| d.is_ill_formed())
            .map(|d| d.message)
            .collect()
    }

    #[test]
    fn an_acting_role_holds_state() {
        let stateless = [
            "role A { } step s { A { assert G == G; } }",
            "role A { } verify A { assert G == G; }",
        ];
        for body in stateless {
            assert_eq!(
                ill_formed(body),
                ["role `A` acts but holds no state"],
                "{body}"
            );
        }
        for body in [
            "role A { } step s { A { let x = 1; assert x == x; } }",
            "role A { secret x = random(Scalar); } role B { } step s { A -> B: x; B { assert x == x; } }",
            "role A { }",
        ] {
            assert_eq!(ill_formed(body), Vec::<String>::new(), "{body}");
        }
    }

    #[test]
    fn generated_names_are_unique() {
        let body = "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
                    step y { A_step_x { let c = b + b; } } step x_step_y { A { let d = a + a; } }";
        assert_eq!(
            ill_formed(body),
            [
                "role `A_step_x` may generate the name `A_step_x_step_y_0`, as role `A` does; rename the role or the step"
            ]
        );
        let apart = "role A { secret a = random(Scalar); } role A_step_x { secret b = random(Scalar); } \
                     step y { A_step_x { let c = b + b; } } step z { A { let d = a + a; } }";
        assert_eq!(ill_formed(apart), Vec::<String>::new());
    }

    #[test]
    fn goals_resolve_roles_and_variables() {
        let src = "protocol P { group G = Ristretto255; \
            role A { secret x = random(Scalar); public X = x * G; } role B { knows A.X; } \
            verify B { assert X == X; } \
            goal secrecy A.nope; goal agreement B accepts with C on {X}; goal secrecy A.X; \
            goal secrecy B.X; goal soundness D accepts => knows A.x; goal secrecy A.x; \
            goal never { A.y == hash(x) * G + Z.q }; goal never { typo(A.x) == hash(A.x) }; goal never { A.x * G == B.X }; }";
        let diags = analyze(&parse_str(src).unwrap());
        let found: Vec<_> = diags
            .iter()
            .map(|d| {
                (
                    d.severity,
                    d.message.as_str(),
                    &src[d.span.start..d.span.end],
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (
                    Severity::Error,
                    "role `A` never holds a value named `nope`",
                    "nope"
                ),
                (Severity::Error, "unknown role `C` in goal", "C"),
                (
                    Severity::Warning,
                    "secrecy goal for `A.X`, which is declared `public`",
                    "X"
                ),
                (
                    Severity::Warning,
                    "secrecy goal for `B.X`, which is declared `public`",
                    "X"
                ),
                (Severity::Error, "unknown role `D` in goal", "D"),
                (
                    Severity::Error,
                    "role `A` never holds a value named `y`",
                    "y"
                ),
                (Severity::Error, "unknown name `x` in goal", "x"),
                (Severity::Error, "unknown role `Z` in goal", "Z"),
                (
                    Severity::Error,
                    "unknown builtin `typo` (expected `random`, `hash`, `hash_scalar`, or `inv`)",
                    "typo"
                ),
            ]
        );
    }

    #[test]
    fn role_level_nonce_reused_across_sessions_is_rejected() {
        expect_errors(
            "corpus/nonce_reuse_cross_session_role.mb",
            "all 2 sessions of `Prover` reuse it",
        );
        // One session, or a nonce drawn inside the step, is a single use.
        let schnorr = |sessions: &str, role_nonce: &str, step_nonce: &str| {
            format!(
                "protocol T {{ group G = Ristretto255; role P {{ secret x = random(Scalar); public X = x * G; {role_nonce} }} role V {{ knows P.X; }} step a {{ P {{ {step_nonce} let R = k * G; }} P -> V: R; }} step b {{ V {{ let c = random(Scalar); }} V -> P: c; }} step r {{ P {{ let s = k + c * x; }} P -> V: s; }} verify V {{ assert s * G == R + c * X; }} threat {{ sessions P = {sessions}, V = {sessions}; }} goal secrecy P.x; }}"
            )
        };
        let nonce = "nonce k = random(Scalar);";
        for (src, rejected) in [
            (schnorr("2", nonce, ""), true),
            (schnorr("1", nonce, ""), false),
            (schnorr("2", "", nonce), false),
        ] {
            let errors = analyze(&parse_str(&src).unwrap())
                .into_iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            assert_eq!(errors > 0, rejected, "{src}");
        }
    }

    #[test]
    fn schnorr_passes() {
        expect_no_errors("schnorr.mb");
    }

    #[test]
    fn diffie_hellman_passes_without_kdf_warning() {
        let diags = diags_for("diffie_hellman.mb");
        let bad: Vec<_> = diags
            .iter()
            .filter(|d| d.message.contains("deterministic hash"))
            .collect();
        assert!(
            bad.is_empty(),
            "diffie_hellman.mb should not warn on silent KDF derivation: {bad:?}"
        );
    }

    #[test]
    fn commit_reveal_passes() {
        expect_no_errors("commit_reveal.mb");
    }

    #[test]
    fn bad_secret_leak_errors() {
        expect_errors("bad_secret_leak.mb", "cannot be sent without `reveal`");
    }

    #[test]
    fn bad_nonce_reuse_errors() {
        expect_errors("bad_nonce_reuse.mb", "already linearly consumed");
    }

    #[test]
    fn bad_ecdh_leak_errors() {
        expect_errors("bad_ecdh_leak.mb", "cannot be sent without `reveal`");
    }

    #[test]
    fn bad_mask_cancel_errors() {
        expect_errors("bad_mask_cancel.mb", "cannot be sent without `reveal`");
    }

    #[test]
    fn bad_unknown_var_errors() {
        expect_errors("bad_unknown_var.mb", "unknown identifier `nope`");
    }

    #[test]
    fn an_unknown_name_is_reported_once() {
        let src = "protocol P {
            group G = Ristretto255 encoding ristretto255 hash sha256;
            role A {} role B {}
            step s {
                A { let y = nope * G; let z = y + nope; let v = inv(nope); }
                A -> C: y; A -> C: z;
            }
        }";
        let diags = analyze(&parse_str(src).unwrap());
        let got: Vec<_> = diags.iter().map(|d| (d.code, d.message.as_str())).collect();
        assert_eq!(
            got,
            [
                (crate::codes::UNKNOWN_NAME, "unknown identifier `nope`"),
                (crate::codes::UNKNOWN_NAME, "unknown role `C` in send"),
            ]
        );
    }

    #[test]
    fn bad_unblinded_hash_errors_and_warns() {
        let diags = diags_for("bad_unblinded_hash.mb");
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert!(
            errors
                .iter()
                .any(|d| d.message.contains("cannot be sent without `reveal`"))
        );
        assert!(
            warnings
                .iter()
                .any(|d| d.message.contains("dictionary/brute-force risk"))
        );
    }

    #[test]
    fn differing_session_counts_warn() {
        let threat = |counts: &str| {
            let src =
                format!("protocol T {{ role A {{}} role B {{}} threat {{ sessions {counts}; }} }}");
            analyze(&parse_str(&src).unwrap())
        };
        let diags = threat("A = 1, B = 2");
        assert!(
            diags.iter().any(|d| d.severity == Severity::Warning
                && d.message.contains("per-role session counts differ")),
            "{diags:?}"
        );
        assert!(threat("A = 2, B = 2").is_empty());
    }

    #[test]
    fn public_rejects_affine_masked_rhs() {
        // `public m = k + x` — strict-public check must error
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().all(|d| !d.message.contains("strictly public")),
            "public X = x * G should pass strict-public check: {diags:?}"
        );

        let src2 = "protocol T2 {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public bad = x + 1;\n  }\n  role Bob {}\n}\n";
        let ast2 = parse_str(src2).unwrap();
        let diags2 = analyze(&ast2);
        assert!(
            diags2.iter().any(|d| d.message.contains("strictly public")),
            "public bad = x + 1 should fail strict-public: {diags2:?}"
        );
    }

    #[test]
    fn qualified_ref_in_local_verify_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  verify Bob {\n    assert Alice.x == Alice.x;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("qualified `Role.var`")),
            "qualified ref in local verify should error: {diags:?}"
        );
    }

    #[test]
    fn bare_random_in_compound_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar) + 1;\n  }\n  role Bob {}\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().any(|d| d.message.contains("direct RHS")),
            "bare random inside compound RHS should error: {diags:?}"
        );
    }

    #[test]
    fn global_verify_qualified_refs_and_generators() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {\n    knows Alice.X;\n  }\n  verify {\n    assert Alice.X == Bob.X;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        // X is Public — sending it is fine; the qualified ref must be allowed in global verify
        assert!(
            errors.is_empty(),
            "global verify with qualified refs should pass: {errors:?}"
        );
    }

    #[test]
    fn inv_of_zero_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step run {\n    Alice {\n      let y = inv(0);\n    }\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().any(|d| d.message.contains("inv(0)")),
            "inv(0) should error: {diags:?}"
        );
    }

    #[test]
    fn known_benign_multi_party_protocols() {
        // Receive side + idempotent re-send should not error
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n  role Charlie {}\n  step run {\n    Alice -> Bob: X;\n    Alice -> Charlie: X;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "idempotent re-send should pass: {errors:?}"
        );
    }

    #[test]
    fn nonce_reuse_via_alias_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step run {\n    Alice {\n      nonce k = random(Scalar);\n      let m1 = k + x;\n      let m2 = k + 2 * x;\n    }\n    Alice -> Bob: m1, m2;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("already linearly consumed")),
            "second nonce consumption via distinct binding should error: {diags:?}"
        );
    }

    #[test]
    fn imp1_transitive_cancellation_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step leak {\n    Alice {\n      nonce k = random(Scalar);\n      secret y = x - k;\n      let leak = k + y;\n    }\n    Alice -> Bob: leak;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("cannot be sent without `reveal`")),
            "transitive cancellation must error: {diags:?}"
        );
    }

    #[test]
    fn imp1_secret_bound_nonce_reveal_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step leak {\n    Alice {\n      nonce k = random(Scalar);\n      secret y = k;\n    }\n    reveal Alice -> Bob: y;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().any(|d| d.message.contains("contains nonce")),
            "reveal of secret containing nonce must error: {diags:?}"
        );
    }

    #[test]
    fn imp2_inv_of_nonce_does_not_panic() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    nonce k = random(Scalar);\n    let ik = inv(k);\n  }\n  role Bob {}\n}\n";
        let ast = parse_str(src).unwrap();
        let _ = analyze(&ast); // must not panic
    }

    #[test]
    fn imp2_inv_of_nonce_reveal_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    nonce k = random(Scalar);\n    let ik = inv(k);\n  }\n  role Bob {}\n  step boom {\n    reveal Alice -> Bob: ik;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        // base Secret (upgraded from Nonce) — reveal of nonce-containing secret → error
        assert!(
            diags.iter().any(|d| d.message.contains("contains nonce")),
            "reveal of inv(k) must error: {diags:?}"
        );
    }

    #[test]
    fn imp3_hash_of_nonce_without_secret_reveal_errors() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce k = random(Scalar);\n    let h = hash(\"t\", k);\n  }\n  role Bob {}\n  step boom {\n    reveal Alice -> Bob: h;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().any(|d| d.message.contains("contains nonce")),
            "reveal of hash(nonce) must error: {diags:?}"
        );
    }

    #[test]
    fn imp4_compound_secret_hash_masks() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce blind = random(Scalar);\n  }\n  role Bob {}\n  step commit {\n    Alice {\n      let c = hash(\"commit-v1\", x + 1, blind);\n    }\n    Alice -> Bob: c;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "compound-secret hash commitment should hash-mask: {errors:?}"
        );
    }

    #[test]
    fn imp5_type_annotations_checked() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x: Point = random(Scalar);\n    let tag: String = 1;\n  }\n  role Bob {}\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("conflicts with the inferred type")),
            "wrong annotation on secret random should error: {diags:?}"
        );
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("unknown type annotation")),
            "String annotation should error: {diags:?}"
        );
    }

    #[test]
    fn imp6_unary_minus_type_check() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    let b = -true;\n  }\n  role Bob {}\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("unary `-` requires")),
            "unary minus on Bool should error: {diags:?}"
        );
    }

    #[test]
    fn imp7_failed_binding_propagates_poison() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n  }\n  role Bob {}\n  step boom {\n    Alice {\n      let y = nope * G;\n    }\n    Alice -> Bob: y;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        // The poison binding y should be registered — no cascade "unknown identifier `y`"
        assert!(
            !diags
                .iter()
                .any(|d| d.message.contains("unknown identifier `y`")),
            "poison binding should not produce a cascade unknown identifier: {diags:?}"
        );
    }

    #[test]
    fn new1_hash_with_linearly_consumed_direct_nonce_errors() {
        // hash("t", k1, dummy, blind) with k1 already LinearlyConsumed — Branch 3 must error
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    secret dummy = random(Scalar);\n  }\n  role Bob {}\n  step s1 {\n    Alice {\n      nonce k1 = random(Scalar);\n      nonce blind = random(Scalar);\n      let sig = k1 + x;\n    }\n    Alice -> Bob: sig;\n  }\n  step s2 {\n    Alice {\n      let c = hash(\"t\", k1, dummy, blind);\n    }\n    Alice -> Bob: c;\n    reveal Alice -> Bob: dummy, blind;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags
                .iter()
                .any(|d| d.message.contains("already linearly consumed")),
            "NEW-1: hash with linearly-consumed direct nonce must error: {diags:?}"
        );
    }

    #[test]
    fn new1_hash_with_residual_nonce_reveal_errors() {
        // hash("t", k1 + 0, dummy, blind) — k1 linear-consumed before/after blind reveal
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    secret dummy = random(Scalar);\n  }\n  role Bob {}\n  step attack {\n    Alice {\n      nonce k1 = random(Scalar);\n      nonce blind = random(Scalar);\n      let sig = k1 + x;\n      let c = hash(\"t\", k1 + 0, dummy, blind);\n    }\n    Alice -> Bob: c;\n    Alice -> Bob: sig;\n    reveal Alice -> Bob: dummy, blind;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        assert!(
            diags.iter().any(|d| d.message.contains("de-blind")
                || d.message.contains("already linear")
                || d.message.contains("de-blind")),
            "NEW-1: reveal of blind de-blinding commitment with unused/consumed k1 must error: {diags:?}"
        );
    }

    #[test]
    fn new2_recursive_committed_secrets_warnings() {
        // compound secret x + 1 hashed — committed_secrets must contain x
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    nonce blind = random(Scalar);\n  }\n  role Bob {}\n  step commit {\n    Alice {\n      let c = hash(\"commit-v1\", x + 1, blind);\n    }\n    Alice -> Bob: c;\n  }\n  step open {\n    reveal Alice -> Bob: x, blind;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let warnings: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert!(
            warnings.is_empty(),
            "NEW-2: committed secret x IS revealed — no warning expected: {warnings:?}"
        );
    }

    #[test]
    fn new4_public_resend_different_reveal_mode_allowed() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret x = random(Scalar);\n    public X = x * G;\n  }\n  role Bob {}\n  step run {\n    Alice -> Bob: X;\n    reveal Alice -> Bob: X;\n  }\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "NEW-4: Public re-send with differing reveal mode should not error: {errors:?}"
        );
    }

    #[test]
    fn new5_role_level_binding_references_knows_import() {
        let src = "protocol T {\n  group G = Ristretto255;\n  role Alice {\n    secret a = random(Scalar);\n    public A = a * G;\n  }\n  role Bob {\n    knows Alice.A;\n    secret b = random(Scalar);\n    let shared = b * A;\n  }\n  role Charlie {}\n}\n";
        let ast = parse_str(src).unwrap();
        let diags = analyze(&ast);
        let errors: Vec<_> = diags
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "NEW-5: role-level binding referencing knows import should pass: {errors:?}"
        );
    }

    #[test]
    fn advisory1_masked_resend_with_flipped_reveal_mode_is_allowed_and_warns() {
        let affine_a = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    nonce k = random(Scalar);
    let m = k + x;
  }
  role Bob {}
  step run {
    Alice -> Bob: m;
    reveal Alice -> Bob: m;
  }
}"#;
        let affine_b = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    nonce k = random(Scalar);
    let m = k + x;
  }
  role Bob {}
  step run {
    reveal Alice -> Bob: m;
    Alice -> Bob: m;
  }
}"#;
        let hash_a = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    nonce blind = random(Scalar);
    let c = hash("t", x, blind);
  }
  role Bob {}
  step run {
    Alice -> Bob: c;
    reveal Alice -> Bob: c;
  }
}"#;
        let hash_b = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    nonce blind = random(Scalar);
    let c = hash("t", x, blind);
  }
  role Bob {}
  step run {
    reveal Alice -> Bob: c;
    Alice -> Bob: c;
  }
}"#;
        for (label, src) in [
            ("affine non-reveal then reveal", affine_a),
            ("affine reveal then non-reveal", affine_b),
            ("hash non-reveal then reveal", hash_a),
            ("hash reveal then non-reveal", hash_b),
        ] {
            let diags = analyze(&parse_str(src).unwrap());
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors.is_empty(),
                "advisory 1 ({label}): masked re-send must not error: {errors:?}"
            );
            assert!(
                diags.iter().any(|d| {
                    d.severity == Severity::Warning
                        && d.message.contains("redundant `reveal` of a masked value")
                }),
                "advisory 1 ({label}): expected a redundant masked-reveal warning: {diags:?}"
            );
        }
    }

    #[test]
    fn advisory1_public_resend_with_reveal_warns_redundant() {
        let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    public X = x * G;
  }
  role Bob {}
  step run {
    Alice -> Bob: X;
    reveal Alice -> Bob: X;
  }
}"#;
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "advisory 1: Public re-send must not error: {errors:?}"
        );
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Warning
                    && d.message.contains("redundant `reveal` of a public value")
            }),
            "advisory 1: Public re-send with reveal must emit the redundant-reveal warning: {diags:?}"
        );
    }

    #[test]
    fn advisory2_local_verify_preserves_dlog_warning_suppression() {
        let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    public X = x * G;
  }
  role Bob {
    knows Alice.X;
  }
  verify Bob {
    assert X == X;
  }
  verify {
    assert (Alice.x + 1) * G == Alice.X + G;
  }
}"#;
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "advisory 2: protocol should have no errors: {errors:?}"
        );
        let warnings: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .collect();
        assert!(
            warnings.is_empty(),
            "advisory 2: local verify must not re-enable DLog warnings for later global verify: {warnings:?}"
        );
    }

    #[test]
    fn advisory3_same_role_forward_references_are_rejected() {
        let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    public X = x * G;
    secret x = random(Scalar);
  }
  role Bob {}
}"#;
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.iter().any(|d| {
                d.message.contains("forward reference")
                    && d.message.contains("before it is declared")
            }),
            "advisory 3: forward role-level binding reference must error clearly: {errors:?}"
        );

        let knows_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret a = random(Scalar);
    public A = a * G;
  }
  role Bob {
    let shared = b * A;
    knows Alice.A;
    secret b = random(Scalar);
  }
  role Charlie {}
}"#;
        let knows_diags = analyze(&parse_str(knows_src).unwrap());
        let knows_errors: Vec<_> = knows_diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            knows_errors.iter().any(|d| {
                d.message.contains("forward reference")
                    && d.message.contains("before it is declared")
            }),
            "advisory 3: forward reference to a knows import declared later must error clearly: {knows_errors:?}"
        );
    }

    #[test]
    fn advisory4_alias_committed_secret_tracks_underlying_secret() {
        let reveal_x = r#"protocol T {
  role Alice {
    secret x = random(Scalar);
    nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
    Alice {
      let y = x;
      let c = hash("t", y, blind);
    }
    Alice -> Bob: c;
  }
  step open {
    reveal Alice -> Bob: x, blind;
  }
}"#;
        let reveal_y = r#"protocol T {
  role Alice {
    secret x = random(Scalar);
    nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
    Alice {
      let y = x;
      let c = hash("t", y, blind);
    }
    Alice -> Bob: c;
  }
  step open {
    reveal Alice -> Bob: y, blind;
  }
}"#;
        for (label, src) in [("reveal x", reveal_x), ("reveal y", reveal_y)] {
            let diags = analyze(&parse_str(src).unwrap());
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors.is_empty(),
                "advisory 4 ({label}): alias commit-reveal should have no errors: {errors:?}"
            );
            let warnings: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Warning)
                .collect();
            assert!(
                warnings.is_empty(),
                "advisory 4 ({label}): revealing the underlying secret (or its alias) must clear the unrevealed-secret warning: {warnings:?}"
            );
        }
    }

    #[test]
    fn advisory4_generator_alias_uses_flow_generator_for_dlog_skip() {
        for decl in ["public myG = G;", "let myG = G;"] {
            let src = format!(
                r#"protocol T {{
  group G = Ristretto255;
  role Alice {{
    secret x = random(Scalar);
    {decl}
    secret y = random(Scalar);
    nonce blind = random(Scalar);
  }}
  role Bob {{}}
  step commit {{
    Alice {{
      let c = hash("t", x * myG, y, blind);
    }}
    Alice -> Bob: c;
  }}
  step open {{
    reveal Alice -> Bob: y, blind;
  }}
}}"#
            );
            let diags = analyze(&parse_str(&src).unwrap());
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors.is_empty(),
                "advisory 4 ({decl}): protocol should have no errors: {errors:?}"
            );
            let warnings: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Warning)
                .collect();
            assert!(
                warnings.is_empty(),
                "advisory 4 ({decl}): x * myG is a DLog carve-out via an alias, so x is not a committed secret: {warnings:?}"
            );
        }

        let negated = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    let ng = -G;
    secret y = random(Scalar);
    nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
    Alice {
      let c = hash("t", x * ng, y, blind);
    }
    Alice -> Bob: c;
  }
  step open {
    reveal Alice -> Bob: y, blind;
  }
}"#;
        let diags = analyze(&parse_str(negated).unwrap());
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
            }),
            "advisory 4: negated generator is not a generator, so x must still be tracked as a committed secret: {diags:?}"
        );
    }

    #[test]
    fn advisory5_random_wrong_arity_reports_arity_error() {
        for (label, decl) in [
            ("zero args secret", "secret x = random();"),
            ("two args let", "let x = random(Scalar, Scalar);"),
            ("zero args public", "public p = random();"),
        ] {
            let src = format!(
                r#"protocol T {{
  group G = Ristretto255;
  role Alice {{
    {decl}
  }}
  role Bob {{}}
}}"#
            );
            let diags = analyze(&parse_str(&src).unwrap());
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors
                    .iter()
                    .any(|d| { d.message.contains("random() takes exactly one argument") }),
                "advisory 5 ({label}): wrong-arity direct random must report an arity error: {errors:?}"
            );
            assert!(
                !errors
                    .iter()
                    .any(|d| d.message.contains("only allowed as the direct RHS")),
                "advisory 5 ({label}): wrong-arity direct random must not fall through to a placement error: {errors:?}"
            );
        }
    }

    #[test]
    fn advisory5_failed_send_poisons_receiver_so_verify_has_no_unknown_cascade() {
        let nonce_reuse = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
  }
  role Bob {}
  step boom {
    Alice {
      nonce k = random(Scalar);
      let m1 = k + x;
      let m2 = k + 2 * x;
    }
    Alice -> Bob: m1, m2;
  }
  verify Bob {
    assert m2 == m2;
  }
}"#;
        let secret_reveal = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
  }
  role Bob {}
  step boom {
    Alice -> Bob: x;
  }
  verify Bob {
    assert x == x;
  }
}"#;
        for (label, src, needle, missing) in [
            (
                "nonce reuse",
                nonce_reuse,
                "already linearly consumed",
                "m2",
            ),
            (
                "missing reveal",
                secret_reveal,
                "cannot be sent without `reveal`",
                "x",
            ),
        ] {
            let diags = analyze(&parse_str(src).unwrap());
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors.iter().any(|d| d.message.contains(needle)),
                "advisory 5 ({label}): expected the original send error: {errors:?}"
            );
            assert!(
                !errors.iter().any(|d| {
                    d.message
                        .contains(&format!("unknown identifier `{missing}`"))
                }),
                "advisory 5 ({label}): failed send must poison the receiver binding and avoid an unknown-identifier cascade: {errors:?}"
            );
        }

        for file in ["bad_nonce_reuse.mb", "goals/bad_nonce_reuse.mb"] {
            let diags = diags_for(file);
            assert!(
                !diags
                    .iter()
                    .any(|d| d.message.contains("unknown identifier `s2`")),
                "advisory 5: {file} must not cascade an unknown identifier for s2: {diags:?}"
            );
        }
    }

    #[test]
    fn advisory1_secret_resend_still_requires_matching_reveal_mode_and_nonce_stays_consumed() {
        let secret_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
  }
  role Bob {}
  step run {
    reveal Alice -> Bob: x;
    Alice -> Bob: x;
  }
}"#;
        let diags = analyze(&parse_str(secret_src).unwrap());
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Error && d.message.contains("must use the same reveal mode")
            }),
            "advisory 1 guard: unmasked Secret re-sends must still require a matching reveal mode: {diags:?}"
        );

        let masked_src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    nonce k = random(Scalar);
    let m = k + x;
  }
  role Bob {}
  step run {
    Alice -> Bob: m;
    reveal Alice -> Bob: m;
  }
  step reuse {
    Alice {
      let m2 = k + 2 * x;
    }
    Alice -> Bob: m2;
  }
}"#;
        let diags = analyze(&parse_str(masked_src).unwrap());
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Error && d.message.contains("already linearly consumed")
            }),
            "advisory 1 guard: allowing a masked idempotent re-send must not release the consumed nonce: {diags:?}"
        );
    }

    #[test]
    fn advisory4_partial_reveal_of_derived_commitment_still_warns() {
        let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    secret y = random(Scalar);
    nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
    Alice {
      let z = x + y;
      let c = hash("t", z, blind);
    }
    Alice -> Bob: c;
  }
  step open {
    reveal Alice -> Bob: x, blind;
  }
}"#;
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "advisory 4 guard: protocol should have no errors: {errors:?}"
        );
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
            }),
            "advisory 4 guard: revealing x but not y must still warn about unrevealed y: {diags:?}"
        );
    }

    #[test]
    fn advisory4_derived_reveal_does_not_mark_inputs_revealed() {
        let src = r#"protocol T {
  group G = Ristretto255;
  role Alice {
    secret x = random(Scalar);
    secret y = random(Scalar);
    nonce blind = random(Scalar);
  }
  role Bob {}
  step commit {
    Alice {
      let z = x + y;
      let c = hash("t", x, blind);
    }
    Alice -> Bob: c;
  }
  step open {
    reveal Alice -> Bob: z, blind;
  }
}"#;
        let diags = analyze(&parse_str(src).unwrap());
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "advisory 4: protocol should have no errors: {errors:?}"
        );
        assert!(
            diags.iter().any(|d| {
                d.severity == Severity::Warning && d.message.contains("blinded alongside secrets")
            }),
            "advisory 4: revealing derived z = x + y must not mark independent secret x (in the opened commitment) as revealed: {diags:?}"
        );
    }

    #[test]
    fn every_bad_example_is_still_rejected() {
        let examples_dir = format!("{}/../../examples", env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for dir in [examples_dir.clone(), format!("{examples_dir}/goals")] {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.starts_with("bad_") && name.ends_with(".mb") {
                    files.push(path);
                }
            }
        }
        files.sort();
        assert!(
            !files.is_empty(),
            "expected to find bad_*.mb examples under {examples_dir}"
        );
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            // Stage S1 `fn` examples may be rejected during parsing/macro expansion
            // rather than by the analyzer; either stage is a rejection.
            let diags = match parse_str(&source) {
                Ok(ast) => analyze(&ast),
                Err(errs) => errs,
            };
            assert!(
                diags.iter().any(|d| d.severity == Severity::Error),
                "bad_* example {} must still be rejected: {diags:?}",
                path.display()
            );
        }
    }

    #[test]
    fn all_good_examples_have_no_errors() {
        let examples_dir = format!("{}/../../examples", env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        for dir in [examples_dir.clone(), format!("{examples_dir}/goals")] {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if name.ends_with(".mb") && !name.starts_with("bad_") {
                    files.push(path);
                }
            }
        }
        files.sort();
        assert!(
            !files.is_empty(),
            "expected to find good examples under {examples_dir}"
        );
        for path in files {
            let source = std::fs::read_to_string(&path).unwrap();
            let ast =
                parse_str(&source).unwrap_or_else(|e| panic!("parse {}: {e:?}", path.display()));
            let diags = analyze(&ast);
            let errors: Vec<_> = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            assert!(
                errors.is_empty(),
                "good example {} must have no errors: {errors:?}",
                path.display()
            );
        }
    }
}
