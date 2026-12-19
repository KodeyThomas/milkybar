use std::collections::{BTreeMap, BTreeSet, HashMap};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Env, Ev, Poly, Sym};
use super::deriv::{Deriv, resolve_deriv};
use super::eval::Ctx;
use crate::ast::{BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};
use crate::codes;
use crate::group::{Field, GroupId};
use crate::runtime::{Setup, Value, generator};
use crate::span::{Diagnostic, Span};

#[derive(Clone, Debug)]
pub(super) enum Opt<F: Field> {
    Honest,
    Replay(usize),
    Chosen,
    Offset,
    Identity,
    Derived(Deriv<F>),
}

impl<F: Field> Opt<F> {
    pub(super) fn label(&self) -> String {
        match self {
            Opt::Honest => "honest".into(),
            Opt::Replay(j) => format!("REPLAYED from session {j}"),
            Opt::Chosen => "ATTACKER-CHOSEN value".into(),
            Opt::Offset => "TAMPERED (+1 / +G)".into(),
            Opt::Identity => "ATTACKER-CHOSEN zero/identity".into(),
            Opt::Derived(d) => format!("DERIVED {}", d.describe()),
        }
    }
}

pub(super) struct Wire<F: Field> {
    pub(super) session: usize,
    pub(super) slot_index: usize,
    pub(super) step: String,
    pub(super) from: String,
    pub(super) to: String,
    pub(super) var: String,
    pub(super) reveal: bool,
    pub(super) sent: Dual<F>,
    pub(super) delivered: Dual<F>,
    pub(super) opt: Opt<F>,
    pub(super) aborted_delivery: bool,
}

pub(super) struct RunData<'a, R: RngCore + CryptoRng, F: Field> {
    pub(super) ctx: Ctx<'a, R, F>,
    pub(super) longterm: BTreeMap<String, Env<F>>,
    pub(super) envs: Vec<BTreeMap<String, Env<F>>>,
    /// Role-level bindings whose final declaration is `public` (by identity:
    /// role, variable). A later `secret`/`let` binding with the same name
    /// removes the earlier public declaration.
    pub(super) role_publics: BTreeMap<String, BTreeSet<String>>,
    /// Public bindings visible in each session's environment, tracking
    /// shadowing by step-level bindings and later deliveries.
    pub(super) session_publics: Vec<BTreeMap<String, BTreeSet<String>>>,
    pub(super) wires: Vec<Wire<F>>,
    pub(super) accepted: Vec<BTreeSet<String>>,
    /// Roles that aborted in each session.
    pub(super) aborted: Vec<BTreeSet<String>>,
    pub(super) solve: Option<SolveTrace<F>>,
}

fn is_random_call(e: &Expr) -> bool {
    matches!(&e.kind, ExprKind::Call { callee, .. } if callee.name == "random")
}

pub(super) fn send_slots(proto: &Protocol) -> Vec<(String, String)> {
    let mut v = Vec::new();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::Send(s) = it {
                for _ in &s.vars {
                    v.push((s.from.name.clone(), s.to.name.clone()));
                }
            }
        }
    }
    v
}

pub(super) fn options_for<F: Field>(session: usize, passive: bool) -> Vec<Opt<F>> {
    if passive {
        return vec![Opt::Honest];
    }
    let mut o = vec![Opt::Honest];
    for j in 0..session {
        o.push(Opt::Replay(j));
    }
    o.extend([Opt::Chosen, Opt::Offset, Opt::Identity]);
    o
}

/// Requests that every delivery in one session be replaced by an unknown, so the
/// verifier's acceptance condition can be solved for the delivered values.
pub(super) struct MarkerPlan {
    pub(super) session: usize,
    /// Whose `verify` block is the acceptance condition (asserts are collected
    /// for this role only).
    pub(super) role: String,
    /// Mark every session's deliveries instead, each concretely the honest
    /// value so no role aborts, and a point spanning every generator.
    pub(super) generic: bool,
}

/// One delivered value the marker run left as an unknown.
#[derive(Clone, Debug)]
pub(super) struct MarkedSlot<F: Field> {
    /// Global slot index (`session * slots_per_session + slot`).
    pub(super) slot: usize,
    pub(super) is_point: bool,
    pub(super) var: String,
    /// Atom standing for the unknown in the assert polynomials.
    pub(super) marker: usize,
    /// The value the sender put on the wire, as a polynomial.
    pub(super) sent: Poly<F>,
}

/// What a marker run leaves behind.
pub(super) struct SolveTrace<F: Field> {
    /// Marked deliveries in delivery order.
    pub(super) slots: Vec<MarkedSlot<F>>,
    /// The verifier's acceptance condition, as polynomials.
    pub(super) asserts: Vec<Poly<F>>,
    pub(super) algebraic: bool,
    /// The session's roles assert inside a step, so acceptance is not only
    /// `verify { .. }`.
    pub(super) step_asserts: bool,
    /// Atoms carrying `Bytes` deliveries, which the search cannot rewrite.
    pub(super) bytes_atoms: Vec<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueType {
    Scalar,
    Point,
    Bytes,
    Bool,
    Str,
}

fn dual_value_type<F: Field>(d: &Dual<F>) -> Option<ValueType> {
    match &d.sym {
        Sym::Scalar(_) => Some(ValueType::Scalar),
        Sym::Point(_) => Some(ValueType::Point),
        Sym::Bytes(_) => Some(ValueType::Bytes),
        Sym::Bool => Some(ValueType::Bool),
        Sym::Str(_) => Some(ValueType::Str),
    }
}

fn expr_value_type<F: Field>(
    env: &Env<F>,
    gens: &BTreeSet<String>,
    locals: &HashMap<String, ValueType>,
    e: &Expr,
) -> Option<ValueType> {
    match &e.kind {
        ExprKind::Int(_) => Some(ValueType::Scalar),
        ExprKind::String(_) => Some(ValueType::Str),
        ExprKind::Bool(_) => Some(ValueType::Bool),
        ExprKind::Ident(n) => locals
            .get(n)
            .copied()
            .or_else(|| env.get(n).and_then(dual_value_type))
            .or_else(|| gens.contains(n).then_some(ValueType::Point)),
        ExprKind::Qualified { .. } => None,
        ExprKind::Unary { expr, .. } => expr_value_type(env, gens, locals, expr),
        ExprKind::Binary { op, left, right } => {
            let l = expr_value_type(env, gens, locals, left)?;
            let r = expr_value_type(env, gens, locals, right)?;
            match op {
                BinaryOp::Add | BinaryOp::Sub => (l == r).then_some(l),
                BinaryOp::Mul => match (l, r) {
                    (ValueType::Scalar, ValueType::Scalar) => Some(ValueType::Scalar),
                    (ValueType::Scalar, ValueType::Point)
                    | (ValueType::Point, ValueType::Scalar) => Some(ValueType::Point),
                    _ => None,
                },
                BinaryOp::Eq | BinaryOp::Neq => Some(ValueType::Bool),
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => match args.first().map(|a| &a.kind) {
                Some(ExprKind::Ident(t)) if t == "Scalar" => Some(ValueType::Scalar),
                Some(ExprKind::Ident(t)) if t == "Bytes" => Some(ValueType::Bytes),
                _ => None,
            },
            "hash" => Some(ValueType::Bytes),
            "hash_scalar" | "inv" => Some(ValueType::Scalar),
            _ => None,
        },
    }
}

fn placeholder_for_type<R: RngCore + CryptoRng, F: Field>(
    ctx: &mut Ctx<'_, R, F>,
    label: &str,
    t: ValueType,
) -> Dual<F> {
    match t {
        ValueType::Scalar => Dual {
            sym: Sym::Scalar(Poly::default()),
            val: Value::Scalar(F::ZERO.into()),
        },
        ValueType::Point => Dual {
            sym: Sym::Point(Poly::default()),
            val: Value::Point(F::identity().into()),
        },
        ValueType::Bytes => ctx.fresh_bytes(label.to_string(), true, Vec::new()),
        ValueType::Bool => Dual {
            sym: Sym::Bool,
            val: Value::Bool(false),
        },
        ValueType::Str => Dual {
            sym: Sym::Str(String::new()),
            val: Value::Str(String::new()),
        },
    }
}

/// A type-only template for a delivery whose nominal sender aborted before
/// producing the value. The attacker can still choose a value of the wire's
/// type; never use another role's private state as that value.
#[allow(clippy::too_many_arguments)]
fn aborted_sender_template<R: RngCore + CryptoRng, F: Field>(
    ctx: &mut Ctx<'_, R, F>,
    proto: &Protocol,
    step: &str,
    from: &str,
    to: &str,
    var: &str,
    env: &Env<F>,
    wires: &[Wire<F>],
) -> Option<Dual<F>> {
    let label = format!("attacker.aborted.{var}");
    if let Some(t) = wires
        .iter()
        .rev()
        .find(|w| w.step == step && w.from == from && w.to == to && w.var == var)
        .and_then(|w| dual_value_type(&w.sent))
    {
        return Some(placeholder_for_type(ctx, &label, t));
    }
    let gens: BTreeSet<String> = ctx.generators.keys().cloned().collect();
    // Prefer the current step's binding before the send; an earlier value of
    // the same name in `env` may have a different (stale) type.
    for st in &proto.steps {
        if st.name.name != step {
            continue;
        }
        let mut ty: Option<ValueType> = None;
        let mut locals: HashMap<String, ValueType> = HashMap::new();
        for it in &st.items {
            match it {
                StepItem::RoleBlock(rb) if rb.role.name == from => {
                    for stmt in &rb.stmts {
                        if let LocalStmt::Binding(b) = stmt {
                            let t = expr_value_type(env, &gens, &locals, &b.value);
                            if let Some(t) = t {
                                locals.insert(b.name.name.clone(), t);
                            } else {
                                locals.remove(&b.name.name);
                            }
                            if b.name.name == var {
                                ty = t;
                            }
                        }
                    }
                }
                StepItem::Send(sd)
                    if sd.from.name == from
                        && sd.to.name == to
                        && sd.vars.iter().any(|v| v.name == var) =>
                {
                    if let Some(t) = ty {
                        return Some(placeholder_for_type(ctx, &label, t));
                    }
                    break;
                }
                _ => {}
            }
        }
        if let Some(t) = ty {
            return Some(placeholder_for_type(ctx, &label, t));
        }
    }
    if let Some(t) = env.get(var).and_then(dual_value_type) {
        return Some(placeholder_for_type(ctx, &label, t));
    }
    for r in &proto.roles {
        if r.name.name != from {
            continue;
        }
        for it in &r.items {
            if let RoleItem::Binding(b) = it
                && b.name.name == var
                && let Some(t) = expr_value_type(env, &gens, &HashMap::new(), &b.value)
            {
                return Some(placeholder_for_type(ctx, &label, t));
            }
        }
    }
    None
}

/// Whether `v` survives the group's wire codec, `decode(encode(v))`: always for
/// Ristretto255; every value but the identity for secp256k1.
fn encodable<F: Field>(v: &Value) -> bool {
    F::GROUP == GroupId::Ristretto255 || v.transmit().is_some()
}

/// Whether the group's encoding represents the identity point.
pub(super) fn identity_encodable<F: Field>() -> bool {
    encodable::<F>(&Value::Point(F::identity().into()))
}

/// Derived attacker terms (symbolic derivations and constant deliveries) are
/// only sound when the symbolic model can distinguish every declared generator.
pub(super) fn derived_terms_allowed(proto: &Protocol) -> bool {
    proto.groups.len() <= 1
}

/// Why a symbolic run could not be completed: a malformed protocol
/// expression (located when the evaluator knows where) or an unresolvable
/// configuration.
#[derive(Debug)]
pub(super) struct SimError {
    pub(super) message: String,
    pub(super) span: Option<Span>,
}

impl SimError {
    /// A diagnostic at the failing expression, or at `fallback` when the
    /// failure has no source location.
    pub(super) fn diagnostic(self, fallback: Span) -> Diagnostic {
        Diagnostic::error(
            codes::SIMULATION,
            self.message,
            self.span.unwrap_or(fallback),
        )
    }
}

impl<T: Into<String>> From<T> for SimError {
    fn from(message: T) -> SimError {
        SimError {
            message: message.into(),
            span: None,
        }
    }
}

impl std::fmt::Display for SimError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(super) fn simulate<'a, R: RngCore + CryptoRng, F: Field>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt<F>],
    rewind: Option<&str>,
    markers: Option<&MarkerPlan>,
) -> Result<RunData<'a, R, F>, SimError> {
    let profile = proto.group_profile().map_err(|d| SimError {
        message: d.message,
        span: Some(d.span),
    })?;
    let mut atoms_seed: Vec<Atom<F>> = Vec::new();
    // One atom per declared generator, each holding its concrete point. The
    // first declared group is the group's standard generator, matching `run`.
    let mut generator_atoms: BTreeMap<String, usize> = BTreeMap::new();
    let mut gen0 = None;
    for (index, g) in proto.groups.iter().enumerate() {
        let id = atoms_seed.len();
        atoms_seed.push(Atom {
            label: format!("generator:{}", g.generator.name),
            val: Value::Point(generator(profile, index, g)),
            deps: None,
            attacker: false,
            key: None,
        });
        generator_atoms.insert(g.generator.name.clone(), id);
        gen0.get_or_insert(id);
    }
    let mut ctx = Ctx {
        rng,
        profile,
        atoms: atoms_seed,
        generators: generator_atoms,
        gen0,
        label: String::new(),
        program_oracle: false,
        markers: BTreeSet::new(),
        marker_deps: BTreeSet::new(),
        draws: Vec::new(),
    };
    let mut longterm: BTreeMap<String, Env<F>> = proto
        .roles
        .iter()
        .map(|r| (r.name.name.clone(), Env::new()))
        .collect();
    let mut role_publics: BTreeMap<String, BTreeSet<String>> = proto
        .roles
        .iter()
        .map(|r| (r.name.name.clone(), BTreeSet::new()))
        .collect();
    for r in &proto.roles {
        let Some(set) = role_publics.get_mut(&r.name.name) else {
            continue;
        };
        for it in &r.items {
            match it {
                RoleItem::Binding(b) => {
                    if b.kind == BindingKind::Public {
                        set.insert(b.name.name.clone());
                    } else {
                        set.remove(&b.name.name);
                    }
                }
                RoleItem::Knows(k) => {
                    set.remove(&k.var.name);
                }
            }
        }
    }

    let mut pending: Vec<(&str, &RoleItem)> = proto
        .roles
        .iter()
        .flat_map(|r| r.items.iter().map(move |i| (r.name.name.as_str(), i)))
        .collect();
    let (mut setup, mut pass) = (Setup::default(), 0);
    while !pending.is_empty() {
        let before = pending.len();
        let mut next = Vec::new();
        let mut blocked: BTreeSet<&str> = BTreeSet::new();
        for (role, item) in pending {
            if blocked.contains(role) {
                next.push((role, item));
                continue;
            }
            let res: Result<(), Ev> = match item {
                RoleItem::Knows(k) => longterm
                    .get(&k.owner.name)
                    .and_then(|e| e.get(&k.var.name))
                    .cloned()
                    .map(|d| {
                        longterm
                            .get_mut(role)
                            .unwrap()
                            .insert(k.var.name.clone(), d);
                    })
                    .ok_or(Ev::Unbound),
                RoleItem::Binding(b) => {
                    ctx.label = format!("{role}.{}", b.name.name);
                    let env = longterm.get(role).unwrap().clone();
                    ctx.eval(&env, &b.value).map(|d| {
                        longterm
                            .get_mut(role)
                            .unwrap()
                            .insert(b.name.name.clone(), d);
                    })
                }
            };
            match res {
                Ok(()) => setup.record(role, item, pass),
                Err(Ev::Unbound) => {
                    blocked.insert(role);
                    next.push((role, item));
                }
                Err(Ev::Fatal(message, span)) => return Err(SimError { message, span }),
            }
        }
        if next.len() == before {
            return Err("unresolved role-level dependency".into());
        }
        pending = next;
        pass += 1;
    }
    // A `knows` import the encoding cannot carry aborts its owner, as in a replay.
    let longterm_aborted = setup.aborted(|owner, var| encodable::<F>(&longterm[owner][var].val));

    let nslots = send_slots(proto).len();
    let mut envs: Vec<BTreeMap<String, Env<F>>> = Vec::new();
    let mut session_publics: Vec<BTreeMap<String, BTreeSet<String>>> = Vec::new();
    let mut wires: Vec<Wire<F>> = Vec::new();
    let mut accepted: Vec<BTreeSet<String>> = Vec::new();
    let mut aborted_roles: Vec<BTreeSet<String>> = Vec::new();
    let mut random_cache: HashMap<(String, String), Dual<F>> = HashMap::new();
    let mut marked_slots: Vec<MarkedSlot<F>> = Vec::new();
    let mut bytes_atoms: Vec<usize> = Vec::new();
    let mut step_asserts = false;
    let mut solve: Option<SolveTrace<F>> = None;

    for s in 0..sessions {
        let mut senv = longterm.clone();
        let mut spub = role_publics.clone();
        let mut aborted = longterm_aborted.clone();
        let mut slot = 0usize;
        for step in &proto.steps {
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(rb) => {
                        let role = rb.role.name.clone();
                        if !senv.contains_key(&role) {
                            return Err(format!(
                                "unknown role `{role}` in step `{}`",
                                step.name.name
                            )
                            .into());
                        }
                        if aborted.contains(&role) {
                            continue;
                        }
                        for stmt in &rb.stmts {
                            match stmt {
                                LocalStmt::Binding(b) => {
                                    let cache_key = (role.clone(), b.name.name.clone());
                                    let rewinding = rewind == Some(role.as_str());
                                    if rewinding
                                        && s > 0
                                        && is_random_call(&b.value)
                                        && let Some(d) = random_cache.get(&cache_key)
                                    {
                                        senv.get_mut(&role)
                                            .unwrap()
                                            .insert(b.name.name.clone(), d.clone());
                                        if let Some(set) = spub.get_mut(&role) {
                                            if b.kind == BindingKind::Public {
                                                set.insert(b.name.name.clone());
                                            } else {
                                                set.remove(&b.name.name);
                                            }
                                        }
                                        continue;
                                    }
                                    ctx.label = format!("{role}.{}#{s}", b.name.name);
                                    ctx.program_oracle = rewinding && s > 0;
                                    let r = ctx.eval(&senv[&role], &b.value);
                                    ctx.program_oracle = false;
                                    match r {
                                        Ok(d) => {
                                            if rewinding && s == 0 && is_random_call(&b.value) {
                                                random_cache.insert(cache_key, d.clone());
                                            }
                                            senv.get_mut(&role)
                                                .unwrap()
                                                .insert(b.name.name.clone(), d);
                                            if let Some(set) = spub.get_mut(&role) {
                                                if b.kind == BindingKind::Public {
                                                    set.insert(b.name.name.clone());
                                                } else {
                                                    set.remove(&b.name.name);
                                                }
                                            }
                                        }
                                        Err(Ev::Unbound) => {
                                            aborted.insert(role.clone());
                                            break;
                                        }
                                        Err(Ev::Fatal(message, span)) => {
                                            return Err(SimError { message, span });
                                        }
                                    }
                                }
                                LocalStmt::Assert(a) => {
                                    if markers.is_some_and(|m| m.session == s) {
                                        step_asserts = true;
                                    }
                                    ctx.program_oracle = false;
                                    match ctx.eval(&senv[&role], &a.expr) {
                                        Ok(Dual {
                                            val: Value::Bool(true),
                                            ..
                                        }) => {}
                                        Ok(_) | Err(Ev::Unbound) => {
                                            aborted.insert(role.clone());
                                            break;
                                        }
                                        Err(Ev::Fatal(message, span)) => {
                                            return Err(SimError { message, span });
                                        }
                                    }
                                }
                            }
                        }
                    }
                    StepItem::Send(sd) => {
                        if !senv.contains_key(&sd.from.name) {
                            return Err(format!(
                                "unknown role `{}` in step `{}`",
                                sd.from.name, step.name.name
                            )
                            .into());
                        }
                        if !senv.contains_key(&sd.to.name) {
                            return Err(format!(
                                "unknown role `{}` in step `{}`",
                                sd.to.name, step.name.name
                            )
                            .into());
                        }
                        for var in &sd.vars {
                            let k = s * nslots + slot;
                            slot += 1;
                            let opt = config.get(k).cloned().unwrap_or(Opt::Honest);
                            if let Opt::Derived(d) = &opt
                                && !d.is_constant()
                                && !derived_terms_allowed(proto)
                            {
                                return Err(
                                    "derived attacker terms are disabled for protocols with multiple generators".into(),
                                );
                            }
                            let bound_sent = senv
                                .get(&sd.from.name)
                                .and_then(|e| e.get(&var.name))
                                .cloned();
                            // A value the encoding cannot represent never reaches
                            // the wire: its sender aborts, as in a replay.
                            if bound_sent.as_ref().is_some_and(|d| !encodable::<F>(&d.val)) {
                                aborted.insert(sd.from.name.clone());
                            }
                            let sender_aborted = aborted.contains(&sd.from.name);
                            let sender_missing = sender_aborted || bound_sent.is_none();
                            if sender_missing && matches!(opt, Opt::Honest) {
                                continue;
                            }
                            let (sent, aborted_delivery) = if sender_missing {
                                if let Opt::Replay(j) = &opt {
                                    let replayed = wires.iter().any(|w| {
                                        w.session == *j
                                            && w.step == step.name.name
                                            && w.from == sd.from.name
                                            && w.to == sd.to.name
                                            && w.var == var.name
                                    });
                                    if !replayed {
                                        continue;
                                    }
                                }
                                let Some(template) = aborted_sender_template(
                                    &mut ctx,
                                    proto,
                                    &step.name.name,
                                    &sd.from.name,
                                    &sd.to.name,
                                    &var.name,
                                    &senv[&sd.from.name],
                                    &wires,
                                ) else {
                                    continue;
                                };
                                (template, true)
                            } else {
                                (bound_sent.expect("bound sender value"), false)
                            };
                            let generic = markers.is_some_and(|m| m.generic);
                            let marked = markers.is_some_and(|m| generic || m.session == s)
                                && !aborted_delivery;
                            let algebraic = matches!(sent.sym, Sym::Scalar(_) | Sym::Point(_));
                            let delivered = if marked && algebraic {
                                let point = matches!(sent.val, Value::Point(_));
                                let (d, atom) = if generic {
                                    ctx.generic_marker(&sent, k)
                                } else {
                                    ctx.marker(point, k)
                                };
                                let (Sym::Scalar(p) | Sym::Point(p)) = &sent.sym else {
                                    unreachable!()
                                };
                                marked_slots.push(MarkedSlot {
                                    slot: k,
                                    is_point: point,
                                    var: var.name.clone(),
                                    marker: atom,
                                    sent: p.clone(),
                                });
                                d
                            } else if generic && marked && matches!(sent.sym, Sym::Bytes(_)) {
                                ctx.generic_marker(&sent, k).0
                            } else {
                                if marked && let Sym::Bytes(id) = &sent.sym {
                                    bytes_atoms.push(*id);
                                }
                                match &opt {
                                    // A derived delivery that cannot be rebuilt is a
                                    // defect, never a quiet fall back to honest.
                                    Opt::Derived(d) => {
                                        resolve_deriv(d, &sent, k, &wires, &longterm, &mut ctx)
                                            .ok_or("a derived delivery could not be replayed")?
                                    }
                                    other => apply_opt(
                                        &mut ctx,
                                        other,
                                        &sent,
                                        &wires,
                                        s,
                                        &step.name.name,
                                        &sd.from.name,
                                        &sd.to.name,
                                        &var.name,
                                    ),
                                }
                            };
                            // Bytes that do not decode abort the receiver.
                            if !encodable::<F>(&delivered.val) {
                                aborted.insert(sd.to.name.clone());
                            } else if !aborted.contains(&sd.to.name) {
                                senv.get_mut(&sd.to.name)
                                    .unwrap()
                                    .insert(var.name.clone(), delivered.clone());
                                if let Some(set) = spub.get_mut(&sd.to.name) {
                                    set.remove(&var.name);
                                }
                            }
                            wires.push(Wire {
                                session: s,
                                slot_index: k,
                                step: step.name.name.clone(),
                                from: sd.from.name.clone(),
                                to: sd.to.name.clone(),
                                var: var.name.clone(),
                                reveal: sd.is_reveal,
                                sent: if aborted_delivery {
                                    delivered.clone()
                                } else {
                                    sent
                                },
                                delivered,
                                opt,
                                aborted_delivery,
                            });
                        }
                    }
                }
            }
        }

        let mut acc: BTreeSet<String> = BTreeSet::new();
        let mut roles_with_verify: BTreeSet<&str> = BTreeSet::new();
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        for v in &proto.verifies {
            let Some(role) = &v.role else { continue };
            if !senv.contains_key(&role.name) {
                return Err(format!("unknown role `{}` in `verify` block", role.name).into());
            }
            roles_with_verify.insert(role.name.as_str());
            if aborted.contains(&role.name) {
                failed.insert(role.name.as_str());
                continue;
            }
            for a in &v.asserts {
                match ctx.eval(&senv[&role.name], &a.expr) {
                    Ok(Dual {
                        val: Value::Bool(true),
                        ..
                    }) => {}
                    Ok(_) | Err(Ev::Unbound) => {
                        failed.insert(role.name.as_str());
                    }
                    Err(Ev::Fatal(message, span)) => return Err(SimError { message, span }),
                }
            }
        }
        for r in roles_with_verify {
            if !failed.contains(r) {
                acc.insert(r.to_string());
            }
        }

        if let Some(plan) = markers.filter(|p| p.session == s) {
            if !senv.contains_key(&plan.role) {
                return Err(format!("unknown role `{}` in marker plan", plan.role).into());
            }
            let mut asserts = Vec::new();
            let mut algebraic = true;
            for v in &proto.verifies {
                if v.role.as_ref().map(|r| r.name.as_str()) != Some(plan.role.as_str()) {
                    continue;
                }
                for a in &v.asserts {
                    let ExprKind::Binary {
                        op: BinaryOp::Eq,
                        left,
                        right,
                    } = &a.expr.kind
                    else {
                        algebraic = false;
                        continue;
                    };
                    match (
                        ctx.eval_sym(&senv[&plan.role], left),
                        ctx.eval_sym(&senv[&plan.role], right),
                    ) {
                        (Ok(Sym::Scalar(l)), Ok(Sym::Scalar(r))) => asserts.push(l.sub(&r)),
                        (Ok(Sym::Point(l)), Ok(Sym::Point(r))) => asserts.push(l.sub(&r)),
                        _ => algebraic = false,
                    }
                }
            }
            solve = Some(SolveTrace {
                asserts,
                algebraic,
                slots: marked_slots.clone(),
                step_asserts,
                bytes_atoms: bytes_atoms.clone(),
            });
        }

        accepted.push(acc);
        aborted_roles.push(aborted);
        envs.push(senv);
        session_publics.push(spub);
    }

    Ok(RunData {
        ctx,
        longterm,
        envs,
        role_publics,
        session_publics,
        wires,
        accepted,
        aborted: aborted_roles,
        solve,
    })
}

#[allow(clippy::too_many_arguments)]
fn apply_opt<R: RngCore + CryptoRng, F: Field>(
    ctx: &mut Ctx<'_, R, F>,
    opt: &Opt<F>,
    honest: &Dual<F>,
    wires: &[Wire<F>],
    session: usize,
    step: &str,
    from: &str,
    to: &str,
    var: &str,
) -> Dual<F> {
    let label = format!("attacker@{step}.{var}#{session}");
    match opt {
        Opt::Honest => honest.clone(),
        Opt::Replay(j) => wires
            .iter()
            .find(|w| {
                w.session == *j && w.step == step && w.from == from && w.to == to && w.var == var
            })
            .map(|w| w.sent.clone())
            .unwrap_or_else(|| honest.clone()),
        Opt::Chosen => match &honest.val {
            Value::Scalar(_) => ctx.fresh_scalar(label, true),
            Value::Point(_) => {
                let z = ctx.fresh_scalar(label, true);
                let (Sym::Scalar(p), Value::Scalar(s)) = (z.sym, z.val) else {
                    unreachable!()
                };
                Dual {
                    sym: Sym::Point(ctx.point_of_scalar(&p)),
                    val: Value::Point(s * F::generator().into()),
                }
            }
            Value::Bytes(_) => {
                let mut b = vec![0u8; 32];
                ctx.rng.fill_bytes(&mut b);
                ctx.fresh_bytes(label, true, b)
            }
            _ => honest.clone(),
        },
        Opt::Offset => match (&honest.sym, &honest.val) {
            (Sym::Scalar(p), Value::Scalar(s)) => Dual {
                sym: Sym::Scalar(p.add(&Poly::constant(F::ONE))),
                val: Value::Scalar(*s + F::ONE.into()),
            },
            (Sym::Point(p), Value::Point(q)) => {
                // Add the generator the value is expressed over, so `R + H` stays
                // the matching offset for an `H`-commitment. A value mixing
                // generators falls back to the basepoint, as before.
                let (g, at) = ctx.offset_generator(p);
                Dual {
                    sym: Sym::Point(p.add(&Poly::atom(g))),
                    val: Value::Point(*q + at),
                }
            }
            (_, Value::Bytes(b)) => {
                let mut b = b.clone();
                if b.is_empty() {
                    b.push(1);
                } else {
                    b[0] ^= 1;
                }
                ctx.fresh_bytes(label, true, b)
            }
            _ => honest.clone(),
        },
        Opt::Identity => match &honest.val {
            Value::Scalar(_) => Dual {
                sym: Sym::Scalar(Poly::default()),
                val: Value::Scalar(F::ZERO.into()),
            },
            Value::Point(_) => Dual {
                sym: Sym::Point(Poly::default()),
                val: Value::Point(F::identity().into()),
            },
            Value::Bytes(_) => ctx.fresh_bytes(label, true, Vec::new()),
            _ => honest.clone(),
        },
        // Derivations are rebuilt by `resolve_deriv` in `simulate`; reaching
        // here would mean a silent fallback to the honest value.
        Opt::Derived(_) => unreachable!("derived deliveries are resolved in simulate"),
    }
}
