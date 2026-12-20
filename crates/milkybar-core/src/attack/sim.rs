use std::collections::{BTreeMap, BTreeSet, HashMap};

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Env, Ev, Poly, Sym};
use super::deriv::{Deriv, resolve_deriv};
use super::eval::Ctx;
use super::schedule::Event;
use crate::ast::{BinaryOp, BindingKind, Expr, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};
use crate::group::{Field, GroupId};
use crate::runtime::Setup;
use crate::span::{Diagnostic, Span};
use crate::term::{Value, generator};

#[derive(Clone, Debug)]
pub(super) enum Opt<F: Field> {
    Honest,
    Replay(usize),
    Chosen,
    Offset,
    Identity,
    Derived(Deriv<F>),
    /// The `i`th candidate of a `Counter` slot's interval menu (`state::picks`).
    Count(usize),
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
            Opt::Count(_) => "ATTACKER-CHOSEN counter".into(),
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

/// The menu when sessions interleave: a replay may copy any other session,
/// later ones included.
pub(super) fn interleaved_options<F: Field>(session: usize, sessions: usize) -> Vec<Opt<F>> {
    let mut o = vec![Opt::Honest];
    o.extend((0..sessions).filter(|&j| j != session).map(Opt::Replay));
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
    Counter,
}

fn dual_value_type<F: Field>(d: &Dual<F>) -> Option<ValueType> {
    match &d.sym {
        Sym::Scalar(_) => Some(ValueType::Scalar),
        Sym::Point(_) => Some(ValueType::Point),
        Sym::Bytes(_) | Sym::Cat(_) => Some(ValueType::Bytes),
        Sym::Bool => Some(ValueType::Bool),
        Sym::Str(_) => Some(ValueType::Str),
        Sym::Counter(_) => Some(ValueType::Counter),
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
        ExprKind::Bytes(_) | ExprKind::Slice { .. } => Some(ValueType::Bytes),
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
                BinaryOp::Concat => Some(ValueType::Bytes),
                BinaryOp::Eq
                | BinaryOp::Neq
                | BinaryOp::Lt
                | BinaryOp::Le
                | BinaryOp::Gt
                | BinaryOp::Ge => Some(ValueType::Bool),
            }
        }
        ExprKind::Call { callee, args } => match callee.name.as_str() {
            "random" => match args.first().map(|a| &a.kind) {
                Some(ExprKind::Ident(t)) if t == "Scalar" => Some(ValueType::Scalar),
                Some(ExprKind::Ident(t)) if t.starts_with("Bytes") => Some(ValueType::Bytes),
                _ => None,
            },
            "hash" => Some(ValueType::Bytes),
            "hash_scalar" | "inv" => Some(ValueType::Scalar),
            "now" => Some(ValueType::Counter),
            "be_bytes" => Some(ValueType::Bytes),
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
        ValueType::Counter => Dual {
            sym: Sym::Counter(0),
            val: Value::Counter(0),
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
    F::GROUP == GroupId::Ristretto255 || v.transmit(None).is_some()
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
        Diagnostic::error(self.message, self.span.unwrap_or(fallback))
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

/// The AST engine's sequential run, which the tests call directly; the engine goes through
/// [`RunSource`](super::source::RunSource).
#[cfg(test)]
pub(super) fn simulate<'a, R: RngCore + CryptoRng, F: Field>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt<F>],
    rewind: Option<&str>,
    markers: Option<&MarkerPlan>,
) -> Result<RunData<'a, R, F>, SimError> {
    use super::source::{Ast, RunSource};
    Ast(proto).run(rng, sessions, config, rewind, markers)
}

/// [`simulate`] over an explicit schedule of `sessions` sessions' events.
pub(super) fn simulate_on<'a, R: RngCore + CryptoRng, F: Field>(
    proto: &Protocol,
    rng: &'a mut R,
    sessions: usize,
    config: &[Opt<F>],
    rewind: Option<&str>,
    markers: Option<&MarkerPlan>,
    events: &[Event],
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
            plain: Vec::new(),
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
        sym: super::symmetric::State::of(proto),
        clock: BTreeMap::new(),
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

    // A `psk` is one long-term secret every sharing role holds.
    for p in &proto.psks {
        ctx.label = format!("psk {}", p.name.name);
        let d = ctx.draw_declared(&p.ty.name);
        for r in &p.roles {
            if let Some(env) = longterm.get_mut(&r.name) {
                env.insert(p.name.name.clone(), d.clone());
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
                    ctx.sym.expect = super::symmetric::annotation(b);
                    let env = longterm.get(role).unwrap().clone();
                    ctx.eval_binding(&env, b).map(|d| {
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

    let state = Store::new(proto, sessions, &longterm);
    let mut run = Run {
        proto,
        config,
        rewind,
        markers,
        ctx,
        sessions: (0..sessions)
            .map(|_| Session {
                env: longterm.clone(),
                publics: role_publics.clone(),
                aborted: longterm_aborted.clone(),
                accepted: BTreeSet::new(),
            })
            .collect(),
        longterm,
        in_flight: BTreeMap::new(),
        sent: BTreeMap::new(),
        wires: Vec::new(),
        random_cache: HashMap::new(),
        marked_slots: Vec::new(),
        bytes_atoms: Vec::new(),
        step_asserts: false,
        solve: None,
        widths: std::cell::OnceCell::new(),
        state,
    };
    for st in &proto.steps {
        for it in &st.items {
            let (a, b) = match it {
                StepItem::RoleBlock(rb) => (&rb.role.name, &rb.role.name),
                StepItem::Send(sd) => (&sd.from.name, &sd.to.name),
            };
            if let Some(role) = [a, b].into_iter().find(|r| !run.longterm.contains_key(*r)) {
                return Err(format!("unknown role `{role}` in step `{}`", st.name.name).into());
            }
        }
    }
    for &event in events {
        match event {
            Event::Step {
                session,
                step,
                item,
            } => run.step(session, step, item)?,
            Event::Send {
                session,
                step,
                item,
                var,
                slot,
            } => run.send(session, step, item, var, slot)?,
            Event::Deliver { slot } => run.deliver(slot)?,
            Event::Verify { session } => run.verify(session)?,
        }
    }
    Ok(run.finish(role_publics))
}

/// One session's state: each role's environment and visible public names, the
/// roles that aborted, and the roles whose `verify` accepted.
struct Session<F: Field> {
    env: BTreeMap<String, Env<F>>,
    publics: BTreeMap<String, BTreeSet<String>>,
    aborted: BTreeSet<String>,
    accepted: BTreeSet<String>,
}

impl<F: Field> Session<F> {
    fn bind(&mut self, role: &str, name: &str, d: Dual<F>, public: bool) {
        self.env.get_mut(role).unwrap().insert(name.to_string(), d);
        if let Some(set) = self.publics.get_mut(role) {
            if public {
                set.insert(name.to_string());
            } else {
                set.remove(name);
            }
        }
    }
}

/// Persistent state (WS20 part b): a role's `state` bindings live in its store. An entry of
/// the generated code loads them as it starts (a role block in a step it was not already in)
/// and stores them when it ends (the role receives, or another entry of the role starts, or
/// the session's `verify`), unless the role aborted.
struct Store<F: Field> {
    /// `(role, name)` of each `state` binding.
    names: Vec<(String, String)>,
    values: BTreeMap<String, Env<F>>,
    /// The step of each open entry, by `(session, role)`.
    open: BTreeMap<(usize, String), usize>,
    /// The interval menu of `Counter` slots (`state::Picks`).
    pub(super) picks: super::state::Picks,
}

impl<F: Field> Store<F> {
    fn new(proto: &Protocol, sessions: usize, longterm: &BTreeMap<String, Env<F>>) -> Store<F> {
        let names = super::state::names(proto);
        let values = longterm
            .iter()
            .map(|(r, env)| {
                let own = names.iter().filter(|(o, _)| o == r);
                let kept = own.filter_map(|(_, n)| Some((n.clone(), env.get(n)?.clone())));
                (r.clone(), kept.collect())
            })
            .collect();
        Store {
            names,
            values,
            open: BTreeMap::new(),
            picks: super::state::Picks::new(proto, sessions),
        }
    }

    fn store(&mut self, role: &str, sess: &Session<F>) {
        if sess.aborted.contains(role) {
            return;
        }
        for (_, n) in self.names.iter().filter(|(r, _)| r == role) {
            if let Some(d) = sess.env.get(role).and_then(|e| e.get(n)) {
                self.values
                    .get_mut(role)
                    .unwrap()
                    .insert(n.clone(), d.clone());
            }
        }
    }

    /// `role` runs a block of `step` in session `s`.
    fn enter(&mut self, s: usize, step: usize, role: &str, sessions: &mut [Session<F>]) {
        if self.names.is_empty() || self.open.get(&(s, role.to_string())) == Some(&step) {
            return;
        }
        let ended: Vec<usize> = (self.open.keys())
            .filter(|(_, r)| r == role)
            .map(|(t, _)| *t)
            .collect();
        for t in ended {
            self.open.remove(&(t, role.to_string()));
            self.store(role, &sessions[t]);
        }
        let env = sessions[s].env.get_mut(role).unwrap();
        for (n, d) in &self.values[role] {
            env.insert(n.clone(), d.clone());
        }
        self.open.insert((s, role.to_string()), step);
    }

    /// `role` receives in session `s`.
    fn leave(&mut self, s: usize, role: &str, sess: &Session<F>) {
        if self.open.remove(&(s, role.to_string())).is_some() {
            self.store(role, sess);
        }
    }

    fn leave_all(&mut self, s: usize, sess: &Session<F>) {
        let roles: Vec<String> = (self.open.keys())
            .filter(|(t, _)| *t == s)
            .map(|(_, r)| r.clone())
            .collect();
        for r in roles {
            self.leave(s, &r, sess);
        }
    }
}

/// A sent value awaiting delivery: `vars[var]` of the send at
/// `proto.steps[step].items[item]`, `None` when its sender aborted or never
/// bound it.
struct InFlight<F: Field> {
    session: usize,
    step: usize,
    item: usize,
    var: usize,
    sent: Option<Dual<F>>,
}

/// The state `simulate` threads through the schedule's events.
struct Run<'a, 'p, R: RngCore + CryptoRng, F: Field> {
    proto: &'p Protocol,
    config: &'p [Opt<F>],
    rewind: Option<&'p str>,
    markers: Option<&'p MarkerPlan>,
    ctx: Ctx<'a, R, F>,
    longterm: BTreeMap<String, Env<F>>,
    sessions: Vec<Session<F>>,
    in_flight: BTreeMap<usize, InFlight<F>>,
    /// Every value put on the wire, by session and position in the protocol.
    sent: BTreeMap<(usize, usize, usize, usize), Dual<F>>,
    wires: Vec<Wire<F>>,
    random_cache: HashMap<(String, String), Dual<F>>,
    marked_slots: Vec<MarkedSlot<F>>,
    bytes_atoms: Vec<usize>,
    step_asserts: bool,
    solve: Option<SolveTrace<F>>,
    /// Each wire slot's `Bytes<N>` width (`analyzer::wire_types`), worked out
    /// on first need: only a stopped sender's slot lacks a value to read it from.
    widths: std::cell::OnceCell<Vec<Option<usize>>>,
    /// Persistent state (WS20 part b): each role's `state` bindings, their stored
    /// values, and the step of each role's open entry in each session.
    state: Store<F>,
}

impl<'a, R: RngCore + CryptoRng, F: Field> Run<'a, '_, R, F> {
    fn step(&mut self, s: usize, step: usize, item: usize) -> Result<(), SimError> {
        let st = &self.proto.steps[step];
        let StepItem::RoleBlock(rb) = &st.items[item] else {
            unreachable!("a step event names a role block")
        };
        let role = rb.role.name.as_str();
        let sess = &mut self.sessions[s];
        if sess.aborted.contains(role) {
            return Ok(());
        }
        let rewinding = self.rewind == Some(role);
        self.ctx.sym.in_verify = false;
        self.state.enter(s, step, role, &mut self.sessions);
        let sess = &mut self.sessions[s];
        for stmt in &rb.stmts {
            match stmt {
                LocalStmt::Binding(b) => {
                    let name = b.name.name.as_str();
                    let public = b.kind == BindingKind::Public;
                    let random = is_random_call(&b.value);
                    let cache_key = (role.to_string(), name.to_string());
                    if rewinding
                        && s > 0
                        && random
                        && let Some(d) = self.random_cache.get(&cache_key)
                    {
                        sess.bind(role, name, d.clone(), public);
                        continue;
                    }
                    self.ctx.label = format!("{role}.{name}#{s}");
                    self.ctx.program_oracle = rewinding && s > 0;
                    self.ctx.sym.expect = super::symmetric::annotation(b);
                    let r = self.ctx.eval_binding(&sess.env[role], b);
                    self.ctx.program_oracle = false;
                    match r {
                        Ok(d) => {
                            if rewinding && s == 0 && random {
                                self.random_cache.insert(cache_key, d.clone());
                            }
                            sess.bind(role, name, d, public);
                        }
                        Err(Ev::Unbound) => {
                            sess.aborted.insert(role.to_string());
                            break;
                        }
                        Err(Ev::Fatal(message, span)) => return Err(SimError { message, span }),
                    }
                }
                LocalStmt::Assert(a) => {
                    if self.markers.is_some_and(|m| m.session == s) {
                        self.step_asserts = true;
                    }
                    self.ctx.sym.step_checks = true;
                    self.ctx.program_oracle = false;
                    match self.ctx.eval(&sess.env[role], &a.expr) {
                        Ok(Dual {
                            val: Value::Bool(true),
                            ..
                        }) => {}
                        Ok(_) | Err(Ev::Unbound) => {
                            sess.aborted.insert(role.to_string());
                            break;
                        }
                        Err(Ev::Fatal(message, span)) => return Err(SimError { message, span }),
                    }
                }
                LocalStmt::Set(st) => {
                    let name = st.name.name.as_str();
                    let env = &sess.env[role];
                    let r = match (&st.value.kind, env.get(name).map(|d| &d.sym)) {
                        (ExprKind::Int(n), Some(Sym::Counter(_))) => Ok(super::eval::counter(*n)),
                        _ => self.ctx.eval(env, &st.value),
                    };
                    match r {
                        Ok(d) => {
                            let public = sess.publics.get(role).is_some_and(|p| p.contains(name));
                            sess.bind(role, name, d, public);
                        }
                        Err(Ev::Unbound) => {
                            sess.aborted.insert(role.to_string());
                            break;
                        }
                        Err(Ev::Fatal(message, span)) => return Err(SimError { message, span }),
                    }
                }
            }
        }
        Ok(())
    }

    fn send(
        &mut self,
        s: usize,
        step: usize,
        item: usize,
        var: usize,
        slot: usize,
    ) -> Result<(), SimError> {
        let st = &self.proto.steps[step];
        let StepItem::Send(sd) = &st.items[item] else {
            unreachable!("a send event names a send")
        };
        let sess = &mut self.sessions[s];
        let bound = sess
            .env
            .get(&sd.from.name)
            .and_then(|e| e.get(&sd.vars[var].name))
            .cloned();
        // A value the encoding cannot represent never reaches the wire: its
        // sender aborts, as in a replay.
        if bound.as_ref().is_some_and(|d| !encodable::<F>(&d.val)) {
            sess.aborted.insert(sd.from.name.clone());
        }
        let sent = bound.filter(|_| !sess.aborted.contains(&sd.from.name));
        if let Some(d) = &sent {
            self.sent.insert((s, step, item, var), d.clone());
        }
        self.in_flight.insert(
            slot,
            InFlight {
                session: s,
                step,
                item,
                var,
                sent,
            },
        );
        Ok(())
    }

    /// The `Bytes<N>` width of run slot `k`, `None` for another type.
    fn wire_width(&self, k: usize) -> Option<usize> {
        let widths = self.widths.get_or_init(|| {
            crate::analyzer::wire_types(self.proto)
                .into_iter()
                .map(|t| match t {
                    Some(crate::analyzer::Ty::Bytes(n)) => Some(n as usize),
                    _ => None,
                })
                .collect()
        });
        widths.get(k % widths.len().max(1)).copied().flatten()
    }

    fn deliver(&mut self, k: usize) -> Result<(), SimError> {
        let InFlight {
            session: s,
            step: step_index,
            item,
            var: var_index,
            sent: bound,
        } = self
            .in_flight
            .remove(&k)
            .ok_or_else(|| format!("slot {k} is delivered with nothing in flight"))?;
        let proto = self.proto;
        let st = &proto.steps[step_index];
        let StepItem::Send(sd) = &st.items[item] else {
            unreachable!("a send event names a send")
        };
        let (step, from, to, var) = (
            st.name.name.as_str(),
            sd.from.name.as_str(),
            sd.to.name.as_str(),
            sd.vars[var_index].name.as_str(),
        );
        let opt = self.config.get(k).cloned().unwrap_or(Opt::Honest);
        // A replay copies session `j`'s wire at this position: as delivered
        // when it already was, else as sent, which an interleaved schedule can
        // reach before session `j`'s own delivery.
        let replayed = match &opt {
            Opt::Replay(j) => self
                .wires
                .iter()
                .find(|w| {
                    w.session == *j
                        && w.step == step
                        && w.from == from
                        && w.to == to
                        && w.var == var
                })
                .map(|w| w.sent.clone())
                .or_else(|| self.sent.get(&(*j, step_index, item, var_index)).cloned()),
            _ => None,
        };
        if let Opt::Derived(d) = &opt
            && !d.is_constant()
            && !derived_terms_allowed(proto)
        {
            return Err(
                "derived attacker terms are disabled for protocols with multiple generators".into(),
            );
        }
        let (sent, aborted_delivery) = match bound {
            Some(d) => (d, false),
            None if matches!(opt, Opt::Honest) => return Ok(()),
            None if self.state.picks.counter(k) => (super::eval::counter(0), true),
            None => {
                if matches!(opt, Opt::Replay(_)) && replayed.is_none() {
                    return Ok(());
                }
                let Some(template) = aborted_sender_template(
                    &mut self.ctx,
                    proto,
                    step,
                    from,
                    to,
                    var,
                    &self.sessions[s].env[from],
                    &self.wires,
                ) else {
                    return Ok(());
                };
                (template, true)
            }
        };
        // The slot's width; a stopped sender's template takes it from the
        // protocol, so a chosen value has it too.
        let width = match sent.val.width() {
            Some(n) if !aborted_delivery => Some(n),
            _ => self.wire_width(k),
        };
        let sent = match (width, &sent.val) {
            (Some(n), Value::Bytes(b)) if aborted_delivery && b.len() != n => {
                self.ctx
                    .fresh_bytes(format!("attacker.aborted.{var}"), true, vec![0; n])
            }
            _ => sent,
        };
        let generic = self.markers.is_some_and(|m| m.generic);
        let marked = self.markers.is_some_and(|m| generic || m.session == s) && !aborted_delivery;
        let algebraic = matches!(sent.sym, Sym::Scalar(_) | Sym::Point(_));
        let delivered = if marked && algebraic {
            let point = matches!(sent.val, Value::Point(_));
            let (d, atom) = if generic {
                self.ctx.generic_marker(&sent, k)
            } else {
                self.ctx.marker(point, k)
            };
            let (Sym::Scalar(p) | Sym::Point(p)) = &sent.sym else {
                unreachable!()
            };
            self.marked_slots.push(MarkedSlot {
                slot: k,
                is_point: point,
                var: var.to_string(),
                marker: atom,
                sent: p.clone(),
            });
            d
        } else if generic && marked && matches!(sent.sym, Sym::Bytes(_) | Sym::Cat(_)) {
            self.ctx.generic_marker(&sent, k).0
        } else {
            match &sent.sym {
                Sym::Bytes(id) if marked => self.bytes_atoms.push(*id),
                Sym::Cat(p) if marked => self.bytes_atoms.extend(super::bytes::atoms_of(p)),
                _ => {}
            }
            match &opt {
                // A derived delivery that cannot be rebuilt is a defect, never
                // a quiet fall back to honest.
                Opt::Derived(d) => {
                    resolve_deriv(d, &sent, k, &self.wires, &self.longterm, &mut self.ctx)
                        .ok_or("a derived delivery could not be replayed")?
                }
                Opt::Replay(_) => replayed.unwrap_or_else(|| sent.clone()),
                Opt::Count(i) => {
                    let earlier = (self.wires.iter())
                        .filter(|w| self.state.picks.counter(w.slot_index))
                        .filter_map(|w| match w.delivered.sym {
                            Sym::Counter(c) => Some(c),
                            _ => None,
                        });
                    let all = self.state.picks.candidates(earlier);
                    let t = all.get(*i).or(all.last()).copied().unwrap_or(0);
                    super::eval::counter(t)
                }
                other => apply_opt(&mut self.ctx, other, &sent, s, step, var),
            }
        };
        // Bytes that do not decode abort the receiver, as does a byte string
        // of another width than the slot's.
        // A receive ends the receiver's open entry, which stores its state.
        self.state.leave(s, to, &self.sessions[s]);
        let sess = &mut self.sessions[s];
        let wrong_width = width
            .zip(delivered.val.width())
            .is_some_and(|(n, m)| n != m);
        if !encodable::<F>(&delivered.val) || wrong_width {
            sess.aborted.insert(to.to_string());
        } else if !sess.aborted.contains(to) {
            sess.bind(to, var, delivered.clone(), false);
        }
        self.wires.push(Wire {
            session: s,
            slot_index: k,
            step: step.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            var: var.to_string(),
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
        Ok(())
    }

    fn verify(&mut self, s: usize) -> Result<(), SimError> {
        let proto = self.proto;
        self.state.leave_all(s, &self.sessions[s]);
        let sess = &mut self.sessions[s];
        let mut roles_with_verify: BTreeSet<&str> = BTreeSet::new();
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        self.ctx.sym.in_verify = true;
        for v in &proto.verifies {
            let Some(role) = &v.role else { continue };
            if !sess.env.contains_key(&role.name) {
                return Err(format!("unknown role `{}` in `verify` block", role.name).into());
            }
            roles_with_verify.insert(role.name.as_str());
            if sess.aborted.contains(&role.name) {
                failed.insert(role.name.as_str());
                continue;
            }
            for a in &v.asserts {
                match self.ctx.eval(&sess.env[&role.name], &a.expr) {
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
        sess.accepted = roles_with_verify
            .difference(&failed)
            .map(|r| r.to_string())
            .collect();

        if let Some(plan) = self.markers.filter(|p| p.session == s) {
            let Some(env) = sess.env.get(&plan.role) else {
                return Err(format!("unknown role `{}` in marker plan", plan.role).into());
            };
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
                    match (self.ctx.eval_sym(env, left), self.ctx.eval_sym(env, right)) {
                        (Ok(Sym::Scalar(l)), Ok(Sym::Scalar(r))) => asserts.push(l.sub(&r)),
                        (Ok(Sym::Point(l)), Ok(Sym::Point(r))) => asserts.push(l.sub(&r)),
                        _ => algebraic = false,
                    }
                }
            }
            self.solve = Some(SolveTrace {
                asserts,
                algebraic,
                slots: self.marked_slots.clone(),
                step_asserts: self.step_asserts,
                bytes_atoms: self.bytes_atoms.clone(),
            });
        }
        Ok(())
    }

    fn finish(self, role_publics: BTreeMap<String, BTreeSet<String>>) -> RunData<'a, R, F> {
        let n = self.sessions.len();
        let (mut envs, mut session_publics, mut accepted, mut aborted) = (
            Vec::with_capacity(n),
            Vec::with_capacity(n),
            Vec::with_capacity(n),
            Vec::with_capacity(n),
        );
        for sess in self.sessions {
            envs.push(sess.env);
            session_publics.push(sess.publics);
            accepted.push(sess.accepted);
            aborted.push(sess.aborted);
        }
        RunData {
            ctx: self.ctx,
            longterm: self.longterm,
            envs,
            role_publics,
            session_publics,
            wires: self.wires,
            accepted,
            aborted,
            solve: self.solve,
        }
    }
}

fn apply_opt<R: RngCore + CryptoRng, F: Field>(
    ctx: &mut Ctx<'_, R, F>,
    opt: &Opt<F>,
    honest: &Dual<F>,
    session: usize,
    step: &str,
    var: &str,
) -> Dual<F> {
    let label = format!("attacker@{step}.{var}#{session}");
    // A public key or a KEM ciphertext the attacker chooses is its own
    // (`asym.rs`).
    if let Opt::Chosen = opt
        && let Some(d) = super::asym::chosen(ctx, honest, &label)
    {
        return d;
    }
    match opt {
        Opt::Honest => honest.clone(),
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
            Value::Bytes(h) => {
                let mut b = vec![0u8; if h.is_empty() { 32 } else { h.len() }];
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
        // Replays and derivations are resolved in `deliver`; reaching here
        // would mean a silent fallback to the honest value.
        Opt::Replay(_) | Opt::Derived(_) | Opt::Count(_) => unreachable!("resolved in deliver"),
    }
}
