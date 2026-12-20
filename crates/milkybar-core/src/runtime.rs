//! The AST runtime: evaluates a protocol on concrete values. `replay` is the forced, multi-session
//! run the attack engine checks its traces with; `run` (feature `oracle`) is test-only.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

pub use rand_core::OsRng;
use rand_core::{CryptoRng, RngCore};

use crate::ast::*;
use crate::group::{Fq, Profile};
use crate::span::{Diagnostic, Span};
use crate::term::{Value, apply_binary, generator, hash};

#[cfg(feature = "oracle")]
mod run;
#[cfg(feature = "oracle")]
pub use run::{CheckResult, RunOptions, RunReport, run};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Corrupt the delivered copy of every message carrying this variable.
    Tamper(String),
    /// Drop every message carrying this variable.
    Drop(String),
}

#[derive(Debug, Clone)]
pub struct WireMessage {
    pub step: String,
    pub from: String,
    pub to: String,
    pub var: String,
    pub revealed: bool,
    pub sent: Value,
    pub delivered: Option<Value>,
}

enum EvalError {
    Unbound(String, Span),
    /// A value the group's encoding cannot represent was hashed, or a `Counter`
    /// overflowed: an error in `run`, and an abort of the role in a replay,
    /// where the attacker may have caused it.
    Abort(Diagnostic),
    Fatal(Diagnostic),
}

type EvalResult<T> = Result<T, EvalError>;

fn fatal<T>(msg: impl Into<String>, span: Span) -> EvalResult<T> {
    Err(EvalError::Fatal(Diagnostic::error(msg, span)))
}

type Env = HashMap<String, Value>;

struct Runtime<'a, R: RngCore + CryptoRng> {
    rng: &'a mut R,
    profile: Profile,
    generators: HashMap<String, Value>,
    envs: BTreeMap<String, Env>,
    /// Replay only: the value of every `random(...)` draw, by label.
    forced: Option<HashMap<String, VecDeque<Value>>>,
    /// Replay only: the session being run (`None` for role-level bindings).
    session: Option<usize>,
    /// Label of the binding being evaluated: `Role.var`, or `Role.var#s`.
    label: String,
    /// Each role's last `now()`: without a recorded value the clock ticks by one.
    clock: HashMap<String, u64>,
}

fn unwrap_fatal(e: EvalError) -> Diagnostic {
    match e {
        EvalError::Fatal(d) | EvalError::Abort(d) => d,
        EvalError::Unbound(name, span) => Diagnostic::error(
            format!("`{name}` is not available at runtime (was a message dropped?)"),
            span,
        ),
    }
}

/// A forced, multi-session run of a protocol, as the attack engine simulates
/// it: role-level bindings once, then `sessions` sessions in order, each on a
/// copy of the role-level state. A failed step `assert` or an unavailable
/// value aborts that role for the rest of its session.
#[derive(Debug, Clone, Default)]
pub struct Replay {
    pub sessions: usize,
    /// The value of each `random(...)` draw, labelled `Role.var` at role level
    /// and `Role.var#s` in session `s`, consumed in order. A draw without a
    /// value is an error, never a fresh random value.
    pub draws: Vec<(String, Value)>,
    /// Deliveries that replace the honest one, by run slot
    /// (`session * sends_per_session + position`); `None` drops the message,
    /// and a value the group's encoding cannot represent aborts the receiver.
    pub deliveries: BTreeMap<usize, Option<Value>>,
}

#[derive(Debug, Clone, Default)]
pub struct ReplayReport {
    pub longterm: BTreeMap<String, BTreeMap<String, Value>>,
    /// Each session's final role state.
    pub sessions: Vec<BTreeMap<String, BTreeMap<String, Value>>>,
    /// Roles whose `verify` block accepts, per session.
    pub accepted: Vec<BTreeSet<String>>,
    pub wire: Vec<WireMessage>,
}

pub fn replay(proto: &Protocol, plan: &Replay) -> Result<ReplayReport, Diagnostic> {
    let mut rng = OsRng;
    let mut rt = Runtime::new(proto, &mut rng)?;
    let mut forced: HashMap<String, VecDeque<Value>> = HashMap::new();
    for (label, value) in &plan.draws {
        forced
            .entry(label.clone())
            .or_default()
            .push_back(value.clone());
    }
    rt.forced = Some(forced);
    let setup = rt.init_roles(proto).map_err(unwrap_fatal)?;
    let longterm_aborted = setup.aborted(|owner, var| encodable_in(&rt.envs, owner, var));
    let state = |envs: &BTreeMap<String, Env>| -> BTreeMap<String, BTreeMap<String, Value>> {
        envs.iter()
            .map(|(role, env)| (role.clone(), env.clone().into_iter().collect()))
            .collect()
    };
    let longterm = rt.envs.clone();
    // Each role's `state` bindings: their values persist from session to
    // session, stored at the end of each entry that completes (WS20 part b).
    let persistent = state_names(proto);
    let mut store = longterm.clone();
    let mut report = ReplayReport {
        longterm: state(&longterm),
        ..ReplayReport::default()
    };
    let sends_per_session: usize = (proto.steps.iter())
        .flat_map(|step| &step.items)
        .map(|item| match item {
            StepItem::Send(sd) => sd.vars.len(),
            StepItem::RoleBlock(_) => 0,
        })
        .sum();
    // Each slot's width: a delivered byte string of another length aborts
    // its receiver, as the generated code's fixed-size inbox does.
    let widths: Vec<Option<usize>> = crate::analyzer::wire_types(proto)
        .into_iter()
        .map(|t| match t {
            Some(crate::analyzer::Ty::Bytes(n)) => Some(n as usize),
            _ => None,
        })
        .collect();
    for s in 0..plan.sessions {
        rt.envs = longterm.clone();
        for (role, name) in &persistent {
            if let (Some(v), Some(env)) = (store[role].get(name), rt.envs.get_mut(role)) {
                env.insert(name.clone(), v.clone());
            }
        }
        rt.session = Some(s);
        let mut aborted = longterm_aborted.clone();
        let mut slot = s * sends_per_session;
        // An entry of the generated code ends at the end of its step, or where its
        // role receives again; one that completed stores the role's state.
        let mut commit = |rt: &Runtime<_>, aborted: &BTreeSet<String>, only: Option<&str>| {
            for (role, name) in &persistent {
                if !aborted.contains(role)
                    && only.is_none_or(|r| r == role)
                    && let Some(v) = rt.envs[role].get(name)
                {
                    store.get_mut(role).unwrap().insert(name.clone(), v.clone());
                }
            }
        };
        for step in &proto.steps {
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(rb) if !aborted.contains(&rb.role.name) => {
                        let role = rb.role.name.as_str();
                        for stmt in &rb.stmts {
                            let held = match stmt {
                                LocalStmt::Binding(b) => rt.bind(role, b).map(|()| true),
                                LocalStmt::Set(st) => rt.set(role, st).map(|()| true),
                                LocalStmt::Assert(a) => rt.eval_assert(Some(role), &a.expr),
                            };
                            match held {
                                Ok(true) => {}
                                Ok(false) | Err(EvalError::Unbound(..) | EvalError::Abort(_)) => {
                                    aborted.insert(role.to_string());
                                    break;
                                }
                                Err(EvalError::Fatal(d)) => return Err(d),
                            }
                        }
                    }
                    StepItem::RoleBlock(_) => {}
                    StepItem::Send(sd) => {
                        commit(&rt, &aborted, Some(&sd.to.name));
                        for var in &sd.vars {
                            let k = slot;
                            slot += 1;
                            let sent = (!aborted.contains(&sd.from.name))
                                .then(|| rt.envs.get(&sd.from.name)?.get(&var.name).cloned())
                                .flatten();
                            // A value the codec cannot encode aborts its sender, and
                            // every delivery goes through the codec.
                            let sent = match sent {
                                Some(v) if v.transmit(None).is_none() => {
                                    aborted.insert(sd.from.name.clone());
                                    None
                                }
                                sent => sent,
                            };
                            let attempted = match plan.deliveries.get(&k) {
                                Some(forced) => forced.clone(),
                                None => sent.clone(),
                            };
                            let width = widths.get(k % sends_per_session).copied().flatten();
                            let delivered = attempted.as_ref().and_then(|v| v.transmit(width));
                            // Bytes that do not decode abort the receiver, as
                            // does a byte string of another width.
                            if attempted.is_some() && delivered.is_none() {
                                aborted.insert(sd.to.name.clone());
                            }
                            let Some(sent) = sent.or_else(|| delivered.clone()) else {
                                continue;
                            };
                            if let Some(d) = &delivered
                                && !aborted.contains(&sd.to.name)
                                && let Some(env) = rt.envs.get_mut(&sd.to.name)
                            {
                                env.insert(var.name.clone(), d.clone());
                            }
                            report.wire.push(WireMessage {
                                step: step.name.name.clone(),
                                from: sd.from.name.clone(),
                                to: sd.to.name.clone(),
                                var: var.name.clone(),
                                revealed: sd.is_reveal,
                                sent,
                                delivered,
                            });
                        }
                    }
                }
            }
            commit(&rt, &aborted, None);
        }
        // A role accepts only if every assert of every one of its `verify` blocks holds.
        let mut verifying = BTreeSet::new();
        let mut failed = aborted.clone();
        for v in &proto.verifies {
            let Some(role) = &v.role else { continue };
            verifying.insert(role.name.clone());
            if aborted.contains(&role.name) {
                continue;
            }
            for a in &v.asserts {
                match rt.eval_assert(Some(&role.name), &a.expr) {
                    Ok(true) => {}
                    Ok(false) | Err(EvalError::Unbound(..) | EvalError::Abort(_)) => {
                        failed.insert(role.name.clone());
                    }
                    Err(EvalError::Fatal(d)) => return Err(d),
                }
            }
        }
        report.sessions.push(state(&rt.envs));
        report
            .accepted
            .push(verifying.difference(&failed).cloned().collect());
    }
    Ok(report)
}

impl<'a, R: RngCore + CryptoRng> Runtime<'a, R> {
    fn new(proto: &Protocol, rng: &'a mut R) -> Result<Runtime<'a, R>, Diagnostic> {
        let profile = proto.group_profile()?;
        let generators = (proto.groups.iter().enumerate())
            .map(|(index, g)| {
                let point = generator(profile, index, g);
                (g.generator.name.clone(), Value::Point(point))
            })
            .collect();
        Ok(Runtime {
            rng,
            profile,
            generators,
            envs: (proto.roles.iter())
                .map(|r| (r.name.name.clone(), Env::new()))
                .collect(),
            forced: None,
            clock: HashMap::new(),
            session: None,
            label: String::new(),
        })
    }

    /// The next recorded draw for the current binding, when replaying.
    fn forced_draw(&mut self, kind: &str, span: Span) -> Option<EvalResult<Value>> {
        let label = &self.label;
        let value = self
            .forced
            .as_mut()?
            .get_mut(label)
            .and_then(VecDeque::pop_front);
        Some(match value {
            Some(v) if v.ty() == kind => Ok(v),
            Some(v) => fatal(
                format!("recorded draw for `{label}` is {}, not {kind}", v.ty()),
                span,
            ),
            None => fatal(format!("no recorded draw for `{label}`"), span),
        })
    }
}

impl<R: RngCore + CryptoRng> Runtime<'_, R> {
    fn init_roles(&mut self, proto: &Protocol) -> EvalResult<Setup> {
        let mut setup = Setup::default();
        let mut pending: Vec<(&str, &RoleItem)> = proto
            .roles
            .iter()
            .flat_map(|r| r.items.iter().map(move |i| (r.name.name.as_str(), i)))
            .collect();
        let mut pass = 0;
        while !pending.is_empty() {
            let before = pending.len();
            let mut next = Vec::new();
            let mut blocked: Vec<String> = Vec::new();
            for (role, item) in pending {
                // preserve per-role declaration order: once an item blocks, later ones in that role wait
                if blocked.iter().any(|b| b == role) {
                    next.push((role, item));
                    continue;
                }
                let res = match item {
                    RoleItem::Knows(k) => self.import(role, k),
                    RoleItem::Binding(b) => self.bind(role, b),
                };
                match res {
                    Ok(()) => setup.record(role, item, pass),
                    Err(EvalError::Unbound(..)) => {
                        blocked.push(role.to_string());
                        next.push((role, item));
                    }
                    Err(e) => return Err(e),
                }
            }
            if next.len() == before {
                let (_, item) = next[0];
                let span = match item {
                    RoleItem::Knows(k) => k.span,
                    RoleItem::Binding(b) => b.span,
                };
                return fatal("circular or unresolved role-level dependency", span);
            }
            pending = next;
            pass += 1;
        }
        Ok(setup)
    }

    fn import(&mut self, role: &str, k: &KnowsStmt) -> EvalResult<()> {
        let v = self
            .envs
            .get(&k.owner.name)
            .and_then(|e| e.get(&k.var.name))
            .cloned()
            .ok_or_else(|| {
                EvalError::Unbound(format!("{}.{}", k.owner.name, k.var.name), k.span)
            })?;
        self.envs
            .get_mut(role)
            .unwrap()
            .insert(k.var.name.clone(), v);
        Ok(())
    }

    fn bind(&mut self, role: &str, b: &BindingStmt) -> EvalResult<()> {
        self.label = match self.session {
            Some(s) => format!("{role}.{}#{s}", b.name.name),
            None => format!("{role}.{}", b.name.name),
        };
        let v = match (&b.value.kind, &b.ty) {
            (ExprKind::Int(n), Some(ty)) if ty.name == "Counter" => Value::Counter(*n),
            _ => self.eval(Some(role), &b.value)?,
        };
        if let Some(ty) = &b.ty
            && ty.name != v.ty()
        {
            return fatal(
                format!(
                    "`{}` declared {} but evaluated to {}",
                    b.name.name,
                    ty.name,
                    v.ty()
                ),
                b.span,
            );
        }
        self.envs
            .get_mut(role)
            .unwrap()
            .insert(b.name.name.clone(), v);
        Ok(())
    }

    /// `set NAME = EXPR;`: the checker has made `NAME` a `state` binding of `role`.
    fn set(&mut self, role: &str, st: &SetStmt) -> EvalResult<()> {
        let old = self.lookup(Some(role), &st.name.name);
        let v = match (&st.value.kind, old) {
            (ExprKind::Int(n), Some(Value::Counter(_))) => Value::Counter(*n),
            _ => self.eval(Some(role), &st.value)?,
        };
        self.envs
            .get_mut(role)
            .unwrap()
            .insert(st.name.name.clone(), v);
        Ok(())
    }

    fn eval_assert(&mut self, role: Option<&str>, e: &Expr) -> EvalResult<bool> {
        match self.eval(role, e)? {
            Value::Bool(b) => Ok(b),
            other => fatal(
                format!("assert expects Bool, found {}", other.type_name()),
                e.span,
            ),
        }
    }

    fn lookup(&self, role: Option<&str>, name: &str) -> Option<Value> {
        role.and_then(|r| self.envs.get(r))
            .and_then(|e| e.get(name))
            .or_else(|| self.generators.get(name))
            .cloned()
    }

    fn eval(&mut self, role: Option<&str>, e: &Expr) -> EvalResult<Value> {
        match &e.kind {
            ExprKind::Ident(n) => self
                .lookup(role, n)
                .ok_or_else(|| EvalError::Unbound(n.clone(), e.span)),
            ExprKind::Qualified { role: r, var } => self
                .envs
                .get(&r.name)
                .and_then(|env| env.get(&var.name))
                .cloned()
                .ok_or_else(|| EvalError::Unbound(format!("{}.{}", r.name, var.name), e.span)),
            ExprKind::Int(n) => Ok(Value::Scalar(Fq::from_u64(self.profile.group, *n))),
            ExprKind::String(s) => Ok(Value::Str(s.clone())),
            ExprKind::Bool(b) => Ok(Value::Bool(*b)),
            ExprKind::Bytes(b) => Ok(Value::Bytes(b.clone())),
            ExprKind::Slice { expr, start, end } => match self.eval(role, expr)? {
                Value::Bytes(b) => match b.get(*start as usize..*end as usize) {
                    Some(part) if start < end => Ok(Value::Bytes(part.to_vec())),
                    _ => fatal(
                        format!("slice [{start}..{end}] of {} bytes", b.len()),
                        e.span,
                    ),
                },
                v => fatal(format!("cannot slice {}", v.type_name()), e.span),
            },
            ExprKind::Unary { expr, .. } => match self.eval(role, expr)? {
                Value::Scalar(s) => Ok(Value::Scalar(-s)),
                Value::Point(p) => Ok(Value::Point(-p)),
                v => fatal(format!("cannot negate {}", v.type_name()), e.span),
            },
            ExprKind::Binary { op, left, right } => {
                let l = self.eval(role, left)?;
                let r = self.eval(role, right)?;
                // An integer literal next to a `Counter` is a `Counter`.
                let (l, r) = match (&left.kind, l, &right.kind, r) {
                    (_, l @ Value::Counter(_), ExprKind::Int(n), _) => (l, Value::Counter(*n)),
                    (ExprKind::Int(n), _, _, r @ Value::Counter(_)) => (Value::Counter(*n), r),
                    (_, l, _, r) => (l, r),
                };
                if let (BinaryOp::Add, Value::Counter(a), Value::Counter(b)) = (op, &l, &r)
                    && a.checked_add(*b).is_none()
                {
                    let msg = format!("`Counter` overflow: {a} + {b}");
                    return Err(EvalError::Abort(Diagnostic::error(msg, e.span)));
                }
                apply_binary(*op, l, r, e.span).map_err(EvalError::Fatal)
            }
            ExprKind::Call { callee, args } => self.call(role, callee, args, e.span),
        }
    }

    fn call(
        &mut self,
        role: Option<&str>,
        callee: &Ident,
        args: &[Expr],
        span: Span,
    ) -> EvalResult<Value> {
        match callee.name.as_str() {
            "random" => {
                let [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] = args
                else {
                    return fatal("random expects `Scalar` or `Bytes`", span);
                };
                if let Some(draw) = self.forced_draw(t, span) {
                    return draw;
                }
                match (t.as_str(), bytes_width(t)) {
                    ("Scalar", _) => Ok(Value::Scalar(Fq::random(self.profile.group, self.rng))),
                    (_, Some(n @ 1..=64)) => {
                        let mut b = vec![0u8; n as usize];
                        self.rng.fill_bytes(&mut b);
                        Ok(Value::Bytes(b))
                    }
                    _ => fatal("random expects `Scalar` or `Bytes<N>`, N <= 64", span),
                }
            }
            "inv" => match args {
                [a] => match self.eval(role, a)? {
                    Value::Scalar(s) => match s.checked_invert() {
                        Some(i) => Ok(Value::Scalar(i)),
                        None => fatal("inverse of zero", span),
                    },
                    v => fatal(format!("inv expects Scalar, found {}", v.type_name()), span),
                },
                _ => fatal("inv expects one argument", span),
            },
            // The attacker's choice in a replay; by default one past the role's last reading.
            "now" => {
                let last = role.and_then(|r| self.clock.get(r)).copied();
                let t = match self.forced_draw("Counter", span) {
                    Some(v) => match v? {
                        Value::Counter(t) => t,
                        _ => unreachable!("forced_draw checks the type"),
                    },
                    None => last.map_or(1, |t| t.saturating_add(1)),
                };
                if let Some(r) = role {
                    self.clock.insert(r.to_string(), t);
                }
                Ok(Value::Counter(t))
            }
            "be_bytes" => match args {
                [a] => match self.eval(role, a)? {
                    Value::Counter(c) => Ok(Value::Bytes(c.to_be_bytes().to_vec())),
                    v => fatal(
                        format!("be_bytes expects Counter, found {}", v.type_name()),
                        span,
                    ),
                },
                _ => fatal("be_bytes expects one argument", span),
            },
            "hash" | "hash_scalar" => {
                let vals = args
                    .iter()
                    .map(|a| self.eval(role, a))
                    .collect::<EvalResult<Vec<_>>>()?;
                let Some((Value::Str(tag), payload)) = vals.split_first() else {
                    return fatal(format!("{} expects a string tag first", callee.name), span);
                };
                match hash(self.profile, callee.name == "hash_scalar", tag, payload) {
                    Some(h) => Ok(h),
                    None => {
                        let msg = unencodable(self.profile, "a hash input");
                        Err(EvalError::Abort(Diagnostic::error(msg, span)))
                    }
                }
            }
            other => fatal(format!("unknown function `{other}`"), span),
        }
    }
}

/// Whether `owner.var` (bound) survives the group's wire codec.
fn encodable_in(envs: &BTreeMap<String, Env>, owner: &str, var: &str) -> bool {
    envs[owner][var].transmit(None).is_some()
}

/// Role-level resolution as generated code runs it (`milkybar-proto`): a role's items of one
/// pass of the fixed point form one setup entry, which exports at its end every value another
/// role imports from it. An export the group cannot encode reverts that entry, so its role is
/// aborted; so is a role that imports from an entry that reverted (or never ran).
#[derive(Debug, Default)]
pub(crate) struct Setup {
    /// The pass that bound each `(role, var)`.
    bound: HashMap<(String, String), usize>,
    /// `(importer, owner, var, pass, span)` of each `knows`.
    pub(crate) imports: Vec<(String, String, String, usize, Span)>,
}

impl Setup {
    pub(crate) fn record(&mut self, role: &str, item: &RoleItem, pass: usize) {
        let name = match item {
            RoleItem::Knows(k) => {
                let (owner, var) = (k.owner.name.clone(), k.var.name.clone());
                self.imports.push((role.into(), owner, var, pass, k.span));
                &k.var.name
            }
            RoleItem::Binding(b) => &b.name.name,
        };
        self.bound.insert((role.into(), name.clone()), pass);
    }

    /// The roles aborted at role level, given which imported values have an encoding.
    pub(crate) fn aborted(&self, encodable: impl Fn(&str, &str) -> bool) -> BTreeSet<String> {
        // Each failing role's first failing pass; lowering one reports a change.
        fn fails(fail: &mut BTreeMap<String, usize>, role: &str, pass: usize) -> bool {
            if fail.get(role).is_some_and(|&at| at <= pass) {
                return false;
            }
            fail.insert(role.to_string(), pass);
            true
        }
        let mut fail = BTreeMap::new();
        loop {
            let mut changed = false;
            for (role, owner, var, pass, _) in &self.imports {
                let at = self.bound[&(owner.clone(), var.clone())];
                if !encodable(owner, var) {
                    changed |= fails(&mut fail, owner, at);
                }
                if fail.get(owner).is_some_and(|&f| f <= at) {
                    changed |= fails(&mut fail, role, *pass);
                }
            }
            if !changed {
                return fail.into_keys().collect();
            }
        }
    }
}

/// Why `what`, a value with no encoding (the secp256k1 identity), cannot be
/// sent or hashed.
fn unencodable(profile: Profile, what: &str) -> String {
    let encoding = profile.encoding.spec().name;
    format!("{what} is the identity point, which `{encoding}` cannot encode")
}

/// Each role's `state` bindings, as `(role, name)`.
fn state_names(proto: &Protocol) -> Vec<(String, String)> {
    (proto.roles.iter())
        .flat_map(|r| r.items.iter().map(move |i| (&r.name.name, i)))
        .filter_map(|(role, item)| match item {
            RoleItem::Binding(b) if b.state => Some((role.clone(), b.name.name.clone())),
            _ => None,
        })
        .collect()
}
