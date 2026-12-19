use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use curve25519_dalek::ristretto::RistrettoPoint;
pub use rand_core::OsRng;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256, Sha512};

use crate::ast::*;
use crate::codes;
use crate::group::{Domain, Elem, Fq, Profile};
use crate::span::{Diagnostic, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(Fq),
    Point(Elem),
    Bytes(Vec<u8>),
    Bool(bool),
    Str(String),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Scalar(_) => "Scalar",
            Value::Point(_) => "Point",
            Value::Bytes(_) => "Bytes",
            Value::Bool(_) => "Bool",
            Value::Str(_) => "String",
        }
    }

    pub fn display(&self) -> String {
        match self {
            Value::Scalar(s) => format!("Scalar({})", hex(&s.to_bytes())),
            Value::Point(p) => match p.encode() {
                Some(b) => format!("Point({})", hex(&b)),
                None => "Point(identity)".into(),
            },
            Value::Bytes(b) => format!("Bytes({})", hex(b)),
            Value::Bool(b) => b.to_string(),
            Value::Str(s) => format!("{s:?}"),
        }
    }

    /// The value's encoding as a hash item, or `None` for a point the group's
    /// encoding cannot represent (the secp256k1 identity).
    fn encode(&self) -> Option<Vec<u8>> {
        Some(match self {
            Value::Scalar(s) => s.to_bytes().to_vec(),
            Value::Point(p) => p.encode()?,
            Value::Bytes(b) => b.clone(),
            Value::Bool(b) => vec![*b as u8],
            Value::Str(s) => s.as_bytes().to_vec(),
        })
    }

    /// What a receiver decodes from the value's wire encoding,
    /// `decode(encode(v))`: the value itself, or `None` when the group's
    /// encoding cannot represent it. The identity map for Ristretto255.
    pub fn transmit(&self) -> Option<Value> {
        Some(match self {
            Value::Scalar(s) => Value::Scalar(Fq::from_canonical(s.group(), &s.to_bytes())?),
            Value::Point(p) => Value::Point(Elem::decode(p.group(), &p.encode()?)?),
            other => other.clone(),
        })
    }

    fn type_tag(&self) -> u8 {
        match self {
            Value::Scalar(_) => 1,
            Value::Point(_) => 2,
            Value::Bytes(_) => 3,
            Value::Bool(_) => 4,
            Value::Str(_) => 5,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// Corrupt the delivered copy of every message carrying this variable.
    Tamper(String),
    /// Drop every message carrying this variable.
    Drop(String),
}

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub faults: Vec<Fault>,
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

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub scope: String,
    pub span: Span,
    pub passed: bool,
}

#[derive(Debug, Clone, Default)]
pub struct RunReport {
    pub wire: Vec<WireMessage>,
    pub checks: Vec<CheckResult>,
    pub roles: BTreeMap<String, BTreeMap<String, Value>>,
}

impl RunReport {
    pub fn all_passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }
}

enum EvalError {
    Unbound(String, Span),
    /// A value the group's encoding cannot represent was hashed: an error in
    /// `run`, and an abort of the role in a replay, where the attacker may
    /// have caused it.
    Unencodable(Diagnostic),
    Fatal(Diagnostic),
}

type EvalResult<T> = Result<T, EvalError>;

fn fatal<T>(msg: impl Into<String>, span: Span) -> EvalResult<T> {
    Err(EvalError::Fatal(Diagnostic::error(
        codes::RUNTIME,
        msg,
        span,
    )))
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
}

pub fn run<R: RngCore + CryptoRng>(
    proto: &Protocol,
    options: &RunOptions,
    rng: &mut R,
) -> Result<RunReport, Diagnostic> {
    let mut rt = Runtime::new(proto, rng)?;
    let mut report = RunReport::default();
    let setup = rt.init_roles(proto).map_err(unwrap_fatal)?;
    // As a send: a `knows` import the encoding cannot carry is an error.
    let unencodable_import = setup
        .imports
        .iter()
        .find(|(_, owner, var, ..)| !encodable_in(&rt.envs, owner, var));
    if let Some((_, _, var, _, span)) = unencodable_import {
        let msg = unencodable(rt.profile, &format!("the `knows` import `{var}`"));
        return Err(Diagnostic::error(codes::UNENCODABLE, msg, *span));
    }

    for step in &proto.steps {
        for item in &step.items {
            match item {
                StepItem::RoleBlock(rb) => {
                    for stmt in &rb.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => {
                                rt.bind(&rb.role.name, b).map_err(unwrap_fatal)?
                            }
                            LocalStmt::Assert(a) => {
                                let passed = rt
                                    .eval_assert(Some(&rb.role.name), &a.expr)
                                    .map_err(unwrap_fatal)?;
                                report.checks.push(CheckResult {
                                    scope: format!("{}::{}", step.name.name, rb.role.name),
                                    span: a.span,
                                    passed,
                                });
                            }
                        }
                    }
                }
                StepItem::Send(s) => rt.send(&step.name.name, s, options, &mut report)?,
            }
        }
    }

    for v in &proto.verifies {
        let scope = v.role.as_ref().map(|r| r.name.clone());
        for a in &v.asserts {
            let passed = rt
                .eval_assert(scope.as_deref(), &a.expr)
                .map_err(unwrap_fatal)?;
            report.checks.push(CheckResult {
                scope: scope
                    .clone()
                    .map_or("verify".to_string(), |r| format!("verify {r}")),
                span: a.span,
                passed,
            });
        }
    }

    for (role, env) in rt.envs {
        report.roles.insert(role, env.into_iter().collect());
    }
    Ok(report)
}

fn unwrap_fatal(e: EvalError) -> Diagnostic {
    match e {
        EvalError::Fatal(d) | EvalError::Unencodable(d) => d,
        EvalError::Unbound(name, span) => Diagnostic::error(
            codes::UNAVAILABLE,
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
    for s in 0..plan.sessions {
        rt.envs = longterm.clone();
        rt.session = Some(s);
        let mut aborted = longterm_aborted.clone();
        let mut slot = s * sends_per_session;
        for step in &proto.steps {
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(rb) if !aborted.contains(&rb.role.name) => {
                        let role = rb.role.name.as_str();
                        for stmt in &rb.stmts {
                            let held = match stmt {
                                LocalStmt::Binding(b) => rt.bind(role, b).map(|()| true),
                                LocalStmt::Assert(a) => rt.eval_assert(Some(role), &a.expr),
                            };
                            match held {
                                Ok(true) => {}
                                Ok(false)
                                | Err(EvalError::Unbound(..) | EvalError::Unencodable(_)) => {
                                    aborted.insert(role.to_string());
                                    break;
                                }
                                Err(EvalError::Fatal(d)) => return Err(d),
                            }
                        }
                    }
                    StepItem::RoleBlock(_) => {}
                    StepItem::Send(sd) => {
                        for var in &sd.vars {
                            let k = slot;
                            slot += 1;
                            let sent = (!aborted.contains(&sd.from.name))
                                .then(|| rt.envs.get(&sd.from.name)?.get(&var.name).cloned())
                                .flatten();
                            // A value the codec cannot encode aborts its sender, and
                            // every delivery goes through the codec.
                            let sent = match sent {
                                Some(v) if v.transmit().is_none() => {
                                    aborted.insert(sd.from.name.clone());
                                    None
                                }
                                sent => sent,
                            };
                            let attempted = match plan.deliveries.get(&k) {
                                Some(forced) => forced.clone(),
                                None => sent.clone(),
                            };
                            let delivered = attempted.as_ref().and_then(Value::transmit);
                            // Bytes that do not decode abort the receiver.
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
                    Ok(false) | Err(EvalError::Unbound(..) | EvalError::Unencodable(_)) => {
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
            Some(v) if v.type_name() == kind => Ok(v),
            Some(v) => fatal(
                format!(
                    "recorded draw for `{label}` is {}, not {kind}",
                    v.type_name()
                ),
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
        let v = self.eval(Some(role), &b.value)?;
        if let Some(ty) = &b.ty
            && ty.name != v.type_name()
        {
            return fatal(
                format!(
                    "`{}` declared {} but evaluated to {}",
                    b.name.name,
                    ty.name,
                    v.type_name()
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

    fn send(
        &mut self,
        step: &str,
        s: &SendStmt,
        options: &RunOptions,
        report: &mut RunReport,
    ) -> Result<(), Diagnostic> {
        for var in &s.vars {
            let sent = self
                .envs
                .get(&s.from.name)
                .and_then(|e| e.get(&var.name))
                .cloned()
                .ok_or_else(|| {
                    Diagnostic::error(
                        codes::UNAVAILABLE,
                        format!(
                            "`{}` is not available to `{}` at send time",
                            var.name, s.from.name
                        ),
                        var.span,
                    )
                })?;
            if sent.transmit().is_none() {
                let msg = unencodable(self.profile, &format!("`{}`", var.name));
                return Err(Diagnostic::error(codes::UNENCODABLE, msg, var.span));
            }
            let dropped = options.faults.contains(&Fault::Drop(var.name.clone()));
            let tampered = options.faults.contains(&Fault::Tamper(var.name.clone()));
            // Every delivery goes through the codec; one it cannot carry is lost.
            let delivered = if dropped {
                None
            } else if tampered {
                self.corrupt(&sent).transmit()
            } else {
                sent.transmit()
            };
            if let Some(d) = &delivered
                && let Some(env) = self.envs.get_mut(&s.to.name)
            {
                env.insert(var.name.clone(), d.clone());
            }
            report.wire.push(WireMessage {
                step: step.to_string(),
                from: s.from.name.clone(),
                to: s.to.name.clone(),
                var: var.name.clone(),
                revealed: s.is_reveal,
                sent,
                delivered,
            });
        }
        Ok(())
    }

    fn corrupt(&mut self, v: &Value) -> Value {
        match v {
            Value::Scalar(s) => Value::Scalar(*s + Fq::one(s.group())),
            Value::Point(p) => Value::Point(*p + Elem::generator(p.group())),
            Value::Bytes(b) => {
                let mut b = b.clone();
                if b.is_empty() {
                    b.push(1);
                } else {
                    b[0] ^= 1;
                }
                Value::Bytes(b)
            }
            Value::Bool(b) => Value::Bool(!b),
            Value::Str(s) => Value::Str(format!("{s}!")),
        }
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
            ExprKind::Unary { expr, .. } => match self.eval(role, expr)? {
                Value::Scalar(s) => Ok(Value::Scalar(-s)),
                Value::Point(p) => Ok(Value::Point(-p)),
                v => fatal(format!("cannot negate {}", v.type_name()), e.span),
            },
            ExprKind::Binary { op, left, right } => {
                let l = self.eval(role, left)?;
                let r = self.eval(role, right)?;
                binary(*op, l, r, e.span)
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
                match t.as_str() {
                    "Scalar" => Ok(Value::Scalar(Fq::random(self.profile.group, self.rng))),
                    "Bytes" => {
                        let mut b = vec![0u8; 32];
                        self.rng.fill_bytes(&mut b);
                        Ok(Value::Bytes(b))
                    }
                    _ => fatal("random expects `Scalar` or `Bytes`", span),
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
                        Err(EvalError::Unencodable(Diagnostic::error(
                            codes::UNENCODABLE,
                            msg,
                            span,
                        )))
                    }
                }
            }
            other => fatal(format!("unknown function `{other}`"), span),
        }
    }
}

pub(crate) fn apply_binary(
    op: BinaryOp,
    l: Value,
    r: Value,
    span: Span,
) -> Result<Value, Diagnostic> {
    binary(op, l, r, span).map_err(unwrap_fatal)
}

/// Whether `owner.var` (bound) survives the group's wire codec.
fn encodable_in(envs: &BTreeMap<String, Env>, owner: &str, var: &str) -> bool {
    envs[owner][var].transmit().is_some()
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

/// `LE32(len(b)) || b`.
fn with_len(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_le_bytes());
    h.update(b);
}

/// The concrete point a declared generator denotes. The first declared group is
/// the group's standard generator, so a single-generator protocol is unchanged;
/// each further group is a distinct point derived from its declaration, which
/// makes `G != H` hold with overwhelming probability and leaves the discrete logs
/// unknown. Aliasing every generator to one basepoint would make `G - H` the
/// identity, silently changing what the protocol computes.
///
/// The legacy profile derives by hash-to-group under `milkybar/generator/v1`
/// (Ristretto255). Every other profile uses try-and-increment under
/// `milkybar/generator/v2` (decision D9): the first counter `c` for which
/// `02 || SHA-256("milkybar/generator/v2" || id(group) || LE64(index) ||
/// id(name) || LE32(c))` decodes, where `id(s)` is `LE32(len(s)) || s`.
pub(crate) fn generator(profile: Profile, index: usize, g: &GroupDecl) -> Elem {
    if index == 0 {
        return Elem::generator(profile.group);
    }
    if profile.domain() == Domain::V2 {
        return (0u32..)
            .find_map(|c| {
                let mut h = Sha256::new();
                h.update(b"milkybar/generator/v2");
                with_len(&mut h, profile.group.spec().name.as_bytes());
                h.update((index as u64).to_le_bytes());
                with_len(&mut h, g.generator.name.as_bytes());
                h.update(c.to_le_bytes());
                Elem::decode(profile.group, &[&[2u8][..], &h.finalize()].concat())
            })
            .expect("about half of all x decode");
    }
    let mut d = Sha512::new();
    d.update(b"milkybar/generator/v1");
    d.update((index as u64).to_le_bytes());
    d.update(g.curve.name.as_bytes());
    d.update([0u8]);
    d.update(g.generator.name.as_bytes());
    let digest = d.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&wide).into()
}

/// Each declared generator as every run uses it: its name, its point, and how
/// the point is derived. A derived point depends on its `group` line's position.
pub fn generator_points(proto: &Protocol) -> Result<Vec<(String, Value, String)>, Diagnostic> {
    let profile = proto.group_profile()?;
    let domain = match profile.domain() {
        Domain::V1 => "milkybar/generator/v1",
        Domain::V2 => "milkybar/generator/v2",
    };
    Ok(proto
        .groups
        .iter()
        .enumerate()
        .map(|(index, g)| {
            let how = match index {
                0 => "the group's standard generator".to_string(),
                _ => format!(
                    "derived under `{domain}` from index {index}, its `group` line's position"
                ),
            };
            (
                g.generator.name.clone(),
                Value::Point(generator(profile, index, g)),
                how,
            )
        })
        .collect())
}

/// `hash`/`hash_scalar` in the profile's domain (decision D7):
/// `domain || counter || LE32(len(tag)) || tag || items`, each item
/// `type || LE32(len) || encoding`. The domain is `milkybar-v1` for the legacy
/// profile and `milkybar-v2 || id(group) || id(encoding) || id(hash)` for every
/// other, where `id(s)` is `LE32(len(s)) || s`. `hash` is counter 0;
/// `hash_scalar` reduces the first `wide_len` bytes of the digests with
/// counters 1, 2, … . `None` when an item has no encoding.
pub(crate) fn hash(
    profile: Profile,
    to_scalar: bool,
    tag: &str,
    payload: &[Value],
) -> Option<Value> {
    let items = (payload.iter())
        .map(|v| Some((v.type_tag(), v.encode()?)))
        .collect::<Option<Vec<_>>>()?;
    let digest = |counter: u8| {
        let mut h = Sha256::new();
        match profile.domain() {
            Domain::V1 => h.update(b"milkybar-v1"),
            Domain::V2 => {
                h.update(b"milkybar-v2");
                with_len(&mut h, profile.group.spec().name.as_bytes());
                with_len(&mut h, profile.encoding.spec().name.as_bytes());
                with_len(&mut h, profile.hash.spec().name.as_bytes());
            }
        }
        h.update([counter]);
        with_len(&mut h, tag.as_bytes());
        for (ty, enc) in &items {
            h.update([*ty]);
            with_len(&mut h, enc);
        }
        h.finalize()
    };
    if !to_scalar {
        return Some(Value::Bytes(digest(0).to_vec()));
    }
    let wide: Vec<u8> = (1..=2).flat_map(digest).collect();
    let g = profile.group;
    Some(Value::Scalar(Fq::from_wide(g, &wide[..g.spec().wide_len])))
}

fn binary(op: BinaryOp, l: Value, r: Value, span: Span) -> EvalResult<Value> {
    use Value::*;
    let v = match (op, l, r) {
        (BinaryOp::Add, Scalar(a), Scalar(b)) => Scalar(a + b),
        (BinaryOp::Sub, Scalar(a), Scalar(b)) => Scalar(a - b),
        (BinaryOp::Mul, Scalar(a), Scalar(b)) => Scalar(a * b),
        (BinaryOp::Add, Point(a), Point(b)) => Point(a + b),
        (BinaryOp::Sub, Point(a), Point(b)) => Point(a - b),
        (BinaryOp::Mul, Scalar(a), Point(b)) | (BinaryOp::Mul, Point(b), Scalar(a)) => Point(a * b),
        (BinaryOp::Eq, a, b) if a.type_name() == b.type_name() => Bool(a == b),
        (BinaryOp::Neq, a, b) if a.type_name() == b.type_name() => Bool(a != b),
        (op, a, b) => {
            return fatal(
                format!(
                    "cannot apply {op:?} to {} and {}",
                    a.type_name(),
                    b.type_name()
                ),
                span,
            );
        }
    };
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_str;
    use rand_core::OsRng;

    fn exec(src: &str, faults: Vec<Fault>) -> Result<RunReport, Diagnostic> {
        let ast = parse_str(src).expect("parse");
        run(&ast, &RunOptions { faults }, &mut OsRng)
    }

    fn example(name: &str) -> String {
        let p = format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(p).unwrap()
    }

    #[test]
    fn schnorr_verifies() {
        let r = exec(&example("schnorr.mb"), vec![]).unwrap();
        assert_eq!(r.checks.len(), 1);
        assert!(r.all_passed());
        assert_eq!(r.wire.len(), 3);
    }

    #[test]
    fn schnorr_tampered_response_fails() {
        let r = exec(&example("schnorr.mb"), vec![Fault::Tamper("s".into())]).unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn schnorr_tampered_commit_fails() {
        let r = exec(&example("schnorr.mb"), vec![Fault::Tamper("R".into())]).unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn schnorr_dropped_message_errors() {
        assert!(exec(&example("schnorr.mb"), vec![Fault::Drop("s".into())]).is_err());
    }

    #[test]
    fn commit_reveal_verifies() {
        assert!(
            exec(&example("commit_reveal.mb"), vec![])
                .unwrap()
                .all_passed()
        );
    }

    #[test]
    fn commit_reveal_tampered_opening_fails() {
        let r = exec(
            &example("commit_reveal.mb"),
            vec![Fault::Tamper("choice".into())],
        )
        .unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn diffie_hellman_agrees() {
        let r = exec(&example("diffie_hellman.mb"), vec![]).unwrap();
        assert!(r.all_passed());
        assert_eq!(r.checks.len(), 1);
    }

    #[test]
    fn diffie_hellman_mitm_disagrees() {
        let r = exec(
            &example("diffie_hellman.mb"),
            vec![Fault::Tamper("B".into())],
        )
        .unwrap();
        assert!(!r.all_passed());
    }

    #[test]
    fn hash_is_domain_separated() {
        let src = r#"protocol T { role A { let x = hash("a", "bc"); let y = hash("ab", "c"); } verify A { assert x != y; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn int_literals_are_scalars() {
        let src = r#"protocol T { group G = Ristretto255; role A { let p = 2 * G; let q = G + G; } verify A { assert p == q; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn inverse_cancels() {
        let src = r#"protocol T { role A { secret a = random(Scalar); let one = a * inv(a); } verify A { assert one == 1; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }

    #[test]
    fn knows_resolved_independent_of_role_order() {
        let src = r#"protocol T { group G = Ristretto255;
            role V { knows P.X; let Y = X; }
            role P { secret x = random(Scalar); public X = x * G; }
            verify V { assert Y == X; } }"#;
        assert!(exec(src, vec![]).unwrap().all_passed());
    }
}
