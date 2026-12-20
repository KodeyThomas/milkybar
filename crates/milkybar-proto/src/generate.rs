//! Planning and emission in one pass over the macro-expanded protocol, in the runtime's
//! evaluation order (`milkybar_oracle::run`): role-level resolution, then steps, then
//! `verify` blocks. Anything outside the supported slice is rejected with its span.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;
use std::sync::OnceLock;

use milkybar_core::ast::*;
use milkybar_core::span::{Diagnostic, Span};
use milkybar_lang::U256;
use milkybar_lang::value::Value;

use crate::*;

#[path = "prims.rs"]
pub(crate) mod prims;

type Res<T> = Result<T, Diagnostic>;

fn reject<T>(msg: impl Into<String>, span: Span) -> Res<T> {
    Err(Diagnostic::error(
        milkybar_core::codes::NOT_COMPILABLE,
        msg,
        span,
    ))
}

/// The implementation-language name of a protocol variable; `$fn_N` macro temporaries get their
/// own prefix so they cannot collide with a source name.
pub(crate) fn field(name: &str) -> String {
    match name.strip_prefix('$') {
        Some(rest) => format!("h_{rest}"),
        None => format!("v_{name}"),
    }
}

pub(crate) enum Op {
    /// The statement binding `var`, the protocol binding it implements, and the variables its
    /// value reads.
    Bind {
        var: String,
        code: String,
        span: Span,
        kind: BindingKind,
        reads: Vec<String>,
    },
    /// An `assert` and the variables its condition reads.
    Assert {
        code: String,
        span: Span,
        kind: AssertKind,
        reads: Vec<String>,
    },
    /// `set var = value;` (WS20 part b) of a `state` binding of this kind, and the variables
    /// the value reads.
    Set {
        var: String,
        value: String,
        span: Span,
        kind: BindingKind,
        reads: Vec<String>,
    },
    Recv(usize),
    Send(usize),
}

/// A global `verify` assert: code, span, kind and the `Role.var` names it reads.
pub(crate) type GlobalAssert = (String, Span, AssertKind, Vec<String>);

/// The variables `e` reads: `var`, or `Role.var` when qualified, each once, in order.
pub(crate) fn reads(e: &Expr) -> Vec<String> {
    fn walk(e: &Expr, out: &mut Vec<String>) {
        let name = match &e.kind {
            ExprKind::Ident(n) => n.clone(),
            ExprKind::Qualified { role, var } => format!("{}.{}", role.name, var.name),
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => return walk(expr, out),
            ExprKind::Binary { left, right, .. } => {
                walk(left, out);
                return walk(right, out);
            }
            ExprKind::Call { args, .. } => return args.iter().for_each(|a| walk(a, out)),
            ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {
                return;
            }
        };
        if !out.contains(&name) {
            out.push(name);
        }
    }
    let mut out = Vec::new();
    walk(e, &mut out);
    out
}

pub(crate) struct Build {
    pub(crate) entry: Entry,
    pub(crate) ops: Vec<Op>,
    /// Holds code or sends, so a later receive starts a new entry.
    sealed: bool,
    /// Call order: (phase, step, position, is a receive, creation).
    pub(crate) key: (usize, usize, usize, bool, usize),
}

pub(crate) struct RoleGen {
    pub(crate) name: String,
    pub(crate) fields: Vec<(String, Ty)>,
    pub(crate) entries: Vec<Build>,
    /// The role's `state` bindings (WS20 part b).
    pub(crate) persistent: Vec<String>,
    /// Role-level variable -> the setup entry that bound or imported it.
    bound_in: HashMap<String, usize>,
}

impl RoleGen {
    fn ty(&self, name: &str) -> Option<Ty> {
        self.fields.iter().find(|(n, _)| n == name).map(|f| f.1)
    }
}

/// Where `random(...)` may appear: the binding of `var` in a role entry.
struct Site<'a> {
    entry: usize,
    var: &'a str,
    step: Option<&'a str>,
    kind: BindingKind,
}

enum Scope<'a> {
    Role(usize, Option<Site<'a>>),
    Global,
}

pub(crate) struct Gen<'p> {
    pub(crate) proto: &'p Protocol,
    pub(crate) roles: Vec<RoleGen>,
    generators: HashMap<String, String>,
    pub(crate) messages: Vec<Message>,
    pub(crate) message_spans: Vec<Span>,
    pub(crate) draws: Vec<Draw>,
    /// Roles a global `verify` block reads.
    pub(crate) referenced: BTreeSet<usize>,
    wire: usize,
    /// Longest `bytes` value a hash builds: the domain, counter, tag and payload items.
    pub(crate) hash_input: usize,
    created: usize,
    pub(crate) backend: &'static Backend,
    /// Points the expression being generated hashes, which the statement checks are encodable
    /// first when the group's encoding cannot carry every point, with the variables each reads.
    hashed: Vec<(String, Span, Vec<String>)>,
    /// The span of each `inv` call site; call site `i` goes through its own `mbp_inv_{i}`, so a
    /// trap on a zero input names its protocol span.
    pub(crate) invs: Vec<Span>,
    /// The byte-string helpers the code calls (WS20 part b).
    pub(crate) helpers: BTreeSet<Helper>,
    /// `Counter`s the expression being generated increments, which the statement checks are
    /// below 2^64 - 1 first, with the variables each reads: overflow is the role's `REVERT`.
    incremented: Vec<(String, Span, Vec<String>)>,
    /// The annotation of the binding being generated, which fixes `K.expand`'s output type.
    expect: Option<String>,
    tmp: usize,
}

/// A generated helper on `[u8; N]` values, one per shape (WS20 part b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Helper {
    /// `random(Bytes<n>)`, `n != 32`: the first `n` bytes of a 64-byte draw.
    First(usize),
    /// `[u8; a] ++ [u8; b]`.
    Cat(usize, usize),
    /// `[u8; n][i..j]`.
    Slice(usize, usize, usize),
    /// `[u8; n]` as `bytes`, for a hash item (`mb_bytes32` for 32).
    Bytes(usize),
    /// A `Counter` (`u64`) as 8 big-endian bytes, and back.
    Be64,
    FromBe64,
    /// The first `n` bytes of a scheme's `bytes` output as `[u8; n]` (WS20 part a).
    Arr(usize),
}

impl Helper {
    pub(crate) fn name(self) -> String {
        match self {
            Helper::First(n) => format!("mbp_first{n}"),
            Helper::Cat(a, b) => format!("mbp_cat_{a}_{b}"),
            Helper::Slice(n, i, j) => format!("mbp_slice_{n}_{i}_{j}"),
            Helper::Bytes(n) => format!("mbp_bytes{n}"),
            Helper::Be64 => "mbp_be64".into(),
            Helper::FromBe64 => "mbp_from_be64".into(),
            Helper::Arr(n) => format!("mbp_arr{n}"),
        }
    }
}

/// Generate the implementation-language source for every role of a macro-expanded protocol.
pub fn generate(proto: &Protocol) -> Result<Generated, Diagnostic> {
    let profile = proto.group_profile()?;
    let Some(backend) = Backend::of(profile) else {
        let span = proto.group_span().unwrap_or(proto.name.span);
        return reject(
            format!("group profile `{profile}` is not yet supported in proto"),
            span,
        );
    };
    let (generators, consts, points) = generator_points(backend, &proto.groups)?;
    let curve = curve(backend, &proto.groups, &points)?;
    let mut g = Gen {
        proto,
        roles: Vec::new(),
        generators,
        messages: Vec::new(),
        message_spans: Vec::new(),
        draws: Vec::new(),
        referenced: BTreeSet::new(),
        wire: 0,
        hash_input: 0,
        created: 0,
        backend,
        hashed: Vec::new(),
        invs: Vec::new(),
        helpers: BTreeSet::new(),
        incremented: Vec::new(),
        expect: None,
        tmp: 0,
    };
    for r in &proto.roles {
        if g.role_index(&r.name).is_ok() {
            return reject(format!("duplicate role `{}`", r.name.name), r.name.span);
        }
        g.roles.push(RoleGen {
            name: r.name.name.clone(),
            fields: Vec::new(),
            entries: Vec::new(),
            persistent: (r.items.iter())
                .filter_map(|i| match i {
                    RoleItem::Binding(b) if b.state => Some(b.name.name.clone()),
                    _ => None,
                })
                .collect(),
            bound_in: HashMap::new(),
        });
    }
    // ML-KEM stays symbolic (WS20 part a decision 5): only DHKEM runs on the VM.
    if let Some(d) = (proto.prims.iter())
        .find(|d| d.kind == PrimKind::Kem && d.scheme.name != "dhkem_x25519_hkdf_sha256")
    {
        return reject(
            format!(
                "`kem {}` ({}) has no VM implementation: ML-KEM stays symbolic (WS20 part a decision 5)",
                d.name.name, d.scheme.name
            ),
            d.span,
        );
    }
    prims::check_sig_libraries(&g)?;
    g.provision_psks()?;
    g.setup()?;
    for (i, step) in proto.steps.iter().enumerate() {
        g.step(i, step)?;
    }
    let global = g.verify()?;
    let labels = crate::labels::label(proto, &g.roles, &g.messages);
    g.emit(consts, global, curve, &labels)
}

pub(crate) fn threat(proto: &Protocol) -> Option<Threat> {
    let name = |i: &Ident| i.name.clone();
    proto.threat.as_ref().map(|t| Threat {
        sessions: t.sessions.iter().map(|(r, n)| (name(r), *n)).collect(),
        network: t.network.as_ref().map(name),
        passive: t.passive,
        corrupt: t.corrupt.iter().map(name).collect(),
        leaks: t
            .leaks
            .iter()
            .map(|l| Leak {
                owner: name(&l.owner),
                var: name(&l.var),
                after_step: l.after_step.as_ref().map(name),
            })
            .collect(),
    })
}

/// The roles and variables an expression names, each once, in order.
fn names(e: &Expr, roles: &mut Vec<String>, vars: &mut Vec<String>) {
    let add = |out: &mut Vec<String>, n: &str| {
        if !out.iter().any(|v| v == n) {
            out.push(n.to_string());
        }
    };
    match &e.kind {
        ExprKind::Ident(n) => add(vars, n),
        ExprKind::Qualified { role, var } => {
            add(roles, &role.name);
            add(vars, &var.name);
        }
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => names(expr, roles, vars),
        ExprKind::Binary { left, right, .. } => {
            names(left, roles, vars);
            names(right, roles, vars);
        }
        ExprKind::Call { args, .. } => args.iter().for_each(|a| names(a, roles, vars)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => {}
    }
}

pub(crate) fn goals(proto: &Protocol) -> Vec<Goal> {
    let name = |i: &Ident| i.name.clone();
    proto
        .goals
        .iter()
        .map(|d| {
            let goal = |kind, roles: &[&Ident], vars: &[&Ident]| Goal {
                kind,
                roles: roles.iter().map(|i| name(i)).collect(),
                vars: vars.iter().map(|i| name(i)).collect(),
                injective: false,
                forward: false,
                span: d.span,
            };
            match &d.kind {
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                    ..
                } => Goal {
                    forward: *forward,
                    ..goal("secrecy", &[owner], &[var])
                },
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                } => Goal {
                    injective: *injective,
                    ..goal(
                        "agreement",
                        &[verifier, peer],
                        &vars.iter().collect::<Vec<_>>(),
                    )
                },
                GoalKind::Soundness {
                    verifier,
                    owner,
                    var,
                } => goal("soundness", &[verifier, owner], &[var]),
                GoalKind::ZeroKnowledge { owner, var } => goal("zero_knowledge", &[owner], &[var]),
                GoalKind::Never { expr } => {
                    let mut g = goal("never", &[], &[]);
                    names(expr, &mut g.roles, &mut g.vars);
                    g
                }
            }
        })
        .collect()
}

/// The manifest's helpers over the backend's imports, compiled once per backend for the reference
/// interpreter.
fn reference(b: &'static Backend) -> Result<&'static milkybar_lang::ir::Program, String> {
    static PROGRAMS: [OnceLock<Result<milkybar_lang::ir::Program, String>>; 2] =
        [OnceLock::new(), OnceLock::new()];
    // By adapter: `NOGROUP` shares the Ristretto255 adapter and its strings.
    let slot = usize::from(b.adapter != RISTRETTO255.adapter);
    PROGRAMS[slot]
        .get_or_init(|| {
            let src = format!(
                "{}fn mbp_base() -> {point} {{ return {}; }}\nfn mbp_curve() -> [u256; 4] {{ return {}; }}\nfn mbp_affine(p: {point}) -> [u256; 2] {{ return {}; }}\nfn mbp_encode(p: {point}) -> [u8; {}] {{ return g::mbg_encode(p); }}\nfn mbp_generator(index: u64, curve: bytes, name: bytes) -> {point} {{ return g::mbg_generator(index, curve, name); }}\n",
                b.imports(false),
                b.base,
                b.curve,
                b.affine,
                b.point_len,
                point = b.point,
            );
            milkybar_lang::compile(&src).map_err(|d| d[0].message.clone())
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn call(b: &'static Backend, name: &str, args: Vec<Value>) -> Option<Value> {
    let opts = milkybar_lang::InterpOptions {
        fuel: u64::MAX / 2,
        ..Default::default()
    };
    milkybar_lang::call_function(reference(b).ok()?, name, args, &opts).ok()
}

fn words<const N: usize>(v: Option<Value>) -> Option<[U256; N]> {
    let Some(Value::Array(items)) = v else {
        return None;
    };
    let ints: Vec<U256> = items
        .into_iter()
        .map(|i| match i {
            Value::Int(x) => Some(x),
            _ => None,
        })
        .collect::<Option<_>>()?;
    ints.try_into().ok()
}

/// The group order, the precompile descriptor `[p, a, b|d]` and each declared generator's affine
/// coordinates, as the artifact computes them.
fn curve(b: &'static Backend, groups: &[GroupDecl], points: &[Value]) -> Res<Curve> {
    let span = groups.first().map_or(Span::new(0, 0), |g| g.span);
    let [order, p, a, d] = words(call(b, "mbp_curve", vec![])).ok_or_else(|| {
        Diagnostic::error(
            milkybar_core::codes::NOT_COMPILABLE,
            "could not evaluate the group's constants",
            span,
        )
    })?;
    let generators = groups
        .iter()
        .zip(points)
        .enumerate()
        .map(|(index, (g, point))| {
            let failed = || {
                Diagnostic::error(
                    milkybar_core::codes::NOT_COMPILABLE,
                    "could not evaluate this generator",
                    g.span,
                )
            };
            let affine = words(call(b, "mbp_affine", vec![point.clone()])).ok_or_else(failed)?;
            let encoding = match call(b, "mbp_encode", vec![point.clone()]) {
                Some(Value::Array(bytes)) => bytes
                    .into_iter()
                    .map(|v| match v {
                        Value::Int(x) => x.to_u64().and_then(|n| u8::try_from(n).ok()),
                        _ => None,
                    })
                    .collect::<Option<_>>(),
                Some(Value::Bytes(bytes)) => Some(bytes),
                _ => None,
            }
            .ok_or_else(failed)?;
            Ok(Generator {
                name: g.generator.name.clone(),
                index,
                affine,
                encoding,
            })
        })
        .collect::<Res<_>>()?;
    Ok(Curve {
        order,
        shape: b.shape,
        descriptor: [p, a, d],
        generators,
    })
}

/// Each declared generator as code: the first is the standard generator, every further one a
/// constant computed once by the reference interpreter from `mbg_generator` (the runtime's
/// construction). Also each generator's point value.
fn generator_points(
    b: &'static Backend,
    groups: &[GroupDecl],
) -> Res<(HashMap<String, String>, String, Vec<Value>)> {
    let curve = b.profile.group.spec().name;
    let mut names = HashMap::new();
    let mut consts = String::new();
    let mut points = Vec::new();
    for (i, g) in groups.iter().enumerate() {
        let code = if i == 0 {
            b.base.to_string()
        } else {
            format!("MBP_GEN_{i}")
        };
        if names.insert(g.generator.name.clone(), code).is_some() {
            return reject(
                format!("duplicate generator `{}`", g.generator.name),
                g.generator.span,
            );
        }
        let point = match i {
            0 => call(b, "mbp_base", vec![]),
            _ => call(
                b,
                "mbp_generator",
                vec![
                    Value::Int(U256::from_u64(i as u64)),
                    Value::Bytes(curve.as_bytes().to_vec()),
                    Value::Bytes(g.generator.name.as_bytes().to_vec()),
                ],
            ),
        };
        let Some(Value::Struct(coords)) = &point else {
            return reject("could not evaluate this generator", g.span);
        };
        if i > 0 {
            let fields: Vec<String> = b
                .coords
                .iter()
                .chain(&b.flag)
                .zip(coords)
                .map(|(name, v)| match v {
                    Value::Int(x) => format!("{name}: {}u256", x.to_hex()),
                    Value::Bool(f) => format!("{name}: {f}"),
                    _ => String::new(),
                })
                .collect();
            let _ = writeln!(
                consts,
                "// `group {} = {curve}`: mbg_generator({i}, \"{curve}\", \"{}\").\nconst MBP_GEN_{i}: {} = {} {{ {} }};",
                g.generator.name,
                g.generator.name,
                b.point,
                b.point,
                fields.join(", ")
            );
        }
        points.extend(point);
    }
    Ok((names, consts, points))
}

fn bytes_literal(s: &str) -> String {
    let mut out = String::from("b\"");
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_./: ".contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out + "\""
}

fn has_random(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Call { callee, args } => callee.name == "random" || args.iter().any(has_random),
        ExprKind::Unary { expr, .. } => has_random(expr),
        ExprKind::Binary { left, right, .. } => has_random(left) || has_random(right),
        _ => false,
    }
}

impl<'p> Gen<'p> {
    pub(crate) fn proto_name(&self) -> &str {
        &self.proto.name.name
    }

    pub(crate) fn role_span(&self, r: usize) -> Span {
        self.proto.roles[r].name.span
    }

    fn role_index(&self, id: &Ident) -> Res<usize> {
        match self.roles.iter().position(|r| r.name == id.name) {
            Some(i) => Ok(i),
            None => reject(format!("unknown role `{}`", id.name), id.span),
        }
    }

    fn open(&mut self, role: usize, kind: EntryKind, key: (usize, usize, usize, bool)) -> usize {
        let r = &mut self.roles[role];
        let symbol = match &kind {
            EntryKind::Setup(0) => format!("{}_setup", r.name),
            EntryKind::Setup(n) => format!("{}_setup_{n}", r.name),
            EntryKind::Step { step, index } => format!("{}_step_{step}_{index}", r.name),
            EntryKind::Verify => format!("{}_verify", r.name),
        };
        let takes_state = !r.entries.is_empty();
        r.entries.push(Build {
            entry: Entry {
                symbol,
                kind,
                takes_state,
                inbox: Vec::new(),
                inbox_len: 0,
                outbox: Vec::new(),
                outbox_len: 0,
                draws: Vec::new(),
            },
            ops: Vec::new(),
            sealed: false,
            key: (key.0, key.1, key.2, key.3, self.created),
        });
        self.created += 1;
        r.entries.len() - 1
    }

    fn push(&mut self, role: usize, entry: usize, op: Op) {
        let b = &mut self.roles[role].entries[entry];
        let ty = |m: usize| self.backend.wire_len(self.messages[m].ty);
        match op {
            Op::Recv(m) => {
                b.entry.inbox.push(Slot {
                    message: m,
                    offset: b.entry.inbox_len,
                });
                b.entry.inbox_len += ty(m);
            }
            Op::Send(m) => {
                b.entry.outbox.push(Slot {
                    message: m,
                    offset: b.entry.outbox_len,
                });
                b.entry.outbox_len += ty(m);
                b.sealed = true;
            }
            _ => b.sealed = true,
        }
        b.ops.push(op);
    }

    fn bind_field(&mut self, role: usize, name: &str, ty: Ty, span: Span) -> Res<()> {
        if ty == Ty::Counter {
            self.helpers.extend([Helper::Be64, Helper::FromBe64]);
        }
        let r = &mut self.roles[role];
        match r.ty(name) {
            Some(t) if t != ty => reject(
                format!(
                    "`{name}` is rebound as {} but was {}; a role variable keeps one type",
                    ty.name(),
                    t.name()
                ),
                span,
            ),
            Some(_) => Ok(()),
            None => {
                r.fields.push((name.to_string(), ty));
                Ok(())
            }
        }
    }

    fn message(&mut self, msg: Message, span: Span) -> usize {
        self.messages.push(msg);
        self.message_spans.push(span);
        self.messages.len() - 1
    }

    /// Role-level items in the runtime's fixed-point order (`init_roles`): each pass runs every
    /// role's pending items until one is blocked on a value not yet bound. The items one role runs
    /// in one pass form one setup entry.
    fn setup(&mut self) -> Res<()> {
        let mut pending: Vec<(usize, &RoleItem)> = self
            .proto
            .roles
            .iter()
            .enumerate()
            .flat_map(|(i, r)| r.items.iter().map(move |item| (i, item)))
            .collect();
        // Pass 0 belongs to the `psk` entries, when there are any.
        let mut pass = usize::from(!self.proto.psks.is_empty());
        while !pending.is_empty() {
            let before = pending.len();
            let mut next = Vec::new();
            let mut blocked = vec![false; self.roles.len()];
            let mut seg: Vec<Option<usize>> = vec![None; self.roles.len()];
            for (r, item) in pending {
                if blocked[r] || !self.ready(r, item) {
                    if let RoleItem::Binding(b) = item
                        && !blocked[r]
                        && has_random(&b.value)
                    {
                        return reject(
                            "a role-level `random` that waits for another role's value is not supported (the runtime draws before it blocks)",
                            b.span,
                        );
                    }
                    blocked[r] = true;
                    next.push((r, item));
                    continue;
                }
                let n = self.roles[r].entries.len();
                let e = match seg[r] {
                    Some(e) => e,
                    None => *seg[r].insert(self.open(r, EntryKind::Setup(n), (0, pass, 0, false))),
                };
                let (name, span) = match item {
                    RoleItem::Knows(k) => (&k.var.name, k.span),
                    RoleItem::Binding(b) => (&b.name.name, b.span),
                };
                if self.roles[r].ty(name).is_some() {
                    return reject(format!("`{name}` is bound twice at role level"), span);
                }
                match item {
                    RoleItem::Knows(k) => self.import(r, e, k)?,
                    RoleItem::Binding(b) => self.bind(r, e, b, None)?,
                }
                self.roles[r].bound_in.insert(name.clone(), e);
            }
            if next.len() == before {
                let span = match next[0].1 {
                    RoleItem::Knows(k) => k.span,
                    RoleItem::Binding(b) => b.span,
                };
                return reject("circular or unresolved role-level dependency", span);
            }
            pending = next;
            pass += 1;
        }
        Ok(())
    }

    fn ready(&self, r: usize, item: &RoleItem) -> bool {
        match item {
            RoleItem::Knows(k) => self
                .roles
                .iter()
                .find(|o| o.name == k.owner.name)
                .is_some_and(|o| o.ty(&k.var.name).is_some()),
            RoleItem::Binding(b) => self.bound(r, &b.value),
        }
    }

    /// Every plain name in `e` is bound in role `r` or is a generator (the runtime's `Unbound`).
    fn bound(&self, r: usize, e: &Expr) -> bool {
        match &e.kind {
            ExprKind::Ident(n) => self.roles[r].ty(n).is_some() || self.generators.contains_key(n),
            ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => self.bound(r, expr),
            ExprKind::Binary { left, right, .. } => self.bound(r, left) && self.bound(r, right),
            ExprKind::Call { callee, args } => {
                callee.name == "random" || args.iter().all(|a| self.bound(r, a))
            }
            _ => true,
        }
    }

    fn import(&mut self, r: usize, e: usize, k: &KnowsStmt) -> Res<()> {
        let owner = self.role_index(&k.owner)?;
        if owner == r {
            return reject("a role cannot import its own variable", k.span);
        }
        let ty = self.roles[owner].ty(&k.var.name).expect("ready");
        let m = self.message(
            Message {
                from: k.owner.name.clone(),
                to: self.roles[r].name.clone(),
                var: k.var.name.clone(),
                ty,
                channel: Channel::Known,
            },
            k.span,
        );
        // The owner exports the value at the end of the setup entry that bound it.
        let source = self.roles[owner].bound_in[&k.var.name];
        self.push(owner, source, Op::Send(m));
        self.push(r, e, Op::Recv(m));
        self.bind_field(r, &k.var.name, ty, k.span)
    }

    fn bind(&mut self, r: usize, e: usize, b: &BindingStmt, step: Option<&str>) -> Res<()> {
        let site = Site {
            entry: e,
            var: &b.name.name,
            step,
            kind: b.kind,
        };
        if let ExprKind::Call { callee, args } = &b.value.kind
            && let Some((d, "dec")) = self.proto.prim_item(&callee.name)
        {
            let (_, alias) = prims::import(d.kind, &d.name.name, &d.scheme.name);
            return self.bind_dec(r, e, b, &alias, args);
        }
        if let ExprKind::Call { callee, args } = &b.value.kind
            && let Some((d, op @ ("key" | "decaps"))) = self.proto.prim_item(&callee.name)
            && d.kind == PrimKind::Kem
        {
            let (_, alias) = prims::import(d.kind, &d.name.name, &d.scheme.name);
            return self.bind_kem(r, e, b, (&alias, op), args);
        }
        let counter = b.ty.as_ref().is_some_and(|t| t.name == "Counter");
        // A `Counter` literal is already public.
        let literal = counter && matches!(b.value.kind, ExprKind::Int(_));
        self.expect = b.ty.as_ref().map(|t| t.name.clone());
        let (code, ty) = match &b.value.kind {
            ExprKind::Int(n) if literal => (format!("{n}u64"), Ty::Counter),
            _ => self.expr(&Scope::Role(r, Some(site)), &b.value)?,
        };
        self.expect = None;
        if let Some(t) = &b.ty
            && !self.annotated(&t.name, ty)
        {
            return reject(
                format!("`{}` declared {} but is {}", b.name.name, t.name, ty.name()),
                b.span,
            );
        }
        self.bind_field(r, &b.name.name, ty, b.span)?;
        self.check_hashed(r, e);
        // WS14 §5: the analyzer has checked that a `public` binding's value is strictly public.
        let code = match b.kind {
            BindingKind::Public if !literal => format!("declassify({code}, \"public binding\")"),
            _ => code,
        };
        let var = b.name.name.clone();
        let code = format!("st.{} = {code};", field(&var));
        let (span, kind, reads) = (b.span, b.kind, reads(&b.value));
        let op = Op::Bind {
            var,
            code,
            span,
            kind,
            reads,
        };
        self.push(r, e, op);
        Ok(())
    }

    /// Before the statement that hashes them, each point the group cannot encode is the role's
    /// `REVERT`, as the runtime aborts the role (`EvalError::Unencodable`).
    /// So is each `Counter` the statement increments past 2^64 - 1, as the runtime aborts the
    /// role on the overflow.
    fn check_hashed(&mut self, r: usize, e: usize) {
        for (point, span, reads) in std::mem::take(&mut self.hashed) {
            let op = Op::Assert {
                code: format!("g::mbg_encodable({point})"),
                span,
                kind: AssertKind::Encode(None),
                reads,
            };
            self.push(r, e, op);
        }
        for (c, span, reads) in std::mem::take(&mut self.incremented) {
            let op = Op::Assert {
                code: format!("({c} < {}u64)", u64::MAX),
                span,
                kind: AssertKind::Protocol,
                reads,
            };
            self.push(r, e, op);
        }
    }

    /// `set NAME = EXPR;`: the checker has made `NAME` a `state` binding of role `r`.
    fn set(&mut self, r: usize, e: usize, st: &SetStmt) -> Res<()> {
        let name = &st.name.name;
        let Some(want) = self.roles[r].ty(name) else {
            return reject(format!("`set {name}` names no binding"), st.span);
        };
        let (code, ty) = match (&st.value.kind, want) {
            (ExprKind::Int(n), Ty::Counter) => (format!("{n}u64"), Ty::Counter),
            _ => self.expr(&Scope::Role(r, None), &st.value)?,
        };
        if ty != want {
            let msg = format!("`set {name}` gives a {} to a {}", ty.name(), want.name());
            return reject(msg, st.span);
        }
        self.check_hashed(r, e);
        let kind = (self.proto.roles.iter().flat_map(|role| &role.items))
            .find_map(|i| match i {
                RoleItem::Binding(b) if b.state && b.name.name == *name => Some(b.kind),
                _ => None,
            })
            .unwrap_or(BindingKind::Let);
        let op = Op::Set {
            var: name.clone(),
            value: code,
            span: st.span,
            kind,
            reads: reads(&st.value),
        };
        self.push(r, e, op);
        Ok(())
    }

    fn assertion(&mut self, scope: &Scope, a: &AssertStmt) -> Res<Op> {
        let (code, ty) = self.expr(scope, &a.expr)?;
        if ty != Ty::Bool {
            return reject(format!("assert expects Bool, found {}", ty.name()), a.span);
        }
        Ok(Op::Assert {
            code,
            span: a.span,
            kind: AssertKind::Protocol,
            reads: reads(&a.expr),
        })
    }

    /// A role's activity in one step, in item order, split so each entry receives before it
    /// computes or sends: `recv* (code | send)*`.
    fn step(&mut self, index: usize, step: &StepDecl) -> Res<()> {
        let mut open: Vec<Option<usize>> = vec![None; self.roles.len()];
        let mut counts = vec![0; self.roles.len()];
        let name = &step.name.name;
        for (pos, item) in step.items.iter().enumerate() {
            let mut entry = |g: &mut Self, r: usize, recv: bool| match open[r] {
                Some(e) if !(recv && g.roles[r].entries[e].sealed) => e,
                _ => {
                    let kind = EntryKind::Step {
                        step: name.clone(),
                        index: counts[r],
                    };
                    counts[r] += 1;
                    *open[r].insert(g.open(r, kind, (1, index, pos, recv)))
                }
            };
            match item {
                StepItem::RoleBlock(rb) => {
                    let r = self.role_index(&rb.role)?;
                    let e = entry(self, r, false);
                    for stmt in &rb.stmts {
                        match stmt {
                            LocalStmt::Binding(b) => self.bind(r, e, b, Some(name))?,
                            LocalStmt::Set(st) => self.set(r, e, st)?,
                            LocalStmt::Assert(a) => {
                                let op = self.assertion(&Scope::Role(r, None), a)?;
                                self.check_hashed(r, e);
                                self.push(r, e, op);
                            }
                        }
                    }
                }
                StepItem::Send(sd) => {
                    let (from, to) = (self.role_index(&sd.from)?, self.role_index(&sd.to)?);
                    if from == to {
                        return reject("a role cannot send to itself", sd.span);
                    }
                    for var in &sd.vars {
                        let Some(ty) = self.roles[from].ty(&var.name) else {
                            return reject(
                                format!(
                                    "`{}` is not bound in `{}` at send time",
                                    var.name, sd.from.name
                                ),
                                var.span,
                            );
                        };
                        let m = self.message(
                            Message {
                                from: sd.from.name.clone(),
                                to: sd.to.name.clone(),
                                var: var.name.clone(),
                                ty,
                                channel: Channel::Wire {
                                    step: name.clone(),
                                    reveal: sd.is_reveal,
                                    wire: self.wire,
                                },
                            },
                            sd.span,
                        );
                        self.wire += 1;
                        let e = entry(self, from, false);
                        self.push(from, e, Op::Send(m));
                        let e = entry(self, to, true);
                        let b = &mut self.roles[to].entries[e];
                        b.key = b.key.max((1, index, pos, true, b.key.4));
                        self.push(to, e, Op::Recv(m));
                        self.bind_field(to, &var.name, ty, var.span)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Role `verify` blocks become one entry per role; global blocks are returned as asserts
    /// over the roles they read (see `referenced`).
    fn verify(&mut self) -> Res<Option<Vec<GlobalAssert>>> {
        let mut global: Option<Vec<GlobalAssert>> = None;
        let mut entries: Vec<Option<usize>> = vec![None; self.roles.len()];
        for v in &self.proto.verifies {
            let Some(role) = &v.role else {
                for a in &v.asserts {
                    let Op::Assert { code, reads, .. } = self.assertion(&Scope::Global, a)? else {
                        unreachable!("an assertion is an assert");
                    };
                    let asserts = global.get_or_insert_default();
                    for (point, span, reads) in std::mem::take(&mut self.hashed) {
                        let check = format!("g::mbg_encodable({point})");
                        asserts.push((check, span, AssertKind::Encode(None), reads));
                    }
                    asserts.push((code, a.span, AssertKind::Protocol, reads));
                }
                continue;
            };
            let r = self.role_index(role)?;
            let e = match entries[r] {
                Some(e) => e,
                None => *entries[r].insert(self.open(r, EntryKind::Verify, (2, 0, 0, false))),
            };
            for a in &v.asserts {
                let op = self.assertion(&Scope::Role(r, None), a)?;
                self.check_hashed(r, e);
                self.push(r, e, op);
            }
        }
        Ok(global)
    }

    /// The name of `h`, which the program then defines.
    fn helper(&mut self, h: Helper) -> String {
        self.helpers.insert(h);
        h.name()
    }

    fn expr(&mut self, scope: &Scope, e: &Expr) -> Res<(String, Ty)> {
        let [addmod, submod, smul] = ["addmod", "submod", "smul"].map(|f| self.backend.lib(f));
        Ok(match &e.kind {
            ExprKind::Ident(n) => {
                let local = match scope {
                    Scope::Role(r, _) => self.roles[*r].ty(n),
                    Scope::Global => None,
                };
                match (local, self.generators.get(n)) {
                    (Some(ty), _) => (format!("st.{}", field(n)), ty),
                    (None, Some(g)) => (g.clone(), Ty::Point),
                    _ => return reject(format!("`{n}` is not bound here"), e.span),
                }
            }
            ExprKind::Qualified { role, var } => {
                if !matches!(scope, Scope::Global) {
                    return reject(
                        "a qualified name `Role.var` is only supported in a global `verify` block",
                        e.span,
                    );
                }
                let r = self.role_index(role)?;
                self.referenced.insert(r);
                let Some(ty) = self.roles[r].ty(&var.name) else {
                    return reject(
                        format!("`{}` is never bound in `{}`", var.name, role.name),
                        e.span,
                    );
                };
                (format!("st_{}.{}", role.name, field(&var.name)), ty)
            }
            ExprKind::Int(n) => (format!("{n}u256"), Ty::Scalar),
            ExprKind::Bool(b) => (b.to_string(), Ty::Bool),
            ExprKind::Bytes(b) => {
                let items: Vec<String> = b.iter().map(|x| format!("{x}u8")).collect();
                (format!("[{}]", items.join(", ")), Ty::Bytes(b.len()))
            }
            ExprKind::Slice { expr, start, end } => match self.expr(scope, expr)? {
                (c, Ty::Bytes(n)) if start < end && *end as usize <= n => {
                    let (i, j) = (*start as usize, *end as usize);
                    let h = self.helper(Helper::Slice(n, i, j));
                    (format!("{h}({c})"), Ty::Bytes(j - i))
                }
                (_, t) => {
                    return reject(
                        format!("cannot slice {} as [{start}..{end}]", t.name()),
                        e.span,
                    );
                }
            },
            ExprKind::String(_) => {
                return reject(
                    "a string is only supported as the tag of `hash`/`hash_scalar`",
                    e.span,
                );
            }
            ExprKind::Unary { expr, .. } => match self.expr(scope, expr)? {
                (c, Ty::Scalar) => (format!("{submod}(0u256, {c}, g::MBG_Q)"), Ty::Scalar),
                (c, Ty::Point) => (format!("g::mbg_neg({c})"), Ty::Point),
                (_, t) => return reject(format!("cannot negate {}", t.name()), e.span),
            },
            ExprKind::Binary { op, left, right } => {
                let (mut l, mut lt) = self.expr(scope, left)?;
                let (mut r, mut rt) = self.expr(scope, right)?;
                // An integer literal next to a `Counter` is a `Counter`.
                match (&left.kind, lt, &right.kind, rt) {
                    (_, Ty::Counter, ExprKind::Int(n), _) => (r, rt) = (format!("{n}u64"), lt),
                    (ExprKind::Int(n), _, _, Ty::Counter) => (l, lt) = (format!("{n}u64"), rt),
                    _ => {}
                }
                use {BinaryOp::*, Ty::*};
                match (op, lt, rt) {
                    (Add, Counter, Counter) if matches!(right.kind, ExprKind::Int(1)) => {
                        if matches!(scope, Scope::Global) {
                            return reject(
                                "`+ 1` is not supported in a global `verify` block",
                                e.span,
                            );
                        }
                        self.incremented.push((l.clone(), e.span, reads(left)));
                        (format!("({l} + 1u64)"), Counter)
                    }
                    (Lt, Counter, Counter) => (format!("({l} < {r})"), Bool),
                    (Le, Counter, Counter) => (format!("({l} <= {r})"), Bool),
                    (Gt, Counter, Counter) => (format!("({l} > {r})"), Bool),
                    (Ge, Counter, Counter) => (format!("({l} >= {r})"), Bool),
                    (Add, Scalar, Scalar) => (format!("{addmod}({l}, {r}, g::MBG_Q)"), Scalar),
                    (Sub, Scalar, Scalar) => (format!("{submod}({l}, {r}, g::MBG_Q)"), Scalar),
                    (Mul, Scalar, Scalar) => (format!("{smul}({l}, {r}).v"), Scalar),
                    (Add, Point, Point) => (format!("g::mbg_add({l}, {r})"), Point),
                    (Sub, Point, Point) => (format!("g::mbg_add({l}, g::mbg_neg({r}))"), Point),
                    (Mul, Scalar, Point) => (format!("g::mbg_mul({l}, {r})"), Point),
                    (Mul, Point, Scalar) => (format!("g::mbg_mul({r}, {l})"), Point),
                    (Concat, Bytes(a), Bytes(b)) => {
                        let h = self.helper(Helper::Cat(a, b));
                        (format!("{h}({l}, {r})"), Bytes(a + b))
                    }
                    (Eq, Point, Point) => (format!("g::mbg_eq({l}, {r})"), Bool),
                    (Neq, Point, Point) => (format!("!g::mbg_eq({l}, {r})"), Bool),
                    (Eq, a, b) if a == b => (format!("({l} == {r})"), Bool),
                    (Neq, a, b) if a == b => (format!("({l} != {r})"), Bool),
                    _ => {
                        return reject(
                            format!("cannot apply {op:?} to {} and {}", lt.name(), rt.name()),
                            e.span,
                        );
                    }
                }
            }
            ExprKind::Call { callee, args } => self.call(scope, callee, args, e.span)?,
        })
    }

    fn call(
        &mut self,
        scope: &Scope,
        callee: &Ident,
        args: &[Expr],
        span: Span,
    ) -> Res<(String, Ty)> {
        match (callee.name.as_str(), args) {
            (
                "random",
                [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ],
            ) => {
                let ty = match (t.as_str(), bytes_width(t)) {
                    ("Scalar", _) => Ty::Scalar,
                    (_, Some(n @ 1..=64)) => Ty::Bytes(n as usize),
                    (t, _) if t.contains('.') => self.random_declared(t, span)?,
                    _ => return reject("random expects `Scalar` or `Bytes<N>`, N <= 64", span),
                };
                let Scope::Role(r, Some(site)) = scope else {
                    return reject("`random` is only supported in a binding", span);
                };
                let (r, entry, var, step) = (*r, site.entry, site.var, site.step);
                // `rand` is secret; a draw a `let` binds is public, as the labels say (WS14 §5).
                let public = site.kind == BindingKind::Let;
                Ok((self.draw((r, entry), var, step, ty, public), ty))
            }
            ("be_bytes", [a]) => match self.expr(scope, a)? {
                (c, Ty::Counter) => {
                    Ok((format!("{}({c})", self.helper(Helper::Be64)), Ty::Bytes(8)))
                }
                (_, t) => reject(
                    format!("be_bytes expects Counter, found {}", t.name()),
                    span,
                ),
            },
            ("inv", [a]) => match self.expr(scope, a)? {
                (c, Ty::Scalar) => {
                    let i = self
                        .invs
                        .iter()
                        .position(|&s| s == span)
                        .unwrap_or_else(|| {
                            self.invs.push(span);
                            self.invs.len() - 1
                        });
                    Ok((format!("mbp_inv_{i}({c})"), Ty::Scalar))
                }
                (_, t) => reject(format!("inv expects Scalar, found {}", t.name()), span),
            },
            (
                "hash" | "hash_scalar",
                [
                    Expr {
                        kind: ExprKind::String(tag),
                        ..
                    },
                    rest @ ..,
                ],
            ) => {
                let mut items = Vec::new();
                let mut len = self.backend.domain_len() + 5 + tag.len();
                for a in rest {
                    let (c, ty) = self.expr(scope, a)?;
                    len += 5 + self.backend.wire_len(ty);
                    if ty == Ty::Point && !self.backend.encodes_identity {
                        self.hashed.push((c.clone(), a.span, reads(a)));
                    }
                    items.push(match (c, ty) {
                        (c, Ty::Scalar) => format!("g::mb_item_scalar({c})"),
                        (c, Ty::Point) => format!("g::mbg_item_point({c})"),
                        (c, Ty::BYTES) => format!("wire::mb_item_bytes(wire::mb_bytes32({c}))"),
                        (c, Ty::Bytes(n)) => {
                            format!(
                                "wire::mb_item_bytes({}({c}))",
                                self.helper(Helper::Bytes(n))
                            )
                        }
                        (c, Ty::Counter) => {
                            let be = self.helper(Helper::Be64);
                            let b8 = self.helper(Helper::Bytes(8));
                            format!("wire::mb_item(6u8, {b8}({be}({c})))")
                        }
                        (_, Ty::Bool) => {
                            return reject(
                                "a Bool hash item (type tag 4) is not implemented in mb_wire.mb",
                                a.span,
                            );
                        }
                    });
                }
                let payload = if items.is_empty() {
                    "b\"\"".to_string()
                } else {
                    items.join(" + ")
                };
                self.hash_input = self.hash_input.max(len);
                let tag = bytes_literal(tag);
                Ok(match (callee.name.as_str(), self.backend.domain) {
                    ("hash", None) => (format!("g::mb_hash_bytes({tag}, {payload})"), Ty::BYTES),
                    // `g::mb_hash_bytes` with the backend's own domain (counter 0).
                    ("hash", Some(d)) => (
                        format!("sha256::sha256_msg({d} + wire::mb_item(0u8, {tag}) + {payload})"),
                        Ty::BYTES,
                    ),
                    (_, None) => (format!("g::mb_hash_scalar({tag}, {payload})"), Ty::Scalar),
                    (_, Some(_)) => {
                        return reject("a protocol with no group has no `Scalar`", span);
                    }
                })
            }
            ("hash" | "hash_scalar", _) => reject(
                format!("{} needs a string literal tag first", callee.name),
                span,
            ),
            (name, _) if name.contains('.') => self.prim_call(scope, callee, args, span),
            (other, _) => reject(format!("unsupported call `{other}`"), span),
        }
    }
}
