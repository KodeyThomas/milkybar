use std::collections::HashMap;

use milkybar_lang::events::{NOW, sends, sent};
use milkybar_lang::ir::Stmt as Typed;
use milkybar_lang::preview::{
    BindingKind, Checked, Curve, Declaration, Handler, Protocol, SetupItem, Suite, Trigger, Verify,
    group, refuse_operand_of_another_group,
};
use milkybar_lang::{
    Bits, Diagnostic, Label, Severity, SourceMap, Span, ast, codes, contract, draws, ir, secrecy,
};
use milkybar_lang::{ast::Type, pretty_type};
use milkybar_lower::{EntryShape, LowerError, Lowerer};
use milkybar_vm::Profile;

use super::repr::{Offset, Repr, Source, Target};
use super::stmt::{Destination, Lowering, Outbox, USED};
use super::{
    At, Contract, Executable, FuncDef, GIVEN, GIVEN_LEN, Generics, Items, SUPPLIED, StructDef,
    TAKEN, bytes, field, held_state, invalid, labeled, leaks, load, nested, state_name, take,
    unset,
};
use crate::artifact::Artifacts;
use crate::encoding::MAX_LEN;
use crate::events::{
    self, Entry, Event, Execute, Host, Limits, Machine, ROUTE_LEN, Route, Run, USED_LEN,
};
use crate::plan::walk::{Local, Part, local, root, walk_stmt};
use crate::plan::{Flow, repr};
use crate::{Backend, DRAW_LEN, Origin, Role, Var, slots_len};

const TICK: &str = "now";
const TICK_LEN: usize = 8;
const STATE_ONLY: &[&str] = &["out"];
const STATE: &[&str] = &["out", "state"];
const OUTBOX: &[&str] = &["out", "outbox"];

/// The compiled roles of an event protocol.
#[derive(Debug)]
pub struct Events<'p> {
    pub machine: Machine,
    curve: Option<Curve>,
    program: ir::Program,
    draws: HashMap<Span, (usize, usize)>,
    entries: HashMap<String, Span>,
    unrecorded: Vec<Diagnostic>,
    warnings: Vec<Diagnostic>,
    sources: &'p SourceMap,
}

impl<'p> Events<'p> {
    pub(in crate::plan) fn new(
        protocol: &Protocol,
        checked: &Checked,
        sources: &'p SourceMap,
    ) -> Result<Self, Vec<Diagnostic>> {
        let mut roles = layouts(protocol, &checked.program).map_err(|error| vec![error])?;
        loop {
            let mut builder = Builder::new(protocol, &checked.program, &roles);
            let machine = builder.machine().map_err(|error| vec![error])?;
            let Builder {
                items,
                draws,
                entries,
                ..
            } = builder;
            let program = items.check(checked).and_then(|Executable { program, .. }| {
                let leaks = leaks(&program);
                if leaks.is_empty() {
                    Ok(program)
                } else {
                    Err(leaks)
                }
            });
            let program = match program {
                Ok(program) => program,
                Err(errors) => {
                    let inferred = roles.iter_mut().flat_map(RoleLayout::inferred);
                    let mut changed = false;
                    for (label, at) in inferred {
                        let escapes = |d: &Diagnostic| {
                            d.code == codes::SECRET_TO_PUBLIC
                                && at.start <= d.span.start
                                && d.span.end <= at.end
                        };
                        if !label.secret && errors.iter().any(escapes) {
                            label.secret = true;
                            changed = true;
                        }
                    }
                    if changed {
                        continue;
                    }
                    return Err(errors);
                }
            };
            let bodies: Vec<_> = (protocol.handlers.iter().map(|handler| handler.extent))
                .chain(protocol.verifies.iter().map(|verify| verify.extent))
                .collect();
            let mut warnings = secrecy::check(&program);
            warnings.retain(|d| {
                d.severity == Severity::Warning
                    && (bodies.iter()).any(|at| at.start <= d.span.start && d.span.end <= at.end)
            });
            return Ok(Self {
                warnings,
                machine,
                curve: Curve::of(&protocol.groups),
                program,
                draws,
                entries,
                unrecorded: unrecorded(protocol),
                sources,
            });
        }
    }

    /// Finds what the roles hold, receive, send or draw that has no layout.
    pub(in crate::plan) fn validate(
        protocol: &Protocol,
        program: &ir::Program,
    ) -> Result<(), Diagnostic> {
        let roles = layouts(protocol, program)?;
        let items = protocol.setup.iter().flatten();
        let setup = items.filter_map(|(_, item)| match item {
            SetupItem::Declare(Declaration::Value { stmt, .. }) => Some(stmt),
            SetupItem::Declare(Declaration::Draw { .. }) | SetupItem::Import { .. } => None,
        });
        let handled = protocol.handlers.iter().flat_map(|handler| &handler.body);
        let verified = protocol.verifies.iter().flat_map(|verify| &verify.asserts);
        let computations = setup.chain(handled).chain(verified);
        refuse_operand_of_another_group(program, Suite::of(protocol), computations)?;
        Builder::new(protocol, program, &roles).machine().map(drop)
    }

    /// The same protocol with the contracts of the functions that its entries call evaluated.
    pub fn with_contracts(self) -> Self {
        Self {
            program: contract::enforce(self.program),
            ..self
        }
    }

    pub fn curve(&self) -> Option<Curve> {
        self.curve
    }

    pub fn program(&self) -> &ir::Program {
        &self.program
    }

    pub fn sources(&self) -> &SourceMap {
        self.sources
    }

    /// What the secrecy check warns about in the handlers and the `verify` blocks.
    pub fn warnings(&self) -> &[Diagnostic] {
        &self.warnings
    }

    pub fn unrecorded(&self) -> &[Diagnostic] {
        &self.unrecorded
    }

    /// Where the source declares what the entry `symbol` runs.
    pub fn declared_at(&self, symbol: &str) -> Option<Span> {
        self.entries.get(symbol).copied()
    }

    /// The index in its entry of the draw at `site`, and the slots it takes.
    pub fn draw_at(&self, site: Span) -> Option<(usize, usize)> {
        self.draws.get(&site).copied()
    }

    pub fn lower(&self, profile: &Profile) -> Result<Artifacts, Vec<LowerError>> {
        let lowerer = Lowerer::new(&self.program);
        let roles = (self.machine.symbols().into_iter())
            .map(|symbols| {
                let entries: Vec<_> = symbols.map(|symbol| (symbol, EntryShape::new())).collect();
                (!entries.is_empty())
                    .then(|| lowerer.entries(&entries, profile))
                    .transpose()
            })
            .collect::<Result<_, _>>()?;
        Ok(Artifacts::direct(self.sources.clone(), roles, None))
    }

    /// The entries that can send or draw more than the profile allows.
    pub fn over_limit(&self, profile: &Profile) -> Vec<Diagnostic> {
        let Limits {
            max_entry_sends,
            max_entry_draws,
        } = Limits::of(profile);
        let name = profile.name.as_str();
        let mut found = Vec::new();
        for entry in self.machine.entries() {
            let counts = [
                (entry.max_sends, max_entry_sends, "send", "messages"),
                (entry.max_draws, max_entry_draws, "draw", "slots"),
            ];
            for (needed, allowed, does, what) in counts {
                if needed > allowed {
                    let message = format!(
                        "this entry can {does} {needed} {what}, but the `{name}` profile allows {allowed}"
                    );
                    let at = self.entries[&entry.symbol];
                    found.push(Diagnostic::error(codes::LIMIT, message, at));
                }
            }
        }
        found
    }

    /// Replays `events` on `execute`, which runs one entry.
    pub fn replay(
        &self,
        events: &[Event],
        limit: u64,
        execute: &mut Execute<'_, Span>,
        slots: &mut dyn FnMut(usize) -> Option<Vec<u8>>,
    ) -> Result<Run<Span>, String> {
        let mut host = Host {
            execute,
            wanted: &|_, site| self.draw_at(*site).map(|(_, slots)| slots),
            slots,
        };
        self.machine.replay(events, limit, &mut host)
    }
}

impl Machine {
    /// The entries of each role.
    pub fn symbols(&self) -> Vec<impl Iterator<Item = &str>> {
        (0..self.roles.len())
            .map(|id| self.entries_of(id).map(|entry| entry.symbol.as_str()))
            .collect()
    }

    pub fn entries_of(&self, id: usize) -> impl Iterator<Item = &Entry> {
        let role = &self.roles[id];
        let verifies = self.verifies.iter().filter(move |(owner, _)| *owner == id);
        (role.setup.iter())
            .chain(role.handlers.iter().map(|handler| &handler.entry))
            .chain(verifies.map(|(_, entry)| entry))
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        (0..self.roles.len()).flat_map(|id| self.entries_of(id))
    }
}

fn unrecorded(protocol: &Protocol) -> Vec<Diagnostic> {
    let threat = protocol
        .threat
        .iter()
        .map(|t| ("a `threat` block", t.extent));
    let goals = protocol.goals.iter().map(|g| ("a `goal`", g.extent));
    (threat.chain(goals))
        .map(|(what, at)| {
            let message = format!("the manifest of an event protocol cannot record {what}");
            Diagnostic::error(codes::UNSUPPORTED, message, at)
        })
        .collect()
}

fn layouts(protocol: &Protocol, program: &ir::Program) -> Result<Vec<RoleLayout>, Diagnostic> {
    let backend = Backend::of_curve(Curve::of(&protocol.groups));
    (0..protocol.roles.len())
        .map(|id| RoleLayout::new(protocol, id, program, backend))
        .collect()
}

fn own_repr(
    protocol: &Protocol,
    program: &ir::Program,
    ty: &ir::Type,
    span: Span,
) -> Result<Repr, Diagnostic> {
    let repr = repr(program, ty, span)?;
    if !repr.only_holds_group(Curve::of(&protocol.groups)) {
        return invalid(
            "this value belongs to a group that no `group` line of the protocol names",
            span,
        );
    }
    Ok(repr)
}

struct RoleLayout {
    role: Role,
    reprs: Vec<Repr>,
    types: Vec<String>,
    /// The statements of the bindings whose label is that of the value they hold.
    inferred: Vec<Option<Span>>,
}

impl RoleLayout {
    fn new(
        protocol: &Protocol,
        id: usize,
        program: &ir::Program,
        backend: &Backend,
    ) -> Result<Self, Diagnostic> {
        let mut layout = Self {
            role: Role {
                name: protocol.roles[id].name.clone(),
                state: Vec::new(),
                state_len: 0,
                labels: Vec::new(),
                entries: Vec::new(),
            },
            reprs: Vec::new(),
            types: Vec::new(),
            inferred: Vec::new(),
        };
        for item in protocol.role_items(id) {
            let (kind, persistent, name, ty, span, is_drawn) = match item {
                SetupItem::Declare(Declaration::Value {
                    kind,
                    persistent,
                    stmt: Typed::Let { name, ty, span, .. },
                    ..
                }) => (kind, persistent, name, ty, span, false),
                SetupItem::Declare(Declaration::Draw {
                    kind,
                    persistent,
                    name,
                    ty,
                    span,
                    ..
                }) => (kind, persistent, name, ty, span, true),
                SetupItem::Declare(Declaration::Value { stmt, .. }) => {
                    return invalid("a role item binds no value", stmt.span());
                }
                SetupItem::Import { span, .. } => {
                    return invalid("a role with handlers has an import", *span);
                }
            };
            let repr = own_repr(protocol, program, ty, *span)?;
            let (origin, secret) = match kind {
                BindingKind::Secret => (Origin::Secret, true),
                BindingKind::Public => (Origin::Public, false),
                BindingKind::Let => (Origin::Let, is_drawn),
                BindingKind::Nonce => {
                    return invalid("a role with handlers has a nonce", *span);
                }
            };
            let role = &mut layout.role;
            role.state.push(Var {
                name: name.clone(),
                ty: repr.storage(),
                offset: role.state_len,
                persistent: *persistent,
            });
            role.state_len += backend.state_len(repr.storage());
            role.labels.push(crate::Label { origin, secret });
            layout.reprs.push(repr);
            layout.types.push(type_name(program, ty));
            layout
                .inferred
                .push((*kind == BindingKind::Let).then_some(*span));
        }
        Ok(layout)
    }

    fn inferred(&mut self) -> impl Iterator<Item = (&mut crate::Label, Span)> {
        (self.role.labels.iter_mut().zip(&self.inferred))
            .filter_map(|(label, at)| Some((label, (*at)?)))
    }

    fn fields(&self) -> impl Iterator<Item = (&Var, &Repr, &crate::Label)> {
        (self
            .role
            .state
            .iter()
            .zip(&self.reprs)
            .zip(&self.role.labels))
        .map(|((var, repr), label)| (var, repr, label))
    }

    fn structure(&self, span: Span) -> StructDef {
        let fields = self.fields().map(|(var, repr, label)| {
            let label = if label.secret {
                Label::Secret
            } else {
                Label::Public
            };
            let ty = Type::Qualified(label, Box::new(repr.ty()));
            (field(&var.name), ty, span)
        });
        structure(state_name(&self.role), fields.collect(), span)
    }
}

fn structure(name: String, fields: Vec<(String, Type, Span)>, span: Span) -> StructDef {
    StructDef {
        public: false,
        opaque: false,
        distinct: false,
        variants: Vec::new(),
        name,
        generics: Generics::default(),
        fields,
        span,
    }
}

fn type_name(program: &ir::Program, ty: &ir::Type) -> String {
    group::without_module(&pretty_type(program, ty))
}

struct Builder<'a> {
    program: &'a ir::Program,
    protocol: &'a Protocol,
    roles: &'a [RoleLayout],
    items: Items,
    draws: HashMap<Span, (usize, usize)>,
    entries: HashMap<String, Span>,
}

#[derive(Clone, Copy)]
enum Code<'a> {
    Setup,
    Handler(&'a Handler),
    Verify(&'a Verify<Typed>),
}

struct Drawn<'a> {
    name: &'a str,
    ty: &'a ir::Type,
    span: Span,
}

impl<'a> Builder<'a> {
    fn new(protocol: &'a Protocol, program: &'a ir::Program, roles: &'a [RoleLayout]) -> Self {
        Self {
            program,
            protocol,
            roles,
            items: Items::default(),
            draws: HashMap::new(),
            entries: HashMap::new(),
        }
    }

    fn machine(&mut self) -> Result<Machine, Diagnostic> {
        let mut roles = Vec::with_capacity(self.roles.len());
        for (id, layout) in self.roles.iter().enumerate() {
            let name = &layout.role.name;
            let extent = self.protocol.roles[id].span;
            let setup = if layout.role.state.is_empty() {
                None
            } else {
                self.items.structs.push(layout.structure(extent));
                Some(self.entry(id, format!("{name}_setup"), Code::Setup, extent)?)
            };
            let own = self.protocol.handlers.iter().filter(|h| h.role == id);
            let mut received = 0..;
            let mut handlers = Vec::new();
            for handler in own {
                let (trigger, symbol) = match &handler.trigger {
                    Trigger::Timeout => (events::Trigger::Timeout, format!("{name}_on_timeout")),
                    Trigger::Receive {
                        name: payload,
                        ty,
                        ty_span,
                        from,
                        ..
                    } => {
                        let trigger = events::Trigger::Receive {
                            name: payload.clone(),
                            from: Route {
                                role: from.id,
                                ty: type_name(self.program, ty),
                                encoding: own_repr(self.protocol, self.program, ty, *ty_span)?
                                    .encoding(),
                            },
                        };
                        let index = received.next().unwrap_or(0u32);
                        (trigger, format!("{name}_on_receive_{index}"))
                    }
                };
                let entry = self.entry(id, symbol, Code::Handler(handler), handler.span)?;
                handlers.push(events::Handler { trigger, entry });
            }
            roles.push(events::Role {
                name: name.clone(),
                state: (layout.fields().zip(&layout.types))
                    .zip(self.lens(id))
                    .map(|(((var, _, label), ty), len)| events::Field {
                        name: var.name.clone(),
                        ty: ty.clone(),
                        offset: var.offset,
                        len,
                        persistent: var.persistent,
                        secret: label.secret,
                    })
                    .collect(),
                state_len: layout.role.state_len,
                setup,
                handlers,
            });
        }
        let mut blocks = vec![0; roles.len()];
        let mut verifies = Vec::with_capacity(self.protocol.verifies.len());
        for verify in &self.protocol.verifies {
            let Some(role) = verify.role else {
                return invalid("an event protocol has a global check", verify.extent);
            };
            let symbol = format!(
                "{}_verify_{}",
                self.roles[role.id].role.name, blocks[role.id]
            );
            blocks[role.id] += 1;
            let entry = self.entry(role.id, symbol, Code::Verify(verify), verify.extent)?;
            verifies.push((role.id, entry));
        }
        Ok(Machine {
            protocol: self.protocol.name.clone(),
            roles,
            verifies,
        })
    }

    fn lens(&self, id: usize) -> impl Iterator<Item = usize> {
        let role = &self.roles[id].role;
        let ends = (role.state.iter().skip(1)).map(|var| var.offset);
        (role.state.iter().zip(ends.chain([role.state_len]))).map(|(var, end)| end - var.offset)
    }

    /// The most that one execution of `body` costs in the statements that `cost` counts.
    fn most(
        &self,
        body: &[Typed],
        cost: impl Fn(&Typed) -> Option<u64>,
    ) -> Result<u64, Diagnostic> {
        body.iter().try_fold(0u64, |sum, stmt| {
            let most = draws::most_of(&self.program.consts, stmt, &cost)
                .or_else(|at| invalid("a loop that sends or draws has no constant bounds", at))?;
            Ok(sum.saturating_add(most))
        })
    }

    fn slots(&self, ty: &ir::Type) -> Option<usize> {
        let len = Repr::of(ty, self.program).ok()?.draw_len()?;
        Some(slots_len(len) / DRAW_LEN)
    }

    fn entry(
        &mut self,
        id: usize,
        symbol: String,
        code: Code,
        span: Span,
    ) -> Result<Entry, Diagnostic> {
        let layout = &self.roles[id];
        let role = &layout.role;
        let at = At(span);
        let mut locals: Vec<Local> = Vec::new();
        let tick = ir::Type::U(Bits::B64);
        let mut payload = None;
        let body: &[Typed] = match code {
            Code::Setup => &[],
            Code::Verify(verify) => &verify.asserts,
            Code::Handler(handler) => {
                let bound = |name, ty| Local {
                    name,
                    ty,
                    mutable: false,
                };
                locals.push(bound(NOW, &tick));
                if let Trigger::Receive {
                    name, ty, ty_span, ..
                } = &handler.trigger
                {
                    locals.push(bound(name, ty));
                    let repr = own_repr(self.protocol, self.program, ty, *ty_span)?;
                    payload = Some((name, repr, At(*ty_span)));
                }
                &handler.body
            }
        };
        let used = Used::new(body, &locals)?;
        let mut drawn = used.drawn;
        if matches!(code, Code::Setup) {
            drawn = (self.protocol.role_items(id))
                .filter_map(|item| match item {
                    SetupItem::Declare(Declaration::Draw { name, ty, span, .. }) => Some(Drawn {
                        name,
                        ty,
                        span: *span,
                    }),
                    _ => None,
                })
                .collect();
        }
        let mut entry_draws = Vec::with_capacity(drawn.len());
        for (index, draw) in drawn.iter().enumerate() {
            let Some(slots) = self.slots(draw.ty) else {
                return invalid("a draw has an unsupported type", draw.span);
            };
            own_repr(self.protocol, self.program, draw.ty, draw.span)?;
            self.draws.insert(draw.span, (index, slots));
            entry_draws.push(events::Draw {
                var: draw.name.to_string(),
                ty: type_name(self.program, draw.ty),
                slots,
            });
        }
        let mut routes: Vec<Destination> = Vec::new();
        for (value, to) in sends(body) {
            let ty = ir::expr_type(value);
            let route = Destination {
                role: to,
                repr: own_repr(self.protocol, self.program, &ty, value.span())?,
                ty,
            };
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
        let max_draws = if matches!(code, Code::Setup) {
            entry_draws.iter().map(|draw| draw.slots as u64).sum()
        } else {
            self.most(body, |stmt| match stmt {
                Typed::Let { value, .. } => {
                    draws::drawn(value).map(|ty| self.slots(ty).unwrap_or(0) as u64)
                }
                _ => None,
            })?
        };
        let max_sends = self.most(body, |stmt| sent(stmt).map(|_| 1))?;
        let outbox_len = self.most(body, |stmt| {
            let (value, to) = sent(stmt)?;
            let ty = ir::expr_type(value);
            let route = routes.iter().find(|r| r.role == to && r.ty == ty)?;
            Some((ROUTE_LEN + route.repr.encoding().len()) as u64)
        })?;
        for (needed, largest, does, what) in [
            (
                max_sends,
                Limits::LARGEST.max_entry_sends,
                "send",
                "messages",
            ),
            (outbox_len, MAX_LEN as u64, "send", "bytes"),
            (max_draws, Limits::LARGEST.max_entry_draws, "draw", "slots"),
        ] {
            if needed > largest {
                let message = format!(
                    "this entry can {does} {needed} {what}, but no profile allows more than {largest}"
                );
                return Err(Diagnostic::error(codes::LIMIT, message, span));
            }
        }
        let outbox_len = if routes.is_empty() {
            0
        } else {
            USED_LEN + outbox_len as usize
        };
        let entry = Entry {
            takes_state: role.state_len > 0 && !matches!(code, Code::Setup),
            takes_now: used.now,
            sends: (routes.iter())
                .map(|route| Route {
                    role: route.role,
                    ty: type_name(self.program, &route.ty),
                    encoding: route.repr.encoding(),
                })
                .collect(),
            outbox_len,
            draws: entry_draws,
            max_sends,
            max_draws,
            symbol,
        };
        self.entries.insert(entry.symbol.clone(), span);

        let secret = |len| labeled(Label::Secret, len);
        let mut params = Vec::new();
        if entry.takes_state {
            params.push(at.param("state", secret(role.state_len)));
        }
        if let Some((_, repr, _)) = &payload
            && repr.encoding().len() > 0
        {
            params.push(at.param("msgs", bytes(repr.encoding().len())));
        }
        if entry.takes_now {
            params.push(at.param(TICK, bytes(TICK_LEN)));
        }
        if entry.max_draws > 0 {
            params.push(at.param("rand", secret(entry.rand_len())));
            params.push(at.param(GIVEN, bytes(GIVEN_LEN)));
        }

        let mut stmts = Vec::new();
        if role.state_len > 0 {
            let held = held_state(None);
            stmts.push(at.declare(&held, unset(at, role, &layout.reprs)));
            if entry.takes_state {
                let read = layout
                    .fields()
                    .filter(|(var, ..)| used.fields.contains(&var.name));
                load(at, "state", &held, read, &mut stmts);
            }
        }
        let returns_state = role.state_len > 0 && !matches!(code, Code::Verify(_));
        let state = || {
            if entry.takes_state {
                at.path(&["state"])
            } else {
                at.zeros(role.state_len)
            }
        };
        let outbox = labeled(Label::Public, entry.outbox_len);
        let (ret, state_path, outbox_path) = match (returns_state, entry.outbox_len > 0) {
            (false, false) => (Type::Unit, STATE_ONLY, OUTBOX),
            (true, false) => {
                stmts.push(at.declare("out", state()));
                (secret(role.state_len), STATE_ONLY, OUTBOX)
            }
            (false, true) => {
                stmts.push(at.declare("out", at.zeros(entry.outbox_len)));
                (outbox, OUTBOX, STATE_ONLY)
            }
            (true, true) => {
                let name = format!("{}_Out", entry.symbol);
                let value = ast::Expr::StructLit {
                    name: name.clone(),
                    fields: vec![
                        ("state".into(), state()),
                        ("outbox".into(), at.zeros(entry.outbox_len)),
                    ],
                    span,
                };
                let fields = vec![
                    ("state".into(), secret(role.state_len), span),
                    ("outbox".into(), outbox, span),
                ];
                (self.items.structs).push(structure(name.clone(), fields, span));
                stmts.push(at.declare("out", value));
                (Type::Named(name), STATE, OUTBOX)
            }
        };
        let word = Repr::Uint(Bits::B64);
        let given = |array| Source::State {
            array,
            reason: None,
        };
        if entry.outbox_len > 0 {
            stmts.push(at.declare(USED, at.int(USED_LEN, Bits::B64)));
        }
        if entry.max_draws > 0 {
            stmts.push(at.declare(TAKEN, at.int(0, Bits::B64)));
            stmts.push(at.declare(SUPPLIED, at.int(0, Bits::B64)));
            word.decode(
                at,
                given(GIVEN),
                &0.into(),
                at.place(&[SUPPLIED]),
                &mut stmts,
            );
        }
        if entry.takes_now {
            let (declared, to) = local_value(at, NOW, &word);
            stmts.push(declared);
            word.decode(at, given(TICK), &0.into(), to, &mut stmts);
        }
        if let Some((name, repr, at)) = &payload {
            let (declared, to) = local_value(*at, name, repr);
            stmts.push(declared);
            repr.decode(*at, Source::Message, &0.into(), to, &mut stmts);
        }
        let flow = Flow::default();
        let lowering = Lowering {
            program: self.program,
            flow: &flow,
            outbox: Some(Outbox {
                path: outbox_path,
                routes: &routes,
            }),
        };
        if matches!(code, Code::Setup) {
            for (item, (var, repr, _)) in self.protocol.role_items(id).zip(layout.fields()) {
                match item {
                    SetupItem::Declare(Declaration::Value { stmt, .. }) => {
                        stmts.push(lowering.computation(stmt)?);
                    }
                    SetupItem::Declare(Declaration::Draw { span, .. }) => {
                        let at = At(*span);
                        take(at, repr, None, at.var_place(&var.name), &mut stmts);
                    }
                    SetupItem::Import { .. } => {}
                }
            }
        } else {
            let mut names = locals.iter().map(|local| local.name).collect();
            stmts.extend(lowering.statements(body, &mut names)?);
        }
        if entry.outbox_len > 0 {
            let target = Target::Wire {
                path: outbox_path,
                reason: None,
            };
            word.encode(at, at.path(&[USED]), target, &Offset::from(0), &mut stmts);
        }
        if returns_state {
            let is_setup = matches!(code, Code::Setup);
            let written = |name: &String| is_setup || used.updated.contains(name);
            for (var, repr, _) in layout.fields().filter(|(var, ..)| written(&var.name)) {
                let (value, to) = (at.var(&var.name), Target::State(state_path));
                repr.encode(at, value, to, &var.offset.into(), &mut stmts);
            }
        }
        if ret != Type::Unit {
            stmts.push(ast::Stmt::Return {
                value: Some(at.path(&["out"])),
                span,
            });
        }
        self.items.funcs.push(FuncDef {
            public: false,
            name: entry.symbol.clone(),
            owner: None,
            generics: Generics::default(),
            params,
            ret,
            contract: Contract::default(),
            body: ast::Block { stmts, span },
            span,
        });
        Ok(entry)
    }
}

fn local_value(at: At, name: &str, repr: &Repr) -> (ast::Stmt, ast::Place) {
    let declared = ast::Stmt::Let {
        name: nested(name),
        mutable: true,
        ty: Some(repr.ty()),
        value: repr.zero(at),
        span: at.0,
    };
    let place = ast::Place::Local {
        name: nested(name),
        span: at.0,
    };
    (declared, place)
}

/// What the statements of an entry use besides their own locals.
struct Used<'s> {
    now: bool,
    /// The fields that are read or updated, and those that are updated.
    fields: Vec<String>,
    updated: Vec<String>,
    drawn: Vec<Drawn<'s>>,
}

impl<'s> Used<'s> {
    fn new(body: &'s [Typed], bound: &[Local<'s>]) -> Result<Self, Diagnostic> {
        let mut used = Self {
            now: false,
            fields: Vec::new(),
            updated: Vec::new(),
            drawn: Vec::new(),
        };
        let mut locals = bound.to_vec();
        for stmt in body {
            walk_stmt(stmt, &mut locals, &mut |part, locals| {
                match part {
                    Part::Expr(ir::Expr::Local { name, .. }) if name == NOW => used.now = true,
                    Part::Expr(ir::Expr::Local { name, .. }) if local(locals, name).is_none() => {
                        used.fields.push(name.clone());
                    }
                    Part::Stmt(Typed::Assign { place, .. })
                        if local(locals, root(place)).is_none() =>
                    {
                        used.fields.push(root(place).to_string());
                        used.updated.push(root(place).to_string());
                    }
                    _ => {}
                }
                Ok(())
            })?;
        }
        collect_draws(body, &mut used.drawn);
        Ok(used)
    }
}

fn collect_draws<'s>(body: &'s [Typed], found: &mut Vec<Drawn<'s>>) {
    for stmt in body {
        match stmt {
            Typed::Let {
                name, value, span, ..
            } => found.extend(draws::drawn(value).map(|ty| Drawn {
                name,
                ty,
                span: *span,
            })),
            Typed::Block(block) | Typed::For { body: block, .. } => {
                collect_draws(&block.stmts, found);
            }
            Typed::If { then, els, .. } => {
                collect_draws(&then.stmts, found);
                if let Some(els) = els {
                    collect_draws(std::slice::from_ref(els), found);
                }
            }
            Typed::Assign { .. } | Typed::Call(_) | Typed::Assert { .. } | Typed::Return { .. } => {
            }
        }
    }
}
