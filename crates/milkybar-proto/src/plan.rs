mod algebra;
mod builtin;
mod direct;
mod dump;
mod engine;
mod flow;
mod sequence;
mod updates;
mod walk;

use milkybar_core::ast;
use milkybar_lang::draws;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{self, BinOp, Expr, Place, Stmt, UnOp, expr_type};
use milkybar_lang::preview::{
    self, BindingKind, Checked, Curve, Declaration, Protocol, Psk, SetupItem, Suite, group,
    refuse_operand_of_another_group,
};
use milkybar_lang::secrecy::Unreleased;
use milkybar_lang::{Bits, Diagnostic, SourceMap, Span, Type, codes, pretty_type};

use crate::encoding::MAX_LEN;
use crate::{DRAW_LEN, EntryKind, Origin, Ty, slots_len};
use algebra::Algebra;
pub use direct::{
    Compared, Comparisons, Direct, Ended, Events, Judged, MAX_ROUNDS, Malformed, Oversized, Repr,
    Round, Shown, Side, Site,
};
pub use engine::as_written;
pub use flow::Flow;
pub use sequence::{Action, Binding, Drawn, Global, Lifetime, Message, Sequence, Transition};
use sequence::{Builder, Phase};
use walk::{Local, Part, local, root, walk_stmt};

#[derive(Debug, Clone)]
pub struct Plan {
    pub sequence: Sequence<Stmt>,
    pub global: Option<Global<Stmt>>,
    pub types: Vec<Ty>,
    pub reprs: Vec<Repr>,
    pub flow: Flow,
    /// What the analyzer of the protocol language reads, with every called function inlined.
    pub engine_input: ast::Protocol,
    /// Each construct whose meaning `engine_input` does not hold exactly, by source position. The
    /// attack engine decides nothing about a protocol that has one.
    pub unrepresented: Vec<Unrepresented>,
    /// The secrecy errors, which only [`Program::with_leaks`] keeps.
    pub leaks: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unrepresented {
    /// A noun phrase in the terms of the source, such as "`!`" or "a loop".
    pub construct: String,
    /// May lie in an imported module, for the body of a function that the protocol calls.
    pub span: Span,
}

/// An `assert` of a role, or of the check of the protocol as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The transition that evaluates it, or none for the check of the whole.
    pub transition: Option<usize>,
    pub span: Span,
    /// The bindings that it names, in the order of the source.
    pub uses: Vec<usize>,
}

#[derive(Debug)]
pub struct Program {
    sources: SourceMap,
    checked: Checked,
    plan: Option<Plan>,
}

#[derive(Debug)]
pub struct Rejected {
    pub sources: SourceMap,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn compile(
    root: &str,
    source: impl FnMut(&str) -> Option<String>,
) -> Result<Program, Rejected> {
    let loaded = preview::check(root, source);
    match loaded.checked {
        Ok(checked) => Program::new(root, loaded.sources, checked),
        Err(diagnostics) => Err(Rejected {
            sources: loaded.sources,
            diagnostics,
        }),
    }
}

impl Program {
    pub fn new(root: &str, sources: SourceMap, checked: Checked) -> Result<Self, Rejected> {
        let plan = Self::planned(root, &checked, false);
        Self::with_plan(sources, checked, plan)
    }

    /// Like [`Self::new`], but accepts a program whose only errors are [`Plan::leaks`].
    pub fn with_leaks(root: &str, sources: SourceMap, checked: Checked) -> Result<Self, Rejected> {
        let plan = Self::planned(root, &checked, true);
        Self::with_plan(sources, checked, plan)
    }

    fn planned(
        root: &str,
        checked: &Checked,
        may_leak: bool,
    ) -> Result<Option<Plan>, Vec<Diagnostic>> {
        let Some(protocol) = &checked.protocol else {
            return Ok(None);
        };
        if protocol.event_driven {
            updates::check_handlers(&checked.program, protocol)
                .and_then(|()| Events::validate(protocol, &checked.program))
                .map_err(|error| vec![error])?;
            return Ok(None);
        }
        let plan = Plan::new(protocol, checked)?;
        if !may_leak && !plan.leaks.is_empty() {
            return Err(engine::in_order(plan.leaks, plan.warnings));
        }
        plan.validate(root, checked).map_err(|error| vec![error])?;
        Ok(Some(plan))
    }

    fn with_plan(
        sources: SourceMap,
        checked: Checked,
        plan: Result<Option<Plan>, Vec<Diagnostic>>,
    ) -> Result<Self, Rejected> {
        match plan {
            Ok(plan) => Ok(Self {
                sources,
                checked,
                plan,
            }),
            Err(diagnostics) => Err(Rejected {
                sources,
                diagnostics,
            }),
        }
    }

    pub fn sources(&self) -> &SourceMap {
        &self.sources
    }

    pub fn checked(&self) -> &Checked {
        &self.checked
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.plan.as_ref()
    }

    /// The entries of a protocol with handlers.
    pub fn events(&self) -> Result<Option<Events<'_>>, Vec<Diagnostic>> {
        (self.checked.protocol.as_ref())
            .filter(|protocol| protocol.event_driven)
            .map(|protocol| Events::new(protocol, &self.checked, &self.sources))
            .transpose()
    }

    /// The entries of a protocol without handlers.
    pub fn direct(&self) -> Result<Option<Direct<'_>>, Vec<Diagnostic>> {
        let direct = self.role_code()?;
        let leaks = direct.as_ref().map_or_else(Vec::new, Direct::leaks);
        if leaks.is_empty() {
            Ok(direct)
        } else {
            Err(leaks)
        }
    }

    fn role_code(&self) -> Result<Option<Direct<'_>>, Vec<Diagnostic>> {
        (self.plan.as_ref())
            .map(|plan| Direct::new(plan, &self.checked, &self.sources))
            .transpose()
    }
}

fn invalid<T>(reason: impl std::fmt::Display, span: Span) -> Result<T, Diagnostic> {
    Err(Diagnostic::error(
        codes::UNSUPPORTED,
        format!("no protocol plan: {reason}"),
        span,
    ))
}

fn source_type(program: &ir::Program, ty: &Type) -> String {
    group::without_module(&pretty_type(program, ty))
}

/// The types of a program, of which a protocol may name those of one group.
#[derive(Clone, Copy)]
struct Types<'a> {
    program: &'a ir::Program,
    curve: Option<Curve>,
}

impl<'a> Types<'a> {
    fn new(protocol: Option<&Protocol>, program: &'a ir::Program) -> Self {
        Self {
            program,
            curve: protocol.and_then(|protocol| Curve::of(&protocol.groups)),
        }
    }
}

fn repr(types: Types, ty: &Type, span: Span) -> Result<Repr, Diagnostic> {
    Repr::of(ty, types.program, types.curve).or_else(|reason| {
        let ty = source_type(types.program, ty);
        invalid(format!("type `{ty}` {reason}"), span)
    })
}

struct Arranged {
    sequence: Sequence<Stmt>,
    global: Option<Global<Stmt>>,
    reprs: Vec<Repr>,
    origins: Vec<Origin>,
}

#[derive(PartialEq)]
enum Held {
    Fixed(Repr),
    Buffer,
}

impl Held {
    fn of(types: Types, ty: &Type, span: Span) -> Result<Self, Diagnostic> {
        if *ty == Type::Bytes {
            Ok(Self::Buffer)
        } else {
            repr(types, ty, span).map(Self::Fixed)
        }
    }
}

fn bindings_and_result(function: &ir::FuncDef) -> Option<(&[Stmt], &Expr)> {
    let (last, lets) = function.body.stmts.split_last()?;
    let Stmt::Return {
        value: Some(value), ..
    } = last
    else {
        return None;
    };
    (lets.iter())
        .all(|stmt| matches!(stmt, Stmt::Let { mutable: false, .. }))
        .then_some((lets, value))
}

impl Plan {
    fn new(protocol: &Protocol, checked: &Checked) -> Result<Self, Vec<Diagnostic>> {
        let program = &checked.program;
        let algebra = Algebra::new(checked);
        let types = Types::new(Some(protocol), program);
        let Arranged {
            sequence,
            global,
            reprs,
            origins,
        } = Self::arrange(protocol, types).map_err(|error| vec![error])?;
        let declared = Unreleased::new(program);
        let flow = flow::track(
            program,
            types.curve,
            &algebra,
            &declared,
            &sequence,
            global.as_ref(),
            &origins,
        )
        .map_err(|error| vec![error])?;
        let engine::Checked {
            input,
            unrepresented,
            leaks,
            warnings,
        } = engine::check(protocol, program, &algebra, &declared, &flow.assignments)?;
        Ok(Self {
            types: reprs.iter().map(Repr::storage).collect(),
            sequence,
            global,
            reprs,
            flow,
            engine_input: input,
            unrepresented,
            leaks,
            warnings,
        })
    }

    fn arrange(protocol: &Protocol, types: Types) -> Result<Arranged, Diagnostic> {
        let roles = protocol.roles.iter().map(|r| r.name.clone()).collect();
        let mut builder = Builder::new(roles);
        let mut reprs = Vec::new();
        let mut origins = Vec::new();
        for psk in &protocol.psks {
            share(types, &mut builder, &mut reprs, psk)?;
            origins.resize(builder.sequence.bindings.len(), Origin::Psk);
        }
        for pass in &protocol.setup {
            builder.begin(Phase::Setup);
            for (role, item) in pass {
                let origin = match item {
                    SetupItem::Declare(declaration) => {
                        declare(types, &mut builder, &mut reprs, *role, declaration)?
                    }
                    SetupItem::Import {
                        owner, name, span, ..
                    } => {
                        let source = builder.sequence.binding(owner.id, name);
                        let Some(source) = source.filter(|&s| builder.import(s, *role, *span))
                        else {
                            return invalid(format!("`{name}` is not bound by its owner"), *span);
                        };
                        reprs.push(reprs[source].clone());
                        Origin::Knows
                    }
                    SetupItem::Copy { extent, .. } => {
                        return invalid("a role with steps has an import by value", *extent);
                    }
                };
                origins.resize(builder.sequence.bindings.len(), origin);
            }
        }
        for step in &protocol.steps {
            builder.begin(Phase::Step(&step.name));
            for action in &step.actions {
                match action {
                    preview::Action::Block(block) => {
                        let role = block.role.id;
                        for local in &block.body {
                            let origin = match local {
                                preview::Local::Declare(declaration) => {
                                    declare(types, &mut builder, &mut reprs, role, declaration)?
                                }
                                preview::Local::Compute(stmt) => {
                                    let lifetime = builder.lifetime();
                                    compute(types, &mut builder, &mut reprs, role, stmt, lifetime)?;
                                    Origin::Let
                                }
                            };
                            origins.resize(builder.sequence.bindings.len(), origin);
                        }
                    }
                    preview::Action::Send(send) => {
                        let (name, span) = (&send.name, send.span);
                        let Some(source) = builder.sequence.binding(send.from.id, name) else {
                            return invalid(format!("`{name}` is not bound by its sender"), span);
                        };
                        builder.send(source, send.to.id, send.reveal, span);
                        reprs.push(reprs[source].clone());
                        origins.resize(builder.sequence.bindings.len(), Origin::Received);
                    }
                }
            }
        }
        builder.begin(Phase::Verify);
        let mut global: Option<Global<Stmt>> = None;
        for verify in &protocol.verifies {
            let Some(role) = verify.role else {
                for stmt in &verify.asserts {
                    examine(&builder.sequence, global.get_or_insert_default(), stmt)?;
                }
                continue;
            };
            if verify.asserts.is_empty() {
                builder.entry(role.id, verify.extent);
            }
            for stmt in &verify.asserts {
                let lifetime = builder.lifetime();
                compute(types, &mut builder, &mut reprs, role.id, stmt, lifetime)?;
            }
        }
        let mut sequence = builder.finish();
        let whole = global.iter().flat_map(|global| &global.asserts);
        let computations = sequence.computations.iter().chain(whole);
        refuse_operand_of_another_group(types.program, Suite::of(protocol), computations)?;
        updates::check(types.program, &sequence)?;
        let on_demand = (sequence.transitions.iter())
            .map(|t| on_demand(types, &sequence, &reprs, t))
            .collect::<Result<Vec<_>, _>>()?;
        for (transition, on_demand) in sequence.transitions.iter_mut().zip(on_demand) {
            transition.on_demand = on_demand;
        }
        Ok(Arranged {
            sequence,
            global,
            reprs,
            origins,
        })
    }

    /// Every `assert` in the blocks of the roles and in the check of the whole, nested ones
    /// included, in the order in which they run.
    pub fn assertions(&self) -> Vec<Assertion> {
        let s = &self.sequence;
        let mut found = Vec::new();
        for (id, transition) in s.transitions.iter().enumerate() {
            for action in &transition.body {
                if let Action::Compute(computation) = action {
                    let (at, role) = (Some(id), Some(transition.role));
                    asserted(s, at, role, &s.computations[*computation], &mut found);
                }
            }
        }
        for stmt in self.global.iter().flat_map(|global| &global.asserts) {
            asserted(s, None, None, stmt, &mut found);
        }
        found
    }

    fn drawn_repr<'a>(&'a self, drawn: &'a Drawn) -> &'a Repr {
        match drawn {
            Drawn::Binding(binding) => &self.reprs[*binding],
            Drawn::Local { repr, .. } => repr,
        }
    }

    pub fn validate(&self, root: &str, checked: &Checked) -> Result<(), Diagnostic> {
        let s = &self.sequence;
        let mut check = Check {
            plan: self,
            root,
            checked,
            bound: vec![false; s.bindings.len()],
            mutable: (s.bindings.iter())
                .map(|binding| binding.lifetime == Lifetime::Persistent)
                .collect(),
            sent: vec![false; s.messages.len()],
            received: vec![false; s.messages.len()],
            drawn: vec![false; s.draws.len()],
            computed: vec![false; s.computations.len()],
        };
        let start = Span::new(0, 0);
        let bindings = s.draws.iter().filter_map(Drawn::binding);
        if !(bindings.is_sorted() && s.transitions.iter().all(|t| t.draws.is_sorted())) {
            return invalid("the draws are out of order", start);
        }
        let layouts = [self.types.len(), self.reprs.len(), self.flow.labels.len()];
        if layouts != [s.bindings.len(); 3] {
            return invalid("the layout does not match the bindings", start);
        }
        let mut last = vec![None; s.roles.len()];
        for (id, transition) in s.transitions.iter().enumerate() {
            let Some(last) = last.get_mut(transition.role) else {
                return invalid("a transition has no owner", transition.span);
            };
            if transition.after != last.replace(id) {
                return invalid(
                    "a transition skips its role's previous one",
                    transition.span,
                );
            }
            check.transition(transition)?;
        }
        let whole = (checked.protocol.iter().flat_map(|p| &p.verifies))
            .filter(|verify| verify.role.is_none())
            .map(|verify| verify.asserts.len())
            .sum::<usize>();
        if self.global.as_ref().map_or(0, |g| g.asserts.len()) != whole {
            return invalid("a check of the whole protocol is missing", start);
        }
        if let Some(global) = &self.global {
            check.global(global)?;
        }
        let actions = [
            &check.bound,
            &check.sent,
            &check.received,
            &check.drawn,
            &check.computed,
        ];
        if actions.into_iter().flatten().any(|&seen| !seen) {
            return invalid("an action of the protocol is missing", start);
        }
        let origins: Vec<_> = self.flow.labels.iter().map(|l| l.origin).collect();
        let program = &checked.program;
        let declared = Unreleased::new(program);
        let curve = checked.protocol.as_ref().and_then(|p| Curve::of(&p.groups));
        let global = self.global.as_ref();
        let algebra = Algebra::new(checked);
        if flow::track(program, curve, &algebra, &declared, s, global, &origins)? != self.flow {
            return invalid("the labels do not match the bindings", start);
        }
        Ok(())
    }
}

fn on_demand(
    types: Types,
    sequence: &Sequence<Stmt>,
    reprs: &[Repr],
    t: &Transition,
) -> Result<Option<usize>, Diagnostic> {
    let is_bound = |&id: &usize| sequence.draws[id].binding().is_some();
    if t.draws.iter().all(is_bound) {
        return Ok(None);
    }
    let taken = |repr: &Repr| repr.draw_len().map_or(0, slots_len) as u64;
    let nested =
        |ty: &Type| Repr::of(ty, types.program, types.curve).map_or(0, |repr| taken(&repr));
    let mut most = 0u64;
    for action in &t.body {
        most = most.saturating_add(match *action {
            Action::Draw(id) => (sequence.draws[id].binding()).map_or(0, |b| taken(&reprs[b])),
            Action::Compute(id) => {
                draws::most(&types.program.consts, &sequence.computations[id], &nested)
                    .or_else(|at| invalid("a loop that draws has no constant bounds", at))?
            }
            Action::Send(_) => 0,
        });
    }
    match usize::try_from(most) {
        Ok(most) if most <= MAX_LEN => Ok(Some(most.max(DRAW_LEN))),
        _ => invalid(
            format!("the draws of an entry can take more than {MAX_LEN} bytes"),
            t.span,
        ),
    }
}

fn local_draw(types: Types, part: Part) -> Result<Option<Drawn>, Diagnostic> {
    match part {
        Part::Stmt(Stmt::Let {
            name,
            ty,
            value,
            span,
            ..
        }) if draws::drawn(value).is_some() => Ok(Some(Drawn::Local {
            name: name.clone(),
            repr: repr(types, ty, *span)?,
            span: *span,
        })),
        _ => Ok(None),
    }
}

fn compute(
    types: Types,
    builder: &mut Builder<Stmt>,
    reprs: &mut Vec<Repr>,
    role: usize,
    stmt: &Stmt,
    lifetime: Lifetime,
) -> Result<(), Diagnostic> {
    let span = stmt.span();
    let entry = builder.entry(role, span);
    let unbound = |name: &str, span| invalid(format!("`{name}` is not bound by this role"), span);
    walk_stmt(stmt, &mut Vec::new(), &mut |part, locals| {
        match part {
            Part::Expr(Expr::Local { name, span, .. }) if local(locals, name).is_none() => {
                let Some(binding) = builder.sequence.binding(role, name) else {
                    return unbound(name, *span);
                };
                builder.read(entry, binding);
            }
            Part::Stmt(Stmt::Assign { place, span, .. })
                if local(locals, root(place)).is_none() =>
            {
                let Some(binding) = builder.sequence.binding(role, root(place)) else {
                    return unbound(root(place), *span);
                };
                builder.read(entry, binding);
                builder.write(entry, binding);
            }
            Part::Expr(_) | Part::Stmt(_) => {}
        }
        if let Some(drawn) = local_draw(types, part)? {
            builder.drawn(entry, drawn);
        }
        Ok(())
    })?;
    if let Stmt::Let { name, ty, .. } = stmt {
        reprs.push(repr(types, ty, span)?);
        builder.bind(entry, name, lifetime, span);
    }
    builder.compute(entry, stmt.clone());
    Ok(())
}

fn asserted(
    sequence: &Sequence<Stmt>,
    transition: Option<usize>,
    role: Option<usize>,
    stmt: &Stmt,
    found: &mut Vec<Assertion>,
) {
    let mut uses = Vec::new();
    let walked = walk_stmt(stmt, &mut Vec::new(), &mut |part, locals| {
        match part {
            Part::Expr(Expr::Local { name, .. }) if local(locals, name).is_none() => {
                let binding = sequence.resolve(role, name);
                uses.extend(binding.filter(|binding| !uses.contains(binding)));
            }
            Part::Expr(_) => {}
            Part::Stmt(stmt) => {
                let uses = std::mem::take(&mut uses);
                if let Stmt::Assert { span, .. } = stmt {
                    found.push(Assertion {
                        transition,
                        span: *span,
                        uses,
                    });
                }
            }
        }
        Ok(())
    });
    walked.expect("a plan holds only statements that can be walked");
}

fn examine(
    sequence: &Sequence<Stmt>,
    global: &mut Global<Stmt>,
    stmt: &Stmt,
) -> Result<(), Diagnostic> {
    walk_stmt(stmt, &mut Vec::new(), &mut |part, locals| {
        if let Part::Expr(Expr::Local { name, span, .. }) = part
            && local(locals, name).is_none()
        {
            let Some(binding) = sequence.resolve(None, name) else {
                return invalid(format!("`{name}` is not bound by its role"), *span);
            };
            global.read(binding);
        }
        Ok(())
    })?;
    global.asserts.push(stmt.clone());
    Ok(())
}

fn declare(
    types: Types,
    builder: &mut Builder<Stmt>,
    reprs: &mut Vec<Repr>,
    role: usize,
    declaration: &Declaration,
) -> Result<Origin, Diagnostic> {
    let lifetime = if declaration.is_persistent() {
        Lifetime::Persistent
    } else {
        builder.lifetime()
    };
    let (kind, drawn) = match declaration {
        Declaration::Value { kind, stmt, .. } => {
            compute(types, builder, reprs, role, stmt, lifetime)?;
            (kind, None)
        }
        Declaration::Draw {
            kind,
            name,
            ty,
            span,
            ..
        } => {
            reprs.push(repr(types, ty, *span)?);
            let entry = builder.entry(role, *span);
            let binding = builder.bind(entry, name, lifetime, *span);
            builder.draw(entry, binding);
            (kind, Some(ty))
        }
    };
    let is_aead_nonce = |ty: &Type| {
        matches!(ty, Type::Struct(id)
            if types.program.structs[*id].declared().is_some_and(|(_, name)| name == "Nonce"))
    };
    Ok(match kind {
        BindingKind::Nonce if drawn.is_some_and(is_aead_nonce) => Origin::Public,
        BindingKind::Let => Origin::Let,
        BindingKind::Secret => Origin::Secret,
        BindingKind::Nonce => Origin::Nonce,
        BindingKind::Public => Origin::Public,
    })
}

fn share(
    types: Types,
    builder: &mut Builder<Stmt>,
    reprs: &mut Vec<Repr>,
    psk: &Psk,
) -> Result<(), Diagnostic> {
    let ((name, at), repr) = (&psk.name, repr(types, &psk.ty, psk.ty_span)?);
    let holders = psk.holders.iter().map(|holder| (holder.id, holder.span));
    if !builder.share(name, *at, holders) {
        return invalid(format!("`{name}` has no role"), *at);
    }
    reprs.extend(psk.holders.iter().map(|_| repr.clone()));
    Ok(())
}

struct Check<'a> {
    plan: &'a Plan,
    root: &'a str,
    checked: &'a Checked,
    bound: Vec<bool>,
    mutable: Vec<bool>,
    sent: Vec<bool>,
    received: Vec<bool>,
    drawn: Vec<bool>,
    computed: Vec<bool>,
}

fn once(seen: &mut [bool], id: usize, what: &str, span: Span) -> Result<(), Diagnostic> {
    match seen.get_mut(id) {
        Some(seen) if !*seen => {
            *seen = true;
            Ok(())
        }
        Some(_) => invalid(format!("{what} {id} occurs twice"), span),
        None => invalid(format!("{what} {id} does not exist"), span),
    }
}

impl<'a> Check<'a> {
    fn types(&self) -> Types<'a> {
        Types::new(self.checked.protocol.as_ref(), &self.checked.program)
    }

    fn transition(&mut self, t: &Transition) -> Result<(), Diagnostic> {
        let s = &self.plan.sequence;
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        for &id in &t.receives {
            once(&mut self.received, id, "delivery of message", t.span)?;
            if !self.sent[id] {
                return invalid(format!("message {id} is received before its send"), t.span);
            }
            self.write(t, s.messages[id].target, &mut writes)?;
        }
        let mut expected = t.draws.iter();
        let mut draw = |check: &mut Self, drawn: &Drawn, span| {
            let Some(&id) = expected.next() else {
                return invalid("an entry makes a draw it does not declare", span);
            };
            once(&mut check.drawn, id, "draw", span)?;
            if s.draws[id] != *drawn {
                return invalid("the draws are out of order", span);
            }
            if check.plan.drawn_repr(drawn).draw_len().is_none() {
                return invalid("a draw has an unsupported type", span);
            }
            Ok(())
        };
        for action in &t.body {
            match *action {
                Action::Draw(id) => {
                    let Some(binding) = s.draws.get(id).and_then(Drawn::binding) else {
                        return invalid(format!("draw {id} has no binding"), t.span);
                    };
                    draw(self, &s.draws[id], s.bindings[binding].span)?;
                    self.write(t, binding, &mut writes)?;
                }
                Action::Compute(id) => {
                    once(&mut self.computed, id, "computation", t.span)?;
                    let types = self.types();
                    walk_stmt(&s.computations[id], &mut Vec::new(), &mut |part, _| {
                        let drawn = local_draw(types, part)?;
                        drawn.map_or(Ok(()), |drawn| draw(self, &drawn, t.span))
                    })?;
                    self.compute(t, &s.computations[id], &mut reads, &mut writes)?;
                }
                Action::Send(id) => {
                    once(&mut self.sent, id, "send of message", t.span)?;
                    let message = &s.messages[id];
                    let reader = Some(t.role);
                    self.read(reader, message.source, message.span, &mut reads, &writes)?;
                    let (source, target) = (message.source, message.target);
                    if self.plan.types.get(target) != self.plan.types.get(source)
                        || self.plan.reprs.get(target) != self.plan.reprs.get(source)
                    {
                        return invalid("a message changes type in transit", message.span);
                    }
                }
            }
        }
        if expected.next().is_some() {
            return invalid("an entry declares a draw it does not make", t.span);
        }
        if on_demand(self.types(), s, &self.plan.reprs, t)? != t.on_demand {
            return invalid("an entry has another bound on its draws", t.span);
        }
        if t.kind == EntryKind::Verify && !(writes.is_empty() && t.receives.is_empty()) {
            return invalid("verification changes role state", t.span);
        }
        let mut declared = t.writes.clone();
        declared.sort_unstable();
        writes.sort_unstable();
        if reads != t.reads || writes != declared {
            return invalid("a transition uses state it does not declare", t.span);
        }
        Ok(())
    }

    fn global(&self, global: &Global<Stmt>) -> Result<(), Diagnostic> {
        let mut reads = Vec::new();
        for stmt in &global.asserts {
            if !matches!(stmt, Stmt::Assert { .. }) {
                return invalid("a check of the whole protocol only asserts", stmt.span());
            }
            walk_stmt(stmt, &mut Vec::new(), &mut |part, locals| match part {
                Part::Expr(e) => self.expression(None, e, locals, &mut reads, &[]),
                Part::Stmt(s) => self.statement(None, s, locals, &mut reads, &mut Vec::new()),
            })?;
        }
        if reads != global.reads {
            let start = global.asserts.first().map_or(Span::new(0, 0), Stmt::span);
            return invalid("a check uses state it does not declare", start);
        }
        Ok(())
    }

    fn read(
        &self,
        reader: Option<usize>,
        id: usize,
        span: Span,
        reads: &mut Vec<usize>,
        writes: &[usize],
    ) -> Result<(), Diagnostic> {
        match self.plan.sequence.bindings.get(id) {
            Some(b) if reader.is_some_and(|role| b.role != role) => {
                return invalid(format!("`{}` belongs to another role", b.name), span);
            }
            Some(b) if !self.bound[id] => {
                return invalid(format!("`{}` is read before it is bound", b.name), span);
            }
            Some(_) => {}
            None => return invalid(format!("binding {id} does not exist"), span),
        }
        if !reads.contains(&id) && !writes.contains(&id) {
            reads.push(id);
        }
        Ok(())
    }

    fn write(
        &mut self,
        t: &Transition,
        id: usize,
        writes: &mut Vec<usize>,
    ) -> Result<(), Diagnostic> {
        once(&mut self.bound, id, "initialisation of binding", t.span)?;
        let binding = &self.plan.sequence.bindings[id];
        if binding.role != t.role {
            return invalid(
                format!("`{}` belongs to another role", binding.name),
                t.span,
            );
        }
        writes.push(id);
        Ok(())
    }

    fn compute(
        &mut self,
        t: &Transition,
        stmt: &Stmt,
        reads: &mut Vec<usize>,
        writes: &mut Vec<usize>,
    ) -> Result<(), Diagnostic> {
        walk_stmt(stmt, &mut Vec::new(), &mut |part, locals| match part {
            Part::Expr(e) => self.expression(Some(t.role), e, locals, reads, writes),
            Part::Stmt(s) => self.statement(Some(t.role), s, locals, reads, writes),
        })?;
        let Stmt::Let {
            name,
            mutable,
            ty,
            span,
            ..
        } = stmt
        else {
            return Ok(());
        };
        let Some(binding) = self.plan.sequence.binding(t.role, name) else {
            return invalid(format!("`{name}` has no binding"), *span);
        };
        let bound = repr(self.types(), ty, *span)?;
        if self.plan.reprs[binding] != bound || self.plan.types[binding] != bound.storage() {
            return invalid(format!("`{name}` changes type"), *span);
        }
        self.mutable[binding] |= *mutable;
        self.write(t, binding, writes)
    }

    fn statement(
        &self,
        reader: Option<usize>,
        stmt: &Stmt,
        locals: &[Local<'_>],
        reads: &mut Vec<usize>,
        writes: &mut Vec<usize>,
    ) -> Result<(), Diagnostic> {
        let typed = match stmt {
            Stmt::Let {
                name,
                ty,
                label: None,
                value,
                span,
                ..
            } => {
                let declared = Held::of(self.types(), ty, *span)?;
                if declared != Held::of(self.types(), &expr_type(value), value.span())? {
                    return invalid(format!("`{name}` changes type"), *span);
                }
                true
            }
            Stmt::Assign { place, value, span } => {
                let name = root(place);
                let mutable = if let Some(local) = local(locals, name) {
                    local.mutable
                } else {
                    let binding = self.binding(reader, name, *span)?;
                    self.read(reader, binding, *span, reads, writes)?;
                    if !writes.contains(&binding) {
                        writes.push(binding);
                    }
                    self.mutable[binding]
                };
                if !mutable {
                    return invalid(format!("`{name}` is not mutable"), *span);
                }
                let assigned = Held::of(self.types(), &expr_type(value), value.span())?;
                self.place(reader, place, locals, *span)? == Some(assigned)
            }
            Stmt::Call(e) => matches!(e, Expr::Call { .. }),
            Stmt::Assert { cond, .. } | Stmt::If { cond, .. } => expr_type(cond) == Type::Bool,
            Stmt::For { ty, start, end, .. } => {
                ty.is_int() && expr_type(start) == *ty && expr_type(end) == *ty
            }
            Stmt::Block(_) => true,
            Stmt::Let { .. } | Stmt::Return { .. } => false,
        };
        if typed {
            Ok(())
        } else {
            invalid("a statement is not well typed", stmt.span())
        }
    }

    fn binding(&self, reader: Option<usize>, name: &str, span: Span) -> Result<usize, Diagnostic> {
        (self.plan.sequence.resolve(reader, name)).map_or_else(
            || invalid(format!("`{name}` is not bound by this role"), span),
            Ok,
        )
    }

    fn place(
        &self,
        reader: Option<usize>,
        place: &Place,
        locals: &[Local<'_>],
        span: Span,
    ) -> Result<Option<Held>, Diagnostic> {
        Ok(match place {
            Place::Local { name } => Some(match local(locals, name) {
                Some(local) => Held::of(self.types(), local.ty, span)?,
                None => Held::Fixed(self.plan.reprs[self.binding(reader, name, span)?].clone()),
            }),
            Place::Index { index, .. } if !expr_type(index).is_unsigned() => None,
            Place::Index { base, .. } => match self.place(reader, base, locals, span)? {
                Some(Held::Fixed(repr)) => repr.element().cloned().map(Held::Fixed),
                Some(Held::Buffer) => Some(Held::Fixed(Repr::Uint(Bits::B8))),
                None => None,
            },
            Place::Field {
                base,
                field,
                field_name,
            } => match self.place(reader, base, locals, span)? {
                Some(Held::Fixed(Repr::Struct { mut fields, .. }))
                    if fields
                        .get(*field)
                        .is_some_and(|(name, _)| name == field_name) =>
                {
                    Some(Held::Fixed(fields.swap_remove(*field).1))
                }
                _ => None,
            },
        })
    }

    fn expression(
        &self,
        reader: Option<usize>,
        e: &Expr,
        locals: &[Local<'_>],
        reads: &mut Vec<usize>,
        writes: &[usize],
    ) -> Result<(), Diagnostic> {
        let program = &self.checked.program;
        let typed = match e {
            Expr::Int { value, ty, .. } => match ty {
                Type::Field(id) => (program.fields.get(*id))
                    .is_some_and(|f| !f.is_wide() && Integer::from(*value) < f.modulus()),
                _ => ty.int().is_some_and(|int| int.contains(*value)),
            },
            Expr::Wide { value, ty, .. } => match ty {
                Type::Field(id) => (program.fields.get(*id))
                    .is_some_and(|f| f.is_wide() && !value.is_negative() && *value < f.modulus()),
                Type::Wide(int) => int.contains(value),
                _ => false,
            },
            Expr::Const { name, ty, .. } => {
                (program.consts.iter()).any(|c| c.name == *name && c.ty == *ty)
            }
            Expr::Local { name, ty, span } => {
                if let Some(local) = local(locals, name) {
                    local.ty == ty
                } else {
                    let binding = self.binding(reader, name, *span)?;
                    self.read(reader, binding, *span, reads, writes)?;
                    repr(self.types(), ty, *span)? == self.plan.reprs[binding]
                }
            }
            Expr::Unary {
                op, operand, ty, ..
            } => {
                expr_type(operand) == *ty
                    && match op {
                        UnOp::Not => *ty == Type::Bool,
                        UnOp::BitNot => ty.is_unsigned(),
                        UnOp::Neg => ty.is_field() || ty.is_signed(),
                    }
            }
            Expr::Binary {
                op, lhs, rhs, ty, ..
            } => {
                let (l, r) = (expr_type(lhs), expr_type(rhs));
                match op {
                    BinOp::And | BinOp::Or => [&l, &r, ty] == [&Type::Bool; 3],
                    BinOp::Eq | BinOp::Ne => l == r && *ty == Type::Bool,
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        l == r && l.is_int() && *ty == Type::Bool
                    }
                    BinOp::Shl | BinOp::Shr => l.is_unsigned() && r.is_unsigned() && *ty == l,
                    BinOp::BitAnd | BinOp::BitOr | BinOp::BitXor => {
                        l == r && l.is_unsigned() && *ty == l
                    }
                    BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div if l.is_field() => {
                        l == r && *ty == l
                    }
                    BinOp::Add if l == Type::Bytes => l == r && *ty == l,
                    _ => l == r && l.is_int() && *ty == l,
                }
            }
            Expr::Cast { value, ty, .. } => {
                let from = expr_type(value);
                (from.is_int() || from == Type::Bool) && ty.is_int()
            }
            Expr::Field {
                base,
                field,
                field_name,
                ty,
                ..
            } => match expr_type(base) {
                Type::Struct(id) => (program.structs[id].fields.get(*field))
                    .is_some_and(|(name, field)| name == field_name && field == ty),
                _ => false,
            },
            Expr::Index {
                base, index, ty, ..
            } => {
                expr_type(index).is_unsigned()
                    && match expr_type(base) {
                        Type::Array(elem, _) => *elem == *ty,
                        Type::Bytes => *ty == Type::U(Bits::B8),
                        Type::Struct(id) => (program.structs.get(id))
                            .and_then(ir::StructDef::vector)
                            .is_some_and(|(elem, _)| elem == ty),
                        _ => false,
                    }
            }
            Expr::Slice { target, lo, hi, .. } => {
                expr_type(target) == Type::Bytes
                    && expr_type(lo).is_unsigned()
                    && expr_type(hi).is_unsigned()
            }
            Expr::Len { target, .. } => {
                matches!(expr_type(target), Type::Array(..) | Type::Bytes)
            }
            Expr::ArrayLit {
                elements,
                elem_ty,
                len,
                ..
            } => elements.len() as u64 == *len && elements.iter().all(|e| expr_type(e) == *elem_ty),
            Expr::ArrayRepeat {
                element, elem_ty, ..
            } => expr_type(element) == *elem_ty,
            Expr::StructLit {
                name, id, fields, ..
            } => (program.structs.get(*id)).is_some_and(|def| {
                let mut given: Vec<_> = fields.iter().map(|(field, ..)| *field).collect();
                given.sort_unstable();
                def.name == *name
                    && given.into_iter().eq(0..def.fields.len())
                    && (fields.iter()).all(|(field, name, value)| {
                        def.fields[*field] == (name.clone(), expr_type(value))
                    })
            }),
            Expr::Call {
                name, args, ret, ..
            } if builtin::is_target_isa(name, args, ret) => true,
            Expr::Call { args, .. } if draws::drawn(e).is_some() => args.is_empty(),
            Expr::Call {
                name,
                args,
                ret,
                span,
            } => {
                let function = self.callee(name, *span)?;
                let params = function.params.iter().map(|(_, ty)| ty);
                args.len() == function.params.len()
                    && args.iter().zip(params).all(|(a, ty)| expr_type(a) == *ty)
                    && *ret == function.ret
            }
            Expr::Builtin {
                builtin, args, ty, ..
            } => builtin::is_typed(program, *builtin, args, ty),
            Expr::Match {
                subject, arms, ty, ..
            } => match expr_type(subject) {
                Type::Struct(id) => program.structs.get(id).is_some_and(|def| {
                    let mut covered: Vec<_> = arms.iter().map(|arm| arm.variant).collect();
                    covered.sort_unstable();
                    def.is_enum()
                        && covered.into_iter().eq(0..def.variants.len())
                        && arms.iter().all(|arm| {
                            let payload = &def.fields[def.variants[arm.variant].fields.clone()];
                            let bound = arm.bindings.iter().map(|(_, ty)| ty);
                            bound.eq(payload.iter().map(|(_, ty)| ty))
                                && expr_type(&arm.value) == *ty
                        })
                }),
                _ => false,
            },
            Expr::Bool { .. } | Expr::Bytes { .. } => true,
            _ => false,
        };
        if typed {
            Ok(())
        } else {
            invalid("an expression is not well typed", e.span())
        }
    }

    fn callee(&self, name: &str, span: Span) -> Result<&ir::FuncDef, Diagnostic> {
        let Some(typed) = self.checked.program.function(name) else {
            return invalid(format!("function `{name}` does not exist"), span);
        };
        if self.checked.is_supplied(typed) {
            return Ok(typed);
        }
        match self.checked.declaration(typed) {
            Some(declared)
                if !declared.public
                    && declared.module != self.root
                    && group::member(name).is_none() =>
            {
                invalid(format!("function `{name}` is private"), span)
            }
            Some(_) => Ok(typed),
            None => invalid(format!("function `{name}` has no declaration"), span),
        }
    }
}
