use std::collections::{BTreeSet, HashMap};

use super::uses::Shared;
use super::{BindingKind, Declaration, Local, Protocol, SetupItem, Template, Trigger};
use crate::ast::{Block, Expr, FuncDef, Generics, Param, Place, Stmt, StructDef, Type, TypeArg};
use crate::check::no_arguments;
use crate::events::NOW;
use crate::span::{Diagnostic, Span};
use crate::types::Bits;
use crate::{codes, draws, ir};

const RESULT: &str = "<result>";
pub(super) const STATE: &str = "state";
pub(super) const TIME: &str = "time";

/// The role that declares a helper, among those of the protocol or the templates of the module.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    Role(usize),
    Template(usize),
}

/// A function that a role declares.
pub(super) struct Helper {
    pub owner: Owner,
    /// The permissions in its `effects` list.
    pub effects: Vec<String>,
    pub function: FuncDef,
    pub extent: Span,
}

pub(super) fn is_linked(function: &str) -> bool {
    function.contains('.')
}

/// The parameter with the value that a field has when its helper starts, if the helper changes it.
fn before(field: &str) -> String {
    format!("{field}@")
}

/// The persistent fields that `function` changes, if it is a helper that does. Its body starts
/// with a declaration for each of them.
pub fn changed_fields(function: &ir::FuncDef) -> Vec<&str> {
    let kept = function.body.stmts.iter().map_while(|stmt| match stmt {
        ir::Stmt::Let {
            name,
            mutable: true,
            value: ir::Expr::Local { name: from, .. },
            ..
        } if from.strip_suffix('@') == Some(name) => Some(name.as_str()),
        _ => None,
    });
    kept.collect()
}

/// What a helper can name of its role: a persistent field, or the index of the instance.
struct Field {
    ty: Option<Type>,
    span: Span,
    is_index: bool,
}

impl Field {
    fn kind(&self) -> &'static str {
        if self.is_index {
            "index"
        } else {
            "persistent field"
        }
    }
}

/// The bindings in the body of a role, with a field for those that a helper can name.
type Bindings = HashMap<String, Option<Field>>;

/// The body of a role or a template, whose sizes each of its helpers takes.
struct Body {
    role: String,
    /// What comes before the name of a helper among the functions of the module. It differs from
    /// that of a role with the name of a template.
    prefix: String,
    generics: Generics,
    bindings: Bindings,
}

impl Body {
    fn sizes(&self, at: Span) -> Vec<TypeArg> {
        let params = self.generics.params.iter();
        let size = |name: &String| Expr::Local {
            name: name.clone(),
            span: at,
        };
        params
            .map(|param| TypeArg::Const(size(&param.name)))
            .collect()
    }
}

#[derive(Default)]
struct Summary {
    linked: String,
    outcome: String,
    params: usize,
    is_unit: bool,
    effects: Vec<String>,
    span: Option<Span>,
    reads: BTreeSet<String>,
    writes: BTreeSet<String>,
    calls: Vec<(String, Span)>,
}

impl Summary {
    fn fields(&self) -> impl Iterator<Item = &String> {
        self.reads.union(&self.writes)
    }

    fn has(&self, effect: &str) -> bool {
        self.effects.iter().any(|name| name == effect)
    }
}

fn is_now(e: &Expr) -> bool {
    matches!(e, Expr::Call { name, type_args, args, .. }
        if name == super::TIME && type_args.is_empty() && args.is_empty())
}

/// Refuses a use of `effect` in a helper whose list `has` does not name it.
fn lacks(helper: &str, has: &[String], effect: &str, does: &str, at: Span) -> Diagnostic {
    let message = format!("`{helper}` has no `effects({effect})` and cannot {does}");
    let list = if has.is_empty() {
        effect.to_string()
    } else {
        [STATE, TIME].join(", ")
    };
    Diagnostic::error(codes::EFFECT, message, at).with_help(format!(
        "write `effects({list})` after the result type of `{helper}`"
    ))
}

type Item = SetupItem<Stmt, Type, Expr>;
type Source = Protocol<Stmt, Type, Expr>;
type Visit<'v> = &'v mut dyn FnMut(&mut Expr, &[String]);

fn each(e: &mut Expr, locals: &mut Vec<String>, visit: Visit<'_>) {
    match e {
        Expr::Bool { .. }
        | Expr::Int { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. } => {}
        Expr::Unary { operand: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::ArrayRepeat { element: e, .. }
        | Expr::Declassify { value: e, .. } => each(e, locals, visit),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            each(lhs, locals, visit);
            each(rhs, locals, visit);
        }
        Expr::Slice { target, lo, hi, .. } => {
            for e in [target, lo, hi] {
                each(e, locals, visit);
            }
        }
        Expr::Call { args, .. } | Expr::ArrayLit { elements: args, .. } => {
            for arg in args {
                each(arg, locals, visit);
            }
        }
        Expr::Variant { args, .. } => {
            for arg in args.iter_mut().flatten() {
                each(arg, locals, visit);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, value) in fields {
                each(value, locals, visit);
            }
        }
        Expr::Match { subject, arms, .. } => {
            each(subject, locals, visit);
            for arm in arms {
                let outer = locals.len();
                let names = arm.bindings.iter().flatten();
                locals.extend(names.map(|(name, _)| name.clone()));
                each(&mut arm.value, locals, visit);
                locals.truncate(outer);
            }
        }
    }
    visit(e, locals);
}

/// Finds what a helper reads, changes and calls, and refuses what it may not name.
struct Survey<'a> {
    role: &'a str,
    helper: &'a str,
    bindings: &'a Bindings,
    helpers: &'a BTreeSet<String>,
    /// Whether `now()` is the time of an event, and no function of the module.
    reads_time: bool,
    found: Summary,
    refused: bool,
    errors: &'a mut Vec<Diagnostic>,
}

impl Survey<'_> {
    fn uses(&mut self, name: &str, at: Span, writes: bool) {
        let field = match self.bindings.get(name) {
            None => return,
            Some(None) => {
                let message =
                    format!("a helper cannot read `{name}`, which is no persistent field");
                let error = Diagnostic::error(codes::EFFECT, message, at);
                (self.errors).push(error.with_help("pass its value as an argument"));
                return;
            }
            Some(Some(field)) => field,
        };
        if field.is_index {
            self.found.reads.insert(name.to_string());
            return;
        }
        let fields = if writes {
            &mut self.found.writes
        } else {
            &mut self.found.reads
        };
        fields.insert(name.to_string());
        if !(self.found.has(STATE) || std::mem::replace(&mut self.refused, true)) {
            let does = if writes { "change" } else { "read" };
            let does = format!("{does} the persistent field `{name}`");
            self.errors.push(
                lacks(self.helper, &self.found.effects, STATE, &does, at)
                    .with_note(format!("a field of `{}`", self.role), Some(field.span)),
            );
        }
    }

    fn declares(&mut self, name: &str, at: Span) {
        if let Some(Some(field)) = self.bindings.get(name) {
            let kind = field.kind();
            let message = format!("`{name}` hides the {kind} of the role");
            let error = Diagnostic::error(codes::DUPLICATE, message, at);
            (self.errors).push(error.with_note(format!("the {kind}"), Some(field.span)));
        }
    }

    fn expr(&mut self, e: &mut Expr, locals: &mut Vec<String>) {
        each(e, locals, &mut |e, locals| match &*e {
            Expr::Local { name, span } if !locals.contains(name) => self.uses(name, *span, false),
            Expr::Call { name, span, .. } if self.helpers.contains(name) => {
                self.found.calls.push((name.clone(), *span));
            }
            call if self.reads_time && is_now(call) && !self.found.has(TIME) => {
                let does = "read the time of an event";
                let error = lacks(self.helper, &self.found.effects, TIME, does, call.span());
                self.errors.push(error);
            }
            Expr::Match { arms, .. } => {
                for (name, at) in arms.iter().flat_map(|arm| arm.bindings.iter().flatten()) {
                    self.declares(name, *at);
                }
            }
            _ => {}
        });
    }

    fn block(&mut self, block: &mut Block, locals: &mut Vec<String>) {
        let outer = locals.len();
        for stmt in &mut block.stmts {
            self.stmt(stmt, locals);
        }
        locals.truncate(outer);
    }

    fn stmt(&mut self, stmt: &mut Stmt, locals: &mut Vec<String>) {
        match stmt {
            Stmt::Let {
                name, value, span, ..
            } => {
                self.expr(value, locals);
                self.declares(name, *span);
                locals.push(name.clone());
            }
            Stmt::Assign { place, value, .. } => {
                indices(place, &mut |index| self.expr(index, locals));
                let (name, at) = place.root();
                if !locals.iter().any(|local| local == name) {
                    self.uses(name, at, true);
                }
                self.expr(value, locals);
            }
            Stmt::Expr(e) | Stmt::Assert { cond: e, .. } | Stmt::Return { value: Some(e), .. } => {
                self.expr(e, locals)
            }
            Stmt::Return { value: None, .. } => {}
            Stmt::Block(block) => self.block(block, locals),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.expr(cond, locals);
                self.block(then, locals);
                if let Some(els) = els {
                    self.stmt(els, locals);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                span,
            } => {
                self.expr(start, locals);
                self.expr(end, locals);
                self.declares(var, *span);
                locals.push(var.clone());
                self.block(body, locals);
                locals.pop();
            }
        }
    }
}

fn indices(place: &mut Place, visit: &mut dyn FnMut(&mut Expr)) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index, .. } => {
            indices(base, visit);
            visit(index);
        }
        Place::Field { base, .. } => indices(base, visit),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Setup,
    Step,
    Handler,
    Helper,
    Verify,
}

impl Context {
    fn changes_state(self) -> bool {
        matches!(self, Self::Step | Self::Handler | Self::Helper)
    }

    /// The code that runs at no time, if it is such code.
    fn timeless(self) -> Option<&'static str> {
        match self {
            Self::Setup => Some("the body of a role"),
            Self::Step => Some("a step"),
            Self::Verify => Some("a verification"),
            Self::Handler | Self::Helper => None,
        }
    }
}

/// Gives each call of a helper the fields that it uses, and stores the ones that it changed.
struct Rewriter<'a> {
    context: Context,
    helpers: &'a HashMap<String, Summary>,
    /// The role of each helper that this code cannot call.
    foreign: &'a HashMap<String, String>,
    body: &'a Body,
    reads_time: bool,
    errors: &'a mut Vec<Diagnostic>,
}

impl<'a> Rewriter<'a> {
    fn changing(&self, e: &Expr) -> Option<&'a Summary> {
        match e {
            Expr::Call { name, .. } => {
                (self.helpers.get(name)).filter(|helper| !helper.writes.is_empty())
            }
            _ => None,
        }
    }

    fn call(&mut self, e: &mut Expr, locals: &[String]) {
        let at = e.span();
        let Expr::Call {
            name,
            type_args,
            args,
            ..
        } = e
        else {
            return;
        };
        let Some(helper) = self.helpers.get(name) else {
            if let Some(role) = self.foreign.get(name) {
                let message =
                    format!("`{name}` is a helper of `{role}`, which only `{role}` can call");
                self.errors
                    .push(Diagnostic::error(codes::EFFECT, message, at));
                *e = Expr::Unit { span: at };
            } else if self.context == Context::Helper && self.reads_time && is_now(e) {
                *e = now(at);
            }
            return;
        };
        if let Some(place) = self.context.timeless().filter(|_| helper.has(TIME)) {
            let message = format!("`{name}` reads the time of an event, which {place} cannot");
            self.errors.push(
                Diagnostic::error(codes::EFFECT, message, at)
                    .with_note("the helper", helper.span)
                    .with_help("only a handler runs at a time"),
            );
            *e = Expr::Unit { span: at };
            return;
        }
        if !type_args.is_empty() {
            let error = no_arguments(&format!("`{name}`"), type_args, at);
            self.errors.push(error);
            *e = Expr::Unit { span: at };
            return;
        }
        if args.len() != helper.params {
            let message = format!(
                "`{name}` expects {} argument(s), found {}",
                helper.params,
                args.len()
            );
            (self.errors).push(Diagnostic::error(codes::ARITY, message, at));
            *e = Expr::Unit { span: at };
            return;
        }
        if let Some(hidden) = helper.fields().find(|field| locals.contains(field))
            && let Some(Some(field)) = self.body.bindings.get(hidden)
        {
            let kind = field.kind();
            let message = format!("`{hidden}` hides here the {kind} that `{name}` uses");
            let error = Diagnostic::error(codes::DUPLICATE, message, at);
            (self.errors).push(error.with_note(format!("the {kind}"), Some(field.span)));
        }
        args.extend(helper.fields().map(|field| Expr::Local {
            name: field.clone(),
            span: at,
        }));
        args.extend(helper.has(TIME).then(|| now(at)));
        *type_args = self.body.sizes(at);
        name.clone_from(&helper.linked);
    }

    fn expr(&mut self, e: &mut Expr, locals: &mut Vec<String>) {
        each(e, locals, &mut |e, locals| {
            if let (Expr::Call { name, span, .. }, Some(helper)) = (&*e, self.changing(e)) {
                let message = format!("`{name}` changes the state of the role");
                self.errors.push(match self.context {
                    Context::Step | Context::Handler | Context::Helper => Diagnostic::error(
                        codes::UNSUPPORTED,
                        format!("{message}, and a call of it inside an expression is not supported in the Preview subset"),
                        *span,
                    )
                    .with_help("bind its result with a `let` first"),
                    Context::Setup | Context::Verify => {
                        let allowed = if self.context == Context::Setup {
                            "the body of a role"
                        } else {
                            "a verification"
                        };
                        Diagnostic::error(
                            codes::EFFECT,
                            format!("{message}, which {allowed} cannot"),
                            *span,
                        )
                        .with_help("call it in a step or a handler")
                        .with_note("the helper", helper.span)
                    }
                });
            }
            self.call(e, locals);
        });
    }

    /// Rewrites the whole value of a statement, which may be a call that changes the state.
    fn value(&mut self, e: &mut Expr, locals: &mut Vec<String>, out: &mut Vec<Stmt>) {
        let allowed = self.context.changes_state();
        let Some(helper) = self.changing(e).filter(|_| allowed) else {
            self.expr(e, locals);
            return;
        };
        let at = e.span();
        if let Expr::Call { args, .. } = e {
            for arg in args {
                self.expr(arg, locals);
            }
        }
        let name = match e {
            Expr::Call { name, .. } => format!("{name}@{}", at.start),
            _ => return,
        };
        self.call(e, locals);
        let kept = |field: &str| Expr::Field {
            base: Box::new(Expr::Local {
                name: name.clone(),
                span: at,
            }),
            field: field.to_string(),
            span: at,
        };
        let call = std::mem::replace(e, kept(RESULT));
        out.push(Stmt::Let {
            name: name.clone(),
            mutable: false,
            ty: None,
            value: call,
            span: at,
        });
        out.extend(helper.writes.iter().map(|field| Stmt::Assign {
            set: self.context != Context::Helper,
            place: Place::Local {
                name: field.clone(),
                span: at,
            },
            value: kept(field),
            span: at,
        }));
    }

    fn result(&mut self, e: &mut Expr, locals: &mut Vec<String>, out: &mut Vec<Stmt>) {
        if let Some(helper) = self.changing(e).filter(|helper| helper.is_unit)
            && let Expr::Call { name, span, .. } = &*e
        {
            let message = format!("`{name}` returns nothing");
            let error = Diagnostic::error(codes::TYPE_MISMATCH, message, *span);
            (self.errors).push(error.with_note("the helper", helper.span));
        }
        self.value(e, locals, out);
    }

    fn block(&mut self, block: &mut Block, locals: &mut Vec<String>) {
        let outer = locals.len();
        let stmts = std::mem::take(&mut block.stmts);
        block.stmts.reserve(stmts.len());
        for stmt in stmts {
            self.stmt(stmt, locals, &mut block.stmts);
        }
        locals.truncate(outer);
    }

    fn stmt(&mut self, mut stmt: Stmt, locals: &mut Vec<String>, out: &mut Vec<Stmt>) {
        match &mut stmt {
            Stmt::Let { name, value, .. } => {
                if draws::written_type(value).is_none() {
                    self.result(value, locals, out);
                }
                locals.push(name.clone());
            }
            Stmt::Assign {
                set, place, value, ..
            } => {
                let (name, _) = place.root();
                let is_field = matches!(self.body.bindings.get(name), Some(Some(_)));
                *set &= self.context != Context::Helper || !is_field;
                let mut is_indexed = false;
                indices(place, &mut |index| {
                    is_indexed = true;
                    self.expr(index, locals);
                });
                if is_indexed {
                    self.expr(value, locals);
                } else {
                    self.result(value, locals, out);
                }
            }
            Stmt::Expr(e) => {
                let first = out.len();
                self.value(e, locals, out);
                if out.len() > first {
                    return;
                }
            }
            Stmt::Return { value: Some(e), .. } => self.result(e, locals, out),
            Stmt::Return { value: None, .. } => {}
            Stmt::Assert { cond, .. } => self.expr(cond, locals),
            Stmt::Block(block) => self.block(block, locals),
            Stmt::If {
                cond, then, els, ..
            } => {
                self.expr(cond, locals);
                self.block(then, locals);
                if let Some(els) = els {
                    let mut rewritten = Vec::with_capacity(1);
                    let other =
                        std::mem::replace(&mut **els, Stmt::Expr(Expr::Unit { span: cond.span() }));
                    self.stmt(other, locals, &mut rewritten);
                    **els = rewritten.remove(0);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                self.expr(start, locals);
                self.expr(end, locals);
                locals.push(var.clone());
                self.block(body, locals);
                locals.pop();
            }
        }
        out.push(stmt);
    }

    /// Rewrites the initializer of a binding of the role.
    fn item(&mut self, item: &mut Item) {
        if let SetupItem::Declare(Declaration::Value {
            stmt: Stmt::Let { value, .. },
            ..
        }) = item
        {
            self.expr(value, &mut Vec::new());
        }
    }

    fn handler(&mut self, trigger: &Trigger<Type, Expr>, body: &mut Vec<Stmt>) {
        let mut locals = match trigger {
            Trigger::Receive { name, sender, .. } => {
                let sender = sender.iter().map(|(name, _)| name);
                sender.chain([name]).cloned().collect()
            }
            Trigger::Timeout => Vec::new(),
        };
        for stmt in std::mem::take(body) {
            self.stmt(stmt, &mut locals, body);
        }
    }

    fn step(&mut self, body: &mut Vec<Local<Stmt, Type>>) {
        for local in std::mem::take(body) {
            let mut before = Vec::new();
            match local {
                Local::Declare(mut declaration) => {
                    if let Declaration::Value {
                        stmt: Stmt::Let { value, .. },
                        ..
                    } = &mut declaration
                    {
                        self.result(value, &mut Vec::new(), &mut before);
                    }
                    body.extend(before.into_iter().map(|stmt| match stmt {
                        Stmt::Let { span, .. } => Local::Declare(Declaration::Value {
                            kind: BindingKind::Let,
                            persistent: false,
                            name_span: span,
                            annotation: None,
                            stmt,
                        }),
                        stmt => Local::Compute(stmt),
                    }));
                    body.push(Local::Declare(declaration));
                }
                Local::Compute(stmt) => {
                    let span = stmt.span();
                    self.stmt(stmt, &mut Vec::new(), &mut before);
                    let stmt = if before.len() == 1 {
                        before.remove(0)
                    } else {
                        Stmt::Block(Block {
                            stmts: before,
                            span,
                        })
                    };
                    body.push(Local::Compute(stmt));
                }
            }
        }
    }
}

/// Makes a helper that changes fields return them after its result.
fn returned(block: &mut Block, summary: &Summary) {
    for stmt in &mut block.stmts {
        returned_in(stmt, summary);
    }
}

fn returned_in(stmt: &mut Stmt, summary: &Summary) {
    match stmt {
        Stmt::Return { value, span } => *value = Some(outcome(value.take(), summary, *span)),
        Stmt::Block(block) | Stmt::For { body: block, .. } => returned(block, summary),
        Stmt::If { then, els, .. } => {
            returned(then, summary);
            if let Some(els) = els {
                returned_in(els, summary);
            }
        }
        Stmt::Let { .. } | Stmt::Assign { .. } | Stmt::Expr(_) | Stmt::Assert { .. } => {}
    }
}

fn outcome(value: Option<Expr>, summary: &Summary, span: Span) -> Expr {
    let result = value.map(|value| (RESULT.to_string(), value));
    let fields = summary.writes.iter().map(|name| {
        let read = Expr::Local {
            name: name.clone(),
            span,
        };
        (name.clone(), read)
    });
    Expr::StructLit {
        name: summary.outcome.clone(),
        fields: result.into_iter().chain(fields).collect(),
        span,
    }
}

fn bind(item: &Item, bindings: &mut Bindings) {
    let Some(name) = item.name() else {
        return;
    };
    let field = match item {
        SetupItem::Declare(declaration) if declaration.is_persistent() => Some(Field {
            ty: match declaration {
                Declaration::Value {
                    stmt: Stmt::Let { ty, .. },
                    ..
                } => ty.clone(),
                Declaration::Value { .. } => None,
                Declaration::Draw { ty, .. } => Some(ty.clone()),
            },
            span: declaration.name_span(),
            is_index: false,
        }),
        _ => None,
    };
    bindings.insert(name.clone(), field);
}

/// The bodies of the roles of `protocol` and then of `templates`.
fn bodies(protocol: Option<&Source>, templates: &[Template]) -> Vec<Body> {
    let mut bodies = Vec::new();
    if let Some(protocol) = protocol {
        bodies.extend(protocol.roles.iter().map(|role| Body {
            role: role.name.clone(),
            prefix: role.name.clone(),
            generics: Generics::default(),
            bindings: Bindings::new(),
        }));
        for psk in &protocol.psks {
            for holder in &psk.holders {
                bodies[holder.id].bindings.insert(psk.name.0.clone(), None);
            }
        }
        for (role, item) in protocol.setup.iter().flatten() {
            bind(item, &mut bodies[*role].bindings);
        }
    }
    bodies.extend(templates.iter().map(|template| {
        let index = template.index.iter().map(|(name, span)| {
            let field = Field {
                ty: Some(Type::U(Bits::B64)),
                span: *span,
                is_index: true,
            };
            (name.clone(), Some(field))
        });
        let mut bindings: Bindings = index.collect();
        for item in &template.items {
            bind(item, &mut bindings);
        }
        Body {
            role: template.name.clone(),
            prefix: format!("role {}", template.name),
            generics: template.generics.clone(),
            bindings,
        }
    }));
    bodies
}

struct All {
    summaries: Vec<HashMap<String, Summary>>,
    foreign: Vec<HashMap<String, String>>,
    bodies: Vec<Body>,
    reads_time: bool,
}

/// What `now()` reads, in a handler and in a helper that has it as its last parameter.
fn now(span: Span) -> Expr {
    Expr::Local {
        name: NOW.to_string(),
        span,
    }
}

fn rewriter<'a>(
    all: &'a All,
    errors: &'a mut Vec<Diagnostic>,
    role: usize,
    context: Context,
) -> Rewriter<'a> {
    Rewriter {
        context,
        helpers: &all.summaries[role],
        foreign: &all.foreign[role],
        body: &all.bodies[role],
        reads_time: all.reads_time,
        errors,
    }
}

/// The functions and structures that a module has for the helpers of its protocol.
#[derive(Default)]
pub(super) struct Expanded {
    pub funcs: Vec<FuncDef>,
    pub structs: Vec<StructDef>,
    pub errors: Vec<Diagnostic>,
    pub shared: Vec<Shared<Span>>,
}

/// Turns the helpers of each role into functions of the fields that they use, and their calls into
/// calls of those. `is_function` tells whether the module has a function of a name.
pub(super) fn expand(
    helpers: Vec<Helper>,
    protocol: Option<&mut Source>,
    templates: &mut [Template],
    is_function: impl Fn(&str) -> bool,
) -> Expanded {
    let mut expanded = Expanded::default();
    let errors = &mut expanded.errors;
    let bodies = bodies(protocol.as_deref(), templates);
    let first_template = bodies.len() - templates.len();
    let reads_time = !is_function(super::TIME);
    let mut roles: Vec<Vec<Helper>> = bodies.iter().map(|_| Vec::new()).collect();
    let mut code: Vec<Vec<Span>> = vec![Vec::new(); bodies.len()];
    for helper in helpers {
        let (name, at) = (&helper.function.name, helper.function.span);
        let id = match helper.owner {
            Owner::Role(id) => id,
            Owner::Template(id) => first_template + id,
        };
        let declared = &mut roles[id];
        let taken = if is_function(name) {
            "a function of this module"
        } else if bodies[id].bindings.contains_key(name) {
            "a binding of this role"
        } else if declared.iter().any(|other| other.function.name == *name) {
            "another helper of this role"
        } else {
            declared.push(helper);
            continue;
        };
        let message = format!("`{name}` is already the name of {taken}");
        errors.push(Diagnostic::error(codes::DUPLICATE, message, at));
    }
    let summaries: Vec<_> = (roles.iter_mut().zip(&bodies))
        .map(|(helpers, body)| summaries(body, helpers, reads_time, errors))
        .collect();
    let foreign: Vec<HashMap<String, String>> = (0..bodies.len())
        .map(|own| {
            let others = (summaries.iter().zip(&bodies).enumerate())
                .filter(|(id, _)| *id != own)
                .flat_map(|(_, (helpers, body))| {
                    helpers.keys().map(|name| (name.clone(), body.role.clone()))
                });
            others.collect()
        })
        .collect();
    let all = All {
        summaries,
        foreign,
        bodies,
        reads_time,
    };
    if let Some(protocol) = protocol {
        for (role, item) in protocol.setup.iter_mut().flatten() {
            code[*role].push(item.extent());
            rewriter(&all, errors, *role, Context::Setup).item(item);
        }
        for action in protocol.steps.iter_mut().flat_map(|step| &mut step.actions) {
            if let super::Action::Block(block) = action {
                code[block.role.id].push(block.extent);
                rewriter(&all, errors, block.role.id, Context::Step).step(&mut block.body);
            }
        }
        for handler in &mut protocol.handlers {
            code[handler.role].push(handler.extent);
            rewriter(&all, errors, handler.role, Context::Handler)
                .handler(&handler.trigger, &mut handler.body);
        }
        for verify in &mut protocol.verifies {
            if let Some(role) = verify.role {
                code[role.id].push(verify.extent);
                for stmt in &mut verify.asserts {
                    if let Stmt::Assert { cond, .. } = stmt {
                        rewriter(&all, errors, role.id, Context::Verify)
                            .expr(cond, &mut Vec::new());
                    }
                }
            }
        }
    }
    for (id, template) in (first_template..).zip(templates) {
        for item in &mut template.items {
            code[id].push(item.extent());
            rewriter(&all, errors, id, Context::Setup).item(item);
        }
        for handler in &mut template.handlers {
            code[id].push(handler.extent);
            rewriter(&all, errors, id, Context::Handler)
                .handler(&handler.trigger, &mut handler.body);
        }
    }
    for (id, helpers) in roles.into_iter().enumerate() {
        let body = &all.bodies[id];
        if !helpers.is_empty() {
            let inside: Vec<_> = helpers.iter().map(|h| h.function.body.span).collect();
            let mut code = std::mem::take(&mut code[id]);
            code.extend(&inside);
            let names = helpers.iter().map(|h| (h.function.span, 0)).collect();
            let fields = body.bindings.values().flatten();
            let fields = fields.map(|field| (field.span, 0)).collect();
            expanded.shared.extend([
                Shared { names, code },
                Shared {
                    names: fields,
                    code: inside,
                },
            ]);
        }
        for Helper { mut function, .. } in helpers {
            let summary = &all.summaries[id][&function.name];
            let mut locals = function.params.iter().map(|p| p.name.clone()).collect();
            rewriter(&all, errors, id, Context::Helper).block(&mut function.body, &mut locals);
            for name in summary.fields() {
                let Some(Some(field)) = body.bindings.get(name) else {
                    continue;
                };
                function.params.push(Param {
                    name: if summary.writes.contains(name) {
                        before(name)
                    } else {
                        name.clone()
                    },
                    ty: field.ty.clone().unwrap_or(Type::Unit),
                    span: field.span,
                });
            }
            if summary.has(TIME) {
                function.params.push(Param {
                    name: NOW.to_string(),
                    ty: Type::U(Bits::B64),
                    span: function.span,
                });
            }
            if !summary.writes.is_empty() {
                let types = summary.writes.iter().filter_map(|name| {
                    let field = body.bindings.get(name)?.as_ref()?;
                    Some((name.clone(), field.ty.clone()?, field.span))
                });
                let outcome_type = if body.generics.is_empty() {
                    Type::Named(summary.outcome.as_str().into())
                } else {
                    let sizes = body.sizes(function.span).into();
                    Type::Instance(summary.outcome.as_str().into(), sizes)
                };
                let ret = std::mem::replace(&mut function.ret, outcome_type);
                let result = (!summary.is_unit).then(|| (RESULT.to_string(), ret, function.span));
                expanded.structs.push(StructDef {
                    public: false,
                    opaque: false,
                    distinct: false,
                    variants: Vec::new(),
                    name: summary.outcome.clone(),
                    generics: body.generics.clone(),
                    fields: result.into_iter().chain(types).collect(),
                    span: function.span,
                });
                returned(&mut function.body, summary);
                let at = function.body.span;
                if summary.is_unit {
                    let end = Span::new(at.end - 1, at.end);
                    function.body.stmts.push(Stmt::Return {
                        value: Some(outcome(None, summary, end)),
                        span: end,
                    });
                }
                let kept = summary.writes.iter().map(|name| Stmt::Let {
                    name: name.clone(),
                    mutable: true,
                    ty: None,
                    value: Expr::Local {
                        name: before(name),
                        span: function.span,
                    },
                    span: function.span,
                });
                function.body.stmts.splice(0..0, kept);
            }
            function.generics = body.generics.clone();
            function.name.clone_from(&summary.linked);
            expanded.funcs.push(function);
        }
    }
    expanded
}

fn summaries(
    Body {
        role,
        prefix,
        bindings,
        ..
    }: &Body,
    helpers: &mut [Helper],
    reads_time: bool,
    errors: &mut Vec<Diagnostic>,
) -> HashMap<String, Summary> {
    let names: BTreeSet<_> = helpers.iter().map(|h| h.function.name.clone()).collect();
    let mut found = HashMap::with_capacity(helpers.len());
    for Helper {
        effects, function, ..
    } in &mut *helpers
    {
        let mut survey = Survey {
            role,
            helper: &function.name,
            bindings,
            helpers: &names,
            reads_time,
            found: Summary {
                linked: format!("{prefix}.{}", function.name),
                outcome: format!("{prefix}.{}.outcome", function.name),
                params: function.params.len(),
                is_unit: function.ret == Type::Unit,
                effects: std::mem::take(effects),
                span: Some(function.span),
                ..Summary::default()
            },
            refused: false,
            errors: &mut *errors,
        };
        for param in &function.params {
            survey.declares(&param.name, param.span);
        }
        let mut locals = function.params.iter().map(|p| p.name.clone()).collect();
        survey.block(&mut function.body, &mut locals);
        found.insert(function.name.clone(), survey.found);
    }
    for name in helpers.iter().map(|helper| &helper.function.name) {
        let summary = &found[name];
        let missing = |callee: &Summary| {
            [STATE, TIME]
                .into_iter()
                .find(|effect| callee.has(effect) && !summary.has(effect))
        };
        let mut calls = summary.calls.iter();
        let refused = calls.find_map(|(callee, at)| Some((callee, *at, missing(&found[callee])?)));
        if let Some((callee, at, effect)) = refused {
            let does = format!("call `{callee}`, which has it");
            errors.push(
                lacks(name, &summary.effects, effect, &does, at)
                    .with_note(format!("a helper of `{role}`"), found[callee].span),
            );
        }
    }
    loop {
        let mut grown = Vec::new();
        for (name, summary) in &found {
            for callee in summary
                .calls
                .iter()
                .filter_map(|(callee, _)| found.get(callee))
            {
                let covered = callee.reads.is_subset(&summary.reads)
                    && callee.writes.is_subset(&summary.writes);
                if !covered {
                    let fields = (callee.reads.clone(), callee.writes.clone());
                    grown.push((name.clone(), fields));
                }
            }
        }
        if grown.is_empty() {
            break;
        }
        for (name, (reads, writes)) in grown {
            if let Some(summary) = found.get_mut(&name) {
                summary.reads.extend(reads);
                summary.writes.extend(writes);
            }
        }
    }
    let used: BTreeSet<_> = found.values().flat_map(Summary::fields).collect();
    for name in used {
        if let Some(Some(Field { ty: None, span, .. })) = bindings.get(name) {
            let message = format!(
                "a helper that uses `{name}`, which is declared without its type, is not supported in the Preview subset"
            );
            let error = Diagnostic::error(codes::UNSUPPORTED, message, *span);
            errors.push(error.with_help(format!("write `{name}: type = value;`")));
        }
    }
    found
}
