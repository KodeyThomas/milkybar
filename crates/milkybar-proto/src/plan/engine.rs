mod expansion;
mod goal;

use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet};

use milkybar_core::analyzer::{self, RESERVED_NAMES};
use milkybar_core::ast::{
    self, AssertStmt, BinaryOp, BindingStmt, ExprKind, Ident, LocalStmt, PrimKind, RoleBlock,
    RoleItem, StepItem, UnaryOp,
};
use milkybar_core::expand::{MAX_EXPAND_DEPTH, MAX_EXPAND_NODES};
use milkybar_core::{codes as engine_codes, span};
use milkybar_lang::ast::{BinOp, UnOp};
use milkybar_lang::ir::{self, Arm, Builtin, Expr, FieldFn, Place, Stmt, expr_type};
use milkybar_lang::pretty::{binop_str, unop_str};
use milkybar_lang::preview::{
    self, BindingKind, Curve, Declaration, GroupLine, PrimitiveKind, Protocol, RoleRef, SetupItem,
    counter, draw_len, group, hashing_functions, is_misplaced_draw,
};
use milkybar_lang::secrecy::Unreleased;
use milkybar_lang::{Diagnostic, Severity, Span, Type, codes, draws};

use super::algebra::{Algebra, Operation};
use super::flow::{Assignments, Root};
use super::walk::{operands, operands_mut};
use super::{Unrepresented, bindings_and_result, invalid, source_type};
use crate::DRAW_LEN;
use expansion::Expansion;

const DECLARED: &str = "$declared";
const GENERATOR: &str = "GENERATOR";

pub(super) struct Checked {
    pub input: ast::Protocol,
    pub unrepresented: Vec<Unrepresented>,
    pub leaks: Vec<Diagnostic>,
    pub warnings: Vec<Diagnostic>,
}

struct Translated<'a> {
    input: ast::Protocol,
    unrepresented: Vec<Unrepresented>,
    /// Whether only `Reading::Labels` gives some values these types.
    is_extended: bool,
    calls: Vec<Inlined<'a>>,
    expansion: Option<Expansion>,
}

/// Which values the translation gives a type of the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The values of the `group` lines alone, since the engine knows no other theory.
    Theory,
    /// Those of every group type and every named field, to which E3 applies alike.
    Labels,
}

pub(super) fn check(
    protocol: &Protocol,
    program: &ir::Program,
    algebra: &Algebra,
    declared: &Unreleased<'_>,
    assignments: &Assignments,
) -> Result<Checked, Vec<Diagnostic>> {
    let translated = |reading| {
        Translator::new(protocol, program, algebra, declared, assignments, reading)
            .protocol()
            .map_err(|error| vec![error])
    };
    let mut labels = translated(Reading::Labels)?;
    let theory = if labels.is_extended {
        Some(translated(Reading::Theory)?)
    } else {
        None
    };
    let known = theory.as_ref().unwrap_or(&labels);
    if known.unrepresented.is_empty()
        && let Some(found) = opaque_value(&known.input)
    {
        let at = Span::new(found.start, found.end);
        return invalid("the engine input does not hold this value", at).map_err(|e| vec![e]);
    }
    let mut calls = std::mem::take(&mut labels.calls);
    let mut judged = Cow::Borrowed(&labels.input);
    let found = loop {
        let (found, public) = analyzer::analyze_with_public_expansions(&judged);
        let (exposed, kept): (Vec<_>, Vec<_>) =
            (calls.into_iter()).partition(|call| call.exposes(&public));
        if exposed.is_empty() {
            break found;
        }
        calls = kept;
        for binding in bindings_mut(judged.to_mut()) {
            if let Some(call) = (exposed.iter()).find(|call| call.result == binding.name.name) {
                binding.value = call.opaque();
            }
        }
    };
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    for found in found {
        let at = Span::new(found.span.start, found.span.end);
        let message = found.message.replace('$', "");
        match (found.code, found.severity) {
            (
                engine_codes::NOT_COMPILABLE
                | engine_codes::GENERATED_NAME_CLASH
                | engine_codes::NO_GROUP_VALUE,
                _,
            ) => {}
            (code, span::Severity::Warning) => {
                warnings.push(Diagnostic::warning(code, message, at));
            }
            (code, span::Severity::Error)
                if codes::is_secrecy(code) || code == engine_codes::INV_ZERO =>
            {
                errors.push(Diagnostic::error(code, message, at));
            }
            (engine_codes::BAD_SET, span::Severity::Error) => {
                errors.push(Diagnostic::error(codes::BAD_SET, message, at));
            }
            (_, span::Severity::Error) => errors.push(Diagnostic::error(
                codes::UNSUPPORTED,
                format!("the secrecy of this protocol cannot be checked: {message}"),
                at,
            )),
        }
    }
    if errors.iter().all(|error| codes::is_secrecy(error.code)) {
        let Translated {
            input,
            unrepresented,
            ..
        } = theory.unwrap_or(labels);
        Ok(Checked {
            input,
            unrepresented,
            leaks: errors,
            warnings,
        })
    } else {
        Err(in_order(errors, warnings))
    }
}

/// The protocol with the bindings that only the engine input has, or none if there are none. Every
/// construct must be represented there.
pub(super) fn expanded(
    protocol: &Protocol,
    program: &ir::Program,
    algebra: &Algebra,
    declared: &Unreleased<'_>,
    assignments: &Assignments,
) -> Result<Option<Protocol>, Diagnostic> {
    let reading = Reading::Theory;
    let mut translator =
        Translator::new(protocol, program, algebra, declared, assignments, reading);
    translator.expansion = Some(Expansion::default());
    let expansion = translator.protocol()?.expansion;
    Ok(expansion.and_then(|expansion| expansion.protocol(protocol)))
}

pub(super) fn at(span: Span) -> span::Span {
    span::Span::new(span.start, span.end)
}

fn ident(name: impl Into<String>, span: Span) -> Ident {
    Ident {
        name: name.into(),
        span: at(span),
    }
}

fn node(kind: ExprKind, span: Span) -> ast::Expr {
    ast::Expr {
        kind,
        span: at(span),
    }
}

fn call(callee: &str, args: Vec<ast::Expr>, span: Span) -> ast::Expr {
    let callee = ident(callee, span);
    node(ExprKind::Call { callee, args }, span)
}

fn type_name(ty: Ty, span: Span) -> ast::Expr {
    node(ExprKind::Ident(ty.name().into_owned()), span)
}

#[derive(Clone, Copy, PartialEq)]
enum Ty<'a> {
    Scalar,
    Point,
    Bytes(usize),
    Bool,
    Counter,
    /// A type of a declared primitive, such as `S.Sk`.
    Declared(&'a str),
}

impl Ty<'_> {
    const BYTES: Self = Self::Bytes(32);

    fn name(self) -> Cow<'static, str> {
        match self {
            Self::Scalar => "Scalar".into(),
            Self::Point => "Point".into(),
            Self::Bytes(n) => ast::bytes_type(n as u64).into(),
            Self::Bool => "Bool".into(),
            Self::Counter => "Counter".into(),
            Self::Declared(name) => name.to_string().into(),
        }
    }
}

/// A value and its type in the engine, if both languages have that type.
struct Term<'a> {
    expr: ast::Expr,
    ty: Option<Ty<'a>>,
}

impl<'a> Term<'a> {
    fn opaque(ty: Option<Ty<'a>>, operands: Vec<ast::Expr>, span: Span) -> Self {
        let mut args = vec![type_name(ty.unwrap_or(Ty::Bool), span)];
        args.extend(operands);
        Self {
            expr: call(ast::OPAQUE, args, span),
            ty,
        }
    }

    fn opaque_call(
        ty: Option<Ty<'a>>,
        mut args: Vec<ast::Expr>,
        hashing: Option<&str>,
        span: Span,
    ) -> Self {
        if let Some(function) = hashing.filter(|_| !args.is_empty()) {
            let hashed = Self::opaque(Some(Ty::BYTES), args, span);
            let tag = node(ExprKind::String(function.to_string()), span);
            args = vec![call("hash", vec![tag, hashed.expr], span)];
        }
        Self::opaque(ty, args, span)
    }

    fn known(self) -> ast::Expr {
        if self.ty == Some(Ty::Bool) {
            return self.expr;
        }
        let at = Span::new(self.expr.span.start, self.expr.span.end);
        Self::opaque(Some(Ty::Bool), vec![self.expr], at).expr
    }
}

struct Inlined<'a> {
    result: String,
    args: Vec<String>,
    ty: Option<Ty<'a>>,
    hashing: Option<String>,
    span: Span,
}

impl Inlined<'_> {
    fn exposes(&self, public: &HashSet<String>) -> bool {
        public.contains(&self.result) && self.args.iter().any(|arg| !public.contains(arg))
    }

    fn opaque(&self) -> ast::Expr {
        let args = self.args.iter();
        let args = args.map(|arg| node(ExprKind::Ident(arg.clone()), self.span));
        Term::opaque_call(self.ty, args.collect(), self.hashing.as_deref(), self.span).expr
    }
}

fn bindings_mut(protocol: &mut ast::Protocol) -> impl Iterator<Item = &mut BindingStmt> {
    let items = protocol.roles.iter_mut().flat_map(|role| &mut role.items);
    let own = items.filter_map(|item| match item {
        RoleItem::Binding(binding) => Some(binding),
        RoleItem::Knows(_) => None,
    });
    let items = protocol.steps.iter_mut().flat_map(|step| &mut step.items);
    let blocks = items.filter_map(|item| match item {
        StepItem::RoleBlock(block) => Some(&mut block.stmts),
        StepItem::Send(_) => None,
    });
    let local = blocks.flatten().filter_map(|stmt| match stmt {
        LocalStmt::Binding(binding) => Some(binding),
        LocalStmt::Assert(_) | LocalStmt::Set(_) => None,
    });
    own.chain(local)
}

#[derive(Clone)]
enum Held<'a> {
    Fixed {
        name: String,
        ty: Option<Ty<'a>>,
    },
    Assigned(usize),
    /// A draw inside a larger expression, which only that expression reads.
    Drawn {
        value: ast::Expr,
        ty: Option<Ty<'a>>,
    },
    /// What an arm of a `match` binds, with the evaluation of the subject.
    Payload {
        subject: Option<String>,
        ty: Option<Ty<'a>>,
    },
}

struct Variable<'a> {
    ty: Option<Ty<'a>>,
    last: String,
    stored: usize,
    declaration: Span,
    is_bound: bool,
}

#[derive(Clone, Copy)]
struct Scope<'s, 'a> {
    reader: Option<usize>,
    locals: &'s [(String, Held<'a>)],
    depth: usize,
}

impl<'s, 'a> Scope<'s, 'a> {
    fn role(role: usize, locals: &'s [(String, Held<'a>)]) -> Self {
        Self {
            reader: Some(role),
            locals,
            depth: 0,
        }
    }
}

struct Translator<'a> {
    protocol: &'a Protocol,
    program: &'a ir::Program,
    algebra: &'a Algebra,
    reading: Reading,
    curve: Option<Curve>,
    /// The group types without a `group` line whose generators occur.
    generators: Vec<Type>,
    is_extended: Cell<bool>,
    declared: &'a Unreleased<'a>,
    assignments: &'a Assignments,
    roles: Vec<HashMap<String, Held<'a>>>,
    role_names: Vec<String>,
    variables: Vec<Variable<'a>>,
    stand_ins: Vec<BTreeMap<String, ast::BindingKind>>,
    before: Vec<BindingStmt>,
    calls: Vec<Inlined<'a>>,
    unrepresented: Vec<Unrepresented>,
    inlines: bool,
    hashing: Option<HashSet<String>>,
    names: usize,
    evaluations: usize,
    nodes: usize,
    expansion: Option<Expansion>,
}

impl<'a> Translator<'a> {
    fn new(
        protocol: &'a Protocol,
        program: &'a ir::Program,
        algebra: &'a Algebra,
        declared: &'a Unreleased<'a>,
        assignments: &'a Assignments,
        reading: Reading,
    ) -> Self {
        let roles = protocol.roles.len();
        Self {
            protocol,
            program,
            algebra,
            reading,
            curve: Curve::of(&protocol.groups),
            generators: Vec::new(),
            is_extended: Cell::new(false),
            declared,
            assignments,
            roles: vec![HashMap::new(); roles],
            role_names: (protocol.roles.iter())
                .map(|role| engine_name(&role.name))
                .collect(),
            variables: Vec::new(),
            stand_ins: vec![BTreeMap::new(); roles],
            before: Vec::new(),
            calls: Vec::new(),
            unrepresented: Vec::new(),
            inlines: true,
            hashing: None,
            names: 0,
            evaluations: 0,
            nodes: 0,
            expansion: None,
        }
    }

    fn protocol(mut self) -> Result<Translated<'a>, Diagnostic> {
        let psks = self.psks()?;
        let mut items = vec![Vec::new(); self.roles.len()];
        for pass in &self.protocol.setup {
            let mut expanded = Vec::new();
            for (role, item) in pass {
                self.setup(*role, item, &mut items[*role])?;
                if let Some(expansion) = &mut self.expansion {
                    expansion.item(*role, item, &mut expanded);
                }
            }
            if let Some(expansion) = &mut self.expansion {
                expansion.pass(expanded);
            }
        }
        let mut steps = Vec::with_capacity(self.protocol.steps.len());
        let roles = self.declared_roles();
        for step in &self.protocol.steps {
            let mut actions = Vec::with_capacity(step.actions.len());
            for action in &step.actions {
                match action {
                    preview::Action::Block(block) => {
                        self.block(block, &mut actions)?;
                    }
                    preview::Action::Send(send) => self.send(send, &mut actions)?,
                }
            }
            steps.push(ast::StepDecl {
                name: ident(step_name(&step.name, &roles), step.span),
                items: actions,
                span: at(step.extent),
            });
        }
        self.bind_named_variables(&mut steps)?;
        self.inlines = false;
        let verifies = (self.protocol.verifies.iter())
            .map(|verify| self.verify(verify))
            .collect::<Result<_, _>>()?;
        let threat = (self.protocol.threat.as_ref())
            .map(|threat| self.threat(threat))
            .transpose()?;
        let goals = (self.protocol.goals.iter())
            .map(|goal| self.goal(goal))
            .collect::<Result<_, _>>()?;
        let roles = (self.protocol.roles.iter().zip(items))
            .zip(&self.role_names)
            .zip(self.stand_ins)
            .map(|(((role, items), name), stand_ins)| ast::RoleDecl {
                name: ident(name, role.span),
                items: (stand_ins.into_iter())
                    .map(|(name, kind)| stand_in(name, kind, role.span))
                    .chain(items)
                    .collect(),
                span: at(role.extent),
            })
            .collect();
        let named = |line: &GroupLine| {
            Some(ast::GroupDecl {
                generator: (line.generator.as_ref())
                    .map(|(name, at)| ident(engine_name(name), *at))?,
                curve: ident(&line.curve.0, line.curve.1),
                clauses: clauses(line),
                span: at(line.span),
            })
        };
        let unnamed = |line: &GroupLine| {
            Some(ast::GroupSpecDecl {
                curve: ident(&line.curve.0, line.curve.1),
                clauses: clauses(line).filter(|_| line.generator.is_none())?,
                span: at(line.span),
            })
        };
        let further = |index| ast::GroupDecl {
            generator: ident(further_generator(index), self.protocol.span),
            curve: (self.protocol.groups.first()).map_or_else(
                || ident(Curve::Ristretto255.name(), self.protocol.span),
                |line| ident(&line.curve.0, line.curve.1),
            ),
            clauses: self.protocol.groups.first().and_then(clauses),
            span: at(self.protocol.span),
        };
        let groups = self.protocol.groups.iter().filter_map(named);
        let mut unrepresented = self.unrepresented;
        unrepresented.sort_by_key(|u| (u.span.start, Reverse(u.span.end)));
        unrepresented.dedup_by_key(|u| u.span);
        let input = ast::Protocol {
            name: ident(&self.protocol.name, self.protocol.span),
            groups: (groups.chain((0..self.generators.len()).map(further))).collect(),
            group_spec: self.protocol.groups.iter().find_map(unnamed),
            prims: (self.protocol.primitives.iter())
                .map(|line| ast::PrimDecl {
                    kind: engine_kind(line.kind),
                    name: ident(&line.name.0, line.name.1),
                    scheme: ident(&line.scheme.0, line.scheme.1),
                    span: at(line.span),
                })
                .collect(),
            psks,
            hashes: (self.protocol.hashes.iter())
                .map(|line| ast::HashDecl {
                    name: ident(&line.name.0, line.name.1),
                    scheme: ident(&line.scheme.0, line.scheme.1),
                    span: at(line.span),
                })
                .collect(),
            fns: Vec::new(),
            roles,
            steps,
            verifies,
            threat,
            goals,
            span: at(self.protocol.extent),
        };
        Ok(Translated {
            input,
            unrepresented,
            is_extended: self.is_extended.get(),
            calls: self.calls,
            expansion: self.expansion,
        })
    }

    /// Whether only the labels of a value outside the `group` lines are read, which is noted.
    fn extends(&self) -> bool {
        let extends = self.reading == Reading::Labels;
        self.is_extended.set(self.is_extended.get() || extends);
        extends
    }

    fn is_declared(&self, name: &str, wanted: &str) -> bool {
        (group::split_item(name))
            .is_some_and(|(curve, member)| Some(curve) == self.curve && member == wanted)
    }

    fn operation(&self, function: &str) -> Option<Operation> {
        if let Some((curve, _)) = group::split_item(function) {
            let operation = Operation::of_catalog(function)?;
            return (Some(curve) == self.curve || self.extends()).then_some(operation);
        }
        let (operation, ty) = self.algebra.operation(function)?;
        self.engine_type(ty).map(|_| operation)
    }

    fn report(&mut self, construct: impl Into<String>, span: Span) {
        if span.start < span.end {
            self.unrepresented.push(Unrepresented {
                construct: construct.into(),
                span,
            });
        }
    }

    fn construct(&self, e: &Expr) -> String {
        let on = |op: &str, ty: &Type| format!("`{op}` on `{}`", source_type(self.program, ty));
        match e {
            Expr::Int { ty, .. } | Expr::Wide { ty, .. } if self.engine_type(ty).is_some() => {
                format!(
                    "a literal of type `{}` above 64 bits",
                    source_type(self.program, ty)
                )
            }
            Expr::Int { ty, .. } | Expr::Wide { ty, .. } if ty.is_field() => {
                format!("a literal of type `{}`", source_type(self.program, ty))
            }
            Expr::Int { .. } | Expr::Wide { .. } => "an integer".into(),
            Expr::Bytes { .. } => "a value of type `bytes`".into(),
            Expr::Const { name, .. } => format!("the constant `{}`", item(name)),
            Expr::Unary {
                op, operand, span, ..
            } => match (op, &**operand) {
                (
                    UnOp::Not,
                    Expr::Call {
                        args, span: inner, ..
                    },
                ) if inner == span && !args.is_empty() => {
                    on(binop_str(BinOp::Ne), &expr_type(&args[0]))
                }
                (UnOp::Neg, operand) => on(unop_str(*op), &expr_type(operand)),
                _ => format!("`{}`", unop_str(*op)),
            },
            Expr::Binary { op, lhs, .. } => match op {
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Eq | BinOp::Ne => {
                    on(binop_str(*op), &expr_type(lhs))
                }
                _ => format!("`{}`", binop_str(*op)),
            },
            Expr::Call { .. } if draws::drawn(e).is_some() => "a draw inside a statement".into(),
            Expr::Call {
                name,
                args,
                ret,
                span,
            } => {
                let function = self.program.function(name);
                let callee = item(function.map_or(name, ir::FuncDef::declared_name));
                match (self.operator(callee, args, *span), &args[..]) {
                    (Some(BinOp::Eq), [left, ..]) => on(binop_str(BinOp::Eq), &expr_type(left)),
                    (Some(op), _) => on(binop_str(op), ret),
                    (None, _) => format!("a call of `{callee}`"),
                }
            }
            Expr::Builtin {
                builtin: Builtin::Reinterpret,
                ty,
                ..
            } => format!("a conversion to `{}`", source_type(self.program, ty)),
            Expr::Builtin {
                builtin: Builtin::Slice,
                ..
            }
            | Expr::Slice { .. } => "a slice".into(),
            Expr::Builtin { builtin, .. } => format!("a call of `{}`", builtin.name()),
            Expr::Len { .. } => format!("a call of `{}`", milkybar_lang::LEN),
            Expr::Field { field_name, .. } => format!("the field `{field_name}`"),
            Expr::Index { .. } => "an index".into(),
            Expr::Cast { .. } => "`as`".into(),
            Expr::StructLit { .. } => {
                format!(
                    "a value of type `{}`",
                    source_type(self.program, &expr_type(e))
                )
            }
            Expr::ArrayLit { .. } | Expr::ArrayRepeat { .. } => "an array".into(),
            Expr::Match { .. } => "`match`".into(),
            Expr::Bool { .. }
            | Expr::Unit { .. }
            | Expr::Local { .. }
            | Expr::Declassify { .. } => "this expression".into(),
        }
    }

    fn operator(&self, callee: &str, args: &[Expr], span: Span) -> Option<BinOp> {
        if !self.program.operator_calls.contains(&span) {
            return None;
        }
        let subtracts = matches!(args, [_, Expr::Call { span: negation, .. }] if *negation == span);
        match callee {
            "add" if subtracts => Some(BinOp::Sub),
            "add" => Some(BinOp::Add),
            "neg" => Some(BinOp::Sub),
            "mul" | "scale" | "scale_left" => Some(BinOp::Mul),
            "divide" => Some(BinOp::Div),
            "equal" => Some(BinOp::Eq),
            _ => None,
        }
    }

    fn declared_roles(&self) -> Vec<String> {
        let roles = self.protocol.roles.iter();
        roles.map(|role| role.name.clone()).collect()
    }

    fn psks(&mut self) -> Result<Vec<ast::PskDecl>, Diagnostic> {
        let mut psks = Vec::with_capacity(self.protocol.psks.len());
        for psk in &self.protocol.psks {
            let (name, at_name) = &psk.name;
            let Some(ty) = self.engine_type(&psk.ty) else {
                return invalid(format!("`{name}` has no type of a key"), psk.ty_span);
            };
            let held = Held::Fixed {
                name: engine_name(name),
                ty: Some(ty),
            };
            for holder in &psk.holders {
                self.roles[holder.id].insert(name.clone(), held.clone());
            }
            psks.push(ast::PskDecl {
                name: ident(engine_name(name), *at_name),
                ty: ident(ty.name(), psk.ty_span),
                roles: psk.holders.iter().map(|&role| self.role(role)).collect(),
                span: at(psk.extent),
            });
        }
        Ok(psks)
    }

    fn role(&self, role: RoleRef) -> Ident {
        ident(&self.role_names[role.id], role.span)
    }

    fn engine_type(&self, ty: &Type) -> Option<Ty<'a>> {
        match ty {
            Type::Bool => Some(Ty::Bool),
            Type::Field(id) => {
                let name = &self.program.fields[*id].name;
                (self.is_declared(name, "Scalar") || self.extends()).then_some(Ty::Scalar)
            }
            Type::Struct(id) => {
                let def = &self.program.structs[*id];
                if def.declared().is_some() {
                    let (name, _) = def.name.split_once('<').unwrap_or((&def.name, ""));
                    return Some(Ty::Declared(name));
                }
                if def.name == counter::TYPE {
                    return Some(Ty::Counter);
                }
                match def.fixed_bytes() {
                    Some(width) => Some(Ty::Bytes(*width as usize)),
                    None if self.is_declared(&def.name, "Point") => Some(Ty::Point),
                    None => (self.algebra.is_group(ty) && self.extends()).then_some(Ty::Point),
                }
            }
            _ => None,
        }
    }

    fn setup(
        &mut self,
        role: usize,
        item: &SetupItem,
        items: &mut Vec<RoleItem>,
    ) -> Result<(), Diagnostic> {
        match item {
            SetupItem::Declare(declaration) => {
                let binding = self.declaration(role, declaration)?;
                let bindings = self.before.drain(..).chain(binding);
                items.extend(bindings.map(RoleItem::Binding));
            }
            SetupItem::Import {
                owner,
                name,
                span,
                extent,
            } => {
                let Some(source) = self.roles[owner.id].get(name).cloned() else {
                    return invalid(format!("`{name}` is not bound by its owner"), *span);
                };
                items.push(RoleItem::Knows(ast::KnowsStmt {
                    owner: self.role(*owner),
                    var: ident(engine_name(name), *span),
                    span: at(*extent),
                }));
                self.roles[role].insert(name.clone(), source);
            }
            SetupItem::Copy { extent, .. } => {
                return invalid("a role with steps has an import by value", *extent);
            }
        }
        Ok(())
    }

    fn declaration(
        &mut self,
        role: usize,
        declaration: &Declaration,
    ) -> Result<Option<BindingStmt>, Diagnostic> {
        let persistent = declaration.is_persistent();
        let (kind, name, name_span, annotation, mut value, span) = match declaration {
            Declaration::Value {
                kind,
                persistent: _,
                name_span,
                annotation,
                stmt,
            } => {
                let Stmt::Let {
                    name,
                    mutable,
                    value,
                    span,
                    ..
                } = stmt
                else {
                    return invalid("this declaration binds nothing", stmt.span());
                };
                let value = self.value(value, Scope::role(role, &[]))?;
                if *mutable {
                    self.report(format!("the mutable variable `{name}`"), *span);
                    let variable = self.variable(value, *span);
                    self.roles[role].insert(name.clone(), variable);
                    return Ok(None);
                }
                (*kind, name, *name_span, *annotation, value, *span)
            }
            Declaration::Draw {
                kind,
                persistent: _,
                name,
                name_span,
                annotation,
                ty,
                ty_span,
                span,
            } => {
                let engine =
                    (self.engine_type(ty)).filter(|ty| !matches!(ty, Ty::Bool | Ty::Point));
                if engine.is_none() {
                    let ty = source_type(self.program, ty);
                    self.report(format!("a draw of type `{ty}`"), *ty_span);
                }
                let drawn = match engine {
                    Some(drawn) => drawn,
                    None => match draw_len(ty, &self.program.structs, &self.program.fields) {
                        Some(len) => Ty::Bytes(len.min(DRAW_LEN)),
                        None => return invalid("this type cannot be drawn", *ty_span),
                    },
                };
                let value = Term {
                    expr: call("random", vec![type_name(drawn, *ty_span)], *ty_span),
                    ty: engine,
                };
                if is_misplaced_draw(name) {
                    let Term { expr: value, ty } = value;
                    self.roles[role].insert(name.clone(), Held::Drawn { value, ty });
                    return Ok(None);
                }
                let annotation = annotation.as_ref().map(|(_, at)| *at);
                (*kind, name, *name_span, annotation, value, *span)
            }
        };
        if persistent {
            value = self.stored(name, value, span);
        }
        let held = Held::Fixed {
            name: engine_name(name),
            ty: value.ty,
        };
        self.roles[role].insert(name.clone(), held);
        Ok(Some(BindingStmt {
            kind: match kind {
                BindingKind::Let => ast::BindingKind::Let,
                BindingKind::Secret => ast::BindingKind::Secret,
                BindingKind::Nonce => ast::BindingKind::Nonce,
                BindingKind::Public => ast::BindingKind::Public,
            },
            state: persistent,
            name: ident(engine_name(name), name_span),
            ty: annotation
                .zip(value.ty)
                .map(|(span, ty)| ident(ty.name(), span)),
            value: value.expr,
            span: at(span),
        }))
    }

    /// What a persistent field holds: a value of its engine type, or of the one type that stands
    /// for all others.
    fn stored(&mut self, name: &str, value: Term<'a>, span: Span) -> Term<'a> {
        if value.ty.is_some() {
            return value;
        }
        self.report(format!("the persistent field `{name}`"), span);
        let kept = self.kept(value, span);
        Term::opaque(None, vec![kept], span)
    }

    fn block(
        &mut self,
        block: &preview::RoleBlock,
        actions: &mut Vec<StepItem>,
    ) -> Result<(), Diagnostic> {
        let role = block.role.id;
        let mut stmts = Vec::with_capacity(block.body.len());
        let mut expanded = Vec::new();
        for local in &block.body {
            match local {
                preview::Local::Declare(declaration) => {
                    let binding = self.declaration(role, declaration)?;
                    let bindings = self.before.drain(..).chain(binding);
                    stmts.extend(bindings.map(LocalStmt::Binding));
                }
                preview::Local::Compute(stmt) => {
                    self.statement(role, stmt, &[], &mut Vec::new(), &mut stmts)?;
                }
            }
            if let Some(expansion) = &mut self.expansion {
                expansion.local(local, &mut expanded);
            }
        }
        if let Some(expansion) = &mut self.expansion {
            expansion.body(expanded);
        }
        let mut set = HashSet::new();
        let mut part = Vec::new();
        for stmt in stmts {
            if let LocalStmt::Set(update) = &stmt
                && !set.insert(update.name.name.clone())
            {
                actions.push(self.role_block(block, std::mem::take(&mut part)));
                set = HashSet::from([update.name.name.clone()]);
            }
            part.push(stmt);
        }
        actions.push(self.role_block(block, part));
        Ok(())
    }

    fn role_block(&self, block: &preview::RoleBlock, stmts: Vec<LocalStmt>) -> StepItem {
        StepItem::RoleBlock(RoleBlock {
            role: self.role(block.role),
            stmts,
            span: at(block.extent),
        })
    }

    fn send(
        &mut self,
        send: &preview::Send,
        actions: &mut Vec<StepItem>,
    ) -> Result<(), Diagnostic> {
        let Some(held) = self.roles[send.from.id].get(&send.name).cloned() else {
            return invalid(
                format!("`{}` is not bound by its sender", send.name),
                send.span,
            );
        };
        let name = engine_name(&send.name);
        let ty = match held {
            Held::Fixed { ty, .. } | Held::Drawn { ty, .. } | Held::Payload { ty, .. } => ty,
            Held::Assigned(id) => {
                let block =
                    self.bind_variable(id, send.from, &send.name, send.span, send.extent)?;
                actions.extend(block);
                self.variables[id].ty
            }
        };
        actions.push(StepItem::Send(ast::SendStmt {
            is_reveal: send.reveal,
            from: self.role(send.from),
            to: self.role(send.to),
            vars: vec![ident(&name, send.span)],
            span: at(send.extent),
        }));
        self.roles[send.to.id].insert(send.name.clone(), Held::Fixed { name, ty });
        Ok(())
    }

    fn bind_variable(
        &mut self,
        id: usize,
        role: RoleRef,
        name: &str,
        span: Span,
        extent: Span,
    ) -> Result<Option<StepItem>, Diagnostic> {
        if std::mem::replace(&mut self.variables[id].is_bound, true) {
            return Ok(None);
        }
        let binding = BindingStmt {
            kind: ast::BindingKind::Let,
            state: false,
            name: ident(engine_name(name), span),
            ty: None,
            value: self.assigned(id, Some(role.id), span)?.expr,
            span: at(span),
        };
        Ok(Some(StepItem::RoleBlock(RoleBlock {
            role: self.role(role),
            stmts: vec![LocalStmt::Binding(binding)],
            span: at(extent),
        })))
    }

    fn verify(&mut self, verify: &preview::Verify<Stmt>) -> Result<ast::VerifyDecl, Diagnostic> {
        let scope = Scope {
            reader: verify.role.map(|role| role.id),
            locals: &[],
            depth: 0,
        };
        let asserts = (verify.asserts.iter())
            .map(|stmt| {
                let Stmt::Assert { cond, span, .. } = stmt else {
                    return invalid("a verification only asserts", stmt.span());
                };
                Ok(AssertStmt {
                    expr: self.value(cond, scope)?.known(),
                    span: at(*span),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(ast::VerifyDecl {
            role: verify.role.map(|role| self.role(role)),
            asserts,
            span: at(verify.extent),
        })
    }

    fn statement(
        &mut self,
        role: usize,
        stmt: &Stmt,
        path: &[ast::Expr],
        locals: &mut Vec<(String, Held<'a>)>,
        out: &mut Vec<LocalStmt>,
    ) -> Result<(), Diagnostic> {
        match stmt {
            Stmt::Let {
                name,
                mutable,
                ty: declared,
                value: computed,
                span,
                ..
            } => {
                let value = self.value(computed, Scope::role(role, locals))?;
                let held = if *mutable {
                    self.report(format!("the mutable variable `{name}`"), *span);
                    self.variable(value, *span)
                } else {
                    let ty = value.ty;
                    let name = self.evaluation(value, *span);
                    self.computed(&name, declared, computed, locals, *span);
                    Held::Fixed { name, ty }
                };
                locals.push((name.clone(), held));
            }
            Stmt::Assign { place, value, span } => {
                let mut operands = vec![self.value(value, Scope::role(role, locals))?.expr];
                let mut target = place;
                let name = loop {
                    match target {
                        Place::Local { name } => break name,
                        Place::Index { base, index } => {
                            operands.push(self.value(index, Scope::role(role, locals))?.expr);
                            target = base;
                        }
                        Place::Field { base, .. } => target = base,
                    }
                };
                operands.extend_from_slice(path);
                let id = match self.held(Scope::role(role, locals), name, *span)? {
                    Held::Assigned(id) => id,
                    Held::Fixed { name: field, ty } => {
                        let value = if operands.len() == 1 && ty.is_some() {
                            operands.swap_remove(0)
                        } else {
                            self.report(format!("this `set` of `{name}`"), *span);
                            operands.push(node(ExprKind::Ident(field.clone()), *span));
                            Term::opaque(ty, operands, *span).expr
                        };
                        self.settle(out);
                        out.push(LocalStmt::Set(ast::SetStmt {
                            name: ident(field, *span),
                            value,
                            span: at(*span),
                        }));
                        if let Some(expansion) = &mut self.expansion {
                            expansion.compute(stmt, locals);
                        }
                        return Ok(());
                    }
                    Held::Payload { .. } | Held::Drawn { .. } => {
                        return invalid(format!("`{name}` is not mutable"), *span);
                    }
                };
                self.report(format!("an assignment to `{name}`"), *span);
                let variable = &self.variables[id];
                operands.push(node(ExprKind::Ident(variable.last.clone()), *span));
                let value = Term::opaque(variable.ty, operands, *span);
                let last = self.evaluation(value, *span);
                let variable = &mut self.variables[id];
                variable.last = last;
                variable.stored += 1;
            }
            Stmt::Call(e) => {
                let value = self.value(e, Scope::role(role, locals))?;
                let name = self.evaluation(value, e.span());
                self.computed(&name, &expr_type(e), e, locals, e.span());
            }
            Stmt::Assert { cond, span, .. } => {
                let expr = self.value(cond, Scope::role(role, locals))?.known();
                self.settle(out);
                out.push(LocalStmt::Assert(AssertStmt {
                    expr,
                    span: at(*span),
                }));
                if let Some(expansion) = &mut self.expansion {
                    expansion.compute(stmt, locals);
                }
            }
            Stmt::Block(block) => self.nested(role, block, path, locals, out)?,
            Stmt::If {
                cond,
                then,
                els,
                span,
            } => {
                self.report("`if`", *span);
                let value = self.value(cond, Scope::role(role, locals))?;
                let path = [path, &[self.kept(value, cond.span())]].concat();
                self.settle(out);
                self.nested(role, then, &path, locals, out)?;
                if let Some(els) = els {
                    let outer = locals.len();
                    self.statement(role, els, &path, locals, out)?;
                    locals.truncate(outer);
                }
            }
            Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
            } => {
                self.report("a loop", *span);
                let bounds = [start, end]
                    .map(|bound| {
                        self.value(bound, Scope::role(role, locals))
                            .map(|bound| bound.expr)
                    })
                    .into_iter()
                    .collect::<Result<_, _>>()?;
                let ty = self.engine_type(ty);
                let name = self.evaluation(Term::opaque(ty, bounds, *span), *span);
                self.settle(out);
                let bounds = node(ExprKind::Ident(name.clone()), *span);
                let path = [path, &[bounds]].concat();
                let outer = locals.len();
                locals.push((var.clone(), Held::Fixed { name, ty }));
                self.nested(role, body, &path, locals, out)?;
                locals.truncate(outer);
            }
            Stmt::Return { span, .. } => {
                return invalid("a role computation cannot return", *span);
            }
        }
        self.settle(out);
        Ok(())
    }

    fn nested(
        &mut self,
        role: usize,
        block: &ir::Block,
        path: &[ast::Expr],
        locals: &mut Vec<(String, Held<'a>)>,
        out: &mut Vec<LocalStmt>,
    ) -> Result<(), Diagnostic> {
        let outer = locals.len();
        for stmt in &block.stmts {
            self.statement(role, stmt, path, locals, out)?;
        }
        locals.truncate(outer);
        Ok(())
    }

    fn settle(&mut self, out: &mut Vec<LocalStmt>) {
        out.extend(self.before.drain(..).map(LocalStmt::Binding));
    }

    fn bind(&mut self, name: String, value: Term<'a>, annotated: bool, span: Span) {
        self.before.push(BindingStmt {
            kind: ast::BindingKind::Let,
            state: false,
            name: ident(name, span),
            ty: (value.ty.filter(|ty| annotated || *ty == Ty::Counter))
                .map(|ty| ident(ty.name(), span)),
            value: value.expr,
            span: at(span),
        });
    }

    /// Notes that the binding `name` holds `value`.
    fn computed(
        &mut self,
        name: &str,
        ty: &Type,
        value: &Expr,
        locals: &[(String, Held<'a>)],
        span: Span,
    ) {
        if let Some(expansion) = &mut self.expansion {
            expansion.bind(name, ty, value, locals, span);
        }
    }

    fn evaluation(&mut self, value: Term<'a>, span: Span) -> String {
        let name = format!("$in_{}", self.evaluations);
        self.evaluations += 1;
        let is_operation = matches!(&value.expr.kind, ExprKind::Call { callee, .. }
            if callee.name.contains('.'));
        self.bind(name.clone(), value, is_operation, span);
        name
    }

    fn kept(&mut self, value: Term<'a>, span: Span) -> ast::Expr {
        node(ExprKind::Ident(self.evaluation(value, span)), span)
    }

    fn variable(&mut self, value: Term<'a>, span: Span) -> Held<'a> {
        let ty = value.ty;
        let last = self.evaluation(value, span);
        self.variables.push(Variable {
            ty,
            last,
            stored: 1,
            declaration: span,
            is_bound: false,
        });
        Held::Assigned(self.variables.len() - 1)
    }

    fn held(&self, scope: Scope<'_, 'a>, name: &str, span: Span) -> Result<Held<'a>, Diagnostic> {
        let local = scope.locals.iter().rev().find(|(local, _)| local == name);
        if let Some((_, held)) = local {
            return Ok(held.clone());
        }
        let found = match scope.reader {
            Some(role) => self.roles[role].get(name),
            None => (name.split_once('.')).and_then(|(role, name)| {
                let role = self.protocol.roles.iter().position(|r| r.name == role)?;
                self.roles[role].get(name)
            }),
        };
        found.map_or_else(
            || invalid(format!("`{name}` is not bound by this role"), span),
            |held| Ok(held.clone()),
        )
    }

    fn assigned(
        &mut self,
        id: usize,
        reader: Option<usize>,
        span: Span,
    ) -> Result<Term<'a>, Diagnostic> {
        let variable = &self.variables[id];
        let mut names = vec![variable.last.clone()];
        let assignments = self.assignments;
        for root in assignments.after(variable.declaration, variable.stored) {
            let Some(role) = reader else {
                return invalid("a verification reads a value before it is final", span);
            };
            names.push(match root {
                Root::Declared => self.stand_in(role, DECLARED.into(), ast::BindingKind::Secret),
                Root::Binding { name, nonce } => match self.roles[role].get(name) {
                    Some(Held::Fixed { name, .. }) => name.clone(),
                    _ if *nonce => {
                        let name = format!("{}$", engine_name(name));
                        self.stand_in(role, name, ast::BindingKind::Nonce)
                    }
                    _ => self.stand_in(role, DECLARED.into(), ast::BindingKind::Secret),
                },
            });
        }
        let names = names
            .into_iter()
            .map(|name| node(ExprKind::Ident(name), span));
        Ok(Term::opaque(self.variables[id].ty, names.collect(), span))
    }

    fn stand_in(&mut self, role: usize, name: String, kind: ast::BindingKind) -> String {
        self.stand_ins[role].insert(name.clone(), kind);
        name
    }

    fn read(
        &mut self,
        name: &str,
        scope: Scope<'_, 'a>,
        span: Span,
    ) -> Result<Term<'a>, Diagnostic> {
        let mut term = match self.held(scope, name, span)? {
            Held::Fixed { name, ty } => Term {
                expr: node(ExprKind::Ident(name), span),
                ty,
            },
            Held::Assigned(id) => self.assigned(id, scope.reader, span)?,
            Held::Drawn { ty, .. } if scope.reader.is_none() => {
                self.report("a draw outside a role", span);
                return Ok(Term::opaque(ty, Vec::new(), span));
            }
            Held::Drawn { value, ty } => return Ok(Term { expr: value, ty }),
            Held::Payload { subject, ty } => {
                let subject = subject.map(|name| node(ExprKind::Ident(name), span));
                Term::opaque(ty, subject.into_iter().collect(), span)
            }
        };
        if scope.reader.is_none()
            && let Some((role, _)) = name.split_once('.')
            && let Some(role) = self.protocol.roles.iter().position(|r| r.name == role)
        {
            qualify(&mut term.expr, &ident(&self.role_names[role], span));
        }
        Ok(term)
    }

    fn value(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Result<Term<'a>, Diagnostic> {
        let term = self.expr(e, scope)?;
        let mut read = Cow::Borrowed(e);
        let is_judged = !self.protocol.groups.is_empty()
            || !self.protocol.primitives.is_empty()
            || self.algebra.has_groups();
        if is_judged {
            without_judged(self.algebra, read.to_mut());
        }
        let reached = self.declared.reach(&read);
        if !(reached.value || reached.control) {
            return Ok(term);
        }
        self.report("a declared `secret` label", e.span());
        let mut operands = vec![term.expr];
        if let Some(role) = scope.reader {
            let secret = self.stand_in(role, DECLARED.into(), ast::BindingKind::Secret);
            operands.push(node(ExprKind::Ident(secret), e.span()));
        }
        Ok(Term::opaque(term.ty, operands, e.span()))
    }

    fn expr(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Result<Term<'a>, Diagnostic> {
        let span = e.span();
        let engine = |kind, ty| {
            Ok(Term {
                expr: node(kind, span),
                ty: Some(ty),
            })
        };
        if scope.depth > 0 {
            self.nodes += 1;
        }
        let structs = &self.program.structs;
        match e {
            Expr::Local { name, .. } => return self.read(name, scope, span),
            Expr::Const { name, ty, .. } if group::is_generator(name) => {
                if let Some(name) = self.generator(name, ty) {
                    return engine(ExprKind::Ident(name), Ty::Point);
                }
            }
            Expr::Const { name, ty, .. } if ty.fixed_bytes(structs).is_some() => {
                let constant = self.program.const_by_name(name);
                if let Some(value) = constant.and_then(|c| c.value.fixed_bytes(structs)) {
                    let ty = Ty::Bytes(value.len());
                    return engine(ExprKind::Bytes(value), ty);
                }
            }
            Expr::StructLit { name, fields, .. } => {
                match &fields[..] {
                    [(_, _, Expr::Int { value, .. })] if name == counter::TYPE => {
                        if let Some(value) = value.to_u64() {
                            return engine(ExprKind::Int(value), Ty::Counter);
                        }
                    }
                    [(_, _, Expr::Call { name, args, .. })] if **name == *counter::TO_BYTES => {
                        let counted = self.expr(&args[0], scope)?;
                        return Ok(Term {
                            expr: call("be_bytes", vec![counted.expr], span),
                            ty: Some(Ty::Bytes(8)),
                        });
                    }
                    _ => {}
                }
                if let Some(value) = e.fixed_bytes(structs) {
                    let ty = Ty::Bytes(value.len());
                    return engine(ExprKind::Bytes(value), ty);
                }
            }
            Expr::Builtin {
                builtin: Builtin::Join,
                args,
                ty,
                ..
            } => {
                if let ([left, right], Some(ty)) = (&args[..], self.engine_type(ty)) {
                    return engine(self.binary(BinaryOp::Concat, left, right, scope)?, ty);
                }
            }
            Expr::Builtin {
                builtin: Builtin::Slice,
                args,
                ty,
                ..
            } => {
                if let (
                    [
                        target,
                        Expr::Int { value: start, .. },
                        Expr::Int { value: end, .. },
                    ],
                    Some(ty),
                ) = (&args[..], self.engine_type(ty))
                {
                    let slice = ExprKind::Slice {
                        expr: Box::new(self.expr(target, scope)?.expr),
                        start: start.as_u64(),
                        end: end.as_u64(),
                    };
                    return engine(slice, ty);
                }
            }
            Expr::Builtin {
                builtin: Builtin::Hash,
                args,
                ty,
                ..
            } => {
                if let ([Expr::Bytes { value, span: at }, operands @ ..], Some(ty)) =
                    (&args[..], self.engine_type(ty))
                {
                    let tag = String::from_utf8_lossy(value).into_owned();
                    let mut args = vec![node(ExprKind::String(tag), *at)];
                    for operand in operands {
                        args.push(self.expr(operand, scope)?.expr);
                    }
                    let name = if ty == Ty::Scalar {
                        "hash_scalar"
                    } else {
                        "hash"
                    };
                    return Ok(Term {
                        expr: call(name, args, span),
                        ty: Some(ty),
                    });
                }
            }
            Expr::Builtin {
                builtin: Builtin::Primitive(primitive),
                args,
                ty,
                ..
            } => {
                let mut operands = Vec::with_capacity(args.len());
                for arg in args {
                    operands.push(match arg {
                        Expr::Bytes { value, span } => {
                            let text = String::from_utf8_lossy(value).into_owned();
                            node(ExprKind::String(text), *span)
                        }
                        arg => self.value(arg, scope)?.expr,
                    });
                }
                return Ok(Term {
                    expr: call(&primitive.written_name(structs), operands, span),
                    ty: self.engine_type(ty),
                });
            }
            Expr::Bool { value, .. } => return engine(ExprKind::Bool(*value), Ty::Bool),
            Expr::Declassify { value, .. } => return self.expr(value, scope),
            Expr::Match {
                subject, arms, ty, ..
            } => {
                self.report(self.construct(e), span);
                let parts = self.matched(subject, arms, scope)?;
                return Ok(Term::opaque(self.engine_type(ty), parts, span));
            }
            Expr::Int { value, ty, .. } if self.engine_type(ty).is_some() => {
                if let Some(value) = value.to_u64() {
                    return engine(ExprKind::Int(value), Ty::Scalar);
                }
            }
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ty,
                ..
            } if self.engine_type(ty).is_some() => {
                return engine(self.negation(operand, scope)?, Ty::Scalar);
            }
            Expr::Unary {
                op: UnOp::Not,
                operand,
                ..
            } => {
                if let Expr::Call {
                    name,
                    args,
                    span: inner,
                    ..
                } = &**operand
                    && let (Some(Operation::Equal), [l, r]) = (self.operation(name), &args[..])
                    && *inner == span
                {
                    return engine(self.binary(BinaryOp::Neq, l, r, scope)?, Ty::Bool);
                }
            }
            Expr::Binary { op, lhs, rhs, .. } => {
                if let [Some(l), Some(r)] = [lhs, rhs].map(|e| self.counted(e))
                    && let Some(op) = comparison(*op)
                {
                    return engine(self.binary(op, l, r, scope)?, Ty::Bool);
                }
                let ty = self.engine_type(&expr_type(lhs));
                let op = match (op, ty) {
                    (BinOp::Add, Some(_)) => Some((BinaryOp::Add, Ty::Scalar)),
                    (BinOp::Sub, Some(_)) => Some((BinaryOp::Sub, Ty::Scalar)),
                    (BinOp::Mul, Some(_)) => Some((BinaryOp::Mul, Ty::Scalar)),
                    (BinOp::Eq, Some(_)) => Some((BinaryOp::Eq, Ty::Bool)),
                    (BinOp::Ne, Some(_)) => Some((BinaryOp::Neq, Ty::Bool)),
                    _ => None,
                };
                if let Some((op, ty)) = op {
                    let (l, r) = (self.expr(lhs, scope)?, self.expr(rhs, scope)?);
                    if l.ty.is_some() && r.ty.is_some() {
                        return engine(binary(op, l.expr, r.expr), ty);
                    }
                    self.report(self.construct(e), span);
                    return Ok(Term::opaque(Some(ty), vec![l.expr, r.expr], span));
                }
            }
            Expr::Builtin {
                builtin: Builtin::Field(_, FieldFn::Inv),
                args,
                ty,
                ..
            } if self.engine_type(ty).is_some() => {
                let operand = self.expr(&args[0], scope)?;
                return Ok(Term {
                    expr: call("inv", vec![operand.expr], span),
                    ty: Some(Ty::Scalar),
                });
            }
            Expr::Call { name, args, .. } if **name == *counter::NEXT => {
                let counted = self.expr(&args[0], scope)?.expr;
                let one = node(ExprKind::Int(1), span);
                return engine(binary(BinaryOp::Add, counted, one), Ty::Counter);
            }
            Expr::Call { name, args, .. } => {
                if let Some(operation) = self.operation(name) {
                    match (operation, &args[..]) {
                        (Operation::Generator, []) => {
                            let ty = expr_type(e);
                            if let Some(name) = self.generator(GENERATOR, &ty) {
                                return engine(ExprKind::Ident(name), Ty::Point);
                            }
                        }
                        (Operation::ScaleLeft, [p, k]) => {
                            let (l, r) = (self.value(p, scope)?.expr, self.value(k, scope)?.expr);
                            return engine(binary(BinaryOp::Mul, l, r), Ty::Point);
                        }
                        (Operation::Scale, [k, p]) => {
                            let (l, r) = if p.span().start < k.span().start {
                                (p, k)
                            } else {
                                (k, p)
                            };
                            let (l, r) = (self.value(l, scope)?.expr, self.value(r, scope)?.expr);
                            return engine(binary(BinaryOp::Mul, l, r), Ty::Point);
                        }
                        (
                            Operation::Add,
                            [
                                l,
                                Expr::Call {
                                    name,
                                    args,
                                    span: at,
                                    ..
                                },
                            ],
                        ) if self.operation(name) == Some(Operation::Neg) && *at == span => {
                            let kind = self.binary(BinaryOp::Sub, l, &args[0], scope)?;
                            return engine(kind, Ty::Point);
                        }
                        (Operation::Add, [l, r]) => {
                            return engine(self.binary(BinaryOp::Add, l, r, scope)?, Ty::Point);
                        }
                        (Operation::Neg, [operand]) => {
                            return engine(self.negation(operand, scope)?, Ty::Point);
                        }
                        (Operation::Equal, [l, r]) => {
                            return engine(self.binary(BinaryOp::Eq, l, r, scope)?, Ty::Bool);
                        }
                        _ => {}
                    }
                } else if let Some((function, lets, value)) = self.inlined(name, scope) {
                    if function.span.start == function.span.end {
                        self.report(self.construct(e), span);
                    }
                    let outer = self.expansion.as_ref().map_or(0, Expansion::calls);
                    let term = self.inline(function, lets, value, args, scope, span)?;
                    if let (Some(expansion), ExprKind::Ident(result)) =
                        (&mut self.expansion, &term.expr.kind)
                    {
                        expansion.call(outer, e, result);
                    }
                    return Ok(term);
                }
            }
            _ => {}
        }
        self.report(self.construct(e), span);
        let mut parts = Vec::new();
        operands(e, &mut |operand, _| {
            parts.push(self.value(operand, scope)?.expr);
            Ok(())
        })?;
        let hashing = match e {
            Expr::Call { name, .. } if self.hashes(name) => Some(&**name),
            _ => None,
        };
        let ty = self.engine_type(&expr_type(e));
        Ok(Term::opaque_call(ty, parts, hashing, span))
    }

    /// The `Counter` whose number `e` reads, which only a comparison of counters does.
    fn counted<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        match e {
            Expr::Field { base, .. } => {
                (self.engine_type(&expr_type(base)) == Some(Ty::Counter)).then_some(base)
            }
            _ => None,
        }
    }

    fn matched(
        &mut self,
        subject: &Expr,
        arms: &[Arm],
        scope: Scope<'_, 'a>,
    ) -> Result<Vec<ast::Expr>, Diagnostic> {
        let mut value = self.value(subject, scope)?;
        let bound = self.inlines.then(|| self.fresh());
        if let Some(name) = &bound {
            let kept = node(ExprKind::Ident(name.clone()), subject.span());
            let expr = std::mem::replace(&mut value.expr, kept);
            self.bind(name.clone(), Term { expr, ..value }, true, subject.span());
        }
        let mut parts = vec![value.expr];
        let mut locals = scope.locals.to_vec();
        let outer = locals.len();
        for arm in arms {
            locals.extend(arm.bindings.iter().map(|(name, ty)| {
                let (subject, ty) = (bound.clone(), self.engine_type(ty));
                (name.clone(), Held::Payload { subject, ty })
            }));
            let scope = Scope {
                locals: &locals,
                ..scope
            };
            parts.push(self.value(&arm.value, scope)?.expr);
            locals.truncate(outer);
        }
        Ok(parts)
    }

    /// The name of a generator of `ty`, if this reading knows it.
    fn generator(&mut self, constant: &str, ty: &Type) -> Option<String> {
        let Type::Struct(id) = ty else {
            return None;
        };
        if self.is_declared(&self.program.structs[*id].name, "Point") {
            let mut names = self.protocol.groups.iter().flat_map(|g| &g.generator);
            let found = if group::is_line(constant) {
                names.find(|(name, _)| group::is_derived_in_root(constant, name))
            } else {
                names.next()
            };
            if let Some((name, _)) = found {
                return Some(engine_name(name));
            }
        }
        if !self.extends() {
            return None;
        }
        let known = self.generators.iter().position(|known| known == ty);
        let index = known.unwrap_or_else(|| {
            self.generators.push(ty.clone());
            self.generators.len() - 1
        });
        Some(further_generator(index))
    }

    fn negation(&mut self, operand: &Expr, scope: Scope<'_, 'a>) -> Result<ExprKind, Diagnostic> {
        Ok(ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: Box::new(self.expr(operand, scope)?.expr),
        })
    }

    fn binary(
        &mut self,
        op: BinaryOp,
        left: &Expr,
        right: &Expr,
        scope: Scope<'_, 'a>,
    ) -> Result<ExprKind, Diagnostic> {
        Ok(binary(
            op,
            self.expr(left, scope)?.expr,
            self.expr(right, scope)?.expr,
        ))
    }

    fn hashes(&mut self, function: &str) -> bool {
        let program = self.program;
        (self
            .hashing
            .get_or_insert_with(|| hashing_functions(program)))
        .contains(function)
    }

    fn inlined(
        &self,
        name: &str,
        scope: Scope<'_, 'a>,
    ) -> Option<(&'a ir::FuncDef, &'a [Stmt], &'a Expr)> {
        let fits = scope.depth < MAX_EXPAND_DEPTH && self.nodes < MAX_EXPAND_NODES;
        let function = (self.program.function(name)).filter(|_| self.inlines && fits)?;
        let (lets, value) = bindings_and_result(function)?;
        Some((function, lets, value))
    }

    fn inline(
        &mut self,
        function: &ir::FuncDef,
        lets: &[Stmt],
        value: &Expr,
        args: &[Expr],
        scope: Scope<'_, 'a>,
        span: Span,
    ) -> Result<Term<'a>, Diagnostic> {
        let inner = Scope {
            depth: scope.depth + 1,
            ..scope
        };
        let values = (args.iter())
            .map(|arg| self.value(arg, inner))
            .collect::<Result<Vec<_>, _>>()?;
        let mut locals = Vec::with_capacity(args.len() + lets.len());
        let mut names = Vec::with_capacity(args.len());
        for (((param, declared), value), arg) in function.params.iter().zip(values).zip(args) {
            let ty = value.ty;
            let name = self.fresh();
            self.bind(name.clone(), value, true, arg.span());
            self.computed(&name, declared, arg, scope.locals, arg.span());
            names.push(name.clone());
            locals.push((param.clone(), Held::Fixed { name, ty }));
        }
        for stmt in lets {
            let Stmt::Let {
                name: local,
                ty: declared,
                value: computed,
                span,
                ..
            } = stmt
            else {
                return invalid("this statement binds nothing", stmt.span());
            };
            let scope = Scope {
                locals: &locals,
                ..inner
            };
            let value = self.expr(computed, scope)?;
            let ty = value.ty;
            let name = self.fresh();
            self.nodes += 1;
            self.bind(name.clone(), value, false, *span);
            self.computed(&name, declared, computed, &locals, *span);
            locals.push((local.clone(), Held::Fixed { name, ty }));
        }
        let result = self.expr(
            value,
            Scope {
                locals: &locals,
                ..inner
            },
        )?;
        let (name, ty) = (self.fresh(), result.ty);
        self.bind(name.clone(), result, true, span);
        self.computed(&name, &function.ret, value, &locals, span);
        if !lets.is_empty() {
            let hashing = self.hashes(&function.name).then(|| function.name.clone());
            self.calls.push(Inlined {
                result: name.clone(),
                args: names,
                ty,
                hashing,
                span,
            });
        }
        Ok(Term {
            expr: node(ExprKind::Ident(name), span),
            ty,
        })
    }

    fn fresh(&mut self) -> String {
        self.names += 1;
        format!("$fn_{}", self.names - 1)
    }
}

fn engine_kind(kind: PrimitiveKind) -> PrimKind {
    match kind {
        PrimitiveKind::Mac => PrimKind::Mac,
        PrimitiveKind::Kdf => PrimKind::Kdf,
        PrimitiveKind::Aead => PrimKind::Aead,
        PrimitiveKind::Sig => PrimKind::Sig,
        PrimitiveKind::Kem => PrimKind::Kem,
    }
}

pub(super) fn engine_name(name: &str) -> String {
    if RESERVED_NAMES.contains(&name) {
        format!("{name}$")
    } else {
        name.into()
    }
}

/// Gives the names of the engine input in `text` the spelling of the program.
pub fn as_written(text: &mut String) {
    if text.contains('$') {
        let steps = text.replace("$$", "");
        *text = (RESERVED_NAMES.iter())
            .fold(steps, |text, name| text.replace(&format!("{name}$"), name));
    }
}

pub(super) fn step_name(name: &str, roles: &[String]) -> String {
    if RESERVED_NAMES.contains(&name) || roles.iter().any(|role| role == name) {
        format!("{name}$$")
    } else {
        name.into()
    }
}

fn binary(op: BinaryOp, left: ast::Expr, right: ast::Expr) -> ExprKind {
    ExprKind::Binary {
        op,
        left: Box::new(left),
        right: Box::new(right),
    }
}

fn comparison(op: BinOp) -> Option<BinaryOp> {
    Some(match op {
        BinOp::Eq => BinaryOp::Eq,
        BinOp::Ne => BinaryOp::Neq,
        BinOp::Lt => BinaryOp::Lt,
        BinOp::Le => BinaryOp::Le,
        BinOp::Gt => BinaryOp::Gt,
        BinOp::Ge => BinaryOp::Ge,
        _ => return None,
    })
}

/// Drops the products with a generator, which are public, and the operations of a declared
/// primitive, whose operands are judged one by one.
fn without_judged(algebra: &Algebra, e: &mut Expr) {
    if let Expr::Builtin {
        builtin: Builtin::Primitive(_),
        args,
        ..
    } = e
    {
        args.clear();
    } else if !algebra.without_scalar(e) {
        for (operand, _) in operands_mut(e) {
            without_judged(algebra, operand);
        }
    }
}

fn further_generator(index: usize) -> String {
    format!("$generator_{index}")
}

fn clauses(line: &GroupLine) -> Option<ast::GroupClauses> {
    let ((encoding, encoding_at), (hash, hash_at)) = line.clauses.as_ref()?;
    Some(ast::GroupClauses {
        encoding: ident(encoding, *encoding_at),
        hash: ident(hash, *hash_at),
    })
}

fn qualify(e: &mut ast::Expr, role: &Ident) {
    match &mut e.kind {
        ExprKind::Ident(name) => {
            e.kind = ExprKind::Qualified {
                role: role.clone(),
                var: Ident {
                    name: std::mem::take(name),
                    span: e.span,
                },
            };
        }
        ExprKind::Call { args, .. } => {
            for arg in args.iter_mut().skip(1) {
                qualify(arg, role);
            }
        }
        _ => {}
    }
}

fn stand_in(name: String, kind: ast::BindingKind, span: Span) -> RoleItem {
    let value = if kind == ast::BindingKind::Nonce {
        let bytes = node(ExprKind::Ident(ast::bytes_type(32)), span);
        call("random", vec![bytes], span)
    } else {
        node(ExprKind::Bool(false), span)
    };
    RoleItem::Binding(BindingStmt {
        kind,
        state: false,
        name: ident(name, span),
        ty: None,
        value,
        span: at(span),
    })
}

fn item(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

pub(super) fn in_order(mut errors: Vec<Diagnostic>, warnings: Vec<Diagnostic>) -> Vec<Diagnostic> {
    errors.extend(warnings);
    errors.sort_by_key(|d| (d.span.start, d.span.end, d.severity == Severity::Warning));
    errors
}

fn opaque_value(input: &ast::Protocol) -> Option<span::Span> {
    fn within(e: &ast::Expr) -> Option<span::Span> {
        match &e.kind {
            ExprKind::Call { callee, .. } if callee.name == ast::OPAQUE => Some(e.span),
            ExprKind::Call { args, .. } => args.iter().find_map(within),
            ExprKind::Slice { expr, .. } | ExprKind::Unary { expr, .. } => within(expr),
            ExprKind::Binary { left, right, .. } => within(left).or_else(|| within(right)),
            ExprKind::Ident(_)
            | ExprKind::Qualified { .. }
            | ExprKind::Int(_)
            | ExprKind::String(_)
            | ExprKind::Bytes(_)
            | ExprKind::Bool(_) => None,
        }
    }
    let setup = (input.roles.iter().flat_map(|role| &role.items)).filter_map(|item| match item {
        RoleItem::Binding(binding) => Some(&binding.value),
        RoleItem::Knows(_) => None,
    });
    let steps = (input.steps.iter().flat_map(|step| &step.items))
        .filter_map(|item| match item {
            StepItem::RoleBlock(block) => Some(&block.stmts),
            StepItem::Send(_) => None,
        })
        .flatten()
        .map(|stmt| match stmt {
            LocalStmt::Binding(binding) => &binding.value,
            LocalStmt::Assert(assert) => &assert.expr,
            LocalStmt::Set(set) => &set.value,
        });
    let verifies = (input.verifies.iter().flat_map(|verify| &verify.asserts)).map(|a| &a.expr);
    let goals = (input.goals.iter()).filter_map(|goal| match &goal.kind {
        ast::GoalKind::Never { expr } => Some(expr),
        _ => None,
    });
    (setup.chain(steps).chain(verifies).chain(goals)).find_map(within)
}
