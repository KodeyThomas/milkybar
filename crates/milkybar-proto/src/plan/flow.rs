use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use milkybar_lang::ast::UnOp;
use milkybar_lang::ir::{self, Block, Builtin, Expr, FieldFn, Place, Stmt};
use milkybar_lang::preview::{Curve, Operation};
use milkybar_lang::secrecy::{Reached, Unreleased};
use milkybar_lang::{Diagnostic, Span, Type, condition_sides};

use super::algebra::Algebra;
use super::walk::{Bound, operands, operands_mut};
use super::{Action, Global, Lifetime, Sequence, bindings_and_result, invalid};
use crate::{Label, Origin};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flow {
    pub labels: Vec<Label>,
    /// The assertions over a secret, nested ones included.
    pub secret_checks: Vec<Span>,
    pub released: Vec<Span>,
    /// The operations whose operands are all public although the library labels the result.
    pub public_operations: Vec<Span>,
    /// The secret operands of the signature checks, whose time depends on them.
    pub verified: Vec<Span>,
    /// What assertions compare or give to a call that does not depend on a secret.
    pub public_sides: Vec<Span>,
    pub(super) assignments: Assignments,
}

/// A binding whose secrecy a value inherits.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Root {
    Declared,
    Binding { name: String, nonce: bool },
}

type Roots = BTreeSet<Root>;

/// By the declaration of each mutable variable, what the values depend on that its n-th
/// statement and all later ones store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Assignments(HashMap<Span, Vec<Roots>>);

impl Assignments {
    fn new(stored: HashMap<Span, BTreeMap<usize, Roots>>) -> Self {
        let later = |stored: BTreeMap<usize, Roots>| {
            let mut later: Vec<_> = stored.into_values().collect();
            for n in (1..later.len()).rev() {
                later[n - 1] = &later[n - 1] | &later[n];
            }
            later
        };
        let stored = stored.into_iter();
        Self(stored.map(|(at, stored)| (at, later(stored))).collect())
    }

    pub(super) fn after(&self, declaration: Span, seen: usize) -> impl Iterator<Item = &Root> {
        let later = self.0.get(&declaration);
        later
            .and_then(|later| later.get(seen))
            .into_iter()
            .flatten()
    }
}

#[derive(Clone, Copy)]
enum Variable {
    Local(usize),
    Arm(usize),
    Binding(usize),
}

#[derive(Default)]
struct Locals<'s> {
    visible: Vec<(&'s str, usize)>,
    arms: Vec<(String, Roots)>,
    declared: usize,
    declarations: Vec<Span>,
    secret: Vec<Roots>,
    uniform: Vec<bool>,
    in_loop: bool,
}

impl<'s> Locals<'s> {
    fn restart(&mut self) {
        self.visible.clear();
        self.declared = 0;
    }

    fn bind(&mut self, names: &Bound, subject: &Roots) -> usize {
        let outer = self.arms.len();
        (self.arms).extend(
            names
                .iter()
                .map(|(name, _)| (name.clone(), subject.clone())),
        );
        outer
    }

    fn find(&self, name: &str) -> Option<usize> {
        (self.visible.iter().rev())
            .find(|(visible, _)| *visible == name)
            .map(|&(_, id)| id)
    }

    fn declare(&mut self, name: &'s str, at: Span, secret: Roots, uniform: bool) -> bool {
        let id = self.declared;
        self.declared += 1;
        if id == self.secret.len() {
            self.declarations.push(at);
            self.secret.push(Roots::new());
            self.uniform.push(uniform);
        }
        self.visible.push((name, id));
        raise(&mut self.secret[id], secret)
    }
}

fn raise(secret: &mut Roots, by: Roots) -> bool {
    let before = secret.len();
    secret.extend(by);
    secret.len() > before
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Use {
    None,
    PublicProduct,
    Value,
}

type Visit<'v> = &'v mut dyn FnMut(&str, Span, Use) -> Result<(), Diagnostic>;

/// How the value of a call uses each argument, for each function that only returns a value.
struct Used<'a> {
    algebra: &'a Algebra,
    functions: HashMap<&'a str, Vec<Use>>,
}

impl<'a> Used<'a> {
    fn new(program: &'a ir::Program, algebra: &'a Algebra) -> Result<Self, Diagnostic> {
        let functions = (program.funcs.iter()).filter_map(|f| match bindings_and_result(f)? {
            ([], value) => Some((f, value)),
            _ => None,
        });
        let functions: Vec<_> = functions.collect();
        let mut used = Self {
            algebra,
            functions: HashMap::new(),
        };
        loop {
            let mut next = HashMap::with_capacity(functions.len());
            for &(function, value) in &functions {
                let mut read = vec![Use::None; function.params.len()];
                used.reads(value, Use::Value, &mut |name, _, by| {
                    let param = function.params.iter().position(|(param, _)| param == name);
                    if let Some(param) = param {
                        read[param] = read[param].max(by);
                    }
                    Ok(())
                })?;
                next.insert(function.name.as_str(), read);
            }
            if next == used.functions {
                return Ok(used);
            }
            used.functions = next;
        }
    }

    fn reads(&self, e: &Expr, by: Use, visit: Visit<'_>) -> Result<(), Diagnostic> {
        if let Some(scalar) = self.algebra.generator_scalar(e) {
            return self.reads(scalar, by.min(Use::PublicProduct), visit);
        }
        match e {
            Expr::Local { name, span, .. } => visit(name, *span, by),
            Expr::Unit { .. } => Ok(()),
            Expr::Declassify { value, .. } => self.reads(value, by, visit),
            Expr::Call { name, args, .. } if self.functions.contains_key(&**name) => {
                (args.iter().zip(&self.functions[&**name]))
                    .filter(|(_, used)| **used != Use::None)
                    .try_for_each(|(arg, used)| self.reads(arg, by.min(*used), visit))
            }
            _ => operands(e, &mut |operand, bound| {
                self.reads(operand, by, &mut |name, span, by| {
                    if bound.iter().any(|(bound, _)| bound == name) {
                        return Ok(());
                    }
                    visit(name, span, by)
                })
            }),
        }
    }

    fn follows(&self, e: &Expr) -> bool {
        matches!(e, Expr::Call { name, .. } if self.functions.contains_key(&**name))
    }
}

struct Tracker<'a> {
    program: &'a ir::Program,
    algebra: &'a Algebra,
    used: Used<'a>,
    sequence: &'a Sequence<Stmt>,
    global: Option<&'a Global<Stmt>>,
    declared: &'a Unreleased<'a>,
    origins: &'a [Origin],
    secret: Vec<Roots>,
    declarations: Vec<Option<Span>>,
    stored: HashMap<Span, BTreeMap<usize, Roots>>,
    secret_checks: Vec<Span>,
    released: Vec<Span>,
    /// Whether all operands of an operation were public each time that it was read. A later round
    /// of a loop can make one secret.
    operations: Vec<(Span, bool)>,
    sides: Vec<(Span, bool)>,
    verified: Vec<Span>,
    scalar: Option<Type>,
    releases: bool,
    uniform: Vec<bool>,
    changed: bool,
    relabelled: bool,
}

pub(super) fn track(
    program: &ir::Program,
    curve: Option<Curve>,
    algebra: &Algebra,
    declared: &Unreleased<'_>,
    sequence: &Sequence<Stmt>,
    global: Option<&Global<Stmt>>,
    origins: &[Origin],
) -> Result<Flow, Diagnostic> {
    let scalar = curve.map(|curve| curve.item("Scalar"));
    let scalar = scalar.and_then(|name| program.fields.iter().position(|f| f.name == name));
    let mut tracker = Tracker {
        program,
        algebra,
        used: Used::new(program, algebra)?,
        sequence,
        global,
        declared,
        origins,
        secret: (origins.iter().zip(&sequence.bindings))
            .map(|(origin, binding)| {
                let secret = matches!(origin, Origin::Secret | Origin::Nonce | Origin::Psk);
                let root = secret.then(|| Root::Binding {
                    name: binding.name.clone(),
                    nonce: *origin == Origin::Nonce,
                });
                root.into_iter().collect()
            })
            .collect(),
        declarations: vec![None; sequence.bindings.len()],
        stored: HashMap::new(),
        secret_checks: Vec::new(),
        released: Vec::new(),
        operations: Vec::new(),
        sides: Vec::new(),
        verified: Vec::new(),
        releases: scalar.is_some()
            || algebra.has_groups()
            || program.structs.iter().any(|def| def.declared().is_some()),
        scalar: scalar.map(Type::Field),
        uniform: vec![false; sequence.bindings.len()],
        changed: false,
        relabelled: true,
    };
    while tracker.relabelled {
        tracker.follow()?;
    }
    Ok(tracker.finish())
}

/// Keeps that something is public only if it was so each time.
fn note(seen: &mut Vec<(Span, bool)>, at: Span, is_public: bool) {
    match seen.iter_mut().find(|(known, _)| *known == at) {
        Some((_, public)) => *public &= is_public,
        None => seen.push((at, is_public)),
    }
}

impl Tracker<'_> {
    fn follow(&mut self) -> Result<(), Diagnostic> {
        self.relabelled = false;
        self.secret_checks.clear();
        self.released.clear();
        self.operations.clear();
        self.sides.clear();
        self.verified.clear();
        let (sequence, global) = (self.sequence, self.global);
        for t in &sequence.transitions {
            for action in &t.body {
                match *action {
                    Action::Draw(id) => {
                        if let Some(binding) = sequence.draws[id].binding() {
                            self.uniform[binding] = !self.is_persistent(binding);
                        }
                    }
                    Action::Compute(id) => self.compute(t.role, id)?,
                    Action::Send(id) => self.send(id)?,
                }
            }
        }
        for stmt in global.iter().flat_map(|global| &global.asserts) {
            self.statement(None, stmt, &Roots::new(), &mut Locals::default())?;
        }
        Ok(())
    }

    fn finish(self) -> Flow {
        let public_operations = (self.operations.into_iter())
            .filter_map(|(at, all_public)| all_public.then_some(at))
            .collect();
        let labels = (self.origins.iter().zip(self.secret))
            .map(|(&origin, secret)| Label {
                origin,
                secret: !secret.is_empty(),
            })
            .collect();
        Flow {
            labels,
            secret_checks: self.secret_checks,
            released: self.released,
            public_operations,
            verified: self.verified,
            public_sides: (self.sides.into_iter())
                .filter_map(|(at, all_public)| all_public.then_some(at))
                .collect(),
            assignments: Assignments::new(self.stored),
        }
    }

    fn variable(
        &self,
        reader: Option<usize>,
        name: &str,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<Variable, Diagnostic> {
        if let Some(id) = locals.arms.iter().rposition(|(bound, _)| bound == name) {
            return Ok(Variable::Arm(id));
        }
        if let Some(id) = locals.find(name) {
            return Ok(Variable::Local(id));
        }
        self.sequence.resolve(reader, name).map_or_else(
            || invalid(format!("`{name}` is not bound by this role"), span),
            |binding| Ok(Variable::Binding(binding)),
        )
    }

    fn roots(
        &self,
        reader: Option<usize>,
        value: &Expr,
        wanted: Use,
        locals: &Locals<'_>,
    ) -> Result<Roots, Diagnostic> {
        let mut secret = Roots::new();
        self.used.reads(value, Use::Value, &mut |name, span, by| {
            if by != wanted {
                return Ok(());
            }
            let roots = match self.variable(reader, name, locals, span)? {
                Variable::Local(id) => &locals.secret[id],
                Variable::Arm(id) => &locals.arms[id].1,
                Variable::Binding(id) => &self.secret[id],
            };
            secret.extend(roots.iter().cloned());
            Ok(())
        })?;
        Ok(secret)
    }

    fn read(
        &self,
        reader: Option<usize>,
        value: &Expr,
        locals: &Locals<'_>,
    ) -> Result<Roots, Diagnostic> {
        let mut secret = self.roots(reader, value, Use::Value, locals)?;
        let Reached { value, control } = self.declared.reach(value);
        if value || control {
            secret.insert(Root::Declared);
        }
        Ok(secret)
    }

    fn is_persistent(&self, binding: usize) -> bool {
        self.sequence.bindings[binding].lifetime == Lifetime::Persistent
    }

    fn is_scalar(&self, ty: &Type) -> bool {
        self.scalar.as_ref() == Some(ty)
    }

    fn inverted<'e>(&self, e: &'e Expr) -> Option<&'e Expr> {
        match e {
            Expr::Builtin {
                builtin: Builtin::Field(_, FieldFn::Inv),
                args,
                ty,
                ..
            } if self.is_scalar(ty) => args.first(),
            _ => None,
        }
    }

    fn is_uniform(&self, reader: Option<usize>, e: &Expr, locals: &Locals<'_>) -> bool {
        match e {
            Expr::Local { name, ty, span } if self.is_scalar(ty) => {
                match self.variable(reader, name, locals, *span) {
                    Ok(Variable::Binding(id)) => self.uniform[id],
                    Ok(Variable::Local(id)) => locals.uniform[id],
                    Ok(Variable::Arm(_)) | Err(_) => false,
                }
            }
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ..
            } => self.is_uniform(reader, operand, locals),
            _ => (self.inverted(e)).is_some_and(|k| self.is_uniform(reader, k, locals)),
        }
    }

    fn release(&mut self, at: Span) {
        if !self.released.contains(&at) {
            self.released.push(at);
        }
    }

    fn settle(
        &mut self,
        reader: Option<usize>,
        e: &mut Expr,
        locals: &mut Locals<'_>,
    ) -> Result<(), Diagnostic> {
        let mut subject = None;
        for (operand, names) in operands_mut(e) {
            if names.is_empty() {
                self.settle(reader, operand, locals)?;
                subject.get_or_insert(operand);
                continue;
            }
            let matched = match &subject {
                Some(subject) => self.read(reader, subject, locals)?,
                None => Roots::new(),
            };
            let outer = locals.bind(names, &matched);
            self.settle(reader, operand, locals)?;
            locals.arms.truncate(outer);
        }
        if let Some(k) = self.algebra.generator_scalar(e) {
            if !self.read(reader, k, locals)?.is_empty() {
                self.release(e.span());
            }
            self.algebra.without_scalar(e);
        } else if let Some(k) = self.inverted(e)
            && self.is_uniform(reader, k, locals)
            && !self.read(reader, k, locals)?.is_empty()
        {
            self.release(e.span());
        } else if self.used.follows(e)
            && self.read(reader, e, locals)?.is_empty()
            && !self
                .roots(reader, e, Use::PublicProduct, locals)?
                .is_empty()
        {
            self.release(e.span());
        } else {
            self.settle_operation(reader, e, locals)?;
        }
        Ok(())
    }

    /// Drops the operands of an operation whose result is public although one of them is secret.
    fn settle_operation(
        &mut self,
        reader: Option<usize>,
        e: &mut Expr,
        locals: &Locals<'_>,
    ) -> Result<(), Diagnostic> {
        let Expr::Builtin {
            builtin: Builtin::Primitive(primitive),
            args,
            span,
            ..
        } = e
        else {
            return Ok(());
        };
        let mut secret = Vec::with_capacity(args.len());
        for arg in &*args {
            secret.push(!self.read(reader, arg, locals)?.is_empty());
        }
        if primitive.operation == Operation::Verify {
            for (arg, _) in args.iter().zip(secret).filter(|(_, secret)| *secret) {
                if !self.verified.contains(&arg.span()) {
                    self.verified.push(arg.span());
                }
            }
            args.clear();
            return Ok(());
        }
        if primitive.operation.has_labelled_result() {
            note(&mut self.operations, *span, !secret.contains(&true));
        }
        let is_public = match primitive.operation {
            Operation::Sign => !secret[1..].contains(&true),
            Operation::Mac | Operation::Enc => secret[0],
            operation => operation.is_public(),
        };
        if is_public && secret.contains(&true) {
            self.release(*span);
            args.clear();
        }
        Ok(())
    }

    fn evaluate(
        &mut self,
        reader: Option<usize>,
        value: &Expr,
        locals: &mut Locals<'_>,
    ) -> Result<Roots, Diagnostic> {
        let mut value = Cow::Borrowed(value);
        if self.releases {
            self.settle(reader, value.to_mut(), locals)?;
        }
        self.read(reader, &value, locals)
    }

    fn compute(&mut self, role: usize, id: usize) -> Result<(), Diagnostic> {
        let sequence = self.sequence;
        let stmt = &sequence.computations[id];
        let mut locals = Locals::default();
        if let Stmt::Let {
            name,
            mutable,
            value,
            span,
            ..
        } = stmt
        {
            let Some(binding) = sequence.binding(role, name) else {
                return invalid(format!("`{name}` has no binding"), *span);
            };
            let secret = self.evaluate(Some(role), value, &mut locals)?;
            if *mutable {
                self.declarations[binding] = Some(*span);
                self.store(*span, *span, &secret);
            }
            self.secret[binding].extend(secret);
            self.uniform[binding] = !mutable
                && !self.is_persistent(binding)
                && self.is_uniform(Some(role), value, &locals);
            return Ok(());
        }
        loop {
            self.changed = false;
            locals.restart();
            self.statement(Some(role), stmt, &Roots::new(), &mut locals)?;
            if !(locals.in_loop && self.changed) {
                return Ok(());
            }
        }
    }

    fn statement<'s>(
        &mut self,
        reader: Option<usize>,
        stmt: &'s Stmt,
        path: &Roots,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        match stmt {
            Stmt::Let {
                name,
                mutable,
                value,
                span,
                ..
            } => {
                let secret = self.evaluate(reader, value, locals)?;
                let uniform = !mutable && self.is_uniform(reader, value, locals);
                if *mutable {
                    self.store(*span, *span, &secret);
                }
                self.changed |= locals.declare(name, *span, secret, uniform);
            }
            Stmt::Assign { place, value, span } => {
                let mut secret = path | &self.evaluate(reader, value, locals)?;
                let name = self.place(reader, place, locals, &mut secret)?;
                match self.variable(reader, name, locals, *span)? {
                    Variable::Local(id) => {
                        self.store(locals.declarations[id], *span, &secret);
                        self.changed |= raise(&mut locals.secret[id], secret);
                    }
                    Variable::Arm(_) => {
                        return invalid(format!("`{name}` is not mutable"), *span);
                    }
                    Variable::Binding(id) => {
                        if let Some(declaration) = self.declarations[id] {
                            self.store(declaration, *span, &secret);
                        }
                        if raise(&mut self.secret[id], secret) {
                            self.changed = true;
                            self.relabelled = true;
                        }
                    }
                }
            }
            Stmt::Call(e) => {
                self.evaluate(reader, e, locals)?;
            }
            Stmt::Assert { cond, span, .. } => {
                for side in condition_sides(self.program, cond) {
                    let roots = self.read(reader, side, locals);
                    let is_public = path.is_empty() && roots.is_ok_and(|roots| roots.is_empty());
                    note(&mut self.sides, side.span(), is_public);
                }
                let secret = !self.evaluate(reader, cond, locals)?.is_empty();
                if secret && !self.secret_checks.contains(span) {
                    self.secret_checks.push(*span);
                }
            }
            Stmt::Block(block) => self.block(reader, block, path, locals)?,
            Stmt::If {
                cond, then, els, ..
            } => {
                let path = path | &self.evaluate(reader, cond, locals)?;
                self.block(reader, then, &path, locals)?;
                if let Some(els) = els {
                    let outer = locals.visible.len();
                    self.statement(reader, els, &path, locals)?;
                    locals.visible.truncate(outer);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                span,
                ..
            } => {
                let start = self.evaluate(reader, start, locals)?;
                let end = self.evaluate(reader, end, locals)?;
                let path = &(path | &start) | &end;
                locals.in_loop = true;
                let outer = locals.visible.len();
                self.changed |= locals.declare(var, *span, path.clone(), false);
                self.block(reader, body, &path, locals)?;
                locals.visible.truncate(outer);
            }
            Stmt::Return { span, .. } => {
                return invalid("a role computation cannot return", *span);
            }
        }
        Ok(())
    }

    fn block<'s>(
        &mut self,
        reader: Option<usize>,
        block: &'s Block,
        path: &Roots,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        let outer = locals.visible.len();
        for stmt in &block.stmts {
            self.statement(reader, stmt, path, locals)?;
        }
        locals.visible.truncate(outer);
        Ok(())
    }

    fn place<'p>(
        &mut self,
        reader: Option<usize>,
        place: &'p Place,
        locals: &mut Locals<'_>,
        secret: &mut Roots,
    ) -> Result<&'p str, Diagnostic> {
        match place {
            Place::Local { name } => Ok(name),
            Place::Index { base, index } => {
                secret.extend(self.evaluate(reader, index, locals)?);
                self.place(reader, base, locals, secret)
            }
            Place::Field { base, .. } => self.place(reader, base, locals, secret),
        }
    }

    fn store(&mut self, declaration: Span, at: Span, secret: &Roots) {
        let stored = self.stored.entry(declaration).or_default();
        stored.insert(at.start, secret.clone());
    }

    fn send(&self, id: usize) -> Result<(), Diagnostic> {
        let message = &self.sequence.messages[id];
        let origin = self.origins[message.source];
        if message.step.is_none() && !matches!(origin, Origin::Public | Origin::Psk) {
            let name = &self.sequence.bindings[message.source].name;
            return invalid(
                format!("`{name}` is imported but not `public`"),
                message.span,
            );
        }
        Ok(())
    }
}
